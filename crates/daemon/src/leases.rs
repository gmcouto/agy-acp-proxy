//! Connection-scoped in-memory `session_locks`, `account_leases`, crash recovery,
//! drain coordination, and atomic failover serialization.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agy_proxy_core::AccountId;
use agy_proxy_ipc::ConnectionId;
use chrono::{DateTime, Utc};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, Notify};

use crate::error::{DaemonError, DaemonResult};

/// Exclusive in-memory lock metadata tracking which IPC connection owns an active session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLockEntry {
    /// Owning IPC connection ID (`conn_id`).
    pub conn_id: ConnectionId,
    /// Client `agy-acp-proxy acp` process ID.
    pub owner_pid: u32,
    /// Live upstream `agy` child process ID, if spawned.
    pub upstream_pid: Option<u32>,
    /// Timestamp when this lock was acquired.
    pub acquired_at: DateTime<Utc>,
}

/// Summary of connection-scoped locks and leases released on IPC disconnect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisconnectReleaseReport {
    /// Number of `session_locks` released.
    pub released_session_locks: usize,
    /// Distinct account IDs whose active lease count decreased.
    pub released_accounts: Vec<AccountId>,
}

#[derive(Debug, Default)]
struct LeaseTables {
    session_locks: HashMap<String, SessionLockEntry>,
    account_leases: HashMap<(ConnectionId, String), AccountId>,
    lease_counts: HashMap<AccountId, usize>,
    draining_accounts: HashMap<AccountId, usize>,
    deleting_accounts: HashMap<AccountId, usize>,
}

#[derive(Debug, Clone, Copy)]
enum AccountMarkerKind {
    Drain,
    Delete,
}

fn clear_account_marker(
    tables: &Arc<Mutex<LeaseTables>>,
    account_id: &AccountId,
    kind: AccountMarkerKind,
) {
    let mut guard = lock_tables(tables);
    let map = match kind {
        AccountMarkerKind::Drain => &mut guard.draining_accounts,
        AccountMarkerKind::Delete => &mut guard.deleting_accounts,
    };
    decrement_count(map, account_id);
}

/// RAII guard removing an account from `draining_accounts` when dropped (cancellation-safe).
#[derive(Debug)]
pub struct DrainAccountGuard {
    tables: Arc<Mutex<LeaseTables>>,
    account_id: AccountId,
    active: bool,
}

impl DrainAccountGuard {
    /// Explicitly clears the draining marker prior to drop.
    pub fn release(mut self) {
        self.clear_inner();
    }

    fn clear_inner(&mut self) {
        if self.active {
            self.active = false;
            clear_account_marker(&self.tables, &self.account_id, AccountMarkerKind::Drain);
        }
    }
}

impl Drop for DrainAccountGuard {
    fn drop(&mut self) {
        self.clear_inner();
    }
}

/// RAII guard removing an account from `deleting_accounts` when dropped (cancellation-safe).
#[derive(Debug)]
pub struct DeleteAccountGuard {
    tables: Arc<Mutex<LeaseTables>>,
    account_id: AccountId,
    active: bool,
}

impl DeleteAccountGuard {
    /// Explicitly clears the active-deletion marker prior to drop.
    pub fn release(mut self) {
        self.clear_inner();
    }

    fn clear_inner(&mut self) {
        if self.active {
            self.active = false;
            clear_account_marker(&self.tables, &self.account_id, AccountMarkerKind::Delete);
        }
    }
}

impl Drop for DeleteAccountGuard {
    fn drop(&mut self) {
        self.clear_inner();
    }
}

/// Coordinates connection-scoped `session_locks`, `account_leases`, drain notifications, and
/// serialized `FailoverLease` / `AcquireAccountLease` critical sections.
#[derive(Debug)]
pub struct LeaseManager {
    tables: Arc<Mutex<LeaseTables>>,
    drain_notify: Notify,
    routing_mutex: AsyncMutex<()>,
    pid_checker: fn(u32) -> bool,
}

impl Default for LeaseManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseManager {
    /// Creates a new [`LeaseManager`] using cross-platform `sysinfo` process liveness checks.
    pub fn new() -> Self {
        Self {
            tables: Arc::new(Mutex::new(LeaseTables::default())),
            drain_notify: Notify::new(),
            routing_mutex: AsyncMutex::new(()),
            pid_checker: is_pid_alive,
        }
    }

    /// Creates a [`LeaseManager`] with a custom PID liveness predicate for deterministic tests.
    #[cfg(test)]
    pub(crate) fn with_pid_checker(pid_checker: fn(u32) -> bool) -> Self {
        Self {
            tables: Arc::new(Mutex::new(LeaseTables::default())),
            drain_notify: Notify::new(),
            routing_mutex: AsyncMutex::new(()),
            pid_checker,
        }
    }

    /// Acquires the async mutex serializing `AcquireAccountLease` and `FailoverLease` routing
    /// mutations so concurrent failover waves never stampede onto the same replacement account.
    pub async fn lock_routing(&self) -> AsyncMutexGuard<'_, ()> {
        self.routing_mutex.lock().await
    }

    /// Acquires an exclusive connection-scoped lock on `session_id`.
    ///
    /// If locked by a different `conn_id`, verifies via `sysinfo` that BOTH `owner_pid` AND
    /// `upstream_pid` (if any) are dead before allowing crash-recovery takeover; otherwise returns
    /// [`DaemonError::SessionLocked`].
    pub async fn acquire_session_lock(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
        owner_pid: u32,
    ) -> DaemonResult<()> {
        let existing = {
            let mut guard = lock_tables(&self.tables);
            match guard.session_locks.get_mut(session_id) {
                None => {
                    guard.session_locks.insert(
                        session_id.to_owned(),
                        SessionLockEntry {
                            conn_id,
                            owner_pid,
                            upstream_pid: None,
                            acquired_at: Utc::now(),
                        },
                    );
                    return Ok(());
                }
                Some(entry) if entry.conn_id == conn_id => {
                    entry.owner_pid = owner_pid;
                    return Ok(());
                }
                Some(entry) => entry.clone(),
            }
        };

        let checker = self.pid_checker;
        let prev_owner_pid = existing.owner_pid;
        let prev_upstream_pid = existing.upstream_pid;
        let (owner_alive, upstream_alive) = tokio::task::spawn_blocking(move || {
            let owner = checker(prev_owner_pid);
            let upstream = prev_upstream_pid.is_some_and(checker);
            (owner, upstream)
        })
        .await
        .map_err(|err| DaemonError::Internal(format!("PID liveness probe failed: {err}")))?;

        if owner_alive || upstream_alive {
            let live_pid = if owner_alive {
                prev_owner_pid
            } else {
                prev_upstream_pid.unwrap_or(prev_owner_pid)
            };
            return Err(DaemonError::SessionLocked {
                session_id: session_id.to_owned(),
                owner_pid: live_pid,
            });
        }

        // Both processes are dead; verify lock entry did not race before taking over.
        let mut notify_drain = false;
        {
            let mut guard = lock_tables(&self.tables);
            if let Some(current) = guard.session_locks.get(session_id) {
                if current.conn_id == conn_id {
                    return Ok(());
                }
                if current.conn_id != existing.conn_id
                    || current.owner_pid != existing.owner_pid
                    || current.upstream_pid != existing.upstream_pid
                {
                    return Err(DaemonError::SessionLocked {
                        session_id: session_id.to_owned(),
                        owner_pid: current.owner_pid,
                    });
                }
            }

            if let Some(stale_acct) = guard
                .account_leases
                .remove(&(existing.conn_id, session_id.to_owned()))
            {
                decrement_count(&mut guard.lease_counts, &stale_acct);
                notify_drain = true;
            }

            guard.session_locks.insert(
                session_id.to_owned(),
                SessionLockEntry {
                    conn_id,
                    owner_pid,
                    upstream_pid: None,
                    acquired_at: Utc::now(),
                },
            );
        }

        if notify_drain {
            self.drain_notify.notify_waiters();
        }
        Ok(())
    }

    /// Updates `upstream_pid` for a session lock currently owned by `conn_id`.
    pub fn update_session_upstream_pid(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
        upstream_pid: Option<u32>,
    ) -> DaemonResult<()> {
        let mut guard = lock_tables(&self.tables);
        let Some(entry) = guard.session_locks.get_mut(session_id) else {
            return Err(DaemonError::NotFound(format!(
                "session lock '{session_id}' is not currently held"
            )));
        };
        if entry.conn_id != conn_id {
            return Err(DaemonError::SessionLocked {
                session_id: session_id.to_owned(),
                owner_pid: entry.owner_pid,
            });
        }
        entry.upstream_pid = upstream_pid;
        Ok(())
    }

    /// Releases a session lock if held by `conn_id` (no-op if already unlocked).
    pub fn release_session_lock(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
    ) -> DaemonResult<()> {
        let mut guard = lock_tables(&self.tables);
        match guard.session_locks.get(session_id) {
            Some(entry) if entry.conn_id == conn_id => {
                guard.session_locks.remove(session_id);
                Ok(())
            }
            Some(entry) => Err(DaemonError::SessionLocked {
                session_id: session_id.to_owned(),
                owner_pid: entry.owner_pid,
            }),
            None => Ok(()),
        }
    }

    /// Verifies `session_id` is either unlocked or locked by `conn_id`.
    pub fn ensure_session_unlocked_or_owned(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
    ) -> DaemonResult<()> {
        let guard = lock_tables(&self.tables);
        if let Some(entry) = guard.session_locks.get(session_id)
            && entry.conn_id != conn_id
        {
            return Err(DaemonError::SessionLocked {
                session_id: session_id.to_owned(),
                owner_pid: entry.owner_pid,
            });
        }
        Ok(())
    }

    /// Returns a snapshot of the live lock entry for `session_id`, if any.
    pub fn get_session_lock(&self, session_id: &str) -> Option<SessionLockEntry> {
        lock_tables(&self.tables)
            .session_locks
            .get(session_id)
            .cloned()
    }

    /// Returns a snapshot of all currently held session locks keyed by `session_id`.
    pub fn session_locks_snapshot(&self) -> HashMap<String, SessionLockEntry> {
        lock_tables(&self.tables).session_locks.clone()
    }

    /// Acquires or replaces the account lease for `(conn_id, session_id)` on `account_id`.
    ///
    /// Rejects granting a lease if `account_id` is currently in `deleting_accounts` or
    /// `draining_accounts`.
    pub fn acquire_lease(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
        account_id: AccountId,
    ) -> DaemonResult<()> {
        let mut notify_drain = false;
        {
            let mut guard = lock_tables(&self.tables);
            if guard.deleting_accounts.contains_key(&account_id) {
                return Err(DaemonError::Conflict(format!(
                    "account '{account_id}' is currently being deleted"
                )));
            }
            if guard.draining_accounts.contains_key(&account_id) {
                return Err(DaemonError::Conflict(format!(
                    "account '{account_id}' is currently draining"
                )));
            }
            let key = (conn_id, session_id.to_owned());
            if let Some(prev) = guard.account_leases.get(&key).cloned() {
                if prev == account_id {
                    return Ok(());
                }
                guard.account_leases.remove(&key);
                decrement_count(&mut guard.lease_counts, &prev);
                notify_drain = true;
            }
            guard.account_leases.insert(key, account_id.clone());
            *guard.lease_counts.entry(account_id).or_insert(0) += 1;
        }
        if notify_drain {
            self.drain_notify.notify_waiters();
        }
        Ok(())
    }

    /// Releases the account lease held by `(conn_id, session_id)` (optionally matching
    /// `expected_account_id`), notifying any pending drain waiters.
    pub fn release_lease(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
        expected_account_id: Option<&AccountId>,
    ) -> Option<AccountId> {
        let removed = {
            let mut guard = lock_tables(&self.tables);
            let key = (conn_id, session_id.to_owned());
            let should_remove = match (guard.account_leases.get(&key), expected_account_id) {
                (None, _) => false,
                (Some(held), Some(expected)) => held == expected,
                (Some(_), None) => true,
            };
            if !should_remove {
                None
            } else if let Some(acct) = guard.account_leases.remove(&key) {
                decrement_count(&mut guard.lease_counts, &acct);
                Some(acct)
            } else {
                None
            }
        };

        if removed.is_some() {
            self.drain_notify.notify_waiters();
        }
        removed
    }

    /// Handles `NotifyAccountLeaseDrained` from a client connection, releasing the matching
    /// `(conn_id, session_id)` lease if still recorded and waking drain waiters unconditionally.
    pub fn notify_account_lease_drained(
        &self,
        conn_id: ConnectionId,
        session_id: &str,
        account_id: &AccountId,
    ) -> Option<AccountId> {
        let removed = self.release_lease(conn_id, session_id, Some(account_id));
        self.drain_notify.notify_waiters();
        removed
    }

    /// Releases all `session_locks` and `account_leases` owned by `conn_id` immediately upon
    /// connection drop/EOF, waking any drain waiters.
    pub fn on_disconnect(&self, conn_id: ConnectionId) -> DisconnectReleaseReport {
        let mut released_accounts_set = HashSet::new();
        let released_session_locks;

        {
            let mut guard = lock_tables(&self.tables);

            let before_locks = guard.session_locks.len();
            guard
                .session_locks
                .retain(|_, entry| entry.conn_id != conn_id);
            released_session_locks = before_locks.saturating_sub(guard.session_locks.len());

            let keys_to_remove: Vec<(ConnectionId, String)> = guard
                .account_leases
                .keys()
                .filter(|(c, _)| *c == conn_id)
                .cloned()
                .collect();

            for key in keys_to_remove {
                if let Some(acct) = guard.account_leases.remove(&key) {
                    decrement_count(&mut guard.lease_counts, &acct);
                    released_accounts_set.insert(acct);
                }
            }
        }

        if !released_accounts_set.is_empty() {
            self.drain_notify.notify_waiters();
        }

        let mut released_accounts: Vec<AccountId> = released_accounts_set.into_iter().collect();
        released_accounts.sort();
        DisconnectReleaseReport {
            released_session_locks,
            released_accounts,
        }
    }

    /// Returns a snapshot of active session lease counts keyed by [`AccountId`].
    pub fn active_lease_counts(&self) -> HashMap<AccountId, usize> {
        lock_tables(&self.tables).lease_counts.clone()
    }

    /// Returns the number of active session leases currently held on `account_id`.
    pub fn account_lease_count(&self, account_id: &AccountId) -> usize {
        lock_tables(&self.tables)
            .lease_counts
            .get(account_id)
            .copied()
            .unwrap_or(0)
    }

    /// Returns `true` when at least one session lock or account lease is active.
    pub fn has_any_activity(&self) -> bool {
        let guard = lock_tables(&self.tables);
        !guard.session_locks.is_empty() || !guard.account_leases.is_empty()
    }

    /// Returns the distinct [`ConnectionId`]s currently holding at least one lease on `account_id`.
    pub fn connections_holding_account(&self, account_id: &AccountId) -> Vec<ConnectionId> {
        let guard = lock_tables(&self.tables);
        let mut conns: HashSet<ConnectionId> = HashSet::new();
        for ((conn_id, _), held_acct) in &guard.account_leases {
            if held_acct == account_id {
                conns.insert(*conn_id);
            }
        }
        let mut ordered: Vec<ConnectionId> = conns.into_iter().collect();
        ordered.sort();
        ordered
    }

    /// Marks `account_id` as draining so new lease requests exclude it until the returned
    /// [`DrainAccountGuard`] is dropped or released.
    pub fn begin_drain(&self, account_id: AccountId) -> DrainAccountGuard {
        {
            let mut guard = lock_tables(&self.tables);
            *guard
                .draining_accounts
                .entry(account_id.clone())
                .or_insert(0) += 1;
        }
        DrainAccountGuard {
            tables: Arc::clone(&self.tables),
            account_id,
            active: true,
        }
    }

    /// Returns `true` if `account_id` is currently undergoing auth-refresh or deletion drain.
    pub fn is_draining(&self, account_id: &AccountId) -> bool {
        lock_tables(&self.tables)
            .draining_accounts
            .contains_key(account_id)
    }

    /// Returns the set of accounts currently undergoing auth-refresh or deletion drain.
    pub fn draining_accounts(&self) -> HashSet<AccountId> {
        lock_tables(&self.tables)
            .draining_accounts
            .keys()
            .cloned()
            .collect()
    }

    /// Marks `account_id` as undergoing deletion until the returned [`DeleteAccountGuard`]
    /// is dropped or released.
    pub fn begin_delete(&self, account_id: AccountId) -> DeleteAccountGuard {
        {
            let mut guard = lock_tables(&self.tables);
            *guard
                .deleting_accounts
                .entry(account_id.clone())
                .or_insert(0) += 1;
        }
        DeleteAccountGuard {
            tables: Arc::clone(&self.tables),
            account_id,
            active: true,
        }
    }

    /// Returns `true` if `account_id` is currently undergoing deletion.
    pub fn is_deleting(&self, account_id: &AccountId) -> bool {
        lock_tables(&self.tables)
            .deleting_accounts
            .contains_key(account_id)
    }

    /// Returns the set of accounts currently undergoing deletion.
    pub fn deleting_accounts(&self) -> HashSet<AccountId> {
        lock_tables(&self.tables)
            .deleting_accounts
            .keys()
            .cloned()
            .collect()
    }

    /// Waits up to `timeout` for all active leases on `account_id` to drain to zero.
    pub async fn await_account_drain(
        &self,
        account_id: &AccountId,
        timeout: Duration,
    ) -> DaemonResult<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.drain_notify.notified();
            {
                let guard = lock_tables(&self.tables);
                if guard.lease_counts.get(account_id).copied().unwrap_or(0) == 0 {
                    return Ok(());
                }
            }
            tokio::pin!(notified);
            match tokio::time::timeout_at(deadline, notified).await {
                Ok(()) => continue,
                Err(_) => {
                    let remaining = self.account_lease_count(account_id);
                    if remaining == 0 {
                        return Ok(());
                    }
                    return Err(DaemonError::Timeout(format!(
                        "timed out waiting for {remaining} active lease(s) on account '{account_id}' to drain"
                    )));
                }
            }
        }
    }
}

/// Checks cross-platform process liveness via `sysinfo` without unsafe code.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let sys_pid = sysinfo::Pid::from_u32(pid);
    let mut system = sysinfo::System::new();
    system.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    system.process(sys_pid).is_some()
}

fn lock_tables(tables: &Mutex<LeaseTables>) -> std::sync::MutexGuard<'_, LeaseTables> {
    tables
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn decrement_count(counts: &mut HashMap<AccountId, usize>, account_id: &AccountId) {
    if let Some(count) = counts.get_mut(account_id) {
        if *count <= 1 {
            counts.remove(account_id);
        } else {
            *count -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid_is_100_or_200(pid: u32) -> bool {
        matches!(pid, 100 | 200)
    }

    fn pid_is_always_false(_pid: u32) -> bool {
        false
    }

    fn pid_is_only_999(pid: u32) -> bool {
        pid == 999
    }

    #[tokio::test]
    async fn session_lock_blocks_live_owner_and_recovers_dead_owner_and_upstream() {
        let mgr = LeaseManager::with_pid_checker(pid_is_100_or_200);
        let c1 = ConnectionId(1);
        let c2 = ConnectionId(2);
        let c3 = ConnectionId(3);
        let acct = AccountId::from("acct-a");

        // Live owner PID 100 acquires session lock and lease.
        mgr.acquire_session_lock(c1, "sess-1", 100)
            .await
            .expect("c1 lock");
        mgr.acquire_lease(c1, "sess-1", acct.clone())
            .expect("acquire lease");
        assert_eq!(mgr.account_lease_count(&acct), 1);

        // Another connection c2 cannot steal while owner PID 100 is alive.
        let err = mgr
            .acquire_session_lock(c2, "sess-1", 300)
            .await
            .expect_err("must block live owner");
        assert!(matches!(
            err,
            DaemonError::SessionLocked { owner_pid: 100, .. }
        ));

        // Dead owner PID 300 with live upstream PID 200 STILL blocks takeover.
        mgr.acquire_session_lock(c2, "sess-2", 300)
            .await
            .expect("c2 lock sess-2");
        mgr.update_session_upstream_pid(c2, "sess-2", Some(200))
            .expect("set upstream pid");
        let err_upstream = mgr
            .acquire_session_lock(c3, "sess-2", 400)
            .await
            .expect_err("must block when upstream child still alive");
        assert!(matches!(err_upstream, DaemonError::SessionLocked { .. }));

        // Dead owner PID 300 + dead upstream PID 401 allows crash recovery takeover.
        let mgr_dead = LeaseManager::with_pid_checker(pid_is_only_999);
        mgr_dead
            .acquire_session_lock(c1, "sess-dead", 300)
            .await
            .expect("c1 lock dead owner");
        mgr_dead
            .update_session_upstream_pid(c1, "sess-dead", Some(401))
            .expect("set dead upstream");
        mgr_dead
            .acquire_lease(c1, "sess-dead", acct.clone())
            .expect("acquire lease on sess-dead");
        assert_eq!(mgr_dead.account_lease_count(&acct), 1);

        mgr_dead
            .acquire_session_lock(c2, "sess-dead", 999)
            .await
            .expect("c2 recovers dead lock");
        // Stale account lease from crashed c1 on sess-dead was also cleared!
        assert_eq!(mgr_dead.account_lease_count(&acct), 0);
        let lock = mgr_dead
            .get_session_lock("sess-dead")
            .expect("new lock present");
        assert_eq!(lock.conn_id, c2);
        assert_eq!(lock.owner_pid, 999);
        assert_eq!(lock.upstream_pid, None);
    }

    #[tokio::test]
    async fn disconnect_releases_all_locks_and_leases_and_wakes_drain_waiter() {
        let mgr = Arc::new(LeaseManager::with_pid_checker(pid_is_always_false));
        let c1 = ConnectionId(1);
        let acct = AccountId::from("acct-drain");

        mgr.acquire_session_lock(c1, "s1", 111)
            .await
            .expect("lock s1");
        mgr.acquire_session_lock(c1, "s2", 111)
            .await
            .expect("lock s2");
        mgr.acquire_lease(c1, "s1", acct.clone()).expect("lease s1");
        mgr.acquire_lease(c1, "s2", acct.clone()).expect("lease s2");
        assert_eq!(mgr.account_lease_count(&acct), 2);
        assert_eq!(mgr.connections_holding_account(&acct), vec![c1]);

        let waiter = tokio::spawn({
            let mgr = Arc::clone(&mgr);
            let acct = acct.clone();
            async move { mgr.await_account_drain(&acct, Duration::from_secs(2)).await }
        });

        tokio::task::yield_now().await;
        let report = mgr.on_disconnect(c1);
        assert_eq!(report.released_session_locks, 2);
        assert_eq!(report.released_accounts, vec![acct.clone()]);
        assert_eq!(mgr.account_lease_count(&acct), 0);
        assert!(!mgr.has_any_activity());

        waiter
            .await
            .expect("waiter join")
            .expect("drain completed on disconnect");
    }

    #[tokio::test]
    async fn notify_account_lease_drained_wakes_waiter_cleanly() {
        let mgr = Arc::new(LeaseManager::new());
        let c1 = ConnectionId(7);
        let acct = AccountId::from("acct-1");
        mgr.acquire_lease(c1, "sess-x", acct.clone())
            .expect("acquire lease");
        assert_eq!(mgr.account_lease_count(&acct), 1);

        let waiter = tokio::spawn({
            let mgr = Arc::clone(&mgr);
            let acct = acct.clone();
            async move { mgr.await_account_drain(&acct, Duration::from_secs(2)).await }
        });

        tokio::task::yield_now().await;
        mgr.notify_account_lease_drained(c1, "sess-x", &acct);
        assert_eq!(mgr.account_lease_count(&acct), 0);
        waiter.await.expect("join").expect("drained");
    }

    #[tokio::test]
    async fn acquire_lease_rejects_draining_account_and_supports_nested_drain_guards() {
        let mgr = LeaseManager::new();
        let c1 = ConnectionId(11);
        let draining_acct = AccountId::from("acct-draining");
        let healthy_acct = AccountId::from("acct-healthy");

        mgr.acquire_lease(c1, "s1", healthy_acct.clone())
            .expect("initial healthy lease");
        assert_eq!(mgr.account_lease_count(&healthy_acct), 1);

        let guard1 = mgr.begin_drain(draining_acct.clone());
        let guard2 = mgr.begin_drain(draining_acct.clone());
        assert!(mgr.is_draining(&draining_acct));
        assert!(mgr.draining_accounts().contains(&draining_acct));

        // Rejects acquiring a lease on the draining account and preserves the existing lease on `healthy_acct`.
        let err = mgr
            .acquire_lease(c1, "s1", draining_acct.clone())
            .expect_err("must reject lease on draining account");
        assert!(matches!(err, DaemonError::Conflict(_)));
        assert_eq!(mgr.account_lease_count(&draining_acct), 0);
        assert_eq!(mgr.account_lease_count(&healthy_acct), 1);

        // Releasing one guard keeps `draining_acct` draining until all nested guards are released.
        guard1.release();
        assert!(mgr.is_draining(&draining_acct));
        assert!(mgr.acquire_lease(c1, "s2", draining_acct.clone()).is_err());

        guard2.release();
        assert!(!mgr.is_draining(&draining_acct));
        mgr.acquire_lease(c1, "s2", draining_acct.clone())
            .expect("lease allowed once all drain guards released");
        assert_eq!(mgr.account_lease_count(&draining_acct), 1);
    }

    #[tokio::test]
    async fn delete_guard_tracks_active_deletion_across_nested_release_and_drop() {
        let mgr = LeaseManager::new();
        let c1 = ConnectionId(13);
        let acct = AccountId::from("acct-deleting");

        assert!(!mgr.is_deleting(&acct));
        let g1 = mgr.begin_delete(acct.clone());
        let g2 = mgr.begin_delete(acct.clone());
        assert!(mgr.is_deleting(&acct));
        assert!(mgr.deleting_accounts().contains(&acct));

        let err = mgr
            .acquire_lease(c1, "s-del", acct.clone())
            .expect_err("must reject lease on deleting account");
        assert!(matches!(err, DaemonError::Conflict(_)));

        // Releasing one guard keeps deleting active until the second guard drops.
        g1.release();
        assert!(mgr.is_deleting(&acct));
        drop(g2);
        assert!(!mgr.is_deleting(&acct));
        assert!(!mgr.deleting_accounts().contains(&acct));

        mgr.acquire_lease(c1, "s-del", acct.clone())
            .expect("lease allowed after delete guards cleared");
        assert_eq!(mgr.account_lease_count(&acct), 1);
    }
}
