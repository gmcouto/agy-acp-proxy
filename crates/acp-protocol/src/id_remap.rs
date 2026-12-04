//! Bidirectional `i32`-safe JSON-RPC request ID remapper across upstream `agy` process switches.
//!
//! ACP SDKs (such as Kotlin / Effect RPC) decode numeric JSON-RPC request IDs as signed 32-bit
//! integers (`1..=i32::MAX`) and reserve `2^30..=i32::MAX` (`1_073_741_824..=i32::MAX`) for
//! distinct RPC channels (`t3code/packages/effect-acp/src/protocol.ts:306`).
//!
//! When `proxy-session` fails over from Account A's `agy` process to Account B's `agy` process,
//! both processes can independently emit agent→client request IDs starting at `1`, and the
//! downstream client may have arbitrary string, negative, `> i32::MAX`, or reused IDs.
//! [`RequestIdRemapper`] isolates both directions into collision-free positive `i32` ID spaces.

use std::collections::HashMap;

use thiserror::Error;

use crate::codec::JsonRpcId;

/// Minimum ID assigned for proxy→upstream requests (`1..=i32::MAX`).
pub const UPSTREAM_ID_MIN: i32 = 1;

/// Starting ID assigned for agent→client requests forwarded downstream (`2^30..=i32::MAX`),
/// matching `RPC_REQUEST_ID_START` in `t3code/packages/effect-acp/src/protocol.ts`.
pub const DOWNSTREAM_AGENT_ID_START: i32 = 1_073_741_824;

/// Errors returned when an `i32` request ID namespace is completely exhausted.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdRemapError {
    /// Every positive `i32` ID in the namespace is simultaneously in flight.
    #[error("all {space} positive i32 request IDs are currently in flight")]
    IdSpaceExhausted {
        /// Identifier of the exhausted ID namespace (`"upstream"` or `"downstream"`).
        space: &'static str,
    },
}

/// Origin of an in-flight request dispatched to the active upstream `agy` process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Request originated from the downstream ACP client with `client_id`.
    Client(JsonRpcId),
    /// Proxy-internal request (`initialize`, `session/resume`, `set_config_option`, etc.).
    Internal,
}

/// In-flight mappings drained during [`RequestIdRemapper::reset_upstream`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResetMappings {
    /// Client-originated `(upstream_id, original_client_id)` pairs interrupted by failover.
    pub interrupted_client_requests: Vec<(i32, JsonRpcId)>,
    /// Proxy-internal `upstream_id` values interrupted by failover.
    pub interrupted_internal_requests: Vec<i32>,
    /// Agent→Client `(downstream_id, upstream_agent_id)` pairs belonging to the retired upstream.
    pub invalidated_downstream_requests: Vec<(i32, JsonRpcId)>,
}

/// Bidirectional `i32`-safe JSON-RPC request ID remapper.
#[derive(Debug, Clone)]
pub struct RequestIdRemapper {
    next_upstream_id: i32,
    next_downstream_id: i32,
    upstream_in_flight: HashMap<i32, UpstreamTarget>,
    downstream_agent_in_flight: HashMap<i32, JsonRpcId>,
}

impl Default for RequestIdRemapper {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestIdRemapper {
    /// Creates a new remapper with monotonic `i32` cursors at `1` (upstream) and `2^30` (downstream).
    pub fn new() -> Self {
        Self {
            next_upstream_id: UPSTREAM_ID_MIN,
            next_downstream_id: DOWNSTREAM_AGENT_ID_START,
            upstream_in_flight: HashMap::new(),
            downstream_agent_in_flight: HashMap::new(),
        }
    }

    /// Creates a remapper with explicit initial cursors (clamped safely to each namespace's valid
    /// positive `i32` bounds). Useful for deterministic wrap-around testing.
    pub fn with_initial_cursors(upstream_start: i32, downstream_start: i32) -> Self {
        Self {
            next_upstream_id: upstream_start.max(UPSTREAM_ID_MIN),
            next_downstream_id: downstream_start.max(DOWNSTREAM_AGENT_ID_START),
            upstream_in_flight: HashMap::new(),
            downstream_agent_in_flight: HashMap::new(),
        }
    }

    /// Allocates a monotonic positive `i32` upstream request ID mapped to `client_id`.
    pub fn allocate_upstream_for_client(
        &mut self,
        client_id: JsonRpcId,
    ) -> Result<i32, IdRemapError> {
        let id = allocate_in_range(
            &mut self.next_upstream_id,
            UPSTREAM_ID_MIN,
            &self.upstream_in_flight,
            "upstream",
        )?;
        self.upstream_in_flight
            .insert(id, UpstreamTarget::Client(client_id));
        Ok(id)
    }

    /// Allocates a monotonic positive `i32` upstream request ID for a proxy-internal RPC.
    pub fn allocate_upstream_internal(&mut self) -> Result<i32, IdRemapError> {
        let id = allocate_in_range(
            &mut self.next_upstream_id,
            UPSTREAM_ID_MIN,
            &self.upstream_in_flight,
            "upstream",
        )?;
        self.upstream_in_flight.insert(id, UpstreamTarget::Internal);
        Ok(id)
    }

    /// Resolves and removes an upstream response ID back into its [`UpstreamTarget`].
    ///
    /// Returns `None` if `upstream_id` is not a positive `i32` or is not currently in flight
    /// (for example after [`Self::reset_upstream`]).
    pub fn resolve_upstream_response(&mut self, upstream_id: &JsonRpcId) -> Option<UpstreamTarget> {
        let id = upstream_id.as_positive_i32()?;
        self.upstream_in_flight.remove(&id)
    }

    /// Allocates a monotonic positive `i32` downstream request ID (`2^30..=i32::MAX`) for an
    /// upstream agent→client request (`upstream_agent_id`).
    pub fn allocate_downstream_for_agent(
        &mut self,
        upstream_agent_id: JsonRpcId,
    ) -> Result<i32, IdRemapError> {
        let id = allocate_in_range(
            &mut self.next_downstream_id,
            DOWNSTREAM_AGENT_ID_START,
            &self.downstream_agent_in_flight,
            "downstream",
        )?;
        self.downstream_agent_in_flight
            .insert(id, upstream_agent_id);
        Ok(id)
    }

    /// Resolves and removes a downstream client's response ID back into the originating upstream
    /// agent request ID.
    ///
    /// Returns `None` if the upstream process was reset in the meantime so late client replies to
    /// a dead `agy` process are never forwarded to the replacement account.
    pub fn resolve_downstream_response(&mut self, downstream_id: &JsonRpcId) -> Option<JsonRpcId> {
        let id = downstream_id.as_positive_i32()?;
        self.downstream_agent_in_flight.remove(&id)
    }

    /// Finds the active upstream ID associated with a downstream `client_id`, if any.
    pub fn find_upstream_id_for_client(&self, client_id: &JsonRpcId) -> Option<i32> {
        self.upstream_in_flight
            .iter()
            .find_map(|(&up_id, target)| match target {
                UpstreamTarget::Client(cid) if cid == client_id => Some(up_id),
                _ => None,
            })
    }

    /// Removes and returns the upstream ID associated with `client_id` if present.
    pub fn remove_client_request(&mut self, client_id: &JsonRpcId) -> Option<i32> {
        let up_id = self.find_upstream_id_for_client(client_id)?;
        self.upstream_in_flight.remove(&up_id);
        Some(up_id)
    }

    /// Returns the number of currently pending upstream requests.
    pub fn pending_upstream_count(&self) -> usize {
        self.upstream_in_flight.len()
    }

    /// Returns the number of currently pending agent→client requests waiting on the client.
    pub fn pending_downstream_count(&self) -> usize {
        self.downstream_agent_in_flight.len()
    }

    /// Clears and returns all in-flight mappings for a retired upstream process while preserving
    /// monotonic cursor positions so new upstream IDs never collide with previously issued ones.
    pub fn reset_upstream(&mut self) -> ResetMappings {
        let mut out = ResetMappings::default();
        for (up_id, target) in self.upstream_in_flight.drain() {
            match target {
                UpstreamTarget::Client(client_id) => {
                    out.interrupted_client_requests.push((up_id, client_id));
                }
                UpstreamTarget::Internal => {
                    out.interrupted_internal_requests.push(up_id);
                }
            }
        }
        for (down_id, agent_id) in self.downstream_agent_in_flight.drain() {
            out.invalidated_downstream_requests
                .push((down_id, agent_id));
        }
        out.interrupted_client_requests
            .sort_by_key(|(up_id, _)| *up_id);
        out.interrupted_internal_requests.sort_unstable();
        out.invalidated_downstream_requests
            .sort_by_key(|(down_id, _)| *down_id);
        out
    }
}

fn allocate_in_range<V>(
    cursor: &mut i32,
    min: i32,
    active: &HashMap<i32, V>,
    space: &'static str,
) -> Result<i32, IdRemapError> {
    let span = u64::try_from(i32::MAX - min).unwrap_or(0) + 1;
    if u64::try_from(active.len()).unwrap_or(u64::MAX) >= span {
        return Err(IdRemapError::IdSpaceExhausted { space });
    }
    let max_probes = active.len().saturating_add(1);
    for _ in 0..max_probes {
        let candidate = *cursor;
        *cursor = if candidate == i32::MAX {
            min
        } else {
            candidate + 1
        };
        if !active.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    Err(IdRemapError::IdSpaceExhausted { space })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_both_directions_and_preserves_arbitrary_client_ids() {
        let mut remapper = RequestIdRemapper::new();

        let big_client_id = JsonRpcId::Number(i64::MAX);
        let zero_client_id = JsonRpcId::Number(0);
        let neg_client_id = JsonRpcId::Number(-42);
        let null_client_id = JsonRpcId::Null;
        let str_client_id = JsonRpcId::String("req-uuid-123".to_owned());

        let up1 = remapper
            .allocate_upstream_for_client(big_client_id.clone())
            .unwrap();
        let up2 = remapper.allocate_upstream_internal().unwrap();
        let up3 = remapper
            .allocate_upstream_for_client(str_client_id.clone())
            .unwrap();
        let up4 = remapper
            .allocate_upstream_for_client(zero_client_id.clone())
            .unwrap();
        let up5 = remapper
            .allocate_upstream_for_client(neg_client_id.clone())
            .unwrap();
        let up6 = remapper
            .allocate_upstream_for_client(null_client_id.clone())
            .unwrap();

        assert_eq!((up1, up2, up3, up4, up5, up6), (1, 2, 3, 4, 5, 6));
        assert_eq!(remapper.pending_upstream_count(), 6);

        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up2))),
            Some(UpstreamTarget::Internal)
        );
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up1))),
            Some(UpstreamTarget::Client(big_client_id))
        );
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up3))),
            Some(UpstreamTarget::Client(str_client_id))
        );
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up4))),
            Some(UpstreamTarget::Client(zero_client_id))
        );
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up5))),
            Some(UpstreamTarget::Client(neg_client_id))
        );
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up6))),
            Some(UpstreamTarget::Client(null_client_id))
        );
        assert_eq!(remapper.pending_upstream_count(), 0);

        let down1 = remapper
            .allocate_downstream_for_agent(JsonRpcId::Number(1))
            .unwrap();
        let down2 = remapper
            .allocate_downstream_for_agent(JsonRpcId::String("perm-1".to_owned()))
            .unwrap();
        assert_eq!(down1, DOWNSTREAM_AGENT_ID_START);
        assert_eq!(down2, DOWNSTREAM_AGENT_ID_START + 1);

        assert_eq!(
            remapper.resolve_downstream_response(&JsonRpcId::Number(i64::from(down1))),
            Some(JsonRpcId::Number(1))
        );
        assert_eq!(
            remapper.resolve_downstream_response(&JsonRpcId::Number(i64::from(down2))),
            Some(JsonRpcId::String("perm-1".to_owned()))
        );
    }

    #[test]
    fn wraps_around_i32_max_and_skips_active_ids_without_overflow() {
        let mut remapper = RequestIdRemapper::with_initial_cursors(i32::MAX - 1, i32::MAX - 1);

        // Allocate i32::MAX - 1, i32::MAX, and wrap to 1
        let a = remapper
            .allocate_upstream_for_client(JsonRpcId::Number(10))
            .unwrap();
        let b = remapper
            .allocate_upstream_for_client(JsonRpcId::Number(11))
            .unwrap();
        let c = remapper
            .allocate_upstream_for_client(JsonRpcId::Number(12))
            .unwrap();
        assert_eq!(a, i32::MAX - 1);
        assert_eq!(b, i32::MAX);
        assert_eq!(c, 1);

        // Resolve b (`i32::MAX`), keep `1` active, and verify wrapping skips active `1`.
        assert!(
            remapper
                .resolve_upstream_response(&JsonRpcId::Number(i64::from(b)))
                .is_some()
        );
        // Advance cursor back up to `i32::MAX` by moving a small custom remapper:
        let mut skip_remapper = RequestIdRemapper::with_initial_cursors(i32::MAX, i32::MAX);
        let id_max = skip_remapper
            .allocate_upstream_for_client(JsonRpcId::String("a".to_owned()))
            .unwrap();
        let id_1 = skip_remapper
            .allocate_upstream_for_client(JsonRpcId::String("b".to_owned()))
            .unwrap();
        assert_eq!(id_max, i32::MAX);
        assert_eq!(id_1, 1);

        // Now wrap downstream past i32::MAX while DOWNSTREAM_AGENT_ID_START is active.
        let mut down_remapper = RequestIdRemapper::with_initial_cursors(1, i32::MAX);
        let d_max = down_remapper
            .allocate_downstream_for_agent(JsonRpcId::Number(1))
            .unwrap();
        let d_start = down_remapper
            .allocate_downstream_for_agent(JsonRpcId::Number(2))
            .unwrap();
        assert_eq!(d_max, i32::MAX);
        assert_eq!(d_start, DOWNSTREAM_AGENT_ID_START);

        // Next wrap must skip active d_start (`DOWNSTREAM_AGENT_ID_START`).
        let mut wrap_skip = RequestIdRemapper::with_initial_cursors(1, DOWNSTREAM_AGENT_ID_START);
        let held = wrap_skip
            .allocate_downstream_for_agent(JsonRpcId::Number(1))
            .unwrap();
        assert_eq!(held, DOWNSTREAM_AGENT_ID_START);
        // Simulate cursor reaching i32::MAX while `held` is still active.
        wrap_skip.next_downstream_id = i32::MAX;
        let at_max = wrap_skip
            .allocate_downstream_for_agent(JsonRpcId::Number(2))
            .unwrap();
        let skipped = wrap_skip
            .allocate_downstream_for_agent(JsonRpcId::Number(3))
            .unwrap();
        assert_eq!(at_max, i32::MAX);
        assert_eq!(skipped, DOWNSTREAM_AGENT_ID_START + 1);
    }

    #[test]
    fn reset_upstream_returns_in_flight_and_prevents_collisions_and_stale_replies() {
        let mut remapper = RequestIdRemapper::new();

        let up1 = remapper
            .allocate_upstream_for_client(JsonRpcId::String("prompt-1".to_owned()))
            .unwrap();
        let up2 = remapper.allocate_upstream_internal().unwrap();
        let down1 = remapper
            .allocate_downstream_for_agent(JsonRpcId::Number(1))
            .unwrap();

        let reset = remapper.reset_upstream();
        assert_eq!(
            reset.interrupted_client_requests,
            vec![(up1, JsonRpcId::String("prompt-1".to_owned()))]
        );
        assert_eq!(reset.interrupted_internal_requests, vec![up2]);
        assert_eq!(
            reset.invalidated_downstream_requests,
            vec![(down1, JsonRpcId::Number(1))]
        );
        assert_eq!(remapper.pending_upstream_count(), 0);
        assert_eq!(remapper.pending_downstream_count(), 0);

        // Late responses for retired upstream or retired downstream agent requests return None.
        assert_eq!(
            remapper.resolve_upstream_response(&JsonRpcId::Number(i64::from(up1))),
            None
        );
        assert_eq!(
            remapper.resolve_downstream_response(&JsonRpcId::Number(i64::from(down1))),
            None
        );

        // New IDs after reset never collide with previous IDs even if new upstream starts at 1.
        let new_up = remapper
            .allocate_upstream_for_client(JsonRpcId::String("prompt-1".to_owned()))
            .unwrap();
        let new_down = remapper
            .allocate_downstream_for_agent(JsonRpcId::Number(1))
            .unwrap();
        assert!(new_up > up2);
        assert!(new_down > down1);
    }
}
