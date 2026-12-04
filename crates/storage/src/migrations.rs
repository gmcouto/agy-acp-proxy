//! Versioned, transactional, idempotent SQLite schema migrations.

use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::codec::format_utc;
use crate::error::StorageResult;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (
        2,
        include_str!("../migrations/0002_account_identity_and_tier.sql"),
    ),
];

/// Applies all pending embedded SQLite migrations idempotently inside transactions.
pub(crate) fn apply_migrations(conn: &mut Connection) -> StorageResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );",
    )?;

    for &(version, sql) in MIGRATIONS {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let applied: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            [version],
            |row| row.get::<_, i64>(0).map(|flag| flag != 0),
        )?;

        if !applied {
            tx.execute_batch(sql)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, format_utc(Utc::now())],
            )?;
            tx.commit()?;
        }
    }

    Ok(())
}

/// Returns the highest applied schema migration version, if any.
pub(crate) fn read_schema_version(conn: &Connection) -> StorageResult<Option<i64>> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |row| row.get::<_, i64>(0).map(|flag| flag != 0),
    )?;
    if !table_exists {
        return Ok(None);
    }

    let version: Option<i64> =
        conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get(0)
        })?;
    Ok(version)
}
