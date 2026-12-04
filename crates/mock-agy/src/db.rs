//! SQLite session log (`conversations/<sessionId>.db`) and protobuf metadata helpers.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

/// `CORTEX_STEP_TYPE_TOOL` in Antigravity trajectory DBs.
pub const STEP_TYPE_TOOL: i64 = 8;
/// `CORTEX_STEP_TYPE_USER_INPUT` in Antigravity trajectory DBs.
pub const STEP_TYPE_USER_INPUT: i64 = 14;
/// `CORTEX_STEP_TYPE_PLANNER_RESPONSE` in Antigravity trajectory DBs.
pub const STEP_TYPE_PLANNER_RESPONSE: i64 = 15;
/// `CORTEX_STEP_TYPE_ERROR_MESSAGE` in Antigravity trajectory DBs.
pub const STEP_TYPE_ERROR_MESSAGE: i64 = 17;
/// `CORTEX_STEP_STATUS_DONE` in Antigravity trajectory DBs.
pub const STEP_STATUS_DONE: i64 = 3;

const TRAJECTORY_WORKSPACES_FIELD: u64 = 1;
const WORKSPACE_URI_FIELD: u64 = 1;
const TRAJECTORY_SESSION_ID_FIELD: u64 = 6;
const TRAJECTORY_WORKSPACE_URIS_FIELD: u64 = 7;

/// Single step read from `<sessionId>.db` for `session/load` or `session/resume` replay.
#[derive(Debug, Clone)]
pub struct StoredStep {
    /// Step sequence index (`0, 1, 2, ...`).
    pub idx: i64,
    /// Step type constant (`14`, `15`, `17`, `8`, ...).
    pub step_type: i64,
    /// Raw UTF-8/protobuf payload bytes stored as SQLite `BLOB`.
    pub payload: Vec<u8>,
}

/// Summary metadata decoded from `conversations/*.db` for `session/list`.
#[derive(Debug, Clone)]
pub struct DiscoveredSessionMeta {
    /// Native session UUID v4.
    pub session_id: String,
    /// Workspace working directory extracted from `trajectory_metadata_blob`.
    pub cwd: PathBuf,
}

/// Validates that a session ID is safe to embed into filenames under `conversations/`.
pub fn is_safe_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `<profile_dir>/conversations/<session_id>.db`.
pub fn session_db_path(profile_dir: &Path, session_id: &str) -> PathBuf {
    profile_dir
        .join("conversations")
        .join(format!("{session_id}.db"))
}

/// Opens a session SQLite DB with `PRAGMA busy_timeout = 0` so concurrent writers fail loudly.
pub fn open_session_db(db_path: &Path, exclusive_lock: bool) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open '{}': {e}", db_path.display()))?;
    conn.busy_timeout(Duration::ZERO).map_err(|e| {
        format!(
            "failed to set busy_timeout=0 on '{}': {e}",
            db_path.display()
        )
    })?;
    conn.execute_batch("PRAGMA journal_mode = WAL;")
        .map_err(|e| format!("SQLite WAL lock error on '{}': {e}", db_path.display()))?;
    if exclusive_lock {
        conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE;")
            .map_err(|e| {
                format!(
                    "SQLite exclusive lock error on '{}': {e}",
                    db_path.display()
                )
            })?;
    }
    Ok(conn)
}

/// Ensures `steps` and `trajectory_metadata_blob` exist and writes `trajectory_metadata_blob`.
///
/// Uses `BEGIN IMMEDIATE` with `busy_timeout = 0` so any concurrent writer fails loudly.
pub fn init_session_db(conn: &mut Connection, session_id: &str, cwd: &Path) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("SQLite concurrent write check failed (BEGIN IMMEDIATE): {e}"))?;

    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS steps (
            idx INTEGER PRIMARY KEY,
            step_type INTEGER,
            status INTEGER,
            step_payload BLOB
        );
        CREATE TABLE IF NOT EXISTS trajectory_metadata_blob (
            id TEXT PRIMARY KEY,
            data BLOB
        );",
    )
    .map_err(|e| format!("failed to initialize session DB tables: {e}"))?;

    let uri = path_to_file_uri(cwd);
    let blob = encode_trajectory_metadata(session_id, &[uri]);
    tx.execute(
        "INSERT OR REPLACE INTO trajectory_metadata_blob (id, data) VALUES ('main', ?1)",
        params![blob.as_slice()],
    )
    .map_err(|e| format!("failed to write trajectory_metadata_blob: {e}"))?;

    tx.commit()
        .map_err(|e| format!("failed to commit session DB init: {e}"))?;
    Ok(())
}

/// Reads all historical steps in ascending `idx` order.
pub fn read_all_steps(conn: &Connection) -> Result<Vec<StoredStep>, String> {
    let has_steps: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'steps'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("failed to check steps table: {e}"))?;
    if has_steps.is_none() {
        return Ok(Vec::new());
    }

    let mut stmt = conn
        .prepare("SELECT idx, step_type, step_payload FROM steps ORDER BY idx ASC")
        .map_err(|e| format!("failed to prepare steps query: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            let idx: i64 = row.get(0)?;
            let step_type: i64 = row.get(1)?;
            let payload: Option<Vec<u8>> = row.get(2)?;
            Ok(StoredStep {
                idx,
                step_type,
                payload: payload.unwrap_or_default(),
            })
        })
        .map_err(|e| format!("failed to query steps: {e}"))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("failed to decode step row: {e}"))?);
    }
    Ok(out)
}

/// Appends `(step_type, status, payload_blob)` rows inside an already-open `BEGIN IMMEDIATE` transaction.
pub fn insert_steps_in_tx(
    tx: &rusqlite::Transaction<'_>,
    entries: &[(i64, Option<i64>, &[u8])],
) -> Result<(), String> {
    let has_status: bool = tx
        .query_row(
            "SELECT 1 FROM pragma_table_info('steps') WHERE name = 'status'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| format!("failed to inspect steps columns: {e}"))?
        .is_some();

    let mut next_idx: i64 = tx
        .query_row("SELECT COALESCE(MAX(idx), -1) + 1 FROM steps", [], |row| {
            row.get(0)
        })
        .map_err(|e| format!("failed to query next step idx: {e}"))?;

    if has_status {
        let mut stmt = tx
            .prepare(
                "INSERT INTO steps (idx, step_type, status, step_payload) VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| format!("failed to prepare step insert: {e}"))?;
        for &(step_type, status, payload) in entries {
            stmt.execute(params![next_idx, step_type, status, payload])
                .map_err(|e| format!("failed to insert step row: {e}"))?;
            next_idx += 1;
        }
    } else {
        let mut stmt = tx
            .prepare("INSERT INTO steps (idx, step_type, step_payload) VALUES (?1, ?2, ?3)")
            .map_err(|e| format!("failed to prepare step insert: {e}"))?;
        for &(step_type, _status, payload) in entries {
            stmt.execute(params![next_idx, step_type, payload])
                .map_err(|e| format!("failed to insert step row: {e}"))?;
            next_idx += 1;
        }
    }
    Ok(())
}

/// Scans `<profile_dir>/conversations/*.db` and decodes `trajectory_metadata_blob` for `session/list`.
pub fn scan_conversation_dbs(profile_dir: &Path) -> Vec<DiscoveredSessionMeta> {
    let conversations = profile_dir.join("conversations");
    let Ok(entries) = fs::read_dir(&conversations) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("db") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_safe_session_id(stem) {
            continue;
        }
        if let Ok(conn) = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = conn.busy_timeout(Duration::from_millis(50));
            let data: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT data FROM trajectory_metadata_blob WHERE id = 'main' LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if let Some(blob) = data
                && let Some((maybe_sid, uris)) = decode_trajectory_metadata(&blob)
                && let Some(first_uri) = uris.first()
            {
                results.push(DiscoveredSessionMeta {
                    session_id: maybe_sid.unwrap_or_else(|| stem.to_owned()),
                    cwd: file_uri_to_path(first_uri),
                });
            }
        }
    }
    results
}

/// Removes `<session_id>.db*`, `brain/<session_id>`, and `annotations/<session_id>.pbtxt`.
pub fn remove_session_artifacts(profile_dir: &Path, session_id: &str) -> Result<(), String> {
    if !is_safe_session_id(session_id) {
        return Err(format!("invalid session_id '{session_id}'"));
    }
    let conv_base = profile_dir.join("conversations");
    for suffix in [".db", ".db-wal", ".db-shm", ".db-journal", ".meta"] {
        let file = conv_base.join(format!("{session_id}{suffix}"));
        if file.exists() {
            fs::remove_file(&file)
                .map_err(|e| format!("failed to remove '{}': {e}", file.display()))?;
        }
    }
    let brain_dir = profile_dir.join("brain").join(session_id);
    if brain_dir.exists() {
        fs::remove_dir_all(&brain_dir)
            .map_err(|e| format!("failed to remove '{}': {e}", brain_dir.display()))?;
    }
    let annotation_file = profile_dir
        .join("annotations")
        .join(format!("{session_id}.pbtxt"));
    if annotation_file.exists() {
        fs::remove_file(&annotation_file)
            .map_err(|e| format!("failed to remove '{}': {e}", annotation_file.display()))?;
    }
    Ok(())
}

/// Copies an existing session DB and its steps for `session/fork` into a new `trajectory_metadata_blob`.
pub fn clone_session_db(
    profile_dir: &Path,
    source_id: &str,
    target_id: &str,
    cwd: &Path,
    exclusive_lock: bool,
) -> Result<Connection, String> {
    let src_path = session_db_path(profile_dir, source_id);
    let existing_steps = if src_path.is_file() {
        let src_conn = Connection::open_with_flags(
            &src_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("failed to open source session DB: {e}"))?;
        read_all_steps(&src_conn)?
    } else {
        Vec::new()
    };

    let dst_path = session_db_path(profile_dir, target_id);
    let mut dst_conn = open_session_db(&dst_path, exclusive_lock)?;
    init_session_db(&mut dst_conn, target_id, cwd)?;
    if !existing_steps.is_empty() {
        let tx = dst_conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("SQLite concurrent write check failed on fork: {e}"))?;
        let borrowed: Vec<(i64, Option<i64>, &[u8])> = existing_steps
            .iter()
            .map(|s| (s.step_type, Some(STEP_STATUS_DONE), s.payload.as_slice()))
            .collect();
        insert_steps_in_tx(&tx, &borrowed)?;
        tx.commit()
            .map_err(|e| format!("failed to commit forked steps: {e}"))?;
    }
    Ok(dst_conn)
}

/// Encodes `TrajectoryMetadata` protobuf matching `AntigravitySessionFiles.ts`.
pub fn encode_trajectory_metadata(session_id: &str, workspace_uris: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for uri in workspace_uris {
        let mut inner = Vec::new();
        encode_bytes_field(&mut inner, WORKSPACE_URI_FIELD, uri.as_bytes());
        encode_bytes_field(&mut out, TRAJECTORY_WORKSPACES_FIELD, &inner);
    }
    encode_bytes_field(&mut out, TRAJECTORY_SESSION_ID_FIELD, session_id.as_bytes());
    for uri in workspace_uris {
        encode_bytes_field(&mut out, TRAJECTORY_WORKSPACE_URIS_FIELD, uri.as_bytes());
    }
    out
}

/// Decodes `(session_id, workspace_uris)` from a `TrajectoryMetadata` protobuf blob.
pub fn decode_trajectory_metadata(blob: &[u8]) -> Option<(Option<String>, Vec<String>)> {
    let mut session_id = None;
    let mut workspace_uris = Vec::new();
    for (field, value) in decode_proto_fields(blob)? {
        match field {
            TRAJECTORY_SESSION_ID_FIELD if session_id.is_none() => {
                let s = String::from_utf8(value.to_vec()).ok()?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    session_id = Some(trimmed.to_owned());
                }
            }
            TRAJECTORY_WORKSPACES_FIELD => {
                for (nested_field, nested_val) in decode_proto_fields(value)? {
                    if nested_field == WORKSPACE_URI_FIELD {
                        let s = String::from_utf8(nested_val.to_vec()).ok()?;
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            workspace_uris.push(trimmed.to_owned());
                        }
                    }
                }
            }
            TRAJECTORY_WORKSPACE_URIS_FIELD => {
                let s = String::from_utf8(value.to_vec()).ok()?;
                let trimmed = s.trim();
                if !trimmed.is_empty() && !workspace_uris.iter().any(|u| u == trimmed) {
                    workspace_uris.push(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }
    Some((session_id, workspace_uris))
}

fn encode_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn encode_bytes_field(out: &mut Vec<u8>, field_number: u64, data: &[u8]) {
    encode_varint(out, (field_number << 3) | 2);
    encode_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn decode_varint(bytes: &[u8], offset: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    while *offset < bytes.len() {
        let byte = bytes[*offset];
        *offset += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn decode_proto_fields(bytes: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let tag = decode_varint(bytes, &mut offset)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x7;
        match wire_type {
            0 => {
                let _ = decode_varint(bytes, &mut offset)?;
            }
            2 => {
                let len = usize::try_from(decode_varint(bytes, &mut offset)?).ok()?;
                let end = offset.checked_add(len)?;
                let slice = bytes.get(offset..end)?;
                offset = end;
                fields.push((field_number, slice));
            }
            1 => {
                offset = offset.checked_add(8)?;
                if offset > bytes.len() {
                    return None;
                }
            }
            5 => {
                offset = offset.checked_add(4)?;
                if offset > bytes.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(fields)
}

/// Converts a filesystem path into a canonical-looking `file://` URI without extra crates.
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|s| format!(r"\\{s}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| raw.into_owned());
    let normalized = trimmed.replace('\\', "/");

    let mut encoded = String::from("file://");
    if !normalized.starts_with('/') {
        encoded.push('/');
    }
    for byte in normalized.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(*byte as char);
            }
            other => {
                encoded.push('%');
                encoded.push_str(&format!("{other:02X}"));
            }
        }
    }
    encoded
}

/// Converts a `file://` URI back into a [`PathBuf`].
pub fn file_uri_to_path(uri: &str) -> PathBuf {
    let stripped = uri
        .strip_prefix("file://localhost")
        .or_else(|| uri.strip_prefix("file://"))
        .unwrap_or(uri);
    let mut bytes = Vec::with_capacity(stripped.len());
    let raw = stripped.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            bytes.push(val);
            i += 3;
            continue;
        }
        bytes.push(raw[i]);
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&bytes);
    let cleaned = if decoded.starts_with('/')
        && decoded.as_bytes().get(2) == Some(&b':')
        && decoded
            .as_bytes()
            .get(1)
            .is_some_and(u8::is_ascii_alphabetic)
    {
        &decoded[1..]
    } else {
        decoded.as_ref()
    };
    PathBuf::from(cleaned)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn trajectory_metadata_roundtrip_matches_protobuf_layout() {
        let sid = "047c62f6-607b-44db-bfbe-f83b67e9e8b1";
        let uri = "file:///tmp/my%20workspace".to_owned();
        let blob = encode_trajectory_metadata(sid, std::slice::from_ref(&uri));
        let (decoded_sid, decoded_uris) = decode_trajectory_metadata(&blob).expect("decode blob");
        assert_eq!(decoded_sid.as_deref(), Some(sid));
        assert_eq!(decoded_uris, vec![uri]);
    }

    #[test]
    fn concurrent_writer_fails_immediately_with_busy_timeout_zero() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("conversations").join("test.db");

        let mut conn1 = open_session_db(&db_path, false).expect("open conn1");
        init_session_db(&mut conn1, "test", dir.path()).expect("init conn1");

        let tx1 = conn1
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .expect("tx1 immediate");

        let mut conn2 = open_session_db(&db_path, false).expect("open conn2");
        let err = conn2
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .expect_err("conn2 should fail immediately on busy_timeout=0");
        assert!(
            err.to_string().to_lowercase().contains("locked")
                || err.to_string().to_lowercase().contains("busy"),
            "unexpected error: {err}"
        );

        drop(tx1);
    }

    #[test]
    fn steps_are_stored_as_blob_for_sqlite_substr_reads() {
        let dir = TempDir::new().expect("tempdir");
        let db_path = dir.path().join("conversations").join("blob.db");
        let mut conn = open_session_db(&db_path, false).expect("open");
        init_session_db(&mut conn, "blob", dir.path()).expect("init");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .expect("tx");
        insert_steps_in_tx(
            &tx,
            &[(STEP_TYPE_PLANNER_RESPONSE, Some(STEP_STATUS_DONE), b"hello")],
        )
        .expect("insert");
        tx.commit().expect("commit");

        let val_type: String = conn
            .query_row("SELECT typeof(step_payload) FROM steps LIMIT 1", [], |r| {
                r.get(0)
            })
            .expect("typeof");
        assert_eq!(val_type, "blob");
    }
}
