-- Initial SQLite schema for agy-acp-proxy.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    email_hint TEXT,
    notes TEXT,
    tier TEXT,
    priority_rank INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    auth_status TEXT NOT NULL,
    validation_url TEXT,
    gemini_home TEXT NOT NULL,
    agy_version TEXT,
    last_auth_check_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_models (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    is_default INTEGER NOT NULL,
    options_json TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (account_id, model_id)
);

CREATE TABLE IF NOT EXISTS model_group_overrides (
    model_pattern TEXT PRIMARY KEY,
    group_name TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_buckets (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    group_name TEXT NOT NULL,
    bucket_id TEXT NOT NULL,
    window TEXT NOT NULL,
    remaining_fraction REAL NOT NULL,
    resets_at TEXT,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (account_id, group_name, bucket_id, window)
);

CREATE TABLE IF NOT EXISTS cooldowns (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    scope_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    reset_at TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (account_id, scope_key)
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    active_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    cwd TEXT NOT NULL,
    selected_model TEXT,
    selected_mode TEXT,
    selected_options_json TEXT NOT NULL,
    additional_directories_json TEXT NOT NULL,
    session_meta_json TEXT,
    last_turn_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS failover_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    from_account_id TEXT,
    to_account_id TEXT NOT NULL,
    model_id TEXT,
    reason TEXT NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daemon_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_priority_rank
    ON accounts (priority_rank ASC, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_cooldowns_reset_at
    ON cooldowns (reset_at);

CREATE INDEX IF NOT EXISTS idx_failover_events_created_at
    ON failover_events (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_sessions_updated_at
    ON sessions (updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sessions_active_account
    ON sessions (active_account_id);
