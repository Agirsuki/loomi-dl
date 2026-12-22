use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::config::StoredSettings;
use crate::error::{ErrorCode, LoomiError, LoomiResult};
use crate::models::{
    AccountProfile, AccountRecord, AccountStatus, PluginSource, ProtocolKind, StagingCleanupMode,
    StagingNoticeStatus, StagingNoticeView, TaskFileEntry, TaskState, TransferOutput, now_rfc3339,
    resolve_page_limit,
};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Optional hook invoked inside the migration transaction before committing a target version.
/// Used by integration tests to verify rollback and backup restoration on mid-migration failure.
pub type MigrationHook = Box<dyn Fn(u32) -> LoomiResult<()> + Send + Sync>;

/// Raw persisted task row containing opaque encrypted blobs (`access_code_enc`, `request_headers_enc`).
#[derive(Debug, Clone)]
pub struct TaskRow {
    pub id: String,
    pub generation: u64,
    pub protocol: ProtocolKind,
    pub provider_id: Option<String>,
    pub account_id: Option<String>,
    pub source_url: Option<String>,
    pub share_session_id: Option<String>,
    pub access_code_enc: Option<Vec<u8>>,
    pub request_headers_enc: Option<Vec<u8>>,
    pub save_dir: String,
    pub filename_override: Option<String>,
    pub expected_checksum_json: Option<String>,
    pub client_ref: Option<String>,
    pub batch_id: Option<String>,
    pub status: TaskState,
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub speed_bps: u64,
    pub seed_after_complete: bool,
    pub allow_staging: bool,
    pub staging_reconcile_required: bool,
    pub no_resume: bool,
    pub partial_success: bool,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub retryable: bool,
    pub meta_json: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Persisted plugin state row from `plugins_state`.
#[derive(Debug, Clone)]
pub struct PluginStateRow {
    pub plugin_id: String,
    pub enabled: bool,
    pub active_source: PluginSource,
    pub active_version: String,
    pub prev_backup_target: Option<String>,
    pub last_error: Option<String>,
}

/// Paginated list response with opaque cursor token.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// SQLite WAL single-source-of-truth database for `loomi-dl` (`<data_dir>/state.db`).
pub struct StateDb {
    path: PathBuf,
    readonly: bool,
    conn: Mutex<Option<Connection>>,
}

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (
    version INTEGER PRIMARY KEY,
    upgraded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    label TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    auto_allow_staging INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    profile_json TEXT,
    plugin_missing INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(provider_id, label)
);

CREATE INDEX IF NOT EXISTS idx_accounts_provider ON accounts(provider_id, created_at);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    provider_id TEXT,
    account_id TEXT,
    source_url TEXT,
    share_session_id TEXT,
    access_code_enc BLOB,
    request_headers_enc BLOB,
    save_dir TEXT NOT NULL,
    filename_override TEXT,
    expected_checksum_json TEXT,
    client_ref TEXT,
    batch_id TEXT,
    status TEXT NOT NULL,
    phase TEXT NOT NULL,
    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER,
    speed_bps INTEGER NOT NULL DEFAULT 0,
    seed_after_complete INTEGER NOT NULL DEFAULT 0,
    allow_staging INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message TEXT,
    retryable INTEGER NOT NULL DEFAULT 0,
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_page ON tasks(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_tasks_batch ON tasks(batch_id);
CREATE INDEX IF NOT EXISTS idx_tasks_account ON tasks(account_id);

CREATE TABLE IF NOT EXISTS task_files (
    task_id TEXT NOT NULL,
    file_index INTEGER NOT NULL,
    entry_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    size_bytes INTEGER,
    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    error_code TEXT,
    error_message TEXT,
    PRIMARY KEY (task_id, file_index),
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS task_outputs (
    task_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    abs_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    checksum_hex TEXT,
    PRIMARY KEY (task_id, rel_path),
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
);
"#;

const SCHEMA_V2_TABLES_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS task_managed_paths (
    task_id TEXT NOT NULL,
    abs_path TEXT NOT NULL,
    PRIMARY KEY (task_id, abs_path),
    FOREIGN KEY (task_id) REFERENCES tasks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS staging_notices (
    notice_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    staging_ref TEXT NOT NULL,
    staging_batch_key TEXT NOT NULL,
    cloud_dir_name TEXT NOT NULL,
    file_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    cleanup_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_staging_page ON staging_notices(created_at DESC, notice_id DESC);
CREATE INDEX IF NOT EXISTS idx_staging_account_status ON staging_notices(account_id, status);
CREATE INDEX IF NOT EXISTS idx_staging_task ON staging_notices(task_id);

CREATE TABLE IF NOT EXISTS plugins_state (
    plugin_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    active_source TEXT NOT NULL,
    active_version TEXT NOT NULL,
    prev_backup_target TEXT,
    last_error TEXT
);
"#;

impl StateDb {
    pub fn db_path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.db")
    }

    /// Opens or initializes `<data_dir>/state.db` in read-write WAL mode, migrating if needed.
    pub fn open(data_dir: &Path) -> LoomiResult<Self> {
        Self::open_with_migration_hook(data_dir, None)
    }

    /// Opens or migrates `<data_dir>/state.db` with an optional test failure injection hook.
    pub fn open_with_migration_hook(
        data_dir: &Path,
        hook: Option<MigrationHook>,
    ) -> LoomiResult<Self> {
        std::fs::create_dir_all(data_dir).map_err(|err| {
            LoomiError::new(
                ErrorCode::InvalidConfig,
                format!("cannot create data dir for state.db: {err}"),
            )
        })?;
        let path = Self::db_path(data_dir);
        let conn = Connection::open(&path)?;
        configure_connection(&conn, false)?;

        let old_ver = read_schema_version(&conn)?;
        if old_ver == 0 {
            apply_fresh_schema(&conn, hook.as_deref())?;
        } else if old_ver < CURRENT_SCHEMA_VERSION {
            let backup_path = data_dir.join(format!("state.db.bak.v{old_ver}"));
            hot_backup(&conn, &backup_path)?;
            if let Err(err) = migrate_from_version(&conn, old_ver, hook.as_deref()) {
                drop(conn);
                if let Err(restore_err) = restore_backup_atomic(&backup_path, &path) {
                    return Err(LoomiError::new(
                        err.code,
                        format!(
                            "migration failed ({}); backup restoration also failed ({})",
                            err.message, restore_err.message
                        ),
                    ));
                }
                return Err(err);
            }
        } else if old_ver > CURRENT_SCHEMA_VERSION {
            return Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                format!(
                    "database schema version {old_ver} is newer than supported {CURRENT_SCHEMA_VERSION}"
                ),
            ));
        }

        Ok(Self {
            path,
            readonly: false,
            conn: Mutex::new(Some(conn)),
        })
    }

    /// Opens `<data_dir>/state.db` as a read-only WAL snapshot without taking `engine.lock`.
    /// When `state.db` does not exist yet in a fresh directory, returns an empty read-only handle
    /// without creating any files on disk.
    pub fn open_readonly(data_dir: &Path) -> LoomiResult<Self> {
        let path = Self::db_path(data_dir);
        if !path.exists() {
            return Ok(Self {
                path,
                readonly: true,
                conn: Mutex::new(None),
            });
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&path, flags)?;
        configure_connection(&conn, true)?;
        Ok(Self {
            path,
            readonly: true,
            conn: Mutex::new(Some(conn)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_readonly(&self) -> bool {
        self.readonly
    }

    /// Returns the stored `schema_meta.version` (0 if uninitialized / empty readonly handle).
    pub fn schema_version(&self) -> LoomiResult<u32> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(0);
        };
        read_schema_version(conn)
    }

    /// Checkpoints WAL on graceful shutdown to minimize recovery work on next launch.
    pub fn checkpoint(&self) -> LoomiResult<()> {
        if self.readonly {
            return Ok(());
        }
        let guard = self.lock_conn()?;
        if let Some(conn) = guard.as_ref() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
        Ok(())
    }

    fn lock_conn(&self) -> LoomiResult<std::sync::MutexGuard<'_, Option<Connection>>> {
        self.conn
            .lock()
            .map_err(|_| LoomiError::new(ErrorCode::InvalidConfig, "database mutex poisoned"))
    }

    fn ensure_writable<'a>(
        &self,
        guard: &'a std::sync::MutexGuard<'_, Option<Connection>>,
    ) -> LoomiResult<&'a Connection> {
        if self.readonly {
            return Err(LoomiError::new(
                ErrorCode::InvalidConfig,
                "attempted write on read-only database handle",
            ));
        }
        guard
            .as_ref()
            .ok_or_else(|| LoomiError::new(ErrorCode::InvalidConfig, "database handle closed"))
    }

    // ---------------- settings ----------------

    pub fn load_settings(&self) -> LoomiResult<StoredSettings> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(StoredSettings::default());
        };
        let mut stmt = conn.prepare("SELECT key, value_json FROM settings")?;
        let mut out = StoredSettings::default();
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (k, v) = row?;
            match k.as_str() {
                "download_dir" => out.download_dir = serde_json::from_str(&v).ok().flatten(),
                "max_concurrent" => out.max_concurrent = serde_json::from_str(&v).ok().flatten(),
                "default_connections" => {
                    out.default_connections = serde_json::from_str(&v).ok().flatten()
                }
                "speed_limit_bps" => out.speed_limit_bps = serde_json::from_str(&v).ok().flatten(),
                "proxy" => out.proxy = serde_json::from_str(&v).ok().flatten(),
                "ffmpeg_path" => out.ffmpeg_path = serde_json::from_str(&v).ok().flatten(),
                "plugin_registry_urls" => {
                    out.plugin_registry_urls = serde_json::from_str(&v).ok().flatten()
                }
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn set_setting<T: serde::Serialize>(&self, key: &str, value: &T) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let json = serde_json::to_string(value)?;
        conn.execute(
            "INSERT INTO settings(key, value_json) VALUES(?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![key, json],
        )?;
        Ok(())
    }

    pub fn set_settings_atomic(&self, values: &[(&str, serde_json::Value)]) -> LoomiResult<()> {
        // Serialize every entry before opening the write transaction so a serialization error
        // can never exit early with an open transaction.
        let mut encoded = Vec::with_capacity(values.len());
        for (key, value) in values {
            encoded.push((*key, serde_json::to_string(value)?));
        }
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        for (key, json) in &encoded {
            if let Err(err) = conn.execute(
                "INSERT INTO settings(key, value_json) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![key, json],
            ) {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(err.into());
            }
        }
        if let Err(err) = conn.execute_batch("COMMIT") {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(err.into());
        }
        Ok(())
    }

    // ---------------- accounts ----------------

    pub fn insert_account(&self, record: &AccountRecord) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let profile_json = record
            .profile
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let res = conn.execute(
            "INSERT INTO accounts(
                account_id, provider_id, label, is_default, auto_allow_staging,
                status, profile_json, plugin_missing, created_at, updated_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.account_id,
                record.provider_id,
                record.label,
                i32::from(record.is_default),
                i32::from(record.auto_allow_staging),
                record.status.as_str(),
                profile_json,
                i32::from(record.plugin_missing),
                record.created_at,
                record.updated_at,
            ],
        );
        match res {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(LoomiError::new(
                    ErrorCode::DuplicateAccountLabel,
                    format!(
                        "account label already exists for provider {}",
                        record.provider_id
                    ),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn update_account(&self, record: &AccountRecord) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let profile_json = record
            .profile
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let res = conn.execute(
            "UPDATE accounts SET
                label = ?2, is_default = ?3, auto_allow_staging = ?4,
                status = ?5, profile_json = ?6, plugin_missing = ?7, updated_at = ?8
             WHERE account_id = ?1",
            params![
                record.account_id,
                record.label,
                i32::from(record.is_default),
                i32::from(record.auto_allow_staging),
                record.status.as_str(),
                profile_json,
                i32::from(record.plugin_missing),
                record.updated_at,
            ],
        );
        match res {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(LoomiError::new(
                    ErrorCode::DuplicateAccountLabel,
                    format!(
                        "account label already exists for provider {}",
                        record.provider_id
                    ),
                ))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn get_account(&self, account_id: &str) -> LoomiResult<Option<AccountRecord>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT account_id, provider_id, label, is_default, auto_allow_staging,
                    status, profile_json, plugin_missing, created_at, updated_at
             FROM accounts WHERE account_id = ?1",
            params![account_id],
            row_to_account,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_accounts(&self, provider_id: Option<&str>) -> LoomiResult<Vec<AccountRecord>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        if let Some(pid) = provider_id {
            let mut stmt = conn.prepare(
                "SELECT account_id, provider_id, label, is_default, auto_allow_staging,
                        status, profile_json, plugin_missing, created_at, updated_at
                 FROM accounts WHERE provider_id = ?1 ORDER BY created_at ASC, account_id ASC",
            )?;
            let rows = stmt.query_map(params![pid], row_to_account)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT account_id, provider_id, label, is_default, auto_allow_staging,
                        status, profile_json, plugin_missing, created_at, updated_at
                 FROM accounts ORDER BY provider_id ASC, created_at ASC, account_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_account)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn set_default_account(&self, provider_id: &str, account_id: &str) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let tx = conn.unchecked_transaction()?;
        let now = now_rfc3339();
        tx.execute(
            "UPDATE accounts SET is_default = 0, updated_at = ?2 WHERE provider_id = ?1",
            params![provider_id, now],
        )?;
        let affected = tx.execute(
            "UPDATE accounts SET is_default = 1, updated_at = ?2 WHERE account_id = ?1 AND provider_id = ?3",
            params![account_id, now, provider_id],
        )?;
        if affected == 0 {
            return Err(LoomiError::new(
                ErrorCode::AccountNotFound,
                format!("account {account_id} not found"),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_account(&self, account_id: &str) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let affected = conn.execute(
            "DELETE FROM accounts WHERE account_id = ?1",
            params![account_id],
        )?;
        Ok(affected > 0)
    }

    pub fn set_accounts_plugin_missing(&self, provider_id: &str, missing: bool) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let now = now_rfc3339();
        conn.execute(
            "UPDATE accounts SET plugin_missing = ?2, updated_at = ?3 WHERE provider_id = ?1",
            params![provider_id, i32::from(missing), now],
        )?;
        Ok(())
    }

    // ---------------- tasks ----------------

    pub fn insert_task(&self, row: &TaskRow) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        conn.execute(
            "INSERT INTO tasks(
                id, generation, protocol, provider_id, account_id, source_url,
                share_session_id, access_code_enc, request_headers_enc, save_dir,
                filename_override, expected_checksum_json, client_ref, batch_id,
                status, phase, downloaded_bytes, total_bytes, speed_bps,
                seed_after_complete, allow_staging, staging_reconcile_required,
                no_resume, partial_success, error_code, error_message, retryable,
                meta_json, created_at, updated_at
             ) VALUES(
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30
             )",
            params![
                row.id,
                row.generation as i64,
                row.protocol.as_str(),
                row.provider_id,
                row.account_id,
                row.source_url,
                row.share_session_id,
                row.access_code_enc,
                row.request_headers_enc,
                row.save_dir,
                row.filename_override,
                row.expected_checksum_json,
                row.client_ref,
                row.batch_id,
                row.status.as_str(),
                row.phase,
                row.downloaded_bytes as i64,
                row.total_bytes.map(|v| v as i64),
                row.speed_bps as i64,
                i32::from(row.seed_after_complete),
                i32::from(row.allow_staging),
                i32::from(row.staging_reconcile_required),
                i32::from(row.no_resume),
                i32::from(row.partial_success),
                row.error_code,
                row.error_message,
                i32::from(row.retryable),
                row.meta_json,
                row.created_at,
                row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_task(&self, row: &TaskRow) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        conn.execute(
            "UPDATE tasks SET
                generation = ?2, protocol = ?3, provider_id = ?4, account_id = ?5,
                source_url = ?6, share_session_id = ?7, access_code_enc = ?8,
                request_headers_enc = ?9, save_dir = ?10, filename_override = ?11,
                expected_checksum_json = ?12, client_ref = ?13, batch_id = ?14,
                status = ?15, phase = ?16, downloaded_bytes = ?17, total_bytes = ?18,
                speed_bps = ?19, seed_after_complete = ?20, allow_staging = ?21,
                staging_reconcile_required = ?22, no_resume = ?23, partial_success = ?24,
                error_code = ?25, error_message = ?26, retryable = ?27,
                meta_json = ?28, updated_at = ?29
             WHERE id = ?1",
            params![
                row.id,
                row.generation as i64,
                row.protocol.as_str(),
                row.provider_id,
                row.account_id,
                row.source_url,
                row.share_session_id,
                row.access_code_enc,
                row.request_headers_enc,
                row.save_dir,
                row.filename_override,
                row.expected_checksum_json,
                row.client_ref,
                row.batch_id,
                row.status.as_str(),
                row.phase,
                row.downloaded_bytes as i64,
                row.total_bytes.map(|v| v as i64),
                row.speed_bps as i64,
                i32::from(row.seed_after_complete),
                i32::from(row.allow_staging),
                i32::from(row.staging_reconcile_required),
                i32::from(row.no_resume),
                i32::from(row.partial_success),
                row.error_code,
                row.error_message,
                i32::from(row.retryable),
                row.meta_json,
                row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_task_if_gen(&self, row: &TaskRow, expected_gen: u64) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let changed = conn.execute(
            "UPDATE tasks SET
                generation = ?2, protocol = ?3, provider_id = ?4, account_id = ?5,
                source_url = ?6, share_session_id = ?7, access_code_enc = ?8,
                request_headers_enc = ?9, save_dir = ?10, filename_override = ?11,
                expected_checksum_json = ?12, client_ref = ?13, batch_id = ?14,
                status = ?15, phase = ?16, downloaded_bytes = ?17, total_bytes = ?18,
                speed_bps = ?19, seed_after_complete = ?20, allow_staging = ?21,
                staging_reconcile_required = ?22, no_resume = ?23, partial_success = ?24,
                error_code = ?25, error_message = ?26, retryable = ?27,
                meta_json = ?28, updated_at = ?29
             WHERE id = ?1 AND generation = ?30",
            params![
                row.id,
                row.generation as i64,
                row.protocol.as_str(),
                row.provider_id,
                row.account_id,
                row.source_url,
                row.share_session_id,
                row.access_code_enc,
                row.request_headers_enc,
                row.save_dir,
                row.filename_override,
                row.expected_checksum_json,
                row.client_ref,
                row.batch_id,
                row.status.as_str(),
                row.phase,
                row.downloaded_bytes as i64,
                row.total_bytes.map(|v| v as i64),
                row.speed_bps as i64,
                i32::from(row.seed_after_complete),
                i32::from(row.allow_staging),
                i32::from(row.staging_reconcile_required),
                i32::from(row.no_resume),
                i32::from(row.partial_success),
                row.error_code,
                row.error_message,
                i32::from(row.retryable),
                row.meta_json,
                row.updated_at,
                expected_gen as i64,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Atomically flips `no_resume` from `0` to `1` for the matching generation without touching other columns.
    pub fn mark_task_no_resume_if_gen(
        &self,
        task_id: &str,
        generation: u64,
        updated_at: &str,
    ) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let changed = conn.execute(
            "UPDATE tasks SET no_resume = 1, updated_at = ?3
             WHERE id = ?1 AND generation = ?2 AND no_resume = 0",
            params![task_id, generation as i64, updated_at],
        )?;
        Ok(changed > 0)
    }

    /// Updates only progress columns (and optional `status`) for the matching generation, never overwriting `no_resume` or `meta_json`.
    #[allow(clippy::too_many_arguments)]
    pub fn update_task_progress_if_gen(
        &self,
        task_id: &str,
        generation: u64,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        phase: &str,
        status: Option<TaskState>,
        updated_at: &str,
    ) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let changed = if let Some(st) = status {
            conn.execute(
                "UPDATE tasks SET
                    downloaded_bytes = ?3, total_bytes = ?4, speed_bps = ?5,
                    phase = ?6, status = ?7, updated_at = ?8
                 WHERE id = ?1 AND generation = ?2",
                params![
                    task_id,
                    generation as i64,
                    downloaded_bytes as i64,
                    total_bytes.map(|v| v as i64),
                    speed_bps as i64,
                    phase,
                    st.as_str(),
                    updated_at,
                ],
            )?
        } else {
            conn.execute(
                "UPDATE tasks SET
                    downloaded_bytes = ?3, total_bytes = ?4, speed_bps = ?5,
                    phase = ?6, updated_at = ?7
                 WHERE id = ?1 AND generation = ?2",
                params![
                    task_id,
                    generation as i64,
                    downloaded_bytes as i64,
                    total_bytes.map(|v| v as i64),
                    speed_bps as i64,
                    phase,
                    updated_at,
                ],
            )?
        };
        Ok(changed > 0)
    }

    pub fn get_task(&self, id: &str) -> LoomiResult<Option<TaskRow>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT id, generation, protocol, provider_id, account_id, source_url,
                    share_session_id, access_code_enc, request_headers_enc, save_dir,
                    filename_override, expected_checksum_json, client_ref, batch_id,
                    status, phase, downloaded_bytes, total_bytes, speed_bps,
                    seed_after_complete, allow_staging, staging_reconcile_required,
                    no_resume, partial_success, error_code, error_message, retryable,
                    meta_json, created_at, updated_at
             FROM tasks WHERE id = ?1",
            params![id],
            row_to_task,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_all_tasks(&self) -> LoomiResult<Vec<TaskRow>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT id, generation, protocol, provider_id, account_id, source_url,
                    share_session_id, access_code_enc, request_headers_enc, save_dir,
                    filename_override, expected_checksum_json, client_ref, batch_id,
                    status, phase, downloaded_bytes, total_bytes, speed_bps,
                    seed_after_complete, allow_staging, staging_reconcile_required,
                    no_resume, partial_success, error_code, error_message, retryable,
                    meta_json, created_at, updated_at
             FROM tasks ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], row_to_task)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Cursor-paginated task query (`limit` 1..=200, default 100), ordered by `(created_at DESC, id DESC)`.
    pub fn list_tasks_page(
        &self,
        cursor: Option<&str>,
        limit: Option<usize>,
        batch_id: Option<&str>,
        status: Option<TaskState>,
    ) -> LoomiResult<Page<TaskRow>> {
        let page_limit = resolve_page_limit(limit)?;
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        };

        let parsed_cursor = match cursor {
            Some(c) if !c.trim().is_empty() => Some(decode_cursor(c)?),
            _ => None,
        };

        let mut clauses = Vec::new();
        let mut bind: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(b) = batch_id {
            clauses.push("batch_id = ?".to_string());
            bind.push(rusqlite::types::Value::Text(b.to_string()));
        }
        if let Some(s) = status {
            clauses.push("status = ?".to_string());
            bind.push(rusqlite::types::Value::Text(s.as_str().to_string()));
        }
        if let Some((cur_ts, cur_id)) = parsed_cursor {
            clauses.push("(created_at < ? OR (created_at = ? AND id < ?))".to_string());
            bind.push(rusqlite::types::Value::Text(cur_ts.clone()));
            bind.push(rusqlite::types::Value::Text(cur_ts));
            bind.push(rusqlite::types::Value::Text(cur_id));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let fetch_limit = (page_limit + 1) as i64;
        bind.push(rusqlite::types::Value::Integer(fetch_limit));

        let sql = format!(
            "SELECT id, generation, protocol, provider_id, account_id, source_url,
                    share_session_id, access_code_enc, request_headers_enc, save_dir,
                    filename_override, expected_checksum_json, client_ref, batch_id,
                    status, phase, downloaded_bytes, total_bytes, speed_bps,
                    seed_after_complete, allow_staging, staging_reconcile_required,
                    no_resume, partial_success, error_code, error_message, retryable,
                    meta_json, created_at, updated_at
             FROM tasks {where_sql}
             ORDER BY created_at DESC, id DESC
             LIMIT ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind), row_to_task)?;
        let mut items = Vec::with_capacity(page_limit + 1);
        for r in rows {
            items.push(r?);
        }
        let next_cursor = if items.len() > page_limit {
            items.truncate(page_limit);
            items
                .last()
                .map(|last| encode_cursor(&last.created_at, &last.id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    pub fn delete_task(&self, id: &str) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let affected = conn.execute("DELETE FROM tasks WHERE id = ?1", params![id])?;
        Ok(affected > 0)
    }

    // ---------------- task_files ----------------

    pub fn replace_task_files(&self, task_id: &str, files: &[TaskFileEntry]) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM task_files WHERE task_id = ?1",
            params![task_id],
        )?;
        for f in files {
            tx.execute(
                "INSERT INTO task_files(
                    task_id, file_index, entry_id, rel_path, size_bytes,
                    downloaded_bytes, status, error_code, error_message
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    task_id,
                    f.file_index as i64,
                    f.entry_id,
                    f.rel_path,
                    f.size_bytes.map(|v| v as i64),
                    f.downloaded_bytes as i64,
                    f.status,
                    f.error_code,
                    f.error_message,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_task_files(&self, task_id: &str) -> LoomiResult<Vec<TaskFileEntry>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT file_index, entry_id, rel_path, size_bytes, downloaded_bytes,
                    status, error_code, error_message
             FROM task_files WHERE task_id = ?1 ORDER BY file_index ASC",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok(TaskFileEntry {
                file_index: row.get::<_, i64>(0)? as u32,
                entry_id: row.get(1)?,
                rel_path: row.get(2)?,
                size_bytes: row.get::<_, Option<i64>>(3)?.map(|v| v.max(0) as u64),
                downloaded_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                status: row.get(5)?,
                error_code: row.get(6)?,
                error_message: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ---------------- task_outputs ----------------

    pub fn upsert_task_output(&self, task_id: &str, output: &TransferOutput) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        Self::write_task_output(conn, task_id, output)
    }

    /// Commit a finished plugin file and its output together. A cancelled generation
    /// cannot publish either half. Open-share handoffs have no persisted provider entry.
    pub(crate) fn complete_plugin_file_if_gen(
        &self,
        task_id: &str,
        generation: u64,
        file_index: Option<u32>,
        output: &TransferOutput,
    ) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let tx = conn.unchecked_transaction()?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=?1 AND generation=?2)",
            params![task_id, generation as i64],
            |row| row.get::<_, bool>(0),
        )? {
            return Ok(false);
        }
        if let Some(index) = file_index {
            let changed=tx.execute(
                "UPDATE task_files SET downloaded_bytes=?1, status='completed', error_code=NULL, error_message=NULL
                 WHERE task_id=?2 AND file_index=?3 AND entry_id=?4",
                params![output.size_bytes as i64,task_id,index,output.entry_id],
            )?;
            if changed != 1 {
                return Err(LoomiError::new(
                    ErrorCode::ResourceNotFound,
                    "plugin file no longer exists",
                ));
            }
        }
        Self::write_task_output(&tx, task_id, output)?;
        tx.commit()?;
        Ok(true)
    }

    fn write_task_output(
        conn: &Connection,
        task_id: &str,
        output: &TransferOutput,
    ) -> LoomiResult<()> {
        conn.execute(
            "INSERT INTO task_outputs(task_id, entry_id, rel_path, abs_path, size_bytes, checksum_hex)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(task_id, rel_path) DO UPDATE SET
                entry_id = excluded.entry_id,
                abs_path = excluded.abs_path,
                size_bytes = excluded.size_bytes,
                checksum_hex = excluded.checksum_hex",
            params![
                task_id,
                output.entry_id,
                output.rel_path,
                output.abs_path,
                output.size_bytes as i64,
                output.checksum_hex,
            ],
        )?;
        Ok(())
    }

    pub fn list_task_outputs(&self, task_id: &str) -> LoomiResult<Vec<TransferOutput>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT entry_id, rel_path, abs_path, size_bytes, checksum_hex
             FROM task_outputs WHERE task_id = ?1 ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map(params![task_id], |row| {
            Ok(TransferOutput {
                entry_id: row.get(0)?,
                rel_path: row.get(1)?,
                abs_path: row.get(2)?,
                size_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                checksum_hex: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ---------------- task_managed_paths ----------------

    pub fn replace_managed_paths(&self, task_id: &str, paths: &[String]) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM task_managed_paths WHERE task_id = ?1",
            params![task_id],
        )?;
        for p in paths {
            tx.execute(
                "INSERT OR IGNORE INTO task_managed_paths(task_id, abs_path) VALUES(?1, ?2)",
                params![task_id, p],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_managed_paths(&self, task_id: &str) -> LoomiResult<Vec<String>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT abs_path FROM task_managed_paths WHERE task_id = ?1 ORDER BY abs_path ASC",
        )?;
        let rows = stmt.query_map(params![task_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Returns whether `abs_path` is referenced by any task other than `excluded_task_id`
    /// in either `task_outputs` or `task_managed_paths`.
    pub fn is_path_referenced_by_other_task(
        &self,
        excluded_task_id: &str,
        abs_path: &str,
    ) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(false);
        };
        let in_outputs: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM task_outputs WHERE task_id != ?1 AND abs_path = ?2 LIMIT 1",
                params![excluded_task_id, abs_path],
                |r| r.get(0),
            )
            .optional()?;
        if in_outputs.is_some() {
            return Ok(true);
        }
        let in_managed: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM task_managed_paths WHERE task_id != ?1 AND abs_path = ?2 LIMIT 1",
                params![excluded_task_id, abs_path],
                |r| r.get(0),
            )
            .optional()?;
        Ok(in_managed.is_some())
    }

    // ---------------- staging_notices ----------------

    pub fn insert_staging_notice(&self, notice: &StagingNoticeView) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        Self::insert_notice(self.ensure_writable(&guard)?, notice)
    }

    /// A late staging result can be settled after the task was already paused.
    pub(crate) fn staging_batch_settled(&self, task_id: &str, batch: &str) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(false);
        };
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM staging_notices
             WHERE task_id=?1 AND staging_batch_key=?2 AND status != 'staging_active')",
            params![task_id, batch],
            |row| row.get(0),
        )
        .map_err(Into::into)
    }

    /// Only the first verified result can claim a batch for cleanup. An earlier
    /// unverified cancellation keeps its notice ID when the real reference arrives.
    pub(crate) fn claim_staging_notice(&self, notice: &mut StagingNoticeView) -> LoomiResult<bool> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let prior = conn
            .query_row(
                "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices WHERE task_id=?1 AND provider_id=?2 AND account_id=?3
                    AND staging_batch_key=?4 LIMIT 1",
                params![
                    notice.task_id,
                    notice.provider_id,
                    notice.account_id,
                    notice.staging_batch_key
                ],
                row_to_staging_notice,
            )
            .optional()?;
        if let Some(prior) = prior {
            if notice.staging_ref.is_empty()
                || !prior.staging_ref.is_empty()
                || prior.status != StagingNoticeStatus::RetainedManual
            {
                *notice = prior;
                return Ok(false);
            }
            notice.notice_id = prior.notice_id;
            notice.created_at = prior.created_at;
            conn.execute(
                "UPDATE staging_notices SET staging_ref=?2, cloud_dir_name=?3,
                    file_count=?4, total_bytes=?5, cleanup_mode=?6, status=?7, updated_at=?8
                 WHERE notice_id=?1",
                params![
                    notice.notice_id,
                    notice.staging_ref,
                    notice.cloud_dir_name,
                    notice.file_count as i64,
                    notice.total_bytes as i64,
                    notice.cleanup_mode.as_str(),
                    notice.status.as_str(),
                    notice.updated_at
                ],
            )?;
            return Ok(true);
        }
        Self::insert_notice(conn, notice)?;
        Ok(true)
    }

    fn insert_notice(conn: &Connection, notice: &StagingNoticeView) -> LoomiResult<()> {
        conn.execute(
            "INSERT INTO staging_notices(
                notice_id, task_id, provider_id, account_id, staging_ref,
                staging_batch_key, cloud_dir_name, file_count, total_bytes,
                cleanup_mode, status, created_at, updated_at
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                notice.notice_id,
                notice.task_id,
                notice.provider_id,
                notice.account_id,
                notice.staging_ref,
                notice.staging_batch_key,
                notice.cloud_dir_name,
                notice.file_count as i64,
                notice.total_bytes as i64,
                notice.cleanup_mode.as_str(),
                notice.status.as_str(),
                notice.created_at,
                notice.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_staging_notice_status(
        &self,
        notice_id: &str,
        status: StagingNoticeStatus,
    ) -> LoomiResult<Option<StagingNoticeView>> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        let now = now_rfc3339();
        let affected = conn.execute(
            "UPDATE staging_notices SET status = ?2, updated_at = ?3 WHERE notice_id = ?1",
            params![notice_id, status.as_str(), now],
        )?;
        if affected == 0 {
            return Ok(None);
        }
        conn.query_row(
            "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices WHERE notice_id = ?1",
            params![notice_id],
            row_to_staging_notice,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_staging_notice(&self, notice_id: &str) -> LoomiResult<Option<StagingNoticeView>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices WHERE notice_id = ?1",
            params![notice_id],
            row_to_staging_notice,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_active_staging_by_task(
        &self,
        task_id: &str,
    ) -> LoomiResult<Vec<StagingNoticeView>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices
             WHERE task_id = ?1 AND status = 'staging_active'
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![task_id], row_to_staging_notice)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_active_staging_by_account(
        &self,
        account_id: &str,
    ) -> LoomiResult<Vec<StagingNoticeView>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let mut stmt = conn.prepare(
            "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices
             WHERE account_id = ?1 AND status = 'staging_active'
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![account_id], row_to_staging_notice)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_staging_notices_page(
        &self,
        status: Option<StagingNoticeStatus>,
        provider_id: Option<&str>,
        account_id: Option<&str>,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> LoomiResult<Page<StagingNoticeView>> {
        let page_limit = resolve_page_limit(limit)?;
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let parsed_cursor = match cursor {
            Some(c) if !c.trim().is_empty() => Some(decode_cursor(c)?),
            _ => None,
        };
        let mut clauses = Vec::new();
        let mut bind: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(s) = status {
            clauses.push("status = ?".to_string());
            bind.push(rusqlite::types::Value::Text(s.as_str().to_string()));
        }
        if let Some(p) = provider_id {
            clauses.push("provider_id = ?".to_string());
            bind.push(rusqlite::types::Value::Text(p.to_string()));
        }
        if let Some(a) = account_id {
            clauses.push("account_id = ?".to_string());
            bind.push(rusqlite::types::Value::Text(a.to_string()));
        }
        if let Some((cur_ts, cur_id)) = parsed_cursor {
            clauses.push("(created_at < ? OR (created_at = ? AND notice_id < ?))".to_string());
            bind.push(rusqlite::types::Value::Text(cur_ts.clone()));
            bind.push(rusqlite::types::Value::Text(cur_ts));
            bind.push(rusqlite::types::Value::Text(cur_id));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        bind.push(rusqlite::types::Value::Integer((page_limit + 1) as i64));

        let sql = format!(
            "SELECT notice_id, task_id, provider_id, account_id, staging_ref,
                    staging_batch_key, cloud_dir_name, file_count, total_bytes,
                    cleanup_mode, status, created_at, updated_at
             FROM staging_notices {where_sql}
             ORDER BY created_at DESC, notice_id DESC
             LIMIT ?"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind), row_to_staging_notice)?;
        let mut items = Vec::with_capacity(page_limit + 1);
        for r in rows {
            items.push(r?);
        }
        let next_cursor = if items.len() > page_limit {
            items.truncate(page_limit);
            items
                .last()
                .map(|last| encode_cursor(&last.created_at, &last.notice_id))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    // ---------------- plugins_state ----------------

    pub fn upsert_plugin_state(&self, row: &PluginStateRow) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        conn.execute(
            "INSERT INTO plugins_state(
                plugin_id, enabled, active_source, active_version, prev_backup_target, last_error
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(plugin_id) DO UPDATE SET
                enabled = excluded.enabled,
                active_source = excluded.active_source,
                active_version = excluded.active_version,
                prev_backup_target = excluded.prev_backup_target,
                last_error = excluded.last_error",
            params![
                row.plugin_id,
                i32::from(row.enabled),
                row.active_source.as_str(),
                row.active_version,
                row.prev_backup_target,
                row.last_error,
            ],
        )?;
        Ok(())
    }

    pub fn load_plugins_state(&self) -> LoomiResult<BTreeMap<String, PluginStateRow>> {
        let guard = self.lock_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(BTreeMap::new());
        };
        let mut stmt = conn.prepare(
            "SELECT plugin_id, enabled, active_source, active_version, prev_backup_target, last_error
             FROM plugins_state",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PluginStateRow {
                plugin_id: row.get(0)?,
                enabled: row.get::<_, i32>(1)? != 0,
                active_source: PluginSource::from_db_str(&row.get::<_, String>(2)?),
                active_version: row.get(3)?,
                prev_backup_target: row.get(4)?,
                last_error: row.get(5)?,
            })
        })?;
        let mut map = BTreeMap::new();
        for r in rows {
            let item = r?;
            map.insert(item.plugin_id.clone(), item);
        }
        Ok(map)
    }

    pub fn delete_plugin_state(&self, plugin_id: &str) -> LoomiResult<()> {
        let guard = self.lock_conn()?;
        let conn = self.ensure_writable(&guard)?;
        conn.execute(
            "DELETE FROM plugins_state WHERE plugin_id = ?1",
            params![plugin_id],
        )?;
        Ok(())
    }

    /// Creates a raw v1 schema database directly for migration/backup tests.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn init_v1_schema_for_test(data_dir: &Path) -> LoomiResult<Connection> {
        std::fs::create_dir_all(data_dir)?;
        let path = Self::db_path(data_dir);
        let conn = Connection::open(&path)?;
        configure_connection(&conn, false)?;
        conn.execute_batch(SCHEMA_V1_SQL)?;
        conn.execute(
            "INSERT INTO schema_meta(version, upgraded_at) VALUES(1, ?1)",
            params![now_rfc3339()],
        )?;
        Ok(conn)
    }
}

fn configure_connection(conn: &Connection, readonly: bool) -> LoomiResult<()> {
    conn.busy_timeout(Duration::from_millis(5000))?;
    if !readonly {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(())
}

fn read_schema_version(conn: &Connection) -> LoomiResult<u32> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Ok(0);
    }
    let ver: Option<i64> = conn
        .query_row("SELECT MAX(version) FROM schema_meta", [], |r| r.get(0))
        .optional()?
        .flatten();
    Ok(ver.unwrap_or(0).max(0) as u32)
}

fn apply_fresh_schema(
    conn: &Connection,
    hook: Option<&(dyn Fn(u32) -> LoomiResult<()> + Send + Sync)>,
) -> LoomiResult<()> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let res = (|| -> LoomiResult<()> {
        conn.execute_batch(SCHEMA_V1_SQL)?;
        conn.execute_batch(SCHEMA_V2_TABLES_SQL)?;
        ensure_column(
            conn,
            "tasks",
            "staging_reconcile_required",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        ensure_column(conn, "tasks", "no_resume", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(
            conn,
            "tasks",
            "partial_success",
            "INTEGER NOT NULL DEFAULT 0",
        )?;
        if let Some(h) = hook {
            h(CURRENT_SCHEMA_VERSION)?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(version, upgraded_at) VALUES(?1, ?2)",
            params![CURRENT_SCHEMA_VERSION as i64, now_rfc3339()],
        )?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn migrate_from_version(
    conn: &Connection,
    old_ver: u32,
    hook: Option<&(dyn Fn(u32) -> LoomiResult<()> + Send + Sync)>,
) -> LoomiResult<()> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let res = (|| -> LoomiResult<()> {
        if old_ver < 2 {
            conn.execute_batch(SCHEMA_V2_TABLES_SQL)?;
            ensure_column(
                conn,
                "tasks",
                "staging_reconcile_required",
                "INTEGER NOT NULL DEFAULT 0",
            )?;
            ensure_column(conn, "tasks", "no_resume", "INTEGER NOT NULL DEFAULT 0")?;
            ensure_column(
                conn,
                "tasks",
                "partial_success",
                "INTEGER NOT NULL DEFAULT 0",
            )?;
            if let Some(h) = hook {
                h(2)?;
            }
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(version, upgraded_at) VALUES(2, ?1)",
                params![now_rfc3339()],
            )?;
        }
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn ensure_column(conn: &Connection, table: &str, column: &str, col_def: &str) -> LoomiResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<_, _>>()?;
    if !names.iter().any(|n| n == column) {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {col_def};"
        ))?;
    }
    Ok(())
}

fn hot_backup(src: &Connection, backup_path: &Path) -> LoomiResult<()> {
    let tmp_bak = backup_path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    {
        let mut dst = Connection::open(&tmp_bak)?;
        let backup = Backup::new(src, &mut dst)?;
        backup.run_to_completion(100, Duration::from_millis(5), None)?;
    }
    if let Err(err) = std::fs::OpenOptions::new()
        .write(true)
        .open(&tmp_bak)
        .and_then(|f| f.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_bak);
        return Err(err.into());
    }
    if let Err(err) = crate::fs_util::replace_file_atomic(&tmp_bak, backup_path) {
        let _ = std::fs::remove_file(&tmp_bak);
        return Err(err.into());
    }
    Ok(())
}

fn restore_backup_atomic(backup_path: &Path, db_path: &Path) -> LoomiResult<()> {
    if !backup_path.exists() {
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("backup file missing: {}", backup_path.display()),
        ));
    }
    let tmp_restore = db_path.with_extension(format!("restore.{}.tmp", uuid::Uuid::new_v4()));
    std::fs::copy(backup_path, &tmp_restore).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_restore);
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("failed staging backup restore: {err}"),
        )
    })?;
    if let Err(err) = std::fs::OpenOptions::new()
        .write(true)
        .open(&tmp_restore)
        .and_then(|f| f.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_restore);
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("failed fsyncing backup restore: {err}"),
        ));
    }
    let file_name = db_path.file_name().unwrap_or_default().to_string_lossy();
    let wal = db_path.with_file_name(format!("{file_name}-wal"));
    let shm = db_path.with_file_name(format!("{file_name}-shm"));
    if let Err(err) = crate::fs_util::replace_file_atomic(&tmp_restore, db_path) {
        let _ = std::fs::remove_file(&tmp_restore);
        return Err(LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("failed replacing db from backup: {err}"),
        ));
    }
    let _ = std::fs::remove_file(&wal);
    let _ = std::fs::remove_file(&shm);
    Ok(())
}

fn row_to_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountRecord> {
    let profile_json: Option<String> = row.get(6)?;
    let profile: Option<AccountProfile> = profile_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    Ok(AccountRecord {
        account_id: row.get(0)?,
        provider_id: row.get(1)?,
        label: row.get(2)?,
        is_default: row.get::<_, i32>(3)? != 0,
        auto_allow_staging: row.get::<_, i32>(4)? != 0,
        status: AccountStatus::from_db_str(&row.get::<_, String>(5)?),
        profile,
        plugin_missing: row.get::<_, i32>(7)? != 0,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn row_to_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRow> {
    let status_str: String = row.get(14)?;
    let status = TaskState::from_db_str(&status_str).unwrap_or(TaskState::Failed);
    Ok(TaskRow {
        id: row.get(0)?,
        generation: row.get::<_, i64>(1)?.max(0) as u64,
        protocol: ProtocolKind::from_db_str(&row.get::<_, String>(2)?),
        provider_id: row.get(3)?,
        account_id: row.get(4)?,
        source_url: row.get(5)?,
        share_session_id: row.get(6)?,
        access_code_enc: row.get(7)?,
        request_headers_enc: row.get(8)?,
        save_dir: row.get(9)?,
        filename_override: row.get(10)?,
        expected_checksum_json: row.get(11)?,
        client_ref: row.get(12)?,
        batch_id: row.get(13)?,
        status,
        phase: row.get(15)?,
        downloaded_bytes: row.get::<_, i64>(16)?.max(0) as u64,
        total_bytes: row.get::<_, Option<i64>>(17)?.map(|v| v.max(0) as u64),
        speed_bps: row.get::<_, i64>(18)?.max(0) as u64,
        seed_after_complete: row.get::<_, i32>(19)? != 0,
        allow_staging: row.get::<_, i32>(20)? != 0,
        staging_reconcile_required: row.get::<_, i32>(21)? != 0,
        no_resume: row.get::<_, i32>(22)? != 0,
        partial_success: row.get::<_, i32>(23)? != 0,
        error_code: row.get(24)?,
        error_message: row.get(25)?,
        retryable: row.get::<_, i32>(26)? != 0,
        meta_json: row.get(27)?,
        created_at: row.get(28)?,
        updated_at: row.get(29)?,
    })
}

fn row_to_staging_notice(row: &rusqlite::Row<'_>) -> rusqlite::Result<StagingNoticeView> {
    Ok(StagingNoticeView {
        notice_id: row.get(0)?,
        task_id: row.get(1)?,
        provider_id: row.get(2)?,
        account_id: row.get(3)?,
        staging_ref: row.get(4)?,
        staging_batch_key: row.get(5)?,
        cloud_dir_name: row.get(6)?,
        file_count: row.get::<_, i64>(7)?.max(0) as u64,
        total_bytes: row.get::<_, i64>(8)?.max(0) as u64,
        cleanup_mode: StagingCleanupMode::from_db_str(&row.get::<_, String>(9)?),
        status: StagingNoticeStatus::from_db_str(&row.get::<_, String>(10)?),
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

fn encode_cursor(ts: &str, id: &str) -> String {
    use base64::Engine;
    let raw = format!("{ts}\0{id}");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

fn decode_cursor(cursor: &str) -> LoomiResult<(String, String)> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor.as_bytes())
        .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid pagination cursor"))?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| LoomiError::new(ErrorCode::InvalidArgument, "invalid pagination cursor"))?;
    let (ts, id) = raw
        .split_once('\0')
        .ok_or_else(|| LoomiError::new(ErrorCode::InvalidArgument, "invalid pagination cursor"))?;
    Ok((ts.to_string(), id.to_string()))
}
