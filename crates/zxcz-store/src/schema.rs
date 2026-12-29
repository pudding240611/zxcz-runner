use super::Database;
use anyhow::Context;
use rusqlite::Connection;
use std::path::{Path, PathBuf};

/// SQLite `PRAGMA user_version` marker for the zxcz-runner storage schema.
///
/// - `1001`: initial slimmed `zxcz-v1` schema with global `wc_execution_admission_meta`.
/// - `1002`: adds per-scope `wc_execution_admission_scopes` watermarks; older `1001`
///   binaries fail closed rather than ignoring per-scope eviction watermarks.
pub const ZXCZ_SCHEMA_USER_VERSION: i32 = 1002;

impl Database {
    pub fn open(db_path: &PathBuf) -> anyhow::Result<Self> {
        let conn = Connection::open(db_path)?;
        // Reject corrupted or unsupported core retained tables before WAL,
        // backup, or any write so the source database stays untouched.
        validate_core_table_schemas(&conn)?;

        let user_version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if !(0..=ZXCZ_SCHEMA_USER_VERSION).contains(&user_version) {
            anyhow::bail!(
                "unsupported SQLite user_version {user_version} (expected 0..={ZXCZ_SCHEMA_USER_VERSION})"
            );
        }
        let has_user_tables: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%')",
            [],
            |row| row.get(0),
        )?;
        if has_user_tables && user_version < ZXCZ_SCHEMA_USER_VERSION {
            let backup_path = create_pre_zxcz_backup(&conn, db_path)?;
            tracing::info!(
                backup_path = %backup_path.display(),
                from_user_version = user_version,
                to_user_version = ZXCZ_SCHEMA_USER_VERSION,
                "created pre-zxcz online SQLite backup before schema migration"
            );
        }

        // Single-operator deployment: prefer durability + predictable locking
        // over multi-writer shared-cache gymnastics. WAL lets readers (CLI
        // inspect, sqlite3) coexist with the server without default BUSY.
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            ",
        )?;
        let state_path = std::fs::canonicalize(db_path).context("resolve database state path")?;
        let db = Self::from_connection(conn, state_path);
        db.init_tables()?;
        if user_version < ZXCZ_SCHEMA_USER_VERSION {
            db.migrate_zxcz_schema_version()?;
        }
        // Personal-use instance: reclaim dead auth rows on every open rather
        // than running a background reaper.
        let now = chrono::Utc::now().timestamp();
        db.purge_stale_auth_rows(now)?;
        db.prune_job_receipts(now)?;
        // All schema/backfill/startup writes complete on the sole writer first.
        db.open_history_reader()?;
        Ok(db)
    }

    /// Delete expired / used / revoked auth material that can never be used
    /// again. Safe to call repeatedly; returns the total number of deleted rows.
    pub fn purge_stale_auth_rows(&self, now: i64) -> anyhow::Result<usize> {
        let conn = self.lock_connection(crate::StoreDomain::Core);
        let mut deleted = 0usize;
        deleted += conn.execute(
            "DELETE FROM pairing_codes
             WHERE expires_at <= ?1 OR used_at IS NOT NULL",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM api_keys
             WHERE revoked_at IS NOT NULL
                OR (expires_at IS NOT NULL AND expires_at <= ?1)",
            rusqlite::params![now],
        )?;
        deleted += conn.execute(
            "DELETE FROM account_credentials
             WHERE revoked_at IS NOT NULL",
            [],
        )?;
        Ok(deleted)
    }

    /// Batched variant of [`Self::purge_stale_auth_rows`] for long-running
    /// operation: identical predicates, but each table loses at most
    /// `per_table_limit` rows per call, so a large backlog shrinks over
    /// consecutive calls without any single unbounded bulk delete holding the
    /// writer connection. Every denied row is rejected on presentation whether
    /// its row is present (revoked/expired classification) or already purged
    /// (unknown token), so the cleanup does not weaken the auth contract.
    /// Returns the number of rows deleted in this call.
    pub fn purge_stale_auth_rows_batch(
        &self,
        now: i64,
        per_table_limit: i64,
    ) -> anyhow::Result<usize> {
        // Inline the (validated, positive) limit: DELETE .. LIMIT needs a
        // compile-time SQLite option, the rowid subquery form does not.
        let limit = per_table_limit.max(1);
        let conn = self.lock_connection(crate::StoreDomain::Core);
        let mut deleted = 0usize;
        let tables: [(&str, &str, bool); 3] = [
            (
                "pairing_codes",
                "expires_at <= ?1 OR used_at IS NOT NULL",
                true,
            ),
            (
                "api_keys",
                "revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?1)",
                true,
            ),
            ("account_credentials", "revoked_at IS NOT NULL", false),
        ];
        for (table, predicate, binds_now) in tables {
            let sql = format!(
                "DELETE FROM {table} WHERE rowid IN
                 (SELECT rowid FROM {table} WHERE ({predicate}) LIMIT {limit})"
            );
            deleted += if binds_now {
                conn.execute(&sql, rusqlite::params![now])?
            } else {
                conn.execute(&sql, [])?
            };
        }
        Ok(deleted)
    }

    fn init_tables(&self) -> anyhow::Result<()> {
        let mut conn = self.lock_connection(crate::StoreDomain::Schema);
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS wc_job_receipts (
                job_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                runner_instance_id TEXT NOT NULL,
                auth_kind TEXT NOT NULL,
                auth_partition TEXT,
                owner_at_admission TEXT,
                kind TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                terminal_observed_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_job_receipts_expiry ON wc_job_receipts(expires_at);
            CREATE INDEX IF NOT EXISTS idx_job_receipts_runner_history
                ON wc_job_receipts(client_id, terminal_observed_at DESC, job_id DESC);

            CREATE TABLE IF NOT EXISTS wc_execution_admission_meta (
                singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
                next_seq INTEGER NOT NULL,
                min_retained_seq INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO wc_execution_admission_meta (singleton_id, next_seq, min_retained_seq)
            VALUES (1, 0, 0);

            CREATE TABLE IF NOT EXISTS wc_execution_admission_scopes (
                principal_partition TEXT NOT NULL,
                project_id TEXT NOT NULL,
                min_retained_seq INTEGER NOT NULL DEFAULT 0,
                updated_at_ms INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(principal_partition, project_id)
            );
            CREATE INDEX IF NOT EXISTS idx_wc_execution_admission_scopes_lru
                ON wc_execution_admission_scopes(updated_at_ms ASC, principal_partition, project_id);

            CREATE TABLE IF NOT EXISTS wc_execution_admissions (
                principal_partition TEXT NOT NULL,
                project_id TEXT NOT NULL,
                client_request_id TEXT NOT NULL,
                admission_seq INTEGER NOT NULL,
                request_fingerprint TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN (
                    'admitted_uncertain',
                    'job_assigned',
                    'completed_sync',
                    'rejected_pre_dispatch',
                    'fenced_cancelled'
                )),
                job_id TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY(principal_partition, project_id, client_request_id)
            );
            CREATE INDEX IF NOT EXISTS idx_wc_execution_admissions_retention
                ON wc_execution_admissions(updated_at_ms, admission_seq);
            CREATE INDEX IF NOT EXISTS idx_wc_execution_admissions_scope_evict
                ON wc_execution_admissions(principal_partition, project_id, admission_seq ASC);
            CREATE INDEX IF NOT EXISTS idx_wc_execution_admissions_scope_ttl
                ON wc_execution_admissions(principal_partition, project_id, updated_at_ms ASC);
            CREATE INDEX IF NOT EXISTS idx_wc_execution_admissions_uncertain
                ON wc_execution_admissions(principal_partition, project_id)
                WHERE state = 'admitted_uncertain';

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                display_name TEXT,
                role TEXT NOT NULL DEFAULT 'user',
                disabled_at INTEGER,
                updated_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                name TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER,
                scopes TEXT NOT NULL DEFAULT '',
                expires_at INTEGER,
                kind TEXT NOT NULL DEFAULT 'user',
                allowed_client_id TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
            CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);

            CREATE TABLE IF NOT EXISTS account_credentials (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                credential_hash TEXT NOT NULL UNIQUE,
                credential_prefix TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                revoked_at INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_account_credentials_hash ON account_credentials(credential_hash);
            CREATE INDEX IF NOT EXISTS idx_account_credentials_user_id ON account_credentials(user_id);

            CREATE TABLE IF NOT EXISTS pairing_codes (
                id TEXT PRIMARY KEY,
                code_hash TEXT NOT NULL UNIQUE,
                user_id TEXT NOT NULL,
                username TEXT NOT NULL,
                client_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used_at INTEGER,
                user_token_name TEXT,
                agent_token_name TEXT,
                runner_capabilities INTEGER NOT NULL DEFAULT 0 CHECK(runner_capabilities IN (0, 1)),
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_pairing_codes_hash ON pairing_codes(code_hash);
            CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires_at ON pairing_codes(expires_at);

            CREATE TABLE IF NOT EXISTS action_sessions (
                session_id TEXT PRIMARY KEY,
                title TEXT,
                note TEXT,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                closed_at INTEGER,
                first_event_at INTEGER,
                last_event_at INTEGER,
                total_actions INTEGER NOT NULL DEFAULT 0,
                success_count INTEGER NOT NULL DEFAULT 0,
                failed_count INTEGER NOT NULL DEFAULT 0,
                timeout_or_unknown_count INTEGER NOT NULL DEFAULT 0,
                warning_count INTEGER NOT NULL DEFAULT 0,
                total_duration_ms INTEGER NOT NULL DEFAULT 0,
                changed_files_count INTEGER NOT NULL DEFAULT 0,
                job_ids_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_action_sessions_status_last_event
                ON action_sessions(status, last_event_at DESC, updated_at DESC);

            CREATE TABLE IF NOT EXISTS action_events (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                ended_at INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                endpoint TEXT NOT NULL,
                operation TEXT,
                action_name TEXT NOT NULL,
                project TEXT,
                principal_kind TEXT,
                principal_user_id TEXT,
                oauth_client_id TEXT,
                status TEXT NOT NULL,
                http_status INTEGER,
                error_summary TEXT,
                warning_summary TEXT,
                changed_files_json TEXT NOT NULL,
                ids_json TEXT NOT NULL,
                summary_json TEXT NOT NULL,
                request_bytes INTEGER,
                response_bytes INTEGER,
                client_window_key TEXT,
                client_window_source TEXT,
                server_trace_id TEXT,
                principal_correlation_kind TEXT,
                principal_correlation_id TEXT,
                window_started_at_ms INTEGER,
                window_ended_at_ms INTEGER,
                request_observed_at_ms INTEGER,
                response_handed_at_ms INTEGER,
                window_transition_kind TEXT,
                response_streaming INTEGER CHECK(response_streaming IS NULL OR response_streaming IN (0, 1)),
                window_continuity_eligible INTEGER CHECK(window_continuity_eligible IS NULL OR window_continuity_eligible IN (0, 1)),
                window_meaningful INTEGER NOT NULL DEFAULT 0 CHECK(window_meaningful IN (0, 1)),
                recorder_gap_session_id TEXT,
                FOREIGN KEY(session_id) REFERENCES action_sessions(session_id)
            );
            CREATE INDEX IF NOT EXISTS idx_action_events_session_started
                ON action_events(session_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_action_events_principal_user_started
                ON action_events(principal_user_id, started_at DESC);
            CREATE INDEX IF NOT EXISTS idx_action_events_oauth_client_started
                ON action_events(oauth_client_id, started_at DESC);

            CREATE TABLE IF NOT EXISTS admin_project_lifecycle_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                correlation_id TEXT NOT NULL,
                subject_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                operation TEXT NOT NULL,
                project TEXT NOT NULL,
                client_id TEXT,
                outcome TEXT NOT NULL,
                changed INTEGER NOT NULL,
                reason_code TEXT,
                idempotency_digest TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_admin_project_lifecycle_audit_created
                ON admin_project_lifecycle_audit(created_at DESC);

            CREATE TABLE IF NOT EXISTS admin_project_idempotency (
                subject TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                key_hash TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(subject, action, target, key_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_admin_project_idempotency_created
                ON admin_project_idempotency(created_at DESC);

            CREATE TABLE IF NOT EXISTS workspace_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                project TEXT,
                tool TEXT NOT NULL,
                surface TEXT NOT NULL,
                success INTEGER NOT NULL,
                session_id TEXT,
                client TEXT,
                command_preview TEXT,
                paths_json TEXT NOT NULL DEFAULT '[]',
                error_summary TEXT,
                -- Attribution fixed at write time. 'legacy_unscoped' marks rows
                -- from before this column existed, whose owner cannot be proven.
                scope_kind TEXT NOT NULL DEFAULT 'legacy_unscoped',
                scope_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_workspace_activity_id
                ON workspace_activity(id DESC);
            CREATE INDEX IF NOT EXISTS idx_workspace_activity_scope
                ON workspace_activity(scope_kind, scope_id, id DESC);

            CREATE TABLE IF NOT EXISTS project_references (
                principal_key TEXT NOT NULL,
                ref_index INTEGER NOT NULL CHECK(ref_index >= 1),
                canonical_project_id TEXT NOT NULL,
                root_fingerprint TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY(principal_key, ref_index),
                UNIQUE(principal_key, canonical_project_id, root_fingerprint)
            );
            ",
        )?;

        // Additive column check for historical pairing_codes tables.
        {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if !table_columns(&tx, "pairing_codes")?
                .iter()
                .any(|column| column == "runner_capabilities")
            {
                tx.execute_batch(
                    "ALTER TABLE pairing_codes ADD COLUMN runner_capabilities INTEGER NOT NULL DEFAULT 0 CHECK(runner_capabilities IN (0, 1));",
                )?;
            }
            tx.commit()?;
        }

        // ActionAudit predates Window correlation columns. Fresh databases
        // already have the 35-column shape above; legacy databases receive the
        // missing columns through this additive, idempotent migration.
        Self::ensure_action_event_window_schema(&mut conn)?;

        // Backfill per-scope execution admission watermarks for existing
        // databases upgraded in place from the legacy global-watermark schema.
        Self::ensure_execution_admission_scopes_backfilled(&mut conn)?;

        Ok(())
    }

    fn ensure_execution_admission_scopes_backfilled(conn: &mut Connection) -> anyhow::Result<()> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("begin execution admission scope watermark backfill")?;
        tx.execute(
            "INSERT OR IGNORE INTO wc_execution_admission_scopes (
                principal_partition, project_id, min_retained_seq, updated_at_ms
             )
             SELECT
                a.principal_partition,
                a.project_id,
                COALESCE(
                    (SELECT min_retained_seq FROM wc_execution_admission_meta WHERE singleton_id = 1),
                    0
                ),
                MAX(a.updated_at_ms)
             FROM wc_execution_admissions a
             GROUP BY a.principal_partition, a.project_id",
            [],
        )
        .context("backfill wc_execution_admission_scopes from existing admissions")?;
        crate::execution_admissions::prune_excess_admission_scopes_in_tx(
            &tx,
            None,
            crate::MAX_RETAINED_ADMISSION_SCOPES,
        )
        .context("prune excess wc_execution_admission_scopes on open")?;
        tx.commit()
            .context("commit execution admission scope watermark backfill")?;
        Ok(())
    }

    fn ensure_action_event_window_schema(conn: &mut Connection) -> anyhow::Result<()> {
        const COLUMN_ADDITIONS: &[(&str, &str)] = &[
            ("client_window_key", "TEXT"),
            ("client_window_source", "TEXT"),
            ("server_trace_id", "TEXT"),
            ("principal_correlation_kind", "TEXT"),
            ("principal_correlation_id", "TEXT"),
            ("window_started_at_ms", "INTEGER"),
            ("window_ended_at_ms", "INTEGER"),
            ("request_observed_at_ms", "INTEGER"),
            ("response_handed_at_ms", "INTEGER"),
            ("window_transition_kind", "TEXT"),
            (
                "response_streaming",
                "INTEGER CHECK(response_streaming IS NULL OR response_streaming IN (0, 1))",
            ),
            (
                "window_continuity_eligible",
                "INTEGER CHECK(window_continuity_eligible IS NULL OR window_continuity_eligible IN (0, 1))",
            ),
            (
                "window_meaningful",
                "INTEGER NOT NULL DEFAULT 0 CHECK(window_meaningful IN (0, 1))",
            ),
            ("recorder_gap_session_id", "TEXT"),
        ];

        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("begin ActionAudit column schema migration")?;
        let mut columns = table_columns(&tx, "action_events")?;
        for (name, definition) in COLUMN_ADDITIONS {
            if columns.iter().any(|column| column == name) {
                continue;
            }
            tx.execute_batch(&format!(
                "ALTER TABLE action_events ADD COLUMN {name} {definition};"
            ))
            .with_context(|| format!("add ActionAudit column {name}"))?;
            columns.push((*name).to_string());
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_action_events_operation_started
                 ON action_events(operation, started_at DESC)
                 WHERE operation IS NOT NULL;
             CREATE INDEX IF NOT EXISTS idx_action_events_trace_diagnostic_time
                 ON action_events(COALESCE(request_observed_at_ms, window_started_at_ms, started_at * 1000) DESC, event_id DESC)
                 WHERE server_trace_id IS NOT NULL;",
        )
        .context("create ActionAudit diagnostic indexes")?;
        tx.commit()
            .context("commit ActionAudit column schema migration")?;
        Ok(())
    }

    fn migrate_zxcz_schema_version(&self) -> anyhow::Result<()> {
        let mut conn = self.lock_connection(crate::StoreDomain::Schema);
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .context("begin zxcz schema version migration")?;
        let current_version: i32 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current_version < ZXCZ_SCHEMA_USER_VERSION {
            // Retire triggers and derived views non-destructively without
            // dropping historical user tables.
            tx.execute_batch(&format!(
                "DROP TRIGGER IF EXISTS window_inventory_event_insert;
                 DROP TRIGGER IF EXISTS window_inventory_event_delete;
                 DROP TRIGGER IF EXISTS window_inventory_event_update;
                 DROP TRIGGER IF EXISTS window_inventory_link_insert;
                 DROP TRIGGER IF EXISTS window_inventory_link_delete;
                 DROP TRIGGER IF EXISTS window_inventory_link_update;
                 DROP VIEW IF EXISTS code_mode_nested_tool_usage;
                 DROP VIEW IF EXISTS code_mode_action_traces;
                 PRAGMA user_version = {ZXCZ_SCHEMA_USER_VERSION};"
            ))
            .context("drop retired triggers/views and update PRAGMA user_version")?;
        }
        tx.commit()
            .context("commit zxcz schema version migration")?;
        Ok(())
    }
}

fn validate_core_table_schemas(conn: &Connection) -> anyhow::Result<()> {
    const REQUIRED_COLUMNS: &[(&str, &[&str])] = &[
        (
            "users",
            &[
                "id",
                "username",
                "created_at",
                "disabled",
                "display_name",
                "role",
                "disabled_at",
                "updated_at",
            ],
        ),
        (
            "api_keys",
            &[
                "id",
                "user_id",
                "name",
                "key_hash",
                "key_prefix",
                "created_at",
                "last_used_at",
                "revoked_at",
                "scopes",
                "expires_at",
                "kind",
                "allowed_client_id",
            ],
        ),
        (
            "wc_job_receipts",
            &[
                "job_id",
                "client_id",
                "runner_instance_id",
                "auth_kind",
                "auth_partition",
                "owner_at_admission",
                "kind",
                "snapshot",
                "terminal_observed_at",
                "expires_at",
            ],
        ),
        (
            "action_events",
            &[
                "event_id",
                "session_id",
                "started_at",
                "ended_at",
                "duration_ms",
                "endpoint",
                "operation",
                "action_name",
                "project",
                "principal_kind",
                "principal_user_id",
                "oauth_client_id",
                "status",
                "http_status",
                "error_summary",
                "warning_summary",
                "changed_files_json",
                "ids_json",
                "summary_json",
                "request_bytes",
                "response_bytes",
            ],
        ),
    ];

    for &(table, required) in REQUIRED_COLUMNS {
        let table_exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )?;
        if !table_exists {
            continue;
        }
        let columns = table_columns(conn, table)?;
        for &required_column in required {
            if !columns
                .iter()
                .any(|column| column.as_str() == required_column)
            {
                anyhow::bail!(
                    "unsupported or corrupted {table} schema: missing required column {required_column}"
                );
            }
        }
    }
    Ok(())
}

fn create_pre_zxcz_backup(conn: &Connection, db_path: &Path) -> anyhow::Result<PathBuf> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .context("create parent directory for pre-zxcz database backup")?;
        }
    }
    let unix_ts = chrono::Utc::now().timestamp();
    let mut tmp_os = std::ffi::OsString::from(db_path.as_os_str());
    tmp_os.push(format!(
        ".pre-zxcz-{unix_ts}.{}.bak.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let tmp_path = PathBuf::from(tmp_os);

    #[cfg(unix)]
    let restricted_mode = {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(db_path).with_context(|| {
            format!("read source database permissions for {}", db_path.display())
        })?;
        match meta.permissions().mode() & 0o600 {
            0 => 0o600,
            owner_bits => owner_bits,
        }
    };

    // Pre-create the temporary backup file with restrictive owner-only mode before
    // handing it to SQLite so credentials/audit data are never exposed via umask.
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let tmp_file = open_opts
        .open(&tmp_path)
        .with_context(|| format!("create temporary pre-zxcz backup {}", tmp_path.display()))?;
    drop(tmp_file);

    let backup_result = (|| -> anyhow::Result<()> {
        let mut dst_conn = Connection::open(&tmp_path)
            .with_context(|| format!("open temporary pre-zxcz backup {}", tmp_path.display()))?;
        rusqlite::backup::Backup::new(conn, &mut dst_conn)
            .context("initialize SQLite online backup")?
            .run_to_completion(128, std::time::Duration::from_millis(0), None)
            .context("run SQLite online backup")?;
        dst_conn
            .execute_batch("PRAGMA synchronous = FULL;")
            .context("flush SQLite online backup")?;
        dst_conn
            .close()
            .map_err(|(_, err)| err)
            .context("close temporary pre-zxcz backup")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(restricted_mode))
                .with_context(|| {
                format!(
                    "set restrictive permissions on pre-zxcz backup {}",
                    tmp_path.display()
                )
            })?;
        }
        Ok(())
    })();

    if let Err(err) = backup_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    let persist_result = persist_unique_backup_file(&tmp_path, db_path, unix_ts);
    if persist_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    persist_result
}

fn persist_unique_backup_file(
    tmp_path: &Path,
    db_path: &Path,
    unix_ts: i64,
) -> anyhow::Result<PathBuf> {
    let base = db_path.as_os_str();
    let candidate = |suffix: Option<u32>| -> PathBuf {
        let mut os = std::ffi::OsString::from(base);
        match suffix {
            None => os.push(format!(".pre-zxcz-{unix_ts}.bak")),
            Some(n) => os.push(format!(".pre-zxcz-{unix_ts}-{n}.bak")),
        }
        PathBuf::from(os)
    };

    for index in 0..=10_000u32 {
        let final_path = candidate(if index == 0 { None } else { Some(index) });
        match std::fs::hard_link(tmp_path, &final_path) {
            Ok(()) => {
                let _ = std::fs::remove_file(tmp_path);
                return Ok(final_path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
                if final_path.exists() {
                    continue;
                }
                std::fs::rename(tmp_path, &final_path).with_context(|| {
                    format!("rename pre-zxcz backup to {}", final_path.display())
                })?;
                return Ok(final_path);
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("persist pre-zxcz backup to {}", final_path.display())
                });
            }
        }
    }
    anyhow::bail!("exhausted pre-zxcz backup filename candidates")
}

fn table_columns(conn: &Connection, table: &str) -> anyhow::Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", table))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for row in rows {
        cols.push(row?);
    }
    Ok(cols)
}

#[cfg(test)]
#[path = "schema_compatibility_tests.rs"]
mod schema_compatibility_tests;

#[cfg(test)]
mod action_event_window_migration_tests {
    use super::*;

    #[test]
    fn legacy_action_events_upgrade_additively_and_remain_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("legacy-window-audit.db");
        drop(Database::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 DROP TABLE action_events;
                 CREATE TABLE action_events (
                    event_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    ended_at INTEGER NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    endpoint TEXT NOT NULL,
                    operation TEXT,
                    action_name TEXT NOT NULL,
                    project TEXT,
                    principal_kind TEXT,
                    principal_user_id TEXT,
                    oauth_client_id TEXT,
                    status TEXT NOT NULL,
                    http_status INTEGER,
                    error_summary TEXT,
                    warning_summary TEXT,
                    changed_files_json TEXT NOT NULL,
                    ids_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    request_bytes INTEGER,
                    response_bytes INTEGER
                 );
                 INSERT INTO action_events (
                    event_id, session_id, started_at, ended_at, duration_ms,
                    endpoint, operation, action_name, status,
                    changed_files_json, ids_json, summary_json
                 ) VALUES (
                    'legacy-event', 'legacy-session', 10, 11, 1000,
                    '/mcp', 'read_files', 'toolsCall', 'success',
                    '[]', '{}', '{}'
                 );",
            )
            .unwrap();
        }

        let db = Database::open(&path).unwrap();
        let rows = db.list_action_events("legacy-session", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_id, "legacy-event");
        assert!(rows[0].client_window_key.is_none());
        assert!(rows[0].client_window_source.is_none());
        assert!(rows[0].server_trace_id.is_none());
        assert!(!rows[0].window_meaningful);
        assert!(rows[0].recorder_gap_session_id.is_none());
        {
            let conn = db.conn_for_tests();
            let columns = table_columns(&conn, "action_events").unwrap();
            for expected in [
                "client_window_key",
                "client_window_source",
                "server_trace_id",
                "principal_correlation_kind",
                "principal_correlation_id",
                "window_started_at_ms",
                "window_ended_at_ms",
                "window_meaningful",
                "recorder_gap_session_id",
            ] {
                assert!(
                    columns.iter().any(|column| column == expected),
                    "{expected}"
                );
            }
        }
        drop(db);

        let reopened = Database::open(&path).unwrap();
        assert_eq!(
            reopened
                .list_action_events("legacy-session", 10)
                .unwrap()
                .len(),
            1,
            "migration must be idempotent and preserve legacy audit rows"
        );
    }
}
