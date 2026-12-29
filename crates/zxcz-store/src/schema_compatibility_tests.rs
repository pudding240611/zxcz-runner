use super::{Database, ZXCZ_SCHEMA_USER_VERSION};
use crate::models::{ActionEventRecord, ActionSessionRecord, ApiKeyRecord, UserRecord};
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn list_pre_zxcz_backups(dir: &Path, db_file_name: &str) -> Vec<PathBuf> {
    let prefix = format!("{db_file_name}.pre-zxcz-");
    let mut backups: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".bak"))
        })
        .collect();
    backups.sort();
    backups
}

fn list_sqlite_objects(conn: &Connection, object_type: &str) -> BTreeSet<String> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = ?1 AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    stmt.query_map([object_type], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<BTreeSet<_>>>()
        .unwrap()
}

fn read_user_version(conn: &Connection) -> i32 {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap()
}

fn sample_action_event(event_id: &str, session_id: &str) -> ActionEventRecord {
    ActionEventRecord {
        event_id: event_id.to_string(),
        session_id: session_id.to_string(),
        started_at: 100,
        ended_at: 101,
        duration_ms: 1000,
        endpoint: "/mcp".to_string(),
        operation: Some("read_files".to_string()),
        action_name: "toolsCall".to_string(),
        project: Some("demo".to_string()),
        principal_kind: Some("api_key".to_string()),
        principal_user_id: Some("u-1".to_string()),
        oauth_client_id: None,
        status: "success".to_string(),
        http_status: Some(200),
        error_summary: None,
        warning_summary: None,
        changed_files_json: "[]".to_string(),
        ids_json: "{}".to_string(),
        summary_json: "{}".to_string(),
        request_bytes: Some(128),
        response_bytes: Some(256),
        client_window_key: Some("win-key-1".to_string()),
        client_window_source: Some("cli".to_string()),
        server_trace_id: Some("trace-1".to_string()),
        principal_correlation_kind: None,
        principal_correlation_id: None,
        window_started_at_ms: Some(100_000),
        window_ended_at_ms: Some(101_000),
        request_observed_at_ms: Some(100_000),
        response_handed_at_ms: Some(101_000),
        window_transition_kind: Some("serial".to_string()),
        response_streaming: Some(false),
        window_continuity_eligible: Some(true),
        window_meaningful: true,
        recorder_gap_session_id: None,
    }
}

#[test]
fn fresh_database_sets_user_version_creates_no_backup_and_excludes_retired_tables() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("webcodex.db");
    let db = Database::open(&path).unwrap();

    assert!(
        list_pre_zxcz_backups(temp.path(), "webcodex.db").is_empty(),
        "fresh database must not create a pre-zxcz backup"
    );

    {
        let conn = db.conn_for_tests();
        assert_eq!(read_user_version(&conn), ZXCZ_SCHEMA_USER_VERSION);
        let tables = list_sqlite_objects(&conn, "table");
        for retired_prefix in ["oauth_", "wc_agent_", "window_"] {
            assert!(
                !tables.iter().any(|name| name.starts_with(retired_prefix)),
                "fresh database must not contain {retired_prefix}* tables: {tables:?}"
            );
        }
        for retired_fragment in ["goals", "memories", "action_event_workflow_links"] {
            assert!(
                !tables.iter().any(|name| name.contains(retired_fragment)),
                "fresh database must not contain {retired_fragment} table: {tables:?}"
            );
        }
        assert!(list_sqlite_objects(&conn, "trigger").is_empty());
        assert!(list_sqlite_objects(&conn, "view").is_empty());
    }

    // Core retained domains (accounts, action_events, wc_execution_admissions) work cleanly.
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: 10,
        disabled: 0,
        display_name: None,
        role: "admin".to_string(),
        disabled_at: None,
        updated_at: Some(10),
    })
    .unwrap();
    assert!(db.get_user_by_username("alice").unwrap().is_some());

    db.insert_action_session(&ActionSessionRecord {
        session_id: "sess-1".to_string(),
        title: None,
        note: None,
        status: "open".to_string(),
        created_at: 10,
        updated_at: 10,
        closed_at: None,
        first_event_at: None,
        last_event_at: None,
        total_actions: 0,
        success_count: 0,
        failed_count: 0,
        timeout_or_unknown_count: 0,
        warning_count: 0,
        total_duration_ms: 0,
        changed_files_count: 0,
        job_ids_count: 0,
    })
    .unwrap();
    db.append_action_event_and_update_session(
        &sample_action_event("evt-1", "sess-1"),
        1,
        0,
        0,
        0,
        1000,
        0,
        0,
    )
    .unwrap();
    assert_eq!(db.list_action_events("sess-1", 10).unwrap().len(), 1);

    let seq = db
        .admit_execution_request("principal-1", "proj-1", "req-1", None, "fp-1", 1_000)
        .unwrap()
        .unwrap();
    assert_eq!(seq, 1);
}

#[test]
fn simulated_v051_upgrade_backs_up_cleanly_drops_triggers_and_views_and_preserves_rows() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("webcodex.db");

    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "
            PRAGMA user_version = 0;

            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                display_name TEXT,
                role TEXT NOT NULL DEFAULT 'user',
                disabled_at INTEGER,
                updated_at INTEGER
            );
            CREATE TABLE api_keys (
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
            CREATE TABLE oauth_clients (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL UNIQUE,
                client_secret_hash TEXT NOT NULL,
                name TEXT NOT NULL,
                owner_user_id TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE action_sessions (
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
                response_streaming INTEGER,
                window_continuity_eligible INTEGER,
                window_meaningful INTEGER NOT NULL DEFAULT 0,
                recorder_gap_session_id TEXT,
                FOREIGN KEY(session_id) REFERENCES action_sessions(session_id)
            );
            CREATE TABLE action_event_workflow_links (
                event_id TEXT NOT NULL,
                workflow_session_id TEXT NOT NULL,
                workflow_session_relation TEXT NOT NULL,
                project TEXT,
                linked_at_ms INTEGER NOT NULL,
                PRIMARY KEY(event_id, workflow_session_id, workflow_session_relation)
            );
            CREATE TABLE window_inventory_dirty (window_key TEXT PRIMARY KEY) WITHOUT ROWID;

            CREATE TRIGGER window_inventory_event_insert AFTER INSERT ON action_events
            WHEN NEW.client_window_key IS NOT NULL BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty VALUES(NEW.client_window_key);
            END;
            CREATE TRIGGER window_inventory_event_delete AFTER DELETE ON action_events
            WHEN OLD.client_window_key IS NOT NULL BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty VALUES(OLD.client_window_key);
            END;
            CREATE TRIGGER window_inventory_event_update AFTER UPDATE ON action_events BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty SELECT OLD.client_window_key WHERE OLD.client_window_key IS NOT NULL;
                INSERT OR IGNORE INTO window_inventory_dirty SELECT NEW.client_window_key WHERE NEW.client_window_key IS NOT NULL;
            END;
            CREATE TRIGGER window_inventory_link_insert AFTER INSERT ON action_event_workflow_links BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty SELECT client_window_key FROM action_events WHERE event_id=NEW.event_id AND client_window_key IS NOT NULL;
            END;
            CREATE TRIGGER window_inventory_link_delete AFTER DELETE ON action_event_workflow_links BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty SELECT client_window_key FROM action_events WHERE event_id=OLD.event_id AND client_window_key IS NOT NULL;
            END;
            CREATE TRIGGER window_inventory_link_update AFTER UPDATE ON action_event_workflow_links BEGIN
                INSERT OR IGNORE INTO window_inventory_dirty SELECT client_window_key FROM action_events WHERE event_id IN (OLD.event_id, NEW.event_id) AND client_window_key IS NOT NULL;
            END;

            CREATE VIEW code_mode_action_traces AS
            SELECT event_id, session_id AS action_session_id, started_at, operation, project, status,
                   json_extract(summary_json, '$.code_mode_composition.nested_tool_counts') AS nested_tool_counts_json
            FROM action_events;

            CREATE VIEW code_mode_nested_tool_usage AS
            SELECT event_id, action_session_id, started_at, operation, project, status
            FROM code_mode_action_traces;

            INSERT INTO users (id, username, created_at, disabled, role)
            VALUES ('u-legacy', 'alice', 100, 0, 'admin');
            INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, created_at, scopes, kind)
            VALUES ('k-legacy', 'u-legacy', 'main', 'hash-legacy-key', 'wc_pat_leg', 100, 'runtime:read', 'user');
            INSERT INTO oauth_clients (id, client_id, client_secret_hash, name, owner_user_id, created_at)
            VALUES ('oc-legacy', 'wc_client_legacy', 'secret-hash', 'legacy app', 'u-legacy', 100);
            INSERT INTO action_sessions (session_id, status, created_at, updated_at, total_actions, success_count)
            VALUES ('sess-legacy', 'open', 100, 100, 1, 1);
            INSERT INTO action_events (
                event_id, session_id, started_at, ended_at, duration_ms, endpoint,
                operation, action_name, project, principal_kind, principal_user_id,
                oauth_client_id, status, http_status, changed_files_json, ids_json,
                summary_json, client_window_key, client_window_source, window_meaningful
            ) VALUES (
                'evt-legacy', 'sess-legacy', 100, 101, 1000, '/mcp',
                'read_files', 'toolsCall', 'demo', 'oauth2', 'u-legacy',
                'wc_client_legacy', 'success', 200, '[]', '{}',
                '{}', 'win-legacy', 'openai-session', 1
            );
            ",
        )
        .unwrap();
    }

    let db = Database::open(&path).unwrap();

    // 1. Exactly one online backup was created with user_version == 0 and intact triggers/tables.
    let backups = list_pre_zxcz_backups(temp.path(), "webcodex.db");
    assert_eq!(backups.len(), 1, "expected 1 backup, found {backups:?}");
    {
        let bak_conn = Connection::open(&backups[0]).unwrap();
        assert_eq!(read_user_version(&bak_conn), 0);
        let bak_triggers = list_sqlite_objects(&bak_conn, "trigger");
        assert_eq!(bak_triggers.len(), 6, "backup must preserve all 6 triggers");
        let bak_views = list_sqlite_objects(&bak_conn, "view");
        assert!(bak_views.contains("code_mode_action_traces"));
        assert!(bak_views.contains("code_mode_nested_tool_usage"));
        let bak_tables = list_sqlite_objects(&bak_conn, "table");
        assert!(bak_tables.contains("oauth_clients"));
        assert!(bak_tables.contains("window_inventory_dirty"));
        let legacy_user: String = bak_conn
            .query_row(
                "SELECT username FROM users WHERE id = 'u-legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_user, "alice");
    }

    // 2. Live DB upgraded to user_version == 1001, dropped all 6 triggers & 2 views,
    //    and retained legacy tables non-destructively.
    {
        let conn = db.conn_for_tests();
        assert_eq!(read_user_version(&conn), ZXCZ_SCHEMA_USER_VERSION);
        assert!(
            list_sqlite_objects(&conn, "trigger").is_empty(),
            "all 6 window_inventory triggers must be dropped"
        );
        assert!(
            list_sqlite_objects(&conn, "view").is_empty(),
            "both code_mode_* views must be dropped"
        );
        let live_tables = list_sqlite_objects(&conn, "table");
        assert!(
            live_tables.contains("oauth_clients"),
            "migration must not destructively drop legacy tables"
        );
    }

    // 3. Existing rows survive and new action_events append cleanly without trigger failures.
    assert_eq!(
        db.get_user_by_id("u-legacy").unwrap().unwrap().username,
        "alice"
    );
    let key: ApiKeyRecord = db.get_api_key_by_hash("hash-legacy-key").unwrap().unwrap();
    assert_eq!(key.id, "k-legacy");
    let legacy_events = db.list_action_events("sess-legacy", 10).unwrap();
    assert_eq!(legacy_events.len(), 1);
    assert_eq!(
        legacy_events[0].oauth_client_id.as_deref(),
        Some("wc_client_legacy")
    );

    // Dropping window_inventory_dirty proves no stale trigger references it on insert.
    db.conn_for_tests()
        .execute("DROP TABLE window_inventory_dirty", [])
        .unwrap();
    db.append_action_event_and_update_session(
        &sample_action_event("evt-post-upgrade", "sess-legacy"),
        1,
        0,
        0,
        0,
        1000,
        0,
        0,
    )
    .unwrap();
    assert_eq!(db.list_action_events("sess-legacy", 10).unwrap().len(), 2);

    // 4. Re-opening an already-migrated DB is idempotent and does not create another backup.
    drop(db);
    for _ in 0..2 {
        let reopened = Database::open(&path).unwrap();
        assert_eq!(
            read_user_version(&reopened.conn_for_tests()),
            ZXCZ_SCHEMA_USER_VERSION
        );
        assert_eq!(
            list_pre_zxcz_backups(temp.path(), "webcodex.db").len(),
            1,
            "re-opening a migrated database must not create additional backups"
        );
        assert_eq!(
            reopened
                .list_action_events("sess-legacy", 10)
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn corrupted_core_tables_fail_closed_before_backup_wal_or_user_version_write() {
    for (table, schema_sql) in [
        ("users", "CREATE TABLE users (id TEXT PRIMARY KEY);"),
        ("api_keys", "CREATE TABLE api_keys (id TEXT PRIMARY KEY);"),
        (
            "wc_job_receipts",
            "CREATE TABLE wc_job_receipts (job_id TEXT PRIMARY KEY);",
        ),
        (
            "action_events",
            "CREATE TABLE action_events (event_id TEXT PRIMARY KEY);",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("corrupted.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(schema_sql).unwrap();
        }
        let before = std::fs::read(&path).unwrap();

        let err = Database::open(&path)
            .err()
            .unwrap_or_else(|| panic!("corrupted {table} table must fail closed"));
        assert!(
            err.to_string()
                .contains(&format!("unsupported or corrupted {table} schema")),
            "unexpected error for {table}: {err}"
        );
        assert!(
            list_pre_zxcz_backups(temp.path(), "corrupted.db").is_empty(),
            "corrupted {table} must fail before creating any backup"
        );
        assert!(
            !temp.path().join("corrupted.db-wal").exists(),
            "corrupted {table} must fail before enabling WAL"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "corrupted {table} database must remain byte-for-byte untouched"
        );
        let check_conn = Connection::open(&path).unwrap();
        assert_eq!(
            read_user_version(&check_conn),
            0,
            "corrupted {table} must not set user_version"
        );
    }
}

#[test]
fn future_and_negative_user_versions_fail_closed_without_backup_or_mutation() {
    for bad_version in [ZXCZ_SCHEMA_USER_VERSION + 1, -1] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("unsupported-version.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE marker (id INTEGER PRIMARY KEY);
                 PRAGMA user_version = {bad_version};"
            ))
            .unwrap();
        }
        let before = std::fs::read(&path).unwrap();

        let err = Database::open(&path)
            .err()
            .unwrap_or_else(|| panic!("user_version={bad_version} must fail closed"));
        assert!(
            err.to_string()
                .contains(&format!("unsupported SQLite user_version {bad_version}")),
            "unexpected error for user_version={bad_version}: {err}"
        );
        assert!(
            list_pre_zxcz_backups(temp.path(), "unsupported-version.db").is_empty(),
            "user_version={bad_version} must fail before creating any backup"
        );
        assert!(
            !temp.path().join("unsupported-version.db-wal").exists(),
            "user_version={bad_version} must fail before enabling WAL"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "user_version={bad_version} database must remain byte-for-byte untouched"
        );
    }
}

#[cfg(unix)]
#[test]
fn pre_zxcz_backup_preserves_restrictive_owner_permissions() {
    use std::os::unix::fs::PermissionsExt;

    for source_mode in [0o600_u32, 0o644_u32] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("webcodex.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE legacy_marker (id INTEGER PRIMARY KEY);")
                .unwrap();
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(source_mode)).unwrap();

        let db = Database::open(&path).unwrap();
        drop(db);

        let backups = list_pre_zxcz_backups(temp.path(), "webcodex.db");
        assert_eq!(backups.len(), 1);
        let backup_mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            backup_mode, 0o600,
            "source_mode={source_mode:o} must produce 0600 backup, got {backup_mode:o}"
        );
    }
}

#[test]
fn legacy_v1001_database_without_admission_scopes_upgrades_in_place_without_data_loss() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("legacy-1001.db");

    // Start from a valid DB, then downgrade PRAGMA user_version to 1001, drop
    // `wc_execution_admission_scopes`, and seed pre-upgrade admission rows +
    // legacy global watermark to simulate an existing v1001 deployment upgrading
    // in place to v1002.
    {
        let db = Database::open(&path).unwrap();
        drop(db);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "
            PRAGMA user_version = 1001;
            DROP TABLE wc_execution_admission_scopes;
            UPDATE wc_execution_admission_meta
               SET next_seq = 12, min_retained_seq = 5
             WHERE singleton_id = 1;
            INSERT INTO wc_execution_admissions (
                principal_partition, project_id, client_request_id,
                admission_seq, request_fingerprint, state, job_id,
                created_at_ms, updated_at_ms
            ) VALUES
                ('p-1', 'proj-alpha', 'req-alpha-1', 10, 'fp-a1', 'job_assigned', 'job-a1', 1000, 1010),
                ('p-1', 'proj-beta',  'req-beta-1',  11, 'fp-b1', 'completed_sync', NULL, 2000, 2020);
            ",
        )
        .unwrap();
        assert_eq!(read_user_version(&conn), 1001);
        assert!(
            !list_sqlite_objects(&conn, "table").contains("wc_execution_admission_scopes"),
            "fixture must omit wc_execution_admission_scopes before upgrade"
        );
    }

    let db = Database::open(&path).unwrap();
    assert_eq!(
        list_pre_zxcz_backups(temp.path(), "legacy-1001.db").len(),
        1,
        "v1001 -> v1002 migration must create an online backup before bumping user_version"
    );

    // Verify user_version == 1002, table created, both scopes backfilled with
    // legacy global min_retained_seq=5, and existing admission rows preserved verbatim.
    {
        let conn = db.conn_for_tests();
        assert_eq!(read_user_version(&conn), ZXCZ_SCHEMA_USER_VERSION);
        assert!(list_sqlite_objects(&conn, "table").contains("wc_execution_admission_scopes"));
        let mut stmt = conn
            .prepare(
                "SELECT principal_partition, project_id, min_retained_seq, updated_at_ms
                 FROM wc_execution_admission_scopes
                 ORDER BY project_id ASC",
            )
            .unwrap();
        let rows: Vec<(String, String, i64, i64)> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("p-1".to_string(), "proj-alpha".to_string(), 5, 1010),
                ("p-1".to_string(), "proj-beta".to_string(), 5, 2020),
            ]
        );
    }

    let alpha = db
        .lookup_execution_admission("p-1", "proj-alpha", "req-alpha-1")
        .unwrap()
        .expect("proj-alpha row preserved");
    assert_eq!(alpha.state, "job_assigned");
    assert_eq!(alpha.job_id.as_deref(), Some("job-a1"));
    assert_eq!(alpha.admission_seq, 10);

    let beta = db
        .lookup_execution_admission("p-1", "proj-beta", "req-beta-1")
        .unwrap()
        .expect("proj-beta row preserved");
    assert_eq!(beta.state, "completed_sync");
    assert_eq!(beta.admission_seq, 11);

    // Legacy pre-upgrade watermark (5) is strictly respected (fail-closed for seq < 5),
    // while seq >= 5 fences cleanly as fenced_not_admitted.
    let stale_fence = db
        .fence_execution_requests("p-1", "proj-beta", &[("missing-old".to_string(), 4)], 3000)
        .unwrap();
    assert_eq!(stale_fence.min_retained_seq, 5);
    assert_eq!(stale_fence.items[0].status, "evicted_unknown");

    let fresh_fence = db
        .fence_execution_requests(
            "p-1",
            "proj-beta",
            &[("missing-fresh".to_string(), 5)],
            3001,
        )
        .unwrap();
    assert_eq!(fresh_fence.min_retained_seq, 5);
    assert_eq!(fresh_fence.items[0].status, "fenced_not_admitted");
}

#[test]
fn legacy_v1001_fully_evicted_project_b_still_fails_closed_after_v1002_upgrade() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("legacy-1001-evicted-b.db");

    {
        let db = Database::open(&path).unwrap();
        drop(db);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "
            PRAGMA user_version = 1001;
            DROP TABLE wc_execution_admission_scopes;
            DELETE FROM wc_execution_admissions;
            UPDATE wc_execution_admission_meta
               SET next_seq = 6000, min_retained_seq = 5000
             WHERE singleton_id = 1;
            INSERT INTO wc_execution_admissions (
                principal_partition, project_id, client_request_id,
                admission_seq, request_fingerprint, state, job_id,
                created_at_ms, updated_at_ms
            ) VALUES
                ('p-1', 'proj-a', 'req-a-5500', 5500, 'fp-a', 'completed_sync', NULL, 5500, 5500);
            ",
        )
        .unwrap();
    }

    let db = Database::open(&path).unwrap();
    {
        let conn = db.conn_for_tests();
        assert_eq!(read_user_version(&conn), ZXCZ_SCHEMA_USER_VERSION);
        let proj_b_scope_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes
                 WHERE principal_partition = 'p-1' AND project_id = 'proj-b'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            proj_b_scope_rows, 0,
            "proj-b had no surviving rows in v1001 so no scope row exists immediately after upgrade"
        );
    }

    // Querying proj-b with sent_after_seq = 100 (< legacy global min_retained_seq 5000)
    // MUST still fail closed as evicted_unknown.
    let outcome = db
        .fence_execution_requests("p-1", "proj-b", &[("proj-b-old".to_string(), 100)], 9000)
        .unwrap();
    assert_eq!(outcome.min_retained_seq, 5000);
    assert_eq!(outcome.items.len(), 1);
    assert_eq!(outcome.items[0].status, "evicted_unknown");
}

#[test]
fn legacy_v1001_with_excess_scopes_prunes_immediately_on_open_and_preserves_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("legacy-1001-excess-scopes.db");
    let total_scopes = crate::MAX_RETAINED_ADMISSION_SCOPES + 6;

    {
        let db = Database::open(&path).unwrap();
        drop(db);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "
            PRAGMA user_version = 1001;
            DROP TABLE wc_execution_admission_scopes;
            DELETE FROM wc_execution_admissions;
            ",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute(
            "UPDATE wc_execution_admission_meta
                SET next_seq = ?1, min_retained_seq = 0
              WHERE singleton_id = 1",
            rusqlite::params![total_scopes],
        )
        .unwrap();
        for idx in 1..=total_scopes {
            tx.execute(
                "INSERT INTO wc_execution_admissions (
                    principal_partition, project_id, client_request_id,
                    admission_seq, request_fingerprint, state, job_id,
                    created_at_ms, updated_at_ms
                 ) VALUES ('p-1', ?1, ?2, ?3, 'fp', 'completed_sync', NULL, ?4, ?4)",
                rusqlite::params![
                    format!("proj-{idx:04}"),
                    format!("req-{idx:04}"),
                    idx,
                    1_000 + idx,
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    let db = Database::open(&path).unwrap();
    {
        let conn = db.conn_for_tests();
        assert_eq!(read_user_version(&conn), ZXCZ_SCHEMA_USER_VERSION);
        let scope_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            scope_count,
            crate::MAX_RETAINED_ADMISSION_SCOPES,
            "open-time migration must immediately converge scopes to MAX_RETAINED_ADMISSION_SCOPES"
        );
        let untracked_floor: i64 = conn
            .query_row(
                "SELECT min_retained_seq FROM wc_execution_admission_meta WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            untracked_floor >= 7,
            "pruning oldest 6 scopes (seqs 1..=6) must advance untracked floor >= 7, got {untracked_floor}"
        );
    }

    // Oldest pruned scope proj-0001 fails closed as evicted_unknown, while retained
    // scope proj-1030 keeps its own watermark (0) and fences cleanly.
    let pruned = db
        .fence_execution_requests("p-1", "proj-0001", &[("req-0001".to_string(), 0)], 9_000)
        .unwrap();
    assert_eq!(pruned.items[0].status, "evicted_unknown");

    let retained = db
        .fence_execution_requests(
            "p-1",
            &format!("proj-{total_scopes:04}"),
            &[("fresh-missing".to_string(), 0)],
            9_001,
        )
        .unwrap();
    assert_eq!(retained.min_retained_seq, 0);
    assert_eq!(retained.items[0].status, "fenced_not_admitted");
}
