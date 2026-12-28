#![allow(clippy::all)]

#[path = "sqlite_runtime_tests.rs"]
mod sqlite_runtime_tests;

use super::*;
use crate::connection_observation::{
    StoreConnectionObserver, STORE_CONNECTION_ACQUISITIONS_TOTAL, STORE_CONNECTION_HOLD_SECONDS,
    STORE_CONNECTION_LOCK_WAIT_SECONDS,
};
use crate::models::{AccountCredentialRecord, ApiKeyRecord, PairingCodeRecord, UserRecord};
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn pairing_capability_migration_preserves_old_codes_without_granting_scopes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-pairing.sqlite");
    let expires_at = chrono::Utc::now().timestamp() + 3600;
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("
            CREATE TABLE pairing_codes (
                id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, user_id TEXT NOT NULL,
                username TEXT NOT NULL, client_id TEXT NOT NULL, created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL, used_at INTEGER, user_token_name TEXT, agent_token_name TEXT
            );
        ").unwrap();
        // Startup legitimately prunes expired codes; keep this legacy code live
        // so the test isolates migration rather than expiry cleanup.
        conn.execute(
            "INSERT INTO pairing_codes VALUES ('old-code','old-hash','owner','alice','mini',1,?1,NULL,NULL,NULL)",
            rusqlite::params![expires_at],
        ).unwrap();
    }
    // Opening twice also verifies that repeated initialization does not reset a
    // grant or recreate the schema column. Previously issued codes stay false.
    for _ in 0..2 {
        let db = Database::open(&path).unwrap();
        let old = db.get_pairing_code_by_hash("old-hash").unwrap().unwrap();
        assert!(!old.runner_capabilities);
        assert_eq!(old.client_id, "mini");
        assert_eq!(old.expires_at, expires_at);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordedConnectionObservation {
    Acquisition(StoreDomain, Duration),
    Hold(StoreDomain, Duration),
}

#[derive(Default)]
struct RecordingConnectionObserver {
    observations: std::sync::Mutex<Vec<RecordedConnectionObservation>>,
}

impl RecordingConnectionObserver {
    fn snapshot(&self) -> Vec<RecordedConnectionObservation> {
        self.observations.lock().unwrap().clone()
    }
}

impl StoreConnectionObserver for RecordingConnectionObserver {
    fn record_acquisition(&self, domain: StoreDomain, wait: Duration) {
        self.observations
            .lock()
            .unwrap()
            .push(RecordedConnectionObservation::Acquisition(domain, wait));
    }

    fn record_hold(&self, domain: StoreDomain, hold: Duration) {
        self.observations
            .lock()
            .unwrap()
            .push(RecordedConnectionObservation::Hold(domain, hold));
    }
}

struct PanickingConnectionObserver;

impl StoreConnectionObserver for PanickingConnectionObserver {
    fn record_acquisition(&self, _domain: StoreDomain, _wait: Duration) {
        panic!("injected acquisition observer panic");
    }

    fn record_hold(&self, _domain: StoreDomain, _hold: Duration) {
        panic!("injected hold observer panic");
    }
}

#[test]
fn store_connection_domains_and_metric_names_are_closed_and_stable() {
    let domains = StoreDomain::ALL.map(StoreDomain::as_str);
    assert_eq!(
        domains,
        [
            "accounts",
            "activity",
            "admin_project_lifecycle",
            "audit",
            "core",
            "job_receipts",
            "project_reference",
            "schema",
        ]
    );
    assert_eq!(
        domains.iter().copied().collect::<HashSet<_>>().len(),
        domains.len()
    );
    assert_eq!(
        STORE_CONNECTION_ACQUISITIONS_TOTAL,
        "store_connection_acquisitions_total"
    );
    assert_eq!(
        STORE_CONNECTION_LOCK_WAIT_SECONDS,
        "store_connection_lock_wait_seconds"
    );
    assert_eq!(
        STORE_CONNECTION_HOLD_SECONDS,
        "store_connection_hold_seconds"
    );
}

#[test]
fn observed_connection_guard_records_wait_and_hold_and_preserves_mutable_transactions() {
    let tmp = tempfile::tempdir().unwrap();
    let mut db = Database::open(&tmp.path().join("observed-connection.db")).unwrap();
    let observer = Arc::new(RecordingConnectionObserver::default());
    db.connection_observer = observer.clone();

    {
        let mut conn = db.lock_connection(StoreDomain::Audit);
        let tx = conn.transaction().unwrap();
        assert_eq!(
            tx.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        tx.commit().unwrap();
    }

    let observations = observer.snapshot();
    assert_eq!(observations.len(), 2);
    assert!(matches!(
        observations[0],
        RecordedConnectionObservation::Acquisition(StoreDomain::Audit, duration)
            if duration >= Duration::ZERO
    ));
    assert!(matches!(
        observations[1],
        RecordedConnectionObservation::Hold(StoreDomain::Audit, duration)
            if duration >= Duration::ZERO
    ));
}

#[test]
fn connection_observer_panics_are_fail_open() {
    let tmp = tempfile::tempdir().unwrap();
    let mut db = Database::open(&tmp.path().join("observer-panic.db")).unwrap();
    db.connection_observer = Arc::new(PanickingConnectionObserver);

    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut conn = db.lock_connection(StoreDomain::Core);
        let tx = conn.transaction().unwrap();
        assert_eq!(
            tx.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        tx.commit().unwrap();
    }));
    assert!(result.is_ok());
}

#[test]
fn connection_mutex_poison_still_panics_at_the_observed_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open(&tmp.path().join("poison.db")).unwrap());
    let poison_target = db.clone();
    assert!(std::thread::spawn(move || {
        let _guard = poison_target.conn.lock().unwrap();
        panic!("poison connection mutex");
    })
    .join()
    .is_err());

    let result = catch_unwind(AssertUnwindSafe(|| {
        let _guard = db.lock_connection(StoreDomain::Core);
    }));
    assert!(result.is_err());
}

#[test]
fn production_store_connection_locks_use_the_observed_boundary() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut direct_database_locks = Vec::new();
    fn collect_direct_database_locks(
        root: &std::path::Path,
        directory: &std::path::Path,
        direct_database_locks: &mut Vec<(String, usize)>,
    ) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                collect_direct_database_locks(root, &path, direct_database_locks);
                continue;
            }
            if path.extension().and_then(|value| value.to_str()) != Some("rs")
                || path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|name| name.ends_with("_tests.rs"))
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let count = text.matches(".conn.lock(").count();
            if count > 0 {
                direct_database_locks.push((
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    count,
                ));
            }
        }
    }
    collect_direct_database_locks(&src, &src, &mut direct_database_locks);
    direct_database_locks.sort();
    assert_eq!(direct_database_locks, vec![("lib.rs".to_string(), 1)]);

    let helper = std::fs::read_to_string(src.join("connection_observation.rs")).unwrap();
    assert_eq!(helper.matches("connection.lock().unwrap()").count(), 1);
    let root = std::fs::read_to_string(src.join("lib.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    assert!(root.contains(
        "pub fn conn_for_tests(&self) -> std::sync::MutexGuard<'_, Connection> {\n        self.conn.lock().unwrap()"
    ));
}

#[test]
fn open_enables_wal_busy_timeout_and_foreign_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("pragma.db")).unwrap();
    let conn = db.conn_for_tests();
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal.to_lowercase(), "wal");
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .unwrap();
    assert_eq!(foreign_keys, 1);
    let busy_timeout: i64 = conn
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy_timeout, 5000);
}

#[test]
fn purge_stale_auth_rows_removes_dead_material_keeps_live() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("purge.db")).unwrap();
    let now = 1_700_000_000;
    let user = UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    };
    db.create_user(&user).unwrap();

    // Live + dead API keys.
    db.insert_api_key(
        &ApiKeyRecord {
            id: "k-live".to_string(),
            user_id: "u-1".to_string(),
            name: "live".to_string(),
            key_prefix: "wc_pat_live".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
            scopes: "runtime:read".to_string(),
            expires_at: None,
            kind: "user".to_string(),
            allowed_client_id: None,
        },
        "hash-live",
    )
    .unwrap();
    db.insert_api_key(
        &ApiKeyRecord {
            id: "k-revoked".to_string(),
            user_id: "u-1".to_string(),
            name: "revoked".to_string(),
            key_prefix: "wc_pat_rev".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: Some(now - 1),
            scopes: "runtime:read".to_string(),
            expires_at: None,
            kind: "user".to_string(),
            allowed_client_id: None,
        },
        "hash-revoked",
    )
    .unwrap();
    db.insert_api_key(
        &ApiKeyRecord {
            id: "k-expired".to_string(),
            user_id: "u-1".to_string(),
            name: "expired".to_string(),
            key_prefix: "wc_pat_exp".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
            scopes: "runtime:read".to_string(),
            expires_at: Some(now - 10),
            kind: "user".to_string(),
            allowed_client_id: None,
        },
        "hash-expired",
    )
    .unwrap();

    // Live + dead pairing codes.
    db.insert_pairing_code(&PairingCodeRecord {
        runner_capabilities: false,
        id: "p-live".to_string(),
        code_hash: "pair-live".to_string(),
        user_id: "u-1".to_string(),
        username: "alice".to_string(),
        client_id: "laptop".to_string(),
        created_at: now,
        expires_at: now + 600,
        used_at: None,
        user_token_name: None,
        agent_token_name: None,
    })
    .unwrap();
    db.insert_pairing_code(&PairingCodeRecord {
        runner_capabilities: false,
        id: "p-dead".to_string(),
        code_hash: "pair-dead".to_string(),
        user_id: "u-1".to_string(),
        username: "alice".to_string(),
        client_id: "laptop".to_string(),
        created_at: now - 1000,
        expires_at: now - 1,
        used_at: None,
        user_token_name: None,
        agent_token_name: None,
    })
    .unwrap();

    // Live + revoked account credentials.
    db.insert_account_credential(
        &AccountCredentialRecord {
            id: "ac-live".to_string(),
            user_id: "u-1".to_string(),
            credential_prefix: "wc_acct_live".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        },
        "acct-hash-live",
    )
    .unwrap();
    db.insert_account_credential(
        &AccountCredentialRecord {
            id: "ac-rev".to_string(),
            user_id: "u-1".to_string(),
            credential_prefix: "wc_acct_rev".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: Some(now - 1),
        },
        "acct-hash-rev",
    )
    .unwrap();

    let deleted = db.purge_stale_auth_rows(now).unwrap();
    assert_eq!(deleted, 4, "expected 4 stale rows purged, got {deleted}");

    assert!(db.get_api_key_by_hash("hash-live").unwrap().is_some());
    assert!(db.get_api_key_by_id("k-revoked").unwrap().is_none());
    assert!(db.get_api_key_by_id("k-expired").unwrap().is_none());
    assert!(db.get_pairing_code_by_hash("pair-live").unwrap().is_some());
    assert!(db.get_pairing_code_by_hash("pair-dead").unwrap().is_none());
    assert!(db
        .get_account_credential_by_hash("acct-hash-live")
        .unwrap()
        .is_some());
    assert_eq!(db.list_account_credentials_by_user("u-1").unwrap().len(), 1);
}

#[test]
fn api_key_records_round_trip_and_revoked_keys_are_ignored() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let user = UserRecord {
        id: "user-1".to_string(),
        username: "alice".to_string(),
        created_at: 10,
        disabled: 0,
        display_name: Some("Alice".to_string()),
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(10),
    };
    db.create_user(&user).unwrap();

    let fetched = db.get_user_by_username("alice").unwrap().unwrap();
    assert_eq!(fetched.id, "user-1");
    assert_eq!(fetched.display_name.as_deref(), Some("Alice"));
    assert_eq!(fetched.role, "user");
    assert!(!fetched.is_disabled());
    assert_eq!(
        db.get_user_by_id("user-1").unwrap().unwrap().username,
        "alice"
    );

    let key = ApiKeyRecord {
        id: "key-1".to_string(),
        user_id: "user-1".to_string(),
        name: "main".to_string(),
        key_prefix: "pk_live".to_string(),
        created_at: 11,
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read project:write".to_string(),
        expires_at: None,
        kind: "user".to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&key, "hash-1").unwrap();
    let fetched_key = db.get_api_key_by_hash("hash-1").unwrap().unwrap();
    assert_eq!(fetched_key.name, "main");
    assert_eq!(
        fetched_key.scopes_vec(),
        vec!["runtime:read".to_string(), "project:write".to_string()]
    );

    db.update_api_key_last_used("key-1", 12).unwrap();
    assert_eq!(
        db.get_api_key_by_hash("hash-1")
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(12)
    );

    let revoked_key = ApiKeyRecord {
        id: "key-2".to_string(),
        name: "revoked".to_string(),
        revoked_at: Some(13),
        ..key
    };
    db.insert_api_key(&revoked_key, "hash-2").unwrap();
    assert!(db.get_api_key_by_hash("hash-2").unwrap().is_none());
    assert_eq!(db.list_api_keys_by_user("user-1").unwrap().len(), 2);
    // revoke_api_key is idempotent and updates the existing row.
    let revoked = db.revoke_api_key("key-1", 99).unwrap().unwrap();
    assert_eq!(revoked.revoked_at, Some(99));
    let revoked_again = db.revoke_api_key("key-1", 100).unwrap().unwrap();
    assert_eq!(
        revoked_again.revoked_at,
        Some(99),
        "idempotent revoke must keep the original timestamp"
    );
}

#[test]
fn list_users_returns_all_users_ordered_by_username() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    for (uname, role) in [("carol", "user"), ("alice", "admin"), ("bob", "user")] {
        db.create_user(&UserRecord {
            id: format!("u-{}", uname),
            username: uname.to_string(),
            created_at: now,
            disabled: 0,
            display_name: None,
            role: role.to_string(),
            disabled_at: None,
            updated_at: Some(now),
        })
        .unwrap();
    }
    let users = db.list_users().unwrap();
    let names: Vec<&str> = users.iter().map(|u| u.username.as_str()).collect();
    assert_eq!(names, vec!["alice", "bob", "carol"]);
    assert_eq!(
        users.iter().find(|u| u.username == "alice").unwrap().role,
        "admin"
    );
}

#[test]
fn set_user_disabled_marks_user_and_blocks_token_lookup_path() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    let disabled = db.set_user_disabled("u-1", true, now).unwrap().unwrap();
    assert!(disabled.is_disabled());
    assert_eq!(disabled.disabled, 1);
    assert_eq!(disabled.disabled_at, Some(now));
    // Re-enabling clears both flags.
    let reenabled = db
        .set_user_disabled("u-1", false, now + 10)
        .unwrap()
        .unwrap();
    assert!(!reenabled.is_disabled());
    assert_eq!(reenabled.disabled, 0);
    assert_eq!(reenabled.disabled_at, None);
}

/// Phase 2 token lifecycle: create stores hash (not plaintext), lookup
/// succeeds, revoked tokens are ignored, expired tokens report expired,
/// disabled-user tokens are rejected at the auth layer, and last_used_at
/// updates. Uses the same SHA-256 hash as the auth middleware.
#[test]
fn phase2_token_lifecycle_hash_revoked_expired_disabled_last_used() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();

    // Create user.
    let user = UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    };
    db.create_user(&user).unwrap();
    // Duplicate username rejected.
    let dup_err = db.create_user(&UserRecord {
        id: "u-2".to_string(),
        ..user.clone()
    });
    assert!(dup_err.is_err(), "duplicate username must be rejected");

    // Create token: store hash, never plaintext.
    let plaintext = "wc_pat_testsecretvalue1234567890";
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    let key_hash = format!("{:x}", hasher.finalize());
    let key = ApiKeyRecord {
        id: "k-1".to_string(),
        user_id: "u-1".to_string(),
        name: "main".to_string(),
        key_prefix: "wc_pat_testse".to_string(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read project:write".to_string(),
        expires_at: None,
        kind: "user".to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&key, &key_hash).unwrap();

    // The stored key_hash must not be the plaintext token.
    let conn = db.conn_for_tests();
    let stored_hash: String = conn
        .query_row(
            "SELECT key_hash FROM api_keys WHERE id = 'k-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_ne!(stored_hash, plaintext);
    assert_eq!(stored_hash, key_hash);
    drop(conn);

    // Lookup succeeds.
    let fetched = db.get_api_key_by_hash(&key_hash).unwrap().unwrap();
    assert_eq!(fetched.name, "main");
    assert_eq!(
        fetched.scopes_vec(),
        vec!["runtime:read".to_string(), "project:write".to_string()]
    );
    assert!(!fetched.is_revoked());
    assert!(!fetched.is_expired(now));

    // last_used_at updates.
    db.update_api_key_last_used("k-1", now + 5).unwrap();
    let fetched = db.get_api_key_by_hash(&key_hash).unwrap().unwrap();
    assert_eq!(fetched.last_used_at, Some(now + 5));

    // Revoked token is ignored by get_api_key_by_hash (returns None).
    db.revoke_api_key("k-1", now + 10).unwrap();
    assert!(db.get_api_key_by_hash(&key_hash).unwrap().is_none());
    // But get_api_key_by_id still returns it (with revoked_at set).
    let revoked = db.get_api_key_by_id("k-1").unwrap().unwrap();
    assert!(revoked.is_revoked());

    // Expired token: a non-revoked token with expires_at in the past
    // reports is_expired true (the auth middleware rejects it).
    let exp_key = ApiKeyRecord {
        id: "k-2".to_string(),
        revoked_at: None,
        expires_at: Some(now - 1),
        ..key.clone()
    };
    db.insert_api_key(&exp_key, "hash-exp").unwrap();
    let fetched = db.get_api_key_by_hash("hash-exp").unwrap().unwrap();
    assert!(fetched.is_expired(now));

    // Disabled-user token: the auth layer checks user.is_disabled(); here
    // we confirm the DB marks the user disabled and the record helper
    // reports it.
    db.set_user_disabled("u-1", true, now).unwrap();
    let disabled_user = db.get_user_by_id("u-1").unwrap().unwrap();
    assert!(disabled_user.is_disabled());
}

/// User API keys default to kind="user", and the model helpers distinguish
/// user vs agent tokens without relying on an older persisted schema.
#[test]
fn api_key_default_user_kind_is_distinct_from_agent_tokens() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    // Construct the canonical default user-key shape directly.
    let key = ApiKeyRecord {
        id: "k-legacy".to_string(),
        user_id: "u-1".to_string(),
        name: "legacy".to_string(),
        key_prefix: "wc_pat_legacy".to_string(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read".to_string(),
        expires_at: None,
        kind: "user".to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&key, "hash-legacy").unwrap();
    let fetched = db.get_api_key_by_hash("hash-legacy").unwrap().unwrap();
    assert!(fetched.is_user_token(), "legacy token must be kind=user");
    assert!(!fetched.is_agent_token());
    assert_eq!(fetched.kind(), "user");
    assert!(fetched.allowed_client_id().is_none());
}

/// Phase 3: agent tokens are stored with kind=agent and allowed_client_id,
/// and the hash (not plaintext) is persisted.
#[test]
fn phase3_agent_token_stored_with_kind_and_allowed_client_id() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    let plaintext = "wc_agent_secretvalue1234567890abcdef";
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    let key_hash = format!("{:x}", hasher.finalize());
    let key = ApiKeyRecord {
        id: "k-agent-1".to_string(),
        user_id: "u-1".to_string(),
        name: "laptop agent".to_string(),
        key_prefix: "wc_agent_secret".to_string(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "agent:register agent:poll agent:result agent:job_update".to_string(),
        expires_at: None,
        kind: "agent".to_string(),
        allowed_client_id: Some("alice-laptop".to_string()),
    };
    db.insert_api_key(&key, &key_hash).unwrap();
    // The stored key_hash must not be the plaintext token.
    let conn = db.conn_for_tests();
    let stored_hash: String = conn
        .query_row(
            "SELECT key_hash FROM api_keys WHERE id = 'k-agent-1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_ne!(stored_hash, plaintext);
    assert_eq!(stored_hash, key_hash);
    // The stored kind and allowed_client_id must match.
    let (stored_kind, stored_cid): (String, Option<String>) = conn
        .query_row(
            "SELECT kind, allowed_client_id FROM api_keys WHERE id = 'k-agent-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    drop(conn);
    assert_eq!(stored_kind, "agent");
    assert_eq!(stored_cid.as_deref(), Some("alice-laptop"));

    // Lookup succeeds and the record reports agent token.
    let fetched = db.get_api_key_by_hash(&key_hash).unwrap().unwrap();
    assert!(fetched.is_agent_token());
    assert!(!fetched.is_user_token());
    assert_eq!(fetched.kind(), "agent");
    assert_eq!(fetched.allowed_client_id(), Some("alice-laptop"));
    assert_eq!(
        fetched.scopes_vec(),
        vec![
            "agent:register".to_string(),
            "agent:poll".to_string(),
            "agent:result".to_string(),
            "agent:job_update".to_string(),
        ]
    );
}

/// Phase 3: revoked/expired/disabled checks apply to agent tokens too.
#[test]
fn phase3_agent_token_revoked_expired_disabled_checks_apply() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    let key = ApiKeyRecord {
        id: "k-agent".to_string(),
        user_id: "u-1".to_string(),
        name: "agent".to_string(),
        key_prefix: "wc_agent_pre".to_string(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "agent:register".to_string(),
        expires_at: None,
        kind: "agent".to_string(),
        allowed_client_id: Some("alice-laptop".to_string()),
    };
    db.insert_api_key(&key, "hash-agent").unwrap();
    // Revoked agent token is ignored by get_api_key_by_hash.
    db.revoke_api_key("k-agent", now + 10).unwrap();
    assert!(db.get_api_key_by_hash("hash-agent").unwrap().is_none());
    // But get_api_key_by_id returns it with revoked_at set.
    let revoked = db.get_api_key_by_id("k-agent").unwrap().unwrap();
    assert!(revoked.is_revoked());
    assert!(revoked.is_agent_token());

    // Expired agent token: is_expired reports true.
    let exp_key = ApiKeyRecord {
        id: "k-agent-exp".to_string(),
        revoked_at: None,
        expires_at: Some(now - 1),
        ..key.clone()
    };
    db.insert_api_key(&exp_key, "hash-agent-exp").unwrap();
    let fetched = db.get_api_key_by_hash("hash-agent-exp").unwrap().unwrap();
    assert!(fetched.is_expired(now));
    assert!(fetched.is_agent_token());

    // Disabled-user agent token: the auth layer checks user.is_disabled();
    // here we confirm the DB marks the user disabled.
    db.set_user_disabled("u-1", true, now).unwrap();
    let disabled_user = db.get_user_by_id("u-1").unwrap().unwrap();
    assert!(disabled_user.is_disabled());
}

/// Phase 3: list_user_tokens (list_api_keys_by_user) returns both user and
/// agent tokens; list_agent_tokens returns only kind=agent.
#[test]
fn phase3_list_agent_tokens_returns_only_kind_agent() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("webcodex.db")).unwrap();
    let now = chrono::Utc::now().timestamp();
    db.create_user(&UserRecord {
        id: "u-1".to_string(),
        username: "alice".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    // One user token, two agent tokens.
    let user_key = ApiKeyRecord {
        id: "k-user".to_string(),
        user_id: "u-1".to_string(),
        name: "user".to_string(),
        key_prefix: "wc_pat_user".to_string(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read".to_string(),
        expires_at: None,
        kind: "user".to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&user_key, "hash-user").unwrap();
    let agent_key_1 = ApiKeyRecord {
        id: "k-agent-1".to_string(),
        name: "agent-1".to_string(),
        key_prefix: "wc_agent_a1".to_string(),
        kind: "agent".to_string(),
        allowed_client_id: Some("laptop".to_string()),
        scopes: "agent:register".to_string(),
        ..user_key.clone()
    };
    db.insert_api_key(&agent_key_1, "hash-agent-1").unwrap();
    let agent_key_2 = ApiKeyRecord {
        id: "k-agent-2".to_string(),
        name: "agent-2".to_string(),
        key_prefix: "wc_agent_a2".to_string(),
        kind: "agent".to_string(),
        allowed_client_id: Some("desktop".to_string()),
        scopes: "agent:poll agent:result".to_string(),
        ..user_key.clone()
    };
    db.insert_api_key(&agent_key_2, "hash-agent-2").unwrap();

    // list_api_keys_by_user returns all 3.
    let all = db.list_api_keys_by_user("u-1").unwrap();
    assert_eq!(all.len(), 3);

    // list_agent_api_keys_by_user returns only the 2 agent tokens.
    let agents = db.list_agent_api_keys_by_user("u-1").unwrap();
    assert_eq!(agents.len(), 2);
    assert!(agents.iter().all(|k| k.is_agent_token()));
    assert!(
        agents.iter().all(|k| k.allowed_client_id.is_some()),
        "agent tokens must have allowed_client_id"
    );
}

#[test]
fn last_used_at_updates_are_floored_to_one_write_per_window() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("last-used.db")).unwrap();
    let now = 1_700_000_000;
    db.create_user(&UserRecord {
        id: "u-last".to_string(),
        username: "lastused".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();
    db.insert_api_key(
        &ApiKeyRecord {
            id: "k-last".to_string(),
            user_id: "u-last".to_string(),
            name: "key".to_string(),
            key_prefix: "wc_pat_last".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
            scopes: "runtime:read".to_string(),
            expires_at: None,
            kind: "user".to_string(),
            allowed_client_id: None,
        },
        "hash-last",
    )
    .unwrap();
    db.insert_account_credential(
        &AccountCredentialRecord {
            id: "ac-last".to_string(),
            user_id: "u-last".to_string(),
            credential_prefix: "wc_acct_last".to_string(),
            created_at: now,
            last_used_at: None,
            revoked_at: None,
        },
        "acct-hash-last",
    )
    .unwrap();

    // First observation writes (NULL -> ts).
    db.update_api_key_last_used("k-last", now).unwrap();
    db.update_account_credential_last_used("ac-last", now)
        .unwrap();
    let key_used = |db: &Database| -> Option<i64> {
        db.get_api_key_by_hash("hash-last")
            .unwrap()
            .and_then(|key| key.last_used_at)
    };
    let acct_used = |db: &Database| -> Option<i64> {
        db.get_account_credential_by_hash("acct-hash-last")
            .unwrap()
            .and_then(|cred| cred.last_used_at)
    };
    assert_eq!(key_used(&db), Some(now));
    assert_eq!(acct_used(&db), Some(now));

    // Inside the floor window the write is skipped entirely.
    db.update_api_key_last_used("k-last", now + 30).unwrap();
    db.update_account_credential_last_used("ac-last", now + 30)
        .unwrap();
    assert_eq!(key_used(&db), Some(now));
    assert_eq!(acct_used(&db), Some(now));

    // Past the floor the value moves again.
    db.update_api_key_last_used("k-last", now + 61).unwrap();
    db.update_account_credential_last_used("ac-last", now + 61)
        .unwrap();
    assert_eq!(key_used(&db), Some(now + 61));
    assert_eq!(acct_used(&db), Some(now + 61));
}

#[test]
fn batched_purge_is_bounded_per_table_and_never_touches_live_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let db = Database::open(&tmp.path().join("purge-batch.db")).unwrap();
    let now = 1_700_000_000;
    db.create_user(&UserRecord {
        id: "u-batch".to_string(),
        username: "batcher".to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: "user".to_string(),
        disabled_at: None,
        updated_at: Some(now),
    })
    .unwrap();

    let pairing_code = |id: &str, hash: &str, expires_at: i64| PairingCodeRecord {
        id: id.to_string(),
        code_hash: hash.to_string(),
        user_id: "u-batch".to_string(),
        username: "batcher".to_string(),
        client_id: "laptop".to_string(),
        created_at: now,
        expires_at,
        used_at: None,
        user_token_name: None,
        agent_token_name: None,
        runner_capabilities: false,
    };
    let api_key = |id: &str, revoked_at: Option<i64>| ApiKeyRecord {
        id: id.to_string(),
        user_id: "u-batch".to_string(),
        name: id.to_string(),
        key_prefix: format!("wc_pat_{id}"),
        created_at: now,
        last_used_at: None,
        revoked_at,
        scopes: "runtime:read".to_string(),
        expires_at: None,
        kind: "user".to_string(),
        allowed_client_id: None,
    };
    db.insert_pairing_code(&pairing_code("p-live", "pair-live", now + 3600))
        .unwrap();
    for index in 0..3 {
        db.insert_pairing_code(&pairing_code(
            &format!("p-exp-{index}"),
            &format!("pair-exp-{index}"),
            now - 1,
        ))
        .unwrap();
    }
    db.insert_api_key(&api_key("k-live", None), "hash-live")
        .unwrap();
    for index in 0..2 {
        db.insert_api_key(
            &api_key(&format!("k-rev-{index}"), Some(now - 1)),
            &format!("hash-rev-{index}"),
        )
        .unwrap();
    }

    // One batch deletes at most one stale row per table.
    assert_eq!(db.purge_stale_auth_rows_batch(now, 1).unwrap(), 2);
    assert!(db.get_pairing_code_by_hash("pair-live").unwrap().is_some());
    assert!(db.get_api_key_by_hash("hash-live").unwrap().is_some());

    // The backlog shrinks over consecutive bounded batches.
    assert_eq!(db.purge_stale_auth_rows_batch(now, 1).unwrap(), 2);
    assert_eq!(db.purge_stale_auth_rows_batch(now, 1).unwrap(), 1);
    assert_eq!(db.purge_stale_auth_rows_batch(now, 1).unwrap(), 0);
    assert_eq!(db.purge_stale_auth_rows_batch(now, 1).unwrap(), 0);

    // Live material survives every batch; the full purge has nothing left.
    assert!(db.get_pairing_code_by_hash("pair-live").unwrap().is_some());
    assert!(db.get_api_key_by_hash("hash-live").unwrap().is_some());
    assert_eq!(db.purge_stale_auth_rows(now).unwrap(), 0);
}
