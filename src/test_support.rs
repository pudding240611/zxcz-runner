//! Shared test-only helpers.
//!
//! Single authoritative home for the `Config` builders, temp-dir `Database`
//! constructor, and DB row seeding that the HTTP/auth test modules previously
//! each carried a byte-identical copy of. Compiled only under `cfg(test)`
//! (see the `mod test_support` declaration in `main.rs`).

use std::path::PathBuf;
use std::sync::Arc;

pub(crate) fn validate_schema_instance_for_test(
    instance: &serde_json::Value,
    schema: &serde_json::Value,
) -> Result<(), String> {
    zxcz_tool_contracts::test_support::validate_schema_instance(instance, schema)
}

/// Create a test temp directory on the Cargo build filesystem.
///
/// Some hardened hosts mount the system temp directory with `noexec`. Tests
/// that intentionally create and execute fake binaries/scripts must not assume
/// `tempfile::tempdir()` is executable. Keep ordinary data-only temp dirs on
/// the system temp filesystem; use this helper only for executable fixtures.
pub(crate) fn executable_tempdir() -> tempfile::TempDir {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("test-executables");
    std::fs::create_dir_all(&root).expect("create executable test temp root");
    tempfile::Builder::new()
        .prefix("webcodex-exec-")
        .tempdir_in(root)
        .expect("create executable test temp dir")
}

thread_local! {
    static TOOL_REQUEST_TRACE_ENV_READ_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Test-only opt-in for reading the process-global tool-request trace env.
///
/// libtest executes tests in parallel within one process. Trace tests still use
/// [`TestEnvGuard`] to serialize env mutation, but unrelated test threads must
/// not observe a temporary `ZXCZ_TOOL_REQUEST_TRACE=full` and start feeding
/// the same bounded global trace writer. Child threads intentionally exercising
/// trace behavior can opt in explicitly with this guard while the parent keeps
/// the canonical env lock held.
pub(crate) struct TestToolRequestTraceEnvReaderGuard;

impl TestToolRequestTraceEnvReaderGuard {
    pub(crate) fn new() -> Self {
        TOOL_REQUEST_TRACE_ENV_READ_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for TestToolRequestTraceEnvReaderGuard {
    fn drop(&mut self) {
        TOOL_REQUEST_TRACE_ENV_READ_DEPTH.with(|depth| {
            let current = depth.get();
            debug_assert!(current > 0, "tool-request trace env reader depth underflow");
            depth.set(current.saturating_sub(1));
        });
    }
}

pub(crate) fn tool_request_trace_env_visible_for_current_thread() -> bool {
    TOOL_REQUEST_TRACE_ENV_READ_DEPTH.with(|depth| depth.get() > 0)
}

/// Panic-safe process-global environment mutation guard for server tests.
///
/// The guard holds the canonical server test env lock for its full lifetime,
/// snapshots each variable only before the first mutation, and restores the
/// original process environment during unwinding as well as ordinary drop.
pub(crate) struct TestEnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: std::collections::BTreeMap<String, Option<std::ffi::OsString>>,
    tool_request_trace_env_reader: Option<TestToolRequestTraceEnvReaderGuard>,
}

impl TestEnvGuard {
    pub(crate) fn new() -> Self {
        Self {
            _lock: crate::admin_cli::TEST_ENV_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            previous: std::collections::BTreeMap::new(),
            tool_request_trace_env_reader: None,
        }
    }

    fn remember(&mut self, name: &str) {
        if name == "ZXCZ_TOOL_REQUEST_TRACE" && self.tool_request_trace_env_reader.is_none() {
            self.tool_request_trace_env_reader = Some(TestToolRequestTraceEnvReaderGuard::new());
        }
        if !self.previous.contains_key(name) {
            self.previous
                .insert(name.to_string(), std::env::var_os(name));
        }
    }

    pub(crate) fn set(&mut self, name: &str, value: impl AsRef<std::ffi::OsStr>) {
        self.remember(name);
        std::env::set_var(name, value);
    }

    pub(crate) fn remove(&mut self, name: &str) {
        self.remember(name);
        std::env::remove_var(name);
    }
}

impl Drop for TestEnvGuard {
    fn drop(&mut self) {
        for (name, value) in &self.previous {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// Minimal `Config` for tests (token sets whether auth is enabled).
pub(crate) fn test_config(token: Option<&str>) -> Arc<crate::Config> {
    Arc::new(crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: token.map(str::to_string),
        max_text_size: 2 * 1024 * 1024,
    })
}

/// Create an empty Database in a temp dir. The TempDir must be kept alive
/// for the lifetime of the returned Database so the sqlite file is not
/// deleted mid-test.
pub(crate) fn test_db() -> (tempfile::TempDir, Arc<crate::Database>) {
    let tmp = tempfile::tempdir().unwrap();
    let db = crate::Database::open(&tmp.path().join("test.db")).unwrap();
    (tmp, Arc::new(db))
}

pub(crate) fn runner_access(auth: &crate::auth::AuthContext) -> zxcz_runner_registry::RunnerAccess {
    crate::runner_http::runner_access_from_auth(Some(auth))
        .expect("authenticated root test context must project to RunnerAccess")
}

/// Upgrade a server-test Runner capability fixture to the current registration
/// contract while preserving caller-selected RegistrationRequired features.
/// Tests that exercise registration rejection should construct their wire
/// capabilities directly instead of using this helper.
pub(crate) fn current_runner_capabilities(
    mut capabilities: crate::runner_protocol::RunnerCapabilities,
) -> crate::runner_protocol::RunnerCapabilities {
    for &capability in crate::runner_protocol::RunnerCapabilityId::all() {
        if capability.is_v2_baseline() {
            capabilities.set(capability, true);
        }
    }
    capabilities
}

/// Ordinary registration with explicit identities and caller-selected optional
/// capabilities. Rejection tests should keep constructing their wire request.
pub(crate) fn runner_registration(
    client_id: &str,
    runner_instance_id: &str,
    capabilities: crate::runner_protocol::RunnerCapabilities,
) -> crate::runner_protocol::RunnerRegisterRequest {
    crate::runner_protocol::RunnerRegisterRequest {
        computer_session_availability: None,
        computer_control_epoch: None,
        process_started_at: None,
        build: None,
        job_concurrency_limit: None,
        job_inventory: None,
        coding_agent_providers: None,
        coding_agent_inventory: None,
        client_id: client_id.to_string(),
        runner_instance_id: runner_instance_id.to_string(),
        runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
        display_name: None,
        owner: None,
        hostname: None,
        host_context: None,
        capabilities: current_runner_capabilities(capabilities),
        policy: None,
    }
}

/// Canonicalize an ordinary unit-test Runner registration to the current
/// generation-2 contract. Protocol-admission tests intentionally bypass this
/// helper so missing/old generations remain observable failures.
pub(crate) fn current_runner_registration(
    mut registration: crate::runner_protocol::RunnerRegisterRequest,
) -> crate::runner_protocol::RunnerRegisterRequest {
    registration.runner_protocol_generation = crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2;
    registration.capabilities = current_runner_capabilities(registration.capabilities);
    registration
}

static TEST_PROJECT_INVENTORY_SEQUENCE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// Publish one authoritative paged project-inventory snapshot for a registered
/// test Runner. Tests must use the same post-registration protocol as production
/// rather than smuggling projects through the retired inline registration field.
pub(crate) async fn apply_project_inventory_snapshot(
    registry: &crate::runner_http::RunnerRegistry,
    client_id: &str,
    runner_instance_id: &str,
    projects: Vec<crate::runner_protocol::RunnerProjectSummary>,
) {
    use std::sync::atomic::Ordering;

    let snapshot_sequence = TEST_PROJECT_INVENTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let generation = format!("test-inventory-{snapshot_sequence}");
    let chunks = projects
        .chunks(crate::runner_protocol::PROJECT_INVENTORY_PAGE_MAX_SUMMARIES)
        .collect::<Vec<_>>();
    if chunks.is_empty() {
        registry
            .apply_project_inventory_page(
                client_id,
                runner_instance_id,
                crate::runner_protocol::ShellProjectInventoryPage {
                    generation,
                    snapshot_sequence,
                    page_index: 0,
                    total_reported: 0,
                    complete: true,
                    projects: Vec::new(),
                },
            )
            .await
            .expect("empty test project inventory snapshot");
        return;
    }

    let last = chunks.len() - 1;
    for (index, chunk) in chunks.into_iter().enumerate() {
        registry
            .apply_project_inventory_page(
                client_id,
                runner_instance_id,
                crate::runner_protocol::ShellProjectInventoryPage {
                    generation: generation.clone(),
                    snapshot_sequence,
                    page_index: index as u32,
                    total_reported: projects.len(),
                    complete: index == last,
                    projects: chunk.to_vec(),
                },
            )
            .await
            .expect("test project inventory page");
    }
}

/// Bootstrap helper: create a user with the given role directly via the DB
/// so tests can mint tokens for them.
pub(crate) fn seed_user_with_role(
    db: &crate::Database,
    username: &str,
    role: &str,
) -> crate::models::UserRecord {
    let now = chrono::Utc::now().timestamp();
    let user = crate::models::UserRecord {
        id: uuid::Uuid::new_v4().to_string(),
        username: username.to_string(),
        created_at: now,
        disabled: 0,
        display_name: None,
        role: role.to_string(),
        disabled_at: None,
        updated_at: Some(now),
    };
    db.create_user(&user).unwrap();
    user
}

/// [`seed_user_with_role`] with the default `"user"` role.
pub(crate) fn seed_user(db: &crate::Database, username: &str) -> crate::models::UserRecord {
    seed_user_with_role(db, username, "user")
}

pub(crate) fn seed_user_token_with_scopes(
    db: &crate::Database,
    user: &crate::models::UserRecord,
    scopes: &str,
) -> String {
    use crate::auth::{generate_api_token, hash_token, token_prefix};
    use crate::models::{ApiKeyRecord, TOKEN_KIND_USER};
    let plaintext = generate_api_token();
    let hash = hash_token(&plaintext);
    let now = chrono::Utc::now().timestamp();
    let record = ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "authorize-user-token".to_string(),
        key_prefix: token_prefix(&plaintext),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: scopes.to_string(),
        expires_at: None,
        kind: TOKEN_KIND_USER.to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&record, &hash).unwrap();
    plaintext
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_job_update(
    client_id: &str,
    runner_instance_id: &str,
    job_id: &str,
    request_id: &str,
    update_seq: u64,
    status: &str,
    stdout_chunk: &str,
    finished: bool,
) -> crate::runner_protocol::RunnerEnvelope {
    crate::runner_protocol::RunnerEnvelope::JobUpdate {
        payload: crate::runner_protocol::RunnerJobUpdateRequest {
            client_id: client_id.to_string(),
            runner_instance_id: runner_instance_id.to_string(),
            update_seq: Some(update_seq),
            job_id: job_id.to_string(),
            request_id: Some(request_id.to_string()),
            status: status.to_string(),
            stdout_chunk: Some(stdout_chunk.to_string()),
            stderr_chunk: None,
            log_snapshot: None,
            exit_code: finished.then_some(0),
            duration_ms: finished.then_some(150),
            error: None,
            command_execution_state: None,
            validation_progress: None,
            test_count_evidence: None,
            format_mutation: None,
            build_artifacts: None,
            activity: None,
            finished,
        },
    }
}

pub(crate) fn reconcile_running_job_snapshot(
    job: &crate::runner_protocol::ShellJobInfo,
    request: &crate::runner_protocol::RunnerRequest,
    update_seq: u64,
    stdout_tail: String,
    next_line: usize,
) -> crate::runner_protocol::ShellJobSnapshot {
    crate::runner_protocol::ShellJobSnapshot {
        job_id: job.job_id.clone(),
        request_id: request.request_id.clone(),
        status: "running".to_string(),
        update_seq,
        created_at: job.created_at,
        started_at: Some(job.created_at + 1),
        ended_at: None,
        exit_code: None,
        duration_ms: None,
        error: None,
        command_execution_state: None,
        context: request.job_context.clone().expect("job context"),
        stdout: crate::runner_protocol::ShellJobStreamSnapshot {
            tail: stdout_tail,
            first_retained_line: 1,
            next_line,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        },
        stderr: crate::runner_protocol::ShellJobStreamSnapshot::default(),
        validation_progress: None,
        test_count_evidence: None,
        format_mutation: None,
        build_artifacts: None,
        activity: None,
    }
}
