use super::activity::{ActivityRecorder, NoopActivityRecorder};
use super::observations::RuntimeObservations;
use super::permissions::PermissionEvaluator;
use super::runtime_info::RuntimeInfo;
use crate::runner_http::RunnerRegistry;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

fn new_git_diff_hunks_continuation_mac_key() -> Arc<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex.git-diff-hunks.runtime-mac-key.v1\0");
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    Arc::new(hasher.finalize().into())
}

#[derive(Clone)]
pub struct ToolRuntime {
    pub runner_registry: Arc<RunnerRegistry>,
    pub runtime_info: Arc<RuntimeInfo>,
    /// Effective MCP Host timing/guidance policy for this runtime view. The
    /// shared deployment runtime uses the deployment policy; request-local MCP
    /// clones may narrow or switch this preference without changing authority or
    /// execution lifetime.
    pub(crate) mcp_host_policy: crate::mcp_host::McpHostRuntimePolicy,
    /// Request-local diagnostic provenance; never shared mutable Host preference.
    pub(crate) mcp_host_profile_source: crate::mcp_host::McpHostPolicySource,
    /// Immutable deployment snapshot reported by runtime diagnostics. Request-local
    /// views must never rewrite this operator-facing configuration evidence.
    pub(crate) deployment_mcp_host_policy: crate::mcp_host::McpHostRuntimePolicy,
    /// Retained read state is shared by clones; restart creates a new revision
    /// epoch and empty cache. View-local read deadlines deliberately stay below.
    pub(crate) reads: Arc<super::workspace_reads::WorkspaceReadRuntime>,
    /// Non-authoritative presentation retention. Clones share this service;
    /// independent runtimes and restarts start with empty caches.
    pub(super) presentation: Arc<super::presentation::PresentationRuntime>,
    /// One deadline shared by every item in a `read_files` batch.
    pub(crate) read_files_deadline: Duration,
    /// One deadline shared by every query in a `search_project_texts` batch.
    pub(crate) search_project_texts_deadline: Duration,
    /// Runtime cap for the model-requested synchronous grace before typed
    /// process/shell Job handoff. Production permits the public maximum;
    /// each call's StructuredExecutionBudget selects the actual wait. Tests
    /// shrink this cap to exercise handoff without sleeping.
    pub(crate) structured_execution_sync_wait: Duration,
    /// Per-runtime secret used only to authenticate opaque committed-range
    /// read_git_diff_hunks continuation state. Clones share the same key; a runtime
    /// restart intentionally invalidates old committed continuations fail-closed.
    pub(crate) git_diff_hunks_continuation_mac_key: Arc<[u8; 32]>,
    /// Authoritative permission evaluator for this runtime instance.
    /// Resolved once at construction (`WEBCODEX_AUTHORITY_MODE`); dispatch
    /// evaluates once per tool request before mutation.
    pub(crate) permission_evaluator: PermissionEvaluator,
    /// Sink for the workspace activity ledger (mutating tool executions).
    /// No-op unless the host injects a durable recorder.
    pub(crate) activity: Arc<dyn ActivityRecorder>,
    /// Bounded connection/runtime observations such as endpoint activity and
    /// last successful meaningful tool call. Never stores payloads or secrets.
    pub(crate) observations: Arc<RuntimeObservations>,
    /// Fail-open metrics projection. This consumes canonical runtime/transport
    /// facts and has no authority over execution or persistence.
    pub(crate) metrics: Arc<dyn super::runtime_metrics::RuntimeMetrics>,
    /// Durable Server SQLite handle used for short Project refs, execution
    /// admissions, and admin trace diagnostics. It grants no authority.
    pub(crate) project_reference_db: Option<Arc<crate::Database>>,
    /// Process-local LRU registry of compact observation refs (e.g. `~j4`).
    /// Each ref pins one exact (job_id, observation_token) pair for a specific
    /// principal. Intentionally empty after server restart — the model falls back
    /// to raw job_id + after_observation_token on unknown refs.
    pub(crate) observation_ref_registry:
        Arc<webcodex_core::job_observation::ObservationRefRegistry>,
    /// Process-local salt for content-free Job ergonomics correlation.
    pub(crate) job_ergonomics_salt: Arc<[u8; 16]>,
    /// Fallback execution-admission store used only when `project_reference_db` is absent
    /// (memory-only tests) and per-key async serialization locks.
    pub(crate) execution_admissions_fallback:
        Arc<super::execution_admissions::InMemoryExecutionAdmissions>,
}

impl ToolRuntime {
    pub fn new(runner_registry: Arc<RunnerRegistry>, runtime_info: Arc<RuntimeInfo>) -> Self {
        Self {
            runner_registry,
            runtime_info,
            mcp_host_policy: crate::mcp_host::McpHostRuntimePolicy::default(),
            mcp_host_profile_source: crate::mcp_host::McpHostPolicySource::Deployment,
            deployment_mcp_host_policy: crate::mcp_host::McpHostRuntimePolicy::default(),
            reads: Arc::default(),
            presentation: Arc::default(),
            read_files_deadline: super::read_files::DEFAULT_READ_FILES_DEADLINE,
            search_project_texts_deadline:
                super::search_project_texts::DEFAULT_SEARCH_PROJECT_TEXTS_DEADLINE,
            structured_execution_sync_wait: Duration::from_secs(
                super::structured_execution::STRUCTURED_EXECUTION_SYNC_WAIT_MAX_SECS,
            ),
            git_diff_hunks_continuation_mac_key: new_git_diff_hunks_continuation_mac_key(),
            permission_evaluator: PermissionEvaluator::from_env(),
            activity: Arc::new(NoopActivityRecorder),
            observations: Arc::new(RuntimeObservations::default()),
            metrics: Arc::new(super::runtime_metrics::PrometheusRuntimeMetrics::default()),
            project_reference_db: None,
            observation_ref_registry: Arc::new(
                webcodex_core::job_observation::ObservationRefRegistry::default(),
            ),
            job_ergonomics_salt: Arc::new(*uuid::Uuid::new_v4().as_bytes()),
            execution_admissions_fallback: Arc::new(
                super::execution_admissions::InMemoryExecutionAdmissions::default(),
            ),
        }
    }

    /// Attach a durable workspace-activity recorder (server wiring).
    pub fn with_activity_recorder(mut self, recorder: Arc<dyn ActivityRecorder>) -> Self {
        self.activity = recorder;
        self
    }

    pub(crate) fn with_mcp_host_policy(
        mut self,
        policy: crate::mcp_host::McpHostRuntimePolicy,
    ) -> Self {
        self.mcp_host_policy = policy;
        self.deployment_mcp_host_policy = policy;
        self.mcp_host_profile_source = crate::mcp_host::McpHostPolicySource::Deployment;
        self
    }

    pub(crate) fn with_request_mcp_host_policy(
        mut self,
        selection: crate::mcp_host::McpHostPolicySelection,
    ) -> Self {
        self.mcp_host_policy = selection.effective;
        self.mcp_host_profile_source = selection.profile_source;
        self
    }

    pub(crate) fn with_project_reference_database(mut self, db: Arc<crate::Database>) -> Self {
        self.project_reference_db = Some(db);
        self
    }

    #[cfg(test)]
    pub(crate) fn new_for_tests() -> Self {
        Self::new_for_tests_with_runner_registry(Arc::new(RunnerRegistry::default()))
    }

    #[cfg(test)]
    pub(crate) fn new_for_tests_with_runner_registry(runner_registry: Arc<RunnerRegistry>) -> Self {
        Self::new(runner_registry, Arc::new(RuntimeInfo::default()))
    }

    #[cfg(test)]
    pub(crate) fn with_read_files_deadline(mut self, deadline: Duration) -> Self {
        self.read_files_deadline = deadline;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_search_project_texts_deadline(mut self, deadline: Duration) -> Self {
        self.search_project_texts_deadline = deadline;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_structured_execution_sync_wait(mut self, wait: Duration) -> Self {
        self.structured_execution_sync_wait = wait;
        self
    }

    /// Replace the permission evaluator (tests: mode matrix / single-eval counters).
    #[cfg(test)]
    pub(crate) fn with_permission_evaluator(mut self, evaluator: PermissionEvaluator) -> Self {
        self.permission_evaluator = evaluator;
        self
    }
}
