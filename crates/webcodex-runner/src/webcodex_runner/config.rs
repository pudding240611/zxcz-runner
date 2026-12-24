use super::external_tools::ExternalToolRouter;
use super::shutdown::lock_unpoison;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use webcodex_core::runner_protocol::{
    RunnerCapabilities, RunnerConfigAction, RunnerConfigErrorCode, RunnerConfigErrorField,
    RunnerConfigErrorReason, RunnerConfigExecutionState, RunnerConfigOperationResponse,
    RunnerConfigReloadStatus, RunnerHostContext, RUNNER_JOB_CONCURRENCY_MAX,
    RUNNER_JOB_CONCURRENCY_MIN,
};
use webcodex_runner_config::{
    effective_allowed_roots, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_TIMEOUT_SECS,
    DEFAULT_POLL_INTERVAL_MS, MAX_POLL_INTERVAL_MS, TRANSPORT_AUTO, TRANSPORT_POLLING,
    TRANSPORT_QUIC, TRANSPORT_WEBSOCKET,
};

#[cfg(unix)]
const DEFAULT_SYSTEM_CONFIG_DIR: &str = "/etc/webcodex";
pub(crate) const CLIENT_PROFILE_ERROR: &str =
    "--profile must be a safe path component using only ASCII letters, digits, '.', '_' or '-'";
pub(crate) const DEFAULT_MAX_CONCURRENT_JOBS: usize = 32;
pub(crate) const DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_SECS: u64 = 5;

pub(crate) const MAX_CONFIGURED_SKILL_ROOTS: usize = 16;
pub(crate) const MAX_CONFIGURED_SKILL_ROOT_PATH_BYTES: usize = 4096;
pub(crate) const MAX_CONFIGURED_INSTRUCTION_FILES: usize = 16;
pub(crate) const MAX_CONFIGURED_INSTRUCTION_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub(crate) struct InstructionsConfig {
    #[serde(default)]
    pub(crate) files: Vec<PathBuf>,
}

fn validate_managed_worktree_root_config(policy: &RunnerPolicy) -> Result<(), String> {
    let Some(path) = policy.managed_worktree_root.as_ref() else {
        return Ok(());
    };
    if !path.is_absolute() || webcodex_runner_config::paths::project_path_has_parent_traversal(path)
    {
        return Err(
            "policy.managed_worktree_root must be an absolute path without parent traversal"
                .to_string(),
        );
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!("policy.managed_worktree_root must be an existing directory: {error}")
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(
            "policy.managed_worktree_root must be an existing non-redirected directory".to_string(),
        );
    }
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        format!("policy.managed_worktree_root cannot be canonicalized: {error}")
    })?;
    if !webcodex_runner_config::paths::paths_equal(path, &canonical) {
        return Err(
            "policy.managed_worktree_root must not contain redirected path components".to_string(),
        );
    }
    let roots = webcodex_runner_config::paths::canonicalize_usable_allowed_roots(
        &policy.allowed_roots,
        &canonical,
    );
    if !roots
        .iter()
        .any(|root| webcodex_runner_config::paths::path_is_within(&canonical, root))
    {
        return Err(
            "policy.managed_worktree_root must be inside effective allowed_roots".to_string(),
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub(crate) struct SkillsConfig {
    #[serde(default)]
    pub(crate) roots: Vec<PathBuf>,
}
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RunnerConfig {
    pub(crate) server_url: String,
    /// Process-only CLI precedence; never deserialized from runner.toml.
    #[serde(skip)]
    pub(crate) server_url_override: Option<String>,
    pub(crate) token: String,
    pub(crate) client_id: String,
    #[serde(default)]
    pub(crate) display_name: Option<String>,
    #[serde(default)]
    pub(crate) owner: Option<String>,
    #[serde(default)]
    pub(crate) hostname: Option<String>,
    /// Stable, bounded planning context for this host. This is registration
    /// metadata only and never changes Runner authority or capability.
    #[serde(default)]
    pub(crate) host_context: Option<RunnerHostContext>,
    #[serde(default)]
    pub(crate) project_registry_dir: Option<PathBuf>,
    /// Minimum delay after an empty polling response. Repeated idle polls back
    /// off through the built-in schedule while never going below this value.
    #[serde(default = "default_poll_interval_ms")]
    pub(crate) poll_interval_ms: u64,
    #[serde(default)]
    pub(crate) capabilities: Option<RunnerCapabilities>,
    #[serde(default)]
    pub(crate) max_concurrent_jobs: Option<usize>,
    #[serde(default)]
    pub(crate) policy: RunnerPolicy,
    #[serde(default)]
    pub(crate) skills: SkillsConfig,
    #[serde(default)]
    pub(crate) instructions: InstructionsConfig,
    /// Transport selection: `"websocket"` (default), `"polling"`, `"quic"`,
    /// or explicit `"auto"` fallback mode.
    #[serde(default)]
    pub(crate) transport: Option<String>,
    /// WebSocket connect timeout in seconds. This bounds foreground auto
    /// fallback latency when WebSocket is blocked or unreachable.
    #[serde(default = "default_websocket_connect_timeout_secs")]
    pub(crate) websocket_connect_timeout_secs: u64,
    /// Experimental custom QUIC agent transport config. Used by strict
    /// `transport = "quic"` and by explicit `transport = "auto"`.
    #[serde(default)]
    pub(crate) quic: Option<QuicClientConfig>,
    #[serde(default)]
    pub(crate) shell: ShellConfig,
}

/// Runner-side QUIC transport configuration (`[quic]` in the Runner config). All
/// fields are required when `transport = "quic"`; `run_quic_runner` validates
/// them before connecting. The token is NOT stored here — it stays in the
/// top-level `RunnerConfig.token`. QUIC encodes that credential only in its v1
/// transport-specific first-register frame; it never enters `RunnerEnvelope`.
/// WebSocket and polling continue to use `Authorization: Bearer`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct QuicClientConfig {
    /// `host:port` of the server's QUIC listener (e.g. `host:8443`).
    pub(crate) server_addr: String,
    /// TLS SNI / server name to verify the certificate against. Must match the
    /// cert's SAN (typically the domain name).
    pub(crate) server_name: String,
    /// ALPN protocol; must match the server's `WEBCODEX_QUIC_ALPN`.
    #[serde(default = "default_quic_alpn")]
    pub(crate) alpn: String,
    /// Connection timeout in seconds.
    #[serde(default = "default_quic_connect_timeout_secs")]
    pub(crate) connect_timeout_secs: u64,
    /// QUIC keepalive interval in seconds.
    #[serde(default = "default_quic_keepalive_interval_secs")]
    pub(crate) keepalive_interval_secs: u64,
}

/// Quinn's Server/Client default idle timeout is 30 seconds. Keep the
/// operator-configured transport keepalive below it with explicit scheduling
/// slack so current and rolling-upgrade peers do not time out first.
pub(crate) const MAX_QUIC_KEEPALIVE_INTERVAL_SECS: u64 = 25;

pub(crate) fn default_quic_alpn() -> String {
    webcodex_core::runner_protocol::RUNNER_QUIC_ALPN_V1.to_string()
}
pub(crate) fn default_quic_connect_timeout_secs() -> u64 {
    10
}
pub(crate) fn default_quic_keepalive_interval_secs() -> u64 {
    20
}
pub(crate) fn default_websocket_connect_timeout_secs() -> u64 {
    DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_SECS
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct RunnerPolicy {
    #[serde(default = "default_true")]
    pub(crate) allow_raw_shell: bool,
    /// Fail closed: a Runner config that omits `[policy]` must not disable the
    /// filesystem boundary. When false, `allowed_roots` (defaulted to `$HOME`
    /// by `effective_allowed_roots`) is the outer bound for every file op.
    #[serde(default)]
    pub(crate) allow_cwd_anywhere: bool,
    #[serde(default)]
    pub(crate) allowed_roots: Vec<PathBuf>,
    /// Optional operator-selected central namespace for new managed
    /// worktrees. It is validated against the effective roots at config load
    /// and revalidated against the live filesystem before each operation.
    #[serde(default)]
    pub(crate) managed_worktree_root: Option<PathBuf>,
    #[serde(default = "default_max_timeout_secs")]
    pub(crate) max_timeout_secs: u64,
    /// Per-stream Runner capture/presentation policy for stdout and stderr.
    /// Independent from transport envelope sizes and model-facing result caps.
    #[serde(default = "default_max_output_bytes")]
    pub(crate) max_output_bytes: usize,
}

impl Default for RunnerPolicy {
    fn default() -> Self {
        Self {
            allow_raw_shell: true,
            allow_cwd_anywhere: false,
            allowed_roots: Vec::new(),
            managed_worktree_root: None,
            max_timeout_secs: DEFAULT_MAX_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Shell grammar dialect used for quoting, init-script sourcing, profile
/// preparation, and environment snapshot serialization. The Runner never
/// guesses the grammar of an arbitrary custom executable: an explicit
/// `shell.dialect` / `shell.profiles.<name>.dialect` value wins, otherwise a
/// known shell basename is mapped, otherwise the platform default applies.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub(crate) enum ShellDialect {
    /// `sh`-compatible syntax: `. <path> && (...)`, single-quote escaping,
    /// `set -e`, `printf`, `env -0`.
    #[serde(rename = "posix")]
    Posix,
    /// Windows PowerShell syntax: dot-sourcing, `''` single-quote escaping,
    /// `[Console]::Out` env serialization.
    #[serde(rename = "powershell")]
    PowerShell,
}

/// Known-shell basename mapping used when no explicit dialect is configured.
/// Never guesses for arbitrary custom executables; unknown names return `None`
/// and callers fall back to the platform default shell dialect.
pub(crate) fn dialect_for_program(program: &str) -> Option<ShellDialect> {
    match Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program)
    {
        "sh" | "bash" => Some(ShellDialect::Posix),
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => Some(ShellDialect::PowerShell),
        _ => None,
    }
}

pub(crate) fn platform_default_dialect() -> ShellDialect {
    if cfg!(windows) {
        ShellDialect::PowerShell
    } else {
        ShellDialect::Posix
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShellEnvironmentMode {
    #[default]
    Inherit,
    Isolated,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct ShellConfig {
    #[serde(default)]
    pub(crate) environment_mode: ShellEnvironmentMode,
    #[serde(default)]
    pub(crate) default_profile: Option<String>,
    #[serde(default)]
    pub(crate) profiles: BTreeMap<String, ShellProfileConfig>,
    #[serde(default = "default_shell_program")]
    pub(crate) program: String,
    #[serde(default = "default_shell_args")]
    pub(crate) args: Vec<String>,
    /// Explicit shell dialect (`"posix"` or `"powershell"`). When omitted the
    /// dialect is resolved from the program basename for known shells
    /// (sh/bash -> posix, powershell/pwsh -> powershell) and otherwise defaults
    /// to the platform shell (posix on Unix, powershell on Windows).
    #[serde(default)]
    pub(crate) dialect: Option<ShellDialect>,
    #[serde(default)]
    pub(crate) path_prepend: Vec<PathBuf>,
    #[serde(default)]
    pub(crate) env: HashMap<String, String>,
    #[serde(default)]
    pub(crate) init_script: Option<PathBuf>,
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            environment_mode: ShellEnvironmentMode::default(),
            default_profile: None,
            profiles: BTreeMap::new(),
            program: default_shell_program(),
            args: default_shell_args(),
            dialect: None,
            path_prepend: Vec::new(),
            env: HashMap::new(),
            init_script: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct ShellProfileConfig {
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) program: Option<String>,
    #[serde(default)]
    pub(crate) args: Option<Vec<String>>,
    /// Explicit dialect override for this profile. When omitted the profile
    /// inherits `shell.dialect`, then the known-basename mapping, then the
    /// platform default.
    #[serde(default)]
    pub(crate) dialect: Option<ShellDialect>,
    #[serde(default)]
    pub(crate) env: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) init_script: Option<String>,
}

pub(crate) struct HotRunnerConfig {
    pub(crate) generation: u64,
    pub(crate) max_concurrent_jobs: usize,
    pub(crate) policy: RunnerPolicy,
    pub(crate) shell: ShellConfig,
    pub(crate) skills: SkillsConfig,
    pub(crate) instructions: InstructionsConfig,
    pub(crate) external_tools: Arc<ExternalToolRouter>,
    reload_status: Mutex<RunnerConfigReloadStatus>,
}

impl HotRunnerConfig {
    fn new(generation: u64, cfg: &RunnerConfig, status: RunnerConfigReloadStatus) -> Self {
        Self {
            generation,
            max_concurrent_jobs: max_concurrent_jobs(cfg),
            policy: cfg.policy.clone(),
            shell: cfg.shell.clone(),
            skills: cfg.skills.clone(),
            instructions: cfg.instructions.clone(),
            external_tools: Arc::new(ExternalToolRouter::new()),
            reload_status: Mutex::new(status),
        }
    }

    pub(crate) fn file_access_policy(
        &self,
    ) -> webcodex_core::runner_protocol::RunnerFileAccessPolicy {
        webcodex_core::runner_protocol::RunnerFileAccessPolicy {
            allow_cwd_anywhere: self.policy.allow_cwd_anywhere,
            allowed_roots: self.policy.allowed_roots.clone(),
        }
    }

    pub(crate) fn reload_status(&self) -> RunnerConfigReloadStatus {
        self.reload_status.lock().unwrap().clone()
    }
}

pub(crate) struct ReloadableRunnerConfig {
    pub(crate) jobs: super::job_manager::JobManager,
    startup: RunnerConfig,
    /// Runner-owned startup-bound config path. First-class check/reload uses only
    /// this path on every platform; Unix SIGHUP is an additional trigger only.
    path: PathBuf,
    current: RwLock<Arc<HotRunnerConfig>>,
    /// Serializes every authoritative activation path, including Unix SIGHUP and
    /// first-class reload, so optimistic generation fences cannot race.
    reload_lock: Mutex<()>,
    external_routers: Mutex<Vec<Weak<ExternalToolRouter>>>,
    stopping: AtomicBool,
}

impl ReloadableRunnerConfig {
    pub(crate) fn new(startup: RunnerConfig, path: PathBuf) -> Self {
        let status = RunnerConfigReloadStatus::default();
        let current = Arc::new(HotRunnerConfig::new(1, &startup, status));
        let external_routers = vec![Arc::downgrade(&current.external_tools)];
        Self {
            jobs: super::job_manager::JobManager::new(max_concurrent_jobs(&startup)),
            startup,
            path,
            current: RwLock::new(current),
            reload_lock: Mutex::new(()),
            external_routers: Mutex::new(external_routers),
            stopping: AtomicBool::new(false),
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<HotRunnerConfig> {
        Arc::clone(&self.current.read().unwrap())
    }

    pub(crate) fn with_active(&self, f: impl FnOnce(&HotRunnerConfig)) {
        f(&self.current.read().unwrap());
    }

    pub(crate) fn begin_shutdown(&self) {
        // Serialize shutdown with authoritative config activation.
        let _reload_guard = lock_unpoison(&self.reload_lock);
        self.stopping.store(true, Ordering::SeqCst);
        self.jobs.stop_accepting_work();
    }

    pub(crate) fn shutdown_flag(&self) -> &AtomicBool {
        &self.stopping
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.startup.client_id
    }

    pub(crate) fn server_url(&self) -> &str {
        &self.startup.server_url
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    pub(crate) fn external_routers(&self) -> Vec<Arc<ExternalToolRouter>> {
        let mut routers = lock_unpoison(&self.external_routers);
        let live = routers.iter().filter_map(Weak::upgrade).collect::<Vec<_>>();
        routers.retain(|router| router.strong_count() > 0);
        live
    }

    /// Read, parse, validate and classify the candidate at this Runner's exact
    /// startup-bound config path. This never mutates active state or constructs
    /// provider/runtime managers.
    pub(crate) fn check_config(&self) -> RunnerConfigOperationResponse {
        let _reload_guard = lock_unpoison(&self.reload_lock);
        let active = self.snapshot();
        if self.is_stopping() {
            return config_not_started(
                RunnerConfigAction::Check,
                Some(active.generation),
                RunnerConfigErrorCode::RunnerUnavailable,
            );
        }
        match self.load_candidate() {
            Ok(candidate) => {
                let mut fields = restart_required_fields(&self.startup, &candidate);
                fields.sort();
                RunnerConfigOperationResponse {
                    action: RunnerConfigAction::Check,
                    execution_state: RunnerConfigExecutionState::Completed,
                    valid: Some(true),
                    current_generation: Some(active.generation),
                    error_code: None,
                    error_field: None,
                    error_reason: None,
                    restart_required: !fields.is_empty(),
                    restart_required_fields: fields,
                }
            }
            Err(error) => config_candidate_error_response(
                RunnerConfigAction::Check,
                active.generation,
                &error,
            ),
        }
    }

    fn load_candidate(&self) -> Result<RunnerConfig, String> {
        load_config_with_server_url(&self.path, self.startup.server_url_override.as_deref())
    }

    /// First-class optimistic reload. A generation mismatch is rejected before
    /// candidate validation or mutation and leaves the active reload status intact.
    pub(crate) fn reload_config(&self, expected_generation: u64) -> RunnerConfigOperationResponse {
        self.reload_internal(Some(expected_generation)).1
    }

    /// Authoritative reload primitive used by Unix SIGHUP. Formal first-class
    /// reload goes through the same implementation with an optimistic fence.
    #[cfg(any(unix, test))]
    pub(crate) fn reload(&self) -> RunnerConfigReloadStatus {
        self.reload_internal(None).0
    }

    fn reload_internal(
        &self,
        expected_generation: Option<u64>,
    ) -> (RunnerConfigReloadStatus, RunnerConfigOperationResponse) {
        let _reload_guard = lock_unpoison(&self.reload_lock);
        let active = self.snapshot();
        if self.is_stopping() {
            let status = active.reload_status();
            return (
                status,
                config_not_started(
                    RunnerConfigAction::Reload,
                    Some(active.generation),
                    RunnerConfigErrorCode::RunnerUnavailable,
                ),
            );
        }
        if expected_generation.is_some_and(|expected| expected != active.generation) {
            let status = active.reload_status();
            return (
                status,
                config_not_started(
                    RunnerConfigAction::Reload,
                    Some(active.generation),
                    RunnerConfigErrorCode::ConfigGenerationConflict,
                ),
            );
        }
        let candidate = match self.load_candidate() {
            Ok(candidate) => candidate,
            Err(error) => {
                let code = reload_error_code(&error);
                let (error_field, error_reason) = reload_error_diagnostic(&error);
                let status = {
                    let mut status = active.reload_status.lock().unwrap();
                    status.last_reload_result = "failure".to_string();
                    status.last_reload_error_code = Some(config_wire_atom(code));
                    status.last_reload_error_field = error_field.map(config_wire_atom);
                    status.last_reload_error_reason = error_reason.map(config_wire_atom);
                    status.clone()
                };
                active.external_tools.configuration_status_changed();
                if let (Some(field), Some(reason)) = (error_field, error_reason) {
                    eprintln!(
                        "webcodex-runner config reload failed: {} field={} reason={}",
                        config_wire_atom(code),
                        config_wire_atom(field),
                        config_wire_atom(reason)
                    );
                } else {
                    eprintln!(
                        "webcodex-runner config reload failed: {}",
                        config_wire_atom(code)
                    );
                }
                return (
                    status,
                    config_candidate_error_response(
                        RunnerConfigAction::Reload,
                        active.generation,
                        &error,
                    ),
                );
            }
        };
        let generation = active.generation.saturating_add(1);
        let restart_required_fields = restart_required_fields(&self.startup, &candidate);
        let status = RunnerConfigReloadStatus {
            generation,
            last_reload_result: if restart_required_fields.is_empty() {
                "success"
            } else {
                "partial"
            }
            .to_string(),
            last_reload_error_code: None,
            last_reload_error_field: None,
            last_reload_error_reason: None,
            restart_required: !restart_required_fields.is_empty(),
            restart_required_fields,
        };
        let next = Arc::new(HotRunnerConfig::new(generation, &candidate, status.clone()));
        {
            let mut routers = lock_unpoison(&self.external_routers);
            routers.retain(|router| router.strong_count() > 0);
            routers.push(Arc::downgrade(&next.external_tools));
        }
        {
            let mut current = self.current.write().unwrap();
            self.jobs.commit_concurrency_limit(next.max_concurrent_jobs);
            *current = next;
        }
        // Activation is committed. Spawn/I/O must run outside configuration gates.
        drop(_reload_guard);
        self.jobs.start_available_queued();
        eprintln!(
            "webcodex-runner config reload {}",
            status.last_reload_result
        );
        let mut fields = status.restart_required_fields.clone();
        fields.sort();
        let response = RunnerConfigOperationResponse {
            action: RunnerConfigAction::Reload,
            execution_state: RunnerConfigExecutionState::Completed,
            valid: Some(true),
            current_generation: Some(status.generation),
            error_code: None,
            error_field: None,
            error_reason: None,
            restart_required: !fields.is_empty(),
            restart_required_fields: fields,
        };
        (status, response)
    }
}

fn config_wire_atom<T: serde::Serialize>(value: T) -> String {
    match serde_json::to_value(value).expect("Runner config enum must serialize") {
        serde_json::Value::String(value) => value,
        _ => unreachable!("Runner config enum serialization must be a string"),
    }
}

fn reload_error_code(error: &str) -> RunnerConfigErrorCode {
    if error.starts_with("failed to read config") {
        RunnerConfigErrorCode::ConfigReadFailed
    } else if error.starts_with("failed to parse config") {
        RunnerConfigErrorCode::ConfigParseFailed
    } else {
        RunnerConfigErrorCode::ConfigValidationFailed
    }
}

fn reload_error_diagnostic(
    error: &str,
) -> (
    Option<RunnerConfigErrorField>,
    Option<RunnerConfigErrorReason>,
) {
    const OUT_OF_RANGE_FIELDS: &[(&str, RunnerConfigErrorField)] = &[
        (
            "skills.roots may contain at most ",
            RunnerConfigErrorField::SkillsRoots,
        ),
        (
            "instructions.files may contain at most ",
            RunnerConfigErrorField::InstructionsFiles,
        ),
        (
            "skills.roots entries must be non-empty paths of at most ",
            RunnerConfigErrorField::SkillsRoots,
        ),
        (
            "instructions.files entries must be non-empty paths of at most ",
            RunnerConfigErrorField::InstructionsFiles,
        ),
        (
            "max_concurrent_jobs must be between ",
            RunnerConfigErrorField::MaxConcurrentJobs,
        ),
    ];
    if error.starts_with("instructions.files entries must be absolute paths")
        || error.starts_with("instructions.files contains an unsupported Windows path namespace")
        || error.starts_with("instructions.files contains duplicate path identities")
    {
        return (
            Some(RunnerConfigErrorField::InstructionsFiles),
            Some(RunnerConfigErrorReason::InvalidPath),
        );
    }
    if error.starts_with("skills.roots entries must be absolute paths")
        || error.starts_with("skills.roots contains an unsupported Windows path namespace")
        || error.starts_with("skills.roots contains duplicate path identities")
    {
        return (
            Some(RunnerConfigErrorField::SkillsRoots),
            Some(RunnerConfigErrorReason::InvalidPath),
        );
    }
    if error.starts_with("policy.managed_worktree_root") {
        return (
            Some(RunnerConfigErrorField::ManagedWorktreeRoot),
            Some(RunnerConfigErrorReason::InvalidPath),
        );
    }
    OUT_OF_RANGE_FIELDS
        .iter()
        .find_map(|(prefix, field)| {
            error
                .starts_with(prefix)
                .then_some((Some(*field), Some(RunnerConfigErrorReason::OutOfRange)))
        })
        .unwrap_or((None, None))
}

fn config_candidate_error_response(
    action: RunnerConfigAction,
    generation: u64,
    error: &str,
) -> RunnerConfigOperationResponse {
    let (error_field, error_reason) = reload_error_diagnostic(error);
    RunnerConfigOperationResponse {
        action,
        execution_state: RunnerConfigExecutionState::Completed,
        valid: Some(false),
        current_generation: Some(generation),
        error_code: Some(reload_error_code(error)),
        error_field,
        error_reason,
        restart_required: false,
        restart_required_fields: Vec::new(),
    }
}

fn config_not_started(
    action: RunnerConfigAction,
    generation: Option<u64>,
    error_code: RunnerConfigErrorCode,
) -> RunnerConfigOperationResponse {
    RunnerConfigOperationResponse {
        action,
        execution_state: RunnerConfigExecutionState::NotStarted,
        valid: None,
        current_generation: generation,
        error_code: Some(error_code),
        error_field: None,
        error_reason: None,
        restart_required: false,
        restart_required_fields: Vec::new(),
    }
}

pub(crate) fn restart_required_fields(
    startup: &RunnerConfig,
    candidate: &RunnerConfig,
) -> Vec<String> {
    macro_rules! classify {
        ($($field:ident),+ $(,)?) => {{
            let RunnerConfig {
                server_url_override: _, max_concurrent_jobs: _, policy: _, shell: _, skills: _, instructions: _,
                $($field: _),+
            } = candidate;
            [$((stringify!($field), startup.$field != candidate.$field)),+]
                .into_iter()
                .filter_map(|(name, changed)| changed.then(|| name.to_string()))
                .collect()
        }};
    }
    classify!(
        capabilities,
        client_id,
        display_name,
        hostname,
        host_context,
        owner,
        poll_interval_ms,
        project_registry_dir,
        quic,
        server_url,
        token,
        transport,
        websocket_connect_timeout_secs,
    )
}

/// Windows default shell: prefer PowerShell 7 when `pwsh.exe` is available on
/// the Runner process PATH, while retaining Windows PowerShell 5.1 as the
/// compatibility fallback. No sh/Git Bash/WSL is required.
/// `-NoProfile` skips the user's interactive profile, `-NonInteractive` never
/// prompts, `-ExecutionPolicy Bypass` is process-scoped and lets configured
/// init/profile scripts dot-source `.ps1` files even under the stock
/// Restricted machine policy, and `-Command` accepts the full script text as a
/// single argument. stdout/stderr are captured through the Runner pipes and the
/// script text appends an explicit `exit $LASTEXITCODE`.
#[cfg(windows)]
fn default_shell_program() -> String {
    default_windows_shell_program_for_path(std::env::var_os("PATH").as_deref())
}

#[cfg(windows)]
pub(crate) fn default_windows_shell_program_for_path(path: Option<&std::ffi::OsStr>) -> String {
    if windows_program_on_path("pwsh.exe", path) {
        "pwsh.exe".to_string()
    } else {
        "powershell.exe".to_string()
    }
}

#[cfg(windows)]
fn windows_program_on_path(program: &str, path: Option<&std::ffi::OsStr>) -> bool {
    path.into_iter()
        .flat_map(std::env::split_paths)
        .any(|directory| directory.join(program).is_file())
}

#[cfg(windows)]
fn default_shell_args() -> Vec<String> {
    vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
    ]
}

#[cfg(not(windows))]
fn default_shell_program() -> String {
    "sh".to_string()
}

#[cfg(not(windows))]
fn default_shell_args() -> Vec<String> {
    vec!["-c".to_string()]
}

pub(crate) fn default_true() -> bool {
    true
}

fn default_poll_interval_ms() -> u64 {
    DEFAULT_POLL_INTERVAL_MS
}

fn default_max_timeout_secs() -> u64 {
    DEFAULT_MAX_TIMEOUT_SECS
}

fn default_max_output_bytes() -> usize {
    DEFAULT_MAX_OUTPUT_BYTES
}

pub(crate) fn max_concurrent_jobs(cfg: &RunnerConfig) -> usize {
    let value = cfg
        .max_concurrent_jobs
        .unwrap_or(DEFAULT_MAX_CONCURRENT_JOBS);
    debug_assert!((RUNNER_JOB_CONCURRENCY_MIN..=RUNNER_JOB_CONCURRENCY_MAX).contains(&value));
    value
}

fn validate_max_concurrent_jobs(value: Option<usize>) -> Result<(), String> {
    if value.is_some_and(|value| {
        !(RUNNER_JOB_CONCURRENCY_MIN..=RUNNER_JOB_CONCURRENCY_MAX).contains(&value)
    }) {
        return Err(format!(
            "max_concurrent_jobs must be between {RUNNER_JOB_CONCURRENCY_MIN} and {RUNNER_JOB_CONCURRENCY_MAX}"
        ));
    }
    Ok(())
}

fn default_client_base_dir() -> Result<PathBuf, String> {
    webcodex_runner_config::paths::default_client_config_base_dir()
}

pub(crate) fn validate_client_profile(profile: &str) -> Result<String, String> {
    let trimmed = profile.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 80
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CLIENT_PROFILE_ERROR.to_string());
    }
    Ok(trimmed.to_string())
}

pub(crate) fn client_profile_runner_config(profile: &str) -> Result<PathBuf, String> {
    webcodex_runner_config::paths::resolve_runner_config_path(
        &default_client_base_dir()?.join("clients").join(profile),
    )
}

pub(crate) fn default_config_path() -> Result<PathBuf, String> {
    let user_dir = default_client_base_dir()?;
    if let Some(path) = webcodex_runner_config::paths::existing_runner_config_path(&user_dir)? {
        return Ok(path);
    }
    #[cfg(not(windows))]
    {
        let system_dir = PathBuf::from(DEFAULT_SYSTEM_CONFIG_DIR);
        if system_dir != user_dir {
            if let Some(path) =
                webcodex_runner_config::paths::existing_runner_config_path(&system_dir)?
            {
                return Ok(path);
            }
        }
    }
    Ok(user_dir.join(webcodex_runner_config::paths::RUNNER_CONFIG_FILE))
}

fn validate_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.contains('=')
        && !key.contains('\0')
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(crate) fn validate_shell_profile_name(context: &str, name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("{} cannot be empty", context));
    }
    if name.contains("..") {
        return Err(format!("{} cannot contain '..'", context));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(format!("{} cannot contain slash or backslash", context));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.')
    {
        return Err(format!(
            "{} may only contain ASCII letters, digits, '_', '-', and '.'",
            context
        ));
    }
    Ok(())
}

fn validate_shell_profile_config(name: &str, profile: &ShellProfileConfig) -> Result<(), String> {
    if profile
        .program
        .as_ref()
        .is_some_and(|program| program.trim().is_empty())
    {
        return Err(format!("shell.profiles.{}.program cannot be empty", name));
    }
    if let Some(args) = &profile.args {
        if args.is_empty() {
            return Err(format!(
                "shell.profiles.{}.args must include the command flag, for example [\"-c\"]",
                name
            ));
        }
        if args.iter().any(|arg| arg.trim().is_empty()) {
            return Err(format!(
                "shell.profiles.{}.args cannot contain empty values",
                name
            ));
        }
    }
    for key in profile.env.keys() {
        if !validate_env_key(key) {
            return Err(format!(
                "shell.profiles.{}.env contains invalid key '{}'",
                name, key
            ));
        }
    }
    if profile
        .init_script
        .as_ref()
        .is_some_and(|script| script.trim().is_empty())
    {
        return Err(format!(
            "shell.profiles.{}.init_script cannot be empty",
            name
        ));
    }
    Ok(())
}

pub(crate) fn validate_shell_config(shell: &ShellConfig) -> Result<(), String> {
    if let Some(default_profile) = &shell.default_profile {
        validate_shell_profile_name("shell.default_profile", default_profile)?;
        if !shell.profiles.contains_key(default_profile) {
            return Err(format!(
                "shell.default_profile '{}' does not match any shell.profiles entry",
                default_profile
            ));
        }
    }
    for (name, profile) in &shell.profiles {
        validate_shell_profile_name("shell profile name", name)?;
        validate_shell_profile_config(name, profile)?;
    }
    if shell.program.trim().is_empty() {
        return Err("shell.program cannot be empty".to_string());
    }
    if shell.args.is_empty() {
        return Err("shell.args must include the command flag, for example [\"-c\"]".to_string());
    }
    if shell.args.iter().any(|arg| arg.trim().is_empty()) {
        return Err("shell.args cannot contain empty values".to_string());
    }
    if shell
        .path_prepend
        .iter()
        .any(|path| path.as_os_str().is_empty())
    {
        return Err("shell.path_prepend cannot contain empty paths".to_string());
    }
    for key in shell.env.keys() {
        if !validate_env_key(key) {
            return Err(format!("shell.env contains invalid key '{}'", key));
        }
    }
    if shell
        .init_script
        .as_ref()
        .is_some_and(|path| path.as_os_str().is_empty())
    {
        return Err("shell.init_script cannot be empty".to_string());
    }
    Ok(())
}

pub(crate) fn validate_quic_config(quic: &QuicClientConfig) -> Result<(), String> {
    if quic.server_addr.trim().is_empty() {
        return Err("[quic] server_addr is required for transport=quic".to_string());
    }
    if quic.server_name.trim().is_empty() {
        return Err("[quic] server_name is required for transport=quic".to_string());
    }
    if quic.alpn.trim().is_empty() {
        return Err("[quic] alpn cannot be empty".to_string());
    }
    if quic.connect_timeout_secs == 0 {
        return Err("[quic] connect_timeout_secs must be > 0".to_string());
    }
    if quic.keepalive_interval_secs == 0 {
        return Err("[quic] keepalive_interval_secs must be > 0".to_string());
    }
    if quic.keepalive_interval_secs > MAX_QUIC_KEEPALIVE_INTERVAL_SECS {
        return Err(format!(
            "[quic] keepalive_interval_secs must be <= {MAX_QUIC_KEEPALIVE_INTERVAL_SECS}"
        ));
    }
    Ok(())
}

fn validate_optional_toml_string(
    table: &toml::map::Map<String, toml::Value>,
    field: &str,
    path: &str,
) -> Result<(), String> {
    if table
        .get(field)
        .is_some_and(|value| !matches!(value, toml::Value::String(_)))
    {
        return Err(format!("{} must be a string", path));
    }
    Ok(())
}

fn validate_runner_config_toml_shape(content: &str) -> Result<(), String> {
    let value: toml::Value = toml::from_str(content)
        .map_err(|e| format!("failed to parse config TOML syntax: {}", e))?;
    if value.get("projects_dir").is_some() {
        return Err(
            "Runner config field 'projects_dir' is retired; use 'project_registry_dir'".to_string(),
        );
    }
    let Some(shell) = value.get("shell") else {
        return Ok(());
    };
    let Some(shell) = shell.as_table() else {
        return Err("shell must be a table".to_string());
    };
    validate_optional_toml_string(shell, "default_profile", "shell.default_profile")?;
    validate_optional_toml_string(shell, "dialect", "shell.dialect")?;
    let Some(profiles) = shell.get("profiles") else {
        return Ok(());
    };
    let Some(profiles) = profiles.as_table() else {
        return Err("shell.profiles must be a table".to_string());
    };
    for (name, profile) in profiles {
        let Some(profile) = profile.as_table() else {
            return Err(format!("shell.profiles.{} must be a table", name));
        };
        validate_optional_toml_string(
            profile,
            "description",
            &format!("shell.profiles.{}.description", name),
        )?;
        validate_optional_toml_string(
            profile,
            "program",
            &format!("shell.profiles.{}.program", name),
        )?;
        validate_optional_toml_string(
            profile,
            "dialect",
            &format!("shell.profiles.{}.dialect", name),
        )?;
        validate_optional_toml_string(
            profile,
            "init_script",
            &format!("shell.profiles.{}.init_script", name),
        )?;
        if let Some(args) = profile.get("args") {
            let Some(args) = args.as_array() else {
                return Err(format!(
                    "shell.profiles.{}.args must be a string array",
                    name
                ));
            };
            if args
                .iter()
                .any(|arg| !matches!(arg, toml::Value::String(_)))
            {
                return Err(format!(
                    "shell.profiles.{}.args must be a string array",
                    name
                ));
            }
        }
        if let Some(env) = profile.get("env") {
            let Some(env) = env.as_table() else {
                return Err(format!("shell.profiles.{}.env must be a string map", name));
            };
            if env
                .values()
                .any(|value| !matches!(value, toml::Value::String(_)))
            {
                return Err(format!("shell.profiles.{}.env must be a string map", name));
            }
        }
    }
    Ok(())
}
fn validate_server_url(raw: &str) -> Result<String, String> {
    let parsed = url::Url::parse(raw.trim())
        .map_err(|_| "server_url_invalid: expected an HTTP(S) origin".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.port() == Some(0)
    {
        return Err("server_url_invalid: expected an HTTP(S) origin without credentials, path, query or fragment".into());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub(crate) fn load_config(path: &Path) -> Result<RunnerConfig, String> {
    load_config_with_server_url(path, None)
}

pub(crate) fn load_config_with_server_url(
    path: &Path,
    server_url: Option<&str>,
) -> Result<RunnerConfig, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {}", path.display(), e))?;
    validate_runner_config_toml_shape(&content)
        .map_err(|e| format!("failed to parse config {}: {}", path.display(), e))?;
    let mut cfg: RunnerConfig = toml::from_str(&content)
        .map_err(|e| format!("failed to parse config {}: {}", path.display(), e))?;
    if let Some(server_url) = server_url {
        cfg.server_url = validate_server_url(server_url)?;
        cfg.server_url_override = Some(cfg.server_url.clone());
    }
    // Use the same origin contract for config and CLI, with no secret echo.
    cfg.server_url = validate_server_url(&cfg.server_url)?;
    if cfg.server_url.trim().is_empty() {
        return Err("server_url cannot be empty".to_string());
    }
    if cfg.client_id.trim().is_empty() {
        return Err("client_id cannot be empty".to_string());
    }
    if cfg.poll_interval_ms == 0 {
        return Err("poll_interval_ms must be > 0".to_string());
    }
    if cfg.websocket_connect_timeout_secs == 0 {
        return Err("websocket_connect_timeout_secs must be > 0".to_string());
    }
    validate_max_concurrent_jobs(cfg.max_concurrent_jobs)?;
    validate_skills_config(&cfg.skills)?;
    validate_instructions_config(&cfg.instructions)?;
    if let Some(host_context) = cfg.host_context.take() {
        cfg.host_context = Some(host_context.normalized()?);
    }
    if let Some(transport) = cfg.transport.as_deref().map(str::trim) {
        if !transport.is_empty()
            && !matches!(
                transport,
                TRANSPORT_WEBSOCKET | TRANSPORT_POLLING | TRANSPORT_QUIC | TRANSPORT_AUTO
            )
        {
            return Err("transport must be websocket, polling, quic, or auto".to_string());
        }
    }
    let effective_transport = cfg
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|transport| !transport.is_empty())
        .unwrap_or(TRANSPORT_WEBSOCKET);
    if matches!(effective_transport, TRANSPORT_POLLING | TRANSPORT_AUTO)
        && cfg.poll_interval_ms > MAX_POLL_INTERVAL_MS
    {
        return Err(format!(
            "poll_interval_ms must be <= {MAX_POLL_INTERVAL_MS} when polling may be used"
        ));
    }
    // When allowed_roots is missing/empty, default to [$HOME] so a
    // minimal Runner config without an explicit policy.allowed_roots still works
    // predictably. If HOME is unavailable and allow_cwd_anywhere is false,
    // surface a clear configuration error. Explicit allowed_roots is preserved
    // as-is and overrides the HOME default.
    let effective =
        effective_allowed_roots(&cfg.policy.allowed_roots, cfg.policy.allow_cwd_anywhere)?;
    cfg.policy.allowed_roots = effective;
    validate_managed_worktree_root_config(&cfg.policy)?;
    if cfg.project_registry_dir.is_none() {
        cfg.project_registry_dir = Some(default_project_registry_dir()?);
    }
    validate_shell_config(&cfg.shell)?;
    if let Some(quic) = &cfg.quic {
        validate_quic_config(quic)?;
    } else if cfg.transport.as_deref().map(str::trim) == Some(TRANSPORT_QUIC) {
        return Err("transport=quic requires a [quic] section in the Runner config".to_string());
    }
    Ok(cfg)
}

pub(crate) fn configured_skill_root_identity(root: &Path) -> String {
    let lexical = root.components().collect::<PathBuf>();
    webcodex_runner_config::paths::normalize_path_identity(&lexical)
}

fn validate_instructions_config(config: &InstructionsConfig) -> Result<(), String> {
    use std::collections::HashSet;
    if config.files.len() > MAX_CONFIGURED_INSTRUCTION_FILES {
        return Err(format!(
            "instructions.files may contain at most {MAX_CONFIGURED_INSTRUCTION_FILES} entries"
        ));
    }
    let mut identities = HashSet::with_capacity(config.files.len());
    for path in &config.files {
        let text = path.to_string_lossy();
        if text.is_empty()
            || text.len() > MAX_CONFIGURED_INSTRUCTION_PATH_BYTES
            || text.contains('\0')
        {
            return Err(format!(
                "instructions.files entries must be non-empty paths of at most {MAX_CONFIGURED_INSTRUCTION_PATH_BYTES} bytes"
            ));
        }
        if !path.is_absolute()
            || webcodex_runner_config::paths::project_path_has_parent_traversal(path)
        {
            return Err(
                "instructions.files entries must be absolute paths without parent traversal"
                    .to_string(),
            );
        }
        #[cfg(windows)]
        if webcodex_runner_config::paths::windows_project_path_kind(path)
            == Some(webcodex_runner_config::paths::WindowsProjectPathKind::UnsupportedNamespace)
        {
            return Err(
                "instructions.files contains an unsupported Windows path namespace".to_string(),
            );
        }
        let identity = configured_skill_root_identity(path);
        if !identities.insert(identity) {
            return Err("instructions.files contains duplicate path identities".to_string());
        }
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod instruction_windows_path_tests {
    use super::*;

    #[test]
    fn instruction_paths_follow_windows_namespace_and_traversal_rules() {
        let valid = InstructionsConfig {
            files: vec![PathBuf::from(r"C:\Users\alice\.codex\AGENTS.md")],
        };
        assert!(validate_instructions_config(&valid).is_ok());

        let parent = InstructionsConfig {
            files: vec![PathBuf::from(r"C:\Users\alice\..\bob\AGENTS.md")],
        };
        assert!(validate_instructions_config(&parent)
            .unwrap_err()
            .contains("without parent traversal"));

        // Canonical Windows paths use the supported verbatim disk/UNC forms.
        // Only device and generic verbatim namespaces are outside the contract.
        for path in [
            r"\\?\C:\Users\alice\.codex\AGENTS.md",
            r"\\server\share\AGENTS.md",
            r"\\?\UNC\server\share\AGENTS.md",
        ] {
            let config = InstructionsConfig {
                files: vec![PathBuf::from(path)],
            };
            assert!(validate_instructions_config(&config).is_ok(), "{path}");
        }
        for path in [r"\\.\device\AGENTS.md", r"\\?\GLOBALROOT\Device\AGENTS.md"] {
            let config = InstructionsConfig {
                files: vec![PathBuf::from(path)],
            };
            assert!(
                validate_instructions_config(&config)
                    .unwrap_err()
                    .contains("unsupported Windows path namespace"),
                "{path}"
            );
        }
        let aliases = InstructionsConfig {
            files: vec![
                PathBuf::from(r"C:\Users\alice\.codex\AGENTS.md"),
                PathBuf::from(r"\\?\C:\Users\alice\.codex\AGENTS.md"),
            ],
        };
        assert!(validate_instructions_config(&aliases)
            .unwrap_err()
            .contains("duplicate"));
    }
}

fn validate_skills_config(config: &SkillsConfig) -> Result<(), String> {
    use std::collections::HashSet;

    if config.roots.len() > MAX_CONFIGURED_SKILL_ROOTS {
        return Err(format!(
            "skills.roots may contain at most {MAX_CONFIGURED_SKILL_ROOTS} entries"
        ));
    }
    let mut identities = HashSet::with_capacity(config.roots.len());
    for root in &config.roots {
        let text = root.to_string_lossy();
        if text.is_empty()
            || text.len() > MAX_CONFIGURED_SKILL_ROOT_PATH_BYTES
            || text.contains('\0')
        {
            return Err(format!(
                "skills.roots entries must be non-empty paths of at most {MAX_CONFIGURED_SKILL_ROOT_PATH_BYTES} bytes"
            ));
        }
        if !root.is_absolute()
            || webcodex_runner_config::paths::project_path_has_parent_traversal(root)
        {
            return Err(
                "skills.roots entries must be absolute paths without parent traversal".to_string(),
            );
        }
        #[cfg(windows)]
        if webcodex_runner_config::paths::windows_project_path_kind(root)
            == Some(webcodex_runner_config::paths::WindowsProjectPathKind::UnsupportedNamespace)
        {
            return Err("skills.roots contains an unsupported Windows path namespace".to_string());
        }
        let identity = configured_skill_root_identity(root);
        if !identities.insert(identity) {
            return Err("skills.roots contains duplicate path identities".to_string());
        }
    }
    Ok(())
}

pub(crate) fn hostname() -> Option<String> {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn default_project_registry_dir() -> Result<PathBuf, String> {
    let base = default_client_base_dir()?;
    webcodex_runner_config::paths::select_project_registry_dir(&base)
}

pub(crate) fn project_registry_dir(cfg: &RunnerConfig) -> Result<PathBuf, String> {
    match &cfg.project_registry_dir {
        Some(project_registry_dir) => Ok(project_registry_dir.clone()),
        None => default_project_registry_dir(),
    }
}
