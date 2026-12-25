use super::project_resolution::ResolvedProject;
use serde_json::{json, Value};

use super::execution_admissions::{
    annotate_execution_lifecycle_and_admission, compute_execution_request_fingerprint,
    execution_admission_principal_partition, execution_admission_rejected_result,
    validate_client_request_id,
};
use super::helpers::{
    command_failed_message, command_outcome_unknown_message, command_rejected_message,
    command_timeout_message, project_relative_runner_cwd, resolve_runner_cwd,
    COMMAND_STDIO_TAIL_CHARS,
};
use super::shell::command_execution_state_name;
use super::structured_execution::{
    add_timeout_cap_notice, apply_runner_timeout_cap, await_structured_job_result,
    await_structured_request_result, StructuredExecutionBudget, StructuredRequestKind,
};
use super::tool_audit::{assertion_validation_identity, run_process_validation_identity};
use super::{ExecutionPurpose, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use crate::runner_http::{
    process_preview, JobStartContext, JobStartExecution, JobStartRequest, JobValidationCorrelation,
    ShellJobVisibility,
};
use crate::runner_protocol::{
    validate_process_argv, ShellCommandExecutionState, ShellJobCodexMetadata, ShellJobInfo,
    ShellProcessArgv, PROCESS_CWD_MAX_BYTES, PROCESS_STDIN_MAX_BYTES,
    STRUCTURED_EXECUTION_DIRECT_SYNC_TIMEOUT_MAX_SECS,
};
use webcodex_runner_registry::ExecutionAdmissionError;

/// Lightweight per-call expectation metadata for `run_process`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RunProcessExpectation {
    pub(crate) result_expectation: Option<String>,
    pub(crate) accepted_exit_codes: Vec<i64>,
}

impl RunProcessExpectation {
    pub(crate) fn from_arguments(tool_name: &str, arguments: &Value) -> Self {
        if tool_name != "run_process" {
            return Self::default();
        }
        let result_expectation = arguments
            .get("result_expectation")
            .and_then(Value::as_str)
            .map(str::to_string);
        let accepted_exit_codes = arguments
            .get("accepted_exit_codes")
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_i64).collect())
            .unwrap_or_default();
        Self {
            result_expectation,
            accepted_exit_codes,
        }
    }

    pub(crate) fn prevents_shell_recovery(&self) -> bool {
        !self.accepted_exit_codes.is_empty()
            || self
                .result_expectation
                .as_deref()
                .is_some_and(|value| value != "success")
    }

    pub(crate) fn evaluate(&self, success: bool, output: &Value) -> Option<bool> {
        if self.result_expectation.is_none() && self.accepted_exit_codes.is_empty() {
            return None;
        }
        let pending_job = output.get("job_id").and_then(Value::as_str).is_some()
            && output.get("exit_code").is_none_or(Value::is_null)
            && matches!(
                output.get("execution_state").and_then(Value::as_str),
                Some("started" | "queued" | "running")
            );
        if pending_job {
            return None;
        }
        let known_business_result = output.get("command_completed") == Some(&Value::Bool(true))
            && output.get("tool_failure") != Some(&Value::Bool(true))
            && output.get("execution_state").and_then(Value::as_str) == Some("completed");

        if !self.accepted_exit_codes.is_empty() {
            if known_business_result
                && output
                    .get("exit_code")
                    .and_then(Value::as_i64)
                    .is_some_and(|code| self.accepted_exit_codes.contains(&code))
            {
                Some(true)
            } else if !success || known_business_result {
                Some(false)
            } else {
                None
            }
        } else if self.result_expectation.as_deref() == Some("observe") {
            if known_business_result {
                Some(true)
            } else if !success {
                Some(false)
            } else {
                None
            }
        } else if self.result_expectation.as_deref() == Some("failure") {
            Some(!success && known_business_result)
        } else {
            Some(success && known_business_result)
        }
    }
}

fn command_started(state: ShellCommandExecutionState) -> bool {
    !matches!(state, ShellCommandExecutionState::NotStarted)
}

fn command_completed(state: ShellCommandExecutionState) -> bool {
    matches!(state, ShellCommandExecutionState::Completed)
}

pub(crate) fn success_output(
    exit_code: i32,
    stdout: String,
    stderr: String,
    duration_ms: Option<u64>,
) -> serde_json::Value {
    let (stdout_tail, stdout_truncated) =
        super::helpers::bounded_head_tail(&stdout, COMMAND_STDIO_TAIL_CHARS);
    let (stderr_tail, stderr_truncated) =
        super::helpers::bounded_head_tail(&stderr, COMMAND_STDIO_TAIL_CHARS);
    json!({
        "exit_code": exit_code,
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
        "stdout_lines": stdout.lines().count(),
        "stderr_lines": stderr.lines().count(),
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "duration_ms": duration_ms,
        "command_started": true,
        "command_completed": true,
        "command_ok": true,
        "execution_state": command_execution_state_name(ShellCommandExecutionState::Completed),
        "failure_kind": null,
        "tool_failure": false,
    })
}

pub(crate) fn command_failure_result(
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    duration_ms: Option<u64>,
    timeout_secs: u64,
    state: ShellCommandExecutionState,
) -> ToolResult {
    let (stdout_tail, stdout_truncated) =
        super::helpers::bounded_head_tail(&stdout, COMMAND_STDIO_TAIL_CHARS);
    let (stderr_tail, stderr_truncated) =
        super::helpers::bounded_head_tail(&stderr, COMMAND_STDIO_TAIL_CHARS);
    let timed_out = state == ShellCommandExecutionState::TimedOut;
    let output = json!({
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
        "stdout_lines": stdout.lines().count(),
        "stderr_lines": stderr.lines().count(),
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "command_started": command_started(state),
        "command_completed": command_completed(state),
        "command_ok": false,
        "execution_state": command_execution_state_name(state),
        "failure_kind": if timed_out { "timeout" } else { "command_exit_nonzero" },
        "tool_failure": false,
    });
    ToolResult {
        success: false,
        error: Some(if timed_out {
            command_timeout_message(timeout_secs, &stdout_tail, &stderr_tail)
        } else {
            command_failed_message(exit_code, &stdout_tail, &stderr_tail)
        }),
        output,
    }
}

pub(crate) fn process_tool_failure_result(
    message: impl Into<String>,
    failure_kind: &'static str,
    state: ShellCommandExecutionState,
) -> ToolResult {
    ToolResult::err_with_output(
        message.into(),
        json!({
            "command_started": command_started(state),
            "command_completed": command_completed(state),
            "command_ok": false,
            "exit_code": null,
            "execution_state": command_execution_state_name(state),
            "failure_kind": failure_kind,
            "tool_failure": true,
        }),
    )
}

pub(super) fn execution_project_rejected(error: super::ProjectResolverError) -> ToolResult {
    process_tool_failure_result(
        command_rejected_message(
            error.to_message(),
            "verify the project id with list_projects, then retry with a registered project.",
        ),
        "agent_offline",
        ShellCommandExecutionState::NotStarted,
    )
}

/// Project the typed rejection for this admission attempt. Previously admitted
/// Jobs retain their own lifecycle; callers handle detached recovery separately.
pub(crate) fn execution_admission_failure_result(
    error: ExecutionAdmissionError,
    next_step: &str,
) -> ToolResult {
    process_tool_failure_result(
        command_rejected_message(error.to_string(), next_step),
        error.failure_kind(),
        ShellCommandExecutionState::NotStarted,
    )
}

pub(crate) fn outcome_unknown_result(reason: impl AsRef<str>) -> ToolResult {
    process_tool_failure_result(
        command_outcome_unknown_message(reason),
        "outcome_unknown",
        ShellCommandExecutionState::OutcomeUnknown,
    )
}

/// Populate baseline continuation facts for structured execution results.
///
/// For non-Job unproven `outcome_unknown` outcomes, `terminal` defaults to `false`
/// (the caller cannot prove no remote process is still running). Durable Job
/// projections overwrite `terminal` from `orthogonal_job_lifecycle_fields` so a
/// terminal `lost` Job emits `terminal: true` while active or `recovering` Jobs
/// emit `terminal: false`.
pub(crate) fn add_structured_continuation_facts(
    result: &mut ToolResult,
    effective_timeout_secs: u64,
    sync_wait_secs: u64,
    async_handoff_available: bool,
) {
    let terminal = result
        .output
        .get("execution_state")
        .and_then(serde_json::Value::as_str)
        != Some("outcome_unknown");
    result.output["promoted_to_job"] = json!(false);
    result.output["terminal"] = json!(terminal);
    result.output["job_id"] = serde_json::Value::Null;
    result.output["job_status"] = serde_json::Value::Null;
    result.output["effective_timeout_secs"] = json!(effective_timeout_secs);
    result.output["sync_wait_secs"] = json!(sync_wait_secs);
    result.output["async_handoff_available"] = json!(async_handoff_available);
}

pub(crate) fn apply_output_truncation_metadata(
    output: &mut serde_json::Value,
    stdout_total_bytes: Option<u64>,
    stderr_total_bytes: Option<u64>,
) {
    let Some(obj) = output.as_object_mut() else {
        return;
    };
    let stdout_trunc = obj
        .get("stdout_truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let stderr_trunc = obj
        .get("stderr_truncated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    obj.insert("truncated".to_string(), json!(stdout_trunc || stderr_trunc));
    if let (Some(a), Some(b)) = (stdout_total_bytes, stderr_total_bytes) {
        obj.insert("total_bytes".to_string(), json!(a.saturating_add(b)));
    }
}

pub(crate) fn terminal_structured_job_result(
    job: &ShellJobInfo,
    stdout: String,
    stderr: String,
    timeout_secs: u64,
) -> ToolResult {
    let state = job
        .command_execution_state
        .unwrap_or(ShellCommandExecutionState::OutcomeUnknown);
    let mut result = match state {
        ShellCommandExecutionState::NotStarted => {
            let reason = job
                .error
                .as_deref()
                .unwrap_or("Runner rejected the structured execution before child spawn");
            process_tool_failure_result(
                command_rejected_message(
                    reason,
                    "inspect the rejection, correct the typed request, then retry.",
                ),
                classify_process_failure(reason),
                state,
            )
        }
        ShellCommandExecutionState::OutcomeUnknown => outcome_unknown_result(
            job.error
                .as_deref()
                .unwrap_or("the Runner lost a trustworthy terminal process result"),
        ),
        ShellCommandExecutionState::TimedOut => command_failure_result(
            job.exit_code,
            stdout,
            stderr,
            job.duration_ms,
            timeout_secs,
            state,
        ),
        ShellCommandExecutionState::Completed
            if job.status == "completed" && job.exit_code == Some(0) && job.error.is_none() =>
        {
            ToolResult::ok(success_output(0, stdout, stderr, job.duration_ms))
        }
        ShellCommandExecutionState::Completed => command_failure_result(
            job.exit_code,
            stdout,
            stderr,
            job.duration_ms,
            timeout_secs,
            state,
        ),
    };
    if job.stdout_log_truncated {
        result.output["stdout_truncated"] = json!(true);
    }
    if job.stderr_log_truncated {
        result.output["stderr_truncated"] = json!(true);
    }
    apply_output_truncation_metadata(
        &mut result.output,
        job.stdout_total_bytes,
        job.stderr_total_bytes,
    );
    result
}

// Compatibility boundary for untyped legacy errors. Registry admission errors
// must retain ExecutionAdmissionError through execution_admission_failure_result.
pub(crate) fn classify_process_failure(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("build_tool_unavailable") {
        "build_tool_unavailable"
    } else if lower.contains("interpreter_unavailable")
        || lower.contains("interpreter is unavailable")
    {
        "interpreter_unavailable"
    } else if lower.contains("script_setup_failed")
        || lower.contains("temporary script setup failed")
    {
        "script_setup_failed"
    } else if lower.contains("invalid_structured_script_request")
        || lower.starts_with("invalid_arguments:")
    {
        "invalid_arguments"
    } else if lower.contains("unsupported_executable_type") {
        "unsupported_executable_type"
    } else if lower.contains("capability_unavailable")
        || lower.contains("structured_process_argv")
        || lower.contains("does not support")
    {
        "capability_unavailable"
    } else if lower.contains("failed to spawn")
        || lower.contains("not found")
        || lower.contains("no such file")
        || lower.contains("cannot find")
        || lower.contains("executable is unavailable")
    {
        "spawn_failed"
    } else if lower.contains("offline")
        || lower.contains("not connected")
        || lower.contains("no connected")
        || lower.contains("unknown agent")
        || lower.contains("unknown_project")
    {
        "agent_offline"
    } else if lower.contains("permission")
        || lower.contains("denied")
        || lower.contains("outside")
        || lower.contains("not allowed")
        || lower.contains("sandbox")
    {
        "permission_denied"
    } else {
        "runtime_error"
    }
}

pub(super) fn validate_process_input(
    process: &ShellProcessArgv,
    stdin: Option<&str>,
    cwd: Option<&str>,
) -> Result<(), String> {
    validate_process_argv(process)?;
    if let Some(stdin) = stdin {
        if stdin.len() > PROCESS_STDIN_MAX_BYTES {
            return Err(format!(
                "stdin is too large; maximum is {PROCESS_STDIN_MAX_BYTES} bytes"
            ));
        }
        if stdin.contains('\0') {
            return Err("stdin cannot contain NUL bytes".to_string());
        }
    }
    if let Some(cwd) = cwd {
        if cwd.len() > PROCESS_CWD_MAX_BYTES {
            return Err(format!(
                "cwd is too long; maximum is {PROCESS_CWD_MAX_BYTES} bytes"
            ));
        }
        if cwd.contains('\0') {
            return Err("cwd cannot contain NUL bytes".to_string());
        }
    }
    Ok(())
}

fn decorate(
    output: &mut serde_json::Value,
    purpose: ExecutionPurpose,
    summary: &str,
    cwd: &str,
    executor: &str,
) {
    output["execution_source"] = json!("run_process");
    output["purpose"] = json!(purpose.as_str());
    output["process_summary"] = json!(summary);
    output["cwd"] = json!(cwd);
    output["executor"] = json!(executor);
}

impl ToolRuntime {
    /// Build a canonical shell call only for exact, lossless process forms.
    /// The caller re-enters shell authorization and policy before dispatch.
    /// Runner capabilities must advertise explicit shell selection and, for
    /// Bash login mode, support for that exact mode.
    pub(super) async fn process_shell_recovery_call(
        &self,
        call: &super::ToolCall,
        expectation: &RunProcessExpectation,
        ssh_resource: Option<&str>,
        resolved: Option<&super::project_resolution::ResolvedProject>,
    ) -> Option<serde_json::Value> {
        let super::ToolCall::RunProcess {
            project,
            executable,
            args,
            stdin,
            session_id,
            timeout_secs,
            sync_wait_secs,
            cwd,
            purpose,
            client_request_id,
            sent_after_seq,
        } = call
        else {
            return None;
        };
        if sent_after_seq.is_some_and(|seq| seq < 0)
            || (sent_after_seq.is_some() && client_request_id.is_none())
            || expectation.prevents_shell_recovery()
        {
            return None;
        }
        let login = executable == "bash" && args.first().is_some_and(|flag| flag == "-lc");
        if !matches!(executable.as_str(), "sh" | "bash")
            || args.len() != 2
            || !(args[0] == "-c" || login)
            || stdin.is_some()
            || cwd
                .as_ref()
                .is_some_and(|cwd| cwd.len() > PROCESS_CWD_MAX_BYTES || cwd.contains('\0'))
            || ssh_resource.is_some()
        {
            return None;
        }
        let process = ShellProcessArgv {
            executable: executable.clone(),
            args: args.clone(),
        };
        if validate_process_input(&process, None, cwd.as_deref())
            .err()
            .as_deref()
            != Some(
                "run_process does not accept shell command modes; use run_shell for shell grammar/short chains or run_script for program-like scripts",
            )
        {
            return None;
        }
        let resolved = resolved?;
        resolve_runner_cwd(&resolved.config, cwd.as_deref()).ok()?;
        let runner = self
            .runner_registry
            .get_runner_view(&resolved.config.client_id)
            .await?;
        if !runner.capabilities.explicit_shell_selection {
            return None;
        }
        if login && !runner.capabilities.bash_login_shell {
            return None;
        }
        let policy = runner.policy.as_ref()?;
        if !policy.allow_raw_shell {
            return None;
        }
        let available = policy
            .shell_profiles
            .as_ref()?
            .available_dialects
            .as_ref()?;
        if !available.iter().any(|dialect| dialect == executable) {
            return None;
        }
        let mut arguments =
            json!({"project": project, "shell": executable, "login": login, "command": args[1]});
        for (name, value) in [
            ("session_id", json!(session_id)),
            ("cwd", json!(cwd)),
            ("timeout_secs", json!(timeout_secs)),
            ("sync_wait_secs", json!(sync_wait_secs)),
            ("purpose", json!(purpose)),
            ("client_request_id", json!(client_request_id)),
            ("sent_after_seq", json!(sent_after_seq)),
        ] {
            if !value.is_null() {
                arguments[name] = value;
            }
        }
        // Use the real canonical parser, including wrapper-field validation.
        super::ToolCall::from_tool_name("run_shell", arguments.clone()).ok()?;
        Some(super::SuggestedToolCall::mechanically_followable("run_shell", arguments).to_value())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_process_with_contract_for_resource(
        &self,
        target: ResolvedProject,
        executable: String,
        args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: Option<u64>,
        sync_wait_secs: Option<u64>,
        cwd: Option<String>,
        purpose: Option<ExecutionPurpose>,
        ssh_resource: Option<&str>,
        session_id: Option<String>,
        client_request_id: Option<String>,
        sent_after_seq: Option<i64>,
        validation_assertion_name: Option<&str>,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        self.run_process_with_contract_mode(
            target,
            executable,
            args,
            stdin,
            timeout_secs,
            sync_wait_secs,
            cwd,
            purpose,
            ssh_resource,
            session_id,
            client_request_id,
            sent_after_seq,
            auth,
            validation_assertion_name,
            true,
        )
        .await
    }

    /// Execute one server-owned fixed process synchronously without exposing the
    /// model-facing structured-execution Job handoff. Effectful internal tools
    /// must not report success while their fixed mutation is still running.
    pub(super) async fn run_internal_process_sync(
        &self,
        project: String,
        executable: String,
        args: Vec<String>,
        timeout_secs: u64,
    ) -> ToolResult {
        let project = match self.resolve_project_input(&project).await {
            Ok(project) => project,
            Err(error) => return execution_project_rejected(error),
        };
        self.run_process_with_contract_mode(
            project,
            executable,
            args,
            None,
            Some(timeout_secs),
            None,
            None,
            Some(ExecutionPurpose::Operation),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_process_with_contract_mode(
        &self,
        target: ResolvedProject,
        executable: String,
        args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: Option<u64>,
        sync_wait_secs: Option<u64>,
        cwd: Option<String>,
        purpose: Option<ExecutionPurpose>,
        ssh_resource: Option<&str>,
        session_id: Option<String>,
        client_request_id: Option<String>,
        sent_after_seq: Option<i64>,
        auth: Option<&AuthContext>,
        validation_assertion_name: Option<&str>,
        allow_async_handoff: bool,
    ) -> ToolResult {
        let req_id_for_annotation = client_request_id.clone();
        let mut result = self
            .run_process_with_contract_mode_inner(
                target,
                executable,
                args,
                stdin,
                timeout_secs,
                sync_wait_secs,
                cwd,
                purpose,
                ssh_resource,
                session_id,
                client_request_id,
                sent_after_seq,
                auth,
                validation_assertion_name,
                allow_async_handoff,
            )
            .await;
        if result.output.get("current_admission_seq").is_none() {
            annotate_execution_lifecycle_and_admission(
                &mut result,
                req_id_for_annotation.as_deref(),
                self.current_execution_admission_seq(),
            );
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_process_with_contract_mode_inner(
        &self,
        target: ResolvedProject,
        executable: String,
        args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: Option<u64>,
        sync_wait_secs: Option<u64>,
        cwd: Option<String>,
        purpose: Option<ExecutionPurpose>,
        ssh_resource: Option<&str>,
        session_id: Option<String>,
        client_request_id: Option<String>,
        sent_after_seq: Option<i64>,
        auth: Option<&AuthContext>,
        validation_assertion_name: Option<&str>,
        allow_async_handoff: bool,
    ) -> ToolResult {
        if sent_after_seq.is_some() && client_request_id.is_none() {
            let mut result = process_tool_failure_result(
                command_rejected_message(
                    "sent_after_seq requires client_request_id",
                    "pass client_request_id alongside sent_after_seq, or omit both.",
                ),
                "invalid_arguments",
                ShellCommandExecutionState::NotStarted,
            );
            annotate_execution_lifecycle_and_admission(
                &mut result,
                None,
                self.current_execution_admission_seq(),
            );
            return result;
        }
        if let Some(ref req_id) = client_request_id {
            if let Err(error) = validate_client_request_id(req_id) {
                let mut result = process_tool_failure_result(
                    command_rejected_message(
                        error,
                        "provide a client_request_id of 1..=128 ASCII [A-Za-z0-9._:-] characters or omit it.",
                    ),
                    "invalid_arguments",
                    ShellCommandExecutionState::NotStarted,
                );
                annotate_execution_lifecycle_and_admission(
                    &mut result,
                    Some(req_id),
                    self.current_execution_admission_seq(),
                );
                return result;
            }
        }
        let project = target.resolved_id;
        let proj = target.config;
        let budget = match StructuredExecutionBudget::resolve_process_with_sync_wait(
            timeout_secs,
            sync_wait_secs,
        ) {
            Ok(budget) => budget,
            Err(error) => {
                return process_tool_failure_result(
                    command_rejected_message(
                        format!("run_process {error}"),
                        "pass positive timeout_secs/sync_wait_secs values or omit them for defaults; oversized values are clamped to the supported runtime and synchronous-wait ceilings.",
                    ),
                    "invalid_arguments",
                    ShellCommandExecutionState::NotStarted,
                )
            }
        };
        let process = ShellProcessArgv { executable, args };
        if let Err(error) = validate_process_input(&process, stdin.as_deref(), cwd.as_deref()) {
            return process_tool_failure_result(
                command_rejected_message(
                    error,
                    "correct the structured process fields and retry; use run_shell only when shell syntax is required.",
                ),
                "invalid_arguments",
                ShellCommandExecutionState::NotStarted,
            );
        }
        if ssh_resource.is_some() {
            return process_tool_failure_result(
                command_rejected_message(
                    "named Session SSH resources do not support native structured argv",
                    "use run_shell explicitly for this SSH resource, or run_process against the Runner-host project.",
                ),
                "unsupported_resource",
                ShellCommandExecutionState::NotStarted,
            );
        }
        let summary = process_preview(&process.executable, process.args.iter().map(String::as_str));
        let declared_purpose = purpose.unwrap_or_default();
        let validation_identity = run_process_validation_identity(
            &process.executable,
            &process.args,
            stdin.as_deref(),
            cwd.as_deref(),
            Some(declared_purpose.as_str()),
        )
        .map(|mut identity| {
            if let Some(assertion_name) = validation_assertion_name {
                identity.identity = assertion_validation_identity(assertion_name);
            }
            identity
        });

        let client_id = proj.client_id.clone();
        let (budget, timeout_notice) = apply_runner_timeout_cap(
            &self.runner_registry,
            &client_id,
            auth,
            timeout_secs,
            budget,
        )
        .await;
        let timeout = budget.effective_timeout_secs;
        let effective_cwd = match resolve_runner_cwd(&proj, cwd.as_deref()) {
                Ok(cwd) => cwd,
                Err(error) => {
                    return process_tool_failure_result(
                        command_rejected_message(
                            error,
                            "choose '.', an existing project-relative cwd, or an absolute path inside the registered project root.",
                        ),
                        "permission_denied",
                        ShellCommandExecutionState::NotStarted,
                    )
                }
            };
        let resolved_cwd =
            project_relative_runner_cwd(&proj, &effective_cwd).unwrap_or_else(|_| ".".to_string());
        // Generation-2 admission guarantees the complete typed structured
        // execution baseline. Only server-owned internal mutations may opt
        // out of model-facing durable Job handoff.
        let async_handoff_available = allow_async_handoff;
        if !async_handoff_available && timeout > STRUCTURED_EXECUTION_DIRECT_SYNC_TIMEOUT_MAX_SECS {
            let mut result = process_tool_failure_result(
                command_rejected_message(
                    "internal synchronous structured execution cannot hand off to a durable Job",
                    "keep this internal operation at timeout_secs <= 120.",
                ),
                "capability_unavailable",
                ShellCommandExecutionState::NotStarted,
            );
            decorate(
                &mut result.output,
                declared_purpose,
                &summary,
                &resolved_cwd,
                "agent",
            );
            add_structured_continuation_facts(
                &mut result,
                timeout,
                STRUCTURED_EXECUTION_DIRECT_SYNC_TIMEOUT_MAX_SECS,
                false,
            );
            return result;
        }
        let (admission_context, mut admission_lock_guard) = if let Some(ref req_id) =
            client_request_id
        {
            let principal_partition = match execution_admission_principal_partition(auth) {
                Ok(partition) => partition,
                Err(error) => {
                    let mut result = process_tool_failure_result(
                        command_rejected_message(
                            format!("execution admission authority unavailable: {error}"),
                            "authenticate with a canonical principal before using client_request_id.",
                        ),
                        "runtime_error",
                        ShellCommandExecutionState::NotStarted,
                    );
                    annotate_execution_lifecycle_and_admission(
                        &mut result,
                        Some(req_id),
                        self.current_execution_admission_seq(),
                    );
                    return result;
                }
            };
            let lock_guard = match self
                .acquire_execution_admission_key_lock(&principal_partition, &project, req_id)
                .await
            {
                Ok(guard) => guard,
                Err(err) => {
                    return self.admission_key_lock_error_result(
                        &principal_partition,
                        &project,
                        req_id,
                        err,
                        "process",
                    );
                }
            };
            let fingerprint = compute_execution_request_fingerprint(
                "run_process",
                &project,
                &json!({
                    "executable": &process.executable,
                    "args": &process.args,
                    "stdin_present": stdin.is_some(),
                    "cwd": &resolved_cwd,
                }),
            );
            match self.admit_execution_request_durable(
                &principal_partition,
                &project,
                req_id,
                sent_after_seq,
                &fingerprint,
            ) {
                Ok(Ok(_seq)) => (
                    Some((principal_partition, req_id.clone())),
                    Some(lock_guard),
                ),
                Ok(Err(rejection)) => {
                    return execution_admission_rejected_result(req_id, &rejection);
                }
                Err(error) => {
                    let mut result = process_tool_failure_result(
                        command_rejected_message(
                            error,
                            "execution admission store is unavailable; process was not started.",
                        ),
                        "runtime_error",
                        ShellCommandExecutionState::NotStarted,
                    );
                    annotate_execution_lifecycle_and_admission(
                        &mut result,
                        Some(req_id),
                        self.current_execution_admission_seq(),
                    );
                    return result;
                }
            }
        } else {
            (None, None)
        };
        if async_handoff_available && timeout > budget.sync_wait_secs {
            let codex_meta = client_request_id
                .as_ref()
                .map(|req_id| ShellJobCodexMetadata {
                    project: Some(project.clone()),
                    goal_id: None,
                    client_request_id: Some(req_id.clone()),
                    command: None,
                    kind: None,
                    suite: None,
                    script_path: None,
                    reason: None,
                    max_runtime_secs: None,
                });
            let job = self
                .runner_registry
                .start_job(
                    JobStartRequest {
                        client_id: client_id,
                        cwd: Some(effective_cwd),
                        timeout_secs: timeout,
                        execution: {
                            let correlation = JobValidationCorrelation {
                                validation_identity: validation_identity
                                    .as_ref()
                                    .map(|identity| identity.identity.clone()),
                                validation_tool: validation_identity.as_ref().and_then(
                                    |identity| identity.validation_tool.map(str::to_string),
                                ),
                                assertion_name: validation_identity
                                    .as_ref()
                                    .filter(|identity| identity.identity.starts_with("assertion:"))
                                    .and_then(|_| validation_assertion_name.map(str::to_string)),
                            };
                            JobStartExecution::Process {
                                process: process.clone(),
                                stdin: stdin.clone(),
                                correlation,
                            }
                        },
                        context: JobStartContext {
                            project_id: Some(project.clone()),
                            session_id: session_id,
                            project_cwd: Some(resolved_cwd.clone()),
                            purpose: Some(declared_purpose.as_str().to_string()),
                            shell: Some("direct_argv".to_string()),
                            visibility: ShellJobVisibility::HiddenUntilHandoff,
                        },
                        codex: codex_meta,
                    },
                    "tool_runtime".to_string(),
                    crate::runner_http::runner_access_from_auth(auth).as_ref(),
                )
                .await;
            let job = match job {
                Ok(job) => job,
                Err(error) => {
                    if let Some((ref principal, ref req_id)) = admission_context {
                        self.record_execution_admission_rejected_pre_dispatch_durable(
                            principal, &project, req_id,
                        );
                    }
                    let mut result = execution_admission_failure_result(
                        error,
                        "confirm the Runner is connected and advertises structured_execution_jobs, then retry only if target state proves no process started.",
                    );
                    decorate(
                        &mut result.output,
                        declared_purpose,
                        &summary,
                        &resolved_cwd,
                        "agent",
                    );
                    add_structured_continuation_facts(
                        &mut result,
                        timeout,
                        budget.sync_wait_secs,
                        true,
                    );
                    annotate_execution_lifecycle_and_admission(
                        &mut result,
                        client_request_id.as_deref(),
                        self.current_execution_admission_seq(),
                    );
                    return result;
                }
            };
            let job_recorded = if let Some((ref principal, ref req_id)) = admission_context {
                self.record_execution_admission_job_durable(
                    principal,
                    &project,
                    req_id,
                    &job.job_id,
                )
            } else {
                true
            };
            if job_recorded {
                // Release per-key lock only once job_id is durably recorded so concurrent
                // same-key retries immediately receive duplicate_client_request_id + job_id
                // instead of observing an unlinked admitted_uncertain row.
                drop(admission_lock_guard.take());
            }
            let mut result = match await_structured_job_result(
                self.runner_registry.clone(),
                job.job_id,
                self.structured_execution_sync_wait,
                auth,
                budget,
                &summary,
                declared_purpose,
                terminal_structured_job_result,
            )
            .await
            {
                Ok(result) => result,
                Err(failure) => {
                    let mut result = failure.into_tool_result(&project, budget);
                    annotate_execution_lifecycle_and_admission(
                        &mut result,
                        client_request_id.as_deref(),
                        self.current_execution_admission_seq(),
                    );
                    return result;
                }
            };
            let sync_terminal_without_promotion = result.output.get("promoted_to_job")
                != Some(&json!(true))
                && result.output.get("terminal") == Some(&json!(true))
                && result
                    .output
                    .get("job_id")
                    .is_none_or(serde_json::Value::is_null);
            if sync_terminal_without_promotion {
                if let Some((ref principal, ref req_id)) = admission_context {
                    self.record_execution_admission_completed_sync_durable(
                        principal, &project, req_id,
                    );
                }
            }
            add_timeout_cap_notice(&mut result, timeout_notice);
            decorate(
                &mut result.output,
                declared_purpose,
                &summary,
                &resolved_cwd,
                "agent",
            );
            annotate_execution_lifecycle_and_admission(
                &mut result,
                client_request_id.as_deref(),
                self.current_execution_admission_seq(),
            );
            return result;
        }
        let wait_timeout = timeout;
        let enqueued = self
            .runner_registry
            .enqueue_process_typed(
                client_id,
                Some(effective_cwd),
                process,
                stdin,
                timeout,
                wait_timeout,
                "tool_runtime".to_string(),
            )
            .await;
        let (request_id, receiver) = match enqueued {
            Ok(enqueued) => enqueued,
            Err(error) => {
                if let Some((ref principal, ref req_id)) = admission_context {
                    self.record_execution_admission_rejected_pre_dispatch_durable(
                        principal, &project, req_id,
                    );
                }
                let mut result = execution_admission_failure_result(
                    error,
                    "confirm the Runner is connected and advertises structured_process_argv, then retry only if target state proves no process started.",
                );
                annotate_execution_lifecycle_and_admission(
                    &mut result,
                    client_request_id.as_deref(),
                    self.current_execution_admission_seq(),
                );
                return result;
            }
        };
        let mut result = await_structured_request_result(
            &self.runner_registry,
            &request_id,
            receiver,
            wait_timeout,
            StructuredRequestKind::Process,
        )
        .await;
        if let Some((ref principal, ref req_id)) = admission_context {
            match result
                .output
                .get("execution_state")
                .and_then(serde_json::Value::as_str)
            {
                Some("completed" | "timed_out") => {
                    self.record_execution_admission_completed_sync_durable(
                        principal, &project, req_id,
                    );
                }
                Some("not_started") => {
                    self.record_execution_admission_rejected_pre_dispatch_durable(
                        principal, &project, req_id,
                    );
                }
                _ => {}
            }
        }
        decorate(
            &mut result.output,
            declared_purpose,
            &summary,
            &resolved_cwd,
            "agent",
        );
        add_structured_continuation_facts(
            &mut result,
            timeout,
            if async_handoff_available {
                budget.sync_wait_secs
            } else {
                timeout
            },
            async_handoff_available,
        );
        annotate_execution_lifecycle_and_admission(
            &mut result,
            client_request_id.as_deref(),
            self.current_execution_admission_seq(),
        );
        result
    }
}
