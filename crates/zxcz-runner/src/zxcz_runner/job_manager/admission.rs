//! Exact Job context validation, admission fences and local concurrency queues.

use super::lifecycle::{job_prestart_lifecycle, runner_job_is_active};
use super::*;
use zxcz_core::workflow_session_contract::ExecutionPurpose;

pub(super) fn validate_runner_job_context_operation(
    context: &ShellJobContext,
    operation: &RunnerJobOperation,
    client_id: &str,
) -> Result<(), String> {
    const MAX_CONTEXT_FIELD_CHARS: usize = 1_024;
    const MAX_COMMAND_PREVIEW_CHARS: usize = 121;
    let bounded =
        |value: &str, max_chars: usize| !value.contains('\0') && value.chars().count() <= max_chars;
    if !operation.is_start() {
        return Err("stop_job is not a Job start operation".to_string());
    }
    if matches!(
        operation,
        RunnerJobOperation::StartValidation(_)
            | RunnerJobOperation::StartBuild(_)
            | RunnerJobOperation::StartFormat(_)
            | RunnerJobOperation::StartInteractiveProcess(_)
            | RunnerJobOperation::StartDetachedProcess(_)
    ) || context.ssh_resource.is_some()
    {
        return Err("operation_removed_in_zxcz_runner".to_string());
    }
    if operation.context() != Some(context) {
        return Err("job recovery context does not match the typed Job operation".to_string());
    }
    if !bounded(&context.command_preview, MAX_COMMAND_PREVIEW_CHARS)
        || context.command_preview.contains(['\r', '\n'])
    {
        return Err("job recovery context command_preview is invalid or oversized".to_string());
    }
    for (name, value) in [
        ("project_cwd", context.project_cwd.as_deref()),
        ("cwd", context.cwd.as_deref()),
        ("purpose", context.purpose.as_deref()),
        ("shell", context.shell.as_deref()),
    ] {
        if value.is_some_and(|value| !bounded(value, MAX_CONTEXT_FIELD_CHARS)) {
            return Err(format!(
                "job recovery context {name} is invalid or oversized"
            ));
        }
    }
    if context.cwd.as_deref() != operation.cwd() {
        return Err("job recovery context cwd does not match the execution request".to_string());
    }
    if context
        .purpose
        .as_deref()
        .is_some_and(|purpose| ExecutionPurpose::parse(purpose).is_none())
    {
        return Err("job recovery context purpose is invalid".to_string());
    }
    if context
        .shell
        .as_deref()
        .is_some_and(|shell| !ShellJobContext::is_valid_shell(shell))
    {
        return Err("job recovery context shell is invalid".to_string());
    }
    if !context.validation_steps.is_empty() || !context.validation_steps_are_valid() {
        return Err("job recovery context validation_steps are invalid".to_string());
    }
    if context.validation.is_some() || !context.validation_metadata_is_valid() {
        return Err("job recovery context validation metadata is invalid".to_string());
    }
    if context
        .structured_execution
        .as_ref()
        .is_some_and(|metadata| !metadata.is_valid())
    {
        return Err("job recovery context structured execution metadata is invalid".to_string());
    }

    match operation {
        RunnerJobOperation::StartShell(operation) => {
            runner_protocol::validate_raw_shell_wire_command(&operation.command)?;
        }
        RunnerJobOperation::StartProcess(operation) => {
            runner_protocol::validate_process_argv(&operation.process)?;
            validate_runner_structured_common(
                operation.cwd.as_deref(),
                operation.stdin.as_deref(),
                operation.timeout_secs,
                runner_protocol::PROCESS_TIMEOUT_MAX_SECS,
            )?;
        }
        RunnerJobOperation::StartScript(operation) => {
            runner_protocol::validate_script_request(
                &operation.script,
                operation.stdin.as_deref(),
                operation.cwd.as_deref(),
                operation.timeout_secs,
            )?;
        }
        RunnerJobOperation::StartValidation(_)
        | RunnerJobOperation::StartBuild(_)
        | RunnerJobOperation::StartFormat(_)
        | RunnerJobOperation::StartInteractiveProcess(_)
        | RunnerJobOperation::StartDetachedProcess(_) => {
            return Err("operation_removed_in_zxcz_runner".to_string());
        }
        RunnerJobOperation::Stop { .. } => unreachable!("stop rejected above"),
    }

    if context.structured_execution != operation.expected_structured_execution() {
        return Err(
            "job recovery context structured execution metadata does not match request".to_string(),
        );
    }
    if let Some(project_id) = context.runtime_project_id.as_deref() {
        let prefix = format!("agent:{client_id}:");
        if !bounded(project_id, MAX_CONTEXT_FIELD_CHARS)
            || project_id
                .strip_prefix(&prefix)
                .is_none_or(|suffix| suffix.is_empty())
        {
            return Err(
                "job recovery context runtime_project_id does not match the runner".to_string(),
            );
        }
    }
    if let Some(session_id) = context.workflow_session_id.as_deref() {
        if context.runtime_project_id.is_none()
            || !zxcz_core::workflow_session_contract::is_valid_session_id(session_id)
        {
            return Err("job recovery context workflow_session_id is invalid".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn validate_runner_job_context(
    context: &ShellJobContext,
    request: &RunnerRequest,
    client_id: &str,
) -> Result<(), String> {
    let mut request = request.clone();
    request.job_context = Some(context.clone());
    match request.decode_operation()? {
        runner_operation::RunnerOperation::Job(operation) => {
            validate_runner_job_context_operation(context, &operation, client_id)
        }
        _ => Err("request is not a Runner Job operation".to_string()),
    }
}

pub(super) fn validate_runner_structured_common(
    cwd: Option<&str>,
    stdin: Option<&str>,
    timeout_secs: u64,
    timeout_max_secs: u64,
) -> Result<(), String> {
    if let Some(stdin) = stdin {
        if stdin.len() > runner_protocol::PROCESS_STDIN_MAX_BYTES {
            return Err(format!(
                "stdin is too large; maximum is {} bytes",
                runner_protocol::PROCESS_STDIN_MAX_BYTES
            ));
        }
        if stdin.contains('\0') {
            return Err("stdin cannot contain NUL bytes".to_string());
        }
    }
    if let Some(cwd) = cwd {
        if cwd.len() > runner_protocol::PROCESS_CWD_MAX_BYTES {
            return Err(format!(
                "cwd is too long; maximum is {} bytes",
                runner_protocol::PROCESS_CWD_MAX_BYTES
            ));
        }
        if cwd.contains('\0') {
            return Err("cwd cannot contain NUL bytes".to_string());
        }
    }
    if !(runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MIN_SECS..=timeout_max_secs)
        .contains(&timeout_secs)
    {
        return Err(format!(
            "timeout_secs must be between {} and {}",
            runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MIN_SECS,
            timeout_max_secs
        ));
    }
    Ok(())
}

impl JobManager {
    pub(super) fn shutdown_rejection(&self, operation: &RunnerJobOperation) {
        self.fail_job(operation, "runner is shutting down".to_string());
    }

    pub(in crate::zxcz_runner) fn enqueue(&self, sink: RunnerSink, start: PendingJobStart) {
        if !start.operation.is_start() {
            return;
        }
        let job_id = start.operation.job_id().to_string();
        let Some(context) = start.operation.context().cloned() else {
            return;
        };
        if let Err(error) =
            validate_runner_job_context_operation(&context, &start.operation, sink.client_id())
        {
            let command_execution_state = job_prestart_lifecycle(&start.operation);
            let _ = sink.send_job_update(&RunnerJobUpdateRequest {
                client_id: sink.client_id().to_string(),
                runner_instance_id: sink.runner_instance_id().to_string(),
                job_id,
                request_id: Some(start.metadata.request_id.clone()),
                update_seq: Some(1),
                status: "failed".to_string(),
                stdout_chunk: None,
                stderr_chunk: None,
                log_snapshot: None,
                exit_code: None,
                duration_ms: Some(0),
                error: Some(error),
                command_execution_state,
                validation_progress: None,
                test_count_evidence: None,
                format_mutation: None,
                build_artifacts: None,
                activity: None,
                finished: true,
            });
            return;
        }
        let client_id = sink.client_id().to_string();
        let runner_instance_id = sink.runner_instance_id().to_string();
        let (queue_locally, immediate_failure) = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            let shutting_down = self.shutting_down.load(Ordering::SeqCst);
            let mut jobs = lock_unpoison(&self.jobs);
            if jobs.contains_key(&job_id) {
                return;
            }
            let active_count = jobs
                .values()
                .filter(|job| runner_job_is_active(&job.snapshot.status))
                .count();
            let reserved = jobs
                .values()
                .filter(|job| {
                    job.client_id == client_id
                        && job.slot_reserved
                        && runner_job_is_active(&job.snapshot.status)
                })
                .count();
            let inventory_full = active_count >= JOB_INVENTORY_MAX_ACTIVE_JOBS;
            let worktree_deleting =
                self.is_worktree_deleting_locked(&client_id, &context, start.operation.cwd());
            let immediate_failure = if worktree_deleting {
                Some("managed worktree is currently being removed".to_string())
            } else if inventory_full {
                Some(format!(
                    "runner active job inventory limit reached ({})",
                    JOB_INVENTORY_MAX_ACTIVE_JOBS
                ))
            } else if shutting_down {
                Some("runner is shutting down".to_string())
            } else {
                None
            };
            let queue_locally = immediate_failure.is_none()
                && (reserved >= self.concurrency_limit()
                    || !lock_unpoison(&self.queued).is_empty());
            let slot_reserved = immediate_failure.is_none() && !queue_locally;
            let now = chrono::Utc::now()
                .timestamp()
                .max(start.metadata.created_at);
            let terminal = immediate_failure.is_some();
            jobs.insert(
                job_id.clone(),
                RunningJob {
                    client_id: client_id.clone(),
                    runner_instance_id,
                    snapshot: ShellJobSnapshot {
                        job_id: job_id.clone(),
                        request_id: start.metadata.request_id.clone(),
                        status: if terminal {
                            "failed".to_string()
                        } else {
                            "agent_queued".to_string()
                        },
                        update_seq: u64::from(terminal),
                        created_at: start.metadata.created_at,
                        started_at: None,
                        ended_at: terminal.then_some(now),
                        exit_code: None,
                        duration_ms: terminal.then_some(0),
                        error: immediate_failure.clone(),
                        command_execution_state: terminal
                            .then(|| job_prestart_lifecycle(&start.operation))
                            .flatten(),
                        context,
                        stdout: ShellJobStreamSnapshot {
                            total_bytes: Some(0),
                            ..Default::default()
                        },
                        stderr: ShellJobStreamSnapshot {
                            total_bytes: Some(0),
                            ..Default::default()
                        },
                        validation_progress: None,
                        test_count_evidence: None,
                        format_mutation: None,
                        build_artifacts: None,
                        activity: None,
                    },
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved,
                    unacknowledged_terminal_seq: terminal.then_some(1),
                },
            );
            crate::zxcz_runner::host_privacy::register_live_retained_job(&job_id);
            drop(jobs);
            if queue_locally {
                lock_unpoison(&self.queued).push_back(start.clone());
            }
            (queue_locally, immediate_failure)
        };
        if let Some(error) = immediate_failure {
            debug_assert!(!error.is_empty());
            self.resend_snapshot(&job_id);
            self.prune_terminal_records();
            return;
        }
        self.update_and_send(
            &job_id,
            RunnerJobDelta {
                status: "agent_queued".to_string(),
                ..Default::default()
            },
        );
        if queue_locally {
            self.start_available_queued();
            return;
        }
        self.start_now(start);
    }

    pub(super) fn start_now(&self, start: PendingJobStart) {
        if self.shutting_down.load(Ordering::SeqCst) {
            self.shutdown_rejection(&start.operation);
            return;
        }
        match &start.operation {
            RunnerJobOperation::StartValidation(_)
            | RunnerJobOperation::StartBuild(_)
            | RunnerJobOperation::StartFormat(_)
            | RunnerJobOperation::StartInteractiveProcess(_)
            | RunnerJobOperation::StartDetachedProcess(_) => {
                self.fail_job(
                    &start.operation,
                    "operation_removed_in_zxcz_runner".to_string(),
                );
            }
            RunnerJobOperation::StartProcess(_) | RunnerJobOperation::StartScript(_) => {
                self.start_structured_job(start)
            }
            RunnerJobOperation::StartShell(_) => self.start_shell_job(start),
            RunnerJobOperation::Stop { .. } => {
                unreachable!("stop Job operation cannot enter the start queue")
            }
        }
    }

    pub(crate) fn start_available_queued(&self) {
        loop {
            if self.shutting_down.load(Ordering::SeqCst) {
                // Shutdown owns cancellation and terminalization of these entries.
                return;
            }
            let next = {
                let _lifecycle = lock_unpoison(&self.lifecycle);
                if self.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                let mut jobs = lock_unpoison(&self.jobs);
                let mut queued = lock_unpoison(&self.queued);
                let mut selected = None;
                for (idx, queued_start) in queued.iter().enumerate() {
                    let reserved = jobs
                        .values()
                        .filter(|job| {
                            job.client_id == queued_start.metadata.client_id
                                && job.slot_reserved
                                && runner_job_is_active(&job.snapshot.status)
                        })
                        .count();
                    if reserved < self.concurrency_limit() {
                        selected = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = selected {
                    let job_id = queued[idx].operation.job_id();
                    if let Some(job) = jobs.get_mut(job_id) {
                        job.slot_reserved = true;
                    }
                    queued.remove(idx)
                } else {
                    None
                }
            };
            let Some(start) = next else {
                return;
            };
            self.start_now(start);
        }
    }
}
