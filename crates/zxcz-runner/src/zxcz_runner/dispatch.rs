use super::external_tools::ExternalRoute;
use super::job_manager::{decode_failure_prestart_lifecycle, JobManager, PendingJobStart};
use super::{
    handle_checkpoint_capture_operation, handle_checkpoint_delete_operation,
    handle_checkpoint_restore_operation, handle_git_blob_operation, handle_git_log_operation,
    handle_git_snapshot_operation, handle_prepare_managed_worktree_operation,
    handle_probe_project_identity, handle_project_lifecycle_operation, handle_project_operation,
    handle_remove_managed_worktree_operation, handle_resolve_or_register_project_operation,
    handle_runner_instruction_request, CommandResult, HotRunnerConfig, ReloadableRunnerConfig,
    RunnerSink, ShellCommandResult, SubmitResultError,
};
use crate::zxcz_runner::file_dispatch::handle_file_operation_with_artifact_store;
use crate::zxcz_runner::shell::ShellExecutionContext;
use std::path::Path;
use std::sync::atomic::Ordering;
use zxcz_core::runner_operation::{
    RunnerFileOperation, RunnerJobOperation, RunnerOperation, RunnerProjectOperationKind,
    RunnerShellOperation,
};
use zxcz_core::runner_protocol::{
    RunnerConfigAction, RunnerConfigOperationRequest, RunnerJobUpdateRequest, RunnerRequest,
    EXTERNAL_SEARCH_REQUEST_PREFIX, RUNNER_CONFIG_RESPONSE_MAX_BYTES,
};

fn internal_search_script(command: &str) -> Option<&str> {
    let rest = command.strip_prefix(EXTERNAL_SEARCH_REQUEST_PREFIX)?;
    let script = rest.strip_prefix('\n')?;
    (!script.is_empty()).then_some(script)
}

fn invalid_command(message: impl Into<String>) -> CommandResult {
    CommandResult {
        exit_code: None,
        stdout: None,
        stderr: None,
        duration_ms: Some(0),
        error: Some(message.into()),
    }
}

fn unsupported_operation_result() -> CommandResult {
    invalid_command("operation_removed_in_zxcz_runner")
}

fn handle_runner_config_operation(
    runtime: &ReloadableRunnerConfig,
    operation: &RunnerConfigOperationRequest,
) -> CommandResult {
    let invalid = || {
        invalid_command(
            "invalid_runner_config_request: bounded typed config operation is required; request was not started",
        )
    };
    let response = match operation.action {
        RunnerConfigAction::Check => runtime.check_config(),
        RunnerConfigAction::Reload => {
            let Some(expected_generation) = operation.expected_generation else {
                return invalid();
            };
            runtime.reload_config(expected_generation)
        }
    };
    if response.validate().is_err() {
        return invalid_command(
            "invalid_runner_config_response: Runner config operation result was rejected",
        );
    }
    let Ok(stdout) = serde_json::to_string(&response) else {
        return invalid();
    };
    if stdout.len() > RUNNER_CONFIG_RESPONSE_MAX_BYTES {
        return invalid();
    }
    CommandResult {
        exit_code: Some(0),
        stdout: Some(stdout),
        stderr: None,
        duration_ms: Some(0),
        error: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RunnerDispatchOutcome {
    pub(crate) handled: bool,
    pub(crate) project_cache_invalidation_required: bool,
}

pub(super) fn runner_tool_trace_enabled() -> bool {
    std::env::var("ZXCZ_TOOL_REQUEST_TRACE")
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .is_some_and(|value| {
            matches!(
                value.as_str(),
                "1" | "true" | "yes" | "on" | "metadata" | "full"
            )
        })
}

fn run_native_shell_or_internal_search(
    config: &HotRunnerConfig,
    runtime: &ReloadableRunnerConfig,
    jobs: &JobManager,
    project_registry_dir: &Path,
    operation: &RunnerShellOperation,
) -> ShellCommandResult {
    let context = ShellExecutionContext {
        generation: config.generation,
        policy: &config.policy,
        shell: &config.shell,
        project_registry_dir,
        cache: jobs.prepared_profiles(),
        cwd: operation.cwd.as_deref(),
        timeout_secs: operation.timeout_secs,
        stop_requested: Some(runtime.shutdown_flag()),
    };
    if operation.command.lines().next() == Some(EXTERNAL_SEARCH_REQUEST_PREFIX) {
        let Some(script) = internal_search_script(&operation.command) else {
            return ShellCommandResult::not_started(invalid_command(
                "invalid_internal_search_request: generated search script is missing; command was not started",
            ));
        };
        return context.run_internal_search_script(script);
    }
    context.run_shell(
        &operation.command,
        operation.shell,
        operation.login,
        operation.stdin.as_deref(),
    )
}

fn submit_invalid_job_start(sink: &RunnerSink, request: &RunnerRequest, error: String) -> bool {
    let Some(job_id) = request.job_id.clone() else {
        return false;
    };
    let error = if error.contains("requires job_context") {
        "job start request is missing recovery context".to_string()
    } else {
        format!("invalid Runner Job request: {error}")
    };
    let command_execution_state = decode_failure_prestart_lifecycle(request);
    let _ = sink.send_job_update(&RunnerJobUpdateRequest {
        client_id: sink.client_id().to_string(),
        runner_instance_id: sink.runner_instance_id().to_string(),
        job_id,
        request_id: Some(request.request_id.clone()),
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
    true
}

/// Decoder failures are handled at the V2 boundary. The small amount of `kind`
/// matching here selects the existing result channel only; it never dispatches
/// execution semantics or recovers an operation from optional payload fields.
fn submit_decode_failure(
    sink: &RunnerSink,
    config: &HotRunnerConfig,
    runtime: &ReloadableRunnerConfig,
    request: RunnerRequest,
    error: String,
) -> Result<bool, SubmitResultError> {
    let request_id = request.request_id.clone();
    match request.kind.as_str() {
        "start_job"
        | "start_validation_job"
        | "start_process_job"
        | "start_detached_process_job"
        | "start_script_job" => {
            if submit_invalid_job_start(sink, &request, error.clone()) {
                Ok(true)
            } else {
                sink.submit_result_with_metadata(
                    request_id,
                    invalid_command(format!(
                        "invalid_runner_operation: {error}; command was not started"
                    )),
                    config,
                    runtime,
                )
                .map(|_| true)
            }
        }
        "coding_agent" | "mcp_gateway" | "plugin_gateway" | "persistent_shell" | "lsp" => sink
            .submit_result_with_metadata(request_id, unsupported_operation_result(), config, runtime)
            .map(|_| true),
        "run_shell" => sink
            .submit_shell_result_with_metadata(
                request_id,
                ShellCommandResult::not_started(invalid_command(format!(
                    "invalid_raw_shell_request: {error}; command was not started"
                ))),
                config,
                runtime,
            )
            .map(|_| true),
        "run_process" | "run_script" | "run_internal_posix_script" => {
            sink.submit_shell_result_with_metadata(
                request_id,
                ShellCommandResult::not_started(invalid_command(format!(
                    "invalid_runner_operation: {error}; command was not started"
                ))),
                config,
                runtime,
            )
            .map(|_| true)
        }
        kind if kind.starts_with("file_") && !RunnerFileOperation::is_wire_kind(kind) => sink
            .submit_result_with_metadata(
                request_id,
                invalid_command(
                    "unsupported_file_request_kind: unsupported file request kind; command was not started",
                ),
                config,
                runtime,
            )
            .map(|_| true),
        _ => sink
            .submit_result_with_metadata(
                request_id,
                invalid_command(format!(
                    "invalid_runner_operation: {error}; command was not started"
                )),
                config,
                runtime,
            )
            .map(|_| true),
    }
}

/// Execute one V2 request through the transport-neutral typed Runner ingress.
/// Polling, WebSocket, and QUIC all reach this function with the same wire DTO;
/// operation semantics are decoded exactly once before this exhaustive match.
pub(crate) fn dispatch_request_with_outcome(
    sink: &RunnerSink,
    config: &HotRunnerConfig,
    runtime: &ReloadableRunnerConfig,
    jobs: &JobManager,
    project_registry_dir: &Path,
    request: RunnerRequest,
) -> Result<RunnerDispatchOutcome, SubmitResultError> {
    if runner_tool_trace_enabled() {
        tracing::info!(
            event = "runner_tool_dispatch_started",
            runner_request_id = %request.request_id,
            runner_client_id = %request.client_id,
            runner_request_kind = %request.kind,
            runner_job_id = request.job_id.as_deref().unwrap_or("-"),
            runner_agent_instance_id = sink.runner_instance_id(),
            "runner_tool_dispatch_started"
        );
    }
    if runtime.shutdown_flag().load(Ordering::SeqCst) {
        return Ok(RunnerDispatchOutcome {
            handled: false,
            project_cache_invalidation_required: false,
        });
    }

    let invocation = match request.decode_invocation() {
        Ok(invocation) => invocation,
        Err(error) => {
            return submit_decode_failure(sink, config, runtime, request, error).map(|handled| {
                RunnerDispatchOutcome {
                    handled,
                    project_cache_invalidation_required: false,
                }
            })
        }
    };
    let project_cache_invalidation_required = matches!(
        &invocation.operation,
        RunnerOperation::Project(op) if op.kind.is_mutating()
    );
    let invocation_metadata = invocation.metadata.clone();
    let request_id = invocation.metadata.request_id.clone();
    let client_id = invocation.metadata.client_id.clone();
    let policy = &config.policy;
    let shell = &config.shell;

    let dispatch_result = match invocation.operation {
        RunnerOperation::McpGateway(_)
        | RunnerOperation::SshResource(_)
        | RunnerOperation::Computer(_)
        | RunnerOperation::Browser(_)
        | RunnerOperation::PersistentShell(_)
        | RunnerOperation::PlanProjectValidation(_)
        | RunnerOperation::PlanProjectBuild(_)
        | RunnerOperation::PlanProjectFormat(_)
        | RunnerOperation::Validation { .. }
        | RunnerOperation::JobInput(_) => sink
            .submit_result_with_metadata(
                request_id,
                unsupported_operation_result(),
                config,
                runtime,
            )
            .map(|_| true),
        RunnerOperation::RunnerInstruction(operation) => {
            let mut result = handle_runner_instruction_request(
                config.generation,
                &config.instructions,
                operation,
            );
            let current = runtime.snapshot();
            if current.generation != config.generation {
                result.stdout = Some(
                    serde_json::to_string(
                        &zxcz_core::runner_instruction::RunnerInstructionSnapshotResponse {
                            format:
                                zxcz_core::runner_instruction::RUNNER_INSTRUCTION_RESPONSE_FORMAT
                                    .into(),
                            generation: current.generation,
                            scan_complete: false,
                            files: Vec::new(),
                        },
                    )
                    .expect("instruction snapshot serialization"),
                );
                result.exit_code = Some(0);
                result.stderr = None;
                result.error = None;
            }
            sink.submit_result_with_metadata(request_id, result, &current, runtime)
                .map(|_| true)
        }
        RunnerOperation::RunnerConfig(operation) => {
            let result = handle_runner_config_operation(runtime, &operation);
            let current = runtime.snapshot();
            sink.submit_result_with_metadata(request_id, result, &current, runtime)
                .map(|_| true)
        }
        RunnerOperation::RunProcess(operation) => {
            let result = (ShellExecutionContext {
                generation: config.generation,
                policy,
                shell,
                project_registry_dir,
                cache: jobs.prepared_profiles(),
                cwd: operation.cwd.as_deref(),
                timeout_secs: operation.timeout_secs,
                stop_requested: Some(runtime.shutdown_flag()),
            })
            .run_process(
                &operation.process.executable,
                &operation.process.args,
                operation.stdin.as_deref(),
                &[],
                None,
                None,
            );
            sink.submit_shell_result_with_metadata(request_id, result, config, runtime)
                .map(|_| true)
        }
        RunnerOperation::RunScript(operation) => {
            let result = (ShellExecutionContext {
                generation: config.generation,
                policy,
                shell,
                project_registry_dir,
                cache: jobs.prepared_profiles(),
                cwd: operation.cwd.as_deref(),
                timeout_secs: operation.timeout_secs,
                stop_requested: Some(runtime.shutdown_flag()),
            })
            .run_script(&operation.script, operation.stdin.as_deref(), None);
            sink.submit_shell_result_with_metadata(request_id, result, config, runtime)
                .map(|_| true)
        }
        RunnerOperation::RunInternalPosixScript(operation) => {
            let result = (ShellExecutionContext {
                generation: config.generation,
                policy,
                shell,
                project_registry_dir,
                cache: jobs.prepared_profiles(),
                cwd: operation.cwd.as_deref(),
                timeout_secs: operation.timeout_secs,
                stop_requested: Some(runtime.shutdown_flag()),
            })
            .run_internal_posix_script(&operation.script.script);
            sink.submit_shell_result_with_metadata(request_id, result, config, runtime)
                .map(|_| true)
        }
        RunnerOperation::RunShell(operation) => {
            let ssh_resource = operation
                .job_context
                .as_ref()
                .and_then(|context| context.ssh_resource.as_deref());
            if ssh_resource.is_some() {
                sink.submit_shell_result_with_metadata(
                    request_id,
                    ShellCommandResult::not_started(unsupported_operation_result()),
                    config,
                    runtime,
                )
                .map(|_| true)
            } else if operation.shell.is_some() {
                let result = run_native_shell_or_internal_search(
                    config,
                    runtime,
                    jobs,
                    project_registry_dir,
                    &operation,
                );
                sink.submit_shell_result_with_metadata(request_id, result, config, runtime)
                    .map(|_| true)
            } else {
                match config.external_tools.route_with_shutdown(
                    policy,
                    &operation,
                    Some(runtime.shutdown_flag()),
                ) {
                    ExternalRoute::Handled(result) => sink
                        .submit_result_with_metadata(request_id, result, config, runtime)
                        .map(|_| true),
                    ExternalRoute::Native => {
                        let result = run_native_shell_or_internal_search(
                            config,
                            runtime,
                            jobs,
                            project_registry_dir,
                            &operation,
                        );
                        sink.submit_shell_result_with_metadata(request_id, result, config, runtime)
                            .map(|_| true)
                    }
                }
            }
        }
        RunnerOperation::File(operation) => {
            let result = handle_file_operation_with_artifact_store(
                policy,
                &operation,
                Some(project_registry_dir),
            );
            sink.submit_result_with_metadata(request_id, result, config, runtime)
                .map(|_| true)
        }
        RunnerOperation::Project(operation) => {
            let kind = operation.kind;
            let result = match kind {
                RunnerProjectOperationKind::Register | RunnerProjectOperationKind::Create => {
                    handle_project_operation(policy, project_registry_dir, &client_id, &operation)
                }
                RunnerProjectOperationKind::ProbeIdentity => handle_probe_project_identity(
                    policy,
                    project_registry_dir,
                    &client_id,
                    &operation,
                ),
                RunnerProjectOperationKind::ResolveOrRegister => {
                    handle_resolve_or_register_project_operation(
                        policy,
                        project_registry_dir,
                        &client_id,
                        &operation,
                    )
                }
                RunnerProjectOperationKind::PrepareManagedWorktree => {
                    handle_prepare_managed_worktree_operation(
                        policy,
                        project_registry_dir,
                        &client_id,
                        &operation,
                    )
                }
                RunnerProjectOperationKind::RemoveManagedWorktree => {
                    handle_remove_managed_worktree_operation(
                        policy,
                        project_registry_dir,
                        &client_id,
                        jobs,
                        &operation,
                    )
                }
                RunnerProjectOperationKind::CheckpointCapture => {
                    handle_checkpoint_capture_operation(
                        policy,
                        project_registry_dir,
                        &client_id,
                        &operation,
                    )
                }
                RunnerProjectOperationKind::CheckpointRestore => {
                    handle_checkpoint_restore_operation(
                        policy,
                        project_registry_dir,
                        &client_id,
                        &operation,
                    )
                }
                RunnerProjectOperationKind::CheckpointDelete => handle_checkpoint_delete_operation(
                    policy,
                    project_registry_dir,
                    &client_id,
                    &operation,
                ),
                RunnerProjectOperationKind::LifecycleEnable
                | RunnerProjectOperationKind::LifecycleDisable
                | RunnerProjectOperationKind::LifecycleUnregister
                | RunnerProjectOperationKind::UpdateAllowPatch => {
                    handle_project_lifecycle_operation(policy, project_registry_dir, &operation)
                }
                RunnerProjectOperationKind::GitSnapshot => {
                    handle_git_snapshot_operation(policy, &operation)
                }
                RunnerProjectOperationKind::GitBlob => {
                    handle_git_blob_operation(policy, &operation)
                }
                RunnerProjectOperationKind::GitLog => handle_git_log_operation(policy, &operation),
            };
            sink.submit_result_with_metadata(request_id, result, config, runtime)
                .map(|_| true)
        }
        RunnerOperation::Job(operation) => {
            if let RunnerJobOperation::Stop { job_id } = &operation {
                if let Err(error) = jobs.stop(job_id) {
                    eprintln!("zxcz-runner stop_job error: {error}");
                }
                Ok(true)
            } else {
                jobs.enqueue(
                    sink.clone(),
                    PendingJobStart::from_invocation(
                        config,
                        project_registry_dir,
                        invocation_metadata,
                        operation,
                    ),
                );
                Ok(true)
            }
        }
    };
    dispatch_result.map(|handled| RunnerDispatchOutcome {
        handled,
        project_cache_invalidation_required,
    })
}

#[cfg(test)]
pub(crate) fn dispatch_request(
    sink: &RunnerSink,
    config: &HotRunnerConfig,
    runtime: &ReloadableRunnerConfig,
    jobs: &JobManager,
    project_registry_dir: &Path,
    request: RunnerRequest,
) -> Result<bool, SubmitResultError> {
    dispatch_request_with_outcome(sink, config, runtime, jobs, project_registry_dir, request)
        .map(|outcome| outcome.handled)
}
