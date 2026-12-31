pub(crate) mod artifacts;
pub(crate) mod config;
pub(crate) mod dispatch;
pub(crate) mod execution_io;
pub(crate) mod external_tools;
pub(crate) mod file_access;
pub(crate) mod file_dispatch;
pub(crate) mod file_write_lock;
pub(crate) mod files;
pub(crate) mod git_snapshot;
pub(crate) mod host_privacy;
pub(crate) mod job_manager;
pub(crate) mod output;
pub(crate) mod output_fold;
pub(crate) mod output_text;
pub(crate) mod patches;
pub(crate) mod projects;
pub(crate) mod runner_instructions;
pub(crate) mod shell;
pub(crate) mod shutdown;
mod string_match;
pub(crate) mod transport;
pub(crate) mod util {
    pub(crate) use zxcz_process::{resolve_program_in_path, ResolvedProgram};
}

#[cfg(test)]
pub(crate) use artifacts::is_artifact_request_kind;
#[cfg(test)]
pub(crate) use config::{
    default_quic_alpn, default_quic_connect_timeout_secs, default_quic_keepalive_interval_secs,
    default_websocket_connect_timeout_secs, QuicClientConfig, ShellConfig, ShellProfileConfig,
    CLIENT_PROFILE_ERROR, DEFAULT_MAX_CONCURRENT_JOBS,
};
pub(crate) use config::{HotRunnerConfig, ReloadableRunnerConfig, RunnerPolicy};
#[cfg(test)]
pub(super) use dispatch::dispatch_request;
#[cfg(test)]
pub(crate) use files::is_basic_file_request_kind;
#[cfg(test)]
pub(crate) use files::resolve_requested_path;
#[cfg(test)]
pub(crate) use files::sha256_hex_bytes;
pub(crate) use git_snapshot::{
    handle_git_blob_operation, handle_git_log_operation, handle_git_snapshot_operation,
};
pub(crate) use output::{CommandResult, ShellCommandResult};
#[cfg(test)]
pub(crate) use patches::is_structured_edit_request_kind;
pub(crate) use projects::{
    handle_checkpoint_capture_operation, handle_checkpoint_delete_operation,
    handle_checkpoint_restore_operation, handle_prepare_managed_worktree_operation,
    handle_probe_project_identity, handle_project_lifecycle_operation, handle_project_operation,
    handle_remove_managed_worktree_operation, handle_resolve_or_register_project_operation,
};
#[cfg(test)]
pub(crate) use projects::{
    handle_prepare_managed_worktree, handle_project_lifecycle_op, handle_project_op,
    handle_remove_managed_worktree, handle_resolve_or_register_project,
    load_runner_project_summaries_from_dir,
};
#[cfg(test)]
pub(crate) use projects::{
    parse_runner_project_toml, runner_project_summary, validate_project_path_policy,
};
pub(crate) use runner_instructions::handle_runner_instruction_request;
pub(crate) use shell::explicit_shell_available;
#[cfg(test)]
pub(crate) use shell::{cwd_allowed, run_shell, PreparedShellProfileCache};
pub(crate) use string_match::contains_any;
#[cfg(all(test, unix))]
pub(crate) use transport::install_reload_listener;
#[cfg(test)]
pub(crate) use transport::{
    auto_transport_plan, build_ws_request, effective_transport, non_empty_token,
    quic_client_bind_addr_for, resolve_quic_config, resolve_quic_server_addrs, server_url_to_ws,
    websocket_session, ResultSubmission, RunnerRuntimeState, WS_OUTGOING_CAPACITY,
};
pub(crate) use transport::{RunnerSink, SubmitResultError};

#[cfg(test)]
pub(crate) use config::{
    client_profile_runner_config, load_config, max_concurrent_jobs, project_registry_dir,
    RunnerConfig,
};
#[cfg(test)]
pub(crate) use projects::RunnerProjectCache;
#[cfg(test)]
pub(crate) use transport::HttpSendConfig;
