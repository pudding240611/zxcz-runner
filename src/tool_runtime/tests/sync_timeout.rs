//! Timeout contracts for true synchronous helpers and structured validation.
//!
//! Model-facing run_shell now uses StructuredExecutionBudget; this module keeps
//! the legacy synchronous helper covered only for paths that genuinely remain
//! bounded by the Runner HTTP 120-second wait contract.

use super::support::*;
use crate::runner_protocol::{
    RunnerCapabilities, RunnerPollRequest, RunnerResultRequest, ShellCommandExecutionState,
};
use crate::tool_runtime::helpers::{resolve_sync_timeout_secs, MIN_SYNC_TIMEOUT_SECS};
use crate::tool_runtime::structured_execution::STRUCTURED_EXECUTION_SYNC_WAIT_SECS;
use crate::tool_runtime::{ToolCall, ToolResult};
use serde_json::json;

fn assert_timeout_rejected(result: &ToolResult, tool_name: &str) {
    assert!(
        !result.success,
        "{tool_name} should reject out-of-range timeout"
    );
    assert_eq!(result.output["command_started"], false);
    assert_eq!(result.output["failure_kind"], "invalid_arguments");
    assert_eq!(result.output["tool_failure"], true);
    assert!(result.output["exit_code"].is_null());
    let error = result.error.as_deref().unwrap_or("");
    assert!(
        error.contains(tool_name),
        "error should name calling tool {tool_name}: {error}"
    );
    assert!(
        error.contains("timeout_secs") && error.contains(&MIN_SYNC_TIMEOUT_SECS.to_string()),
        "error should describe the timeout range: {error}"
    );
    assert!(
        !error.to_ascii_lowercase().contains("runshell"),
        "error must not leak runShell implementation detail: {error}"
    );
    // "run_shell" is allowed only when it is the calling tool name.
    if tool_name != "run_shell" {
        assert!(
            !error.contains("run_shell"),
            "error must not leak run_shell implementation detail: {error}"
        );
    }
}

async fn assert_no_pending_shell_request(
    runtime: &crate::tool_runtime::ToolRuntime,
    client_id: &str,
) {
    let req = runtime
        .runner_registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst".to_string(),
        })
        .await
        .expect("poll should succeed");
    assert!(
        req.is_none(),
        "out-of-range timeout must not enqueue agent shell request: {req:?}"
    );
}

#[test]
fn resolve_sync_timeout_secs_clamps_true_sync_paths_and_rejects_zero() {
    assert_eq!(resolve_sync_timeout_secs(None, 60).unwrap(), 60);
    assert_eq!(resolve_sync_timeout_secs(Some(1), 120).unwrap(), 1);
    assert_eq!(resolve_sync_timeout_secs(Some(120), 120).unwrap(), 120);
    assert_eq!(resolve_sync_timeout_secs(Some(121), 120).unwrap(), 120);
    assert_eq!(resolve_sync_timeout_secs(Some(300), 120).unwrap(), 120);
    assert_eq!(resolve_sync_timeout_secs(Some(600), 60).unwrap(), 120);
    assert!(resolve_sync_timeout_secs(Some(0), 120).is_err());
}

#[test]
fn structured_validation_uses_structured_execution_early_handoff_default() {
    assert_eq!(STRUCTURED_EXECUTION_SYNC_WAIT_SECS, 10);
}

fn assert_sync_wait_rejected(result: &ToolResult, tool_name: &str) {
    assert!(!result.success, "{tool_name} sync wait should reject");
    assert_eq!(result.output["execution_state"], "not_started");
    assert_eq!(result.output["command_started"], false);
    assert_eq!(result.output["failure_kind"], "invalid_arguments");
    assert_eq!(result.output["tool_failure"], true);
    let error = result.error.as_deref().unwrap_or_default();
    assert!(error.contains(tool_name), "{error}");
    assert!(error.contains("sync_wait_secs"), "{error}");
}

#[tokio::test]
async fn run_shell_rejects_zero_timeout_before_enqueue() {
    let runtime = runtime_with_agent_project("sync-timeout-shell");
    let caps = RunnerCapabilities {
        shell: true,
        ..Default::default()
    };
    register_agent(&runtime, "sync-timeout-shell", None, caps).await;
    let project = agent_test_project_id("sync-timeout-shell");

    let result = runtime
        .run_shell(project, "echo hi".to_string(), Some(0), None)
        .await;
    assert_timeout_rejected(&result, "run_shell");
    assert_no_pending_shell_request(&runtime, "sync-timeout-shell").await;
}

#[tokio::test]
async fn undispatched_shared_capture_wait_timeout_reports_not_started() {
    let client_id = "sync-timeout-undispatched";
    let runtime = runtime_with_agent_project(client_id);
    let caps = RunnerCapabilities {
        shell: true,
        ..Default::default()
    };
    register_agent(&runtime, client_id, None, caps).await;
    let project = agent_test_project_id(client_id);

    let output = runtime
        .run_project_command_capture(&project, "cargo check".to_string(), 1, None)
        .await
        .expect("capture wait timeout is a lifecycle result");

    assert_eq!(
        output.execution_state,
        ShellCommandExecutionState::NotStarted
    );
    assert!(output.exit_code.is_none());
    assert!(output
        .error
        .as_deref()
        .is_some_and(|error| error.contains("timed out waiting 1 seconds for agent shell result")));
    let client = runtime
        .runner_registry
        .get_runner_view(client_id)
        .await
        .expect("registered client");
    assert_eq!(client.pending_requests, 0);
}

#[tokio::test]
async fn shared_capture_missing_pending_record_reports_outcome_unknown() {
    let client_id = "sync-timeout-missing-record";
    let runtime = runtime_with_agent_project(client_id);
    let caps = RunnerCapabilities {
        shell: true,
        ..Default::default()
    };
    register_agent(&runtime, client_id, None, caps).await;
    let project = agent_test_project_id(client_id);

    let capture = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .run_project_command_capture(&project, "cargo check".to_string(), 60, None)
                .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, client_id).await;
    assert_eq!(
        runtime
            .runner_registry
            .cancel_request_dispatch_state(&request.request_id)
            .await,
        Some(true)
    );

    let output = capture
        .await
        .unwrap()
        .expect("a dropped waiter after dispatch is a lifecycle result");
    assert_eq!(
        output.execution_state,
        ShellCommandExecutionState::OutcomeUnknown
    );
    assert!(output
        .error
        .as_deref()
        .is_some_and(|error| error.contains("after dispatch may have occurred")));
}
