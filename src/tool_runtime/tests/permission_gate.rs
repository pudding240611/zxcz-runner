//! Phase 2 permission pre-exec gate: single evaluation, mode matrix, mutation side effects.

use super::super::kernel::{ToolCallContext, ToolCallRequest, ToolTransport};
use super::super::permissions::{AuthorityMode, EffectiveAuthorityConfig, PermissionEvaluator};
use super::super::*;
use super::support::*;
use crate::runner_protocol::RunnerCapabilities;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn write_tool_call(
    project: String,
    path: &str,
    content: &str,
    session_id: Option<String>,
) -> ToolCall {
    ToolCall::WriteProjectFile {
        project,
        path: path.to_string(),
        content: content.to_string(),
        session_id,
        overwrite: None,
        expected_read_revision: None,
    }
}

fn runtime_with_mode(client_id: &str, mode: AuthorityMode) -> ToolRuntime {
    runtime_with_agent_project(client_id)
        .with_permission_evaluator(PermissionEvaluator::with_mode(mode))
}

fn runtime_with_config(client_id: &str, config: EffectiveAuthorityConfig) -> ToolRuntime {
    runtime_with_agent_project(client_id)
        .with_permission_evaluator(PermissionEvaluator::with_config(config))
}

async fn register_write_agent(runtime: &ToolRuntime, client_id: &str) {
    register_agent(
        runtime,
        client_id,
        None,
        RunnerCapabilities {
            file_write: true,
            shell: true,
            git: true,
            ..Default::default()
        },
    )
    .await;
}

/// Complete a successful agent write so the mutation path can finish.
async fn complete_write_ok(runtime: &ToolRuntime, client_id: &str, path: &str) {
    let req = wait_for_patch_agent_request(runtime, client_id).await;
    assert_eq!(req.kind, "file_write_project_file");
    let payload: serde_json::Value =
        serde_json::from_str(req.content.as_deref().expect("file-op payload")).unwrap();
    assert_eq!(payload["path"], path);
    complete_patch_agent_request(
        runtime,
        client_id,
        &req.request_id,
        0,
        &format!(r#"{{"path":"{path}","bytes_written":4,"sha256":"abc","changed":true,"state_changed":true,"execution_state":"completed"}}"#),
        "",
    )
    .await;
}

#[tokio::test]
async fn trusted_agent_evaluates_once_executes_and_attaches_same_decision() {
    let counter = Arc::new(AtomicUsize::new(0));
    let client_id = "perm-auto-once";
    let runtime = runtime_with_agent_project(client_id).with_permission_evaluator(
        PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent)
            .with_eval_counter(counter.clone()),
    );
    register_write_agent(&runtime, client_id).await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    write_tool_call(project, "src/once.txt", "hi\n", None),
                    Some(&bootstrap),
                )
                .await
        }
    });
    complete_write_ok(&runtime, client_id, "src/once.txt").await;
    let result = task.await.unwrap();

    assert!(result.success, "{:?}", result.error);
    assert_eq!(counter.load(Ordering::SeqCst), 1, "evaluator must run once");
    assert_eq!(result.output["permission"]["status"], "auto_approved");
    assert_eq!(result.output["permission"]["policy"], "trusted_agent");
    assert_eq!(
        result.output["permission"]["reason"],
        "trusted_agent_authority"
    );
    let request_id = result.output["permission"]["request_id"]
        .as_str()
        .expect("request_id");
    assert!(request_id.starts_with("wc_perm_"), "{request_id}");
}

#[tokio::test]
async fn restricted_blocks_mutation_before_agent_enqueue() {
    let client_id = "perm-require";
    let runtime = runtime_with_mode(client_id, AuthorityMode::Restricted);
    register_write_agent(&runtime, client_id).await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let result = runtime
        .dispatch_with_auth(
            write_tool_call(project, "src/blocked.txt", "must-not-write\n", None),
            Some(&bootstrap),
        )
        .await;

    assert!(!result.success);
    assert_eq!(result.output["error_kind"], "permission_denied");
    assert_eq!(result.output["failure_kind"], "permission_denied");
    assert_eq!(result.output["permission"]["status"], "denied");
    assert_eq!(
        result.output["permission"]["reason"],
        "restricted_requires_human_authorization"
    );
    assert_ne!(result.output["permission"]["status"], "auto_approved");
    let err = result.error.as_deref().unwrap();
    assert!(
        err.contains("restricted authority mode requires human authorization"),
        "{err}"
    );
    assert!(
        probe_patch_agent_request(&runtime, client_id)
            .await
            .is_none(),
        "restricted authority must not enqueue mutation"
    );
}

#[tokio::test]
async fn invalid_mode_blocks_mutation_and_does_not_auto_approve() {
    let client_id = "perm-invalid";
    let runtime = runtime_with_config(
        client_id,
        EffectiveAuthorityConfig::from_raw(Some("totally_bogus_mode")),
    );
    register_write_agent(&runtime, client_id).await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let result = runtime
        .dispatch_with_auth(
            write_tool_call(project, "src/invalid-mode.txt", "nope\n", None),
            Some(&bootstrap),
        )
        .await;

    assert!(!result.success);
    assert_eq!(result.output["error_kind"], "permission_denied");
    assert_eq!(result.output["permission"]["status"], "denied");
    assert_ne!(result.output["permission"]["status"], "auto_approved");
    assert!(
        result.output["permission"]["reason"]
            .as_str()
            .unwrap()
            .contains("invalid_authority_mode"),
        "{:?}",
        result.output["permission"]["reason"]
    );
    let err = result.error.as_deref().unwrap();
    assert!(
        err.contains("WEBCODEX_AUTHORITY_MODE") || err.contains("invalid"),
        "{err}"
    );
    assert!(
        probe_patch_agent_request(&runtime, client_id)
            .await
            .is_none(),
        "invalid mode must not enqueue mutation"
    );
}

#[tokio::test]
async fn observe_tool_skips_permission_evaluator() {
    let counter = Arc::new(AtomicUsize::new(0));
    let client_id = "perm-observe";
    let runtime = runtime_with_agent_project(client_id).with_permission_evaluator(
        PermissionEvaluator::with_mode(AuthorityMode::Restricted)
            .with_eval_counter(counter.clone()),
    );
    register_agent(
        &runtime,
        client_id,
        None,
        RunnerCapabilities {
            file_read: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![crate::tool_runtime::ReadFilesItem {
                            path: "README.md".to_string(),
                            start_line: None,
                            limit: None,
                            expected_read_revision: None,
                        }],
                        session_id: None,
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let req = wait_for_patch_agent_request(&runtime, client_id).await;
    complete_patch_agent_request(
        &runtime,
        client_id,
        &req.request_id,
        0,
        &canonical_agent_file_read_output("hello\n", 1),
        "",
    )
    .await;
    let result = task.await.unwrap();

    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "ApprovalPolicy::None must skip PermissionEvaluator"
    );
    assert!(
        result.output.get("permission").is_none(),
        "observe tools must not invent permission records: {:?}",
        result.output.get("permission")
    );
}

#[tokio::test]
async fn kernel_path_preserves_permission_denial_for_model_recovery() {
    let client_id = "perm-kernel-denied";
    let runtime = runtime_with_mode(client_id, AuthorityMode::Restricted);
    register_write_agent(&runtime, client_id).await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let outcome = runtime
        .call_tool_with_context(
            ToolCallRequest {
                tool_name: "write_project_file".to_string(),
                arguments: json!({
                    "project": project,
                    "path": "src/kernel-denied.txt",
                    "content": "nope\n",
                }),
            },
            ToolCallContext {
                transport: ToolTransport::Api,
                auth: Some(&bootstrap),
                window: None,
            },
        )
        .await;

    assert!(!outcome.success);
    let result = outcome.result.expect("permission denial tool result");
    assert_eq!(result.output["error_kind"], "permission_denied");
    assert_eq!(result.output["permission"]["status"], "denied");
    assert_eq!(
        result.output["permission"]["reason"],
        "restricted_requires_human_authorization"
    );
    assert!(probe_patch_agent_request(&runtime, client_id)
        .await
        .is_none());
}

#[tokio::test]
async fn kernel_path_does_not_double_evaluate_or_duplicate_request_id() {
    let counter = Arc::new(AtomicUsize::new(0));
    let client_id = "perm-kernel-once";
    let runtime = runtime_with_agent_project(client_id).with_permission_evaluator(
        PermissionEvaluator::with_mode(AuthorityMode::TrustedAgent)
            .with_eval_counter(counter.clone()),
    );
    register_write_agent(&runtime, client_id).await;
    let project = agent_test_project_id(client_id);
    let bootstrap = auth_context(None, true);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let bootstrap = bootstrap.clone();
        async move {
            runtime
                .call_tool_with_context(
                    ToolCallRequest {
                        tool_name: "write_project_file".to_string(),
                        arguments: json!({
                            "project": project,
                            "path": "src/kernel-once.txt",
                            "content": "x\n",
                        }),
                    },
                    ToolCallContext {
                        transport: ToolTransport::Api,
                        auth: Some(&bootstrap),
                        window: None,
                    },
                )
                .await
        }
    });
    complete_write_ok(&runtime, client_id, "src/kernel-once.txt").await;
    let outcome = task.await.unwrap();
    assert!(
        outcome.success,
        "{:?}",
        outcome.result.as_ref().and_then(|r| r.error.clone())
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "kernel+dispatch must evaluate permission exactly once"
    );

    let result = outcome.result.expect("tool result");
    assert!(
        result.output.get("permission").is_none(),
        "successful kernel result should not repeat permission metadata: {}",
        result.output
    );
    assert!(result.output.get("session_recorded").is_none());
    assert!(result.output.get("session_event_id").is_none());
}
