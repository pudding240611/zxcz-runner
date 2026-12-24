
async fn run_mocked_tracked_listing(
    client_id: &str,
    stdout: String,
    depth: Option<usize>,
    limit: usize,
    offset: usize,
) -> (ToolResult, String) {
    let runtime = runtime_with_agent_project(client_id);
    register_agent(
        &runtime,
        client_id,
        None,
        RunnerCapabilities {
            shell: true,
            internal_posix_script: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client_id);
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .list_project_tracked_files(
                    project,
                    None,
                    None,
                    None,
                    depth,
                    Some(limit),
                    Some(offset),
                )
                .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, client_id).await;
    assert_eq!(request.kind, "run_internal_posix_script");
    let script = request
        .script
        .as_ref()
        .expect("tracked listing must use the typed internal POSIX path")
        .script
        .clone();
    complete_patch_agent_request(&runtime, client_id, &request.request_id, 0, &stdout, "").await;
    (task.await.unwrap(), script)
}

#[tokio::test]
async fn tracked_listing_source_budget_is_below_default_retention_and_disables_fake_paging() {
    const ORDINARY_RESULT_RETENTION_COMPATIBILITY_FLOOR_BYTES: usize = 256 * 1024;
    assert!(
        LIST_TRACKED_SOURCE_MAX_BYTES + 1 < ORDINARY_RESULT_RETENTION_COMPATIBILITY_FLOOR_BYTES,
        "producer source probe must keep headroom below ordinary per-stream result retention"
    );

    let mut raw = String::new();
    let mut index = 0usize;
    while raw.len() <= LIST_TRACKED_SOURCE_MAX_BYTES + 4096 {
        raw.push_str(&format!("src/file-{index:05}-{}.rs\0", "x".repeat(20)));
        index += 1;
    }
    assert!(raw.len() < ORDINARY_RESULT_RETENTION_COMPATIBILITY_FLOOR_BYTES);

    let (result, script) =
        run_mocked_tracked_listing("tracked-source-budget", raw, Some(16), 10, 0).await;
    assert!(result.success, "{:?}", result.error);
    assert!(script.contains(&format!("-c {}", LIST_TRACKED_SOURCE_MAX_BYTES + 1)));
    assert_eq!(result.output["list_truncated"], true);
    assert_eq!(result.output["truncated"], false);
    assert_eq!(result.output["next_offset"], Value::Null);
    assert_eq!(result.output["returned"], 10);
    assert!(result.output["total_files"].as_u64().unwrap() >= 10);
}

#[tokio::test]
async fn tracked_listing_fails_closed_when_server_retains_only_stdout_tail() {
    let mut raw = String::new();
    let mut index = 0usize;
    while raw.len() <= 300 * 1024 {
        raw.push_str(&format!("src/file-{index:05}-{}.rs\0", "y".repeat(32)));
        index += 1;
    }

    let (result, _) =
        run_mocked_tracked_listing("tracked-retained-tail", raw, Some(16), 10, 0).await;
    assert!(!result.success);
    assert_eq!(result.output["code"], "source_incomplete");
    assert!(result.output.get("next_offset").is_none());
    assert!(result.output.get("total_files").is_none());
    assert!(result
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("ordinary result retention"));
}

#[tokio::test]
async fn delete_project_files_capable_agent_uses_structured_delete_without_output_leaks() {
    let runtime = runtime_with_agent_project("cleanup-delete");
    register_agent(
        &runtime,
        "cleanup-delete",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .delete_project_files(project, vec!["tmp.txt".to_string()])
                .await
        }
    });

    let req = wait_for_patch_agent_request(&runtime, "cleanup-delete").await;
    assert_eq!(req.kind, "file_delete_project_files");
    assert!(req.command.is_empty());
    assert_eq!(req.path.as_deref(), Some("."));
    let payload: Value = serde_json::from_str(req.content.as_deref().unwrap()).unwrap();
    assert_eq!(payload, json!({"paths": ["tmp.txt"]}));
    complete_patch_agent_request(
        &runtime,
        "cleanup-delete",
        &req.request_id,
        0,
        r#"{"deleted_paths":["tmp.txt"]}"#,
        "/private/runner/path raw stderr must not leak\n",
    )
    .await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["ok"], true);
    assert_eq!(result.output["state_changed"], true);
    assert_eq!(result.output["deleted_paths"], json!(["tmp.txt"]));
    assert_eq!(result.output["stdout_present"], false);
    assert_eq!(result.output["stderr_present"], false);
    let serialized = serde_json::to_string(&result.output).unwrap();
    assert!(!serialized.contains("/private/runner/path"));
    assert!(!serialized.contains("raw stderr"));
}

/// Wait until the client has at least `expected` pending requests without
/// polling/dispatching them. The single wall-clock deadline is deliberately
/// independent of scheduler yield counts.
async fn wait_for_pending_requests(runtime: &ToolRuntime, client_id: &str, expected: usize) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let view = runtime
            .runner_registry
            .get_runner_view(client_id)
            .await
            .unwrap_or_else(|| panic!("client {client_id} must be registered"));
        let pending = view.pending_requests;
        if pending >= expected {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "pending requests did not reach {expected} within 10 seconds for {client_id}; last pending count={pending}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn delete_project_files_replacement_before_poll_reports_not_started() {
    let runtime = runtime_with_agent_project("cleanup-delete-replace-early");
    register_agent(
        &runtime,
        "cleanup-delete-replace-early",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-replace-early");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .delete_project_files(project, vec!["tmp.txt".to_string()])
                .await
        }
    });

    // Wait until the structured request is queued, without polling it.
    wait_for_pending_requests(&runtime, "cleanup-delete-replace-early", 1).await;
    // Replace the Runner process before the request was ever polled.
    runtime
        .runner_registry
        .set_last_seen_for_test(
            "cleanup-delete-replace-early",
            chrono::Utc::now().timestamp() - 120,
        )
        .await;
    register_agent_with_instance(
        &runtime,
        "cleanup-delete-replace-early",
        "inst-b",
        None,
        RunnerCapabilities::default(),
    )
    .await;

    let result = task.await.unwrap();
    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "not_started");
    assert_eq!(result.output["failure_kind"], "not_started");
    assert_eq!(result.output["tool_failure"], true);
    assert_ne!(result.output["execution_state"], "outcome_unknown");
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("was not dispatched") && error.contains("did not start"),
        "error was: {error}"
    );

    // No legacy fallback and no inherited structured request for the
    // replacement Runner.
    let extra =
        probe_agent_request_for_instance(&runtime, "cleanup-delete-replace-early", "inst-b").await;
    assert!(
        extra.is_none(),
        "replacement Runner must receive no request: {extra:?}"
    );
}

#[tokio::test]
async fn delete_project_files_replacement_after_poll_reports_outcome_unknown() {
    let runtime = runtime_with_agent_project("cleanup-delete-replace-late");
    register_agent(
        &runtime,
        "cleanup-delete-replace-late",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-replace-late");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .delete_project_files(project, vec!["tmp.txt".to_string()])
                .await
        }
    });

    wait_for_pending_requests(&runtime, "cleanup-delete-replace-late", 1).await;
    // Dispatch the structured request to the original instance.
    let req =
        wait_for_runner_request_for_instance(&runtime, "cleanup-delete-replace-late", "inst").await;
    assert_eq!(req.kind, "file_delete_project_files");
    // Replace the Runner before it returns its result.
    runtime
        .runner_registry
        .set_last_seen_for_test(
            "cleanup-delete-replace-late",
            chrono::Utc::now().timestamp() - 120,
        )
        .await;
    register_agent_with_instance(
        &runtime,
        "cleanup-delete-replace-late",
        "inst-b",
        None,
        RunnerCapabilities::default(),
    )
    .await;

    let result = task.await.unwrap();
    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "outcome_unknown");
    assert_eq!(result.output["failure_kind"], "outcome_unknown");
    assert_eq!(result.output["tool_failure"], true);
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("may already have deleted files"),
        "error was: {error}"
    );
    assert!(
        error.contains("Inspect current workspace state"),
        "error was: {error}"
    );

    // The replacement Runner cannot complete or inherit the dispatched
    // request, and no legacy fallback is emitted.
    let err = runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(r#"{"deleted_paths":["tmp.txt"]}"#.to_string()),
            duration_ms: Some(1),
            ..runner_result_request("cleanup-delete-replace-late".to_string(), "inst-b".to_string(), req.request_id)
        })
        .await
        .unwrap_err();
    assert!(
        err.contains("unknown or expired shell request"),
        "replacement must not complete the replaced request: {err}"
    );
    let extra =
        probe_agent_request_for_instance(&runtime, "cleanup-delete-replace-late", "inst-b").await;
    assert!(
        extra.is_none(),
        "replacement Runner must receive no inherited request: {extra:?}"
    );
}

#[tokio::test]
async fn delete_project_files_timeout_before_dispatch_reports_not_started() {
    let runtime = runtime_with_agent_project("cleanup-delete-timeout-early");
    register_agent(
        &runtime,
        "cleanup-delete-timeout-early",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-timeout-early");
    let proj = runtime.resolve_project(&project).await.unwrap();
    let client_id = proj.client_id.clone();

    // Short wait bound: the request is never polled, so the wait timeout fires
    // and the dispatch-aware cancellation proves the request was never
    // dispatched.
    let result = runtime
        .delete_project_files_structured_agent(&proj, client_id, vec!["tmp.txt".to_string()], 1)
        .await;

    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "not_started");
    assert_eq!(result.output["failure_kind"], "not_started");
    assert_eq!(result.output["tool_failure"], true);
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("timed out") && error.contains("did not start"),
        "error was: {error}"
    );
    // The timed-out request was removed: no queue/waiter leak.
    let view = runtime
        .runner_registry
        .get_runner_view("cleanup-delete-timeout-early")
        .await
        .unwrap();
    assert_eq!(view.pending_requests, 0);
}

#[tokio::test]
async fn delete_project_files_timeout_after_dispatch_reports_outcome_unknown() {
    let runtime = runtime_with_agent_project("cleanup-delete-timeout-late");
    register_agent(
        &runtime,
        "cleanup-delete-timeout-late",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-timeout-late");
    let proj = runtime.resolve_project(&project).await.unwrap();
    let client_id = proj.client_id.clone();
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let client_id = client_id.clone();
        async move {
            runtime
                .delete_project_files_structured_agent(
                    &proj,
                    client_id,
                    vec!["tmp.txt".to_string()],
                    1,
                )
                .await
        }
    });

    wait_for_pending_requests(&runtime, "cleanup-delete-timeout-late", 1).await;
    // Dispatch the structured request; the Runner never returns a result, so
    // the wait timeout fires after dispatch may have started deleting.
    let req =
        wait_for_runner_request_for_instance(&runtime, "cleanup-delete-timeout-late", "inst").await;
    assert_eq!(req.kind, "file_delete_project_files");

    let result = task.await.unwrap();
    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "outcome_unknown");
    assert_eq!(result.output["failure_kind"], "outcome_unknown");
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("timed out") && error.contains("may already have deleted files"),
        "error was: {error}"
    );
    // The timed-out request was removed: no queue/waiter leak.
    let view = runtime
        .runner_registry
        .get_runner_view("cleanup-delete-timeout-late")
        .await
        .unwrap();
    assert_eq!(view.pending_requests, 0);
}

#[tokio::test]
async fn delete_project_files_waiter_dropped_without_undispatch_proof_reports_outcome_unknown() {
    let runtime = runtime_with_agent_project("cleanup-delete-waiter");
    register_agent(
        &runtime,
        "cleanup-delete-waiter",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-waiter");
    let proj = runtime.resolve_project(&project).await.unwrap();
    let client_id = proj.client_id.clone();
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let client_id = client_id.clone();
        async move {
            runtime
                .delete_project_files_structured_agent(
                    &proj,
                    client_id,
                    vec!["tmp.txt".to_string()],
                    30,
                )
                .await
        }
    });

    wait_for_pending_requests(&runtime, "cleanup-delete-waiter", 1).await;
    // Manufacture the dropped waiter through the existing dispatch-state-aware
    // cancellation API: remove the pending record (dropping the oneshot
    // sender) without resolving it, so the tool's receiver observes the
    // channel close. The registry returns the preserved dispatch truth.
    let req = wait_for_runner_request_for_instance(&runtime, "cleanup-delete-waiter", "inst").await;
    let dispatch = runtime
        .runner_registry
        .cancel_request_dispatch_state(&req.request_id)
        .await;
    assert_eq!(
        dispatch,
        Some(true),
        "registry must preserve dispatch truth for the cancelled request"
    );

    // The subsequent cancellation in the tool finds no record, which cannot
    // prove undispatch: the result must be outcome_unknown, never not_started.
    let result = task.await.unwrap();
    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "outcome_unknown");
    assert_eq!(result.output["failure_kind"], "outcome_unknown");
    assert_eq!(result.output["tool_failure"], true);
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("may already have deleted files"),
        "error was: {error}"
    );
    let view = runtime
        .runner_registry
        .get_runner_view("cleanup-delete-waiter")
        .await
        .unwrap();
    assert_eq!(view.pending_requests, 0);
}

#[tokio::test]
async fn delete_project_files_terminal_failure_reports_outcome_unknown() {
    let runtime = runtime_with_agent_project("cleanup-delete-terminal");
    register_agent(
        &runtime,
        "cleanup-delete-terminal",
        None,
        RunnerCapabilities {
            structured_file_delete: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("cleanup-delete-terminal");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .delete_project_files(project, vec!["tmp.txt".to_string()])
                .await
        }
    });

    wait_for_pending_requests(&runtime, "cleanup-delete-terminal", 1).await;
    // The Runner returns a definitive terminal failure after dispatch
    // (non-zero exit). The mutation may already have deleted files, so the
    // failure must never collapse into an ordinary retry-safe error.
    let req =
        wait_for_runner_request_for_instance(&runtime, "cleanup-delete-terminal", "inst").await;
    complete_patch_agent_request_for_instance(
        &runtime,
        "cleanup-delete-terminal",
        "inst",
        &req.request_id,
        1,
        "",
        "delete failed",
    )
    .await;

    let result = task.await.unwrap();
    assert!(!result.success, "{:?}", result.error);
    assert_eq!(result.output["execution_state"], "outcome_unknown");
    assert_eq!(result.output["failure_kind"], "outcome_unknown");
    assert_eq!(result.output["tool_failure"], true);
    let error = result.error.as_deref().unwrap_or_default();
    assert!(
        error.contains("may already have deleted files"),
        "error was: {error}"
    );
    // No automatic legacy fallback follows the uncertain mutation.
    let extra = probe_agent_request_for_instance(&runtime, "cleanup-delete-terminal", "inst").await;
    assert!(
        extra.is_none(),
        "no legacy fallback may follow an uncertain structured delete: {extra:?}"
    );
}

#[test]
fn write_project_file_session_log_arguments_do_not_store_content() {
    let private_content = "NEVER_PERSIST_WRITE_PROJECT_FILE_BODY";
    let arguments = serde_json::json!({
        "project": "agent:test:demo",
        "path": "notes/secret.txt",
        "content": private_content,
        "overwrite": true
    });

    let raw_summary = super::super::tool_audit::session_log_arguments_for_tool_request(
        "write_project_file",
        &arguments,
    );
    assert_eq!(raw_summary["project"], "agent:test:demo");
    assert_eq!(raw_summary["path"], "notes/secret.txt");
    let raw_json = serde_json::to_string(&raw_summary).unwrap();
    assert!(!raw_json.contains(private_content));

    let call = ToolCall::from_tool_name("write_project_file", arguments).unwrap();
    let typed_summary = call.session_log_arguments();
    assert_eq!(typed_summary["project"], "agent:test:demo");
    assert_eq!(typed_summary["path"], "notes/secret.txt");
    let typed_json = serde_json::to_string(&typed_summary).unwrap();
    assert!(!typed_json.contains(private_content));
}

#[test]
fn apply_patch_audit_records_matching_mode_without_patch_body() {
    let private_patch =
        "*** Begin Patch\n*** Add File: NEVER_LOG_PATCH_BODY.txt\n+secret\n*** End Patch";
    let arguments = serde_json::json!({
        "project": "agent:test:demo",
        "patch": private_patch,
        "dry_run": true,
        "matching_mode": "exact_unique",
    });

    let raw_summary =
        super::super::tool_audit::session_log_arguments_for_tool_request("apply_patch", &arguments);
    assert_eq!(raw_summary["project"], "agent:test:demo");
    assert_eq!(raw_summary["patch_present"], true);
    assert_eq!(raw_summary["dry_run"], true);
    assert_eq!(raw_summary["matching_mode"], "exact_unique");
    assert!(!serde_json::to_string(&raw_summary)
        .unwrap()
        .contains("NEVER_LOG_PATCH_BODY"));

    let call = ToolCall::from_tool_name("apply_patch", arguments).unwrap();
    let typed_summary = call.session_log_arguments();
    assert_eq!(typed_summary["project"], "agent:test:demo");
    assert_eq!(typed_summary["patch_present"], true);
    assert_eq!(typed_summary["dry_run"], true);
    assert_eq!(typed_summary["matching_mode"], "exact_unique");
    assert!(!serde_json::to_string(&typed_summary)
        .unwrap()
        .contains("NEVER_LOG_PATCH_BODY"));
}

async fn run_list_project_files_page(
    client_id: &str,
    stdout: &str,
    limit: usize,
    offset: usize,
) -> ToolResult {
    let runtime = runtime_with_agent_project(client_id);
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
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .list_project_files(project, None, Some(limit), Some(offset))
                .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, client_id).await;
    assert_eq!(request.kind, "file_list");
    assert_eq!(request.path.as_deref(), Some("."));
    complete_patch_agent_request(&runtime, client_id, &request.request_id, 0, stdout, "").await;
    task.await.unwrap()
}
