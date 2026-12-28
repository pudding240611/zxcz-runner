use super::*;

fn read_request(client_id: &str, cwd: &str) -> ShellFileOpRequest {
    ShellFileOpRequest {
        sub_repo: None,
        op: "read".to_string(),
        client_id: client_id.to_string(),
        path: "src/lib.rs".to_string(),
        cwd: Some(cwd.to_string()),
        content: None,
        max_bytes: Some(512 * 1024),
        old_text: None,
        pattern: None,
        expected_sha256: None,
        expected_prefix: None,
        start_line: Some(1),
        end_line: Some(10),
        line: None,
        create_dirs: false,
        wait_timeout_secs: 30,
    }
}

async fn register_read_runner(
    registry: &RunnerRegistry,
    client_id: &str,
    instance_id: &str,
    project_path: &str,
) {
    registry
        .register(current_runner_registration(runner_registration(
            client_id,
            instance_id,
            Vec::new(),
        )))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        registry,
        client_id,
        instance_id,
        vec![project_summary("demo", project_path)],
    )
    .await;
}

#[tokio::test]
async fn exact_project_read_admission_rejects_runner_replacement_before_enqueue() {
    let registry = RunnerRegistry::default();
    let client_id = "project-read-runner-race";
    register_read_runner(&registry, client_id, "inst-a", "/tmp/project").await;

    registry
        .set_last_seen_for_test(client_id, now_ts() - RUNNER_ONLINE_WINDOW_SECS - 1)
        .await;
    register_read_runner(&registry, client_id, "inst-b", "/tmp/project").await;

    let error = registry
        .enqueue_project_file_read(
            read_request(client_id, "/tmp/project"),
            "demo",
            "/tmp/project",
            "inst-a",
            "tool_runtime".to_string(),
        )
        .await
        .unwrap_err();
    assert!(error.contains("stale_runner"), "{error}");
    assert!(registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst-b".to_string(),
        })
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn exact_project_read_admission_rejects_changed_project_placement() {
    let registry = RunnerRegistry::default();
    let client_id = "project-read-placement-race";
    register_read_runner(&registry, client_id, "inst-a", "/tmp/project").await;
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        client_id,
        "inst-a",
        vec![project_summary("demo", "/tmp/replaced")],
    )
    .await;

    let error = registry
        .enqueue_project_file_read(
            read_request(client_id, "/tmp/project"),
            "demo",
            "/tmp/project",
            "inst-a",
            "tool_runtime".to_string(),
        )
        .await
        .unwrap_err();
    assert!(error.contains("stale_project"), "{error}");
    assert!(registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst-a".to_string(),
        })
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn exact_project_read_revalidates_placement_before_dequeue() {
    let registry = RunnerRegistry::default();
    let client_id = "project-read-dequeue-race";
    register_read_runner(&registry, client_id, "inst-a", "/tmp/project").await;
    let (_request_id, response_rx) = registry
        .enqueue_project_file_read(
            read_request(client_id, "/tmp/project"),
            "demo",
            "/tmp/project",
            "inst-a",
            "tool_runtime".to_string(),
        )
        .await
        .unwrap();

    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        client_id,
        "inst-a",
        vec![project_summary("demo", "/tmp/replaced")],
    )
    .await;
    assert!(registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst-a".to_string(),
        })
        .await
        .unwrap()
        .is_none());
    let response = tokio::time::timeout(std::time::Duration::from_secs(1), response_rx)
        .await
        .expect("stale placement response timed out")
        .expect("stale placement response channel closed");
    assert_eq!(response.request_dispatched, Some(false));
    assert_eq!(
        response.command_execution_state,
        Some(ShellCommandExecutionState::NotStarted)
    );
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("stale_project"),
        "{response:?}"
    );
}

#[tokio::test]
async fn exact_project_read_gates_sub_repo_on_sub_repo_file_read_v1_capability() {
    let registry = RunnerRegistry::default();
    let legacy_client = "project-read-sub-repo-legacy";
    let capable_client = "project-read-sub-repo-capable";

    // Legacy runner omits SubRepoFileReadV1.
    register_read_runner(&registry, legacy_client, "inst-old", "/tmp/project").await;

    let mut legacy_req = read_request(legacy_client, "/tmp/project");
    legacy_req.sub_repo = Some("pkg-a".to_string());
    let err = registry
        .enqueue_project_file_read(
            legacy_req,
            "demo",
            "/tmp/project",
            "inst-old",
            "tool_runtime".to_string(),
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("capability_unavailable") && err.contains("sub_repo_file_read_v1"),
        "{err}"
    );

    // Capable runner advertises SubRepoFileReadV1.
    let mut reg =
        current_runner_registration(runner_registration(capable_client, "inst-new", Vec::new()));
    reg.capabilities.sub_repo_file_read_v1 = true;
    registry.register(reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        capable_client,
        "inst-new",
        vec![project_summary("demo", "/tmp/project")],
    )
    .await;

    let mut capable_req = read_request(capable_client, "/tmp/project");
    capable_req.sub_repo = Some("pkg-a".to_string());
    let (_req_id, _rx) = registry
        .enqueue_project_file_read(
            capable_req,
            "demo",
            "/tmp/project",
            "inst-new",
            "tool_runtime".to_string(),
        )
        .await
        .expect("capable runner should accept sub_repo file_read");
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: capable_client.to_string(),
            runner_instance_id: "inst-new".to_string(),
        })
        .await
        .unwrap()
        .expect("enqueued sub_repo read request");
    assert_eq!(polled.sub_repo.as_deref(), Some("pkg-a"));

    // Generic unfenced enqueue_file_op must reject sub_repo reads.
    let mut unfenced_req = read_request(capable_client, "/tmp/project");
    unfenced_req.sub_repo = Some("pkg-a".to_string());
    let unfenced_err = registry
        .enqueue_file_op(unfenced_req, "tool_runtime".to_string())
        .await
        .unwrap_err();
    assert!(
        unfenced_err.contains("fenced project-file read admission"),
        "{unfenced_err}"
    );
}

#[tokio::test]
async fn project_git_read_native_revalidates_project_placement_before_dequeue() {
    let registry = RunnerRegistry::default();
    let client_id = "project-git-read-dequeue-race";
    let mut reg = current_runner_registration(runner_registration(client_id, "inst-a", Vec::new()));
    reg.capabilities.git_read_native_v1 = true;
    registry.register(reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        client_id,
        "inst-a",
        vec![project_summary("demo", "/tmp/project")],
    )
    .await;

    let payload = serde_json::json!({
        "project_path": "/tmp/project",
        "commit": "HEAD",
        "path": "README.md",
    })
    .to_string();
    let (_req_id, rx) = registry
        .enqueue_project_git_blob(
            client_id.to_string(),
            payload,
            "demo",
            "/tmp/project",
            "inst-a",
            "tool_runtime".to_string(),
        )
        .await
        .expect("fenced native git blob enqueue");

    // Unregister/disable project before Runner polls.
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        client_id,
        "inst-a",
        Vec::new(),
    )
    .await;
    assert!(registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst-a".to_string(),
        })
        .await
        .unwrap()
        .is_none());

    let response = tokio::time::timeout(std::time::Duration::from_secs(1), rx)
        .await
        .expect("stale project response timed out")
        .expect("stale project response channel closed");
    assert_eq!(response.request_dispatched, Some(false));
    assert_eq!(
        response.command_execution_state,
        Some(ShellCommandExecutionState::NotStarted)
    );
    assert!(
        response
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("stale_project"),
        "{response:?}"
    );
}
