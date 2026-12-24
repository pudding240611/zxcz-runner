use super::support::*;
use crate::tool_runtime::ToolRuntime;
use serde_json::{json, Value};
use std::sync::Arc;

fn submission(project: &str, agent_id: &str, key: &str) -> Value {
    json!({
        "project": project,
        "title": "Workbench durable execution",
        "instruction": "Execute this exact Workbench instruction.",
        "execution": {"kind":"runner", "agent_id":agent_id, "provider_id":"codex"},
        "goal_id": null,
        "idempotency_key": key
    })
}

fn agent_task_count(db: &crate::db::Database) -> i64 {
    db.conn_for_tests()
        .query_row("SELECT COUNT(*) FROM wc_agent_tasks", [], |row| row.get(0))
        .unwrap()
}

#[tokio::test]
async fn workbench_rejects_missing_project_and_stale_chat_route_before_creating_a_task() {
    let temp = tempfile::tempdir().unwrap();
    let db =
        Arc::new(crate::db::Database::open(&temp.path().join("workbench-rejections.db")).unwrap());
    let runtime = ToolRuntime::new_for_tests().with_communication_database(db.clone());
    let auth = bootstrap_auth_context();
    let agent = runtime.create_agent_identity(
        Some(&auth),
        webcodex_tool_contracts::CreateAgentIdentityInput {
            handle: "workbench-reject-agent".into(),
            display_name: "Workbench Reject Agent".into(),
            description: None,
            specialty_labels: Vec::new(),
            idempotency_key: "workbench-reject-agent-create".into(),
        },
    );
    assert!(agent.success, "{:?}", agent.output);
    let agent_id = agent.output["agent"]["agent_id"].as_str().unwrap();
    let project = register_runner_project_at_path_with_coding_agents(
        &runtime,
        "workbench-rejection-runner",
        "workbench-rejection-project",
        temp.path(),
        Some(vec![webcodex_core::coding_agent::CodingAgentProvider {
            provider_id: "codex".into(),
            provider_instance_id: "codex-instance".into(),
            name: "Codex".into(),
        }]),
    )
    .await;

    let missing_project = runtime
        .submit_workbench_work(
            submission("agent:missing:project", agent_id, "missing-project-key"),
            Some(&auth),
            None,
        )
        .await;
    assert!(!missing_project.success);
    assert_eq!(missing_project.output["error_kind"], "project_unavailable");
    assert_eq!(agent_task_count(&db), 0);

    let mut stale_chat = submission(&project, agent_id, "stale-chat-key");
    stale_chat["execution"] = json!({
        "kind":"chat", "agent_id":agent_id, "endpoint_id":"endpoint-old",
        "expected_controller_generation":1
    });
    let window = crate::client_window::ClientWindow::for_test("workbench-stale-window");
    let rejected = runtime
        .submit_workbench_work(stale_chat, Some(&auth), Some(&window))
        .await;
    assert!(!rejected.success);
    assert_eq!(rejected.output["error_kind"], "workbench_chat_unavailable");
    assert_eq!(agent_task_count(&db), 0);

    let unauthorized = auth_context(Some("workbench-no-scopes"), false);
    let denied = runtime
        .submit_workbench_work(
            submission("agent:missing:project", agent_id, "unauthorized-key"),
            Some(&unauthorized),
            None,
        )
        .await;
    assert!(!denied.success);
    assert_eq!(denied.output["error_kind"], "workbench_execution_denied");
    assert_eq!(agent_task_count(&db), 0);
}

#[tokio::test]
async fn workbench_chat_executor_is_projected_and_usable_only_in_its_bound_window() {
    let temp = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::db::Database::open(&temp.path().join("workbench-chat.db")).unwrap());
    let policy =
        crate::model_workflow::ModelWorkflowPolicy::from_values(None, Some("unattended")).unwrap();
    let runtime = ToolRuntime::new_for_tests()
        .with_model_workflow_policy(policy)
        .with_communication_database(db.clone());
    let auth = bootstrap_auth_context();
    let agent = runtime.create_agent_identity(
        Some(&auth),
        webcodex_tool_contracts::CreateAgentIdentityInput {
            handle: "workbench-chat-agent".into(),
            display_name: "Workbench Chat Agent".into(),
            description: None,
            specialty_labels: Vec::new(),
            idempotency_key: "workbench-chat-agent-create".into(),
        },
    );
    assert!(agent.success, "{:?}", agent.output);
    let agent_id = agent.output["agent"]["agent_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let attached = runtime.attach_agent_endpoint(
        Some(&auth),
        webcodex_tool_contracts::RotateAgentContinuationEndpointInput {
            agent_id: agent_id.clone(),
            host: "ChatGPT".into(),
            client_attachment_id: None,
            idempotency_key: "workbench-chat-endpoint".into(),
        },
    );
    assert!(attached.success, "{:?}", attached.output);
    let endpoint_id = attached.output["endpoint"]["endpoint_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let generation = attached.output["endpoint"]["controller_generation"]
        .as_i64()
        .unwrap();
    let window = crate::client_window::ClientWindow::for_test("workbench-chat-window");
    let bound = runtime.agent_continuation_bind_for_window(
        Some(&auth),
        Some(&window),
        agent_id.clone(),
        endpoint_id.clone(),
        generation,
        "wc_host_binding_AAAAAAAAAAAAAAAAAAAAAA".into(),
    );
    assert!(bound.success, "{:?}", bound.output);
    let project = register_runner_project_at_path(
        &runtime,
        "workbench-chat-project-runner",
        "workbench-chat-project",
        temp.path(),
    )
    .await;

    let mut projected = json!({
        "project": project,
        "agents":{"agents":[{"agent_id":agent_id,"display_name":"Workbench Chat Agent"}]},
        "providers":[], "tasks":{"tasks":[]}, "capabilities":{}
    });
    runtime
        .enrich_workbench_execution(&mut projected, Some(&project), Some(&auth), Some(&window))
        .await;
    assert_eq!(projected["execution_options"].as_array().unwrap().len(), 1);
    assert_eq!(projected["execution_options"][0]["kind"], "chat");
    assert_eq!(
        projected["execution_options"][0]["endpoint_id"],
        endpoint_id
    );
    assert_eq!(
        projected["execution_options"][0]["expected_controller_generation"],
        generation
    );

    let foreign_window =
        crate::client_window::ClientWindow::for_test("workbench-chat-foreign-window");
    let mut foreign_projection = json!({
        "project": project,
        "agents":{"agents":[{"agent_id":agent_id,"display_name":"Workbench Chat Agent"}]},
        "providers":[], "tasks":{"tasks":[]}, "capabilities":{}
    });
    runtime
        .enrich_workbench_execution(
            &mut foreign_projection,
            Some(&project),
            Some(&auth),
            Some(&foreign_window),
        )
        .await;
    assert!(foreign_projection["execution_options"]
        .as_array()
        .unwrap()
        .is_empty());

    let mut args = submission(&project, &agent_id, "workbench-chat-foreign-submit");
    args["execution"] = json!({
        "kind":"chat", "agent_id":agent_id, "endpoint_id":endpoint_id,
        "expected_controller_generation":generation
    });
    let foreign = runtime
        .submit_workbench_work(args.clone(), Some(&auth), Some(&foreign_window))
        .await;
    assert!(
        !foreign.success,
        "foreign Window must not inherit the live binding: {:?}",
        foreign.output
    );
    assert_eq!(foreign.output["error_kind"], "workbench_chat_unavailable");
    assert_eq!(agent_task_count(&db), 0);

    args["idempotency_key"] = json!("workbench-chat-exact-submit");
    let submitted = runtime
        .submit_workbench_work(args, Some(&auth), Some(&window))
        .await;
    assert!(submitted.success, "{:?}", submitted.output);
    assert!(
        submitted.output["execution"].is_object(),
        "expected the canonical endpoint execution result: {:?}",
        submitted.output
    );
    assert_eq!(agent_task_count(&db), 1);
    assert_eq!(
        db.conn_for_tests()
            .query_row("SELECT COUNT(*) FROM wc_agent_task_attempts", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_agent_task_endpoint_executions",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let pinned: (String, i64) = db
        .conn_for_tests()
        .query_row(
            "SELECT pinned_endpoint_id, pinned_endpoint_controller_generation
             FROM wc_agent_task_endpoint_executions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(pinned, (endpoint_id, generation));
}
