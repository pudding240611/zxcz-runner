use super::*;

async fn call(
    runtime: &ToolRuntime,
    auth: &crate::auth::AuthContext,
    tool: &str,
    arguments: Value,
) -> Value {
    crate::mcp::cli_call_for_test(runtime, tool, arguments, auth).await
}

#[tokio::test]
async fn bounded_project_discovery_zxcz_v1_surface() {
    let runtime = test_runtime();
    let auth = crate::auth::shared_key_context("project-discovery-fixture");
    let access = crate::test_support::runner_access(&auth);
    runtime
        .runner_registry
        .register_with_auth(
            crate::test_support::runner_registration(
                "bounded",
                "bounded-instance",
                RunnerCapabilities::default(),
            ),
            Some(&access),
        )
        .await
        .unwrap();
    let revision = format!("sha256:{}", "a".repeat(64));
    let projects = (0..211)
        .map(|index| {
            let id = if index == 210 {
                "webcodex".to_string()
            } else {
                format!("project-{index:04}")
            };
            RunnerProjectSummary {
                deferred_root_path: None,
                registration_incarnation: None,
                name: Some(format!("Large Fixture Project {index:04}")),
                path: format!("/tmp/large-fixture/{id}"),
                id,
                allow_patch: true,
                kind: Some("repo".into()),
                registration_source: None,
                description: Some("large-fixture".into()),
                hooks: Vec::new(),
                disabled: false,
                revision: Some(revision.clone()),
                root_fingerprint: None,
                lineage: None,
                git_branch: None,
                git_head: None,
                git_dirty: None,
                updated_at: 1,
                shell_profile: None,
            }
        })
        .collect();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "bounded",
        "bounded-instance",
        projects,
    )
    .await;
    let visible = runtime
        .runner_registry
        .list_project_semantic_views_for_auth(Some(&access), Some("bounded"), None)
        .await;
    assert_eq!(visible.len(), 1);
    let inventory = visible[0].view.project_inventory.as_ref().unwrap();
    assert_eq!(inventory.sync_state, "complete", "{inventory:?}");
    assert_eq!(inventory.total_synced, 211, "{inventory:?}");
    assert_eq!(visible[0].view.projects.len(), 211);

    let listed = call(&runtime, &auth, "list_projects", json!({})).await;
    let error = call(
        &runtime,
        &auth,
        "read_files",
        json!({"project":"webcodx","items":[{"path":"README.md","limit":1}]}),
    )
    .await;
    let text = listed["result"]["content"][0]["text"].as_str().unwrap();
    let error_text = error["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(listed["result"]["structuredContent"]["output"]["count"], 30);
    assert_eq!(
        listed["result"]["structuredContent"]["output"]["next_offset"],
        30
    );
    assert!(
        listed["result"]["structuredContent"]["output"]["projects"][0]
            .get("revision")
            .is_none()
    );
    assert!(text.contains("next_offset: 30"), "{text}");
    assert!(text.contains("count: 30"), "{text}");
    assert!(text.contains("matched_count: 211"), "{text}");
    assert!(error_text.len() < 6000, "{error_text}");
    assert_eq!(error["result"]["isError"], true);
    assert_eq!(error_text.matches("agent:bounded:webcodex").count(), 1);

    let full = call(
        &runtime,
        &auth,
        "list_projects",
        json!({"summary_only":false,"project":"agent:bounded:webcodex"}),
    )
    .await;
    assert_eq!(
        full["result"]["structuredContent"]["output"]["projects"][0]["revision"],
        revision
    );
    assert!(full["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(&format!("revision: {revision}")));

    let second = call(&runtime, &auth, "list_projects", json!({"offset":30})).await;
    assert_eq!(
        second["result"]["structuredContent"]["output"]["projects"][0]["id"],
        "agent:bounded:project-0030"
    );

    let descriptor =
        crate::mcp::cli::tools_list_with_exposure(Some(&auth), false, Default::default());
    let schema = &descriptor["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "list_projects")
        .unwrap()["inputSchema"];
    assert_eq!(schema["properties"]["summary_only"]["default"], true);
    assert!(schema["properties"].get("offset").is_some());
}
