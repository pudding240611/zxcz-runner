use super::*;
use crate::mcp::request_policy::{
    resolve, resolve_default_project, resolve_surface, McpSurface, BUDGET_HEADER, PROFILE_HEADER,
    PROJECT_HEADER, SURFACE_HEADER,
};
use crate::runner_protocol::{RunnerResultPayload, ShellCommandExecutionState};
use salvo::http::{HeaderMap, HeaderValue};
use std::time::Duration;

const BLOCKED_RESPONSE_KEYS: &[&str] = &[
    "blob",
    "data",
    "_meta",
    "authorization",
    "token",
    "secret",
    "password",
    "env",
];

fn assert_no_blocked_response_keys(value: &Value, path: &str) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                assert!(
                    !BLOCKED_RESPONSE_KEYS.contains(&key.as_str()),
                    "unexpected blocked response key '{key}' at {path}: {value}"
                );
                assert_no_blocked_response_keys(child, &format!("{path}.{key}"));
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                assert_no_blocked_response_keys(child, &format!("{path}[{index}]"));
            }
        }
        _ => {}
    }
}

async fn post_surface(
    service: &Service,
    surface: Option<&str>,
    project: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut request = TestClient::post("http://localhost/mcp").bearer_auth("secret");
    if let Some(surface) = surface {
        request = request.add_header(SURFACE_HEADER, surface, true);
    }
    if let Some(project) = project {
        request = request.add_header(PROJECT_HEADER, project, true);
    }
    let mut response = request
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": method,
            "params": params,
        }))
        .send(service)
        .await;
    (
        effective_status(&response),
        response.take_json::<Value>().await.unwrap(),
    )
}

#[test]
fn zxcz_v1_surface_header_and_default_project_parsing() {
    // Omitted surface defaults to zxcz-v1.
    let empty = HeaderMap::new();
    assert_eq!(resolve_surface(&empty).unwrap(), McpSurface::ZxczV1);

    // Primary X-Zxcz-MCP-Surface accepts zxcz-v1 and rejects adaptive/cli/unknown.
    let mut headers = HeaderMap::new();
    headers.insert(SURFACE_HEADER, HeaderValue::from_static("zxcz-v1"));
    assert_eq!(resolve_surface(&headers).unwrap(), McpSurface::ZxczV1);
    for rejected in ["adaptive", "cli", "unknown", ""] {
        headers.insert(SURFACE_HEADER, HeaderValue::from_str(rejected).unwrap());
        assert_eq!(
            resolve_surface(&headers).unwrap_err(),
            "X-Zxcz-MCP-Surface must be zxcz-v1",
            "surface '{rejected}' must be rejected"
        );
    }

    // Legacy X-WebCodex-MCP-* headers are retired and ignored.
    let mut legacy_headers = HeaderMap::new();
    legacy_headers.insert("x-webcodex-mcp-surface", HeaderValue::from_static("cli"));
    assert_eq!(
        resolve_surface(&legacy_headers).unwrap(),
        McpSurface::ZxczV1
    );
    legacy_headers.insert(
        "x-webcodex-mcp-project",
        HeaderValue::from_static("agent:runner-a:repo-b"),
    );
    assert_eq!(resolve_default_project(&legacy_headers).unwrap(), None);

    // Canonical X-Zxcz-MCP-Project header parsing.
    let mut project_headers = HeaderMap::new();
    project_headers.insert(
        PROJECT_HEADER,
        HeaderValue::from_static("agent:runner-a:repo-b"),
    );
    assert_eq!(
        resolve_default_project(&project_headers).unwrap(),
        Some("agent:runner-a:repo-b".to_string())
    );
    project_headers.insert(PROJECT_HEADER, HeaderValue::from_static("~p1"));
    assert_eq!(
        resolve_default_project(&project_headers).unwrap(),
        Some("~p1".to_string())
    );

    // Canonical X-Zxcz-MCP-Profile and X-Zxcz-MCP-Budget-Secs headers; legacy headers ignored.
    let default_policy = crate::mcp_host::McpHostConfig {
        profile: crate::mcp_host::McpHostProfile::Direct,
        host_budget_secs: None,
    }
    .runtime_policy();
    let mut policy_headers = HeaderMap::new();
    policy_headers.insert(PROFILE_HEADER, HeaderValue::from_static("direct"));
    policy_headers.insert(BUDGET_HEADER, HeaderValue::from_static("15"));
    assert_eq!(
        resolve(&policy_headers, default_policy)
            .unwrap()
            .requested_budget_secs,
        Some(15)
    );
    policy_headers.insert(PROFILE_HEADER, HeaderValue::from_static("legacy"));
    assert_eq!(
        resolve(&policy_headers, default_policy).unwrap_err(),
        "X-Zxcz-MCP-Profile must be direct"
    );

    let mut legacy_policy = HeaderMap::new();
    legacy_policy.insert("x-webcodex-mcp-profile", HeaderValue::from_static("legacy"));
    legacy_policy.insert("x-webcodex-mcp-budget-secs", HeaderValue::from_static("12"));
    assert_eq!(
        resolve(&legacy_policy, default_policy)
            .unwrap()
            .requested_budget_secs,
        None
    );
}

#[tokio::test]
async fn zxcz_v1_initialize_reports_experimental_zxcz_capabilities() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let expected_seq = runtime.current_execution_admission_seq();
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    let (status, init) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{init}");
    let zxcz = &init["result"]["capabilities"]["experimental"]["zxcz"];
    assert_eq!(zxcz["surface"], "zxcz-v1");
    assert_eq!(zxcz["protocol_version"], "1.1");
    assert_eq!(zxcz["current_admission_seq"], json!(expected_seq));
    assert_eq!(zxcz["metadata_source"], "server");
    assert_eq!(zxcz["os"], std::env::consts::OS);
    assert_eq!(zxcz["arch"], std::env::consts::ARCH);
    assert_eq!(zxcz["max_output_bytes"], 256 * 1024);
    assert_eq!(zxcz["git_snapshot"], true);
    assert_eq!(zxcz["multi_repo"], true);
    assert_eq!(
        zxcz["sub_repo_git_tools"],
        json!([
            "get_git_status",
            "read_workspace_changes",
            "review_changes",
            "read_git_log",
            "read_git_blob",
            "read_git_refs"
        ])
    );
    assert_eq!(zxcz["sub_repo_file_tools"], json!([]));
    let supported = zxcz["supported_tools"].as_array().expect("supported_tools");
    assert_eq!(supported.len(), 20, "{zxcz}");
    assert!(supported.iter().any(|tool| tool == "list_projects"));
    assert!(init["result"]["instructions"].is_string(), "{init}");

    // Omitted surface defaults to zxcz-v1 and emits experimental.zxcz.
    let (status, omitted) = post_surface(
        &service,
        None,
        None,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{omitted}");
    assert_eq!(
        omitted["result"]["capabilities"]["experimental"]["zxcz"]["surface"],
        "zxcz-v1"
    );

    // Retired cli and adaptive surfaces fail closed with HTTP 400.
    for rejected in ["cli", "adaptive"] {
        let (status, err) = post_surface(
            &service,
            Some(rejected),
            None,
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}: {err}");
        assert!(err.get("error").is_some(), "{rejected}: {err}");
    }
}

#[tokio::test]
async fn zxcz_v1_initialize_resolves_authorized_runner_capabilities_without_probing_or_leaking() {
    use crate::runner_protocol::{RunnerBuildInfo, RunnerPolicySummary};
    use crate::test_support::{
        apply_project_inventory_snapshot, runner_registration, seed_user,
        seed_user_token_with_scopes,
    };

    let (_tmp, db) = test_db();
    let alice = seed_user(&db, "alice-caps");
    let bob = seed_user(&db, "bob-caps");
    let alice_pat = seed_user_token_with_scopes(&db, &alice, crate::auth::SCOPE_RUNTIME_READ);
    let alice_read_pat = seed_user_token_with_scopes(&db, &alice, "runtime:read project:read");
    let bob_pat = seed_user_token_with_scopes(&db, &bob, crate::auth::SCOPE_RUNTIME_READ);

    let runtime = Arc::new(test_runtime());
    let mut reg = runner_registration(
        "seattle-x64",
        "inst-x64-1",
        RunnerCapabilities {
            shell: true,
            git_snapshot_v1: true,
            internal_posix_script: true,
            sub_repo_file_read_v1: true,
            ..Default::default()
        },
    );
    reg.owner = Some(alice.username.clone());
    reg.build = Some(RunnerBuildInfo {
        version: Some("0.5.1".to_string()),
        git_commit: Some("deadbeef".to_string()),
        git_dirty: Some(false),
        built_at: None,
        target: Some("x86_64-unknown-linux-gnu".to_string()),
        architecture: Some("x86_64".to_string()),
    });
    reg.policy = Some(RunnerPolicySummary {
        max_output_bytes: 512 * 1024,
        ..Default::default()
    });
    runtime.runner_registry.register(reg).await.unwrap();
    let repo_project = RunnerProjectSummary {
        id: "repo".to_string(),
        name: Some("Repo".to_string()),
        path: "/srv/repo".to_string(),
        allow_patch: true,
        kind: Some("repo".to_string()),
        registration_source: None,
        description: None,
        hooks: vec![],
        disabled: false,
        revision: None,
        registration_incarnation: None,
        root_fingerprint: None,
        deferred_root_path: None,
        lineage: None,
        git_branch: None,
        git_head: None,
        git_dirty: None,
        updated_at: 1,
        shell_profile: None,
    };
    apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "seattle-x64",
        "inst-x64-1",
        vec![
            repo_project.clone(),
            RunnerProjectSummary {
                id: "deferred".to_string(),
                name: Some("Deferred".to_string()),
                path: "/srv/deferred".to_string(),
                allow_patch: true,
                kind: Some("repo".to_string()),
                registration_source: None,
                description: None,
                hooks: vec![],
                disabled: false,
                revision: Some(format!("sha256:{}", "a".repeat(64))),
                registration_incarnation: Some("00000000-0000-4000-8000-000000000001".to_string()),
                root_fingerprint: None,
                deferred_root_path: Some("/srv/deferred".to_string()),
                lineage: None,
                git_branch: None,
                git_head: None,
                git_dirty: None,
                updated_at: 1,
                shell_profile: None,
            },
        ],
    )
    .await;

    let service = Service::new(build_test_router(
        test_config(Some("secret")),
        db,
        runtime.clone(),
    ));

    // Authorized owner (alice) with default project sees target runner's os/arch/max_output_bytes.
    let mut alice_resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&alice_pat)
        .add_header(SURFACE_HEADER, "zxcz-v1", true)
        .add_header(PROJECT_HEADER, "agent:seattle-x64:repo", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&alice_resp), StatusCode::OK);
    let alice_init = alice_resp.take_json::<Value>().await.unwrap();
    let alice_zxcz = &alice_init["result"]["capabilities"]["experimental"]["zxcz"];
    assert_eq!(alice_zxcz["metadata_source"], "runner", "{alice_zxcz}");
    assert_eq!(alice_zxcz["os"], "linux");
    assert_eq!(alice_zxcz["arch"], "x86_64");
    assert_eq!(alice_zxcz["max_output_bytes"], 512 * 1024);
    assert_eq!(alice_zxcz["git_snapshot"], true);
    assert_eq!(alice_zxcz["multi_repo"], true);
    // SCOPE_RUNTIME_READ alone does not admit git read tools or read_files, so both stay empty.
    assert_eq!(alice_zxcz["sub_repo_git_tools"], json!([]));
    assert_eq!(alice_zxcz["sub_repo_file_tools"], json!([]));

    // With project:read, sub_repo_git_tools advertises all 6 tools; legacy runners emit [].
    let init_with = |tok: String, proj: &'static str, id: u64| {
        let svc = &service;
        async move {
            let mut r = TestClient::post("http://localhost/mcp")
                .bearer_auth(&tok)
                .add_header(SURFACE_HEADER, "zxcz-v1", true)
                .add_header(PROJECT_HEADER, proj, true)
                .json(&json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}))
                .send(svc)
                .await;
            assert_eq!(effective_status(&r), StatusCode::OK);
            r.take_json::<Value>().await.unwrap()["result"]["capabilities"]["experimental"]["zxcz"]
                .clone()
        }
    };
    let capable_zxcz = init_with(alice_read_pat.clone(), "agent:seattle-x64:repo", 11).await;
    assert_eq!(
        capable_zxcz["sub_repo_git_tools"],
        json!([
            "get_git_status",
            "read_workspace_changes",
            "review_changes",
            "read_git_log",
            "read_git_blob",
            "read_git_refs"
        ])
    );
    assert_eq!(capable_zxcz["sub_repo_file_tools"], json!(["read_files"]));
    let mut legacy_reg = runner_registration(
        "legacy-x64",
        "inst-legacy-1",
        RunnerCapabilities {
            shell: true,
            git_snapshot_v1: false,
            ..Default::default()
        },
    );
    legacy_reg.owner = Some(alice.username.clone());
    legacy_reg.build = Some(RunnerBuildInfo {
        version: Some("0.5.1".into()),
        git_commit: Some("deadbeef".into()),
        git_dirty: Some(false),
        built_at: None,
        target: Some("x86_64-unknown-linux-gnu".into()),
        architecture: Some("x86_64".into()),
    });
    runtime.runner_registry.register(legacy_reg).await.unwrap();
    let mut old_project = repo_project;
    old_project.id = "oldrepo".into();
    old_project.path = "/srv/old".into();
    apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "legacy-x64",
        "inst-legacy-1",
        vec![old_project],
    )
    .await;
    let legacy_zxcz = init_with(alice_read_pat, "agent:legacy-x64:oldrepo", 12).await;
    assert_eq!(legacy_zxcz["metadata_source"], "runner", "{legacy_zxcz}");
    assert_eq!(legacy_zxcz["multi_repo"], false);
    assert_eq!(legacy_zxcz["sub_repo_git_tools"], json!([]));
    assert_eq!(legacy_zxcz["sub_repo_file_tools"], json!([]));

    // Pure capability-intersection check for non-POSIX Runners with git_read_native_v1.
    let all_git_tools: Vec<String> = [
        "get_git_status",
        "read_workspace_changes",
        "review_changes",
        "read_git_log",
        "read_git_blob",
        "read_git_refs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(
        crate::mcp::zxcz_v1_sub_repo_git_tools(true, false, true, &all_git_tools),
        vec!["get_git_status", "read_git_log", "read_git_blob"]
    );
    assert_eq!(
        crate::mcp::zxcz_v1_sub_repo_git_tools(true, false, false, &all_git_tools),
        vec!["get_git_status"]
    );
    assert!(crate::mcp::zxcz_v1_sub_repo_git_tools(false, false, true, &all_git_tools).is_empty());
    assert!(
        !alice_zxcz["supported_tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool == "list_projects"),
        "default project must omit list_projects from supported_tools: {alice_zxcz}"
    );

    // Unauthorized caller (bob) pointing at alice's project MUST fail closed to server metadata.
    let mut bob_resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&bob_pat)
        .add_header(SURFACE_HEADER, "zxcz-v1", true)
        .add_header(PROJECT_HEADER, "agent:seattle-x64:repo", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&bob_resp), StatusCode::OK);
    let bob_init = bob_resp.take_json::<Value>().await.unwrap();
    let bob_zxcz = &bob_init["result"]["capabilities"]["experimental"]["zxcz"];
    assert_eq!(bob_zxcz["metadata_source"], "server", "{bob_zxcz}");
    assert_eq!(bob_zxcz["max_output_bytes"], 256 * 1024);
    assert_eq!(bob_zxcz["sub_repo_file_tools"], json!([]));

    // Authorized owner (alice) pointing at a deferred-unverified project MUST
    // fail closed to server metadata without probing the Runner.
    let mut deferred_resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&alice_pat)
        .add_header(SURFACE_HEADER, "zxcz-v1", true)
        .add_header(PROJECT_HEADER, "agent:seattle-x64:deferred", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&deferred_resp), StatusCode::OK);
    let deferred_init = deferred_resp.take_json::<Value>().await.unwrap();
    let deferred_zxcz = &deferred_init["result"]["capabilities"]["experimental"]["zxcz"];
    assert_eq!(
        deferred_zxcz["metadata_source"], "server",
        "deferred unverified root must fall back to server metadata: {deferred_zxcz}"
    );
    assert_eq!(deferred_zxcz["max_output_bytes"], 256 * 1024);
    assert_eq!(deferred_zxcz["sub_repo_file_tools"], json!([]));
}

#[tokio::test]
async fn zxcz_v1_tools_list_exposes_extra_direct_tools_with_project_property() {
    let (_tmp, db) = test_db();
    let service = Service::new(build_test_router(
        test_config(Some("secret")),
        db,
        Arc::new(test_runtime()),
    ));

    let expected_extra = [
        "list_jobs",
        "fence_execution_requests",
        "review_changes",
        "read_workspace_changes",
        "read_git_log",
        "read_git_blob",
        "read_git_refs",
        "write_project_file",
        "apply_patch",
        "run_process",
        "list_project_files",
        "read_project_overview",
        "get_git_status",
    ];

    // Without default project: exact 20 direct tools (12 model + list_projects + 7 workbench/Git).
    // Meta/gateway tools (call_runtime_tool, read_tool_manifest) are omitted on zxcz-v1.
    let (status, listed) =
        post_surface(&service, Some("zxcz-v1"), None, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        20,
        "zxcz-v1 without default project must expose exactly 20 tools: {:?}",
        tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        tools.iter().any(|tool| tool["name"] == "list_projects"),
        "zxcz-v1 without default project should include list_projects"
    );
    for omitted in ["call_runtime_tool", "read_tool_manifest"] {
        assert!(
            !tools.iter().any(|tool| tool["name"] == omitted),
            "zxcz-v1 tools/list must omit '{omitted}'"
        );
    }
    for name in expected_extra {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("zxcz-v1 tools/list missing direct tool '{name}'"));
        assert!(
            tool["inputSchema"]["properties"].get("project").is_some(),
            "zxcz-v1 tool '{name}' must expose 'project' in inputSchema.properties: {tool}"
        );
        assert!(
            tool["inputSchema"]["properties"].get("_wc").is_none(),
            "zxcz-v1 tool '{name}' must not include _wc sidecar"
        );
        assert!(
            tool.get("outputSchema").is_none(),
            "zxcz-v1 tool '{name}' should omit outputSchema matching cli"
        );
        assert!(
            tool.get("_meta").is_none(),
            "zxcz-v1 tool '{name}' must not include _meta: {tool}"
        );
    }
    for name in crate::mcp::cli::DIRECT_TOOLS
        .iter()
        .filter(|name| **name != "read_tool_manifest")
    {
        assert!(
            tools.iter().any(|tool| tool["name"] == *name),
            "zxcz-v1 tools/list missing base direct tool '{name}'"
        );
    }

    // With default project: list_projects is omitted (19 tools), while extra direct tools retain project property.
    let (status, with_default) = post_surface(
        &service,
        Some("zxcz-v1"),
        Some("agent:r:p"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{with_default}");
    let default_tools = with_default["result"]["tools"].as_array().unwrap();
    assert_eq!(default_tools.len(), 19);
    assert!(!default_tools
        .iter()
        .any(|tool| tool["name"] == "list_projects"));
    for name in expected_extra {
        let tool = default_tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("zxcz-v1 (default project) missing '{name}'"));
        assert!(
            tool["inputSchema"]["properties"].get("project").is_some(),
            "zxcz-v1 (default project) tool '{name}' must keep 'project' property"
        );
    }

    // Retired cli and adaptive surfaces must be rejected on tools/list.
    for rejected in ["cli", "adaptive"] {
        let (status, err) =
            post_surface(&service, Some(rejected), None, "tools/list", json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rejected}: {err}");
    }
}

#[test]
fn zxcz_v1_response_projection_preserves_canonical_structured_content_while_cli_removes_it() {
    let projected_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "structuredContent": {
                "success": true,
                "output": {
                    "stdout_tail": "hello zxcz-v1\n",
                    "stderr_tail": "",
                    "cwd": ".",
                    "shell": "bash"
                },
                "error": Value::Null
            },
            "content": [{"type": "text", "text": "WebCodex tool completed successfully."}],
            "isError": false
        }
    });

    let canonical = ToolResult::ok(json!({
        "lifecycle": "completed",
        "terminal": true,
        "exit_code": 0,
        "execution_state": "completed",
        "stdout_tail": "hello zxcz-v1\n",
        "stderr_tail": "",
        "cwd": ".",
        "shell": "bash"
    }));

    // zxcz-v1 retains un-sparsified canonical structuredContent AND renders compact text.
    let mut zxcz_body = projected_body.clone();
    crate::mcp::cli::project_response_for_zxcz_v1(
        Some("run_shell"),
        &mut zxcz_body,
        Some(canonical),
    );
    let zxcz_result = &zxcz_body["result"];
    assert_eq!(zxcz_result["isError"], false);
    assert!(zxcz_result.get("_meta").is_none());
    assert_no_blocked_response_keys(zxcz_result, "result");
    let text = zxcz_result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("hello zxcz-v1"), "{text}");
    assert_eq!(zxcz_result["structuredContent"]["success"], true);
    assert_eq!(
        zxcz_result["structuredContent"]["output"]["lifecycle"],
        "completed"
    );
    assert_eq!(zxcz_result["structuredContent"]["output"]["terminal"], true);
    assert_eq!(zxcz_result["structuredContent"]["output"]["exit_code"], 0);
}

#[tokio::test]
async fn zxcz_v1_http_tools_call_retains_pre_sparsification_structured_content_without_meta() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    runtime
        .runner_registry
        .register(crate::test_support::runner_registration(
            "zxcz-runner",
            "inst",
            RunnerCapabilities {
                shell: true,
                structured_process_argv: true,
                ..Default::default()
            },
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "zxcz-runner",
        "inst",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: None,
            id: "probe".into(),
            name: None,
            path: "/tmp/zxcz-v1-probe".into(),
            allow_patch: true,
            kind: Some("repo".into()),
            registration_source: None,
            description: None,
            hooks: vec![],
            disabled: false,
            revision: None,
            root_fingerprint: None,
            lineage: None,
            git_branch: None,
            git_head: None,
            git_dirty: None,
            updated_at: 1,
            shell_profile: None,
        }],
    )
    .await;
    let service = Service::new(build_test_router(
        test_config(Some("secret")),
        db,
        runtime.clone(),
    ));

    let run_once = |surface: &'static str| {
        let service = &service;
        let runtime = runtime.clone();
        async move {
            let params = json!({
                "name": "run_shell",
                "arguments": {
                    "project": "agent:zxcz-runner:probe",
                    "command": "echo hello zxcz-v1",
                    "timeout_secs": 10
                }
            });
            let ((status, body), ()) = tokio::join!(
                post_surface(service, Some(surface), None, "tools/call", params),
                async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    let request = loop {
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "run_shell request did not dispatch"
                        );
                        if let Some(request) = runtime
                            .runner_registry
                            .poll(RunnerPollRequest {
                                client_id: "zxcz-runner".into(),
                                runner_instance_id: "inst".into(),
                            })
                            .await
                            .unwrap()
                        {
                            break request;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    };
                    runtime
                        .runner_registry
                        .complete(RunnerResultPayload {
                            result: RunnerResultRequest {
                                client_id: "zxcz-runner".into(),
                                runner_instance_id: "inst".into(),
                                request_id: request.request_id,
                                exit_code: Some(0),
                                stdout: Some("hello zxcz-v1\n".into()),
                                stderr: Some(String::new()),
                                stdout_truncated: false,
                                stderr_truncated: false,
                                duration_ms: Some(5),
                                error: None,
                            },
                            stdout_total_bytes: None,
                            stderr_total_bytes: None,
                            command_execution_state: Some(ShellCommandExecutionState::Completed),
                            mcp_gateway: None,
                            plugin_gateway: None,
                            coding_agent: None,
                        })
                        .await
                        .unwrap();
                }
            );
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };

    let zxcz_body = run_once("zxcz-v1").await;
    let zxcz_result = &zxcz_body["result"];
    assert_eq!(zxcz_result["isError"], false, "{zxcz_body}");
    assert!(
        zxcz_result.get("_meta").is_none(),
        "zxcz-v1 tools/call must not include top-level _meta: {zxcz_body}"
    );
    assert_no_blocked_response_keys(zxcz_result, "result");
    let text = zxcz_result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("hello zxcz-v1"), "{text}");

    let structured = zxcz_result
        .get("structuredContent")
        .expect("zxcz-v1 must retain structuredContent");
    assert_eq!(structured["success"], true);
    assert!(structured["error"].is_null());
    let output = &structured["output"];
    assert_eq!(
        output["exit_code"], 0,
        "exit_code must survive sparsification: {output}"
    );
    assert_eq!(
        output["terminal"], true,
        "terminal must survive sparsification: {output}"
    );
    assert_eq!(
        output["execution_state"], "completed",
        "execution_state must survive sparsification: {output}"
    );
    assert!(output.get("permission").is_none());
    assert!(output.get("session_recorded").is_none());
    assert!(output.get("session_event_id").is_none());
}

#[tokio::test]
async fn zxcz_v1_failure_retains_structured_content_while_cli_omits_it() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    // Trigger a structured tool failure (missing project lookup on read_git_blob).
    let params = json!({
        "name": "read_git_blob",
        "arguments": {
            "project": "agent:missing-runner:repo",
            "commit": "HEAD",
            "path": "README.md"
        }
    });
    let (status, zxcz_body) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        params.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{zxcz_body}");
    let zxcz_result = &zxcz_body["result"];
    assert_eq!(zxcz_result["isError"], true, "{zxcz_body}");
    assert!(zxcz_result.get("_meta").is_none(), "{zxcz_body}");
    assert_no_blocked_response_keys(zxcz_result, "result");
    let structured = zxcz_result
        .get("structuredContent")
        .expect("zxcz-v1 failure must retain structuredContent");
    assert_eq!(structured["success"], false, "{structured}");
    assert!(
        structured["error"].as_str().is_some_and(|s| !s.is_empty()),
        "{structured}"
    );
}

#[tokio::test]
async fn zxcz_v1_read_tool_manifest_returns_projected_manifest_without_blocked_keys() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    // Direct read_tool_manifest is no longer exposed on zxcz-v1.
    let (_status, direct_denied) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        json!({
            "name": "read_tool_manifest",
            "arguments": {
                "tool_name": "read_git_blob"
            }
        }),
    )
    .await;
    assert!(
        direct_denied.get("error").is_some(),
        "direct read_tool_manifest must be rejected on zxcz-v1: {direct_denied}"
    );

    // Transition compatibility via call_runtime_tool continues to serve projected manifest.
    let (status, body) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        json!({
            "name": "call_runtime_tool",
            "arguments": {
                "tool": "read_tool_manifest",
                "arguments": {
                    "tool_name": "read_git_blob"
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result = &body["result"];
    assert_eq!(result["isError"], false, "{body}");
    assert!(result.get("_meta").is_none(), "{body}");
    assert_no_blocked_response_keys(result, "result");
    let structured = result
        .get("structuredContent")
        .expect("zxcz-v1 read_tool_manifest must include structuredContent");
    assert_eq!(structured["success"], true, "{structured}");
    assert_eq!(
        structured["output"]["contract"]["name"], "read_git_blob",
        "{structured}"
    );
    assert!(
        structured["output"]["contract"]
            .get("input_schema")
            .is_some(),
        "projected manifest should include input_schema: {structured}"
    );
    assert_eq!(
        structured["output"]["route"]["primary"]["mode"], "direct",
        "zxcz-v1 manifest must project direct route for read_git_blob: {structured}"
    );
}

#[tokio::test]
async fn zxcz_v1_fence_failure_preserves_structured_content_with_current_admission_seq() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    let (status, body) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        json!({
            "name": "fence_execution_requests",
            "arguments": {
                "project": "agent:missing:proj",
                "items": [{
                    "client_request_id": "req-1",
                    "sent_after_seq": 0
                }]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let result = &body["result"];
    assert_eq!(result["isError"], true, "{body}");
    assert_no_blocked_response_keys(result, "result");
    let structured = result
        .get("structuredContent")
        .expect("zxcz-v1 fence failure must preserve structuredContent");
    assert_eq!(structured["success"], false, "{structured}");
    assert!(
        structured["output"]["current_admission_seq"].is_i64(),
        "zxcz-v1 fence failure must include current_admission_seq: {structured}"
    );
}

#[tokio::test]
async fn zxcz_v1_initialize_reports_host_privacy_tier_and_os_isolation_scope() {
    use crate::test_support::{apply_project_inventory_snapshot, runner_registration};
    use zxcz_core::runner_protocol::{HostPrivacyTier, RunnerPolicySummary};

    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let cases = [
        (
            "runner-os-ns",
            HostPrivacyTier::OsNamespace,
            "os_namespace",
            "linux_user_uts_mount_shared_net_pid",
        ),
        (
            "runner-env-redact",
            HostPrivacyTier::EnvAndRedaction,
            "env_and_redaction",
            "env_and_redaction_only",
        ),
        (
            "runner-partial",
            HostPrivacyTier::Partial,
            "partial",
            "partial",
        ),
        ("runner-off", HostPrivacyTier::Off, "off", "none"),
    ];
    for (client_id, tier, _, _) in cases {
        let instance_id = format!("{client_id}-inst");
        let mut reg = runner_registration(client_id, &instance_id, RunnerCapabilities::default());
        reg.hostname = None;
        reg.policy = Some(RunnerPolicySummary {
            host_privacy_tier: Some(tier),
            ..Default::default()
        });
        runtime.runner_registry.register(reg).await.unwrap();
        apply_project_inventory_snapshot(
            &runtime.runner_registry,
            client_id,
            &instance_id,
            vec![RunnerProjectSummary {
                id: "demo".to_string(),
                name: Some("Demo".to_string()),
                path: format!("/srv/{client_id}/demo"),
                allow_patch: true,
                kind: Some("repo".to_string()),
                registration_source: None,
                description: None,
                hooks: vec![],
                disabled: false,
                revision: None,
                registration_incarnation: None,
                root_fingerprint: None,
                deferred_root_path: None,
                lineage: None,
                git_branch: None,
                git_head: None,
                git_dirty: None,
                updated_at: 1,
                shell_profile: None,
            }],
        )
        .await;
    }

    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    // Unbound initialize (no X-Zxcz-MCP-Project) omits host_privacy_tier / os_isolation_scope.
    let (status, unbound) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unbound}");
    let unbound_zxcz = &unbound["result"]["capabilities"]["experimental"]["zxcz"];
    assert!(
        unbound_zxcz.get("host_privacy_tier").is_none(),
        "{unbound_zxcz}"
    );
    assert!(
        unbound_zxcz.get("os_isolation_scope").is_none(),
        "{unbound_zxcz}"
    );

    // Bound initialize accurately advertises each Runner's host_privacy_tier and scope.
    for (client_id, _, expected_tier, expected_scope) in cases {
        let project = format!("agent:{client_id}:demo");
        let (status, body) = post_surface(
            &service,
            Some("zxcz-v1"),
            Some(&project),
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let zxcz_caps = &body["result"]["capabilities"]["experimental"]["zxcz"];
        assert_eq!(
            zxcz_caps["host_privacy_tier"], expected_tier,
            "unexpected tier for {client_id}: {zxcz_caps}"
        );
        assert_eq!(
            zxcz_caps["os_isolation_scope"], expected_scope,
            "unexpected scope for {client_id}: {zxcz_caps}"
        );
    }
}
