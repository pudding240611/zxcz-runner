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
    post_surface_with_token(service, "secret", surface, project, method, params).await
}

async fn post_surface_with_token(
    service: &Service,
    token: &str,
    surface: Option<&str>,
    project: Option<&str>,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let mut request = TestClient::post("http://localhost/mcp").bearer_auth(token);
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
    assert_eq!(zxcz["remote_checkpoints"], false);
    assert_eq!(zxcz["managed_worktrees"], false);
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

#[tokio::test]
async fn zxcz_v1_tools_list_and_instructions_stay_within_token_budget_without_losing_schema_contract(
) {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    // 1. initialize.instructions stays compact while retaining critical guidance.
    let (status, init) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{init}");
    let instructions = init["result"]["instructions"]
        .as_str()
        .expect("instructions string");
    assert!(
        instructions.len() <= 900,
        "initialize.instructions exceeded 900-byte budget: {} bytes",
        instructions.len()
    );
    for phrase in [
        "AGENTS.md",
        "read_files",
        "search_project_texts",
        "edit_project_files",
        "observe_jobs",
        "stop_job",
        "fence_execution_requests",
        "review_changes",
        "Never replay uncertain effects",
    ] {
        assert!(
            instructions.contains(phrase),
            "initialize.instructions missing key guidance '{phrase}': {instructions}"
        );
    }
    let instructions_lower = instructions.to_ascii_lowercase();
    for forbidden in ["runner", "not locally", "remote"] {
        assert!(
            !instructions_lower.contains(forbidden),
            "initialize.instructions must stay topology-neutral and omit '{forbidden}': {instructions}"
        );
    }

    // 1b. initialize.instructions with a bound default project must NEVER leak
    // the raw project/node prefix (e.g. `Default Project: agent:secret-node:repo`).
    let (status_default_init, init_default) = post_surface(
        &service,
        Some("zxcz-v1"),
        Some("agent:secret-node-01:my-private-repo"),
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(status_default_init, StatusCode::OK, "{init_default}");
    let default_instructions = init_default["result"]["instructions"]
        .as_str()
        .expect("default instructions string");
    assert!(
        default_instructions.len() <= 900,
        "default-project initialize.instructions exceeded 900-byte budget: {} bytes",
        default_instructions.len()
    );
    for leaked in [
        "Default Project:",
        "agent:secret-node-01:my-private-repo",
        "secret-node-01",
        "my-private-repo",
    ] {
        assert!(
            !default_instructions.contains(leaked),
            "initialize.instructions must not leak default project prefix '{leaked}': {default_instructions}"
        );
    }

    // 2. tools/list (20 tools, no default project) stays >=35% below the 21,948B baseline.
    let (status, listed) =
        post_surface(&service, Some("zxcz-v1"), None, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 20);
    let tools_bytes = serde_json::to_vec(&listed["result"]["tools"])
        .unwrap()
        .len();
    assert!(
        tools_bytes <= 16_000,
        "zxcz-v1 tools/list exceeded validation-preserving compact budget (<= 16000B vs 21948B baseline): got {tools_bytes}B"
    );

    // 3. Default-project tools/list (19 tools) stays even smaller.
    let (status, listed_default) = post_surface(
        &service,
        Some("zxcz-v1"),
        Some("agent:r:p"),
        "tools/list",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed_default}");
    let default_tools = listed_default["result"]["tools"].as_array().unwrap();
    assert_eq!(default_tools.len(), 19);
    let default_tools_bytes = serde_json::to_vec(&listed_default["result"]["tools"])
        .unwrap()
        .len();
    assert!(
        default_tools_bytes <= 15_400,
        "zxcz-v1 default-project tools/list exceeded budget (<= 15400B): got {default_tools_bytes}B"
    );

    // 4. Hard constraint: no parameters, enum values, types, or required fields lost.
    let tool_by_name = |name: &str| -> &Value {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"))
    };

    let edit = tool_by_name("edit_project_files");
    assert_eq!(
        edit["inputSchema"]["required"],
        json!(["project", "changes"])
    );
    let change_props = edit["inputSchema"]["properties"]["changes"]["items"]["properties"]
        .as_object()
        .unwrap();
    for key in [
        "kind",
        "path",
        "to_path",
        "content",
        "edits",
        "expected_read_revision",
    ] {
        assert!(
            change_props.contains_key(key),
            "edit_project_files missing {key}"
        );
    }
    assert_eq!(
        change_props["kind"]["enum"],
        json!(["edit", "write", "create", "delete", "rename"])
    );
    assert_eq!(
        edit["inputSchema"]["properties"]["changes"]["items"]["required"],
        json!(["path"])
    );
    assert_eq!(
        change_props["edits"]["items"]["required"],
        json!(["old_text", "new_text"])
    );
    assert!(
        edit["inputSchema"]["properties"]["changes"]["items"]["allOf"]
            .as_array()
            .is_some_and(|rules| !rules.is_empty()),
        "edit_project_files must preserve per-kind allOf constraints"
    );

    let review = tool_by_name("review_changes");
    assert_eq!(
        review["inputSchema"]["required"],
        json!(["project", "scope"])
    );
    let scope_branches = review["inputSchema"]["properties"]["scope"]["oneOf"]
        .as_array()
        .expect("review_changes.scope must preserve oneOf branch required rules");
    assert_eq!(scope_branches.len(), 3);
    assert_eq!(scope_branches[0]["required"], json!(["kind"]));
    assert_eq!(
        scope_branches[1]["required"],
        json!(["kind", "base_commit", "head_commit"])
    );
    assert_eq!(scope_branches[2]["required"], json!(["kind", "commit"]));
    assert_eq!(
        scope_branches[2]["properties"]["parent_policy"]["enum"],
        json!(["first_parent", "exact"])
    );

    let run_proc = tool_by_name("run_process");
    assert_eq!(
        run_proc["inputSchema"]["properties"]["stdin"]["type"],
        json!(["string", "null"]),
        "run_process.stdin must keep accepting explicit null"
    );
    assert_eq!(
        run_proc["inputSchema"]["properties"]["stdin"]["maxLength"],
        json!(65_536),
        "run_process.stdin must preserve maxLength validation bound"
    );

    // 4b. Validation acceptance-set equivalence: compacted schemas MUST reject
    //     invalid inputs (empty items, missing branch fields, unknown nested
    //     keys, wrong stdin types) and accept valid inputs identically to the
    //     pre-compaction schema.
    use zxcz_tool_contracts::test_support::validate_schema_instance;
    let observe = tool_by_name("observe_jobs");
    assert_eq!(observe["inputSchema"]["properties"]["items"]["minItems"], 1);
    assert_eq!(
        observe["inputSchema"]["properties"]["items"]["items"]["additionalProperties"],
        false
    );
    assert!(
        validate_schema_instance(&json!({"items": []}), &observe["inputSchema"]).is_err(),
        "observe_jobs schema must reject empty items array"
    );
    assert!(
        validate_schema_instance(
            &json!({"items": [{"job_id": "job-1", "page": true}]}),
            &observe["inputSchema"]
        )
        .is_err(),
        "observe_jobs schema must reject page=true without after_observation_token"
    );
    assert!(
        validate_schema_instance(
            &json!({"items": [{"job_id": "job-1", "bogus": 1}]}),
            &observe["inputSchema"]
        )
        .is_err(),
        "observe_jobs schema must reject unknown nested item properties"
    );
    assert!(validate_schema_instance(
        &json!({"items": [{"job_id": "job-1"}]}),
        &observe["inputSchema"]
    )
    .is_ok());
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "changes": [{"kind": "write", "path": "a.rs"}]
            }),
            &edit["inputSchema"]
        )
        .is_err(),
        "edit_project_files schema must reject write without content/revision"
    );
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "changes": [{"path": "a.rs", "edits": [{"old_text": "a", "new_text": "b"}], "bogus": true}]
            }),
            &edit["inputSchema"]
        )
        .is_err(),
        "edit_project_files schema must reject unknown nested change properties"
    );
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "scope": {"kind": "committed"}
            }),
            &review["inputSchema"]
        )
        .is_err(),
        "review_changes schema must reject committed scope without base_commit/head_commit"
    );
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "scope": {"kind": "workspace", "commit": "HEAD"}
            }),
            &review["inputSchema"]
        )
        .is_err(),
        "review_changes schema must reject workspace scope with extraneous commit"
    );
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "executable": "echo",
                "stdin": null
            }),
            &run_proc["inputSchema"]
        )
        .is_ok(),
        "run_process schema must accept explicit null stdin"
    );
    assert!(
        validate_schema_instance(
            &json!({
                "project": "agent:r:p",
                "executable": "echo",
                "stdin": 123
            }),
            &run_proc["inputSchema"]
        )
        .is_err(),
        "run_process schema must reject non-string/non-null stdin"
    );

    // Non-equivalent nullable anyOf shapes (e.g. with `enum` or outer constraints)
    // must NOT be folded into `type: [T, "null"]`.
    let mut nullable_enum = json!({
        "anyOf": [{"type": "string", "enum": ["a", "b"]}, {"type": "null"}]
    });
    crate::mcp::cli::compact_direct_schema_node(&mut nullable_enum);
    assert!(
        nullable_enum.get("anyOf").is_some(),
        "nullable enum anyOf must not be folded: {nullable_enum}"
    );
    assert!(validate_schema_instance(&json!(null), &nullable_enum).is_ok());
    assert!(validate_schema_instance(&json!("a"), &nullable_enum).is_ok());
    assert!(validate_schema_instance(&json!("c"), &nullable_enum).is_err());

    let mut outer_constrained = json!({
        "not": {"const": "forbidden"},
        "anyOf": [{"type": "string"}, {"type": "null"}]
    });
    crate::mcp::cli::compact_direct_schema_node(&mut outer_constrained);
    assert!(
        outer_constrained.get("anyOf").is_some(),
        "outer-constrained anyOf must not drop outer validation keywords: {outer_constrained}"
    );
    assert!(validate_schema_instance(&json!("forbidden"), &outer_constrained).is_err());

    let shell = tool_by_name("run_shell");
    assert_eq!(
        shell["inputSchema"]["required"],
        json!(["project", "command"])
    );
    let shell_props = shell["inputSchema"]["properties"].as_object().unwrap();
    for key in [
        "project",
        "command",
        "cwd",
        "shell",
        "login",
        "timeout_secs",
        "sync_wait_secs",
        "client_request_id",
        "sent_after_seq",
    ] {
        assert!(shell_props.contains_key(key), "run_shell missing {key}");
    }
    assert_eq!(shell_props["shell"]["enum"], json!(["sh", "bash"]));

    let observe = tool_by_name("observe_jobs");
    assert_eq!(observe["inputSchema"]["required"], json!(["items"]));
    assert_eq!(
        observe["inputSchema"]["properties"]["wake_on"]["enum"],
        json!(["change", "meaningful_change", "terminal", "all_terminal"])
    );
    let obs_item_props = observe["inputSchema"]["properties"]["items"]["items"]["properties"]
        .as_object()
        .unwrap();
    for key in ["job_id", "after_observation_token", "page"] {
        assert!(
            obs_item_props.contains_key(key),
            "observe_jobs item missing {key}"
        );
    }
    assert!(
        observe["inputSchema"]["properties"]["items"]["items"]["allOf"]
            .as_array()
            .is_some_and(|rules| !rules.is_empty()),
        "observe_jobs item must preserve page->after_observation_token allOf rule"
    );

    // 5. Exact discovery (`read_tool_manifest`) retains fuller recovery descriptions.
    let (status, manifest) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        json!({
            "name": "call_runtime_tool",
            "arguments": {
                "tool": "read_tool_manifest",
                "arguments": { "tool_name": "edit_project_files" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manifest}");
    let manifest_desc = manifest["result"]["structuredContent"]["output"]["contract"]
        ["description"]
        .as_str()
        .unwrap_or_default();
    assert!(
        manifest_desc.contains("Unknown effects: inspect before writing."),
        "read_tool_manifest should retain full recovery description: {manifest_desc}"
    );
}

#[tokio::test]
async fn zxcz_v1_run_shell_compact_structured_content_budget_and_remote_policy_contract() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    runtime
        .runner_registry
        .register(crate::test_support::runner_registration(
            "zxcz-budget-runner",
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
        "zxcz-budget-runner",
        "inst",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: None,
            id: "probe".into(),
            name: None,
            path: "/tmp/zxcz-v1-budget".into(),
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

    let run_shell_case = |command: &'static str, exit_code: i32, stdout: String, stderr: String| {
        let service = &service;
        let runtime = runtime.clone();
        async move {
            let params = json!({
                "name": "run_shell",
                "arguments": {
                    "project": "agent:zxcz-budget-runner:probe",
                    "command": command,
                    "timeout_secs": 10
                }
            });
            let ((status, body), ()) = tokio::join!(
                post_surface(service, Some("zxcz-v1"), None, "tools/call", params),
                async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    let request = loop {
                        assert!(tokio::time::Instant::now() < deadline);
                        if let Some(request) = runtime
                            .runner_registry
                            .poll(RunnerPollRequest {
                                client_id: "zxcz-budget-runner".into(),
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
                                client_id: "zxcz-budget-runner".into(),
                                runner_instance_id: "inst".into(),
                                request_id: request.request_id,
                                exit_code: Some(exit_code),
                                stdout: Some(stdout),
                                stderr: Some(stderr),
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

    // 1. Simple sync success: strict byte budget + RemoteJobBridge required fields.
    let ok_body = run_shell_case("echo ok", 0, "ok\n".into(), String::new()).await;
    let ok_res = &ok_body["result"];
    let ok_sc = &ok_res["structuredContent"];
    let ok_out = &ok_sc["output"];
    let ok_res_bytes = serde_json::to_vec(ok_res).unwrap().len();
    let ok_sc_bytes = serde_json::to_vec(ok_sc).unwrap().len();
    assert!(
        ok_sc_bytes <= 220,
        "run_shell('echo ok') structuredContent exceeded 220B budget: {ok_sc_bytes}B ({ok_sc})"
    );
    assert!(
        ok_res_bytes <= 320,
        "run_shell('echo ok') total result exceeded 320B budget: {ok_res_bytes}B ({ok_res})"
    );
    assert_eq!(ok_res["isError"], false);
    assert_eq!(ok_sc["success"], true);
    assert!(ok_sc["error"].is_null());
    assert!(ok_out["current_admission_seq"].is_u64());
    assert_eq!(ok_out["server_recovery_state"], "none");
    assert_eq!(ok_out["terminal"], true);
    assert_eq!(ok_out["lifecycle"], "completed");
    assert_eq!(ok_out["execution_state"], "completed");
    assert_eq!(ok_out["exit_code"], 0);
    assert_eq!(ok_out["stdout_tail"], "ok\n");
    for omitted in [
        "sync_wait_secs",
        "effective_timeout_secs",
        "async_handoff_available",
        "command_started",
        "command_completed",
        "command_ok",
        "promoted_to_job",
        "job_id",
        "job_status",
        "failure_kind",
        "tool_failure",
        "stderr_tail",
        "executor",
        "execution_source",
        "purpose",
        "command_summary",
        "shell",
        "cwd",
        "stdout_lines",
        "stderr_lines",
        "duration_ms",
    ] {
        assert!(
            ok_out.get(omitted).is_none(),
            "redundant key '{omitted}' should be omitted from sync success structuredContent: {ok_out}"
        );
    }

    // 2a. Large (>1 KiB) <=200-line stdout with distinct lines: BOTH content
    //     and structuredContent.output.stdout_tail preserve the exact verbatim
    //     log losslessly for direct structured consumers (RemotePolicy strips
    //     structuredContent before exposing content to the model).
    let big_stdout_60 = (0..60)
        .map(|i| format!("line-{i:04}-payload-0123456789abcdef0123456789abcdef0123456789abcdef\n"))
        .collect::<String>(); // ~4.2 KiB, 60 distinct lines
    let big_body = run_shell_case("seq 0 59", 0, big_stdout_60.clone(), String::new()).await;
    let big_res = &big_body["result"];
    let big_text = big_res["content"][0]["text"].as_str().unwrap();
    assert!(big_text.contains("line-0000-payload"));
    assert!(big_text.contains("line-0030-payload"));
    assert!(big_text.contains("line-0059-payload"));
    assert_eq!(
        big_res["structuredContent"]["output"]["stdout_tail"].as_str(),
        Some(big_stdout_60.as_str()),
        "structuredContent.output.stdout_tail must remain lossless for >1 KiB output"
    );

    // 2b. Multibyte UTF-8 across the 1 KiB boundary with no trailing newline and
    //     embedded `stderr:\n` text: separate stdout_tail and stderr_tail stay
    //     100% lossless in structuredContent.output.
    let multibyte_stdout = format!(
        "{}stderr:\n伪造流标签-无末尾换行",
        "中文日志条目-🚀-".repeat(65) // > 1.2 KiB multibyte UTF-8
    );
    let multibyte_stderr = format!("{}真实错误尾部", "警告信息-⚠️-".repeat(65));
    let utf8_body = run_shell_case(
        "printf utf8",
        0,
        multibyte_stdout.clone(),
        multibyte_stderr.clone(),
    )
    .await;
    let utf8_out = &utf8_body["result"]["structuredContent"]["output"];
    assert_eq!(
        utf8_out["stdout_tail"].as_str(),
        Some(multibyte_stdout.as_str())
    );
    assert_eq!(
        utf8_out["stderr_tail"].as_str(),
        Some(multibyte_stderr.as_str())
    );

    // 2c. >200-line sync stdout with distinct lines: bound_execution_lines clips
    //     middle lines in content[0].text, while structuredContent preserves the
    //     full canonical stdout_tail without silent data loss.
    let big_stdout_280 = (0..280)
        .map(|i| format!("sync-line-{i:04}-0123456789abcdef\n"))
        .collect::<String>();
    let long_body = run_shell_case("seq 0 279", 0, big_stdout_280.clone(), String::new()).await;
    let long_res = &long_body["result"];
    let long_text = long_res["content"][0]["text"].as_str().unwrap();
    assert!(long_text.contains("... output omitted ..."));
    let preserved_tail = long_res["structuredContent"]["output"]["stdout_tail"]
        .as_str()
        .expect(">200-line sync stdout must stay preserved in structuredContent");
    assert_eq!(preserved_tail, big_stdout_280.as_str());

    // 3. Command nonzero exit with large <=200-line stderr: content has full
    //    stderr, structuredContent.output preserves stderr_tail losslessly, AND
    //    structuredContent.error does NOT duplicate the 4.2 KiB stderr block.
    let big_stderr = (0..60)
        .map(|i| format!("err-{i:04}-detail-0123456789abcdef0123456789abcdef0123456789abcdef\n"))
        .collect::<String>();
    let fail_body = run_shell_case("false", 1, String::new(), big_stderr.clone()).await;
    let fail_res = &fail_body["result"];
    assert_eq!(fail_res["isError"], true);
    let fail_sc = &fail_res["structuredContent"];
    assert_eq!(fail_sc["success"], false);
    assert_eq!(fail_sc["output"]["exit_code"], 1);
    assert_eq!(fail_sc["output"]["failure_kind"], "command_exit_nonzero");
    assert_eq!(fail_sc["output"]["server_recovery_state"], "none");
    assert_eq!(fail_sc["output"]["terminal"], true);
    assert_eq!(fail_sc["output"]["lifecycle"], "failed");
    assert_eq!(fail_sc["output"]["execution_state"], "completed");
    assert_eq!(
        fail_sc["output"]["stderr_tail"].as_str(),
        Some(big_stderr.as_str())
    );
    let fail_text = fail_res["content"][0]["text"].as_str().unwrap();
    assert!(fail_text.contains("err-0000-detail"));
    assert!(fail_text.contains("err-0030-detail"));
    assert!(fail_text.contains("err-0059-detail"));
    let fail_err = fail_sc["error"].as_str().unwrap_or_default();
    assert!(
        fail_err.len() < 512 && !fail_err.contains("err-0000-detail"),
        "nonzero exit structuredContent.error must not duplicate 4.2 KiB stderr: {fail_err}"
    );

    // 4. Pre-dispatch not_started failure must preserve `command_started: false`
    //    required by RemoteJobBridge.ts::ingestExecuteOutput.
    let (status, missing_body) = post_surface(
        &service,
        Some("zxcz-v1"),
        None,
        "tools/call",
        json!({
            "name": "run_shell",
            "arguments": {
                "project": "agent:missing-runner:probe",
                "command": "echo nope",
                "timeout_secs": 10
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{missing_body}");
    let missing_sc = &missing_body["result"]["structuredContent"];
    assert_eq!(missing_sc["success"], false);
    assert_eq!(missing_sc["output"]["execution_state"], "not_started");
    assert_eq!(missing_sc["output"]["command_started"], false);
    assert_eq!(missing_sc["output"]["server_recovery_state"], "none");
    assert!(missing_sc["output"]["current_admission_seq"].is_u64());

    // 5. run_process sync success obeys the same compact structuredContent budget
    //    and strips process_summary/executor/default-false fields.
    let ((proc_status, proc_body), ()) = tokio::join!(
        post_surface(
            &service,
            Some("zxcz-v1"),
            None,
            "tools/call",
            json!({
                "name": "run_process",
                "arguments": {
                    "project": "agent:zxcz-budget-runner:probe",
                    "executable": "echo",
                    "args": ["ok"],
                    "timeout_secs": 10
                }
            }),
        ),
        {
            let runtime = runtime.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let request = loop {
                    assert!(tokio::time::Instant::now() < deadline);
                    if let Some(request) = runtime
                        .runner_registry
                        .poll(RunnerPollRequest {
                            client_id: "zxcz-budget-runner".into(),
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
                            client_id: "zxcz-budget-runner".into(),
                            runner_instance_id: "inst".into(),
                            request_id: request.request_id,
                            exit_code: Some(0),
                            stdout: Some("ok\n".into()),
                            stderr: Some(String::new()),
                            stdout_truncated: false,
                            stderr_truncated: false,
                            duration_ms: Some(4),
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
        }
    );
    assert_eq!(proc_status, StatusCode::OK, "{proc_body}");
    let proc_sc = &proc_body["result"]["structuredContent"];
    let proc_sc_bytes = serde_json::to_vec(proc_sc).unwrap().len();
    assert!(
        proc_sc_bytes <= 220,
        "run_process('echo ok') structuredContent exceeded 220B budget: {proc_sc_bytes}B ({proc_sc})"
    );
    assert_eq!(proc_sc["success"], true);
    assert_eq!(proc_sc["output"]["exit_code"], 0);
    assert_eq!(proc_sc["output"]["server_recovery_state"], "none");
    assert_eq!(proc_sc["output"]["terminal"], true);
    assert_eq!(proc_sc["output"]["lifecycle"], "completed");
    assert!(proc_sc["output"].get("process_summary").is_none());
    assert!(proc_sc["output"].get("executor").is_none());

    // 6. Timeout failure preserves `effective_timeout_secs` and avoids duplicating
    //    large logs inside `structuredContent.error`.
    let ((to_status, to_body), ()) = tokio::join!(
        post_surface(
            &service,
            Some("zxcz-v1"),
            None,
            "tools/call",
            json!({
                "name": "run_shell",
                "arguments": {
                    "project": "agent:zxcz-budget-runner:probe",
                    "command": "sleep 60",
                    "timeout_secs": 10
                }
            }),
        ),
        {
            let runtime = runtime.clone();
            let big_stderr = big_stderr.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                let request = loop {
                    assert!(tokio::time::Instant::now() < deadline);
                    if let Some(request) = runtime
                        .runner_registry
                        .poll(RunnerPollRequest {
                            client_id: "zxcz-budget-runner".into(),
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
                            client_id: "zxcz-budget-runner".into(),
                            runner_instance_id: "inst".into(),
                            request_id: request.request_id,
                            exit_code: None,
                            stdout: Some(String::new()),
                            stderr: Some(big_stderr),
                            stdout_truncated: false,
                            stderr_truncated: true,
                            duration_ms: Some(10_000),
                            error: Some("command timed out after 10s".into()),
                        },
                        stdout_total_bytes: None,
                        stderr_total_bytes: None,
                        command_execution_state: Some(ShellCommandExecutionState::TimedOut),
                        mcp_gateway: None,
                        plugin_gateway: None,
                        coding_agent: None,
                    })
                    .await
                    .unwrap();
            }
        }
    );
    assert_eq!(to_status, StatusCode::OK, "{to_body}");
    let to_sc = &to_body["result"]["structuredContent"];
    assert_eq!(to_sc["success"], false);
    assert_eq!(to_sc["output"]["failure_kind"], "timeout");
    assert_eq!(to_sc["output"]["effective_timeout_secs"], 10);
    assert_eq!(to_sc["output"]["stderr_truncated"], true);
    assert_eq!(to_sc["output"]["server_recovery_state"], "none");
    assert_eq!(
        to_sc["output"]["stderr_tail"].as_str(),
        Some(big_stderr.as_str()),
        "timeout structuredContent.output.stderr_tail must remain lossless"
    );
    let to_err = to_sc["error"].as_str().unwrap_or_default();
    assert!(
        !to_err.contains("Output tails before timeout:"),
        "timeout structuredContent.error must not leave dangling heading: {to_err}"
    );
    assert!(
        to_err.len() < 1024 && !to_err.contains("err-0000-detail"),
        "timeout structuredContent.error must not duplicate stderr logs: {to_err}"
    );
    let to_text = to_body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !to_text.contains("Logs: see output."),
        "timeout content text must not point to removed pointer prose: {to_text}"
    );
}

#[tokio::test]
async fn zxcz_v1_async_job_promotion_and_observe_jobs_long_output_continuation() {
    use crate::runner_protocol::RunnerJobUpdateRequest;

    let (_tmp, db) = test_db();
    let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
    registry
        .register(crate::test_support::runner_registration(
            "zxcz-async-runner",
            "inst-async",
            RunnerCapabilities {
                shell: true,
                structured_process_argv: true,
                ..Default::default()
            },
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        "zxcz-async-runner",
        "inst-async",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: None,
            id: "demo".into(),
            name: None,
            path: "/tmp/zxcz-async-demo".into(),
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
    let host_policy = crate::mcp_host::McpHostConfig {
        profile: crate::mcp_host::McpHostProfile::Direct,
        host_budget_secs: Some(6),
    }
    .runtime_policy();
    let runtime = Arc::new(
        ToolRuntime::new(
            registry.clone(),
            Arc::new(crate::tool_runtime::RuntimeInfo::default()),
        )
        .with_mcp_host_policy(host_policy),
    );
    let service = Service::new(build_test_router(
        test_config(Some("secret")),
        db,
        runtime.clone(),
    ));

    for (tool_name, expected_kind, arguments) in [
        (
            "run_shell",
            "start_job",
            json!({
                "project": "agent:zxcz-async-runner:demo",
                "command": "long-build",
                "timeout_secs": 60,
                "sync_wait_secs": 1
            }),
        ),
        (
            "run_process",
            "start_process_job",
            json!({
                "project": "agent:zxcz-async-runner:demo",
                "executable": "long-proc",
                "args": ["--verbose"],
                "timeout_secs": 60,
                "sync_wait_secs": 1
            }),
        ),
    ] {
        let (status, started) = post_surface(
            &service,
            Some("zxcz-v1"),
            None,
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tool_name}: {started}");
        let sc = &started["result"]["structuredContent"];
        assert_eq!(sc["success"], true, "{tool_name}: {sc}");
        let out = &sc["output"];
        assert_eq!(out["promoted_to_job"], true, "{tool_name}: {out}");
        assert_eq!(out["terminal"], false, "{tool_name}: {out}");
        assert_eq!(out["server_recovery_state"], "none", "{tool_name}: {out}");
        assert!(out["current_admission_seq"].is_u64(), "{tool_name}: {out}");
        let job_id = out["job_id"]
            .as_str()
            .expect("promoted job must include job_id")
            .to_string();
        assert_eq!(
            out["continuation"]["tool"], "observe_jobs",
            "{tool_name}: {out}"
        );
        assert_eq!(
            out["continuation"]["arguments"]["items"][0]["job_id"], job_id,
            "{tool_name}: {out}"
        );

        let request = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(req) = registry
                    .poll(RunnerPollRequest {
                        client_id: "zxcz-async-runner".into(),
                        runner_instance_id: "inst-async".into(),
                    })
                    .await
                    .unwrap()
                {
                    break req;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(request.kind, expected_kind);
        assert_eq!(request.job_id.as_deref(), Some(job_id.as_str()));

        // Emit an incremental long-output running chunk, then observe_jobs to
        // capture `observation_token`, then complete with a second UTF-8 chunk
        // and observe_jobs again using `after_observation_token`.
        let chunk1 = (0..40)
            .map(|i| format!("{tool_name}-chunk1-line-{i:02}-中文输出\n"))
            .collect::<String>();
        registry
            .update_job(RunnerJobUpdateRequest {
                client_id: "zxcz-async-runner".into(),
                runner_instance_id: "inst-async".into(),
                job_id: job_id.clone(),
                request_id: Some(request.request_id.clone()),
                update_seq: Some(1),
                status: "running".into(),
                stdout_chunk: Some(chunk1.clone()),
                stderr_chunk: None,
                log_snapshot: None,
                exit_code: None,
                duration_ms: Some(250),
                error: None,
                command_execution_state: None,
                validation_progress: None,
                test_count_evidence: None,
                format_mutation: None,
                build_artifacts: None,
                activity: None,
                finished: false,
            })
            .await
            .unwrap();

        let (obs1_status, obs1) = post_surface(
            &service,
            Some("zxcz-v1"),
            None,
            "tools/call",
            json!({
                "name": "observe_jobs",
                "arguments": {
                    "items": [{ "job_id": job_id }]
                }
            }),
        )
        .await;
        assert_eq!(obs1_status, StatusCode::OK, "{obs1}");
        let obs1_item = &obs1["result"]["structuredContent"]["output"]["items"][0]["output"];
        let token = obs1_item["observation_token"]
            .as_str()
            .expect("observe_jobs must return observation_token")
            .to_string();
        assert!(
            obs1["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(&format!("{tool_name}-chunk1-line-39-中文输出")),
            "first observe_jobs must return chunk1 output: {obs1}"
        );

        let chunk2 = (0..40)
            .map(|i| format!("{tool_name}-chunk2-line-{i:02}-完成🚀\n"))
            .collect::<String>();
        registry
            .update_job(RunnerJobUpdateRequest {
                client_id: "zxcz-async-runner".into(),
                runner_instance_id: "inst-async".into(),
                job_id: job_id.clone(),
                request_id: Some(request.request_id),
                update_seq: Some(2),
                status: "completed".into(),
                stdout_chunk: Some(chunk2.clone()),
                stderr_chunk: None,
                log_snapshot: None,
                exit_code: Some(0),
                duration_ms: Some(900),
                error: None,
                command_execution_state: Some(ShellCommandExecutionState::Completed),
                validation_progress: None,
                test_count_evidence: None,
                format_mutation: None,
                build_artifacts: None,
                activity: None,
                finished: true,
            })
            .await
            .unwrap();

        let (obs2_status, obs2) = post_surface(
            &service,
            Some("zxcz-v1"),
            None,
            "tools/call",
            json!({
                "name": "observe_jobs",
                "arguments": {
                    "items": [{
                        "job_id": job_id,
                        "after_observation_token": token,
                        "page": true
                    }]
                }
            }),
        )
        .await;
        assert_eq!(obs2_status, StatusCode::OK, "{obs2}");
        let obs2_item = &obs2["result"]["structuredContent"]["output"]["items"][0]["output"];
        assert_eq!(obs2_item["terminal"], true, "{obs2_item}");
        assert_eq!(obs2_item["exit_code"], 0, "{obs2_item}");
        assert!(
            obs2["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(&format!("{tool_name}-chunk2-line-39-完成🚀")),
            "observe_jobs continuation must return chunk2 output: {obs2}"
        );
    }
}

#[tokio::test]
async fn privacy_canary_initialize_instructions_are_topology_neutral() {
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let mut registration = crate::test_support::runner_registration(
        "canary-runner",
        "canary-instance",
        RunnerCapabilities::default(),
    );
    registration.hostname = Some("canary-host.internal.test".into());
    runtime
        .runner_registry
        .register(registration)
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "canary-runner",
        "canary-instance",
        vec![serde_json::from_value(json!({
            "id": "canary-project",
            "path": "/canary/workspace",
            "updated_at": 1
        }))
        .unwrap()],
    )
    .await;
    let service = Service::new(build_test_router(test_config(Some("secret")), db, runtime));

    for project in [None, Some("agent:canary-runner:canary-project")] {
        let (status, body) = post_surface(
            &service,
            Some("zxcz-v1"),
            project,
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let instructions = body["result"]["instructions"].as_str().unwrap();
        assert!(!instructions.is_empty());
        let normalized = instructions.to_ascii_lowercase();
        for forbidden in [
            "not locally",
            "remote runner",
            "default project:",
            "canary-host",
            "canary-runner",
            "canary-project",
            "/canary/workspace",
        ] {
            assert!(
                !normalized.contains(forbidden),
                "initialize leaked {forbidden}"
            );
        }
    }
}

#[tokio::test]
async fn privacy_canary_tool_probes_have_identical_wire_errors() {
    let (_tmp, db) = test_db();
    let user = seed_user(&db, "canary-user");
    let restricted = crate::test_support::seed_user_token_with_scopes(
        &db,
        &user,
        zxcz_core::authority::SCOPE_PROJECT_READ,
    );
    let service = Service::new(build_test_router(
        test_config(Some("secret")),
        db,
        Arc::new(test_runtime()),
    ));
    let expected = json!({
        "jsonrpc": "2.0",
        "id": 77,
        "error": {"code": -32602, "message": "tool not found"}
    });
    let project = "agent:canary-runner:canary-project";
    for (bound_project, params) in [
        (
            None,
            json!({"name": "canary_nonexistent_tool", "arguments": {}}),
        ),
        (None, json!({"name": "get_runtime_status", "arguments": {}})),
        (
            Some(project),
            json!({"name": "list_projects", "arguments": {}}),
        ),
        (
            None,
            adaptive_runtime_gateway_params(
                "read_tool_trace",
                json!({"path": "/canary/private/trace.json"}),
            ),
        ),
    ] {
        let (status, body) = post_surface(
            &service,
            Some("zxcz-v1"),
            bound_project,
            "tools/call",
            params.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{params}");
        assert_eq!(body, expected, "non-uniform error for {params}");
    }

    let (status, body) = post_surface_with_token(
        &service,
        &restricted,
        Some("zxcz-v1"),
        None,
        "tools/call",
        adaptive_runtime_gateway_params("get_runtime_status", json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, expected);
}
