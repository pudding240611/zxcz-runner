use super::*;

fn oauth_mcp_service(scopes: &str) -> (tempfile::TempDir, Service, String) {
    let config = test_config_oauth2(Some("secret"));
    let (tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let client = seed_oauth_client(&db, &user);
    let token = seed_oauth_access_token(&db, &client, &user, scopes);
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    (tmp, service, token)
}

fn adaptive_gateway_params(tool: &str, arguments: Value) -> Value {
    json!({
        "name": crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
        "arguments": {"tool": tool, "arguments": arguments}
    })
}

async fn oauth_mcp_service_with_plugin_runner(
    scopes: &str,
) -> (tempfile::TempDir, Service, String) {
    let config = test_config_oauth2(Some("secret"));
    let (tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let client = seed_oauth_client(&db, &user);
    let token = seed_oauth_access_token(&db, &client, &user, scopes);
    let runtime = Arc::new(test_runtime());
    let mut capabilities = RunnerCapabilities::default();
    capabilities.native_tool_plugins = true;
    runtime
        .runner_registry
        .register(crate::test_support::current_runner_registration(
            RunnerRegisterRequest {
                computer_session_availability: None,
                computer_control_epoch: None,
                client_id: "oauth-plugin-runner".to_string(),
                runner_instance_id: "oauth-plugin-runner-instance".to_string(),
                runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
                display_name: Some("OAuth Plugin Runner".to_string()),
                owner: Some("alice".to_string()),
                hostname: None,
                host_context: None,
                capabilities,
                policy: Some(Default::default()),
                process_started_at: None,
                build: None,
                job_concurrency_limit: None,
                job_inventory: None,
                coding_agent_providers: None,
                coding_agent_inventory: None,
            },
        ))
        .await
        .unwrap();
    let service = Service::new(build_test_router(config, db, runtime));
    (tmp, service, token)
}

pub(super) fn assert_mcp_oauth_scope_rejected(
    status: StatusCode,
    body: &Value,
    challenge: Option<&str>,
    scope: Option<&str>,
) {
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {:?}", body);
    assert_eq!(body["error"], "insufficient_scope");
    // MCP clients read the reauthorization hint from _meta, not the HTTP header.
    let meta = body["_meta"]["mcp/www_authenticate"]
        .as_array()
        .expect("insufficient_scope body carries _meta[mcp/www_authenticate]");
    assert_eq!(meta.len(), 1, "body: {:?}", body);
    let challenge = challenge.unwrap_or("");
    assert!(
        challenge.contains("error=\"insufficient_scope\""),
        "challenge: {}",
        challenge
    );
    assert!(
        meta[0]
            .as_str()
            .unwrap_or("")
            .contains("error=\"insufficient_scope\""),
        "body: {:?}",
        body
    );
    if let Some(scope) = scope {
        assert!(
            body["error_description"]
                .as_str()
                .unwrap_or("")
                .contains(scope),
            "body: {:?}",
            body
        );
        assert!(challenge.contains(scope), "challenge: {}", challenge);
    }
}

#[tokio::test]
async fn pat_mcp_tools_list_requires_runtime_read_without_oauth_framing() {
    let runtime = test_runtime();
    let mut auth = mcp_export_api_auth("pat-project-read-only", "alice");
    auth.scopes = vec![crate::auth::SCOPE_PROJECT_READ.to_string()];
    let outcome = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(json!(41)), json!({})),
        Some(&auth),
    )
    .await;

    match outcome {
        McpOutcome::Forbidden {
            body,
            required_scope,
        } => {
            assert_eq!(required_scope, Some(crate::auth::SCOPE_RUNTIME_READ));
            assert_eq!(body["status"], StatusCode::FORBIDDEN.as_u16());
            assert_ne!(body["error"], "insufficient_scope");
            assert!(body["error"]
                .as_str()
                .unwrap_or("")
                .contains(crate::auth::SCOPE_RUNTIME_READ));
        }
        other => panic!("PAT without runtime:read must fail closed, got {other:?}"),
    }
}

#[tokio::test]
async fn oauth2_mcp_tools_list_requires_runtime_read() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");
    let (status, body, _) = oauth_mcp_request(&service, &token, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "body: {:?}", body);

    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, challenge) =
        oauth_mcp_request(&service, &token, "tools/list", json!({})).await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_RUNTIME_READ),
    );
}

#[tokio::test]
async fn oauth2_mcp_tools_list_projects_per_tool_security_schemes() {
    let (_tmp, service, token) =
        oauth_mcp_service("runtime:read project:read project:write session:collaborate job:run");
    let (status, body, _) = oauth_mcp_request(&service, &token, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "body: {:?}", body);

    let tools = body["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let expected = crate::auth::oauth_mcp_security_scheme_scopes(name);
        match expected {
            Some(scope_options) => {
                let schemes = tool["securitySchemes"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{name} missing securitySchemes: {tool:?}"));
                assert_eq!(schemes.len(), scope_options.len(), "{name}: {schemes:?}");
                for (scheme, scopes) in schemes.iter().zip(scope_options) {
                    assert_eq!(scheme["type"], "oauth2", "{name}: {schemes:?}");
                    assert_eq!(scheme["scopes"], json!(scopes), "{name} policy mismatch");
                }
            }
            None => assert!(
                tool.get("securitySchemes").is_none(),
                "{name} must not advertise an unknown-authority scheme"
            ),
        }
    }
}

#[tokio::test]
async fn oauth2_mcp_tools_list_omits_security_schemes_without_oauth() {
    // A non-OAuth projection (no auth context) must never advertise OAuth
    // security schemes; metadata cannot imply a reauthorization path that the
    // caller does not have.
    let payload =
        crate::mcp::tools::mcp_tools_list_payload_with_features_for_auth(true, false, true, None);
    for tool in payload["tools"].as_array().unwrap() {
        assert!(tool.get("securitySchemes").is_none(), "{tool:?}");
    }
}

#[tokio::test]
async fn oauth2_adaptive_gateway_preserves_canonical_target_scope_errors() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");

    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({
            "name": crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
            "arguments": {
                "tool": "list_tools",
                "arguments": {"summary_only": true, "limit": 1}
            }
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "authorized gateway dispatch: {body:?}"
    );
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["output"]["returned_count"],
        1
    );

    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({
            "name": crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
            "arguments": {
                "tool": "read_files",
                "arguments": {"project": "demo", "items": [{"path": "README.md"}]}
            }
        }),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_PROJECT_READ),
    );

    let (status, body, _) = oauth_mcp_request(&service, &token, "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "adaptive tools/list: {body:?}");
    let names = listed_tool_names(&body);
    assert!(names.contains(crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME));
}

#[tokio::test]
async fn oauth2_mcp_computer_app_resources_require_runtime_read() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "resources/list",
        mcp_2026_ui_params(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body:?}");
    assert_eq!(body["result"]["resources"], json!([]));

    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "resources/list",
        mcp_2026_ui_params(json!({})),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_RUNTIME_READ),
    );
}

#[tokio::test]
async fn oauth2_mcp_server_discover_requires_runtime_read_and_advertises_both_versions() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "server/discover",
        json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_STATELESS_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body:?}");
    assert_eq!(
        body["result"]["supportedVersions"],
        json!([
            MCP_STATELESS_PROTOCOL_VERSION,
            MCP_CHATGPT_PROTOCOL_VERSION,
            MCP_PROTOCOL_VERSION
        ])
    );
    assert_eq!(body["result"]["resultType"], "complete");

    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "server/discover",
        mcp_2026_params(json!({})),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_RUNTIME_READ),
    );
}

#[tokio::test]
async fn oauth2_mcp_unknown_method_keeps_legacy_fail_closed_but_modern_returns_404() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");

    let (legacy_status, legacy_body, legacy_challenge) =
        oauth_mcp_request(&service, &token, "prompts/list", json!({})).await;
    assert_mcp_oauth_scope_rejected(
        legacy_status,
        &legacy_body,
        legacy_challenge.as_deref(),
        None,
    );

    let (modern_status, modern_body, _) =
        oauth_mcp_request(&service, &token, "prompts/list", mcp_2026_params(json!({}))).await;
    assert_eq!(
        modern_status,
        StatusCode::NOT_FOUND,
        "body: {modern_body:?}"
    );
    assert_eq!(modern_body["error"]["code"], -32601);
}

#[tokio::test]
async fn oauth2_mcp_tool_call_requires_project_read_for_read_files() {
    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({"name": "read_files", "arguments": {"project": "demo", "items": [{"path": "README.md"}]}}),
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN, "body: {:?}", body);

    let (_tmp, service, token) = oauth_mcp_service("runtime:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({"name": "read_files", "arguments": {"project": "demo", "items": [{"path": "README.md"}]}}),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_PROJECT_READ),
    );
}

#[tokio::test]
async fn oauth2_mcp_tool_call_requires_project_write_for_edit_tools() {
    // Edit tools require the project:write scope. Select the explicit full
    // canonical Adaptive Runtime so the scope gate decides this call.
    let (_tmp, service, token) = oauth_mcp_service("project:write");
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        adaptive_gateway_params(
            "write_project_file",
            json!({
                "project": "demo",
                "path": "README.md",
                "content": "new"
            }),
        ),
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN, "body: {:?}", body);

    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        adaptive_gateway_params(
            "write_project_file",
            json!({
                "project": "demo",
                "path": "README.md",
                "content": "new"
            }),
        ),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_PROJECT_WRITE),
    );
}

#[tokio::test]
async fn oauth2_list_jobs_direct_and_gateway_require_runtime_read() {
    for stateless in [false, true] {
        for scopes in ["runtime:read", "project:read"] {
            let (_tmp, service, token) = oauth_mcp_service(scopes);
            for params in [
                json!({"name":"list_jobs", "arguments":{}}),
                adaptive_gateway_params("list_jobs", json!({})),
            ] {
                let params = if stateless {
                    mcp_2026_params(params)
                } else {
                    params
                };
                let (status, body, challenge) =
                    oauth_mcp_request(&service, &token, "tools/call", params).await;
                if scopes == "runtime:read" {
                    assert_eq!(status, StatusCode::OK, "{body:?}");
                    assert_eq!(body["result"]["structuredContent"]["success"], true);
                } else {
                    assert_mcp_oauth_scope_rejected(
                        status,
                        &body,
                        challenge.as_deref(),
                        Some(crate::auth::SCOPE_RUNTIME_READ),
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn oauth2_mcp_tool_call_requires_job_run_for_run_shell() {
    let (_tmp, service, token) = oauth_mcp_service("job:run");
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({"name": "run_shell", "arguments": {"project": "demo", "command": "echo hi"}}),
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN, "body: {:?}", body);

    let (_tmp, service, token) = oauth_mcp_service("project:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({"name": "run_shell", "arguments": {"project": "demo", "command": "echo hi"}}),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_JOB_RUN),
    );
}

#[tokio::test]
async fn oauth2_mcp_unknown_tool_fails_closed() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read project:read");
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        json!({"name": "no_such_tool", "arguments": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body:?}");
    assert_eq!(body["error"]["code"], -32602);
    let message = body["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("unavailable"), "{message}");
    assert!(message.contains("tools/list"), "{message}");
    assert!(!message.contains("call_runtime_tool"), "{message}");
    assert!(challenge.is_none());
}

fn listed_tool_names(body: &Value) -> std::collections::HashSet<String> {
    body["result"]["tools"]
        .as_array()
        .expect("tools/list result")
        .iter()
        .filter_map(|tool| tool["name"].as_str().map(str::to_string))
        .collect()
}

#[tokio::test]
async fn oauth2_memory_tools_require_canonical_project_and_memory_scopes() {
    for extra_scopes in [
        "project:read",
        "memory:read",
        "project:read memory:read",
        "project:write memory:manage",
        "project:write",
        "memory:manage",
        "project:read memory:read project:write memory:manage",
        "admin project:read memory:read project:write memory:manage",
    ] {
        let scopes = format!("runtime:read {extra_scopes}");
        let (_tmp, service, token) = oauth_mcp_service(&scopes);
        let (status, body, _) =
            oauth_mcp_request(&service, &token, "tools/list", mcp_2026_params(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{scopes}: {body:?}");
        let names = listed_tool_names(&body);
        let actual = [
            "search_memory",
            "read_memory",
            "set_memory",
            "delete_memory",
            "list_memory_scopes",
            "purge_memory_scope",
        ]
        .into_iter()
        .filter(|name| names.contains(*name))
        .collect::<Vec<_>>();
        assert!(actual.is_empty(), "{scopes}: {actual:?}");
    }

    for (scopes, tool, arguments, missing_scope) in [
        (
            "runtime:read project:read",
            "search_memory",
            json!({"project": "demo"}),
            crate::auth::SCOPE_MEMORY_READ,
        ),
        (
            "runtime:read memory:read",
            "search_memory",
            json!({"project": "demo"}),
            crate::auth::SCOPE_PROJECT_READ,
        ),
        (
            "runtime:read project:write",
            "set_memory",
            json!({"project":"demo","memory_key":"policy","summary":"summary"}),
            crate::auth::SCOPE_MEMORY_MANAGE,
        ),
        (
            "runtime:read memory:manage",
            "set_memory",
            json!({"project":"demo","memory_key":"policy","summary":"summary"}),
            crate::auth::SCOPE_PROJECT_WRITE,
        ),
    ] {
        let (_tmp, service, token) = oauth_mcp_service(scopes);
        for params in [
            json!({"name": tool, "arguments": arguments}),
            adaptive_gateway_params(tool, arguments),
        ] {
            let (status, body, challenge) =
                oauth_mcp_request(&service, &token, "tools/call", mcp_2026_params(params)).await;
            assert_mcp_oauth_scope_rejected(
                status,
                &body,
                challenge.as_deref(),
                Some(missing_scope),
            );
        }
    }
}

#[tokio::test]
async fn api_token_mcp_behavior_unchanged() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {"name": "no_such_tool", "arguments": {}}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["error"]["code"], -32602);
    assert!(body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("no_such_tool"));
}

#[tokio::test]
async fn oauth_operator_diagnostics_are_unavailable_and_never_challenge_for_admin() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read");
    let (status, body, _) =
        oauth_mcp_request(&service, &token, "tools/list", mcp_2026_params(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!listed_tool_names(&body).contains("read_tool_trace"));
    for arguments in [
        json!({"tool_name":"read_tool_trace"}),
        json!({"query":"read_tool_trace"}),
        json!({}),
    ] {
        let (status, body, challenge) = oauth_mcp_request(
            &service,
            &token,
            "tools/call",
            mcp_2026_params(json!({
                "name": "read_tool_manifest", "arguments": arguments
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert!(challenge.is_none());
        assert!(!body.to_string().contains("require admin"));
        let result = &body["result"]["structuredContent"];
        if arguments.get("tool_name").is_some() {
            assert_eq!(body["result"]["isError"], true);
            assert_eq!(result["output"]["code"], "unknown_tool_manifest_tool");
        } else if arguments.get("query").is_some() {
            assert!(!result["output"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "read_tool_trace"));
        }
        assert!(!body.to_string().contains("trace_ref"));
    }
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        mcp_2026_params(json!({
            "name":"read_tool_manifest", "arguments":{"tool_name":"get_runtime_status"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["output"]["name"],
        "get_runtime_status"
    );
    assert!(challenge.is_none());
    for params in [
        json!({"name":"read_tool_trace", "arguments":{}}),
        adaptive_gateway_params("read_tool_trace", json!({})),
    ] {
        let (status, body, challenge) =
            oauth_mcp_request(&service, &token, "tools/call", mcp_2026_params(params)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body:?}");
        assert!(challenge.is_none(), "{challenge:?}");
        assert_ne!(body["error"], "insufficient_scope");
        assert!(body["error"].as_str().unwrap().contains("admin"));
        assert!(!body.to_string().contains("trace_ref"));
    }
}

#[tokio::test]
async fn oauth_admin_grant_discovers_and_calls_operator_trace_on_all_surfaces() {
    let (_tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let client = seed_oauth_client(&db, &user);
    let token = seed_oauth_access_token(&db, &client, &user, "admin runtime:read");
    let runtime = Arc::new(test_runtime().with_window_activity_database(db.clone()));
    let service = Service::new(build_test_router(
        test_config_oauth2(Some("secret")),
        db,
        runtime,
    ));
    let (status, body, _) =
        oauth_mcp_request(&service, &token, "tools/list", mcp_2026_params(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(listed_tool_names(&body).contains("read_tool_trace"));
    let (status, body, _) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        mcp_2026_params(json!({
            "name": "read_tool_manifest", "arguments": {"tool_name": "read_tool_trace"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["output"]["name"],
        "read_tool_trace"
    );
    for params in [
        json!({"name":"read_tool_trace", "arguments":{}}),
        adaptive_gateway_params("read_tool_trace", json!({})),
    ] {
        let (status, body, challenge) =
            oauth_mcp_request(&service, &token, "tools/call", mcp_2026_params(params)).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert!(challenge.is_none());
        assert_eq!(body["result"]["isError"], false, "{body:?}");
    }
}

#[tokio::test]
async fn oauth_natural_language_discovery_cannot_expand_execution_authority() {
    let (_tmp, service, token) = oauth_mcp_service("runtime:read project:read");
    for (query, expected, forbidden) in [
        ("读取源码文件内容", Some("read_files"), "edit_project_files"),
        ("替换文字并运行程序", None, "run_process"),
        ("read_memory", None, "read_memory"),
    ] {
        let (status, body, challenge) = oauth_mcp_request(
            &service,
            &token,
            "tools/call",
            mcp_2026_params(
                json!({"name":"read_tool_manifest","arguments":{"query":query,"limit":5}}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body["result"]["isError"], false, "{body:?}");
        assert!(challenge.is_none());
        let output = &body["result"]["structuredContent"]["output"];
        let tools = output["tools"].as_array().unwrap();
        assert!(tools.len() <= 5);
        assert!(
            !tools.iter().any(|tool| tool["name"] == forbidden),
            "{body:?}"
        );
        if let Some(expected) = expected {
            assert!(
                tools.iter().any(|tool| tool["name"] == expected),
                "{body:?}"
            );
        }
        assert!(!body.to_string().contains("discoveryKeywords"));
        assert!(output["contract"].is_null());
    }
    let (status, body, challenge) = oauth_mcp_request(
        &service,
        &token,
        "tools/call",
        mcp_2026_params(adaptive_gateway_params(
            "run_process",
            json!({"project":"missing","executable":"missing"}),
        )),
    )
    .await;
    assert_mcp_oauth_scope_rejected(
        status,
        &body,
        challenge.as_deref(),
        Some(crate::auth::SCOPE_JOB_RUN),
    );
}
