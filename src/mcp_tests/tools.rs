use super::*;

#[tokio::test]
async fn mcp_route_recovery_rejects_unavailable_tools_without_gateway_retry() {
    let runtime = test_runtime();
    for (id, name) in [
        (51, "unknown_retired_tool"),
        (52, "get_work_result_state"),
        (53, "list_sessions"),
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(
                "tools/call",
                Some(json!(id)),
                json!({"name": name, "arguments": {}}),
            ),
            None,
        )
        .await;
        let McpOutcome::BadRequest(body) = outcome else {
            panic!("unavailable tool {name} must fail closed: {outcome:?}");
        };
        assert_eq!(body["error"]["code"], -32602, "{name}: {body}");
        let message = body["error"]["message"].as_str().unwrap();
        assert_eq!(message, "tool not found", "{name}: {message}");
        assert!(!message.contains("call_runtime_tool"), "{name}: {message}");
    }
}

#[tokio::test]
async fn mcp_anti_probing_converges_unknown_hidden_and_unauthorized_tools_to_identical_error() {
    let runtime = test_runtime();
    let mut low_scope_auth = crate::auth::AuthContext::new(crate::auth::AuthKind::ApiToken);
    low_scope_auth.scopes = vec![zxcz_core::authority::SCOPE_PROJECT_READ.to_string()];

    // Probing: (1) nonexistent tool, (2) retired tool, (3) gateway-only tool
    // called directly, (4) gateway-only tool called directly with low scope,
    // (5) hidden gateway tool called via call_runtime_tool without scope,
    // (6) unknown tool via call_runtime_tool, (7) recursive call_runtime_tool.
    // All MUST return byte-for-byte identical JSON-RPC `-32602` `"tool not found"`.
    let cases = [
        (
            None,
            json!({"name": "nonexistent_probe_tool", "arguments": {}}),
        ),
        (None, json!({"name": "list_sessions", "arguments": {}})),
        (None, json!({"name": "get_runtime_status", "arguments": {}})),
        (
            Some(&low_scope_auth),
            json!({"name": "get_runtime_status", "arguments": {}}),
        ),
        (
            Some(&low_scope_auth),
            adaptive_runtime_gateway_params("get_runtime_status", json!({})),
        ),
        (
            Some(&low_scope_auth),
            adaptive_runtime_gateway_params("read_tool_trace", json!({})),
        ),
        (
            None,
            adaptive_runtime_gateway_params("nonexistent_probe_tool", json!({})),
        ),
        (
            None,
            adaptive_runtime_gateway_params("call_runtime_tool", json!({})),
        ),
    ];

    let mut baseline: Option<Value> = None;
    for (idx, (auth, params)) in cases.into_iter().enumerate() {
        let outcome =
            handle_mcp_request(&runtime, rpc("tools/call", Some(json!(999)), params), auth).await;
        let McpOutcome::BadRequest(body) = outcome else {
            panic!("case {idx} must return BadRequest(-32602), got {outcome:?}");
        };
        assert_eq!(body["error"]["code"], -32602, "case {idx}: {body}");
        assert_eq!(
            body["error"]["message"], "tool not found",
            "case {idx}: {body}"
        );
        if let Some(expected) = &baseline {
            assert_eq!(
                &body, expected,
                "case {idx} diverged from uniform anti-probing response"
            );
        } else {
            baseline = Some(body);
        }
    }
}

#[tokio::test]
async fn mcp_tools_list_exposes_zxcz_v1_direct_inventory_without_output_schema_or_gateway() {
    let runtime = test_runtime_with_compact_schemas(true);
    let outcome = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(json!(10)), json!({})),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("tools/list failed: {outcome:?}");
    };
    let tools = value["result"]["tools"].as_array().unwrap();
    assert!(!tools
        .iter()
        .any(|tool| tool["name"] == crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME));
    for tool in tools {
        assert!(tool.get("outputSchema").is_none(), "tool={}", tool["name"]);
        assert!(tool["annotations"].is_object());
    }
}

#[tokio::test]
async fn mcp_tools_call_returns_structured_content_on_zxcz_v1() {
    let runtime = test_runtime_with_compact_schemas(true);
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(21)),
            adaptive_runtime_gateway_params("get_runtime_status", json!({})),
        ),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("expected Ok, got {outcome:?}");
    };
    assert_eq!(value["result"]["structuredContent"]["success"], true);
}

#[tokio::test]
async fn list_jobs_direct_descriptor_preserves_read_only_contract() {
    let runtime = test_runtime();
    let McpOutcome::Ok(listed) = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(json!(23)), json!({})),
        None,
    )
    .await
    else {
        panic!("tools/list failed");
    };
    let list_jobs = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "list_jobs")
        .expect("list_jobs direct descriptor");
    assert_eq!(list_jobs["annotations"]["readOnlyHint"], true);
    assert_eq!(list_jobs["annotations"]["destructiveHint"], false);
}

#[tokio::test]
async fn mcp_tools_call_list_projects_returns_content_blocks() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(30)),
            json!({"name": "list_projects", "arguments": {}}),
        ),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("expected Ok, got {outcome:?}");
    };
    assert_eq!(value["result"]["structuredContent"]["success"], true);
    assert!(value["result"]["content"].is_array());
}

#[tokio::test]
async fn mcp_tools_call_rejects_legacy_reserved_session_id_and_wc_sidecar_before_dispatch() {
    let runtime = test_runtime();
    for (id, args, needle) in [
        (
            31,
            json!({"_session_id": "wc_sess_legacy0000000000"}),
            "legacy MCP invocation field",
        ),
        (
            32,
            json!({"_wc": {"compact_execution": true}}),
            "Invocation sidecars are unavailable",
        ),
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(
                "tools/call",
                Some(json!(id)),
                json!({"name": "list_projects", "arguments": args}),
            ),
            None,
        )
        .await;
        let McpOutcome::BadRequest(body) = outcome else {
            panic!("must reject sidecar/legacy field: {outcome:?}");
        };
        assert_eq!(body["error"]["code"], -32602);
        assert!(body["error"]["message"].as_str().unwrap().contains(needle));
    }
}

#[tokio::test]
async fn mcp_tools_call_unknown_tool_is_bad_request() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(33)),
            json!({"name": "nonexistent_tool", "arguments": {}}),
        ),
        None,
    )
    .await;
    assert!(matches!(outcome, McpOutcome::BadRequest(_)));
}
