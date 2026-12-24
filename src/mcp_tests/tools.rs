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
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains("refresh tools/list"), "{name}: {message}");
        assert!(!message.contains("call_runtime_tool"), "{name}: {message}");
    }
}

#[tokio::test]
async fn mcp_tools_list_uses_adaptive_inventory_in_both_schema_modes() {
    for compact in [false, true] {
        let runtime = test_runtime_with_mcp_settings(compact, false);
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
        assert!(tools
            .iter()
            .any(|tool| tool["name"] == crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME));
        for tool in tools {
            assert_eq!(
                tool.get("outputSchema").is_none(),
                compact,
                "compact={compact} tool={}",
                tool["name"]
            );
            assert!(tool["annotations"].is_object());
        }
    }
}

#[test]
fn trace_reader_is_stateless_protocol_extension_admin_scoped_and_schema_static() {
    let admin = crate::auth::AuthContext {
        is_bootstrap: true,
        role: Some("admin".to_string()),
        scopes: vec![crate::auth::SCOPE_ADMIN.to_string()],
        ..crate::auth::AuthContext::new(crate::auth::AuthKind::Bootstrap)
    };
    let ordinary = crate::auth::shared_key_context("trace-ordinary");
    let listed_admin =
        mcp_tools_list_payload_with_features_for_auth(false, false, true, Some(&admin));
    let listed_ordinary =
        mcp_tools_list_payload_with_features_for_auth(false, false, true, Some(&ordinary));
    let listed_legacy =
        mcp_tools_list_payload_with_features_for_auth(false, false, false, Some(&admin));
    assert!(listed_admin["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "read_tool_trace"));
    assert!(!listed_ordinary["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "read_tool_trace"));
    assert!(!listed_legacy["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "read_tool_trace"));
}

#[tokio::test]
async fn mcp_tools_call_still_returns_structured_content_under_compact_flag() {
    let runtime = test_runtime_with_mcp_settings(true, false);
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(21)),
            json!({"name": "get_runtime_status", "arguments": {}}),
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
async fn mcp_text_json_compat_uses_runtime_snapshot() {
    let runtime = test_runtime_with_mcp_snapshot(true, false, true);
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(22)),
            json!({"name": "get_runtime_status", "arguments": {}}),
        ),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("expected Ok, got {outcome:?}");
    };
    let structured = &value["result"]["structuredContent"];
    let text = value["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), *structured);
}

#[tokio::test]
async fn list_jobs_direct_descriptor_preserves_read_only_contract_and_recovery_guidance() {
    let listed = mcp_tools_list_payload_with_compact(false);
    let list_jobs = listed["tools"]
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
            adaptive_runtime_gateway_params("list_projects", json!({})),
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
async fn mcp_tools_call_rejects_legacy_reserved_session_id_before_dispatch() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(31)),
            mcp_2026_params(json!({
                "name": "get_runtime_status",
                "arguments": {"_session_id": "wc_sess_legacy0000000000"}
            })),
        ),
        None,
    )
    .await;
    let McpOutcome::BadRequest(body) = outcome else {
        panic!("legacy _session_id must be rejected: {outcome:?}");
    };
    assert_eq!(body["error"]["code"], -32602);
    assert!(body["error"]["message"]
        .as_str()
        .unwrap()
        .contains("legacy MCP invocation field"));
}

#[tokio::test]
async fn mcp_tools_call_unknown_tool_is_bad_request() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(32)),
            json!({"name": "nonexistent_tool", "arguments": {}}),
        ),
        None,
    )
    .await;
    assert!(matches!(outcome, McpOutcome::BadRequest(_)));
}
