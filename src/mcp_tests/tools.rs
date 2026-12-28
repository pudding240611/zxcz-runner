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
