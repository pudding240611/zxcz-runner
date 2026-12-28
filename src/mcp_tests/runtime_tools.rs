use super::*;

#[tokio::test]
async fn mcp_tools_call_runtime_status_returns_content() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(Value::from(11)),
            adaptive_runtime_gateway_params("get_runtime_status", json!({})),
        ),
        None,
    )
    .await;
    let value = match outcome {
        McpOutcome::Ok(v) => v,
        other => panic!("expected Ok, got {:?}", other),
    };
    assert_eq!(value["id"], 11);
    assert!(value["result"]["content"].is_array());
    assert_eq!(value["result"]["content"][0]["type"], "text");
    assert!(value["result"]["structuredContent"].is_object());
    assert_eq!(value["result"]["structuredContent"]["success"], true);
    let out = &value["result"]["structuredContent"]["output"];
    assert_eq!(out["service"], "webcodex");
    assert_eq!(out["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(value["result"]["isError"], false);
}

#[tokio::test]
async fn mcp_tools_call_show_changes_returns_structured_tool_error() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(Value::from(14)),
            json!({
                "name": "read_workspace_changes",
                "arguments": {"project": "agent:nope:nope"}
            }),
        ),
        None,
    )
    .await;
    let value = match outcome {
        McpOutcome::Ok(v) => v,
        other => panic!("expected Ok, got {:?}", other),
    };
    assert_eq!(value["id"], 14);
    assert_eq!(value["result"]["isError"], true);
    assert_eq!(value["result"]["structuredContent"]["success"], false);
    assert_eq!(
        value["result"]["structuredContent"]["output"]["error_kind"],
        "unknown_project"
    );
}

#[tokio::test]
async fn mcp_runtime_status_defaults_sparse_preserves_explicit_full() {
    let runtime = test_runtime();
    for (arguments, sparse) in [
        (json!({}), true),
        (Value::Null, true),
        (json!({"compact": true}), true),
        (json!({"compact": false}), false),
        (json!({"compact": false, "summary_only": true}), true),
    ] {
        let params = adaptive_runtime_gateway_params("get_runtime_status", arguments);
        let McpOutcome::Ok(value) =
            handle_mcp_request(&runtime, rpc("tools/call", Some(json!(1)), params), None).await
        else {
            panic!("status call")
        };
        let output = &value["result"]["structuredContent"]["output"];
        assert_eq!(value["result"]["structuredContent"]["success"], true);
        assert_eq!(output.get("authority").is_none(), sparse);
        assert_eq!(
            output["mcp_host"],
            json!({
                "profile": runtime.mcp_host_policy.profile.as_str(),
                "deployment_profile": runtime.deployment_mcp_host_policy.profile.as_str(),
                "profile_source": "deployment",
            }),
        );
        if !sparse {
            for field in [
                "effective_config",
                "quic",
                "version_compatibility",
                "connection_layers",
                "tools",
            ] {
                assert!(output.get(field).is_some(), "{field}");
            }
        }
    }
    let McpOutcome::Ok(manifest) = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(2)),
            adaptive_runtime_gateway_params(
                "read_tool_manifest",
                json!({"tool_name": "get_runtime_status"}),
            ),
        ),
        None,
    )
    .await
    else {
        panic!("get_runtime_status manifest")
    };
    let manifest_output = &manifest["result"]["structuredContent"]["output"];
    assert_eq!(manifest_output["name"], "get_runtime_status");
    assert_eq!(
        manifest_output["input_schema"]["properties"]["compact"]["default"],
        true
    );
    assert!(
        manifest_output["input_schema"]["properties"]["compact"]["description"]
            .as_str()
            .unwrap()
            .contains("MCP defaults to sparse status")
    );

    let canonical = runtime
        .dispatch(
            crate::tool_runtime::ToolCall::from_tool_name("get_runtime_status", json!({})).unwrap(),
        )
        .await;
    assert!(canonical.output.get("authority").is_some());
    assert_eq!(
        webcodex_tool_contracts::input_schema_for_tool("get_runtime_status")["properties"]
            ["compact"]["default"],
        false,
        "canonical/API get_runtime_status default must remain full"
    );
}
