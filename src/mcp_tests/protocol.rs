use super::*;

#[tokio::test]
async fn mcp_initialize_returns_protocol_and_server_info() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc("initialize", Some(Value::from(1)), json!({})),
        None,
    )
    .await;
    match outcome {
        McpOutcome::Ok(value) => {
            assert_eq!(value["jsonrpc"], "2.0");
            assert_eq!(value["id"], 1);
            assert_eq!(value["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
            assert_eq!(value["result"]["serverInfo"]["name"], "webcodex");
            assert!(value["result"]["serverInfo"]["version"].is_string());
            assert_eq!(
                value["result"]["capabilities"]["tools"]["listChanged"],
                false
            );
            assert_eq!(
                value["result"]["capabilities"]["experimental"]["zxcz"]["surface"],
                "zxcz-v1"
            );
        }
        other => panic!("expected Ok, got {:?}", other),
    }
}

#[tokio::test]
async fn mcp_ping_returns_empty_result() {
    let runtime = test_runtime();
    let outcome =
        handle_mcp_request(&runtime, rpc("ping", Some(Value::from(2)), json!({})), None).await;
    match outcome {
        McpOutcome::Ok(value) => {
            assert_eq!(value["id"], 2);
            assert!(value["result"].is_object());
            assert!(value["result"].as_object().unwrap().is_empty());
        }
        other => panic!("expected Ok, got {:?}", other),
    }
}

#[tokio::test]
async fn mcp_info_advertised_methods_match_dispatch() {
    let runtime = test_runtime();
    for method in MCP_INFO_METHODS {
        let params = match *method {
            "resources/read" => json!({ "uri": "file:///missing" }),
            _ => json!({}),
        };
        let outcome = handle_mcp_request(&runtime, rpc(method, Some(json!(1)), params), None).await;
        assert!(
            !matches!(&outcome, McpOutcome::BadRequest(value) if value["error"]["code"] == -32601),
            "advertised method {method} must be dispatchable"
        );
    }
    let outcome = handle_mcp_request(
        &runtime,
        rpc("not/a/method", Some(json!(1)), json!({})),
        None,
    )
    .await;
    match outcome {
        McpOutcome::BadRequest(value) => assert_eq!(value["error"]["code"], -32601),
        other => panic!("unknown method must return -32601, got {other:?}"),
    }
}

#[tokio::test]
async fn mcp_retired_server_discover_and_tasks_methods_are_method_not_found() {
    let runtime = test_runtime();
    for method in [
        "server/discover",
        "tasks/get",
        "tasks/update",
        "tasks/cancel",
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(method, Some(Value::from(62)), json!({})),
            None,
        )
        .await;
        match outcome {
            McpOutcome::BadRequest(value) => assert_eq!(value["error"]["code"], -32601),
            other => panic!("retired {method} must be method-not-found, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn mcp_tools_list_omits_legacy_sidecars_and_2026_fields() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(Value::from(8)), json!({})),
        None,
    )
    .await;
    match outcome {
        McpOutcome::Ok(value) => {
            assert!(value["result"]["tools"].is_array());
            assert!(value["result"].get("resultType").is_none());
            assert!(value["result"].get("ttlMs").is_none());
            assert!(value["result"].get("cacheScope").is_none());
            for legacy in [
                "_wc",
                "recording_session_id",
                "ack_session_message_ids",
                "ack_ref",
                "window_reply",
                "session_message_resolution",
                "context_request",
                "_control",
            ] {
                assert!(value["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|tool| tool["inputSchema"]["properties"].get(legacy).is_none()));
            }
        }
        other => panic!("expected Ok for tools/list, got {:?}", other),
    }
}

#[tokio::test]
async fn mcp_unknown_method_is_bad_request() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc("no_such_method", Some(Value::from(6)), json!({})),
        None,
    )
    .await;
    match outcome {
        McpOutcome::BadRequest(value) => {
            assert_eq!(value["error"]["code"], -32601);
            assert!(value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no_such_method"));
        }
        other => panic!("expected BadRequest, got {:?}", other),
    }
}

#[tokio::test]
async fn mcp_rejects_non_2_0_jsonrpc() {
    let runtime = test_runtime();
    let request = JsonRpcRequest {
        jsonrpc: Some("1.0".to_string()),
        method: "initialize".to_string(),
        params: json!({}),
        id: Some(Value::from(7)),
    };
    let outcome = handle_mcp_request(&runtime, request, None).await;
    match outcome {
        McpOutcome::BadRequest(value) => {
            assert_eq!(value["error"]["code"], -32600);
            assert_eq!(value["id"], 7);
        }
        other => panic!("expected BadRequest, got {:?}", other),
    }
}

#[tokio::test]
async fn mcp_notification_without_id_yields_no_response_body() {
    let runtime = test_runtime();
    let request = JsonRpcRequest {
        jsonrpc: Some("2.0".to_string()),
        method: "notifications/initialized".to_string(),
        params: json!({}),
        id: None,
    };
    let outcome = handle_mcp_request(&runtime, request, None).await;
    assert!(
        matches!(outcome, McpOutcome::Notification),
        "expected Notification, got {:?}",
        outcome
    );
}

#[tokio::test]
async fn mcp_notification_unknown_method_also_silent() {
    let runtime = test_runtime();
    let request = JsonRpcRequest {
        jsonrpc: Some("2.0".to_string()),
        method: "notifications/cancelled".to_string(),
        params: json!({}),
        id: None,
    };
    let outcome = handle_mcp_request(&runtime, request, None).await;
    assert!(matches!(outcome, McpOutcome::Notification));
}

#[tokio::test]
async fn mcp_notifications_initialized_with_id_returns_result() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc("notifications/initialized", Some(Value::from(9)), json!({})),
        None,
    )
    .await;
    match outcome {
        McpOutcome::Ok(value) => {
            assert_eq!(value["id"], 9);
            assert!(value["result"].is_object());
        }
        other => panic!("expected Ok, got {:?}", other),
    }
}

#[tokio::test]
async fn hub_internal_checkpoint_and_worktree_rpcs_are_hidden_from_tools_list_and_require_project_write(
) {
    let runtime = test_runtime();
    let list_outcome = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(Value::from(10)), json!({})),
        None,
    )
    .await;
    let McpOutcome::Ok(list_body) = list_outcome else {
        panic!("expected tools/list Ok, got {list_outcome:?}");
    };
    let tool_names: Vec<&str> = list_body["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for forbidden in [
        "capture_checkpoint",
        "restore_checkpoint",
        "delete_checkpoints",
        "prepare_managed_worktree",
        "remove_managed_worktree",
        "zxcz/capture_checkpoint",
        "zxcz/restore_checkpoint",
        "zxcz/delete_checkpoints",
        "zxcz/prepare_managed_worktree",
        "zxcz/remove_managed_worktree",
    ] {
        assert!(
            !tool_names.contains(&forbidden),
            "hub-only internal RPC '{forbidden}' must never appear in model-visible tools/list"
        );
    }

    // Read-only caller without SCOPE_PROJECT_WRITE must be denied.
    let mut read_only = crate::auth::AuthContext::new(crate::auth::AuthKind::ApiToken);
    read_only.scopes = vec![
        zxcz_core::authority::SCOPE_RUNTIME_READ.to_string(),
        zxcz_core::authority::SCOPE_PROJECT_READ.to_string(),
    ];
    for method in [
        "zxcz/capture_checkpoint",
        "zxcz/restore_checkpoint",
        "zxcz/delete_checkpoints",
        "zxcz/prepare_managed_worktree",
        "zxcz/remove_managed_worktree",
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(method, Some(Value::from(11)), json!({})),
            Some(&read_only),
        )
        .await;
        assert!(
            matches!(
                outcome,
                McpOutcome::Forbidden {
                    required_scope: Some(zxcz_core::authority::SCOPE_PROJECT_WRITE),
                    ..
                }
            ),
            "expected Forbidden(project:write) for {method}, got {outcome:?}"
        );
    }

    // Model-facing ProjectCredential (even WITH SCOPE_PROJECT_WRITE!) MUST be
    // rejected from invoking Hub-only internal RPCs.
    let mut model_project_cred =
        crate::auth::AuthContext::new(crate::auth::AuthKind::ProjectCredential);
    model_project_cred.scopes = vec![
        zxcz_core::authority::SCOPE_RUNTIME_READ.to_string(),
        zxcz_core::authority::SCOPE_PROJECT_READ.to_string(),
        zxcz_core::authority::SCOPE_PROJECT_WRITE.to_string(),
    ];
    for method in [
        "zxcz/capture_checkpoint",
        "zxcz/restore_checkpoint",
        "zxcz/delete_checkpoints",
        "zxcz/prepare_managed_worktree",
        "zxcz/remove_managed_worktree",
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(method, Some(Value::from(12)), json!({})),
            Some(&model_project_cred),
        )
        .await;
        assert!(
            matches!(outcome, McpOutcome::Forbidden { .. }),
            "ProjectCredential must be denied for Hub-only RPC {method}, got {outcome:?}"
        );
    }
}
