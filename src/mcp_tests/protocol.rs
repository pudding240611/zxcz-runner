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
            assert_eq!(value["result"]["serverInfo"]["name"], "zxcz-runner");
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

#[tokio::test]
async fn mcp_prepare_and_remove_managed_worktree_accepts_project_id_without_host_path() {
    let runtime = Arc::new(test_runtime());
    let mut hub_auth = crate::auth::AuthContext::new(crate::auth::AuthKind::ApiToken);
    hub_auth.username = Some("hub-admin".to_string());
    hub_auth.user_id = Some("hub-admin".to_string());
    hub_auth.role = Some("admin".to_string());
    hub_auth.scopes = vec![
        zxcz_core::authority::SCOPE_ADMIN.to_string(),
        zxcz_core::authority::SCOPE_RUNTIME_READ.to_string(),
        zxcz_core::authority::SCOPE_PROJECT_READ.to_string(),
        zxcz_core::authority::SCOPE_PROJECT_WRITE.to_string(),
    ];
    let access = crate::test_support::runner_access(&hub_auth);
    let mut caps = RunnerCapabilities::default();
    caps.managed_worktree = true;
    caps.managed_worktree_remove = true;
    let mut reg = crate::test_support::runner_registration("seattle", "seattle-inst", caps);
    reg.owner = Some("hub-admin".to_string());
    runtime
        .runner_registry
        .register_with_auth(reg, Some(&access))
        .await
        .expect("register runner");

    let make_project = |id: &str, path: &str, fp: &str, inc: &str| RunnerProjectSummary {
        deferred_root_path: None,
        registration_incarnation: Some(inc.to_string()),
        name: Some(id.to_string()),
        path: path.to_string(),
        id: id.to_string(),
        allow_patch: true,
        kind: Some("repo".into()),
        registration_source: None,
        description: None,
        hooks: Vec::new(),
        disabled: false,
        revision: Some(format!("sha256:{}", "a".repeat(64))),
        root_fingerprint: Some(fp.to_string()),
        lineage: None,
        git_branch: None,
        git_head: None,
        git_dirty: None,
        updated_at: 1,
        shell_profile: None,
    };

    let demo_fp = format!(
        "{}{}",
        zxcz_core::runner_protocol::PROJECT_ROOT_FINGERPRINT_PREFIX,
        "b".repeat(64)
    );
    let wt_fp = format!(
        "{}{}",
        zxcz_core::runner_protocol::PROJECT_ROOT_FINGERPRINT_PREFIX,
        "c".repeat(64)
    );
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        "seattle",
        "seattle-inst",
        vec![make_project(
            "demo",
            "/srv/workspaces/demo",
            &demo_fp,
            "11111111-1111-4111-8111-111111111111",
        )],
    )
    .await;

    let debug_runners = runtime
        .runner_registry
        .list_runners_for_auth(Some(&access))
        .await;
    assert_eq!(
        debug_runners.len(),
        1,
        "expected 1 runner, got {debug_runners:?}"
    );
    assert_eq!(
        debug_runners[0].projects.len(),
        1,
        "expected 1 project on runner, got {:?}",
        debug_runners[0]
    );

    // Mismatched client_id with project must fail closed without dispatching.
    let mismatch = handle_mcp_request(
        &runtime,
        rpc(
            "zxcz/prepare_managed_worktree",
            Some(Value::from(20)),
            json!({
                "project": "agent:seattle:demo",
                "client_id": "other-runner",
            }),
        ),
        Some(&hub_auth),
    )
    .await;
    match mismatch {
        McpOutcome::Ok(val) => {
            assert_eq!(val["result"]["success"], false, "val={val}");
            assert_eq!(
                val["result"]["output"]["error_kind"], "invalid_request",
                "val={val}"
            );
            assert_eq!(val["result"]["output"]["state_changed"], false);
        }
        other => panic!("expected Ok(error tool result) on client_id mismatch, got {other:?}"),
    }

    // Mismatched path with project must fail closed (never silently ignore `project`).
    let path_mismatch = handle_mcp_request(
        &runtime,
        rpc(
            "zxcz/prepare_managed_worktree",
            Some(Value::from(201)),
            json!({
                "project": "agent:seattle:demo",
                "path": "/srv/workspaces/other",
            }),
        ),
        Some(&hub_auth),
    )
    .await;
    match path_mismatch {
        McpOutcome::Ok(val) => {
            assert_eq!(val["result"]["success"], false);
            assert_eq!(val["result"]["output"]["error_kind"], "invalid_request");
            assert_eq!(val["result"]["output"]["field"], "path");
            assert_eq!(val["result"]["output"]["state_changed"], false);
        }
        other => panic!("expected Ok(error tool result) on path mismatch, got {other:?}"),
    }

    // Non-string or empty `path` / `client_id` must return -32602 BadRequest.
    for bad_params in [
        json!({ "project": "agent:seattle:demo", "path": 123 }),
        json!({ "project": "agent:seattle:demo", "path": "" }),
        json!({ "project": "agent:seattle:demo", "client_id": 456 }),
    ] {
        let bad = handle_mcp_request(
            &runtime,
            rpc(
                "zxcz/prepare_managed_worktree",
                Some(Value::from(202)),
                bad_params,
            ),
            Some(&hub_auth),
        )
        .await;
        assert!(
            matches!(&bad, McpOutcome::BadRequest(v) if v["error"]["code"] == -32602),
            "expected -32602 BadRequest for invalid field type/empty string, got {bad:?}"
        );
    }

    // Mismatched expected_source_identity with project must fail closed.
    let id_mismatch = handle_mcp_request(
        &runtime,
        rpc(
            "zxcz/prepare_managed_worktree",
            Some(Value::from(203)),
            json!({
                "project": "agent:seattle:demo",
                "expected_source_project_id": "demo",
                "expected_source_root_fingerprint": "fp-wrong",
            }),
        ),
        Some(&hub_auth),
    )
    .await;
    match id_mismatch {
        McpOutcome::Ok(val) => {
            assert_eq!(val["result"]["success"], false, "val={val}");
            assert_eq!(
                val["result"]["output"]["error_kind"], "invalid_request",
                "val={val}"
            );
            assert_eq!(val["result"]["output"]["state_changed"], false);
        }
        other => panic!("expected Ok(error tool result) on identity mismatch, got {other:?}"),
    }

    // Spawn mock Runner poller handling prepare -> register worktree -> remove.
    let runner_rt = Arc::clone(&runtime);
    let expected_demo_fp = demo_fp.clone();
    let expected_wt_fp = wt_fp.clone();
    let poller = tokio::spawn(async move {
        // 1. Poll `prepare_managed_worktree`
        let req1 = loop {
            if let Some(req) = runner_rt
                .runner_registry
                .poll(RunnerPollRequest {
                    client_id: "seattle".to_string(),
                    runner_instance_id: "seattle-inst".to_string(),
                })
                .await
                .expect("poll 1")
            {
                break req;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert_eq!(req1.kind, "prepare_managed_worktree");
        let op1_payload: Value =
            serde_json::from_str(req1.stdin.as_deref().expect("prepare payload json"))
                .expect("valid prepare payload json");
        assert_eq!(op1_payload["path"], "/srv/workspaces/demo");
        assert_eq!(op1_payload["expected_source_project_id"], "demo");
        assert_eq!(
            op1_payload["expected_source_root_fingerprint"],
            expected_demo_fp
        );

        let prep_out = json!({
            "id": "agent:seattle:wt-demo-1",
            "agent_project_id": "wt-demo-1",
            "path": "/srv/workspaces/.zxcz-worktrees/wt-demo-1",
            "outcome": "managed_worktree_created",
            "changed": true,
        });
        // Register the newly created worktree project on Runner before returning.
        crate::test_support::apply_project_inventory_snapshot(
            &runner_rt.runner_registry,
            "seattle",
            "seattle-inst",
            vec![
                make_project(
                    "demo",
                    "/srv/workspaces/demo",
                    &expected_demo_fp,
                    "11111111-1111-4111-8111-111111111111",
                ),
                make_project(
                    "wt-demo-1",
                    "/srv/workspaces/.zxcz-worktrees/wt-demo-1",
                    &expected_wt_fp,
                    "22222222-2222-4222-8222-222222222222",
                ),
            ],
        )
        .await;
        runner_rt
            .runner_registry
            .complete(RunnerResultRequest {
                client_id: "seattle".to_string(),
                runner_instance_id: "seattle-inst".to_string(),
                request_id: req1.request_id,
                exit_code: Some(0),
                stdout: Some(prep_out.to_string()),
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: Some(1),
                error: None,
            })
            .await
            .expect("complete prepare");

        // 2. Poll `remove_managed_worktree`
        let req2 = loop {
            if let Some(req) = runner_rt
                .runner_registry
                .poll(RunnerPollRequest {
                    client_id: "seattle".to_string(),
                    runner_instance_id: "seattle-inst".to_string(),
                })
                .await
                .expect("poll 2")
            {
                break req;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert_eq!(req2.kind, "remove_managed_worktree");
        let op2_payload: Value =
            serde_json::from_str(req2.stdin.as_deref().expect("remove payload json"))
                .expect("valid remove payload json");
        assert_eq!(op2_payload["project_id"], "wt-demo-1");

        let rem_out = json!({
            "id": "agent:seattle:wt-demo-1",
            "agent_project_id": "wt-demo-1",
            "removed": true,
            "unregistered": true,
        });
        runner_rt
            .runner_registry
            .complete(RunnerResultRequest {
                client_id: "seattle".to_string(),
                runner_instance_id: "seattle-inst".to_string(),
                request_id: req2.request_id,
                exit_code: Some(0),
                stdout: Some(rem_out.to_string()),
                stderr: None,
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: Some(1),
                error: None,
            })
            .await
            .expect("complete remove");
    });

    // Hub calls `zxcz/prepare_managed_worktree` with ONLY `{ "project": "agent:seattle:demo" }`.
    let prep = handle_mcp_request(
        &runtime,
        rpc(
            "zxcz/prepare_managed_worktree",
            Some(Value::from(21)),
            json!({ "project": "agent:seattle:demo" }),
        ),
        Some(&hub_auth),
    )
    .await;
    match prep {
        McpOutcome::Ok(val) => {
            assert_eq!(val["result"]["success"], true, "prepare failed: {val}");
            assert_eq!(val["result"]["output"]["id"], "agent:seattle:wt-demo-1");
            assert_eq!(val["result"]["output"]["agent_project_id"], "wt-demo-1");
            assert_eq!(
                val["result"]["output"]["path"],
                "/srv/workspaces/.zxcz-worktrees/wt-demo-1"
            );
        }
        other => panic!("expected Ok on prepare_managed_worktree by project, got {other:?}"),
    }

    // Hub cleans up via `zxcz/remove_managed_worktree`.
    let rem = handle_mcp_request(
        &runtime,
        rpc(
            "zxcz/remove_managed_worktree",
            Some(Value::from(22)),
            json!({ "project": "agent:seattle:wt-demo-1", "force": true }),
        ),
        Some(&hub_auth),
    )
    .await;
    match rem {
        McpOutcome::Ok(val) => {
            assert_eq!(val["result"]["success"], true, "remove failed: {val}");
            assert_eq!(val["result"]["output"]["removed"], true);
        }
        other => panic!("expected Ok on remove_managed_worktree, got {other:?}"),
    }

    poller.await.expect("poller task");
}
