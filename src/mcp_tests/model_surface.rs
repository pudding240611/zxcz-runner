use super::*;

fn adaptive_direct_auth() -> crate::auth::AuthContext {
    crate::auth::shared_key_context("adaptive-direct-test")
}

fn tool_names(value: &Value) -> Vec<&str> {
    value["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect()
}

#[tokio::test]
async fn adaptive_tools_list_exposes_ranked_direct_tools_and_gateway() {
    let runtime = test_runtime();
    let auth = adaptive_direct_auth();
    let outcome = handle_mcp_request(
        &runtime,
        rpc("tools/list", Some(json!(60)), mcp_2026_params(json!({}))),
        Some(&auth),
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("Adaptive tools/list must succeed");
    };
    let names = tool_names(&value);
    assert!(names.contains(&crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME));
    let gateway = value["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME)
        .expect("Adaptive gateway descriptor");
    assert_eq!(gateway["annotations"]["destructiveHint"], true);
    assert!(
        !names.contains(&"apply_patch"),
        "long-tail tool leaked direct"
    );
    for specialist in webcodex_tool_contracts::EXACT_DISCOVERY_SPECIALIST_TOOL_NAMES {
        assert!(
            !names.contains(specialist),
            "{specialist} must stay off the ordinary Adaptive direct surface"
        );
        assert!(
            !crate::tool_runtime::tool_definition::is_adaptive_runtime_direct_tool(specialist),
            "{specialist} must route through exact discovery/gateway"
        );
    }
    for required in [
        "read_files",
        "search_project_texts",
        "edit_project_files",
        "run_process",
        "run_shell",
        "review_changes",
        "list_jobs",
        "observe_jobs",
    ] {
        assert!(
            names.contains(&required),
            "missing Adaptive direct tool {required}"
        );
        assert!(
            crate::tool_runtime::tool_definition::is_adaptive_runtime_direct_tool(required),
            "{required} must derive direct admission from ToolDefinition rank"
        );
    }
}

#[tokio::test]
async fn list_jobs_direct_and_gateway_preserve_caller_visibility_and_validation() {
    use webcodex_runner_registry::JobStartRequest;

    let runtime = test_runtime();
    let auth = crate::auth::shared_key_context("job-inventory-owner");
    let foreign = crate::auth::shared_key_context("job-inventory-foreign");
    let mut owned_job = None;
    for (client, owner) in [("inventory-owner", &auth), ("inventory-foreign", &foreign)] {
        let registration = serde_json::from_value::<RunnerRegisterRequest>(json!({
            "client_id":client, "agent_instance_id":"inst",
            "agent_protocol_generation":crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
            "capabilities":{"shell":true,"jobs":true,"async_jobs":true,"async_shell_jobs":true}
        }))
        .unwrap();
        let access = crate::test_support::runner_access(owner);
        runtime
            .runner_registry
            .register_with_auth(
                crate::test_support::current_runner_registration(registration),
                Some(&access),
            )
            .await
            .unwrap();
        let job = runtime
            .runner_registry
            .start_job(
                JobStartRequest {
                    timeout_secs: 60,
                    ..JobStartRequest::shell(client, "fixture")
                },
                "fixture".into(),
                Some(&access),
            )
            .await
            .unwrap();
        if client == "inventory-owner" {
            owned_job = Some(job.job_id);
        }
    }
    for stateless in [false, true] {
        for arguments in [json!({}), json!({"project":" "})] {
            let mut outputs = Vec::new();
            for params in [
                json!({"name":"list_jobs", "arguments":arguments}),
                adaptive_runtime_gateway_params("list_jobs", arguments.clone()),
            ] {
                let params = if stateless {
                    mcp_2026_params(params)
                } else {
                    params
                };
                let McpOutcome::Ok(value) = handle_mcp_request(
                    &runtime,
                    rpc("tools/call", Some(json!(1)), params),
                    Some(&auth),
                )
                .await
                else {
                    panic!("list_jobs");
                };
                outputs.push(value["result"]["structuredContent"].clone());
            }
            assert_eq!(outputs[0], outputs[1]);
            if arguments.get("project").is_none() {
                assert_eq!(outputs[0]["success"], true);
                assert_eq!(outputs[0]["output"]["count"], 1);
                assert_eq!(
                    outputs[0]["output"]["jobs"][0]["job_id"],
                    owned_job.as_ref().unwrap().as_str()
                );
            } else {
                assert_eq!(outputs[0]["success"], false);
                assert_eq!(outputs[0]["output"]["error_kind"], "invalid_project_filter");
            }
        }
    }
    let McpOutcome::Ok(manifest) = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(2)),
            mcp_2026_params(json!({
                "name":"read_tool_manifest", "arguments":{"tool_name":"list_jobs"}
            })),
        ),
        Some(&auth),
    )
    .await
    else {
        panic!("manifest");
    };
    let route = &manifest["result"]["structuredContent"]["output"]["route"];
    assert_eq!(route["primary"]["mode"], "direct");
    assert_eq!(route["fallback"]["tool"], "call_runtime_tool");
}

#[tokio::test]
async fn adaptive_gateway_annotations_cover_admitted_runtime_tool_effects() {
    for stateless in [false, true] {
        for compact in [false, true] {
            let McpOutcome::Ok(value) =
                crate::mcp::tools::handle_list(Some(json!(1)), None, stateless, compact, false)
                    .await
            else {
                panic!("tools/list");
            };
            let gateway = &value["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == "call_runtime_tool")
                .expect("gateway descriptor")["annotations"];
            let mut open_world_targets = Vec::new();
            for spec in registered_tool_specs() {
                if !crate::mcp::tools::adaptive_runtime_gateway_target_admitted_for_test(
                    &spec.name, stateless,
                ) {
                    continue;
                }
                for (hint, conservative) in [
                    ("readOnlyHint", false),
                    ("destructiveHint", true),
                    ("idempotentHint", false),
                    ("openWorldHint", true),
                ] {
                    if spec.annotations[hint] == conservative {
                        assert_eq!(gateway[hint], conservative, "{}: {hint}", spec.name);
                    }
                }
                if spec.annotations["openWorldHint"] == true {
                    open_world_targets.push(spec.name);
                }
            }
            assert!(open_world_targets.iter().any(|name| name == "run_process"));
            assert!(open_world_targets.iter().any(|name| name == "run_shell"));
        }
    }
}

#[tokio::test]
async fn specialist_tools_remain_discoverable_with_canonical_gateway_contracts() {
    let runtime = test_runtime();
    let listed = crate::mcp::tools::mcp_tools_list_payload_with_compact(false);
    for name in ["read_workspace_changes", "check_workspace_hygiene"] {
        let definition = webcodex_tool_contracts::lookup_tool_definition(name).unwrap();
        assert!(definition.visibility.is_model_visible());
        assert_eq!(definition.adaptive_runtime_direct_rank(), None);
        assert!(!listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == name));
        let McpOutcome::Ok(value) = handle_mcp_request(
            &runtime,
            rpc(
                "tools/call",
                Some(json!(67)),
                mcp_2026_params(json!({
                    "name": "read_tool_manifest", "arguments": {"tool_name": name}
                })),
            ),
            None,
        )
        .await
        else {
            panic!("manifest {name}");
        };
        let output = &value["result"]["structuredContent"]["output"];
        assert_eq!(output["route"]["primary"]["mode"], "gateway", "{name}");
        assert_eq!(output["route"]["primary"]["tool"], "call_runtime_tool");
        assert_eq!(output["route"]["primary"]["target"], name);
        assert_eq!(
            output["input_schema"],
            webcodex_tool_contracts::input_schema_for_tool(name)
        );
        assert_eq!(
            output["effect"],
            definition.metadata().effect.manifest_label()
        );
        assert_eq!(
            output["idempotency"],
            definition.metadata().idempotency.manifest_label()
        );
        assert!(crate::mcp::tools::adaptive_runtime_gateway_target_admitted_for_test(name, true));
    }
}

#[tokio::test]
async fn retired_endpoint_name_is_absent_from_adaptive_exact_discovery() {
    let runtime = test_runtime();
    let old = "attach_agent_endpoint";
    assert!(webcodex_tool_contracts::lookup_tool_definition(old).is_none());
    assert_eq!(
        crate::model_surface::suggested_tool_call_route(old, false),
        crate::model_surface::SuggestedToolCallRoute::Unavailable
    );
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(69)),
            mcp_2026_params(json!({
                "name":"read_tool_manifest", "arguments":{"tool_name":old}
            })),
        ),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("exact manifest: {outcome:?}")
    };
    let result = &value["result"]["structuredContent"];
    assert_eq!(result["success"], false);
    assert_eq!(result["output"]["code"], "unknown_tool_manifest_tool");
    assert!(result["output"].get("tools").is_none());
    assert!(result["output"].get("route").is_none());
}

#[tokio::test]
async fn long_tail_manifest_routes_through_call_runtime_tool() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(61)),
            mcp_2026_params(json!({
                "name": "read_tool_manifest",
                "arguments": {"tool_name": "apply_patch"}
            })),
        ),
        None,
    )
    .await;
    let McpOutcome::Ok(value) = outcome else {
        panic!("read_tool_manifest must succeed");
    };
    let output = &value["result"]["structuredContent"]["output"];
    assert_eq!(output["route"]["primary"]["mode"], "gateway");
    assert_eq!(output["route"]["primary"]["tool"], "call_runtime_tool");
    assert_eq!(output["route"]["primary"]["target"], "apply_patch");
    assert!(output["route"]["fallback"].is_null());
    assert_eq!(output["route"]["tool_manifest_registers_host_tool"], false);
}

#[tokio::test]
async fn long_tail_direct_call_is_rejected_with_gateway_guidance() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(62)),
            mcp_2026_params(json!({
                "name": "apply_patch",
                "arguments": {
                    "project": "missing-project",
                    "patch": "*** Begin Patch\n*** Add File: route-probe.txt\n+probe\n*** End Patch",
                    "dry_run": true
                }
            })),
        ),
        None,
    )
    .await;
    let McpOutcome::BadRequest(value) = outcome else {
        panic!("direct long-tail invocation must be rejected");
    };
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("call_runtime_tool"), "{message}");
    assert!(
        message.contains("not directly callable on Adaptive Runtime"),
        "{message}"
    );
}

#[tokio::test]
async fn long_tail_and_direct_targets_are_both_admitted_through_gateway() {
    let runtime = test_runtime();
    for (id, tool, arguments) in [
        (
            63,
            "apply_patch",
            json!({
                "project": "missing-project",
                "patch": "*** Begin Patch\n*** Add File: route-probe.txt\n+probe\n*** End Patch",
                "dry_run": true
            }),
        ),
        (
            64,
            "read_files",
            json!({"project": "missing-project", "items": [{"path": "x"}]}),
        ),
    ] {
        let outcome = handle_mcp_request(
            &runtime,
            rpc(
                "tools/call",
                Some(json!(id)),
                mcp_2026_params(json!({
                    "name": "call_runtime_tool",
                    "arguments": {"tool": tool, "arguments": arguments}
                })),
            ),
            None,
        )
        .await;
        assert!(
            matches!(outcome, McpOutcome::Ok(_)),
            "gateway must admit canonical target {tool}: {outcome:?}"
        );
    }
}

#[test]
fn hidden_protocol_extensions_require_protocol_admission() {
    assert!(!crate::tool_runtime::tool_definition::is_model_visible_tool_name("read_tool_trace"));
    assert!(
        !crate::mcp::tools::adaptive_runtime_gateway_target_admitted_for_test(
            "read_tool_trace",
            false,
        )
    );
    assert!(
        crate::mcp::tools::adaptive_runtime_gateway_target_admitted_for_test(
            "read_tool_trace",
            true,
        )
    );
    assert!(
        !crate::mcp::tools::adaptive_runtime_gateway_target_admitted_for_test(
            "definitely_unknown_tool",
            true,
        )
    );
}

#[tokio::test]
async fn call_runtime_tool_cannot_target_itself() {
    let runtime = test_runtime();
    let outcome = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(65)),
            mcp_2026_params(json!({
                "name": "call_runtime_tool",
                "arguments": {
                    "tool": "call_runtime_tool",
                    "arguments": {"tool": "read_files", "arguments": {}}
                }
            })),
        ),
        None,
    )
    .await;
    let McpOutcome::BadRequest(value) = outcome else {
        panic!("recursive gateway call must be rejected");
    };
    assert!(value["error"]["message"]
        .as_str()
        .unwrap()
        .contains("cannot target itself"));
}

#[tokio::test]
async fn stop_job_keeps_exact_manifest_and_canonical_gateway_validation() {
    let runtime = test_runtime();
    let name = "stop_job";
    let arguments = json!({"project": "missing", "job_id": "missing", "confirm": true});
    assert!(!webcodex_tool_contracts::is_adaptive_runtime_direct_tool(
        name
    ));
    let McpOutcome::Ok(manifest) = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(1)),
            mcp_2026_params(
                json!({"name": "read_tool_manifest", "arguments": {"tool_name": name}}),
            ),
        ),
        None,
    )
    .await
    else {
        panic!("manifest {name}")
    };
    let output = &manifest["result"]["structuredContent"]["output"];
    assert_eq!(output["route"]["primary"]["mode"], "gateway");
    assert_eq!(output["route"]["primary"]["target"], name);
    let call = crate::tool_runtime::ToolCall::from_tool_name(name, arguments.clone()).unwrap();
    let canonical = runtime.dispatch(call).await;
    let McpOutcome::Ok(result) = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(2)),
            mcp_2026_params(adaptive_runtime_gateway_params(name, arguments.clone())),
        ),
        None,
    )
    .await
    else {
        panic!("gateway {name}")
    };
    let actual = &result["result"]["structuredContent"];
    assert_eq!(actual["success"], canonical.success, "{name}");
    assert_eq!(
        actual["output"]["error_kind"], canonical.output["error_kind"],
        "{name}"
    );
    let mut invalid = arguments;
    invalid["unknown_business_field"] = json!(true);
    assert!(crate::tool_runtime::ToolCall::from_tool_name(name, invalid.clone()).is_err());
    let result = handle_mcp_request(
        &runtime,
        rpc(
            "tools/call",
            Some(json!(3)),
            mcp_2026_params(adaptive_runtime_gateway_params(name, invalid)),
        ),
        None,
    )
    .await;
    match result {
        McpOutcome::Ok(value) => {
            assert_eq!(value["result"]["structuredContent"]["success"], false)
        }
        McpOutcome::BadRequest(_) => {}
        other => panic!("invalid {name}: {other:?}"),
    }
}

#[tokio::test]
async fn natural_language_manifest_is_identical_through_direct_and_gateway_routes() {
    let runtime = test_runtime();
    let auth = adaptive_direct_auth();
    for (query, expected) in [("Start an executable with literal arguments", "run_process")] {
        let arguments = json!({"query":query,"limit":5});
        let mut baseline = None;
        for params in [
            json!({"name":"read_tool_manifest","arguments":arguments}),
            adaptive_runtime_gateway_params("read_tool_manifest", arguments.clone()),
        ] {
            let McpOutcome::Ok(result) = handle_mcp_request(
                &runtime,
                rpc("tools/call", Some(json!(1)), mcp_2026_params(params)),
                Some(&auth),
            )
            .await
            else {
                panic!("manifest {query}")
            };
            assert_eq!(result["result"]["isError"], false, "{result:?}");
            let output = &result["result"]["structuredContent"]["output"];
            let names = output["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert!(names.contains(&expected), "{query}: {result:?}");
            assert!(names.len() <= 5);
            assert!(output["contract"].is_null());
            assert!(!result.to_string().contains("discoveryKeywords"));
            if let Some(baseline) = &baseline {
                assert_eq!(output, baseline);
            } else {
                baseline = Some(output.clone());
            }
        }
    }
}
