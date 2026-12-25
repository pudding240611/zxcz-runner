//! Ordered MCP call pipeline: resolve the adapter envelope, route specialized
//! gateways or admit a runtime call, execute once, then project its response.
use super::*;

mod response;
mod surface;
use response::RuntimeResponse;
use surface::RuntimeSurface;

struct CallContext<'a> {
    runtime: &'a ToolRuntime,
    surface: crate::mcp::request_policy::McpSurface,
    exposure: crate::mcp::tool_exposure::ToolExposure,
    default_project: Option<&'a str>,
    text_json_compat: bool,
    id: Option<Value>,
    auth: Option<&'a AuthContext>,
    stateless_2026: bool,
    app_enabled: bool,
    window: Option<&'a crate::client_window::ClientWindow>,
}

struct CallDiagnostics<'a> {
    lifecycle: Option<&'a mut ToolRequestLifecycle>,
    model_ergonomics_out: Option<&'a mut Option<ModelErgonomicsRecord>>,
    correlation_out: Option<&'a mut crate::tool_runtime::ToolCallCorrelation>,
    canonical_result_out: Option<&'a mut Option<ToolResult>>,
}

struct ParsedCall {
    params: McpToolCallParams,
    invocation: McpInvocationEnvelope,
    raw_mcp_arguments: Value,
    via_adaptive_runtime_gateway: bool,
    result_presentation: McpToolResultPresentation,
}

/// Frame an already-denied tools/call scope check without dispatching or granting authority.
fn tool_scope_denied(
    context: &CallContext<'_>,
    lifecycle: Option<&ToolRequestLifecycle>,
    required_scope: Option<&'static str>,
    description: impl Into<String>,
) -> McpOutcome {
    let description = description.into();
    if context.auth.is_none() {
        if let Some(lifecycle) = lifecycle {
            lifecycle.dispatch_failed("forbidden");
            lifecycle.dispatch_finished(false, Some(false), "forbidden");
        }
        return scope_forbidden(context.auth, required_scope, description);
    }
    if let Some(lifecycle) = lifecycle {
        lifecycle.dispatch_failed("forbidden");
        lifecycle.dispatch_finished(true, Some(false), "tool_error");
    }
    let recovery = match context.auth.map(|auth| auth.kind) {
        Some(crate::auth::AuthKind::ApiToken) => {
            "Use a token issued with the required scope; this fixed token cannot add scopes."
        }
        Some(crate::auth::AuthKind::SharedKey) => {
            "Check the shared-key connection identity and its fixed permission profile; use an authorized credential."
        }
        Some(crate::auth::AuthKind::ProjectCredential) => {
            "Check the project credential grant with its issuer; use an authorized credential."
        }
        _ => "Check the current connection identity and permissions; use an authorized credential.",
    };
    let mut output = json!({
        "error_kind": "insufficient_scope",
        "execution_started": false,
        "recovery": recovery,
    });
    let missing_scope = if let Some(scope) = required_scope {
        output["missing_scope"] = json!(scope);
        format!("missing_scope={scope}; ")
    } else {
        String::new()
    };
    let result = ToolResult::err_with_output(
        format!(
            "insufficient_scope: {missing_scope}execution_started=false. {description}. {recovery}"
        ),
        output,
    );
    // Keep isError=true even for OpenAI structured-failure compatibility.
    // Hosts that hide structuredContent on errors still receive every failure fact in text.
    let result = mcp_runtime_tool_result_fallback(
        result,
        context.text_json_compat,
        McpToolResultPresentation::Standard,
    );
    McpOutcome::Ok(rpc_result(
        context.id.clone(),
        if context.stateless_2026 {
            mcp_stateless_result(result, false)
        } else {
            result
        },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(in crate::mcp) async fn handle_call(
    runtime: &ToolRuntime,
    request_params: Value,
    id: Option<Value>,
    auth: Option<&AuthContext>,
    stateless_2026: bool,
    app_enabled: bool,
    window: Option<&crate::client_window::ClientWindow>,
    lifecycle: Option<&mut ToolRequestLifecycle>,
    model_ergonomics_out: Option<&mut Option<ModelErgonomicsRecord>>,
    correlation_out: Option<&mut crate::tool_runtime::ToolCallCorrelation>,
    canonical_result_out: Option<&mut Option<ToolResult>>,
    surface: crate::mcp::request_policy::McpSurface,
    default_project: Option<&str>,
    text_json_compat: bool,
) -> McpOutcome {
    let context = CallContext {
        runtime,
        surface,
        exposure: runtime
            .runtime_info
            .mcp_tool_exposure
            .resolve(surface, auth),
        default_project,
        text_json_compat,
        id,
        auth,
        stateless_2026,
        app_enabled,
        window,
    };
    let mut diagnostics = CallDiagnostics {
        lifecycle,
        model_ergonomics_out,
        correlation_out,
        canonical_result_out,
    };
    let call = match ParsedCall::prepare(&context, &mut diagnostics, request_params) {
        Ok(call) => call,
        Err(outcome) => return outcome,
    };
    let prepared = match PreparedRuntimeCall::prepare(&context, &mut diagnostics, call) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };
    prepared.run(&context, &mut diagnostics).await
}

impl ParsedCall {
    fn prepare(
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
        request_params: Value,
    ) -> Result<Self, McpOutcome> {
        let stateless_2026 = context.stateless_2026;
        let app_enabled = context.app_enabled;
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
        let cli = context.surface.is_cli_like();
        let result_presentation = if cli {
            McpToolResultPresentation::Standard
        } else {
            McpToolResultPresentation::from_request_params(&request_params)
        };
        if let (Some(lc), Some(name), Some(arguments)) = (
            lifecycle.as_deref(),
            request_params.get("name").and_then(Value::as_str),
            request_params.get("arguments"),
        ) {
            lc.capture_request_diagnostic(name, arguments);
        }
        let mut params: McpToolCallParams = match serde_json::from_value(request_params) {
            Ok(params) => params,
            Err(e) => {
                return Err(McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    format!("Invalid params: {}", e),
                )));
            }
        };
        let raw_mcp_arguments = params.arguments.clone();
        let via_adaptive_runtime_gateway = params.name == ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME;
        if cli && params.arguments.get("_wc").is_some() {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                "Invocation sidecars are unavailable on the execution-only CLI surface",
            )));
        }
        if cli {
            if let Some(key) =
                crate::mcp::cli::unavailable_argument(&params.name, &params.arguments)
            {
                return Err(McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    format!("{key} is unavailable on the execution-only CLI surface"),
                )));
            }
        }
        let invocation = match parse_mcp_invocation_envelope(
            &params.name,
            &mut params.arguments,
            stateless_2026 && !cli,
        ) {
            Ok(invocation) => invocation,
            Err(message) => {
                if let Some(lc) = lifecycle.as_deref() {
                    lc.dispatch_failed("invalid_arguments");
                    lc.dispatch_finished(false, Some(false), "invalid_arguments");
                }
                return Err(McpOutcome::BadRequest(rpc_error(id, -32602, message)));
            }
        };
        if via_adaptive_runtime_gateway {
            let (target, arguments) =
                match unwrap_adaptive_runtime_gateway_arguments(params.arguments) {
                    Ok(target) => target,
                    Err(message) => {
                        return Err(McpOutcome::BadRequest(rpc_error(id, -32602, message)));
                    }
                };
            if !context.exposure.allows(&target) || (cli && !crate::mcp::cli::admits(&target)) {
                return Err(McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    "Tool is unavailable on the configured MCP tool surface; refresh tools/list",
                )));
            }
            match mcp_adaptive_runtime_gateway_target_route(&target, stateless_2026) {
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Gateway
                | crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Direct => {
                    if app_enabled && presentation::tool_requires_direct_app_presentation(&target) {
                        if let Some(lc) = lifecycle.as_deref() {
                            lc.dispatch_failed("direct_presentation_required");
                            lc.dispatch_finished(
                                false,
                                Some(false),
                                "direct_presentation_required",
                            );
                        }
                        return Err(McpOutcome::BadRequest(rpc_error(
                            id,
                            -32602,
                            format!(
                                "call_runtime_tool cannot invoke MCP App presentation tool '{target}' when MCP Apps are enabled; call '{target}' directly so the Host receives the required App resource metadata"
                            ),
                        )));
                    }
                    if let Err(message) =
                        validate_mcp_invocation_envelope_for_target(&invocation, &target)
                    {
                        if let Some(lc) = lifecycle.as_deref() {
                            lc.dispatch_failed("invalid_arguments");
                            lc.dispatch_finished(false, Some(false), "invalid_arguments");
                        }
                        return Err(McpOutcome::BadRequest(rpc_error(id, -32602, message)));
                    }
                    params.name = target;
                    params.arguments = arguments;
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::DirectOnly => {
                    if let Some(lc) = lifecycle.as_deref() {
                        lc.dispatch_failed("direct_host_review_required");
                        lc.dispatch_finished(false, Some(false), "direct_host_review_required");
                    }
                    return Err(McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        format!(
                            "direct_host_review_required: '{target}' requires its own Host-reviewed callable descriptor; call_runtime_tool cannot invoke it. Refresh tools/list if the descriptor is unavailable. A Host refusal must not be retried through another route."
                        ),
                    )));
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Unknown => {
                    if let Some(lc) = lifecycle.as_deref() {
                        lc.dispatch_failed("unknown_tool");
                        lc.dispatch_finished(false, Some(false), "unknown_tool");
                    }
                    let rendered = mcp_runtime_tool_result_fallback(
                        adaptive_runtime_gateway_unknown_target(&target),
                        context.text_json_compat,
                        result_presentation,
                    );
                    return Err(McpOutcome::Ok(rpc_result(
                        id,
                        if stateless_2026 {
                            mcp_stateless_result(rendered, false)
                        } else {
                            rendered
                        },
                    )));
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Recursive => {
                    return Err(McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        "call_runtime_tool cannot target itself through the adaptive runtime gateway",
                    )));
                }
            }
        }
        if cli && (!crate::mcp::cli::admits(&params.name) || params.arguments.get("_wc").is_some())
        {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                "Tool or invocation sidecar is unavailable on the execution-only CLI surface",
            )));
        }
        if cli {
            if let Some(key) = via_adaptive_runtime_gateway
                .then(|| crate::mcp::cli::unavailable_argument(&params.name, &params.arguments))
                .flatten()
            {
                return Err(McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    format!("{key} is unavailable on the execution-only CLI surface"),
                )));
            }
            if params.name == "run_shell" {
                if let Some(args) = params.arguments.as_object_mut() {
                    if args.get("timeout_secs").is_none_or(Value::is_null) {
                        args.insert(
                            "timeout_secs".into(),
                            json!(crate::mcp::cli::DEFAULT_COMMAND_TIMEOUT_SECS),
                        );
                    }
                }
            }
            if matches!(params.name.as_str(), "read_files" | "search_project_texts") {
                if let Some(args) = params.arguments.as_object_mut() {
                    if args.get("max_result_bytes").is_none_or(Value::is_null) {
                        args.insert("max_result_bytes".into(), json!(45000));
                    }
                }
            }
            // Calling the destructive stop tool is explicit cancellation intent.
            // Client review and canonical Project/Job ownership checks still apply.
            if params.name == "stop_job" {
                if let Some(args) = params.arguments.as_object_mut() {
                    args.entry("confirm").or_insert(json!(true));
                }
            }
            crate::mcp::cli::apply_default_project(
                &params.name,
                &mut params.arguments,
                context.default_project,
            );
        }
        if let Some(lc) = lifecycle.as_deref_mut() {
            lc.set_tool_name(Some(params.name.clone()));
        }
        if let Some(lc) = lifecycle.as_deref() {
            lc.capture_payload_lazy("raw_arguments", || {
                if via_adaptive_runtime_gateway {
                    json!({"tool": params.name, "arguments_present": true})
                } else {
                    raw_mcp_arguments.clone()
                }
            });
        }
        // Emit dispatch_started only after params parse succeeds and before
        // ToolRuntime work begins.
        if let Some(lc) = lifecycle.as_deref() {
            lc.dispatch_started();
        }
        Ok(Self {
            params,
            invocation,
            raw_mcp_arguments,
            via_adaptive_runtime_gateway,
            result_presentation,
        })
    }
}

struct PreparedRuntimeCall {
    params: McpToolCallParams,
    metadata: ToolInvocationMetadata,
    response: RuntimeResponse,
}

impl PreparedRuntimeCall {
    fn prepare(
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
        call: ParsedCall,
    ) -> Result<Self, McpOutcome> {
        let ParsedCall {
            mut params,
            invocation,
            raw_mcp_arguments,
            via_adaptive_runtime_gateway,
            result_presentation,
        } = call;
        let surface =
            RuntimeSurface::admit(context, diagnostics, &params, via_adaptive_runtime_gateway)?;
        let McpInvocationEnvelope { mut metadata } = invocation;
        if params.name == "read_tool_manifest" {
            if context.surface.is_cli_like() {
                if params.arguments.is_null() {
                    params.arguments = json!({});
                }
                if let Some(arguments) = params.arguments.as_object_mut() {
                    if arguments
                        .get("include_recommended_flows")
                        .is_some_and(|v| !v.is_null() && v != &json!(false))
                    {
                        return Err(McpOutcome::BadRequest(rpc_error(
                            context.id.clone(),
                            -32602,
                            "Workflow recipes are unavailable on the execution-only CLI surface",
                        )));
                    }
                    // Workflow recipes belong to the caller, including exact manifests.
                    arguments.insert("include_recommended_flows".into(), json!(false));
                    if arguments.get("tool_name").is_none_or(Value::is_null)
                        && arguments.get("limit").is_none_or(Value::is_null)
                    {
                        arguments.insert(
                            "limit".into(),
                            json!(crate::mcp::cli::MANIFEST_DEFAULT_LIMIT),
                        );
                    }
                }
            }
            metadata.discovery_tools = Some(
                webcodex_tool_contracts::tool_definitions()
                    .filter(|definition| {
                        if context.surface.is_cli_like()
                            && ["tool_name", "query", "category", "intent"]
                                .iter()
                                .all(|key| params.arguments.get(*key).is_none_or(Value::is_null))
                            && !crate::mcp::cli::coding_catalog_entry(definition.name)
                        {
                            return false;
                        }
                        context.exposure.route(
                            context.surface,
                            definition.name,
                            context.stateless_2026,
                        ) != crate::model_surface::SuggestedToolCallRoute::Unavailable
                    })
                    .map(|definition| definition.name.to_owned())
                    .collect(),
            );
        }
        if !context.surface.is_cli_like() || params.name != "observe_jobs" {
            project_mcp_model_argument_defaults(&params.name, &mut params.arguments);
        }
        let invocation_facts =
            crate::tool_runtime::model_ergonomics_telemetry::invocation::InvocationFacts::from_arguments(
                &raw_mcp_arguments,
            );
        Ok(Self {
            params,
            metadata,
            response: RuntimeResponse {
                surface,
                result_presentation,
                invocation_facts,
            },
        })
    }

    async fn run(
        self,
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
    ) -> McpOutcome {
        let Self {
            params,
            metadata,
            response,
        } = self;
        let compact_execution = metadata.compact_execution;
        if let Some(lc) = diagnostics.lifecycle.as_deref() {
            lc.capture_payload("effective_arguments", &params.arguments);
        }
        let outcome = context
            .runtime
            .call_tool_with_invocation_metadata_and_return_timing(
                KernelToolCallRequest {
                    tool_name: params.name.clone(),
                    arguments: params.arguments,
                },
                ToolCallContext {
                    transport: ToolTransport::Mcp,
                    auth: context.auth,
                    window: context.window,
                },
                metadata,
                response.surface.capabilities,
                if context.surface.is_cli_like() {
                    crate::tool_runtime::return_timing::ToolReturnTimingPolicy::handoff_default_secs(
                        50,
                    )
                } else {
                    crate::tool_runtime::return_timing::ToolReturnTimingPolicy::unconstrained()
                },
            )
            .await;
        response.finish(
            context,
            diagnostics,
            &params.name,
            compact_execution,
            outcome,
        )
    }
}
