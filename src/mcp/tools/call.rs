//! Ordered `zxcz-v1` MCP call pipeline: resolve the adapter envelope, admit a
//! runtime call, execute once, then project its response.
use super::*;

mod response;
mod surface;
use response::RuntimeResponse;
use surface::RuntimeSurface;

struct CallContext<'a> {
    runtime: &'a ToolRuntime,
    exposure: crate::mcp::tool_exposure::ToolExposure,
    default_project: Option<&'a str>,
    id: Option<Value>,
    auth: Option<&'a AuthContext>,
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
    via_adaptive_runtime_gateway: bool,
}

/// Frame an already-denied tools/call scope check on a publicly admitted direct
/// tool without dispatching or granting authority.
///
/// Note: Unexposed/non-direct/hidden tools are rejected earlier in
/// `RuntimeSurface::admit` with a uniform anti-probing JSON-RPC `-32602`
/// `"tool not found"` error; only publicly exposed direct tools reach this
/// canonical `insufficient_scope` protocol response (covered by
/// `src/mcp_tests/fixed_scope.rs`).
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
    McpOutcome::Ok(rpc_result(
        context.id.clone(),
        mcp_runtime_tool_result(result),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(in crate::mcp) async fn handle_call(
    runtime: &ToolRuntime,
    request_params: Value,
    id: Option<Value>,
    auth: Option<&AuthContext>,
    window: Option<&crate::client_window::ClientWindow>,
    lifecycle: Option<&mut ToolRequestLifecycle>,
    model_ergonomics_out: Option<&mut Option<ModelErgonomicsRecord>>,
    correlation_out: Option<&mut crate::tool_runtime::ToolCallCorrelation>,
    canonical_result_out: Option<&mut Option<ToolResult>>,
    default_project: Option<&str>,
) -> McpOutcome {
    let context = CallContext {
        runtime,
        exposure: runtime.runtime_info.mcp_tool_exposure.resolve(auth),
        default_project,
        id,
        auth,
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
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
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
        if let Some(key) = crate::mcp::cli::unavailable_argument(&params.name, &params.arguments) {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                format!("{key} is unavailable on the execution-only zxcz-v1 surface"),
            )));
        }
        let invocation = match parse_mcp_invocation_envelope(&mut params.arguments) {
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
            if !context.exposure.allows(&target) || !crate::mcp::cli::admits(&target) {
                if let Some(lc) = lifecycle.as_deref() {
                    lc.dispatch_failed("surface_tool_unavailable");
                    lc.dispatch_finished(false, Some(false), "surface_tool_unavailable");
                }
                tracing::debug!(
                    tool = %target,
                    reason = "gateway_surface_tool_unavailable",
                    "MCP gateway target rejected with anti-probing tool-not-found response"
                );
                return Err(McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    surface::MCP_TOOL_NOT_FOUND_MESSAGE,
                )));
            }
            match mcp_adaptive_runtime_gateway_target_route(&target) {
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Gateway
                | crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Direct => {
                    params.name = target;
                    params.arguments = arguments;
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::DirectOnly => {
                    if let Some(lc) = lifecycle.as_deref() {
                        lc.dispatch_failed("direct_host_review_required");
                        lc.dispatch_finished(false, Some(false), "direct_host_review_required");
                    }
                    tracing::debug!(
                        tool = %target,
                        reason = "direct_host_review_required",
                        "MCP gateway DirectOnly target rejected with anti-probing tool-not-found response"
                    );
                    return Err(McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        surface::MCP_TOOL_NOT_FOUND_MESSAGE,
                    )));
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Unknown => {
                    if let Some(lc) = lifecycle.as_deref() {
                        lc.dispatch_failed("unknown_tool");
                        lc.dispatch_finished(false, Some(false), "unknown_tool");
                    }
                    tracing::debug!(
                        tool = %target,
                        reason = "unknown_tool",
                        "MCP gateway unknown target rejected with anti-probing tool-not-found response"
                    );
                    return Err(McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        surface::MCP_TOOL_NOT_FOUND_MESSAGE,
                    )));
                }
                crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Recursive => {
                    if let Some(lc) = lifecycle.as_deref() {
                        lc.dispatch_failed("recursive_gateway_denied");
                        lc.dispatch_finished(false, Some(false), "recursive_gateway_denied");
                    }
                    tracing::debug!(
                        tool = %target,
                        reason = "recursive_gateway_denied",
                        "MCP recursive gateway target rejected with anti-probing tool-not-found response"
                    );
                    return Err(McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        surface::MCP_TOOL_NOT_FOUND_MESSAGE,
                    )));
                }
            }
        }
        if params.arguments.get("_wc").is_some() {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                "Invocation sidecars are unavailable on the execution-only zxcz-v1 surface",
            )));
        }
        if let Some(key) = via_adaptive_runtime_gateway
            .then(|| crate::mcp::cli::unavailable_argument(&params.name, &params.arguments))
            .flatten()
        {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                format!("{key} is unavailable on the execution-only zxcz-v1 surface"),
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
            via_adaptive_runtime_gateway,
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
            via_adaptive_runtime_gateway,
        } = call;
        let surface =
            RuntimeSurface::admit(context, diagnostics, &params, via_adaptive_runtime_gateway)?;
        let McpInvocationEnvelope { mut metadata } = invocation;
        if params.name == "read_tool_manifest" {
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
                        "Workflow recipes are unavailable on the execution-only zxcz-v1 surface",
                    )));
                }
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
            metadata.discovery_tools = Some(
                zxcz_tool_contracts::tool_definitions()
                    .filter(|definition| {
                        if ["tool_name", "query", "category", "intent"]
                            .iter()
                            .all(|key| params.arguments.get(*key).is_none_or(Value::is_null))
                            && !crate::mcp::cli::coding_catalog_entry(definition.name)
                        {
                            return false;
                        }
                        context.exposure.route(definition.name)
                            != crate::model_surface::SuggestedToolCallRoute::Unavailable
                    })
                    .map(|definition| definition.name.to_owned())
                    .collect(),
            );
        }
        if params.name != "observe_jobs" {
            project_mcp_model_argument_defaults(&params.name, &mut params.arguments);
        }
        Ok(Self {
            params,
            metadata,
            response: RuntimeResponse { surface },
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
                crate::tool_runtime::return_timing::ToolReturnTimingPolicy::handoff_default_secs(
                    50,
                ),
            )
            .await;
        response.finish(context, diagnostics, &params.name, outcome)
    }
}
