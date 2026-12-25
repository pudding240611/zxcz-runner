//! MCP surface admission. Supplies capabilities only; canonical runtime
//! authorization still follows.
use super::*;

pub(super) struct RuntimeSurface {
    pub(super) capabilities: ToolProtocolCapabilities,
}

impl RuntimeSurface {
    pub(super) fn admit(
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
        params: &McpToolCallParams,
        via_adaptive_runtime_gateway: bool,
    ) -> Result<Self, McpOutcome> {
        let auth = context.auth;
        let stateless_2026 = context.stateless_2026;
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
        let protocol_extension_admitted =
            stateless_2026 && runtime_tool_operator_extension_family(&params.name).is_some();
        if !context.exposure.allows(&params.name) {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                "Tool is unavailable on the configured MCP tool surface; refresh tools/list",
            )));
        }
        let direct_denied = !protocol_extension_admitted
            && !via_adaptive_runtime_gateway
            && (!context.exposure.is_direct(context.surface, &params.name)
                || (context.surface.is_cli_like()
                    && context.default_project.is_some()
                    && params.name == "list_projects"));
        if direct_denied {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("direct_route_denied");
                lc.dispatch_finished(false, Some(false), "direct_route_denied");
            }
            // A recovery hint must name a real, currently admitted route.
            let gateway_available = if context.surface.is_cli_like() {
                matches!(
                    crate::mcp::cli::default_project_route(
                        &params.name,
                        context
                            .exposure
                            .route(context.surface, &params.name, stateless_2026),
                        context.default_project.is_some(),
                    ),
                    crate::model_surface::SuggestedToolCallRoute::Gateway(_)
                )
            } else {
                mcp_adaptive_runtime_gateway_target_route(&params.name, stateless_2026)
                    == crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Gateway
            };
            let message = if !gateway_available {
                format!(
                    "tool '{}' is unavailable on the current MCP surface; refresh tools/list and select a current callable",
                    params.name
                )
            } else if !crate::tool_runtime::kernel::runtime_tool_scope_allows_discovery(
                auth,
                &params.name,
            ) {
                format!(
                    "tool '{}' is unavailable under the current authorization; check granted scopes and current tools/list",
                    params.name
                )
            } else {
                format!(
                    "tool '{}' is not directly callable on {}; use call_runtime_tool with its current canonical arguments and normal authorization",
                    params.name,
                    match context.surface {
                        crate::mcp::request_policy::McpSurface::Cli => "CLI",
                        crate::mcp::request_policy::McpSurface::ZxczV1 => "zxcz-v1",
                        crate::mcp::request_policy::McpSurface::Adaptive => "Adaptive Runtime",
                    }
                )
            };
            return Err(McpOutcome::BadRequest(rpc_error(id, -32602, message)));
        }

        let execution_only = context.surface.is_cli_like();
        Ok(Self {
            capabilities: ToolProtocolCapabilities {
                execution_only,
                preserve_canonical_result: context.surface
                    == crate::mcp::request_policy::McpSurface::ZxczV1,
                trace_diagnostics: stateless_2026,
            },
        })
    }
}
