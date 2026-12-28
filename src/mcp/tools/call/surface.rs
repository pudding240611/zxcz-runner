//! MCP surface admission for `zxcz-v1`. Supplies capabilities only; canonical
//! runtime authorization still follows.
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
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
        if !context.exposure.allows(&params.name) {
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                "Tool is unavailable on the configured MCP tool surface; refresh tools/list",
            )));
        }
        let direct_denied = !via_adaptive_runtime_gateway
            && (!context.exposure.is_direct(&params.name)
                || (context.default_project.is_some() && params.name == "list_projects"));
        if direct_denied {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("direct_route_denied");
                lc.dispatch_finished(false, Some(false), "direct_route_denied");
            }
            let gateway_available = matches!(
                crate::mcp::cli::default_project_route(
                    &params.name,
                    context.exposure.route(&params.name),
                    context.default_project.is_some(),
                ),
                crate::model_surface::SuggestedToolCallRoute::Gateway(_)
            );
            let message = if !gateway_available {
                format!(
                    "tool '{}' is unavailable on the zxcz-v1 MCP surface; refresh tools/list and select a current callable",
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
                    "tool '{}' is not directly callable on zxcz-v1; use call_runtime_tool with its current canonical arguments and normal authorization",
                    params.name
                )
            };
            return Err(McpOutcome::BadRequest(rpc_error(id, -32602, message)));
        }

        Ok(Self {
            capabilities: ToolProtocolCapabilities {
                execution_only: true,
                preserve_canonical_result: true,
                trace_diagnostics: false,
            },
        })
    }
}
