//! MCP surface admission for `zxcz-v1`. Supplies capabilities only; canonical
//! runtime authorization still follows.
//!
//! Anti-probing convergence (inspired by `stacklok/toolhive` Apache-2.0
//! `tool_filter.go`): every surface, route, hidden-tool, and unexposed-scope
//! rejection returns the exact same external JSON-RPC `-32602` `"tool not found"`
//! error while recording the fine-grained denial reason only in local server
//! diagnostics / action audit logs.
use super::*;

pub(super) const MCP_TOOL_NOT_FOUND_MESSAGE: &str = "tool not found";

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
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("surface_tool_unavailable");
                lc.dispatch_finished(false, Some(false), "surface_tool_unavailable");
            }
            tracing::debug!(
                tool = %params.name,
                reason = "surface_tool_unavailable",
                "MCP tool rejected with anti-probing tool-not-found response"
            );
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                MCP_TOOL_NOT_FOUND_MESSAGE,
            )));
        }
        let direct_denied = !via_adaptive_runtime_gateway
            && (!context.exposure.is_direct(&params.name)
                || (context.default_project.is_some() && params.name == "list_projects"));
        if direct_denied {
            let gateway_available = matches!(
                crate::mcp::cli::default_project_route(
                    &params.name,
                    context.exposure.route(&params.name),
                    context.default_project.is_some(),
                ),
                crate::model_surface::SuggestedToolCallRoute::Gateway(_)
            );
            let scope_allows = crate::tool_runtime::kernel::runtime_tool_scope_allows_discovery(
                auth,
                &params.name,
            );
            let local_detail = if !gateway_available {
                "surface_unavailable"
            } else if !scope_allows {
                "scope_denied"
            } else {
                "gateway_only"
            };
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("direct_route_denied");
                lc.dispatch_finished(false, Some(false), "direct_route_denied");
            }
            tracing::debug!(
                tool = %params.name,
                detail = local_detail,
                auth_kind = ?auth.map(|a| a.kind),
                "MCP direct tool rejected with anti-probing tool-not-found response"
            );
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                MCP_TOOL_NOT_FOUND_MESSAGE,
            )));
        }

        // Prevent probing hidden non-direct gateway tools for missing scopes or
        // AuthKind details when the caller lacks discovery scope for that tool.
        // Public direct tools (e.g. `run_shell`) still flow into canonical
        // kernel scope checks so tested public `insufficient_scope` contracts
        // remain preserved.
        if via_adaptive_runtime_gateway
            && !context.exposure.is_direct(&params.name)
            && !crate::tool_runtime::kernel::runtime_tool_scope_allows_discovery(auth, &params.name)
        {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("gateway_tool_scope_denied");
                lc.dispatch_finished(false, Some(false), "gateway_tool_scope_denied");
            }
            tracing::debug!(
                tool = %params.name,
                auth_kind = ?auth.map(|a| a.kind),
                "MCP hidden gateway tool rejected with anti-probing tool-not-found response"
            );
            return Err(McpOutcome::BadRequest(rpc_error(
                id,
                -32602,
                MCP_TOOL_NOT_FOUND_MESSAGE,
            )));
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
