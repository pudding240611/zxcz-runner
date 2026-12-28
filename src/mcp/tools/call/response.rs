//! Post-kernel MCP projection for `zxcz-v1`. Never dispatches or reinterprets arguments.
use super::*;
use crate::tool_runtime::kernel::ToolCallOutcome;

pub(super) struct RuntimeResponse {
    pub(super) surface: RuntimeSurface,
}

impl RuntimeResponse {
    pub(super) fn finish(
        self,
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
        tool_name: &str,
        outcome: ToolCallOutcome,
    ) -> McpOutcome {
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
        let model_ergonomics_out = &mut diagnostics.model_ergonomics_out;
        let correlation_out = &mut diagnostics.correlation_out;
        let canonical_result_out = &mut diagnostics.canonical_result_out;
        let model_ergonomics_completion = outcome.model_ergonomics;
        let mut canonical_result = outcome.canonical_result;
        if let Some(slot) = correlation_out.as_deref_mut() {
            *slot = outcome.correlation.clone();
        }
        let mut result = match outcome.error_status {
            Some(ToolCallErrorStatus::InsufficientScope {
                required_scope,
                description,
            }) => {
                if let (Some(slot), Some(completion)) = (
                    model_ergonomics_out.as_deref_mut(),
                    model_ergonomics_completion.as_ref(),
                ) {
                    *slot = Some(completion.record_for_pre_result_failure("insufficient_scope"));
                }
                return tool_scope_denied(
                    context,
                    lifecycle.as_deref(),
                    required_scope,
                    description,
                );
            }
            Some(ToolCallErrorStatus::InvalidArguments { message }) => {
                if let Some(lc) = lifecycle.as_deref() {
                    lc.dispatch_failed("invalid_arguments");
                    lc.dispatch_finished(false, Some(false), "invalid_arguments");
                }
                if let (Some(slot), Some(completion)) = (
                    model_ergonomics_out.as_deref_mut(),
                    model_ergonomics_completion.as_ref(),
                ) {
                    *slot = Some(completion.record_for_pre_result_failure("invalid_arguments"));
                }
                return McpOutcome::BadRequest(rpc_error(id, -32602, message));
            }
            None => outcome
                .result
                .expect("tool kernel outcome without error must include result"),
        };
        debug_assert_eq!(outcome.success, result.success);
        if tool_name == "read_tool_manifest" {
            project_mcp_model_manifest_defaults(&mut result);
            context.exposure.project_manifest(&mut result);
            crate::mcp::cli::project_manifest(&mut result, context.default_project.is_some());
            if let Some(canonical) = canonical_result.as_mut() {
                project_mcp_model_manifest_defaults(canonical);
                context.exposure.project_manifest(canonical);
                crate::mcp::cli::project_manifest(canonical, context.default_project.is_some());
            }
        }
        if let Some(slot) = canonical_result_out.as_deref_mut() {
            *slot = canonical_result;
        }
        project_tool_result_suggested_calls(tool_name, &mut result, &|target| {
            let route = context.exposure.route(target);
            crate::mcp::cli::default_project_route(target, route, context.default_project.is_some())
        });
        if let Some(lc) = lifecycle.as_deref() {
            let category = if result.success {
                "success"
            } else {
                "tool_error"
            };
            lc.dispatch_finished(true, Some(result.success), category);
        }
        let result = mcp_runtime_tool_result(result);
        let model_ergonomics = model_ergonomics_completion.as_ref().and_then(|completion| {
            result
                .get("structuredContent")
                .and_then(|structured| completion.record_for_structured_content(structured))
        });
        if let Some(slot) = model_ergonomics_out.as_deref_mut() {
            *slot = model_ergonomics;
        }
        McpOutcome::Ok(rpc_result(id, result))
    }
}
