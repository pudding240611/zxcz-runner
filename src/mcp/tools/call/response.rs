//! Post-kernel MCP projection. This stage never dispatches or reinterprets arguments.
use super::*;
use crate::tool_runtime::kernel::ToolCallOutcome;
use crate::tool_runtime::model_ergonomics_telemetry::invocation::InvocationFacts;

pub(super) struct RuntimeResponse {
    pub(super) surface: RuntimeSurface,
    pub(super) result_presentation: McpToolResultPresentation,
    pub(super) invocation_facts: InvocationFacts,
}

impl RuntimeResponse {
    pub(super) fn finish(
        self,
        context: &CallContext<'_>,
        diagnostics: &mut CallDiagnostics<'_>,
        tool_name: &str,
        compact_execution: bool,
        outcome: ToolCallOutcome,
    ) -> McpOutcome {
        let Self {
            surface: _,
            result_presentation,
            invocation_facts,
        } = self;
        let stateless_2026 = context.stateless_2026;
        let app_enabled = context.app_enabled;
        let id = context.id.clone();
        let lifecycle = &mut diagnostics.lifecycle;
        let model_ergonomics_out = &mut diagnostics.model_ergonomics_out;
        let correlation_out = &mut diagnostics.correlation_out;
        let canonical_result_out = &mut diagnostics.canonical_result_out;
        let mut model_ergonomics_completion = outcome.model_ergonomics;
        let mut canonical_result = outcome.canonical_result;
        if stateless_2026 {
            if let Some(completion) = model_ergonomics_completion.as_mut() {
                completion.invocation = invocation_facts;
            }
        }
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
            project_mcp_model_manifest_defaults(
                &mut result,
                stateless_2026 && !context.surface.is_cli_like(),
            );
            context
                .exposure
                .project_manifest(&mut result, context.surface, stateless_2026);
            if context.surface.is_cli_like() {
                crate::mcp::cli::project_manifest(&mut result, context.default_project.is_some());
            }
            if let Some(canonical) = canonical_result.as_mut() {
                project_mcp_model_manifest_defaults(
                    canonical,
                    stateless_2026 && !context.surface.is_cli_like(),
                );
                context
                    .exposure
                    .project_manifest(canonical, context.surface, stateless_2026);
                if context.surface.is_cli_like() {
                    crate::mcp::cli::project_manifest(canonical, context.default_project.is_some());
                }
            }
        }
        if let Some(slot) = canonical_result_out.as_deref_mut() {
            *slot = canonical_result;
        }
        project_tool_result_suggested_calls(tool_name, &mut result, &|target| {
            let route = context
                .exposure
                .route(context.surface, target, stateless_2026);
            if context.surface.is_cli_like() {
                crate::mcp::cli::default_project_route(
                    target,
                    route,
                    context.default_project.is_some(),
                )
            } else {
                route
            }
        });
        // App display consumes the existing observation shape before the Host view
        // separates details. Keep only its bounded projection, not another log copy.
        let compact_app_presentation = (compact_execution && app_enabled)
            .then(|| presentation::result_app_presentation(tool_name, &result.output))
            .flatten();
        if compact_execution {
            crate::mcp::execution_control::project_result(&mut result);
        }
        if let Some(lc) = lifecycle.as_deref() {
            // Protocol layer produced a JSON-RPC result (not -32xxx).
            // Canonical tool success is independent of the MCP presentation signal.
            let category = if result.success {
                "success"
            } else {
                "tool_error"
            };
            if result.success {
                lc.dispatch_finished(true, Some(true), category);
            } else {
                lc.dispatch_finished(true, Some(false), category);
            }
        }
        let mut result =
            mcp_runtime_tool_result_fallback(result, context.text_json_compat, result_presentation);
        if app_enabled {
            if compact_execution {
                if let Some(projection) = compact_app_presentation {
                    presentation::attach_presentation(&mut result, projection);
                }
            } else {
                presentation::attach_result_app_presentation(tool_name, &mut result);
            }
        }
        let model_ergonomics = model_ergonomics_completion.as_ref().and_then(|completion| {
            result
                .get("structuredContent")
                .and_then(|structured| completion.record_for_structured_content(structured))
        });
        if let Some(slot) = model_ergonomics_out.as_deref_mut() {
            *slot = model_ergonomics;
        }
        McpOutcome::Ok(rpc_result(
            id,
            if stateless_2026 {
                mcp_stateless_result(result, false)
            } else {
                result
            },
        ))
    }
}
