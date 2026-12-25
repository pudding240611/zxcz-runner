//! Post-execution response finalization for the Kernel path.
//!
//! Capture privacy-safe canonical evidence first, preserve the pre-sparsification
//! canonical ToolResult when requested (`zxcz-v1`), then consume the request's
//! projection plan once.

use super::{ToolCallContext, ToolProtocolCapabilities};
use crate::tool_runtime::model_ergonomics_telemetry::ModelErgonomicsTimer;
use crate::tool_runtime::result_projection::ModelFacingProjectionPlan;
use crate::tool_runtime::tool_audit::session_log_result_for_tool;
use crate::tool_runtime::{ToolResult, ToolRuntime};
use serde_json::Value;

pub(super) struct PostRecordResponse<'a> {
    pub compact_execution: bool,
    pub tool_name: &'a str,
    pub context: ToolCallContext<'a>,
    pub capabilities: ToolProtocolCapabilities,
}

/// Keep canonical audit evidence separate from the model result by construction.
pub(super) struct PostRecordResult {
    pub result: ToolResult,
    pub canonical_result: Option<ToolResult>,
    pub canonical_audit_output: Option<Value>,
}

impl PostRecordResponse<'_> {
    pub(super) fn finish(
        self,
        runtime: &ToolRuntime,
        mut result: ToolResult,
        plan: ModelFacingProjectionPlan,
        telemetry: Option<&mut ModelErgonomicsTimer>,
    ) -> PostRecordResult {
        if let Some(telemetry) = telemetry {
            telemetry.capture_canonical_result(&result);
        }
        crate::tool_request_trace::capture_execution_evidence(self.tool_name, &result.output);
        let canonical_audit_output = canonical_audit_output(self.tool_name, &result.output);
        let execution_control = self
            .compact_execution
            .then(|| {
                crate::tool_runtime::execution_control::ExecutionControlProjection::capture(
                    self.tool_name,
                    &result,
                )
            })
            .flatten();
        if matches!(
            self.tool_name,
            "run_shell" | "run_process" | "fence_execution_requests"
        ) && result.output.get("current_admission_seq").is_none()
        {
            if !result.output.is_object() {
                result.output = serde_json::json!({});
            }
            if let Some(map) = result.output.as_object_mut() {
                map.insert(
                    "current_admission_seq".to_string(),
                    serde_json::json!(runtime.current_execution_admission_seq()),
                );
            }
        }
        let canonical_result = if self.capabilities.preserve_canonical_result {
            let mut output = result.output.clone();
            if let Some(map) = output.as_object_mut() {
                map.remove("permission");
                map.remove("session_recorded");
                map.remove("session_event_id");
            }
            Some(ToolResult {
                success: result.success,
                output,
                error: result.error.clone(),
            })
        } else {
            None
        };
        plan.project(&mut result);
        if self.tool_name == "read_tool_manifest" {
            crate::tool_runtime::surface::sparsify_tool_manifest_model_result(&mut result);
        }
        crate::tool_runtime::result_projection::sparsify_failure_model_result_metadata(
            self.tool_name,
            &mut result,
        );
        if !result.success
            && self.tool_name != "read_tool_trace"
            && self.capabilities.trace_diagnostics
            && self
                .context
                .auth
                .is_some_and(|auth| auth.has_scope(crate::auth::SCOPE_ADMIN))
        {
            if let (Some(trace_ref), Some(output)) = (
                crate::tool_request_trace::current_full_trace_ref(),
                result.output.as_object_mut(),
            ) {
                output.insert("trace_ref".to_string(), Value::String(trace_ref));
            }
        }
        crate::tool_runtime::result_projection::sparsify_success_model_result_metadata(
            self.tool_name,
            &mut result,
        );
        if self.tool_name == "observe_jobs" {
            crate::tool_runtime::observe_jobs::sparsify_observe_jobs_model_result(&mut result);
        }
        if let Some(projection) = execution_control {
            projection.project(&mut result);
        }
        PostRecordResult {
            result,
            canonical_result,
            canonical_audit_output,
        }
    }
}

fn canonical_audit_output(tool_name: &str, output: &Value) -> Option<Value> {
    use webcodex_tool_contracts::{ToolAuditExecutionDetail, ToolAuditResultPolicy};

    let policy = webcodex_tool_contracts::lookup_tool_definition(tool_name)?.audit_policy();
    match policy.result {
        ToolAuditResultPolicy::Fields(_) | ToolAuditResultPolicy::Semantic(_) => {
            Some(session_log_result_for_tool(tool_name, output))
        }
        ToolAuditResultPolicy::CanonicalLedgerEvidence
            if policy.execution.detail != ToolAuditExecutionDetail::Omit =>
        {
            Some(
                crate::tool_runtime::tool_audit::canonical_execution_audit_result_for_tool(
                    tool_name, output,
                ),
            )
        }
        ToolAuditResultPolicy::CanonicalLedgerEvidence
            if matches!(
                tool_name,
                "edit_project_files" | "read_files" | "search_project_texts" | "observe_jobs"
            ) =>
        {
            Some(session_log_result_for_tool(tool_name, output))
        }
        ToolAuditResultPolicy::CanonicalLedgerEvidence => None,
    }
}

#[cfg(test)]
mod tests;
