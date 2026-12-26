//! Runtime tool dispatch and permission guard flow.

use super::edit_tool_telemetry;
use super::kernel::{ToolCallContext, ToolProtocolCapabilities, ToolTransport};
use super::result_projection::ModelFacingProjectionPlan;
use super::return_timing::ToolReturnTimingPolicy;
use super::{permissions, ToolCall, ToolCallCorrelation, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use crate::tool_runtime::project_resolution::{ProjectResolverError, ResolvedProject};
use crate::tool_runtime::tool_audit::ToolCallAuditProjection;
use serde_json::Value;

mod execution;
mod governance;
mod observations;
mod preflight;

pub(super) use preflight::decorate_structured_execution_prestart_denial;
use preflight::{canonical_execution_project_binding, CanonicalProjectOutput};

/// Request metadata carried intact from the adapter through governance.
pub(crate) struct DispatchContext<'a> {
    pub(crate) caller: ToolCallContext<'a>,
    pub(crate) capabilities: ToolProtocolCapabilities,
    pub(crate) discovery_tools: Option<std::collections::BTreeSet<String>>,
    pub(crate) return_timing: ToolReturnTimingPolicy,
    pub(crate) expectation: super::process::RunProcessExpectation,
}

impl<'a> DispatchContext<'a> {
    pub(crate) fn new(caller: ToolCallContext<'a>) -> Self {
        Self {
            caller,
            capabilities: Default::default(),
            discovery_tools: None,
            return_timing: ToolReturnTimingPolicy::unconstrained(),
            expectation: Default::default(),
        }
    }

    pub(crate) fn internal(
        auth: Option<&'a AuthContext>,
        transport: ToolTransport,
        window: Option<&'a crate::client_window::ClientWindow>,
    ) -> Self {
        Self::new(ToolCallContext {
            auth,
            transport,
            window,
        })
    }
}

impl ToolRuntime {
    /// No-auth convenience for local-executor tests. Runner-backed tools still
    /// require the owner context supplied by `dispatch_with_auth`.
    #[cfg(test)]
    pub async fn dispatch(&self, call: ToolCall) -> ToolResult {
        self.dispatch_with_auth(call, None).await
    }

    /// Keep the canonical dispatch future on the heap at the public boundary.
    pub fn dispatch_with_auth<'a>(
        &'a self,
        call: ToolCall,
        auth: Option<&'a AuthContext>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolResult> + Send + 'a>> {
        Box::pin(async move {
            self.dispatch_with_context(
                call,
                DispatchContext::internal(auth, ToolTransport::Api, None),
            )
            .await
        })
    }

    pub(crate) async fn dispatch_with_context(
        &self,
        call: ToolCall,
        context: DispatchContext<'_>,
    ) -> ToolResult {
        let (mut result, projection, _) = self.dispatch_canonical(call, context).await;
        projection.project(&mut result);
        result
    }

    /// Return canonical evidence and a one-shot model projection. The Kernel
    /// records the evidence before consuming the projection.
    pub(super) async fn dispatch_canonical(
        &self,
        call: ToolCall,
        mut context: DispatchContext<'_>,
    ) -> (ToolResult, ModelFacingProjectionPlan, ToolCallCorrelation) {
        let transport = context.caller.transport;
        let mut result_projection = ModelFacingProjectionPlan::capture(&call);
        let immediate_tool_name = call.tool_name();
        let admission_req_id = match &call {
            ToolCall::RunShell {
                client_request_id, ..
            }
            | ToolCall::RunProcess {
                client_request_id, ..
            } => client_request_id.clone(),
            _ => None,
        };
        let mut correlation = ToolCallCorrelation::default();
        // Edit usage telemetry retains only fixed safe classifications. For
        // apply_patch it captures the requested matching enum before the call is
        // moved, never the patch/path/content arguments.
        let mut edit_usage = edit_tool_telemetry::start_edit_tool_usage_for_call(&call);
        let mut result = self
            .govern_dispatch(call, &mut context, &mut correlation, &mut result_projection)
            .await;
        if matches!(immediate_tool_name, "run_shell" | "run_process")
            && result.output.get("current_admission_seq").is_none()
        {
            super::execution_admissions::annotate_execution_lifecycle_and_admission(
                &mut result,
                admission_req_id.as_deref(),
                self.current_execution_admission_seq(),
            );
        } else if immediate_tool_name == "fence_execution_requests"
            && result.output.get("current_admission_seq").is_none()
        {
            if !result.output.is_object() {
                result.output = serde_json::json!({});
            }
            if let Some(map) = result.output.as_object_mut() {
                map.insert(
                    "current_admission_seq".to_string(),
                    serde_json::json!(self.current_execution_admission_seq()),
                );
            }
        }
        super::mcp_timing::normalize_result_timing(&mut result, transport, self.mcp_host_policy);
        if let Some(guard) = edit_usage.as_mut() {
            guard.finish_with_result(&result);
        }
        (result, result_projection, correlation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_execution_binding_preserves_specialized_selector_semantics() {
        let mut shell = ToolCall::RunShell {
            login: false,
            project: "~p7".to_string(),
            command: "true".to_string(),
            session_id: None,
            timeout_secs: None,
            sync_wait_secs: None,
            cwd: None,
            purpose: None,
            shell: None,
            client_request_id: None,
            sent_after_seq: None,
        };
        // Shell execution receives the authorized ResolvedProject directly.
        assert!(canonical_execution_project_binding(&mut shell).is_none());
        assert_eq!(shell.project(), Some("~p7"));

        let mut hygiene = ToolCall::WorkspaceHygieneCheck {
            project: "~p7".to_string(),
            max_findings: None,
            include_tracked: None,
            session_id: None,
        };
        let (_, hygiene_output) = canonical_execution_project_binding(&mut hygiene).unwrap();
        assert_eq!(hygiene_output, CanonicalProjectOutput::Requested);

        let mut show_changes = ToolCall::ShowChanges {
            project: "~p7".to_string(),
            sub_repo: None,
            session_id: None,
            include_diff: Some(false),
            max_hunks: None,
            max_hunk_lines: None,
            session_event_limit: None,
        };
        let (_, show_changes_output) =
            canonical_execution_project_binding(&mut show_changes).unwrap();
        assert_eq!(show_changes_output, CanonicalProjectOutput::Requested);
    }
}
