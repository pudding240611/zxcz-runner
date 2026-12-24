//! Canonical ToolRuntime kernel entry: admission, parsing, dispatch, and
//! post-execution response projection.

use super::model_ergonomics_telemetry::{ModelErgonomicsCompletion, ModelErgonomicsTimer};
use super::{ToolCall, ToolCallCorrelation, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use serde_json::Value;

mod admission;
mod postprocess;
mod recording;

pub(crate) use admission::{check_runtime_tool_scope, runtime_tool_scope_allows_discovery};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolTransport {
    Api,
    Mcp,
}

impl ToolTransport {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ToolCallContext<'a> {
    pub(crate) transport: ToolTransport,
    pub(crate) auth: Option<&'a AuthContext>,
    pub(crate) window: Option<&'a crate::client_window::ClientWindow>,
}

#[derive(Debug, Clone)]
pub(crate) struct ToolCallRequest {
    pub(crate) tool_name: String,
    pub(crate) arguments: Value,
}

/// Protocol metadata already parsed and provenance-bound by the adapter.
/// None of these fields are concrete tool business arguments or execution
/// authority.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ToolInvocationMetadata {
    /// Explicit presentation request; never dispatch or continuation authority.
    pub(crate) compact_execution: bool,
    /// Adapter-selected discovery subset, bounded by the static registry. This
    /// only narrows catalog visibility; dispatch never consults it for authority.
    pub(crate) discovery_tools: Option<std::collections::BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ToolProtocolCapabilities {
    /// Caller owns workflow/context. Skip optional continuity enrichment; never
    /// changes authorization, canonical evidence, execution or Job recovery.
    pub(crate) execution_only: bool,
    /// Preserve the pre-sparsification canonical ToolResult alongside the
    /// model-projected result for structured protocol surfaces (e.g. zxcz-v1).
    pub(crate) preserve_canonical_result: bool,
    /// Protocol-surface support for privileged forensic trace retrieval. Caller
    /// authority is still derived only from the canonical ToolDefinition.
    pub(crate) trace_diagnostics: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ToolCallErrorStatus {
    InvalidArguments {
        message: String,
    },
    InsufficientScope {
        required_scope: Option<&'static str>,
        description: String,
    },
}

#[derive(Debug)]
pub(crate) struct ToolCallOutcome {
    pub(crate) success: bool,
    pub(crate) result: Option<ToolResult>,
    /// Pre-sparsification canonical ToolResult captured when requested by
    /// `ToolProtocolCapabilities::preserve_canonical_result`.
    pub(crate) canonical_result: Option<ToolResult>,
    pub(crate) error_status: Option<ToolCallErrorStatus>,
    pub(crate) project: Option<String>,
    pub(crate) model_ergonomics: Option<ModelErgonomicsCompletion>,
    /// Existing privacy-safe audit projection captured before model compaction.
    /// Never serialized into ToolResult or interpreted as execution authority.
    pub(crate) canonical_audit_output: Option<Value>,
    /// Canonical pre-model-projection state-change truth for request-local
    /// internal effect accounting.
    #[allow(dead_code)]
    pub(crate) canonical_state_changed: Option<bool>,
    /// Trusted internal correlation evidence for ActionAudit.
    pub(crate) correlation: ToolCallCorrelation,
}

impl ToolCallOutcome {
    fn rejected(error_status: ToolCallErrorStatus) -> Self {
        Self {
            error_status: Some(error_status),
            ..Self::rejected_without_result()
        }
    }

    fn rejected_without_result() -> Self {
        Self {
            success: false,
            result: None,
            canonical_result: None,
            error_status: None,
            project: None,
            model_ergonomics: None,
            canonical_audit_output: None,
            canonical_state_changed: None,
            correlation: Default::default(),
        }
    }
}

impl ToolRuntime {
    pub(crate) fn call_tool_with_context<'a>(
        &'a self,
        request: ToolCallRequest,
        context: ToolCallContext<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolCallOutcome> + Send + 'a>> {
        Box::pin(async move {
            self.call_tool_with_protocol_capabilities(
                request,
                context,
                ToolProtocolCapabilities::default(),
            )
            .await
        })
    }

    pub(crate) async fn call_tool_with_protocol_capabilities(
        &self,
        request: ToolCallRequest,
        context: ToolCallContext<'_>,
        capabilities: ToolProtocolCapabilities,
    ) -> ToolCallOutcome {
        self.call_tool_with_invocation_metadata(
            request,
            context,
            ToolInvocationMetadata::default(),
            capabilities,
        )
        .await
    }

    pub(crate) fn call_tool_with_invocation_metadata<'a>(
        &'a self,
        request: ToolCallRequest,
        context: ToolCallContext<'a>,
        invocation_metadata: ToolInvocationMetadata,
        capabilities: ToolProtocolCapabilities,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolCallOutcome> + Send + 'a>> {
        self.call_tool_with_invocation_metadata_and_return_timing(
            request,
            context,
            invocation_metadata,
            capabilities,
            super::return_timing::ToolReturnTimingPolicy::unconstrained(),
        )
    }

    pub(crate) fn call_tool_with_invocation_metadata_and_return_timing<'a>(
        &'a self,
        request: ToolCallRequest,
        context: ToolCallContext<'a>,
        invocation_metadata: ToolInvocationMetadata,
        capabilities: ToolProtocolCapabilities,
        return_timing: super::return_timing::ToolReturnTimingPolicy,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ToolCallOutcome> + Send + 'a>> {
        Box::pin(async move {
            let mut telemetry =
                ModelErgonomicsTimer::start_with_arguments(&request.tool_name, &request.arguments);
            let tool_name = request.tool_name.clone();
            let mut outcome = self
                .call_tool_with_context_inner(
                    request,
                    context,
                    invocation_metadata,
                    capabilities,
                    return_timing,
                    &mut telemetry,
                )
                .await;
            outcome.model_ergonomics = telemetry.map(ModelErgonomicsTimer::finish);
            if let (Some(completion), Some(result)) =
                (&mut outcome.model_ergonomics, &outcome.result)
            {
                completion.job_convergence = self.job_convergence_record(
                    &tool_name,
                    result,
                    &outcome.correlation,
                    context.auth,
                    context.window,
                );
            }
            outcome
        })
    }

    async fn call_tool_with_context_inner(
        &self,
        request: ToolCallRequest,
        context: ToolCallContext<'_>,
        invocation_metadata: ToolInvocationMetadata,
        capabilities: ToolProtocolCapabilities,
        return_timing: super::return_timing::ToolReturnTimingPolicy,
        telemetry: &mut Option<ModelErgonomicsTimer>,
    ) -> ToolCallOutcome {
        // Admit before any tool-specific await or side effect.
        let _maintenance_permit = match self.runner_registry.admit_runtime_call().await {
            Ok(permit) => permit,
            Err(message) => {
                return ToolCallOutcome::rejected(ToolCallErrorStatus::InvalidArguments {
                    message: message.to_string(),
                })
            }
        };
        if let Err(outcome) =
            admission::check_protocol_capabilities(&request.tool_name, capabilities)
        {
            return outcome;
        }
        let recording::PreparedInvocation {
            call,
            input_normalization,
            expectation,
        } = match recording::PreparedInvocation::prepare(&request, context) {
            Ok(prepared) => prepared,
            Err(outcome) => return outcome,
        };

        let project = tool_project(&call);
        if let Some(telemetry) = telemetry.as_mut() {
            telemetry.capture_admitted_call(&call);
        }
        let execution_started = std::time::Instant::now();
        let (mut result, result_projection, correlation) = self
            .dispatch_canonical(
                call,
                super::dispatch::DispatchContext {
                    capabilities,
                    discovery_tools: invocation_metadata.discovery_tools.clone(),
                    return_timing,
                    expectation,
                    ..super::dispatch::DispatchContext::new(context)
                },
            )
            .await;
        crate::tool_request_trace::record_phase_latency(
            "canonical_execution",
            execution_started,
            if result.success {
                "completed"
            } else {
                "failed"
            },
        );
        if result.success {
            if let Some(code) = input_normalization {
                result.output["input_normalization"] =
                    serde_json::json!({"code": code, "hint": code.model_hint()});
            }
        }
        let canonical_state_changed = result.output.get("state_changed").and_then(Value::as_bool);
        let postprocess::PostRecordResult {
            result,
            canonical_result,
            canonical_audit_output,
        } = postprocess::PostRecordResponse {
            compact_execution: invocation_metadata.compact_execution,
            tool_name: &request.tool_name,
            context,
            capabilities,
        }
        .finish(self, result, result_projection, telemetry.as_mut());
        ToolCallOutcome {
            success: result.success,
            result: Some(result),
            canonical_result,
            error_status: None,
            project,
            model_ergonomics: None,
            canonical_audit_output,
            canonical_state_changed,
            correlation,
        }
    }
}

fn tool_project(call: &ToolCall) -> Option<String> {
    call.project().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthContext, AuthKind};
    use serde_json::json;

    fn test_runtime() -> ToolRuntime {
        ToolRuntime::new_for_tests()
    }

    fn scoped_pat(scopes: &[&str]) -> AuthContext {
        AuthContext {
            user_id: Some("u".to_string()),
            username: Some("alice".to_string()),
            role: Some("user".to_string()),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            token_kind: Some("user".to_string()),
            ..AuthContext::new(AuthKind::ApiToken)
        }
    }

    #[tokio::test]
    async fn tool_kernel_executes_read_tool_and_rejects_invalid_arguments() {
        let runtime = test_runtime();
        let ok = runtime
            .call_tool_with_context(
                ToolCallRequest {
                    tool_name: "list_projects".to_string(),
                    arguments: json!({}),
                },
                ToolCallContext {
                    transport: ToolTransport::Api,
                    auth: None,
                    window: None,
                },
            )
            .await;
        assert!(ok.success);
        assert!(ok.error_status.is_none());

        let bad = runtime
            .call_tool_with_context(
                ToolCallRequest {
                    tool_name: "read_files".to_string(),
                    arguments: json!({"project": "demo"}),
                },
                ToolCallContext {
                    transport: ToolTransport::Mcp,
                    auth: None,
                    window: None,
                },
            )
            .await;
        assert!(!bad.success);
        assert!(matches!(
            bad.error_status,
            Some(ToolCallErrorStatus::InvalidArguments { .. })
        ));
    }

    #[test]
    fn unknown_tool_uses_unknown_scope_policy() {
        let runtime_read = scoped_pat(&[crate::auth::SCOPE_RUNTIME_READ]);
        assert!(check_runtime_tool_scope(Some(&runtime_read), "definitely_unknown_tool").is_err());
        assert!(check_runtime_tool_scope(Some(&runtime_read), "get_runtime_status").is_ok());
    }
}
