//! Workspace activity attribution and runtime observation recording.

use super::*;

/// Snapshot of the activity-relevant request facts, captured before the
/// `ToolCall` is moved into execution.
pub(super) struct WorkspaceActivityContext {
    pub(super) tool: &'static str,
    pub(super) project: Option<String>,
    pub(super) client: Option<String>,
    pub(super) command: Option<String>,
    pub(super) paths: Vec<String>,
}

impl ToolRuntime {
    /// Everything the activity ledger needs from a call, captured before the
    /// call value is moved into execution. `None` for non-mutating tools.
    pub(super) fn capture_workspace_activity_context(
        call: &ToolCall,
        resolved_project: Option<&str>,
    ) -> Option<WorkspaceActivityContext> {
        let tool = call.tool_name();
        let mutating = crate::tool_runtime::tool_definition::runtime_tool_is_write_like(tool)
            || crate::tool_runtime::tool_definition::runtime_tool_is_shell_like(tool);
        if !mutating {
            return None;
        }
        let sanitized = call.session_log_arguments();
        let project = resolved_project.or_else(|| call.project());
        Some(WorkspaceActivityContext {
            tool,
            project: project.map(str::to_string),
            client: project
                .and_then(crate::tool_runtime::activity::runner_client_from_project)
                .map(str::to_string),
            command: match call {
                ToolCall::RunProcess {
                    executable, args, ..
                } => Some(crate::runner_http::process_preview(
                    executable,
                    args.iter().map(String::as_str),
                )),
                _ => call.command_text().map(str::to_string),
            },
            paths: crate::tool_runtime::activity::paths_from_sanitized_arguments(&sanitized, 16),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_dispatch_activity(
        &self,
        result: &ToolResult,
        tool_name: &'static str,
        activity_context: Option<WorkspaceActivityContext>,
        activity_project: &Option<String>,
        session_id: &Option<String>,
        auth: Option<&AuthContext>,
        transport: ToolTransport,
    ) {
        if let Some(context) = activity_context {
            self.activity
                .record(crate::tool_runtime::activity::ActivityRecord {
                    tool: context.tool,
                    project: context.project.as_deref(),
                    surface: transport.as_str(),
                    client: context.client.as_deref(),
                    success: result.success,
                    session_id: session_id.as_deref(),
                    command: context.command.as_deref(),
                    paths: context.paths,
                    error_summary: result.error.as_deref(),
                    scope: crate::tool_runtime::activity::activity_scope_from_auth(auth),
                });
        }
        if result.success
            && webcodex_tool_contracts::runtime_tool_activity_interaction(tool_name).is_meaningful()
        {
            if let Ok((principal_kind, principal_id)) =
                crate::tool_runtime::runtime_observation_principal(auth)
            {
                self.observations.record_successful_tool_call(
                    crate::tool_runtime::observations::ToolCallObservation {
                        principal_kind,
                        principal_id,
                        project: activity_project.clone(),
                        surface: transport.as_str().to_string(),
                        session_id: session_id.clone(),
                        tool: tool_name.to_string(),
                        observed_at: chrono::Utc::now().timestamp(),
                    },
                );
            }
        }
    }
}
