//! Exhaustive tool-family routing after the single governance chain.

use super::*;

impl AuthorizedDispatch<'_, '_> {
    pub(super) async fn execute(
        self,
        runtime: &ToolRuntime,
        correlation: &mut ToolCallCorrelation,
    ) -> ToolResult {
        let Self {
            call,
            context,
            project_resolution,
        } = self;
        let ToolCallContext { auth, .. } = context.caller;
        let protocol_capabilities = context.capabilities;
        match call {
            call @ (ToolCall::ListTools { .. }
            | ToolCall::ListRunners { .. }
            | ToolCall::RuntimeStatus { .. }
            | ToolCall::ReadToolTrace { .. }
            | ToolCall::ToolManifest { .. }) => {
                runtime
                    .dispatch_discovery_tool(
                        call,
                        auth,
                        protocol_capabilities,
                        context.discovery_tools.as_ref(),
                        correlation,
                    )
                    .await
            }

            call @ (ToolCall::RunnerConfigCheck { .. } | ToolCall::RunnerConfigReload { .. }) => {
                runtime.dispatch_runner_config_tool(call, auth).await
            }

            call @ (ToolCall::ResolveWorkspace { .. }
            | ToolCall::UnregisterProjects { .. }
            | ToolCall::ListProjects { .. }
            | ToolCall::RegisterProject { .. }
            | ToolCall::UnregisterProject { .. }
            | ToolCall::CreateProject { .. }) => runtime.dispatch_project_tool(call, auth).await,

            call @ (ToolCall::RunProcess { .. }
            | ToolCall::RunShell { .. }
            | ToolCall::ApplyPatch { .. }) => {
                runtime
                    .dispatch_execution_authorized(call, auth, project_resolution)
                    .await
            }

            call @ (ToolCall::DeleteProjectFiles { .. }
            | ToolCall::ReadFiles { .. }
            | ToolCall::ListProjectFiles { .. }
            | ToolCall::ProjectOverview { .. }
            | ToolCall::SearchProjectTexts { .. }
            | ToolCall::WriteProjectFile { .. }
            | ToolCall::ApplyTextEdits { .. }) => {
                runtime.dispatch_file_tool(call, project_resolution).await
            }

            call @ (ToolCall::GitRestorePaths { .. }
            | ToolCall::DiscardUntracked { .. }
            | ToolCall::GitStatus { .. }
            | ToolCall::ReviewChanges { .. }
            | ToolCall::GitLog { .. }
            | ToolCall::ReadGitBlob { .. }
            | ToolCall::ReadGitRefs { .. }
            | ToolCall::ShowChanges { .. }) => {
                runtime
                    .dispatch_git_tool(call, auth, project_resolution)
                    .await
            }

            ToolCall::FenceExecutionRequests { project, items } => {
                runtime.fence_execution_requests(project, items, auth).await
            }
            call @ (ToolCall::StopJob { .. }
            | ToolCall::ObserveJobs { .. }
            | ToolCall::ListJobs { .. }) => {
                runtime.dispatch_job_tool(call, auth, correlation).await
            }

            call @ ToolCall::WorkspaceHygieneCheck { .. } => {
                runtime.dispatch_hygiene_tool(call).await
            }
        }
    }
}
