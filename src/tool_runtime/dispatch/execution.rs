//! Authorized execution routing; outer governance owns admission.

use super::*;

impl ToolRuntime {
    pub(super) async fn dispatch_execution_authorized(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
        project_resolution: Option<Result<ResolvedProject, ProjectResolverError>>,
    ) -> ToolResult {
        match call {
            call @ (ToolCall::RunProcess { .. } | ToolCall::RunShell { .. }) => {
                let target = match project_resolution {
                    Some(Ok(target)) => target,
                    Some(Err(error)) => {
                        let req_id = match &call {
                            ToolCall::RunProcess {
                                client_request_id, ..
                            }
                            | ToolCall::RunShell {
                                client_request_id, ..
                            } => client_request_id.as_deref(),
                            _ => None,
                        };
                        let mut result =
                            crate::tool_runtime::process::execution_project_rejected(error);
                        crate::tool_runtime::execution_admissions::annotate_execution_lifecycle_and_admission(
                            &mut result,
                            req_id,
                            self.current_execution_admission_seq(),
                        );
                        return result;
                    }
                    None => {
                        let req_id = match &call {
                            ToolCall::RunProcess {
                                client_request_id, ..
                            }
                            | ToolCall::RunShell {
                                client_request_id, ..
                            } => client_request_id.as_deref(),
                            _ => None,
                        };
                        let mut result = ToolResult::err("execution requires a resolved Project");
                        crate::tool_runtime::execution_admissions::annotate_execution_lifecycle_and_admission(
                            &mut result,
                            req_id,
                            self.current_execution_admission_seq(),
                        );
                        return result;
                    }
                };
                self.dispatch_shell_tool(call, target, None, None, auth)
                    .await
            }

            call @ ToolCall::ApplyPatch { .. } => self.dispatch_patch_tool(call).await,

            _ => ToolResult::err("tool does not belong to the execution dispatch family"),
        }
    }
}
