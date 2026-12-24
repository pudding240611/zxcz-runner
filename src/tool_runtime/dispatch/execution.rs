//! Authorized execution routing; outer governance owns admission.

use super::*;

impl ToolRuntime {
    pub(super) async fn dispatch_execution_authorized(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
        ssh_resource: Option<&str>,
        validation_assertion_name: Option<&str>,
        project_resolution: Option<Result<ResolvedProject, ProjectResolverError>>,
        _structured_handoff_max_secs: Option<u64>,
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
                        let mut result = crate::tool_runtime::process::execution_project_rejected(error);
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
                self.dispatch_shell_tool(
                    call,
                    target,
                    ssh_resource,
                    validation_assertion_name,
                    auth,
                )
                .await
            }

            call @ ToolCall::ApplyPatch { .. } => self.dispatch_patch_tool(call).await,

            ToolCall::RunSkillResource {
                skill_id,
                path,
                expected_definition_revision,
                expected_package_revision,
                args,
                session_id,
                timeout_secs,
                sync_wait_secs,
                cwd,
                purpose,
                ..
            } => {
                let project = match project_resolution {
                    Some(Ok(project)) => project,
                    Some(Err(error)) => return error.into_tool_result(),
                    None => {
                        return ToolResult::err("run_skill_resource requires a resolved Project")
                    }
                };
                self.run_skill_resource(
                    &project,
                    skill_id,
                    path,
                    expected_definition_revision,
                    expected_package_revision,
                    args,
                    cwd,
                    timeout_secs,
                    sync_wait_secs,
                    purpose,
                    session_id,
                    auth,
                )
                .await
            }
            _ => ToolResult::err("tool does not belong to the execution dispatch family"),
        }
    }
}
