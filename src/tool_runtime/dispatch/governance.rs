//! Ordered scope/authority/permission guards and canonical execution provenance.

use super::*;

#[path = "routing.rs"]
mod routing;

/// Only governance can construct an operation after its ordered guards and
/// canonical target binding. Domain handlers retain their own safety checks;
/// routing cannot accept independently assembled authority parameters.
struct AuthorizedDispatch<'a, 'caller> {
    call: ToolCall,
    context: &'a DispatchContext<'caller>,
    project_resolution: Option<Result<ResolvedProject, ProjectResolverError>>,
}

fn defers_root_probe_for_git_preflight(call: &ToolCall) -> bool {
    matches!(
        call,
        ToolCall::GitStatus {
            sub_repo: Some(_),
            ..
        } | ToolCall::GitLog {
            sub_repo: Some(_),
            ..
        } | ToolCall::GitLog {
            continuation: Some(_),
            ..
        } | ToolCall::ReadGitBlob {
            sub_repo: Some(_),
            ..
        } | ToolCall::ReadGitRefs {
            sub_repo: Some(_),
            ..
        } | ToolCall::ReadGitRefs {
            prefix: Some(_),
            ..
        } | ToolCall::ReadGitRefs { query: Some(_), .. }
            | ToolCall::ReviewChanges {
                sub_repo: Some(_),
                ..
            }
            | ToolCall::ShowChanges {
                sub_repo: Some(_),
                ..
            }
            | ToolCall::ReadFiles {
                sub_repo: Some(_),
                ..
            }
    )
}

fn preflight_git_sub_repo_or_log_continuation(
    call: &ToolCall,
    resolved_project: Option<&ResolvedProject>,
) -> Option<ToolResult> {
    let sub_repo_raw = match call {
        ToolCall::GitStatus { sub_repo, .. }
        | ToolCall::GitLog { sub_repo, .. }
        | ToolCall::ReadGitBlob { sub_repo, .. }
        | ToolCall::ReadGitRefs { sub_repo, .. }
        | ToolCall::ReviewChanges { sub_repo, .. }
        | ToolCall::ShowChanges { sub_repo, .. }
        | ToolCall::ReadFiles { sub_repo, .. } => sub_repo.as_deref(),
        _ => return None,
    };
    let normalized_sub_repo = match sub_repo_raw {
        Some(raw) => {
            match crate::tool_runtime::git::show_changes::validate_sub_repo_for_git_target(raw) {
                Ok(norm) => Some(norm),
                Err(err) => {
                    return Some(if let ToolCall::ReviewChanges { project, .. } = call {
                        crate::tool_runtime::review_changes::review_changes_failure(
                            project,
                            err.reason_code(),
                        )
                    } else {
                        err.into_tool_result()
                    });
                }
            }
        }
        None => None,
    };
    if let ToolCall::ReadGitRefs {
        project,
        prefix,
        query,
        ..
    } = call
    {
        if let Err(reason) = prefix
            .as_deref()
            .map(crate::tool_runtime::git::refs::validate_git_ref_prefix)
            .transpose()
            .and_then(|_| {
                query
                    .as_deref()
                    .map(crate::tool_runtime::git::refs::validate_git_ref_query)
                    .transpose()
            })
        {
            return Some(crate::tool_runtime::git::refs::refs_error(
                project, None, reason,
            ));
        }
        return None;
    }
    let ToolCall::GitLog {
        project,
        head_commit,
        skip,
        first_parent,
        continuation,
        ..
    } = call
    else {
        return None;
    };
    let first_parent = first_parent.unwrap_or(false);
    let normalized_head = match head_commit.as_deref() {
        Some(value) => match crate::tool_runtime::git_committed::normalize_exact_commit_id(value) {
            Ok(norm) => Some(norm),
            Err(reason) => {
                return Some(ToolResult::err_with_output(
                    format!("read_git_log failed: {reason}"),
                    serde_json::json!({
                        "project": project,
                        "error_kind": reason,
                        "state_changed": false,
                    }),
                ));
            }
        },
        None => None,
    };
    let resolved = resolved_project?;
    let skip = crate::tool_runtime::git::log::normalize_git_log_skip(*skip);
    if let Some(token) = continuation.as_deref() {
        if let Err(reason) = crate::tool_runtime::git::log::validate_git_log_continuation(
            token,
            &resolved.resolved_id,
            normalized_sub_repo.as_deref(),
            normalized_head.as_deref(),
            first_parent,
        ) {
            return Some(ToolResult::err_with_output(
                format!("read_git_log failed: {reason}"),
                serde_json::json!({
                    "project": project,
                    "sub_repo": normalized_sub_repo,
                    "error_kind": reason,
                    "state_changed": false,
                }),
            ));
        }
    } else if normalized_sub_repo.is_some() && normalized_head.is_some() && skip > 0 {
        return Some(ToolResult::err_with_output(
            "read_git_log failed: continuation_mismatch",
            serde_json::json!({
                "project": project,
                "sub_repo": normalized_sub_repo,
                "error_kind": "continuation_mismatch",
                "state_changed": false,
            }),
        ));
    }
    None
}

impl ToolRuntime {
    pub(super) async fn govern_dispatch(
        &self,
        mut call: ToolCall,
        context: &mut DispatchContext<'_>,
        correlation: &mut ToolCallCorrelation,
        result_projection: &mut ModelFacingProjectionPlan,
    ) -> ToolResult {
        let ToolCallContext {
            auth, transport, ..
        } = context.caller;
        let return_timing = context.return_timing;
        let effective_return_timing = return_timing.intersect(
            crate::tool_runtime::mcp_timing::return_timing_policy(transport, self.mcp_host_policy),
        );
        crate::tool_runtime::mcp_timing::normalize_observation_call_timing(
            &mut call,
            transport,
            self.mcp_host_policy,
        );
        let defer_root_probe = defers_root_probe_for_git_preflight(&call);
        let mut deferred_reference_root = None;
        let mut project_resolution = match call.project() {
            Some(project) if defer_root_probe => {
                match self.select_project_for_auth(project, auth).await {
                    Ok((resolved, reference_root)) => {
                        deferred_reference_root = reference_root;
                        Some(Ok(resolved))
                    }
                    Err(error) => Some(Err(error)),
                }
            }
            Some(project) => Some(self.resolve_project_input_for_auth(project, auth).await),
            None => None,
        };
        let resolved_project = project_resolution
            .as_ref()
            .and_then(|resolution| resolution.as_ref().ok());
        result_projection.bind_resolved_project(resolved_project);
        let activity_project = resolved_project
            .as_ref()
            .map(|resolved| resolved.resolved_id.clone());
        correlation.resolved_project = activity_project.clone();
        if let Some(resolved) = resolved_project {
            correlation.metric_client_id = Some(resolved.config.client_id.clone());
        }
        let session_id = call.session_id().map(str::to_string);

        // Recovery is admitted only after the existing helper proves an exact
        // canonical shell call. Re-enter all later guards with RunShell as the
        // authoritative tool identity; RunProcess never dispatches shell text.
        let mut shell_normalization = None;
        if let Some(recovery) = self
            .process_shell_recovery_call(&call, &context.expectation, None, resolved_project)
            .await
        {
            let arguments = recovery["arguments"].clone();
            let login = arguments["login"] == true;
            if let Err(error) =
                crate::tool_runtime::kernel::check_runtime_tool_scope(auth, "run_shell")
            {
                let detail = match error {
                    crate::tool_runtime::kernel::ToolCallErrorStatus::InsufficientScope {
                        description,
                        ..
                    } => description,
                    crate::tool_runtime::kernel::ToolCallErrorStatus::InvalidArguments {
                        message,
                    } => message,
                };
                return ToolResult::err_with_output(
                    detail,
                    serde_json::json!({
                        "failure_kind": "insufficient_scope", "execution_state": "not_started",
                        "command_started": false, "requested_surface": "run_process",
                        "execution_source": "run_shell"
                    }),
                );
            }
            call = ToolCall::from_tool_name("run_shell", arguments)
                .expect("recovery helper validated canonical run_shell");
            *result_projection = ModelFacingProjectionPlan::capture(&call);
            shell_normalization = Some(if login {
                webcodex_tool_contracts::ToolInputNormalizationCode::RunProcessBashLcToLoginRunShell
            } else {
                match &call {
                    ToolCall::RunShell {
                        shell: Some(shell), ..
                    } if shell.as_str() == "sh" => {
                        webcodex_tool_contracts::ToolInputNormalizationCode::RunProcessShCToRunShell
                    }
                    _ => {
                        webcodex_tool_contracts::ToolInputNormalizationCode::RunProcessBashCToRunShell
                    }
                }
            });
        }
        crate::tool_runtime::return_timing::normalize_structured_handoff(
            &mut call,
            effective_return_timing,
        );
        if let Err(mut err) = self
            .authorize_runner_tool(&call, None, auth, project_resolution.as_ref())
            .await
        {
            let failure_kind = crate::tool_runtime::process::classify_process_failure(
                err.error.as_deref().unwrap_or_default(),
            );
            decorate_structured_execution_prestart_denial(call.tool_name(), &mut err, failure_kind);
            return err;
        }
        // Authoritative single evaluation (kernel must not re-evaluate).
        // Order: auth/runner guards above -> permission gate -> mutation below.
        let permission = crate::tool_runtime::permissions::evaluate_permission_for_tool(
            &self.permission_evaluator,
            call.tool_name(),
            activity_project.as_deref().or_else(|| call.project()),
        );
        if let Some(decision) = permission.as_ref() {
            if !decision.allows_execution() {
                let mut result = permissions::permission_execution_denied_result(decision);
                decorate_structured_execution_prestart_denial(
                    call.tool_name(),
                    &mut result,
                    "permission_denied",
                );
                permissions::add_permission_to_result(&mut result, decision);
                return result;
            }
        }
        if defer_root_probe {
            let selected = project_resolution
                .as_ref()
                .and_then(|resolution| resolution.as_ref().ok());
            if let Some(mut denied) = preflight_git_sub_repo_or_log_continuation(&call, selected) {
                if let Some(permission) = permission.as_ref() {
                    permissions::add_permission_to_result(&mut denied, permission);
                }
                return denied;
            }
            if selected.is_some_and(|resolved| resolved.root_probe_deferred) {
                if let Some(Ok(selected_resolved)) = project_resolution.take() {
                    let observed = self
                        .complete_deferred_project_root_for_auth(
                            selected_resolved,
                            deferred_reference_root.take(),
                            auth,
                        )
                        .await;
                    result_projection.bind_resolved_project(observed.as_ref().ok());
                    project_resolution = Some(observed);
                }
            }
        }
        let activity_context =
            Self::capture_workspace_activity_context(&call, activity_project.as_deref());
        let tool_name = call.tool_name();
        let mut requested_project_output = None;
        if let Some(resolved) = project_resolution
            .as_ref()
            .and_then(|resolution| resolution.as_ref().ok())
        {
            if let Some((project, output_mode)) = canonical_execution_project_binding(&mut call) {
                if output_mode == CanonicalProjectOutput::Requested {
                    requested_project_output = Some(project.clone());
                }
                project.clone_from(&resolved.resolved_id);
            }
        }
        let read_scope =
            crate::tool_runtime::read_cache::ReadScope::new(auth, session_id.as_deref());
        let mut result = crate::tool_runtime::read_cache::READ_SCOPE
            .scope(
                read_scope,
                AuthorizedDispatch {
                    call,
                    context,
                    project_resolution,
                }
                .execute(self, correlation),
            )
            .await;
        if let Some(requested_project) = requested_project_output {
            if result.output.get("project").is_some() {
                result.output["project"] = serde_json::Value::String(requested_project);
            }
        }
        if let Some(code) = shell_normalization {
            result.output["requested_surface"] = serde_json::json!("run_process");
            result.output["execution_source"] = serde_json::json!("run_shell");
            if result.success {
                result.output["input_normalization"] =
                    serde_json::json!({"code": code, "hint": code.model_hint()});
            }
        }
        let permission = permission.filter(|_| {
            !permissions::is_hard_denied_output(&result.output, result.error.as_deref())
        });
        if let Some(permission) = permission.as_ref() {
            permissions::add_permission_to_result(&mut result, permission);
        }
        if tool_name == "run_process" && result.output.get("expectation_satisfied").is_none() {
            if let Some(satisfied) = context.expectation.evaluate(result.success, &result.output) {
                if let Some(output) = result.output.as_object_mut() {
                    output.insert(
                        "expectation_satisfied".to_string(),
                        serde_json::Value::Bool(satisfied),
                    );
                }
            }
        }
        self.record_dispatch_activity(
            &result,
            tool_name,
            activity_context,
            &activity_project,
            &session_id,
            auth,
            transport,
        );
        result
    }
}
