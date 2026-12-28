//! Audit-safe argument summaries for runtime tool calls.

use serde_json::Value;
use sha2::{Digest, Sha256};
use webcodex_core::audit_preview::{command_preview, process_preview};
use webcodex_core::runner_protocol::{
    normalize_cargo_packages, normalize_cargo_value, normalize_rust_test_filter,
};
use webcodex_core::workflow_session_contract::is_validation_like_execution_purpose;
use webcodex_tool_contracts::tool_call::ToolCall;

mod execution_identity;
mod result;
use execution_identity::normalized_exact_git_commit_for_audit;
pub use execution_identity::{
    run_process_validation_identity, run_script_validation_identity, GenericValidationIdentity,
};
pub use result::{canonical_execution_audit_result_for_tool, session_log_result_for_tool};
pub use webcodex_core::validation_identity::{
    assertion_validation_identity, is_structured_validation_target_identity,
    is_validation_execution_identity, structured_validation_target_identity,
};

pub fn session_log_arguments_for_tool_request(tool_name: &str, arguments: &Value) -> Value {
    let Ok(call) = ToolCall::from_tool_name(tool_name, arguments.clone()) else {
        // Malformed requests fail closed. Raw input is never filtered, retried,
        // or used as an audit fallback.
        return empty_audit_projection();
    };
    session_log_arguments_for_typed_call(tool_name, &call)
}

pub fn session_log_arguments_for_typed_call(tool_name: &str, call: &ToolCall) -> Value {
    let Some(definition) = webcodex_tool_contracts::lookup_tool_definition(tool_name) else {
        return empty_audit_projection();
    };
    let request_policy = definition.audit_policy().request;
    if !matches!(
        request_policy,
        webcodex_tool_contracts::ToolAuditRequestPolicy::Typed
            | webcodex_tool_contracts::ToolAuditRequestPolicy::TypedDropNullValues
    ) {
        return empty_audit_projection();
    }

    debug_assert_eq!(call.tool_name(), tool_name);
    let mut projected = call.session_log_arguments();
    if request_policy == webcodex_tool_contracts::ToolAuditRequestPolicy::TypedDropNullValues {
        if let Some(projected) = projected.as_object_mut() {
            projected.retain(|_, value| !value.is_null());
        }
    }
    projected
}

fn empty_audit_projection() -> Value {
    serde_json::json!({})
}

#[cfg(test)]
#[path = "tool_audit/tests/canonical_execution.rs"]
mod canonical_execution_audit_projection_tests;

#[cfg(test)]
#[path = "tool_audit/tests/execution_identity.rs"]
mod execution_purpose_classification_tests;

#[cfg(test)]
#[path = "tool_audit/tests/request_fields.rs"]
mod request_fields_tests;

/// Audit-safe projection over the canonical typed request.
///
/// This policy intentionally remains outside the structural input contract: it
/// consumes ToolCall but never reparses raw request JSON or defines accepted fields.
pub trait ToolCallAuditProjection {
    fn session_log_arguments(&self) -> Value;
}

// Each listed field is an explicit audit allowlist entry. Generate both the
// typed binding and its JSON key from that one name; never serialize the whole
// request. Unlisted fields stay private, including fields added to a variant.
// Custom redaction/summary arms remain ordinary Rust below the field list.
// The combined match has no fallback, so new ToolCall variants require a policy.
macro_rules! project_audit_arguments {
    ($call:expr;
        fields {
            $( $(#[$attr:meta])* $variant:ident { $($field:ident),* $(,)? } ),* $(,)?
        }
        $($custom:tt)*
    ) => {
        match $call {
            $(
                $(#[$attr])*
                ToolCall::$variant { $($field,)* .. } => serde_json::json!({
                    $(stringify!($field): $field),*
                }),
            )*
            $($custom)*
        }
    };
}

impl ToolCallAuditProjection for ToolCall {
    fn session_log_arguments(&self) -> Value {
        project_audit_arguments! { self;
            fields {
                ListTools { category, features, summary_only, limit },
                StopJob { project, job_id, confirm },
                FenceExecutionRequests { project },
                ReadGitBlob { project, commit, path, start_line, end_line, max_result_bytes },
                ReadGitRefs { project, sub_repo, ref_kind, prefix, query, limit },
                DeleteProjectFiles { project, paths },
                GitRestorePaths { project, paths },
                DiscardUntracked { project, paths },
                GitStatus { project },
                ReadFiles { project, sub_repo, items, with_line_numbers },
                ListProjectFiles { project, path, limit, offset },
                ProjectOverview { project, path, max_depth, limit },
                ShowChanges {
                    project,
                    include_diff,
                    max_hunks,
                    max_hunk_lines,
                    session_event_limit,
                },
                UnregisterProject { project, expected_revision },
                RunnerConfigCheck { client_id },
                RunnerConfigReload { client_id, expected_generation },
                WorkspaceHygieneCheck { project, max_findings, include_tracked },
            }

            Self::RunProcess {
                project,
                executable,
                args,
                stdin,
                timeout_secs,
                sync_wait_secs,
                cwd,
                purpose,
                ..
            } => {
                let identity = run_process_validation_identity(
                    executable,
                    args,
                    stdin.as_deref(),
                    cwd.as_deref(),
                    purpose.as_ref().map(|purpose| purpose.as_str()),
                );
                let mut value = serde_json::json!({
                    "project": project,
                    "executable_present": true,
                    "arg_count": args.len(),
                    "stdin_present": stdin.is_some(),
                    "process_summary": process_preview(
                        executable,
                        args.iter().map(String::as_str),
                    ),
                    "timeout_secs": timeout_secs,
                    "sync_wait_secs": sync_wait_secs,
                    "cwd": cwd,
                    "purpose": purpose,
                });
                if let Some(identity) = identity {
                    value["execution_identity"] = serde_json::json!(identity.identity);
                    if identity.validation_tool.is_some() {
                        value["validation_target_id"] = value["execution_identity"].clone();
                        value["validation_tool"] = serde_json::json!(identity.validation_tool);
                    }
                }
                value
            }
            Self::RunShell {
                project,
                command,
                timeout_secs,
                cwd,
                purpose,
                shell,
                ..
            } => serde_json::json!({
                "project": project,
                "command_present": true,
                "command_summary": command_preview(command),
                "timeout_secs": timeout_secs,
                "cwd": cwd,
                "purpose": purpose,
                "shell": shell,
            }),
            Self::ObserveJobs {
                items,
                tail_lines,
                wait_secs,
                wake_on,
                summary_only,
            } => serde_json::json!({
                "summary_only": summary_only,
                "item_count": items.len(),
                "token_count": items
                    .iter()
                    .filter(|item| item.after_observation_token.is_some())
                    .count(),
                "observation_ref_count": items
                    .iter()
                    .filter(|item| item.observation_ref.is_some())
                    .count(),
                "job_ids": items
                    .iter()
                    .filter_map(|item| (!item.job_id.is_empty()).then_some(item.job_id.as_str()))
                    .collect::<Vec<_>>(),
                "tail_lines": tail_lines,
                "wait_secs": wait_secs,
                "wake_on": wake_on,
            }),
            Self::ReviewChanges {
                project,
                scope,
                paths,
                max_hunks,
                max_hunk_lines,
                max_page_bytes,
                continuation,
                ..
            } => serde_json::json!({
                "project": project,
                "scope": scope,
                "paths": paths,
                "max_hunks": max_hunks,
                "max_hunk_lines": max_hunk_lines,
                "max_page_bytes": max_page_bytes,
                "continuation_present": continuation.is_some(),
            }),
            Self::GitLog {
                project,
                head_commit,
                limit,
                skip,
                ..
            } => {
                let head_commit = head_commit
                    .as_deref()
                    .and_then(normalized_exact_git_commit_for_audit);
                serde_json::json!({
                    "project": project,
                    "head_commit_valid": head_commit.is_some(),
                    "head_commit": head_commit,
                    "limit": limit,
                    "skip": skip,
                })
            }
            Self::SearchProjectTexts {
                project, queries, ..
            } => serde_json::json!({
                "project": project,
                "query_count": queries.len(),
                "patterns_present": !queries.is_empty(),
            }),
            Self::WriteProjectFile {
                project,
                path,
                overwrite,
                expected_read_revision,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "content_present": true,
                "overwrite": overwrite,
                "expected_read_revision_present": expected_read_revision.is_some(),
            }),
            Self::ApplyPatch {
                project,
                patch,
                dry_run,
                matching_mode,
                ..
            } => serde_json::json!({
                "project": project,
                "patch_present": !patch.is_empty(),
                "patch_bytes": patch.len(),
                "dry_run": dry_run,
                "matching_mode": matching_mode.map(|mode| mode.as_str()),
            }),
            Self::ApplyTextEdits {
                project,
                changes,
                dry_run,
                ..
            } => {
                let kind_list: Vec<&str> =
                    changes.iter().map(|change| change.kind.as_str()).collect();
                serde_json::json!({
                    "project": project,
                    "change_count": changes.len(),
                    "kinds": kind_list,
                    "paths": changes.iter().map(|change| change.path.as_str()).collect::<Vec<_>>(),
                    "destination_paths": changes.iter().filter_map(|change| change.to_path.as_deref()).collect::<Vec<_>>(),
                    "expected_read_revision_count": changes.iter().filter(|change| change.expected_read_revision.is_some()).count(),
                    "dry_run": dry_run,
                })
            }
            Self::ResolveWorkspace {
                path, query, limit, ..
            } => serde_json::json!({
                "path_present": path.is_some(),
                "query_present": query.is_some(),
                "limit": limit,
            }),
            Self::UnregisterProjects {
                items,
                dry_run,
                confirm,
            } => serde_json::json!({
                "item_count": items.len(),
                "dry_run": dry_run,
                "confirm": confirm,
            }),
            Self::ListProjects {
                client_id,
                project,
                query,
                limit,
                offset,
                summary_only,
                include_git_summary,
            } => serde_json::json!({
                "client_id_present": client_id.is_some(),
                "project_present": project.is_some(),
                "query_present": query.is_some(),
                "query_length": query.as_deref().map(|value| value.chars().count()).unwrap_or_default(),
                "limit": limit,
                "offset": offset,
                "summary_only": summary_only,
                "include_git_summary": include_git_summary,
            }),
            Self::ListRunners {
                client_id,
                client_ids,
                include_projects,
                projects_offset,
                summary_only,
                query,
                status,
                limit,
                offset,
            } => serde_json::json!({
                "client_id_present": client_id.is_some(),
                "client_ids_count": client_ids.as_ref().map(Vec::len).unwrap_or_default(),
                "include_projects": include_projects,
                "projects_offset": projects_offset,
                "summary_only": summary_only,
                "query_present": query.is_some(),
                "status": status,
                "limit": limit,
                "offset": offset,
            }),
            Self::ListJobs {
                limit,
                status,
                project,
                session_id,
            } => serde_json::json!({
                "limit": limit,
                "status": status,
                "project_present": project.is_some(),
                "session_id_present": session_id.is_some(),
            }),
            Self::ToolManifest {
                tool_name,
                query,
                limit,
                category,
                intent,
                include_recommended_flows,
                include_risk_summary,
            } => serde_json::json!({
                "tool_name": tool_name,
                "query_present": query.is_some(),
                "limit": limit,
                "category": category,
                "intent": intent,
                "include_recommended_flows": include_recommended_flows,
                "include_risk_summary": include_risk_summary,
            }),
            Self::RegisterProject {
                client_id,
                id,
                name,
                path,
                description,
                allow_patch,
                overwrite,
            } => serde_json::json!({
                "client_id": client_id,
                "id": id,
                "name": name,
                "path_present": !path.is_empty(),
                "description_present": description.is_some(),
                "description_bytes": description.as_ref().map(String::len).unwrap_or_default(),
                "allow_patch": allow_patch,
                "overwrite": overwrite,
            }),
            Self::CreateProject {
                client_id,
                id,
                name,
                path,
                description,
                allow_patch,
                template,
                git_init,
                adopt_existing_empty,
                overwrite,
            } => serde_json::json!({
                "client_id": client_id,
                "id": id,
                "name": name,
                "path_present": !path.is_empty(),
                "description_present": description.is_some(),
                "description_bytes": description.as_ref().map(String::len).unwrap_or_default(),
                "allow_patch": allow_patch,
                "template": template,
                "git_init": git_init,
                "adopt_existing_empty": adopt_existing_empty,
                "overwrite": overwrite,
            }),
            Self::ReadToolTrace {
                trace_ref,
                query,
                offset,
                limit,
                payload_index,
            } => serde_json::json!({
                "trace_ref": trace_ref,
                "query_present": query.is_some(),
                "offset": offset,
                "limit": limit,
                "payload_index": payload_index,
            }),
            Self::RuntimeStatus {
                compact,
                summary_only,
                client_id,
            } => serde_json::json!({
                "compact": compact,
                "summary_only": summary_only,
                "client_id_present": client_id.is_some(),
            }),
        }
    }
}
