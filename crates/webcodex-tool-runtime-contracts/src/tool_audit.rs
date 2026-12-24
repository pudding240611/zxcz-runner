//! Audit-safe argument summaries for runtime tool calls.

use serde_json::Value;
use sha2::{Digest, Sha256};
use webcodex_core::audit_preview::{command_preview, process_preview};
use webcodex_core::runner_protocol::{
    normalize_cargo_packages, normalize_cargo_value, normalize_rust_test_filter,
};
use webcodex_core::workflow_session_contract::is_validation_like_execution_purpose;
use webcodex_tool_contracts::tool_call::ToolCall;
use webcodex_workflow_session::SessionExecutionContext;

mod execution_identity;
mod request;
mod result;
use execution_identity::normalized_exact_git_commit_for_audit;
pub use execution_identity::{
    run_process_validation_identity, run_script_validation_identity, GenericValidationIdentity,
};
use request::*;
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

fn bounded_completion_key_fingerprint(value: Option<&str>) -> Value {
    let Some(value) = value else {
        return Value::Null;
    };
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 128 {
        return Value::String("invalid".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex.session-message-completion.v1\0");
    hasher.update(value.as_bytes());
    Value::String(format!("{:x}", hasher.finalize()))
}

fn copy_keys(
    obj: &serde_json::Map<String, Value>,
    out: &mut serde_json::Map<String, Value>,
    keys: &[&str],
) {
    for key in keys {
        if let Some(value) = obj.get(*key).cloned() {
            out.insert((*key).to_string(), value);
        }
    }
}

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
                SearchWebcodexResources { kind, offset, limit },
                StopJob { project, job_id, confirm },
                FenceExecutionRequests { project },
                ReadGitBlob { project, commit, path, start_line, end_line, max_result_bytes },
                PresentJobTerminalContinuation { wait_id },
                JobTerminalContinuationBind { wait_id },
                JobTerminalContinuationState { wait_id },
                JobTerminalContinuationPrepare { wait_id },
                JobTerminalContinuationUnbind { wait_id },
                JobTerminalContinuationFinish { wait_id, attempt_id, outcome },
                DeleteProjectFiles { project, paths },
                GitRestorePaths { project, paths },
                DiscardUntracked { project, paths },
                GitStatus { project },
                ReadFiles { project, items, with_line_numbers },
                PresentAgentContinuation {
                    agent_continuation_ref,
                    agent_id,
                    endpoint_id,
                    expected_controller_generation,
                },
                AgentContinuationBind { agent_id, endpoint_id, expected_controller_generation },
                AgentContinuationRecoverEndpoint {
                    agent_id,
                    endpoint_id,
                    expected_controller_generation,
                },
                AgentContinuationState { agent_id, endpoint_id, expected_controller_generation },
                AgentContinuationWakeAcquire {
                    agent_id,
                    endpoint_id,
                    expected_controller_generation,
                },
                AgentContinuationUnbind { agent_id, endpoint_id, expected_controller_generation },
                AgentContinuationWakePrepare {
                    agent_id,
                    endpoint_id,
                    expected_controller_generation,
                    wake_id,
                    attempt_id,
                },
                AgentContinuationWakeFinish {
                    agent_id,
                    endpoint_id,
                    expected_controller_generation,
                    wake_id,
                    attempt_id,
                    outcome,
                },
                SkillReadFile {
                    project,
                    skill_id,
                    path,
                    start_line,
                    limit,
                    expected_definition_revision,
                    expected_package_revision,
                    expected_resource_sha256,
                },
                ListProjectFiles { project, path, limit, offset },
                ProjectOverview { project, path, max_depth, limit },
                ShowChanges {
                    project,
                    include_diff,
                    max_hunks,
                    max_hunk_lines,
                    session_event_limit,
                },
                TransferProjectArtifact {
                    source_project,
                    source_path,
                    destination_project,
                    destination_path,
                    overwrite,
                },
                ReadProjectArtifactMetadata { project, path, allow_missing },
                ArtifactUploadFinish { project, path, upload_id },
                ArtifactUploadAbort { project, path, upload_id },
                RecordExternalObservation { project, session_id },
                ListExternalObservations { project, session_id },
                ListSessionMessages { session_id, kind, status, message_id, reply_to, limit },
                SessionDiscussionSummary { session_id, limit },
                SessionHandoffSummary {
                    session_id,
                    project,
                    include_workspace,
                    include_checkpoints,
                    include_validation,
                    diagnostic,
                    limit,
                },
                SessionHandoffState { project, session_id },
                FinishCodingTask {
                    project,
                    session_id,
                    outputs,
                    summary_only,
                    include_diff,
                    include_workspace,
                    include_hygiene,
                    include_handoff,
                    include_validation_summary,
                },
                PresentWorkResult { project, session_id },
                WorkResultState { project, session_id },
                WorkResultActivityDetail { project, server_trace_id },
                ChangesFileDiff { project, session_id, snapshot_id, path },
                ListTools { category, features, summary_only, limit },
                ListSessions { project, lifecycle, offset, limit },
                SessionSummary { session_id, limit },
                CloseSession { session_id },
                ValidationSummary { project, session_id, limit },
                GetSessionAssignment { session_id, message_id },
                UnregisterProject { project, expected_revision },
                RunnerConfigCheck { client_id },
                RunnerConfigReload { client_id, expected_generation },
                CurrentWindowActivity { limit, include_nonmeaningful },
                WorkspaceHygieneCheck { project, max_findings, include_tracked },
            }

            Self::OpenWebcodexWorkbench { .. } => serde_json::json!({"workbench_open":true}),
            Self::ReadWebcodexResource { .. } => serde_json::json!({"resource_read":true}),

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
            Self::PrepareGoalWorkflow {
                session_id,
                title,
                objective,
                controller_agent_id,
                idempotency_key,
                ..
            } => typed_goal_request_audit(
                GoalRequestAudit::Prepare,
                &serde_json::json!({
                    "session_id": session_id,
                    "title": title,
                    "objective": objective,
                    "controller_agent_id": controller_agent_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::CreateGoal {
                title,
                objective,
                controller_agent_id,
                idempotency_key,
                ..
            } => typed_goal_request_audit(
                GoalRequestAudit::Create,
                &serde_json::json!({
                    "title": title,
                    "objective": objective,
                    "controller_agent_id": controller_agent_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::ReviseGoalPlan {
                goal_id,
                expected_revision,
                steps,
                reason,
                idempotency_key,
            } => serde_json::json!({
                "goal_id": goal_id,
                "expected_revision": expected_revision,
                "step_count": steps.len(),
                "reason_bytes": reason.len(),
                "idempotency_key_present": !idempotency_key.is_empty(),
            }),
            Self::CheckpointGoal {
                goal_id,
                expected_revision,
                completed_step_ids,
                current_step_id,
                summary,
                idempotency_key,
            } => serde_json::json!({
                "goal_id": goal_id,
                "expected_revision": expected_revision,
                "completed_step_count": completed_step_ids.len(),
                "current_step_present": current_step_id.is_some(),
                "summary_bytes": summary.len(),
                "idempotency_key_present": !idempotency_key.is_empty(),
            }),
            Self::GetGoal { goal_id } => typed_goal_request_audit(
                GoalRequestAudit::Get,
                &serde_json::json!({"goal_id": goal_id}),
            ),
            Self::PresentGoalPlan { goal_id } | Self::GoalPlanSync { goal_id } => {
                typed_goal_request_audit(
                    GoalRequestAudit::Get,
                    &serde_json::json!({"goal_id": goal_id}),
                )
            }
            Self::ListGoals {
                query: _,
                lifecycle,
                offset,
                limit,
            } => typed_goal_request_audit(
                GoalRequestAudit::List,
                &serde_json::json!({
                    "lifecycle": lifecycle,
                    "offset": offset,
                    "limit": limit,
                }),
            ),
            Self::UpdateGoal {
                goal_id,
                expected_revision,
                title,
                objective,
                completion_conditions: _,
                controller_agent_id,
                lifecycle,
                terminal_reason,
                idempotency_key,
            } => typed_goal_request_audit(
                GoalRequestAudit::Update,
                &serde_json::json!({
                    "goal_id": goal_id,
                    "expected_revision": expected_revision,
                    "title": title,
                    "objective": objective,
                    "controller_agent_id": controller_agent_id,
                    "lifecycle": lifecycle,
                    "terminal_reason": terminal_reason,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::AssociateGoalAgentTask {
                goal_id,
                task_id,
                idempotency_key,
            } => typed_goal_request_audit(
                GoalRequestAudit::AssociateAgentTask,
                &serde_json::json!({
                    "goal_id": goal_id,
                    "task_id": task_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::AssociateGoalWorkflowSession {
                goal_id,
                session_id,
                idempotency_key,
            } => typed_goal_request_audit(
                GoalRequestAudit::AssociateWorkflowSession,
                &serde_json::json!({
                    "goal_id": goal_id,
                    "session_id": session_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::WaitForAgentEvents {
                agent_id,
                endpoint_id,
                expected_controller_generation,
                mode,
                events,
                goal_id,
                idempotency_key,
            } => serde_json::json!({
                "agent_id": agent_id,
                "endpoint_id": endpoint_id,
                "expected_controller_generation": expected_controller_generation,
                "mode": mode.as_str(),
                "goal_id": goal_id,
                "event_count": events.len(),
                "idempotency_key_present": !idempotency_key.is_empty(),
            }),
            Self::ReadAgentWait { wait_id } | Self::AgentWaitState { wait_id } => {
                serde_json::json!({"wait_id": wait_id})
            }
            Self::CancelAgentWait {
                wait_id,
                idempotency_key,
            } => serde_json::json!({
                "wait_id": wait_id,
                "idempotency_key_present": !idempotency_key.is_empty(),
            }),
            Self::CreateAgentTask {
                title,
                instruction,
                assignee_agent_id,
                source_conversation_id,
                source_message_id,
                referenced_project_id,
                idempotency_key,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::Create,
                &serde_json::json!({
                    "title": title,
                    "instruction": instruction,
                    "assignee_agent_id": assignee_agent_id,
                    "source_conversation_id": source_conversation_id,
                    "source_message_id": source_message_id,
                    "referenced_project_id": referenced_project_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::ListAgentTasks {
                assignee_agent_id,
                offset,
                limit,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::List,
                &serde_json::json!({
                    "assignee_agent_id": assignee_agent_id,
                    "offset": offset,
                    "limit": limit,
                }),
            ),
            Self::ReadAgentTask { task_id } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::Read,
                &serde_json::json!({"task_id": task_id}),
            ),
            Self::AssignAgentTask {
                task_id,
                assignee_agent_id,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::Assign,
                &serde_json::json!({
                    "task_id": task_id,
                    "assignee_agent_id": assignee_agent_id,
                }),
            ),
            Self::StartAgentTaskAttempt {
                task_id,
                assignee_agent_id,
                idempotency_key,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::StartAttempt,
                &serde_json::json!({
                    "task_id": task_id,
                    "assignee_agent_id": assignee_agent_id,
                    "idempotency_key": idempotency_key,
                }),
            ),
            Self::StartAgentTaskEndpointContinuation {
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::StartEndpointContinuation,
                &serde_json::json!({
                    "attempt_ref": attempt_ref,
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "assignee_agent_id": assignee_agent_id,
                    "attempt_fence": attempt_fence,
                    "attempt_controller_generation": attempt_controller_generation,
                }),
            ),
            Self::StartAgentTaskCodingRun {
                project,
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
                provider_id,
                config,
                timeout_secs,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::StartCodingRun,
                &serde_json::json!({
                    "project": project,
                    "attempt_ref": attempt_ref,
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "assignee_agent_id": assignee_agent_id,
                    "attempt_fence": attempt_fence,
                    "attempt_controller_generation": attempt_controller_generation,
                    "provider_id": provider_id,
                    "config": config,
                    "timeout_secs": timeout_secs,
                }),
            ),
            Self::ReconcileAgentTaskCodingRun {
                task_id,
                attempt_id,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::ReconcileCodingRun,
                &serde_json::json!({
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                }),
            ),
            Self::HeartbeatAgentTaskAttempt {
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
                active_turn_wake_id,
                active_turn_consume_token,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::HeartbeatAttempt,
                &serde_json::json!({
                    "attempt_ref": attempt_ref,
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "assignee_agent_id": assignee_agent_id,
                    "attempt_fence": attempt_fence,
                    "attempt_controller_generation": attempt_controller_generation,
                    "active_turn_wake_id": active_turn_wake_id,
                    "active_turn_consume_token": active_turn_consume_token,
                }),
            ),
            Self::CompleteAgentTaskAttempt {
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
                outcome,
                terminal_result,
                terminal_reason,
                completion_key,
            } => typed_agent_task_request_audit(
                AgentTaskRequestAudit::CompleteAttempt,
                &serde_json::json!({
                    "attempt_ref": attempt_ref,
                    "task_id": task_id,
                    "attempt_id": attempt_id,
                    "assignee_agent_id": assignee_agent_id,
                    "attempt_fence": attempt_fence,
                    "attempt_controller_generation": attempt_controller_generation,
                    "outcome": outcome,
                    "terminal_result": terminal_result,
                    "terminal_reason": terminal_reason,
                    "completion_key": completion_key,
                }),
            ),
            Self::CreateAgentIdentity(input) => typed_communication_request_audit(
                CommunicationRequestAudit::CreateIdentity,
                &serde_json::json!({
                    "handle": input.handle,
                    "display_name": input.display_name,
                    "description": input.description,
                    "specialty_labels": input.specialty_labels,
                    "idempotency_key": input.idempotency_key,
                }),
            ),
            Self::ListAgentIdentities(input) => typed_communication_request_audit(
                CommunicationRequestAudit::ListIdentities,
                &serde_json::json!({"agent_id": input.agent_id, "offset": input.offset, "limit": input.limit}),
            ),
            Self::UpdateAgentIdentity(input) => typed_communication_request_audit(
                CommunicationRequestAudit::UpdateIdentity,
                &serde_json::json!({
                    "agent_id": input.agent_id,
                    "expected_profile_revision": input.expected_profile_revision,
                    "handle": input.handle,
                    "display_name": input.display_name,
                    "description": input.description,
                    "specialty_labels": input.specialty_labels,
                }),
            ),
            Self::RotateAgentContinuationEndpoint(input) => typed_communication_request_audit(
                CommunicationRequestAudit::AttachEndpoint,
                &serde_json::json!({
                    "agent_id": input.agent_id,
                    "host": input.host,
                    "client_attachment_id": input.client_attachment_id,
                    "idempotency_key": input.idempotency_key,
                }),
            ),

            Self::DetachAgentEndpoint(input) => typed_communication_request_audit(
                CommunicationRequestAudit::DetachEndpoint,
                &serde_json::json!({"endpoint_id": input.endpoint_id}),
            ),
            Self::CreateConversation(input) => typed_communication_request_audit(
                CommunicationRequestAudit::CreateConversation,
                &serde_json::json!({
                    "title": input.title,
                    "agent_ids": input.agent_ids,
                    "idempotency_key": input.idempotency_key,
                }),
            ),
            Self::ListConversations(input) => typed_communication_request_audit(
                CommunicationRequestAudit::ListConversations,
                &serde_json::json!({
                    "agent_id": input.agent_id,
                    "endpoint_id": input.endpoint_id,
                    "expected_controller_generation": input.expected_controller_generation,
                    "offset": input.offset,
                    "limit": input.limit,
                }),
            ),
            Self::ReadConversation(input) => typed_communication_request_audit(
                CommunicationRequestAudit::ReadConversation,
                &serde_json::json!({
                    "conversation_id": input.conversation_id,
                    "agent_id": input.agent_id,
                    "endpoint_id": input.endpoint_id,
                    "expected_controller_generation": input.expected_controller_generation,
                    "after_seq": input.after_seq,
                    "limit": input.limit,
                }),
            ),
            Self::PostConversationMessage(input) => typed_communication_request_audit(
                CommunicationRequestAudit::PostMessage,
                &serde_json::json!({
                    "conversation_id": input.conversation_id,
                    "body": input.body,
                    "author_agent_id": input.author_agent_id,
                    "endpoint_id": input.endpoint_id,
                    "expected_controller_generation": input.expected_controller_generation,
                    "recipient_agent_ids": input.recipient_agent_ids,
                    "reply_to": input.reply_to,
                    "idempotency_key": input.idempotency_key,
                    "wake_reply_id": input.wake_reply_id,
                    "reply_operation_index": input.reply_operation_index,
                }),
            ),
            Self::ListAgentInbox(input) => typed_communication_request_audit(
                CommunicationRequestAudit::ListInbox,
                &serde_json::json!({
                    "agent_id": input.agent_id,
                    "endpoint_id": input.endpoint_id,
                    "expected_controller_generation": input.expected_controller_generation,
                    "after_delivery_order": input.after_delivery_order,
                    "limit": input.limit,
                }),
            ),
            Self::ConsumeAgentDeliveries(input) => typed_communication_request_audit(
                CommunicationRequestAudit::ConsumeDeliveries,
                &serde_json::json!({
                    "agent_id": input.agent_id,
                    "endpoint_id": input.endpoint_id,
                    "expected_controller_generation": input.expected_controller_generation,
                    "delivery_ids": input.delivery_ids,
                }),
            ),
            Self::BootstrapAgentConversation {
                agent_id,
                endpoint_id,
                expected_controller_generation,
                conversation_id,
                wake_id,
                activation_idempotency_key,
            } => typed_communication_request_audit(
                CommunicationRequestAudit::BootstrapConversation,
                &serde_json::json!({
                    "agent_id": agent_id,
                    "endpoint_id": endpoint_id,
                    "expected_controller_generation": expected_controller_generation,
                    "conversation_id": conversation_id,
                    "wake_id": wake_id,
                    "activation_idempotency_key": activation_idempotency_key,
                }),
            ),
            Self::ConsumeAgentWake {
                agent_id,
                endpoint_id,
                expected_controller_generation,
                wake_id,
                consume_token,
            } => typed_communication_request_audit(
                CommunicationRequestAudit::ConsumeWake,
                &serde_json::json!({
                    "agent_id": agent_id,
                    "endpoint_id": endpoint_id,
                    "expected_controller_generation": expected_controller_generation,
                    "wake_id": wake_id,
                    "consume_token_present": !consume_token.is_empty(),
                }),
            ),
            Self::MemorySearch {
                project,
                query,
                tags,
                offset,
                limit,
                expected_catalog_revision,
                session_id,
            } => typed_memory_request_audit(
                MemoryRequestAudit::Search,
                &serde_json::json!({
                    "project": project,
                    "query": query,
                    "tags": tags,
                    "offset": offset,
                    "limit": limit,
                    "expected_catalog_revision": expected_catalog_revision,
                    "session_id": session_id,
                }),
            ),
            Self::MemoryRead {
                project,
                memory_key,
                expected_revision,
                session_id,
            } => typed_memory_request_audit(
                MemoryRequestAudit::Read,
                &serde_json::json!({
                    "project": project,
                    "memory_key": memory_key,
                    "expected_revision": expected_revision,
                    "session_id": session_id,
                }),
            ),
            Self::MemorySet {
                project,
                memory_key,
                summary,
                body,
                priority,
                bootstrap,
                tags,
                expected_revision,
                session_id,
            } => typed_memory_request_audit(
                MemoryRequestAudit::Set,
                &serde_json::json!({
                    "project": project,
                    "memory_key": memory_key,
                    "summary": summary,
                    "body": body,
                    "priority": priority,
                    "bootstrap": bootstrap,
                    "tags": tags,
                    "expected_revision": expected_revision,
                    "session_id": session_id,
                }),
            ),
            Self::MemoryDelete {
                project,
                memory_key,
                expected_revision,
                session_id,
            } => typed_memory_request_audit(
                MemoryRequestAudit::Delete,
                &serde_json::json!({
                    "project": project,
                    "memory_key": memory_key,
                    "expected_revision": expected_revision,
                    "session_id": session_id,
                }),
            ),
            Self::MemoryScopeList { offset, limit } => typed_memory_request_audit(
                MemoryRequestAudit::ScopeList,
                &serde_json::json!({"offset": offset, "limit": limit}),
            ),
            Self::MemoryScopePurge {
                memory_scope_id,
                expected_catalog_revision,
                ..
            } => typed_memory_request_audit(
                MemoryRequestAudit::ScopePurge,
                &serde_json::json!({
                    "memory_scope_id": memory_scope_id,
                    "expected_catalog_revision": expected_catalog_revision,
                }),
            ),
            Self::SkillLoad { project, name, .. } => serde_json::json!({
                "project": project,
                "name_present": !name.is_empty(),
            }),
            Self::RunSkillResource {
                project,
                skill_id,
                path,
                expected_definition_revision,
                expected_package_revision,
                args,
                timeout_secs,
                sync_wait_secs,
                cwd,
                purpose,
                ..
            } => serde_json::json!({
                "project": project,
                "skill_id": skill_id,
                "path": path,
                "expected_definition_revision": expected_definition_revision,
                "expected_package_revision": expected_package_revision,
                "arg_count": args.len(),
                "timeout_secs": timeout_secs,
                "sync_wait_secs": sync_wait_secs,
                "cwd": cwd,
                "purpose": purpose,
            }),
            Self::SkillList {
                project,
                query,
                offset,
                limit,
                expected_catalog_revision,
                ..
            } => serde_json::json!({
                "project": project,
                "query_present": query.as_ref().is_some_and(|value| !value.is_empty()),
                "offset": offset,
                "limit": limit,
                "expected_catalog_revision": expected_catalog_revision,
            }),
            Self::SkillVersions {
                project,
                skill_key,
                offset,
                limit,
                session_id,
            } => typed_skill_request_audit(
                SkillRequestAudit::Versions,
                &serde_json::json!({
                    "project": project,
                    "skill_key": skill_key,
                    "offset": offset,
                    "limit": limit,
                    "session_id": session_id,
                }),
            ),
            Self::SkillInstall {
                project,
                skill_key,
                artifact_path,
                expected_artifact_sha256,
                idempotency_key,
                activate,
                expected_state_revision,
                session_id,
            } => typed_skill_request_audit(
                SkillRequestAudit::Install,
                &serde_json::json!({
                    "project": project,
                    "skill_key": skill_key,
                    "artifact_path": artifact_path,
                    "expected_artifact_sha256": expected_artifact_sha256,
                    "idempotency_key": idempotency_key,
                    "activate": activate,
                    "expected_state_revision": expected_state_revision,
                    "session_id": session_id,
                }),
            ),
            Self::SkillActivate {
                project,
                skill_key,
                package_revision,
                expected_state_revision,
                idempotency_key,
                session_id,
            } => typed_skill_request_audit(
                SkillRequestAudit::Activate,
                &serde_json::json!({
                    "project": project,
                    "skill_key": skill_key,
                    "package_revision": package_revision,
                    "expected_state_revision": expected_state_revision,
                    "idempotency_key": idempotency_key,
                    "session_id": session_id,
                }),
            ),
            Self::SkillRemoveRevision {
                project,
                skill_key,
                package_revision,
                expected_state_revision,
                idempotency_key,
                session_id,
            } => typed_skill_request_audit(
                SkillRequestAudit::RemoveRevision,
                &serde_json::json!({
                    "project": project,
                    "skill_key": skill_key,
                    "package_revision": package_revision,
                    "expected_state_revision": expected_state_revision,
                    "idempotency_key": idempotency_key,
                    "session_id": session_id,
                }),
            ),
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
            Self::SaveProjectArtifact {
                project,
                path,
                mime_type,
                overwrite,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "content_base64_present": true,
                "mime_type": mime_type,
                "overwrite": overwrite,
            }),
            Self::ImportConversationFilesToProject {
                project,
                openai_file_id_refs,
                output_dir,
                targets,
                overwrite,
                session_id,
                ..
            } => serde_json::json!({
                "project": project,
                "file_count": openai_file_id_refs.len(),
                "output_dir": output_dir,
                "targets_count": targets.as_ref().map(Vec::len).unwrap_or_default(),
                "overwrite": overwrite,
                "session_id": session_id,
            }),
            Self::AcceptArtifactHandoff {
                grant_id,
                destination_project,
                destination_path,
                overwrite,
                idempotency_key,
            } => serde_json::json!({
                "grant_id": grant_id,
                "destination_project": destination_project,
                "destination_path": destination_path,
                "overwrite": overwrite,
                "idempotency_key_present": !idempotency_key.is_empty(),
            }),
            Self::ProjectArtifact {
                project,
                path,
                action,
                allow_missing,
                offset,
                length,
                expected_sha256,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "action": action.as_str(),
                "allow_missing": allow_missing,
                "offset": offset,
                "length": length,
                "expected_sha256_present": expected_sha256.as_ref().is_some_and(|v| !v.is_empty()),
            }),
            Self::ReadProjectArtifact {
                project,
                path,
                encoding,
                offset,
                length,
                expected_sha256,
                as_image,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "encoding": encoding,
                "offset": offset,
                "length": length,
                "expected_sha256_present": expected_sha256.as_ref().is_some_and(|v| !v.is_empty()),
                "as_image": as_image,
            }),
            Self::ArtifactUploadBegin {
                project,
                path,
                expected_bytes,
                expected_sha256,
                mime_type,
                overwrite,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "expected_bytes": expected_bytes,
                "expected_sha256_present": expected_sha256.as_ref().is_some_and(|v| !v.is_empty()),
                "mime_type": mime_type,
                "overwrite": overwrite,
            }),
            Self::ArtifactUploadChunk {
                project,
                path,
                upload_id,
                offset,
                ..
            } => serde_json::json!({
                "project": project,
                "path": path,
                "upload_id": upload_id,
                "offset": offset,
                "content_base64_present": true,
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
            Self::PostSessionMessage {
                session_id,
                kind,
                message,
                tags,
                reply_to,
                priority,
                requires_ack,
                delivery_key: _,
            } => serde_json::json!({
                "session_id": session_id,
                "kind": kind,
                "body_present": !message.is_empty(),
                "body_bytes": message.len(),
                "tags_count": tags.len(),
                "reply_to": reply_to,
                "priority": priority,
                "requires_ack": requires_ack,
            }),
            Self::PostPeerMessage {
                peer_id,
                kind,
                message,
                tags,
                priority,
                requires_ack,
                delivery_key: _,
            } => serde_json::json!({
                "peer_id": peer_id,
                "kind": kind,
                "body_present": !message.is_empty(),
                "body_bytes": message.len(),
                "tags_count": tags.len(),
                "priority": priority,
                "requires_ack": requires_ack,
            }),
            Self::ObserveSessionMessages {
                session_id,
                after_observation_token,
                wait_secs,
                limit,
            } => serde_json::json!({
                "session_id": session_id,
                "token_present": after_observation_token.is_some(),
                "wait_secs": wait_secs,
                "limit": limit,
            }),
            Self::ResolveSessionMessage {
                session_id,
                message_id,
                resolution,
            } => serde_json::json!({
                "session_id": session_id,
                "message_id": message_id,
                "resolution_present": resolution.as_ref().is_some_and(|v| !v.is_empty()),
            }),
            Self::CompleteSessionMessage {
                session_id,
                message_id,
                answer,
                completion_key,
                expected_assignment_fence: _,
                tags,
                priority,
                ..
            } => serde_json::json!({
                "session_id": session_id,
                "message_id": message_id,
                "body_present": true,
                "body_bytes": answer.len(),
                "tags_count": tags.len(),
                "priority": priority,
                "completion_id": bounded_completion_key_fingerprint(Some(completion_key)),
                "assignment_fence_present": true,
            }),
            Self::StartSession {
                project,
                title,
                mode,
                deny_write_tools,
                deny_shell_tools,
                execution_context,
            } => serde_json::json!({
                "project": project,
                "title": title,
                "mode": mode,
                "deny_write_tools": deny_write_tools,
                "deny_shell_tools": deny_shell_tools,
                "execution_context": execution_context
                    .as_ref()
                    .map(SessionExecutionContext::audit_summary),
            }),
            Self::WorkOnProject {
                project,
                client_id,
                path,
                mode,
                base_ref,
                instruction,
                guidance_profile: _,
                session_id,
                include_extension_catalog,
            } => serde_json::json!({
                "project": project,
                "client_id": client_id,
                "path_source_requested": path.is_some(),
                "mode": mode,
                "base_ref_present": base_ref.is_some(),
                "instruction_present": true,
                "instruction_summary": command_preview(instruction),
                "include_extension_catalog": include_extension_catalog,
                "session_id": session_id,
            }),
            Self::UpdateSessionContext {
                project,
                session_id,
                execution_context,
            } => serde_json::json!({
                "project": project,
                "session_id": session_id,
                "execution_context": execution_context.audit_summary(),
            }),
            Self::WorkResultSendMessage {
                project,
                session_id,
                message,
                delivery_key,
                kind,
                priority,
            } => serde_json::json!({
                "kind": kind,
                "priority": priority,
                "project": project,
                "session_id": session_id,
                "message_chars": message.chars().count(),
                "delivery_key_present": !delivery_key.is_empty(),
            }),
            Self::ResolveWorkspace {
                path, query, limit, ..
            } => serde_json::json!({
                "path_present":path.is_some(),"query_present":query.is_some(),"limit":limit,
            }),
            Self::UnregisterProjects {
                items,
                dry_run,
                confirm,
            } => serde_json::json!({
                "item_count":items.len(),"dry_run":dry_run,"confirm":confirm,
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
                "query_present": query.is_some(), "status": status, "limit": limit, "offset": offset,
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
                "query_present": query.is_some(), "limit":limit,
                "category": category,
                "intent": intent,
                "include_recommended_flows": include_recommended_flows,
                "include_risk_summary": include_risk_summary,
            }),
            Self::JobTail {
                job_id,
                tail_lines,
                after_observation_token,
                wait_secs,
            } => serde_json::json!({
                "job_id": job_id,
                "tail_lines": tail_lines,
                "token_present": after_observation_token.is_some(),
                "wait_secs": wait_secs,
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
