use super::{RecoveryKind, ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use crate::db::{
    AgentTaskCodingRunBindingRecord, AgentTaskCodingRunDispatchState, AgentTaskState,
    CommunicationStoreError, NewAgentTask, MAX_AGENT_TASK_LIST_LIMIT,
};
use serde::Serialize;
use serde_json::{json, to_value, Value};
use std::collections::BTreeMap;
use webcodex_core::coding_agent::{CodingAgentConfigValue, CodingAgentRunState};

const DEFAULT_AGENT_TASK_LIST_LIMIT: usize = 50;
const AGENT_TASK_ATTEMPT_REF_PREFIX: &str = "~ta";

fn format_agent_task_attempt_ref(index: u64) -> String {
    format!("{AGENT_TASK_ATTEMPT_REF_PREFIX}{index}")
}

fn parse_agent_task_attempt_ref(raw: &str) -> Option<u64> {
    let digits = raw.strip_prefix(AGENT_TASK_ATTEMPT_REF_PREFIX)?;
    if digits.is_empty()
        || digits.len() > 19
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let index = digits.parse::<u64>().ok()?;
    (index > 0).then_some(index)
}

fn attempt_selector_error(error_kind: &str, message: &str) -> ToolResult {
    ToolResult::err_with_output(
        message,
        json!({
            "error_kind": error_kind,
            "state_changed": false,
        }),
    )
    .with_recovery(RecoveryKind::FixInput)
}

fn task_principal(
    auth: Option<&AuthContext>,
) -> Result<crate::db::CommunicationPrincipal, ToolResult> {
    super::communication::communication_principal(auth)
}

fn agent_task_store_unavailable() -> ToolResult {
    ToolResult::err_with_output(
        "Durable AgentTask storage is unavailable in this runtime",
        json!({
            "error_kind": "agent_task_store_unavailable",
            "state_changed": false,
        }),
    )
    .with_recovery(RecoveryKind::UserAction)
}

fn agent_task_recovery_kind(
    error_kind: &str,
    store_failure_recovery: RecoveryKind,
) -> RecoveryKind {
    match error_kind {
        "communication_store_unavailable" => store_failure_recovery,
        "agent_task_attempt_stale"
        | "agent_task_execution_active"
        | "agent_task_execution_outcome_unknown"
        | "agent_task_coding_run_identity_mismatch"
        | "agent_task_coding_run_observation_conflict"
        | "agent_task_coding_run_observation_stale" => RecoveryKind::Reconcile,
        "agent_task_attempt_active"
        | "agent_task_assignee_mismatch"
        | "agent_task_unassigned"
        | "agent_task_terminal"
        | "communication_idempotency_conflict" => RecoveryKind::Reobserve,
        _ => RecoveryKind::FixInput,
    }
}

fn agent_task_error(
    error: CommunicationStoreError,
    store_failure_recovery: RecoveryKind,
) -> ToolResult {
    let recovery = agent_task_recovery_kind(error.code(), store_failure_recovery);
    ToolResult::err_with_output(
        error.message(),
        json!({
            "error_kind": error.code(),
            "message": error.message(),
            "state_changed": false,
        }),
    )
    .with_recovery(recovery)
}

fn serialized_task_success<T: Serialize>(value: T) -> ToolResult {
    match to_value(value) {
        Ok(value) => ToolResult::ok(value),
        Err(error) => agent_task_serialization_error(error),
    }
}

fn agent_task_serialization_error(error: impl std::fmt::Display) -> ToolResult {
    ToolResult::err_with_output(
        format!("Failed to serialize durable AgentTask result: {error}"),
        json!({
            "error_kind": "agent_task_result_serialization_failed",
            "state_changed": false,
        }),
    )
    .with_recovery(RecoveryKind::NoAction)
}

fn binding_execution_status(binding: &AgentTaskCodingRunBindingRecord) -> &'static str {
    match binding.dispatch_state {
        AgentTaskCodingRunDispatchState::Prepared | AgentTaskCodingRunDispatchState::NotStarted => {
            "not_started"
        }
        AgentTaskCodingRunDispatchState::OutcomeUnknown => "outcome_unknown",
        AgentTaskCodingRunDispatchState::Terminal => "terminal",
        AgentTaskCodingRunDispatchState::Bound => match binding.last_observed_run_state.as_ref() {
            Some(CodingAgentRunState::WaitingPermission) => "waiting_permission",
            Some(CodingAgentRunState::Lost) => "outcome_unknown",
            Some(
                CodingAgentRunState::Completed
                | CodingAgentRunState::Failed
                | CodingAgentRunState::Cancelled,
            ) => "terminal",
            _ => "active",
        },
    }
}

fn binding_recovery_kind(binding: &AgentTaskCodingRunBindingRecord) -> &'static str {
    match binding.dispatch_state {
        AgentTaskCodingRunDispatchState::Prepared
        | AgentTaskCodingRunDispatchState::NotStarted
        | AgentTaskCodingRunDispatchState::Terminal => "none",
        AgentTaskCodingRunDispatchState::OutcomeUnknown => "reconcile",
        AgentTaskCodingRunDispatchState::Bound => match binding.last_observed_run_state.as_ref() {
            Some(
                CodingAgentRunState::Lost
                | CodingAgentRunState::Completed
                | CodingAgentRunState::Failed
                | CodingAgentRunState::Cancelled,
            ) => "reconcile",
            _ => "observe",
        },
    }
}

fn coding_run_binding_projection(
    binding: &AgentTaskCodingRunBindingRecord,
    state_changed: bool,
    replayed: bool,
) -> Value {
    json!({
        "task_id": binding.task_id,
        "attempt_id": binding.attempt_id,
        "run_id": binding.run_id,
        "project": binding.runtime_project_id,
        "provider_id": binding.provider_id,
        "dispatch_state": binding.dispatch_state.as_str(),
        "run_state": binding.last_observed_run_state.as_ref(),
        "execution_state": binding.last_observed_execution_state,
        "execution_status": binding_execution_status(binding),
        "execution_recovery": binding_recovery_kind(binding),
        "terminal": {
            "stop_reason": binding.terminal_stop_reason,
            "error_code": binding.terminal_error_code,
            "message": binding.terminal_message,
            "completed_at": binding.completed_at_unix,
        },
        "state_changed": state_changed,
        "replayed": replayed,
    })
}

impl ToolRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_agent_task(
        &self,
        auth: Option<&AuthContext>,
        title: String,
        instruction: String,
        assignee_agent_id: Option<String>,
        source_conversation_id: Option<String>,
        source_message_id: Option<String>,
        referenced_project_id: Option<String>,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.create_agent_task(
            &principal,
            NewAgentTask {
                title,
                instruction,
                assignee_agent_id,
                source_conversation_id,
                source_message_id,
                referenced_project_id,
                idempotency_key,
            },
        ) {
            Ok(result) => serialized_task_success(result),
            Err(error) => agent_task_error(error, RecoveryKind::RetrySame),
        }
    }

    pub(crate) fn list_agent_tasks(
        &self,
        auth: Option<&AuthContext>,
        assignee_agent_id: Option<String>,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        let offset = offset.unwrap_or(0);
        let limit = limit.unwrap_or(DEFAULT_AGENT_TASK_LIST_LIMIT);
        if limit == 0 {
            return ToolResult::err_with_output(
                format!("limit must be 1..={MAX_AGENT_TASK_LIST_LIMIT}"),
                json!({
                    "error_kind": "invalid_agent_task_list_limit",
                    "state_changed": false,
                }),
            )
            .with_recovery(RecoveryKind::FixInput);
        }
        let limit = limit.min(MAX_AGENT_TASK_LIST_LIMIT);
        match db.list_agent_tasks(&principal, assignee_agent_id.as_deref(), offset, limit) {
            Ok(result) => {
                let mut output = match to_value(&result) {
                    Ok(value) => value,
                    Err(error) => return agent_task_serialization_error(error),
                };
                if let Some(tasks) = output.get_mut("tasks").and_then(Value::as_array_mut) {
                    for task in tasks {
                        let Some(summary) = task.as_object_mut() else {
                            continue;
                        };
                        self.attach_live_attempt_ref(&principal, summary);
                    }
                }
                ToolResult::ok(output)
            }
            Err(error) => agent_task_error(error, RecoveryKind::Reobserve),
        }
    }

    pub(crate) fn read_agent_task(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.read_agent_task(&principal, &task_id) {
            Ok(task) => {
                let mut output = match to_value(json!({"task": task})) {
                    Ok(value) => value,
                    Err(error) => return agent_task_serialization_error(error),
                };
                if let Some(summary) = output
                    .pointer_mut("/task/summary")
                    .and_then(Value::as_object_mut)
                {
                    self.attach_live_attempt_ref(&principal, summary);
                }
                ToolResult::ok(output)
            }
            Err(error) => agent_task_error(error, RecoveryKind::Reobserve),
        }
    }

    pub(crate) fn assign_agent_task(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        assignee_agent_id: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.assign_agent_task(&principal, &task_id, &assignee_agent_id) {
            Ok(result) => serialized_task_success(result),
            Err(error) => agent_task_error(error, RecoveryKind::Reobserve),
        }
    }

    pub(crate) fn start_agent_task_attempt(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        assignee_agent_id: String,
        idempotency_key: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.start_agent_task_attempt(
            &principal,
            &task_id,
            &assignee_agent_id,
            &idempotency_key,
        ) {
            Ok(result) => {
                // A keyed start replay names the original start operation, whose
                // Attempt controller generation is always 1. The current Attempt
                // snapshot may report a later replacement generation, but silently
                // upgrading the selector would violate start idempotency and turn a
                // stale ref into a different continuation identity.
                let reference_generation = if result.replayed {
                    1
                } else {
                    result.attempt.attempt_controller_generation
                };
                let attempt_ref = self.issue_agent_task_attempt_ref(
                    &principal,
                    &task_id,
                    &result.attempt.attempt_id,
                    &assignee_agent_id,
                    &result.attempt_fence,
                    reference_generation,
                );
                let mut output = match to_value(&result) {
                    Ok(value) => value,
                    Err(error) => {
                        return ToolResult::err_with_output(
                            format!("Failed to serialize durable AgentTask result: {error}"),
                            json!({
                                "error_kind": "agent_task_result_serialization_failed",
                                "state_changed": false,
                            }),
                        )
                        .with_recovery(RecoveryKind::NoAction)
                    }
                };
                if let Some(attempt_ref) = attempt_ref {
                    if let Some(object) = output.as_object_mut() {
                        object.insert("attempt_ref".to_string(), Value::String(attempt_ref));
                    }
                }
                ToolResult::ok(output)
            }
            Err(error) => agent_task_error(error, RecoveryKind::RetrySame),
        }
    }

    fn issue_agent_task_attempt_ref(
        &self,
        principal: &crate::db::CommunicationPrincipal,
        task_id: &str,
        attempt_id: &str,
        assignee_agent_id: &str,
        attempt_fence: &str,
        attempt_controller_generation: i64,
    ) -> Option<String> {
        let db = self.communication_db.as_ref()?;
        match db.get_or_create_agent_task_attempt_reference(
            principal,
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
            chrono::Utc::now().timestamp_millis(),
        ) {
            Ok(record) => Some(format_agent_task_attempt_ref(record.ref_index)),
            Err(error) => {
                tracing::warn!(
                    error_kind = error.code(),
                    "agent task attempt ref was not issued"
                );
                None
            }
        }
    }

    fn attach_live_attempt_ref(
        &self,
        principal: &crate::db::CommunicationPrincipal,
        summary: &mut serde_json::Map<String, Value>,
    ) {
        let Some(task_id) = summary
            .get("task_id")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return;
        };
        let Some(attempt) = summary.get("latest_attempt").and_then(Value::as_object) else {
            return;
        };
        if attempt.get("lease_active").and_then(Value::as_bool) != Some(true) {
            return;
        }
        let Some(attempt_id) = attempt.get("attempt_id").and_then(Value::as_str) else {
            return;
        };
        let Some(assignee_agent_id) = attempt.get("assignee_agent_id").and_then(Value::as_str)
        else {
            return;
        };
        let Some(generation) = attempt
            .get("attempt_controller_generation")
            .and_then(Value::as_i64)
        else {
            return;
        };
        let Some(db) = self.communication_db.as_ref() else {
            return;
        };
        let pin = match db.live_agent_task_attempt_pin(principal, &task_id) {
            Ok(pin) => pin,
            Err(error) => {
                tracing::warn!(
                    error_kind = error.code(),
                    "agent task attempt ref was not issued for the observed Task"
                );
                return;
            }
        };
        let Some(pin) = pin else {
            return;
        };
        if pin.attempt_id != attempt_id
            || pin.assignee_agent_id != assignee_agent_id
            || pin.attempt_controller_generation != generation
        {
            return;
        }
        let Some(attempt_ref) = self.issue_agent_task_attempt_ref(
            principal,
            &task_id,
            &pin.attempt_id,
            &pin.assignee_agent_id,
            &pin.attempt_fence,
            pin.attempt_controller_generation,
        ) else {
            return;
        };
        summary.insert("attempt_ref".to_string(), Value::String(attempt_ref));
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_agent_task_attempt_selector(
        &self,
        auth: Option<&AuthContext>,
        attempt_ref: Option<String>,
        task_id: Option<String>,
        attempt_id: Option<String>,
        assignee_agent_id: Option<String>,
        attempt_fence: Option<String>,
        attempt_controller_generation: Option<i64>,
    ) -> Result<(String, String, String, String, i64), ToolResult> {
        let tuple_supplied = task_id.is_some()
            || attempt_id.is_some()
            || assignee_agent_id.is_some()
            || attempt_fence.is_some()
            || attempt_controller_generation.is_some();
        if let Some(attempt_ref) = attempt_ref {
            if tuple_supplied {
                return Err(attempt_selector_error(
                    "ambiguous_agent_task_attempt_selector",
                    "Pass attempt_ref or the exact task_id, attempt_id, assignee_agent_id, attempt_fence, and attempt_controller_generation, not both.",
                ));
            }
            let ref_index = match parse_agent_task_attempt_ref(&attempt_ref) {
                Some(index) => index,
                None => {
                    return Err(attempt_selector_error(
                        "invalid_agent_task_attempt_ref",
                        "attempt_ref must be a server-issued ~ta selector from start_agent_task_attempt, read_agent_task, or list_agent_tasks.",
                    ))
                }
            };
            let principal = match task_principal(auth) {
                Ok(principal) => principal,
                Err(result) => return Err(result),
            };
            let Some(db) = self.communication_db.as_ref() else {
                return Err(agent_task_store_unavailable());
            };
            let record = match db.lookup_agent_task_attempt_reference(&principal, ref_index) {
                Ok(record) => record,
                Err(error) => return Err(agent_task_error(error, RecoveryKind::UserAction)),
            };
            let Some(record) = record else {
                return Err(attempt_selector_error(
                    "unknown_agent_task_attempt_ref",
                    "attempt_ref does not name an Attempt for this caller. Read the owned Task or call start_agent_task_attempt again.",
                ));
            };
            return Ok((
                record.task_id,
                record.attempt_id,
                record.assignee_agent_id,
                record.attempt_fence,
                record.attempt_controller_generation,
            ));
        }
        match (
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
        ) {
            (
                Some(task_id),
                Some(attempt_id),
                Some(assignee_agent_id),
                Some(attempt_fence),
                Some(attempt_controller_generation),
            ) => Ok((
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            )),
            _ => Err(attempt_selector_error(
                "incomplete_agent_task_attempt_selector",
                "Pass attempt_ref or all of task_id, attempt_id, assignee_agent_id, attempt_fence, and attempt_controller_generation.",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_agent_task_endpoint_continuation_with_selector(
        &self,
        auth: Option<&AuthContext>,
        attempt_ref: Option<String>,
        task_id: Option<String>,
        attempt_id: Option<String>,
        assignee_agent_id: Option<String>,
        attempt_fence: Option<String>,
        attempt_controller_generation: Option<i64>,
    ) -> ToolResult {
        let (task_id, attempt_id, assignee_agent_id, attempt_fence, attempt_controller_generation) =
            match self.resolve_agent_task_attempt_selector(
                auth,
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            ) {
                Ok(selector) => selector,
                Err(result) => return result,
            };
        self.start_agent_task_endpoint_continuation(
            auth,
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
        )
    }

    pub(crate) fn start_workbench_agent_task_endpoint_continuation(
        &self,
        auth: Option<&AuthContext>,
        attempt_ref: String,
        endpoint_id: String,
        endpoint_controller_generation: i64,
    ) -> ToolResult {
        let (task_id, attempt_id, assignee_agent_id, attempt_fence, attempt_generation) = match self
            .resolve_agent_task_attempt_selector(
                auth,
                Some(attempt_ref),
                None,
                None,
                None,
                None,
                None,
            ) {
            Ok(selector) => selector,
            Err(result) => return result,
        };
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.start_agent_task_endpoint_continuation_pinned(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_generation,
            &endpoint_id,
            endpoint_controller_generation,
        ) {
            Ok(result) => {
                if let Some(controller) = self.agent_continuations.as_ref() {
                    controller.schedule_agent(&assignee_agent_id);
                }
                serialized_task_success(result)
            }
            Err(error) => agent_task_error(error, RecoveryKind::RetrySame),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_agent_task_endpoint_continuation(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.start_agent_task_endpoint_continuation(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
        ) {
            Ok(result) => {
                if let Some(controller) = self.agent_continuations.as_ref() {
                    controller.schedule_agent(&assignee_agent_id);
                }
                serialized_task_success(result)
            }
            Err(error) => agent_task_error(error, RecoveryKind::RetrySame),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_agent_task_coding_run_with_selector(
        &self,
        auth: Option<&AuthContext>,
        project: String,
        attempt_ref: Option<String>,
        task_id: Option<String>,
        attempt_id: Option<String>,
        assignee_agent_id: Option<String>,
        attempt_fence: Option<String>,
        attempt_controller_generation: Option<i64>,
        provider_id: String,
        config: Option<BTreeMap<String, CodingAgentConfigValue>>,
        timeout_secs: Option<u64>,
    ) -> ToolResult {
        let (task_id, attempt_id, assignee_agent_id, attempt_fence, attempt_controller_generation) =
            match self.resolve_agent_task_attempt_selector(
                auth,
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            ) {
                Ok(selector) => selector,
                Err(result) => return result,
            };
        // Resolve only identity. The canonical path still rechecks Project/provider authority,
        // live Attempt fencing and immutable binding intent before any external dispatch.
        self.start_agent_task_coding_run(
            auth,
            project,
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
            provider_id,
            config,
            timeout_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_agent_task_coding_run(
        &self,
        auth: Option<&AuthContext>,
        project: String,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
        _provider_id: String,
        _config: Option<BTreeMap<String, CodingAgentConfigValue>>,
        _timeout_secs: Option<u64>,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        if let Err(error) = db.agent_task_coding_run_start_context(
            &principal,
            &project,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
        ) {
            return agent_task_error(error, RecoveryKind::Reconcile);
        }
        ToolResult::err_with_output(
            "CodingAgent execution is unavailable in this runner build",
            json!({
                "error_kind": "coding_agent_unavailable",
                "task_id": task_id,
                "attempt_id": attempt_id,
                "execution_status": "not_started",
                "state_changed": false,
            }),
        )
        .with_recovery(RecoveryKind::NoAction)
    }

    pub(crate) async fn reconcile_agent_task_coding_run(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        let binding = match db.read_agent_task_coding_run_binding(&principal, &task_id, &attempt_id)
        {
            Ok(binding) => binding,
            Err(error) => return agent_task_error(error, RecoveryKind::Reconcile),
        };
        let binding = if matches!(
            binding.dispatch_state,
            AgentTaskCodingRunDispatchState::Bound
                | AgentTaskCodingRunDispatchState::OutcomeUnknown
        ) {
            match db.mark_agent_task_coding_run_reconcile_unavailable(
                &principal,
                &task_id,
                &attempt_id,
            ) {
                Ok(binding) => binding,
                Err(error) => return agent_task_error(error, RecoveryKind::Reconcile),
            }
        } else {
            binding
        };
        ToolResult::ok(coding_run_binding_projection(&binding, false, false))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn heartbeat_agent_task_attempt_with_selector(
        &self,
        auth: Option<&AuthContext>,
        attempt_ref: Option<String>,
        task_id: Option<String>,
        attempt_id: Option<String>,
        assignee_agent_id: Option<String>,
        attempt_fence: Option<String>,
        attempt_controller_generation: Option<i64>,
        active_turn_wake_id: Option<String>,
        active_turn_consume_token: Option<String>,
    ) -> ToolResult {
        let (task_id, attempt_id, assignee_agent_id, attempt_fence, attempt_controller_generation) =
            match self.resolve_agent_task_attempt_selector(
                auth,
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            ) {
                Ok(selector) => selector,
                Err(result) => return result,
            };
        self.heartbeat_agent_task_attempt(
            auth,
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
            active_turn_wake_id,
            active_turn_consume_token,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn heartbeat_agent_task_attempt(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
        active_turn_wake_id: Option<String>,
        active_turn_consume_token: Option<String>,
    ) -> ToolResult {
        if active_turn_wake_id.is_some() != active_turn_consume_token.is_some() {
            return ToolResult::err_with_output(
                "active_turn_wake_id and active_turn_consume_token must be provided together",
                json!({
                    "error_kind": "invalid_agent_task_active_turn_proof",
                    "state_changed": false,
                }),
            )
            .with_recovery(RecoveryKind::FixInput);
        }
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.heartbeat_agent_task_attempt_with_active_turn_proof(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
            active_turn_wake_id.as_deref(),
            active_turn_consume_token.as_deref(),
        ) {
            Ok(result) => serialized_task_success(result),
            Err(error) => agent_task_error(error, RecoveryKind::Reconcile),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_agent_task_attempt_with_selector(
        &self,
        auth: Option<&AuthContext>,
        attempt_ref: Option<String>,
        task_id: Option<String>,
        attempt_id: Option<String>,
        assignee_agent_id: Option<String>,
        attempt_fence: Option<String>,
        attempt_controller_generation: Option<i64>,
        outcome: String,
        terminal_result: Option<String>,
        terminal_reason: Option<String>,
        completion_key: String,
    ) -> ToolResult {
        let (task_id, attempt_id, assignee_agent_id, attempt_fence, attempt_controller_generation) =
            match self.resolve_agent_task_attempt_selector(
                auth,
                attempt_ref,
                task_id,
                attempt_id,
                assignee_agent_id,
                attempt_fence,
                attempt_controller_generation,
            ) {
                Ok(selector) => selector,
                Err(result) => return result,
            };
        self.complete_agent_task_attempt(
            auth,
            task_id,
            attempt_id,
            assignee_agent_id,
            attempt_fence,
            attempt_controller_generation,
            outcome,
            terminal_result,
            terminal_reason,
            completion_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_agent_task_attempt(
        &self,
        auth: Option<&AuthContext>,
        task_id: String,
        attempt_id: String,
        assignee_agent_id: String,
        attempt_fence: String,
        attempt_controller_generation: i64,
        outcome: String,
        terminal_result: Option<String>,
        terminal_reason: Option<String>,
        completion_key: String,
    ) -> ToolResult {
        let principal = match task_principal(auth) {
            Ok(principal) => principal,
            Err(result) => return result,
        };
        let outcome = match outcome.as_str() {
            "succeeded" => AgentTaskState::Succeeded,
            "failed" => AgentTaskState::Failed,
            _ => {
                return ToolResult::err_with_output(
                    "outcome must be succeeded or failed",
                    json!({
                        "error_kind": "invalid_agent_task_completion_outcome",
                        "state_changed": false,
                    }),
                )
                .with_recovery(RecoveryKind::FixInput)
            }
        };
        let Some(db) = self.communication_db.as_ref() else {
            return agent_task_store_unavailable();
        };
        match db.complete_agent_task_attempt(
            &principal,
            &task_id,
            &attempt_id,
            &assignee_agent_id,
            &attempt_fence,
            attempt_controller_generation,
            outcome,
            terminal_result.as_deref(),
            terminal_reason.as_deref(),
            &completion_key,
        ) {
            Ok(result) => {
                if result.state_changed {
                    if let Some(controller) = self.agent_continuations.as_ref() {
                        for agent_id in &result.attention_target_agent_ids {
                            controller.schedule_agent(agent_id);
                        }
                    }
                }
                if result.state_changed {
                    if let Some(controller) = self.agent_continuations.as_ref() {
                        for agent_id in &result.wait_target_agent_ids {
                            controller.schedule_agent(agent_id);
                        }
                    }
                }
                serialized_task_success(result)
            }
            Err(error) => agent_task_error(error, RecoveryKind::RetrySame),
        }
    }
}
