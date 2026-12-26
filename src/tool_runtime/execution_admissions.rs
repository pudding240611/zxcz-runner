//! Runtime execution admission control, per-key serialization, and atomic tombstone fencing.
//!
//! Uses durable SQLite (`self.project_reference_db`) whenever attached and falls
//! back to an identical in-memory state machine only for memory-only unit tests.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use webcodex_core::runner_job_lifecycle::RunnerJobLifecycle;
use webcodex_store::{
    AdmitExecutionRejection, ExistingExecutionAdmission, FenceExecutionRequestItemOutcome,
    FenceExecutionRequestsOutcome, MAX_RETAINED_EXECUTION_ADMISSIONS,
};
use webcodex_tool_contracts::tool_call::{
    is_valid_execution_client_request_id, ExecutionFenceItem,
};

use super::tool_result::ToolResult;
use super::ToolRuntime;
use crate::auth::AuthContext;

pub(crate) fn validate_client_request_id(id: &str) -> Result<(), String> {
    if is_valid_execution_client_request_id(id) {
        Ok(())
    } else {
        Err("client_request_id must contain 1..=128 ASCII [A-Za-z0-9._:-] characters".to_string())
    }
}

pub(crate) fn execution_admission_principal_partition(
    auth: Option<&AuthContext>,
) -> Result<String, String> {
    super::project_reference_principal_fingerprint(auth)
}

pub(crate) fn compute_execution_request_fingerprint(
    tool: &str,
    project_id: &str,
    payload: &Value,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex.execution-admission.v1\0");
    hasher.update(tool.as_bytes());
    hasher.update(b"\0");
    hasher.update(project_id.as_bytes());
    hasher.update(b"\0");
    let encoded = serde_json::to_vec(payload).unwrap_or_default();
    hasher.update(&encoded);
    format!("{:x}", hasher.finalize())
}

pub(crate) fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[derive(Debug, Clone)]
struct InMemoryAdmissionRow {
    admission_seq: i64,
    request_fingerprint: String,
    state: String,
    job_id: Option<String>,
    updated_at_ms: i64,
}

#[derive(Default)]
struct InMemoryAdmissionsState {
    next_seq: i64,
    min_retained_seq: i64,
    rows: HashMap<(String, String, String), InMemoryAdmissionRow>,
}

impl InMemoryAdmissionsState {
    fn evict_excess(&mut self, max_retained: usize) {
        if self.rows.len() <= max_retained {
            return;
        }
        let excess = self.rows.len() - max_retained;
        let mut evictable = self
            .rows
            .iter()
            .filter(|(_, row)| {
                matches!(
                    row.state.as_str(),
                    "job_assigned"
                        | "completed_sync"
                        | "rejected_pre_dispatch"
                        | "fenced_cancelled"
                )
            })
            .map(|(key, row)| (row.admission_seq, key.clone()))
            .collect::<Vec<_>>();
        evictable.sort_by(|a, b| a.0.cmp(&b.0));
        let mut max_evicted_seq = 0_i64;
        for (seq, key) in evictable.into_iter().take(excess) {
            if seq > max_evicted_seq {
                max_evicted_seq = seq;
            }
            self.rows.remove(&key);
        }
        if max_evicted_seq > 0 {
            self.min_retained_seq = self.min_retained_seq.max(max_evicted_seq.saturating_add(1));
        }
    }
}

/// Strict upper bound on simultaneously active execution-admission key locks.
pub(crate) const MAX_ADMISSION_KEY_LOCKS: usize = 512;
/// Maximum wait to acquire a per-`client_request_id` admission serialization lock.
pub(crate) const ADMISSION_KEY_LOCK_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionKeyLockError {
    Busy,
    Timeout,
}

#[derive(Default)]
pub(crate) struct InMemoryExecutionAdmissions {
    state: Mutex<InMemoryAdmissionsState>,
    key_locks: Mutex<HashMap<(String, String, String), Arc<tokio::sync::Mutex<()>>>>,
}

impl InMemoryExecutionAdmissions {
    pub(crate) fn try_key_lock_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        max_locks: usize,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, AdmissionKeyLockError> {
        let mut locks = self.key_locks.lock().unwrap_or_else(|poisoned| {
            tracing::warn!("execution admission key_locks mutex poisoned; recovering");
            poisoned.into_inner()
        });
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        if let Some(existing) = locks.get(&key) {
            return Ok(existing.clone());
        }
        if locks.len() >= max_locks {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            if locks.len() >= max_locks {
                return Err(AdmissionKeyLockError::Busy);
            }
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key, lock.clone());
        Ok(lock)
    }

    pub(crate) async fn acquire_key_lock_with_bounds(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        max_locks: usize,
        timeout: std::time::Duration,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, AdmissionKeyLockError> {
        let lock = self.try_key_lock_with_cap(
            principal_partition,
            project_id,
            client_request_id,
            max_locks,
        )?;
        tokio::time::timeout(timeout, lock.lock_owned())
            .await
            .map_err(|_| AdmissionKeyLockError::Timeout)
    }

    pub(crate) fn current_seq(&self) -> i64 {
        self.state.lock().unwrap().next_seq
    }

    pub(crate) fn lookup(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> Option<ExistingExecutionAdmission> {
        let state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        state
            .rows
            .get(&key)
            .map(|existing| ExistingExecutionAdmission {
                state: existing.state.clone(),
                admission_seq: existing.admission_seq,
                request_fingerprint: existing.request_fingerprint.clone(),
                job_id: existing.job_id.clone(),
                current_admission_seq: state.next_seq,
            })
    }

    pub(crate) fn admit(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
    ) -> Result<i64, AdmitExecutionRejection> {
        self.admit_with_cap(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
        max_retained: usize,
    ) -> Result<i64, AdmitExecutionRejection> {
        let mut state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        if let Some(existing) = state.rows.get(&key) {
            return Err(AdmitExecutionRejection::Existing(
                ExistingExecutionAdmission {
                    state: existing.state.clone(),
                    admission_seq: existing.admission_seq,
                    request_fingerprint: existing.request_fingerprint.clone(),
                    job_id: existing.job_id.clone(),
                    current_admission_seq: state.next_seq,
                },
            ));
        }
        let effective_sent_after = sent_after_seq.unwrap_or(0);
        if effective_sent_after < 0 || effective_sent_after > state.next_seq {
            return Err(AdmitExecutionRejection::InvalidSentAfterSeq {
                sent_after_seq: effective_sent_after,
                current_admission_seq: state.next_seq,
            });
        }
        if effective_sent_after < state.min_retained_seq {
            return Err(AdmitExecutionRejection::EvictedWindow {
                sent_after_seq: effective_sent_after,
                min_retained_seq: state.min_retained_seq,
                current_admission_seq: state.next_seq,
            });
        }
        let unresolved = state
            .rows
            .values()
            .filter(|row| row.state == "admitted_uncertain")
            .count();
        if max_retained == 0 || unresolved >= max_retained {
            return Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: max_retained as i64,
                current_admission_seq: state.next_seq,
            });
        }
        state.evict_excess(max_retained - 1);
        if state.rows.len() >= max_retained {
            return Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: max_retained as i64,
                current_admission_seq: state.next_seq,
            });
        }
        state.next_seq = state.next_seq.saturating_add(1);
        let seq = state.next_seq;
        state.rows.insert(
            key,
            InMemoryAdmissionRow {
                admission_seq: seq,
                request_fingerprint: request_fingerprint.to_string(),
                state: "admitted_uncertain".to_string(),
                job_id: None,
                updated_at_ms: now_ms,
            },
        );
        Ok(seq)
    }

    pub(crate) fn record_job(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        job_id: &str,
        now_ms: i64,
    ) -> i64 {
        let mut state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        if let Some(row) = state.rows.get_mut(&key) {
            if row.state == "admitted_uncertain" {
                row.state = "job_assigned".to_string();
                row.job_id = Some(job_id.to_string());
                row.updated_at_ms = now_ms;
            }
        }
        state.next_seq
    }

    pub(crate) fn record_completed_sync(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
    ) -> i64 {
        let mut state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        if let Some(row) = state.rows.get_mut(&key) {
            if matches!(row.state.as_str(), "admitted_uncertain" | "job_assigned") {
                row.state = "completed_sync".to_string();
                row.job_id = None;
                row.updated_at_ms = now_ms;
            }
        }
        state.next_seq
    }

    pub(crate) fn record_rejected_pre_dispatch(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
    ) -> i64 {
        let mut state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        if let Some(row) = state.rows.get_mut(&key) {
            if row.state == "admitted_uncertain" {
                row.state = "rejected_pre_dispatch".to_string();
                row.updated_at_ms = now_ms;
            }
        }
        state.next_seq
    }

    pub(crate) fn fence(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
    ) -> Result<FenceExecutionRequestsOutcome, String> {
        self.fence_with_cap(
            principal_partition,
            project_id,
            items,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
        )
    }

    pub(crate) fn fence_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        max_retained: usize,
    ) -> Result<FenceExecutionRequestsOutcome, String> {
        let mut state = self.state.lock().unwrap();
        let initial_next_seq = state.next_seq;
        let initial_min_retained_seq = state.min_retained_seq;
        for (_, sent_after_seq) in items {
            if *sent_after_seq < 0 || *sent_after_seq > initial_next_seq {
                return Err(format!(
                    "invalid_sent_after_seq: sent_after_seq {sent_after_seq} exceeds current_admission_seq {initial_next_seq}"
                ));
            }
        }
        let mut staging_rows = state.rows.clone();
        let mut staging_next_seq = state.next_seq;
        let mut staging_min_retained_seq = state.min_retained_seq;
        let mut outcomes = Vec::with_capacity(items.len());
        for (client_request_id, sent_after_seq) in items {
            let key = (
                principal_partition.to_string(),
                project_id.to_string(),
                client_request_id.clone(),
            );
            if let Some(existing) = staging_rows.get(&key) {
                outcomes.push(FenceExecutionRequestItemOutcome {
                    client_request_id: client_request_id.clone(),
                    status: existing.state.clone(),
                    admission_seq: Some(existing.admission_seq),
                    job_id: existing.job_id.clone(),
                });
                continue;
            }
            let unresolved_count = staging_rows
                .values()
                .filter(|row| {
                    !matches!(
                        row.state.as_str(),
                        "job_assigned"
                            | "completed_sync"
                            | "rejected_pre_dispatch"
                            | "fenced_cancelled"
                    )
                })
                .count();
            if max_retained == 0 || unresolved_count >= max_retained {
                if *sent_after_seq < initial_min_retained_seq {
                    outcomes.push(FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: "evicted_unknown".to_string(),
                        admission_seq: None,
                        job_id: None,
                    });
                    continue;
                }
                if max_retained == 0 {
                    return Err(
                        "execution_admission_capacity_exhausted: max_retained must be positive"
                            .to_string(),
                    );
                }
                return Err(format!(
                    "execution_admission_capacity_exhausted: all {max_retained} admission slots are occupied by unresolved uncertain executions"
                ));
            }
            let mut staged = InMemoryAdmissionsState {
                next_seq: staging_next_seq,
                min_retained_seq: staging_min_retained_seq,
                rows: std::mem::take(&mut staging_rows),
            };
            staged.evict_excess(max_retained - 1);
            if staged.rows.len() >= max_retained {
                if *sent_after_seq < initial_min_retained_seq {
                    staging_next_seq = staged.next_seq;
                    staging_min_retained_seq = staged.min_retained_seq;
                    staging_rows = staged.rows;
                    outcomes.push(FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: "evicted_unknown".to_string(),
                        admission_seq: None,
                        job_id: None,
                    });
                    continue;
                }
                return Err(format!(
                    "execution_admission_capacity_exhausted: all {max_retained} admission slots are occupied by unresolved uncertain executions"
                ));
            }
            staged.next_seq = staged.next_seq.saturating_add(1);
            let seq = staged.next_seq;
            staged.rows.insert(
                key,
                InMemoryAdmissionRow {
                    admission_seq: seq,
                    request_fingerprint: "tombstone".to_string(),
                    state: "fenced_cancelled".to_string(),
                    job_id: None,
                    updated_at_ms: now_ms,
                },
            );
            staging_next_seq = staged.next_seq;
            staging_min_retained_seq = staged.min_retained_seq;
            staging_rows = staged.rows;
            let status = if *sent_after_seq >= initial_min_retained_seq {
                "fenced_not_admitted"
            } else {
                "evicted_unknown"
            };
            outcomes.push(FenceExecutionRequestItemOutcome {
                client_request_id: client_request_id.clone(),
                status: status.to_string(),
                admission_seq: Some(seq),
                job_id: None,
            });
        }
        state.next_seq = staging_next_seq;
        state.min_retained_seq = staging_min_retained_seq;
        state.rows = staging_rows;
        Ok(FenceExecutionRequestsOutcome {
            current_admission_seq: state.next_seq,
            min_retained_seq: state.min_retained_seq,
            items: outcomes,
        })
    }
}

pub(crate) fn classify_fence_store_error(err_msg: &str) -> &'static str {
    let trimmed = err_msg.trim();
    if trimmed.starts_with("invalid_sent_after_seq") {
        "invalid_arguments"
    } else if trimmed.starts_with("execution_admission_capacity_exhausted") {
        "execution_admission_capacity_exhausted"
    } else {
        "store_unavailable"
    }
}

pub(crate) fn execution_admission_rejected_result(
    client_request_id: &str,
    rejection: &AdmitExecutionRejection,
) -> ToolResult {
    match rejection {
        AdmitExecutionRejection::Existing(existing) => {
            let fenced = existing.state == "fenced_cancelled";
            let uncertain = existing.state == "admitted_uncertain";
            let failure_kind = if fenced {
                "execution_request_fenced"
            } else {
                "duplicate_client_request_id"
            };
            let (command_started, execution_state, message) = if fenced {
                (
                    false,
                    "not_started",
                    format!(
                        "execution_request_fenced: client_request_id '{client_request_id}' was already fenced before arrival; command was not started"
                    ),
                )
            } else if uncertain {
                (
                    true,
                    "outcome_unknown",
                    format!(
                        "duplicate_client_request_id: client_request_id '{client_request_id}' was already admitted (state=admitted_uncertain) with no confirmed job_id; prior execution may have started and command was not redispatched. Inspect or fence '{client_request_id}' with fence_execution_requests before retrying."
                    ),
                )
            } else {
                (
                    false,
                    "not_started",
                    format!(
                        "duplicate_client_request_id: client_request_id '{client_request_id}' was already admitted (state={}); command was not redispatched",
                        existing.state
                    ),
                )
            };
            ToolResult::err_with_output(
                message,
                json!({
                    "command_started": command_started,
                    "command_completed": false,
                    "command_ok": false,
                    "exit_code": null,
                    "execution_state": execution_state,
                    "failure_kind": failure_kind,
                    "tool_failure": true,
                    "client_request_id": client_request_id,
                    "admission_state": existing.state,
                    "admission_seq": existing.admission_seq,
                    "job_id": existing.job_id,
                    "current_admission_seq": existing.current_admission_seq,
                    "server_recovery_state": "none",
                }),
            )
        }
        AdmitExecutionRejection::EvictedWindow {
            sent_after_seq,
            min_retained_seq,
            current_admission_seq,
        } => ToolResult::err_with_output(
            format!(
                "evicted_client_request_window: sent_after_seq {sent_after_seq} precedes min_retained_seq {min_retained_seq}; client_request_id '{client_request_id}' cannot be admitted safely"
            ),
            json!({
                "command_started": false,
                "command_completed": false,
                "command_ok": false,
                "exit_code": null,
                "execution_state": "not_started",
                "failure_kind": "evicted_client_request_window",
                "tool_failure": true,
                "client_request_id": client_request_id,
                "sent_after_seq": sent_after_seq,
                "min_retained_seq": min_retained_seq,
                "current_admission_seq": current_admission_seq,
                "server_recovery_state": "none",
            }),
        ),
        AdmitExecutionRejection::InvalidSentAfterSeq {
            sent_after_seq,
            current_admission_seq,
        } => ToolResult::err_with_output(
            format!(
                "invalid_sent_after_seq: sent_after_seq {sent_after_seq} is outside 0..={current_admission_seq}; command was not started"
            ),
            json!({
                "command_started": false,
                "command_completed": false,
                "command_ok": false,
                "exit_code": null,
                "execution_state": "not_started",
                "failure_kind": "invalid_sent_after_seq",
                "tool_failure": true,
                "client_request_id": client_request_id,
                "sent_after_seq": sent_after_seq,
                "current_admission_seq": current_admission_seq,
                "server_recovery_state": "none",
            }),
        ),
        AdmitExecutionRejection::CapacityExhausted {
            max_retained,
            current_admission_seq,
        } => ToolResult::err_with_output(
            format!(
                "execution_admission_capacity_exhausted: all {max_retained} admission slots are occupied by unresolved uncertain executions; command was not started"
            ),
            json!({
                "command_started": false,
                "command_completed": false,
                "command_ok": false,
                "exit_code": null,
                "execution_state": "not_started",
                "failure_kind": "execution_admission_capacity_exhausted",
                "tool_failure": true,
                "client_request_id": client_request_id,
                "max_retained": max_retained,
                "current_admission_seq": current_admission_seq,
                "server_recovery_state": "none",
            }),
        ),
    }
}

pub(crate) fn annotate_execution_lifecycle_and_admission(
    result: &mut ToolResult,
    client_request_id: Option<&str>,
    current_admission_seq: i64,
) {
    if !result.output.is_object() {
        result.output = json!({});
    }
    let Some(output) = result.output.as_object_mut() else {
        return;
    };
    let job_status = output
        .get("job_status")
        .and_then(Value::as_str)
        .map(str::to_string);
    let server_recovery_state = if job_status.as_deref() == Some("recovering") {
        "recovering"
    } else {
        "none"
    };
    let lifecycle = if let Some(status) = job_status.as_deref() {
        output
            .get("underlying_lifecycle")
            .and_then(Value::as_str)
            .and_then(|s| RunnerJobLifecycle::from_wire(s).ok())
            .or_else(|| {
                output
                    .get("lifecycle")
                    .and_then(Value::as_str)
                    .and_then(|s| RunnerJobLifecycle::from_wire(s).ok())
            })
            .or_else(|| RunnerJobLifecycle::from_wire(status).ok())
            .map(RunnerJobLifecycle::as_wire)
    } else {
        let execution_state = output.get("execution_state").and_then(Value::as_str);
        let exit_code = output.get("exit_code").and_then(Value::as_i64);
        let command_started = output.get("command_started").and_then(Value::as_bool);
        match execution_state {
            Some("completed") if exit_code == Some(0) => Some("completed"),
            Some("timed_out") => Some("timed_out"),
            Some("completed") if command_started == Some(true) => Some("failed"),
            _ => None,
        }
    };
    output.insert(
        "server_recovery_state".to_string(),
        json!(server_recovery_state),
    );
    if let Some(lifecycle) = lifecycle {
        output.insert("lifecycle".to_string(), json!(lifecycle));
    }
    if job_status.as_deref() == Some("recovering") {
        output.insert("terminal".to_string(), json!(false));
    }
    if let Some(req_id) = client_request_id {
        output.insert("client_request_id".to_string(), json!(req_id));
    }
    output.insert(
        "current_admission_seq".to_string(),
        json!(current_admission_seq),
    );
}

impl ToolRuntime {
    pub(crate) fn current_execution_admission_seq(&self) -> i64 {
        if let Some(db) = self.project_reference_db.as_ref() {
            db.current_execution_admission_seq().unwrap_or(0)
        } else {
            self.execution_admissions_fallback.current_seq()
        }
    }

    pub(crate) fn lookup_execution_admission_durable(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> Result<Option<ExistingExecutionAdmission>, String> {
        if let Some(db) = self.project_reference_db.as_ref() {
            db.lookup_execution_admission(principal_partition, project_id, client_request_id)
                .map_err(|e| format!("execution admission store error: {e}"))
        } else {
            Ok(self.execution_admissions_fallback.lookup(
                principal_partition,
                project_id,
                client_request_id,
            ))
        }
    }

    pub(crate) fn admission_key_lock_error_result(
        &self,
        principal_partition: &str,
        project_id: &str,
        req_id: &str,
        err: AdmissionKeyLockError,
        subject: &str,
    ) -> ToolResult {
        match err {
            AdmissionKeyLockError::Busy => {
                let mut result = super::process::process_tool_failure_result(
                    format!(
                        "execution admission concurrency limit reached; {subject} was not started."
                    ),
                    "execution_admission_busy",
                    crate::runner_protocol::ShellCommandExecutionState::NotStarted,
                );
                annotate_execution_lifecycle_and_admission(
                    &mut result,
                    Some(req_id),
                    self.current_execution_admission_seq(),
                );
                result
            }
            AdmissionKeyLockError::Timeout => {
                if let Ok(Some(existing)) =
                    self.lookup_execution_admission_durable(principal_partition, project_id, req_id)
                {
                    return execution_admission_rejected_result(
                        req_id,
                        &AdmitExecutionRejection::Existing(existing),
                    );
                }
                let mut result = super::process::outcome_unknown_result(format!(
                    "timed out waiting for concurrent execution admission lock on client_request_id '{req_id}'; another request with the same key may have started. Do not generate a new client_request_id; inspect or fence '{req_id}' with fence_execution_requests first."
                ));
                annotate_execution_lifecycle_and_admission(
                    &mut result,
                    Some(req_id),
                    self.current_execution_admission_seq(),
                );
                result
            }
        }
    }

    pub(crate) async fn acquire_execution_admission_key_lock(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, AdmissionKeyLockError> {
        self.execution_admissions_fallback
            .acquire_key_lock_with_bounds(
                principal_partition,
                project_id,
                client_request_id,
                MAX_ADMISSION_KEY_LOCKS,
                ADMISSION_KEY_LOCK_TIMEOUT,
            )
            .await
    }

    pub(crate) fn admit_execution_request_durable(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
    ) -> Result<Result<i64, AdmitExecutionRejection>, String> {
        let now_ms = now_unix_ms();
        if let Some(db) = self.project_reference_db.as_ref() {
            db.admit_execution_request(
                principal_partition,
                project_id,
                client_request_id,
                sent_after_seq,
                request_fingerprint,
                now_ms,
            )
            .map_err(|err| format!("execution admission store unavailable: {err}"))
        } else {
            Ok(self.execution_admissions_fallback.admit(
                principal_partition,
                project_id,
                client_request_id,
                sent_after_seq,
                request_fingerprint,
                now_ms,
            ))
        }
    }

    pub(crate) fn record_execution_admission_job_durable(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        job_id: &str,
    ) -> bool {
        let now_ms = now_unix_ms();
        if let Some(db) = self.project_reference_db.as_ref() {
            db.record_execution_admission_job(
                principal_partition,
                project_id,
                client_request_id,
                job_id,
                now_ms,
            )
            .is_ok()
        } else {
            self.execution_admissions_fallback.record_job(
                principal_partition,
                project_id,
                client_request_id,
                job_id,
                now_ms,
            );
            true
        }
    }

    pub(crate) fn record_execution_admission_completed_sync_durable(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> i64 {
        let now_ms = now_unix_ms();
        if let Some(db) = self.project_reference_db.as_ref() {
            db.record_execution_admission_completed_sync(
                principal_partition,
                project_id,
                client_request_id,
                now_ms,
            )
            .unwrap_or_else(|_| self.current_execution_admission_seq())
        } else {
            self.execution_admissions_fallback.record_completed_sync(
                principal_partition,
                project_id,
                client_request_id,
                now_ms,
            )
        }
    }

    pub(crate) fn record_execution_admission_rejected_pre_dispatch_durable(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> i64 {
        let now_ms = now_unix_ms();
        if let Some(db) = self.project_reference_db.as_ref() {
            db.record_execution_admission_rejected_pre_dispatch(
                principal_partition,
                project_id,
                client_request_id,
                now_ms,
            )
            .unwrap_or_else(|_| self.current_execution_admission_seq())
        } else {
            self.execution_admissions_fallback
                .record_rejected_pre_dispatch(
                    principal_partition,
                    project_id,
                    client_request_id,
                    now_ms,
                )
        }
    }

    fn fence_error_result(
        &self,
        project: &str,
        error_kind: &str,
        message: impl Into<String>,
    ) -> ToolResult {
        ToolResult::err_with_output(
            message,
            json!({
                "project": project,
                "error_kind": error_kind,
                "current_admission_seq": self.current_execution_admission_seq(),
            }),
        )
    }

    pub(crate) async fn fence_execution_requests(
        &self,
        project: String,
        items: Vec<ExecutionFenceItem>,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        if !(1..=32).contains(&items.len()) {
            return self.fence_error_result(
                &project,
                "invalid_arguments",
                "items must contain between 1 and 32 entries",
            );
        }
        let mut normalized_items = Vec::with_capacity(items.len());
        for item in items {
            if let Err(err) = validate_client_request_id(&item.client_request_id) {
                return self.fence_error_result(&project, "invalid_arguments", err);
            }
            if item.sent_after_seq < 0 {
                return self.fence_error_result(
                    &project,
                    "invalid_arguments",
                    "sent_after_seq must be >= 0",
                );
            }
            normalized_items.push((item.client_request_id, item.sent_after_seq));
        }

        let resolved = match self.resolve_project_input_for_auth(&project, auth).await {
            Ok(resolved) => resolved,
            Err(err) => {
                let mut result = err.into_tool_result();
                if !result.output.is_object() {
                    result.output = json!({});
                }
                if let Some(obj) = result.output.as_object_mut() {
                    obj.entry("project".to_string())
                        .or_insert_with(|| json!(project));
                    obj.entry("error_kind".to_string())
                        .or_insert_with(|| json!("project_not_found"));
                    obj.insert(
                        "current_admission_seq".to_string(),
                        json!(self.current_execution_admission_seq()),
                    );
                }
                return result;
            }
        };
        let principal_partition = match execution_admission_principal_partition(auth) {
            Ok(partition) => partition,
            Err(err) => {
                return self.fence_error_result(
                    &resolved.resolved_id,
                    "permission_denied",
                    format!("execution admission principal authority unavailable: {err}"),
                )
            }
        };
        let now_ms = now_unix_ms();
        let outcome = if let Some(db) = self.project_reference_db.as_ref() {
            match db.fence_execution_requests(
                &principal_partition,
                &resolved.resolved_id,
                &normalized_items,
                now_ms,
            ) {
                Ok(outcome) => outcome,
                Err(err) => {
                    let msg = err.to_string();
                    let error_kind = classify_fence_store_error(&msg);
                    let display = if error_kind == "store_unavailable" {
                        format!("execution admission fence failed: {msg}")
                    } else {
                        msg
                    };
                    return self.fence_error_result(&resolved.resolved_id, error_kind, display);
                }
            }
        } else {
            match self.execution_admissions_fallback.fence(
                &principal_partition,
                &resolved.resolved_id,
                &normalized_items,
                now_ms,
            ) {
                Ok(outcome) => outcome,
                Err(msg) => {
                    let error_kind = classify_fence_store_error(&msg);
                    let display = if error_kind == "store_unavailable" {
                        format!("execution admission fence failed: {msg}")
                    } else {
                        msg
                    };
                    return self.fence_error_result(&resolved.resolved_id, error_kind, display);
                }
            }
        };

        let items_json = outcome
            .items
            .into_iter()
            .map(|item| {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "client_request_id".to_string(),
                    json!(item.client_request_id),
                );
                obj.insert("status".to_string(), json!(item.status));
                if let Some(seq) = item.admission_seq {
                    obj.insert("admission_seq".to_string(), json!(seq));
                }
                if let Some(job_id) = item.job_id {
                    obj.insert("job_id".to_string(), json!(job_id));
                }
                Value::Object(obj)
            })
            .collect::<Vec<_>>();

        ToolResult::ok(json!({
            "project": resolved.resolved_id,
            "current_admission_seq": outcome.current_admission_seq,
            "min_retained_seq": outcome.min_retained_seq,
            "items": items_json,
        }))
    }
}

#[cfg(test)]
mod key_lock_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn admission_key_locks_enforce_strict_cap_eviction_and_acquisition_timeout() {
        let admissions = InMemoryExecutionAdmissions::default();
        let g1 = admissions
            .acquire_key_lock_with_bounds("p", "proj", "req-1", 2, Duration::from_secs(1))
            .await
            .expect("first lock");
        let _g2 = admissions
            .acquire_key_lock_with_bounds("p", "proj", "req-2", 2, Duration::from_secs(1))
            .await
            .expect("second lock");

        // Cap is saturated while both locks are held.
        assert_eq!(
            admissions
                .try_key_lock_with_cap("p", "proj", "req-3", 2)
                .unwrap_err(),
            AdmissionKeyLockError::Busy
        );

        // Concurrent acquisition on an already-held key times out cleanly.
        assert_eq!(
            admissions
                .acquire_key_lock_with_bounds("p", "proj", "req-1", 2, Duration::from_millis(30))
                .await
                .unwrap_err(),
            AdmissionKeyLockError::Timeout
        );

        // Dropping g1 lets eviction reclaim the idle slot for req-3.
        drop(g1);
        let _g3 = admissions
            .acquire_key_lock_with_bounds("p", "proj", "req-3", 2, Duration::from_secs(1))
            .await
            .expect("slot reclaimed after drop");
    }

    #[tokio::test]
    async fn admission_key_lock_timeout_preserves_replay_safety() {
        let runtime = ToolRuntime::new_for_tests();
        // Case 1: no admission row yet -> timeout must fail closed as outcome_unknown (never NotStarted).
        let unknown = runtime.admission_key_lock_error_result(
            "principal-a",
            "agent:r1:p1",
            "req-in-flight",
            AdmissionKeyLockError::Timeout,
            "command",
        );
        assert!(!unknown.success);
        assert_eq!(unknown.output["execution_state"], "outcome_unknown");
        assert_eq!(unknown.output["command_started"], true);
        assert_eq!(unknown.output["failure_kind"], "outcome_unknown");
        assert_eq!(unknown.output["client_request_id"], "req-in-flight");

        // Case 2: durable admission exists as admitted_uncertain (no job_id yet) ->
        // BOTH lock timeout AND post-lock duplicate rejection must fail closed with
        // execution_state="outcome_unknown" and command_started=true (never not_started).
        runtime
            .admit_execution_request_durable(
                "principal-a",
                "agent:r1:p1",
                "req-uncertain",
                Some(0),
                "fp-0",
            )
            .expect("store ok")
            .expect("admitted");
        let uncertain = runtime.admission_key_lock_error_result(
            "principal-a",
            "agent:r1:p1",
            "req-uncertain",
            AdmissionKeyLockError::Timeout,
            "command",
        );
        assert!(!uncertain.success);
        assert_eq!(uncertain.output["execution_state"], "outcome_unknown");
        assert_eq!(uncertain.output["command_started"], true);
        assert_eq!(
            uncertain.output["failure_kind"],
            "duplicate_client_request_id"
        );
        assert_eq!(uncertain.output["admission_state"], "admitted_uncertain");
        assert_eq!(uncertain.output["client_request_id"], "req-uncertain");

        let post_lock_rej = runtime
            .admit_execution_request_durable(
                "principal-a",
                "agent:r1:p1",
                "req-uncertain",
                Some(0),
                "fp-0",
            )
            .expect("store ok")
            .expect_err("duplicate must reject");
        let post_lock_res = execution_admission_rejected_result("req-uncertain", &post_lock_rej);
        assert!(!post_lock_res.success);
        assert_eq!(post_lock_res.output["execution_state"], "outcome_unknown");
        assert_eq!(post_lock_res.output["command_started"], true);
        assert_eq!(
            post_lock_res.output["admission_state"],
            "admitted_uncertain"
        );

        // Case 3: durable admission already committed with job_id -> timeout resolves to duplicate_client_request_id with job_id.
        runtime
            .admit_execution_request_durable(
                "principal-a",
                "agent:r1:p1",
                "req-committed",
                Some(0),
                "fp-1",
            )
            .expect("store ok")
            .expect("admitted");
        assert!(runtime.record_execution_admission_job_durable(
            "principal-a",
            "agent:r1:p1",
            "req-committed",
            "wc_job_existing_1",
        ));
        let dup = runtime.admission_key_lock_error_result(
            "principal-a",
            "agent:r1:p1",
            "req-committed",
            AdmissionKeyLockError::Timeout,
            "command",
        );
        assert!(!dup.success);
        assert_eq!(dup.output["failure_kind"], "duplicate_client_request_id");
        assert_eq!(dup.output["job_id"], "wc_job_existing_1");
        assert_eq!(dup.output["admission_state"], "job_assigned");
    }

    #[test]
    fn in_memory_record_completed_sync_clears_deleted_hidden_job_id() {
        let admissions = InMemoryExecutionAdmissions::default();
        let seq = admissions
            .admit("principal-a", "agent:r1:p1", "req-hidden", None, "fp-1", 10)
            .expect("admitted");
        assert_eq!(seq, 1);
        admissions.record_job(
            "principal-a",
            "agent:r1:p1",
            "req-hidden",
            "wc_job_hidden_mem",
            11,
        );
        admissions.record_completed_sync("principal-a", "agent:r1:p1", "req-hidden", 12);

        let outcome = admissions
            .fence(
                "principal-a",
                "agent:r1:p1",
                &[("req-hidden".to_string(), 0)],
                13,
            )
            .expect("fence ok");
        assert_eq!(outcome.items.len(), 1);
        assert_eq!(outcome.items[0].status, "completed_sync");
        assert_eq!(outcome.items[0].job_id, None);
    }
}
