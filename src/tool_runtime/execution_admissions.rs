//! Runtime execution admission control, per-key serialization, and atomic tombstone fencing.
//!
//! Uses durable SQLite (`self.project_reference_db`) whenever attached and falls
//! back to an identical in-memory state machine only for memory-only unit tests.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zxcz_core::runner_job_lifecycle::RunnerJobLifecycle;
use zxcz_store::{
    AdmitExecutionRejection, ExistingExecutionAdmission, FenceExecutionRequestItemOutcome,
    FenceExecutionRequestsOutcome, EXECUTION_ADMISSION_TTL_MS, MAX_RETAINED_ADMISSION_SCOPES,
    MAX_RETAINED_EXECUTION_ADMISSIONS, PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS,
    PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS,
};
use zxcz_tool_contracts::tool_call::{is_valid_execution_client_request_id, ExecutionFenceItem};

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

#[derive(Debug, Clone, Copy, Default)]
struct InMemoryScopeWatermark {
    min_retained_seq: i64,
    updated_at_ms: i64,
}

#[derive(Default)]
struct InMemoryAdmissionsState {
    next_seq: i64,
    untracked_min_retained_seq: i64,
    scopes: HashMap<(String, String), InMemoryScopeWatermark>,
    rows: HashMap<(String, String, String), InMemoryAdmissionRow>,
}

fn is_evictable_admission_state(state: &str) -> bool {
    matches!(
        state,
        "job_assigned" | "completed_sync" | "rejected_pre_dispatch" | "fenced_cancelled"
    )
}

impl InMemoryAdmissionsState {
    fn scope_min_retained_seq(&self, principal_partition: &str, project_id: &str) -> i64 {
        // Tracked scopes keep their own isolated watermark so pruning an
        // unrelated scope into `untracked_min_retained_seq` never raises an
        // active scope's floor. Untracked or previously pruned scopes fall back
        // to `untracked_min_retained_seq` and fail closed.
        self.scopes
            .get(&(principal_partition.to_string(), project_id.to_string()))
            .map(|entry| entry.min_retained_seq)
            .unwrap_or(self.untracked_min_retained_seq)
    }

    fn touch_scope(&mut self, principal_partition: &str, project_id: &str, now_ms: i64) {
        let untracked_floor = self.untracked_min_retained_seq;
        let entry = self
            .scopes
            .entry((principal_partition.to_string(), project_id.to_string()))
            .or_insert(InMemoryScopeWatermark {
                min_retained_seq: untracked_floor,
                updated_at_ms: now_ms,
            });
        entry.updated_at_ms = entry.updated_at_ms.max(now_ms);
    }

    fn record_eviction(&mut self, key: &(String, String, String), seq: i64) {
        let untracked_floor = self.untracked_min_retained_seq;
        let entry =
            self.scopes
                .entry((key.0.clone(), key.1.clone()))
                .or_insert(InMemoryScopeWatermark {
                    min_retained_seq: untracked_floor,
                    updated_at_ms: 0,
                });
        entry.min_retained_seq = entry.min_retained_seq.max(seq.saturating_add(1));
    }

    fn ensure_scope_slot_for_insert(
        &mut self,
        target_principal: &str,
        target_project: &str,
        max_retained_scopes: usize,
    ) -> bool {
        if max_retained_scopes == 0 {
            return false;
        }
        if self
            .scopes
            .contains_key(&(target_principal.to_string(), target_project.to_string()))
        {
            return true;
        }
        if self.scopes.len() < max_retained_scopes {
            return true;
        }
        self.prune_excess_scopes(
            Some((target_principal, target_project)),
            max_retained_scopes.saturating_sub(1),
        );
        self.scopes.len() < max_retained_scopes
    }

    fn prune_excess_scopes(
        &mut self,
        protected_scope: Option<(&str, &str)>,
        max_retained_scopes: usize,
    ) {
        if self.scopes.len() <= max_retained_scopes {
            return;
        }
        let excess = self.scopes.len() - max_retained_scopes;
        let mut candidates = self
            .scopes
            .iter()
            .filter(|((p, proj), _)| {
                let is_protected =
                    protected_scope.is_some_and(|(tp, tproj)| p == tp && proj == tproj);
                !is_protected
                    && !self.rows.iter().any(|((rp, rproj, _), row)| {
                        rp == p && rproj == proj && row.state == "admitted_uncertain"
                    })
            })
            .map(|(scope_key, meta)| {
                (
                    (meta.updated_at_ms, scope_key.clone()),
                    meta.min_retained_seq,
                )
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut max_pruned_floor = self.untracked_min_retained_seq;
        for ((_, scope_key), scope_min_seq) in candidates.into_iter().take(excess) {
            let mut max_deleted_seq: Option<i64> = None;
            self.rows.retain(|(p, proj, _), row| {
                if p == &scope_key.0 && proj == &scope_key.1 {
                    max_deleted_seq = Some(
                        max_deleted_seq
                            .map_or(row.admission_seq, |prev| prev.max(row.admission_seq)),
                    );
                    false
                } else {
                    true
                }
            });
            let effective_floor = match max_deleted_seq {
                Some(seq) => scope_min_seq.max(seq.saturating_add(1)),
                None => scope_min_seq,
            };
            max_pruned_floor = max_pruned_floor.max(effective_floor);
            self.scopes.remove(&scope_key);
        }
        self.untracked_min_retained_seq = self.untracked_min_retained_seq.max(max_pruned_floor);
    }

    fn evict_for_insert(
        &mut self,
        target_principal: &str,
        target_project: &str,
        now_ms: i64,
        global_max_retained: usize,
        per_scope_floor: usize,
        per_scope_max_retained: usize,
    ) {
        let cutoff_ms = (EXECUTION_ADMISSION_TTL_MS > 0 && now_ms > EXECUTION_ADMISSION_TTL_MS)
            .then(|| now_ms - EXECUTION_ADMISSION_TTL_MS);

        // Step 0: target-scope TTL cleanup above floor and per-scope cap.
        let mut scope_count = self
            .rows
            .keys()
            .filter(|(p, proj, _)| p == target_principal && proj == target_project)
            .count();
        if scope_count > per_scope_floor {
            if let Some(cutoff) = cutoff_ms {
                let mut expired = self
                    .rows
                    .iter()
                    .filter(|((p, proj, _), row)| {
                        p == target_principal
                            && proj == target_project
                            && is_evictable_admission_state(&row.state)
                            && row.updated_at_ms < cutoff
                    })
                    .map(|(k, row)| (row.admission_seq, k.clone()))
                    .collect::<Vec<_>>();
                expired.sort_by_key(|(seq, _)| *seq);
                for (seq, key) in expired.into_iter().take(scope_count - per_scope_floor) {
                    self.rows.remove(&key);
                    self.record_eviction(&key, seq);
                    scope_count -= 1;
                }
            }
        }
        let target_scope_cap = per_scope_max_retained.saturating_sub(1);
        if scope_count > target_scope_cap {
            let mut victims = self
                .rows
                .iter()
                .filter(|((p, proj, _), row)| {
                    p == target_principal
                        && proj == target_project
                        && is_evictable_admission_state(&row.state)
                })
                .map(|(k, row)| (row.admission_seq, k.clone()))
                .collect::<Vec<_>>();
            victims.sort_by_key(|(seq, _)| *seq);
            for (seq, key) in victims.into_iter().take(scope_count - target_scope_cap) {
                self.rows.remove(&key);
                self.record_eviction(&key, seq);
            }
        }

        // Steps 1-3: global hard cap across all scopes.
        let target_global_cap = global_max_retained.saturating_sub(1);
        if self.rows.len() <= target_global_cap {
            return;
        }
        let mut remaining_excess = self.rows.len() - target_global_cap;
        let mut scope_counts: HashMap<(String, String), usize> = HashMap::new();
        for (p, proj, _) in self.rows.keys() {
            *scope_counts.entry((p.clone(), proj.clone())).or_insert(0) += 1;
        }

        // Tier 1 (TTL expired in over-floor scopes) then Tier 2 (over-floor scopes).
        for expired_only in [true, false] {
            if remaining_excess == 0 {
                break;
            }
            if expired_only && cutoff_ms.is_none() {
                continue;
            }
            let mut candidates = self
                .rows
                .iter()
                .filter(|((p, proj, _), row)| {
                    let count = scope_counts
                        .get(&(p.clone(), proj.clone()))
                        .copied()
                        .unwrap_or(0);
                    count > per_scope_floor
                        && is_evictable_admission_state(&row.state)
                        && (!expired_only
                            || cutoff_ms.is_some_and(|cutoff| row.updated_at_ms < cutoff))
                })
                .map(|(k, row)| (row.admission_seq, k.clone()))
                .collect::<Vec<_>>();
            candidates.sort_by_key(|(seq, _)| *seq);
            for (seq, key) in candidates {
                if remaining_excess == 0 {
                    break;
                }
                let scope_key = (key.0.clone(), key.1.clone());
                let count = scope_counts.get(&scope_key).copied().unwrap_or(0);
                if count <= per_scope_floor {
                    continue;
                }
                self.rows.remove(&key);
                self.record_eviction(&key, seq);
                scope_counts.insert(scope_key, count - 1);
                remaining_excess -= 1;
            }
        }

        // Tier 3: global hard-cap LRU fallback when every scope is <= floor.
        if remaining_excess > 0 {
            let mut lru_candidates = self
                .rows
                .iter()
                .filter(|(_, row)| is_evictable_admission_state(&row.state))
                .map(|(k, row)| {
                    let scope_updated = self
                        .scopes
                        .get(&(k.0.clone(), k.1.clone()))
                        .map(|s| s.updated_at_ms)
                        .unwrap_or(row.updated_at_ms);
                    ((scope_updated, row.admission_seq), k.clone())
                })
                .collect::<Vec<_>>();
            lru_candidates.sort_by_key(|(order_key, _)| *order_key);
            for ((_, seq), key) in lru_candidates.into_iter().take(remaining_excess) {
                self.rows.remove(&key);
                self.record_eviction(&key, seq);
            }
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
        self.admit_with_limits(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
            PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS as usize,
            PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
            MAX_RETAINED_ADMISSION_SCOPES as usize,
        )
    }

    #[cfg(test)]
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
        let floor = (PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS as usize).min(max_retained);
        self.admit_with_limits(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            max_retained,
            floor,
            max_retained,
            MAX_RETAINED_ADMISSION_SCOPES as usize,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_with_limits(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
        max_retained: usize,
        per_scope_floor: usize,
        per_scope_max_retained: usize,
        max_retained_scopes: usize,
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
        let scope_min_retained_seq = state.scope_min_retained_seq(principal_partition, project_id);
        if effective_sent_after < scope_min_retained_seq {
            return Err(AdmitExecutionRejection::EvictedWindow {
                sent_after_seq: effective_sent_after,
                min_retained_seq: scope_min_retained_seq,
                current_admission_seq: state.next_seq,
            });
        }
        let unresolved = state
            .rows
            .values()
            .filter(|row| row.state == "admitted_uncertain")
            .count();
        let scope_unresolved = state
            .rows
            .iter()
            .filter(|((p, proj, _), row)| {
                p == principal_partition && proj == project_id && row.state == "admitted_uncertain"
            })
            .count();
        if max_retained == 0
            || per_scope_max_retained == 0
            || max_retained_scopes == 0
            || unresolved >= max_retained
            || scope_unresolved >= per_scope_max_retained
        {
            let cap = if scope_unresolved >= per_scope_max_retained {
                per_scope_max_retained
            } else {
                max_retained
            };
            return Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: cap as i64,
                current_admission_seq: state.next_seq,
            });
        }
        if !state.ensure_scope_slot_for_insert(principal_partition, project_id, max_retained_scopes)
        {
            return Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: max_retained_scopes as i64,
                current_admission_seq: state.next_seq,
            });
        }
        state.evict_for_insert(
            principal_partition,
            project_id,
            now_ms,
            max_retained,
            per_scope_floor,
            per_scope_max_retained,
        );
        let scope_count_after = state
            .rows
            .keys()
            .filter(|(p, proj, _)| p == principal_partition && proj == project_id)
            .count();
        if state.rows.len() >= max_retained || scope_count_after >= per_scope_max_retained {
            let cap = if scope_count_after >= per_scope_max_retained {
                per_scope_max_retained
            } else {
                max_retained
            };
            return Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: cap as i64,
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
        state.touch_scope(principal_partition, project_id, now_ms);
        state.prune_excess_scopes(Some((principal_partition, project_id)), max_retained_scopes);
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
        let mut updated = false;
        if let Some(row) = state.rows.get_mut(&key) {
            if row.state == "admitted_uncertain" {
                row.state = "job_assigned".to_string();
                row.job_id = Some(job_id.to_string());
                row.updated_at_ms = now_ms;
                updated = true;
            }
        }
        if updated {
            state.touch_scope(principal_partition, project_id, now_ms);
            state.prune_excess_scopes(None, MAX_RETAINED_ADMISSION_SCOPES as usize);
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
        self.record_completed_sync_with_scope_cap(
            principal_partition,
            project_id,
            client_request_id,
            now_ms,
            MAX_RETAINED_ADMISSION_SCOPES as usize,
        )
    }

    fn record_completed_sync_with_scope_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
        max_retained_scopes: usize,
    ) -> i64 {
        let mut state = self.state.lock().unwrap();
        let key = (
            principal_partition.to_string(),
            project_id.to_string(),
            client_request_id.to_string(),
        );
        let mut updated = false;
        if let Some(row) = state.rows.get_mut(&key) {
            if matches!(row.state.as_str(), "admitted_uncertain" | "job_assigned") {
                row.state = "completed_sync".to_string();
                row.job_id = None;
                row.updated_at_ms = now_ms;
                updated = true;
            }
        }
        if updated {
            state.touch_scope(principal_partition, project_id, now_ms);
            state.prune_excess_scopes(None, max_retained_scopes);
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
        let mut updated = false;
        if let Some(row) = state.rows.get_mut(&key) {
            if row.state == "admitted_uncertain" {
                row.state = "rejected_pre_dispatch".to_string();
                row.updated_at_ms = now_ms;
                updated = true;
            }
        }
        if updated {
            state.touch_scope(principal_partition, project_id, now_ms);
            state.prune_excess_scopes(None, MAX_RETAINED_ADMISSION_SCOPES as usize);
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
        self.fence_with_limits(
            principal_partition,
            project_id,
            items,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
            PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS as usize,
            PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS as usize,
            MAX_RETAINED_ADMISSION_SCOPES as usize,
        )
    }

    #[cfg(test)]
    pub(crate) fn fence_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        max_retained: usize,
    ) -> Result<FenceExecutionRequestsOutcome, String> {
        let floor = (PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS as usize).min(max_retained);
        self.fence_with_limits(
            principal_partition,
            project_id,
            items,
            now_ms,
            max_retained,
            floor,
            max_retained,
            MAX_RETAINED_ADMISSION_SCOPES as usize,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fence_with_limits(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        max_retained: usize,
        per_scope_floor: usize,
        per_scope_max_retained: usize,
        max_retained_scopes: usize,
    ) -> Result<FenceExecutionRequestsOutcome, String> {
        let mut state = self.state.lock().unwrap();
        let initial_next_seq = state.next_seq;
        let initial_scope_min_retained_seq =
            state.scope_min_retained_seq(principal_partition, project_id);
        for (_, sent_after_seq) in items {
            if *sent_after_seq < 0 || *sent_after_seq > initial_next_seq {
                return Err(format!(
                    "invalid_sent_after_seq: sent_after_seq {sent_after_seq} exceeds current_admission_seq {initial_next_seq}"
                ));
            }
        }

        // Pre-read all existing admissions in this batch BEFORE any tombstone
        // insertion or eviction so an earlier absent item in the same batch
        // cannot evict a later item's existing `job_assigned` row.
        let mut initial_existing: HashMap<String, (String, i64, Option<String>)> = HashMap::new();
        for (client_request_id, _) in items {
            if initial_existing.contains_key(client_request_id) {
                continue;
            }
            let key = (
                principal_partition.to_string(),
                project_id.to_string(),
                client_request_id.clone(),
            );
            if let Some(existing) = state.rows.get(&key) {
                initial_existing.insert(
                    client_request_id.clone(),
                    (
                        existing.state.clone(),
                        existing.admission_seq,
                        existing.job_id.clone(),
                    ),
                );
            }
        }

        // Compute the conservative minimum `sent_after_seq` per distinct
        // `client_request_id` in this batch so mixed cursors on duplicate IDs
        // always fail closed as `evicted_unknown` if any duplicate predates
        // `initial_scope_min_retained_seq`.
        let mut min_sent_after_by_id: HashMap<&str, i64> = HashMap::new();
        for (client_request_id, sent_after_seq) in items {
            min_sent_after_by_id
                .entry(client_request_id.as_str())
                .and_modify(|min_seq| {
                    if *sent_after_seq < *min_seq {
                        *min_seq = *sent_after_seq;
                    }
                })
                .or_insert(*sent_after_seq);
        }

        // Upfront capacity validation avoids cloning the full rows/scopes maps:
        // tombstones are evictable and never increase `admitted_uncertain`, so
        // if unresolved rows do not saturate capacity, in-place mutation cannot
        // fail mid-batch.
        let unresolved_count = state
            .rows
            .values()
            .filter(|row| !is_evictable_admission_state(&row.state))
            .count();
        let scope_unresolved_count = state
            .rows
            .iter()
            .filter(|((p, proj, _), row)| {
                p == principal_partition
                    && proj == project_id
                    && !is_evictable_admission_state(&row.state)
            })
            .count();
        let capacity_exhausted = max_retained == 0
            || per_scope_max_retained == 0
            || unresolved_count >= max_retained
            || scope_unresolved_count >= per_scope_max_retained;

        let mut batch_outcomes: HashMap<String, FenceExecutionRequestItemOutcome> = HashMap::new();
        if capacity_exhausted {
            let mut outcomes = Vec::with_capacity(items.len());
            for (client_request_id, _) in items {
                if let Some(cached) = batch_outcomes.get(client_request_id) {
                    outcomes.push(cached.clone());
                    continue;
                }
                if let Some((existing_state, admission_seq, job_id)) =
                    initial_existing.get(client_request_id)
                {
                    let item = FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: existing_state.clone(),
                        admission_seq: Some(*admission_seq),
                        job_id: job_id.clone(),
                    };
                    batch_outcomes.insert(client_request_id.clone(), item.clone());
                    outcomes.push(item);
                    continue;
                }
                let effective_sent_after = min_sent_after_by_id[client_request_id.as_str()];
                if effective_sent_after < initial_scope_min_retained_seq {
                    let item = FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: "evicted_unknown".to_string(),
                        admission_seq: None,
                        job_id: None,
                    };
                    batch_outcomes.insert(client_request_id.clone(), item.clone());
                    outcomes.push(item);
                    continue;
                }
                if max_retained == 0 || per_scope_max_retained == 0 {
                    return Err(
                        "execution_admission_capacity_exhausted: max_retained must be positive"
                            .to_string(),
                    );
                }
                let effective_cap = if scope_unresolved_count >= per_scope_max_retained {
                    per_scope_max_retained
                } else {
                    max_retained
                };
                return Err(format!(
                    "execution_admission_capacity_exhausted: all {effective_cap} admission slots are occupied by unresolved uncertain executions"
                ));
            }
            return Ok(FenceExecutionRequestsOutcome {
                current_admission_seq: state.next_seq,
                min_retained_seq: initial_scope_min_retained_seq,
                items: outcomes,
            });
        }

        let mut outcomes = Vec::with_capacity(items.len());
        for (client_request_id, _) in items {
            if let Some(cached) = batch_outcomes.get(client_request_id) {
                outcomes.push(cached.clone());
                continue;
            }
            let effective_sent_after = min_sent_after_by_id[client_request_id.as_str()];
            if let Some((existing_state, admission_seq, job_id)) =
                initial_existing.get(client_request_id)
            {
                let item = FenceExecutionRequestItemOutcome {
                    client_request_id: client_request_id.clone(),
                    status: existing_state.clone(),
                    admission_seq: Some(*admission_seq),
                    job_id: job_id.clone(),
                };
                batch_outcomes.insert(client_request_id.clone(), item.clone());
                outcomes.push(item);
                continue;
            }
            if !state.ensure_scope_slot_for_insert(
                principal_partition,
                project_id,
                max_retained_scopes,
            ) {
                let item = FenceExecutionRequestItemOutcome {
                    client_request_id: client_request_id.clone(),
                    status: "evicted_unknown".to_string(),
                    admission_seq: None,
                    job_id: None,
                };
                batch_outcomes.insert(client_request_id.clone(), item.clone());
                outcomes.push(item);
                continue;
            }

            state.evict_for_insert(
                principal_partition,
                project_id,
                now_ms,
                max_retained,
                per_scope_floor,
                per_scope_max_retained,
            );
            state.next_seq = state.next_seq.saturating_add(1);
            let seq = state.next_seq;
            let key = (
                principal_partition.to_string(),
                project_id.to_string(),
                client_request_id.clone(),
            );
            state.rows.insert(
                key,
                InMemoryAdmissionRow {
                    admission_seq: seq,
                    request_fingerprint: "tombstone".to_string(),
                    state: "fenced_cancelled".to_string(),
                    job_id: None,
                    updated_at_ms: now_ms,
                },
            );
            state.touch_scope(principal_partition, project_id, now_ms);
            state.prune_excess_scopes(Some((principal_partition, project_id)), max_retained_scopes);
            let status = if effective_sent_after >= initial_scope_min_retained_seq {
                "fenced_not_admitted"
            } else {
                "evicted_unknown"
            };
            let item = FenceExecutionRequestItemOutcome {
                client_request_id: client_request_id.clone(),
                status: status.to_string(),
                admission_seq: Some(seq),
                job_id: None,
            };
            batch_outcomes.insert(client_request_id.clone(), item.clone());
            outcomes.push(item);
        }
        let final_min_retained_seq = state.scope_min_retained_seq(principal_partition, project_id);
        Ok(FenceExecutionRequestsOutcome {
            current_admission_seq: state.next_seq,
            min_retained_seq: final_min_retained_seq,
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

    #[test]
    fn in_memory_multi_project_noise_isolation_matches_store_semantics() {
        let admissions = InMemoryExecutionAdmissions::default();
        let base_ts = 1_750_000_000_000_i64;

        let b_seq = admissions
            .admit("principal-a", "proj-b", "b-seed", Some(0), "fp-b", base_ts)
            .expect("b seed admitted");
        admissions.record_completed_sync("principal-a", "proj-b", "b-seed", base_ts + 1);

        let mut cur = b_seq;
        for idx in 0..5_000_i64 {
            let id = format!("a-{idx}");
            cur = admissions
                .admit(
                    "principal-a",
                    "proj-a",
                    &id,
                    Some(cur),
                    "fp-a",
                    base_ts + 10 + idx,
                )
                .expect("a admitted");
            admissions.record_completed_sync("principal-a", "proj-a", &id, base_ts + 10 + idx);
        }

        let fence_b = admissions
            .fence(
                "principal-a",
                "proj-b",
                &[("b-missing".to_string(), b_seq)],
                base_ts + 10_000,
            )
            .expect("fence b ok");
        assert_eq!(fence_b.min_retained_seq, 0);
        assert_eq!(fence_b.items[0].status, "fenced_not_admitted");

        let fence_a = admissions
            .fence(
                "principal-a",
                "proj-a",
                &[("a-0".to_string(), 1)],
                base_ts + 10_001,
            )
            .expect("fence a ok");
        assert!(fence_a.min_retained_seq > 1);
        assert_eq!(fence_a.items[0].status, "evicted_unknown");
    }

    #[test]
    fn in_memory_batch_fence_preserves_later_existing_job_assigned_when_earlier_tombstone_evicts() {
        let admissions = InMemoryExecutionAdmissions::default();
        let seq1 = admissions
            .admit_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .expect("req-1 admitted");
        admissions.record_job("p", "proj-1", "req-1", "job-mem-1", 101);
        let seq2 = admissions
            .admit_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .expect("req-2 admitted");
        admissions.record_completed_sync("p", "proj-1", "req-2", 103);

        let outcome = admissions
            .fence_with_cap(
                "p",
                "proj-1",
                &[("absent-first".to_string(), seq2), ("req-1".to_string(), 0)],
                200,
                2,
            )
            .expect("batch fence ok");
        assert_eq!(outcome.items.len(), 2);
        assert_eq!(outcome.items[0].status, "fenced_not_admitted");
        assert_eq!(outcome.items[1].status, "job_assigned");
        assert_eq!(outcome.items[1].admission_seq, Some(seq1));
        assert_eq!(outcome.items[1].job_id.as_deref(), Some("job-mem-1"));
    }

    #[test]
    fn in_memory_scope_metadata_pruning_enforces_cap_and_fails_closed() {
        let admissions = InMemoryExecutionAdmissions::default();
        let mut cur = 0_i64;
        for (idx, (proj, ts)) in [
            ("proj-1", 1_000_i64),
            ("proj-2", 2_000_i64),
            ("proj-3", 3_000_i64),
            ("proj-4", 4_000_i64),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("req-{idx}");
            cur = admissions
                .admit_with_limits("p", proj, &id, Some(cur), "fp", ts, 32, 4, 8, 3)
                .expect("admitted");
            admissions.record_completed_sync("p", proj, &id, ts + 1);
        }

        {
            let state = admissions.state.lock().unwrap();
            assert_eq!(state.scopes.len(), 3);
            assert!(state.untracked_min_retained_seq >= 2);
        }

        let outcome = admissions
            .fence_with_limits(
                "p",
                "proj-1",
                &[("req-0".to_string(), 0)],
                5_000,
                32,
                4,
                8,
                3,
            )
            .expect("fence pruned scope ok");
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert!(outcome.min_retained_seq >= 2);
    }

    #[test]
    fn in_memory_batch_fence_duplicate_client_request_ids_return_identical_outcome() {
        let admissions = InMemoryExecutionAdmissions::default();
        let seq1 = admissions
            .admit_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .expect("req-1 admitted");
        admissions.record_completed_sync("p", "proj-1", "req-1", 101);
        let seq2 = admissions
            .admit_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .expect("req-2 admitted");
        admissions.record_completed_sync("p", "proj-1", "req-2", 103);
        let _seq3 = admissions
            .admit_with_cap("p", "proj-1", "req-3", Some(seq2), "fp-3", 104, 2)
            .expect("req-3 admitted");

        let outcome = admissions
            .fence_with_cap(
                "p",
                "proj-1",
                &[
                    ("req-1".to_string(), 0),
                    ("req-1".to_string(), 0),
                    ("fresh-absent".to_string(), 3),
                    ("fresh-absent".to_string(), 3),
                ],
                200,
                4,
            )
            .expect("batch fence ok");
        assert_eq!(outcome.items.len(), 4);
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert_eq!(outcome.items[0], outcome.items[1]);
        assert_eq!(outcome.items[2].status, "fenced_not_admitted");
        assert_eq!(outcome.items[2], outcome.items[3]);
    }

    #[test]
    fn in_memory_pruning_high_seq_scope_never_raises_watermark_of_active_tracked_scope() {
        let admissions = InMemoryExecutionAdmissions::default();
        let y_seq = admissions
            .admit_with_limits("p", "proj-y", "y-1", Some(0), "fp-y", 2_000, 64, 4, 16, 2)
            .expect("y admitted");
        admissions.record_completed_sync("p", "proj-y", "y-1", 2_001);

        let mut cur = y_seq;
        for idx in 0..4_i64 {
            let id = format!("x-{idx}");
            cur = admissions
                .admit_with_limits(
                    "p",
                    "proj-x",
                    &id,
                    Some(cur),
                    "fp-x",
                    1_000 + idx,
                    64,
                    4,
                    16,
                    2,
                )
                .expect("x admitted");
            admissions.record_completed_sync("p", "proj-x", &id, 1_000 + idx);
        }

        cur = admissions
            .admit_with_limits("p", "proj-z", "z-1", Some(cur), "fp-z", 3_000, 64, 4, 16, 2)
            .expect("z admitted");
        admissions.record_completed_sync("p", "proj-z", "z-1", 3_001);
        assert_eq!(cur, 6);

        let fence_y = admissions
            .fence_with_limits(
                "p",
                "proj-y",
                &[("y-absent".to_string(), y_seq)],
                4_000,
                64,
                4,
                16,
                2,
            )
            .expect("fence y ok");
        assert_eq!(fence_y.min_retained_seq, 0);
        assert_eq!(fence_y.items[0].status, "fenced_not_admitted");

        let fence_x = admissions
            .fence_with_limits(
                "p",
                "proj-x",
                &[("x-0".to_string(), 1)],
                4_001,
                64,
                4,
                16,
                2,
            )
            .expect("fence x ok");
        assert!(fence_x.min_retained_seq >= 6);
        assert_eq!(fence_x.items[0].status, "evicted_unknown");
    }

    #[test]
    fn in_memory_scope_cap_saturated_by_admitted_uncertain_fails_closed_for_new_scopes() {
        let admissions = InMemoryExecutionAdmissions::default();
        let s1 = admissions
            .admit_with_limits("p", "proj-1", "u-1", Some(0), "fp-1", 1_000, 32, 4, 8, 2)
            .expect("s1");
        let s2 = admissions
            .admit_with_limits("p", "proj-2", "u-2", Some(s1), "fp-2", 2_000, 32, 4, 8, 2)
            .expect("s2");

        let err = admissions
            .admit_with_limits("p", "proj-3", "u-3", Some(s2), "fp-3", 3_000, 32, 4, 8, 2)
            .expect_err("new scope must fail closed");
        assert_eq!(
            err,
            AdmitExecutionRejection::CapacityExhausted {
                max_retained: 2,
                current_admission_seq: s2,
            }
        );

        let fenced = admissions
            .fence_with_limits(
                "p",
                "proj-3",
                &[("f-3".to_string(), s2)],
                3_001,
                32,
                4,
                8,
                2,
            )
            .expect("fence saturated scope returns evicted_unknown");
        assert_eq!(fenced.items[0].status, "evicted_unknown");
        assert_eq!(fenced.items[0].admission_seq, None);
        assert_eq!(admissions.state.lock().unwrap().scopes.len(), 2);

        admissions.record_completed_sync("p", "proj-1", "u-1", 3_002);
        let s3 = admissions
            .admit_with_limits("p", "proj-3", "u-3", Some(s2), "fp-3", 3_003, 32, 4, 8, 2)
            .expect("s3 succeeds after proj-1 completes");
        assert_eq!(s3, 3);
        assert_eq!(admissions.state.lock().unwrap().scopes.len(), 2);
    }

    #[test]
    fn in_memory_batch_fence_mixed_cursors_on_duplicate_id_and_saturated_duplicates_fail_closed() {
        let admissions = InMemoryExecutionAdmissions::default();
        let seq1 = admissions
            .admit_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .expect("req-1");
        admissions.record_completed_sync("p", "proj-1", "req-1", 101);
        let seq2 = admissions
            .admit_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .expect("req-2");
        let seq3 = admissions
            .admit_with_cap("p", "proj-1", "req-3", Some(seq2), "fp-3", 104, 2)
            .expect("req-3");
        assert_eq!(seq3, 3);

        let mixed = admissions
            .fence_with_cap(
                "p",
                "proj-1",
                &[
                    ("dup-high-first".to_string(), 3),
                    ("dup-high-first".to_string(), 0),
                    ("dup-low-first".to_string(), 0),
                    ("dup-low-first".to_string(), 3),
                ],
                200,
                6,
            )
            .expect("mixed duplicate cursors ok");
        assert_eq!(mixed.items[0].status, "evicted_unknown");
        assert_eq!(mixed.items[0], mixed.items[1]);
        assert_eq!(mixed.items[2].status, "evicted_unknown");
        assert_eq!(mixed.items[2], mixed.items[3]);

        let saturated = admissions
            .fence_with_cap(
                "p",
                "proj-1",
                &[("sat-dup".to_string(), 3), ("sat-dup".to_string(), 0)],
                201,
                2,
            )
            .expect("saturated duplicate cursors ok");
        assert_eq!(saturated.items[0].status, "evicted_unknown");
        assert_eq!(saturated.items[0].admission_seq, None);
        assert_eq!(saturated.items[0], saturated.items[1]);
    }

    #[test]
    fn in_memory_terminal_transition_prunes_transitioning_scope_immediately_when_over_cap() {
        let admissions = InMemoryExecutionAdmissions::default();
        let s1 = admissions
            .admit_with_limits("p", "proj-1", "u-1", Some(0), "fp", 1_000, 32, 4, 8, 3)
            .expect("s1");
        let s2 = admissions
            .admit_with_limits("p", "proj-2", "u-2", Some(s1), "fp", 2_000, 32, 4, 8, 3)
            .expect("s2");
        let _s3 = admissions
            .admit_with_limits("p", "proj-3", "u-3", Some(s2), "fp", 3_000, 32, 4, 8, 3)
            .expect("s3");

        admissions.record_completed_sync_with_scope_cap("p", "proj-1", "u-1", 1_001, 2);
        assert_eq!(admissions.state.lock().unwrap().scopes.len(), 2);
    }
}
