//! Durable SQLite execution-admission ledger and atomic tombstone fence.
//!
//! `wc_execution_admissions` guarantees single-admission mutual exclusion and
//! eliminates the in-flight race between execution arrival and recovery fencing:
//! fencing an absent `client_request_id` atomically inserts a `fenced_cancelled`
//! tombstone in the same SQLite `IMMEDIATE` transaction so any late-arriving
//! request collides with the tombstone and fails closed without dispatching.

use super::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::collections::{BTreeMap, HashMap};

/// Global soft/hard ceiling on retained rows across all scopes in
/// `wc_execution_admissions`.
pub const MAX_RETAINED_EXECUTION_ADMISSIONS: i64 = 32_768;

/// Guaranteed minimum retained rows per active `(principal_partition, project_id)`
/// scope before cross-scope eviction pressure or TTL expiry can evict that scope.
pub const PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS: i64 = 512;

/// Per-scope retention cap before a single busy scope evicts its own oldest
/// terminal/fenced rows and advances only its own `min_retained_seq` watermark.
pub const PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS: i64 = 4_096;

/// Maximum retained per-scope watermark rows in `wc_execution_admission_scopes`.
/// When exceeded, the least-recently-updated scopes are pruned after folding
/// their effective eviction watermarks monotonically into the global floor.
pub const MAX_RETAINED_ADMISSION_SCOPES: i64 = 1_024;

/// 24-hour retention TTL in milliseconds; rows above a scope's guaranteed floor
/// are retained within this window unless per-scope or global caps require eviction.
pub const EXECUTION_ADMISSION_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmissionRetentionPolicy {
    pub global_max_retained: i64,
    pub per_scope_floor: i64,
    pub per_scope_max_retained: i64,
    pub max_retained_scopes: i64,
    pub ttl_ms: i64,
}

impl Default for AdmissionRetentionPolicy {
    fn default() -> Self {
        Self {
            global_max_retained: MAX_RETAINED_EXECUTION_ADMISSIONS,
            per_scope_floor: PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS,
            per_scope_max_retained: PER_SCOPE_MAX_RETAINED_EXECUTION_ADMISSIONS,
            max_retained_scopes: MAX_RETAINED_ADMISSION_SCOPES,
            ttl_ms: EXECUTION_ADMISSION_TTL_MS,
        }
    }
}

impl AdmissionRetentionPolicy {
    #[cfg(test)]
    pub(crate) fn for_single_cap(max_retained: i64) -> Self {
        let cap = max_retained.max(0);
        Self {
            global_max_retained: max_retained,
            per_scope_floor: PER_SCOPE_MIN_RETAINED_EXECUTION_ADMISSIONS.min(cap),
            per_scope_max_retained: cap,
            max_retained_scopes: MAX_RETAINED_ADMISSION_SCOPES,
            ttl_ms: EXECUTION_ADMISSION_TTL_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingExecutionAdmission {
    pub state: String,
    pub admission_seq: i64,
    pub request_fingerprint: String,
    pub job_id: Option<String>,
    pub current_admission_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitExecutionRejection {
    Existing(ExistingExecutionAdmission),
    EvictedWindow {
        sent_after_seq: i64,
        min_retained_seq: i64,
        current_admission_seq: i64,
    },
    InvalidSentAfterSeq {
        sent_after_seq: i64,
        current_admission_seq: i64,
    },
    CapacityExhausted {
        max_retained: i64,
        current_admission_seq: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceExecutionRequestItemOutcome {
    pub client_request_id: String,
    pub status: String,
    pub admission_seq: Option<i64>,
    pub job_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceExecutionRequestsOutcome {
    pub current_admission_seq: i64,
    pub min_retained_seq: i64,
    pub items: Vec<FenceExecutionRequestItemOutcome>,
}

fn ensure_meta_row(tx: &rusqlite::Transaction<'_>) -> anyhow::Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO wc_execution_admission_meta (singleton_id, next_seq, min_retained_seq)
         VALUES (1, 0, 0)",
        [],
    )?;
    Ok(())
}

fn read_meta_row(tx: &rusqlite::Transaction<'_>) -> anyhow::Result<(i64, i64)> {
    ensure_meta_row(tx)?;
    let row = tx.query_row(
        "SELECT next_seq, min_retained_seq FROM wc_execution_admission_meta WHERE singleton_id = 1",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    Ok(row)
}

fn read_effective_scope_min_retained_seq(
    tx: &rusqlite::Transaction<'_>,
    principal_partition: &str,
    project_id: &str,
    untracked_min_retained_seq: i64,
) -> anyhow::Result<i64> {
    let scope_min = tx
        .query_row(
            "SELECT min_retained_seq
             FROM wc_execution_admission_scopes
             WHERE principal_partition = ?1 AND project_id = ?2",
            params![principal_partition, project_id],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    // Tracked scopes keep their own isolated watermark so pruning an unrelated
    // scope into `untracked_min_retained_seq` never raises an active scope's
    // floor. Untracked or previously pruned scopes fall back to
    // `untracked_min_retained_seq` and fail closed.
    Ok(scope_min.unwrap_or(untracked_min_retained_seq))
}

fn scope_exists_in_tx(
    tx: &rusqlite::Transaction<'_>,
    principal_partition: &str,
    project_id: &str,
) -> anyhow::Result<bool> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM wc_execution_admission_scopes
            WHERE principal_partition = ?1 AND project_id = ?2
         )",
        params![principal_partition, project_id],
        |row| row.get(0),
    )?;
    Ok(exists)
}

fn touch_scope_activity(
    tx: &rusqlite::Transaction<'_>,
    principal_partition: &str,
    project_id: &str,
    untracked_min_retained_seq: i64,
    now_ms: i64,
) -> anyhow::Result<()> {
    tx.execute(
        "INSERT INTO wc_execution_admission_scopes (
            principal_partition, project_id, min_retained_seq, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(principal_partition, project_id) DO UPDATE SET
            updated_at_ms = MAX(wc_execution_admission_scopes.updated_at_ms, excluded.updated_at_ms)",
        params![
            principal_partition,
            project_id,
            untracked_min_retained_seq,
            now_ms
        ],
    )?;
    Ok(())
}

/// Ensure room for a new scope row when `max_retained_scopes` is enforced.
/// Returns `Ok(true)` if the scope already exists or a slot is available after
/// pruning; returns `Ok(false)` when every existing scope holds unresolved
/// `admitted_uncertain` rows so no scope can be pruned without violating the
/// strict cap.
fn ensure_scope_slot_for_insert_in_tx(
    tx: &rusqlite::Transaction<'_>,
    target_principal: &str,
    target_project: &str,
    max_retained_scopes: i64,
) -> anyhow::Result<bool> {
    if max_retained_scopes <= 0 {
        return Ok(false);
    }
    if scope_exists_in_tx(tx, target_principal, target_project)? {
        return Ok(true);
    }
    let scope_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM wc_execution_admission_scopes",
        [],
        |row| row.get(0),
    )?;
    if scope_count < max_retained_scopes {
        return Ok(true);
    }
    prune_excess_admission_scopes_in_tx(
        tx,
        Some((target_principal, target_project)),
        max_retained_scopes.saturating_sub(1),
    )?;
    let count_after: i64 = tx.query_row(
        "SELECT COUNT(*) FROM wc_execution_admission_scopes",
        [],
        |row| row.get(0),
    )?;
    Ok(count_after < max_retained_scopes)
}

/// Bound `wc_execution_admission_scopes` metadata growth by pruning the
/// least-recently-updated scopes (optionally excluding `protected_scope` and
/// always excluding any scope with unresolved `admitted_uncertain` rows).
/// Before deleting a scope's metadata or any residual admission rows, its
/// effective eviction floor is folded monotonically into
/// `wc_execution_admission_meta.min_retained_seq` so subsequent queries against
/// the pruned scope still fail closed.
pub(crate) fn prune_excess_admission_scopes_in_tx(
    tx: &rusqlite::Transaction<'_>,
    protected_scope: Option<(&str, &str)>,
    max_retained_scopes: i64,
) -> anyhow::Result<()> {
    if max_retained_scopes < 0 {
        return Ok(());
    }
    let scope_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM wc_execution_admission_scopes",
        [],
        |row| row.get(0),
    )?;
    if scope_count <= max_retained_scopes {
        return Ok(());
    }
    let excess = scope_count - max_retained_scopes;
    let victims = if let Some((target_principal, target_project)) = protected_scope {
        let mut stmt = tx.prepare(
            "SELECT s.principal_partition, s.project_id, s.min_retained_seq
             FROM wc_execution_admission_scopes s
             WHERE NOT (s.principal_partition = ?1 AND s.project_id = ?2)
               AND NOT EXISTS (
                   SELECT 1 FROM wc_execution_admissions a
                   WHERE a.principal_partition = s.principal_partition
                     AND a.project_id = s.project_id
                     AND a.state = 'admitted_uncertain'
               )
             ORDER BY s.updated_at_ms ASC, s.principal_partition ASC, s.project_id ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![target_principal, target_project, excess], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    } else {
        let mut stmt = tx.prepare(
            "SELECT s.principal_partition, s.project_id, s.min_retained_seq
             FROM wc_execution_admission_scopes s
             WHERE NOT EXISTS (
                   SELECT 1 FROM wc_execution_admissions a
                   WHERE a.principal_partition = s.principal_partition
                     AND a.project_id = s.project_id
                     AND a.state = 'admitted_uncertain'
               )
             ORDER BY s.updated_at_ms ASC, s.principal_partition ASC, s.project_id ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![excess], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if victims.is_empty() {
        return Ok(());
    }
    let mut max_pruned_floor = 0_i64;
    for (principal_partition, project_id, scope_min_seq) in victims {
        let max_deleted_seq: Option<i64> = tx.query_row(
            "SELECT MAX(admission_seq) FROM wc_execution_admissions
             WHERE principal_partition = ?1 AND project_id = ?2",
            params![principal_partition, project_id],
            |row| row.get(0),
        )?;
        let effective_floor = match max_deleted_seq {
            Some(seq) => scope_min_seq.max(seq.saturating_add(1)),
            None => scope_min_seq,
        };
        if effective_floor > max_pruned_floor {
            max_pruned_floor = effective_floor;
        }
        tx.execute(
            "DELETE FROM wc_execution_admissions
             WHERE principal_partition = ?1 AND project_id = ?2",
            params![principal_partition, project_id],
        )?;
        tx.execute(
            "DELETE FROM wc_execution_admission_scopes
             WHERE principal_partition = ?1 AND project_id = ?2",
            params![principal_partition, project_id],
        )?;
    }
    if max_pruned_floor > 0 {
        tx.execute(
            "UPDATE wc_execution_admission_meta
             SET min_retained_seq = MAX(min_retained_seq, ?1)
             WHERE singleton_id = 1",
            params![max_pruned_floor],
        )?;
    }
    Ok(())
}

fn advance_scope_watermarks(
    tx: &rusqlite::Transaction<'_>,
    evicted_by_scope: &BTreeMap<(String, String), i64>,
    untracked_min_retained_seq: i64,
) -> anyhow::Result<()> {
    for ((principal_partition, project_id), max_evicted_seq) in evicted_by_scope {
        let evicted_min = max_evicted_seq.saturating_add(1);
        let initial_min = evicted_min.max(untracked_min_retained_seq);
        tx.execute(
            "INSERT INTO wc_execution_admission_scopes (
                principal_partition, project_id, min_retained_seq, updated_at_ms
             ) VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(principal_partition, project_id) DO UPDATE SET
                min_retained_seq = MAX(wc_execution_admission_scopes.min_retained_seq, ?4)",
            params![principal_partition, project_id, initial_min, evicted_min],
        )?;
    }
    Ok(())
}

fn delete_victims(
    tx: &rusqlite::Transaction<'_>,
    victims: Vec<(String, String, String, i64)>,
    evicted_by_scope: &mut BTreeMap<(String, String), i64>,
    target_scope: (&str, &str),
) -> anyhow::Result<(i64, i64)> {
    let mut deleted = 0_i64;
    let mut target_deleted = 0_i64;
    for (principal_partition, project_id, client_request_id, admission_seq) in victims {
        tx.execute(
            "DELETE FROM wc_execution_admissions
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
            params![principal_partition, project_id, client_request_id],
        )?;
        if principal_partition == target_scope.0 && project_id == target_scope.1 {
            target_deleted += 1;
        }
        evicted_by_scope
            .entry((principal_partition, project_id))
            .and_modify(|max_seq| {
                if admission_seq > *max_seq {
                    *max_seq = admission_seq;
                }
            })
            .or_insert(admission_seq);
        deleted += 1;
    }
    Ok((deleted, target_deleted))
}

fn query_scope_evictable_victims(
    tx: &rusqlite::Transaction<'_>,
    principal_partition: &str,
    project_id: &str,
    limit: i64,
    expired_before_ms: Option<i64>,
) -> anyhow::Result<Vec<(String, String, String, i64)>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    if let Some(cutoff_ms) = expired_before_ms {
        let has_expired: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM wc_execution_admissions
                WHERE principal_partition = ?1
                  AND project_id = ?2
                  AND updated_at_ms < ?3
             )",
            params![principal_partition, project_id, cutoff_ms],
            |row| row.get(0),
        )?;
        if !has_expired {
            return Ok(Vec::new());
        }
        let mut stmt = tx.prepare(
            "SELECT principal_partition, project_id, client_request_id, admission_seq
             FROM wc_execution_admissions
             WHERE principal_partition = ?1
               AND project_id = ?2
               AND state IN ('job_assigned', 'completed_sync', 'rejected_pre_dispatch', 'fenced_cancelled')
               AND updated_at_ms < ?3
             ORDER BY admission_seq ASC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![principal_partition, project_id, cutoff_ms, limit],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    } else {
        let mut stmt = tx.prepare(
            "SELECT principal_partition, project_id, client_request_id, admission_seq
             FROM wc_execution_admissions
             WHERE principal_partition = ?1
               AND project_id = ?2
               AND state IN ('job_assigned', 'completed_sync', 'rejected_pre_dispatch', 'fenced_cancelled')
             ORDER BY admission_seq ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![principal_partition, project_id, limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

fn evict_over_floor_scopes_in_tx(
    tx: &rusqlite::Transaction<'_>,
    surplus_by_scope: &mut [(String, String, i64)],
    remaining_excess: &mut i64,
    expired_before_ms: Option<i64>,
    evicted_by_scope: &mut BTreeMap<(String, String), i64>,
    target_scope: (&str, &str),
) -> anyhow::Result<(i64, i64)> {
    if *remaining_excess <= 0 || surplus_by_scope.is_empty() {
        return Ok((0, 0));
    }
    let mut candidates = Vec::new();
    for (idx, (principal_partition, project_id, surplus)) in surplus_by_scope.iter().enumerate() {
        let fetch_limit = (*surplus).min(*remaining_excess);
        if fetch_limit <= 0 {
            continue;
        }
        let rows = query_scope_evictable_victims(
            tx,
            principal_partition,
            project_id,
            fetch_limit,
            expired_before_ms,
        )?;
        for row in rows {
            candidates.push((idx, row));
        }
    }
    candidates.sort_by_key(|(_, row)| row.3);
    let mut selected = Vec::new();
    for (idx, row) in candidates {
        if *remaining_excess <= 0 {
            break;
        }
        if surplus_by_scope[idx].2 <= 0 {
            continue;
        }
        surplus_by_scope[idx].2 -= 1;
        *remaining_excess -= 1;
        selected.push(row);
    }
    delete_victims(tx, selected, evicted_by_scope, target_scope)
}

fn evict_for_insert_in_tx(
    tx: &rusqlite::Transaction<'_>,
    target_principal: &str,
    target_project: &str,
    now_ms: i64,
    global_min_retained_seq: i64,
    policy: AdmissionRetentionPolicy,
) -> anyhow::Result<(i64, i64)> {
    let mut evicted_by_scope: BTreeMap<(String, String), i64> = BTreeMap::new();
    let target_scope = (target_principal, target_project);
    let cutoff_ms = (policy.ttl_ms > 0 && now_ms > policy.ttl_ms).then(|| now_ms - policy.ttl_ms);

    // Step 0: target-scope TTL cleanup above guaranteed floor and per-scope cap.
    let mut scope_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM wc_execution_admissions
         WHERE principal_partition = ?1 AND project_id = ?2",
        params![target_principal, target_project],
        |row| row.get(0),
    )?;
    if scope_count > policy.per_scope_floor {
        if let Some(cutoff) = cutoff_ms {
            let ttl_victims = query_scope_evictable_victims(
                tx,
                target_principal,
                target_project,
                scope_count - policy.per_scope_floor,
                Some(cutoff),
            )?;
            let (deleted, _) =
                delete_victims(tx, ttl_victims, &mut evicted_by_scope, target_scope)?;
            scope_count -= deleted;
        }
    }
    let target_scope_cap = policy.per_scope_max_retained.saturating_sub(1);
    if scope_count > target_scope_cap {
        let cap_victims = query_scope_evictable_victims(
            tx,
            target_principal,
            target_project,
            scope_count - target_scope_cap,
            None,
        )?;
        let (deleted, _) = delete_victims(tx, cap_victims, &mut evicted_by_scope, target_scope)?;
        scope_count -= deleted;
    }

    // Step 1-3: global hard cap check across all scopes.
    let mut total_count: i64 =
        tx.query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |row| {
            row.get(0)
        })?;
    let target_global_cap = policy.global_max_retained.saturating_sub(1);
    if total_count > target_global_cap {
        let mut remaining_excess = total_count - target_global_cap;
        let mut surplus_by_scope = {
            let mut stmt = tx.prepare(
                "SELECT principal_partition, project_id, COUNT(*)
                 FROM wc_execution_admissions
                 GROUP BY principal_partition, project_id
                 HAVING COUNT(*) > ?1",
            )?;
            let rows = stmt.query_map(params![policy.per_scope_floor], |row| {
                let count = row.get::<_, i64>(2)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    count - policy.per_scope_floor,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        // Tier 1: expired rows in scopes above their guaranteed floor.
        if let Some(cutoff) = cutoff_ms {
            let (deleted, target_deleted) = evict_over_floor_scopes_in_tx(
                tx,
                &mut surplus_by_scope,
                &mut remaining_excess,
                Some(cutoff),
                &mut evicted_by_scope,
                target_scope,
            )?;
            total_count -= deleted;
            scope_count -= target_deleted;
        }

        // Tier 2: oldest rows in scopes above their guaranteed floor (protecting <= floor scopes).
        let (deleted, target_deleted) = evict_over_floor_scopes_in_tx(
            tx,
            &mut surplus_by_scope,
            &mut remaining_excess,
            None,
            &mut evicted_by_scope,
            target_scope,
        )?;
        total_count -= deleted;
        scope_count -= target_deleted;

        // Tier 3: global hard-cap LRU fallback when every scope is already at or below floor.
        if remaining_excess > 0 {
            let lru_victims = {
                let mut stmt = tx.prepare(
                    "SELECT a.principal_partition, a.project_id, a.client_request_id, a.admission_seq
                     FROM wc_execution_admissions a
                     LEFT JOIN wc_execution_admission_scopes s
                       ON s.principal_partition = a.principal_partition
                      AND s.project_id = a.project_id
                     WHERE a.state IN ('job_assigned', 'completed_sync', 'rejected_pre_dispatch', 'fenced_cancelled')
                     ORDER BY COALESCE(s.updated_at_ms, a.updated_at_ms) ASC, a.admission_seq ASC
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![remaining_excess], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let (deleted, target_deleted) =
                delete_victims(tx, lru_victims, &mut evicted_by_scope, target_scope)?;
            total_count -= deleted;
            scope_count -= target_deleted;
        }
    }

    advance_scope_watermarks(tx, &evicted_by_scope, global_min_retained_seq)?;
    Ok((total_count, scope_count))
}

impl Database {
    pub fn current_execution_admission_seq(&self) -> anyhow::Result<i64> {
        let conn = self.lock_connection(StoreDomain::Core);
        let seq = conn
            .query_row(
                "SELECT next_seq FROM wc_execution_admission_meta WHERE singleton_id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(seq)
    }

    pub fn lookup_execution_admission(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
    ) -> anyhow::Result<Option<ExistingExecutionAdmission>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let next_seq = conn
            .query_row(
                "SELECT next_seq FROM wc_execution_admission_meta WHERE singleton_id = 1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0);
        let existing = conn
            .query_row(
                "SELECT state, admission_seq, request_fingerprint, job_id
                 FROM wc_execution_admissions
                 WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
                params![principal_partition, project_id, client_request_id],
                |row| {
                    Ok(ExistingExecutionAdmission {
                        state: row.get(0)?,
                        admission_seq: row.get(1)?,
                        request_fingerprint: row.get(2)?,
                        job_id: row.get(3)?,
                        current_admission_seq: next_seq,
                    })
                },
            )
            .optional()?;
        Ok(existing)
    }

    pub fn admit_execution_request(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
    ) -> anyhow::Result<Result<i64, AdmitExecutionRejection>> {
        self.admit_execution_request_with_policy(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            AdmissionRetentionPolicy::default(),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_execution_request_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
        max_retained: i64,
    ) -> anyhow::Result<Result<i64, AdmitExecutionRejection>> {
        self.admit_execution_request_with_policy(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            AdmissionRetentionPolicy::for_single_cap(max_retained),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn admit_execution_request_with_policy(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        sent_after_seq: Option<i64>,
        request_fingerprint: &str,
        now_ms: i64,
        policy: AdmissionRetentionPolicy,
    ) -> anyhow::Result<Result<i64, AdmitExecutionRejection>> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, global_min_retained_seq) = read_meta_row(&tx)?;
        let scope_min_retained_seq = read_effective_scope_min_retained_seq(
            &tx,
            principal_partition,
            project_id,
            global_min_retained_seq,
        )?;
        let existing = tx
            .query_row(
                "SELECT state, admission_seq, request_fingerprint, job_id
                 FROM wc_execution_admissions
                 WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
                params![principal_partition, project_id, client_request_id],
                |row| {
                    Ok(ExistingExecutionAdmission {
                        state: row.get(0)?,
                        admission_seq: row.get(1)?,
                        request_fingerprint: row.get(2)?,
                        job_id: row.get(3)?,
                        current_admission_seq: next_seq,
                    })
                },
            )
            .optional()?;
        if let Some(existing) = existing {
            tx.commit()?;
            return Ok(Err(AdmitExecutionRejection::Existing(existing)));
        }
        let effective_sent_after = sent_after_seq.unwrap_or(0);
        if effective_sent_after < 0 || effective_sent_after > next_seq {
            tx.commit()?;
            return Ok(Err(AdmitExecutionRejection::InvalidSentAfterSeq {
                sent_after_seq: effective_sent_after,
                current_admission_seq: next_seq,
            }));
        }
        if effective_sent_after < scope_min_retained_seq {
            tx.commit()?;
            return Ok(Err(AdmitExecutionRejection::EvictedWindow {
                sent_after_seq: effective_sent_after,
                min_retained_seq: scope_min_retained_seq,
                current_admission_seq: next_seq,
            }));
        }
        if policy.global_max_retained <= 0
            || policy.per_scope_max_retained <= 0
            || policy.max_retained_scopes <= 0
        {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.global_max_retained,
                current_admission_seq: next_seq,
            }));
        }
        if !ensure_scope_slot_for_insert_in_tx(
            &tx,
            principal_partition,
            project_id,
            policy.max_retained_scopes,
        )? {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.max_retained_scopes,
                current_admission_seq: next_seq,
            }));
        }
        let (_, global_min_retained_seq) = read_meta_row(&tx)?;
        let unresolved_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_execution_admissions WHERE state = 'admitted_uncertain'",
            [],
            |row| row.get(0),
        )?;
        if unresolved_count >= policy.global_max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.global_max_retained,
                current_admission_seq: next_seq,
            }));
        }
        let scope_unresolved_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_execution_admissions
             WHERE principal_partition = ?1 AND project_id = ?2 AND state = 'admitted_uncertain'",
            params![principal_partition, project_id],
            |row| row.get(0),
        )?;
        if scope_unresolved_count >= policy.per_scope_max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.per_scope_max_retained,
                current_admission_seq: next_seq,
            }));
        }
        let (count_after_evict, scope_count_after_evict) = evict_for_insert_in_tx(
            &tx,
            principal_partition,
            project_id,
            now_ms,
            global_min_retained_seq,
            policy,
        )?;
        if count_after_evict >= policy.global_max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.global_max_retained,
                current_admission_seq: next_seq,
            }));
        }
        if scope_count_after_evict >= policy.per_scope_max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained: policy.per_scope_max_retained,
                current_admission_seq: next_seq,
            }));
        }
        let seq = next_seq.saturating_add(1);
        tx.execute(
            "UPDATE wc_execution_admission_meta SET next_seq = ?1 WHERE singleton_id = 1",
            params![seq],
        )?;
        tx.execute(
            "INSERT INTO wc_execution_admissions (
                principal_partition, project_id, client_request_id,
                admission_seq, request_fingerprint, state, job_id,
                created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'admitted_uncertain', NULL, ?6, ?6)",
            params![
                principal_partition,
                project_id,
                client_request_id,
                seq,
                request_fingerprint,
                now_ms,
            ],
        )?;
        touch_scope_activity(
            &tx,
            principal_partition,
            project_id,
            global_min_retained_seq,
            now_ms,
        )?;
        prune_excess_admission_scopes_in_tx(
            &tx,
            Some((principal_partition, project_id)),
            policy.max_retained_scopes,
        )?;
        tx.commit()?;
        Ok(Ok(seq))
    }

    pub fn record_execution_admission_job(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        job_id: &str,
        now_ms: i64,
    ) -> anyhow::Result<i64> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, global_min_retained_seq) = read_meta_row(&tx)?;
        let updated = tx.execute(
            "UPDATE wc_execution_admissions
             SET state = 'job_assigned', job_id = ?4, updated_at_ms = ?5
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3
               AND state = 'admitted_uncertain'",
            params![
                principal_partition,
                project_id,
                client_request_id,
                job_id,
                now_ms
            ],
        )?;
        if updated > 0 {
            touch_scope_activity(
                &tx,
                principal_partition,
                project_id,
                global_min_retained_seq,
                now_ms,
            )?;
            prune_excess_admission_scopes_in_tx(&tx, None, MAX_RETAINED_ADMISSION_SCOPES)?;
        }
        tx.commit()?;
        Ok(next_seq)
    }

    pub fn record_execution_admission_completed_sync(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
    ) -> anyhow::Result<i64> {
        self.record_execution_admission_completed_sync_with_scope_cap(
            principal_partition,
            project_id,
            client_request_id,
            now_ms,
            MAX_RETAINED_ADMISSION_SCOPES,
        )
    }

    fn record_execution_admission_completed_sync_with_scope_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
        max_retained_scopes: i64,
    ) -> anyhow::Result<i64> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, global_min_retained_seq) = read_meta_row(&tx)?;
        let updated = tx.execute(
            "UPDATE wc_execution_admissions
             SET state = 'completed_sync', job_id = NULL, updated_at_ms = ?4
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3
               AND state IN ('admitted_uncertain', 'job_assigned')",
            params![principal_partition, project_id, client_request_id, now_ms],
        )?;
        if updated > 0 {
            touch_scope_activity(
                &tx,
                principal_partition,
                project_id,
                global_min_retained_seq,
                now_ms,
            )?;
            prune_excess_admission_scopes_in_tx(&tx, None, max_retained_scopes)?;
        }
        tx.commit()?;
        Ok(next_seq)
    }

    pub fn record_execution_admission_rejected_pre_dispatch(
        &self,
        principal_partition: &str,
        project_id: &str,
        client_request_id: &str,
        now_ms: i64,
    ) -> anyhow::Result<i64> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, global_min_retained_seq) = read_meta_row(&tx)?;
        let updated = tx.execute(
            "UPDATE wc_execution_admissions
             SET state = 'rejected_pre_dispatch', updated_at_ms = ?4
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3
               AND state = 'admitted_uncertain'",
            params![principal_partition, project_id, client_request_id, now_ms],
        )?;
        if updated > 0 {
            touch_scope_activity(
                &tx,
                principal_partition,
                project_id,
                global_min_retained_seq,
                now_ms,
            )?;
            prune_excess_admission_scopes_in_tx(&tx, None, MAX_RETAINED_ADMISSION_SCOPES)?;
        }
        tx.commit()?;
        Ok(next_seq)
    }

    pub fn fence_execution_requests(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
    ) -> anyhow::Result<FenceExecutionRequestsOutcome> {
        self.fence_execution_requests_with_policy(
            principal_partition,
            project_id,
            items,
            now_ms,
            AdmissionRetentionPolicy::default(),
        )
    }

    #[cfg(test)]
    pub(crate) fn fence_execution_requests_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        max_retained: i64,
    ) -> anyhow::Result<FenceExecutionRequestsOutcome> {
        self.fence_execution_requests_with_policy(
            principal_partition,
            project_id,
            items,
            now_ms,
            AdmissionRetentionPolicy::for_single_cap(max_retained),
        )
    }

    pub(crate) fn fence_execution_requests_with_policy(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        policy: AdmissionRetentionPolicy,
    ) -> anyhow::Result<FenceExecutionRequestsOutcome> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (initial_next_seq, global_min_retained_seq) = read_meta_row(&tx)?;
        let initial_scope_min_retained_seq = read_effective_scope_min_retained_seq(
            &tx,
            principal_partition,
            project_id,
            global_min_retained_seq,
        )?;
        for (_, sent_after_seq) in items {
            if *sent_after_seq < 0 || *sent_after_seq > initial_next_seq {
                anyhow::bail!(
                    "invalid_sent_after_seq: sent_after_seq {sent_after_seq} exceeds current_admission_seq {initial_next_seq}"
                );
            }
        }
        // Pre-read all existing admissions in this batch BEFORE any tombstone
        // insertion or eviction so an earlier absent item in the same batch
        // cannot evict a later item's existing `job_assigned` row and misclassify
        // it as `fenced_not_admitted`.
        let mut initial_existing: HashMap<String, (String, i64, Option<String>)> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT state, admission_seq, job_id
                 FROM wc_execution_admissions
                 WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
            )?;
            for (client_request_id, _) in items {
                if initial_existing.contains_key(client_request_id) {
                    continue;
                }
                if let Some(row) = stmt
                    .query_row(
                        params![principal_partition, project_id, client_request_id],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, i64>(1)?,
                                row.get::<_, Option<String>>(2)?,
                            ))
                        },
                    )
                    .optional()?
                {
                    initial_existing.insert(client_request_id.clone(), row);
                }
            }
        }

        // Compute the conservative minimum `sent_after_seq` per distinct
        // `client_request_id` in this batch so mixed cursors on duplicate IDs
        // (e.g. high-then-low) always fail closed as `evicted_unknown` if any
        // duplicate predates `initial_scope_min_retained_seq`.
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

        let mut next_seq = initial_next_seq;
        let mut batch_outcomes: HashMap<String, FenceExecutionRequestItemOutcome> = HashMap::new();
        let mut outcomes = Vec::with_capacity(items.len());

        for (client_request_id, _) in items {
            if let Some(cached) = batch_outcomes.get(client_request_id) {
                outcomes.push(cached.clone());
                continue;
            }
            let effective_sent_after = min_sent_after_by_id[client_request_id.as_str()];
            if let Some((state, admission_seq, job_id)) = initial_existing.get(client_request_id) {
                let item = FenceExecutionRequestItemOutcome {
                    client_request_id: client_request_id.clone(),
                    status: state.clone(),
                    admission_seq: Some(*admission_seq),
                    job_id: job_id.clone(),
                };
                batch_outcomes.insert(client_request_id.clone(), item.clone());
                outcomes.push(item);
                continue;
            }

            // If this is a brand-new scope and all `max_retained_scopes` slots
            // are pinned by unresolved `admitted_uncertain` rows in other scopes,
            // fail closed as `evicted_unknown` without inserting a new scope row.
            if !ensure_scope_slot_for_insert_in_tx(
                &tx,
                principal_partition,
                project_id,
                policy.max_retained_scopes,
            )? {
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
            let (_, current_untracked_min_seq) = read_meta_row(&tx)?;

            // Classify already-evicted stale windows before mutating or failing on
            // capacity so unresolved-slot saturation still fails closed as
            // `evicted_unknown` without inserting a tombstone or advancing watermarks.
            let unresolved_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM wc_execution_admissions
                 WHERE state = 'admitted_uncertain'",
                [],
                |row| row.get(0),
            )?;
            let scope_unresolved_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM wc_execution_admissions
                 WHERE principal_partition = ?1 AND project_id = ?2
                   AND state = 'admitted_uncertain'",
                params![principal_partition, project_id],
                |row| row.get(0),
            )?;
            if policy.global_max_retained <= 0
                || policy.per_scope_max_retained <= 0
                || unresolved_count >= policy.global_max_retained
                || scope_unresolved_count >= policy.per_scope_max_retained
            {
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
                if policy.global_max_retained <= 0 || policy.per_scope_max_retained <= 0 {
                    anyhow::bail!(
                        "execution_admission_capacity_exhausted: max_retained must be positive"
                    );
                }
                let effective_cap = if scope_unresolved_count >= policy.per_scope_max_retained {
                    policy.per_scope_max_retained
                } else {
                    policy.global_max_retained
                };
                anyhow::bail!(
                    "execution_admission_capacity_exhausted: all {effective_cap} admission slots are occupied by unresolved uncertain executions"
                );
            }
            let (count_after_evict, scope_count_after_evict) = evict_for_insert_in_tx(
                &tx,
                principal_partition,
                project_id,
                now_ms,
                current_untracked_min_seq,
                policy,
            )?;
            if count_after_evict >= policy.global_max_retained
                || scope_count_after_evict >= policy.per_scope_max_retained
            {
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
                let effective_cap = if scope_count_after_evict >= policy.per_scope_max_retained {
                    policy.per_scope_max_retained
                } else {
                    policy.global_max_retained
                };
                anyhow::bail!(
                    "execution_admission_capacity_exhausted: all {effective_cap} admission slots are occupied by unresolved uncertain executions"
                );
            }
            next_seq = next_seq.saturating_add(1);
            tx.execute(
                "UPDATE wc_execution_admission_meta SET next_seq = ?1 WHERE singleton_id = 1",
                params![next_seq],
            )?;
            tx.execute(
                "INSERT INTO wc_execution_admissions (
                    principal_partition, project_id, client_request_id,
                    admission_seq, request_fingerprint, state, job_id,
                    created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 'tombstone', 'fenced_cancelled', NULL, ?5, ?5)",
                params![
                    principal_partition,
                    project_id,
                    client_request_id,
                    next_seq,
                    now_ms,
                ],
            )?;
            touch_scope_activity(
                &tx,
                principal_partition,
                project_id,
                current_untracked_min_seq,
                now_ms,
            )?;
            prune_excess_admission_scopes_in_tx(
                &tx,
                Some((principal_partition, project_id)),
                policy.max_retained_scopes,
            )?;

            let status = if effective_sent_after >= initial_scope_min_retained_seq {
                "fenced_not_admitted"
            } else {
                "evicted_unknown"
            };
            let item = FenceExecutionRequestItemOutcome {
                client_request_id: client_request_id.clone(),
                status: status.to_string(),
                admission_seq: Some(next_seq),
                job_id: None,
            };
            batch_outcomes.insert(client_request_id.clone(), item.clone());
            outcomes.push(item);
        }

        let (final_next_seq, final_global_min_retained_seq) = read_meta_row(&tx)?;
        let final_scope_min_retained_seq = read_effective_scope_min_retained_seq(
            &tx,
            principal_partition,
            project_id,
            final_global_min_retained_seq,
        )?;
        tx.commit()?;
        Ok(FenceExecutionRequestsOutcome {
            current_admission_seq: final_next_seq,
            min_retained_seq: final_scope_min_retained_seq,
            items: outcomes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_test_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("execution-admissions.db");
        let db = Database::open(&path).unwrap();
        (dir, db)
    }

    #[test]
    fn duplicate_admission_is_rejected_without_mutation() {
        let (_dir, db) = open_test_db();
        assert_eq!(db.current_execution_admission_seq().unwrap(), 0);

        let seq = db
            .admit_execution_request("principal-a", "proj-1", "req-1", None, "fp-1", 1000)
            .unwrap()
            .expect("first admission must succeed");
        assert_eq!(seq, 1);
        assert_eq!(db.current_execution_admission_seq().unwrap(), 1);

        db.record_execution_admission_job("principal-a", "proj-1", "req-1", "job-42", 1010)
            .unwrap();

        let duplicate = match db
            .admit_execution_request("principal-a", "proj-1", "req-1", None, "fp-2", 1020)
            .unwrap()
            .expect_err("duplicate request must be rejected")
        {
            AdmitExecutionRejection::Existing(existing) => existing,
            other => panic!("expected Existing rejection, got {other:?}"),
        };
        assert_eq!(duplicate.state, "job_assigned");
        assert_eq!(duplicate.admission_seq, 1);
        assert_eq!(duplicate.request_fingerprint, "fp-1");
        assert_eq!(duplicate.job_id.as_deref(), Some("job-42"));
        assert_eq!(duplicate.current_admission_seq, 1);
    }

    #[test]
    fn concurrent_first_admission_and_fence_commit_one_durable_state() {
        use std::sync::Barrier;

        let (dir, admitting) = open_test_db();
        let fencing = Database::open(&dir.path().join("execution-admissions.db")).unwrap();
        let ready = Barrier::new(2);
        let (admission, fence) = std::thread::scope(|scope| {
            let admit = scope.spawn(|| {
                ready.wait();
                admitting
                    .admit_execution_request("p", "project", "request", Some(0), "fingerprint", 1)
                    .unwrap()
            });
            ready.wait();
            let fence = fencing
                .fence_execution_requests("p", "project", &[("request".to_string(), 0)], 1)
                .unwrap();
            (admit.join().unwrap(), fence)
        });

        let row = fencing
            .lookup_execution_admission("p", "project", "request")
            .unwrap()
            .unwrap();
        let [item] = fence.items.as_slice() else {
            panic!("the fence must return exactly one item");
        };
        assert_eq!(fence.current_admission_seq, 1);
        assert_eq!(row.current_admission_seq, 1);
        assert_eq!(row.admission_seq, 1);
        assert_eq!(item.admission_seq, Some(1));
        assert_eq!(item.job_id, None);
        match admission {
            Ok(seq) => {
                assert_eq!(seq, 1);
                assert_eq!(item.status, "admitted_uncertain");
                assert_eq!(row.state, "admitted_uncertain");
                assert_eq!(row.request_fingerprint, "fingerprint");
            }
            Err(AdmitExecutionRejection::Existing(existing)) => {
                assert_eq!(item.status, "fenced_not_admitted");
                assert_eq!(row.state, "fenced_cancelled");
                assert_eq!(existing, row);
            }
            Err(other) => panic!("unexpected admission rejection: {other:?}"),
        }
        assert_eq!(row.job_id, None);
    }

    #[test]
    fn tombstone_fence_blocks_late_arriving_execution_request() {
        let (_dir, db) = open_test_db();
        let sent_after_seq = db.current_execution_admission_seq().unwrap();

        let outcome = db
            .fence_execution_requests(
                "principal-a",
                "proj-1",
                &[("req-inflight".to_string(), sent_after_seq)],
                2000,
            )
            .unwrap();
        assert_eq!(outcome.current_admission_seq, 1);
        assert_eq!(outcome.min_retained_seq, 0);
        assert_eq!(outcome.items.len(), 1);
        assert_eq!(outcome.items[0].status, "fenced_not_admitted");
        assert_eq!(outcome.items[0].admission_seq, Some(1));
        assert_eq!(outcome.items[0].job_id, None);

        // Late-arriving execution hits the tombstone and fails closed.
        let late = match db
            .admit_execution_request(
                "principal-a",
                "proj-1",
                "req-inflight",
                Some(sent_after_seq),
                "fp-late",
                2050,
            )
            .unwrap()
            .expect_err("late execution must hit tombstone")
        {
            AdmitExecutionRejection::Existing(existing) => existing,
            other => panic!("expected Existing rejection, got {other:?}"),
        };
        assert_eq!(late.state, "fenced_cancelled");
        assert_eq!(late.admission_seq, 1);
        assert_eq!(late.job_id, None);

        // Re-fencing reports the persisted tombstone state.
        let second_fence = db
            .fence_execution_requests(
                "principal-a",
                "proj-1",
                &[("req-inflight".to_string(), sent_after_seq)],
                2100,
            )
            .unwrap();
        assert_eq!(second_fence.items[0].status, "fenced_cancelled");
        assert_eq!(second_fence.items[0].admission_seq, Some(1));
    }

    #[test]
    fn eviction_watermark_yields_evicted_unknown_and_inserts_tombstone() {
        let (_dir, db) = open_test_db();

        // Admit and complete two requests with a retention cap of 2.
        let seq1 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-1",
                Some(0),
                "fp-1",
                100,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq1, 1);
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-1", 101)
            .unwrap();

        let seq2 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-2",
                Some(1),
                "fp-2",
                200,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq2, 2);
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-2", 201)
            .unwrap();

        // Third admission triggers eviction of req-1 (seq 1), advancing min_retained_seq to 2.
        let seq3 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-3",
                Some(2),
                "fp-3",
                300,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq3, 3);

        // Fencing an absent request whose sent_after_seq (0) < min_retained_seq (2)
        // must fail closed with evicted_unknown AND still insert a tombstone blocking late arrival.
        let outcome = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("req-1".to_string(), 0)],
                400,
                4,
            )
            .unwrap();
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert_eq!(outcome.items[0].admission_seq, Some(4));
        assert!(outcome.min_retained_seq >= 2);

        let replay = match db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-1",
                Some(4),
                "fp-late",
                410,
                4,
            )
            .unwrap()
            .expect_err("evicted_unknown fence must still install a tombstone")
        {
            AdmitExecutionRejection::Existing(existing) => existing,
            other => panic!("expected Existing rejection, got {other:?}"),
        };
        assert_eq!(replay.state, "fenced_cancelled");
        assert_eq!(replay.admission_seq, 4);
    }

    #[test]
    fn evicted_tombstone_cannot_be_readmitted_with_old_sent_after_seq() {
        let (_dir, db) = open_test_db();

        let fenced = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("req-evict".to_string(), 0)],
                100,
                2,
            )
            .unwrap();
        assert_eq!(fenced.items[0].status, "fenced_not_admitted");
        assert_eq!(fenced.items[0].admission_seq, Some(1));

        // Two newer admissions/fences evict req-evict's tombstone and advance min_retained_seq.
        let seq2 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-2",
                Some(1),
                "fp-2",
                110,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq2, 2);
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-2", 111)
            .unwrap();
        let seq3 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-3",
                Some(2),
                "fp-3",
                120,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq3, 3);

        for stale_seq in [Some(0), None] {
            let err = db
                .admit_execution_request_with_cap(
                    "principal-a",
                    "proj-1",
                    "req-evict",
                    stale_seq,
                    "fp-late",
                    130,
                    2,
                )
                .unwrap()
                .expect_err("evicted tombstone ID must fail closed");
            assert!(
                matches!(
                    err,
                    AdmitExecutionRejection::EvictedWindow {
                        sent_after_seq: 0,
                        min_retained_seq,
                        current_admission_seq: 3,
                    } if min_retained_seq >= 2
                ),
                "unexpected rejection for sent_after_seq={stale_seq:?}: {err:?}"
            );
        }
        assert_eq!(db.current_execution_admission_seq().unwrap(), 3);
    }

    #[test]
    fn evicted_completed_request_cannot_be_readmitted_and_future_sent_after_seq_is_rejected() {
        let (_dir, db) = open_test_db();

        db.admit_execution_request_with_cap(
            "principal-a",
            "proj-1",
            "req-done",
            Some(0),
            "fp-done",
            100,
            2,
        )
        .unwrap()
        .unwrap();
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-done", 101)
            .unwrap();
        db.admit_execution_request_with_cap(
            "principal-a",
            "proj-1",
            "req-2",
            Some(1),
            "fp-2",
            110,
            2,
        )
        .unwrap()
        .unwrap();
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-2", 111)
            .unwrap();
        db.admit_execution_request_with_cap(
            "principal-a",
            "proj-1",
            "req-3",
            Some(2),
            "fp-3",
            120,
            2,
        )
        .unwrap()
        .unwrap();

        let evicted = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-done",
                Some(0),
                "fp-done-late",
                130,
                2,
            )
            .unwrap()
            .expect_err("evicted completed request must fail closed");
        assert!(matches!(
            evicted,
            AdmitExecutionRejection::EvictedWindow { .. }
        ));

        let future = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-future",
                Some(999),
                "fp-future",
                131,
                2,
            )
            .unwrap()
            .expect_err("future sent_after_seq must fail closed");
        assert_eq!(
            future,
            AdmitExecutionRejection::InvalidSentAfterSeq {
                sent_after_seq: 999,
                current_admission_seq: 3,
            }
        );

        let fence_future = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("req-future-fence".to_string(), 999)],
                132,
                2,
            )
            .expect_err("fence with future sent_after_seq must fail closed");
        assert!(
            fence_future.to_string().contains("invalid_sent_after_seq"),
            "{fence_future}"
        );
    }

    #[test]
    fn job_assigned_rows_evict_fifo_without_pinning_capacity() {
        let (_dir, db) = open_test_db();

        let seq1 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-job-1",
                Some(0),
                "fp-1",
                100,
                2,
            )
            .unwrap()
            .unwrap();
        db.record_execution_admission_job("principal-a", "proj-1", "req-job-1", "job-1", 101)
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-job-2",
                Some(seq1),
                "fp-2",
                102,
                2,
            )
            .unwrap()
            .unwrap();
        db.record_execution_admission_job("principal-a", "proj-1", "req-job-2", "job-2", 103)
            .unwrap();

        // Third admission with fresh watermark evicts req-job-1 (admission_seq 1) FIFO.
        let seq3 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-job-3",
                Some(seq2),
                "fp-3",
                104,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq3, 3);

        // req-job-1 with stale watermark fails closed as EvictedWindow.
        let stale = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-job-1",
                Some(0),
                "fp-1-late",
                105,
                2,
            )
            .unwrap()
            .expect_err("evicted job_assigned id must fail closed");
        assert!(matches!(
            stale,
            AdmitExecutionRejection::EvictedWindow { .. }
        ));

        // req-job-2 (admission_seq 2) is still retained and reports Existing(job_assigned).
        let retained = match db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-job-2",
                Some(seq3),
                "fp-2-dup",
                106,
                2,
            )
            .unwrap()
            .expect_err("req-job-2 must still be retained")
        {
            AdmitExecutionRejection::Existing(existing) => existing,
            other => panic!("expected Existing rejection, got {other:?}"),
        };
        assert_eq!(retained.state, "job_assigned");
        assert_eq!(retained.job_id.as_deref(), Some("job-2"));
    }

    #[test]
    fn admitted_uncertain_rows_cannot_exceed_max_retained_capacity() {
        let (_dir, db) = open_test_db();

        let seq1 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-1",
                Some(0),
                "fp-1",
                10,
                2,
            )
            .unwrap()
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-2",
                Some(seq1),
                "fp-2",
                11,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!((seq1, seq2), (1, 2));

        // A 3rd admission fails closed without incrementing next_seq or exceeding cap=2.
        let capped = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-3",
                Some(seq2),
                "fp-3",
                12,
                2,
            )
            .unwrap()
            .expect_err("3rd admitted_uncertain must fail closed");
        assert_eq!(
            capped,
            AdmitExecutionRejection::CapacityExhausted {
                max_retained: 2,
                current_admission_seq: 2,
            }
        );
        assert_eq!(db.current_execution_admission_seq().unwrap(), 2);

        // Fencing an absent ID also fails closed and rolls back atomically.
        let fence_err = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("unc-missing".to_string(), seq2)],
                13,
                2,
            )
            .expect_err("fence inserting tombstone when full must fail closed");
        assert!(
            fence_err
                .to_string()
                .contains("execution_admission_capacity_exhausted"),
            "{fence_err}"
        );
        let count: i64 = db
            .lock_connection(StoreDomain::Core)
            .query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(db.current_execution_admission_seq().unwrap(), 2);

        // Once one row transitions to job_assigned, the 3rd admission evicts it and succeeds.
        db.record_execution_admission_job("principal-a", "proj-1", "unc-1", "job-unc-1", 14)
            .unwrap();
        let seq3 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-3",
                Some(seq2),
                "fp-3",
                15,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!(seq3, 3);
        let count_after: i64 = db
            .lock_connection(StoreDomain::Core)
            .query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count_after, 2);
    }

    #[test]
    fn execution_admissions_are_isolated_by_principal_and_project() {
        let (_dir, db) = open_test_db();

        let seq_a = db
            .admit_execution_request("principal-a", "proj-1", "shared-id", None, "fp-a", 1000)
            .unwrap()
            .unwrap();
        db.record_execution_admission_job("principal-a", "proj-1", "shared-id", "job-a", 1005)
            .unwrap();

        // Different principal can admit the same client_request_id independently.
        let seq_b = db
            .admit_execution_request("principal-b", "proj-1", "shared-id", None, "fp-b", 1010)
            .unwrap()
            .unwrap();
        assert_ne!(seq_a, seq_b);

        // Different project under same principal is also isolated.
        let seq_proj2 = db
            .admit_execution_request("principal-a", "proj-2", "shared-id", None, "fp-p2", 1020)
            .unwrap()
            .unwrap();
        assert_ne!(seq_a, seq_proj2);

        // Principal-b fencing does not observe principal-a's job_id.
        let fence_b = db
            .fence_execution_requests(
                "principal-b",
                "proj-1",
                &[("shared-id".to_string(), 0)],
                1030,
            )
            .unwrap();
        assert_eq!(fence_b.items[0].status, "admitted_uncertain");
        assert_eq!(fence_b.items[0].job_id, None);

        let fence_a = db
            .fence_execution_requests(
                "principal-a",
                "proj-1",
                &[("shared-id".to_string(), 0)],
                1040,
            )
            .unwrap();
        assert_eq!(fence_a.items[0].status, "job_assigned");
        assert_eq!(fence_a.items[0].job_id.as_deref(), Some("job-a"));
    }

    #[test]
    fn stale_evicted_fence_succeeds_without_tombstone_when_capacity_exhausted() {
        let (_dir, db) = open_test_db();

        // Fill cap=2 with completed_sync rows, then evict req-1 by admitting unc-1
        // so min_retained_seq advances past seq 1.
        let seq1 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "req-1",
                Some(0),
                "fp-1",
                10,
                2,
            )
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-1", 11)
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-1",
                Some(seq1),
                "fp-2",
                12,
                2,
            )
            .unwrap()
            .unwrap();
        let seq3 = db
            .admit_execution_request_with_cap(
                "principal-a",
                "proj-1",
                "unc-2",
                Some(seq2),
                "fp-3",
                13,
                2,
            )
            .unwrap()
            .unwrap();
        assert_eq!((seq1, seq2, seq3), (1, 2, 3));

        // Now both retained slots (cap=2) are unresolved `admitted_uncertain`.
        // Fencing an already-evicted request (sent_after_seq=0 < min_retained_seq=2)
        // must return evicted_unknown with admission_seq=None without inserting a tombstone.
        let outcome = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("req-1".to_string(), 0)],
                20,
                2,
            )
            .unwrap();
        assert_eq!(outcome.current_admission_seq, 3);
        assert_eq!(outcome.min_retained_seq, 2);
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert_eq!(outcome.items[0].admission_seq, None);
        assert_eq!(outcome.items[0].job_id, None);

        // Current-window absent request still fails with capacity exhausted.
        let err = db
            .fence_execution_requests_with_cap(
                "principal-a",
                "proj-1",
                &[("req-current".to_string(), 2)],
                21,
                2,
            )
            .expect_err("current-window fence must fail when unresolved slots fill cap");
        assert!(
            err.to_string()
                .contains("execution_admission_capacity_exhausted"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn record_completed_sync_clears_deleted_hidden_job_id() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("test.db")).unwrap();

        let seq1 = db
            .admit_execution_request("principal-a", "proj-1", "req-hidden", None, "fp-1", 10)
            .unwrap()
            .unwrap();
        assert_eq!(seq1, 1);

        db.record_execution_admission_job(
            "principal-a",
            "proj-1",
            "req-hidden",
            "wc_job_hidden_1",
            11,
        )
        .unwrap();

        db.record_execution_admission_completed_sync("principal-a", "proj-1", "req-hidden", 12)
            .unwrap();

        let outcome = db
            .fence_execution_requests(
                "principal-a",
                "proj-1",
                &[("req-hidden".to_string(), 0)],
                13,
            )
            .unwrap();
        assert_eq!(outcome.items.len(), 1);
        assert_eq!(outcome.items[0].status, "completed_sync");
        assert_eq!(outcome.items[0].job_id, None);
    }

    #[test]
    fn multi_project_noise_isolation_keeps_quiet_scope_fenceable_while_noisy_scope_fails_closed() {
        let (_dir, db) = open_test_db();
        let base_ts = 1_750_000_000_000_i64;

        // Quiet project B records an early execution and holds its early sent_after_seq.
        let b_initial_seq = db
            .admit_execution_request("principal-a", "proj-b", "b-seed", Some(0), "fp-b0", base_ts)
            .unwrap()
            .unwrap();
        assert_eq!(b_initial_seq, 1);
        db.record_execution_admission_completed_sync(
            "principal-a",
            "proj-b",
            "b-seed",
            base_ts + 1,
        )
        .unwrap();

        // Noisy project A submits 5,000 sequential executions (exceeding its 4,096 per-scope cap).
        let mut current = b_initial_seq;
        for idx in 0..5_000_i64 {
            let req_id = format!("a-req-{idx}");
            let seq = db
                .admit_execution_request(
                    "principal-a",
                    "proj-a",
                    &req_id,
                    Some(current),
                    "fp-a",
                    base_ts + 10 + idx,
                )
                .unwrap()
                .unwrap();
            assert_eq!(seq, current + 1);
            current = seq;
            db.record_execution_admission_completed_sync(
                "principal-a",
                "proj-a",
                &req_id,
                base_ts + 10 + idx,
            )
            .unwrap();
        }

        // Project B's early sent_after_seq (1) must NOT be polluted by project A's evictions:
        // fencing an absent request in project B returns `fenced_not_admitted`, not `evicted_unknown`.
        let fence_b = db
            .fence_execution_requests(
                "principal-a",
                "proj-b",
                &[("b-inflight-missing".to_string(), b_initial_seq)],
                base_ts + 10_000,
            )
            .unwrap();
        assert_eq!(fence_b.min_retained_seq, 0);
        assert_eq!(fence_b.items.len(), 1);
        assert_eq!(fence_b.items[0].status, "fenced_not_admitted");
        assert_eq!(fence_b.items[0].admission_seq, Some(5_002));

        // Project B's original row is still retained.
        let b_seed = db
            .lookup_execution_admission("principal-a", "proj-b", "b-seed")
            .unwrap()
            .expect("quiet project B row must survive project A noise");
        assert_eq!(b_seed.state, "completed_sync");
        assert_eq!(b_seed.admission_seq, 1);

        // Project A itself exceeded its per-scope cap (4,096), so fencing an absent request
        // with an evicted watermark in project A MUST strictly fail closed as `evicted_unknown`.
        let fence_a = db
            .fence_execution_requests(
                "principal-a",
                "proj-a",
                &[("a-req-0".to_string(), 1)],
                base_ts + 10_001,
            )
            .unwrap();
        assert!(
            fence_a.min_retained_seq > 1,
            "noisy project A scope watermark must advance past evicted seqs: {}",
            fence_a.min_retained_seq
        );
        assert_eq!(fence_a.items.len(), 1);
        assert_eq!(fence_a.items[0].status, "evicted_unknown");
        assert_eq!(fence_a.items[0].admission_seq, Some(5_003));
    }

    #[test]
    fn tiered_eviction_protects_per_scope_floor_respects_ttl_and_falls_back_to_lru() {
        let (_dir, db) = open_test_db();
        let policy = AdmissionRetentionPolicy {
            global_max_retained: 10,
            per_scope_floor: 3,
            per_scope_max_retained: 8,
            max_retained_scopes: MAX_RETAINED_ADMISSION_SCOPES,
            ttl_ms: 1_000,
        };
        let t0 = 10_000_i64;

        // Quiet scope B gets 3 rows (at floor) FIRST, so it has the lowest admission_seq (1..=3).
        for idx in 0..3_i64 {
            let cur = db.current_execution_admission_seq().unwrap();
            let req = format!("b-{idx}");
            db.admit_execution_request_with_policy(
                "p",
                "proj-b",
                &req,
                Some(cur),
                "fp",
                t0 + idx,
                policy,
            )
            .unwrap()
            .unwrap();
            db.record_execution_admission_completed_sync("p", "proj-b", &req, t0 + idx)
                .unwrap();
        }
        // Noisy scope A gets 7 rows (above floor=3), filling global_max_retained=10.
        for idx in 0..7_i64 {
            let cur = db.current_execution_admission_seq().unwrap();
            let req = format!("a-{idx}");
            db.admit_execution_request_with_policy(
                "p",
                "proj-a",
                &req,
                Some(cur),
                "fp",
                t0 + 100 + idx,
                policy,
            )
            .unwrap()
            .unwrap();
            db.record_execution_admission_completed_sync("p", "proj-a", &req, t0 + 100 + idx)
                .unwrap();
        }

        // Scope C inserts 1 row under global pressure -> Tier 2 MUST evict from over-floor scope A,
        // never from quiet scope B even though B has lower admission_seq.
        let cur = db.current_execution_admission_seq().unwrap();
        db.admit_execution_request_with_policy(
            "p",
            "proj-c",
            "c-0",
            Some(cur),
            "fp",
            t0 + 200,
            policy,
        )
        .unwrap()
        .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-c", "c-0", t0 + 200)
            .unwrap();

        let fence_b = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-b",
                &[("b-missing".to_string(), 0)],
                t0 + 201,
                policy,
            )
            .unwrap();
        assert_eq!(fence_b.min_retained_seq, 0);
        assert_eq!(fence_b.items[0].status, "fenced_not_admitted");

        let fence_a_stale = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-a",
                &[("a-0".to_string(), 3)],
                t0 + 202,
                policy,
            )
            .unwrap();
        assert!(fence_a_stale.min_retained_seq >= 5);
        assert_eq!(fence_a_stale.items[0].status, "evicted_unknown");

        // Advance time past TTL (t0 + 5_000): admitting in scope A evicts expired rows above
        // floor (3), while keeping at least 3 recent rows in scope A.
        let cur = db.current_execution_admission_seq().unwrap();
        db.admit_execution_request_with_policy(
            "p",
            "proj-a",
            "a-fresh",
            Some(cur),
            "fp",
            t0 + 5_000,
            policy,
        )
        .unwrap()
        .unwrap();
        let scope_a_count: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admissions WHERE principal_partition = 'p' AND project_id = 'proj-a'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            scope_a_count, 4,
            "TTL cleanup must preserve floor (3) plus newly admitted row (1)"
        );

        // Tier 3 LRU fallback: fill a fresh DB with scopes all at or below floor=2,
        // and verify global hard cap evicts the least-recently-used scope first.
        let (_dir2, db2) = open_test_db();
        let lru_policy = AdmissionRetentionPolicy {
            global_max_retained: 4,
            per_scope_floor: 2,
            per_scope_max_retained: 2,
            max_retained_scopes: MAX_RETAINED_ADMISSION_SCOPES,
            ttl_ms: 100_000,
        };
        for (proj, ts) in [("proj-old", 1_000_i64), ("proj-new", 2_000_i64)] {
            for idx in 0..2_i64 {
                let c = db2.current_execution_admission_seq().unwrap();
                let req = format!("{proj}-{idx}");
                db2.admit_execution_request_with_policy(
                    "p",
                    proj,
                    &req,
                    Some(c),
                    "fp",
                    ts + idx,
                    lru_policy,
                )
                .unwrap()
                .unwrap();
                db2.record_execution_admission_completed_sync("p", proj, &req, ts + idx)
                    .unwrap();
            }
        }
        let c = db2.current_execution_admission_seq().unwrap();
        db2.admit_execution_request_with_policy(
            "p",
            "proj-third",
            "t-0",
            Some(c),
            "fp",
            3_000,
            lru_policy,
        )
        .unwrap()
        .unwrap();

        // proj-old was LRU and took the eviction; proj-new remains untouched (watermark 0)
        // before its own fence runs.
        let proj_new_watermark_before_fence: i64 = db2
            .conn_for_tests()
            .query_row(
                "SELECT min_retained_seq FROM wc_execution_admission_scopes
                 WHERE principal_partition = 'p' AND project_id = 'proj-new'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(proj_new_watermark_before_fence, 0);

        let old_fence = db2
            .fence_execution_requests_with_policy(
                "p",
                "proj-old",
                &[("proj-old-0".to_string(), 0)],
                3_001,
                lru_policy,
            )
            .unwrap();
        assert_eq!(old_fence.items[0].status, "evicted_unknown");
        let new_fence = db2
            .fence_execution_requests_with_policy(
                "p",
                "proj-new",
                &[("proj-new-missing".to_string(), 0)],
                3_002,
                lru_policy,
            )
            .unwrap();
        assert_eq!(new_fence.items[0].status, "fenced_not_admitted");
    }

    #[test]
    fn batch_fence_preserves_later_existing_job_assigned_when_earlier_tombstone_evicts() {
        let (_dir, db) = open_test_db();

        // Fill scope to cap=2 with req-1 (job_assigned) as the oldest row and req-2 as newer.
        let seq1 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .unwrap()
            .unwrap();
        db.record_execution_admission_job("p", "proj-1", "req-1", "job-preserve-1", 101)
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-1", "req-2", 103)
            .unwrap();

        // Single batch fence: item 0 is absent and inserts a tombstone that triggers eviction
        // of req-1 (oldest row). Item 1 MUST still observe req-1's pre-read `job_assigned`
        // snapshot and original `job_id`, never `fenced_not_admitted`.
        let outcome = db
            .fence_execution_requests_with_cap(
                "p",
                "proj-1",
                &[("absent-first".to_string(), seq2), ("req-1".to_string(), 0)],
                200,
                2,
            )
            .unwrap();
        assert_eq!(outcome.items.len(), 2);
        assert_eq!(outcome.items[0].status, "fenced_not_admitted");
        assert_eq!(outcome.items[1].status, "job_assigned");
        assert_eq!(outcome.items[1].admission_seq, Some(seq1));
        assert_eq!(outcome.items[1].job_id.as_deref(), Some("job-preserve-1"));
    }

    #[test]
    fn scope_metadata_pruning_enforces_cap_and_keeps_evicted_scopes_fail_closed() {
        let (_dir, db) = open_test_db();
        let policy = AdmissionRetentionPolicy {
            global_max_retained: 32,
            per_scope_floor: 4,
            per_scope_max_retained: 8,
            max_retained_scopes: 3,
            ttl_ms: 100_000,
        };

        // Admit completed rows across 4 distinct scopes with increasing timestamps.
        // Scope 1 (oldest updated_at_ms) must be pruned when scope 4 is added,
        // folding scope 1's effective floor into the global watermark.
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
            let req = format!("req-{idx}");
            cur = db
                .admit_execution_request_with_policy("p", proj, &req, Some(cur), "fp", ts, policy)
                .unwrap()
                .unwrap();
            db.record_execution_admission_completed_sync("p", proj, &req, ts + 1)
                .unwrap();
        }

        let scope_count: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            scope_count, 3,
            "scope metadata table must stay bounded at max_retained_scopes"
        );

        let global_floor: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT min_retained_seq FROM wc_execution_admission_meta WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            global_floor >= 2,
            "pruning proj-1 (seq 1) must monotonically advance global floor >= 2, got {global_floor}"
        );

        // Querying pruned scope proj-1 with old sent_after_seq=0 MUST fail closed as evicted_unknown.
        let outcome = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-1",
                &[("req-0".to_string(), 0)],
                5_000,
                policy,
            )
            .unwrap();
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert!(outcome.min_retained_seq >= 2);
    }

    #[test]
    fn batch_fence_duplicate_client_request_ids_return_identical_outcome() {
        let (_dir, db) = open_test_db();
        let seq1 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-1", "req-1", 101)
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-1", "req-2", 103)
            .unwrap();
        let _seq3 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-3", Some(seq2), "fp-3", 104, 2)
            .unwrap()
            .unwrap();

        // req-1 was evicted (min_retained_seq >= 2), so sent_after_seq=0 yields evicted_unknown.
        // Repeating req-1 in the same batch must return the exact same evicted_unknown outcome,
        // and repeating a fresh absent id must return the exact same fenced_not_admitted outcome.
        let outcome = db
            .fence_execution_requests_with_cap(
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
            .unwrap();
        assert_eq!(outcome.items.len(), 4);
        assert_eq!(outcome.items[0].status, "evicted_unknown");
        assert_eq!(outcome.items[0], outcome.items[1]);
        assert_eq!(outcome.items[2].status, "fenced_not_admitted");
        assert_eq!(outcome.items[2], outcome.items[3]);
    }

    #[test]
    fn pruning_high_seq_scope_never_raises_watermark_of_active_tracked_scope() {
        let (_dir, db) = open_test_db();
        let policy = AdmissionRetentionPolicy {
            global_max_retained: 64,
            per_scope_floor: 4,
            per_scope_max_retained: 16,
            max_retained_scopes: 2,
            ttl_ms: 100_000,
        };

        // Active quiet scope Y gets seq=1 at t=2_000 (stays tracked).
        let y_seq = db
            .admit_execution_request_with_policy(
                "p",
                "proj-y",
                "y-1",
                Some(0),
                "fp-y",
                2_000,
                policy,
            )
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-y", "y-1", 2_001)
            .unwrap();

        // Scope X gets high seq=2..=5 at older timestamp t=1_000 so X is LRU when Z arrives.
        let mut cur = y_seq;
        for idx in 0..4_i64 {
            let id = format!("x-{idx}");
            cur = db
                .admit_execution_request_with_policy(
                    "p",
                    "proj-x",
                    &id,
                    Some(cur),
                    "fp-x",
                    1_000 + idx,
                    policy,
                )
                .unwrap()
                .unwrap();
            db.record_execution_admission_completed_sync("p", "proj-x", &id, 1_000 + idx)
                .unwrap();
        }

        // Scope Z arrives at t=3_000 -> prunes LRU scope X (folding seq>=6 into untracked floor).
        cur = db
            .admit_execution_request_with_policy(
                "p",
                "proj-z",
                "z-1",
                Some(cur),
                "fp-z",
                3_000,
                policy,
            )
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-z", "z-1", 3_001)
            .unwrap();
        assert_eq!(cur, 6);

        // Tracked active scope Y STILL has its own watermark 0, so fencing an absent request
        // with early sent_after_seq=1 MUST return fenced_not_admitted (never evicted_unknown).
        let fence_y = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-y",
                &[("y-absent".to_string(), y_seq)],
                4_000,
                policy,
            )
            .unwrap();
        assert_eq!(fence_y.min_retained_seq, 0);
        assert_eq!(fence_y.items[0].status, "fenced_not_admitted");

        // Pruned scope X is untracked -> falls back to untracked_min_retained_seq (>= 6) -> evicted_unknown.
        let fence_x = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-x",
                &[("x-0".to_string(), 1)],
                4_001,
                policy,
            )
            .unwrap();
        assert!(fence_x.min_retained_seq >= 6);
        assert_eq!(fence_x.items[0].status, "evicted_unknown");
    }

    #[test]
    fn scope_cap_saturated_by_admitted_uncertain_fails_closed_for_new_scopes() {
        let (_dir, db) = open_test_db();
        let policy = AdmissionRetentionPolicy {
            global_max_retained: 32,
            per_scope_floor: 4,
            per_scope_max_retained: 8,
            max_retained_scopes: 2,
            ttl_ms: 100_000,
        };

        // Two scopes both hold unresolved `admitted_uncertain` rows.
        let s1 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-1",
                "u-1",
                Some(0),
                "fp-1",
                1_000,
                policy,
            )
            .unwrap()
            .unwrap();
        let s2 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-2",
                "u-2",
                Some(s1),
                "fp-2",
                2_000,
                policy,
            )
            .unwrap()
            .unwrap();

        // New scope proj-3 admit fails closed with CapacityExhausted without exceeding cap=2.
        let err = db
            .admit_execution_request_with_policy(
                "p",
                "proj-3",
                "u-3",
                Some(s2),
                "fp-3",
                3_000,
                policy,
            )
            .unwrap()
            .expect_err("new scope must fail closed when all scope slots hold admitted_uncertain");
        assert_eq!(
            err,
            AdmitExecutionRejection::CapacityExhausted {
                max_retained: 2,
                current_admission_seq: s2,
            }
        );

        // New scope proj-3 fence fails closed as evicted_unknown without inserting a 3rd scope row.
        let fenced = db
            .fence_execution_requests_with_policy(
                "p",
                "proj-3",
                &[("f-3".to_string(), s2)],
                3_001,
                policy,
            )
            .unwrap();
        assert_eq!(fenced.items[0].status, "evicted_unknown");
        assert_eq!(fenced.items[0].admission_seq, None);

        let scope_count: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            scope_count, 2,
            "scope metadata must never exceed max_retained_scopes"
        );

        // Once proj-1 completes, proj-3 can be admitted and scope count remains <= 2.
        db.record_execution_admission_completed_sync("p", "proj-1", "u-1", 3_002)
            .unwrap();
        let s3 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-3",
                "u-3",
                Some(s2),
                "fp-3",
                3_003,
                policy,
            )
            .unwrap()
            .unwrap();
        assert_eq!(s3, 3);
        let scope_count_after: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(scope_count_after, 2);
    }

    #[test]
    fn batch_fence_mixed_cursors_on_duplicate_id_and_saturated_duplicates_fail_closed() {
        let (_dir, db) = open_test_db();
        let seq1 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-1", Some(0), "fp-1", 100, 2)
            .unwrap()
            .unwrap();
        db.record_execution_admission_completed_sync("p", "proj-1", "req-1", 101)
            .unwrap();
        let seq2 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-2", Some(seq1), "fp-2", 102, 2)
            .unwrap()
            .unwrap();
        let seq3 = db
            .admit_execution_request_with_cap("p", "proj-1", "req-3", Some(seq2), "fp-3", 104, 2)
            .unwrap()
            .unwrap();
        assert_eq!(seq3, 3);

        // High-then-low AND low-then-high mixed cursors on duplicate IDs must BOTH
        // conservatively use min(sent_after_seq)=0 < min_retained_seq=2 -> evicted_unknown.
        let mixed = db
            .fence_execution_requests_with_cap(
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
            .unwrap();
        assert_eq!(mixed.items[0].status, "evicted_unknown");
        assert_eq!(mixed.items[0], mixed.items[1]);
        assert_eq!(mixed.items[2].status, "evicted_unknown");
        assert_eq!(mixed.items[2], mixed.items[3]);

        // Capacity saturated by the 2 unresolved rows (req-2, req-3): duplicate stale IDs
        // in both high-then-low and low-then-high order fail closed identically with None seq.
        let saturated = db
            .fence_execution_requests_with_cap(
                "p",
                "proj-1",
                &[("sat-dup".to_string(), 3), ("sat-dup".to_string(), 0)],
                201,
                2,
            )
            .unwrap();
        assert_eq!(saturated.items[0].status, "evicted_unknown");
        assert_eq!(saturated.items[0].admission_seq, None);
        assert_eq!(saturated.items[0], saturated.items[1]);
    }

    #[test]
    fn terminal_transition_prunes_transitioning_scope_immediately_when_over_cap() {
        let (_dir, db) = open_test_db();
        let wide_policy = AdmissionRetentionPolicy {
            global_max_retained: 32,
            per_scope_floor: 4,
            per_scope_max_retained: 8,
            max_retained_scopes: 3,
            ttl_ms: 100_000,
        };
        let s1 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-1",
                "u-1",
                Some(0),
                "fp",
                1_000,
                wide_policy,
            )
            .unwrap()
            .unwrap();
        let s2 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-2",
                "u-2",
                Some(s1),
                "fp",
                2_000,
                wide_policy,
            )
            .unwrap()
            .unwrap();
        let _s3 = db
            .admit_execution_request_with_policy(
                "p",
                "proj-3",
                "u-3",
                Some(s2),
                "fp",
                3_000,
                wide_policy,
            )
            .unwrap()
            .unwrap();

        // Transitioning proj-1 to completed_sync under scope cap=2 must immediately prune
        // proj-1 itself (protected_scope = None) since proj-2 and proj-3 are still uncertain.
        db.record_execution_admission_completed_sync_with_scope_cap("p", "proj-1", "u-1", 1_001, 2)
            .unwrap();
        let scope_count: i64 = db
            .conn_for_tests()
            .query_row(
                "SELECT COUNT(*) FROM wc_execution_admission_scopes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(scope_count, 2);
    }
}
