//! Durable SQLite execution-admission ledger and atomic tombstone fence.
//!
//! `wc_execution_admissions` guarantees single-admission mutual exclusion and
//! eliminates the in-flight race between execution arrival and recovery fencing:
//! fencing an absent `client_request_id` atomically inserts a `fenced_cancelled`
//! tombstone in the same SQLite `IMMEDIATE` transaction so any late-arriving
//! request collides with the tombstone and fails closed without dispatching.

use super::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

/// Maximum retained rows in `wc_execution_admissions` before oldest terminal or
/// fenced entries are evicted and `min_retained_seq` advances atomically.
pub const MAX_RETAINED_EXECUTION_ADMISSIONS: i64 = 4096;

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

fn evict_excess_admissions_in_tx(
    tx: &rusqlite::Transaction<'_>,
    max_retained: i64,
) -> anyhow::Result<i64> {
    let total_count: i64 =
        tx.query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |row| {
            row.get(0)
        })?;
    let (_, mut min_retained_seq) = read_meta_row(tx)?;
    if total_count <= max_retained {
        return Ok(min_retained_seq);
    }
    let excess = total_count - max_retained;
    let victims = {
        let mut stmt = tx.prepare(
            "SELECT principal_partition, project_id, client_request_id, admission_seq
             FROM wc_execution_admissions
             WHERE state IN ('job_assigned', 'completed_sync', 'rejected_pre_dispatch', 'fenced_cancelled')
             ORDER BY admission_seq ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![excess], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if victims.is_empty() {
        return Ok(min_retained_seq);
    }
    let mut max_evicted_seq = 0_i64;
    for (principal_partition, project_id, client_request_id, admission_seq) in victims {
        if admission_seq > max_evicted_seq {
            max_evicted_seq = admission_seq;
        }
        tx.execute(
            "DELETE FROM wc_execution_admissions
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
            params![principal_partition, project_id, client_request_id],
        )?;
    }
    let candidate_min = max_evicted_seq.saturating_add(1);
    tx.execute(
        "UPDATE wc_execution_admission_meta
         SET min_retained_seq = MAX(min_retained_seq, ?1)
         WHERE singleton_id = 1",
        params![candidate_min],
    )?;
    if candidate_min > min_retained_seq {
        min_retained_seq = candidate_min;
    }
    Ok(min_retained_seq)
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
        self.admit_execution_request_with_cap(
            principal_partition,
            project_id,
            client_request_id,
            sent_after_seq,
            request_fingerprint,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS,
        )
    }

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
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, min_retained_seq) = read_meta_row(&tx)?;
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
        if effective_sent_after < min_retained_seq {
            tx.commit()?;
            return Ok(Err(AdmitExecutionRejection::EvictedWindow {
                sent_after_seq: effective_sent_after,
                min_retained_seq,
                current_admission_seq: next_seq,
            }));
        }
        if max_retained <= 0 {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained,
                current_admission_seq: next_seq,
            }));
        }
        let unresolved_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wc_execution_admissions WHERE state = 'admitted_uncertain'",
            [],
            |row| row.get(0),
        )?;
        if unresolved_count >= max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained,
                current_admission_seq: next_seq,
            }));
        }
        evict_excess_admissions_in_tx(&tx, max_retained - 1)?;
        let count_after_evict: i64 =
            tx.query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |row| {
                row.get(0)
            })?;
        if count_after_evict >= max_retained {
            return Ok(Err(AdmitExecutionRejection::CapacityExhausted {
                max_retained,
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
        let (next_seq, _) = read_meta_row(&tx)?;
        tx.execute(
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
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (next_seq, _) = read_meta_row(&tx)?;
        tx.execute(
            "UPDATE wc_execution_admissions
             SET state = 'completed_sync', job_id = NULL, updated_at_ms = ?4
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3
               AND state IN ('admitted_uncertain', 'job_assigned')",
            params![principal_partition, project_id, client_request_id, now_ms],
        )?;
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
        let (next_seq, _) = read_meta_row(&tx)?;
        tx.execute(
            "UPDATE wc_execution_admissions
             SET state = 'rejected_pre_dispatch', updated_at_ms = ?4
             WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3
               AND state = 'admitted_uncertain'",
            params![principal_partition, project_id, client_request_id, now_ms],
        )?;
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
        self.fence_execution_requests_with_cap(
            principal_partition,
            project_id,
            items,
            now_ms,
            MAX_RETAINED_EXECUTION_ADMISSIONS,
        )
    }

    pub(crate) fn fence_execution_requests_with_cap(
        &self,
        principal_partition: &str,
        project_id: &str,
        items: &[(String, i64)],
        now_ms: i64,
        max_retained: i64,
    ) -> anyhow::Result<FenceExecutionRequestsOutcome> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (initial_next_seq, initial_min_retained_seq) = read_meta_row(&tx)?;
        for (_, sent_after_seq) in items {
            if *sent_after_seq < 0 || *sent_after_seq > initial_next_seq {
                anyhow::bail!(
                    "invalid_sent_after_seq: sent_after_seq {sent_after_seq} exceeds current_admission_seq {initial_next_seq}"
                );
            }
        }
        let mut next_seq = initial_next_seq;
        let mut outcomes = Vec::with_capacity(items.len());

        for (client_request_id, sent_after_seq) in items {
            let existing = tx
                .query_row(
                    "SELECT state, admission_seq, job_id
                     FROM wc_execution_admissions
                     WHERE principal_partition = ?1 AND project_id = ?2 AND client_request_id = ?3",
                    params![principal_partition, project_id, client_request_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<String>>(2)?,
                        ))
                    },
                )
                .optional()?;

            if let Some((state, admission_seq, job_id)) = existing {
                outcomes.push(FenceExecutionRequestItemOutcome {
                    client_request_id: client_request_id.clone(),
                    status: state,
                    admission_seq: Some(admission_seq),
                    job_id,
                });
                continue;
            }

            // Classify already-evicted stale windows before mutating or failing on
            // capacity so unresolved-slot saturation still fails closed as
            // `evicted_unknown` without inserting a tombstone or advancing watermarks.
            let unresolved_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM wc_execution_admissions
                 WHERE state NOT IN ('job_assigned', 'completed_sync', 'rejected_pre_dispatch', 'fenced_cancelled')",
                [],
                |row| row.get(0),
            )?;
            if max_retained <= 0 || unresolved_count >= max_retained {
                if *sent_after_seq < initial_min_retained_seq {
                    outcomes.push(FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: "evicted_unknown".to_string(),
                        admission_seq: None,
                        job_id: None,
                    });
                    continue;
                }
                if max_retained <= 0 {
                    anyhow::bail!(
                        "execution_admission_capacity_exhausted: max_retained must be positive"
                    );
                }
                anyhow::bail!(
                    "execution_admission_capacity_exhausted: all {max_retained} admission slots are occupied by unresolved uncertain executions"
                );
            }
            evict_excess_admissions_in_tx(&tx, max_retained - 1)?;
            let count_after_evict: i64 =
                tx.query_row("SELECT COUNT(*) FROM wc_execution_admissions", [], |row| {
                    row.get(0)
                })?;
            if count_after_evict >= max_retained {
                if *sent_after_seq < initial_min_retained_seq {
                    outcomes.push(FenceExecutionRequestItemOutcome {
                        client_request_id: client_request_id.clone(),
                        status: "evicted_unknown".to_string(),
                        admission_seq: None,
                        job_id: None,
                    });
                    continue;
                }
                anyhow::bail!(
                    "execution_admission_capacity_exhausted: all {max_retained} admission slots are occupied by unresolved uncertain executions"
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

            let status = if *sent_after_seq >= initial_min_retained_seq {
                "fenced_not_admitted"
            } else {
                "evicted_unknown"
            };
            outcomes.push(FenceExecutionRequestItemOutcome {
                client_request_id: client_request_id.clone(),
                status: status.to_string(),
                admission_seq: Some(next_seq),
                job_id: None,
            });
        }

        let (final_next_seq, final_min_retained_seq) = read_meta_row(&tx)?;
        tx.commit()?;
        Ok(FenceExecutionRequestsOutcome {
            current_admission_seq: final_next_seq,
            min_retained_seq: final_min_retained_seq,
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
}
