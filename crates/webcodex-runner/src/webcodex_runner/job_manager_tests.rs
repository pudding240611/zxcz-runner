use super::super::config::DEFAULT_MAX_CONCURRENT_JOBS;
use super::super::output_text::OutputTextDecoder;
use super::super::transport::WS_OUTGOING_CAPACITY;
use super::*;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use webcodex_core::runner_protocol::{RunnerEnvelope, ShellJobValidationProgress};

#[path = "job_manager_tests/capacity.rs"]
mod capacity;
#[path = "job_manager_tests/heartbeat.rs"]
mod heartbeat;

fn retained_terminal_job(job_id: &str, ended_at: i64) -> RunningJob {
    let mut snapshot = test_job_snapshot(job_id);
    snapshot.status = "completed".to_string();
    snapshot.ended_at = Some(ended_at);
    snapshot.exit_code = Some(0);
    snapshot.duration_ms = Some(1);
    RunningJob {
        client_id: "test-agent".to_string(),
        runner_instance_id: "test-instance".to_string(),
        snapshot,
        child: None,
        stop_requested: Arc::new(AtomicBool::new(false)),
        slot_reserved: false,
    }
}

#[test]
fn rejected_job_timestamps_preserve_server_creation_time() {
    let temp = tempfile::tempdir().unwrap();
    let manager = JobManager::new(1);
    manager.shutting_down.store(true, Ordering::SeqCst);
    let future = chrono::Utc::now().timestamp() + 3600;
    let mut request = shell_job_request(temp.path(), "never executed");
    request.created_at = future;
    let (sink, _rx) = ws_sink("ws-client");
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            RunnerPolicy::default(),
            ShellConfig::default(),
            temp.path().join("projects"),
            request,
        ),
    );
    let inventory = manager.inventory();
    assert_eq!(inventory.jobs.len(), 1);
    let snapshot = &inventory.jobs[0];
    assert_eq!(snapshot.status, "failed");
    assert_eq!(snapshot.started_at, None);
    assert_eq!(snapshot.created_at, future);
    assert_eq!(snapshot.ended_at, Some(future));
}

#[test]
fn retained_job_timestamps_preserve_causal_order_across_clocks() {
    for (job_id, already_started, prestart_failure) in [
        ("server-clock-ahead", false, false),
        ("runner-clock-rollback", true, false),
        ("prestart-server-clock-ahead", false, true),
    ] {
        let manager = JobManager::new(1);
        let future = chrono::Utc::now().timestamp() + 3600;
        let mut snapshot = test_job_snapshot(job_id);
        snapshot.created_at = future;
        snapshot.started_at = already_started.then_some(future + 60);
        snapshot.status = if already_started {
            "running"
        } else {
            "agent_queued"
        }
        .to_string();
        lock_unpoison(&manager.jobs).insert(
            job_id.to_string(),
            RunningJob {
                client_id: "test-agent".to_string(),
                runner_instance_id: "test-instance".to_string(),
                snapshot,
                child: None,
                stop_requested: Arc::new(AtomicBool::new(false)),
                slot_reserved: true,
            },
        );
        if !prestart_failure {
            manager
                .record_update(
                    job_id,
                    RunnerJobDelta {
                        status: "running".to_string(),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        manager
            .record_update(
                job_id,
                RunnerJobDelta {
                    status: if prestart_failure {
                        "failed"
                    } else {
                        "completed"
                    }
                    .to_string(),
                    command_execution_state: prestart_failure
                        .then_some(ShellCommandExecutionState::NotStarted),
                    exit_code: (!prestart_failure).then_some(0),
                    duration_ms: Some(17),
                    finished: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let inventory = manager.inventory();
        let snapshot = &inventory.jobs[0];
        assert_eq!(snapshot.created_at, future);
        if prestart_failure {
            assert_eq!(snapshot.started_at, None);
        } else {
            assert_eq!(
                snapshot.started_at,
                Some(future + if already_started { 60 } else { 0 })
            );
        }
        assert_eq!(
            snapshot.ended_at,
            Some(snapshot.started_at.unwrap_or(future))
        );
        assert_eq!(snapshot.duration_ms, Some(17));
        // A racing late event cannot revise the first terminal outcome.
        assert!(manager
            .record_update(
                job_id,
                RunnerJobDelta {
                    status: "failed".to_string(),
                    finished: true,
                    ..Default::default()
                }
            )
            .is_none());
        assert_eq!(manager.inventory(), inventory);
    }
}

#[test]
fn job_update_delivery_signal_wakes_all_worker_consumers() {
    let signal = Arc::new(JobUpdateDeliverySignal::default());
    let mut waiters = Vec::new();
    for _ in 0..2 {
        let signal = Arc::clone(&signal);
        waiters.push(std::thread::spawn(move || {
            let started = Instant::now();
            let generation = signal
                .wait_for_change(0, Duration::from_secs(2))
                .expect("signal remains open");
            (generation, started.elapsed())
        }));
    }

    std::thread::sleep(Duration::from_millis(50));
    signal.notify();

    for waiter in waiters {
        let (generation, elapsed) = waiter.join().expect("signal waiter");
        assert_eq!(generation, 1);
        assert!(
            elapsed < Duration::from_secs(1),
            "all worker consumers must wake promptly from one update notification"
        );
    }
}

#[test]
fn heartbeat_batch_advances_only_runner_owned_active_lifecycles() {
    let manager = JobManager::new(1);
    for (job_id, status) in [
        ("heartbeat-agent-queued", "agent_queued"),
        ("heartbeat-running", "running"),
        ("heartbeat-stop-requested", "stop_requested"),
        ("heartbeat-server-queued", "queued"),
        ("heartbeat-legacy-started", "started"),
        ("heartbeat-terminal", "completed"),
    ] {
        let mut snapshot = test_job_snapshot(job_id);
        snapshot.status = status.to_string();
        if status == "completed" {
            snapshot.ended_at = Some(chrono::Utc::now().timestamp());
            snapshot.exit_code = Some(0);
            snapshot.duration_ms = Some(1);
        }
        lock_unpoison(&manager.jobs).insert(
            job_id.to_string(),
            RunningJob {
                client_id: "test-agent".to_string(),
                runner_instance_id: "test-instance".to_string(),
                snapshot,
                child: None,
                stop_requested: Arc::new(AtomicBool::new(status == "stop_requested")),
                slot_reserved: runner_job_is_active(status),
            },
        );
    }

    assert_eq!(
        queue_job_heartbeat_batch(
            &manager.jobs,
            &manager.pending_job_updates,
            &manager.job_update_delivery_order,
            &manager.delivery_signal,
        ),
        3
    );

    let jobs = lock_unpoison(&manager.jobs);
    for job_id in [
        "heartbeat-agent-queued",
        "heartbeat-running",
        "heartbeat-stop-requested",
    ] {
        assert_eq!(jobs[job_id].snapshot.update_seq, 2, "{job_id}");
    }
    for job_id in [
        "heartbeat-server-queued",
        "heartbeat-legacy-started",
        "heartbeat-terminal",
    ] {
        assert_eq!(jobs[job_id].snapshot.update_seq, 1, "{job_id}");
    }
    drop(jobs);

    let pending = lock_unpoison(&manager.pending_job_updates);
    for job_id in [
        "heartbeat-agent-queued",
        "heartbeat-running",
        "heartbeat-stop-requested",
    ] {
        let marker = pending[job_id]
            .output_only
            .as_ref()
            .expect("active Job heartbeat marker");
        assert_eq!(marker.update_seq, 2);
        assert!(marker.liveness_only);
        assert!(!marker.finished);
    }
    for job_id in [
        "heartbeat-server-queued",
        "heartbeat-legacy-started",
        "heartbeat-terminal",
    ] {
        assert!(!pending.contains_key(job_id), "{job_id}");
    }
}

#[test]
fn heartbeat_delivery_is_minimal_liveness_only_payload() {
    let manager = JobManager::new(1);
    let job_id = "heartbeat-minimal";
    let mut snapshot = test_job_snapshot(job_id);
    snapshot.stdout.tail = "retained stdout\n".to_string();
    snapshot.stderr.tail = "retained stderr\n".to_string();
    snapshot.command_execution_state = Some(ShellCommandExecutionState::OutcomeUnknown);
    snapshot.context.validation_steps = vec!["check".to_string(), "test".to_string()];
    snapshot.validation_progress = Some(ShellJobValidationProgress {
        completed: 1,
        current_step: Some("test".to_string()),
        failed_step: None,
    });
    snapshot.activity = Some(ShellJobActivity {
        state: ShellJobActivityState::Working,
        phase: ShellJobActivityPhase::ValidationTest,
        source: ShellJobActivitySource::ValidationPlan,
    });
    lock_unpoison(&manager.jobs).insert(
        job_id.to_string(),
        RunningJob {
            client_id: "test-agent".to_string(),
            runner_instance_id: "test-instance".to_string(),
            snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );

    assert_eq!(
        queue_job_heartbeat_batch(
            &manager.jobs,
            &manager.pending_job_updates,
            &manager.job_update_delivery_order,
            &manager.delivery_signal,
        ),
        1
    );
    let marker = lock_unpoison(&manager.pending_job_updates)[job_id]
        .output_only
        .clone()
        .expect("heartbeat marker");
    let jobs = lock_unpoison(&manager.jobs);
    let update = job_update_from_delivery(&jobs[job_id], &marker);
    assert_eq!(update.update_seq, Some(2));
    assert_eq!(update.status, "running");
    assert!(update.stdout_chunk.is_none());
    assert!(update.stderr_chunk.is_none());
    assert!(update.log_snapshot.is_none());
    assert!(update.exit_code.is_none());
    assert!(update.duration_ms.is_none());
    assert!(update.error.is_none());
    assert!(update.command_execution_state.is_none());
    assert!(update.validation_progress.is_none());
    assert!(update.test_count_evidence.is_none());
    assert!(update.activity.is_none());
    assert!(!update.finished);
}

#[test]
fn heartbeat_delivery_stays_behind_meaningful_updates_and_stops_at_terminal() {
    let manager = JobManager::new(1);
    let job_id = "heartbeat-order";
    lock_unpoison(&manager.jobs).insert(
        job_id.to_string(),
        RunningJob {
            client_id: "test-agent".to_string(),
            runner_instance_id: "test-instance".to_string(),
            snapshot: test_job_snapshot(job_id),
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );

    assert_eq!(
        queue_job_heartbeat_batch(
            &manager.jobs,
            &manager.pending_job_updates,
            &manager.job_update_delivery_order,
            &manager.delivery_signal,
        ),
        1
    );
    manager.update_and_send(
        job_id,
        RunnerJobDelta {
            status: "stop_requested".to_string(),
            error: Some("stop requested".to_string()),
            ..Default::default()
        },
    );
    {
        let pending = lock_unpoison(&manager.pending_job_updates);
        let queue = &pending[job_id];
        assert_eq!(queue.required.len(), 1);
        assert_eq!(queue.required.front().unwrap().update_seq, 3);
        assert!(queue.output_only.is_none());
    }

    assert_eq!(
        queue_job_heartbeat_batch(
            &manager.jobs,
            &manager.pending_job_updates,
            &manager.job_update_delivery_order,
            &manager.delivery_signal,
        ),
        1
    );
    {
        let pending = lock_unpoison(&manager.pending_job_updates);
        let queue = &pending[job_id];
        assert_eq!(queue.next().unwrap().update_seq, 3);
        let heartbeat = queue.output_only.as_ref().expect("post-stop heartbeat");
        assert_eq!(heartbeat.update_seq, 4);
        assert!(heartbeat.liveness_only);
    }

    manager.update_and_send(
        job_id,
        RunnerJobDelta {
            status: "stopped".to_string(),
            error: Some("stopped".to_string()),
            finished: true,
            ..Default::default()
        },
    );
    assert_eq!(
        queue_job_heartbeat_batch(
            &manager.jobs,
            &manager.pending_job_updates,
            &manager.job_update_delivery_order,
            &manager.delivery_signal,
        ),
        0
    );
    let pending = lock_unpoison(&manager.pending_job_updates);
    let queue = &pending[job_id];
    assert!(queue.output_only.is_none());
    assert_eq!(
        queue
            .required
            .iter()
            .map(|update| update.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 5]
    );
}

#[test]
fn delivery_queue_orders_semantic_truth_and_drops_stale_output_only_updates() {
    let mut queue = JobUpdateDeliveryQueue::default();
    let base = RunnerJobUpdateRequest {
        client_id: "test-agent".into(),
        runner_instance_id: "test-instance".into(),
        job_id: "ordered-delivery".into(),
        request_id: Some("request-ordered-delivery".into()),
        update_seq: Some(0),
        status: "running".into(),
        stdout_chunk: None,
        stderr_chunk: None,
        log_snapshot: None,
        exit_code: None,
        duration_ms: None,
        error: None,
        command_execution_state: None,
        validation_progress: None,
        test_count_evidence: None,
        format_mutation: None,
        build_artifacts: None,
        activity: None,
        finished: false,
    };
    let mut semantic = base.clone();
    semantic.update_seq = Some(3);
    semantic.status = "stop_requested".into();
    semantic.error = Some("stop requested".into());
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&semantic), true));

    // A: a stale output-only (seq2) that arrives behind newer semantic truth
    // (seq3) is dropped rather than retained to regress the drained state.
    let mut stale_heartbeat = semantic.clone();
    stale_heartbeat.update_seq = Some(2);
    stale_heartbeat.status = "running".into();
    stale_heartbeat.error = None;
    assert!(queue.enqueue(
        PendingJobUpdateDelivery::from_update(&stale_heartbeat),
        false
    ));
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(queue.output_only.is_none());

    // B: out-of-order semantic seq5 then seq4 both land, kept ascending.
    semantic.update_seq = Some(5);
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&semantic), true));
    semantic.update_seq = Some(4);
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&semantic), true));
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 4, 5]
    );

    // C: a duplicate semantic seq4 replaces the existing seq4 in place. The
    // distinct status/error sentinel proves replacement, not a new item.
    let mut duplicate = semantic.clone();
    duplicate.status = "stopped_replaced".into();
    duplicate.error = Some("replaced sentinel".into());
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&duplicate), true));
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    let replaced = queue
        .required
        .iter()
        .find(|pending| pending.update_seq == 4)
        .unwrap();
    assert_eq!(replaced.status, "stopped_replaced");
    assert_eq!(replaced.error.as_deref(), Some("replaced sentinel"));

    // D: a genuinely newer output-only (seq6) is coalesced and retained.
    semantic.update_seq = Some(6);
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&semantic), false));
    assert_eq!(queue.output_only.as_ref().unwrap().update_seq, 6);
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 4, 5]
    );

    // E: newer semantic truth (seq7) clears the older output-only (seq6).
    semantic.update_seq = Some(7);
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&semantic), true));
    assert!(queue.output_only.is_none());
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 4, 5, 7]
    );

    // F: once required holds seq7, an output-only seq7 or seq6 must not
    // resurrect an older/equal heartbeat behind the semantic truth.
    let mut backdoor = semantic.clone();
    backdoor.update_seq = Some(7);
    backdoor.status = "running".into();
    backdoor.error = None;
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&backdoor), false));
    assert!(queue.output_only.is_none());
    backdoor.update_seq = Some(6);
    assert!(queue.enqueue(PendingJobUpdateDelivery::from_update(&backdoor), false));
    assert!(queue.output_only.is_none());
    assert_eq!(
        queue
            .required
            .iter()
            .map(|pending| pending.update_seq)
            .collect::<Vec<_>>(),
        vec![3, 4, 5, 7]
    );
}

#[test]
fn delivery_worker_waits_for_sequence_barrier_before_selecting_candidate() {
    let manager = JobManager::new(1);
    let job_id = "delivery-sequence-barrier";
    let mut snapshot = test_job_snapshot(job_id);
    snapshot.update_seq = 5;
    lock_unpoison(&manager.jobs).insert(
        job_id.to_string(),
        RunningJob {
            client_id: "test-agent".into(),
            runner_instance_id: "test-instance".into(),
            snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );

    // Model the exact producer gap this queue exists to tolerate: seq5 is
    // already pending while an older generated seq4 still owns the sequencing
    // barrier and has not reached the queue yet. The delivery worker must not
    // let seq5 escape during that window.
    let delivery_order = lock_unpoison(&manager.job_update_delivery_order);
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    manager.install_sink(RunnerSink::WebSocket {
        tx,
        client_id: "test-agent".into(),
        runner_instance_id: "test-instance".into(),
    });

    let pending = |update_seq, status: &str| PendingJobUpdateDelivery {
        update_seq,
        status: status.to_string(),
        exit_code: None,
        duration_ms: None,
        error: None,
        command_execution_state: None,
        activity: None,
        finished: false,
        liveness_only: false,
    };
    {
        let mut pending_map = lock_unpoison(&manager.pending_job_updates);
        assert!(pending_map
            .entry(job_id.to_string())
            .or_default()
            .enqueue(pending(5, "stop_requested"), true));
    }
    manager.delivery_signal.notify();
    std::thread::sleep(Duration::from_millis(50));
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    {
        let mut pending_map = lock_unpoison(&manager.pending_job_updates);
        assert!(pending_map
            .get_mut(job_id)
            .unwrap()
            .enqueue(pending(4, "running"), true));
    }
    drop(delivery_order);
    manager.delivery_signal.notify();

    let updates = collect_job_updates(&mut rx, Duration::from_secs(5));
    assert_eq!(
        updates
            .iter()
            .map(|update| update.update_seq)
            .collect::<Vec<_>>(),
        vec![Some(4), Some(5)]
    );
    assert_eq!(updates[0].status, "running");
    assert_eq!(updates[1].status, "stop_requested");
}

#[test]
fn job_reconciliation_inventory_prioritizes_active_and_bounds_terminal_history() {
    let manager = JobManager::new(1);
    let now = chrono::Utc::now().timestamp();
    let mut active = test_job_snapshot("active-original-job");
    active.created_at = now - 100;
    active.context.command_preview = "safe preview".to_string();
    lock_unpoison(&manager.jobs).insert(
        active.job_id.clone(),
        RunningJob {
            client_id: "test-agent".to_string(),
            runner_instance_id: "test-instance".to_string(),
            snapshot: active,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );
    for index in 0..(JOB_INVENTORY_MAX_TERMINAL_JOBS + 8) {
        let job_id = format!("terminal-{index}");
        lock_unpoison(&manager.jobs).insert(
            job_id.clone(),
            retained_terminal_job(&job_id, now - index as i64),
        );
    }
    let expired_id = "terminal-expired";
    lock_unpoison(&manager.jobs).insert(
        expired_id.to_string(),
        retained_terminal_job(expired_id, now - JOB_TERMINAL_RETENTION_SECS),
    );

    let inventory = manager.inventory();
    assert!(inventory.active_complete);
    assert_eq!(inventory.jobs[0].job_id, "active-original-job");
    assert_eq!(
        inventory
            .jobs
            .iter()
            .filter(|snapshot| runner_job_is_terminal(&snapshot.status))
            .count(),
        JOB_INVENTORY_MAX_TERMINAL_JOBS
    );
    assert_eq!(
        inventory
            .jobs
            .iter()
            .filter(|snapshot| runner_job_is_active(&snapshot.status))
            .count(),
        1
    );
    assert!(!inventory
        .jobs
        .iter()
        .any(|snapshot| snapshot.job_id == expired_id));
    assert!(inventory
        .jobs
        .iter()
        .skip(1)
        .all(|snapshot| runner_job_is_terminal(&snapshot.status)));
}

#[test]
fn runner_structured_timeout_admission_matches_execution_form_ceilings() {
    assert!(validate_runner_structured_common(
        None,
        None,
        21_600,
        runner_protocol::PROCESS_TIMEOUT_MAX_SECS,
    )
    .is_ok());
    assert!(validate_runner_structured_common(
        None,
        None,
        runner_protocol::PROCESS_TIMEOUT_MAX_SECS + 1,
        runner_protocol::PROCESS_TIMEOUT_MAX_SECS,
    )
    .is_err());

    assert!(validate_runner_structured_common(
        None,
        None,
        runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS,
        runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS,
    )
    .is_ok());
    assert!(validate_runner_structured_common(
        None,
        None,
        runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS + 1,
        runner_protocol::STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS,
    )
    .is_err());
}

#[test]
fn terminal_inventory_retains_past_old_fifteen_minutes_and_prunes_at_24h_boundary() {
    let manager = JobManager::new(1);
    let now = chrono::Utc::now().timestamp();
    let old_fifteen_minute_id = "terminal-past-old-fifteen-minute-window";
    let expired_id = "terminal-at-24h-boundary";
    lock_unpoison(&manager.jobs).insert(
        old_fifteen_minute_id.to_string(),
        retained_terminal_job(old_fifteen_minute_id, now - 15 * 60 - 1),
    );
    lock_unpoison(&manager.jobs).insert(
        expired_id.to_string(),
        retained_terminal_job(expired_id, now - JOB_TERMINAL_RETENTION_SECS),
    );

    assert_eq!(JOB_TERMINAL_RETENTION_SECS, 86_400);
    let inventory = manager.inventory();
    assert!(inventory
        .jobs
        .iter()
        .any(|snapshot| snapshot.job_id == old_fifteen_minute_id));
    assert!(!inventory
        .jobs
        .iter()
        .any(|snapshot| snapshot.job_id == expired_id));
}

#[test]
fn job_reconciliation_inventory_drops_terminal_payload_before_active_jobs() {
    let manager = JobManager::new(1);
    let now = chrono::Utc::now().timestamp();
    let mut active = test_job_snapshot("active-safe-metadata");
    active.context.command_preview = "safe preview".to_string();
    lock_unpoison(&manager.jobs).insert(
        active.job_id.clone(),
        RunningJob {
            client_id: "test-agent".to_string(),
            runner_instance_id: "test-instance".to_string(),
            snapshot: active,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );
    let tail = "x\n".repeat(JOB_SNAPSHOT_STREAM_MAX_BYTES / 2);
    for index in 0..JOB_INVENTORY_MAX_TERMINAL_JOBS {
        let job_id = format!("large-terminal-{index}");
        let mut job = retained_terminal_job(&job_id, now - index as i64);
        job.snapshot.stdout = ShellJobStreamSnapshot {
            tail: tail.clone(),
            first_retained_line: 1,
            next_line: 1 + tail.lines().count(),
            truncated: false,
        };
        job.snapshot.stderr = job.snapshot.stdout.clone();
        lock_unpoison(&manager.jobs).insert(job_id, job);
    }

    let inventory = manager.inventory();
    assert_eq!(inventory.jobs[0].job_id, "active-safe-metadata");
    assert!(
        inventory.jobs.len() < JOB_INVENTORY_MAX_TERMINAL_JOBS + 1,
        "terminal snapshots must yield before the active record"
    );
    let encoded = serde_json::to_vec(&inventory).unwrap();
    assert!(encoded.len() <= JOB_INVENTORY_MAX_SERIALIZED_BYTES);
    assert!(!String::from_utf8(encoded)
        .unwrap()
        .contains("super-secret-raw-command"));
}

#[test]
fn job_reconciliation_local_snapshot_advances_before_best_effort_send() {
    let manager = JobManager::new(1);
    let snapshot = test_job_snapshot("offline-terminal-job");
    lock_unpoison(&manager.jobs).insert(
        snapshot.job_id.clone(),
        RunningJob {
            client_id: "test-agent".to_string(),
            runner_instance_id: "test-instance".to_string(),
            snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );

    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    tx.try_send(RunnerEnvelope::Ping { ts: 17 }).unwrap();
    manager.install_sink(RunnerSink::WebSocket {
        tx,
        client_id: "test-agent".to_string(),
        runner_instance_id: "test-instance".to_string(),
    });
    manager.update_and_send(
        "offline-terminal-job",
        RunnerJobDelta {
            status: "running".to_string(),
            stdout_chunk: Some("one\n".to_string()),
            ..Default::default()
        },
    );
    let first = recv_job_update(&mut rx, Duration::from_secs(5), "incremental update");
    assert_eq!(first.update_seq, Some(2));
    assert!(first.stdout_chunk.is_none());
    let first_logs = first
        .log_snapshot
        .expect("sequenced update has authoritative logs");
    assert_eq!(first_logs.stdout.tail, "one\n");
    assert_eq!(first_logs.stdout.next_line, 2);

    drop(rx);
    manager.update_and_send(
        "offline-terminal-job",
        RunnerJobDelta {
            status: "completed".to_string(),
            stdout_chunk: Some("two\n".to_string()),
            exit_code: Some(0),
            duration_ms: Some(25),
            finished: true,
            ..Default::default()
        },
    );
    let inventory = manager.inventory();
    let retained = inventory
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == "offline-terminal-job")
        .expect("terminal snapshot remains after transport send fails");
    assert_eq!(retained.status, "completed");
    assert_eq!(retained.update_seq, 3);
    assert_eq!(retained.stdout.tail, "one\ntwo\n");
    assert_eq!(retained.stdout.next_line, 3);
    assert_eq!(retained.exit_code, Some(0));
    assert_eq!(retained.duration_ms, Some(25));
    let record = lock_unpoison(&manager.jobs)
        .get("offline-terminal-job")
        .cloned()
        .unwrap();
    assert!(record.child.is_none());
    assert!(!record.slot_reserved);

    manager.update_and_send(
        "offline-terminal-job",
        RunnerJobDelta {
            status: "running".to_string(),
            stdout_chunk: Some("late\n".to_string()),
            ..Default::default()
        },
    );
    let immutable_terminal = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "offline-terminal-job")
        .unwrap();
    assert_eq!(immutable_terminal.status, "completed");
    assert_eq!(immutable_terminal.update_seq, 3);
    assert_eq!(immutable_terminal.stdout.tail, "one\ntwo\n");

    let mut registered_inventory = manager.inventory();
    let (reconnected_tx, mut reconnected_rx) = tokio::sync::mpsc::channel(4);
    manager.install_sink(RunnerSink::WebSocket {
        tx: reconnected_tx,
        client_id: "test-agent".to_string(),
        runner_instance_id: "test-instance".to_string(),
    });
    manager.replay_snapshots_since(&registered_inventory);
    assert!(wait_until(Duration::from_secs(5), || {
        !lock_unpoison(&manager.pending_job_updates).contains_key("offline-terminal-job")
    }));
    while reconnected_rx.try_recv().is_ok() {}

    let (fresh_tx, mut fresh_rx) = tokio::sync::mpsc::channel(4);
    manager.install_sink(RunnerSink::WebSocket {
        tx: fresh_tx,
        client_id: "test-agent".to_string(),
        runner_instance_id: "test-instance".to_string(),
    });
    manager.replay_snapshots_since(&registered_inventory);
    assert!(
        fresh_rx.try_recv().is_err(),
        "unchanged register snapshots need no network replay"
    );
    registered_inventory
        .jobs
        .iter_mut()
        .find(|snapshot| snapshot.job_id == "offline-terminal-job")
        .unwrap()
        .update_seq -= 1;
    manager.replay_snapshots_since(&registered_inventory);
    let replay = recv_job_update(
        &mut fresh_rx,
        Duration::from_secs(5),
        "post-register replay",
    );
    assert_eq!(replay.job_id, "offline-terminal-job");
    assert_eq!(replay.update_seq, Some(3));
    assert!(replay.finished);
    let logs = replay.log_snapshot.expect("authoritative replay logs");
    assert_eq!(logs.stdout.tail, "one\ntwo\n");
    assert_eq!(logs.stdout.next_line, 3);

    // Receiving the replay proves it entered the transport queue, but the
    // delivery worker may not yet have acknowledged the same update_seq in its
    // local pending queue. Wait for that first delivery to retire before
    // simulating a later server stop; otherwise the resend can legitimately
    // coalesce with the still-pending identical sequence and the test races its
    // own delivery bookkeeping.
    assert!(
        wait_until(Duration::from_secs(5), || {
            !lock_unpoison(&manager.pending_job_updates).contains_key("offline-terminal-job")
        }),
        "first terminal replay must retire before simulating the later stop"
    );

    manager.stop("offline-terminal-job").unwrap();
    let stopped_race = recv_job_update(
        &mut fresh_rx,
        Duration::from_secs(5),
        "stop racing a lost terminal update replays the terminal snapshot",
    );
    assert_eq!(stopped_race.status, "completed");
    assert_eq!(stopped_race.update_seq, Some(3));
    assert!(stopped_race.finished);
}

#[test]
fn job_reconciliation_utf8_log_tail_is_bounded_with_absolute_cursor() {
    let emoji = "🙂".as_bytes();
    let mut decoder = OutputTextDecoder::new(OutputTextSource::LocalProcess);
    assert!(decoder.push(&emoji[..2], false).is_empty());
    assert_eq!(decoder.push(&emoji[2..], false), "🙂");
    assert!(decoder.push(&[], true).is_empty());

    let mut stream = ShellJobStreamSnapshot::default();
    let chunk = "🙂\n".repeat(JOB_SNAPSHOT_STREAM_MAX_BYTES / 2);
    append_runner_stream(&mut stream, Some(&chunk));
    assert!(stream.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
    assert!(stream.truncated);
    assert!(stream.first_retained_line > 1);
    assert_eq!(
        stream.next_line,
        stream
            .first_retained_line
            .saturating_add(stream.tail.lines().count())
    );
    assert!(std::str::from_utf8(stream.tail.as_bytes()).is_ok());

    let mut long_partial = ShellJobStreamSnapshot::default();
    append_runner_stream(
        &mut long_partial,
        Some(&format!(
            "first\nsecond\n{}",
            "z".repeat(JOB_SNAPSHOT_STREAM_MAX_BYTES + 1)
        )),
    );
    assert_eq!(long_partial.first_retained_line, 3);
    assert_eq!(long_partial.next_line, 4);
    let observed_next = long_partial.next_line;
    trim_runner_stream_to(&mut long_partial, 0);
    assert!(long_partial.tail.is_empty());
    assert_eq!(long_partial.first_retained_line, observed_next);
    assert_eq!(long_partial.next_line, observed_next);
}

#[cfg(target_os = "linux")]
#[test]
fn job_manager_stop_terminates_the_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let mut command = configured_shell_job_command(
        &ShellConfig::default(),
        "sleep 60 & echo $! > descendant.pid; wait",
    )
    .unwrap();
    command
        .current_dir(temp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = Arc::new(Mutex::new(ManagedChild::spawn(&mut command).unwrap()));
    let leader_pid = child.lock().unwrap().id();
    let pid_file = temp.path().join("descendant.pid");
    let descendant_pid = wait_for_pid_marker(
        &pid_file,
        Instant::now() + Duration::from_secs(5),
        "process-group descendant",
    );
    assert!(process_running(leader_pid));
    assert!(process_running(descendant_pid));

    let manager = JobManager::new(1);
    let stop_requested = Arc::new(AtomicBool::new(false));
    manager.jobs.lock().unwrap().insert(
        "process-group-job".into(),
        RunningJob {
            client_id: "test-agent".into(),
            runner_instance_id: "test-instance".into(),
            snapshot: test_job_snapshot("process-group-job"),
            child: Some(child.clone()),
            stop_requested: stop_requested.clone(),
            slot_reserved: true,
        },
    );
    manager.stop("process-group-job").unwrap();
    assert!(stop_requested.load(Ordering::SeqCst));

    assert!(
        wait_until(Duration::from_secs(5), || {
            child.lock().unwrap().try_wait().unwrap().is_some()
                && !process_running(descendant_pid)
        }),
        "process-group cancellation did not terminate leader {leader_pid} and descendant {descendant_pid} within the deadline"
    );
    assert!(child.lock().unwrap().try_wait().unwrap().is_some());
    assert!(
        !process_running(descendant_pid),
        "descendant {descendant_pid} survived process-group cancellation"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn job_shutdown_reaps_a_sigterm_responsive_child() {
    let temp = tempfile::tempdir().unwrap();
    let ready = temp.path().join("ready");
    let mut command = configured_shell_job_command(
        &ShellConfig::default(),
        "trap 'exit 0' TERM; : > ready; while :; do sleep 1; done",
    )
    .unwrap();
    command
        .current_dir(temp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = Arc::new(Mutex::new(ManagedChild::spawn(&mut command).unwrap()));
    let leader_pid = child.lock().unwrap().id();
    assert!(wait_until(Duration::from_secs(5), || ready.exists()));
    let manager = JobManager::new(1);
    let stop_requested = Arc::new(AtomicBool::new(false));
    lock_unpoison(&manager.jobs).insert(
        "term-responsive".into(),
        RunningJob {
            client_id: "test-agent".into(),
            runner_instance_id: "test-instance".into(),
            snapshot: test_job_snapshot("term-responsive"),
            child: Some(Arc::clone(&child)),
            stop_requested: Arc::clone(&stop_requested),
            slot_reserved: true,
        },
    );

    manager.stop_accepting_work();
    let batch = manager.signal_all_for_shutdown();
    let outcome = manager.drain_shutdown(batch, Instant::now() + Duration::from_millis(800));
    assert_eq!(outcome.resources, 1);
    assert_eq!(outcome.timed_out, 0);
    assert!(stop_requested.load(Ordering::SeqCst));
    assert!(child.lock().unwrap().try_wait().unwrap().is_some());
    assert!(!process_running(leader_pid));
}

#[cfg(target_os = "linux")]
#[test]
fn job_shutdown_escalates_ignored_sigterm_for_parent_and_descendant() {
    let temp = tempfile::tempdir().unwrap();
    let mut command = configured_shell_job_command(
        &ShellConfig::default(),
        "trap '' TERM; sleep 60 & echo $! > descendant.pid; wait",
    )
    .unwrap();
    command
        .current_dir(temp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = Arc::new(Mutex::new(ManagedChild::spawn(&mut command).unwrap()));
    let leader_pid = child.lock().unwrap().id();
    let pid_file = temp.path().join("descendant.pid");
    let descendant_pid = wait_for_pid_marker(
        &pid_file,
        Instant::now() + Duration::from_secs(5),
        "SIGTERM-ignoring descendant",
    );
    assert!(process_running(leader_pid));
    assert!(process_running(descendant_pid));

    let manager = JobManager::new(1);
    let stop_requested = Arc::new(AtomicBool::new(false));
    lock_unpoison(&manager.jobs).insert(
        "term-ignoring".into(),
        RunningJob {
            client_id: "test-agent".into(),
            runner_instance_id: "test-instance".into(),
            snapshot: test_job_snapshot("term-ignoring"),
            child: Some(Arc::clone(&child)),
            stop_requested: Arc::clone(&stop_requested),
            slot_reserved: true,
        },
    );
    let started = Instant::now();
    manager.stop_accepting_work();
    let batch = manager.signal_all_for_shutdown();
    let outcome = manager.drain_shutdown(batch, Instant::now() + Duration::from_millis(900));
    let elapsed = started.elapsed();

    assert_eq!(outcome.resources, 1);
    assert_eq!(outcome.timed_out, 0);
    assert!(stop_requested.load(Ordering::SeqCst));
    assert!(
        elapsed < Duration::from_millis(1100),
        "job shutdown exceeded its absolute deadline: {elapsed:?}"
    );
    assert!(child.lock().unwrap().try_wait().unwrap().is_some());
    assert!(!process_running(leader_pid));
    assert!(
        wait_until(Duration::from_secs(1), || !process_running(descendant_pid)),
        "descendant survived process-group SIGKILL"
    );
}

#[test]
fn poisoned_job_mutex_does_not_panic_shutdown() {
    let manager = JobManager::new(1);
    let jobs = Arc::clone(&manager.jobs);
    let poisoned = std::thread::spawn(move || {
        let _guard = jobs.lock().unwrap();
        panic!("poison jobs mutex");
    });
    assert!(poisoned.join().is_err());

    manager.stop_accepting_work();
    assert_eq!(manager.cancel_queued_for_shutdown(), 0);
    let batch = manager.signal_all_for_shutdown();
    let outcome = manager.drain_shutdown(batch, Instant::now() + Duration::from_millis(50));
    assert_eq!(outcome.resources, 0);
    assert_eq!(outcome.timed_out, 0);
}

/// One run of the fail-fast plan, plus the side effect the plan must not have.
#[cfg(unix)]
struct FailFastAttempt {
    updates: Vec<RunnerJobUpdateRequest>,
    test_step_ran: bool,
}

fn recv_envelope_until(
    runtime: &tokio::runtime::Runtime,
    rx: &mut tokio::sync::mpsc::Receiver<RunnerEnvelope>,
    deadline: Instant,
) -> Result<Option<RunnerEnvelope>, tokio::time::error::Elapsed> {
    runtime.block_on(async {
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx.recv()).await
    })
}

/// Drain ordered JobUpdates until one reports `finished`, the channel closes,
/// or one absolute wall-clock deadline expires. Unrelated envelopes are ignored.
fn collect_job_updates(
    rx: &mut tokio::sync::mpsc::Receiver<RunnerEnvelope>,
    timeout: Duration,
) -> Vec<RunnerJobUpdateRequest> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("JobUpdate collection runtime");
    let deadline = Instant::now() + timeout;
    let mut updates: Vec<RunnerJobUpdateRequest> = Vec::new();
    loop {
        if updates.last().is_some_and(|update| update.finished) {
            break;
        }
        match recv_envelope_until(&runtime, rx, deadline) {
            Ok(Some(RunnerEnvelope::JobUpdate { payload })) => updates.push(payload),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    updates
}

fn recv_job_update(
    rx: &mut tokio::sync::mpsc::Receiver<RunnerEnvelope>,
    timeout: Duration,
    label: &str,
) -> RunnerJobUpdateRequest {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("JobUpdate receive runtime");
    let deadline = Instant::now() + timeout;
    loop {
        match recv_envelope_until(&runtime, rx, deadline) {
            Ok(Some(RunnerEnvelope::JobUpdate { payload })) => return payload,
            Ok(Some(_)) => {}
            Ok(None) => panic!("channel closed while waiting for {label}"),
            Err(_) => panic!("timed out waiting for {label}"),
        }
    }
}

/// Standalone native-argv helper used by the typed Job tests. The fixture can
/// append a PID/nonce marker before sleeping, so any cancel-and-restart
/// promotion would leave two durable start lines.
struct StructuredProcessHelper {
    _temp: TempDir,
    path: PathBuf,
}

static STRUCTURED_PROCESS_HELPER: OnceLock<Arc<StructuredProcessHelper>> = OnceLock::new();

fn structured_process_helper() -> Arc<StructuredProcessHelper> {
    STRUCTURED_PROCESS_HELPER
        .get_or_init(|| {
            let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/process_argv_helper.rs");
            let temp = crate::tests::executable_tempdir();
            let output = temp.path().join(format!(
                "structured-process-helper{}",
                std::env::consts::EXE_SUFFIX
            ));
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
            let result = Command::new(rustc)
                .arg("--edition=2021")
                .arg("--crate-name=webcodex_structured_process_helper")
                .arg(source)
                .arg("-o")
                .arg(&output)
                .output()
                .expect("run rustc for structured process helper");
            assert!(
                result.status.success(),
                "structured process helper compilation failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            Arc::new(StructuredProcessHelper {
                _temp: temp,
                path: output,
            })
        })
        .clone()
}

fn structured_process_context(
    cwd: &Path,
    arg_count: usize,
    stdin_present: bool,
) -> ShellJobContext {
    let mut context = test_job_context(cwd, Vec::new());
    context.shell = Some("direct_argv".to_string());
    context.command_preview = "structured process test".to_string();
    context.structured_execution = Some(runner_protocol::ShellJobStructuredExecutionMetadata {
        execution_source: "run_process".to_string(),
        language: None,
        script_bytes: None,
        arg_count,
        stdin_present,
        validation_identity: None,
        validation_tool: None,
        assertion_name: None,
    });
    context
}

#[cfg(unix)]
fn structured_script_context(
    cwd: &Path,
    language: runner_protocol::ShellScriptLanguage,
    script_bytes: usize,
    arg_count: usize,
    stdin_present: bool,
) -> ShellJobContext {
    let mut context = test_job_context(cwd, Vec::new());
    context.shell = Some(language.as_str().to_string());
    context.command_preview = format!(
        "{} script ({script_bytes} bytes, {arg_count} args)",
        language.as_str()
    );
    context.structured_execution = Some(runner_protocol::ShellJobStructuredExecutionMetadata {
        execution_source: "run_script".to_string(),
        language: Some(language),
        script_bytes: Some(script_bytes),
        arg_count,
        stdin_present,
        validation_identity: None,
        validation_tool: None,
        assertion_name: None,
    });
    context
}

fn structured_test_sink(
    client_id: &str,
    instance_id: &str,
) -> (RunnerSink, tokio::sync::mpsc::Receiver<RunnerEnvelope>) {
    let (tx, rx) = tokio::sync::mpsc::channel(256);
    (
        RunnerSink::WebSocket {
            tx,
            client_id: client_id.to_string(),
            runner_instance_id: instance_id.to_string(),
        },
        rx,
    )
}

fn enqueue_structured_process_job(
    manager: &JobManager,
    sink: RunnerSink,
    cwd: &Path,
    job_id: &str,
    executable: &Path,
    args: Vec<String>,
    stdin: Option<String>,
    timeout_secs: u64,
    sandbox: Option<&str>,
) {
    enqueue_structured_process_job_with_policy(
        manager,
        sink,
        cwd,
        job_id,
        executable,
        args,
        stdin,
        timeout_secs,
        sandbox,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            ..RunnerPolicy::default()
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn enqueue_structured_process_job_with_policy(
    manager: &JobManager,
    sink: RunnerSink,
    cwd: &Path,
    job_id: &str,
    executable: &Path,
    args: Vec<String>,
    stdin: Option<String>,
    timeout_secs: u64,
    sandbox: Option<&str>,
    policy: RunnerPolicy,
) {
    let context = structured_process_context(cwd, args.len(), stdin.is_some());
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            policy,
            ShellConfig::default(),
            cwd.join("project-registry"),
            serde_json::from_value(json!({
                "request_id": format!("request-{job_id}"),
                "client_id": "structured-agent",
                "kind": "start_process_job",
                "job_id": job_id,
                "cwd": cwd,
                "command": "",
                "process": {
                    "executable": executable,
                    "args": args,
                },
                "stdin": stdin,
                "timeout_secs": timeout_secs,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "sandbox": sandbox,
                "job_context": context,
            }))
            .unwrap(),
        ),
    );
}

#[cfg(unix)]
fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\"'\"'"))
}

#[cfg(unix)]
fn enqueue_shell_job(
    manager: &JobManager,
    sink: &RunnerSink,
    cwd: &Path,
    job_id: &str,
    command: String,
    timeout_secs: u64,
) {
    manager.enqueue(
        sink.clone(),
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            cwd.join("project-registry"),
            serde_json::from_value(json!({
                "request_id": format!("request-{job_id}"),
                "client_id": "backpressure-agent",
                "kind": "start_job",
                "job_id": job_id,
                "cwd": cwd,
                "command": command,
                "timeout_secs": timeout_secs,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "job_context": test_job_context(cwd, Vec::new()),
            }))
            .unwrap(),
        ),
    );
}

struct GatedStructuredJob {
    job_id: String,
    started: PathBuf,
    active: PathBuf,
    release: PathBuf,
}

impl GatedStructuredJob {
    fn new(root: &Path, job_id: &str) -> Self {
        Self {
            job_id: job_id.to_string(),
            started: root.join(format!("{job_id}.started")),
            active: root.join(format!("{job_id}.active")),
            release: root.join(format!("{job_id}.release")),
        }
    }

    fn args(&self) -> Vec<String> {
        vec![
            "gate".to_string(),
            self.started.to_string_lossy().into_owned(),
            self.active.to_string_lossy().into_owned(),
            self.release.to_string_lossy().into_owned(),
            self.job_id.clone(),
        ]
    }

    fn release(&self) {
        std::fs::write(&self.release, "release\n").unwrap();
    }
}

fn enqueue_gated_structured_job(
    manager: &JobManager,
    sink: &RunnerSink,
    cwd: &Path,
    helper: &StructuredProcessHelper,
    job: &GatedStructuredJob,
) {
    enqueue_structured_process_job(
        manager,
        sink.clone(),
        cwd,
        &job.job_id,
        &helper.path,
        job.args(),
        None,
        20,
        None,
    );
}

fn enqueue_gated_structured_job_for_project(
    manager: &JobManager,
    sink: &RunnerSink,
    cwd: &Path,
    helper: &StructuredProcessHelper,
    job: &GatedStructuredJob,
    runtime_project_id: &str,
) {
    let mut context = structured_process_context(cwd, job.args().len(), false);
    context.runtime_project_id = Some(runtime_project_id.to_string());
    manager.enqueue(
        sink.clone(),
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            cwd.join("project-registry"),
            serde_json::from_value(json!({
                "request_id": format!("request-{}", job.job_id),
                "client_id": "structured-agent",
                "kind": "start_process_job",
                "job_id": &job.job_id,
                "cwd": cwd,
                "command": "",
                "process": {
                    "executable": &helper.path,
                    "args": job.args(),
                },
                "timeout_secs": 20,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "job_context": context,
            }))
            .unwrap(),
        ),
    );
}

fn active_gated_children(jobs: &[GatedStructuredJob]) -> usize {
    jobs.iter().filter(|job| job.active.exists()).count()
}

fn wait_for_all_started(jobs: &[GatedStructuredJob]) {
    assert!(
        wait_until(Duration::from_secs(10), || jobs
            .iter()
            .all(|job| job.started.exists())),
        "gated children did not all start: {:?}",
        jobs.iter()
            .map(|job| (&job.job_id, job.started.exists()))
            .collect::<Vec<_>>()
    );
}

fn wait_for_job_workers(manager: &JobManager) {
    assert!(
        manager.wait_for_workers(Instant::now() + Duration::from_secs(10)),
        "Job workers did not finish"
    );
}

fn assert_gated_job_started_once(job: &GatedStructuredJob) {
    let starts = std::fs::read_to_string(&job.started).unwrap();
    assert_eq!(
        starts.lines().count(),
        1,
        "{} started more than once",
        job.job_id
    );
    assert!(starts.contains(&job.job_id));
}

#[test]
fn phase_e2_default_32_gates_33rd_and_promotes_same_job_once() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(DEFAULT_MAX_CONCURRENT_JOBS);
    let jobs = (1..=33)
        .map(|index| GatedStructuredJob::new(temp.path(), &format!("default-{index}")))
        .collect::<Vec<_>>();

    for job in &jobs {
        enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, job);
    }
    wait_for_all_started(&jobs[..32]);
    // The started marker is written just before the active marker, so the
    // child can still be in that window when wait_for_all_started returns;
    // poll for the active set instead of asserting it synchronously.
    assert!(
        wait_until(Duration::from_secs(10), || active_gated_children(&jobs)
            == 32),
        "simultaneously started children failed to reach the default of 32"
    );
    assert!(
        !jobs[32].started.exists(),
        "the 33rd child started before a Job slot opened"
    );
    let queued = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == jobs[32].job_id)
        .expect("original 33rd Job remains queryable");
    assert_eq!(queued.status, "agent_queued");
    assert_eq!(queued.request_id, "request-default-33");

    jobs[0].release();
    assert!(
        wait_until(Duration::from_secs(10), || jobs[32].active.exists()),
        "the original 33rd Job was not promoted"
    );
    assert!(!jobs[0].active.exists());
    assert_eq!(
        active_gated_children(&jobs),
        32,
        "simultaneously started children exceeded or failed to reach the default"
    );
    assert!(
        wait_until(Duration::from_secs(10), || manager
            .inventory()
            .jobs
            .iter()
            .any(
                |snapshot| snapshot.job_id == jobs[32].job_id && snapshot.status == "running"
            )),
        "promoted 33rd child became active before its Runner running state was published"
    );
    let promoted = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == jobs[32].job_id)
        .expect("promoted 33rd Job retains its record");
    assert_eq!(promoted.status, "running");
    assert_eq!(promoted.request_id, "request-default-33");
    assert_eq!(promoted.activity, Some(process_running_activity()));

    for job in &jobs[1..] {
        job.release();
    }
    wait_for_job_workers(&manager);
    for job in &jobs {
        assert_gated_job_started_once(job);
        let snapshot = manager
            .inventory()
            .jobs
            .into_iter()
            .find(|snapshot| snapshot.job_id == job.job_id)
            .unwrap();
        assert_eq!(snapshot.status, "completed");
        assert_eq!(snapshot.request_id, format!("request-{}", job.job_id));
        assert!(snapshot.activity.is_none());
    }
}

#[test]
fn runner_job_slots_are_shared_across_runtime_projects() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let project_a = GatedStructuredJob::new(temp.path(), "project-a-running");
    let project_b = GatedStructuredJob::new(temp.path(), "project-b-queued");

    enqueue_gated_structured_job_for_project(
        &manager,
        &sink,
        temp.path(),
        &helper,
        &project_a,
        "agent:structured-agent:project-a",
    );
    enqueue_gated_structured_job_for_project(
        &manager,
        &sink,
        temp.path(),
        &helper,
        &project_b,
        "agent:structured-agent:project-b",
    );
    wait_for_all_started(std::slice::from_ref(&project_a));
    assert!(
        wait_until(Duration::from_secs(10), || project_a.active.exists()),
        "project A Job never became active"
    );
    assert!(!project_b.started.exists());
    assert!(
        wait_until(Duration::from_secs(10), || manager
            .inventory()
            .jobs
            .iter()
            .any(
                |snapshot| snapshot.job_id == project_a.job_id && snapshot.status == "running"
            )),
        "project A child became active before its Runner running state was published"
    );

    let inventory = manager.inventory();
    assert!(inventory.active_complete);
    let running = inventory
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == project_a.job_id)
        .unwrap();
    assert_eq!(running.status, "running");
    assert_eq!(
        running.context.runtime_project_id.as_deref(),
        Some("agent:structured-agent:project-a")
    );
    let queued = inventory
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == project_b.job_id)
        .unwrap();
    assert_eq!(queued.status, "agent_queued");
    assert_eq!(queued.job_id, project_b.job_id);
    assert_eq!(
        queued.context.runtime_project_id.as_deref(),
        Some("agent:structured-agent:project-b")
    );

    project_a.release();
    assert!(
        wait_until(Duration::from_secs(10), || project_b.active.exists()),
        "project B queued Job did not claim the shared Runner slot"
    );
    assert!(
        wait_until(Duration::from_secs(10), || manager
            .inventory()
            .jobs
            .iter()
            .any(
                |snapshot| snapshot.job_id == project_b.job_id && snapshot.status == "running"
            )),
        "project B child became active before its Runner running state was published"
    );
    let promoted = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == project_b.job_id)
        .unwrap();
    assert_eq!(promoted.status, "running");
    assert_eq!(promoted.job_id, project_b.job_id);
    assert_eq!(
        promoted.context.runtime_project_id.as_deref(),
        Some("agent:structured-agent:project-b")
    );

    project_b.release();
    wait_for_job_workers(&manager);
    assert_gated_job_started_once(&project_a);
    assert_gated_job_started_once(&project_b);
}

#[test]
fn phase_e2_explicit_limit_one_serializes_jobs_strictly() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let first = GatedStructuredJob::new(temp.path(), "serial-a");
    let second = GatedStructuredJob::new(temp.path(), "serial-b");

    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &first);
    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &second);
    wait_for_all_started(std::slice::from_ref(&first));
    assert!(
        wait_until(Duration::from_secs(10), || first.active.exists()),
        "the first Job never became active"
    );
    assert!(!second.active.exists());
    assert!(!second.started.exists());

    first.release();
    wait_for_all_started(std::slice::from_ref(&second));
    assert!(!first.active.exists());
    // The started marker is written just before the active marker, so the
    // child can still be in that window when wait_for_all_started returns;
    // poll until the second Job is actually active.
    assert!(
        wait_until(Duration::from_secs(10), || second.active.exists()),
        "limit=1 did not serialize execution: the second Job never became active"
    );
    second.release();
    wait_for_job_workers(&manager);
    assert_gated_job_started_once(&first);
    assert_gated_job_started_once(&second);
}

#[test]
fn phase_e2_explicit_higher_limit_starts_all_eight_children() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(8);
    let jobs = (1..=8)
        .map(|index| GatedStructuredJob::new(temp.path(), &format!("higher-{index}")))
        .collect::<Vec<_>>();

    for job in &jobs {
        enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, job);
    }
    wait_for_all_started(&jobs);
    // The started marker is written just before the active marker, so the
    // child can still be in that window when wait_for_all_started returns;
    // poll for the active set instead of asserting it synchronously.
    assert!(
        wait_until(Duration::from_secs(10), || active_gated_children(&jobs)
            == 8),
        "explicit limit=8 was capped at a smaller default"
    );
    for job in &jobs {
        job.release();
    }
    wait_for_job_workers(&manager);
    for job in &jobs {
        assert_gated_job_started_once(job);
    }
}

#[test]
fn phase_e2_single_client_queue_promotes_fifo() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let first = GatedStructuredJob::new(temp.path(), "fifo-a");
    let second = GatedStructuredJob::new(temp.path(), "fifo-b");
    let third = GatedStructuredJob::new(temp.path(), "fifo-c");

    for job in [&first, &second, &third] {
        enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, job);
    }
    wait_for_all_started(std::slice::from_ref(&first));
    assert!(!second.started.exists());
    assert!(!third.started.exists());

    first.release();
    wait_for_all_started(std::slice::from_ref(&second));
    assert!(!third.started.exists(), "C started before queued B");
    second.release();
    wait_for_all_started(std::slice::from_ref(&third));
    third.release();
    wait_for_job_workers(&manager);
    for job in [&first, &second, &third] {
        assert_gated_job_started_once(job);
    }
}

#[test]
fn phase_e2_prestart_structured_failure_releases_slot_for_queued_job() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    manager.install_sink(sink.clone());

    let failed_job_id = "prestart-failure";
    let mut failed_snapshot = test_job_snapshot(failed_job_id);
    failed_snapshot.status = "agent_queued".to_string();
    failed_snapshot.started_at = None;
    failed_snapshot.update_seq = 1;
    failed_snapshot.context = structured_process_context(temp.path(), 0, false);
    lock_unpoison(&manager.jobs).insert(
        failed_job_id.to_string(),
        RunningJob {
            client_id: "structured-agent".to_string(),
            runner_instance_id: "structured-instance".to_string(),
            snapshot: failed_snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );

    let queued = GatedStructuredJob::new(temp.path(), "after-prestart-failure");
    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &queued);
    assert!(!queued.started.exists());
    let failed_request: RunnerRequest = serde_json::from_value(json!({
        "request_id": "request-prestart-failure",
        "client_id": "structured-agent",
        "kind": "start_process_job",
        "job_id": failed_job_id,
        "cwd": temp.path(),
        "command": "",
        "process": {
            "executable": temp.path().join("missing-prestart-executable"),
            "args": [],
        },
        "timeout_secs": 20,
        "requested_by": "test",
        "created_at": chrono::Utc::now().timestamp(),
        "job_context": structured_process_context(temp.path(), 0, false),
    }))
    .unwrap();
    manager.start_structured_job(PendingJobStart::from_wire(
        1,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            ..RunnerPolicy::default()
        },
        ShellConfig::default(),
        temp.path().join("project-registry"),
        failed_request,
    ));

    assert!(
        wait_until(Duration::from_secs(10), || queued.started.exists()),
        "queued Job stayed blocked after the reserved pre-start slot failed"
    );
    let failed = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == failed_job_id)
        .unwrap();
    assert_eq!(failed.status, "failed");
    assert_eq!(
        failed.command_execution_state,
        Some(ShellCommandExecutionState::NotStarted)
    );
    assert!(
        !lock_unpoison(&manager.jobs)
            .get(failed_job_id)
            .unwrap()
            .slot_reserved
    );

    queued.release();
    wait_for_job_workers(&manager);
    assert_gated_job_started_once(&queued);
}

#[test]
fn phase_e2_stopped_queued_job_never_executes_after_slot_release() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let (sink, _rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let first = GatedStructuredJob::new(temp.path(), "queued-stop-a");
    let stopped = GatedStructuredJob::new(temp.path(), "queued-stop-b");

    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &first);
    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &stopped);
    wait_for_all_started(std::slice::from_ref(&first));
    assert!(!stopped.started.exists());
    manager.stop(&stopped.job_id).unwrap();
    let stopped_snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == stopped.job_id)
        .unwrap();
    assert_eq!(stopped_snapshot.status, "stopped");
    assert_eq!(
        stopped_snapshot.command_execution_state,
        Some(ShellCommandExecutionState::NotStarted)
    );

    first.release();
    wait_for_job_workers(&manager);
    assert!(
        !stopped.started.exists(),
        "stopped queued Job spawned after a slot opened"
    );
    assert!(!stopped.active.exists());
    assert!(lock_unpoison(&manager.queued)
        .iter()
        .all(|entry| entry.operation.job_id() != stopped.job_id));
}

#[test]
fn structured_process_job_executes_exactly_once_and_reconciles_the_same_job() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let gated = GatedStructuredJob::new(temp.path(), "structured-once");
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_gated_structured_job(&manager, &sink, temp.path(), &helper, &gated);

    assert!(wait_until(Duration::from_secs(30), || gated
        .active
        .exists()));
    assert!(
        wait_until(Duration::from_secs(30), || manager
            .inventory()
            .jobs
            .iter()
            .any(
                |snapshot| snapshot.job_id == "structured-once" && snapshot.status == "running"
            )),
        "started child did not become running in reconciliation inventory"
    );
    let active = manager.inventory();
    let active = active
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == "structured-once")
        .expect("same active Job is in reconciliation inventory");
    assert_eq!(active.status, "running");
    assert_eq!(active.command_execution_state, None);
    assert_eq!(
        active
            .context
            .structured_execution
            .as_ref()
            .unwrap()
            .execution_source,
        "run_process"
    );

    gated.release();
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("structured process terminal update");
    assert!(final_update.finished, "{final_update:?}");
    assert_eq!(final_update.status, "completed", "{final_update:?}");
    assert_eq!(final_update.exit_code, Some(0), "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert!(final_update
        .log_snapshot
        .as_ref()
        .unwrap()
        .stdout
        .tail
        .contains(&gated.job_id));
    assert_gated_job_started_once(&gated);

    let retained = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-once")
        .unwrap();
    assert_eq!(retained.status, "completed");
    assert_eq!(
        retained.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert_eq!(retained.request_id, "request-structured-once");
}

#[cfg(unix)]
#[test]
fn chatty_job_and_queued_job_progress_while_stream_transport_is_full() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let queued_marker = temp.path().join("queued-progressed");
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    tx.try_send(RunnerEnvelope::Ping { ts: 1 }).unwrap();
    let sink = RunnerSink::WebSocket {
        tx,
        client_id: "backpressure-agent".into(),
        runner_instance_id: "backpressure-instance".into(),
    };
    let manager = JobManager::new(1);

    enqueue_shell_job(
        &manager,
        &sink,
        temp.path(),
        "chatty-backpressure",
        format!("{} chatty 256", sh_quote(&helper.path)),
        30,
    );
    enqueue_shell_job(
        &manager,
        &sink,
        temp.path(),
        "queued-after-chatty",
        format!(
            "{} mark {}",
            sh_quote(&helper.path),
            sh_quote(&queued_marker)
        ),
        30,
    );

    assert!(
        wait_until(Duration::from_secs(30), || {
            let inventory = manager.inventory();
            let chatty_terminal = inventory.jobs.iter().any(|snapshot| {
                snapshot.job_id == "chatty-backpressure" && runner_job_is_terminal(&snapshot.status)
            });
            chatty_terminal && queued_marker.exists()
        }),
        "a full transport queue backpressured child output capture or queued-job progression"
    );
    wait_for_job_workers(&manager);

    let inventory = manager.inventory();
    let chatty = inventory
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == "chatty-backpressure")
        .expect("chatty job retained");
    assert_eq!(chatty.status, "completed", "{chatty:?}");
    assert!(chatty.stdout.truncated);
    assert!(chatty.stderr.truncated);
    assert!(chatty.stdout.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
    assert!(chatty.stderr.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
    assert!(chatty.stdout.next_line > chatty.stdout.first_retained_line);
    assert!(chatty.stderr.next_line > chatty.stderr.first_retained_line);
    let queued = inventory
        .jobs
        .iter()
        .find(|snapshot| snapshot.job_id == "queued-after-chatty")
        .expect("queued job retained");
    assert_eq!(queued.status, "completed", "{queued:?}");

    assert!(matches!(rx.try_recv(), Ok(RunnerEnvelope::Ping { ts: 1 })));
}

#[test]
fn output_only_delivery_coalescing_preserves_authoritative_snapshot_invariants() {
    let manager = JobManager::new(1);
    let mut snapshot = test_job_snapshot("coalesced-output");
    snapshot.status = "agent_queued".to_string();
    snapshot.started_at = None;
    lock_unpoison(&manager.jobs).insert(
        snapshot.job_id.clone(),
        RunningJob {
            client_id: "test-agent".into(),
            runner_instance_id: "test-instance".into(),
            snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    tx.try_send(RunnerEnvelope::Ping { ts: 7 }).unwrap();
    manager.install_sink(RunnerSink::WebSocket {
        tx,
        client_id: "test-agent".into(),
        runner_instance_id: "test-instance".into(),
    });

    manager.update_and_send(
        "coalesced-output",
        RunnerJobDelta {
            status: "running".to_string(),
            stdout_chunk: Some("start 🙂\n".to_string()),
            ..Default::default()
        },
    );
    let chunk = "🙂\n".repeat(1024);
    for _ in 0..100 {
        manager.update_and_send(
            "coalesced-output",
            RunnerJobDelta {
                status: "running".to_string(),
                stdout_chunk: Some(chunk.clone()),
                ..Default::default()
            },
        );
    }
    {
        let pending = lock_unpoison(&manager.pending_job_updates);
        let queue = pending.get("coalesced-output").expect("pending delivery");
        assert_eq!(queue.required.len(), 1);
        assert!(queue.output_only.is_some());
        assert!(queue.required.len() <= JOB_UPDATE_REQUIRED_PENDING_MAX);
    }

    manager.update_and_send(
        "coalesced-output",
        RunnerJobDelta {
            status: "completed".to_string(),
            stdout_chunk: Some("done 🙂\n".to_string()),
            exit_code: Some(0),
            duration_ms: Some(10),
            finished: true,
            ..Default::default()
        },
    );
    let retained = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "coalesced-output")
        .unwrap();
    assert_eq!(retained.status, "completed");
    assert_eq!(retained.update_seq, 103);
    assert_eq!(retained.stdout.next_line, 102_403);
    assert!(retained.stdout.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
    assert!(retained.stdout.truncated);
    assert!(std::str::from_utf8(retained.stdout.tail.as_bytes()).is_ok());
    {
        let pending = lock_unpoison(&manager.pending_job_updates);
        let queue = pending
            .get("coalesced-output")
            .expect("terminal pending delivery");
        assert_eq!(queue.required.len(), 2);
        assert!(queue.output_only.is_none());
    }
    manager.resend_snapshot("coalesced-output");
    manager.resend_snapshot("coalesced-output");
    {
        let pending = lock_unpoison(&manager.pending_job_updates);
        let queue = pending
            .get("coalesced-output")
            .expect("deduplicated terminal replay");
        assert_eq!(queue.required.len(), 2);
        assert_eq!(queue.required.back().unwrap().update_seq, 103);
    }

    manager.update_and_send(
        "coalesced-output",
        RunnerJobDelta {
            status: "running".to_string(),
            stdout_chunk: Some("late\n".to_string()),
            ..Default::default()
        },
    );
    let immutable = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "coalesced-output")
        .unwrap();
    assert_eq!(immutable.update_seq, 103);
    assert_eq!(immutable.stdout.next_line, 102_403);

    assert!(matches!(rx.try_recv(), Ok(RunnerEnvelope::Ping { ts: 7 })));
    let updates = collect_job_updates(&mut rx, Duration::from_secs(5));
    assert_eq!(updates.len(), 2, "{updates:?}");
    assert_eq!(updates[0].status, "running");
    assert_eq!(updates[0].update_seq, Some(2));
    assert_eq!(updates[1].status, "completed");
    assert_eq!(updates[1].update_seq, Some(103));
    assert!(updates[1].finished);
    let first_logs = updates[0].log_snapshot.as_ref().unwrap();
    let terminal_logs = updates[1].log_snapshot.as_ref().unwrap();
    assert_eq!(first_logs.stdout.next_line, 102_403);
    assert_eq!(terminal_logs.stdout.next_line, 102_403);
    assert!(std::str::from_utf8(first_logs.stdout.tail.as_bytes()).is_ok());
}

#[test]
fn structured_process_job_preserves_large_literal_argv_without_shell_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let shell_marker = temp.path().join("shell-marker");
    let values = vec![
        "a".repeat(4_500),
        "b".repeat(4_500),
        format!("$(touch {})", shell_marker.display()),
        format!("; touch {}", shell_marker.display()),
    ];
    let mut args = vec!["argv".to_string()];
    args.extend(values.clone());
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_structured_process_job(
        &manager,
        sink,
        temp.path(),
        "structured-large-argv",
        &helper.path,
        args,
        None,
        30,
        None,
    );
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("large argv terminal update");
    assert_eq!(final_update.status, "completed", "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    let stdout = &final_update.log_snapshot.as_ref().unwrap().stdout.tail;
    for value in &values {
        assert!(stdout.contains(value));
    }
    assert!(!shell_marker.exists(), "shell-looking argv was interpreted");
}

#[test]
fn structured_process_job_terminal_lifecycle_distinguishes_prestart_nonzero_and_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    for (job_id, executable, args, timeout_secs, status, state, exit_code) in [
        (
            "structured-missing",
            temp.path().join("missing-executable"),
            Vec::new(),
            5,
            "failed",
            ShellCommandExecutionState::NotStarted,
            None,
        ),
        (
            "structured-nonzero",
            helper.path.clone(),
            vec!["exit".to_string(), "19".to_string()],
            30,
            "failed",
            ShellCommandExecutionState::Completed,
            Some(19),
        ),
        (
            "structured-timeout",
            helper.path.clone(),
            // Sleep far longer than the 10s timeout so the timeout provably
            // fires while the process is still running. A shorter sleep would
            // let the helper exit cleanly and the job complete instead.
            vec!["sleep".to_string(), "60000".to_string()],
            10,
            "timeout",
            ShellCommandExecutionState::TimedOut,
            Some(-1),
        ),
    ] {
        let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
        let manager = JobManager::new(1);
        let started = Instant::now();
        enqueue_structured_process_job(
            &manager,
            sink,
            temp.path(),
            job_id,
            &executable,
            args,
            None,
            timeout_secs,
            None,
        );
        // Quick completion fixtures use a 30-second execution budget so loaded
        // Windows runners cannot misclassify process startup as a timeout. The
        // collection window must outlast that budget while the dedicated timeout
        // case still proves the original ten-second timeout contract below.
        let updates = collect_job_updates(&mut rx, Duration::from_secs(45));
        let final_update = updates.last().expect("terminal lifecycle update");
        assert_eq!(final_update.status, status, "{final_update:?}");
        assert_eq!(
            final_update.command_execution_state,
            Some(state),
            "{final_update:?}"
        );
        assert_eq!(final_update.exit_code, exit_code, "{final_update:?}");
        if state == ShellCommandExecutionState::TimedOut {
            // The timeout budget must be generous enough that a freshly
            // spawned helper can actually start before it expires: on a
            // loaded runner, process initialization alone can take several
            // seconds, and a 1s budget would kill the child before it ran.
            // The original ten-second budget must still be honored exactly:
            // the reported duration is the timeout value itself (plus at most
            // one poll interval), never reset by the lifecycle.
            let duration_ms = final_update.duration_ms.expect("timeout duration");
            assert!(
                (9_850..=10_250).contains(&duration_ms),
                "the ten-second original timeout was reset or extended: {duration_ms} ms"
            );
            assert!(
                started.elapsed() < Duration::from_secs(25),
                "the original total timeout was extended: {:?}",
                started.elapsed()
            );
        }
        if state == ShellCommandExecutionState::NotStarted {
            assert!(
                !updates.iter().any(|update| update.status == "running"),
                "pre-spawn failure must never claim the child started"
            );
        }
    }
}

#[test]
fn structured_process_job_drains_large_output_without_log_observation_and_runs_once() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("chatty-starts.log");
    let nonce = format!("chatty-{}", uuid::Uuid::new_v4());
    // Deliberately retain the sink receiver without consuming it. Durable Job
    // execution must not depend on Server/model log observation to drain the
    // child OS pipes.
    let (sink, _unread_rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let output_limit = 16 * 1024;
    enqueue_structured_process_job_with_policy(
        &manager,
        sink,
        temp.path(),
        "structured-chatty",
        &helper.path,
        vec![
            "mark-chatty".to_string(),
            marker.to_string_lossy().into_owned(),
            nonce.clone(),
            "512".to_string(),
        ],
        None,
        10,
        None,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            max_output_bytes: output_limit,
            ..RunnerPolicy::default()
        },
    );

    wait_for_job_workers(&manager);
    let snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-chatty")
        .expect("same durable Job remains observable at terminal");
    assert_eq!(snapshot.status, "completed", "{snapshot:?}");
    assert_eq!(snapshot.request_id, "request-structured-chatty");
    assert_eq!(
        snapshot.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert_eq!(snapshot.exit_code, Some(0));
    for (name, stream, tail_byte) in [
        ("stdout", &snapshot.stdout, b'x'),
        ("stderr", &snapshot.stderr, b'y'),
    ] {
        assert!(
            stream.tail.len() <= output_limit,
            "{name} exceeded policy bound"
        );
        assert!(
            stream.tail.starts_with("[output truncated]\n"),
            "{name}: {:?}",
            stream.tail
        );
        assert!(stream.tail.as_bytes().contains(&tail_byte));
        assert!(std::str::from_utf8(stream.tail.as_bytes()).is_ok());
    }
    let starts = std::fs::read_to_string(marker).unwrap();
    assert_eq!(starts.lines().count(), 1, "structured Job was redispatched");
    assert!(starts.contains(&nonce));
}

#[test]
fn structured_process_job_stop_after_large_output_is_bounded_and_exact_once() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("chatty-stop-starts.log");
    let ready = temp.path().join("chatty-stop-ready");
    let nonce = format!("chatty-stop-{}", uuid::Uuid::new_v4());
    let (sink, _unread_rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let output_limit = 16 * 1024;
    enqueue_structured_process_job_with_policy(
        &manager,
        sink,
        temp.path(),
        "structured-chatty-stop",
        &helper.path,
        vec![
            "mark-chatty-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            ready.to_string_lossy().into_owned(),
            nonce.clone(),
            "512".to_string(),
            "60000".to_string(),
        ],
        None,
        30,
        None,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            max_output_bytes: output_limit,
            ..RunnerPolicy::default()
        },
    );
    assert!(
        wait_until(Duration::from_secs(10), || ready.exists()),
        "child never finished writing output far beyond pipe capacity"
    );

    manager.stop("structured-chatty-stop").unwrap();
    wait_for_job_workers(&manager);
    let snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-chatty-stop")
        .unwrap();
    assert_eq!(snapshot.status, "stopped", "{snapshot:?}");
    assert_eq!(snapshot.request_id, "request-structured-chatty-stop");
    assert_eq!(
        snapshot.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    for stream in [&snapshot.stdout, &snapshot.stderr] {
        assert!(stream.tail.len() <= output_limit);
        assert!(stream.tail.starts_with("[output truncated]\n"));
        assert!(std::str::from_utf8(stream.tail.as_bytes()).is_ok());
    }
    let starts = std::fs::read_to_string(marker).unwrap();
    assert_eq!(starts.lines().count(), 1, "stop redispatched the Job");
    assert!(starts.contains(&nonce));
}

#[test]
fn structured_process_job_timeout_after_large_output_is_bounded_and_exact_once() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("chatty-timeout-starts.log");
    let ready = temp.path().join("chatty-timeout-ready");
    let nonce = format!("chatty-timeout-{}", uuid::Uuid::new_v4());
    let (sink, _unread_rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let output_limit = 16 * 1024;
    enqueue_structured_process_job_with_policy(
        &manager,
        sink,
        temp.path(),
        "structured-chatty-timeout",
        &helper.path,
        vec![
            "mark-chatty-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            ready.to_string_lossy().into_owned(),
            nonce.clone(),
            "512".to_string(),
            "60000".to_string(),
        ],
        None,
        5,
        None,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            max_output_bytes: output_limit,
            ..RunnerPolicy::default()
        },
    );
    assert!(
        wait_until(Duration::from_secs(10), || ready.exists()),
        "child never finished writing output far beyond pipe capacity"
    );

    wait_for_job_workers(&manager);
    let snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-chatty-timeout")
        .unwrap();
    assert_eq!(snapshot.status, "timeout", "{snapshot:?}");
    assert_eq!(snapshot.request_id, "request-structured-chatty-timeout");
    assert_eq!(
        snapshot.command_execution_state,
        Some(ShellCommandExecutionState::TimedOut)
    );
    assert!(snapshot.stdout.tail.len() <= output_limit);
    assert!(snapshot.stderr.tail.len() <= output_limit);
    assert!(snapshot.stdout.tail.starts_with("[output truncated]\n"));
    assert!(snapshot
        .stderr
        .tail
        .contains("command timed out after 5 seconds"));
    assert!(std::str::from_utf8(snapshot.stdout.tail.as_bytes()).is_ok());
    assert!(std::str::from_utf8(snapshot.stderr.tail.as_bytes()).is_ok());
    let starts = std::fs::read_to_string(marker).unwrap();
    assert_eq!(starts.lines().count(), 1, "timeout redispatched the Job");
    assert!(starts.contains(&nonce));
}

#[test]
fn structured_process_job_shutdown_after_large_output_reaps_the_same_execution() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("chatty-shutdown-starts.log");
    let ready = temp.path().join("chatty-shutdown-ready");
    let nonce = format!("chatty-shutdown-{}", uuid::Uuid::new_v4());
    let (sink, _unread_rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_structured_process_job_with_policy(
        &manager,
        sink,
        temp.path(),
        "structured-chatty-shutdown",
        &helper.path,
        vec![
            "mark-chatty-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            ready.to_string_lossy().into_owned(),
            nonce.clone(),
            "512".to_string(),
            "60000".to_string(),
        ],
        None,
        30,
        None,
        RunnerPolicy {
            allow_cwd_anywhere: true,
            max_output_bytes: 16 * 1024,
            ..RunnerPolicy::default()
        },
    );
    assert!(wait_until(Duration::from_secs(10), || ready.exists()));

    manager.stop_all();
    wait_for_job_workers(&manager);
    let snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-chatty-shutdown")
        .unwrap();
    assert_eq!(snapshot.status, "stopped", "{snapshot:?}");
    assert_eq!(snapshot.request_id, "request-structured-chatty-shutdown");
    assert_eq!(
        snapshot.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert!(snapshot.stdout.tail.len() <= 16 * 1024);
    assert!(snapshot.stderr.tail.len() <= 16 * 1024);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().lines().count(),
        1,
        "shutdown redispatched the structured Job"
    );
    assert!(std::fs::read_to_string(&marker).unwrap().contains(&nonce));
}

#[test]
fn structured_process_job_handoff_observation_does_not_reset_the_original_total_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("timeout-started.log");
    let nonce = format!("timeout-{}", uuid::Uuid::new_v4());
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let original_start = Instant::now();
    enqueue_structured_process_job(
        &manager,
        sink,
        temp.path(),
        "structured-original-timeout",
        &helper.path,
        vec![
            "mark-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            nonce.clone(),
            "60000".to_string(),
        ],
        None,
        10,
        None,
    );
    // The timeout budget must be generous enough that a freshly spawned
    // helper can actually start before it expires: on a loaded runner,
    // process initialization alone (spawn return to first instruction) can
    // take several seconds, and a 1s budget would kill the child before it
    // ever wrote the marker. The helper sleeps 60s, so the 10s timeout fires
    // while the process is provably still running. The assertions below
    // still prove the original timeout is not reset at handoff.
    assert!(wait_until(Duration::from_secs(30), || marker.exists()));

    // The child can write its marker before the parent task is rescheduled to
    // publish the post-spawn `running` state. That race is visible under a
    // heavily parallel test load, so wait only for that state publication;
    // inventory observation remains read-only and cannot replace the process
    // or reset its original deadline.
    assert!(wait_until(Duration::from_secs(2), || {
        manager.inventory().jobs.into_iter().any(|snapshot| {
            snapshot.job_id == "structured-original-timeout" && snapshot.status == "running"
        })
    }));
    let handoff = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-original-timeout")
        .expect("the same active Job is exposed at handoff");
    assert_eq!(handoff.status, "running");
    assert_eq!(handoff.command_execution_state, None);

    let observation_timeout = Duration::from_secs(25).saturating_sub(original_start.elapsed());
    let updates = collect_job_updates(&mut rx, observation_timeout);
    let final_update = updates.last().expect("original timeout terminal update");
    assert_eq!(final_update.status, "timeout", "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::TimedOut)
    );
    let duration_ms = final_update.duration_ms.expect("timeout duration");
    assert!(
        (9_850..=10_250).contains(&duration_ms),
        "the ten-second original timeout was reset at handoff: {duration_ms} ms"
    );
    // The job must still complete within the original ten-second budget plus
    // process-startup slack; a handoff that reset the deadline to a larger
    // value would overshoot this.
    assert!(
        original_start.elapsed() < Duration::from_secs(25),
        "handoff extended the original total timeout"
    );
    let starts = std::fs::read_to_string(marker).unwrap();
    assert_eq!(starts.lines().count(), 1);
    assert!(starts.contains(&nonce));
}

#[test]
fn stop_terminates_a_structured_process_job_without_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("stop-started.log");
    let nonce = format!("stop-{}", uuid::Uuid::new_v4());
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_structured_process_job(
        &manager,
        sink,
        temp.path(),
        "structured-stop",
        &helper.path,
        vec![
            "mark-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            nonce.clone(),
            "5000".to_string(),
        ],
        None,
        30,
        None,
    );
    assert!(wait_until(Duration::from_secs(30), || marker.exists()));
    manager.stop("structured-stop").unwrap();
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("structured stop terminal update");
    assert_eq!(final_update.status, "stopped", "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert_eq!(std::fs::read_to_string(marker).unwrap().lines().count(), 1);
    assert_eq!(
        updates.iter().filter(|update| update.finished).count(),
        1,
        "stop must terminate the existing execution once"
    );
}

#[cfg(windows)]
#[test]
fn phase_f_windows_structured_job_normalizes_oem_stdout_and_stderr() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let expected_path = temp.path().join("expected-oem.txt");
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_structured_process_job(
        &manager,
        sink,
        temp.path(),
        "phase-f-oem-job",
        &helper.path,
        vec![
            "windows-oem-output".to_string(),
            expected_path.to_string_lossy().into_owned(),
        ],
        None,
        10,
        None,
    );
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("OEM Job terminal update");
    let expected = std::fs::read_to_string(expected_path).unwrap();
    let logs = final_update.log_snapshot.as_ref().unwrap();
    assert_eq!(final_update.status, "failed");
    assert_eq!(final_update.exit_code, Some(23));
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert_eq!(logs.stdout.tail, expected);
    assert_eq!(logs.stderr.tail, expected);
}

#[cfg(windows)]
#[test]
fn phase_f_windows_shell_job_stream_reconstructs_split_utf8_and_oem() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("split-started");
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let helper = helper.path.to_string_lossy().replace('\'', "''");
    let marker_arg = marker.to_string_lossy().replace('\'', "''");
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            temp.path().join("project-registry"),
            serde_json::from_value(json!({
                "request_id": "request-phase-f-stream",
                "client_id": "structured-agent",
                "kind": "start_job",
                "job_id": "phase-f-stream",
                "cwd": temp.path(),
                "command": format!("& '{helper}' windows-utf8-split-output '{marker_arg}'"),
                "timeout_secs": 30,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "job_context": test_job_context(temp.path(), Vec::new()),
            }))
            .unwrap(),
        ),
    );
    assert!(
        wait_until(Duration::from_secs(30), || marker.exists()),
        "UTF-8 split-output fixture did not start"
    );
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("stream Job terminal update");
    assert_eq!(final_update.status, "completed", "{final_update:?}");
    assert_eq!(
        final_update.log_snapshot.as_ref().unwrap().stdout.tail,
        "split 中 🙂\n"
    );
    assert!(marker.exists());

    let expected_path = temp.path().join("split-oem-expected");
    let oem_marker = temp.path().join("split-oem-started");
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let expected_arg = expected_path.to_string_lossy().replace('\'', "''");
    let marker_arg = oem_marker.to_string_lossy().replace('\'', "''");
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            temp.path().join("project-registry"),
            serde_json::from_value(json!({
                "request_id": "request-phase-f-oem-stream",
                "client_id": "structured-agent",
                "kind": "start_job",
                "job_id": "phase-f-oem-stream",
                "cwd": temp.path(),
                "command": format!(
                    "& '{helper}' windows-oem-split-output '{expected_arg}' '{marker_arg}'"
                ),
                "timeout_secs": 30,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "job_context": test_job_context(temp.path(), Vec::new()),
            }))
            .unwrap(),
        ),
    );
    assert!(
        wait_until(Duration::from_secs(30), || oem_marker.exists()),
        "OEM split-output fixture did not start"
    );
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("OEM stream Job terminal update");
    let logs = final_update.log_snapshot.as_ref().unwrap();
    let expected = std::fs::read_to_string(expected_path).unwrap();
    assert_eq!(final_update.status, "completed", "{final_update:?}");
    assert_eq!(logs.stdout.tail, expected);
    assert_eq!(logs.stderr.tail, expected);
    assert!(oem_marker.exists());
}

#[cfg(windows)]
#[test]
fn phase_f_windows_structured_job_stop_retains_unicode_and_runs_once() {
    let temp = tempfile::tempdir().unwrap();
    let helper = structured_process_helper();
    let marker = temp.path().join("stop-output-started.log");
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    enqueue_structured_process_job(
        &manager,
        sink,
        temp.path(),
        "phase-f-stop",
        &helper.path,
        vec![
            "windows-mark-output-sleep".to_string(),
            marker.to_string_lossy().into_owned(),
            "10000".to_string(),
        ],
        None,
        30,
        None,
    );
    assert!(wait_until(Duration::from_secs(30), || marker.exists()));
    manager.stop("phase-f-stop").unwrap();
    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("stop terminal update");
    let logs = final_update.log_snapshot.as_ref().unwrap();
    assert_eq!(final_update.status, "stopped", "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert!(logs.stdout.tail.contains("partial 中文 🙂\n"));
    assert!(logs.stderr.tail.contains("partial 中文 🙂\n"));
    assert_eq!(std::fs::read_to_string(marker).unwrap().lines().count(), 1);
    assert_eq!(updates.iter().filter(|update| update.finished).count(), 1);
}

#[cfg(unix)]
#[test]
fn structured_script_job_keeps_its_temporary_file_until_terminal_then_removes_it() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("script-started.log");
    let observed_path = temp.path().join("script-path");
    let script = "printf '%s\\n' \"$$\" >> \"$1\"\nprintf '%s' \"$0\" > \"$2\"\nsleep 1\ntest -f \"$0\"\nprintf 'same-script-complete\\n'\n";
    let args = vec![
        marker.to_string_lossy().into_owned(),
        observed_path.to_string_lossy().into_owned(),
    ];
    let context = structured_script_context(
        temp.path(),
        runner_protocol::ShellScriptLanguage::Sh,
        script.len(),
        args.len(),
        false,
    );
    let (sink, mut rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    let request: RunnerRequest = serde_json::from_value(json!({
        "request_id": "request-structured-script",
        "client_id": "structured-agent",
        "kind": "start_script_job",
        "job_id": "structured-script",
        "cwd": temp.path(),
        "command": "",
        "script": {
            "language": "sh",
            "script": script,
            "args": args,
        },
        "timeout_secs": 5,
        "requested_by": "test",
        "created_at": chrono::Utc::now().timestamp(),
        "job_context": context,
    }))
    .unwrap();
    assert!(request.command.is_empty());
    assert!(request.process.is_none());
    assert_eq!(request.script.as_ref().unwrap().script, script);
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            temp.path().join("project-registry"),
            request,
        ),
    );

    assert!(wait_until(Duration::from_secs(30), || {
        marker.exists() && observed_path.exists()
    }));
    let temporary_script = PathBuf::from(std::fs::read_to_string(&observed_path).unwrap());
    assert!(
        temporary_script.exists(),
        "the Runner-owned script file was removed while its one execution was still running"
    );
    assert_eq!(std::fs::read_to_string(&marker).unwrap().lines().count(), 1);
    assert!(
        wait_until(Duration::from_secs(30), || {
            manager.inventory().jobs.iter().any(|snapshot| {
                snapshot.job_id == "structured-script" && snapshot.status == "running"
            })
        }),
        "structured script never published its running lifecycle after the child started"
    );
    let active = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-script")
        .unwrap();
    assert_eq!(active.status, "running");
    let durable = serde_json::to_string(&active).unwrap();
    assert!(!durable.contains(script));
    assert!(!durable.contains(marker.to_string_lossy().as_ref()));

    let updates = collect_job_updates(&mut rx, Duration::from_secs(10));
    let final_update = updates.last().expect("script terminal update");
    assert_eq!(final_update.status, "completed", "{final_update:?}");
    assert_eq!(
        final_update.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert!(final_update
        .log_snapshot
        .as_ref()
        .unwrap()
        .stdout
        .tail
        .contains("same-script-complete"));
    assert!(
        !temporary_script.exists(),
        "the Runner-owned script file was not removed after terminal completion"
    );
    assert_eq!(std::fs::read_to_string(marker).unwrap().lines().count(), 1);
}

#[cfg(unix)]
#[test]
fn structured_script_job_drains_large_output_without_log_observation_and_runs_once() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("script-chatty-starts.log");
    let stdout_payload = "x".repeat(4096);
    let stderr_payload = "y".repeat(4096);
    let script = format!(
        "printf '%s\\n' \"$$\" >> \"$1\"\nout='{stdout_payload}'\nerr='{stderr_payload}'\ni=0\nwhile [ \"$i\" -lt 512 ]; do\n  printf '%s' \"$out\"\n  printf '%s' \"$err\" >&2\n  i=$((i + 1))\ndone\n"
    );
    let args = vec![marker.to_string_lossy().into_owned()];
    let context = structured_script_context(
        temp.path(),
        runner_protocol::ShellScriptLanguage::Sh,
        script.len(),
        args.len(),
        false,
    );
    // Keep the transport receiver alive but unread. No model-side log read or
    // per-chunk consumer is allowed to be necessary for child progress.
    let (sink, _unread_rx) = structured_test_sink("structured-agent", "structured-instance");
    let manager = JobManager::new(1);
    manager.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            RunnerPolicy {
                allow_cwd_anywhere: true,
                max_output_bytes: 16 * 1024,
                ..RunnerPolicy::default()
            },
            ShellConfig::default(),
            temp.path().join("project-registry"),
            serde_json::from_value(json!({
                "request_id": "request-structured-script-chatty",
                "client_id": "structured-agent",
                "kind": "start_script_job",
                "job_id": "structured-script-chatty",
                "cwd": temp.path(),
                "command": "",
                "script": {
                    "language": "sh",
                    "script": script,
                    "args": args,
                },
                "timeout_secs": 10,
                "requested_by": "test",
                "created_at": chrono::Utc::now().timestamp(),
                "job_context": context,
            }))
            .unwrap(),
        ),
    );

    wait_for_job_workers(&manager);
    let snapshot = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-script-chatty")
        .expect("same durable script Job remains observable at terminal");
    assert_eq!(snapshot.status, "completed", "{snapshot:?}");
    assert_eq!(snapshot.request_id, "request-structured-script-chatty");
    assert_eq!(
        snapshot.command_execution_state,
        Some(ShellCommandExecutionState::Completed)
    );
    assert_eq!(snapshot.exit_code, Some(0));
    let output_limit = 16 * 1024;
    for (name, stream, tail_byte) in [
        ("stdout", &snapshot.stdout, b'x'),
        ("stderr", &snapshot.stderr, b'y'),
    ] {
        assert!(
            stream.tail.len() <= output_limit,
            "{name} exceeded policy bound"
        );
        assert!(
            stream.tail.starts_with("[output truncated]\n"),
            "{name}: {:?}",
            stream.tail
        );
        assert!(stream.tail.as_bytes().contains(&tail_byte));
        assert!(std::str::from_utf8(stream.tail.as_bytes()).is_ok());
    }
    assert_eq!(
        std::fs::read_to_string(marker).unwrap().lines().count(),
        1,
        "structured script Job was redispatched"
    );
}
#[test]
fn structured_job_snapshot_preserves_post_spawn_outcome_unknown() {
    let manager = JobManager::new(1);
    let mut snapshot = test_job_snapshot("structured-uncertain");
    snapshot.status = "running".to_string();
    snapshot.started_at = Some(snapshot.created_at + 1);
    snapshot.context.structured_execution =
        Some(runner_protocol::ShellJobStructuredExecutionMetadata {
            execution_source: "run_process".to_string(),
            language: None,
            script_bytes: None,
            arg_count: 0,
            stdin_present: false,
            validation_identity: None,
            validation_tool: None,
            assertion_name: None,
        });
    lock_unpoison(&manager.jobs).insert(
        snapshot.job_id.clone(),
        RunningJob {
            client_id: "structured-agent".to_string(),
            runner_instance_id: "structured-instance".to_string(),
            snapshot,
            child: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
            slot_reserved: true,
        },
    );
    manager.update_and_send(
        "structured-uncertain",
        RunnerJobDelta {
            status: "lost".to_string(),
            error: Some("post-spawn result unavailable".to_string()),
            command_execution_state: Some(ShellCommandExecutionState::OutcomeUnknown),
            finished: true,
            ..Default::default()
        },
    );
    let retained = manager
        .inventory()
        .jobs
        .into_iter()
        .find(|snapshot| snapshot.job_id == "structured-uncertain")
        .unwrap();
    assert_eq!(retained.status, "lost");
    assert_eq!(
        retained.command_execution_state,
        Some(ShellCommandExecutionState::OutcomeUnknown)
    );
    assert!(retained.started_at.is_some());
}
/// Platform-native liveness probe for job descendants, so the tree tests never
/// shell out to `tasklist`/`ps`/PowerShell.
#[cfg(windows)]
pub(in crate::webcodex_runner) fn process_running(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: OpenProcess returns a handle or NULL; NULL means the pid no
    // longer exists (or is inaccessible, which also means not ours).
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut exit_code = 0u32;
    // SAFETY: `handle` is valid; `exit_code` is a valid out-param.
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: close the handle we opened.
    unsafe { CloseHandle(handle) };
    ok == 1 && exit_code == 259 // 259 == STILL_ACTIVE
}

#[cfg(target_os = "macos")]
pub(in crate::webcodex_runner) fn process_running(pid: u32) -> bool {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>();
    let bytes = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size as libc::c_int,
        )
    };
    if bytes == size as libc::c_int {
        let info = unsafe { info.assume_init() };
        return info.pbi_status != libc::SZOMB;
    }
    !(bytes == 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(in crate::webcodex_runner) fn process_running(pid: u32) -> bool {
    // SAFETY: signal 0 is an existence probe; the pid comes from our own
    // helper subprocess.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[cfg(target_os = "linux")]
pub(in crate::webcodex_runner) fn process_running(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next())
        .is_some_and(|state| state != 'Z')
}

/// Poll `condition` until it holds or `timeout` elapses. The fixtures here
/// wait on marker files written by freshly spawned helper processes; under a
/// fully parallel `cargo test` on the small GitHub CI runners, process
/// startup can take well over a few seconds, so callers pass a generous 30s
/// budget (matching the helper's own 30s gate).
fn wait_until(timeout: Duration, condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    condition()
}

#[cfg(unix)]
fn wait_for_pid_marker(path: &Path, deadline: Instant, tag: &str) -> u32 {
    loop {
        let observed = std::fs::read_to_string(path)
            .map_err(|error| format!("read failed: {error}"))
            .and_then(|text| {
                text.trim()
                    .parse::<u32>()
                    .map_err(|error| format!("invalid PID contents {text:?}: {error}"))
            });
        match observed {
            Ok(pid) => return pid,
            Err(error) => {
                let now = Instant::now();
                if now >= deadline {
                    panic!(
                        "timed out waiting for {tag} PID marker {}: {error}",
                        path.display()
                    );
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10)),
                );
            }
        }
    }
}

pub(crate) fn shell_job_request(cwd: &Path, command: &str) -> RunnerRequest {
    RunnerRequest {
        computer_control_epoch: None,
        login: false,
        shell: None,
        request_id: "req-job".to_string(),
        client_id: "ws-client".to_string(),
        kind: "start_job".to_string(),
        job_id: Some("job-profile".to_string()),
        cwd: Some(cwd.to_string_lossy().to_string()),
        path: None,
        content: None,
        max_bytes: None,
        expected_sha256: None,
        expected_prefix: None,
        start_line: None,
        end_line: None,
        create_dirs: false,
        command: command.to_string(),
        process: None,
        script: None,
        stdin: None,
        timeout_secs: 10,
        requested_by: "tester".to_string(),
        created_at: 0,
        validation: None,
        lsp: None,
        job_context: Some(test_job_context(cwd, Vec::new())),
        mcp_gateway: None,
        plugin_gateway: None,
        coding_agent: None,
        persistent_shell: None,
    }
}

#[test]
fn runner_recovery_context_accepts_compact_session_base64url_alphabet() {
    let temp = tempfile::tempdir().unwrap();
    let mut request = shell_job_request(temp.path(), "printf ok");
    let context = request.job_context.as_mut().unwrap();
    context.runtime_project_id = Some("agent:ws-client:demo".to_string());
    context.workflow_session_id = Some("wc_sess_AAAAAAAA-AAAAAA_".to_string());
    let context = context.clone();

    validate_runner_job_context(&context, &request, "ws-client").unwrap();
}

#[test]
fn runner_recovery_context_accepts_bash_login_shell() {
    let temp = tempfile::tempdir().unwrap();
    let mut request = shell_job_request(temp.path(), "printf ok");
    request.login = true;
    request.shell = Some(webcodex_core::workflow_session_contract::ExecutionShell::Bash);
    let context = request.job_context.as_mut().unwrap();
    context.shell = Some("bash_login".to_string());
    let context = context.clone();

    validate_runner_job_context(&context, &request, "ws-client").unwrap();
}

#[test]
fn runner_recovery_context_accepts_javascript_script_job() {
    let temp = tempfile::tempdir().unwrap();
    let script = runner_protocol::ShellScriptPayload {
        language: runner_protocol::ShellScriptLanguage::Javascript,
        script: "console.log('recovered');\n".to_string(),
        args: vec!["literal arg".to_string()],
    };
    let mut request = shell_job_request(temp.path(), "");
    request.kind = "start_script_job".to_string();
    request.timeout_secs = 60;
    request.script = Some(script.clone());
    let context = request.job_context.as_mut().unwrap();
    context.shell = Some("javascript".to_string());
    context.command_preview = format!(
        "javascript script ({} bytes, {} args)",
        script.script.len(),
        script.args.len()
    );
    context.structured_execution = Some(runner_protocol::ShellJobStructuredExecutionMetadata {
        execution_source: "run_script".to_string(),
        language: Some(runner_protocol::ShellScriptLanguage::Javascript),
        script_bytes: Some(script.script.len()),
        arg_count: script.args.len(),
        stdin_present: false,
        validation_identity: None,
        validation_tool: None,
        assertion_name: None,
    });
    let context = context.clone();

    validate_runner_job_context(&context, &request, "ws-client").unwrap();

    let mut invalid = context;
    invalid.shell = Some("node".to_string());
    let error = validate_runner_job_context(&invalid, &request, "ws-client").unwrap_err();
    assert!(error.contains("shell is invalid"), "{error}");
}

#[test]
fn runner_recovery_context_accepts_python_script_job() {
    let temp = tempfile::tempdir().unwrap();
    let script = runner_protocol::ShellScriptPayload {
        language: runner_protocol::ShellScriptLanguage::Python,
        script: "print('recovered')\n".to_string(),
        args: vec!["literal arg".to_string()],
    };
    let mut request = shell_job_request(temp.path(), "");
    request.kind = "start_script_job".to_string();
    request.timeout_secs = 60;
    request.script = Some(script.clone());
    let context = request.job_context.as_mut().unwrap();
    context.shell = Some("python".to_string());
    context.command_preview = format!(
        "python script ({} bytes, {} args)",
        script.script.len(),
        script.args.len()
    );
    context.structured_execution = Some(runner_protocol::ShellJobStructuredExecutionMetadata {
        execution_source: "run_script".to_string(),
        language: Some(runner_protocol::ShellScriptLanguage::Python),
        script_bytes: Some(script.script.len()),
        arg_count: script.args.len(),
        stdin_present: false,
        validation_identity: None,
        validation_tool: None,
        assertion_name: None,
    });
    let context = context.clone();

    validate_runner_job_context(&context, &request, "ws-client").unwrap();
    assert_eq!(context.shell.as_deref(), Some("python"));
    assert_eq!(
        context.structured_execution.as_ref().unwrap().language,
        Some(runner_protocol::ShellScriptLanguage::Python)
    );
    assert_eq!(
        context
            .structured_execution
            .as_ref()
            .unwrap()
            .execution_source,
        "run_script"
    );

    for concrete_runtime in ["python3", "python.exe"] {
        let mut invalid = context.clone();
        invalid.shell = Some(concrete_runtime.to_string());
        let error = validate_runner_job_context(&invalid, &request, "ws-client").unwrap_err();
        assert!(error.contains("shell is invalid"), "{error}");
    }
}

#[test]
fn runner_recovery_context_accepts_typescript_semantic_identity_only() {
    let temp = tempfile::tempdir().unwrap();
    let script = runner_protocol::ShellScriptPayload {
        language: runner_protocol::ShellScriptLanguage::Typescript,
        script: "const recovered: string = 'ok';\nvoid recovered;\n".to_string(),
        args: vec!["literal arg".to_string()],
    };
    let mut request = shell_job_request(temp.path(), "");
    request.kind = "start_script_job".to_string();
    request.timeout_secs = 60;
    request.script = Some(script.clone());
    let context = request.job_context.as_mut().unwrap();
    context.shell = Some("typescript".to_string());
    context.command_preview = format!(
        "typescript script ({} bytes, {} args)",
        script.script.len(),
        script.args.len()
    );
    context.structured_execution = Some(runner_protocol::ShellJobStructuredExecutionMetadata {
        execution_source: "run_script".to_string(),
        language: Some(runner_protocol::ShellScriptLanguage::Typescript),
        script_bytes: Some(script.script.len()),
        arg_count: script.args.len(),
        stdin_present: false,
        validation_identity: None,
        validation_tool: None,
        assertion_name: None,
    });
    let context = context.clone();

    validate_runner_job_context(&context, &request, "ws-client").unwrap();
    for concrete_runtime in ["node", "tsx"] {
        let mut invalid = context.clone();
        invalid.shell = Some(concrete_runtime.to_string());
        let error = validate_runner_job_context(&invalid, &request, "ws-client").unwrap_err();
        assert!(error.contains("shell is invalid"), "{error}");
    }
}

#[cfg(unix)]
pub(crate) fn wait_for_job_envelope(
    rx: &mut tokio::sync::mpsc::Receiver<RunnerEnvelope>,
    message: &str,
) -> RunnerEnvelope {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match rx.try_recv() {
            Ok(envelope) => return envelope,
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => panic!("{message}"),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                panic!("{message}: channel disconnected")
            }
        }
    }
}

pub(crate) fn ws_sink(
    client_id: &str,
) -> (RunnerSink, tokio::sync::mpsc::Receiver<RunnerEnvelope>) {
    let (tx, rx) = tokio::sync::mpsc::channel::<RunnerEnvelope>(WS_OUTGOING_CAPACITY);
    (
        RunnerSink::WebSocket {
            tx,
            client_id: client_id.to_string(),
            runner_instance_id: "ws-inst".to_string(),
        },
        rx,
    )
}

#[cfg(unix)]
#[test]
fn job_manager_stop_all_clears_queue_and_requests_running_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let project_registry_dir = tmp.path().join("config/project-registry");
    let policy = RunnerPolicy {
        allow_cwd_anywhere: true,
        ..RunnerPolicy::default()
    };
    let shell = ShellConfig::default();
    let jobs = JobManager::new(1);
    let stop_requested = Arc::new(AtomicBool::new(false));
    let mut running_command =
        configured_shell_job_command(&ShellConfig::default(), "sleep 60").unwrap();
    running_command
        .current_dir(tmp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let running_child = Arc::new(Mutex::new(
        ManagedChild::spawn(&mut running_command).unwrap(),
    ));
    let running_pid = lock_unpoison(&running_child).id();
    jobs.jobs.lock().unwrap().insert(
        "running-job".to_string(),
        RunningJob {
            client_id: "ws-client".to_string(),
            runner_instance_id: "ws-instance".to_string(),
            snapshot: test_job_snapshot("running-job"),
            child: Some(Arc::clone(&running_child)),
            stop_requested: stop_requested.clone(),
            slot_reserved: true,
        },
    );
    let (sink, mut rx) = ws_sink("ws-client");
    let request = RunnerRequest {
        computer_control_epoch: None,
        login: false,
        shell: None,
        request_id: "req-queued".to_string(),
        client_id: "ws-client".to_string(),
        kind: "start_job".to_string(),
        job_id: Some("queued-job".to_string()),
        cwd: Some(tmp.path().to_string_lossy().to_string()),
        path: None,
        content: None,
        max_bytes: None,
        expected_sha256: None,
        expected_prefix: None,
        start_line: None,
        end_line: None,
        create_dirs: false,
        command: ": > queued-started".to_string(),
        process: None,
        script: None,
        stdin: None,
        timeout_secs: 60,
        requested_by: "tester".to_string(),
        created_at: 0,
        validation: None,
        lsp: None,
        job_context: Some(test_job_context(tmp.path(), Vec::new())),
        mcp_gateway: None,
        plugin_gateway: None,
        coding_agent: None,
        persistent_shell: None,
    };
    let mut rejected_request = request.clone();
    rejected_request.request_id = "req-after-shutdown".to_string();
    rejected_request.job_id = Some("job-after-shutdown".to_string());

    jobs.enqueue(
        sink,
        PendingJobStart::from_wire(
            1,
            policy.clone(),
            shell.clone(),
            project_registry_dir.clone(),
            request,
        ),
    );
    match wait_for_job_envelope(&mut rx, "queued status was sent") {
        RunnerEnvelope::JobUpdate { payload } => {
            assert_eq!(payload.job_id, "queued-job");
            assert_eq!(payload.status, "agent_queued");
        }
        other => panic!("expected job_update, got {:?}", other.kind()),
    }
    assert_eq!(jobs.queued.lock().unwrap().len(), 1);

    jobs.stop_all();

    assert!(stop_requested.load(Ordering::SeqCst));
    assert!(jobs.queued.lock().unwrap().is_empty());
    assert!(lock_unpoison(&running_child).try_wait().unwrap().is_some());
    assert!(!process_running(running_pid));
    assert!(
        !tmp.path().join("queued-started").exists(),
        "queued job started during shutdown"
    );

    let (rejected_sink, mut rejected_rx) = ws_sink("ws-client");
    jobs.enqueue(
        rejected_sink,
        PendingJobStart::from_wire(
            1,
            policy.clone(),
            shell.clone(),
            project_registry_dir.clone(),
            rejected_request,
        ),
    );
    assert!(jobs.queued.lock().unwrap().is_empty());
    let rejected = (0..2)
        .find_map(
            |_| match wait_for_job_envelope(&mut rejected_rx, "shutdown update was sent") {
                RunnerEnvelope::JobUpdate { payload } if payload.finished => Some(payload),
                RunnerEnvelope::JobUpdate { .. } => None,
                other => panic!("expected job_update, got {:?}", other.kind()),
            },
        )
        .expect("shutdown rejection terminal update was sent");
    assert_eq!(rejected.job_id, "job-after-shutdown");
    assert_eq!(rejected.status, "failed");
    assert!(rejected.finished);
    assert_eq!(rejected.error.as_deref(), Some("runner is shutting down"));
}

fn decoded_job_operation(request: RunnerRequest) -> RunnerJobOperation {
    match request.decode_operation().expect("valid typed Job fixture") {
        RunnerOperation::Job(operation) => operation,
        _ => panic!("expected Job operation"),
    }
}

#[test]
fn raw_shell_job_lifecycle_distinguishes_terminal_truth_without_error_text_matching() {
    assert_eq!(
        raw_shell_job_terminal_lifecycle("completed", Some(0)),
        ShellCommandExecutionState::Completed
    );
    assert_eq!(
        raw_shell_job_terminal_lifecycle("failed", Some(7)),
        ShellCommandExecutionState::Completed
    );
    assert_eq!(
        raw_shell_job_terminal_lifecycle("stopped", Some(-1)),
        ShellCommandExecutionState::Completed
    );
    assert_eq!(
        raw_shell_job_terminal_lifecycle("timeout", Some(-1)),
        ShellCommandExecutionState::TimedOut
    );
    assert_eq!(
        raw_shell_job_terminal_lifecycle("failed", None),
        ShellCommandExecutionState::OutcomeUnknown
    );
}

#[test]
fn raw_shell_job_prestart_rejection_is_explicitly_not_started() {
    let temp = tempfile::tempdir().unwrap();
    let operation = decoded_job_operation(shell_job_request(temp.path(), "printf ok"));
    assert_eq!(
        job_prestart_lifecycle(&operation),
        Some(ShellCommandExecutionState::NotStarted)
    );
}

#[test]
fn raw_shell_job_post_spawn_interruption_never_reuses_not_started_proof() {
    let temp = tempfile::tempdir().unwrap();
    let shell = decoded_job_operation(shell_job_request(temp.path(), "printf ok"));
    assert_eq!(
        post_spawn_interruption_lifecycle(&shell),
        Some(ShellCommandExecutionState::OutcomeUnknown)
    );
}
