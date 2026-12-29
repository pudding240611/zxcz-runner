//! Bounded ordered Job update delivery, reconciliation replay and independent heartbeats.

use super::lifecycle::{runner_job_is_active, runner_job_is_terminal};
use super::retained::job_update_from_snapshot;
use super::*;
#[derive(Debug, Default)]
pub(super) struct JobUpdateDeliverySignalState {
    pub(super) generation: u64,
    pub(super) closed: bool,
}

#[derive(Debug, Default)]
pub(super) struct JobUpdateDeliverySignal {
    pub(super) state: Mutex<JobUpdateDeliverySignalState>,
    pub(super) wake: Condvar,
}

impl JobUpdateDeliverySignal {
    pub(super) fn notify(&self) {
        let mut state = lock_unpoison(&self.state);
        state.generation = state.generation.saturating_add(1);
        // Delivery and heartbeat workers both observe this generation. Wake
        // both so a heartbeat waiter can never consume the delivery worker's
        // only notification and delay a queued update.
        self.wake.notify_all();
    }

    pub(super) fn close(&self) {
        let mut state = lock_unpoison(&self.state);
        state.closed = true;
        state.generation = state.generation.saturating_add(1);
        self.wake.notify_all();
    }

    pub(super) fn generation(&self) -> u64 {
        lock_unpoison(&self.state).generation
    }

    pub(super) fn wait_for_change(&self, observed: u64, timeout: Duration) -> Option<u64> {
        let mut state = lock_unpoison(&self.state);
        if state.closed {
            return None;
        }
        if state.generation == observed {
            let (next, _) = self
                .wake
                .wait_timeout(state, timeout)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
        (!state.closed).then_some(state.generation)
    }
}

#[derive(Debug, Clone)]
pub(super) struct PendingJobUpdateDelivery {
    pub(super) update_seq: u64,
    pub(super) status: String,
    pub(super) exit_code: Option<i32>,
    pub(super) duration_ms: Option<u64>,
    pub(super) error: Option<String>,
    pub(super) command_execution_state: Option<ShellCommandExecutionState>,
    pub(super) activity: Option<ShellJobActivity>,
    pub(super) finished: bool,
    /// Sequence-only liveness marker. Delivery must not project the current
    /// snapshot's logs/activity/result fields into this older sequence.
    pub(super) liveness_only: bool,
}

impl PendingJobUpdateDelivery {
    pub(super) fn from_update(update: &RunnerJobUpdateRequest) -> Self {
        Self {
            update_seq: update.update_seq.unwrap_or_default(),
            status: update.status.clone(),
            exit_code: update.exit_code,
            duration_ms: update.duration_ms,
            error: update.error.clone(),
            command_execution_state: update.command_execution_state,
            activity: update.activity,
            finished: update.finished,
            liveness_only: false,
        }
    }

    pub(super) fn heartbeat(job: &RunningJob) -> Self {
        Self {
            update_seq: job.snapshot.update_seq,
            status: job.snapshot.status.clone(),
            exit_code: None,
            duration_ms: None,
            error: None,
            command_execution_state: None,
            activity: None,
            finished: false,
            liveness_only: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct JobUpdateDeliveryQueue {
    pub(super) required: VecDeque<PendingJobUpdateDelivery>,
    pub(super) output_only: Option<PendingJobUpdateDelivery>,
    pub(super) suspended_until_reconciliation: bool,
}

impl JobUpdateDeliveryQueue {
    pub(super) fn enqueue(&mut self, update: PendingJobUpdateDelivery, semantic: bool) -> bool {
        if self.suspended_until_reconciliation {
            return true;
        }
        if semantic {
            if self
                .output_only
                .as_ref()
                .is_some_and(|pending| pending.update_seq <= update.update_seq)
            {
                self.output_only = None;
            }
            if let Some(existing) = self
                .required
                .iter_mut()
                .find(|pending| pending.update_seq == update.update_seq)
            {
                *existing = update;
                return true;
            }
            if self.required.len() >= JOB_UPDATE_REQUIRED_PENDING_MAX {
                self.required.clear();
                self.suspended_until_reconciliation = true;
                return false;
            }
            let insert_at = self
                .required
                .iter()
                .position(|pending| pending.update_seq > update.update_seq)
                .unwrap_or(self.required.len());
            self.required.insert(insert_at, update);
        } else {
            // Update generation happens under the Job map lock, while queue
            // insertion happens later under the delivery lock. A newer semantic
            // update can therefore overtake an older heartbeat/output-only update
            // between those locks. Never retain that stale update behind newer
            // required truth: a legacy/non-sequenced Server would otherwise see
            // the semantic state and then regress when the queue drains.
            if self
                .required
                .iter()
                .any(|required| required.update_seq >= update.update_seq)
            {
                return true;
            }
            if self
                .output_only
                .as_ref()
                .is_some_and(|pending| pending.update_seq >= update.update_seq)
            {
                return true;
            }
            self.output_only = Some(update);
        }
        true
    }

    pub(super) fn next(&self) -> Option<&PendingJobUpdateDelivery> {
        if self.suspended_until_reconciliation {
            None
        } else {
            self.required.front().or(self.output_only.as_ref())
        }
    }

    pub(super) fn acknowledge(&mut self, update_seq: u64) {
        if self
            .required
            .front()
            .is_some_and(|update| update.update_seq == update_seq)
        {
            self.required.pop_front();
        } else if self
            .output_only
            .as_ref()
            .is_some_and(|update| update.update_seq == update_seq)
        {
            self.output_only = None;
        }
    }

    pub(super) fn discard_through(&mut self, update_seq: u64) {
        while self
            .required
            .front()
            .is_some_and(|update| update.update_seq <= update_seq)
        {
            self.required.pop_front();
        }
        if self
            .output_only
            .as_ref()
            .is_some_and(|update| update.update_seq <= update_seq)
        {
            self.output_only = None;
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.required.is_empty() && self.output_only.is_none()
    }
}

pub(super) fn job_update_from_delivery(
    job: &RunningJob,
    pending: &PendingJobUpdateDelivery,
) -> RunnerJobUpdateRequest {
    if pending.liveness_only {
        return RunnerJobUpdateRequest {
            client_id: job.client_id.clone(),
            runner_instance_id: job.runner_instance_id.clone(),
            job_id: job.snapshot.job_id.clone(),
            request_id: Some(job.snapshot.request_id.clone()),
            update_seq: Some(pending.update_seq),
            status: pending.status.clone(),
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
    }

    let mut update =
        job_update_from_snapshot(&job.client_id, &job.runner_instance_id, &job.snapshot);
    update.update_seq = Some(pending.update_seq);
    update.status = pending.status.clone();
    update.exit_code = pending.exit_code;
    update.duration_ms = pending.duration_ms;
    update.error = pending.error.clone();
    update.command_execution_state = pending.command_execution_state;
    update.activity = pending.activity;
    update.finished = pending.finished;
    update
}

/// Deterministically select the next pending job update for delivery:
/// 1. Prioritize terminal (`finished == true`) updates so cancellations,
///    timeouts, and completions are never starved behind noisy stdout jobs.
/// 2. Among candidates of equal priority, round-robin in sorted `job_id` order
///    past `last_job_id` so every active job makes fair progress under WAN
///    backpressure instead of starving on HashMap iteration order.
pub(super) fn select_next_pending_delivery(
    pending: &HashMap<String, JobUpdateDeliveryQueue>,
    last_job_id: Option<&str>,
) -> Option<(String, PendingJobUpdateDelivery)> {
    let pick_round_robin = |want_finished: bool| -> Option<(String, PendingJobUpdateDelivery)> {
        let mut after_last: Option<(&str, &PendingJobUpdateDelivery)> = None;
        let mut first_overall: Option<(&str, &PendingJobUpdateDelivery)> = None;
        for (job_id, queue) in pending {
            let Some(update) = queue.next() else {
                continue;
            };
            if update.finished != want_finished {
                continue;
            }
            let id = job_id.as_str();
            if first_overall.is_none_or(|(best, _)| id < best) {
                first_overall = Some((id, update));
            }
            if let Some(last) = last_job_id {
                if id > last && after_last.is_none_or(|(best, _)| id < best) {
                    after_last = Some((id, update));
                }
            }
        }
        after_last
            .or(first_overall)
            .map(|(id, update)| (id.to_string(), update.clone()))
    };
    pick_round_robin(true).or_else(|| pick_round_robin(false))
}

pub(super) fn spawn_job_update_delivery_worker(
    jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    current_sink: Weak<Mutex<Option<RunnerSink>>>,
    pending_job_updates: Weak<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    job_update_delivery_order: Weak<Mutex<()>>,
    signal: Arc<JobUpdateDeliverySignal>,
) {
    std::thread::spawn(move || {
        let mut observed_generation = signal.generation();
        let mut last_job_id: Option<String> = None;
        loop {
            let Some(pending_map) = pending_job_updates.upgrade() else {
                break;
            };
            let Some(delivery_order) = job_update_delivery_order.upgrade() else {
                break;
            };
            let candidate = {
                // A producer holds this from sequence assignment/snapshot
                // observation through queue insertion. Selecting under the same
                // gate prevents a higher sequence from escaping while an older
                // generated update is still between the Job and delivery locks.
                let _delivery_order = lock_unpoison(&delivery_order);
                let pending = lock_unpoison(&pending_map);
                select_next_pending_delivery(&pending, last_job_id.as_deref())
            };
            let Some((job_id, pending_update)) = candidate else {
                last_job_id = None;
                let Some(next) =
                    signal.wait_for_change(observed_generation, Duration::from_secs(60))
                else {
                    break;
                };
                observed_generation = next;
                continue;
            };

            let Some(jobs_map) = jobs.upgrade() else {
                break;
            };
            let update = {
                let jobs = lock_unpoison(&jobs_map);
                jobs.get(&job_id)
                    .map(|job| job_update_from_delivery(job, &pending_update))
            };
            let Some(update) = update else {
                lock_unpoison(&pending_map).remove(&job_id);
                continue;
            };

            let Some(sink_slot) = current_sink.upgrade() else {
                break;
            };
            let sink = lock_unpoison(&sink_slot).clone();
            let Some(sink) = sink else {
                let Some(next) =
                    signal.wait_for_change(observed_generation, Duration::from_secs(60))
                else {
                    break;
                };
                observed_generation = next;
                continue;
            };

            let send_result = if matches!(
                &sink,
                RunnerSink::WebSocket { .. } | RunnerSink::Quic { .. }
            ) {
                // Stream delivery is a non-blocking try_send. Keep candidate
                // validation and enqueue atomic with respect to coalescing: a
                // semantic update may supersede an output/activity-only item
                // after the worker clones it but before channel capacity returns.
                // HTTP remains outside this lock because it performs a bounded
                // synchronous request and must never block update producers.
                let pending = lock_unpoison(&pending_map);
                let still_pending = pending
                    .get(&job_id)
                    .and_then(JobUpdateDeliveryQueue::next)
                    .is_some_and(|current| current.update_seq == pending_update.update_seq);
                if !still_pending {
                    continue;
                }
                sink.try_send_job_update(&update)
            } else {
                sink.try_send_job_update(&update)
            };

            match send_result {
                Ok(true) => {
                    // Advance the round-robin cursor only when the transport
                    // accepted this update; under single-slot backpressure
                    // (`Ok(false)`), keeping the previous cursor avoids
                    // skipping the stalled job and starving it behind an
                    // earlier-sorted job.
                    last_job_id = Some(job_id.clone());
                    let still_current = lock_unpoison(&sink_slot)
                        .as_ref()
                        .is_some_and(|current| current.same_job_update_target(&sink));
                    if still_current {
                        let mut pending = lock_unpoison(&pending_map);
                        let remove = if let Some(queue) = pending.get_mut(&job_id) {
                            queue.acknowledge(pending_update.update_seq);
                            queue.is_empty() && !queue.suspended_until_reconciliation
                        } else {
                            false
                        };
                        if remove {
                            pending.remove(&job_id);
                            if pending.is_empty() && pending.capacity() > 256 {
                                pending.shrink_to(64);
                            }
                        }
                    }
                }
                Ok(false) | Err(_) => {
                    let Some(next) =
                        signal.wait_for_change(observed_generation, JOB_UPDATE_DELIVERY_RETRY)
                    else {
                        break;
                    };
                    observed_generation = next;
                }
            }
        }
    });
}

pub(super) fn queue_job_heartbeat_batch(
    jobs_map: &Mutex<HashMap<String, RunningJob>>,
    pending_map: &Mutex<HashMap<String, JobUpdateDeliveryQueue>>,
    delivery_order: &Mutex<()>,
    signal: &JobUpdateDeliverySignal,
) -> usize {
    let _delivery_order = lock_unpoison(delivery_order);
    let pending_heartbeats = {
        let mut jobs = lock_unpoison(jobs_map);
        jobs.values_mut()
            .filter(|job| runner_job_is_active(&job.snapshot.status))
            .map(|job| {
                job.snapshot.update_seq = job.snapshot.update_seq.saturating_add(1);
                (
                    job.snapshot.job_id.clone(),
                    PendingJobUpdateDelivery::heartbeat(job),
                )
            })
            .collect::<Vec<_>>()
    };
    if pending_heartbeats.is_empty() {
        return 0;
    }

    let active_jobs = pending_heartbeats.len();
    let mut pending = lock_unpoison(pending_map);
    for (job_id, heartbeat) in pending_heartbeats {
        let _ = pending.entry(job_id).or_default().enqueue(heartbeat, false);
    }
    drop(pending);
    signal.notify();
    active_jobs
}

pub(super) fn spawn_job_heartbeat_worker(
    jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    pending_job_updates: Weak<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    job_update_delivery_order: Weak<Mutex<()>>,
    shutting_down: Weak<AtomicBool>,
    signal: Weak<JobUpdateDeliverySignal>,
) {
    let _ = spawn_job_heartbeat_worker_with_interval(
        jobs,
        pending_job_updates,
        job_update_delivery_order,
        shutting_down,
        signal,
        JOB_HEARTBEAT_INTERVAL,
    );
}

pub(super) fn spawn_job_heartbeat_worker_with_interval(
    jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    pending_job_updates: Weak<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    job_update_delivery_order: Weak<Mutex<()>>,
    shutting_down: Weak<AtomicBool>,
    signal: Weak<JobUpdateDeliverySignal>,
    interval: Duration,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        run_job_heartbeat_worker(
            jobs,
            pending_job_updates,
            job_update_delivery_order,
            shutting_down,
            signal,
            interval,
            Instant::now,
            JobUpdateDeliverySignal::wait_for_change,
        );
    })
}

// Clock and wait injection keep cadence assertions independent of OS scheduling;
// the spawned worker retains its native Instant/Condvar timing.
pub(super) fn run_job_heartbeat_worker(
    jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    pending_job_updates: Weak<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    job_update_delivery_order: Weak<Mutex<()>>,
    shutting_down: Weak<AtomicBool>,
    signal: Weak<JobUpdateDeliverySignal>,
    interval: Duration,
    now: impl Fn() -> Instant,
    mut wait_for_change: impl FnMut(&JobUpdateDeliverySignal, u64, Duration) -> Option<u64>,
) {
    let Some(signal) = signal.upgrade() else {
        return;
    };
    let mut observed_generation = signal.generation();
    let mut next_heartbeat = now() + interval;
    loop {
        let remaining = next_heartbeat.saturating_duration_since(now());
        let Some(next) = wait_for_change(&signal, observed_generation, remaining) else {
            break;
        };
        observed_generation = next;
        if shutting_down
            .upgrade()
            .is_none_or(|flag| flag.load(Ordering::SeqCst))
        {
            break;
        }
        if now() < next_heartbeat {
            continue;
        }

        let Some(jobs_map) = jobs.upgrade() else {
            break;
        };
        let Some(pending_map) = pending_job_updates.upgrade() else {
            break;
        };
        let Some(delivery_order) = job_update_delivery_order.upgrade() else {
            break;
        };
        let active_jobs =
            queue_job_heartbeat_batch(&jobs_map, &pending_map, &delivery_order, &signal);
        next_heartbeat = now() + interval;
        if active_jobs > 0 {
            tracing::debug!(
                active_jobs,
                interval_secs = interval.as_secs(),
                "runner job heartbeat batch queued"
            );
        }
    }
}
impl JobManager {
    pub(crate) fn install_sink(&self, sink: RunnerSink) {
        *lock_unpoison(&self.current_sink) = Some(sink);
        self.delivery_signal.notify();
    }

    pub(super) fn current_sink(&self) -> Option<RunnerSink> {
        lock_unpoison(&self.current_sink).clone()
    }

    pub(super) fn queue_recorded_update(&self, update: RunnerJobUpdateRequest, semantic: bool) {
        let job_id = update.job_id.clone();
        let accepted = lock_unpoison(&self.pending_job_updates)
            .entry(job_id.clone())
            .or_default()
            .enqueue(PendingJobUpdateDelivery::from_update(&update), semantic);
        if !accepted {
            tracing::warn!(
                job_id = %job_id,
                limit = JOB_UPDATE_REQUIRED_PENDING_MAX,
                "runner job live delivery backlog exceeded its semantic bound; waiting for reconciliation"
            );
        }
        self.delivery_signal.notify();
    }

    pub(in crate::zxcz_runner) fn replay_snapshots_since(&self, registered: &ShellJobInventory) {
        if self.current_sink().is_none() {
            return;
        }
        let _delivery_order = lock_unpoison(&self.job_update_delivery_order);
        let registered_by_job = registered
            .jobs
            .iter()
            .map(|snapshot| (snapshot.job_id.as_str(), snapshot))
            .collect::<HashMap<_, _>>();
        // Use all locally retained snapshots (already bounded by active +
        // terminal retention limits) rather than the byte-capped `inventory()`
        // projection so a terminal job that finished in flight during high-RTT
        // registration cannot be silently skipped when serialized inventory is full.
        self.prune_terminal_records();
        let snapshots = lock_unpoison(&self.jobs)
            .values()
            .map(|job| job.snapshot.clone())
            .collect::<Vec<_>>();
        let mut pending = lock_unpoison(&self.pending_job_updates);
        let mut remove = Vec::new();
        for snapshot in snapshots {
            let registered_snapshot = registered_by_job.get(snapshot.job_id.as_str()).copied();
            let registered_seq = registered_snapshot.map(|item| item.update_seq).unwrap_or(0);
            let queue = pending.entry(snapshot.job_id.clone()).or_default();
            queue.discard_through(registered_seq);

            if queue.suspended_until_reconciliation {
                // Once `register` acknowledged a reconciled snapshot containing
                // this job (or the job reached terminal state), clear live-queue
                // suspension even when high-RTT WAN latency allowed `snapshot`
                // to advance beyond `registered_seq` while `register` was in
                // flight; the catch-up block below emits the single latest
                // authoritative update.
                if registered_snapshot.is_some()
                    || registered_seq >= snapshot.update_seq
                    || runner_job_is_terminal(&snapshot.status)
                {
                    queue.suspended_until_reconciliation = false;
                } else {
                    continue;
                }
            }

            if snapshot.update_seq > registered_seq && queue.is_empty() {
                let marker = PendingJobUpdateDelivery {
                    update_seq: snapshot.update_seq,
                    status: snapshot.status.clone(),
                    exit_code: snapshot.exit_code,
                    duration_ms: snapshot.duration_ms,
                    error: snapshot.error.clone(),
                    command_execution_state: snapshot.command_execution_state,
                    activity: snapshot.activity,
                    finished: runner_job_is_terminal(&snapshot.status),
                    liveness_only: false,
                };
                let _ = queue.enqueue(marker, true);
            }
            if queue.is_empty() && !queue.suspended_until_reconciliation {
                remove.push(snapshot.job_id);
            }
        }
        for job_id in remove {
            pending.remove(&job_id);
        }
        drop(pending);
        self.delivery_signal.notify();
    }

    pub(super) fn resend_snapshot(&self, job_id: &str) {
        let _delivery_order = lock_unpoison(&self.job_update_delivery_order);
        let update = lock_unpoison(&self.jobs).get(job_id).map(|job| {
            job_update_from_snapshot(&job.client_id, &job.runner_instance_id, &job.snapshot)
        });
        if let Some(update) = update {
            self.queue_recorded_update(update, true);
        }
    }
}

#[cfg(test)]
mod resilience_tests {
    use super::*;
    use zxcz_core::runner_protocol::RunnerEnvelope;

    fn pending_item(seq: u64, finished: bool) -> PendingJobUpdateDelivery {
        PendingJobUpdateDelivery {
            update_seq: seq,
            status: if finished { "completed" } else { "running" }.to_string(),
            exit_code: finished.then_some(0),
            duration_ms: finished.then_some(10),
            error: None,
            command_execution_state: None,
            activity: None,
            finished,
            liveness_only: false,
        }
    }

    #[test]
    fn delivery_selection_prioritizes_terminal_updates_and_round_robins_active_jobs() {
        let mut pending: HashMap<String, JobUpdateDeliveryQueue> = HashMap::new();
        for id in ["job-a", "job-b", "job-c"] {
            let mut q = JobUpdateDeliveryQueue::default();
            q.enqueue(pending_item(1, false), false);
            pending.insert(id.to_string(), q);
        }

        // Round-robin walks job-a -> job-b -> job-c -> job-a without starvation.
        let (first, _) = select_next_pending_delivery(&pending, None).unwrap();
        let (second, _) = select_next_pending_delivery(&pending, Some(&first)).unwrap();
        let (third, _) = select_next_pending_delivery(&pending, Some(&second)).unwrap();
        let (fourth, _) = select_next_pending_delivery(&pending, Some(&third)).unwrap();
        assert_eq!(
            vec![first, second, third, fourth],
            vec!["job-a", "job-b", "job-c", "job-a"]
        );

        // Terminal update on job-c jumps ahead of active updates on job-a/job-b.
        pending
            .get_mut("job-c")
            .unwrap()
            .enqueue(pending_item(2, true), true);
        let (picked, item) = select_next_pending_delivery(&pending, None).unwrap();
        assert_eq!(picked, "job-c");
        assert!(item.finished);
    }

    #[test]
    fn single_slot_backpressure_delivers_both_active_jobs_without_starvation() {
        let manager = JobManager::new(2);
        for job_id in ["job-a", "job-b"] {
            let mut jobs = lock_unpoison(&manager.jobs);
            jobs.insert(
                job_id.to_string(),
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: test_job_snapshot(job_id),
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: true,
                },
            );
        }
        // Single-slot channel forces Ok(false) backpressure on every 2nd send.
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        manager.install_sink(RunnerSink::WebSocket {
            tx,
            client_id: "client-1".to_string(),
            runner_instance_id: "runner-1".to_string(),
        });

        let mut seen_a = 0usize;
        let mut seen_b = 0usize;
        for round in 0..4 {
            manager.update_and_send(
                "job-a",
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some(format!("a-{round}\n")),
                    ..Default::default()
                },
            );
            manager.update_and_send(
                "job-b",
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some(format!("b-{round}\n")),
                    ..Default::default()
                },
            );
            let deadline = Instant::now() + Duration::from_secs(3);
            let round_start_total = seen_a + seen_b;
            while seen_a + seen_b < round_start_total + 2 && Instant::now() < deadline {
                if let Ok(RunnerEnvelope::JobUpdate { payload }) = rx.try_recv() {
                    if payload.job_id == "job-a" {
                        seen_a += 1;
                    } else if payload.job_id == "job-b" {
                        seen_b += 1;
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        assert!(seen_a >= 2, "expected job-a deliveries, got {seen_a}");
        assert!(
            seen_b >= 2,
            "expected job-b deliveries without starvation, got {seen_b}"
        );
    }

    #[test]
    fn high_rtt_reconnect_clears_suspended_backlog_when_job_finishes_in_flight() {
        let manager = JobManager::new(1);
        let job_id = "job-high-rtt-reconcile";
        {
            let mut jobs = lock_unpoison(&manager.jobs);
            jobs.insert(
                job_id.to_string(),
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: test_job_snapshot(job_id),
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: true,
                },
            );
        }

        // Overflow required semantic backlog while offline (`suspended_until_reconciliation = true`).
        for seq in 0..=JOB_UPDATE_REQUIRED_PENDING_MAX {
            manager.update_and_send(
                job_id,
                RunnerJobDelta {
                    status: "running".to_string(),
                    error: Some(format!("transient-{seq}")),
                    ..Default::default()
                },
            );
        }
        assert!(
            lock_unpoison(&manager.pending_job_updates)
                .get(job_id)
                .is_some_and(|q| q.suspended_until_reconciliation),
            "expected queue to enter suspended_until_reconciliation"
        );

        // Capture the inventory sent in `register` while the job is still running.
        let registered_inventory = manager.inventory();
        let registered_seq = registered_inventory
            .jobs
            .iter()
            .find(|s| s.job_id == job_id)
            .unwrap()
            .update_seq;

        // While `register` is in flight over high-RTT WAN, the job finishes.
        manager.update_and_send(
            job_id,
            RunnerJobDelta {
                status: "completed".to_string(),
                exit_code: Some(0),
                duration_ms: Some(120),
                finished: true,
                ..Default::default()
            },
        );
        let terminal_seq = manager
            .inventory()
            .jobs
            .iter()
            .find(|s| s.job_id == job_id)
            .unwrap()
            .update_seq;
        assert!(terminal_seq > registered_seq);

        // Server acknowledges `register`; `replay_snapshots_since` must clear
        // suspension and deliver the terminal update at `terminal_seq`.
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        manager.install_sink(RunnerSink::WebSocket {
            tx,
            client_id: "client-1".to_string(),
            runner_instance_id: "runner-1".to_string(),
        });
        manager.replay_snapshots_since(&registered_inventory);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut received_terminal = None;
        while Instant::now() < deadline {
            if let Ok(RunnerEnvelope::JobUpdate { payload }) = rx.try_recv() {
                if payload.job_id == job_id && payload.finished {
                    received_terminal = Some(payload);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let terminal = received_terminal
            .expect("high-RTT reconnect must deliver terminal update after backlog suspension");
        assert_eq!(terminal.update_seq, Some(terminal_seq));
        assert_eq!(terminal.status, "completed");
        assert_eq!(terminal.exit_code, Some(0));
    }
}
