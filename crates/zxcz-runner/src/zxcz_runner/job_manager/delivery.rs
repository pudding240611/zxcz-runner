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

const MAX_CONSECUTIVE_TERMINAL_DELIVERIES: usize = 4;

/// Tracks independent round-robin cursors for terminal vs. active job updates
/// plus a consecutive-terminal quota so neither terminal bursts nor terminal
/// job-ID ordering can starve active streaming jobs.
#[derive(Debug, Default)]
pub(super) struct DeliveryScheduleState {
    pub(super) last_terminal_job_id: Option<String>,
    pub(super) last_active_job_id: Option<String>,
    pub(super) consecutive_terminals: usize,
}

impl DeliveryScheduleState {
    pub(super) fn reset(&mut self) {
        self.last_terminal_job_id = None;
        self.last_active_job_id = None;
        self.consecutive_terminals = 0;
    }

    pub(super) fn record_progress(&mut self, job_id: String, finished: bool) {
        if finished {
            self.last_terminal_job_id = Some(job_id);
            self.consecutive_terminals = self.consecutive_terminals.saturating_add(1);
        } else {
            self.last_active_job_id = Some(job_id);
            self.consecutive_terminals = 0;
        }
    }
}

/// Deterministically select the next eligible pending job update for delivery:
/// 1. Terminal (`finished == true`) and active (`finished == false`) updates
///    maintain separate sorted `job_id` round-robin cursors so terminal IDs
///    never reset active rotation.
/// 2. Terminal updates are prioritized up to `MAX_CONSECUTIVE_TERMINAL_DELIVERIES`
///    in a row, after which an eligible active update is interleaved to prevent
///    active starvation during terminal bursts.
/// 3. Jobs currently cooling down in `retry_after` (`until > now`) are skipped
///    so transient per-job errors never head-of-line block other jobs.
pub(super) fn select_next_pending_delivery(
    pending: &HashMap<String, JobUpdateDeliveryQueue>,
    schedule: &DeliveryScheduleState,
    retry_after: &HashMap<String, Instant>,
    now: Instant,
) -> Option<(String, PendingJobUpdateDelivery)> {
    let pick_round_robin = |want_finished: bool,
                            last_cursor: Option<&str>|
     -> Option<(String, PendingJobUpdateDelivery)> {
        let mut after_last: Option<(&str, &PendingJobUpdateDelivery)> = None;
        let mut first_overall: Option<(&str, &PendingJobUpdateDelivery)> = None;
        for (job_id, queue) in pending {
            let Some(update) = queue.next() else {
                continue;
            };
            if update.finished != want_finished {
                continue;
            }
            if retry_after
                .get(job_id)
                .is_some_and(|&deadline| deadline > now)
            {
                continue;
            }
            let id = job_id.as_str();
            if first_overall.is_none_or(|(best, _)| id < best) {
                first_overall = Some((id, update));
            }
            if let Some(last) = last_cursor {
                if id > last && after_last.is_none_or(|(best, _)| id < best) {
                    after_last = Some((id, update));
                }
            }
        }
        after_last
            .or(first_overall)
            .map(|(id, update)| (id.to_string(), update.clone()))
    };
    if schedule.consecutive_terminals >= MAX_CONSECUTIVE_TERMINAL_DELIVERIES {
        pick_round_robin(false, schedule.last_active_job_id.as_deref())
            .or_else(|| pick_round_robin(true, schedule.last_terminal_job_id.as_deref()))
    } else {
        pick_round_robin(true, schedule.last_terminal_job_id.as_deref())
            .or_else(|| pick_round_robin(false, schedule.last_active_job_id.as_deref()))
    }
}

pub(super) fn spawn_job_update_delivery_worker(
    jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    current_sink: Weak<Mutex<Option<InstalledRunnerSink>>>,
    pending_job_updates: Weak<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    job_update_delivery_order: Weak<Mutex<()>>,
    signal: Arc<JobUpdateDeliverySignal>,
) {
    std::thread::spawn(move || {
        let mut observed_generation = signal.generation();
        let mut schedule = DeliveryScheduleState::default();
        let mut retry_after: HashMap<String, Instant> = HashMap::new();
        let mut last_sink_token: Option<u64> = None;
        loop {
            let Some(pending_map) = pending_job_updates.upgrade() else {
                break;
            };
            let Some(delivery_order) = job_update_delivery_order.upgrade() else {
                break;
            };
            let Some(sink_slot) = current_sink.upgrade() else {
                break;
            };

            let installed = lock_unpoison(&sink_slot).clone();
            let Some(installed) = installed else {
                last_sink_token = None;
                retry_after.clear();
                let Some(next) =
                    signal.wait_for_change(observed_generation, Duration::from_secs(60))
                else {
                    break;
                };
                observed_generation = next;
                continue;
            };
            if last_sink_token != Some(installed.token) {
                last_sink_token = Some(installed.token);
                retry_after.clear();
            }

            let now = Instant::now();
            retry_after.retain(|_, deadline| *deadline > now);
            let (candidate, next_backoff_wait) = {
                // A producer holds this from sequence assignment/snapshot
                // observation through queue insertion. Selecting under the same
                // gate prevents a higher sequence from escaping while an older
                // generated update is still between the Job and delivery locks.
                let _delivery_order = lock_unpoison(&delivery_order);
                let pending = lock_unpoison(&pending_map);
                let picked = select_next_pending_delivery(&pending, &schedule, &retry_after, now);
                let wait = if picked.is_none() {
                    pending
                        .keys()
                        .filter_map(|id| retry_after.get(id).copied())
                        .filter(|&deadline| deadline > now)
                        .min()
                        .map(|earliest| {
                            earliest
                                .saturating_duration_since(now)
                                .min(JOB_UPDATE_DELIVERY_RETRY)
                        })
                } else {
                    None
                };
                (picked, wait)
            };
            let Some((job_id, pending_update)) = candidate else {
                if let Some(wait) = next_backoff_wait {
                    let Some(next) = signal.wait_for_change(observed_generation, wait) else {
                        break;
                    };
                    observed_generation = next;
                } else {
                    schedule.reset();
                    let Some(next) =
                        signal.wait_for_change(observed_generation, Duration::from_secs(60))
                    else {
                        break;
                    };
                    observed_generation = next;
                }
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
                retry_after.remove(&job_id);
                continue;
            };

            let sink = installed.sink;
            let send_outcome = if matches!(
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
                sink.try_send_job_update_classified(&update)
            } else {
                sink.try_send_job_update_classified(&update)
            };

            match send_outcome {
                JobUpdateSendOutcome::HttpAccepted => {
                    retry_after.remove(&job_id);
                    schedule.record_progress(job_id.clone(), pending_update.finished);
                    // Atomically verify session token and commit queue/terminal
                    // acknowledgement in canonical lock order (`jobs` ->
                    // `pending_map` -> `sink_slot`).
                    let mut jobs_guard = if pending_update.finished {
                        Some(lock_unpoison(&jobs_map))
                    } else {
                        None
                    };
                    let mut pending = lock_unpoison(&pending_map);
                    let sink_guard = lock_unpoison(&sink_slot);
                    let still_current = sink_guard
                        .as_ref()
                        .is_some_and(|current| current.token == installed.token);
                    if still_current {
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
                        if let Some(jobs) = jobs_guard.as_mut() {
                            if let Some(job) = jobs.get_mut(&job_id) {
                                if job
                                    .unacknowledged_terminal_seq
                                    .is_some_and(|seq| seq <= pending_update.update_seq)
                                {
                                    job.unacknowledged_terminal_seq = None;
                                }
                            }
                        }
                    }
                }
                JobUpdateSendOutcome::StreamEnqueued => {
                    retry_after.remove(&job_id);
                    schedule.record_progress(job_id.clone(), pending_update.finished);
                    // Pop from the local pending queue atomically while the
                    // session token still matches, but intentionally keep
                    // `unacknowledged_terminal_seq` set until the stream writer
                    // confirms the wire write or a subsequent `register`
                    // reconciles the terminal state.
                    let mut pending = lock_unpoison(&pending_map);
                    let sink_guard = lock_unpoison(&sink_slot);
                    let still_current = sink_guard
                        .as_ref()
                        .is_some_and(|current| current.token == installed.token);
                    if still_current {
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
                JobUpdateSendOutcome::RejectedPermanent { reason } => {
                    // Permanent server rejection (such as `unknown shell job`
                    // after server-side history pruning) must never stall the
                    // delivery worker or block unrelated jobs. Log only the
                    // fixed reason classification, never raw server prose.
                    tracing::warn!(
                        job_id = %job_id,
                        update_seq = pending_update.update_seq,
                        reason = reason.as_str(),
                        "runner job update permanently rejected; dropping pending entry"
                    );
                    retry_after.remove(&job_id);
                    schedule.record_progress(job_id.clone(), pending_update.finished);
                    let mut jobs = lock_unpoison(&jobs_map);
                    let mut pending = lock_unpoison(&pending_map);
                    let sink_guard = lock_unpoison(&sink_slot);
                    let still_current = sink_guard
                        .as_ref()
                        .is_some_and(|current| current.token == installed.token);
                    if still_current {
                        pending.remove(&job_id);
                        if pending.is_empty() && pending.capacity() > 256 {
                            pending.shrink_to(64);
                        }
                        if let Some(job) = jobs.get_mut(&job_id) {
                            job.unacknowledged_terminal_seq = None;
                        }
                    }
                }
                JobUpdateSendOutcome::RetryTransient(_) => {
                    // Apply per-job retry backoff and advance the cursor so
                    // other ready jobs continue delivering immediately.
                    retry_after.insert(job_id.clone(), Instant::now() + JOB_UPDATE_DELIVERY_RETRY);
                    schedule.record_progress(job_id, pending_update.finished);
                }
                JobUpdateSendOutcome::Backpressure => {
                    // Keep the round-robin cursor unchanged under single-slot
                    // stream backpressure so the stalled job gets the next
                    // freed slot instead of starving behind earlier job IDs.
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
    #[cfg(test)]
    pub(crate) fn install_sink(&self, sink: RunnerSink) -> u64 {
        let token = self.next_sink_token.fetch_add(1, Ordering::AcqRel);
        *lock_unpoison(&self.current_sink) = Some(InstalledRunnerSink { token, sink });
        self.delivery_signal.notify();
        token
    }

    /// Uninstall the active sink ONLY if it matches the caller's unique
    /// session `token`, preventing an older cancelled/closing session from
    /// tearing down a newly registered session's sink.
    pub(crate) fn uninstall_sink(&self, token: u64) -> bool {
        let mut slot = lock_unpoison(&self.current_sink);
        if slot.as_ref().is_some_and(|current| current.token == token) {
            *slot = None;
            drop(slot);
            self.delivery_signal.notify();
            true
        } else {
            false
        }
    }

    /// Atomically prepare pending replay queues against `registered` and
    /// publish the new `sink` under the same `job_update_delivery_order` lock
    /// BEFORE waking the delivery worker. Eliminates the reconnect race where
    /// an already-registered update could be sent twice.
    pub(in crate::zxcz_runner) fn install_sink_and_replay(
        &self,
        sink: RunnerSink,
        registered: &ShellJobInventory,
    ) -> u64 {
        let _delivery_order = lock_unpoison(&self.job_update_delivery_order);
        self.reconcile_pending_for_registered_locked(registered);
        let token = self.next_sink_token.fetch_add(1, Ordering::AcqRel);
        *lock_unpoison(&self.current_sink) = Some(InstalledRunnerSink { token, sink });
        drop(_delivery_order);
        self.delivery_signal.notify();
        token
    }

    #[cfg(test)]
    pub(super) fn current_sink(&self) -> Option<RunnerSink> {
        lock_unpoison(&self.current_sink)
            .as_ref()
            .map(|installed| installed.sink.clone())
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

    /// Mark a terminal update as confirmed delivered once a stream writer
    /// completes the wire write of its terminal `JobUpdate` frame.
    pub(crate) fn acknowledge_terminal_delivered(&self, job_id: &str, update_seq: u64) {
        let mut jobs = lock_unpoison(&self.jobs);
        if let Some(job) = jobs.get_mut(job_id) {
            if job
                .unacknowledged_terminal_seq
                .is_some_and(|seq| seq <= update_seq)
            {
                job.unacknowledged_terminal_seq = None;
            }
        }
    }

    fn reconcile_pending_for_registered_locked(&self, registered: &ShellJobInventory) {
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
        let mut jobs = lock_unpoison(&self.jobs);
        let mut pending = lock_unpoison(&self.pending_job_updates);
        let mut remove = Vec::new();
        for job in jobs.values_mut() {
            let snapshot = &job.snapshot;
            let registered_snapshot = registered_by_job.get(snapshot.job_id.as_str()).copied();
            let registered_seq = registered_snapshot.map(|item| item.update_seq).unwrap_or(0);
            let is_terminal = runner_job_is_terminal(&snapshot.status);
            if let Some(reg) = registered_snapshot {
                if runner_job_is_terminal(&reg.status)
                    && job
                        .unacknowledged_terminal_seq
                        .is_some_and(|seq| reg.update_seq >= seq)
                {
                    job.unacknowledged_terminal_seq = None;
                }
            }
            let had_pending = pending.contains_key(&snapshot.job_id);
            let unacked_terminal = job.unacknowledged_terminal_seq.is_some();
            // Already-settled historical terminal jobs that were neither in
            // `registered`, waiting in `pending_job_updates`, nor still
            // unacknowledged do not need synthetic replay (which would hit
            // `unknown shell job` on Server after server-side history cleanup).
            if is_terminal && registered_snapshot.is_none() && !had_pending && !unacked_terminal {
                continue;
            }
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
                    || is_terminal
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
                    finished: is_terminal,
                    liveness_only: false,
                };
                let _ = queue.enqueue(marker, true);
            }
            if queue.is_empty() && !queue.suspended_until_reconciliation {
                remove.push(snapshot.job_id.clone());
            }
        }
        for job_id in remove {
            pending.remove(&job_id);
        }
    }

    #[cfg(test)]
    pub(in crate::zxcz_runner) fn replay_snapshots_since(&self, registered: &ShellJobInventory) {
        if self.current_sink().is_none() {
            return;
        }
        let _delivery_order = lock_unpoison(&self.job_update_delivery_order);
        self.reconcile_pending_for_registered_locked(registered);
        drop(_delivery_order);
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
    fn delivery_selection_uses_separate_cursors_and_caps_consecutive_terminals() {
        let mut pending: HashMap<String, JobUpdateDeliveryQueue> = HashMap::new();
        for id in ["job-a", "job-b", "job-c"] {
            let mut q = JobUpdateDeliveryQueue::default();
            q.enqueue(pending_item(1, false), false);
            pending.insert(id.to_string(), q);
        }

        let now = Instant::now();
        let retry_after = HashMap::new();
        let mut schedule = DeliveryScheduleState::default();

        // Active round-robin walks job-a -> job-b -> job-c -> job-a without starvation.
        let mut order = Vec::new();
        for _ in 0..4 {
            let (picked, item) =
                select_next_pending_delivery(&pending, &schedule, &retry_after, now).unwrap();
            schedule.record_progress(picked.clone(), item.finished);
            order.push(picked);
        }
        assert_eq!(order, vec!["job-a", "job-b", "job-c", "job-a"]);

        // Terminal update on `job-z` must NOT reset active cursor (`last_active_job_id == "job-a"`),
        // so the next active pick is `job-b`, not `job-a`.
        let mut term_z = JobUpdateDeliveryQueue::default();
        term_z.enqueue(pending_item(2, true), true);
        pending.insert("job-z".to_string(), term_z);
        let (picked_z, item_z) =
            select_next_pending_delivery(&pending, &schedule, &retry_after, now).unwrap();
        assert_eq!(picked_z, "job-z");
        assert!(item_z.finished);
        schedule.record_progress(picked_z, item_z.finished);
        pending.remove("job-z");
        let (next_active, item_active) =
            select_next_pending_delivery(&pending, &schedule, &retry_after, now).unwrap();
        assert_eq!(next_active, "job-b");
        assert!(!item_active.finished);
        schedule.record_progress(next_active, item_active.finished);

        // Under a burst of terminal completions, at most
        // MAX_CONSECUTIVE_TERMINAL_DELIVERIES run before an active job interleaves.
        for i in 0..6 {
            let mut q = JobUpdateDeliveryQueue::default();
            q.enqueue(pending_item(10, true), true);
            pending.insert(format!("term-{i}"), q);
        }
        let mut burst = Vec::new();
        for _ in 0..(MAX_CONSECUTIVE_TERMINAL_DELIVERIES + 1) {
            let (picked, item) =
                select_next_pending_delivery(&pending, &schedule, &retry_after, now).unwrap();
            schedule.record_progress(picked.clone(), item.finished);
            burst.push((picked, item.finished));
        }
        assert!(
            burst[..MAX_CONSECUTIVE_TERMINAL_DELIVERIES]
                .iter()
                .all(|(_, fin)| *fin),
            "first {MAX_CONSECUTIVE_TERMINAL_DELIVERIES} picks should be terminal: {burst:?}"
        );
        assert!(
            !burst[MAX_CONSECUTIVE_TERMINAL_DELIVERIES].1,
            "active update must interleave after terminal quota: {burst:?}"
        );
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
                    unacknowledged_terminal_seq: None,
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
                    unacknowledged_terminal_seq: None,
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

    #[test]
    fn atomic_install_sink_and_replay_does_not_emit_duplicate_already_registered_terminal() {
        let manager = JobManager::new(1);
        let job_id = "job-already-registered";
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
                    unacknowledged_terminal_seq: None,
                },
            );
        }
        // Finish while offline so `pending_job_updates` holds the terminal seq.
        manager.update_and_send(
            job_id,
            RunnerJobDelta {
                status: "completed".to_string(),
                exit_code: Some(0),
                duration_ms: Some(15),
                finished: true,
                ..Default::default()
            },
        );
        let registered = manager.inventory();
        assert!(registered.jobs.iter().any(|s| s.job_id == job_id));

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let token = manager.install_sink_and_replay(
            RunnerSink::WebSocket {
                tx,
                client_id: "client-1".to_string(),
                runner_instance_id: "runner-1".to_string(),
            },
            &registered,
        );
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            rx.try_recv().is_err(),
            "atomic install_sink_and_replay must discard already-registered terminal seq before waking worker"
        );
        assert!(manager.uninstall_sink(token));
        assert!(!manager.uninstall_sink(token));
    }

    #[test]
    fn http_unknown_shell_job_permanent_rejection_does_not_head_of_line_block_other_jobs() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http server");
        let addr = listener.local_addr().unwrap();
        let accepted_jobs = Arc::new(Mutex::new(Vec::<String>::new()));
        let accepted_clone = Arc::clone(&accepted_jobs);
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_clone = Arc::clone(&server_stop);
        listener.set_nonblocking(true).unwrap();

        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !server_stop_clone.load(Ordering::Relaxed) && Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut raw = vec![0u8; 16 * 1024];
                let mut len = 0usize;
                let mut header_end = None;
                let mut content_length = 0usize;
                loop {
                    match stream.read(&mut raw[len..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            len += n;
                            if header_end.is_none() {
                                if let Some(pos) =
                                    raw[..len].windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let end = pos + 4;
                                    header_end = Some(end);
                                    let hdrs = String::from_utf8_lossy(&raw[..pos]);
                                    for line in hdrs.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.eq_ignore_ascii_case("content-length") {
                                                content_length = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(end) = header_end {
                                if len >= end + content_length {
                                    break;
                                }
                            }
                            if len == raw.len() {
                                raw.resize(raw.len() * 2, 0);
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body_bytes = header_end.map_or(&raw[..0], |end| &raw[end..len]);
                let parsed: serde_json::Value =
                    serde_json::from_slice(body_bytes).unwrap_or_default();
                let job_id = parsed["job_id"].as_str().unwrap_or("").to_string();
                let (status_line, resp_body) = if job_id == "job-a-stale" {
                    (
                        "HTTP/1.1 400 Bad Request",
                        r#"{"success":false,"job":null,"error":"unknown shell job: job-a-stale"}"#,
                    )
                } else {
                    lock_unpoison(&accepted_clone).push(job_id);
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"success":true,"job":null,"error":null}"#,
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let manager = JobManager::new(2);
        for job_id in ["job-a-stale", "job-b-live"] {
            lock_unpoison(&manager.jobs).insert(
                job_id.to_string(),
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: test_job_snapshot(job_id),
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: true,
                    unacknowledged_terminal_seq: None,
                },
            );
        }
        // `job-a-stale` sorts first AND is terminal, so under head-of-line
        // blocking it would permanently prevent `job-b-live` from delivering.
        manager.update_and_send(
            "job-a-stale",
            RunnerJobDelta {
                status: "completed".to_string(),
                exit_code: Some(0),
                duration_ms: Some(10),
                finished: true,
                ..Default::default()
            },
        );
        manager.update_and_send(
            "job-b-live",
            RunnerJobDelta {
                status: "running".to_string(),
                stdout_chunk: Some("hello\n".to_string()),
                ..Default::default()
            },
        );

        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let token = manager.install_sink(RunnerSink::Http(
            crate::zxcz_runner::transport::HttpSendConfig {
                client,
                server_url: format!("http://{addr}"),
                token: "test-token".to_string(),
                client_id: "client-1".to_string(),
                runner_instance_id: "runner-1".to_string(),
                shutdown: Arc::new(AtomicBool::new(false)),
            },
        ));

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if lock_unpoison(&accepted_jobs)
                .iter()
                .any(|id| id == "job-b-live")
                && !lock_unpoison(&manager.pending_job_updates).contains_key("job-a-stale")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        server_stop.store(true, Ordering::Relaxed);
        let _ = manager.uninstall_sink(token);
        let _ = server.join();

        assert!(
            lock_unpoison(&accepted_jobs)
                .iter()
                .any(|id| id == "job-b-live"),
            "job-b-live must be delivered without head-of-line blocking behind stale job-a-stale"
        );
        assert!(
            !lock_unpoison(&manager.pending_job_updates).contains_key("job-a-stale"),
            "permanently rejected unknown shell job must be evicted from pending queue"
        );
    }

    #[test]
    fn stream_enqueued_terminal_stays_unacknowledged_until_writer_confirms_or_register_reconciles()
    {
        let manager = JobManager::new(1);
        let job_id = "job-stream-abort-terminal";
        lock_unpoison(&manager.jobs).insert(
            job_id.to_string(),
            RunningJob {
                client_id: "client-1".to_string(),
                runner_instance_id: "runner-1".to_string(),
                snapshot: test_job_snapshot(job_id),
                child: None,
                stop_requested: Arc::new(AtomicBool::new(false)),
                slot_reserved: true,
                unacknowledged_terminal_seq: None,
            },
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let token = manager.install_sink(RunnerSink::WebSocket {
            tx,
            client_id: "client-1".to_string(),
            runner_instance_id: "runner-1".to_string(),
        });

        manager.update_and_send(
            job_id,
            RunnerJobDelta {
                status: "completed".to_string(),
                exit_code: Some(0),
                duration_ms: Some(10),
                finished: true,
                ..Default::default()
            },
        );

        // Delivery worker pushes the terminal frame into the local channel and
        // pops `pending_job_updates`, but the stream writer has NOT confirmed a
        // wire write yet (simulating mid-write abort/disconnect).
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut enqueued_seq = None;
        while Instant::now() < deadline {
            if let Ok(RunnerEnvelope::JobUpdate { payload }) = rx.try_recv() {
                if payload.job_id == job_id && payload.finished {
                    enqueued_seq = payload.update_seq;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let seq = enqueued_seq.expect("terminal frame enqueued to local stream channel");
        assert!(manager.uninstall_sink(token));

        // Even with `pending_job_updates` empty, `unacknowledged_terminal_seq`
        // must remain set so reconnect `inventory()` keeps it as priority and
        // `install_sink_and_replay` re-enqueues it if `register` omitted it.
        assert_eq!(
            lock_unpoison(&manager.jobs)[job_id].unacknowledged_terminal_seq,
            Some(seq)
        );
        let (tx2, mut rx2) = tokio::sync::mpsc::channel(4);
        let token2 = manager.install_sink_and_replay(
            RunnerSink::WebSocket {
                tx: tx2,
                client_id: "client-1".to_string(),
                runner_instance_id: "runner-1".to_string(),
            },
            &ShellJobInventory {
                active_complete: true,
                jobs: Vec::new(),
            },
        );
        let deadline2 = Instant::now() + Duration::from_secs(3);
        let mut replayed = false;
        while Instant::now() < deadline2 {
            if let Ok(RunnerEnvelope::JobUpdate { payload }) = rx2.try_recv() {
                if payload.job_id == job_id && payload.finished && payload.update_seq == Some(seq) {
                    replayed = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            replayed,
            "unacknowledged terminal update must replay on reconnect after writer abort"
        );
        // Once the stream writer finishes writing the frame, ack clears the flag.
        manager.acknowledge_terminal_delivered(job_id, seq);
        assert_eq!(
            lock_unpoison(&manager.jobs)[job_id].unacknowledged_terminal_seq,
            None
        );
        assert!(manager.uninstall_sink(token2));
    }

    #[test]
    fn http_unknown_shell_client_400_is_classified_as_transient_not_permanent() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http server");
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = r#"{"success":false,"job":null,"error":"unknown shell client"}"#;
                let resp = format!(
                    "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let sink = RunnerSink::Http(crate::zxcz_runner::transport::HttpSendConfig {
            client,
            server_url: format!("http://{addr}"),
            token: "test-token".to_string(),
            client_id: "client-1".to_string(),
            runner_instance_id: "runner-1".to_string(),
            shutdown: Arc::new(AtomicBool::new(false)),
        });
        let snap = test_job_snapshot("job-client-400");
        let req = job_update_from_snapshot("client-1", "runner-1", &snap);
        let outcome = sink.try_send_job_update_classified(&req);
        let _ = server.join();
        assert!(
            matches!(outcome, JobUpdateSendOutcome::RetryTransient(_)),
            "unknown shell client 400 must be RetryTransient so re-registration recovers updates, got {outcome:?}"
        );
    }
}
