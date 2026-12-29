//! Authoritative retained Job snapshots, terminal immutability and bounded output tails.

use super::lifecycle::{job_prestart_lifecycle, runner_job_is_active, runner_job_is_terminal};
use super::*;
pub(super) fn job_update_from_snapshot(
    client_id: &str,
    runner_instance_id: &str,
    snapshot: &ShellJobSnapshot,
) -> RunnerJobUpdateRequest {
    RunnerJobUpdateRequest {
        client_id: client_id.to_string(),
        runner_instance_id: runner_instance_id.to_string(),
        job_id: snapshot.job_id.clone(),
        request_id: Some(snapshot.request_id.clone()),
        update_seq: Some(snapshot.update_seq),
        status: snapshot.status.clone(),
        stdout_chunk: None,
        stderr_chunk: None,
        log_snapshot: Some(ShellJobLogSnapshot {
            stdout: snapshot.stdout.clone(),
            stderr: snapshot.stderr.clone(),
        }),
        exit_code: snapshot.exit_code,
        duration_ms: snapshot.duration_ms,
        error: snapshot.error.clone(),
        command_execution_state: snapshot.command_execution_state,
        validation_progress: snapshot.validation_progress.clone(),
        test_count_evidence: snapshot.test_count_evidence.clone(),
        format_mutation: snapshot.format_mutation,
        build_artifacts: snapshot.build_artifacts.clone(),
        activity: snapshot.activity,
        finished: runner_job_is_terminal(&snapshot.status),
    }
}

pub(super) fn runner_retained_line_count(value: &str) -> usize {
    value.lines().count()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn append_runner_stream(stream: &mut ShellJobStreamSnapshot, chunk: Option<&str>) {
    append_runner_stream_with_pre_trim(stream, chunk, false, 0, 0);
}

pub(crate) fn append_runner_stream_with_pre_trim(
    stream: &mut ShellJobStreamSnapshot,
    chunk: Option<&str>,
    pre_truncated: bool,
    pre_dropped_lines: usize,
    pre_dropped_bytes: usize,
) {
    if pre_truncated {
        if let Some(total) = stream.total_bytes.as_mut() {
            *total = total.saturating_add(pre_dropped_bytes as u64);
        }
        // Any previously retained bytes in `stream.tail` are strictly older
        // than the prefix already discarded from this incoming chunk. Evict
        // the old tail so no internal truncation seam can exist and advance
        // `first_retained_line` past all evicted and pre-dropped newlines.
        let evicted_lines = stream.tail.bytes().filter(|byte| *byte == b'\n').count();
        stream.tail.clear();
        stream.first_retained_line = stream
            .first_retained_line
            .saturating_add(evicted_lines)
            .saturating_add(pre_dropped_lines);
        stream.truncated = true;
    }
    let Some(chunk) = chunk else {
        if pre_truncated {
            stream.next_line = stream
                .first_retained_line
                .saturating_add(runner_retained_line_count(&stream.tail));
        }
        return;
    };
    if let Some(total) = stream.total_bytes.as_mut() {
        *total = total.saturating_add(chunk.len() as u64);
    }
    if chunk.is_empty() {
        stream.next_line = stream
            .first_retained_line
            .saturating_add(runner_retained_line_count(&stream.tail));
        return;
    }
    let total_len = stream.tail.len().saturating_add(chunk.len());
    if total_len > JOB_SNAPSHOT_STREAM_MAX_BYTES {
        // Pre-evict bytes guaranteed to fall outside the retained 64 KiB tail
        // BEFORE calling `push_str` so steady-state streaming reuses existing
        // String capacity without per-batch reallocation/shrink thrashing.
        let old_newlines = stream.tail.bytes().filter(|&b| b == b'\n').count();
        let chunk_newlines = chunk.bytes().filter(|&b| b == b'\n').count();
        let observed_next = stream
            .first_retained_line
            .saturating_add(old_newlines)
            .saturating_add(chunk_newlines)
            .saturating_add(usize::from(!chunk.ends_with('\n')));

        if chunk.len() >= JOB_SNAPSHOT_STREAM_MAX_BYTES {
            let mut chunk_min_start = chunk.len() - JOB_SNAPSHOT_STREAM_MAX_BYTES;
            while chunk_min_start < chunk.len() && !chunk.is_char_boundary(chunk_min_start) {
                chunk_min_start += 1;
            }
            let drop_end_in_chunk = chunk[chunk_min_start..]
                .find('\n')
                .map_or(chunk_min_start, |rel| chunk_min_start + rel + 1);
            let chunk_dropped_lines = chunk[..drop_end_in_chunk]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            stream.tail.clear();
            stream.tail.push_str(&chunk[drop_end_in_chunk..]);
            stream.first_retained_line = stream
                .first_retained_line
                .saturating_add(old_newlines)
                .saturating_add(chunk_dropped_lines);
        } else {
            let mut minimum_start = total_len - JOB_SNAPSHOT_STREAM_MAX_BYTES;
            while minimum_start < stream.tail.len() && !stream.tail.is_char_boundary(minimum_start)
            {
                minimum_start += 1;
            }
            if let Some(relative_newline) = stream.tail[minimum_start..].find('\n') {
                let drop_end = minimum_start + relative_newline + 1;
                let dropped_lines = stream.tail[..drop_end]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count();
                stream.tail.drain(..drop_end);
                stream.tail.push_str(chunk);
                stream.first_retained_line =
                    stream.first_retained_line.saturating_add(dropped_lines);
            } else if let Some(chunk_nl) = chunk.find('\n') {
                let drop_end_in_chunk = chunk_nl + 1;
                stream.tail.clear();
                stream.tail.push_str(&chunk[drop_end_in_chunk..]);
                stream.first_retained_line = stream
                    .first_retained_line
                    .saturating_add(old_newlines)
                    .saturating_add(1);
            } else {
                let dropped_lines = stream.tail[..minimum_start]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count();
                stream.tail.drain(..minimum_start);
                stream.tail.push_str(chunk);
                stream.first_retained_line =
                    stream.first_retained_line.saturating_add(dropped_lines);
            }
        }
        if stream.tail.is_empty() {
            // The last retained partial line was dropped too. Preserve the
            // absolute next cursor by advancing the empty range to the
            // observed end rather than resetting it backwards.
            stream.first_retained_line = observed_next;
        }
        let high_water = JOB_SNAPSHOT_STREAM_MAX_BYTES.saturating_mul(4).max(4096);
        let reuse_cap = JOB_SNAPSHOT_STREAM_MAX_BYTES.saturating_mul(2).max(1024);
        if stream.tail.capacity() > high_water {
            stream.tail.shrink_to(reuse_cap);
        }
        stream.truncated = true;
    } else {
        stream.tail.push_str(chunk);
    }
    stream.next_line = stream
        .first_retained_line
        .saturating_add(runner_retained_line_count(&stream.tail));
}

pub(super) fn trim_runner_stream_to(stream: &mut ShellJobStreamSnapshot, max_bytes: usize) {
    if stream.tail.len() <= max_bytes {
        let high_water = max_bytes.saturating_mul(4).max(4096);
        let reuse_cap = max_bytes.saturating_mul(2).max(1024);
        if stream.tail.capacity() > high_water {
            stream.tail.shrink_to(reuse_cap);
        }
        return;
    }
    let observed_next = stream
        .first_retained_line
        .saturating_add(runner_retained_line_count(&stream.tail));
    let mut minimum_start = stream.tail.len().saturating_sub(max_bytes);
    while minimum_start < stream.tail.len() && !stream.tail.is_char_boundary(minimum_start) {
        minimum_start += 1;
    }
    if let Some(relative_newline) = stream.tail[minimum_start..].find('\n') {
        let drop_end = minimum_start + relative_newline + 1;
        let dropped_lines = stream.tail[..drop_end]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        stream.tail.drain(..drop_end);
        stream.first_retained_line = stream.first_retained_line.saturating_add(dropped_lines);
    } else {
        let dropped_lines = stream.tail[..minimum_start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        stream.tail.drain(..minimum_start);
        stream.first_retained_line = stream.first_retained_line.saturating_add(dropped_lines);
    }
    if stream.tail.is_empty() {
        stream.first_retained_line = observed_next;
    }
    let high_water = max_bytes.saturating_mul(4).max(4096);
    let reuse_cap = max_bytes.saturating_mul(2).max(1024);
    if stream.tail.capacity() > high_water {
        stream.tail.shrink_to(reuse_cap);
    }
    stream.truncated = true;
    stream.next_line = stream
        .first_retained_line
        .saturating_add(runner_retained_line_count(&stream.tail));
}

pub(super) fn bounded_runner_error(error: Option<String>) -> Option<String> {
    error.map(|error| error.chars().take(4_096).collect())
}

impl JobManager {
    pub(super) fn record_update(
        &self,
        job_id: &str,
        mut delta: RunnerJobDelta,
    ) -> Option<(RunnerJobUpdateRequest, bool)> {
        let (update, semantic) = {
            let mut jobs = lock_unpoison(&self.jobs);
            let job = jobs.get_mut(job_id)?;
            crate::zxcz_runner::host_privacy::register_live_retained_job(job_id);
            if runner_job_is_terminal(&job.snapshot.status) {
                // The first locally observed terminal outcome is immutable.
                // In particular, a racing stop request or late output poll
                // must not revive a handle-free retained record.
                return None;
            }
            let previous_status = job.snapshot.status.clone();
            let explicit_semantic =
                delta.finished || delta.command_execution_state.is_some() || delta.error.is_some();
            // created_at belongs to the Server clock; later timestamps belong
            // to this Runner. Preserve causal order despite clock skew or a
            // local wall-clock rollback. Duration still uses monotonic time.
            let now = chrono::Utc::now()
                .timestamp()
                .max(job.snapshot.created_at)
                .max(job.snapshot.started_at.unwrap_or(job.snapshot.created_at));
            append_runner_stream_with_pre_trim(
                &mut job.snapshot.stdout,
                delta.stdout_chunk.as_deref(),
                delta.stdout_pre_truncated,
                delta.stdout_pre_dropped_lines,
                delta.stdout_pre_dropped_bytes,
            );
            append_runner_stream_with_pre_trim(
                &mut job.snapshot.stderr,
                delta.stderr_chunk.as_deref(),
                delta.stderr_pre_truncated,
                delta.stderr_pre_dropped_lines,
                delta.stderr_pre_dropped_bytes,
            );
            if delta.stdout_truncated {
                job.snapshot.stdout.truncated = true;
            }
            if delta.stderr_truncated {
                job.snapshot.stderr.truncated = true;
            }
            if delta.stdout_total_bytes.is_some() {
                job.snapshot.stdout.total_bytes = delta.stdout_total_bytes;
            } else if delta.stdout_truncated {
                job.snapshot.stdout.total_bytes = None;
            }
            if delta.stderr_total_bytes.is_some() {
                job.snapshot.stderr.total_bytes = delta.stderr_total_bytes;
            } else if delta.stderr_truncated {
                job.snapshot.stderr.total_bytes = None;
            }
            if let Some(max_bytes) = delta.stream_limit_bytes {
                let max_bytes = max_bytes.min(JOB_SNAPSHOT_STREAM_MAX_BYTES);
                trim_runner_stream_to(&mut job.snapshot.stdout, max_bytes);
                trim_runner_stream_to(&mut job.snapshot.stderr, max_bytes);
            }
            if delta.output_right_detached {
                job.snapshot.stdout.right_detached = true;
                job.snapshot.stderr.right_detached = true;
            }
            job.snapshot.update_seq = job.snapshot.update_seq.saturating_add(1);
            if !delta.status.trim().is_empty() {
                let incoming_status = delta.status.trim();
                let current_lifecycle = RunnerJobLifecycle::from_wire(&job.snapshot.status).ok();
                let incoming_lifecycle = RunnerJobLifecycle::from_wire(incoming_status).ok();
                let would_regress_stop = current_lifecycle
                    == Some(RunnerJobLifecycle::StopRequested)
                    && matches!(
                        incoming_lifecycle,
                        Some(RunnerJobLifecycle::RunnerQueued | RunnerJobLifecycle::Running)
                    );
                let would_regress_running = current_lifecycle == Some(RunnerJobLifecycle::Running)
                    && incoming_lifecycle == Some(RunnerJobLifecycle::RunnerQueued);
                if !would_regress_stop && !would_regress_running {
                    job.snapshot.status = incoming_status.to_string();
                }
            }
            if delta.command_execution_state.is_some() {
                job.snapshot.command_execution_state = delta.command_execution_state;
            }
            if job.snapshot.started_at.is_none()
                && job.snapshot.command_execution_state
                    != Some(ShellCommandExecutionState::NotStarted)
                && RunnerJobLifecycle::from_wire(&job.snapshot.status).is_ok_and(|lifecycle| {
                    matches!(
                        lifecycle,
                        RunnerJobLifecycle::Running
                            | RunnerJobLifecycle::Completed
                            | RunnerJobLifecycle::Failed
                            | RunnerJobLifecycle::Stopped
                            | RunnerJobLifecycle::Timeout
                            | RunnerJobLifecycle::TimedOut
                            | RunnerJobLifecycle::Cancelled
                    )
                })
            {
                job.snapshot.started_at = Some(now);
            }
            if let Some(activity) = delta.activity {
                debug_assert!(activity.is_canonical());
                job.snapshot.activity = Some(activity);
            }
            if runner_job_is_terminal(&job.snapshot.status) || delta.finished {
                job.snapshot.activity = None;
                job.snapshot.ended_at.get_or_insert(now);
                job.snapshot.exit_code = delta.exit_code;
                job.snapshot.duration_ms = delta.duration_ms;
                job.snapshot.error = bounded_runner_error(delta.error.take());
                job.child = None;
                job.slot_reserved = false;
                job.unacknowledged_terminal_seq = Some(job.snapshot.update_seq);
            } else if delta.error.is_some() {
                job.snapshot.error = bounded_runner_error(delta.error.take());
            }
            let semantic = explicit_semantic || job.snapshot.status != previous_status;
            // Each sequenced update carries the current authoritative bounded
            // tails and activity. Delivery may coalesce output/activity-only
            // attempts, but required semantic markers preserve their sequence
            // while using the latest retained authoritative snapshot at send
            // time.
            (
                job_update_from_snapshot(&job.client_id, &job.runner_instance_id, &job.snapshot),
                semantic,
            )
        };
        self.prune_terminal_records();
        Some((update, semantic))
    }

    pub(super) fn update_and_send(&self, job_id: &str, delta: RunnerJobDelta) {
        let _delivery_order = lock_unpoison(&self.job_update_delivery_order);
        if let Some((update, semantic)) = self.record_update(job_id, delta) {
            self.queue_recorded_update(update, semantic);
        }
    }

    pub(super) fn fail_job(&self, operation: &RunnerJobOperation, error: String) {
        let job_id = operation.job_id();
        self.update_and_send(
            job_id,
            RunnerJobDelta {
                status: "failed".to_string(),
                duration_ms: Some(0),
                error: Some(error),
                command_execution_state: job_prestart_lifecycle(operation),
                finished: true,
                ..Default::default()
            },
        );
        self.start_available_queued();
    }

    pub(super) fn prune_terminal_records(&self) {
        let now = chrono::Utc::now().timestamp();
        let removed = {
            let mut jobs = lock_unpoison(&self.jobs);
            let mut removed = jobs
                .iter()
                .filter(|(_, job)| {
                    runner_job_is_terminal(&job.snapshot.status)
                        && job.snapshot.ended_at.is_some_and(|ended| {
                            now.saturating_sub(ended) >= JOB_TERMINAL_RETENTION_SECS
                        })
                })
                .map(|(job_id, _)| job_id.clone())
                .collect::<Vec<_>>();
            for job_id in &removed {
                jobs.remove(job_id);
            }
            let mut terminal = jobs
                .iter()
                .filter(|(_, job)| runner_job_is_terminal(&job.snapshot.status))
                .map(|(job_id, job)| {
                    (
                        job_id.clone(),
                        job.unacknowledged_terminal_seq.is_some(),
                        job.snapshot.ended_at.unwrap_or(job.snapshot.created_at),
                    )
                })
                .collect::<Vec<_>>();
            // Evict settled (already-acknowledged) terminal history before
            // unacknowledged terminal jobs when trimming to the retention cap,
            // while still enforcing the hard total cap.
            terminal.sort_by_key(|(_, unacked, ended_at)| (*unacked, *ended_at));
            let excess = terminal
                .len()
                .saturating_sub(JOB_INVENTORY_MAX_TERMINAL_JOBS);
            for (job_id, _, _) in terminal.into_iter().take(excess) {
                jobs.remove(&job_id);
                removed.push(job_id);
            }
            if jobs.len() <= 32 && jobs.capacity() > 256 {
                jobs.shrink_to(64);
            }
            removed
        };
        if !removed.is_empty() {
            let mut pending = lock_unpoison(&self.pending_job_updates);
            for job_id in removed {
                pending.remove(&job_id);
            }
            if pending.is_empty() && pending.capacity() > 256 {
                pending.shrink_to(64);
            }
        }
    }

    pub(crate) fn inventory(&self) -> ShellJobInventory {
        self.build_inventory_within_budget(JOB_INVENTORY_MAX_SERIALIZED_BYTES)
    }

    pub(super) fn build_inventory_within_budget(&self, max_bytes: usize) -> ShellJobInventory {
        self.prune_terminal_records();
        // Atomically snapshot each job AND its unacknowledged-terminal flag
        // under the single `self.jobs` mutex so a concurrent writer completion
        // or state transition cannot desynchronize snapshot and ack status.
        let (mut active, mut priority_terminal, mut settled_terminal) = {
            let jobs = lock_unpoison(&self.jobs);
            let mut active = Vec::new();
            let mut priority_terminal = Vec::new();
            let mut settled_terminal = Vec::new();
            for job in jobs.values() {
                if runner_job_is_active(&job.snapshot.status) {
                    active.push(job.snapshot.clone());
                } else if runner_job_is_terminal(&job.snapshot.status) {
                    if job.unacknowledged_terminal_seq.is_some() {
                        priority_terminal.push(job.snapshot.clone());
                    } else {
                        settled_terminal.push(job.snapshot.clone());
                    }
                }
            }
            (active, priority_terminal, settled_terminal)
        };

        active.sort_by_key(|snapshot| snapshot.created_at);
        let newest_first = |left: &ShellJobSnapshot, right: &ShellJobSnapshot| {
            right
                .ended_at
                .unwrap_or(right.created_at)
                .cmp(&left.ended_at.unwrap_or(left.created_at))
                .then_with(|| left.job_id.cmp(&right.job_id))
        };
        priority_terminal.sort_by(newest_first);
        settled_terminal.sort_by(newest_first);

        priority_terminal.truncate(JOB_INVENTORY_MAX_TERMINAL_JOBS);
        let remaining_terminal_slots =
            JOB_INVENTORY_MAX_TERMINAL_JOBS.saturating_sub(priority_terminal.len());
        settled_terminal.truncate(remaining_terminal_slots);

        let active_count = active.len();
        let mut inventory = ShellJobInventory {
            active_complete: true,
            jobs: active,
        };
        inventory.jobs.extend(priority_terminal);

        // First shrink only priority-terminal tails when active + priority
        // terminal snapshots exceed the serialized frame cap.
        let mut priority_tail_limit = JOB_SNAPSHOT_STREAM_MAX_BYTES;
        while serde_json::to_vec(&inventory)
            .map(|bytes| bytes.len() > max_bytes)
            .unwrap_or(true)
            && priority_tail_limit > 0
            && inventory.jobs.len() > active_count
        {
            priority_tail_limit /= 2;
            for snapshot in &mut inventory.jobs[active_count..] {
                trim_runner_stream_to(&mut snapshot.stdout, priority_tail_limit);
                trim_runner_stream_to(&mut snapshot.stderr, priority_tail_limit);
            }
        }

        // Active records are never omitted. Only when active records (plus
        // metadata-trimmed priority terminal records) still exceed the frame
        // budget do active authoritative tails shrink.
        let mut active_tail_limit = JOB_SNAPSHOT_STREAM_MAX_BYTES;
        while serde_json::to_vec(&inventory)
            .map(|bytes| bytes.len() > max_bytes)
            .unwrap_or(true)
            && active_tail_limit > 0
        {
            active_tail_limit /= 2;
            for snapshot in &mut inventory.jobs[..active_count] {
                trim_runner_stream_to(&mut snapshot.stdout, active_tail_limit);
                trim_runner_stream_to(&mut snapshot.stderr, active_tail_limit);
            }
        }

        // Hard serialized size guard: if priority-terminal metadata alone still
        // exceeds `max_bytes` after all stdio tails are zeroed, evict oldest
        // priority-terminal entries so `register` never exceeds Server limits.
        while serde_json::to_vec(&inventory)
            .map(|bytes| bytes.len() > max_bytes)
            .unwrap_or(true)
            && inventory.jobs.len() > active_count
        {
            inventory.jobs.pop();
        }

        // Add newest settled terminal history only while it fits. Serializing
        // each record once avoids repeatedly encoding a multi-megabyte
        // inventory while preserving the newest-first eviction rule.
        let mut serialized_len = serde_json::to_vec(&inventory)
            .map(|bytes| bytes.len())
            .unwrap_or(max_bytes.saturating_add(1));
        for snapshot in settled_terminal {
            let Ok(encoded) = serde_json::to_vec(&snapshot) else {
                continue;
            };
            let separator = usize::from(!inventory.jobs.is_empty());
            let added = encoded.len().saturating_add(separator);
            if serialized_len.saturating_add(added) > max_bytes {
                break;
            }
            serialized_len = serialized_len.saturating_add(added);
            inventory.jobs.push(snapshot);
        }
        inventory
    }
}

#[cfg(test)]
mod retained_resilience_tests {
    use super::*;

    #[test]
    fn append_runner_stream_steady_state_avoids_per_batch_reallocation() {
        let mut stream = ShellJobStreamSnapshot {
            first_retained_line: 1,
            next_line: 1,
            total_bytes: Some(0),
            ..Default::default()
        };
        let batch = "0123456789abcdef\n".repeat(3855); // ~65.5 KiB per batch
        assert!(batch.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
        // Warm up to steady-state 64 KiB window.
        append_runner_stream(&mut stream, Some(&batch));
        append_runner_stream(&mut stream, Some(&batch));
        let steady_cap = stream.tail.capacity();
        let steady_ptr = stream.tail.as_ptr();
        assert!(
            steady_cap <= JOB_SNAPSHOT_STREAM_MAX_BYTES * 2,
            "steady capacity {steady_cap} exceeded 2x ceiling"
        );
        for _ in 0..64 {
            append_runner_stream(&mut stream, Some(&batch));
            assert!(stream.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
            assert_eq!(
                stream.tail.capacity(),
                steady_cap,
                "steady-state stream append must not reallocate or shrink-thrash per batch"
            );
            assert_eq!(
                stream.tail.as_ptr(),
                steady_ptr,
                "steady-state stream tail allocation must be reused in place"
            );
            assert_eq!(
                stream.next_line,
                stream
                    .first_retained_line
                    .saturating_add(runner_retained_line_count(&stream.tail))
            );
        }
    }

    #[test]
    fn inventory_prioritizes_unacked_terminal_jobs_by_trimming_tails_instead_of_dropping_them() {
        let manager = JobManager::new(2);
        let now = chrono::Utc::now().timestamp();
        let big_tail = "x\n".repeat(JOB_SNAPSHOT_STREAM_MAX_BYTES / 2);

        // Insert 12 active jobs each carrying 64 KiB stdout + 64 KiB stderr
        // (~1.5 MiB total before trimming) plus an unacknowledged terminal job
        // whose terminal transition has not yet reached the Server.
        for i in 0..10 {
            let id = format!("active-heavy-{i}");
            let mut snap = test_job_snapshot(&id);
            snap.stdout.tail = big_tail.clone();
            snap.stdout.next_line = 1 + big_tail.lines().count();
            snap.stderr.tail = big_tail.clone();
            snap.stderr.next_line = 1 + big_tail.lines().count();
            lock_unpoison(&manager.jobs).insert(
                id,
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: snap,
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: true,
                    unacknowledged_terminal_seq: None,
                },
            );
        }

        let unacked_id = "unacked-terminal-job";
        let mut unacked_snap = test_job_snapshot(unacked_id);
        unacked_snap.status = "completed".to_string();
        unacked_snap.exit_code = Some(0);
        unacked_snap.ended_at = Some(now);
        unacked_snap.update_seq = 5;
        unacked_snap.stdout.tail = big_tail.clone();
        unacked_snap.stdout.next_line = 1 + big_tail.lines().count();
        unacked_snap.stderr.tail = big_tail;
        unacked_snap.stderr.next_line = 1 + unacked_snap.stderr.tail.lines().count();
        lock_unpoison(&manager.jobs).insert(
            unacked_id.to_string(),
            RunningJob {
                client_id: "client-1".to_string(),
                runner_instance_id: "runner-1".to_string(),
                snapshot: unacked_snap.clone(),
                child: None,
                stop_requested: Arc::new(AtomicBool::new(false)),
                slot_reserved: false,
                unacknowledged_terminal_seq: Some(5),
            },
        );
        lock_unpoison(&manager.pending_job_updates)
            .entry(unacked_id.to_string())
            .or_default()
            .enqueue(
                PendingJobUpdateDelivery {
                    update_seq: 5,
                    status: "completed".to_string(),
                    exit_code: Some(0),
                    duration_ms: Some(12),
                    error: None,
                    command_execution_state: None,
                    activity: None,
                    finished: true,
                    liveness_only: false,
                },
                true,
            );

        let inventory = manager.inventory();
        let encoded = serde_json::to_vec(&inventory).unwrap();
        assert!(
            encoded.len() <= JOB_INVENTORY_MAX_SERIALIZED_BYTES,
            "inventory must still fit serialized budget: {}",
            encoded.len()
        );
        let found = inventory
            .jobs
            .iter()
            .find(|s| s.job_id == unacked_id)
            .expect("unacknowledged terminal job must not be omitted from register inventory");
        assert_eq!(found.status, "completed");
        assert_eq!(found.exit_code, Some(0));
        assert_eq!(found.update_seq, 5);
    }

    #[test]
    fn inventory_enforces_hard_serialized_cap_when_priority_terminal_metadata_exceeds_budget() {
        let manager = JobManager::new(1);
        let now = chrono::Utc::now().timestamp();
        for i in 0..20 {
            let id = format!("priority-meta-{i:02}");
            let mut snap = test_job_snapshot(&id);
            snap.status = "completed".to_string();
            snap.exit_code = Some(0);
            snap.ended_at = Some(now - 100 + i as i64);
            snap.update_seq = 2;
            lock_unpoison(&manager.jobs).insert(
                id,
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: snap,
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: false,
                    unacknowledged_terminal_seq: Some(2),
                },
            );
        }

        // Tight serialized byte budget forces eviction of oldest priority
        // terminal metadata so `register` never exceeds the server cap.
        let tight_budget = 2500;
        let inv = manager.build_inventory_within_budget(tight_budget);
        let encoded = serde_json::to_vec(&inv).unwrap();
        assert!(
            encoded.len() <= tight_budget,
            "inventory must stay within hard serialized budget {tight_budget}, got {}",
            encoded.len()
        );
        assert!(
            !inv.jobs.is_empty(),
            "newest priority terminal jobs should still fit"
        );
        assert_eq!(
            inv.jobs[0].job_id, "priority-meta-19",
            "newest priority terminal job must be retained first"
        );
    }
}
