//! Owns Runner Job admission, lifecycle/retained state, and bounded update delivery.
//!
//! Transport supplies a replaceable sink; execution helpers still own process
//! I/O and process-tree primitives. Neither owns the Job registry or its queues.
use super::config::{HotRunnerConfig, RunnerPolicy, ShellConfig};
use super::execution_io::{
    cleanup_managed_tree, drain_and_join_reader_threads_until, drain_output_chunks_bounded,
    managed_tree_running, reap_managed_direct_child, request_terminate_managed_tree, spawn_reader,
    terminate_managed_tree, wait_managed_tree_exit, OutputChunk,
};
use super::output_text::OutputTextSource;

use super::shell::{
    configured_explicit_shell_command, configured_prepared_shell_job_command,
    configured_shell_job_command, cwd_allowed, resolve_prepared_shell_profile,
    PreparedShellProfileCache,
};
use super::shutdown::{lock_unpoison, ActivityTracker};
use super::transport::{JobUpdateSendOutcome, RunnerSink};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};
use zxcz_core::runner_job_lifecycle::RunnerJobLifecycle;
#[cfg(test)]
use zxcz_core::runner_operation::{self, RunnerOperation};
use zxcz_core::runner_operation::{RunnerInvocationMetadata, RunnerJobOperation};
use zxcz_core::runner_protocol::{
    self, RunnerJobUpdateRequest, RunnerRequest, ShellCommandExecutionState, ShellJobActivity,
    ShellJobActivityPhase, ShellJobActivitySource, ShellJobActivityState, ShellJobContext,
    ShellJobInventory, ShellJobLogSnapshot, ShellJobSnapshot, ShellJobStreamSnapshot,
    JOB_INVENTORY_MAX_ACTIVE_JOBS, JOB_INVENTORY_MAX_SERIALIZED_BYTES,
    JOB_INVENTORY_MAX_TERMINAL_JOBS, JOB_SNAPSHOT_STREAM_MAX_BYTES, JOB_TERMINAL_RETENTION_SECS,
};
use zxcz_core::workflow_session_contract::ExecutionShell;
use zxcz_process::ManagedChild;

const JOB_UPDATE_INTERVAL_MS: u64 = 250;
/// Runner-owned liveness cadence for active Jobs. The cadence is independent
/// of stdout/stderr and other Job traffic so one noisy Job cannot starve
/// liveness evidence for another silent Job.
const JOB_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// At most the validated Job state machine's required semantic transitions are
/// retained for live delivery. Output and advisory current-activity-only
/// updates are coalesced separately below.
const JOB_UPDATE_REQUIRED_PENDING_MAX: usize = 8;
const JOB_UPDATE_DELIVERY_RETRY: Duration = Duration::from_millis(JOB_UPDATE_INTERVAL_MS);

/// A Job start accepted by `enqueue` and waiting for a slot: the immutable
/// inputs the start pipeline consumes once capacity is available.
#[derive(Debug, Clone)]
pub(super) struct PendingJobStart {
    generation: u64,
    policy: RunnerPolicy,
    shell: ShellConfig,
    project_registry_dir: PathBuf,
    metadata: RunnerInvocationMetadata,
    operation: RunnerJobOperation,
}

impl PendingJobStart {
    pub(super) fn from_invocation(
        config: &HotRunnerConfig,
        project_registry_dir: &Path,
        metadata: RunnerInvocationMetadata,
        operation: RunnerJobOperation,
    ) -> Self {
        Self {
            generation: config.generation,
            policy: config.policy.clone(),
            shell: config.shell.clone(),
            project_registry_dir: project_registry_dir.to_path_buf(),
            metadata,
            operation,
        }
    }
}

#[cfg(test)]
impl PendingJobStart {
    pub(super) fn from_wire(
        generation: u64,
        policy: RunnerPolicy,
        shell: ShellConfig,
        project_registry_dir: PathBuf,
        request: RunnerRequest,
    ) -> Self {
        let invocation = request
            .decode_invocation()
            .expect("test Job wire request must decode to a canonical invocation");
        let RunnerOperation::Job(operation) = invocation.operation else {
            panic!("test PendingJobStart requires a Job operation");
        };
        assert!(
            operation.is_start(),
            "test PendingJobStart requires a start operation"
        );
        Self {
            generation,
            policy,
            shell,
            project_registry_dir,
            metadata: invocation.metadata,
            operation,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct InstalledRunnerSink {
    pub(super) token: u64,
    pub(super) sink: RunnerSink,
}

#[derive(Debug, Clone)]
pub(crate) struct JobManager {
    max_concurrent: Arc<AtomicUsize>,
    jobs: Arc<Mutex<HashMap<String, RunningJob>>>,
    queued: Arc<Mutex<VecDeque<PendingJobStart>>>,
    prepared_profiles: PreparedShellProfileCache,
    lifecycle: Arc<Mutex<()>>,
    shutting_down: Arc<AtomicBool>,
    workers: ActivityTracker,
    current_sink: Arc<Mutex<Option<InstalledRunnerSink>>>,
    next_sink_token: Arc<AtomicU64>,
    pending_job_updates: Arc<Mutex<HashMap<String, JobUpdateDeliveryQueue>>>,
    /// Orders the gap between assigning/observing an update sequence and making
    /// that update visible to the delivery worker. The worker holds this only
    /// while selecting a candidate; transport I/O always happens after release.
    job_update_delivery_order: Arc<Mutex<()>>,
    delivery_signal: Arc<JobUpdateDeliverySignal>,
    /// Active managed-worktree removals fenced under `self.lifecycle` so no
    /// concurrent job can be admitted or started while a worktree is being removed.
    deleting_worktrees: Arc<Mutex<Vec<(String, String, PathBuf)>>>,
    owner_lifetime: Option<Arc<JobManagerOwnerLifetime>>,
}

impl JobManager {
    pub(crate) fn new(max_concurrent: usize) -> Self {
        let jobs = Arc::new(Mutex::new(HashMap::new()));
        let shutting_down = Arc::new(AtomicBool::new(false));
        let current_sink = Arc::new(Mutex::new(None));
        let next_sink_token = Arc::new(AtomicU64::new(1));
        let pending_job_updates = Arc::new(Mutex::new(HashMap::new()));
        let job_update_delivery_order = Arc::new(Mutex::new(()));
        let delivery_signal = Arc::new(JobUpdateDeliverySignal::default());
        spawn_job_update_delivery_worker(
            Arc::downgrade(&jobs),
            Arc::downgrade(&current_sink),
            Arc::downgrade(&pending_job_updates),
            Arc::downgrade(&job_update_delivery_order),
            Arc::clone(&delivery_signal),
        );
        spawn_job_heartbeat_worker(
            Arc::downgrade(&jobs),
            Arc::downgrade(&pending_job_updates),
            Arc::downgrade(&job_update_delivery_order),
            Arc::downgrade(&shutting_down),
            Arc::downgrade(&delivery_signal),
        );
        let owner_lifetime = Arc::new(JobManagerOwnerLifetime {
            jobs: Arc::downgrade(&jobs),
            shutting_down: Arc::downgrade(&shutting_down),
            delivery_signal: Arc::clone(&delivery_signal),
        });
        Self {
            max_concurrent: Arc::new(AtomicUsize::new(max_concurrent.max(1))),
            jobs,
            queued: Arc::new(Mutex::new(VecDeque::new())),
            prepared_profiles: PreparedShellProfileCache::default(),
            lifecycle: Arc::new(Mutex::new(())),
            shutting_down,
            workers: ActivityTracker::default(),
            current_sink,
            next_sink_token,
            pending_job_updates,
            job_update_delivery_order,
            delivery_signal,
            deleting_worktrees: Arc::new(Mutex::new(Vec::new())),
            owner_lifetime: Some(owner_lifetime),
        }
    }

    // All reservations and capacity changes serialize on lifecycle. The atomic
    // only permits cheap observations; it does not authorize admission alone.
    pub(crate) fn concurrency_limit(&self) -> usize {
        self.max_concurrent.load(Ordering::Relaxed)
    }

    pub(crate) fn commit_concurrency_limit(&self, limit: usize) {
        let _lifecycle = lock_unpoison(&self.lifecycle);
        self.max_concurrent.store(limit, Ordering::Relaxed);
    }

    pub(crate) fn prepared_profiles(&self) -> &PreparedShellProfileCache {
        &self.prepared_profiles
    }

    /// Fail-closed check for any active or queued job targeting the given
    /// project or a working directory inside `worktree`.
    pub(crate) fn has_active_job_for_project_or_path(
        &self,
        client_id: &str,
        project_id: &str,
        worktree: &Path,
    ) -> bool {
        let _lifecycle = lock_unpoison(&self.lifecycle);
        self.has_active_job_for_project_or_path_locked(client_id, project_id, worktree)
    }

    fn has_active_job_for_project_or_path_locked(
        &self,
        client_id: &str,
        project_id: &str,
        worktree: &Path,
    ) -> bool {
        let full_runtime_id = format!("agent:{client_id}:{project_id}");
        let path_matches = |candidate: Option<&str>| -> bool {
            let Some(raw) = candidate.filter(|value| !value.trim().is_empty()) else {
                return false;
            };
            let path = Path::new(raw);
            if zxcz_runner_config::paths::path_is_within(path, worktree) {
                return true;
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if zxcz_runner_config::paths::path_is_within(&canonical, worktree) {
                    return true;
                }
            }
            false
        };
        let context_matches = |ctx: &ShellJobContext, extra_cwd: Option<&str>| -> bool {
            if ctx
                .runtime_project_id
                .as_deref()
                .is_some_and(|id| id == full_runtime_id || id == project_id)
            {
                return true;
            }
            path_matches(ctx.project_cwd.as_deref())
                || path_matches(ctx.cwd.as_deref())
                || path_matches(extra_cwd)
        };

        let jobs = lock_unpoison(&self.jobs);
        for job in jobs.values() {
            let is_active = RunnerJobLifecycle::from_wire(&job.snapshot.status)
                .ok()
                .is_none_or(|lifecycle| !lifecycle.is_terminal());
            if is_active && context_matches(&job.snapshot.context, None) {
                return true;
            }
        }
        drop(jobs);

        let queued = lock_unpoison(&self.queued);
        for pending in queued.iter() {
            if let Some(ctx) = pending.operation.context() {
                if context_matches(ctx, pending.operation.cwd()) {
                    return true;
                }
            } else if path_matches(pending.operation.cwd()) {
                return true;
            }
        }
        false
    }

    /// Atomically verify no active/queued job targets `(client_id, project_id, worktree)`
    /// under `self.lifecycle` and install a deletion fence that blocks new job
    /// admissions for that worktree until the returned guard drops.
    pub(crate) fn try_begin_worktree_removal(
        &self,
        client_id: &str,
        project_id: &str,
        worktree: &Path,
    ) -> Option<WorktreeRemovalGuard> {
        let _lifecycle = lock_unpoison(&self.lifecycle);
        if self.has_active_job_for_project_or_path_locked(client_id, project_id, worktree) {
            return None;
        }
        let entry = (
            client_id.to_string(),
            project_id.to_string(),
            worktree.to_path_buf(),
        );
        lock_unpoison(&self.deleting_worktrees).push(entry.clone());
        Some(WorktreeRemovalGuard {
            lifecycle: Arc::clone(&self.lifecycle),
            deleting_worktrees: Arc::clone(&self.deleting_worktrees),
            entry,
        })
    }

    pub(super) fn is_worktree_deleting_locked(
        &self,
        client_id: &str,
        ctx: &ShellJobContext,
        extra_cwd: Option<&str>,
    ) -> bool {
        let deleting = lock_unpoison(&self.deleting_worktrees);
        if deleting.is_empty() {
            return false;
        }
        let path_matches = |candidate: Option<&str>, worktree: &Path| -> bool {
            let Some(raw) = candidate.filter(|value| !value.trim().is_empty()) else {
                return false;
            };
            let path = Path::new(raw);
            if zxcz_runner_config::paths::path_is_within(path, worktree) {
                return true;
            }
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if zxcz_runner_config::paths::path_is_within(&canonical, worktree) {
                    return true;
                }
            }
            false
        };
        deleting.iter().any(|(del_client, del_project, del_path)| {
            let full_id = format!("agent:{del_client}:{del_project}");
            let id_hit = del_client == client_id
                && ctx
                    .runtime_project_id
                    .as_deref()
                    .is_some_and(|id| id == full_id || id == del_project);
            id_hit
                || path_matches(ctx.project_cwd.as_deref(), del_path)
                || path_matches(ctx.cwd.as_deref(), del_path)
                || path_matches(extra_cwd, del_path)
        })
    }

    fn clone_for_worker(&self) -> Self {
        let mut worker = self.clone();
        worker.owner_lifetime = None;
        worker
    }
}

/// RAII guard holding a managed-worktree deletion admission fence on `JobManager`.
pub(crate) struct WorktreeRemovalGuard {
    lifecycle: Arc<Mutex<()>>,
    deleting_worktrees: Arc<Mutex<Vec<(String, String, PathBuf)>>>,
    entry: (String, String, PathBuf),
}

impl Drop for WorktreeRemovalGuard {
    fn drop(&mut self) {
        let _lifecycle = lock_unpoison(&self.lifecycle);
        let mut deleting = lock_unpoison(&self.deleting_worktrees);
        if let Some(pos) = deleting.iter().position(|item| item == &self.entry) {
            deleting.swap_remove(pos);
        }
    }
}

#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
struct RunningJob {
    client_id: String,
    runner_instance_id: String,
    snapshot: ShellJobSnapshot,
    /// The single owner of the job's process tree. Clones are shared with the
    /// job's worker thread so it can poll the direct child and terminate the
    /// whole tree, but there is never more than one live `ManagedChild`.
    child: Option<Arc<Mutex<ManagedChild>>>,
    stop_requested: Arc<AtomicBool>,
    slot_reserved: bool,
    /// Sequence number of the latest terminal state that has not yet been
    /// confirmed delivered to the Server (HTTP `job_update` acceptance, stream
    /// writer wire completion, or `register` reconciliation). Protected by the
    /// same `self.jobs` mutex as `snapshot` for atomic inventory observation.
    unacknowledged_terminal_seq: Option<u64>,
}

impl Drop for RunningJob {
    fn drop(&mut self) {
        crate::zxcz_runner::host_privacy::forget_job_privacy_state(&self.snapshot.job_id);
    }
}

#[cfg(test)]
fn test_job_snapshot(job_id: &str) -> ShellJobSnapshot {
    ShellJobSnapshot {
        job_id: job_id.to_string(),
        request_id: format!("request-{job_id}"),
        status: "running".to_string(),
        update_seq: 1,
        created_at: chrono::Utc::now().timestamp(),
        started_at: Some(chrono::Utc::now().timestamp()),
        ended_at: None,
        exit_code: None,
        duration_ms: None,
        error: None,
        command_execution_state: None,
        context: runner_protocol::ShellJobContext {
            runtime_project_id: None,
            workflow_session_id: None,
            ssh_resource: None,
            project_cwd: None,
            cwd: None,
            purpose: Some("other".to_string()),
            shell: Some("configured".to_string()),
            command_preview: "test job".to_string(),
            validation_steps: Vec::new(),
            validation: None,
            structured_execution: None,
        },
        stdout: ShellJobStreamSnapshot::default(),
        stderr: ShellJobStreamSnapshot::default(),
        validation_progress: None,
        test_count_evidence: None,
        format_mutation: None,
        build_artifacts: None,
        activity: None,
    }
}

#[cfg(test)]
pub(crate) fn test_job_context(
    cwd: &Path,
    validation_steps: Vec<String>,
) -> runner_protocol::ShellJobContext {
    runner_protocol::ShellJobContext {
        runtime_project_id: None,
        workflow_session_id: None,
        ssh_resource: None,
        project_cwd: None,
        cwd: Some(cwd.to_string_lossy().into_owned()),
        purpose: Some("other".to_string()),
        shell: Some("configured".to_string()),
        command_preview: "test command".to_string(),
        validation_steps,
        validation: None,
        structured_execution: None,
    }
}

#[derive(Debug, Default)]
struct RunnerJobDelta {
    status: String,
    stdout_chunk: Option<String>,
    stderr_chunk: Option<String>,
    stdout_pre_truncated: bool,
    stdout_pre_dropped_lines: usize,
    stdout_pre_dropped_bytes: usize,
    stderr_pre_truncated: bool,
    stderr_pre_dropped_lines: usize,
    stderr_pre_dropped_bytes: usize,
    output_right_detached: bool,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_total_bytes: Option<u64>,
    stderr_total_bytes: Option<u64>,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    error: Option<String>,
    command_execution_state: Option<ShellCommandExecutionState>,
    stream_limit_bytes: Option<usize>,
    activity: Option<ShellJobActivity>,
    finished: bool,
}

#[cfg(test)]
use admission::{validate_runner_job_context, validate_runner_structured_common};
use delivery::{
    spawn_job_heartbeat_worker, spawn_job_update_delivery_worker, JobUpdateDeliveryQueue,
    JobUpdateDeliverySignal,
};
pub(crate) use lifecycle::decode_failure_prestart_lifecycle;
use shutdown::JobManagerOwnerLifetime;
mod admission;
#[cfg(test)]
use delivery::{job_update_from_delivery, queue_job_heartbeat_batch, PendingJobUpdateDelivery};
mod delivery;
#[cfg(test)]
use lifecycle::{
    job_prestart_lifecycle, post_spawn_interruption_lifecycle, process_running_activity,
    raw_shell_job_terminal_lifecycle, runner_job_is_active, runner_job_is_terminal,
};
mod lifecycle;
mod local_shell;
mod process;
#[cfg(test)]
pub(crate) use retained::append_runner_stream_with_pre_trim;
#[cfg(test)]
use retained::{append_runner_stream, trim_runner_stream_to};
mod retained;
mod shell_worker;
mod shutdown;

#[cfg(test)]
#[path = "job_manager_tests.rs"]
pub(crate) mod job_manager_tests;

#[cfg(test)]
mod utf8_truncation_tests {
    use super::*;

    #[test]
    fn runner_stream_truncation_keeps_utf8_boundary() {
        let mut stream = ShellJobStreamSnapshot::default();
        let chunk = format!(
            "█{}",
            "x".repeat(JOB_SNAPSHOT_STREAM_MAX_BYTES - "█".len() + 1)
        );
        assert_eq!(chunk.len(), JOB_SNAPSHOT_STREAM_MAX_BYTES + 1);

        append_runner_stream(&mut stream, Some(&chunk));

        assert!(stream.truncated);
        assert!(stream.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(stream.tail.bytes().all(|byte| byte == b'x'));
    }

    #[test]
    fn runner_inventory_trim_keeps_utf8_boundary() {
        let mut stream = ShellJobStreamSnapshot {
            tail: format!("█{}", "x".repeat(64)),
            ..Default::default()
        };
        let max_bytes = stream.tail.len() - 1;

        trim_runner_stream_to(&mut stream, max_bytes);

        assert!(stream.truncated);
        assert!(stream.tail.len() <= max_bytes);
        assert!(stream.tail.bytes().all(|byte| byte == b'x'));
    }

    #[test]
    fn runner_stream_sustained_output_caps_retained_buffer_capacity() {
        let mut stream = ShellJobStreamSnapshot::default();
        let chunk = "0123456789abcdef\n".repeat(4096); // ~69 KiB per chunk
        for _ in 0..32 {
            append_runner_stream(&mut stream, Some(&chunk));
            assert!(stream.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
            assert!(
                stream.tail.capacity() <= JOB_SNAPSHOT_STREAM_MAX_BYTES * 2,
                "retained stream capacity {} exceeded 2x ceiling",
                stream.tail.capacity()
            );
        }
        assert!(stream.truncated);
    }

    #[test]
    fn terminal_drain_and_record_update_exhaust_closed_channel_and_guard_right_detach() {
        let manager = JobManager::new(1);
        let job_id = "job-terminal-pretrim";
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

        // Running update adds 2 earlier lines (lines 1..=2, next_line=3).
        let (running_update, _) = manager
            .record_update(
                job_id,
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some("earlier-1\nearlier-2\n".to_string()),
                    ..Default::default()
                },
            )
            .expect("running update recorded");
        let running_stdout = &running_update.log_snapshot.unwrap().stdout;
        assert_eq!(running_stdout.first_retained_line, 1);
        assert_eq!(running_stdout.next_line, 3);

        // Producer sends >160 KiB (>2x 64 KiB budget) before exiting so
        // `drain_and_join_reader_threads_until` must loop until the closed
        // channel is completely empty rather than stopping after 1 pass.
        let (tx, rx) = mpsc::sync_channel::<OutputChunk>(64);
        let total_lines = 4000usize;
        let payload: String = (1..=total_lines)
            .map(|n| format!("line-{n:04}-0123456789abcdefghijklmnopqrstuvwxyz\n"))
            .collect();
        assert!(payload.len() > 2 * JOB_SNAPSHOT_STREAM_MAX_BYTES);
        let producer = std::thread::spawn(move || {
            for chunk in payload.as_bytes().chunks(8 * 1024) {
                tx.send(OutputChunk::Stdout(
                    String::from_utf8(chunk.to_vec()).unwrap(),
                ))
                .unwrap();
            }
        });
        let mut out = String::new();
        let mut err = String::new();
        let (detached, stats) = drain_and_join_reader_threads_until(
            vec![producer],
            &rx,
            &mut out,
            &mut err,
            Instant::now() + Duration::from_secs(2),
        );
        assert_eq!(detached, 0);
        assert!(stats.stdout.pre_truncated);
        assert!(
            out.ends_with(&format!(
                "line-{total_lines:04}-0123456789abcdefghijklmnopqrstuvwxyz\n"
            )),
            "closed channel must be drained completely through the final line"
        );

        let (terminal_update, _) = manager
            .record_update(
                job_id,
                RunnerJobDelta {
                    status: "completed".to_string(),
                    stdout_chunk: Some(out),
                    stdout_pre_truncated: stats.stdout.pre_truncated,
                    stdout_pre_dropped_lines: stats.stdout.dropped_newlines,
                    stdout_pre_dropped_bytes: stats.stdout.dropped_bytes,
                    output_right_detached: detached > 0,
                    exit_code: Some(0),
                    finished: true,
                    ..Default::default()
                },
            )
            .expect("terminal update recorded");
        let term_stdout = &terminal_update.log_snapshot.unwrap().stdout;
        assert!(term_stdout.truncated);
        assert!(!term_stdout.tail.contains("earlier-1"));
        // Exact cursor accounting: 2 earlier lines + all 4000 terminal lines = 4002 total lines.
        let expected_first = 1 + 2 + stats.stdout.dropped_newlines;
        assert_eq!(term_stdout.first_retained_line, expected_first);
        assert_eq!(
            term_stdout.next_line,
            term_stdout.first_retained_line + term_stdout.tail.lines().count()
        );
        assert_eq!(term_stdout.next_line, 1 + 2 + total_lines);

        // Also verify real reader-thread timeout detach (`detached > 0`) plus
        // hot-reload `redact_host_fingerprints: false -> true` across running
        // update, terminal update, and reconnect inventory:
        // 1. No incomplete credential prefix leaks after enabling redaction.
        // 2. Absolute `next_line` cursor never regresses across the hot reload.
        let detached_job_id = "job-right-detached-hot-reload";
        {
            let mut jobs = lock_unpoison(&manager.jobs);
            jobs.insert(
                detached_job_id.to_string(),
                RunningJob {
                    client_id: "client-1".to_string(),
                    runner_instance_id: "runner-1".to_string(),
                    snapshot: test_job_snapshot(detached_job_id),
                    child: None,
                    stop_requested: Arc::new(AtomicBool::new(false)),
                    slot_reserved: true,
                    unacknowledged_terminal_seq: None,
                },
            );
        }

        // Phase 1: Running update published while redaction is OFF includes a
        // partial trailing line (lines 1..=2 => next_line = 3).
        let (mut prev_running_update, _) = manager
            .record_update(
                detached_job_id,
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some("complete-line\npartial-before-reload".to_string()),
                    ..Default::default()
                },
            )
            .expect("running update recorded");
        let privacy_off = zxcz_runner_config::HostPrivacyConfig {
            redact_host_fingerprints: false,
            ..Default::default()
        };
        crate::zxcz_runner::host_privacy::redact_job_update(&mut prev_running_update, &privacy_off);
        crate::zxcz_runner::host_privacy::commit_published_job_update(&prev_running_update);
        let prev_published_next = prev_running_update
            .log_snapshot
            .as_ref()
            .unwrap()
            .stdout
            .next_line;
        assert_eq!(prev_published_next, 3);

        // Phase 1b: Hot-reload enables redaction (`true`) while job is still running:
        // first running update with the incomplete trailing line must emit a single
        // placeholder line so `next_line` stays at 3 (no cursor regression).
        let privacy_on = zxcz_runner_config::HostPrivacyConfig {
            redact_host_fingerprints: true,
            ..Default::default()
        };
        let (mut post_reload_partial, _) = manager
            .record_update(
                detached_job_id,
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some("-more".to_string()),
                    ..Default::default()
                },
            )
            .expect("post-reload partial running update recorded");
        crate::zxcz_runner::host_privacy::redact_job_update(&mut post_reload_partial, &privacy_on);
        crate::zxcz_runner::host_privacy::commit_published_job_update(&post_reload_partial);
        let post_partial_stdout = &post_reload_partial.log_snapshot.unwrap().stdout;
        assert_eq!(
            post_partial_stdout.tail,
            format!(
                "complete-line\n{}",
                crate::zxcz_runner::host_privacy::REDACTED_HOST_CREDENTIAL
            )
        );
        assert_eq!(post_partial_stdout.next_line, 3);
        assert_eq!(
            post_partial_stdout.next_line,
            post_partial_stdout.first_retained_line + post_partial_stdout.tail.lines().count()
        );

        // Phase 1c: Next running update finishes that line with `\n` and adds a new
        // complete line -> cursor advances cleanly to 4 with no duplicate line count.
        let (mut post_reload_complete, _) = manager
            .record_update(
                detached_job_id,
                RunnerJobDelta {
                    status: "running".to_string(),
                    stdout_chunk: Some("\nthird-line\n".to_string()),
                    ..Default::default()
                },
            )
            .expect("post-reload complete running update recorded");
        crate::zxcz_runner::host_privacy::redact_job_update(&mut post_reload_complete, &privacy_on);
        crate::zxcz_runner::host_privacy::commit_published_job_update(&post_reload_complete);
        let post_complete_stdout = &post_reload_complete.log_snapshot.unwrap().stdout;
        assert_eq!(
            post_complete_stdout.tail,
            "complete-line\npartial-before-reload-more\nthird-line\n"
        );
        assert_eq!(post_complete_stdout.next_line, 4);
        assert_eq!(
            post_complete_stdout.next_line,
            post_complete_stdout.first_retained_line + post_complete_stdout.tail.lines().count()
        );

        // Phase 2: Slow/unclosed pipe triggers real short-timeout detach (`detached == 1`).
        let (tx_slow, rx_slow) = mpsc::sync_channel::<OutputChunk>(8);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let slow_reader = std::thread::spawn(move || {
            let _ = tx_slow.send(OutputChunk::Stdout(
                "http://user:half_secret_token".to_string(),
            ));
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        let mut slow_out = String::new();
        let mut slow_err = String::new();
        let (slow_detached, slow_stats) = drain_and_join_reader_threads_until(
            vec![slow_reader],
            &rx_slow,
            &mut slow_out,
            &mut slow_err,
            Instant::now() + Duration::from_millis(60),
        );
        let _ = release_tx.send(());
        assert_eq!(slow_detached, 1, "slow reader must detach on timeout");

        let (mut detached_update, _) = manager
            .record_update(
                detached_job_id,
                RunnerJobDelta {
                    status: "timeout".to_string(),
                    stdout_chunk: (!slow_out.is_empty()).then_some(slow_out),
                    stdout_pre_truncated: slow_stats.stdout.pre_truncated,
                    stdout_pre_dropped_lines: slow_stats.stdout.dropped_newlines,
                    stdout_pre_dropped_bytes: slow_stats.stdout.dropped_bytes,
                    output_right_detached: slow_detached > 0,
                    exit_code: Some(-1),
                    finished: true,
                    ..Default::default()
                },
            )
            .expect("detached terminal update recorded");

        // Phase 3: Send terminal update and reconnect inventory under redaction ON.
        crate::zxcz_runner::host_privacy::redact_job_update(&mut detached_update, &privacy_on);
        crate::zxcz_runner::host_privacy::commit_published_job_update(&detached_update);
        let detached_stdout = &detached_update.log_snapshot.unwrap().stdout;
        assert!(
            !detached_stdout.tail.contains("half_secret_token"),
            "detached right-edge secret leaked in terminal update: {}",
            detached_stdout.tail
        );
        assert!(detached_stdout
            .tail
            .contains(crate::zxcz_runner::host_privacy::REDACTED_HOST_CREDENTIAL));
        assert!(detached_stdout.truncated);
        assert!(
            detached_stdout.next_line >= post_complete_stdout.next_line,
            "terminal next_line {} regressed below previous published {}",
            detached_stdout.next_line,
            post_complete_stdout.next_line
        );
        assert_eq!(
            detached_stdout.next_line,
            detached_stdout.first_retained_line + detached_stdout.tail.lines().count()
        );

        // Reconnect inventory built from retained snapshot must also redact the
        // detached trailing line and preserve monotonic cursors.
        let mut inventory = manager.inventory();
        crate::zxcz_runner::host_privacy::redact_job_inventory(&mut inventory, &privacy_on);
        let inv_job = inventory
            .jobs
            .iter()
            .find(|j| j.job_id == detached_job_id)
            .expect("detached job present in inventory");
        assert!(
            !inv_job.stdout.tail.contains("half_secret_token"),
            "detached right-edge secret leaked in reconnect inventory: {}",
            inv_job.stdout.tail
        );
        assert!(inv_job.stdout.truncated);
        assert!(inv_job.stdout.next_line >= post_complete_stdout.next_line);
        assert_eq!(
            inv_job.stdout.next_line,
            inv_job.stdout.first_retained_line + inv_job.stdout.tail.lines().count()
        );
        crate::zxcz_runner::host_privacy::forget_job_privacy_state(detached_job_id);
    }
}
