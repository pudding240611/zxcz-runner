//! Local Shell spawn fences and process I/O execution.

use super::lifecycle::{
    post_spawn_interruption_delta, post_spawn_interruption_reason, process_running_activity,
    raw_shell_job_terminal_lifecycle,
};
use super::*;

const LOCAL_SHELL_FAST_POLL_WINDOW: Duration = Duration::from_millis(750);

fn local_shell_poll_interval(step_elapsed: Duration) -> Duration {
    if step_elapsed < Duration::from_millis(15) {
        Duration::from_millis(1)
    } else if step_elapsed < Duration::from_millis(75) {
        Duration::from_millis(3)
    } else if step_elapsed < Duration::from_millis(250) {
        Duration::from_millis(10)
    } else if step_elapsed < LOCAL_SHELL_FAST_POLL_WINDOW {
        Duration::from_millis(25)
    } else {
        Duration::from_millis(JOB_UPDATE_INTERVAL_MS)
    }
}

#[cfg(test)]
mod fast_poll_tests {
    use super::*;

    #[test]
    fn short_shell_steps_poll_quickly_and_long_steps_keep_the_existing_cadence() {
        assert_eq!(JOB_UPDATE_INTERVAL_MS, 250);
        for (elapsed_ms, expected_ms) in [
            (0, 1),
            (14, 1),
            (15, 3),
            (74, 3),
            (75, 10),
            (249, 10),
            (250, 25),
            (749, 25),
            (750, JOB_UPDATE_INTERVAL_MS),
            (60_000, JOB_UPDATE_INTERVAL_MS),
        ] {
            assert_eq!(
                local_shell_poll_interval(Duration::from_millis(elapsed_ms)),
                Duration::from_millis(expected_ms),
                "elapsed_ms={elapsed_ms}"
            );
        }
    }

    #[test]
    fn bounded_drain_caps_single_pass_so_flooding_cannot_livelock_or_oom() {
        let (tx, rx) = mpsc::sync_channel::<OutputChunk>(64);
        for _ in 0..64 {
            tx.send(OutputChunk::Stdout("x".repeat(4096))).unwrap();
        }
        let mut out = String::new();
        let mut err = String::new();
        let saturated =
            drain_output_chunks_bounded(&rx, &mut out, &mut err, 64, JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(saturated, "drain must yield once byte cap is reached");
        assert_eq!(out.len(), JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(err.is_empty());
        assert!(rx.try_recv().is_ok());
    }
}

/// A fully prepared local Shell plan, before any child is spawned.
pub(super) struct PreparedShellJob {
    pub(super) job_id: String,
    pub(super) operation: RunnerJobOperation,
    pub(super) policy: RunnerPolicy,
    pub(super) timeout_secs: u64,
    pub(super) command: std::process::Command,
    pub(super) prepared_profile: Option<Arc<crate::zxcz_runner::shell::PreparedShellProfile>>,
}

impl JobManager {
    pub(super) fn start_prepared_shell_job(&self, prepared: PreparedShellJob) {
        let PreparedShellJob {
            job_id,
            operation,
            policy,
            timeout_secs,
            mut command,
            prepared_profile,
        } = prepared;
        let stop_requested = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            if self.shutting_down.load(Ordering::SeqCst) {
                None
            } else {
                let mut jobs = lock_unpoison(&self.jobs);
                let Some(job) = jobs.get_mut(&job_id) else {
                    return;
                };
                job.slot_reserved = true;
                Some(Arc::clone(&job.stop_requested))
            }
        };
        let Some(stop_requested) = stop_requested else {
            self.shutdown_rejection(&operation);
            return;
        };
        if stop_requested.load(Ordering::SeqCst) {
            self.fail_job(&operation, "job stopped before start".to_string());
            return;
        }
        if self.shutting_down.load(Ordering::SeqCst) {
            self.shutdown_rejection(&operation);
            return;
        }
        let start = Instant::now();
        let mut writable_roots: Vec<PathBuf> = policy.allowed_roots.clone();
        if let Some(cwd) = command.get_current_dir() {
            if cwd.is_absolute() && !writable_roots.iter().any(|p| p == cwd) {
                writable_roots.push(cwd.to_path_buf());
            }
        }
        let spawn_options =
            match crate::zxcz_runner::host_privacy::active_job_spawn_options(&writable_roots) {
                Ok(opts) => opts,
                Err(e) => {
                    self.fail_job(
                        &operation,
                        format!("failed to prepare job sandbox isolation: {}", e),
                    );
                    return;
                }
            };
        let mut child = match ManagedChild::spawn_with_options(&mut command, spawn_options) {
            Ok(child) => child,
            Err(e) => {
                let error = prepared_profile
                    .as_ref()
                    .map(|profile_name| {
                        format!(
                            "failed to spawn shell profile '{}': {}",
                            profile_name.profile_name, e
                        )
                    })
                    .unwrap_or_else(|| format!("failed to spawn command: {}", e));
                self.fail_job(&operation, error);
                return;
            }
        };
        let stdout = child.child_mut().stdout.take();
        let stderr = child.child_mut().stderr.take();
        let child = Arc::new(Mutex::new(child));
        let post_spawn_rejection = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            let mut jobs = lock_unpoison(&self.jobs);
            let mut job = jobs.get_mut(&job_id);
            let rejection = post_spawn_interruption_reason(
                self.shutting_down.load(Ordering::SeqCst),
                stop_requested.load(Ordering::SeqCst),
                job.is_some(),
            );
            if rejection.is_none() {
                if let Some(job) = job.as_mut() {
                    job.child = Some(child.clone());
                }
            }
            rejection
        };
        if let Some(error) = post_spawn_rejection {
            // Stop/shutdown already fired before the child registered with the
            // Job record: terminate the process group immediately without
            // granting a 500ms natural-exit grace window.
            let _ = terminate_managed_tree(&child);
            let _ = wait_managed_tree_exit(&child, Instant::now() + Duration::from_millis(500));
            let _ = reap_managed_direct_child(&child, Instant::now() + Duration::from_millis(200));
            self.update_and_send(
                &job_id,
                post_spawn_interruption_delta(
                    &operation,
                    start.elapsed().as_millis() as u64,
                    error,
                ),
            );
            self.start_available_queued();
            return;
        }
        self.update_and_send(
            &job_id,
            RunnerJobDelta {
                status: "running".to_string(),
                activity: Some(process_running_activity()),
                ..Default::default()
            },
        );
        let manager = self.clone_for_worker();
        let worker_guard = self.workers.enter();
        std::thread::spawn(move || {
            let _worker_guard = worker_guard;
            let timeout_secs = timeout_secs.min(policy.max_timeout_secs).max(1);
            let step_poll_started = Instant::now();
            const OUTPUT_CHANNEL_CAPACITY: usize = 64;
            let (tx, rx) = mpsc::sync_channel::<OutputChunk>(OUTPUT_CHANNEL_CAPACITY);
            let mut readers = Vec::new();
            if let Some(stdout) = stdout {
                readers.push(spawn_reader(
                    stdout,
                    tx.clone(),
                    true,
                    OutputTextSource::LocalProcess,
                ));
            }
            if let Some(stderr) = stderr {
                readers.push(spawn_reader(
                    stderr,
                    tx.clone(),
                    false,
                    OutputTextSource::LocalProcess,
                ));
            }
            drop(tx);
            let final_status = loop {
                let mut out = String::new();
                let mut err = String::new();
                let drain_saturated = drain_output_chunks_bounded(
                    &rx,
                    &mut out,
                    &mut err,
                    OUTPUT_CHANNEL_CAPACITY,
                    JOB_SNAPSHOT_STREAM_MAX_BYTES,
                );
                if !out.is_empty() || !err.is_empty() {
                    manager.update_and_send(
                        &job_id,
                        RunnerJobDelta {
                            status: "running".to_string(),
                            stdout_chunk: (!out.is_empty()).then_some(out),
                            stderr_chunk: (!err.is_empty()).then_some(err),
                            ..Default::default()
                        },
                    );
                }
                let wait_result = {
                    let mut child = lock_unpoison(&child);
                    child.try_wait()
                };
                match wait_result {
                    Ok(Some(status)) => {
                        let stopped = stop_requested.load(Ordering::SeqCst);
                        break (
                            if stopped {
                                "stopped"
                            } else if status.success() {
                                "completed"
                            } else {
                                "failed"
                            }
                            .to_string(),
                            Some(status.code().unwrap_or(-1)),
                            if stopped {
                                Some("job stopped by request".to_string())
                            } else {
                                None
                            },
                        );
                    }
                    Ok(None) => {
                        if stop_requested.load(Ordering::SeqCst) {
                            let _ = terminate_managed_tree(&child);
                            break (
                                "stopped".to_string(),
                                Some(-1),
                                Some("job stopped by request".to_string()),
                            );
                        }
                        if start.elapsed() >= Duration::from_secs(timeout_secs) {
                            stop_requested.store(true, Ordering::SeqCst);
                            let _ = terminate_managed_tree(&child);
                            break (
                                "timeout".to_string(),
                                Some(-1),
                                Some(format!("job timed out after {} seconds", timeout_secs)),
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("zxcz-runner failed to wait job {job_id}: {e}");
                        break (
                            "failed".to_string(),
                            None,
                            Some(format!("failed to wait job: {e}")),
                        );
                    }
                }
                if !drain_saturated {
                    std::thread::sleep(local_shell_poll_interval(step_poll_started.elapsed()));
                }
            };
            cleanup_managed_tree(&child);
            let mut out = String::new();
            let mut err = String::new();
            let (detached_readers, drain_stats) = drain_and_join_reader_threads_until(
                readers,
                &rx,
                &mut out,
                &mut err,
                Instant::now() + Duration::from_secs(1),
            );
            let command_execution_state = Some(raw_shell_job_terminal_lifecycle(
                &final_status.0,
                final_status.1,
            ));
            manager.update_and_send(
                &job_id,
                RunnerJobDelta {
                    status: final_status.0,
                    stdout_chunk: (!out.is_empty()).then_some(out),
                    stderr_chunk: (!err.is_empty()).then_some(err),
                    stdout_pre_truncated: drain_stats.stdout.pre_truncated,
                    stdout_pre_dropped_lines: drain_stats.stdout.dropped_newlines,
                    stdout_pre_dropped_bytes: drain_stats.stdout.dropped_bytes,
                    stderr_pre_truncated: drain_stats.stderr.pre_truncated,
                    stderr_pre_dropped_lines: drain_stats.stderr.dropped_newlines,
                    stderr_pre_dropped_bytes: drain_stats.stderr.dropped_bytes,
                    output_right_detached: detached_readers > 0,
                    exit_code: final_status.1,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: final_status.2,
                    command_execution_state,
                    stream_limit_bytes: None,
                    activity: None,
                    finished: true,
                    ..Default::default()
                },
            );
            manager.start_available_queued();
        });
    }
}
