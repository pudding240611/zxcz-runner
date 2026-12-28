//! Owner lifetime, stop requests and one-deadline process-tree shutdown.

use super::delivery::JobUpdateDeliverySignal;
use super::lifecycle::{job_prestart_lifecycle, runner_job_is_active, runner_job_is_terminal};
use super::*;

#[derive(Debug)]
pub(super) struct JobManagerOwnerLifetime {
    pub(super) jobs: Weak<Mutex<HashMap<String, RunningJob>>>,
    pub(super) shutting_down: Weak<AtomicBool>,
    pub(super) delivery_signal: Arc<JobUpdateDeliverySignal>,
}

impl Drop for JobManagerOwnerLifetime {
    fn drop(&mut self) {
        self.delivery_signal.close();
        if let Some(shutting_down) = self.shutting_down.upgrade() {
            shutting_down.store(true, Ordering::SeqCst);
        }
        let Some(jobs) = self.jobs.upgrade() else {
            return;
        };
        let (targets, all_job_ids) = {
            let jobs = lock_unpoison(&jobs);
            let targets = jobs
                .values()
                .filter(|job| runner_job_is_active(&job.snapshot.status))
                .map(|job| (job.child.clone(), Arc::clone(&job.stop_requested)))
                .collect::<Vec<_>>();
            let all_job_ids = jobs.keys().cloned().collect::<Vec<_>>();
            (targets, all_job_ids)
        };
        for job_id in all_job_ids {
            crate::zxcz_runner::host_privacy::forget_job_privacy_state(&job_id);
        }
        for (child, stop_requested) in targets {
            stop_requested.store(true, Ordering::SeqCst);
            let Some(child) = child else {
                continue;
            };
            let mut child = match child.try_lock() {
                Ok(child) => child,
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            };
            let _ = child.terminate_tree();
        }
    }
}

#[derive(Clone)]
pub(super) struct JobShutdownTarget {
    pub(super) child: Arc<Mutex<ManagedChild>>,
}

pub(in crate::zxcz_runner) struct JobShutdownBatch {
    pub(super) targets: Vec<JobShutdownTarget>,
    pub(super) running: usize,
    pub(super) failures: usize,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::zxcz_runner) struct JobShutdownOutcome {
    pub(super) resources: usize,
    pub(super) timed_out: usize,
    pub(super) failures: usize,
}

impl JobShutdownBatch {
    pub(in crate::zxcz_runner) fn running(&self) -> usize {
        self.running
    }
    pub(in crate::zxcz_runner) fn failures(&self) -> usize {
        self.failures
    }
}
impl JobShutdownOutcome {
    pub(in crate::zxcz_runner) fn resources(&self) -> usize {
        self.resources
    }
    pub(in crate::zxcz_runner) fn timed_out(&self) -> usize {
        self.timed_out
    }
    pub(in crate::zxcz_runner) fn failures(&self) -> usize {
        self.failures
    }
}

pub(super) fn shutdown_target_running(target: &mut JobShutdownTarget) -> bool {
    if managed_tree_running(&target.child) {
        return true;
    }
    !reap_managed_direct_child(&target.child, Instant::now()).unwrap_or(false)
}

impl JobManager {
    pub(in crate::zxcz_runner) fn has_work(&self) -> bool {
        lock_unpoison(&self.jobs)
            .values()
            .any(|job| runner_job_is_active(&job.snapshot.status))
            || !lock_unpoison(&self.queued).is_empty()
    }

    pub(in crate::zxcz_runner) fn stop_accepting_work(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub(in crate::zxcz_runner) fn cancel_queued_for_shutdown(&self) -> usize {
        let pending = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            self.shutting_down.store(true, Ordering::SeqCst);
            lock_unpoison(&self.queued).drain(..).collect::<Vec<_>>()
        };
        for start in &pending {
            self.shutdown_rejection(&start.operation);
        }
        pending.len()
    }

    pub(in crate::zxcz_runner) fn signal_all_for_shutdown(&self) -> JobShutdownBatch {
        let running = {
            let jobs = lock_unpoison(&self.jobs);
            jobs.values()
                .filter(|job| runner_job_is_active(&job.snapshot.status))
                .map(|job| (job.child.clone(), Arc::clone(&job.stop_requested)))
                .collect::<Vec<_>>()
        };
        let running_count = running.len();
        let mut targets = Vec::with_capacity(running.len());
        let mut failures = 0;
        for (child, stop_requested) in running {
            stop_requested.store(true, Ordering::SeqCst);
            let Some(child) = child else {
                continue;
            };
            if request_terminate_managed_tree(&child).is_err() {
                failures += 1;
            }
            targets.push(JobShutdownTarget { child });
        }
        JobShutdownBatch {
            running: running_count,
            targets,
            failures,
        }
    }

    pub(in crate::zxcz_runner) fn drain_shutdown(
        &self,
        mut batch: JobShutdownBatch,
        deadline: Instant,
    ) -> JobShutdownOutcome {
        const TERM_GRACE: Duration = Duration::from_millis(500);
        let resources = batch.targets.len();
        let grace_deadline = deadline.min(Instant::now() + TERM_GRACE);
        while Instant::now() < grace_deadline {
            if batch
                .targets
                .iter_mut()
                .all(|target| !shutdown_target_running(target))
            {
                break;
            }
            let remaining = grace_deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(Duration::from_millis(10).min(remaining));
        }

        for target in &mut batch.targets {
            if managed_tree_running(&target.child) && terminate_managed_tree(&target.child).is_err()
            {
                batch.failures += 1;
            }
        }

        while Instant::now() < deadline {
            if batch
                .targets
                .iter_mut()
                .all(|target| !shutdown_target_running(target))
            {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(Duration::from_millis(10).min(remaining));
        }
        let mut timed_out = 0;
        for target in &mut batch.targets {
            timed_out += usize::from(shutdown_target_running(target));
        }
        JobShutdownOutcome {
            resources,
            timed_out,
            failures: batch.failures,
        }
    }

    #[cfg(test)]
    pub(super) fn stop_all(&self) {
        self.stop_accepting_work();
        self.cancel_queued_for_shutdown();
        let batch = self.signal_all_for_shutdown();
        let outcome = self.drain_shutdown(batch, Instant::now() + Duration::from_secs(2));
        if outcome.timed_out > 0 || outcome.failures > 0 {
            eprintln!(
                "webcodex-runner shutdown job cleanup incomplete resources={} timed_out={} failures={}",
                outcome.resources, outcome.timed_out, outcome.failures
            );
        }
    }

    pub(in crate::zxcz_runner) fn wait_for_workers(&self, deadline: Instant) -> bool {
        self.workers.wait_until(deadline)
    }

    pub(in crate::zxcz_runner) fn worker_count(&self) -> usize {
        self.workers.active()
    }

    pub(in crate::zxcz_runner) fn stop(&self, job_id: &str) -> Result<(), String> {
        let queued_job = {
            let _lifecycle = lock_unpoison(&self.lifecycle);
            let mut queued = lock_unpoison(&self.queued);
            if let Some(pos) = queued
                .iter()
                .position(|queued_start| queued_start.operation.job_id() == job_id)
            {
                queued.remove(pos)
            } else {
                None
            }
        };
        if let Some(queued_start) = queued_job {
            let operation = queued_start.operation;
            self.update_and_send(
                job_id,
                RunnerJobDelta {
                    status: "stopped".to_string(),
                    stderr_chunk: Some("job stopped before start".to_string()),
                    exit_code: Some(-1),
                    duration_ms: Some(0),
                    error: Some("job stopped before start".to_string()),
                    command_execution_state: job_prestart_lifecycle(&operation),
                    finished: true,
                    ..Default::default()
                },
            );
            self.start_available_queued();
            return Ok(());
        }
        {
            let jobs = lock_unpoison(&self.jobs);
            let Some(job) = jobs.get(job_id) else {
                return Err(format!("unknown local job: {}", job_id));
            };
            if runner_job_is_terminal(&job.snapshot.status) {
                drop(jobs);
                self.resend_snapshot(job_id);
                return Ok(());
            }
        }
        let (child, stop_requested) = {
            let jobs = lock_unpoison(&self.jobs);
            let job = jobs
                .get(job_id)
                .ok_or_else(|| format!("unknown local job: {job_id}"))?;
            (job.child.clone(), job.stop_requested.clone())
        };
        stop_requested.store(true, Ordering::SeqCst);
        self.update_and_send(
            job_id,
            RunnerJobDelta {
                status: "stop_requested".to_string(),
                error: Some("stop requested".to_string()),
                ..Default::default()
            },
        );
        if let Some(child) = child {
            let deadline = Instant::now() + Duration::from_secs(1);
            if let Err(e) = terminate_managed_tree(&child) {
                return Err(format!("failed to kill job {}: {}", job_id, e));
            }
            match wait_managed_tree_exit(&child, deadline) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(format!(
                        "failed to kill job {}: job tree did not exit within the bounded stop deadline",
                        job_id
                    ));
                }
                Err(e) => {
                    return Err(format!("failed to wait for job {} tree: {}", job_id, e));
                }
            }
            let _ = reap_managed_direct_child(&child, deadline);
            Ok(())
        } else {
            Ok(())
        }
    }
}
