use super::jobs::{
    assert_active_instance_locked, combine_result_stream_truncation, observe_job_terminal,
    replace_log_limited_with_total, request_preview, retain_ordinary_result_stream_with_evidence,
    retain_result_stream_to_with_evidence,
};
use super::requests::take_pending_request_locked;
use super::state::JobLifecycleState;
use super::validation::{validate_id, validate_runner_instance_id};
use super::{now_ts, RunnerRegistry};
use webcodex_core::runner_operation::{RunnerJobOperation, RunnerOperation};
use webcodex_core::runner_protocol::{
    RunnerPollRequest, RunnerRequest, RunnerResultPayload, ShellCommandExecutionState,
    ShellRunResponse,
};

impl RunnerRegistry {
    /// Polling-transport entry point. Polling registrations do not carry a
    /// server-internal `connection_id`, so this requires only the public
    /// `client_id` / `agent_instance_id` lease. The HTTP `/poll` handler uses
    /// this path; long-lived transports (WebSocket/QUIC) use
    /// [`RunnerRegistry::poll_for_connection`] instead so an older
    /// same-instance connection cannot steal requests from the current lease.
    pub async fn poll(&self, body: RunnerPollRequest) -> Result<Option<RunnerRequest>, String> {
        self.poll_checked(body, None).await
    }

    /// Connection-scoped entry point for long-lived transports. The pump for a
    /// concrete WebSocket/QUIC connection passes its captured `connection_id`
    /// so a stale same-instance connection (whose lease was replaced by a
    /// reconnect) is rejected before it can dequeue a request that belongs to
    /// the new connection.
    pub async fn poll_for_connection(
        &self,
        body: RunnerPollRequest,
        connection_id: &str,
    ) -> Result<Option<RunnerRequest>, String> {
        self.poll_checked(body, Some(connection_id)).await
    }

    /// Unified dequeue path. Every check below — `client_id`,
    /// `agent_instance_id`, and (when provided) the current `connection_id`
    /// — runs while holding the same registry mutex as the queue mutation,
    /// `last_seen` update, project projection and `dispatched`/job-state
    /// transitions. A stale connection returns a stable error with no side
    /// effects: no `last_seen` refresh, no project update, no `pop_front()`,
    /// no `dispatched=true`, and no job-state change.
    async fn poll_checked(
        &self,
        body: RunnerPollRequest,
        expected_connection_id: Option<&str>,
    ) -> Result<Option<RunnerRequest>, String> {
        validate_id(&body.client_id, "client_id")?;
        validate_runner_instance_id(&body.runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        {
            let Some(runner) = inner.runners.get_mut(&body.client_id) else {
                return Err(format!("unknown shell client: {}", body.client_id));
            };
            if runner.runner_instance_id != body.runner_instance_id {
                return Err(format!(
                    "runner {} is no longer the active instance (stale or replaced)",
                    body.client_id
                ));
            }
            if let Some(expected) = expected_connection_id {
                if runner.connection_id.as_deref() != Some(expected) {
                    return Err(format!(
                        "runner {} transport connection is no longer active",
                        body.client_id
                    ));
                }
            }
            runner.last_seen = now_ts();
        }
        loop {
            let request_id = {
                let Some(queue) = inner.queues_by_runner.get_mut(&body.client_id) else {
                    return Ok(None);
                };
                queue.pop_front()
            };
            let Some(request_id) = request_id else {
                return Ok(None);
            };
            let abandoned_sync = inner.pending_by_id.get(&request_id).is_some_and(|pending| {
                pending.job_id.is_none()
                    && !pending.dispatched
                    && pending
                        .waiter
                        .as_ref()
                        .is_some_and(tokio::sync::oneshot::Sender::is_closed)
            });
            if abandoned_sync {
                if let Some(pending) = take_pending_request_locked(&mut inner, &request_id) {
                    super::requests::record_sync_request_cancellation(
                        self.telemetry.as_ref(),
                        &pending,
                        crate::RunnerRequestCancellationReason::WaiterClosed,
                    );
                }
                continue;
            }
            let stale_request_error = inner.pending_by_id.get(&request_id).and_then(|pending| {
                pending
                    .dispatch_fence
                    .synchronous_rejection(&pending.operation, inner.runners.get(&body.client_id))
            });
            if let Some(error) = stale_request_error {
                let Some(mut pending) = inner.pending_by_id.remove(&request_id) else {
                    continue;
                };
                if let Some(waiter) = pending.waiter.take() {
                    let (cwd, command_preview) = match &pending.operation {
                        RunnerOperation::RunnerInstruction(_)
                        | RunnerOperation::RunnerConfig(_) => (None, String::new()),
                        _ => (
                            pending.request.cwd.clone(),
                            request_preview(&pending.request),
                        ),
                    };
                    let _ = waiter.send(ShellRunResponse {
                        success: false,
                        request_id: request_id.clone(),
                        client_id: body.client_id.clone(),
                        cwd,
                        command_preview,
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: None,
                        stderr_total_bytes: None,
                        duration_ms: None,
                        error: Some(error),
                        request_dispatched: Some(false),
                        command_execution_state: Some(ShellCommandExecutionState::NotStarted),
                    });
                }
                continue;
            }
            let Some(dispatch_transport) = inner
                .runners
                .get(&body.client_id)
                .map(|runner| runner.transport)
            else {
                return Err(format!("unknown shell client: {}", body.client_id));
            };
            let Some((request, operation, job_id, queue_wait)) =
                inner.pending_by_id.get_mut(&request_id).map(|pending| {
                    pending.dispatched = true;
                    pending.dispatched_transport = Some(dispatch_transport);
                    (
                        pending.request.clone(),
                        pending.operation.clone(),
                        pending.job_id.clone(),
                        pending.enqueued_at.elapsed(),
                    )
                })
            else {
                continue;
            };
            self.telemetry
                .runner_request_dequeued(&request_id, dispatch_transport, queue_wait);
            if matches!(
                &operation,
                RunnerOperation::Job(RunnerJobOperation::Stop { .. })
            ) {
                inner.pending_by_id.remove(&request_id);
                return Ok(Some(request));
            }
            if let Some(job_id) = job_id {
                if let Some(job) = inner.jobs_by_id.get_mut(&job_id) {
                    if job.lifecycle == JobLifecycleState::Queued {
                        job.lifecycle = JobLifecycleState::RunnerQueued;
                        // Dispatch proves only that the Runner accepted the
                        // Job request. The command becomes started only when the
                        // Runner reports running or a terminal execution outcome;
                        // a pre-spawn rejection must remain NotStarted.
                        super::jobs::notify_job_update(job);
                    }
                }
            }
            return Ok(Some(request));
        }
    }

    /// Polling-transport result entry point. Requires the public
    /// `client_id` / `agent_instance_id` lease and refreshes `last_seen` for
    /// the active instance. Used by the HTTP `/result` handler.
    pub async fn complete(&self, payload: impl Into<RunnerResultPayload>) -> Result<(), String> {
        self.complete_checked(payload.into(), None).await
    }

    /// Connection-scoped result entry point for long-lived transports. A
    /// late, legitimately-dispatched result arriving on a stale
    /// same-instance connection (the request was polled before the
    /// transport reconnect) is still accepted — it belongs to the same
    /// Runner instance and is gated by request/job ownership — but it must
    /// not refresh the new connection's `last_seen` liveness. Only the
    /// connection that currently holds the lease refreshes liveness.
    pub async fn complete_for_connection(
        &self,
        payload: RunnerResultPayload,
        connection_id: &str,
    ) -> Result<(), String> {
        self.complete_checked(payload, Some(connection_id)).await
    }

    async fn complete_checked(
        &self,
        payload: RunnerResultPayload,
        expected_connection_id: Option<&str>,
    ) -> Result<(), String> {
        let body = &payload.result;
        validate_id(&body.client_id, "client_id")?;
        validate_id(&body.request_id, "request_id")?;
        validate_runner_instance_id(&body.runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        // Reject results from a stale/replaced instance before refreshing
        // liveness: a dead process must not update the active lease's
        // `last_seen` or resolve its waiters.
        assert_active_instance_locked(&inner, &body.client_id, &body.runner_instance_id)?;
        // Refresh liveness only for the connection that currently holds the
        // transport lease. A late result on a stale same-instance connection
        // is still processed below, but it must not make the new connection
        // appear online.
        if expected_connection_id.is_none()
            || inner
                .runners
                .get(&body.client_id)
                .is_some_and(|runner| runner.connection_id.as_deref() == expected_connection_id)
        {
            if let Some(runner) = inner.runners.get_mut(&body.client_id) {
                runner.last_seen = now_ts();
            }
        }
        let Some(pending) = inner.pending_by_id.get(&body.request_id) else {
            return Err(format!(
                "unknown or expired shell request: {}",
                body.request_id
            ));
        };
        if pending.request.client_id != body.client_id {
            return Err("request_id does not belong to client_id".to_string());
        }
        if payload.coding_agent.is_some()
            || payload.mcp_gateway.is_some()
            || payload.plugin_gateway.is_some()
        {
            return Err("unexpected gateway result payload".to_string());
        }
        let request_round_trip = pending.enqueued_at.elapsed();
        let dispatched_transport = pending.dispatched_transport;
        self.telemetry
            .runner_result_accepted(&body.request_id, &payload);
        if let Some(transport) = dispatched_transport {
            self.telemetry.runner_request_round_trip(
                &body.request_id,
                transport,
                request_round_trip,
            );
        }
        let trace_request_id = body.request_id.clone();
        let RunnerResultPayload {
            result: body,
            stdout_total_bytes,
            stderr_total_bytes,
            command_execution_state,
            mcp_gateway: _,
            plugin_gateway: _,
            coding_agent: _,
        } = payload;
        let Some(mut pending) = take_pending_request_locked(&mut inner, &body.request_id) else {
            return Err(format!(
                "unknown or expired shell request: {}",
                body.request_id
            ));
        };
        let request_id = body.request_id.clone();
        let client_id = body.client_id.clone();
        let error = body.error.clone();
        // Ordinary command responses and durable Job logs are distinct retained
        // projections of the same Runner result. Keep the raw streams until both
        // projections have been derived so either retention contract can evolve
        // independently without silently constraining the other first.
        let raw_stdout = body.stdout;
        let raw_stderr = body.stderr;
        let (stdout, server_stdout_truncated) = if pending.operation.is_large_native_image_request()
        {
            retain_result_stream_to_with_evidence(
                raw_stdout.clone(),
                webcodex_core::artifact_policy::MAX_MCP_IMAGE_RESPONSE_BYTES,
            )
        } else if pending.operation.is_large_internal_artifact_chunk_request() {
            retain_result_stream_to_with_evidence(
                raw_stdout.clone(),
                webcodex_core::artifact_policy::MAX_INTERNAL_ARTIFACT_CHUNK_RESPONSE_BYTES,
            )
        } else {
            retain_ordinary_result_stream_with_evidence(raw_stdout.clone())
        };
        let (stderr, server_stderr_truncated) =
            retain_ordinary_result_stream_with_evidence(raw_stderr.clone());
        let stdout_truncated =
            combine_result_stream_truncation(body.stdout_truncated, server_stdout_truncated);
        let stderr_truncated =
            combine_result_stream_truncation(body.stderr_truncated, server_stderr_truncated);
        let success = matches!(
            command_execution_state,
            None | Some(ShellCommandExecutionState::Completed)
        ) && error.is_none()
            && body.exit_code == Some(0);
        let terminal_job_id = pending.job_id.clone();
        if let Some(job_id) = terminal_job_id.as_deref() {
            inner.request_to_job.remove(&request_id);
            if let Some(job) = inner.jobs_by_id.get_mut(job_id) {
                let terminal_now = now_ts();
                job.lifecycle = if success {
                    JobLifecycleState::Completed
                } else {
                    JobLifecycleState::Failed
                };
                observe_job_terminal(job, terminal_now);
                job.ended_at = Some(terminal_now);
                job.exit_code = body.exit_code;
                job.duration_ms = body.duration_ms;
                replace_log_limited_with_total(&mut job.stdout, raw_stdout, stdout_total_bytes);
                replace_log_limited_with_total(&mut job.stderr, raw_stderr, stderr_total_bytes);
                job.error = error.clone();
                super::jobs::notify_job_update(job);
            }
        }
        let request_preview = request_preview(&pending.request);
        let response = ShellRunResponse {
            success,
            request_id,
            client_id,
            cwd: pending.request.cwd,
            command_preview: request_preview,
            exit_code: body.exit_code,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            stdout_total_bytes,
            stderr_total_bytes,
            duration_ms: body.duration_ms,
            error,
            request_dispatched: Some(pending.dispatched),
            command_execution_state,
        };
        if let Some(waiter) = pending.waiter.take() {
            let _ = waiter.send(response);
        }
        if let Some(job_id) = terminal_job_id.as_deref() {
            self.telemetry
                .runner_job_finalized(Some(&trace_request_id), job_id);
        } else {
            self.telemetry.runner_result_finalized(&trace_request_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod retention_contract_tests {
    #[test]
    fn server_stream_retention_contracts_remain_256_kib_and_independent() {
        assert_eq!(
            crate::registry::ORDINARY_RESULT_STREAM_RETENTION_BYTES,
            256 * 1024
        );
        assert_eq!(crate::registry::LIVE_JOB_STREAM_RETENTION_BYTES, 256 * 1024);
    }
}
