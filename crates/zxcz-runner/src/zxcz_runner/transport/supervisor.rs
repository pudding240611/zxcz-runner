//! Long-lived stream transport selection and reconnect supervision.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamSupervisorMode {
    Strict(StreamTransport),
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamSupervisorExit {
    Completed,
    PollingFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunnerSessionExit {
    Completed,
    TransportDisconnected,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StreamSessionDecision {
    Complete { shutdown: bool },
    Reconnect(Option<RunnerTransportError>),
    TryNext(RunnerTransportError),
    Fatal(String),
}

pub(super) fn decide_stream_session(
    mode: StreamSupervisorMode,
    transport: StreamTransport,
    once: bool,
    result: Result<RunnerSessionExit, RunnerTransportError>,
) -> StreamSessionDecision {
    match result {
        Ok(RunnerSessionExit::Shutdown) => StreamSessionDecision::Complete { shutdown: true },
        Ok(RunnerSessionExit::Completed) => StreamSessionDecision::Complete { shutdown: false },
        Ok(RunnerSessionExit::TransportDisconnected) if once => {
            StreamSessionDecision::Complete { shutdown: false }
        }
        Ok(RunnerSessionExit::TransportDisconnected) => StreamSessionDecision::Reconnect(None),
        Err(error @ RunnerTransportError::InventoryRejected(_)) if !once => {
            // Changing transport cannot fix rejected metadata. Keep the same
            // process and inventory alive until the peer can reconcile it.
            StreamSessionDecision::Reconnect(Some(error))
        }
        Err(error) if error.is_proxy_configuration() => {
            if matches!(mode, StreamSupervisorMode::Strict(_)) {
                StreamSessionDecision::Fatal(error.into_message())
            } else {
                StreamSessionDecision::TryNext(error)
            }
        }
        Err(error) => {
            if error.is_fatal()
                || matches!(mode, StreamSupervisorMode::Strict(_)) && once
                || mode == StreamSupervisorMode::Auto
                    && transport == StreamTransport::WebSocket
                    && once
            {
                StreamSessionDecision::Fatal(error.into_message())
            } else if matches!(mode, StreamSupervisorMode::Strict(_)) {
                StreamSessionDecision::Reconnect(Some(error))
            } else {
                StreamSessionDecision::TryNext(error)
            }
        }
    }
}

pub(super) fn stream_transport_plan(
    cfg: &RunnerConfig,
    mode: StreamSupervisorMode,
) -> Vec<StreamTransport> {
    match mode {
        StreamSupervisorMode::Strict(transport) => vec![transport],
        StreamSupervisorMode::Auto => auto_transport_plan(cfg)
            .into_iter()
            .filter_map(|transport| match transport {
                TRANSPORT_QUIC => Some(StreamTransport::Quic),
                TRANSPORT_WEBSOCKET => Some(StreamTransport::WebSocket),
                _ => None,
            })
            .collect(),
    }
}

pub(super) async fn run_stream_session(
    transport: StreamTransport,
    cfg: &RunnerConfig,
    projects: InitialProjectInventory,
    runner_instance_id: &str,
    once: bool,
    runtime: &RunnerRuntimeState,
) -> Result<RunnerSessionExit, RunnerTransportError> {
    match transport {
        StreamTransport::WebSocket => {
            websocket_session_classified(cfg, projects, runner_instance_id, runtime).await
        }
        StreamTransport::Quic => quic_session(cfg, projects, runner_instance_id, once, runtime)
            .await
            .map_err(classify_session_error),
    }
}

pub(super) async fn supervise_stream_transports(
    cfg: &RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mode: StreamSupervisorMode,
) -> Result<StreamSupervisorExit, String> {
    let mut backoff = RetryBackoff::new(&RECONNECT_BACKOFF_STEPS);
    let mut log_throttle = super::backoff::RepeatedErrorLogThrottle::default();
    let mut logged_quic_not_configured = false;
    let mut last_auto_trying: Option<StreamTransport> = None;
    'supervisor: loop {
        if mode == StreamSupervisorMode::Auto && cfg.quic.is_none() {
            if !logged_quic_not_configured {
                eprintln!("{}", auto_quic_not_configured_log_line());
                logged_quic_not_configured = true;
            } else {
                tracing::debug!("{}", auto_quic_not_configured_log_line());
            }
        }
        for transport in stream_transport_plan(cfg, mode) {
            if mode == StreamSupervisorMode::Auto {
                if last_auto_trying != Some(transport) {
                    eprintln!("{}", auto_trying_log_line(transport.name()));
                    last_auto_trying = Some(transport);
                } else {
                    tracing::debug!("{}", auto_trying_log_line(transport.name()));
                }
            }
            runtime.clear_stream_registered_at();
            let result = run_stream_session(
                transport,
                cfg,
                InitialProjectInventory::Scan,
                runner_instance_id,
                once,
                runtime,
            )
            .await;
            // Measure stable session duration strictly from post-registration
            // ack (never dial/handshake timeout) and apply before branching on
            // `decide_stream_session` so Auto-mode `TryNext` after a healthy
            // session resets state just like Strict-mode `Reconnect`.
            if runtime
                .take_stream_registered_at()
                .is_some_and(|registered_at| {
                    reset_backoff_after_elapsed(&mut backoff, registered_at.elapsed())
                })
            {
                log_throttle.reset();
            }
            match decide_stream_session(mode, transport, once, result) {
                StreamSessionDecision::Complete { shutdown } => {
                    if shutdown {
                        runtime.shutdown();
                    }
                    return Ok(StreamSupervisorExit::Completed);
                }
                StreamSessionDecision::Reconnect(error) => {
                    let emit_stderr = if let Some(error) = error {
                        let log_error = concise_log_error(&error.to_string(), &cfg.token);
                        let key = format!("reconnect:{}:{log_error}", transport.name());
                        tracing::debug!(
                            transport = transport.name(),
                            error = %log_error,
                            "webcodex-runner stream transport transient error"
                        );
                        match log_throttle.record(&key) {
                            super::backoff::LogEmission::Emit { suppressed } => {
                                eprintln!(
                                    "webcodex-runner {} error: {}; reconnecting{}",
                                    transport.name(),
                                    log_error,
                                    super::backoff::format_suppressed_suffix(suppressed)
                                );
                                true
                            }
                            super::backoff::LogEmission::Suppress => false,
                        }
                    } else {
                        let key = format!("closed:{}", transport.name());
                        match log_throttle.record(&key) {
                            super::backoff::LogEmission::Emit { suppressed } => {
                                eprintln!(
                                    "webcodex-runner {} connection closed; reconnecting{}",
                                    transport.name(),
                                    super::backoff::format_suppressed_suffix(suppressed)
                                );
                                true
                            }
                            super::backoff::LogEmission::Suppress => {
                                tracing::debug!(
                                    transport = transport.name(),
                                    "webcodex-runner stream connection closed; reconnecting"
                                );
                                false
                            }
                        }
                    };
                    let delay = schedule_reconnect(transport.name(), &mut backoff, emit_stderr);
                    if async_sleep_or_shutdown(delay, runtime).await {
                        runtime.shutdown();
                        return Ok(StreamSupervisorExit::Completed);
                    }
                    continue 'supervisor;
                }
                StreamSessionDecision::TryNext(error) => {
                    let log_error = concise_log_error(&error.to_string(), &cfg.token);
                    match transport {
                        StreamTransport::Quic => eprintln!(
                            "webcodex-runner transport auto: quic unavailable: {}; trying websocket",
                            log_error
                        ),
                        StreamTransport::WebSocket => eprintln!(
                            "webcodex-runner transport auto: websocket failed: {}; falling back to polling",
                            log_error
                        ),
                    }
                    tracing::debug!(
                        transport = transport.name(),
                        error = %log_error,
                        "webcodex-runner auto transport attempt failed"
                    );
                }
                StreamSessionDecision::Fatal(error) => return Err(error),
            }
        }
        debug_assert_eq!(mode, StreamSupervisorMode::Auto);
        eprintln!("{}", auto_trying_log_line(TRANSPORT_POLLING));
        return Ok(StreamSupervisorExit::PollingFallback);
    }
}

pub(super) fn run_stream_transport_runner(
    cfg: &RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mode: StreamSupervisorMode,
) -> Result<StreamSupervisorExit, String> {
    let runtime_for_shutdown = runtime.clone();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to create tokio runtime: {}", e))?;
    let result = rt.block_on(supervise_stream_transports(
        cfg,
        once,
        runner_instance_id,
        runtime,
        mode,
    ));
    rt.shutdown_timeout(runtime_for_shutdown.transport_runtime_shutdown_timeout());
    result
}

pub(super) fn run_auto_runner(
    cfg: RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
) -> Result<(), String> {
    run_auto_runner_with_retry_interval(
        cfg,
        once,
        runner_instance_id,
        runtime,
        Duration::from_secs(30),
    )
}

pub(super) fn run_auto_runner_with_retry_interval(
    cfg: RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    retry_interval: Duration,
) -> Result<(), String> {
    loop {
        match run_stream_transport_runner(
            &cfg,
            once,
            runner_instance_id,
            runtime,
            StreamSupervisorMode::Auto,
        )? {
            StreamSupervisorExit::Completed => return Ok(()),
            StreamSupervisorExit::PollingFallback => {
                match polling::run_polling_session(
                    cfg.clone(),
                    once,
                    runner_instance_id,
                    runtime.shutdown_flag(),
                    runtime,
                    (!once).then(|| Instant::now() + retry_interval),
                )? {
                    polling::PollingSessionExit::Completed => return Ok(()),
                    polling::PollingSessionExit::RetryStream => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_runtime() -> (tempfile::TempDir, RunnerRuntimeState) {
        let dir = tempfile::tempdir().unwrap();
        let cfg: RunnerConfig = toml::from_str(
            r#"
server_url = "http://127.0.0.1:1"
client_id = "runner-test"
token = ""
transport = "websocket"
"#,
        )
        .unwrap();
        let runtime = RunnerRuntimeState::new(&cfg, dir.path().join("runner.toml"));
        (dir, runtime)
    }

    #[tokio::test]
    async fn async_backoff_wait_exits_immediately_on_shutdown_signal() {
        let (_dir, runtime) = test_runtime();
        runtime.request_shutdown_signal();
        let started = Instant::now();
        assert!(async_sleep_or_shutdown(Duration::from_secs(30), &runtime).await);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "pre-signaled shutdown hung for {:?}",
            started.elapsed()
        );

        let (_dir2, runtime2) = test_runtime();
        let trigger = runtime2.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.request_shutdown_signal();
        });
        let started = Instant::now();
        assert!(async_sleep_or_shutdown(Duration::from_secs(30), &runtime2).await);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "mid-backoff shutdown hung for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn supervisor_decisions_route_strict_transient_errors_to_reconnect_and_shutdown_to_complete() {
        assert_eq!(
            decide_stream_session(
                StreamSupervisorMode::Strict(StreamTransport::WebSocket),
                StreamTransport::WebSocket,
                false,
                Ok(RunnerSessionExit::Shutdown),
            ),
            StreamSessionDecision::Complete { shutdown: true }
        );
        assert!(matches!(
            decide_stream_session(
                StreamSupervisorMode::Strict(StreamTransport::Quic),
                StreamTransport::Quic,
                false,
                Err(RunnerTransportError::Transient("peer reset".to_string())),
            ),
            StreamSessionDecision::Reconnect(Some(RunnerTransportError::Transient(_)))
        ));
    }

    #[test]
    fn unregistered_dial_attempt_does_not_record_session_start_for_backoff_reset() {
        let (_dir, runtime) = test_runtime();
        let mut backoff = RetryBackoff::new(&RECONNECT_BACKOFF_STEPS);
        let _ = backoff.next_delay();
        let _ = backoff.next_delay();
        assert_eq!(backoff.attempts, 2);

        // Before registration ack (e.g. long dial timeout), no timestamp is recorded.
        runtime.clear_stream_registered_at();
        assert!(runtime.take_stream_registered_at().is_none());
        assert_eq!(backoff.attempts, 2);

        // Once registration ack sets the inventory contract, the post-ack start is recorded.
        runtime.set_inventory_contract(&ShellProjectInventoryStatus::pending(0));
        let registered_at = runtime
            .take_stream_registered_at()
            .expect("registration ack must record session start");
        assert!(registered_at.elapsed() < Duration::from_secs(5));
        assert!(
            runtime.take_stream_registered_at().is_none(),
            "timestamp must be consumed once per session"
        );
    }
}
