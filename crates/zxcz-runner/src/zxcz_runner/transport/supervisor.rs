//! Long-lived stream transport selection and reconnect supervision.

use super::diagnostics::log_error_dedupe_fingerprint;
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

const AUTO_STREAM_PROMOTION_BASE_INTERVAL: Duration = Duration::from_secs(30);
const AUTO_STREAM_PROMOTION_MAX_INTERVAL: Duration = Duration::from_secs(300);

/// State preserved across repeated `Auto` stream-to-polling fallback cycles so
/// prolonged outages do not re-emit identical startup/fallback banners every
/// cycle while still resetting immediately when a stream session stabilizes.
///
/// Each stream transport (`QUIC`, `WebSocket`) owns an independent fixed-size
/// throttle slot and `trying` banner flag so dual-transport `QUIC -> WebSocket
/// -> polling` cycles never clobber each other's deduplication state.
#[derive(Debug, Default)]
pub(super) struct AutoSupervisorState {
    logged_quic_not_configured: bool,
    logged_quic_trying: bool,
    logged_websocket_trying: bool,
    logged_polling_fallback: bool,
    quic_log_throttle: super::backoff::RepeatedErrorLogThrottle,
    websocket_log_throttle: super::backoff::RepeatedErrorLogThrottle,
    stream_stabilized_since_fallback: bool,
}

impl AutoSupervisorState {
    fn throttle_for(
        &mut self,
        transport: StreamTransport,
    ) -> &mut super::backoff::RepeatedErrorLogThrottle {
        match transport {
            StreamTransport::Quic => &mut self.quic_log_throttle,
            StreamTransport::WebSocket => &mut self.websocket_log_throttle,
        }
    }

    fn should_log_auto_trying(&mut self, transport: StreamTransport) -> bool {
        let slot = match transport {
            StreamTransport::Quic => &mut self.logged_quic_trying,
            StreamTransport::WebSocket => &mut self.logged_websocket_trying,
        };
        if *slot {
            false
        } else {
            *slot = true;
            true
        }
    }

    fn should_log_polling_fallback(&mut self) -> bool {
        if self.logged_polling_fallback {
            false
        } else {
            self.logged_polling_fallback = true;
            true
        }
    }

    fn record_transport_event(
        &mut self,
        transport: StreamTransport,
        key: &str,
    ) -> super::backoff::LogEmission {
        self.throttle_for(transport).record(key)
    }

    fn mark_stream_stabilized(&mut self) {
        self.quic_log_throttle.reset();
        self.websocket_log_throttle.reset();
        self.logged_quic_trying = false;
        self.logged_websocket_trying = false;
        self.logged_polling_fallback = false;
        self.stream_stabilized_since_fallback = true;
    }

    fn take_stream_stabilized(&mut self) -> bool {
        std::mem::take(&mut self.stream_stabilized_since_fallback)
    }
}

#[cfg(test)]
pub(super) async fn supervise_stream_transports(
    cfg: &RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mode: StreamSupervisorMode,
) -> Result<StreamSupervisorExit, String> {
    let mut state = AutoSupervisorState::default();
    supervise_stream_transports_with_state(cfg, once, runner_instance_id, runtime, mode, &mut state)
        .await
}

async fn supervise_stream_transports_with_state(
    cfg: &RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mode: StreamSupervisorMode,
    state: &mut AutoSupervisorState,
) -> Result<StreamSupervisorExit, String> {
    let mut backoff = RetryBackoff::new(&RECONNECT_BACKOFF_STEPS);
    'supervisor: loop {
        if mode == StreamSupervisorMode::Auto && cfg.quic.is_none() {
            if !state.logged_quic_not_configured {
                eprintln!("{}", auto_quic_not_configured_log_line());
                state.logged_quic_not_configured = true;
            } else {
                tracing::debug!("{}", auto_quic_not_configured_log_line());
            }
        }
        for transport in stream_transport_plan(cfg, mode) {
            if mode == StreamSupervisorMode::Auto {
                if state.should_log_auto_trying(transport) {
                    eprintln!("{}", auto_trying_log_line(transport.name()));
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
                state.mark_stream_stabilized();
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
                        let raw_error = error.to_string();
                        let log_error = concise_log_error(&raw_error, &cfg.token);
                        let key = format!(
                            "reconnect:{}:{}",
                            transport.name(),
                            log_error_dedupe_fingerprint(&raw_error, &cfg.token)
                        );
                        tracing::debug!(
                            transport = transport.name(),
                            error = %log_error,
                            "zxcz-runner stream transport transient error"
                        );
                        match state.record_transport_event(transport, &key) {
                            super::backoff::LogEmission::Emit { suppressed } => {
                                eprintln!(
                                    "zxcz-runner {} error: {}; reconnecting{}",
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
                        match state.record_transport_event(transport, &key) {
                            super::backoff::LogEmission::Emit { suppressed } => {
                                eprintln!(
                                    "zxcz-runner {} connection closed; reconnecting{}",
                                    transport.name(),
                                    super::backoff::format_suppressed_suffix(suppressed)
                                );
                                true
                            }
                            super::backoff::LogEmission::Suppress => {
                                tracing::debug!(
                                    transport = transport.name(),
                                    "zxcz-runner stream connection closed; reconnecting"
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
                    let raw_error = error.to_string();
                    let log_error = concise_log_error(&raw_error, &cfg.token);
                    let key = format!(
                        "auto_try_next:{}:{}",
                        transport.name(),
                        log_error_dedupe_fingerprint(&raw_error, &cfg.token)
                    );
                    match state.record_transport_event(transport, &key) {
                        super::backoff::LogEmission::Emit { suppressed } => {
                            let suffix = super::backoff::format_suppressed_suffix(suppressed);
                            match transport {
                                StreamTransport::Quic => eprintln!(
                                    "zxcz-runner transport auto: quic unavailable: {}; trying websocket{}",
                                    log_error, suffix
                                ),
                                StreamTransport::WebSocket => eprintln!(
                                    "zxcz-runner transport auto: websocket failed: {}; falling back to polling{}",
                                    log_error, suffix
                                ),
                            }
                        }
                        super::backoff::LogEmission::Suppress => {}
                    }
                    tracing::debug!(
                        transport = transport.name(),
                        error = %log_error,
                        "zxcz-runner auto transport attempt failed"
                    );
                }
                StreamSessionDecision::Fatal(error) => return Err(error),
            }
        }
        debug_assert_eq!(mode, StreamSupervisorMode::Auto);
        if state.should_log_polling_fallback() {
            eprintln!("{}", auto_trying_log_line(TRANSPORT_POLLING));
        } else {
            tracing::debug!("{}", auto_trying_log_line(TRANSPORT_POLLING));
        }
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
    let mut state = AutoSupervisorState::default();
    run_stream_transport_runner_with_state(cfg, once, runner_instance_id, runtime, mode, &mut state)
}

fn run_stream_transport_runner_with_state(
    cfg: &RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mode: StreamSupervisorMode,
    state: &mut AutoSupervisorState,
) -> Result<StreamSupervisorExit, String> {
    let runtime_for_shutdown = runtime.clone();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to create tokio runtime: {}", e))?;
    let result = rt.block_on(supervise_stream_transports_with_state(
        cfg,
        once,
        runner_instance_id,
        runtime,
        mode,
        state,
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
    run_auto_runner_with_promotion_backoff(
        cfg,
        once,
        runner_instance_id,
        runtime,
        super::backoff::AutoStreamPromotionBackoff::new(
            AUTO_STREAM_PROMOTION_BASE_INTERVAL,
            AUTO_STREAM_PROMOTION_MAX_INTERVAL,
        ),
    )
}

#[cfg(test)]
pub(super) fn run_auto_runner_with_retry_interval(
    cfg: RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    retry_interval: Duration,
) -> Result<(), String> {
    run_auto_runner_with_promotion_backoff(
        cfg,
        once,
        runner_instance_id,
        runtime,
        super::backoff::AutoStreamPromotionBackoff::new(
            retry_interval,
            retry_interval.saturating_mul(10),
        ),
    )
}

fn run_auto_runner_with_promotion_backoff(
    cfg: RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    mut promotion_backoff: super::backoff::AutoStreamPromotionBackoff,
) -> Result<(), String> {
    let mut supervisor_state = AutoSupervisorState::default();
    loop {
        match run_stream_transport_runner_with_state(
            &cfg,
            once,
            runner_instance_id,
            runtime,
            StreamSupervisorMode::Auto,
            &mut supervisor_state,
        )? {
            StreamSupervisorExit::Completed => return Ok(()),
            StreamSupervisorExit::PollingFallback => {
                if supervisor_state.take_stream_stabilized() {
                    promotion_backoff.reset();
                }
                let retry_delay = promotion_backoff.next_jittered_delay();
                match polling::run_polling_session(
                    cfg.clone(),
                    once,
                    runner_instance_id,
                    runtime.shutdown_flag(),
                    runtime,
                    (!once).then(|| Instant::now() + retry_delay),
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

    #[test]
    fn auto_supervisor_state_isolates_quic_and_websocket_throttles_across_fallback_cycles() {
        let mut state = AutoSupervisorState::default();
        assert!(!state.take_stream_stabilized());

        let quic_key = format!(
            "auto_try_next:quic:{}",
            log_error_dedupe_fingerprint("quic handshake timeout", "secret-tok")
        );
        let ws_key = format!(
            "auto_try_next:websocket:{}",
            log_error_dedupe_fingerprint("websocket 503 service unavailable", "secret-tok")
        );

        // Simulate 3 consecutive QUIC -> WebSocket -> polling fallback cycles with identical errors.
        let mut quic_emissions = Vec::new();
        let mut ws_emissions = Vec::new();
        let mut trying_emissions = Vec::new();
        let mut polling_emissions = Vec::new();
        for _cycle in 1..=3 {
            trying_emissions.push((
                state.should_log_auto_trying(StreamTransport::Quic),
                state.should_log_auto_trying(StreamTransport::WebSocket),
            ));
            quic_emissions.push(state.record_transport_event(StreamTransport::Quic, &quic_key));
            ws_emissions.push(state.record_transport_event(StreamTransport::WebSocket, &ws_key));
            polling_emissions.push(state.should_log_polling_fallback());
        }

        // `trying` and `polling` banners emit only on cycle 1; cycles 2 and 3 stay silent.
        assert_eq!(
            trying_emissions,
            vec![(true, true), (false, false), (false, false)]
        );
        assert_eq!(polling_emissions, vec![true, false, false]);

        // Both transports independently follow (1: emit, 2: emit, 3: suppress) without clobbering.
        let expected = vec![
            super::backoff::LogEmission::Emit { suppressed: 0 },
            super::backoff::LogEmission::Emit { suppressed: 0 },
            super::backoff::LogEmission::Suppress,
        ];
        assert_eq!(quic_emissions, expected);
        assert_eq!(ws_emissions, expected);

        // A new error differing only beyond the 180-char display truncation emits immediately
        // for that transport without resetting the other transport's throttle.
        let long_prefix = "x".repeat(200);
        let ws_err_a = format!("{long_prefix}:error-a");
        let ws_err_b = format!("{long_prefix}:error-b");
        assert_eq!(
            concise_log_error(&ws_err_a, "secret-tok"),
            concise_log_error(&ws_err_b, "secret-tok")
        );
        let ws_key_a = format!(
            "auto_try_next:websocket:{}",
            log_error_dedupe_fingerprint(&ws_err_a, "secret-tok")
        );
        let ws_key_b = format!(
            "auto_try_next:websocket:{}",
            log_error_dedupe_fingerprint(&ws_err_b, "secret-tok")
        );
        assert_ne!(ws_key_a, ws_key_b);
        assert_eq!(
            state.record_transport_event(StreamTransport::WebSocket, &ws_key_a),
            super::backoff::LogEmission::Emit { suppressed: 0 }
        );
        assert_eq!(
            state.record_transport_event(StreamTransport::WebSocket, &ws_key_b),
            super::backoff::LogEmission::Emit { suppressed: 0 }
        );
        // QUIC throttle was untouched (4th repeat emits with suppressed=1).
        assert_eq!(
            state.record_transport_event(StreamTransport::Quic, &quic_key),
            super::backoff::LogEmission::Emit { suppressed: 1 }
        );

        // A healthy stream session resets both transports and signals promotion backoff reset.
        state.logged_quic_not_configured = true;
        state.mark_stream_stabilized();
        assert!(state.take_stream_stabilized());
        assert!(
            !state.take_stream_stabilized(),
            "stabilization flag must be consumed once"
        );
        assert!(state.should_log_auto_trying(StreamTransport::Quic));
        assert!(state.should_log_auto_trying(StreamTransport::WebSocket));
        assert!(state.should_log_polling_fallback());
        assert!(state.logged_quic_not_configured);
        assert_eq!(
            state.record_transport_event(StreamTransport::Quic, &quic_key),
            super::backoff::LogEmission::Emit { suppressed: 0 }
        );
        assert_eq!(
            state.record_transport_event(StreamTransport::WebSocket, &ws_key),
            super::backoff::LogEmission::Emit { suppressed: 0 }
        );
    }
}
