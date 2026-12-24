//! Runner startup and transport selection.

use super::*;

pub(super) fn send_provider_metadata(
    transport: StreamTransport,
    tx: &tokio::sync::mpsc::Sender<RunnerEnvelope>,
    runtime: &ReloadableRunnerConfig,
    expected_generation: Option<u64>,
) {
    runtime.with_active(|config| {
        if expected_generation.is_some_and(|expected| expected != config.generation) {
            tracing::debug!(
                expected_generation,
                active_generation = config.generation,
                "publishing current Runner metadata after config generation changed"
            );
        }
        let Some((mut status, revision)) = config.external_tools.claim_status_update() else {
            return;
        };
        status.config_reload = config.reload_status();
        if try_send_runner_stream_control(
            transport,
            tx,
            RunnerEnvelope::RuntimeMetadata {
                file_access: Some(config.file_access_policy()),
                job_capacity: Some(webcodex_core::runner_protocol::RunnerJobCapacity {
                    generation: config.generation,
                    limit: config.max_concurrent_jobs,
                }),
                tool_providers: status,
                mcp_gateway_providers: None,
                computer_session_availability: None,
                computer_control_epoch: None,
            },
        ) {
            config.external_tools.mark_status_reported(revision);
        } else {
            config.external_tools.release_status_update(revision);
        }
    });
}

pub(crate) fn non_empty_token(token: &str) -> Option<String> {
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

pub(crate) fn run_runner(
    cfg: RunnerConfig,
    config_path: PathBuf,
    once: bool,
    stop_on_stdin_eof: bool,
    #[cfg(windows)] service_stop: Option<webcodex_environment::service::runtime::ServiceStop>,
) -> Result<(), String> {
    // Generate the per-process agent instance identity once. It is stable for
    // the whole process lifetime, including across WebSocket reconnects, so the
    // server can treat this process as a single active lease for `client_id`.
    let runner_instance_id = uuid::Uuid::new_v4().to_string();
    let transport = cfg
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(TRANSPORT_WEBSOCKET)
        .to_string();
    #[cfg(windows)]
    let exit_diagnostics = {
        let build = super::registration::runner_build_info();
        match RunnerExitDiagnostics::start(
            &cfg.client_id,
            &cfg.server_url,
            &transport,
            super::registration::process_started_at(),
            build.version.as_deref(),
            build.git_commit.as_deref(),
            build.git_dirty,
        ) {
            Ok(diagnostics) => {
                diagnostics.install_panic_hook();
                Some(diagnostics)
            }
            Err(error) => {
                tracing::warn!(error = %error, "Windows Runner exit diagnostics unavailable; Runner continues");
                None
            }
        }
    };
    let runtime = RunnerRuntimeState::new(&cfg, config_path.clone());
    #[cfg(windows)]
    let runtime = {
        let mut runtime = runtime;
        runtime.exit_diagnostics = exit_diagnostics.clone();
        runtime
    };
    if stop_on_stdin_eof {
        if let Err(error) = install_parent_liveness_listener(runtime.clone()) {
            #[cfg(windows)]
            if let Some(diagnostics) = exit_diagnostics.as_ref() {
                diagnostics.mark_terminal(false, "parent_liveness_listener_install_failed", None);
            }
            return Err(error);
        }
    }
    let shutdown_listener = match install_shutdown_listener(runtime.clone()) {
        Ok(listener) => listener,
        Err(error) => {
            #[cfg(windows)]
            if let Some(diagnostics) = exit_diagnostics.as_ref() {
                diagnostics.mark_terminal(false, "shutdown_listener_install_failed", None);
            }
            return Err(error);
        }
    };
    runtime.register_background_thread(shutdown_listener);
    #[cfg(windows)]
    if let Some(stop) = service_stop {
        match install_service_stop_listener(runtime.clone(), stop) {
            Ok(listener) => runtime.register_background_thread(listener),
            Err(error) => {
                runtime.shutdown();
                return Err(error);
            }
        }
    }
    #[cfg(windows)]
    if let Some(diagnostics) = exit_diagnostics.as_ref() {
        diagnostics.mark_running();
    }
    #[cfg(unix)]
    match install_reload_listener(Arc::clone(&runtime.config)) {
        Ok(reload_listener) => runtime.register_reload_thread(reload_listener),
        Err(error) => {
            runtime.shutdown();
            return Err(error);
        }
    }
    let result = match transport.as_str() {
        TRANSPORT_WEBSOCKET => run_websocket_runner(cfg, once, &runner_instance_id, &runtime),
        TRANSPORT_QUIC => run_quic_runner(cfg, once, &runner_instance_id, &runtime),
        TRANSPORT_AUTO => run_auto_runner(cfg, once, &runner_instance_id, &runtime),
        _ => run_polling_runner(cfg, once, &runner_instance_id, &runtime),
    };
    #[cfg(windows)]
    if let Some(diagnostics) = exit_diagnostics.as_ref() {
        diagnostics.mark_transport_returned(result.is_ok());
    }
    let _shutdown = runtime.shutdown();
    #[cfg(windows)]
    if let Some(diagnostics) = exit_diagnostics.as_ref() {
        diagnostics.mark_terminal(
            result.is_ok(),
            if result.is_ok() {
                "transport_completed"
            } else {
                "transport_returned_error"
            },
            Some(&_shutdown),
        );
    }
    result
}

pub(crate) fn effective_transport(cfg: &RunnerConfig) -> &str {
    cfg.transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(TRANSPORT_WEBSOCKET)
}

pub(crate) fn auto_transport_plan(cfg: &RunnerConfig) -> Vec<&'static str> {
    let mut plan = Vec::new();
    if cfg.quic.is_some() {
        plan.push(TRANSPORT_QUIC);
    }
    plan.push(TRANSPORT_WEBSOCKET);
    plan.push(TRANSPORT_POLLING);
    plan
}
