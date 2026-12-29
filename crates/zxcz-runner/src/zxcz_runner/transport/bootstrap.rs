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
                host_privacy_tier: Some(
                    crate::zxcz_runner::host_privacy::effective_host_privacy_tier(
                        &config.host_privacy,
                    ),
                ),
                job_capacity: Some(zxcz_core::runner_protocol::RunnerJobCapacity {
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
    let runtime = RunnerRuntimeState::new(&cfg, config_path.clone());
    if stop_on_stdin_eof {
        install_parent_liveness_listener(runtime.clone())?;
    }
    let shutdown_listener = install_shutdown_listener(runtime.clone())?;
    runtime.register_background_thread(shutdown_listener);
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
    let _shutdown = runtime.shutdown();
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
