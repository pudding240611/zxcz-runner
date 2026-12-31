//! QUIC configuration, handshake, and stream writer.

use super::*;

// The custom QUIC transport is a QUIC stream, not HTTP/3. It intentionally
// keeps one serialized bidirectional stream today so a future multistream
// implementation can change this adapter without changing the supervisor.
pub(super) fn run_quic_runner(
    cfg: RunnerConfig,
    once: bool,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
) -> Result<(), String> {
    run_stream_transport_runner(
        &cfg,
        once,
        runner_instance_id,
        runtime,
        StreamSupervisorMode::Strict(StreamTransport::Quic),
    )
    .map(|_| ())
}

/// Validate the `[quic]` config section. Returns a cloned, resolved config so
/// the session owns a concrete value (defaults applied).
pub(crate) fn resolve_quic_config(cfg: &RunnerConfig) -> Result<QuicClientConfig, String> {
    let quic = cfg.quic.clone().ok_or_else(|| {
        "transport=quic requires a [quic] section in the Runner config".to_string()
    })?;
    validate_quic_config(&quic)?;
    Ok(quic)
}

pub(crate) fn resolve_quic_server_addrs(server_addr: &str) -> Result<Vec<SocketAddr>, String> {
    let addrs = server_addr
        .to_socket_addrs()
        .map_err(|e| {
            format!(
                "failed to resolve [quic] server_addr '{}': {}",
                server_addr, e
            )
        })?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(format!(
            "[quic] server_addr '{}' resolved to no socket addresses",
            server_addr
        ));
    }
    Ok(addrs)
}

pub(crate) fn quic_client_bind_addr_for(server_addr: SocketAddr) -> SocketAddr {
    if server_addr.is_ipv6() {
        "[::]:0"
            .parse()
            .expect("hard-coded IPv6 client bind address is valid")
    } else {
        "0.0.0.0:0"
            .parse()
            .expect("hard-coded IPv4 client bind address is valid")
    }
}

/// The rustls crypto provider for the QUIC client. The dependency tree pulls
/// both `aws-lc-rs` and `ring`, so rustls cannot auto-select; pin aws-lc-rs
/// explicitly per config via `builder_with_provider` (thread-safe, no global
/// install).
pub(super) fn rustls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Build the quinn-wrapped rustls client config for the QUIC transport. The
/// agent validates the server certificate against the Mozilla root store
/// (webpki-roots) using `server_name` as the SNI/verification name — TLS is
/// transport security, not authentication; the agent token still authenticates
/// the agent.
fn build_quic_client_crypto(
    quic: &QuicClientConfig,
    roots: rustls::RootCertStore,
) -> Result<quinn::crypto::rustls::QuicClientConfig, String> {
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(rustls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to select rustls protocol versions: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_crypto.alpn_protocols = zxcz_core::legacy_compat::quic_alpn_protocols(&quic.alpn);
    quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto)
        .map_err(|e| format!("failed to build quinn client crypto: {}", e))
}

pub(super) fn build_quic_transport_config(
    quic: &QuicClientConfig,
) -> Result<quinn::TransportConfig, String> {
    let idle_timeout: quinn::IdleTimeout = QUIC_IDLE_TIMEOUT
        .try_into()
        .map_err(|_| "failed to encode QUIC idle timeout".to_string())?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle_timeout));
    transport.keep_alive_interval(Some(Duration::from_secs(quic.keepalive_interval_secs)));
    Ok(transport)
}

pub(super) fn classify_quic_runner_connect_error(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("cert")
        || lower.contains("webpki")
        || lower.contains("notvalidforname")
        || lower.contains("unknownissuer")
    {
        "certificate verify failed; check [quic].server_name and the certificate SAN/issuer"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "connect timeout; check UDP firewall/security group/NAT and that the server QUIC listener is enabled"
    } else if lower.contains("alpn") || lower.contains("no application protocol") {
        "handshake failed; check ZXCZ_QUIC_ENABLED, listener bind, and ALPN"
    } else if lower.contains("applicationclosed")
        || lower.contains("connectionclosed")
        || lower.contains("closed")
    {
        "handshake failed; check ZXCZ_QUIC_ENABLED, listener bind, and server availability"
    } else {
        "handshake failed"
    }
}

/// One QUIC connection lifecycle: connect, register, dispatch requests until
/// the stream closes or a fatal server error arrives. In `--once` mode,
/// completes one ping/pong after the ack then returns.
pub(super) async fn quic_session(
    cfg: &RunnerConfig,
    projects: InitialProjectInventory,
    runner_instance_id: &str,
    once: bool,
    runtime: &RunnerRuntimeState,
) -> Result<RunnerSessionExit, String> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    quic_session_with_roots(cfg, projects, runner_instance_id, once, runtime, roots).await
}

#[cfg(test)]
pub(super) async fn quic_session_with_test_roots(
    cfg: &RunnerConfig,
    runner_instance_id: &str,
    runtime: &RunnerRuntimeState,
    roots: rustls::RootCertStore,
) -> Result<RunnerSessionExit, String> {
    quic_session_with_roots(
        cfg,
        InitialProjectInventory::Disabled,
        runner_instance_id,
        false,
        runtime,
        roots,
    )
    .await
}

/// RAII guard ensuring every bound Quinn client UDP endpoint and connection is
/// explicitly closed on early error, timeout, or shutdown return paths so rapid
/// WAN reconnect loops never leak UDP sockets or Quinn driver tasks.
pub(super) struct QuicClientCleanupGuard {
    endpoint: Option<quinn::Endpoint>,
    connection: Option<quinn::Connection>,
}

impl QuicClientCleanupGuard {
    pub(super) fn new(endpoint: quinn::Endpoint) -> Self {
        Self {
            endpoint: Some(endpoint),
            connection: None,
        }
    }

    pub(super) fn attach_connection(&mut self, connection: quinn::Connection) {
        self.connection = Some(connection);
    }

    pub(super) fn connection(&self) -> Option<&quinn::Connection> {
        self.connection.as_ref()
    }

    pub(super) fn close_with(mut self, reason: &'static [u8]) {
        if let Some(conn) = self.connection.take() {
            conn.close(quinn::VarInt::from_u32(0), reason);
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(quinn::VarInt::from_u32(0), reason);
        }
    }
}

impl Drop for QuicClientCleanupGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.connection.take() {
            conn.close(quinn::VarInt::from_u32(0), b"session cleanup");
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"session cleanup");
        }
    }
}

async fn quic_session_with_roots(
    cfg: &RunnerConfig,
    projects: InitialProjectInventory,
    runner_instance_id: &str,
    once: bool,
    runtime: &RunnerRuntimeState,
    roots: rustls::RootCertStore,
) -> Result<RunnerSessionExit, String> {
    let quic = resolve_quic_config(cfg)?;
    let client_crypto = build_quic_client_crypto(&quic, roots)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    client_config.transport_config(Arc::new(build_quic_transport_config(&quic)?));
    let server_addrs = resolve_quic_server_addrs(&quic.server_addr)?;
    let mut connect_errors = Vec::new();
    let mut connected_guard: Option<QuicClientCleanupGuard> = None;
    for server_addr in server_addrs {
        if runtime.shutdown_requested() {
            return Ok(RunnerSessionExit::Shutdown);
        }
        let endpoint = match quinn::Endpoint::client(quic_client_bind_addr_for(server_addr)) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                connect_errors.push(format!(
                    "{}: failed to bind quic client endpoint: {}",
                    server_addr, e
                ));
                continue;
            }
        };
        let mut attempt_guard = QuicClientCleanupGuard::new(endpoint);
        let connect = match attempt_guard
            .endpoint
            .as_ref()
            .expect("endpoint initialized")
            .connect_with(client_config.clone(), server_addr, &quic.server_name)
        {
            Ok(connect) => connect,
            Err(e) => {
                connect_errors.push(format!(
                    "{}: failed to start quic connect: {}",
                    server_addr, e
                ));
                continue;
            }
        };
        let Some(connect_result) = future_or_shutdown(
            tokio::time::timeout(Duration::from_secs(quic.connect_timeout_secs), connect),
            runtime,
        )
        .await
        else {
            attempt_guard.close_with(b"process shutdown");
            return Ok(RunnerSessionExit::Shutdown);
        };
        match connect_result {
            Ok(Ok(connection)) => {
                attempt_guard.attach_connection(connection);
                connected_guard = Some(attempt_guard);
                break;
            }
            Err(_) => connect_errors.push(format!(
                "{} timed out after {}s; check UDP firewall/security group/NAT and that the server QUIC listener is enabled",
                server_addr, quic.connect_timeout_secs
            )),
            Ok(Err(e)) => {
                let raw = e.to_string();
                connect_errors.push(format!(
                    "{}: {} ({})",
                    server_addr,
                    classify_quic_runner_connect_error(&raw),
                    raw
                ));
            }
        }
        // `attempt_guard` drops here on timeout/error, closing the UDP endpoint immediately.
    }
    let guard = connected_guard.ok_or_else(|| {
        format!(
            "quic connect to {} failed for all resolved addresses: {}",
            quic.server_addr,
            connect_errors.join("; ")
        )
    })?;

    // ALPN is enforced by quinn during the TLS handshake: a connection only
    // completes when the client and server agree on a matching ALPN. A
    // mismatch fails the handshake (surfaced as the connect error above).

    // Open a single bidirectional stream for register/ack/keepalive with a
    // bounded timeout so a half-open path cannot stall registration indefinitely.
    let Some(open_result) = future_or_shutdown(
        tokio::time::timeout(
            STREAM_REGISTER_WRITE_TIMEOUT,
            guard.connection().expect("connection attached").open_bi(),
        ),
        runtime,
    )
    .await
    else {
        guard.close_with(b"process shutdown");
        return Ok(RunnerSessionExit::Shutdown);
    };
    let (mut send, mut recv) = open_result
        .map_err(|_| "quic open bidirectional stream timed out".to_string())?
        .map_err(|e| format!("failed to open quic bidirectional stream: {}", e))?;

    // Credential ownership stays outside the transport-neutral registration payload.
    // The token is never logged.
    let projects_count = match &projects {
        InitialProjectInventory::Snapshot(projects) => enabled_projects_count(projects).to_string(),
        InitialProjectInventory::Scan => "pending".to_string(),
        #[cfg(test)]
        InitialProjectInventory::Disabled => "unavailable".to_string(),
    };
    let registered_jobs = runtime.jobs.inventory();
    let (register_payload, provider, provider_revision) =
        build_register_request_with_provider_status(
            cfg,
            &runtime.config,
            runner_instance_id,
            0,
            registered_jobs.clone(),
        );
    let committed_inventory = register_payload.job_inventory.clone();
    let register_frame = QuicRegisterFrame::new(register_payload, non_empty_token(&cfg.token));
    let Some(register_write) = future_or_shutdown(
        tokio::time::timeout(
            STREAM_REGISTER_WRITE_TIMEOUT,
            write_quic_register_frame(&mut send, &register_frame),
        ),
        runtime,
    )
    .await
    else {
        guard.close_with(b"process shutdown");
        return Ok(RunnerSessionExit::Shutdown);
    };
    register_write
        .map_err(|_| "quic register write timed out".to_string())?
        .map_err(|e| format!("failed to send quic register: {}", e))?;

    // Wait for the Registered ack.
    let Some(ack_result) = future_or_shutdown(
        tokio::time::timeout(Duration::from_secs(10), read_quic_frame(&mut recv)),
        runtime,
    )
    .await
    else {
        guard.close_with(b"process shutdown");
        return Ok(RunnerSessionExit::Shutdown);
    };
    let ack = ack_result
        .map_err(|_| "quic register ack timed out".to_string())?
        .map_err(|e| format!("failed to read quic register ack: {}", e))?;
    runtime.set_inventory_contract(&registered_ack(ack)?);
    if let Some(inv) = committed_inventory.as_ref() {
        crate::zxcz_runner::host_privacy::commit_published_job_inventory(inv);
    }
    provider.mark_status_reported(provider_revision);
    eprintln!(
        "{}",
        registered_log_line(cfg, TRANSPORT_QUIC, projects_count)
    );

    if once {
        // Complete one ping/pong round trip then exit, mirroring the websocket
        // `--once` semantics.
        let ping = RunnerEnvelope::Ping {
            ts: chrono::Utc::now().timestamp(),
        };
        let Some(ping_write) = future_or_shutdown(
            tokio::time::timeout(
                STREAM_REGISTER_WRITE_TIMEOUT,
                write_quic_frame(&mut send, &ping),
            ),
            runtime,
        )
        .await
        else {
            guard.close_with(b"process shutdown");
            return Ok(RunnerSessionExit::Shutdown);
        };
        ping_write
            .map_err(|_| "quic once ping send timed out".to_string())?
            .map_err(|e| format!("quic once ping send failed: {}", e))?;
        let Some(pong_result) = future_or_shutdown(
            tokio::time::timeout(Duration::from_secs(10), read_quic_frame(&mut recv)),
            runtime,
        )
        .await
        else {
            guard.close_with(b"process shutdown");
            return Ok(RunnerSessionExit::Shutdown);
        };
        let resp = pong_result
            .map_err(|_| "quic once pong timed out".to_string())?
            .map_err(|e| format!("quic once pong read failed: {}", e))?;
        match resp {
            RunnerEnvelope::Pong { .. } => {}
            other => return Err(format!("expected pong, got {}", other.kind())),
        }
        let goodbye = RunnerEnvelope::Goodbye {
            reason: Some("once complete".to_string()),
        };
        let close_started = tokio::time::Instant::now();
        let goodbye_result = tokio::time::timeout(
            STREAM_WRITER_CLOSE_TIMEOUT,
            write_quic_frame(&mut send, &goodbye),
        )
        .await;
        let goodbye_sent = matches!(&goodbye_result, Ok(Ok(())));
        let finish_result = send.finish();
        if goodbye_sent && finish_result.is_ok() {
            let remaining = STREAM_WRITER_CLOSE_TIMEOUT.saturating_sub(close_started.elapsed());
            let conn_ref = guard.connection().expect("connection attached");
            wait_for_quic_peer_close(
                async {
                    let _ = conn_ref.closed().await;
                },
                remaining,
            )
            .await;
        }
        guard.close_with(b"once complete");
        goodbye_result
            .map_err(|_| "quic once goodbye flush timed out".to_string())?
            .map_err(|e| format!("quic once goodbye send failed: {e}"))?;
        finish_result.map_err(|e| format!("quic once send finish failed: {e}"))?;
        return Ok(RunnerSessionExit::Completed);
    }

    // Outgoing envelopes share one writer so future QUIC multistream work can
    // change the transport adapter without duplicating the session lifecycle.
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<RunnerEnvelope>(WS_OUTGOING_CAPACITY);
    let writer_jobs = runtime.jobs.clone();
    let writer_task = stream::AbortOnDropJoinHandle::new(tokio::spawn(async move {
        while let Some(env) = out_rx.recv().await {
            let envelope_kind = env.kind();
            let graceful = matches!(env, RunnerEnvelope::Goodbye { .. });
            let terminal_ack = match &env {
                RunnerEnvelope::JobUpdate { payload } if payload.finished => Some((
                    payload.job_id.clone(),
                    payload.update_seq.unwrap_or(u64::MAX),
                )),
                _ => None,
            };
            let send_started = Instant::now();
            match tokio::time::timeout(
                STREAM_FRAME_WRITE_TIMEOUT,
                write_quic_frame(&mut send, &env),
            )
            .await
            {
                Ok(Ok(())) => {
                    if let Some((job_id, seq)) = terminal_ack {
                        writer_jobs.acknowledge_terminal_delivered(&job_id, seq);
                    }
                    observe_runner_stream_writer_send(
                        StreamTransport::Quic,
                        envelope_kind,
                        Some(send_started.elapsed()),
                        RunnerStreamMetricOutcome::Success,
                    );
                }
                Ok(Err(error)) => {
                    observe_runner_stream_writer_send(
                        StreamTransport::Quic,
                        envelope_kind,
                        None,
                        RunnerStreamMetricOutcome::TransportError,
                    );
                    let exit = stream::classify_quic_write_error(&error);
                    tracing::debug!(
                        transport = "quic",
                        writer_exit = ?exit,
                        "zxcz-runner quic writer send failed"
                    );
                    return exit;
                }
                Err(_) => {
                    observe_runner_stream_writer_send(
                        StreamTransport::Quic,
                        envelope_kind,
                        None,
                        RunnerStreamMetricOutcome::Timeout,
                    );
                    return StreamWriterExit::TransportError(
                        "quic frame write timed out on half-open connection".to_string(),
                    );
                }
            }
            if graceful {
                return if send.finish().is_ok() {
                    StreamWriterExit::GracefulClose
                } else {
                    StreamWriterExit::TransportFailed
                };
            }
        }
        if send.finish().is_ok() {
            StreamWriterExit::ChannelClosed
        } else {
            StreamWriterExit::TransportFailed
        }
    }));
    serve_registered_stream(
        StreamTransport::Quic,
        cfg,
        runner_instance_id,
        &registered_jobs,
        out_tx,
        RegisteredStream::Quic {
            reader: QuicFrameReader::new(recv),
            guard,
        },
        writer_task,
        projects,
        runtime,
        runtime.wait_for_shutdown(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quic_client_cleanup_guard_closes_bound_endpoint_on_drop() {
        let endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind local udp");
        let clone_for_check = endpoint.clone();
        {
            let _guard = QuicClientCleanupGuard::new(endpoint);
        }
        // Dropping the guard must have explicitly closed the endpoint, so any
        // new connect attempt fails immediately with EndpointStopping.
        let roots = rustls::RootCertStore::empty();
        let test_quic = QuicClientConfig {
            server_addr: "127.0.0.1:1".to_string(),
            server_name: "localhost".to_string(),
            alpn: "zxcz-agent/1".to_string(),
            connect_timeout_secs: 5,
            keepalive_interval_secs: 15,
        };
        let crypto = build_quic_client_crypto(&test_quic, roots).unwrap();
        let cfg = quinn::ClientConfig::new(Arc::new(crypto));
        let err = clone_for_check
            .connect_with(cfg, "127.0.0.1:1".parse().unwrap(), "localhost")
            .expect_err("closed quic endpoint must reject new connects");
        assert!(
            matches!(err, quinn::ConnectError::EndpointStopping),
            "expected EndpointStopping after guard drop, got {err:?}"
        );
    }
}
