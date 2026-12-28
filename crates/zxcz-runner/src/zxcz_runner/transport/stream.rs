//! Shared registered-stream reads, graceful close, and session loop.

use super::*;

pub(super) type RunnerWebSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub(super) enum StreamRead {
    Envelope(RunnerEnvelope),
    Skip,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StreamWriterExit {
    ChannelClosed,
    GracefulClose,
    TransportFailed,
    TransportError(String),
}

/// Classify a QUIC connection error: `None` means clean peer-initiated close
/// (`error_code == 0`, matching `src/runner_quic.rs`). Abnormal closes return
/// a fixed local category + numeric code only (never peer `reason` text).
pub(super) fn classify_quic_connection_error(error: &quinn::ConnectionError) -> Option<String> {
    use quinn::ConnectionError::*;
    match error {
        ApplicationClosed(c) if c.error_code == quinn::VarInt::from_u32(0) => None,
        ApplicationClosed(c) => Some(format!(
            "quic transport closed with application code {}",
            c.error_code.into_inner()
        )),
        ConnectionClosed(c) => Some(format!(
            "quic transport closed with transport code {}",
            u64::from(c.error_code)
        )),
        TimedOut => Some("quic transport connection timed out".into()),
        Reset => Some("quic transport connection reset".into()),
        LocallyClosed => Some("quic transport closed locally".into()),
        TransportError(e) => Some(format!("quic transport error code {}", u64::from(e.code))),
        VersionMismatch => Some("quic transport version mismatch".into()),
        CidsExhausted => Some("quic transport cids exhausted".into()),
    }
}

pub(super) fn classify_quic_write_error(error: &QuicFrameError) -> StreamWriterExit {
    use quinn::WriteError::*;
    let QuicFrameError::Io(io_err) = error else {
        return StreamWriterExit::TransportError("quic stream write frame error".into());
    };
    let Some(write_err) = io_err
        .get_ref()
        .and_then(|s| s.downcast_ref::<quinn::WriteError>())
    else {
        return StreamWriterExit::TransportError("quic stream write io error".into());
    };
    match write_err {
        ConnectionLost(c) => classify_quic_connection_error(c).map_or(
            StreamWriterExit::TransportFailed,
            StreamWriterExit::TransportError,
        ),
        Stopped(code) => StreamWriterExit::TransportError(format!(
            "quic transport stream stopped with code {}",
            code.into_inner()
        )),
        ClosedStream => {
            StreamWriterExit::TransportError("quic transport write stream closed".into())
        }
        ZeroRttRejected => StreamWriterExit::TransportError("quic transport 0-rtt rejected".into()),
    }
}

fn classify_quic_read_error(error: &QuicFrameError) -> Result<StreamRead, String> {
    use quinn::ReadError::*;
    match error {
        QuicFrameError::EmptyStream => Ok(StreamRead::Closed),
        QuicFrameError::Io(io_err) => {
            let Some(read_err) = io_err
                .get_ref()
                .and_then(|s| s.downcast_ref::<quinn::ReadError>())
            else {
                return Err("quic stream io error".into());
            };
            match read_err {
                ConnectionLost(c) => {
                    classify_quic_connection_error(c).map_or(Ok(StreamRead::Closed), Err)
                }
                Reset(code) => Err(format!(
                    "quic transport stream reset with code {}",
                    code.into_inner()
                )),
                ClosedStream => Err("quic transport stream closed".into()),
                IllegalOrderedRead => Err("quic transport illegal ordered read".into()),
                ZeroRttRejected => Err("quic transport 0-rtt rejected".into()),
            }
        }
        QuicFrameError::Json(_) => Err("quic stream frame decode error".into()),
        QuicFrameError::Oversized { .. } => Err("quic stream frame oversized".into()),
        QuicFrameError::Malformed(_) => Err("quic stream frame malformed".into()),
    }
}

pub(super) enum RegisteredStream {
    WebSocket {
        reader: futures_util::stream::SplitStream<RunnerWebSocket>,
    },
    Quic {
        reader: QuicFrameReader<quinn::RecvStream>,
        connection: quinn::Connection,
        endpoint: quinn::Endpoint,
    },
    #[cfg(test)]
    Test {
        reader: tokio::sync::mpsc::Receiver<StreamRead>,
    },
}

impl RegisteredStream {
    pub(super) async fn receive(&mut self) -> Result<StreamRead, String> {
        use futures_util::StreamExt;

        match self {
            Self::WebSocket { reader, .. } => {
                let message = match reader.next().await {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => {
                        tracing::debug!(
                            transport = "websocket",
                            error = ?error,
                            "webcodex-runner websocket read error"
                        );
                        return Ok(StreamRead::Closed);
                    }
                    None => {
                        tracing::debug!(
                            transport = "websocket",
                            "webcodex-runner websocket stream ended"
                        );
                        return Ok(StreamRead::Closed);
                    }
                };
                if let tokio_tungstenite::tungstenite::Message::Close(frame) = message {
                    if let Some(frame) = frame {
                        tracing::debug!(
                            transport = "websocket",
                            close_code = ?frame.code,
                            close_reason = %frame.reason,
                            "webcodex-runner websocket close frame received"
                        );
                    } else {
                        tracing::debug!(
                            transport = "websocket",
                            "webcodex-runner websocket close frame received"
                        );
                    }
                    return Ok(StreamRead::Closed);
                }
                let text = match message.into_text() {
                    Ok(text) => text,
                    Err(_) => return Ok(StreamRead::Skip),
                };
                match RunnerEnvelope::from_slice(text.as_bytes()) {
                    Ok(envelope) => Ok(StreamRead::Envelope(envelope)),
                    Err(error) => {
                        eprintln!("webcodex-runner websocket malformed envelope: {}", error);
                        Ok(StreamRead::Skip)
                    }
                }
            }
            Self::Quic { reader, .. } => match reader.read_frame().await {
                Ok(envelope) => Ok(StreamRead::Envelope(envelope)),
                Err(error) => match classify_quic_read_error(&error) {
                    Ok(read) => {
                        tracing::debug!(
                            transport = "quic",
                            "webcodex-runner quic stream closed cleanly by peer"
                        );
                        Ok(read)
                    }
                    Err(category) => {
                        tracing::debug!(
                            transport = "quic",
                            category = %category,
                            "webcodex-runner quic stream read error"
                        );
                        Err(category)
                    }
                },
            },
            #[cfg(test)]
            Self::Test { reader } => Ok(reader.recv().await.unwrap_or(StreamRead::Closed)),
        }
    }

    pub(super) async fn finish(
        self,
        graceful: bool,
        writer: Option<tokio::task::JoinHandle<StreamWriterExit>>,
    ) {
        use futures_util::StreamExt;

        match self {
            Self::WebSocket { mut reader } => {
                let Some(mut writer) = writer else {
                    return;
                };
                if !graceful {
                    writer.abort();
                    return;
                }
                // Continue polling the read half while the writer flushes
                // Goodbye and the close frame. One absolute deadline bounds
                // both the writer and peer-close observation.
                let close_deadline = tokio::time::Instant::now() + STREAM_WRITER_CLOSE_TIMEOUT;
                let mut reader_open = true;
                let mut writer_finished = false;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(close_deadline) => {
                            writer.abort();
                            break;
                        }
                        _ = &mut writer => {
                            writer_finished = true;
                            break;
                        }
                        message = reader.next(), if reader_open => {
                            if !matches!(message, Some(Ok(_))) {
                                reader_open = false;
                            }
                        }
                    }
                }
                while writer_finished && reader_open {
                    tokio::select! {
                        _ = tokio::time::sleep_until(close_deadline) => break,
                        message = reader.next() => {
                            if !matches!(message, Some(Ok(message)) if !message.is_close()) {
                                reader_open = false;
                            }
                        }
                    }
                }
            }
            Self::Quic {
                connection,
                endpoint,
                ..
            } => {
                // Graceful order is deliberate: serve_registered_stream has
                // already queued Goodbye and dropped all producers. Let the
                // writer drain it and finish the SendStream first. Quinn's
                // SendStream::finish only queues the FIN; Connection::close is
                // immediate and can discard buffered stream data. Use the same
                // absolute close budget to give the peer a chance to close the
                // connection after receiving Goodbye, then force-close if it
                // does not cooperate. Broken transports skip this grace wait.
                let close_started = tokio::time::Instant::now();
                let writer_graceful =
                    finish_quic_writer(writer, graceful, STREAM_WRITER_CLOSE_TIMEOUT).await;
                if graceful && writer_graceful {
                    let remaining =
                        STREAM_WRITER_CLOSE_TIMEOUT.saturating_sub(close_started.elapsed());
                    wait_for_quic_peer_close(
                        async {
                            let _ = connection.closed().await;
                        },
                        remaining,
                    )
                    .await;
                }
                connection.close(quinn::VarInt::from_u32(0), b"process shutdown");
                endpoint.close(quinn::VarInt::from_u32(0), b"process shutdown");
            }
            #[cfg(test)]
            Self::Test { .. } => {
                if let Some(mut writer) = writer {
                    if graceful {
                        let _ =
                            tokio::time::timeout(STREAM_WRITER_CLOSE_TIMEOUT, &mut writer).await;
                    } else {
                        writer.abort();
                    }
                }
            }
        }
    }
}

pub(super) async fn finish_quic_writer(
    writer: Option<tokio::task::JoinHandle<StreamWriterExit>>,
    graceful: bool,
    timeout: Duration,
) -> bool {
    let Some(mut writer) = writer else {
        return false;
    };
    if !graceful {
        writer.abort();
        return false;
    }
    match tokio::time::timeout(timeout, &mut writer).await {
        Ok(Ok(StreamWriterExit::GracefulClose)) => true,
        Ok(_) => false,
        Err(_) => {
            writer.abort();
            false
        }
    }
}

pub(super) async fn wait_for_quic_peer_close<F>(peer_closed: F, timeout: Duration)
where
    F: std::future::Future<Output = ()>,
{
    if timeout.is_zero() {
        return;
    }
    let _ = tokio::time::timeout(timeout, peer_closed).await;
}

pub(super) async fn serve_registered_stream<F>(
    transport: StreamTransport,
    cfg: &RunnerConfig,
    runner_instance_id: &str,
    registered_jobs: &ShellJobInventory,
    out_tx: tokio::sync::mpsc::Sender<RunnerEnvelope>,
    stream: RegisteredStream,
    writer_task: tokio::task::JoinHandle<StreamWriterExit>,
    initial_projects: InitialProjectInventory,
    runtime: &RunnerRuntimeState,
    shutdown: F,
) -> Result<RunnerSessionExit, String>
where
    F: std::future::Future<Output = ()>,
{
    serve_registered_stream_with_liveness(
        transport,
        cfg,
        runner_instance_id,
        registered_jobs,
        out_tx,
        stream,
        writer_task,
        initial_projects,
        runtime,
        shutdown,
        RUNNER_STREAM_LIVENESS_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_registered_stream_with_liveness<F>(
    transport: StreamTransport,
    cfg: &RunnerConfig,
    runner_instance_id: &str,
    registered_jobs: &ShellJobInventory,
    out_tx: tokio::sync::mpsc::Sender<RunnerEnvelope>,
    mut stream: RegisteredStream,
    mut writer_task: tokio::task::JoinHandle<StreamWriterExit>,
    initial_projects: InitialProjectInventory,
    runtime: &RunnerRuntimeState,
    shutdown: F,
    liveness_timeout: Duration,
) -> Result<RunnerSessionExit, String>
where
    F: std::future::Future<Output = ()>,
{
    let sink = match transport {
        StreamTransport::WebSocket => RunnerSink::WebSocket {
            tx: out_tx.clone(),
            client_id: cfg.client_id.clone(),
            runner_instance_id: runner_instance_id.to_string(),
        },
        StreamTransport::Quic => RunnerSink::Quic {
            tx: out_tx.clone(),
            client_id: cfg.client_id.clone(),
            runner_instance_id: runner_instance_id.to_string(),
        },
    };
    let jobs = runtime.jobs.clone();
    jobs.install_sink(sink.clone());
    jobs.replay_snapshots_since(registered_jobs);
    let mut ping_interval = tokio::time::interval(transport.ping_interval());
    ping_interval.tick().await;
    let mut session_error = None;
    // Subscribe before starting/reusing the scan so concurrent mutations cannot
    // be lost between admitting a scanner and establishing this stream's watch.
    let mut project_inventory_refresh_rx = runtime.project_inventory_changes();
    let (sync, mut initial_scan) = match initial_projects {
        InitialProjectInventory::Snapshot(projects) => {
            (Some(paged_sync_after_registration(projects)), None)
        }
        InitialProjectInventory::Scan => match runtime.initial_project_scan(cfg) {
            Ok(receiver) => (None, Some(receiver)),
            Err(error) => {
                session_error = Some(error);
                (None, None)
            }
        },
        #[cfg(test)]
        InitialProjectInventory::Disabled => (None, None),
    };
    let mut last_scan_publication: Option<ProjectScanPublication> = None;
    let mut project_inventory = if initial_scan.is_some() {
        StreamingProjectInventoryCoordinator::pending_scan()
    } else {
        StreamingProjectInventoryCoordinator::new(sync)
    };
    project_inventory.queue_pending(transport, &out_tx);
    let mut shutdown = Box::pin(shutdown);
    let mut shutdown_requested = false;
    let mut writer_observed = false;
    let mut liveness_deadline = tokio::time::Instant::now() + liveness_timeout;
    let mut last_clock_mono = tokio::time::Instant::now();
    let mut last_clock_wall = chrono::Utc::now().timestamp();

    loop {
        if session_error.is_some() {
            break;
        }
        let project_inventory_retry_at = project_inventory.retry_at();
        let project_inventory_retry_deadline =
            project_inventory_retry_at.unwrap_or_else(tokio::time::Instant::now);
        tokio::select! {
            publication = async {
                let receiver = initial_scan.as_mut().expect("guarded pending scan");
                runtime.next_project_scan_publication(receiver, last_scan_publication.as_ref()).await
            }, if initial_scan.is_some() => {
                // A result and a mutation can become ready together. Keep the
                // receiver pending until the known dirty notification replaces
                // or refreshes it, rather than publishing the older catalog.
                if project_inventory_refresh_rx.has_changed().unwrap_or(false) {
                    continue;
                }
                let publication = match publication {
                    Ok(publication) => publication,
                    Err(_) if last_scan_publication.is_some() => {
                        // The catalog is already published; only its Git details
                        // are unavailable, and absent fields already mean unknown.
                        initial_scan = None;
                        last_scan_publication = None;
                        continue;
                    }
                    Err(error) => {
                        session_error = Some(error.to_string());
                        break;
                    }
                };
                let projects = (*publication.projects).clone();
                if publication.complete {
                    initial_scan = None;
                    last_scan_publication = None;
                } else {
                    last_scan_publication = Some(publication);
                }
                project_inventory.replace_projects(projects, transport, &out_tx, "project_inventory_background_scan");
            }
            _ = tokio::time::sleep_until(project_inventory_retry_deadline), if project_inventory_retry_at.is_some() => {
                project_inventory.retry_pending_now(transport, &out_tx);
            }
            refresh = project_inventory_refresh_rx.changed() => {
                if refresh.is_ok() && project_inventory.supported {
                    if last_scan_publication.is_some() {
                        project_inventory.refresh_from_project_metadata(
                            transport,
                            cfg,
                            runtime,
                            &out_tx,
                            "project_inventory_refresh_while_enriching",
                        );
                    }
                    // Project mutations and Server-requested resnapshots use
                    // the same worker as startup. Git probes must never hold
                    // the stream reader while new requests or pings are queued.
                    match runtime.initial_project_scan(cfg) {
                        Ok(receiver) => initial_scan = Some(receiver),
                        Err(error) => session_error = Some(error),
                    }
                }
            }
            _ = &mut shutdown => {
                runtime.request_shutdown_signal();
                shutdown_requested = true;
                break;
            }
            writer = &mut writer_task => {
                writer_observed = true;
                let reason_code = match writer {
                    Ok(StreamWriterExit::ChannelClosed) => "writer_channel_closed",
                    Ok(StreamWriterExit::GracefulClose) => "writer_graceful_close_unexpected",
                    Ok(StreamWriterExit::TransportFailed) => "writer_transport_failed",
                    Ok(StreamWriterExit::TransportError(error)) => {
                        session_error = Some(error);
                        "writer_transport_error"
                    }
                    Err(error) if error.is_panic() => "writer_task_panicked",
                    Err(_) => "writer_task_cancelled",
                };
                tracing::debug!(
                    transport = transport.name(),
                    reason_code,
                    "webcodex-runner stream writer ended; terminating session"
                );
                break;
            }
            _ = tokio::time::sleep_until(liveness_deadline) => {
                tracing::warn!(
                    transport = transport.name(),
                    timeout_secs = liveness_timeout.as_secs(),
                    "webcodex-runner stream liveness timeout; closing stale session to reconnect"
                );
                break;
            }
            read = stream.receive() => {
                match read {
                    Ok(StreamRead::Envelope(envelope)) => {
                        liveness_deadline = tokio::time::Instant::now() + liveness_timeout;
                        if let Some(error) = handle_stream_envelope(
                            transport,
                            envelope,
                            cfg,
                            &sink,
                            &out_tx,
                            &mut project_inventory,
                            runtime,
                        ) {
                            session_error = Some(error);
                            break;
                        }
                    }
                    Ok(StreamRead::Skip) => {
                        // Do not reset liveness_deadline on skipped/malformed frames;
                        // yielding to select! ensures liveness timeout cannot be starved.
                        continue;
                    }
                    Ok(StreamRead::Closed) => break,
                    Err(error) => {
                        session_error = Some(error);
                        break;
                    }
                }
            }
            _ = ping_interval.tick() => {
                let now_mono = tokio::time::Instant::now();
                let now_wall = chrono::Utc::now().timestamp();
                let wall_delta = now_wall.saturating_sub(last_clock_wall);
                let mono_delta = now_mono.saturating_duration_since(last_clock_mono).as_secs() as i64;
                last_clock_mono = now_mono;
                last_clock_wall = now_wall;
                if wall_delta.saturating_sub(mono_delta)
                    >= RUNNER_SLEEP_WAKE_JUMP_THRESHOLD.as_secs() as i64
                {
                    tracing::warn!(
                        transport = transport.name(),
                        wall_delta_secs = wall_delta,
                        mono_delta_secs = mono_delta,
                        "webcodex-runner detected host sleep/wake clock jump; tightening liveness probe"
                    );
                    let post_wake_deadline = now_mono + RUNNER_POST_WAKE_PROBE_TIMEOUT;
                    if post_wake_deadline < liveness_deadline {
                        liveness_deadline = post_wake_deadline;
                    }
                }
                tracing::debug!(
                    transport = transport.name(),
                    "webcodex-runner stream keepalive ping"
                );
                send_provider_metadata(transport, &out_tx, &runtime.config, None);
                // An acknowledgement can be dropped if the Server's outbound
                // channel is saturated. Re-sending the exact pending page is
                // idempotent and gives the sync a bounded periodic recovery path.
                // When the Server explicitly reported staging pressure, the
                // dedicated backoff timer owns retry timing so keepalive cannot
                // collapse that bounded delay into an eager resend.
                if project_inventory.retry_at().is_none() {
                    project_inventory.queue_pending(transport, &out_tx);
                }
                let _ = try_send_runner_stream_control(
                    transport,
                    &out_tx,
                    RunnerEnvelope::Ping { ts: now_wall },
                );
            }
        }
    }

    if shutdown_requested {
        let queue_started = Instant::now();
        match tokio::time::timeout(
            TRANSPORT_CONTROL_SEND_TIMEOUT,
            out_tx.send(RunnerEnvelope::Goodbye {
                reason: Some("process shutdown".to_string()),
            }),
        )
        .await
        {
            Ok(Ok(())) => observe_runner_stream_outgoing_channel(
                transport,
                "goodbye",
                Some(queue_started.elapsed()),
                false,
                RunnerStreamMetricOutcome::Success,
            ),
            Ok(Err(_)) => observe_runner_stream_outgoing_channel(
                transport,
                "goodbye",
                None,
                false,
                RunnerStreamMetricOutcome::Closed,
            ),
            Err(_) => observe_runner_stream_outgoing_channel(
                transport,
                "goodbye",
                None,
                false,
                RunnerStreamMetricOutcome::Timeout,
            ),
        }
    } else if jobs.has_work() {
        tracing::warn!(
            transport = transport.name(),
            "webcodex-runner stream disconnected with active jobs; reconnecting without waiting"
        );
    }
    drop(sink);
    drop(out_tx);
    let writer = (!writer_observed).then_some(writer_task);
    stream.finish(shutdown_requested, writer).await;
    if !shutdown_requested {
        observe_runner_stream_disconnect(transport);
    }
    if let Some(error) = session_error {
        return Err(error);
    }
    Ok(if shutdown_requested {
        RunnerSessionExit::Shutdown
    } else {
        RunnerSessionExit::TransportDisconnected
    })
}
