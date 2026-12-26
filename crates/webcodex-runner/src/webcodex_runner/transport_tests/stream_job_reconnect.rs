#[cfg(unix)]
mod stream_job_reconnect {
    use super::*;
    use webcodex_core::runner_protocol::{read_quic_register_frame, RunnerRegisterRequest};

    const INSTANCE: &str = "inst-job-reconnect";

    enum Listener {
        WebSocket(TcpListener),
        Quic(quinn::Endpoint),
    }

    enum Peer {
        WebSocket(Box<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>>),
        Quic(quinn::Connection, quinn::SendStream, quinn::RecvStream),
    }

    impl Listener {
        async fn accept(&self) -> (Peer, RunnerRegisterRequest) {
            match self {
                Self::WebSocket(listener) => {
                    let (stream, _) = listener.accept().await.unwrap();
                    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
                    let mut ws = tokio_tungstenite::accept_hdr_async(
                        stream,
                        |request: &Request, response: Response| {
                            assert!(request.headers().get("authorization").is_some_and(
                                |value| value == "Bearer test-token"
                            ), "runner must authenticate each WebSocket connection");
                            Ok(response)
                        },
                    ).await.unwrap();
                    let register = read_register(&mut ws).await;
                    (Peer::WebSocket(Box::new(ws)), register)
                }
                Self::Quic(endpoint) => {
                    let conn = endpoint.accept().await.unwrap().await.unwrap();
                    let (send, mut recv) = conn.accept_bi().await.unwrap();
                    let (register, token) = read_quic_register_frame(&mut recv).await.unwrap().into_parts();
                    assert!(token.as_deref() == Some("test-token"), "runner must authenticate each QUIC connection");
                    (Peer::Quic(conn, send, recv), register)
                }
            }
        }
    }

    impl Peer {
        async fn send(&mut self, envelope: RunnerEnvelope) {
            match self {
                Self::WebSocket(ws) => ws
                    .send(WsMessage::Text(envelope.to_json().unwrap().into()))
                    .await
                    .unwrap(),
                Self::Quic(_, send, _) => write_quic_frame(send, &envelope).await.unwrap(),
            }
        }

        async fn update_matching(
            &mut self,
            matches: impl Fn(&RunnerJobUpdateRequest) -> bool,
        ) -> RunnerJobUpdateRequest {
            loop {
                let envelope = match self {
                    Self::WebSocket(ws) => {
                        let msg = ws.next().await.expect("stream closed").unwrap();
                        if !msg.is_text() {
                            continue;
                        }
                        RunnerEnvelope::from_slice(msg.into_text().unwrap().as_bytes()).unwrap()
                    }
                    Self::Quic(_, _, recv) => read_quic_frame(recv).await.unwrap(),
                };
                if let RunnerEnvelope::JobUpdate { payload } = envelope {
                    assert_eq!(payload.job_id, "job-active");
                    assert_eq!(payload.request_id.as_deref(), Some("req-active-job"));
                    assert_eq!(payload.client_id, "oe");
                    assert_eq!(payload.runner_instance_id, INSTANCE);
                    if matches(&payload) {
                        return payload;
                    }
                }
            }
        }

        async fn disconnect(self) {
            match self {
                Self::WebSocket(mut ws) => ws.send(WsMessage::Close(None)).await.unwrap(),
                Self::Quic(conn, _, _) => conn.close(0u32.into(), b"test reconnect"),
            }
        }
    }

    async fn assert_job_survives(
        server: Listener,
        cfg: RunnerConfig,
        quic_roots: Option<rustls::RootCertStore>,
    ) {
        let cwd = tempfile::tempdir().unwrap();
        let mut request = start_job_request(
            cwd.path(),
            "printf 'started\n' >> effects; printf 'before\n'; \
             while [ ! -f resume ]; do sleep 0.05; done; printf 'after\n'",
        );
        request.timeout_secs = 12;
        let request_id = request.request_id.clone();
        let runtime = test_runtime(&cfg);
        let runner = async {
            for _ in 0..2 {
                let exit = match &quic_roots {
                    Some(roots) => quic::quic_session_with_test_roots(
                        &cfg, INSTANCE, &runtime, roots.clone(),
                    )
                    .await
                    .unwrap(),
                    None => websocket::websocket_session_classified(
                        &cfg,
                        InitialProjectInventory::Disabled,
                        INSTANCE,
                        &runtime,
                    )
                    .await
                    .unwrap(),
                };
                assert_eq!(exit, RunnerSessionExit::TransportDisconnected);
            }
        };
        let peer = async {
            let (mut first, initial) = server.accept().await;
            assert_eq!(initial.runner_instance_id, INSTANCE);
            assert!(initial.job_inventory.unwrap().jobs.is_empty());
            first.send(registered_test_ack()).await;
            first.send(RunnerEnvelope::Request { request }).await;
            let before = first
                .update_matching(|update| {
                    !update.finished && update.log_snapshot.as_ref()
                        .is_some_and(|log| log.stdout.tail == "before\n")
                })
                .await;

            first.disconnect().await;
            let (mut second, reconnect) = server.accept().await;
            assert_eq!(reconnect.runner_instance_id, INSTANCE);
            let inventory = reconnect.job_inventory.unwrap();
            assert!(inventory.active_complete);
            let [active] = inventory.jobs.as_slice() else {
                panic!("reconnect must register exactly the original job");
            };
            assert_eq!(active.job_id, before.job_id);
            assert_eq!(active.request_id, request_id);
            assert_eq!(active.status, "running");
            assert!(active.update_seq >= before.update_seq.unwrap());
            assert_eq!(active.stdout.tail, "before\n");

            // Finish after registration captured the running job and before the
            // ACK installs the replacement sink, so terminal delivery must replay.
            std::fs::write(cwd.path().join("resume"), []).unwrap();
            loop {
                if let Some(finished) = runtime.jobs.inventory().jobs.into_iter().find(
                    |job| job.exit_code.is_some() || job.error.is_some()
                ) {
                    assert_eq!(finished.exit_code, Some(0), "{:?}", finished.error);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            second.send(registered_test_ack()).await;
            let terminal = second.update_matching(|update| update.finished).await;
            assert_eq!(terminal.exit_code, Some(0));
            assert!(terminal.update_seq.unwrap() > active.update_seq);
            let stdout = terminal.log_snapshot.unwrap().stdout;
            assert_eq!(stdout.tail, "before\nafter\n");
            assert_eq!(stdout.next_line, active.stdout.next_line + 1);
            assert_eq!(std::fs::read_to_string(cwd.path().join("effects")).unwrap(), "started\n");
            second.disconnect().await;
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(runner, peer);
        })
        .await
        .expect("runner and test peer must complete two sessions");
    }

    #[tokio::test]
    async fn websocket_replays_job_completion_across_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = test_runner_config(format!("http://{}", listener.local_addr().unwrap()));
        assert_job_survives(Listener::WebSocket(listener), cfg, None).await;
    }

    fn make_test_quic_server() -> (quinn::Endpoint, RunnerConfig, rustls::RootCertStore) {
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let alpn = crate::webcodex_runner::default_quic_alpn();
        let mut server = rustls::ServerConfig::builder_with_provider(quic::rustls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        server.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        let server = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(server)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut cfg = test_runner_config("http://127.0.0.1:9".to_string());
        cfg.transport = Some(TRANSPORT_QUIC.to_string());
        cfg.quic = Some(QuicClientConfig {
            server_addr: endpoint.local_addr().unwrap().to_string(),
            server_name: "localhost".to_string(),
            alpn,
            connect_timeout_secs: 3,
            keepalive_interval_secs: 1,
        });
        (endpoint, cfg, roots)
    }

    #[tokio::test]
    async fn quic_replays_job_completion_across_reconnect() {
        let (endpoint, cfg, roots) = make_test_quic_server();
        assert_job_survives(Listener::Quic(endpoint), cfg, Some(roots)).await;
    }

    #[tokio::test]
    async fn quic_post_ack_close_code_distinguishes_clean_reconnect_and_auto_fallback() {
        use supervisor::{decide_stream_session, StreamSessionDecision, StreamSupervisorMode};
        let assert_abnormal = |classified: Result<RunnerSessionExit, RunnerTransportError>| {
            assert!(matches!(classified, Err(RunnerTransportError::Transient(_))), "{classified:?}");
            let auto = decide_stream_session(StreamSupervisorMode::Auto, StreamTransport::Quic, false, classified.clone());
            let strict = decide_stream_session(StreamSupervisorMode::Strict(StreamTransport::Quic), StreamTransport::Quic, false, classified);
            assert!(matches!(auto, StreamSessionDecision::TryNext(_)), "{auto:?}");
            assert!(matches!(strict, StreamSessionDecision::Reconnect(Some(_))), "{strict:?}");
        };
        for close_mode in [0u8, 1, 2] {
            let (endpoint, cfg, roots) = make_test_quic_server();
            let runtime = test_runtime(&cfg);
            let server = Listener::Quic(endpoint);
            let (session_result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
                let runner = quic::quic_session_with_test_roots(&cfg, INSTANCE, &runtime, roots);
                let peer = async {
                    let (mut peer, _) = server.accept().await;
                    peer.send(registered_test_ack()).await;
                    peer.send(RunnerEnvelope::Ping { ts: 1 }).await;
                    let Peer::Quic(conn, mut send, mut recv) = peer else { unreachable!() };
                    while !matches!(read_quic_frame(&mut recv).await.unwrap(), RunnerEnvelope::Pong { ts: 1 }) {}
                    match close_mode {
                        0 => conn.close(0u32.into(), b"session complete"),
                        1 => conn.close(42u32.into(), b"certificate unauthorized invalid"),
                        _ => {
                            send.reset(7u32.into()).unwrap();
                            let _ = conn.closed().await;
                        }
                    }
                };
                tokio::join!(runner, peer)
            })
            .await
            .expect("quic close-classification session must finish promptly");
            let classified = session_result.map_err(classify_session_error);
            if close_mode == 0 {
                assert_eq!(classified, Ok(RunnerSessionExit::TransportDisconnected));
                assert_eq!(decide_stream_session(StreamSupervisorMode::Auto, StreamTransport::Quic, false, classified.clone()), StreamSessionDecision::Reconnect(None));
                assert_eq!(decide_stream_session(StreamSupervisorMode::Strict(StreamTransport::Quic), StreamTransport::Quic, false, classified), StreamSessionDecision::Reconnect(None));
            } else {
                assert_abnormal(classified);
            }
        }
        // Deterministic writer-first failure must also propagate classified QUIC error.
        let cfg = test_runner_config("http://127.0.0.1:9".to_string());
        let runtime = RunnerRuntimeState::new(&cfg, PathBuf::new());
        let (_in_tx, in_rx) = mpsc::channel::<StreamRead>(4);
        let (out_tx, _out_rx) = mpsc::channel::<RunnerEnvelope>(4);
        let write_err = QuicFrameError::Io(std::io::Error::from(quinn::WriteError::ConnectionLost(
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: quinn::VarInt::from_u32(42),
                reason: b"certificate unauthorized".as_slice().into(),
            }),
        )));
        let writer = tokio::spawn(async move { stream::classify_quic_write_error(&write_err) });
        let exit = stream::serve_registered_stream_with_liveness(
            StreamTransport::Quic, &cfg, INSTANCE, &ShellJobInventory::default(), out_tx,
            RegisteredStream::Test { reader: in_rx }, writer, InitialProjectInventory::Disabled,
            &runtime, std::future::pending::<()>(), Duration::from_secs(5),
        ).await;
        assert_abnormal(exit.map_err(classify_session_error));
    }
}
