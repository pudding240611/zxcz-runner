
#[test]
fn runner_stream_telemetry_is_fail_open() {
    observe_runtime_metric_fail_open(|| panic!("synthetic metric sink failure"));
}

#[test]
fn runner_stream_default_info_filter_silences_routine_ping_envelopes_while_preserving_disconnects_and_backpressure(
) {
    #[derive(Clone, Default)]
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    struct Writer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = Writer;
        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.clone())
        }
    }
    let capture = |filter: &str, f: fn()| -> String {
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    };
    fn emit() {
        observe_runner_stream_incoming_envelope(StreamTransport::WebSocket, "ping");
        observe_runner_stream_request_dispatch_wait(
            StreamTransport::WebSocket,
            Duration::from_millis(2),
        );
        observe_runner_stream_outgoing_channel(
            StreamTransport::WebSocket,
            "pong",
            Some(Duration::from_millis(1)),
            false,
            RunnerStreamMetricOutcome::Success,
        );
        observe_runner_stream_writer_send(
            StreamTransport::WebSocket,
            "pong",
            Some(Duration::from_millis(1)),
            RunnerStreamMetricOutcome::Success,
        );
        observe_runner_stream_outgoing_channel(
            StreamTransport::WebSocket,
            "result",
            Some(Duration::from_millis(5)),
            true,
            RunnerStreamMetricOutcome::Success,
        );
        observe_runner_stream_writer_send(
            StreamTransport::WebSocket,
            "result",
            None,
            RunnerStreamMetricOutcome::TransportError,
        );
        observe_runner_stream_disconnect(StreamTransport::WebSocket);
    }

    let info_logs = capture("info", emit);
    assert!(
        !info_logs.contains("runner_stream_incoming_envelopes_total"),
        "routine incoming envelopes must be silenced at INFO: {info_logs}"
    );
    assert!(
        !info_logs.contains("runner_stream_request_dispatch_wait_seconds"),
        "routine dispatch wait must be silenced at INFO: {info_logs}"
    );
    assert!(
        !info_logs.contains("envelope_kind=\"ping\"")
            && !info_logs.contains("envelope_kind=\"pong\""),
        "routine ping/pong envelopes must be silenced at INFO: {info_logs}"
    );
    assert!(
        info_logs.contains("runner_stream_outgoing_backpressure_total")
            && info_logs.contains("outcome=\"transport_error\"")
            && info_logs.contains("runner_stream_session_disconnects_total"),
        "backpressure, errors, and disconnects must stay visible at INFO: {info_logs}"
    );

    let debug_logs = capture("debug", emit);
    assert!(
        debug_logs.contains("runner_stream_incoming_envelopes_total")
            && debug_logs.contains("envelope_kind=\"ping\"")
            && debug_logs.contains("envelope_kind=\"pong\""),
        "opt-in DEBUG filter must restore routine ping/pong metrics: {debug_logs}"
    );
}

#[tokio::test]
async fn runner_stream_liveness_timeout_closes_half_open_socket_for_reconnect() {
    let cfg = test_runner_config("http://127.0.0.1:9".to_string());
    let runtime = RunnerRuntimeState::new(&cfg, PathBuf::new());
    let (_in_tx, in_rx) = mpsc::channel::<StreamRead>(4);
    let (out_tx, mut out_rx) = mpsc::channel::<RunnerEnvelope>(4);
    let writer_task = tokio::spawn(async move {
        while out_rx.recv().await.is_some() {}
        StreamWriterExit::ChannelClosed
    });
    let exit = tokio::time::timeout(
        Duration::from_secs(2),
        stream::serve_registered_stream_with_liveness(
            StreamTransport::WebSocket,
            &cfg,
            "inst-liveness",
            &ShellJobInventory::default(),
            out_tx,
            RegisteredStream::Test { reader: in_rx },
            writer_task,
            InitialProjectInventory::Disabled,
            &runtime,
            std::future::pending::<()>(),
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("half-open runner stream must exit on liveness timeout")
    .expect("liveness timeout must return clean reconnect exit");
    assert_eq!(exit, RunnerSessionExit::TransportDisconnected);

    // Continuous malformed/non-text skipped frames must not starve liveness timeout.
    let (skip_tx, skip_rx) = mpsc::channel::<StreamRead>(4);
    let _spammer = tokio::spawn(async move {
        while skip_tx.send(StreamRead::Skip).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let (out_tx2, mut out_rx2) = mpsc::channel::<RunnerEnvelope>(4);
    let writer_task2 = tokio::spawn(async move {
        while out_rx2.recv().await.is_some() {}
        StreamWriterExit::ChannelClosed
    });
    let exit2 = tokio::time::timeout(
        Duration::from_secs(2),
        stream::serve_registered_stream_with_liveness(
            StreamTransport::WebSocket,
            &cfg,
            "inst-liveness-2",
            &ShellJobInventory::default(),
            out_tx2,
            RegisteredStream::Test { reader: skip_rx },
            writer_task2,
            InitialProjectInventory::Disabled,
            &runtime,
            std::future::pending::<()>(),
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("skipped frames must not starve liveness timeout")
    .expect("liveness timeout must return clean reconnect exit");
    assert_eq!(exit2, RunnerSessionExit::TransportDisconnected);
}

#[test]
fn runner_stream_telemetry_dimensions_are_closed_and_payload_safe() {
    assert_eq!(
        [
            StreamTransport::WebSocket.name(),
            StreamTransport::Quic.name()
        ],
        ["websocket", "quic"]
    );
    assert_eq!(
        [
            RunnerStreamMetricOutcome::Success.as_str(),
            RunnerStreamMetricOutcome::Closed.as_str(),
            RunnerStreamMetricOutcome::Backpressure.as_str(),
            RunnerStreamMetricOutcome::TransportError.as_str(),
            RunnerStreamMetricOutcome::Timeout.as_str(),
        ],
        [
            "success",
            "closed",
            "backpressure",
            "transport_error",
            "timeout"
        ]
    );
    assert_eq!(bounded_stream_envelope_kind("result"), "result");
    assert_eq!(bounded_stream_envelope_kind("job_update"), "job_update");
    assert_eq!(
        bounded_stream_envelope_kind("project_inventory_status"),
        "project_inventory"
    );
    assert_eq!(
        bounded_stream_envelope_kind("runtime_metadata"),
        "provider_metadata"
    );
    assert_eq!(
        bounded_stream_envelope_kind("/private/path?token=secret"),
        "control"
    );
}

#[test]
fn runner_stream_telemetry_failed_outcomes_never_emit_success_latency_samples() {
    let duration = Some(Duration::from_millis(9));
    assert_eq!(
        successful_stream_duration(RunnerStreamMetricOutcome::Success, duration),
        duration
    );
    assert_eq!(
        successful_stream_duration(RunnerStreamMetricOutcome::Closed, duration),
        None
    );
    assert_eq!(
        successful_stream_duration(RunnerStreamMetricOutcome::Backpressure, duration),
        None
    );
    assert_eq!(
        successful_stream_duration(RunnerStreamMetricOutcome::TransportError, duration),
        None
    );
    assert_eq!(
        successful_stream_duration(RunnerStreamMetricOutcome::Timeout, duration),
        None
    );
}

#[test]
fn runner_stream_control_admission_preserves_best_effort_full_and_closed_semantics() {
    for transport in [StreamTransport::WebSocket, StreamTransport::Quic] {
        let (tx, mut rx) = mpsc::channel(1);
        assert!(try_send_runner_stream_control(
            transport,
            &tx,
            RunnerEnvelope::Pong { ts: 1 },
        ));
        assert!(
            !try_send_runner_stream_control(transport, &tx, RunnerEnvelope::Pong { ts: 2 },),
            "a full best-effort control queue must reject immediately"
        );
        assert!(matches!(rx.try_recv(), Ok(RunnerEnvelope::Pong { ts: 1 })));
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        drop(rx);
        assert!(
            !try_send_runner_stream_control(transport, &tx, RunnerEnvelope::Pong { ts: 3 },),
            "a closed control queue must stay non-blocking and fail"
        );
    }
}

fn test_push_sink(
    transport: StreamTransport,
    capacity: usize,
) -> (RunnerSink, mpsc::Receiver<RunnerEnvelope>) {
    let (tx, rx) = mpsc::channel(capacity);
    let sink = match transport {
        StreamTransport::WebSocket => RunnerSink::WebSocket {
            tx,
            client_id: "metric-client".to_string(),
            runner_instance_id: "metric-instance".to_string(),
        },
        StreamTransport::Quic => RunnerSink::Quic {
            tx,
            client_id: "metric-client".to_string(),
            runner_instance_id: "metric-instance".to_string(),
        },
    };
    (sink, rx)
}

fn test_command_result(duration_ms: Option<u64>) -> CommandResult {
    CommandResult {
        exit_code: Some(0),
        stdout: Some("ok\n".to_string()),
        stderr: None,
        duration_ms,
        error: None,
    }
}

fn test_job_update() -> RunnerJobUpdateRequest {
    RunnerJobUpdateRequest {
        client_id: "metric-client".to_string(),
        runner_instance_id: "metric-instance".to_string(),
        job_id: "metric-job".to_string(),
        request_id: Some("metric-request".to_string()),
        update_seq: Some(1),
        status: "running".to_string(),
        stdout_chunk: None,
        stderr_chunk: None,
        log_snapshot: None,
        exit_code: None,
        duration_ms: None,
        error: None,
        command_execution_state: None,
        validation_progress: None,
        test_count_evidence: None,
        format_mutation: None,
        build_artifacts: None,
        activity: None,
        finished: false,
    }
}

#[test]
fn runner_stream_telemetry_websocket_and_quic_share_result_and_job_update_queue_semantics() {
    for transport in [StreamTransport::WebSocket, StreamTransport::Quic] {
        let (sink, mut rx) = test_push_sink(transport, 4);
        assert_eq!(
            sink.submit_result("result-request".to_string(), test_command_result(Some(4)))
                .unwrap(),
            ResultSubmission::Accepted
        );
        sink.send_job_update(&test_job_update()).unwrap();

        assert!(matches!(
            rx.blocking_recv(),
            Some(RunnerEnvelope::Result { .. })
        ));
        assert!(matches!(
            rx.blocking_recv(),
            Some(RunnerEnvelope::JobUpdate { .. })
        ));
    }
}

#[test]
fn runner_stream_telemetry_closed_channel_preserves_transport_closed_result_semantics() {
    for transport in [StreamTransport::WebSocket, StreamTransport::Quic] {
        let (sink, rx) = test_push_sink(transport, 1);
        drop(rx);
        let error = sink
            .submit_result("closed-request".to_string(), test_command_result(Some(2)))
            .expect_err("closed writer channel must reject result submission");
        assert!(matches!(error, SubmitResultError::TransportClosed(_)));
    }
}

#[test]
fn runner_stream_telemetry_concurrent_results_remain_distinct_on_one_stream_writer_queue() {
    for transport in [StreamTransport::WebSocket, StreamTransport::Quic] {
        let (sink, mut rx) = test_push_sink(transport, 4);
        let left = sink.clone();
        let right = sink.clone();
        let left_thread = thread::spawn(move || {
            left.submit_result("left".to_string(), test_command_result(Some(1)))
                .unwrap();
        });
        let right_thread = thread::spawn(move || {
            right
                .submit_result("right".to_string(), test_command_result(Some(1)))
                .unwrap();
        });
        left_thread.join().unwrap();
        right_thread.join().unwrap();

        let mut request_ids = Vec::new();
        for _ in 0..2 {
            let Some(RunnerEnvelope::Result { payload }) = rx.blocking_recv() else {
                panic!("expected Result envelope");
            };
            request_ids.push(payload.result.request_id);
        }
        request_ids.sort();
        assert_eq!(request_ids, ["left", "right"]);
    }
}

fn test_runner_config(server_url: String) -> RunnerConfig {
    RunnerConfig {
        server_url,
        server_url_override: None,
        token: "test-token".to_string(),
        client_id: "oe".to_string(),
        display_name: Some("OE agent".to_string()),
        owner: Some("tester".to_string()),
        hostname: Some("oe-host".to_string()),
        host_context: None,
        project_registry_dir: None,
        poll_interval_ms: 10,
        capabilities: Some(RunnerCapabilities {
            git: true,
            ..RunnerCapabilities::default()
        }),
        max_concurrent_jobs: Some(1),
        // Transport tests run jobs in a temp dir and are not about the
        // filesystem boundary; RunnerPolicy::default() is fail-closed.
        policy: RunnerPolicy {
            allow_cwd_anywhere: true,
            ..RunnerPolicy::default()
        },
        transport: Some(TRANSPORT_WEBSOCKET.to_string()),
        websocket_connect_timeout_secs:
            crate::webcodex_runner::default_websocket_connect_timeout_secs(),
        quic: None,
        shell: ShellConfig::default(),
        instructions: super::super::config::InstructionsConfig::default(),
    }
}

fn polling_runner_config(server_url: String, project_registry_dir: PathBuf) -> RunnerConfig {
    let mut cfg = test_runner_config(server_url);
    cfg.transport = Some(TRANSPORT_POLLING.to_string());
    cfg.project_registry_dir = Some(project_registry_dir);
    cfg
}

fn synthetic_project_summary(index: usize, path_bytes: Option<usize>) -> RunnerProjectSummary {
    let path = match path_bytes {
        Some(bytes) => format!("/{}", "x".repeat(bytes.saturating_sub(1))),
        None => format!("/tmp/project-{index:04}"),
    };
    RunnerProjectSummary {
        deferred_root_path: None,
        registration_incarnation: None,
        id: format!("project-{index:04}"),
        name: Some(format!("Project {index:04}")),
        path,
        allow_patch: true,
        kind: None,
        registration_source: None,
        description: None,
        hooks: Vec::new(),
        disabled: false,
        revision: Some(format!("sha256:{index:064x}")),
        root_fingerprint: None,
        lineage: None,
        git_branch: None,
        git_head: None,
        git_dirty: None,
        updated_at: index as i64,
        shell_profile: None,
    }
}

fn inventory_status(
    state: &str,
    generation: &str,
    total_reported: usize,
    total_synced: usize,
) -> ShellProjectInventoryStatus {
    ShellProjectInventoryStatus {
        sync_state: state.to_string(),
        generation: Some(generation.to_string()),
        total_reported: Some(total_reported),
        total_synced,
        last_error_code: None,
        last_sync_at: Some(1),
        supports_deferred_roots: true,
        max_summaries_per_page: PROJECT_INVENTORY_PAGE_MAX_SUMMARIES,
        max_serialized_bytes_per_page: PROJECT_INVENTORY_PAGE_MAX_SERIALIZED_BYTES,
    }
}

/// Write synthetic project registry TOML records. Synthetic project roots
/// intentionally do not create target directories on disk: project registry
/// scanning discovers the records faithfully while avoiding spawning hundreds
/// of extraneous Git subprocesses during transport tests.
fn write_synthetic_project_configs(project_registry_dir: &Path, root: &Path, count: usize) {
    std::fs::create_dir_all(project_registry_dir).unwrap();
    for index in 0..count {
        let path = root.join(format!("project-{index:04}"));
        std::fs::write(
            project_registry_dir.join(format!("project-{index:04}.toml")),
            format!(
                "id = \"project-{index:04}\"\nname = \"Project {index:04}\"\npath = {:?}\nallow_patch = true\n",
                path.to_string_lossy()
            ),
        )
        .unwrap();
    }
}

fn test_runtime(cfg: &RunnerConfig) -> RunnerRuntimeState {
    RunnerRuntimeState::new(cfg, PathBuf::new())
}

#[test]
fn hot_capacity_metadata_retries_backpressure_and_registration_uses_active_generation() {
    for transport in [StreamTransport::WebSocket, StreamTransport::Quic] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("runner.toml");
        let cfg = test_runner_config("http://127.0.0.1:1".into());
        let runtime = ReloadableRunnerConfig::new(cfg.clone(), path.clone());
        std::fs::write(&path, "server_url='http://127.0.0.1:1'\ntoken='test-token'\nclient_id='oe'\nmax_concurrent_jobs=6\n[policy]\nallowed_roots=['hot-root']\n").unwrap();
        assert_eq!(runtime.reload_config(1).valid, Some(true));
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(RunnerEnvelope::Pong { ts: 1 }).unwrap();
        send_provider_metadata(transport, &tx, &runtime, Some(1));
        assert!(matches!(rx.try_recv(), Ok(RunnerEnvelope::Pong { .. })));
        send_provider_metadata(transport, &tx, &runtime, Some(1));
        let RunnerEnvelope::RuntimeMetadata {
            job_capacity: Some(capacity),
            file_access: Some(access),
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!("missing reload metadata");
        };
        assert_eq!(
            access.allowed_roots,
            vec![std::path::PathBuf::from("hot-root")]
        );
        assert_eq!(capacity.generation, 2);
        assert_eq!(capacity.limit, 6);
        assert_eq!(runtime.jobs.concurrency_limit(), 6);
        // Reconnect reconstructs registration from active state even though cfg
        // remains the immutable startup/transport identity.
        let (registered, _, _) = build_register_request_with_provider_status(&cfg, &runtime, "instance", 0, runtime.jobs.inventory());
        assert_eq!(registered.job_concurrency_limit, Some(6));
        assert_eq!(registered.policy.unwrap().file_access, access);
    }
}
