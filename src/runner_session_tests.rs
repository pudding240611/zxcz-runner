use super::*;
use crate::runner_http::{RunnerTransport, TRANSPORT_WEBSOCKET};
use crate::runner_protocol::RunnerCapabilities;
use tokio::time::Instant;
use webcodex_runner_registry::JobStartRequest;

const SESSION_TEST_TIMEOUT: Duration = Duration::from_millis(250);

struct PendingReader;

impl RunnerReader for PendingReader {
    async fn recv(&mut self) -> RecvOutcome {
        std::future::pending::<RecvOutcome>().await
    }
}

fn deadline() -> Instant {
    Instant::now() + SESSION_TEST_TIMEOUT
}

fn streaming_registration(client_id: &str, runner_instance_id: &str) -> RunnerRegisterRequest {
    let mut capabilities = RunnerCapabilities::default();
    capabilities.async_jobs = true;
    capabilities.async_shell_jobs = true;
    crate::test_support::current_runner_registration(RunnerRegisterRequest {
        computer_session_availability: None,
        computer_control_epoch: None,
        process_started_at: None,
        build: None,
        job_concurrency_limit: None,
        job_inventory: None,
        coding_agent_providers: None,
        coding_agent_inventory: None,
        client_id: client_id.to_string(),
        runner_instance_id: runner_instance_id.to_string(),
        runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
        display_name: None,
        owner: None,
        hostname: None,
        host_context: None,
        capabilities,
        policy: None,
    })
}

fn start_job_request(client_id: &str) -> JobStartRequest {
    JobStartRequest {
        timeout_secs: 1,
        ..JobStartRequest::shell(client_id, "sleep 1")
    }
}

async fn register_streaming(
    registry: &RunnerRegistry,
    client_id: &str,
    instance: &str,
    connection_id: &str,
) -> (Arc<Notify>, watch::Receiver<bool>) {
    let notify = Arc::new(Notify::new());
    let (_view, cancel) = registry
        .register_streaming_session_with_cancel(
            streaming_registration(client_id, instance),
            None,
            connection_id,
            RunnerTransport::WebSocket,
            notify.clone(),
        )
        .await
        .unwrap();
    (notify, cancel)
}

fn alive_writer() -> (mpsc::Sender<RunnerEnvelope>, JoinHandle<WriterExit>) {
    let (out_tx, mut out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer = tokio::spawn(async move {
        while out_rx.recv().await.is_some() {}
        WriterExit::ChannelClosed
    });
    (out_tx, writer)
}

#[tokio::test]
async fn writer_failure_terminates_session_and_reconciles_active_job() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "writer-fail", "inst-a", "conn-a").await;
    let job = registry
        .start_job(start_job_request("writer-fail"), "test".to_string(), None)
        .await
        .unwrap();
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { WriterExit::TransportFailed });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-fail",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("writer failure must terminate a pending reader session");

    let view = registry.get_runner_view("writer-fail").await.unwrap();
    assert!(!view.connected);
    assert_eq!(registry.get_job(&job.job_id).await.unwrap().status, "lost");
}

#[tokio::test]
async fn writer_task_panic_terminates_session() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "writer-panic", "inst-a", "conn-a").await;
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { panic!("synthetic writer panic") });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-panic",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("writer panic must terminate a pending reader session");

    assert!(
        !registry
            .get_runner_view("writer-panic")
            .await
            .unwrap()
            .connected
    );
}

#[tokio::test]
async fn pump_exit_terminates_pending_reader_and_reconciles_exact_connection() {
    for (client_id, exit) in [
        ("pump-lease-lost", PumpExit::LeaseLost),
        ("pump-registry-failed", PumpExit::RegistryFailed),
    ] {
        let registry = Arc::new(RunnerRegistry::default());
        let (notify, cancel) = register_streaming(&registry, client_id, "inst-a", "conn-a").await;
        let (out_tx, writer_task) = alive_writer();
        let pump_task = tokio::spawn(async move { exit });

        tokio::time::timeout_at(
            deadline(),
            run_runner_session_with_pump(
                SessionContext {
                    registry: &registry,
                    client_id,
                    runner_instance_id: "inst-a",
                    connection_id: "conn-a",
                    notify,
                    cancel,
                    transport: RunnerTransport::WebSocket,
                },
                out_tx,
                PendingReader,
                writer_task,
                pump_task,
            ),
        )
        .await
        .expect("pump exit must terminate a pending-reader session");

        let view = registry.get_runner_view(client_id).await.unwrap();
        assert!(
            !view.connected,
            "{client_id} exact lease must be reconciled"
        );
    }
}

#[tokio::test]
async fn pump_task_panic_terminates_session() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) = register_streaming(&registry, "pump-panic", "inst-a", "conn-a").await;
    let (out_tx, writer_task) = alive_writer();
    let pump_task = tokio::spawn(async { panic!("synthetic pump panic") });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session_with_pump(
            SessionContext {
                registry: &registry,
                client_id: "pump-panic",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify,
                cancel,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
            pump_task,
        ),
    )
    .await
    .expect("pump panic must terminate a pending-reader session");

    assert!(
        !registry
            .get_runner_view("pump-panic")
            .await
            .unwrap()
            .connected
    );
}

#[tokio::test]
async fn same_instance_replacement_actively_terminates_old_session_without_losing_job() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify_a, cancel_a) =
        register_streaming(&registry, "replace-active", "inst-a", "conn-a").await;
    let active_job = registry
        .start_job(
            start_job_request("replace-active"),
            "test".to_string(),
            None,
        )
        .await
        .unwrap();
    let (out_tx, writer_task) = alive_writer();
    let session_registry = Arc::clone(&registry);
    let session_task = tokio::spawn(async move {
        run_runner_session(
            SessionContext {
                registry: &session_registry,
                client_id: "replace-active",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify: notify_a,
                cancel: cancel_a,
                transport: RunnerTransport::WebSocket,
            },
            out_tx,
            PendingReader,
            writer_task,
        )
        .await;
    });

    let notify_b = Arc::new(Notify::new());
    let (_view_b, cancel_b) = registry
        .register_streaming_session_with_cancel(
            streaming_registration("replace-active", "inst-a"),
            None,
            "conn-b",
            RunnerTransport::WebSocket,
            notify_b,
        )
        .await
        .unwrap();
    assert!(!*cancel_b.borrow(), "new connection must start uncancelled");

    tokio::time::timeout_at(deadline(), session_task)
        .await
        .expect("successful replacement must actively terminate connection A")
        .expect("old session task must not panic");

    let replacement = registry
        .get_runner_view_for_connection("replace-active", "inst-a", "conn-b")
        .await
        .expect("connection B must remain authoritative");
    assert!(replacement.connected);
    assert_eq!(replacement.transport, TRANSPORT_WEBSOCKET);
    assert_ne!(
        registry.get_job(&active_job.job_id).await.unwrap().status,
        "lost",
        "same-instance replacement must not manufacture job loss"
    );

    // A's teardown already reconciled its exact stale lease. Repeating that
    // stale cleanup is still a no-op and cannot affect B.
    registry
        .reconcile_disconnect_for_connection("replace-active", "inst-a", "conn-a")
        .await;
    assert!(
        registry
            .get_runner_view_for_connection("replace-active", "inst-a", "conn-b")
            .await
            .expect("stale A reconciliation must not remove B")
            .connected
    );
}

#[tokio::test]
async fn stale_writer_failure_cannot_reconcile_replacement_connection() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify_a, cancel_a) =
        register_streaming(&registry, "writer-stale", "inst-a", "conn-a").await;
    register_streaming(&registry, "writer-stale", "inst-a", "conn-b").await;
    let (out_tx, _out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async { WriterExit::TransportFailed });

    tokio::time::timeout_at(
        deadline(),
        run_runner_session(
            SessionContext {
                registry: &registry,
                client_id: "writer-stale",
                runner_instance_id: "inst-a",
                connection_id: "conn-a",
                notify: notify_a,
                cancel: cancel_a,
                transport: RunnerTransport::Quic,
            },
            out_tx,
            PendingReader,
            writer_task,
        ),
    )
    .await
    .expect("stale writer/cancel completion must not touch replacement");

    let replacement = registry
        .get_runner_view_for_connection("writer-stale", "inst-a", "conn-b")
        .await
        .expect("replacement connection must remain authoritative");
    assert!(replacement.connected);
    assert_eq!(replacement.transport, TRANSPORT_WEBSOCKET);
}

#[tokio::test]
async fn server_stream_liveness_timeout_closes_half_open_session_and_reconciles() {
    let registry = Arc::new(RunnerRegistry::default());
    let (notify, cancel) =
        register_streaming(&registry, "half-open-runner", "inst-1", "conn-1").await;
    let (out_tx, mut out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let writer_task = tokio::spawn(async move {
        while out_rx.recv().await.is_some() {}
        WriterExit::ChannelClosed
    });
    let ctx = SessionContext {
        registry: &registry,
        client_id: "half-open-runner",
        runner_instance_id: "inst-1",
        connection_id: "conn-1",
        notify,
        cancel,
        transport: RunnerTransport::WebSocket,
    };
    let pump_task = spawn_request_pump(&ctx, out_tx.clone());

    tokio::time::timeout(
        Duration::from_secs(2),
        run_runner_session_with_pump_and_liveness(
            ctx,
            out_tx,
            PendingReader,
            writer_task,
            pump_task,
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("half-open session must terminate on liveness timeout");

    let view = registry
        .get_runner_view("half-open-runner")
        .await
        .expect("runner view");
    assert!(
        !view.connected,
        "liveness timeout must reconcile half-open disconnect: {view:?}"
    );
}

struct SkippingReader {
    skips: Arc<std::sync::atomic::AtomicUsize>,
}

impl RunnerReader for SkippingReader {
    async fn recv(&mut self) -> RecvOutcome {
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.skips.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        RecvOutcome::Skip
    }
}

#[tokio::test(start_paused = true)]
async fn server_stream_liveness_timeout_ignores_skip_frames_and_recovers_reconcilable_job() {
    use crate::runner_protocol::ShellJobInventory;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let registry = Arc::new(RunnerRegistry::default());
    let mut reg = streaming_registration("half-open-reconcile", "inst-1");
    reg.capabilities.job_state_reconciliation = true;
    reg.job_inventory = Some(ShellJobInventory {
        active_complete: true,
        jobs: vec![],
    });
    let notify = Arc::new(Notify::new());
    let (_view, cancel) = registry
        .register_streaming_session_with_cancel(
            reg,
            None,
            "conn-1",
            RunnerTransport::WebSocket,
            notify.clone(),
        )
        .await
        .unwrap();

    let job = registry
        .start_job(
            start_job_request("half-open-reconcile"),
            "test".to_string(),
            None,
        )
        .await
        .unwrap();

    let (out_tx, mut out_rx) = mpsc::channel(OUTGOING_CHANNEL_CAPACITY);
    let (dispatched_tx, dispatched_rx) = tokio::sync::oneshot::channel();
    let writer_task = tokio::spawn(async move {
        let mut dispatched_tx = Some(dispatched_tx);
        while let Some(env) = out_rx.recv().await {
            if matches!(env, RunnerEnvelope::Request { .. }) {
                if let Some(tx) = dispatched_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
        WriterExit::ChannelClosed
    });
    let ctx = SessionContext {
        registry: &registry,
        client_id: "half-open-reconcile",
        runner_instance_id: "inst-1",
        connection_id: "conn-1",
        notify,
        cancel,
        transport: RunnerTransport::WebSocket,
    };
    let pump_task = spawn_request_pump(&ctx, out_tx.clone());
    tokio::time::timeout(Duration::from_secs(1), dispatched_rx)
        .await
        .expect("start_job dispatch timed out")
        .expect("request pump must dispatch start_job before liveness check");

    let skips = Arc::new(AtomicUsize::new(0));
    tokio::time::timeout(
        Duration::from_secs(1),
        run_runner_session_with_pump_and_liveness(
            ctx,
            out_tx,
            SkippingReader {
                skips: Arc::clone(&skips),
            },
            writer_task,
            pump_task,
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("repeated Skip frames must not starve liveness timeout");

    assert!(
        skips.load(Ordering::SeqCst) >= 3,
        "reader must consume multiple Skip frames before liveness timeout"
    );
    let view = registry
        .get_runner_view("half-open-reconcile")
        .await
        .unwrap();
    assert!(!view.connected);
    let recovering = registry.get_job(&job.job_id).await.unwrap();
    assert_eq!(
        recovering.status, "recovering",
        "reconcilable job must transition to recovering on half-open timeout, not lost"
    );
}
