use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use webcodex_core::runner_operation::RunnerOperation;
use webcodex_core::runner_protocol::{RunnerJobUpdateRequest, RunnerRequest, RunnerResultPayload};
use webcodex_core::ssh_resource::SshResourceRequest;
use webcodex_runner_registry::{
    RunnerRegistryTelemetry, RunnerRequestCancellationReason, RunnerTransport,
};

fn observe_runtime_metric_fail_open(observe: impl FnOnce()) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(observe));
}

macro_rules! runtime_metric_info {
    ($($fields:tt)*) => {
        observe_runtime_metric_fail_open(|| tracing::info!($($fields)*))
    };
}

macro_rules! runtime_metric_debug {
    ($($fields:tt)*) => {
        observe_runtime_metric_fail_open(|| tracing::debug!($($fields)*))
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunnerStreamMetricOutcome {
    Success,
    Closed,
    Backpressure,
    TransportError,
    Rejected,
}

impl RunnerStreamMetricOutcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Closed => "closed",
            Self::Backpressure => "backpressure",
            Self::TransportError => "transport_error",
            Self::Rejected => "rejected",
        }
    }
}

fn bounded_stream_envelope_kind(kind: &str) -> &'static str {
    match kind {
        "request" => "request",
        "result" => "result",
        "job_update" => "job_update",
        "persistent_shell_result" => "persistent_shell_result",
        "ping" => "ping",
        "pong" => "pong",
        "project_inventory_page" | "project_inventory_status" => "project_inventory",
        "runtime_metadata" => "provider_metadata",
        "goodbye" => "goodbye",
        _ => "control",
    }
}

fn successful_stream_duration(
    outcome: RunnerStreamMetricOutcome,
    duration: Option<Duration>,
) -> Option<Duration> {
    (outcome == RunnerStreamMetricOutcome::Success)
        .then_some(duration)
        .flatten()
}

fn emit_server_runner_duration(
    metric: &'static str,
    transport: RunnerTransport,
    duration: Duration,
) {
    runtime_metric_info!(
        metric,
        value = duration.as_secs_f64(),
        transport = transport.as_str(),
        "runtime_metric"
    );
}

pub(crate) fn observe_server_stream_outgoing_channel(
    transport: RunnerTransport,
    envelope_kind: &'static str,
    wait: Option<Duration>,
    backpressured: bool,
    outcome: RunnerStreamMetricOutcome,
) {
    let transport = transport.as_str();
    let envelope_kind = bounded_stream_envelope_kind(envelope_kind);
    let successful_wait = successful_stream_duration(outcome, wait);
    let routine_success = outcome == RunnerStreamMetricOutcome::Success && !backpressured;
    let outcome = outcome.as_str();
    if routine_success {
        runtime_metric_debug!(
            metric = "server_stream_outgoing_channel_events_total",
            value = 1_u64,
            transport,
            envelope_kind,
            outcome,
            "runtime_metric"
        );
    } else {
        runtime_metric_info!(
            metric = "server_stream_outgoing_channel_events_total",
            value = 1_u64,
            transport,
            envelope_kind,
            outcome,
            "runtime_metric"
        );
    }
    if backpressured {
        runtime_metric_info!(
            metric = "server_stream_outgoing_backpressure_total",
            value = 1_u64,
            transport,
            envelope_kind,
            "runtime_metric"
        );
    }
    if let Some(wait) = successful_wait {
        if backpressured {
            runtime_metric_info!(
                metric = "server_stream_outgoing_channel_wait_seconds",
                value = wait.as_secs_f64(),
                transport,
                envelope_kind,
                "runtime_metric"
            );
        } else {
            runtime_metric_debug!(
                metric = "server_stream_outgoing_channel_wait_seconds",
                value = wait.as_secs_f64(),
                transport,
                envelope_kind,
                "runtime_metric"
            );
        }
    }
}

pub(crate) fn observe_server_stream_writer_send(
    transport: RunnerTransport,
    envelope_kind: &'static str,
    duration: Option<Duration>,
    outcome: RunnerStreamMetricOutcome,
) {
    let transport = transport.as_str();
    let envelope_kind = bounded_stream_envelope_kind(envelope_kind);
    let successful_duration = successful_stream_duration(outcome, duration);
    let routine_success = outcome == RunnerStreamMetricOutcome::Success;
    let outcome = outcome.as_str();
    if routine_success {
        runtime_metric_debug!(
            metric = "server_stream_outgoing_envelopes_total",
            value = 1_u64,
            transport,
            envelope_kind,
            outcome,
            "runtime_metric"
        );
    } else {
        runtime_metric_info!(
            metric = "server_stream_outgoing_envelopes_total",
            value = 1_u64,
            transport,
            envelope_kind,
            outcome,
            "runtime_metric"
        );
    }
    if let Some(duration) = successful_duration {
        runtime_metric_debug!(
            metric = "server_stream_writer_send_seconds",
            value = duration.as_secs_f64(),
            transport,
            envelope_kind,
            "runtime_metric"
        );
    }
}

pub(crate) fn observe_server_stream_incoming_envelope(
    transport: RunnerTransport,
    envelope_kind: &'static str,
) {
    let envelope_kind = bounded_stream_envelope_kind(envelope_kind);
    runtime_metric_debug!(
        metric = "server_stream_incoming_envelopes_total",
        value = 1_u64,
        transport = transport.as_str(),
        envelope_kind,
        "runtime_metric"
    );
}

pub(crate) fn observe_server_stream_ingress_processing(
    transport: RunnerTransport,
    envelope_kind: &'static str,
    duration: Duration,
    outcome: RunnerStreamMetricOutcome,
) {
    let envelope_kind = bounded_stream_envelope_kind(envelope_kind);
    if outcome == RunnerStreamMetricOutcome::Success {
        runtime_metric_debug!(
            metric = "server_stream_ingress_processing_seconds",
            value = duration.as_secs_f64(),
            transport = transport.as_str(),
            envelope_kind,
            outcome = outcome.as_str(),
            "runtime_metric"
        );
    } else {
        runtime_metric_info!(
            metric = "server_stream_ingress_processing_seconds",
            value = duration.as_secs_f64(),
            transport = transport.as_str(),
            envelope_kind,
            outcome = outcome.as_str(),
            "runtime_metric"
        );
    }
}

pub(crate) fn observe_server_stream_disconnect(transport: RunnerTransport) {
    runtime_metric_info!(
        metric = "server_stream_session_disconnects_total",
        value = 1_u64,
        transport = transport.as_str(),
        "runtime_metric"
    );
}

#[derive(Debug, Default)]
struct ToolRequestTraceRunnerRegistryTelemetry;

impl RunnerRegistryTelemetry for ToolRequestTraceRunnerRegistryTelemetry {
    fn request_enqueued(
        &self,
        request: &RunnerRequest,
        operation: &RunnerOperation,
        request_id: &str,
        client_id: &str,
        job_id: Option<&str>,
        runner_instance_id: Option<&str>,
        runner_transport: Option<&str>,
        runner_version: Option<&str>,
        runner_git_commit: Option<&str>,
    ) {
        let kind = operation.wire_kind();
        if let RunnerOperation::SshResource(ssh_operation) = operation {
            let payload = ssh_resource_trace_payload(request_id, client_id, ssh_operation);
            crate::tool_request_trace::record_runner_request_enqueued(
                &payload,
                request_id,
                client_id,
                kind,
                job_id,
                runner_instance_id,
                runner_transport,
                runner_version,
                runner_git_commit,
            );
        } else {
            crate::tool_request_trace::record_runner_request_enqueued(
                request,
                request_id,
                client_id,
                kind,
                job_id,
                runner_instance_id,
                runner_transport,
                runner_version,
                runner_git_commit,
            );
        }
    }

    fn runner_request_dequeued(
        &self,
        request_id: &str,
        transport: RunnerTransport,
        queue_wait: Duration,
    ) {
        emit_server_runner_duration(
            "server_runner_request_queue_wait_seconds",
            transport,
            queue_wait,
        );
        crate::tool_request_trace::record_runner_request_dequeued(request_id, queue_wait);
    }

    fn runner_request_cancelled(
        &self,
        request_id: &str,
        dispatched: bool,
        reason: RunnerRequestCancellationReason,
    ) {
        crate::tool_request_trace::record_runner_request_cancelled(request_id, dispatched, reason);
    }

    fn runner_result_accepted(&self, request_id: &str, payload: &RunnerResultPayload) {
        crate::tool_request_trace::capture_runner_result(request_id, payload);
    }

    fn runner_request_round_trip(
        &self,
        _request_id: &str,
        transport: RunnerTransport,
        round_trip: Duration,
    ) {
        emit_server_runner_duration(
            "server_runner_request_round_trip_seconds",
            transport,
            round_trip,
        );
    }

    fn runner_result_finalized(&self, request_id: &str) {
        crate::tool_request_trace::finalize_runner_result_correlation(request_id);
    }

    fn runner_job_update_accepted(
        &self,
        request_id: Option<&str>,
        job_id: &str,
        payload: &RunnerJobUpdateRequest,
    ) {
        crate::tool_request_trace::capture_runner_job_update(request_id, job_id, payload);
    }

    fn runner_job_finalized(&self, request_id: Option<&str>, job_id: &str) {
        crate::tool_request_trace::finalize_runner_job_correlation(request_id, job_id);
    }
}

fn ssh_resource_trace_payload(
    request_id: &str,
    client_id: &str,
    request: &SshResourceRequest,
) -> Value {
    let (action, resource_name, target_present, default_cwd_present) = match request {
        SshResourceRequest::List => ("list", None, false, false),
        SshResourceRequest::Register {
            name, default_cwd, ..
        } => ("register", Some(name.as_str()), true, default_cwd.is_some()),
        SshResourceRequest::Remove { name, .. } => ("remove", Some(name.as_str()), false, false),
    };
    json!({
        "request_id": request_id,
        "client_id": client_id,
        "kind": "ssh_resource",
        "action": action,
        "resource_name": resource_name,
        "target_present": target_present,
        "default_cwd_present": default_cwd_present,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_stream_runtime_metrics_are_fail_open() {
        observe_runtime_metric_fail_open(|| panic!("synthetic metric sink failure"));
    }

    #[test]
    fn runner_stream_metric_dimensions_are_bounded_and_payload_safe() {
        assert_eq!(
            [
                RunnerTransport::Polling.as_str(),
                RunnerTransport::WebSocket.as_str(),
                RunnerTransport::Quic.as_str(),
            ],
            ["polling", "websocket", "quic"]
        );
        assert_eq!(
            [
                RunnerStreamMetricOutcome::Success.as_str(),
                RunnerStreamMetricOutcome::Closed.as_str(),
                RunnerStreamMetricOutcome::Backpressure.as_str(),
                RunnerStreamMetricOutcome::TransportError.as_str(),
                RunnerStreamMetricOutcome::Rejected.as_str(),
            ],
            [
                "success",
                "closed",
                "backpressure",
                "transport_error",
                "rejected",
            ]
        );
        assert_eq!(bounded_stream_envelope_kind("result"), "result");
        assert_eq!(bounded_stream_envelope_kind("job_update"), "job_update");
        assert_eq!(
            bounded_stream_envelope_kind("project_inventory_page"),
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
    fn failed_stream_outcomes_never_emit_success_latency_samples() {
        let duration = Some(Duration::from_millis(7));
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
    }

    #[test]
    fn ssh_resource_trace_projection_never_contains_target_or_default_cwd() {
        let target = "17724@w10";
        let cwd = "C:/private/work";
        let request = SshResourceRequest::Register {
            expected_revision: 7,
            name: "w10".to_string(),
            target: target.to_string(),
            default_cwd: Some(cwd.to_string()),
        };
        let payload = ssh_resource_trace_payload("request-1", "runner-1", &request);
        let serialized = serde_json::to_string(&payload).unwrap();
        assert!(!serialized.contains(target));
        assert!(!serialized.contains(cwd));
        assert_eq!(payload["request_id"], "request-1");
        assert_eq!(payload["client_id"], "runner-1");
        assert_eq!(payload["kind"], "ssh_resource");
        assert_eq!(payload["action"], "register");
        assert_eq!(payload["resource_name"], "w10");
        assert_eq!(payload["target_present"], true);
        assert_eq!(payload["default_cwd_present"], true);
    }

    #[derive(Clone, Default)]
    struct SharedLogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    struct LockedLogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LockedLogWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
        type Writer = LockedLogWriter;
        fn make_writer(&'a self) -> Self::Writer {
            LockedLogWriter(self.0.clone())
        }
    }

    fn capture_logs(filter: &str, f: impl FnOnce()) -> String {
        let buf = SharedLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_ansi(false)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn default_info_filter_silences_routine_ping_envelopes_while_preserving_disconnects_and_errors()
    {
        let emit_sample = || {
            observe_server_stream_incoming_envelope(RunnerTransport::WebSocket, "ping");
            observe_server_stream_outgoing_channel(
                RunnerTransport::WebSocket,
                "pong",
                Some(Duration::from_millis(1)),
                false,
                RunnerStreamMetricOutcome::Success,
            );
            observe_server_stream_writer_send(
                RunnerTransport::WebSocket,
                "pong",
                Some(Duration::from_millis(1)),
                RunnerStreamMetricOutcome::Success,
            );
            observe_server_stream_ingress_processing(
                RunnerTransport::WebSocket,
                "ping",
                Duration::from_millis(1),
                RunnerStreamMetricOutcome::Success,
            );
            observe_server_stream_outgoing_channel(
                RunnerTransport::WebSocket,
                "request",
                Some(Duration::from_millis(5)),
                true,
                RunnerStreamMetricOutcome::Success,
            );
            observe_server_stream_writer_send(
                RunnerTransport::WebSocket,
                "request",
                None,
                RunnerStreamMetricOutcome::TransportError,
            );
            observe_server_stream_disconnect(RunnerTransport::WebSocket);
        };

        let info_logs = capture_logs("info", emit_sample);
        assert!(
            !info_logs.contains("server_stream_incoming_envelopes_total"),
            "routine incoming envelopes must be silenced at INFO: {info_logs}"
        );
        assert!(
            !info_logs.contains("envelope_kind=\"ping\""),
            "routine ping envelopes must be silenced at INFO: {info_logs}"
        );
        assert!(
            !info_logs.contains("envelope_kind=\"pong\""),
            "routine pong envelopes must be silenced at INFO: {info_logs}"
        );
        assert!(
            info_logs.contains("server_stream_outgoing_backpressure_total"),
            "backpressure must remain visible at INFO: {info_logs}"
        );
        assert!(
            info_logs.contains("outcome=\"transport_error\""),
            "transport errors must remain visible at INFO: {info_logs}"
        );
        assert!(
            info_logs.contains("server_stream_session_disconnects_total"),
            "disconnects must remain visible at INFO: {info_logs}"
        );

        let debug_logs = capture_logs("debug", emit_sample);
        assert!(
            debug_logs.contains("server_stream_incoming_envelopes_total")
                && debug_logs.contains("envelope_kind=\"ping\"")
                && debug_logs.contains("envelope_kind=\"pong\""),
            "opt-in DEBUG filter must restore routine ping/pong metrics: {debug_logs}"
        );
    }
}

pub(crate) fn tool_request_trace_telemetry(
) -> Arc<dyn webcodex_runner_registry::RunnerRegistryTelemetry> {
    Arc::new(ToolRequestTraceRunnerRegistryTelemetry)
}
