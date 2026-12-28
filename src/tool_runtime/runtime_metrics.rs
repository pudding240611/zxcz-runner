//! Fail-open, low-cardinality runtime metrics boundary.
//!
//! Metrics consume canonical runtime/transport facts only. They own no
//! authorization, admission, retry, or Job truth and must never affect a tool
//! result.

use super::model_ergonomics_telemetry::ModelErgonomicsRecord;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;

/// Sentinel `client_id` values guaranteed disjoint from valid Runner IDs
/// (`validate_id` permits only ASCII alphanumerics, `-`, `_`, and `.`).
pub(crate) const METRIC_CLIENT_ID_NONE: &str = "~none";
pub(crate) const METRIC_CLIENT_ID_MULTIPLE: &str = "~multiple";
pub(crate) const METRIC_CLIENT_ID_OTHER: &str = "~other";

pub(crate) const MAX_METRIC_CLIENT_IDS: usize = 64;
pub(crate) const MAX_EXPORTED_SERIES: usize = 2048;

const DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
const BYTES_BUCKETS: &[f64] = &[256.0, 1024.0, 4096.0, 16384.0, 65536.0, 262144.0, 1048576.0];

// Explicit per-family label-tuple limits (each reserves 1 extra overflow slot).
// Worst-case exported series:
//   tool_runtime_duration_seconds: (47 + 1) * (13 + 3) = 768
//   tool_result_bytes:             (47 + 1) * (7 + 3)  = 480
//   tool_outcomes_total:           (255 + 1) * 1       = 256
//   mcp_call_duration_seconds:     (31 + 1) * (13 + 3) = 512
//   runner_connected_count:        1                   = 1
// Total ceiling = 2017 <= MAX_EXPORTED_SERIES (2048).
const MAX_TOOL_DURATION_TUPLES: usize = 47;
const MAX_TOOL_BYTES_TUPLES: usize = 47;
const MAX_TOOL_OUTCOME_TUPLES: usize = 255;
const MAX_MCP_DURATION_TUPLES: usize = 31;

const _: () = assert!(
    (MAX_TOOL_DURATION_TUPLES + 1) * (DURATION_BUCKETS.len() + 3)
        + (MAX_TOOL_BYTES_TUPLES + 1) * (BYTES_BUCKETS.len() + 3)
        + (MAX_TOOL_OUTCOME_TUPLES + 1)
        + (MAX_MCP_DURATION_TUPLES + 1) * (DURATION_BUCKETS.len() + 3)
        + 1
        <= MAX_EXPORTED_SERIES
);

#[derive(Debug, Clone, Copy)]
pub(crate) struct ToolCallMetricContext<'a> {
    pub(crate) surface: &'static str,
    pub(crate) client_id: Option<&'a str>,
}

impl Default for ToolCallMetricContext<'_> {
    fn default() -> Self {
        Self {
            surface: "runtime",
            client_id: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct McpCallMetricObservation {
    pub(crate) elapsed_ms: u64,
    pub(crate) surface: &'static str,
    pub(crate) client_id: Option<String>,
    pub(crate) outcome_class: &'static str,
    pub(crate) meaningful: bool,
    pub(crate) streaming: bool,
}

/// A bounded Job-observation batch summary. No Job ids, project ids, paths,
/// output text or other high-cardinality user content is recorded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JobObservationMetricObservation {
    pub(crate) elapsed_ms: u64,
    /// Wait budget after Host/runtime normalization, not the original request.
    pub(crate) effective_wait_secs: Option<u64>,
    pub(crate) wake_on: &'static str,
    pub(crate) wake_reason: &'static str,
    pub(crate) item_count: u64,
    pub(crate) changed_count: u64,
    pub(crate) meaningful_changed_count: u64,
    pub(crate) heartbeat_changed_count: u64,
    pub(crate) terminal_count: u64,
    pub(crate) returned_bytes: u64,
}

impl McpCallMetricObservation {
    fn ordinary_completed_response(&self) -> bool {
        !self.streaming
    }
}

pub(crate) fn normalize_metric_client_id(raw: Option<&str>) -> &str {
    let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return METRIC_CLIENT_ID_NONE;
    };
    if matches!(
        value,
        METRIC_CLIENT_ID_NONE | METRIC_CLIENT_ID_MULTIPLE | METRIC_CLIENT_ID_OTHER
    ) {
        return value;
    }
    if value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        value
    } else {
        METRIC_CLIENT_ID_NONE
    }
}

pub(crate) trait RuntimeMetrics: std::fmt::Debug + Send + Sync {
    fn observe_tool_call(&self, record: &ModelErgonomicsRecord, context: ToolCallMetricContext<'_>);
    fn observe_mcp_call(&self, observation: McpCallMetricObservation);
    fn observe_job_observation(&self, _observation: JobObservationMetricObservation) {}
    fn render_prometheus(&self, _connected_runners: usize) -> String {
        String::new()
    }
}

fn observe_fail_open(operation: &'static str, observe: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(observe)).is_err() {
        tracing::warn!(
            event = "runtime_metrics_observer_failed",
            operation,
            "runtime_metrics_observer_failed"
        );
    }
}

pub(crate) fn observe_tool_call(
    metrics: &dyn RuntimeMetrics,
    record: &ModelErgonomicsRecord,
    context: ToolCallMetricContext<'_>,
) {
    observe_fail_open("tool_call", || metrics.observe_tool_call(record, context));
}

pub(crate) fn observe_mcp_call(
    metrics: &dyn RuntimeMetrics,
    observation: McpCallMetricObservation,
) {
    observe_fail_open("mcp_call", || metrics.observe_mcp_call(observation));
}

pub(crate) fn observe_job_observation(
    metrics: &dyn RuntimeMetrics,
    observation: JobObservationMetricObservation,
) {
    observe_fail_open("job_observation", || {
        metrics.observe_job_observation(observation)
    });
}

#[derive(Debug, Default)]
pub(crate) struct TracingRuntimeMetrics;

impl RuntimeMetrics for TracingRuntimeMetrics {
    fn observe_tool_call(
        &self,
        record: &ModelErgonomicsRecord,
        context: ToolCallMetricContext<'_>,
    ) {
        let outcome_class = record.outcome_class();
        let client_id = normalize_metric_client_id(context.client_id);
        let surface = context.surface;
        tracing::info!(
            metric = "tool_runtime_duration_seconds",
            value = record.duration_ms as f64 / 1000.0,
            tool = record.tool_name,
            tool_category = record.tool_category,
            surface,
            outcome_class,
            client_id,
            "runtime_metric"
        );
        tracing::info!(
            metric = "tool_outcomes_total",
            value = 1_u64,
            tool = record.tool_name,
            tool_category = record.tool_category,
            surface,
            outcome_class,
            client_id,
            "runtime_metric"
        );
        if let Some(bytes) = record.serialized_result_bytes {
            tracing::info!(
                metric = "tool_result_bytes",
                value = bytes,
                tool = record.tool_name,
                tool_category = record.tool_category,
                surface,
                outcome_class,
                client_id,
                "runtime_metric"
            );
        }
    }

    fn observe_mcp_call(&self, observation: McpCallMetricObservation) {
        let response_kind = if observation.streaming {
            "streaming"
        } else {
            "nonstreaming"
        };
        let client_id = normalize_metric_client_id(observation.client_id.as_deref());
        if observation.ordinary_completed_response() {
            tracing::info!(
                metric = "mcp_call_duration_seconds",
                value = observation.elapsed_ms as f64 / 1000.0,
                transport = "mcp",
                surface = observation.surface,
                outcome_class = observation.outcome_class,
                meaningful = observation.meaningful,
                response_kind,
                client_id,
                "runtime_metric"
            );
            if observation.meaningful {
                tracing::info!(
                    metric = "window_meaningful_calls_total",
                    value = 1_u64,
                    transport = "mcp",
                    surface = observation.surface,
                    outcome_class = observation.outcome_class,
                    response_kind,
                    client_id,
                    "runtime_metric"
                );
            }
        }
    }

    fn observe_job_observation(&self, observation: JobObservationMetricObservation) {
        tracing::info!(
            metric = "job_observation_wait_seconds",
            value = observation.elapsed_ms as f64 / 1000.0,
            wake_on = observation.wake_on,
            wake_reason = observation.wake_reason,
            effective_wait_secs = ?observation.effective_wait_secs,
            "runtime_metric"
        );
        tracing::info!(
            metric = "job_observation_wakes_total",
            value = 1_u64,
            wake_on = observation.wake_on,
            wake_reason = observation.wake_reason,
            "runtime_metric"
        );
        tracing::info!(
            metric = "job_observation_items_total",
            value = observation.item_count,
            wake_on = observation.wake_on,
            wake_reason = observation.wake_reason,
            changed = observation.changed_count,
            meaningful_changed = observation.meaningful_changed_count,
            heartbeat_changed = observation.heartbeat_changed_count,
            terminal = observation.terminal_count,
            returned_bytes = observation.returned_bytes,
            "runtime_metric"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ToolMetricLabels {
    tool: &'static str,
    tool_category: &'static str,
    surface: &'static str,
    outcome_class: &'static str,
    client_id: String,
}

impl ToolMetricLabels {
    fn overflow() -> Self {
        Self {
            tool: METRIC_CLIENT_ID_OTHER,
            tool_category: METRIC_CLIENT_ID_OTHER,
            surface: METRIC_CLIENT_ID_OTHER,
            outcome_class: METRIC_CLIENT_ID_OTHER,
            client_id: METRIC_CLIENT_ID_OTHER.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct McpMetricLabels {
    transport: &'static str,
    surface: &'static str,
    outcome_class: &'static str,
    meaningful: bool,
    response_kind: &'static str,
    client_id: String,
}

impl McpMetricLabels {
    fn overflow() -> Self {
        Self {
            transport: "mcp",
            surface: METRIC_CLIENT_ID_OTHER,
            outcome_class: METRIC_CLIENT_ID_OTHER,
            meaningful: false,
            response_kind: METRIC_CLIENT_ID_OTHER,
            client_id: METRIC_CLIENT_ID_OTHER.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct HistogramAccumulator {
    bucket_counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl HistogramAccumulator {
    fn new(bucket_len: usize) -> Self {
        Self {
            bucket_counts: vec![0; bucket_len],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, buckets: &[f64], value: f64) {
        let value = if value.is_finite() && value >= 0.0 {
            value
        } else {
            0.0
        };
        for (index, upper) in buckets.iter().enumerate() {
            if value <= *upper {
                self.bucket_counts[index] = self.bucket_counts[index].saturating_add(1);
            }
        }
        self.sum += value;
        self.count = self.count.saturating_add(1);
    }
}

#[derive(Debug, Default, Clone)]
struct PrometheusMetricsState {
    tracked_client_ids: BTreeSet<String>,
    tool_duration: BTreeMap<ToolMetricLabels, HistogramAccumulator>,
    tool_outcomes: BTreeMap<ToolMetricLabels, u64>,
    tool_result_bytes: BTreeMap<ToolMetricLabels, HistogramAccumulator>,
    mcp_duration: BTreeMap<McpMetricLabels, HistogramAccumulator>,
}

impl PrometheusMetricsState {
    fn intern_client_id(&mut self, raw: Option<&str>) -> String {
        let normalized = normalize_metric_client_id(raw);
        if matches!(
            normalized,
            METRIC_CLIENT_ID_NONE | METRIC_CLIENT_ID_MULTIPLE | METRIC_CLIENT_ID_OTHER
        ) {
            return normalized.to_string();
        }
        if self.tracked_client_ids.contains(normalized) {
            return normalized.to_string();
        }
        if self.tracked_client_ids.len() < MAX_METRIC_CLIENT_IDS {
            let owned = normalized.to_string();
            self.tracked_client_ids.insert(owned.clone());
            owned
        } else {
            METRIC_CLIENT_ID_OTHER.to_string()
        }
    }

    fn observe_histogram<K: Ord>(
        map: &mut BTreeMap<K, HistogramAccumulator>,
        max_normal_tuples: usize,
        key: K,
        overflow_key: K,
        buckets: &[f64],
        value: f64,
    ) {
        let target_key = if map.contains_key(&key) {
            key
        } else {
            let normal_count = map.len() - usize::from(map.contains_key(&overflow_key));
            if normal_count < max_normal_tuples {
                key
            } else {
                overflow_key
            }
        };
        map.entry(target_key)
            .or_insert_with(|| HistogramAccumulator::new(buckets.len()))
            .observe(buckets, value);
    }

    fn inc_counter<K: Ord>(
        map: &mut BTreeMap<K, u64>,
        max_normal_tuples: usize,
        key: K,
        overflow_key: K,
    ) {
        let target_key = if map.contains_key(&key) {
            key
        } else {
            let normal_count = map.len() - usize::from(map.contains_key(&overflow_key));
            if normal_count < max_normal_tuples {
                key
            } else {
                overflow_key
            }
        };
        let counter = map.entry(target_key).or_insert(0);
        *counter = counter.saturating_add(1);
    }
}

/// Fail-open runtime metrics collector that emits structured tracing events AND
/// maintains a bounded in-memory Prometheus exposition snapshot for `GET /metrics`.
#[derive(Debug, Default)]
pub(crate) struct PrometheusRuntimeMetrics {
    tracing: TracingRuntimeMetrics,
    state: Mutex<PrometheusMetricsState>,
}

impl RuntimeMetrics for PrometheusRuntimeMetrics {
    fn observe_tool_call(
        &self,
        record: &ModelErgonomicsRecord,
        context: ToolCallMetricContext<'_>,
    ) {
        self.tracing.observe_tool_call(record, context);
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let client_id = state.intern_client_id(context.client_id);
        let labels = ToolMetricLabels {
            tool: record.tool_name,
            tool_category: record.tool_category,
            surface: context.surface,
            outcome_class: record.outcome_class(),
            client_id,
        };
        let overflow = ToolMetricLabels::overflow();
        PrometheusMetricsState::observe_histogram(
            &mut state.tool_duration,
            MAX_TOOL_DURATION_TUPLES,
            labels.clone(),
            overflow.clone(),
            DURATION_BUCKETS,
            record.duration_ms as f64 / 1000.0,
        );
        PrometheusMetricsState::inc_counter(
            &mut state.tool_outcomes,
            MAX_TOOL_OUTCOME_TUPLES,
            labels.clone(),
            overflow.clone(),
        );
        if let Some(bytes) = record.serialized_result_bytes {
            PrometheusMetricsState::observe_histogram(
                &mut state.tool_result_bytes,
                MAX_TOOL_BYTES_TUPLES,
                labels,
                overflow,
                BYTES_BUCKETS,
                bytes as f64,
            );
        }
    }

    fn observe_mcp_call(&self, observation: McpCallMetricObservation) {
        let ordinary = observation.ordinary_completed_response();
        let response_kind = if observation.streaming {
            "streaming"
        } else {
            "nonstreaming"
        };
        let elapsed_secs = observation.elapsed_ms as f64 / 1000.0;
        let surface = observation.surface;
        let outcome_class = observation.outcome_class;
        let meaningful = observation.meaningful;
        let client_id_raw = observation.client_id.clone();
        self.tracing.observe_mcp_call(observation);
        if !ordinary {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let client_id = state.intern_client_id(client_id_raw.as_deref());
        let labels = McpMetricLabels {
            transport: "mcp",
            surface,
            outcome_class,
            meaningful,
            response_kind,
            client_id,
        };
        PrometheusMetricsState::observe_histogram(
            &mut state.mcp_duration,
            MAX_MCP_DURATION_TUPLES,
            labels,
            McpMetricLabels::overflow(),
            DURATION_BUCKETS,
            elapsed_secs,
        );
    }

    fn observe_job_observation(&self, observation: JobObservationMetricObservation) {
        self.tracing.observe_job_observation(observation);
    }

    fn render_prometheus(&self, connected_runners: usize) -> String {
        let snapshot = match self.state.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => PrometheusMetricsState::default(),
        };
        render_prometheus_snapshot(&snapshot, connected_runners)
    }
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn format_tool_labels(labels: &ToolMetricLabels) -> String {
    format!(
        "tool=\"{}\",tool_category=\"{}\",surface=\"{}\",outcome_class=\"{}\",client_id=\"{}\"",
        escape_label_value(labels.tool),
        escape_label_value(labels.tool_category),
        escape_label_value(labels.surface),
        escape_label_value(labels.outcome_class),
        escape_label_value(&labels.client_id),
    )
}

fn format_mcp_labels(labels: &McpMetricLabels) -> String {
    format!(
        "transport=\"{}\",surface=\"{}\",outcome_class=\"{}\",meaningful=\"{}\",response_kind=\"{}\",client_id=\"{}\"",
        escape_label_value(labels.transport),
        escape_label_value(labels.surface),
        escape_label_value(labels.outcome_class),
        labels.meaningful,
        escape_label_value(labels.response_kind),
        escape_label_value(&labels.client_id),
    )
}

fn render_histogram<K>(
    out: &mut String,
    name: &str,
    help: &str,
    buckets: &[f64],
    series: &BTreeMap<K, HistogramAccumulator>,
    format_labels: impl Fn(&K) -> String,
) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} histogram");
    for (labels, hist) in series {
        let base_labels = format_labels(labels);
        for (index, upper) in buckets.iter().enumerate() {
            let _ = writeln!(
                out,
                "{name}_bucket{{{base_labels},le=\"{upper}\"}} {}",
                hist.bucket_counts[index]
            );
        }
        let _ = writeln!(
            out,
            "{name}_bucket{{{base_labels},le=\"+Inf\"}} {}",
            hist.count
        );
        let _ = writeln!(out, "{name}_sum{{{base_labels}}} {}", hist.sum);
        let _ = writeln!(out, "{name}_count{{{base_labels}}} {}", hist.count);
    }
}

fn render_prometheus_snapshot(
    snapshot: &PrometheusMetricsState,
    connected_runners: usize,
) -> String {
    let mut out = String::with_capacity(2048);
    render_histogram(
        &mut out,
        "tool_runtime_duration_seconds",
        "Duration of runtime tool executions in seconds.",
        DURATION_BUCKETS,
        &snapshot.tool_duration,
        format_tool_labels,
    );
    let _ = writeln!(
        out,
        "# HELP tool_outcomes_total Total runtime tool call outcomes."
    );
    let _ = writeln!(out, "# TYPE tool_outcomes_total counter");
    for (labels, count) in &snapshot.tool_outcomes {
        let base_labels = format_tool_labels(labels);
        let _ = writeln!(out, "tool_outcomes_total{{{base_labels}}} {count}");
    }
    render_histogram(
        &mut out,
        "tool_result_bytes",
        "Serialized byte size of runtime tool results.",
        BYTES_BUCKETS,
        &snapshot.tool_result_bytes,
        format_tool_labels,
    );
    render_histogram(
        &mut out,
        "mcp_call_duration_seconds",
        "Duration of completed non-streaming MCP tool calls in seconds.",
        DURATION_BUCKETS,
        &snapshot.mcp_duration,
        format_mcp_labels,
    );
    let _ = writeln!(
        out,
        "# HELP runner_connected_count Current number of connected Runners."
    );
    let _ = writeln!(out, "# TYPE runner_connected_count gauge");
    let _ = writeln!(out, "runner_connected_count {connected_runners}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_runtime::model_ergonomics_telemetry::ModelErgonomicsTimer;
    use crate::tool_runtime::ToolResult;

    #[derive(Debug)]
    struct PanicMetrics;

    impl RuntimeMetrics for PanicMetrics {
        fn observe_tool_call(
            &self,
            _record: &ModelErgonomicsRecord,
            _context: ToolCallMetricContext<'_>,
        ) {
            panic!("test metrics sink failure");
        }

        fn observe_mcp_call(&self, _observation: McpCallMetricObservation) {
            panic!("test metrics sink failure");
        }

        fn observe_job_observation(&self, _observation: JobObservationMetricObservation) {
            panic!("test metrics sink failure");
        }
    }

    fn sample_record(tool_name: &str) -> ModelErgonomicsRecord {
        let timer = ModelErgonomicsTimer::start(tool_name).expect("model-visible tool");
        timer
            .finish()
            .record_for_tool_result(&ToolResult::ok(serde_json::json!({"ok": true})))
            .expect("record")
    }

    #[test]
    fn streaming_mcp_call_is_not_an_ordinary_completed_response_metric() {
        let observation = McpCallMetricObservation {
            elapsed_ms: 10,
            surface: "zxcz-v1",
            client_id: Some("seattle".to_string()),
            outcome_class: "success",
            meaningful: true,
            streaming: true,
        };
        assert!(!observation.ordinary_completed_response());
    }

    #[test]
    fn metrics_sink_panics_are_fail_open() {
        let sink = PanicMetrics;
        observe_mcp_call(
            &sink,
            McpCallMetricObservation {
                elapsed_ms: 10,
                surface: "zxcz-v1",
                client_id: Some("seattle".to_string()),
                outcome_class: "success",
                meaningful: true,
                streaming: false,
            },
        );
        observe_job_observation(
            &sink,
            JobObservationMetricObservation {
                elapsed_ms: 15,
                effective_wait_secs: Some(5),
                wake_on: "meaningful_change",
                wake_reason: "updated",
                item_count: 2,
                changed_count: 1,
                meaningful_changed_count: 0,
                heartbeat_changed_count: 1,
                terminal_count: 0,
                returned_bytes: 0,
            },
        );
    }

    #[test]
    fn prometheus_exposition_includes_client_id_surface_and_stays_within_series_budget() {
        let metrics = PrometheusRuntimeMetrics::default();
        let record = sample_record("run_shell");
        observe_tool_call(
            &metrics,
            &record,
            ToolCallMetricContext {
                surface: "zxcz-v1",
                client_id: Some("seattle"),
            },
        );
        observe_mcp_call(
            &metrics,
            McpCallMetricObservation {
                elapsed_ms: 42,
                surface: "zxcz-v1",
                client_id: Some("seattle".to_string()),
                outcome_class: "success",
                meaningful: true,
                streaming: false,
            },
        );
        let body = metrics.render_prometheus(2);
        assert!(
            body.contains("tool_outcomes_total{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"seattle\"} 1"),
            "{body}"
        );
        assert!(
            body.contains("tool_runtime_duration_seconds_count{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"seattle\"} 1"),
            "{body}"
        );
        assert!(
            body.contains("tool_result_bytes_count{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"seattle\"} 1"),
            "{body}"
        );
        assert!(
            body.contains("mcp_call_duration_seconds_count{transport=\"mcp\",surface=\"zxcz-v1\",outcome_class=\"success\",meaningful=\"true\",response_kind=\"nonstreaming\",client_id=\"seattle\"} 1"),
            "{body}"
        );
        assert!(body.contains("runner_connected_count 2"), "{body}");

        // Saturate beyond both client_id and per-family tuple limits and verify
        // total exported series never exceed MAX_EXPORTED_SERIES (2048).
        for idx in 0..120 {
            let cid = format!("ephemeral-runner-{idx}");
            observe_tool_call(
                &metrics,
                &record,
                ToolCallMetricContext {
                    surface: "zxcz-v1",
                    client_id: Some(&cid),
                },
            );
            observe_mcp_call(
                &metrics,
                McpCallMetricObservation {
                    elapsed_ms: 10,
                    surface: "zxcz-v1",
                    client_id: Some(cid),
                    outcome_class: "success",
                    meaningful: true,
                    streaming: false,
                },
            );
        }
        let saturated = metrics.render_prometheus(1);
        let exported_series = saturated
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .count();
        assert!(
            exported_series <= MAX_EXPORTED_SERIES,
            "exported series {exported_series} exceeded cap {MAX_EXPORTED_SERIES}"
        );
        assert!(
            saturated.contains("client_id=\"~other\""),
            "overflow must fold unseen client_ids into ~other: {saturated}"
        );
    }

    #[test]
    fn invalid_client_ids_normalize_to_disjoint_none_sentinel() {
        assert_eq!(normalize_metric_client_id(None), METRIC_CLIENT_ID_NONE);
        assert_eq!(
            normalize_metric_client_id(Some("  ")),
            METRIC_CLIENT_ID_NONE
        );
        assert_eq!(
            normalize_metric_client_id(Some("../evil\nmetric")),
            METRIC_CLIENT_ID_NONE
        );
        assert_eq!(normalize_metric_client_id(Some("seattle-1")), "seattle-1");
        assert_eq!(
            normalize_metric_client_id(Some(METRIC_CLIENT_ID_MULTIPLE)),
            METRIC_CLIENT_ID_MULTIPLE
        );
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn prometheus_cardinality_stays_bounded_under_multi_dimensional_saturation() {
        let metrics = PrometheusRuntimeMetrics::default();
        let tools = [
            "run_shell",
            "read_files",
            "list_project_files",
            "search_project_texts",
            "get_git_status",
            "observe_jobs",
        ];
        let surfaces = ["zxcz-v1", "cli", "api", "runtime"];

        let mut total_tool_calls: u64 = 0;
        let mut total_mcp_calls: u64 = 0;

        // Record a pinned tracked runner and pre-saturation invalid client_ids
        // on both Tool and MCP paths so validation into ~none is not masked by overflow.
        let pinned_record = sample_record("run_shell");
        let obs_tool = |record: &ModelErgonomicsRecord, surface: &'static str, cid: &str| {
            observe_tool_call(
                &metrics,
                record,
                ToolCallMetricContext {
                    surface,
                    client_id: Some(cid),
                },
            );
        };
        obs_tool(&pinned_record, "zxcz-v1", "pinned-runner");
        obs_tool(&pinned_record, "zxcz-v1", "bad\nid\"pre-sat");
        observe_mcp_call(
            &metrics,
            McpCallMetricObservation {
                elapsed_ms: 1,
                surface: "zxcz-v1",
                client_id: Some("bad\nid\"pre-sat".into()),
                outcome_class: "success",
                meaningful: true,
                streaming: false,
            },
        );
        total_tool_calls += 2;
        total_mcp_calls += 1;
        let pre = metrics.render_prometheus(1);
        for expected in [
            "tool_outcomes_total{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"~none\"} 1",
            "tool_runtime_duration_seconds_count{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"~none\"} 1",
            "tool_result_bytes_count{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"~none\"} 1",
            "mcp_call_duration_seconds_count{transport=\"mcp\",surface=\"zxcz-v1\",outcome_class=\"success\",meaningful=\"true\",response_kind=\"nonstreaming\",client_id=\"~none\"} 1",
        ] {
            assert!(pre.lines().any(|line| line == expected), "missing {expected}");
        }

        // First drive 12 tracked client_ids x 6 tools x 4 surfaces (= 288 > 256)
        // so ALL four metric families (including 255+1 outcomes) hit overflow.
        for c in 0..12 {
            let cid = format!("tracked-runner-{c}");
            for &tool in &tools {
                for &surface in &surfaces {
                    let timer = ModelErgonomicsTimer::start(tool).expect("model-visible tool");
                    let res = if (c + surface.len()) % 3 == 0 {
                        ToolResult::err("synthetic failure")
                    } else {
                        ToolResult::ok(serde_json::json!({"c": c}))
                    };
                    let record = timer.finish().record_for_tool_result(&res).expect("record");
                    obs_tool(&record, surface, &cid);
                    total_tool_calls += 1;
                    observe_mcp_call(
                        &metrics,
                        McpCallMetricObservation {
                            elapsed_ms: (c as u64) * 5,
                            surface,
                            client_id: Some(cid.clone()),
                            outcome_class: if c % 2 == 0 { "success" } else { "failure" },
                            meaningful: c % 2 == 0,
                            streaming: false,
                        },
                    );
                    total_mcp_calls += 1;
                }
            }
        }
        // Then burst >MAX_METRIC_CLIENT_IDS additional + invalid client_ids so
        // tracked_client_ids saturates at 64 and folds unseen IDs into ~other.
        for idx in 0..80 {
            let raw_cid = if idx % 13 == 0 {
                format!("bad\nid\"inject-{idx}")
            } else {
                format!("burst-runner-{idx}")
            };
            obs_tool(&pinned_record, "zxcz-v1", &raw_cid);
            total_tool_calls += 1;
        }

        // Additional call for already-tracked pinned-runner must still increment its own series.
        obs_tool(&pinned_record, "zxcz-v1", "pinned-runner");
        total_tool_calls += 1;

        {
            let state = metrics.state.lock().unwrap();
            assert_eq!(state.tracked_client_ids.len(), MAX_METRIC_CLIENT_IDS);
            assert_eq!(state.tool_duration.len(), MAX_TOOL_DURATION_TUPLES + 1);
            assert_eq!(state.tool_result_bytes.len(), MAX_TOOL_BYTES_TUPLES + 1);
            assert_eq!(state.tool_outcomes.len(), MAX_TOOL_OUTCOME_TUPLES + 1);
            assert_eq!(state.mcp_duration.len(), MAX_MCP_DURATION_TUPLES + 1);
        }

        let body = metrics.render_prometheus(3);
        let sample_lines: Vec<&str> = body
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert!(
            sample_lines.len() <= MAX_EXPORTED_SERIES,
            "exported series {} exceeded MAX_EXPORTED_SERIES {}",
            sample_lines.len(),
            MAX_EXPORTED_SERIES
        );
        assert!(
            !body.contains("bad\nid") && !body.contains("inject-") && !body.contains("pre-sat"),
            "invalid client_id must never leak raw bytes into exposition"
        );
        assert!(
            body.contains("tool_outcomes_total{tool=\"run_shell\",tool_category=\"execution\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"pinned-runner\"} 2"),
            "tracked client series must remain accurate after saturation: {body}"
        );

        // Verify total counts are conserved across normal + overflow series for all 4 families.
        let sum_metric = |prefix: &str| -> u64 {
            sample_lines
                .iter()
                .filter(|line| line.starts_with(prefix))
                .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
                .sum()
        };
        assert_eq!(sum_metric("tool_outcomes_total{"), total_tool_calls);
        assert_eq!(
            sum_metric("tool_runtime_duration_seconds_count{"),
            total_tool_calls
        );
        assert_eq!(sum_metric("tool_result_bytes_count{"), total_tool_calls);
        assert_eq!(
            sum_metric("mcp_call_duration_seconds_count{"),
            total_mcp_calls
        );
    }
}
