//! Validation display owns its tool registration and conservative field/budget
//! projection. Canonical validation policy, parsing and evidence remain elsewhere.
use super::registry::PresentationRenderer;
use super::{copy_bounded_text, copy_scalar, MAX_MCP_PRESENTATION_ITEMS, MCP_PRESENTATION_VERSION};
use serde_json::{json, Map, Value};

pub(super) const SUMMARY: PresentationRenderer = PresentationRenderer {
    tools: &["read_validation_summary"],
    project: |_, output| validation_summary_presentation(output),
};

fn validation_event_presentation(event: &Value) -> Option<Value> {
    event.as_object()?;
    let mut item = Map::new();
    for key in [
        "tool_name",
        "validation_kind",
        "failure_class",
        "failure_kind",
    ] {
        copy_bounded_text(event, &mut item, key);
    }
    for key in [
        "success",
        "validation_passed",
        "expectation_satisfied",
        "unresolved_failure",
        "duration_ms",
        "tests_detected",
        "tests_run_count",
        "zero_tests_run",
    ] {
        copy_scalar(event, &mut item, key);
    }
    if let Some(test_summary) = event.pointer("/diagnostics/test_summary") {
        if let Some(value) = test_summary.get("passed").filter(|value| value.is_number()) {
            item.insert("tests_passed".to_string(), value.clone());
        }
        if let Some(value) = test_summary.get("failed").filter(|value| value.is_number()) {
            item.insert("tests_failed".to_string(), value.clone());
        }
    }
    (!item.is_empty()).then_some(Value::Object(item))
}

fn validation_current_evidence_presentation(current: &Value) -> Option<Value> {
    current.as_object()?;
    let mut output = Map::new();
    for key in ["status", "reason", "latest_status", "boundary_reason"] {
        copy_bounded_text(current, &mut output, key);
    }
    for key in [
        "events_total",
        "successes",
        "failures",
        "expected_results",
        "resolved_failure_count",
        "unresolved_failure_count",
        "evidence_gap_event_count",
        "stale_failure_count",
        "evidence_after_latest_content_change",
    ] {
        copy_scalar(current, &mut output, key);
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn validation_failure_set_count(validation: &Value, key: &str) -> Option<Value> {
    let set = validation.get(key)?;
    let count = set.get("count").filter(|value| value.is_number())?;
    Some(json!({"count": count.clone()}))
}

fn validation_historical_failures_presentation(validation: &Value) -> Option<Value> {
    let history = validation.get("historical_failures")?;
    history.as_object()?;
    let mut output = Map::new();
    for key in ["count", "resolved", "unresolved"] {
        copy_scalar(history, &mut output, key);
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn validation_summary_presentation(output: &Value) -> Option<Value> {
    let validation = output.get("validation")?;
    validation.as_object()?;
    let mut summary = Map::new();
    for key in ["status", "latest_status", "reason"] {
        copy_bounded_text(validation, &mut summary, key);
    }
    for key in [
        "available",
        "events_total",
        "successes",
        "failures",
        "expected_results",
        "cargo_test_zero_tests_run",
    ] {
        copy_scalar(validation, &mut summary, key);
    }
    if let Some(current) = validation
        .get("current_evidence")
        .and_then(validation_current_evidence_presentation)
    {
        summary.insert("current_evidence".to_string(), current);
    }
    if let Some(history) = validation_historical_failures_presentation(validation) {
        summary.insert("historical_failures".to_string(), history);
    }
    for key in ["resolved_failures", "unresolved_failures", "evidence_gaps"] {
        if let Some(count) = validation_failure_set_count(validation, key) {
            summary.insert(key.to_string(), count);
        }
    }

    if let Some(source_events) = validation.get("events").and_then(Value::as_array) {
        // Canonical validation events are chronological. Keep the most recent
        // bounded subset without changing their canonical relative ordering.
        let skip = source_events
            .len()
            .saturating_sub(MAX_MCP_PRESENTATION_ITEMS);
        let events = source_events
            .iter()
            .skip(skip)
            .filter_map(validation_event_presentation)
            .collect::<Vec<_>>();
        summary.insert("events".to_string(), Value::Array(events));
        summary.insert(
            "events_truncated".to_string(),
            Value::Bool(source_events.len() > MAX_MCP_PRESENTATION_ITEMS),
        );
    }
    Some(json!({
        "version": MCP_PRESENTATION_VERSION,
        "kind": "validation_summary",
        "validation": Value::Object(summary),
    }))
}
