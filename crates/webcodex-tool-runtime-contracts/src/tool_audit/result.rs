//! Bounded result allowlists and canonical execution evidence.
use super::*;

pub(super) fn bounded_test_count_assertion_audit(value: &Value) -> Option<Value> {
    let assertion = value.as_object()?;
    let minimum_tests = assertion.get("minimum_tests")?.as_u64()?;
    let actual_tests_run = match assertion.get("actual_tests_run")? {
        Value::Null => Value::Null,
        value => serde_json::json!(value.as_u64()?),
    };
    let status = assertion.get("status")?.as_str()?;
    let reason_code = assertion.get("reason_code")?.as_str()?;
    let evidence_reason_code = assertion.get("evidence_reason_code")?.as_str()?;
    if !matches!(status, "passed" | "failed" | "unproven")
        || !matches!(
            reason_code,
            "minimum_satisfied" | "minimum_not_met" | "test_count_unproven"
        )
        || !matches!(
            evidence_reason_code,
            "complete_summary"
                | "output_truncated"
                | "partial_harness_summary"
                | "no_complete_summary"
                | "incomplete_stream"
        )
    {
        return None;
    }
    Some(serde_json::json!({
        "minimum_tests": minimum_tests,
        "actual_tests_run": actual_tests_run,
        "status": status,
        "reason_code": reason_code,
        "evidence_reason_code": evidence_reason_code,
    }))
}

/// ActionAudit cannot persist the raw canonical evidence that the Session ledger
/// consumes. Narrow definition-owned execution evidence to lifecycle scalars plus
/// bounded validation counts/assertions; Session excerpt/source processing continues
/// to consume its original result.
pub fn canonical_execution_audit_result_for_tool(tool_name: &str, output: &Value) -> Value {
    let Some(definition) = webcodex_tool_contracts::lookup_tool_definition(tool_name) else {
        return empty_audit_projection();
    };
    if definition.audit_policy().result
        != webcodex_tool_contracts::ToolAuditResultPolicy::CanonicalLedgerEvidence
    {
        return session_log_result_for_tool(tool_name, output);
    }
    if definition.audit_policy().execution.detail
        == webcodex_tool_contracts::ToolAuditExecutionDetail::Omit
    {
        return empty_audit_projection();
    }
    // Canonical ledger evidence is borrowed only; never clone that raw body
    // into ActionAudit. The definition still owns execution eligibility.
    let mut result = serde_json::Map::new();
    for key in [
        "command_started",
        "command_completed",
        "command_ok",
        "passed",
        "terminal",
        "promoted_to_job",
        "changed",
        "state_changed",
        "tool_failure",
    ] {
        if let Some(value) = output.get(key).filter(|value| value.is_boolean()) {
            result.insert(key.to_string(), value.clone());
        }
    }
    if let Some(value) = output.get("exit_code").filter(|value| value.is_i64()) {
        result.insert("exit_code".to_string(), value.clone());
    }
    if let Some(kind) = output.get("failure_kind").and_then(Value::as_str) {
        if !kind.is_empty()
            && kind.len() <= 64
            && kind
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            result.insert("failure_kind".to_string(), Value::String(kind.to_string()));
        }
    }
    if let Some(kind) = output.get("recovery_kind").and_then(Value::as_str) {
        if webcodex_core::runtime_contract::RECOVERY_KIND_VALUES.contains(&kind) {
            result.insert("recovery_kind".to_string(), Value::String(kind.to_string()));
        }
    }
    for key in ["warnings_count", "errors_count"] {
        if let Some(value) = output.get(key).filter(|value| value.is_u64()) {
            result.insert(key.to_string(), value.clone());
        }
    }
    if matches!(
        definition.audit_policy().execution.detail,
        webcodex_tool_contracts::ToolAuditExecutionDetail::TestCounts
            | webcodex_tool_contracts::ToolAuditExecutionDetail::TestAssertions
    ) {
        for key in ["tests_run_count", "tests_passed", "tests_failed"] {
            if let Some(value) = output.get(key).filter(|value| value.is_u64()) {
                result.insert(key.to_string(), value.clone());
            }
        }
        for key in ["tests_detected", "zero_tests_run"] {
            if let Some(value) = output.get(key).filter(|value| value.is_boolean()) {
                result.insert(key.to_string(), value.clone());
            }
        }
    }
    if definition.audit_policy().execution.detail
        == webcodex_tool_contracts::ToolAuditExecutionDetail::TestAssertions
    {
        for key in ["require_tests", "no_run"] {
            if let Some(value) = output.get(key).filter(|value| value.is_boolean()) {
                result.insert(key.to_string(), value.clone());
            }
        }
        if let Some(assertion) = output
            .get("test_count_assertion")
            .and_then(bounded_test_count_assertion_audit)
        {
            result.insert("test_count_assertion".to_string(), assertion);
        }
    }
    if let Some(state) = output.get("execution_state").and_then(Value::as_str) {
        if matches!(
            state,
            "completed"
                | "not_started"
                | "outcome_unknown"
                | "timed_out"
                | "pending"
                | "queued"
                | "running"
                | "started"
        ) {
            result.insert(
                "execution_state".to_string(),
                Value::String(state.to_string()),
            );
        }
    }
    if let Some(source) = output.get("source_state") {
        // Only closed source classifications, never the fence/epoch identity.
        if let (Some(freshness), Some(fence)) = (
            source.get("freshness").and_then(Value::as_str),
            source
                .get("observed_mutation_fence")
                .and_then(Value::as_str),
        ) {
            if matches!(freshness, "unproven" | "stale")
                && matches!(fence, "uncrossed" | "crossed" | "unknown")
            {
                result.insert(
                    "source_state".to_string(),
                    serde_json::json!({
                        "freshness": freshness, "observed_mutation_fence": fence,
                    }),
                );
            }
        }
    }
    Value::Object(result)
}

pub fn session_log_result_for_tool(tool_name: &str, output: &Value) -> Value {
    let Some(definition) = webcodex_tool_contracts::lookup_tool_definition(tool_name) else {
        return empty_audit_projection();
    };
    match definition.audit_policy().result {
        webcodex_tool_contracts::ToolAuditResultPolicy::CanonicalLedgerEvidence => output.clone(),
        webcodex_tool_contracts::ToolAuditResultPolicy::Fields(fields) => {
            project_declared_result_fields(fields, output)
        }
        webcodex_tool_contracts::ToolAuditResultPolicy::Semantic(policy) => match policy {},
    }
}

pub(super) fn project_declared_result_fields(
    fields: &[webcodex_tool_contracts::ToolAuditResultField],
    output: &Value,
) -> Value {
    use webcodex_tool_contracts::ToolAuditResultField;

    let mut projected = serde_json::Map::new();
    for field in fields {
        let (key, value) = match *field {
            ToolAuditResultField::Value {
                output: key,
                source,
            } => (key, output.get(source).cloned().unwrap_or(Value::Null)),
            ToolAuditResultField::Pointer {
                output: key,
                pointer,
            } => (key, output.pointer(pointer).cloned().unwrap_or(Value::Null)),
            ToolAuditResultField::ArrayLen {
                output: key,
                source,
            } => (
                key,
                output
                    .get(source)
                    .and_then(Value::as_array)
                    .map(|items| Value::from(items.len()))
                    .unwrap_or(Value::Null),
            ),
            ToolAuditResultField::PointerArrayLen {
                output: key,
                pointer,
            } => (
                key,
                output
                    .pointer(pointer)
                    .and_then(Value::as_array)
                    .map(|items| Value::from(items.len()))
                    .unwrap_or(Value::Null),
            ),
            ToolAuditResultField::StringBytes {
                output: key,
                source,
            } => (
                key,
                output
                    .get(source)
                    .and_then(Value::as_str)
                    .map(|value| Value::from(value.len()))
                    .unwrap_or(Value::Null),
            ),
            ToolAuditResultField::Presence {
                output: key,
                source,
            } => (key, Value::Bool(output.get(source).is_some())),
            ToolAuditResultField::StringPresent {
                output: key,
                source,
            } => (
                key,
                Value::Bool(output.get(source).and_then(Value::as_str).is_some()),
            ),
            ToolAuditResultField::PointerNonNull {
                output: key,
                pointer,
            } => (
                key,
                Value::Bool(
                    output
                        .pointer(pointer)
                        .is_some_and(|value| !value.is_null()),
                ),
            ),
        };
        projected.insert(key.to_string(), value);
    }
    Value::Object(projected)
}
