use super::*;
use crate::tool_runtime::kernel::ToolTransport;
use crate::tool_runtime::ToolCall;
use serde_json::json;

fn context(transport: ToolTransport) -> ToolCallContext<'static> {
    ToolCallContext {
        transport,
        auth: None,
        window: None,
    }
}

#[test]
fn canonical_audit_capture_covers_every_declared_private_or_execution_projection() {
    use webcodex_tool_contracts::{ToolAuditExecutionDetail, ToolAuditResultPolicy};
    let output = process_result().output;
    for definition in webcodex_tool_contracts::tool_definition::tool_definitions() {
        let policy = definition.audit_policy();
        if policy.execution.detail != ToolAuditExecutionDetail::Omit
            || !matches!(
                policy.result,
                ToolAuditResultPolicy::CanonicalLedgerEvidence
            )
        {
            assert_eq!(
                canonical_audit_output(definition.name, &output),
                Some(
                    crate::tool_runtime::tool_audit::canonical_execution_audit_result_for_tool(
                        definition.name,
                        &output,
                    )
                ),
                "{} must capture its declared evidence before model projection",
                definition.name,
            );
        }
    }
    assert!(canonical_audit_output("unknown_tool", &output).is_none());
}

fn process_result() -> ToolResult {
    ToolResult::ok(json!({
        "duration_ms":1,"exit_code":0,"stdout_tail":"PRIVATE_OUTPUT","stderr_tail":"",
        "stdout_lines":1,"stderr_lines":0,"stdout_truncated":false,"stderr_truncated":false,
        "command_started":true,"command_completed":true,"command_ok":true,
        "failure_kind":null,"tool_failure":false,"purpose":"diagnostic",
        "process_summary":"PRIVATE_COMMAND","cwd":".","executor":"agent",
        "execution_source":"run_process","execution_state":"completed",
        "promoted_to_job":false,"terminal":true,"job_id":null,"job_status":null,
        "observation_token":null,"effective_timeout_secs":60,"sync_wait_secs":10,
        "async_handoff_available":true,"permission":{"status":"auto_approved"},
        "session_recorded":true,"session_event_id":"ledger-only"
    }))
}

fn plan() -> ModelFacingProjectionPlan {
    ModelFacingProjectionPlan::capture(
        &ToolCall::from_tool_name(
            "run_process",
            json!({"project":"agent:runner:project","executable":"tool","args":[]}),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn post_record_captures_canonical_audit_and_telemetry_before_model_compaction() {
    let runtime = ToolRuntime::new_for_tests();
    let mut previous = None;
    for transport in [ToolTransport::Api, ToolTransport::Mcp] {
        let mut telemetry =
            ModelErgonomicsTimer::start_with_arguments("run_process", &json!({})).unwrap();
        let completed = PostRecordResponse {
            compact_execution: false,
            tool_name: "run_process",
            context: context(transport),
            capabilities: ToolProtocolCapabilities::default(),
        }
        .finish(&runtime, process_result(), plan(), Some(&mut telemetry));
        let audit = completed.canonical_audit_output.unwrap();
        assert_eq!(audit["execution_state"], "completed");
        assert_eq!(audit["command_ok"], true);
        assert!(!audit.to_string().contains("PRIVATE"));
        let output = &completed.result.output;
        assert_eq!(output["stdout_tail"], "PRIVATE_OUTPUT");
        assert!(output.get("execution_state").is_none());
        assert!(output.get("permission").is_none());
        assert!(output.get("session_recorded").is_none());
        let record = telemetry
            .finish()
            .record_for_tool_result(&completed.result)
            .unwrap();
        assert_eq!(record.execution_state.as_deref(), Some("completed"));
        if let Some(previous) = &previous {
            assert_eq!(output, previous);
        }
        previous = Some(completed.result.output);
    }
}

#[tokio::test]
async fn post_record_preserves_effect_uncertainty_and_retry_identity() {
    let runtime = ToolRuntime::new_for_tests();
    for state in ["outcome_unknown", "timed_out", "not_started"] {
        let mut result = process_result();
        result.success = false;
        result.error = Some("execution uncertain".into());
        result.output["execution_state"] = json!(state);
        result.output["command_ok"] = json!(false);
        result.output["failure_kind"] = json!(state);
        result.output["job_id"] = json!("wc_job_exact-existing");
        result.output["direct_retry_safe"] = json!(false);
        let completed = PostRecordResponse {
            compact_execution: false,
            tool_name: "run_process",
            context: context(ToolTransport::Mcp),
            capabilities: ToolProtocolCapabilities::default(),
        }
        .finish(&runtime, result, plan(), None);
        assert!(!completed.result.success);
        assert_eq!(
            completed.result.error.as_deref(),
            Some("execution uncertain")
        );
        assert_eq!(completed.result.output["execution_state"], state);
        assert_eq!(completed.result.output["failure_kind"], state);
        assert_eq!(completed.result.output["job_id"], "wc_job_exact-existing");
        assert_eq!(completed.result.output["direct_retry_safe"], false);
        assert_eq!(
            completed.canonical_audit_output.unwrap()["execution_state"],
            state
        );
    }
}

#[tokio::test]
async fn execution_control_is_captured_before_compaction_without_changing_audit() {
    let runtime = ToolRuntime::new_for_tests();
    let mut ordinary_audit = None;
    for compact_execution in [false, true] {
        let completed = PostRecordResponse {
            compact_execution,
            tool_name: "run_process",
            context: context(ToolTransport::Mcp),
            capabilities: ToolProtocolCapabilities::default(),
        }
        .finish(&runtime, process_result(), plan(), None);
        if compact_execution {
            assert_eq!(completed.canonical_audit_output, ordinary_audit);
            let mut result = completed.result;
            crate::tool_runtime::execution_control::split_result(&mut result);
            assert_eq!(result.output["execution"]["outcome"], "passed");
            assert_eq!(result.output["execution"]["exit_code"], 0);
            assert_eq!(result.output["details"]["stdout_tail"], "PRIVATE_OUTPUT");
        } else {
            ordinary_audit = completed.canonical_audit_output;
            assert!(completed.result.output.get("execution").is_none());
            assert_eq!(completed.result.output["stdout_tail"], "PRIVATE_OUTPUT");
        }
    }
}
