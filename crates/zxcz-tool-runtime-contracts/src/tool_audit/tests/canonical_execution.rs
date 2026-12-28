use super::*;
use serde_json::json;

#[test]
fn execution_audit_keeps_bounded_failure_and_recovery_classification() {
    let audit = canonical_execution_audit_result_for_tool(
        "run_shell",
        &json!({
            "execution_state":"outcome_unknown",
            "command_started":true,
            "command_completed":false,
            "command_ok":false,
            "failure_kind":"outcome_unknown",
            "recovery_kind":"reconcile",
            "stdout_tail":"PRIVATE_OUTPUT"
        }),
    );
    assert_eq!(audit["failure_kind"], "outcome_unknown");
    assert_eq!(audit["recovery_kind"], "reconcile");
    assert!(!audit.to_string().contains("PRIVATE_OUTPUT"));
}

#[test]
fn process_execution_audit_keeps_bounded_scalars_without_payloads() {
    let audit = canonical_execution_audit_result_for_tool(
        "run_process",
        &json!({
            "execution_state":"completed",
            "command_started":true,
            "command_completed":true,
            "command_ok":true,
            "exit_code":0,
            "stdout_tail":"PRIVATE_OUTPUT",
            "stderr_tail":"PRIVATE_STDERR"
        }),
    );
    assert_eq!(audit["execution_state"], "completed");
    assert_eq!(audit["exit_code"], 0);
    assert!(!audit.to_string().contains("PRIVATE_OUTPUT"));
    assert!(!audit.to_string().contains("PRIVATE_STDERR"));
}
