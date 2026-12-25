use super::{session_log_arguments_for_tool_request, ToolCall, ToolCallAuditProjection};
use serde_json::{json, Value};

fn assert_request_projection(tool: &str, arguments: Value, expected: Value) {
    let call = ToolCall::from_tool_name(tool, arguments.clone())
        .unwrap_or_else(|error| panic!("{tool}: {error}"));
    assert_eq!(call.session_log_arguments(), expected, "{tool}: typed");
    assert_eq!(
        session_log_arguments_for_tool_request(tool, &arguments),
        expected,
        "{tool}: request"
    );
}

#[test]
fn audit_request_fields_preserve_null_false_zero_and_arrays() {
    for (tool, arguments, expected) in [
        (
            "list_tools",
            json!({"summary_only": false, "limit": 0}),
            json!({"category": null, "features": null, "summary_only": false, "limit": 0}),
        ),
        (
            "stop_job",
            json!({"project": "demo", "job_id": "job-1", "confirm": false}),
            json!({"project": "demo", "job_id": "job-1", "confirm": false}),
        ),
        (
            "delete_project_files",
            json!({
                "project": "demo", "paths": ["src/a.rs", "src/b.rs"],
                "session_id": format!("wc_sess_{}", "1".repeat(32))
            }),
            json!({"project": "demo", "paths": ["src/a.rs", "src/b.rs"]}),
        ),
    ] {
        assert_request_projection(tool, arguments, expected);
    }
}

#[test]
fn unknown_and_malformed_audit_requests_have_no_raw_argument_fallback() {
    for (tool, arguments) in [
        ("unknown_audit_tool", json!({"secret": "PRIVATE_INPUT"})),
        ("list_tools", json!({"summary_only": "PRIVATE_INPUT"})),
        ("stop_job", json!({"project": "PRIVATE_INPUT"})),
    ] {
        assert!(ToolCall::from_tool_name(tool, arguments.clone()).is_err());
        assert_eq!(
            session_log_arguments_for_tool_request(tool, &arguments),
            json!({}),
            "{tool}"
        );
    }
}
