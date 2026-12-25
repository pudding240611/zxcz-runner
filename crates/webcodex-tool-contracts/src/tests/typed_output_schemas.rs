use super::*;
use serde::Serialize;
use serde_json::{json, Value};
use webcodex_core::runner_protocol::{
    RunnerConfigAction, RunnerConfigErrorCode, RunnerConfigErrorField, RunnerConfigErrorReason,
    RunnerConfigExecutionState, RunnerConfigOperationResponse,
};

fn tool_result_instance<T: Serialize>(success: bool, payload: &T) -> Value {
    let mut instance = json!({
        "success": success,
        "output": serde_json::to_value(payload).expect("typed payload serializes")
    });
    if !success {
        instance["error"] = json!("expected test failure");
    }
    instance
}

fn assert_registered_schema_accepts<T: Serialize>(tool: &str, success: bool, payload: &T) {
    let schema = output_schema_for_tool(tool);
    let instance = tool_result_instance(success, payload);
    test_support::validate_schema_instance(&instance, &schema)
        .unwrap_or_else(|error| panic!("{tool} rejected canonical typed payload: {error}"));
}

fn runner_config_response(
    action: RunnerConfigAction,
    execution_state: RunnerConfigExecutionState,
    valid: Option<bool>,
    current_generation: Option<u64>,
    error_code: Option<RunnerConfigErrorCode>,
    error_field: Option<RunnerConfigErrorField>,
    error_reason: Option<RunnerConfigErrorReason>,
    restart_required: bool,
    restart_required_fields: Vec<String>,
) -> RunnerConfigOperationResponse {
    RunnerConfigOperationResponse {
        action,
        execution_state,
        valid,
        current_generation,
        error_code,
        error_field,
        error_reason,
        restart_required,
        restart_required_fields,
    }
}

#[test]
fn runner_config_registered_output_schema_accepts_canonical_runtime_states() {
    let cases = [
        runner_config_response(
            RunnerConfigAction::Check,
            RunnerConfigExecutionState::Completed,
            Some(true),
            Some(7),
            None,
            None,
            None,
            false,
            vec![],
        ),
        runner_config_response(
            RunnerConfigAction::Check,
            RunnerConfigExecutionState::Completed,
            Some(false),
            Some(7),
            Some(RunnerConfigErrorCode::ConfigValidationFailed),
            Some(RunnerConfigErrorField::MaxConcurrentJobs),
            Some(RunnerConfigErrorReason::OutOfRange),
            false,
            vec![],
        ),
        runner_config_response(
            RunnerConfigAction::Check,
            RunnerConfigExecutionState::Completed,
            Some(false),
            Some(7),
            Some(RunnerConfigErrorCode::ConfigValidationFailed),
            Some(RunnerConfigErrorField::SkillsRoots),
            Some(RunnerConfigErrorReason::InvalidPath),
            false,
            vec![],
        ),
        runner_config_response(
            RunnerConfigAction::Reload,
            RunnerConfigExecutionState::NotStarted,
            None,
            Some(7),
            Some(RunnerConfigErrorCode::ConfigGenerationConflict),
            None,
            None,
            false,
            vec![],
        ),
        runner_config_response(
            RunnerConfigAction::Reload,
            RunnerConfigExecutionState::OutcomeUnknown,
            None,
            None,
            Some(RunnerConfigErrorCode::OutcomeUnknown),
            None,
            None,
            false,
            vec![],
        ),
        runner_config_response(
            RunnerConfigAction::Reload,
            RunnerConfigExecutionState::Completed,
            Some(true),
            Some(8),
            None,
            None,
            None,
            true,
            vec!["capabilities".to_string()],
        ),
    ];

    for response in &cases {
        response
            .validate()
            .expect("representative Runner result is valid");
        let tool = match response.action {
            RunnerConfigAction::Check => "check_runner_config",
            RunnerConfigAction::Reload => "reload_runner_config",
        };
        assert_registered_schema_accepts(
            tool,
            response.execution_state == RunnerConfigExecutionState::Completed
                && response.valid == Some(true),
            response,
        );
    }
}

#[test]
fn runner_config_registered_output_schema_uses_canonical_closed_vocabulary() {
    let response = runner_config_response(
        RunnerConfigAction::Check,
        RunnerConfigExecutionState::Completed,
        Some(false),
        Some(3),
        Some(RunnerConfigErrorCode::ConfigValidationFailed),
        Some(RunnerConfigErrorField::SkillsRoots),
        Some(RunnerConfigErrorReason::InvalidPath),
        false,
        vec![],
    );
    response.validate().unwrap();
    let schema = output_schema_for_tool("check_runner_config");
    let mut instance = tool_result_instance(false, &response);
    test_support::validate_schema_instance(&instance, &schema).unwrap();

    instance["output"]["error_field"] = json!("future.config.field");
    assert!(test_support::validate_schema_instance(&instance, &schema).is_err());

    let mut instance = tool_result_instance(false, &response);
    instance["output"]["error_reason"] = json!("future_reason");
    assert!(test_support::validate_schema_instance(&instance, &schema).is_err());

    let encoded = serde_json::to_string(&schema).unwrap();
    assert!(encoded.contains("skills.roots"));
    assert!(encoded.contains("invalid_path"));
}

#[test]
fn typed_output_envelope_keeps_sparse_failure_and_runtime_decorations_legal() {
    let schema = output_schema_for_tool("reload_runner_config");
    let sparse_failure = json!({
        "success": false,
        "error": "Runner config operation was not started",
        "output": {
            "execution_state": "not_started",
            "error_code": "runner_unavailable",
            "recovery_kind": "reobserve",
            "trace_ref": "opaque-trace"
        }
    });
    test_support::validate_schema_instance(&sparse_failure, &schema).unwrap();
}

#[test]
fn apply_text_edits_success_match_ranges_require_occurrence_while_conflicts_keep_it_optional() {
    let schema = output_schema_for_tool("edit_project_files");
    let success_range = &schema["properties"]["output"]["properties"]["files"]["items"]
        ["properties"]["edits"]["items"]["properties"]["match_ranges"]["items"];
    assert_eq!(
        success_range["required"],
        json!(["occurrence", "start_line", "end_line"])
    );

    let conflict_range = &schema["properties"]["output"]["properties"]["candidate_ranges"]["items"];
    assert_eq!(
        conflict_range["required"],
        json!(["start_line", "end_line"]),
        "unguarded conflict candidates intentionally omit occurrence"
    );
}

#[test]
fn typed_output_schemas_use_host_normalized_inline_shapes() {
    for name in ["check_runner_config", "reload_runner_config"] {
        let encoded = serde_json::to_string(&output_schema_for_tool(name)).unwrap();
        assert!(!encoded.contains("$defs"), "{name}");
        assert!(!encoded.contains("$ref"), "{name}");
        assert!(!encoded.contains("nullable"), "{name}");
    }
}
