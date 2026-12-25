//! Runtime audit integration tests that combine canonical requests with audit projections.

use crate::ToolCallAuditProjection;
use serde_json::json;
use webcodex_tool_contracts::{ObserveJobsWakeOn, ToolCall};

#[test]
fn start_coding_task_uses_generic_unknown_tool_and_privacy_paths() {
    let error = ToolCall::from_tool_name("start_coding_task", json!({"project": "demo"}))
        .expect_err("retired start_coding_task must be an ordinary unknown tool");
    assert!(
        error.contains("unknown tool 'start_coding_task'"),
        "{error}"
    );

    let audit = crate::tool_audit::session_log_arguments_for_tool_request(
        "start_coding_task",
        &json!({
            "project": "agent:legacy:demo",
            "path": "/private/legacy/path",
            "prompt": "PRIVATE_PROMPT",
            "secret": "PRIVATE_SECRET"
        }),
    );
    assert_eq!(audit, json!({}));
}

#[test]
fn project_overview_tool_call_parses() {
    let call = ToolCall::from_tool_name(
        "read_project_overview",
        json!({
            "project": "agent:client:demo",
            "path": "crates/example",
            "max_depth": 3,
            "limit": 120
        }),
    )
    .unwrap();

    match call {
        ToolCall::ProjectOverview {
            project,
            path,
            max_depth,
            limit,
            ..
        } => {
            assert_eq!(project, "agent:client:demo");
            assert_eq!(path.as_deref(), Some("crates/example"));
            assert_eq!(max_depth, Some(3));
            assert_eq!(limit, Some(120));
        }
        other => panic!("expected ProjectOverview, got {other:?}"),
    }

    let audit_call = ToolCall::from_tool_name(
        "read_project_overview",
        json!({
            "project": "agent:client:demo",
            "path": "src",
            "max_depth": 2,
            "limit": 40
        }),
    )
    .unwrap();
    assert_eq!(
        audit_call.session_log_arguments(),
        json!({
            "project": "agent:client:demo",
            "path": "src",
            "max_depth": 2,
            "limit": 40
        })
    );
}

#[test]
fn observe_jobs_wake_policy_defaults_validates_and_audits_safely() {
    for (policy, expected) in [
        (None, ObserveJobsWakeOn::Terminal),
        (Some("change"), ObserveJobsWakeOn::Change),
        (Some("terminal"), ObserveJobsWakeOn::Terminal),
        (Some("all_terminal"), ObserveJobsWakeOn::AllTerminal),
    ] {
        let mut args = json!({
            "items": [{"job_id": "job", "after_observation_token": "private-observation-cursor"}],
            "wait_secs": 1
        });
        if let Some(policy) = policy {
            args["wake_on"] = json!(policy);
        }
        let call = ToolCall::from_tool_name("observe_jobs", args.clone()).unwrap();
        assert!(matches!(&call, ToolCall::ObserveJobs { wake_on, .. } if *wake_on == expected));
        let audit = call.session_log_arguments();
        assert_eq!(audit["wake_on"], serde_json::to_value(expected).unwrap());
        assert!(!audit.to_string().contains("private-observation-cursor"));
    }
    for policy in [
        json!("unknown-private-value"),
        json!(null),
        json!(1),
        json!({"bad": true}),
    ] {
        let args = json!({"items": [{"job_id": "job"}], "wake_on": policy});
        assert!(ToolCall::from_tool_name("observe_jobs", args.clone()).is_err());
    }
}
