//! Canonical ToolCall parser, wire, accessor, and request-audit helper tests.

use super::tool_call_test_support::*;
use crate::*;
use serde_json::{json, Value};

#[test]
fn from_tool_name_parses_unit_tools_without_arguments() {
    for name in [
        "list_tools",
        "list_projects",
        "list_runners",
        "get_runtime_status",
    ] {
        let call = ToolCall::from_tool_name(name, Value::Null).unwrap_or_else(|e| panic!("{}", e));
        assert!(
            matches!(
                call,
                ToolCall::ListTools { .. }
                    | ToolCall::ListProjects { .. }
                    | ToolCall::ListRunners { .. }
                    | ToolCall::RuntimeStatus { .. }
            ),
            "unit tool {} should parse",
            name
        );
    }
}

#[test]
fn from_tool_name_parses_unit_tools_with_empty_object() {
    let call = ToolCall::from_tool_name("list_tools", json!({})).unwrap();
    assert!(matches!(call, ToolCall::ListTools { .. }));
}

#[test]
fn code_mode_exec_is_not_a_tool_call_without_feature() {
    let error = ToolCall::from_tool_name(
        "execute_code_mode",
        json!({
            "project": "agent:special:demo",
            "session_id": format!("wc_sess_{}", "1".repeat(32)),
            "source": "text('x')",
        }),
    )
    .expect_err("feature-off parser must reject execute_code_mode");
    assert!(
        error.contains("unknown tool 'execute_code_mode'"),
        "{error}"
    );
    assert!(!is_known_tool_name("execute_code_mode"));
    assert!(!known_tool_names().any(|name| name == "execute_code_mode"));
    assert!(!registered_tool_specs()
        .iter()
        .any(|spec| spec.name == "execute_code_mode"));
}

#[test]
fn code_mode_exec_effectful_is_not_a_tool_call_without_feature() {
    let error = ToolCall::from_tool_name(
        "execute_effectful_code_mode",
        json!({
            "project": "agent:special:demo",
            "session_id": format!("wc_sess_{}", "2".repeat(32)),
            "source": "text('x')",
        }),
    )
    .expect_err("feature-off parser must reject execute_effectful_code_mode");
    assert!(
        error.contains("unknown tool 'execute_effectful_code_mode'"),
        "{error}"
    );
    assert!(!is_known_tool_name("execute_effectful_code_mode"));
    assert!(!known_tool_names().any(|name| name == "execute_effectful_code_mode"));
    assert!(!registered_tool_specs()
        .iter()
        .any(|spec| spec.name == "execute_effectful_code_mode"));
}

#[test]
fn code_mode_exec_mutating_is_not_a_tool_call_without_feature() {
    let error = ToolCall::from_tool_name(
        "execute_mutating_code_mode",
        json!({
            "project": "agent:special:demo",
            "session_id": format!("wc_sess_{}", "3".repeat(32)),
            "source": "text('x')",
        }),
    )
    .expect_err("feature-off parser must reject execute_mutating_code_mode");
    assert!(
        error.contains("unknown tool 'execute_mutating_code_mode'"),
        "{error}"
    );
    assert!(!is_known_tool_name("execute_mutating_code_mode"));
    assert!(!known_tool_names().any(|name| name == "execute_mutating_code_mode"));
    assert!(!registered_tool_specs()
        .iter()
        .any(|spec| spec.name == "execute_mutating_code_mode"));
}

#[test]
fn edit_project_files_rejects_retired_shorthand() {
    assert!(ToolCall::from_tool_name("edit_project_files", json!({
        "project":"demo","changes":[{"path":"a","old_text":"old","new_text":"new","expected_read_revision":123}]
    })).is_err());
}

#[test]
fn runner_config_tools_parse_closed_contracts_and_keep_governance_split() {
    use crate::{
        RunnerCapabilityRequirement, ToolApprovalPolicy, ToolEffect, ToolIdempotency, ToolRisk,
    };

    let check =
        ToolCall::from_tool_name("check_runner_config", json!({"client_id": "special"})).unwrap();
    assert!(matches!(
        check,
        ToolCall::RunnerConfigCheck { ref client_id } if client_id == "special"
    ));

    let reload = ToolCall::from_tool_name(
        "reload_runner_config",
        json!({"client_id": "special", "expected_generation": 7}),
    )
    .unwrap();
    assert!(matches!(
        reload,
        ToolCall::RunnerConfigReload {
            ref client_id,
            expected_generation: 7,
        } if client_id == "special"
    ));

    for (name, args) in [
        (
            "check_runner_config",
            json!({"client_id": "special", "path": "/tmp/forbidden"}),
        ),
        (
            "reload_runner_config",
            json!({"client_id": "special", "expected_generation": 7, "path": "/tmp/forbidden"}),
        ),
    ] {
        assert!(ToolCall::from_tool_name(name, args).is_err(), "{name}");
    }
    assert!(ToolCall::from_tool_name("runner_config", json!({"action": "check"})).is_err());
    assert!(lookup_tool_definition("describe_config").is_none());

    let check_definition = lookup_tool_definition("check_runner_config").unwrap();
    assert_eq!(check_definition.metadata.effect, ToolEffect::Observe);
    assert_eq!(check_definition.metadata.risk, ToolRisk::Read);
    assert_eq!(check_definition.metadata.approval, ToolApprovalPolicy::None);
    assert_eq!(
        check_definition.metadata.idempotency,
        ToolIdempotency::PureRead
    );
    assert_eq!(
        check_definition.runner_capability,
        Some(RunnerCapabilityRequirement::RunnerConfigControl)
    );
    assert_eq!(
        check_definition.metadata.authority,
        webcodex_core::authority::ToolAuthorityPolicy::Require(
            webcodex_core::authority::SCOPE_RUNTIME_READ
        )
    );

    let reload_definition = lookup_tool_definition("reload_runner_config").unwrap();
    assert_eq!(reload_definition.metadata.effect, ToolEffect::Mutate);
    assert_eq!(reload_definition.metadata.risk, ToolRisk::RunControl);
    assert_eq!(
        reload_definition.metadata.approval,
        ToolApprovalPolicy::Standard
    );
    assert_eq!(
        reload_definition.metadata.idempotency,
        ToolIdempotency::FencedReplay
    );
    assert_eq!(
        reload_definition.runner_capability,
        Some(RunnerCapabilityRequirement::RunnerConfigControl)
    );
    assert_eq!(
        reload_definition.metadata.authority,
        webcodex_core::authority::ToolAuthorityPolicy::Require(
            webcodex_core::authority::SCOPE_RUNNER_MANAGE
        )
    );
}

#[test]
fn list_agents_live_ingress_is_rejected_without_second_definition() {
    let error = ToolCall::from_tool_name(
        "list_agents",
        json!({"client_id": "special", "include_projects": false}),
    )
    .expect_err("retired list_agents must not remain a live ingress alias");
    assert!(error.contains("unknown tool 'list_agents'"), "{error}");

    let call = ToolCall::from_tool_name(
        "list_runners",
        json!({"client_id": "special", "include_projects": false}),
    )
    .unwrap();
    assert!(matches!(
        call,
        ToolCall::ListRunners {
            client_id: Some(ref client_id),
            include_projects: Some(false),
            ..
        } if client_id == "special"
    ));
    assert!(lookup_tool_definition("list_agents").is_none());
    assert!(lookup_tool_definition("list_runners").is_some());
}

#[test]
fn from_tool_name_parses_bounded_list_tools_options() {
    let call = ToolCall::from_tool_name(
        "list_tools",
        json!({
            "category": "artifact",
            "features": "artifact_upload",
            "summary_only": true,
            "limit": 4
        }),
    )
    .unwrap();
    match call {
        ToolCall::ListTools {
            category,
            features,
            summary_only,
            limit,
        } => {
            assert_eq!(category.as_deref(), Some("artifact"));
            assert_eq!(features.as_deref(), Some("artifact_upload"));
            assert!(summary_only);
            assert_eq!(limit, Some(4));
        }
        other => panic!("expected ListTools, got {:?}", other),
    }
}

#[test]
fn tool_manifest_default_flows_follow_discovery_shape() {
    for arguments in [
        json!({"tool_name": "read_files"}),
        json!({"tool_name": "read_files", "include_recommended_flows": false}),
    ] {
        let call = ToolCall::from_tool_name("read_tool_manifest", arguments).unwrap();
        assert!(matches!(
            call,
            ToolCall::ToolManifest {
                include_recommended_flows: false,
                ..
            }
        ));
    }

    let exact_opt_in = ToolCall::from_tool_name(
        "read_tool_manifest",
        json!({"tool_name": "read_files", "include_recommended_flows": true}),
    )
    .unwrap();
    assert!(matches!(
        exact_opt_in,
        ToolCall::ToolManifest {
            include_recommended_flows: true,
            ..
        }
    ));

    for arguments in [
        json!({}),
        json!({"category": "files"}),
        json!({"intent": "coding"}),
    ] {
        let call = ToolCall::from_tool_name("read_tool_manifest", arguments).unwrap();
        assert!(matches!(
            call,
            ToolCall::ToolManifest {
                include_recommended_flows: true,
                ..
            }
        ));
    }
}

#[test]
fn from_tool_name_parses_run_shell_with_required_fields() {
    let call = ToolCall::from_tool_name(
        "run_shell",
        json!({"project": "demo", "command": "echo hi"}),
    )
    .unwrap();
    match call {
        ToolCall::RunShell {
            project,
            command,
            timeout_secs,
            cwd,
            ..
        } => {
            assert_eq!(project, "demo");
            assert_eq!(command, "echo hi");
            assert_eq!(timeout_secs, None);
            assert_eq!(cwd, None);
        }
        other => panic!("expected RunShell, got {:?}", other),
    }
}

#[test]
fn from_tool_name_parses_run_shell_with_optional_fields() {
    let call = ToolCall::from_tool_name(
        "run_shell",
        json!({"project": "demo", "command": "ls", "timeout_secs": 180, "sync_wait_secs": 7, "cwd": "sub"}),
    )
    .unwrap();
    match call {
        ToolCall::RunShell {
            project,
            command,
            timeout_secs,
            sync_wait_secs,
            cwd,
            ..
        } => {
            assert_eq!(project, "demo");
            assert_eq!(command, "ls");
            assert_eq!(timeout_secs, Some(180));
            assert_eq!(sync_wait_secs, Some(7));
            assert_eq!(cwd, Some("sub".to_string()));
        }
        other => panic!("expected RunShell, got {:?}", other),
    }
}

#[test]
fn from_tool_name_parses_structured_run_process_boundaries() {
    let call = ToolCall::from_tool_name(
        "run_process",
        json!({
            "project": "demo",
            "executable": "git",
            "args": ["status", "--porcelain", "two words", "$(literal)"],
            "cwd": ".",
            "stdin": "input\n",
            "timeout_secs": 60,
            "sync_wait_secs": 45,
            "purpose": "diagnostic",
            "session_id": "wc_sess_process"
        }),
    )
    .unwrap();
    match call {
        ToolCall::RunProcess {
            project,
            executable,
            args,
            cwd,
            stdin,
            timeout_secs,
            sync_wait_secs,
            purpose,
            session_id,
            client_request_id,
            sent_after_seq,
        } => {
            assert_eq!(project, "demo");
            assert_eq!(executable, "git");
            assert_eq!(
                args,
                ["status", "--porcelain", "two words", "$(literal)"].map(str::to_string)
            );
            assert_eq!(cwd.as_deref(), Some("."));
            assert_eq!(stdin.as_deref(), Some("input\n"));
            assert_eq!(timeout_secs, Some(60));
            assert_eq!(sync_wait_secs, Some(45));
            assert_eq!(purpose, Some(ExecutionPurpose::Diagnostic));
            assert_eq!(session_id.as_deref(), Some("wc_sess_process"));
            assert_eq!(client_request_id, None);
            assert_eq!(sent_after_seq, None);
        }
        other => panic!("expected RunProcess, got {other:?}"),
    }

    let empty = ToolCall::from_tool_name(
        "run_process",
        json!({
            "project": "demo",
            "executable": "git",
            "stdin": null
        }),
    )
    .unwrap();
    match empty {
        ToolCall::RunProcess { args, stdin, .. } => {
            assert!(args.is_empty());
            assert!(stdin.is_none());
        }
        other => panic!("expected RunProcess, got {other:?}"),
    }
}

#[test]
fn process_argv_alias_is_exact_and_canonical() {
    let name = "run_process";
    let base = json!({"project":"demo", "executable":"git"});
    let mut alias = base.clone();
    alias["argv"] = json!(["status"]);
    let (call, code) = ToolCall::from_tool_name_with_normalization(name, alias.clone()).unwrap();
    assert_eq!(code, Some(ToolInputNormalizationCode::ArgvToArgs));
    assert_eq!(
        serde_json::to_value(&call).unwrap()["params"]["args"],
        json!(["status"])
    );
    assert!(serde_json::to_string(&call).unwrap().find("argv").is_none());

    let mut canonical = base.clone();
    canonical["args"] = json!(["status"]);
    assert_eq!(
        ToolCall::from_tool_name_with_normalization(name, canonical.clone())
            .unwrap()
            .1,
        None
    );
    let canonical_value =
        serde_json::to_value(ToolCall::from_tool_name(name, canonical).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&call).unwrap(), canonical_value);
    assert_eq!(call.tool_name(), name);
    alias["args"] = json!(["status"]);
    assert_eq!(
        serde_json::to_value(ToolCall::from_tool_name(name, alias.clone()).unwrap()).unwrap(),
        canonical_value
    );
    assert_eq!(
        ToolCall::from_tool_name_with_normalization(name, alias.clone())
            .unwrap()
            .1,
        Some(ToolInputNormalizationCode::ArgvToArgs)
    );
    alias["args"] = json!(["different"]);
    assert_eq!(
        ToolCall::from_tool_name(name, alias).unwrap_err(),
        "ambiguous input alias: args and argv differ"
    );
    for (field, value) in [("argv", json!("status")), ("arguments", json!(["status"]))] {
        let mut invalid = base.clone();
        invalid[field] = value;
        assert!(
            ToolCall::from_tool_name(name, invalid).is_err(),
            "{name}: {field}"
        );
    }
    for invalid_value in [json!(null), json!(7), json!([7]), json!({})] {
        let mut invalid = base.clone();
        invalid["argv"] = invalid_value.clone();
        invalid["args"] = invalid_value;
        assert!(
            ToolCall::from_tool_name(name, invalid).is_err(),
            "identical aliases do not bypass typing"
        );
    }
    for field in ["timeout", "workdir", "arg", "command_args", "params"] {
        let mut invalid = base.clone();
        invalid[field] = json!("value");
        assert!(
            ToolCall::from_tool_name(name, invalid).is_err(),
            "{name}: {field}"
        );
    }
}

#[test]
fn bash_login_requires_explicit_bash_selection() {
    let call = ToolCall::from_tool_name(
        "run_shell",
        json!({
            "project":"demo", "shell":"bash", "login":true, "command":"printf ok"
        }),
    )
    .unwrap();
    assert!(matches!(call, ToolCall::RunShell { login: true, .. }));
    for shell in [None, Some("sh")] {
        let mut request = json!({"project":"demo", "login":true, "command":"printf ok"});
        if let Some(shell) = shell {
            request["shell"] = json!(shell);
        }
        assert_eq!(
            ToolCall::from_tool_name("run_shell", request).unwrap_err(),
            "run_shell login=true requires shell=bash"
        );
    }
    let default = ToolCall::from_tool_name(
        "run_shell",
        json!({
            "project":"demo", "shell":"bash", "command":"printf ok"
        }),
    )
    .unwrap();
    assert!(matches!(default, ToolCall::RunShell { login: false, .. }));
}

#[test]
fn from_tool_name_rejects_retired_job_status_and_job_log() {
    for (name, args) in [
        ("job_status", json!({"job_id": "abc"})),
        ("job_log", json!({"job_id": "abc", "offset": 10})),
    ] {
        let error = ToolCall::from_tool_name(name, args).unwrap_err();
        assert!(error.contains("unknown tool"), "{name}: {error}");
    }
}

#[test]
fn from_tool_name_parses_stop_job_with_default_confirmation_false() {
    let call =
        ToolCall::from_tool_name("stop_job", json!({"project": "demo", "job_id": "abc"})).unwrap();
    match call {
        ToolCall::StopJob {
            project,
            job_id,
            confirm,
            session_id,
        } => {
            assert_eq!(project, "demo");
            assert_eq!(job_id, "abc");
            assert!(!confirm);
            assert!(session_id.is_none());
        }
        other => panic!("expected StopJob, got {:?}", other),
    }

    let call = ToolCall::from_tool_name(
        "stop_job",
        json!({"project": "demo", "job_id": "abc", "session_id": "wc_sess_x", "confirm": true}),
    )
    .unwrap();
    assert!(matches!(
        call,
        ToolCall::StopJob {
            ref project,
            ref job_id,
            ref session_id,
            confirm: true,
        } if project == "demo" && job_id == "abc" && session_id.as_deref() == Some("wc_sess_x")
    ));
}

#[test]
fn from_tool_name_rejects_retired_inspection_tools_and_parses_retained_git_tools() {
    let error =
        ToolCall::from_tool_name("read_file", json!({"project": "demo", "path": "README.md"}))
            .unwrap_err();
    assert!(error.contains("unknown tool"), "{error}");

    let call = ToolCall::from_tool_name("get_git_status", json!({"project": "demo"})).unwrap();
    assert!(matches!(call, ToolCall::GitStatus { .. }));

    for name in ["git_diff", "git_diff_summary"] {
        let error = ToolCall::from_tool_name(name, json!({"project": "demo"})).unwrap_err();
        assert!(error.contains("unknown tool"), "{name}: {error}");
    }
}

#[test]
fn from_tool_name_rejects_unknown_tool_name() {
    let err = ToolCall::from_tool_name("not_a_tool", Value::Null).unwrap_err();
    assert!(err.contains("not_a_tool"));
}

#[test]
fn from_tool_name_rejects_missing_required_field() {
    let err = ToolCall::from_tool_name("run_shell", json!({"command": "echo"})).unwrap_err();
    assert!(
        err.contains("project"),
        "error should mention missing field: {}",
        err
    );

    let err = ToolCall::from_tool_name("stop_job", json!({"project": "demo"})).unwrap_err();
    assert!(err.contains("job_id"));
}

#[test]
fn from_tool_name_rejects_wrong_field_type() {
    let err = ToolCall::from_tool_name("run_shell", json!({"project": 123, "command": "echo"}))
        .unwrap_err();
    assert!(!err.is_empty());
}

#[test]
fn from_tool_name_error_includes_tool_name() {
    let err = ToolCall::from_tool_name("run_shell", json!({})).unwrap_err();
    assert!(err.contains("run_shell"));
}

#[test]
fn tool_call_project_accessor_covers_project_tool_specs() {
    for spec in registered_tool_specs() {
        let args = sample_tool_args(&spec.name);
        let expected_project = match spec.name.as_str() {
            "unregister_project" => {
                // unregister_project carries an exact lifecycle target, but it
                // must bypass generic project pre-resolution so a terminal
                // already_unregistered outcome remains representable.
                None
            }
            _ => args
                .get("project")
                .and_then(Value::as_str)
                .map(str::to_string),
        };
        let call = ToolCall::from_tool_name(&spec.name, args)
            .unwrap_or_else(|e| panic!("{} should deserialize: {}", spec.name, e));
        assert_eq!(
            call.project(),
            expected_project.as_deref(),
            "{} ToolCall::project() mismatch",
            spec.name
        );
    }
}

#[test]
fn tool_call_session_id_accessor_covers_session_tool_specs() {
    for spec in registered_tool_specs() {
        if spec.input_schema["properties"].get("session_id").is_none() {
            continue;
        }
        if spec.input_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field == "session_id")
        {
            continue;
        }
        let call = ToolCall::from_tool_name(&spec.name, sample_tool_args_with_session(&spec.name))
            .unwrap_or_else(|e| panic!("{} should deserialize: {}", spec.name, e));
        let expected = match spec.name.as_str() {
            "list_jobs" => None,
            _ => Some("wc_sess_accessor"),
        };
        assert_eq!(
            call.session_id(),
            expected,
            "{} ToolCall::session_id() mismatch",
            spec.name
        );
    }
}

#[test]
fn from_tool_name_unknown_tool_lists_available_tools_and_hint() {
    let err = ToolCall::from_tool_name("definitely_not_a_tool", Value::Null).unwrap_err();
    assert!(err.contains("definitely_not_a_tool"));
    assert!(
        err.contains("read_tool_manifest") && err.contains("tool_name"),
        "unknown-tool error should hint at canonical discovery: {}",
        err
    );
    // Should list at least a couple of known tool names.
    assert!(err.contains("read_workspace_changes"));
    assert!(err.contains("edit_project_files"));
    for hidden in EXACT_MANIFEST_SPECIALIST_TOOL_NAMES {
        assert!(
            !err.contains(hidden),
            "ordinary unknown-tool hints must not advertise hidden specialist {hidden}: {err}"
        );
    }
    // Must not leak secret/config artifacts.
    let lower = err.to_lowercase();
    for forbidden in [
        "token",
        "authorization",
        "runner.toml",
        "agent.toml",
        "webcodex.env",
        "secret",
    ] {
        assert!(
            !lower.contains(forbidden),
            "unknown-tool error must not leak '{}': {}",
            forbidden,
            err
        );
    }
}

#[test]
fn known_tool_dispatch_preserves_recognition_and_hidden_guidance() {
    // Set equality and visible/hidden partitioning are checked exhaustively by
    // canonical_registration_sets_are_exact_including_hidden_variants.
    // Every known name must be recognized (i.e. must NOT yield the
    // "unknown tool" error). Unit tools parse with null args; non-unit
    // tools fail with a missing-field error, which is still a recognition
    // success (the variant matched).
    for name in known_tool_names() {
        assert!(
            is_known_tool_name(name),
            "known name '{}' not recognized by is_known_tool_name",
            name
        );
        let result = ToolCall::from_tool_name(name, Value::Null);
        match result {
            Ok(_) => {}
            Err(e) => {
                assert!(
                    !e.contains("unknown tool"),
                    "known tool '{}' was treated as unknown: {}",
                    name,
                    e
                );
            }
        }
    }
    // An unknown name must still produce the unknown-tool error.
    let err = ToolCall::from_tool_name("not_a_real_tool", Value::Null).unwrap_err();
    assert!(err.contains("unknown tool"));
    assert!(
        !err.contains("run_codex"),
        "unknown-tool guidance must not advertise hidden tools: {}",
        err
    );
}

#[test]
fn from_tool_name_parses_runtime_status() {
    let call = ToolCall::from_tool_name("get_runtime_status", Value::Null).unwrap();
    assert!(matches!(
        call,
        ToolCall::RuntimeStatus {
            compact: false,
            summary_only: false,
            client_id: None,
        }
    ));
    // Also accepts an empty object.
    let call = ToolCall::from_tool_name("get_runtime_status", json!({})).unwrap();
    assert!(matches!(
        call,
        ToolCall::RuntimeStatus {
            compact: false,
            summary_only: false,
            client_id: None,
        }
    ));
    let call = ToolCall::from_tool_name(
        "get_runtime_status",
        json!({"compact": true, "summary_only": true}),
    )
    .unwrap();
    assert!(matches!(
        call,
        ToolCall::RuntimeStatus {
            compact: true,
            summary_only: true,
            client_id: None,
        }
    ));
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
}

#[test]
fn from_tool_name_parses_phase_a_tools() {
    let call = ToolCall::from_tool_name(
        "list_project_files",
        json!({"project": "demo", "limit": 50, "offset": 75}),
    )
    .unwrap();
    match call {
        ToolCall::ListProjectFiles {
            project,
            path,
            limit,
            offset,
            ..
        } => {
            assert_eq!(project, "demo");
            assert_eq!(path, None);
            assert_eq!(limit, Some(50));
            assert_eq!(offset, Some(75));
        }
        other => panic!("expected ListProjectFiles, got {:?}", other),
    }

    let error = ToolCall::from_tool_name(
        "search_project_text",
        json!({"project": "demo", "pattern": "fn main"}),
    )
    .unwrap_err();
    assert!(error.contains("unknown tool"), "{error}");

    let call = ToolCall::from_tool_name(
        "search_project_texts",
        json!({
            "project": "demo",
            "queries": [{
                "pattern": "fn main",
                "limit": 5,
                "context_before": 3,
                "context_after": 8,
                "include_globs": ["**/*.rs"],
                "exclude_globs": ["vendor/**"],
                "result_mode": "count",
                "timeout_secs": 45
            }]
        }),
    )
    .unwrap();
    assert!(matches!(
        call,
        ToolCall::SearchProjectTexts { ref project, ref queries, .. }
            if project == "demo"
                && queries.len() == 1
                && queries[0].result_mode == Some(SearchResultMode::Count)
                && queries[0].timeout_secs == Some(45)
    ));

    for name in ["job_status", "job_log", "git_diff", "git_diff_summary"] {
        let error = ToolCall::from_tool_name(name, json!({})).unwrap_err();
        assert!(error.contains("unknown tool"), "{name}: {error}");
    }

    // list_jobs has only optional fields; null arguments must still parse.
    let call = ToolCall::from_tool_name("list_jobs", Value::Null).unwrap();
    assert!(matches!(
        call,
        ToolCall::ListJobs {
            limit: None,
            status: None,
            project: None,
            session_id: None,
        }
    ));
    let call =
        ToolCall::from_tool_name("list_jobs", json!({"limit": 3, "status": "running"})).unwrap();
    match call {
        ToolCall::ListJobs { limit, status, .. } => {
            assert_eq!(limit, Some(3));
            assert_eq!(status.as_deref(), Some("running"));
        }
        other => panic!("expected ListJobs, got {:?}", other),
    }
}

#[test]
fn from_tool_name_list_jobs_with_null_arguments_parses() {
    // Regression: a non-unit tool with all-optional fields must deserialize
    // when a caller passes `null` arguments (normalized to an empty object).
    let call = ToolCall::from_tool_name("list_jobs", Value::Null)
        .unwrap_or_else(|e| panic!("list_jobs with null args should parse: {}", e));
    assert!(matches!(call, ToolCall::ListJobs { .. }));
}

#[test]
fn from_tool_name_parses_cleanup_tools() {
    let delete = ToolCall::from_tool_name(
        "delete_project_files",
        json!({"project":"agent:c:p","paths":["tmp.txt"]}),
    )
    .unwrap();
    assert!(
        matches!(delete, ToolCall::DeleteProjectFiles { project, paths, .. } if project == "agent:c:p" && paths == vec!["tmp.txt"])
    );

    let restore = ToolCall::from_tool_name(
        "restore_git_paths",
        json!({"project":"agent:c:p","paths":["README.md"]}),
    )
    .unwrap();
    assert!(
        matches!(restore, ToolCall::GitRestorePaths { project, paths, .. } if project == "agent:c:p" && paths == vec!["README.md"])
    );

    let discard = ToolCall::from_tool_name(
        "discard_untracked",
        json!({"project":"agent:c:p","paths":["tmp.txt"]}),
    )
    .unwrap();
    assert!(
        matches!(discard, ToolCall::DiscardUntracked { project, paths, .. } if project == "agent:c:p" && paths == vec!["tmp.txt"])
    );
}

#[test]
fn from_tool_name_parses_apply_patch_and_rejects_retired_patch_helpers() {
    let patch = ToolCall::from_tool_name(
        "apply_patch",
        json!({
            "project": "agent:c:p",
            "patch": "*** Begin Patch\n*** Add File: new.txt\n+hello\n*** End Patch",
            "matching_mode": "exact_unique"
        }),
    )
    .expect("current apply_patch DSL tool must parse");
    assert!(matches!(
        patch,
        ToolCall::ApplyPatch { project, patch, dry_run, matching_mode, .. }
            if project == "agent:c:p"
                && patch.contains("*** Add File: new.txt")
                && dry_run.is_none()
                && matching_mode == Some(webcodex_core::apply_patch_shared::ApplyPatchMatchingMode::ExactUnique)
    ));

    for legacy_strict in [true, false] {
        let error = ToolCall::from_tool_name(
            "apply_patch",
            json!({
                "project": "agent:c:p",
                "patch": "*** Begin Patch\n*** Add File: legacy.txt\n+hello\n*** End Patch",
                "strict_matching": legacy_strict
            }),
        )
        .expect_err("legacy strict_matching must fail closed at current Server ingress");
        assert!(error.contains("strict_matching"), "{error}");
        assert!(error.contains("matching_mode"), "{error}");
    }

    for removed in ["apply_patch_checked", "validate_patch"] {
        let error = ToolCall::from_tool_name(removed, json!({"project":"agent:c:p"}))
            .expect_err("retired patch helper names must not parse");
        assert!(error.contains(removed), "{error}");
    }
}

#[test]
fn from_tool_name_parses_write_project_file() {
    let write = ToolCall::from_tool_name(
        "write_project_file",
        json!({
            "project": "agent:c:p",
            "path": "new.txt",
            "content": "hello"
        }),
    )
    .unwrap();
    assert!(matches!(
        write,
        ToolCall::WriteProjectFile { project, path, content, overwrite, expected_read_revision, .. }
            if project == "agent:c:p"
            && path == "new.txt"
            && content == "hello"
            && overwrite.is_none()
            && expected_read_revision.is_none()
    ));
}

#[test]
fn from_tool_name_rejects_retired_write_prefix_guard() {
    let error = ToolCall::from_tool_name(
        "write_project_file",
        json!({
            "project": "agent:c:p",
            "path": "existing.txt",
            "content": "replacement",
            "overwrite": true,
            "expected_read_revision": 3817291045227_u64,
            "expected_content_prefix": "legacy"
        }),
    )
    .expect_err("retired prefix guard must fail before dispatch");
    assert!(error.contains("expected_content_prefix"), "{error}");
    assert!(error.contains("no longer supported"), "{error}");
    assert!(error.contains("expected_read_revision"), "{error}");
}

#[test]
fn from_tool_name_rejects_removed_legacy_edit_tools() {
    // The 7 legacy edit tools replaced by `apply_text_edits` are no longer
    // known ToolDefinitions, so `from_tool_name` must reject them with the
    // same unknown-tool error as any other unknown name.
    for name in [
        "replace_in_file",
        "replace_exact_block",
        "insert_before_pattern",
        "insert_after_pattern",
        "replace_line_range",
        "insert_at_line",
        "delete_line_range",
    ] {
        let err = ToolCall::from_tool_name(name, Value::Null).unwrap_err();
        assert!(err.contains("unknown tool"), "{name}: {err}");
    }
}

#[test]
fn from_tool_name_parses_project_management_tools() {
    let register = ToolCall::from_tool_name(
        "register_project",
        json!({
            "client_id":"oe",
            "id":"my-project",
            "name":"My Project",
            "path":"/root/git/my-project"
        }),
    )
    .unwrap();
    assert!(matches!(
        register,
        ToolCall::RegisterProject { ref client_id, ref id, ref name, ref path, .. }
            if client_id == "oe" && id == "my-project" && name == "My Project"
            && path == "/root/git/my-project"
    ));

    let revision = format!("sha256:{}", "a".repeat(64));
    let unregister = ToolCall::from_tool_name(
        "unregister_project",
        json!({
            "project":"agent:oe:my-project",
            "expected_revision": revision
        }),
    )
    .unwrap();
    assert!(matches!(
        unregister,
        ToolCall::UnregisterProject { ref project, ref expected_revision }
            if project == "agent:oe:my-project" && expected_revision == &revision
    ));
    assert_eq!(unregister.project(), None, "unregister must bypass generic project pre-resolution so already_unregistered remains representable");

    let create = ToolCall::from_tool_name(
        "create_project",
        json!({
            "client_id":"oe",
            "id":"hello",
            "name":"Hello",
            "path":"/root/git/hello",
            "template":"basic",
            "git_init":true
        }),
    )
    .unwrap();
    assert!(matches!(
        create,
        ToolCall::CreateProject { ref client_id, ref id, ref name, ref path, ref template, git_init, .. }
            if client_id == "oe" && id == "hello" && name == "Hello"
            && path == "/root/git/hello" && template.as_deref() == Some("basic")
            && git_init
    ));
}

#[test]
fn create_project_rejects_retired_managed_temporary_field() {
    let error = ToolCall::from_tool_name(
        "create_project",
        json!({
            "client_id":"oe",
            "id":"hello",
            "name":"Hello",
            "path":"/root/git/hello",
            "managed_temporary_project":true
        }),
    )
    .expect_err("retired managed-temporary field must not be model/API reachable");
    assert!(error.contains("managed_temporary_project"), "{error}");
}

#[test]
fn create_project_rejects_retired_allow_existing_empty_with_migration_hint() {
    let error = ToolCall::from_tool_name(
        "create_project",
        json!({
            "client_id":"oe",
            "id":"hello",
            "name":"Hello",
            "path":"/root/git/hello",
            "allow_existing_empty":true
        }),
    )
    .expect_err("retired empty-directory adoption field must fail closed");
    assert!(error.contains("allow_existing_empty"), "{error}");
    assert!(error.contains("adopt_existing_empty"), "{error}");
}

#[test]
fn observe_jobs_wake_policy_defaults_and_validates() {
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

#[test]
fn observe_jobs_compact_ref_selector_is_additive_and_unambiguous() {
    let raw = ToolCall::from_tool_name(
        "observe_jobs",
        json!({
            "items": [{
                "job_id": "wc_job_example",
                "after_observation_token": "wj3_example"
            }],
            "summary_only": true
        }),
    )
    .expect("classic observe_jobs path must remain supported");
    assert!(matches!(
        raw,
        ToolCall::ObserveJobs {
            summary_only: true,
            ..
        }
    ));

    let compact = ToolCall::from_tool_name(
        "observe_jobs",
        json!({"items": [{"observation_ref": "~j12"}]}),
    )
    .expect("compact observation_ref path must parse");
    let ToolCall::ObserveJobs { items, .. } = compact else {
        panic!("expected observe_jobs");
    };
    assert_eq!(items.len(), 1);
    assert!(items[0].job_id.is_empty());
    assert_eq!(items[0].observation_ref.as_deref(), Some("~j12"));
    assert!(items[0].after_observation_token.is_none());

    for invalid in [
        json!({"items": [{}]}),
        json!({"items": [{"job_id": "job", "observation_ref": "~j1"}]}),
        json!({"items": [{"observation_ref": "~j1", "after_observation_token": "wj3_x"}]}),
        json!({"items": [{"observation_ref": "j1"}]}),
        json!({"items": [{"observation_ref": "~j2"}, {"observation_ref": "~j2"}]}),
    ] {
        assert!(
            ToolCall::from_tool_name("observe_jobs", invalid).is_err(),
            "ambiguous/invalid compact selector must fail closed"
        );
    }

    let schema = crate::input_schema_for_tool("observe_jobs");
    let branches = schema["properties"]["items"]["items"]["oneOf"]
        .as_array()
        .expect("observe_jobs item schema must expose selector oneOf");
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0]["required"], json!(["job_id"]));
    assert_eq!(branches[1]["required"], json!(["observation_ref"]));
    assert_eq!(branches[0]["additionalProperties"], false);
    assert_eq!(branches[1]["additionalProperties"], false);
}

#[test]
fn retired_start_coding_task_is_a_canonical_unknown_tool() {
    let error = ToolCall::from_tool_name("start_coding_task", json!({"project": "demo"}))
        .expect_err("retired start_coding_task must be an ordinary unknown tool");
    assert!(
        error.contains("unknown tool 'start_coding_task'"),
        "{error}"
    );
}

#[test]
fn observe_jobs_explicit_log_pages_require_a_cursor_and_roundtrip() {
    for args in [
        json!({"items":[{"job_id":"job", "page":true}]}),
        json!({"items":[{"job_id":"job", "page":true, "after_observation_token":null}]}),
    ] {
        assert!(ToolCall::from_tool_name("observe_jobs", args).is_err());
    }
    let args = json!({"items":[{"job_id":"job", "page":true, "after_observation_token":"opaque"}], "tail_lines":200});
    let parsed = ToolCall::from_tool_name("observe_jobs", args).unwrap();
    assert!(matches!(parsed, ToolCall::ObserveJobs {items, tail_lines:200, ..} if items[0].page));
}
