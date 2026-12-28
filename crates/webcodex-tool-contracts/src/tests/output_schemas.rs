use super::*;

#[test]
fn typed_job_activity_schema_preserves_closed_nullable_wire_shape() {
    use webcodex_core::runner_protocol::ShellJobActivity;
    let output = output_schema_for_tool("list_jobs");
    let schema =
        &output["properties"]["output"]["properties"]["jobs"]["items"]["properties"]["activity"];
    let object = &schema["anyOf"][0];
    assert_eq!(object["additionalProperties"], false);
    assert_eq!(object["properties"].as_object().unwrap().len(), 3);
    assert_eq!(object["required"].as_array().unwrap().len(), 3);
    for (field, expected) in [
        ("state", json!(["working", "waiting"])),
        (
            "phase",
            json!([
                "process_running",
                "validation_format",
                "validation_check",
                "validation_test",
                "cargo_waiting_for_build_lock",
                "cargo_compiling",
                "cargo_checking"
            ]),
        ),
        (
            "source",
            json!(["runner_execution", "validation_plan", "cargo_output"]),
        ),
    ] {
        assert_eq!(object["properties"][field]["enum"], expected, "{field}");
    }
    // Structural schema remains distinct from the runtime's canonical
    // state/phase/source combination validator.
    for state in ["working", "waiting"] {
        for phase in [
            "process_running",
            "validation_format",
            "validation_check",
            "validation_test",
            "cargo_waiting_for_build_lock",
            "cargo_compiling",
            "cargo_checking",
        ] {
            for source in ["runner_execution", "validation_plan", "cargo_output"] {
                let value = json!({"state": state, "phase": phase, "source": source});
                let typed: ShellJobActivity = serde_json::from_value(value.clone()).unwrap();
                assert_eq!(serde_json::to_value(typed).unwrap(), value);
                test_support::validate_schema_instance(&value, schema).unwrap();
            }
        }
    }
    test_support::validate_schema_instance(&Value::Null, schema).unwrap();
    let valid = json!({"state":"working","phase":"process_running","source":"runner_execution"});
    for field in ["state", "phase", "source"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(test_support::validate_schema_instance(&missing, schema).is_err());
        let mut unknown = valid.clone();
        unknown[field] = json!("unknown");
        assert!(test_support::validate_schema_instance(&unknown, schema).is_err());
    }
    let mut extra = valid;
    extra["private_runner_instance"] = json!("must-not-leak");
    assert!(test_support::validate_schema_instance(&extra, schema).is_err());
}

#[test]
fn typed_job_command_states_preserve_distinct_vocabularies() {
    use webcodex_core::runner_protocol::ShellCommandExecutionState;
    let jobs = output_schema_for_tool("list_jobs");
    let command = &jobs["properties"]["output"]["properties"]["jobs"]["items"]["properties"]
        ["command_execution_state"];
    assert_eq!(
        command["anyOf"][0]["enum"],
        json!(["not_started", "outcome_unknown", "timed_out", "completed"])
    );
    for value in ["not_started", "outcome_unknown", "timed_out", "completed"] {
        let typed: ShellCommandExecutionState = serde_json::from_value(json!(value)).unwrap();
        test_support::validate_schema_instance(&serde_json::to_value(typed).unwrap(), command)
            .unwrap();
    }
    test_support::validate_schema_instance(&Value::Null, command).unwrap();
    assert!(test_support::validate_schema_instance(&json!("pending"), command).is_err());
}

fn structured_execution_output(
    execution_source: &str,
    execution_state: &str,
    command_started: bool,
    command_completed: bool,
    promoted_to_job: bool,
    terminal: bool,
    job_id: Option<&str>,
    job_status: Option<&str>,
) -> serde_json::Value {
    let mut instance = serde_json::json!({
        "success": promoted_to_job,
        "output": {
            "execution_source": execution_source,
            "execution_state": execution_state,
            "command_started": command_started,
            "command_completed": command_completed,
            "promoted_to_job": promoted_to_job,
            "terminal": terminal,
            "job_id": job_id,
            "job_status": job_status,
            "observation_token": if promoted_to_job { Some("observation") } else { None },
            "activity": if promoted_to_job {
                Some(serde_json::json!({
                    "state": "working",
                    "phase": "process_running",
                    "source": "runner_execution"
                }))
            } else {
                None
            },
            "effective_timeout_secs": 60,
            "sync_wait_secs": 10,
            "async_handoff_available": true
        },
        "error": null
    });
    if promoted_to_job {
        instance["output"]["continuation"] = serde_json::json!({
            "follow_up_kind": "fallback_recovery",
            "tool": "observe_jobs",
            "arguments": {
                "items": [{
                    "job_id": job_id.expect("promoted Job id"),
                    "after_observation_token": "observation"
                }],
                "wait_secs": webcodex_core::runtime_contract::DEFAULT_JOB_CONTINUATION_WAIT_SECS,
                "wake_on": "terminal"
            }
        });
    }
    if promoted_to_job {
        for key in [
            "promoted_to_job",
            "observation_token",
            "async_handoff_available",
        ] {
            instance["output"].as_object_mut().unwrap().remove(key);
        }
    }
    instance
}

#[test]
fn suggested_tool_call_schema_recognizer_is_strict_and_structural() {
    let valid_generated = json!({
        "follow_up_kind": "mechanically_followable",
        "tool": "read_files",
        "arguments": {
            "project": "agent:test:demo",
            "items": [{"path": "src/lib.rs"}]
        }
    });
    test_support::validate_generated_tool_call_against_registered_input_schema(&valid_generated)
        .expect("generated read_files follow-up must pass the current registered inputSchema");
    let mut host_rejected = valid_generated.clone();
    host_rejected["arguments"]["unsupported_host_field"] = json!(true);
    let error =
        test_support::validate_generated_tool_call_against_registered_input_schema(&host_rejected)
            .expect_err("registered Host schema must reject generated arguments with drift");
    assert!(error.contains("registered inputSchema"), "{error}");

    let canonical = suggested_tool_call_schema(
        webcodex_core::runtime_contract::GeneratedFollowUpKind::MechanicallyFollowable,
        "read_git_log",
        json!({"type": "object", "additionalProperties": false, "properties": {}}),
        "next page",
    );
    assert_eq!(
        suggested_tool_call_schema_target(&canonical),
        Some("read_git_log")
    );
    assert_eq!(
        canonical["properties"]["follow_up_kind"]["const"],
        "mechanically_followable"
    );

    let incidental = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "tool": {"type": "string", "const": "read_git_log"},
            "arguments": {"type": "object"},
            "payload": {"type": "string"}
        },
        "required": ["tool", "arguments"]
    });
    assert_eq!(suggested_tool_call_schema_target(&incidental), None);

    let open_object = json!({
        "type": "object",
        "additionalProperties": true,
        "properties": {
            "tool": {"type": "string", "const": "read_git_log"},
            "arguments": {"type": "object"}
        },
        "required": ["tool", "arguments"]
    });
    assert_eq!(suggested_tool_call_schema_target(&open_object), None);
}

#[test]
fn registered_generated_next_step_schemas_declare_host_execution_posture() {
    fn inspect_call_shapes(
        schema: &serde_json::Value,
        path: &str,
        count: &mut usize,
        failures: &mut Vec<String>,
    ) {
        match schema {
            serde_json::Value::Object(object) => {
                if let Some(properties) = object
                    .get("properties")
                    .and_then(serde_json::Value::as_object)
                {
                    if properties.contains_key("tool") && properties.contains_key("arguments") {
                        *count += 1;
                        let posture = properties
                            .get("follow_up_kind")
                            .and_then(|field| field.get("const"))
                            .and_then(serde_json::Value::as_str);
                        if !posture.is_some_and(|value| {
                            webcodex_core::runtime_contract::GENERATED_FOLLOW_UP_KIND_VALUES
                                .contains(&value)
                        }) {
                            failures.push(format!(
                                "{path}: generated tool-call schema is missing a canonical follow_up_kind const"
                            ));
                        }
                        let required_has_posture = object
                            .get("required")
                            .and_then(serde_json::Value::as_array)
                            .is_some_and(|required| {
                                required
                                    .iter()
                                    .any(|field| field.as_str() == Some("follow_up_kind"))
                            });
                        if !required_has_posture {
                            failures.push(format!(
                                "{path}: generated tool-call schema does not require follow_up_kind"
                            ));
                        }
                    }
                }
                for (key, child) in object {
                    inspect_call_shapes(child, &format!("{path}.{key}"), count, failures);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    inspect_call_shapes(child, &format!("{path}[{index}]"), count, failures);
                }
            }
            _ => {}
        }
    }

    fn visit_generated_edges(
        schema: &serde_json::Value,
        path: &str,
        in_recovery: bool,
        count: &mut usize,
        failures: &mut Vec<String>,
    ) {
        match schema {
            serde_json::Value::Object(object) => {
                for (key, child) in object {
                    let child_path = format!("{path}.{key}");
                    let recovery = in_recovery || key == "recovery";
                    if matches!(
                        key.as_str(),
                        "next_call" | "suggested_call" | "continuation"
                    ) || recovery
                    {
                        inspect_call_shapes(child, &child_path, count, failures);
                    } else {
                        visit_generated_edges(child, &child_path, recovery, count, failures);
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    visit_generated_edges(
                        child,
                        &format!("{path}[{index}]"),
                        in_recovery,
                        count,
                        failures,
                    );
                }
            }
            _ => {}
        }
    }

    let specs = registered_tool_specs();
    let mut count = 0;
    let mut failures = Vec::new();
    for spec in &specs {
        visit_generated_edges(
            &spec.output_schema,
            &spec.name,
            false,
            &mut count,
            &mut failures,
        );
    }

    assert!(
        count >= 10,
        "generated next-step schema audit unexpectedly covered only {count} call shapes"
    );
    assert!(
        failures.is_empty(),
        "registered generated next-step schemas must expose explicit Host execution posture:\n{}",
        failures.join("\n")
    );
}

#[test]
fn observation_schemas_do_not_repeat_static_continuation_semantics() {
    let specs = registered_tool_specs();

    let observe_jobs = spec_named(&specs, "observe_jobs");
    let variants = observe_jobs.output_schema["properties"]["output"]["anyOf"]
        .as_array()
        .expect("observe_jobs output variants");
    let full = variants
        .iter()
        .find(|variant| variant["properties"].get("suggested_call").is_some())
        .expect("observe_jobs full batch output");
    // Full canonical, all-success sparse and mixed projected batches each
    // advertise the same closed shared-wait context.
    let wait_variants = variants
        .iter()
        .filter(|variant| variant["properties"].get("wait").is_some())
        .collect::<Vec<_>>();
    assert_eq!(wait_variants.len(), 3);
    for variant in wait_variants {
        let wait_properties = &variant["properties"]["wait"]["properties"];
        for field in ["update_kind"] {
            assert!(
                wait_properties.get(field).is_some(),
                "observe_jobs wait schema must advertise {field} in every projection"
            );
        }
    }
    let projected = variants
        .iter()
        .find(|variant| variant["properties"]["items"]["items"]["anyOf"].is_array())
        .expect("mixed observation batch projection");
    let projected_items = projected["properties"]["items"]["items"]["anyOf"]
        .as_array()
        .expect("canonical and compact projected items");
    assert_eq!(projected_items.len(), 2);
    assert!(projected_items[1]["required"]
        .as_array()
        .is_some_and(|required| required.contains(&json!("index"))));
    let item_output = &full["properties"]["items"]["items"]["properties"]["output"]["anyOf"][0];
    assert!(
        item_output["properties"]
            .get("continuation_semantics")
            .is_none(),
        "observe_jobs items must rely on observation_token -> after_observation_token"
    );
    assert!(
        full["properties"].get("continuation_semantics").is_none()
            && full["properties"].get("next_index").is_none(),
        "observe_jobs must keep aggregate packing indices private"
    );
    let suggested = &full["properties"]["suggested_call"];
    assert_eq!(suggested["properties"]["tool"]["const"], "observe_jobs");
    let arguments = &suggested["properties"]["arguments"]["properties"];
    assert!(arguments.get("items").is_some());
    assert!(arguments.get("tail_lines").is_some());
    assert!(arguments.get("wait_secs").is_none());
    assert!(arguments.get("wake_on").is_none());
}

#[test]
fn inspection_truthfulness_schemas_keep_typed_missing_and_canonical_diff_recovery() {
    let specs = registered_tool_specs();

    let search = spec_named(&specs, "search_project_texts");
    let search_failure = &search.output_schema["properties"]["output"]["anyOf"][0]["anyOf"][0]
        ["properties"]["items"]["items"]["properties"]["output"]["anyOf"][1];
    assert!(search_failure["properties"]["reason_code"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("not_found")));
    assert!(search_failure["properties"]["failure_stage"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("path_resolution")));
    assert!(search_failure["properties"]["detail_code"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("not_found")));

    let show_changes = spec_named(&specs, "read_workspace_changes");
    let properties = &show_changes.output_schema["properties"]["output"]["properties"];
    assert!(properties["hunks"]["description"]
        .as_str()
        .unwrap()
        .contains("source_completeness"));
    let file = &properties["hunks"]["items"];
    assert_eq!(file["additionalProperties"], true);
    let hunk = &file["properties"]["hunks"]["items"];
    assert_eq!(hunk["additionalProperties"], true);
    assert!(hunk["properties"].get("truncated").is_none());
    assert_eq!(hunk["required"], json!(["source_completeness"]));
    assert_eq!(
        hunk["properties"]["source_completeness"]["enum"],
        json!(["complete", "unknown"])
    );
}

#[test]
fn search_batch_omitted_summary_schema_is_bounded_and_content_free() {
    let schema = output_schema_for_tool("search_project_texts");
    let result = json!({
        "success": true,
        "output": {
            "project": "agent:oe:demo",
            "requested_count": 4,
            "returned_count": 0,
            "succeeded_count": 0,
            "failed_count": 0,
            "items": [],
            "output_truncated": true,
            "truncation_reason": "batch_response_budget",
            "remaining_summaries": [
                {"index": 0, "success": true, "result_mode": "matches", "returned_match_count": 0, "truncated": false},
                {"index": 1, "success": true, "result_mode": "files_with_matches", "returned_file_count": 4, "truncated": false},
                {"index": 2, "success": true, "result_mode": "count", "total_matches": 17, "truncated": false},
                {"index": 3, "success": false, "reason_code": "timeout", "failure_stage": "agent_transport", "detail_code": "timeout"}
            ],
            "suggested_call": {
                "follow_up_kind": "mechanically_followable",
                "tool": "search_project_texts",
                "arguments": {
                    "project": "agent:oe:demo",
                    "queries": [
                        {"pattern": "needle-0"},
                        {"pattern": "needle-1", "result_mode": "files_with_matches"},
                        {"pattern": "needle-2", "result_mode": "count"},
                        {"pattern": "needle-3"}
                    ]
                }
            }
        },
        "error": null
    });
    test_support::validate_schema_instance(&result, &schema).unwrap();

    let mut content_leak = result.clone();
    content_leak["output"]["remaining_summaries"][0]["path"] = json!("src/private.rs");
    assert!(test_support::validate_schema_instance(&content_leak, &schema).is_err());
    let mut raw_error = result.clone();
    raw_error["output"]["remaining_summaries"][3]["error"] = json!("raw backend body");
    assert!(test_support::validate_schema_instance(&raw_error, &schema).is_err());
    let mut incomplete_failure = result.clone();
    incomplete_failure["output"]["remaining_summaries"][3]
        .as_object_mut()
        .unwrap()
        .remove("failure_stage");
    assert!(test_support::validate_schema_instance(&incomplete_failure, &schema).is_err());

    let full = &schema["properties"]["output"]["anyOf"][0]["anyOf"][0];
    let summaries = &full["properties"]["remaining_summaries"];
    assert_eq!(summaries["maxItems"], 8);
    let description = summaries["description"].as_str().unwrap();
    assert!(description.contains("supplementary"));
    assert!(description.contains("canonical whole-query continuation"));
}

#[test]
fn read_git_refs_output_schema_exposes_ref_entries_and_truncation() {
    let specs = registered_tool_specs();
    let refs_out =
        &spec_named(&specs, "read_git_refs").output_schema["properties"]["output"]["properties"];
    for field in [
        "project",
        "sub_repo",
        "ref_kind",
        "refs",
        "count",
        "truncated",
    ] {
        assert!(
            refs_out.get(field).is_some(),
            "missing read_git_refs.{field}"
        );
    }
    assert_eq!(refs_out["ref_kind"]["enum"], json!(["local", "remote"]));
    let item = &refs_out["refs"]["items"];
    assert_eq!(item["additionalProperties"], false);
    for field in ["name", "full_ref", "commit", "is_head", "is_symbolic"] {
        assert!(
            item["properties"].get(field).is_some(),
            "missing read_git_refs.refs[].{field}"
        );
    }
}

#[test]
fn git_log_and_directory_listing_expose_parser_ready_next_pages() {
    let specs = registered_tool_specs();

    let git_log =
        &spec_named(&specs, "read_git_log").output_schema["properties"]["output"]["properties"];
    assert!(git_log["next_skip"]["anyOf"].is_array());
    assert!(git_log["next_skip"]["description"]
        .as_str()
        .unwrap()
        .contains("Domain metadata"));
    let continuation = &git_log["suggested_call"]["properties"]["arguments"];
    assert!(continuation["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "head_commit"));
    assert_eq!(continuation["properties"]["head_commit"]["minLength"], 40);
    assert_eq!(continuation["properties"]["head_commit"]["maxLength"], 40);

    let files = &spec_named(&specs, "list_project_files").output_schema["properties"]["output"]
        ["properties"];
    for field in [
        "returned",
        "total_entries",
        "offset",
        "next_offset",
        "truncated",
    ] {
        assert!(
            files.get(field).is_some(),
            "missing list_project_files.{field}"
        );
    }
    assert!(files["next_offset"]["anyOf"].is_array());
    assert!(files["total_entries"]["description"]
        .as_str()
        .unwrap()
        .contains("live directory observation"));
    let next = &files["next_call"];
    assert_eq!(next["properties"]["tool"]["const"], "list_project_files");
    assert!(next["properties"]["arguments"]["properties"]
        .get("offset")
        .is_some());
    assert_eq!(
        next["properties"]["arguments"]["additionalProperties"],
        false
    );
}

#[test]
fn observe_jobs_failure_item_schema_closes_recovery_metadata() {
    let schema = output_schema_for_tool("observe_jobs");
    let validate = |value: &Value| test_support::validate_schema_instance(value, &schema);
    let result = json!({
        "success": true,
        "output": {
            "requested_count": 1,
            "returned_count": 1,
            "succeeded_count": 0,
            "failed_count": 1,
            "items": [{
                "index": 0,
                "job_id": "job-missing",
                "success": false,
                "output": null,
                "error_kind": "unknown_job",
                "suggested_call": {"follow_up_kind": "fallback_recovery", "tool": "list_jobs", "arguments": {}},
                "error": "unknown job"
            }],
            "wait": {
                "outcome": "item_error",
                "waited_ms": 0
            },
            "changed_count": 0,
            "terminal_count": 0,
            "output_truncated": false
        },
        "error": null
    });
    validate(&result).unwrap();

    let mut invalid_update_kind = result.clone();
    invalid_update_kind["output"]["wait"]["update_kind"] = json!("not_an_update_kind");
    assert!(validate(&invalid_update_kind).is_err());

    let mut duplicate_kind = result.clone();
    duplicate_kind["output"]["items"][0]["recovery_kind"] = json!("reobserve");
    assert!(validate(&duplicate_kind).is_err());

    let mut invalid_tool = result.clone();
    invalid_tool["output"]["items"][0]["suggested_call"]["tool"] = json!("computer_list_windows");
    assert!(validate(&invalid_tool).is_err());

    let mut inferred_scope = result.clone();
    inferred_scope["output"]["items"][0]["suggested_call"]["arguments"] =
        json!({"project": "agent:should-not-be-inferred:demo"});
    assert!(validate(&inferred_scope).is_err());

    let mut duplicate_alias = result;
    duplicate_alias["output"]["items"][0]["recovery_tool"] = json!("list_jobs");
    assert!(validate(&duplicate_alias).is_err());
}

#[test]
fn read_continuation_output_schemas_accept_one_action_and_snapshot_truth() {
    let schema = output_schema_for_tool("read_files");
    let mut result = json!({"success": true, "output": {
        "project": "agent:oe:demo", "requested_count": 3, "returned_count": 1,
        "succeeded_count": 1, "failed_count": 0,
        "items": [{"index": 0, "path": "src/0.rs", "success": true, "error": null,
            "output": {"text": "first", "format": "plain", "path": "src/0.rs",
                "read_revision": 3817291045227_u64, "start_line": 1, "limit": 100, "total_lines": 200,
                "returned_lines": 50, "end_line": 50, "has_more": true, "budget_truncated": true}}],
        "output_truncated": true, "truncation_reason": "batch_response_budget",
        "suggested_call": {"follow_up_kind": "mechanically_followable", "tool": "read_files", "arguments": {"project": "agent:oe:demo", "session_id": "wc_sess_abcdefghijklmnop",
            "items": [{"path": "src/0.rs", "start_line": 51, "limit": 50, "expected_read_revision": 3817291045227_u64}, {"path": "src/1.rs"}, {"path": "src/2.rs", "start_line": 4, "limit": 20}]}}
    }});
    test_support::validate_schema_instance(&result, &schema).unwrap();
    let mut invalid_fence = result.clone();
    invalid_fence["output"]["suggested_call"]["arguments"]["items"][0]["expected_read_revision"] =
        json!(0);
    assert!(test_support::validate_schema_instance(&invalid_fence, &schema).is_err());
    let mut digest_leak = result.clone();
    digest_leak["output"]["items"][0]["output"]["sha256"] = json!("b".repeat(64));
    assert!(test_support::validate_schema_instance(&digest_leak, &schema).is_err());
    for field in [
        "continuation",
        "next_index",
        "recommended_order",
        "safe_cursor",
        "continuation_semantics",
    ] {
        let mut duplicate = result.clone();
        duplicate["output"][field] = Value::Null;
        assert!(test_support::validate_schema_instance(&duplicate, &schema).is_err());
    }
    let mut duplicate = result.clone();
    duplicate["output"]["items"][0]["continuation"] = result["output"]["suggested_call"].clone();
    assert!(test_support::validate_schema_instance(&duplicate, &schema).is_err());
    let mut missing_snapshot = result.clone();
    missing_snapshot["output"]["items"][0]["output"]
        .as_object_mut()
        .unwrap()
        .remove("read_revision");
    assert!(test_support::validate_schema_instance(&missing_snapshot, &schema).is_err());
    result["output"]["items"] = json!([]);
    result["output"]["returned_count"] = json!(0);
    result["output"]["succeeded_count"] = json!(0);
    result["output"]["suggested_call"]["arguments"]["max_result_bytes"] = json!(524288);
    test_support::validate_schema_instance(&result, &schema).unwrap();
    result["output"]
        .as_object_mut()
        .unwrap()
        .remove("suggested_call");
    result["output"]["truncation_reason"] = json!("hard_result_cap");
    test_support::validate_schema_instance(&result, &schema).unwrap();
}

#[test]
fn read_recovery_schemas_keep_transport_and_recorder_identifiers_private() {
    for tool in ["read_files"] {
        let schema = output_schema_for_tool(tool);
        let serialized = serde_json::to_string(&schema).unwrap();
        for forbidden in ["window_id", "client_window", "recording_session_id"] {
            assert!(
                !serialized.contains(forbidden),
                "{tool} recovery schema must not publish {forbidden}: {serialized}"
            );
        }
    }
}

#[test]
fn model_visible_tool_definitions_have_explicit_output_schema_coverage() {
    let specs = registered_tool_specs();
    let default_fields = default_output_schema_field_names();
    let default_schema_names = specs
        .iter()
        .filter(|spec| output_schema_field_names(spec) == default_fields)
        .map(|spec| spec.name.as_str())
        .collect::<Vec<_>>();

    assert!(
        default_schema_names.is_empty(),
        "model-visible tools must declare explicit output schemas: {default_schema_names:?}"
    );
}

#[test]
fn key_tool_output_schemas_include_expected_fields() {
    let specs = registered_tool_specs();
    let has_output_field = |name: &str, field: &str| {
        let spec = spec_named(&specs, name);
        spec.output_schema["properties"]["output"]["properties"]
            .as_object()
            .is_some_and(|props| props.contains_key(field))
    };

    for field in [
        "duration_ms",
        "exit_code",
        "stdout_tail",
        "stderr_tail",
        "stdout_lines",
        "stderr_lines",
        "stdout_truncated",
        "stderr_truncated",
        "command_started",
        "command_completed",
        "command_ok",
        "failure_kind",
        "tool_failure",
        "purpose",
        "process_summary",
        "cwd",
        "executor",
        "execution_source",
        "execution_state",
        "expectation_satisfied",
        "promoted_to_job",
        "terminal",
        "job_id",
        "job_status",
        "observation_token",
        "effective_timeout_secs",
        "continuation",
        "sync_wait_secs",
        "async_handoff_available",
    ] {
        assert!(
            has_output_field("run_process", field),
            "run_process missing {field}"
        );
    }
    assert_eq!(
        output_schema_property(&specs, "run_process", "execution_state")["enum"],
        serde_json::json!([
            "not_started",
            "outcome_unknown",
            "completed",
            "timed_out",
            "pending",
            "queued",
            "running"
        ])
    );
    let run_process_schema = &spec_named(&specs, "run_process").output_schema;
    for (state, command_started, command_completed) in [
        ("not_started", false, false),
        ("outcome_unknown", true, false),
        ("completed", true, true),
        ("timed_out", true, false),
    ] {
        test_support::validate_schema_instance(
            &serde_json::json!({
                "success": false,
                "output": {
                    "execution_state": state,
                    "command_started": command_started,
                    "command_completed": command_completed
                },
                "error": null
            }),
            run_process_schema,
        )
        .unwrap_or_else(|error| panic!("run_process state {state} should validate: {error}"));
    }
    for (state, command_started, job_status) in [
        ("queued", false, "agent_queued"),
        ("running", true, "running"),
    ] {
        test_support::validate_schema_instance(
            &structured_execution_output(
                "run_process",
                state,
                command_started,
                false,
                true,
                false,
                Some("job-1"),
                Some(job_status),
            ),
            run_process_schema,
        )
        .unwrap_or_else(|error| {
            panic!("run_process handoff state {state} should validate: {error}")
        });
    }
    assert!(
        test_support::validate_schema_instance(
            &serde_json::json!({
                "success": false,
                "output": {
                    "execution_state": "started",
                    "command_started": true,
                    "command_completed": false
                },
                "error": null
            }),
            run_process_schema,
        )
        .is_err(),
        "run_process must reject lifecycle states outside the terminal and handoff contract"
    );
    assert!(
        test_support::validate_schema_instance(
            &serde_json::json!({
                "success": false,
                "output": {
                    "execution_state": "not_started",
                    "command_started": true,
                    "command_completed": false
                },
                "error": null
            }),
            run_process_schema,
        )
        .is_err(),
        "run_process must reject lifecycle booleans that contradict execution_state"
    );
    assert!(
        test_support::validate_schema_instance(
            &serde_json::json!({
                "success": false,
                "output": {
                    "failure_kind": "permission_denied",
                    "tool_failure": true
                },
                "error": "permission denied"
            }),
            run_process_schema,
        )
        .is_err(),
        "an execution-style run_process denial must include the canonical lifecycle tuple"
    );
    assert!(
        test_support::validate_schema_instance(
            &serde_json::json!({
                "success": true,
                "output": {
                    "execution_state": "completed",
                    "command_started": true,
                    "command_completed": true,
                    "command_ok": true,
                    "exit_code": 0,
                    "observation_token": "orphan-observation"
                },
                "error": null
            }),
            run_process_schema,
        )
        .is_err(),
        "run_process must reject an observation_token without the full continuation tuple"
    );
    let process_started_description =
        output_schema_property(&specs, "run_process", "command_started")["description"]
            .as_str()
            .expect("run_process command_started description");
    assert!(process_started_description.contains("outcome_unknown"));

    {
        let mut uncertain = structured_execution_output(
            "run_process",
            "outcome_unknown",
            true,
            false,
            true,
            true,
            Some("job-1"),
            Some("lost"),
        );
        uncertain["success"] = json!(false);
        uncertain["error"] = json!("execution outcome is unknown");
        uncertain["output"]["promoted_to_job"] = json!(true);
        uncertain["output"]["observation_token"] = json!("observation");
        uncertain["output"]["async_handoff_available"] = json!(true);
        uncertain["output"]["command_ok"] = json!(false);
        uncertain["output"]["failure_kind"] = json!("outcome_unknown");
        uncertain["output"]["tool_failure"] = json!(true);
        uncertain["output"]["lifecycle"] = json!("lost");
        uncertain["output"]["server_recovery_state"] = json!("none");
        test_support::validate_schema_instance(&uncertain, run_process_schema).unwrap_or_else(
            |error| {
                panic!(
                    "run_process must admit an uncertain execution with its exact recovery Job: {error}"
                )
            },
        );
        let mut lost_non_terminal = uncertain.clone();
        lost_non_terminal["output"]["terminal"] = json!(false);
        assert!(
            test_support::validate_schema_instance(&lost_non_terminal, run_process_schema).is_err(),
            "lost job outcome_unknown must require terminal=true"
        );
        let mut recovering_terminal = uncertain.clone();
        recovering_terminal["output"]["job_status"] = json!("recovering");
        recovering_terminal["output"]["lifecycle"] = json!("running");
        recovering_terminal["output"]["server_recovery_state"] = json!("recovering");
        assert!(
            test_support::validate_schema_instance(&recovering_terminal, run_process_schema)
                .is_err(),
            "non-lost recovering outcome_unknown must require terminal=false"
        );
    }

    {
        let mut promoted_without_job_id = structured_execution_output(
            "run_process",
            "running",
            true,
            false,
            true,
            false,
            Some("job-1"),
            Some("running"),
        );
        promoted_without_job_id["output"]
            .as_object_mut()
            .expect("output object")
            .remove("job_id");
        let impossible = [
            ("promoted execution without job_id", promoted_without_job_id),
            (
                "running execution with command_started=false",
                structured_execution_output(
                    "run_process",
                    "running",
                    false,
                    false,
                    true,
                    false,
                    Some("job-1"),
                    Some("running"),
                ),
            ),
            ("promoted execution with async_handoff_available=false", {
                let mut instance = structured_execution_output(
                    "run_process",
                    "running",
                    true,
                    false,
                    true,
                    false,
                    Some("job-1"),
                    Some("running"),
                );
                instance["output"]["async_handoff_available"] = serde_json::json!(false);
                instance
            }),
            (
                "queued execution with command_completed=true",
                structured_execution_output(
                    "run_process",
                    "queued",
                    false,
                    true,
                    true,
                    false,
                    Some("job-1"),
                    Some("agent_queued"),
                ),
            ),
            (
                "completed execution promoted to a Job",
                structured_execution_output(
                    "run_process",
                    "completed",
                    true,
                    true,
                    true,
                    false,
                    Some("job-1"),
                    Some("completed"),
                ),
            ),
            ("handoff without its observation token", {
                let mut instance = structured_execution_output(
                    "run_process",
                    "running",
                    true,
                    false,
                    true,
                    false,
                    Some("job-1"),
                    Some("running"),
                );
                instance["output"]["continuation"]["arguments"]["items"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("after_observation_token");
                instance
            }),
            (
                "not_started execution with command_started=true",
                structured_execution_output(
                    "run_process",
                    "not_started",
                    true,
                    false,
                    false,
                    true,
                    None,
                    None,
                ),
            ),
            (
                "timed_out execution with command_completed=true",
                structured_execution_output(
                    "run_process",
                    "timed_out",
                    true,
                    true,
                    false,
                    true,
                    None,
                    None,
                ),
            ),
        ];
        for (description, instance) in impossible {
            assert!(
                test_support::validate_schema_instance(&instance, run_process_schema).is_err(),
                "run_process schema must reject {description}"
            );
        }
    }

    for field in [
        "duration_ms",
        "exit_code",
        "stdout_tail",
        "stderr_tail",
        "stdout_lines",
        "stderr_lines",
        "stdout_truncated",
        "stderr_truncated",
        "command_started",
        "command_completed",
        "command_ok",
        "failure_kind",
        "tool_failure",
        "purpose",
        "command_summary",
        "cwd",
        "shell",
        "executor",
        "ssh_resource",
        "execution_state",
    ] {
        assert!(
            has_output_field("run_shell", field),
            "run_shell missing {field}"
        );
    }
    let run_shell_started_description =
        output_schema_property(&specs, "run_shell", "command_started")["description"]
            .as_str()
            .expect("run_shell command_started description");
    assert!(
        run_shell_started_description.contains("outcome_unknown"),
        "run_shell command_started must describe conservative unknown-outcome semantics: {run_shell_started_description}"
    );
    let run_shell_state_description =
        output_schema_property(&specs, "run_shell", "execution_state")["description"]
            .as_str()
            .expect("run_shell execution_state description");
    for state in ["not_started", "outcome_unknown", "completed", "timed_out"] {
        assert!(
            run_shell_state_description.contains(state),
            "run_shell execution_state description missing {state}: {run_shell_state_description}"
        );
    }
    for field in ["project", "path", "entries", "truncated"] {
        assert!(
            has_output_field("list_project_files", field),
            "list_project_files missing {field}"
        );
    }
    for field in [
        "schema_version",
        "project",
        "path",
        "deterministic",
        "project_types",
        "manifests",
        "key_files",
        "roots",
        "top_level",
        "suggested_next_reads",
        "scan",
        "warnings",
    ] {
        assert!(
            has_output_field("read_project_overview", field),
            "read_project_overview missing {field}"
        );
    }
    assert!(
        !output_schema_properties(&specs, "list_project_files").contains_key("count"),
        "list_project_files schema must not invent a count field absent from runtime output"
    );
    let file_entries = output_schema_property(&specs, "list_project_files", "entries");
    let file_entry_props = file_entries["items"]["properties"]
        .as_object()
        .expect("list_project_files entries item properties");
    for field in ["path", "kind"] {
        assert!(
            file_entry_props.contains_key(field),
            "list_project_files entry missing {field}"
        );
    }
    for field in [
        "already_finished",
        "already_stop_requested",
        "stop_request_accepted",
        "target_was_active_at_request",
        "terminal",
        "terminal_pending",
        "final_status",
        "stop_effect",
        "job_id",
        "project",
        "status_before",
        "status_after",
        "command_started",
        "ownership_basis",
    ] {
        assert!(
            has_output_field("stop_job", field),
            "stop_job missing {field}"
        );
    }
    for field in ["jobs", "count", "truncated"] {
        assert!(
            has_output_field("list_jobs", field),
            "list_jobs missing {field}"
        );
    }
    let jobs_schema = output_schema_property(&specs, "list_jobs", "jobs");
    let jobs_description = jobs_schema["description"]
        .as_str()
        .expect("list_jobs jobs description")
        .to_lowercase();
    assert!(
        jobs_description.contains("bounded") && jobs_description.contains("never includes stdout"),
        "list_jobs jobs description must describe bounded metadata without stdout/stderr bodies: {jobs_description}"
    );
    let job_summary_props = jobs_schema["items"]["properties"]
        .as_object()
        .expect("list_jobs item properties");
    for field in [
        "job_id",
        "kind",
        "status",
        "project",
        "session_id",
        "ssh_resource",
        "executor",
        "created_at",
        "started_at",
        "ended_at",
        "exit_code",
        "command_execution_state",
        "structured_execution",
    ] {
        assert!(
            job_summary_props.contains_key(field),
            "list_jobs summary missing {field}"
        );
    }
    for forbidden in ["stdout", "stderr"] {
        assert!(
            !job_summary_props.contains_key(forbidden),
            "list_jobs summary schema must not expose {forbidden} bodies"
        );
    }
    for field in [
        "service",
        "version",
        "build",
        "auth_enabled",
        "configured_public_url",
        "effective_config",
        "runners",
        "projects",
        "jobs",
        "tools",
        "authority",
        "quic",
    ] {
        assert!(
            has_output_field("get_runtime_status", field),
            "get_runtime_status missing {field}"
        );
    }
    assert!(!has_output_field("get_runtime_status", "agents"));
    for field in ["runners", "summary", "count"] {
        assert!(has_output_field("list_runners", field));
    }
    for legacy in ["agents", "clients"] {
        assert!(!has_output_field("list_runners", legacy));
    }
    for field in ["projects", "count", "recommended_for_smoke"] {
        assert!(
            has_output_field("list_projects", field),
            "list_projects missing {field}"
        );
    }
}

#[test]
fn project_onboarding_output_schemas_include_result_metadata_fields() {
    let specs = registered_tool_specs();

    for field in [
        "id",
        "agent_project_id",
        "client_id",
        "name",
        "path",
        "description",
        "project_record_path",
        "created_config",
        "overwritten",
        "allow_patch",
    ] {
        assert!(
            output_schema_properties(&specs, "register_project").contains_key(field),
            "register_project missing {field}"
        );
    }

    for field in [
        "id",
        "agent_project_id",
        "client_id",
        "name",
        "path",
        "description",
        "project_record_path",
        "created_directory",
        "created_config",
        "overwritten",
        "allow_patch",
        "template",
        "git_initialized",
    ] {
        assert!(
            output_schema_properties(&specs, "create_project").contains_key(field),
            "create_project missing {field}"
        );
    }

    for tool in ["register_project", "create_project"] {
        let props = output_schema_properties(&specs, tool);
        for forbidden in [
            "token",
            "secret",
            "env",
            "stdout",
            "stderr",
            "command",
            "file_content",
            "content",
        ] {
            assert!(
                !props.contains_key(forbidden),
                "{tool} output schema must not advertise {forbidden}"
            );
        }

        let descriptions = output_schema_description_text(props);
        for phrase in [
            "result metadata",
            "does not include file content",
            "does not expose environment, token, or secret values",
            "does not bypass authorization, permission, allowed-root, or runner path policy",
        ] {
            assert!(
                descriptions.contains(phrase),
                "{tool} output schema descriptions should mention {phrase}: {descriptions}"
            );
        }

        for field in ["path", "project_record_path"] {
            let description = output_schema_property(&specs, tool, field)["description"]
                .as_str()
                .expect("path-like field description")
                .to_lowercase();
            assert!(
                description.contains("result metadata path")
                    && description.contains("not file content"),
                "{tool} {field} description must describe metadata path only: {description}"
            );
        }

        for field in ["created_config", "overwritten"] {
            let description = output_schema_property(&specs, tool, field)["description"]
                .as_str()
                .expect("outcome field description")
                .to_lowercase();
            assert!(
                description.contains("result outcome metadata"),
                "{tool} {field} description must describe outcome metadata: {description}"
            );
        }
    }

    let created_directory_description =
        output_schema_property(&specs, "create_project", "created_directory")["description"]
            .as_str()
            .expect("created_directory description")
            .to_lowercase();
    assert!(
        created_directory_description.contains("result outcome metadata"),
        "create_project created_directory description must describe outcome metadata: {created_directory_description}"
    );

    let template_description = output_schema_property(&specs, "create_project", "template")
        ["description"]
        .as_str()
        .expect("template description")
        .to_lowercase();
    assert!(
        template_description.contains("does not change")
            && template_description.contains("template behavior"),
        "create_project template description must not imply behavior changes: {template_description}"
    );

    let git_description = output_schema_property(&specs, "create_project", "git_initialized")
        ["description"]
        .as_str()
        .expect("git_initialized description")
        .to_lowercase();
    assert!(
        git_description.contains("does not change") && git_description.contains("git-init"),
        "create_project git_initialized description must not imply behavior changes: {git_description}"
    );
}

#[test]
fn cleanup_tool_output_schemas_include_metadata_fields() {
    let specs = registered_tool_specs();

    for field in ["restored_paths", "command_result"] {
        assert!(
            output_schema_properties(&specs, "restore_git_paths").contains_key(field),
            "restore_git_paths missing {field}"
        );
    }
    for field in ["discarded_untracked_paths", "command_result"] {
        assert!(
            output_schema_properties(&specs, "discard_untracked").contains_key(field),
            "discard_untracked missing {field}"
        );
    }

    let restored = output_schema_property(&specs, "restore_git_paths", "restored_paths");
    assert_eq!(restored["type"], "array");
    assert_eq!(restored["items"]["type"], "string");

    let discarded =
        output_schema_property(&specs, "discard_untracked", "discarded_untracked_paths");
    assert_eq!(discarded["type"], "array");
    assert_eq!(discarded["items"]["type"], "string");
}

#[test]
fn cleanup_output_schemas_describe_result_metadata_only() {
    let specs = registered_tool_specs();

    for tool in ["restore_git_paths", "discard_untracked"] {
        let props = output_schema_properties(&specs, tool);
        for forbidden in [
            "content",
            "file_content",
            "stdout",
            "stderr",
            "stdin",
            "env",
            "token",
            "secret",
            "command",
            "shell_command",
        ] {
            assert!(
                !props.contains_key(forbidden),
                "{tool} output schema must not advertise {forbidden}"
            );
        }

        let description = output_schema_property(&specs, tool, "command_result")["description"]
            .as_str()
            .unwrap_or("")
            .to_lowercase();
        for phrase in [
            "fixed git cleanup",
            "result metadata",
            "not a general shell-execution interface",
        ] {
            assert!(
                description.contains(phrase),
                "{tool} command_result description should mention {phrase}: {description}"
            );
        }
    }
}

#[test]
fn write_project_file_output_schema_include_metadata_fields() {
    let specs = registered_tool_specs();

    // The removed legacy edit tools (`replace_in_file` and friends) are no
    // longer known tools, so they have no public ToolSpec/output schema.
    // Only the visible whole-file write tool's metadata schema is asserted
    // here.

    for field in [
        "path",
        "created",
        "overwritten",
        "bytes_written",
        "sha256",
        "changed",
        "state_changed",
        "execution_state",
        "error_kind",
        "failure_kind",
        "recovery",
    ] {
        assert!(
            output_schema_properties(&specs, "write_project_file").contains_key(field),
            "write_project_file missing {field}"
        );
    }
    assert!(!output_schema_properties(&specs, "write_project_file").contains_key("warning"));
    for removed in [
        "recovery_action",
        "retry_guidance",
        "expected_read_revision",
        "reread_required",
        "suggested_call",
        "error",
    ] {
        assert!(
            !output_schema_properties(&specs, "write_project_file").contains_key(removed),
            "write_project_file still exposes {removed}"
        );
    }
    assert_eq!(
        output_schema_property(&specs, "write_project_file", "bytes_written")["type"],
        "integer"
    );
    assert!(
        output_schema_property(&specs, "write_project_file", "state_changed")["anyOf"].is_array()
    );
    assert_eq!(
        output_schema_property(&specs, "write_project_file", "execution_state")["enum"],
        json!(["not_started", "completed", "outcome_unknown"])
    );
}

#[test]
fn cleanup_and_compatibility_write_output_schemas_do_not_advertise_broad_exfiltration() {
    let mut specs = registered_tool_specs();
    specs.extend(exact_manifest_specialist_tool_specs());

    for tool in [
        "restore_git_paths",
        "discard_untracked",
        "write_project_file",
    ] {
        let props = output_schema_properties(&specs, tool);
        for forbidden in [
            "content",
            "file_content",
            "stdout",
            "stderr",
            "stdin",
            "env",
            "environment",
            "token",
            "secret",
            "old",
            "new",
            "command",
            "shell_command",
        ] {
            assert!(
                !props.contains_key(forbidden),
                "{tool} output schema must not advertise {forbidden}"
            );
        }
    }

    for tool in ["write_project_file"] {
        let descriptions = output_schema_description_text(output_schema_properties(&specs, tool));
        for phrase in [
            "result metadata",
            "does not include file content",
            "not a shell-execution interface",
            "does not expose environment, token, or secret values",
        ] {
            assert!(
                descriptions.contains(phrase),
                "{tool} output schema descriptions should mention {phrase}: {descriptions}"
            );
        }
    }
}

fn default_output_schema_field_names() -> BTreeSet<&'static str> {
    BTreeSet::from(["session_hint", "permission", "recovery_kind"])
}

#[test]
fn model_visible_output_schemas_admit_bounded_passive_job_attention() {
    let attention = json!({
        "items": [{
            "job_id": "wc_job_schema",
            "tool": "run_process",
            "status": "completed",
            "state": "terminal",
            "outcome": "passed",
            "exit_code": 0,
            "command_ok": true,
            "validation": {
                "tool": "run_process",
                "kind": "test",
                "state": "completed",
                "passed": null,
                "source_state": {
                    "freshness": "unproven",
                    "observed_mutation_fence": "unknown"
                }
            },
            "details": {
                "follow_up_kind": "fallback_recovery",
                "tool": "observe_jobs",
                "arguments": {"items": [{"job_id": "wc_job_schema"}]}
            }
        }]
    });
    let specs = registered_tool_specs();
    for spec in &specs {
        let fields = output_schema_field_names(spec);
        assert_eq!(
            fields.contains("job_attention"),
            runtime_tool_supports_passive_job_attention(&spec.name),
            "{} passive-attention schema eligibility must match canonical runtime policy",
            spec.name
        );
    }

    let run_process = spec_named(&specs, "run_process");
    let field = run_process.output_schema["properties"]["output"]["properties"]
        .get("job_attention")
        .expect("run_process must declare passive job_attention");
    test_support::validate_schema_instance(&attention, field)
        .expect("run_process passive job_attention shape must validate");
    let mut pending = structured_execution_output(
        "run_process",
        "running",
        true,
        false,
        true,
        false,
        Some("wc_job_pending"),
        Some("running"),
    );
    pending["output"]["job_attention"] = attention;
    test_support::validate_schema_instance(&pending, &run_process.output_schema)
        .expect("strict run_process output must admit the generic passive sidecar");
}

#[test]
fn passive_failure_diagnostics_schema_rejects_overflow_and_private_fields() {
    let schema = output_schema_for_tool("run_process");
    let field = &schema["properties"]["output"]["properties"]["job_attention"]["properties"]
        ["items"]["items"]["properties"]["validation"]["properties"]["diagnostics"];
    let safe = json!({"available": true, "diagnostic_count": 1,
        "diagnostics": [{"severity": "error", "code": "E0308", "file": "src/foo.rs", "line": 123, "column": 9, "message": "expected X, found Y"}],
        "returned_diagnostic_count": 1, "diagnostics_truncated": false,
        "failed_test_details": [], "failed_test_details_truncated": false});
    test_support::validate_schema_instance(&safe, field).unwrap();
    let mut overflow = safe.clone();
    overflow["diagnostics"] = json!(vec![safe["diagnostics"][0].clone(); 4]);
    assert!(test_support::validate_schema_instance(&overflow, field).is_err());
    for key in [
        "stdout",
        "stderr",
        "command",
        "argv",
        "cwd",
        "env",
        "observation_token",
        "provider_payload",
    ] {
        let mut leak = safe.clone();
        leak[key] = json!("private");
        assert!(
            test_support::validate_schema_instance(&leak, field).is_err(),
            "{key}"
        );
    }
}

#[test]
fn model_facing_output_schemas_do_not_publish_retired_recovery_tool() {
    for spec in registered_tool_specs() {
        let serialized = serde_json::to_string(&spec.output_schema).unwrap();
        assert!(
            !serialized.contains("\"recovery_tool\":"),
            "{} still declares a retired recovery_tool property",
            spec.name
        );
    }
}

#[test]
fn model_facing_output_schemas_do_not_publish_recorder_only_telemetry() {
    let specs = registered_tool_specs();
    for spec in &specs {
        let serialized = serde_json::to_string(&spec.output_schema).unwrap();
        for field in ["session_recorded", "session_event_id"] {
            assert!(
                !serialized.contains(&format!("\"{field}\"")),
                "{} still publishes recorder-only {field}",
                spec.name
            );
        }
    }

    for tool in ["read_files", "search_project_texts", "run_process"] {
        let fields = output_schema_field_names(spec_named(&specs, tool));
        assert!(
            !fields.contains("session_id"),
            "{tool} still publishes synthetic recorder session_id"
        );
    }

    let patch_fields = output_schema_field_names(spec_named(&specs, "apply_patch"));
    assert!(
        !patch_fields.contains("session_id"),
        "apply_patch still publishes synthetic recorder session_id"
    );
}

fn output_schema_field_names(spec: &ToolSpec) -> BTreeSet<&str> {
    let mut fields = BTreeSet::new();
    collect_envelope_output_fields(&spec.output_schema, &mut fields);
    assert!(
        !fields.is_empty(),
        "{} output schema properties or variants",
        spec.name
    );
    fields
}

fn collect_envelope_output_fields<'a>(schema: &'a Value, fields: &mut BTreeSet<&'a str>) {
    if let Some(output) = schema
        .get("properties")
        .and_then(Value::as_object)
        .and_then(|properties| properties.get("output"))
    {
        collect_output_variant_fields(output, fields);
    }
    for keyword in ["oneOf", "anyOf", "allOf"] {
        if let Some(variants) = schema.get(keyword).and_then(Value::as_array) {
            for variant in variants {
                collect_envelope_output_fields(variant, fields);
            }
        }
    }
}

fn collect_output_variant_fields<'a>(schema: &'a Value, fields: &mut BTreeSet<&'a str>) {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        fields.extend(properties.keys().map(String::as_str));
    }
    for keyword in ["oneOf", "anyOf", "allOf"] {
        if let Some(variants) = schema.get(keyword).and_then(Value::as_array) {
            for variant in variants {
                collect_output_variant_fields(variant, fields);
            }
        }
    }
    for keyword in ["then", "else"] {
        if let Some(branch) = schema.get(keyword) {
            collect_output_variant_fields(branch, fields);
        }
    }
}

fn output_schema_properties<'a>(
    specs: &'a [ToolSpec],
    name: &str,
) -> &'a serde_json::Map<String, Value> {
    let spec = spec_named(specs, name);
    spec.output_schema["properties"]["output"]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{} output schema properties", spec.name))
}

fn output_schema_property<'a>(specs: &'a [ToolSpec], name: &str, field: &str) -> &'a Value {
    output_schema_properties(specs, name)
        .get(field)
        .unwrap_or_else(|| panic!("{name} missing output field {field}"))
}

fn output_schema_description_text(props: &serde_json::Map<String, Value>) -> String {
    props
        .values()
        .filter_map(|schema| schema["description"].as_str())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

#[test]
fn run_process_shell_normalization_schema_is_success_only_and_payload_free() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "run_process");
    let normalized = json!({"success":true,"output":{
        "requested_surface":"run_process", "execution_source":"run_shell",
        "input_normalization":{"code":"run_process_bash_c_to_run_shell",
            "hint":"normalized run_process bash -c → run_shell"}
    },"error":null});
    test_support::validate_schema_instance(&normalized, &spec.output_schema).unwrap();
    let mut invalid = normalized;
    invalid["output"]["input_normalization"]["command"] = json!("private command");
    assert!(test_support::validate_schema_instance(&invalid, &spec.output_schema).is_err());
}

#[test]
fn passive_success_schema_keeps_source_truth_and_distinguishes_rich_failures() {
    let schema = output_schema_for_tool("run_process");
    let field = &schema["properties"]["output"]["properties"]["job_attention"];
    let compact = json!({"items":[{
        "job_id":"wc_job_success", "tool":"run_process", "outcome":"passed",
        "validation":{"kind":"test", "tests_run_count":3, "zero_tests_run":false,
            "source_state":{"freshness":"unproven","observed_mutation_fence":"uncrossed"}}
    }]});
    test_support::validate_schema_instance(&compact, field).unwrap();
    for pointer in ["/items/0/outcome", "/items/0/validation/source_state"] {
        let mut missing = compact.clone();
        *missing.pointer_mut(pointer).unwrap() = Value::Null;
        assert!(
            test_support::validate_schema_instance(&missing, field).is_err(),
            "{pointer}"
        );
    }
    for (freshness, fence) in [("stale", "crossed"), ("unproven", "unknown")] {
        let mut misleading = compact.clone();
        misleading["items"][0]["validation"]["source_state"] =
            json!({"freshness":freshness,"observed_mutation_fence":fence});
        assert!(test_support::validate_schema_instance(&misleading, field).is_err());
    }
    for outcome in ["failed", "timed_out", "cancelled"] {
        let mut failure = compact.clone();
        failure["items"][0]["outcome"] = json!(outcome);
        assert!(test_support::validate_schema_instance(&failure, field).is_err());
    }
}

fn retained_structured_execution_object(tool: &str) -> Value {
    let schema = output_schema_for_tool(tool);
    let node = match tool {
        "list_jobs" => {
            &schema["properties"]["output"]["properties"]["jobs"]["items"]["properties"]
                ["structured_execution"]
        }
        "observe_jobs" => {
            &schema["properties"]["output"]["anyOf"][0]["properties"]["items"]["items"]
                ["properties"]["output"]["anyOf"][0]["properties"]["structured_execution"]
        }
        other => panic!("no retained structured_execution projection for {other}"),
    };
    assert_eq!(
        node["anyOf"][1]["type"],
        json!("null"),
        "{tool} structured_execution must stay nullable"
    );
    let object = node["anyOf"][0].clone();
    assert_eq!(
        object["additionalProperties"],
        json!(false),
        "{tool} structured_execution must stay closed"
    );
    assert!(
        object["properties"]["execution_source"]["enum"]
            .as_array()
            .is_some_and(|values| values.iter().any(|value| value == "run_script")),
        "{tool} did not expose the shared structured_execution object"
    );
    object
}

fn list_jobs_result_with_structured_execution(metadata: Value) -> Value {
    json!({
        "success": true,
        "output": {
            "jobs": [{
                "job_id": "job_structured",
                "kind": "structured",
                "status": "running",
                "project": "agent:client:demo",
                "executor": "agent",
                "created_at": 1,
                "started_at": null,
                "ended_at": null,
                "exit_code": null,
                "activity": null,
                "structured_execution": metadata
            }],
            "count": 1,
            "matched_count": 1,
            "truncated": false
        },
        "error": null
    })
}

#[test]
fn job_metadata_schema_accepts_runtime_structured_execution_values() {
    let tools = ["list_jobs", "observe_jobs"];
    let schemas = tools.map(retained_structured_execution_object);
    assert_eq!(schemas[0], schemas[1]);
    let object = &schemas[0];
    let list_jobs = output_schema_for_tool("list_jobs");
    let language_enum = &object["properties"]["language"]["anyOf"][0];

    let accept = |metadata: Value| {
        for (tool, schema) in tools.into_iter().zip(schemas.iter()) {
            test_support::validate_schema_instance(&metadata, schema).unwrap_or_else(|error| {
                panic!("{tool} rejected retained metadata {metadata}: {error}")
            });
        }
        test_support::validate_schema_instance(
            &list_jobs_result_with_structured_execution(metadata.clone()),
            &list_jobs,
        )
        .unwrap_or_else(|error| panic!("list_jobs envelope rejected {metadata}: {error}"));
    };

    for (execution_source, language, script_bytes, stdin_present) in [
        ("run_process", Value::Null, Value::Null, false),
        ("run_process_interactive", Value::Null, Value::Null, false),
        ("run_detached_process", Value::Null, Value::Null, false),
        ("run_script", json!("sh"), json!(4), false),
        ("run_script", json!("bash"), json!(4), true),
        ("run_script", json!("powershell"), json!(4), false),
        ("run_script", json!("javascript"), json!(4), false),
        ("run_script", json!("typescript"), json!(4), false),
    ] {
        accept(json!({
            "execution_source": execution_source,
            "language": language,
            "script_bytes": script_bytes,
            "arg_count": 0,
            "stdin_present": stdin_present
        }));
    }

    let run_shell = json!({
        "execution_source": "run_shell",
        "language": null,
        "script_bytes": null,
        "arg_count": 0,
        "stdin_present": false
    });
    let run_shell_error = test_support::validate_schema_instance(&run_shell, object)
        .expect_err("run_shell is not retained structured metadata");
    assert!(
        run_shell_error.contains("execution_source")
            && run_shell_error.contains("outside the declared enum"),
        "{run_shell_error}"
    );
    assert!(test_support::validate_schema_instance(
        &list_jobs_result_with_structured_execution(run_shell),
        &list_jobs,
    )
    .is_err());

    let ruby = json!({
        "execution_source": "run_script",
        "language": "ruby",
        "script_bytes": 4,
        "arg_count": 0,
        "stdin_present": false
    });
    let ruby_error = test_support::validate_schema_instance(&json!("ruby"), language_enum)
        .expect_err("ruby is not a script language");
    assert!(
        ruby_error.contains("outside the declared enum"),
        "{ruby_error}"
    );
    assert!(test_support::validate_schema_instance(&ruby, object).is_err());
    assert!(test_support::validate_schema_instance(
        &list_jobs_result_with_structured_execution(ruby),
        &list_jobs,
    )
    .is_err());

    let project_build = json!({
        "execution_source": "project_build",
        "language": null,
        "script_bytes": null,
        "arg_count": 2,
        "stdin_present": false
    });
    let run_skill_resource = json!({
        "execution_source": "run_skill_resource",
        "language": null,
        "script_bytes": null,
        "arg_count": 1,
        "stdin_present": true
    });
    let python = json!({
        "execution_source": "run_script",
        "language": "python",
        "script_bytes": 24,
        "arg_count": 1,
        "stdin_present": false
    });
    let mut rejected = Vec::new();
    for (label, metadata) in [
        ("project_build", &project_build),
        ("run_skill_resource", &run_skill_resource),
        ("python", &python),
    ] {
        if let Err(error) = test_support::validate_schema_instance(metadata, object) {
            rejected.push(format!("{label}: {error}"));
        }
    }
    if let Err(error) = test_support::validate_schema_instance(&json!("python"), language_enum) {
        rejected.push(format!("python language enum: {error}"));
    }
    assert!(
        rejected.is_empty(),
        "retained job metadata schema rejected runtime values:\n{}",
        rejected.join("\n")
    );
    accept(project_build);
    accept(run_skill_resource);
    accept(python);
}
