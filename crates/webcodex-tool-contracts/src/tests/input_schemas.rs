use super::*;
use webcodex_core::runner_protocol::RAW_SHELL_COMMAND_MAX_BYTES;
use webcodex_core::workflow_session_contract::EXECUTION_PURPOSE_VALUES;

#[test]
fn tool_specs_names_are_unique() {
    let specs = registered_tool_specs();
    let mut names = specs
        .iter()
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    names.sort();
    let mut deduped = names.clone();
    deduped.dedup();
    assert_eq!(names, deduped, "tool names must be unique");
}

#[test]
fn tool_specs_names_are_snake_case() {
    for spec in registered_tool_specs() {
        assert!(!spec.name.contains('-'));
        assert!(
            spec.name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "tool '{}' should be snake_case",
            spec.name
        );
    }
}

#[test]
fn tool_specs_derive_contract_fields_from_name() {
    for spec in registered_tool_specs() {
        assert_eq!(
            spec.output_schema,
            output_schema_for_tool(&spec.name),
            "{}",
            spec.name
        );
        assert_eq!(
            spec.annotations,
            tool_annotations(&spec.name),
            "{}",
            spec.name
        );
    }
}

#[test]
fn tool_specs_input_schemas_are_objects() {
    for spec in registered_tool_specs() {
        let schema = &spec.input_schema;
        assert!(schema.is_object(), "{}", spec.name);
        assert_eq!(schema["type"].as_str(), Some("object"), "{}", spec.name);
        assert!(schema["properties"].is_object(), "{}", spec.name);
        assert!(schema["required"].is_array(), "{}", spec.name);
        assert_eq!(schema["additionalProperties"], false, "{}", spec.name);
    }
}

#[test]
fn search_project_texts_query_schema_declares_bounded_advanced_inputs() {
    let specs = registered_tool_specs();
    let search = spec_named(&specs, "search_project_texts");
    let properties = search.input_schema["properties"]["queries"]["items"]["properties"]
        .as_object()
        .unwrap();

    assert_schema_fields!(
        properties,
        "search_project_texts query schema",
        present: ["include_globs", "exclude_globs", "result_mode", "timeout_secs"]
    );
    for field in ["include_globs", "exclude_globs"] {
        assert_eq!(properties[field]["type"], "array");
        assert_eq!(properties[field]["maxItems"], 32);
        assert_eq!(properties[field]["items"]["type"], "string");
        assert_eq!(properties[field]["items"]["minLength"], 1);
        assert_eq!(properties[field]["items"]["maxLength"], 256);
    }
    assert!(properties["timeout_secs"].get("minimum").is_none());
    assert!(properties["timeout_secs"].get("maximum").is_none());
    assert_eq!(properties["timeout_secs"]["type"], "integer");
    assert_eq!(properties["timeout_secs"]["default"], 30);
    assert!(properties["timeout_secs"]["description"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("clamp"));
    assert_eq!(
        properties["result_mode"]["enum"],
        json!(["matches", "files_with_matches", "count"])
    );
}

#[test]
fn read_files_snapshot_fence_schema_matches_read_revision_contract() {
    let specs = registered_tool_specs();
    let schema = &spec_named(&specs, "read_files").input_schema;
    let fence = &schema["properties"]["items"]["items"]["properties"]["expected_read_revision"];
    assert_eq!(fence["type"], "integer");
    assert_eq!(fence["minimum"], 1);
    assert_eq!(fence["maximum"], 9_007_199_254_740_991_u64);
    let description = fence["description"].as_str().unwrap_or_default();
    assert!(description.contains("suggested_call"));
    assert!(description.contains("should not invent"));

    let request = |revision: Value| {
        json!({
            "project": "demo",
            "items": [{"path": "src/lib.rs", "expected_read_revision": revision}]
        })
    };
    assert!(
        test_support::validate_schema_instance(&request(json!(3_817_291_045_227_u64)), schema)
            .is_ok()
    );
    for invalid in [
        json!(0),
        json!(9_007_199_254_740_992_u64),
        json!("3817"),
        Value::Null,
    ] {
        assert!(test_support::validate_schema_instance(&request(invalid), schema).is_err());
    }
}

#[test]
fn batch_inspection_result_budget_schema_defers_bounds_to_runtime_clamp() {
    let specs = registered_tool_specs();
    for name in ["read_files", "search_project_texts"] {
        let schema = &spec_named(&specs, name).input_schema;
        let budget = &schema["properties"]["max_result_bytes"];
        assert_eq!(budget["type"], "integer", "{name}");
        assert_eq!(budget["default"], 64 * 1024, "{name}");
        assert_eq!(budget["minimum"], 0, "{name}");
        assert!(budget.get("maximum").is_none(), "{name}");
        assert!(budget["description"]
            .as_str()
            .unwrap_or_default()
            .contains("runtime-clamped"));

        let request = |max_result_bytes: Value| match name {
            "read_files" => json!({
                "project": "demo",
                "items": [{"path": "src/lib.rs"}],
                "max_result_bytes": max_result_bytes
            }),
            _ => json!({
                "project": "demo",
                "queries": [{"pattern": "needle"}],
                "max_result_bytes": max_result_bytes
            }),
        };
        for bytes in [0, 1, 256 * 1024, 512 * 1024, 1024 * 1024] {
            assert!(
                test_support::validate_schema_instance(&request(json!(bytes)), schema).is_ok(),
                "{name}: recognized integer budget should reach runtime normalization"
            );
        }
        assert!(test_support::validate_schema_instance(&request(json!(-1)), schema).is_err());
        assert!(test_support::validate_schema_instance(&request(json!("65536")), schema).is_err());
        assert!(test_support::validate_schema_instance(&request(json!(1.5)), schema).is_err());
    }
}

#[test]
fn list_project_files_paging_schema_keeps_cardinality_bounded() {
    let specs = registered_tool_specs();
    let schema = &spec_named(&specs, "list_project_files").input_schema;
    let properties = &schema["properties"];
    assert_eq!(properties["limit"]["default"], 200);
    assert!(properties["limit"]["description"]
        .as_str()
        .unwrap()
        .contains("1..500"));
    assert_eq!(properties["offset"]["minimum"], 0);
    assert_eq!(properties["offset"]["default"], 0);
    assert!(properties["offset"]["description"]
        .as_str()
        .unwrap()
        .contains("next_offset"));
    assert!(test_support::validate_schema_instance(
        &json!({"project":"demo","limit":200,"offset":500}),
        schema,
    )
    .is_ok());
}

#[test]
fn execution_timeout_schemas_keep_runtime_bounds_and_hide_sync_wait_tuning() {
    let specs = registered_tool_specs();
    for name in ["run_process"] {
        let spec = spec_named(&specs, name);
        assert!(
            spec.input_schema["properties"]
                .get("sync_wait_secs")
                .is_none(),
            "{name} must hide sync_wait_secs from model discovery"
        );
    }

    let run_shell = spec_named(&specs, "run_shell");
    assert_eq!(
        run_shell.input_schema["properties"]["sync_wait_secs"]["minimum"],
        1
    );
    let timeout = &run_shell.input_schema["properties"]["timeout_secs"];
    assert_eq!(timeout["type"], "integer");
    assert_eq!(timeout["minimum"], 1);
    assert!(timeout.get("maximum").is_none());
    assert_eq!(timeout["default"], 60);
    let timeout_desc = timeout["description"].as_str().unwrap_or_default();
    assert!(timeout_desc.contains("shared structured-execution ceiling"));
    assert!(!timeout_desc.contains("120 are accepted and clamped"));

    let search = spec_named(&specs, "search_project_texts");
    assert!(
        search.input_schema["properties"]["queries"]["items"]["properties"]["timeout_secs"]
            .get("maximum")
            .is_none()
    );
}

#[test]
fn raw_shell_tools_expose_the_shared_authored_command_bound() {
    let specs = registered_tool_specs();
    for name in ["run_shell"] {
        let spec = spec_named(&specs, name);
        let command = &spec.input_schema["properties"]["command"];
        assert_eq!(command["maxLength"], RAW_SHELL_COMMAND_MAX_BYTES, "{name}");
        let description = command["description"].as_str().unwrap_or_default();
        assert!(description.contains("65536") || description.contains("65,536"));
    }
}

#[test]
fn execution_purpose_schemas_share_canonical_vocabulary_and_validators_do_not_accept_it() {
    let specs = registered_tool_specs();
    for name in ["run_process", "run_shell"] {
        let purpose = &spec_named(&specs, name).input_schema["properties"]["purpose"];
        assert_eq!(purpose["enum"], json!(EXECUTION_PURPOSE_VALUES), "{name}");
        assert!(purpose["description"]
            .as_str()
            .is_some_and(|description| description.contains("caller-declared evidence intent")));
    }
}

#[test]
fn run_process_schema_is_small_bounded_and_has_no_shell_or_environment_input() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "run_process");
    let properties = spec.input_schema["properties"].as_object().unwrap();
    assert_eq!(
        spec.input_schema["required"],
        json!(["project", "executable"])
    );
    assert_schema_fields!(
        properties,
        "run_process input schema",
        present: ["project", "executable", "args", "cwd", "stdin", "timeout_secs", "purpose", "session_id"],
        absent: ["shell", "env", "environment", "interactive"]
    );
    assert_eq!(properties["executable"]["minLength"], 1);
    assert_eq!(properties["executable"]["maxLength"], 1024);
    assert_eq!(properties["args"]["type"], "array");
    assert_eq!(properties["args"]["maxItems"], 256);
    assert_eq!(properties["args"]["items"]["type"], "string");
    assert_eq!(properties["args"]["items"]["maxLength"], 8192);
    assert_eq!(properties["args"]["default"], json!([]));
    assert_eq!(
        properties["stdin"]["anyOf"],
        json!([{"type": "string", "maxLength": 65_536}, {"type": "null"}])
    );
    assert_eq!(properties["cwd"]["maxLength"], 1024);
    assert_eq!(properties["timeout_secs"]["minimum"], 1);
    assert!(properties["timeout_secs"].get("maximum").is_none());
    assert_eq!(properties["timeout_secs"]["default"], 60);
    assert_eq!(spec.input_schema["additionalProperties"], false);
}

#[test]
fn execution_timeout_schema_descriptions_keep_form_specific_lifetime_ceilings() {
    let specs = registered_tool_specs();
    for name in ["run_process"] {
        let timeout = &spec_named(&specs, name).input_schema["properties"]["timeout_secs"];
        assert_eq!(timeout["minimum"], 1, "{name}");
        assert_eq!(timeout["default"], 60, "{name}");
        assert!(timeout.get("maximum").is_none(), "{name}");
        let description = timeout["description"]
            .as_str()
            .unwrap_or_else(|| panic!("{name} timeout description"));
        assert!(
            description.contains("execution lifetime"),
            "{name}: {description}"
        );
        assert!(description.contains("604800"), "{name}: {description}");
        assert!(description.contains("7 days"), "{name}: {description}");
    }

    for name in ["run_shell"] {
        let timeout = &spec_named(&specs, name).input_schema["properties"]["timeout_secs"];
        let description = timeout["description"]
            .as_str()
            .unwrap_or_else(|| panic!("{name} timeout description"));
        assert!(description.contains("3600"), "{name}: {description}");
        assert!(
            !description.contains("604800"),
            "{name} must retain the one-hour ceiling: {description}"
        );
    }
}

#[test]
fn tool_specs_required_fields_match_declared_properties() {
    for spec in registered_tool_specs() {
        let properties = spec.input_schema["properties"].as_object().unwrap();
        let required = spec.input_schema["required"].as_array().unwrap();
        for field in required {
            let field = field.as_str().unwrap();
            assert!(properties.contains_key(field), "{}: {field}", spec.name);
        }
    }
}

#[test]
fn tool_specs_output_schemas_are_objects() {
    for spec in registered_tool_specs() {
        let schema = &spec.output_schema;
        assert_eq!(schema["type"].as_str(), Some("object"), "{}", spec.name);
        assert!(schema["properties"].is_object(), "{}", spec.name);
        assert!(
            schema["required"]
                .as_array()
                .is_some_and(|required| required.iter().any(|value| value == "success")),
            "{} output schema must require success",
            spec.name
        );
    }
}

#[test]
fn tool_specs_optional_fields_are_not_required() {
    let specs = registered_tool_specs();
    let run_shell = spec_named(&specs, "run_shell");
    let required = required_fields(run_shell);
    assert!(required.contains(&"project".to_string()));
    assert!(required.contains(&"command".to_string()));
    assert!(!required.contains(&"timeout_secs".to_string()));
    assert!(!required.contains(&"cwd".to_string()));
    assert_eq!(
        run_shell.input_schema["properties"]["timeout_secs"]["minimum"],
        1
    );
    assert!(run_shell.input_schema["properties"]["timeout_secs"]
        .get("maximum")
        .is_none());
    assert_eq!(
        run_shell.input_schema["properties"]["timeout_secs"]["default"],
        60
    );

    let read_files = spec_named(&specs, "read_files");
    let required = required_fields(read_files);
    assert!(required.contains(&"project".to_string()));
    assert!(required.contains(&"items".to_string()));
    assert!(!required.contains(&"with_line_numbers".to_string()));

    let search = spec_named(&specs, "search_project_texts");
    let required = required_fields(search);
    assert!(required.contains(&"project".to_string()));
    assert!(required.contains(&"queries".to_string()));
    let query_required = search.input_schema["properties"]["queries"]["items"]["required"]
        .as_array()
        .unwrap();
    assert!(query_required.iter().any(|value| value == "pattern"));
}

#[test]
fn git_log_head_commit_schema_requires_exact_40_hex() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "read_git_log");
    let head = &spec.input_schema["properties"]["head_commit"];
    assert_eq!(head["type"], "string");
    assert_eq!(head["minLength"], 40);
    assert_eq!(head["maxLength"], 40);
    assert_eq!(head["pattern"], "^[0-9A-Fa-f]{40}$");
    assert!(!required_fields(spec).contains(&"head_commit".to_string()));
}

#[test]
fn read_git_refs_schema_exposes_closed_ref_kind_and_bounded_filters() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "read_git_refs");
    let props = spec.input_schema["properties"].as_object().unwrap();
    assert_schema_fields!(
        props,
        "read_git_refs input schema",
        present: ["project", "sub_repo", "ref_kind", "prefix", "query", "limit", "session_id"]
    );
    assert_eq!(props["ref_kind"]["enum"], json!(["local", "remote"]));
    assert_eq!(props["sub_repo"]["minLength"], 1);
    assert_eq!(props["sub_repo"]["maxLength"], 256);
    assert_eq!(props["prefix"]["minLength"], 1);
    assert_eq!(props["prefix"]["maxLength"], 256);
    assert_eq!(props["query"]["minLength"], 1);
    assert_eq!(props["query"]["maxLength"], 256);
    let required = required_fields(spec);
    assert!(required.contains(&"project".to_string()));
    assert!(required.contains(&"ref_kind".to_string()));
    assert!(!required.contains(&"sub_repo".to_string()));
    assert!(!required.contains(&"prefix".to_string()));
    assert!(!required.contains(&"query".to_string()));
    assert!(!required.contains(&"limit".to_string()));
}

#[test]
fn tool_specs_covers_expected_tool_set() {
    let names = registered_tool_names();
    let expected = [
        "list_tools",
        "read_files",
        "list_project_files",
        "read_project_overview",
        "search_project_texts",
        "get_git_status",
        "edit_project_files",
        "write_project_file",
        "apply_patch",
        "run_shell",
        "run_process",
        "observe_jobs",
        "stop_job",
        "list_jobs",
        "fence_execution_requests",
        "review_changes",
        "read_workspace_changes",
        "read_git_log",
        "read_git_blob",
        "read_git_refs",
        "list_projects",
        "register_project",
        "unregister_project",
        "unregister_projects",
        "create_project",
        "resolve_workspace",
        "list_runners",
        "get_runtime_status",
        "read_tool_manifest",
        "check_runner_config",
        "reload_runner_config",
        "check_workspace_hygiene",
        "delete_project_files",
        "restore_git_paths",
        "discard_untracked",
    ];
    for name in expected {
        assert!(
            names.iter().any(|candidate| candidate == name),
            "missing {name}"
        );
    }
    assert_eq!(names.len(), expected.len());
    assert!(is_model_hidden_tool_name("read_tool_trace"));

    let specialists = exact_manifest_specialist_tool_specs();
    for hidden in EXACT_MANIFEST_SPECIALIST_TOOL_NAMES {
        assert!(
            specialists.iter().any(|spec| spec.name == *hidden),
            "missing exact-manifest specialist {hidden}"
        );
        assert!(!names.iter().any(|name| name == hidden), "{hidden}");
    }
}

#[test]
fn process_alias_and_shell_login_are_host_visible_without_opening_objects() {
    let schema = input_schema_for_tool("run_process");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["argv"]["type"], "array");
    assert_eq!(
        schema["properties"]["argv"]["maxItems"],
        schema["properties"]["args"]["maxItems"]
    );
    let mut alias = schema["properties"]["argv"].clone();
    let mut canonical = schema["properties"]["args"].clone();
    let description = alias
        .as_object_mut()
        .unwrap()
        .remove("description")
        .unwrap();
    canonical.as_object_mut().unwrap().remove("description");
    assert_eq!(
        alias, canonical,
        "run_process: an alias must retain all canonical bounds"
    );
    assert!(description.as_str().unwrap().contains("mechanical retry"));
    assert!(!description.as_str().unwrap().contains("Compatibility"));
    let mut arguments = json!({"project":"demo", "executable":"git", "argv":["status"]});
    assert!(test_support::validate_schema_instance(&arguments, &schema).is_ok());
    arguments["args"] = json!(["status"]);
    assert!(test_support::validate_schema_instance(&arguments, &schema).is_ok());
    arguments["argz"] = json!(["status"]);
    assert!(test_support::validate_schema_instance(&arguments, &schema).is_err());
    assert!(schema["properties"].get("arguments").is_none());

    let shell = input_schema_for_tool("run_shell");
    assert_eq!(shell["properties"]["login"]["type"], "boolean");
}
