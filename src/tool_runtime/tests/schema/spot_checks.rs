use super::*;

#[test]
fn tool_specs_git_log_schema() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "read_git_log");
    let required = required_fields(spec);
    assert_eq!(required, vec!["project".to_string()]);
    let props = spec.input_schema["properties"].as_object().unwrap();
    assert_schema_fields!(
        props,
        "read_git_log input schema",
        present: ["project", "head_commit", "limit", "skip", "session_id"]
    );
    let output_props = spec.output_schema["properties"]["output"]["properties"]
        .as_object()
        .unwrap();
    assert_schema_fields!(
        output_props,
        "read_git_log output schema",
        present: [
            "project",
            "head_commit",
            "limit",
            "skip",
            "count",
            "truncated",
            "next_skip",
            "commits",
            "suggested_call"
        ]
    );
    assert!(
        spec.description.chars().count() <= crate::tool_runtime::MODEL_TOOL_DESCRIPTION_MAX_CHARS
    );
}

#[test]
fn tool_specs_show_changes_schema() {
    let specs = registered_tool_specs();
    let spec = spec_named(&specs, "read_workspace_changes");
    let required = required_fields(spec);
    assert_eq!(required, vec!["project".to_string()]);
    let props = spec.input_schema["properties"].as_object().unwrap();
    assert_schema_fields!(
        props,
        "read_workspace_changes input schema",
        present: [
            "project",
            "session_id",
            "include_diff",
            "max_hunks",
            "max_hunk_lines",
            "session_event_limit",
        ]
    );
    let output_props = spec.output_schema["properties"]["output"]["properties"]
        .as_object()
        .unwrap();
    assert_schema_fields!(
        output_props,
        "read_workspace_changes output schema",
        present: [
            "project",
            "branch",
            "head",
            "clean",
            "counts",
            "files",
            "diff_stat",
            "untracked_previews",
            "untracked_previews_truncated",
            "warnings",
            "suggested_next_actions",
            "session",
        ]
    );
    assert!(
        spec.description.chars().count() <= crate::tool_runtime::MODEL_TOOL_DESCRIPTION_MAX_CHARS
    );
}

fn schema_tree_requires_field(schema: &serde_json::Value, field: &str) -> bool {
    match schema {
        serde_json::Value::Object(object) => {
            object.get("required").is_some_and(|required| {
                required
                    .as_array()
                    .is_some_and(|required| required.iter().any(|name| name == field))
            }) || object
                .values()
                .any(|value| schema_tree_requires_field(value, field))
        }
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| schema_tree_requires_field(value, field)),
        _ => false,
    }
}

#[test]
fn job_inventory_activity_is_sparse_but_observation_activity_is_required() {
    let specs = registered_tool_specs();
    let list = spec_named(&specs, "list_jobs");
    let summary = &list.output_schema["properties"]["output"]["properties"]["jobs"]["items"];
    assert!(!summary["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "activity"));
    assert!(summary["properties"]["activity"].is_object());
    assert_eq!(summary["properties"]["command_summary"]["type"], "string");

    let observe = spec_named(&specs, "observe_jobs");
    assert!(
        schema_tree_requires_field(&observe.output_schema, "activity"),
        "detailed Job observation must retain required activity"
    );

    let observe = spec_named(&specs, "observe_jobs");
    let observation = &observe.output_schema["properties"]["output"]["anyOf"][0]["properties"]
        ["items"]["items"]["properties"]["output"]["anyOf"][0];
    assert!(observation["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "activity"));
}

#[test]
fn tool_specs_schema_spot_checks() {
    let cases: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        ("delete_project_files", vec!["project", "paths"], vec![]),
        ("restore_git_paths", vec!["project", "paths"], vec![]),
        ("discard_untracked", vec!["project", "paths"], vec![]),
        (
            "read_project_overview",
            vec!["project"],
            vec!["path", "max_depth", "limit"],
        ),
        ("list_project_files", vec!["project"], vec!["path", "limit"]),
        (
            "read_files",
            vec!["project", "items"],
            vec!["with_line_numbers"],
        ),
        (
            "search_project_texts",
            vec!["project", "queries"],
            vec!["max_result_bytes"],
        ),
        ("list_jobs", vec![], vec![]),
        (
            "stop_job",
            vec!["project", "job_id"],
            vec!["confirm", "session_id"],
        ),
    ];
    let specs = registered_tool_specs();
    for (name, expected_required, expected_forbidden) in &cases {
        let spec = spec_named(&specs, name);
        let required = required_fields(spec);
        let mut expected_sorted: Vec<String> =
            expected_required.iter().map(|s| s.to_string()).collect();
        expected_sorted.sort();
        let mut actual_sorted = required.clone();
        actual_sorted.sort();
        assert_eq!(actual_sorted, expected_sorted, "{name}: required fields mismatch (expected exactly {expected_sorted:?}, got {required:?})");
        for field in expected_forbidden {
            assert!(
                !required.contains(&field.to_string()),
                "{name}: field '{field}' should not be required"
            );
        }
        assert!(
            spec.description.chars().count()
                <= crate::tool_runtime::MODEL_TOOL_DESCRIPTION_MAX_CHARS,
            "{name}: description too long"
        );
    }

    for (name, expected_required, expected_optional) in [(
        "apply_patch",
        vec!["project", "patch"],
        vec!["dry_run", "matching_mode", "session_id"],
    )] {
        let spec = spec_named(&specs, name);
        let required = required_fields(spec);
        assert_eq!(
            required
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            expected_required
                .into_iter()
                .map(str::to_string)
                .collect::<std::collections::BTreeSet<_>>()
        );
        let properties = spec.input_schema["properties"].as_object().unwrap();
        for field in expected_optional {
            assert!(
                properties.contains_key(field),
                "{name}: missing optional field {field}"
            );
        }
    }

    let spec = spec_named(&specs, "search_project_texts");
    let props = spec.input_schema["properties"].as_object().unwrap();
    assert!(props.contains_key("queries"));
    assert!(props.contains_key("max_result_bytes"));

    let spec = spec_named(&specs, "read_files");
    let props = spec.input_schema["properties"].as_object().unwrap();
    assert!(props.contains_key("items"));
    assert!(props.contains_key("with_line_numbers"));
}
