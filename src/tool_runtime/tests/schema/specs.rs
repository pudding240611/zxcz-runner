use super::*;

fn supports_model_facing_validation_assertion(tool_name: &str) -> bool {
    matches!(tool_name, "run_process" | "run_shell")
}

fn supports_model_facing_result_expectation(tool_name: &str) -> bool {
    matches!(tool_name, "run_process" | "run_shell")
}

#[test]
fn tool_specs_input_schema_fields_are_declared_and_safe() {
    for spec in registered_tool_specs() {
        let properties = input_schema_properties(&spec);
        let required = spec.input_schema["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{} input schema required array", spec.name));
        let mut seen_required = BTreeSet::new();

        for field in required {
            let field = field
                .as_str()
                .unwrap_or_else(|| panic!("{} required entries must be strings", spec.name));
            assert!(properties.contains_key(field));
            assert!(seen_required.insert(field));
        }
        assert_schema_property_names_are_safe(&spec.name, &spec.input_schema, "input_schema");
    }
}

#[test]
fn tool_specs_required_fields_match_deserialization() {
    for spec in registered_tool_specs() {
        let required: Vec<String> = spec.input_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect();
        let args = sample_tool_args_for_spec(&spec);
        ToolCall::from_tool_name(&spec.name, args.clone())
            .unwrap_or_else(|error| panic!("tool '{}' minimal args failed: {error}", spec.name));

        for field in &required {
            let mut partial = args.as_object().cloned().unwrap_or_default();
            partial.remove(field);
            let err = ToolCall::from_tool_name(&spec.name, Value::Object(partial))
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "tool '{}' should reject missing required field '{field}'",
                        spec.name
                    )
                });
            assert!(err.contains(field), "{} {field}: {err}", spec.name);
        }
    }
}

#[test]
fn tool_specs_descriptions_fit_model_budget() {
    for spec in registered_tool_specs() {
        assert!(
            spec.description.chars().count()
                <= crate::tool_runtime::MODEL_TOOL_DESCRIPTION_MAX_CHARS,
            "{} description is too long: {} chars (hard budget {})",
            spec.name,
            spec.description.chars().count(),
            crate::tool_runtime::MODEL_TOOL_DESCRIPTION_MAX_CHARS
        );
    }
}

const SENSITIVE_INPUT_FIELD_NAMES: &[&str] = &[
    "token",
    "secret",
    "env",
    "environment",
    "credential",
    "password",
];

fn input_schema_properties(spec: &ToolSpec) -> &serde_json::Map<String, Value> {
    spec.input_schema["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("{} input schema properties object", spec.name))
}

fn assert_schema_property_names_are_safe(tool_name: &str, schema: &Value, path: &str) {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (field, property_schema) in properties {
            assert!(
                !field.is_empty(),
                "{tool_name} {path} property names must be non-empty"
            );
            let provider_local_tool_field = tool_name == "plugin_tool"
                && path == "input_schema"
                && field == TOOL_CALL_TOOL_FIELD;
            assert!(
                field != TOOL_CALL_TOOL_FIELD || provider_local_tool_field,
                "{tool_name} {path}.{field}"
            );
            let lower = field.to_ascii_lowercase();
            assert!(
                !SENSITIVE_INPUT_FIELD_NAMES.contains(&lower.as_str()),
                "{tool_name} {path}.{field}"
            );
            assert!(!field.starts_with("test_"), "{tool_name} {path}.{field}");
            let nested_path = format!("{path}.properties.{field}");
            assert_schema_property_names_are_safe(tool_name, property_schema, &nested_path);
        }
    }

    if let Some(items) = schema.get("items") {
        let nested_path = format!("{path}.items");
        assert_schema_property_names_are_safe(tool_name, items, &nested_path);
    }

    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(schemas) = schema.get(key).and_then(Value::as_array) {
            for (idx, nested) in schemas.iter().enumerate() {
                let nested_path = format!("{path}.{key}[{idx}]");
                assert_schema_property_names_are_safe(tool_name, nested, &nested_path);
            }
        }
    }
}
