use super::*;

#[test]
fn registered_tool_string_length_bounds_are_not_inverted() {
    fn visit(value: &serde_json::Value, path: &str) {
        match value {
            serde_json::Value::Object(object) => {
                if let (Some(minimum), Some(maximum)) = (
                    object.get("minLength").and_then(|value| value.as_u64()),
                    object.get("maxLength").and_then(|value| value.as_u64()),
                ) {
                    assert!(
                        minimum <= maximum,
                        "{path}: minLength {minimum} > maxLength {maximum}"
                    );
                }
                for (key, child) in object {
                    visit(child, &format!("{path}/{key}"));
                }
            }
            serde_json::Value::Array(values) => {
                for (index, child) in values.iter().enumerate() {
                    visit(child, &format!("{path}/{index}"));
                }
            }
            _ => {}
        }
    }

    for spec in registered_tool_specs() {
        visit(&spec.input_schema, &format!("{}/input", spec.name));
        visit(&spec.output_schema, &format!("{}/output", spec.name));
    }
}
