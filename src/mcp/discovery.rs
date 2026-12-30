//! Compact MCP selection copy, applied only to owned tools/list projections.
//! Exact manifests and canonical ToolSpecs retain the operational contract.

use serde_json::Value;

// MCP discovery targets, independent of execution semantics. Keep
// purpose, the nearest selection boundary, and essential continuation guidance.
pub(super) const TOOL_DESCRIPTION_MAX_CHARS: usize = 420;
pub(super) const INPUT_DESCRIPTION_MAX_CHARS: usize = 180;

pub(super) fn compact_tool(tool: &mut Value) {
    let name = tool["name"].as_str().unwrap_or_default().to_string();
    if let Some(description) = tool["description"].as_str() {
        let selection = match name.as_str() {
            "call_runtime_tool" => "Call one admitted runtime tool with exact arguments; read_tool_manifest supplies its contract and allowed route. Individually reviewed tools cannot use this gateway, even if unloaded or refused by the Host. Ordinary fallback retains target validation and authority checks.",
            "edit_project_files" => "Edit Project-relative or in-root absolute paths; one change per file. Default edit/replace_exact. Unique exact replace/delete can omit revision; write/delete/rename and positional/bulk edits need expected_read_revision from read_files. Supplied revisions reject stale content. Batch preflight; sandbox rechecks source. Ambiguity fails closed. Stale: read_files recovery. Unknown effects: inspect before writing.",
            _ => description,
        };
        tool["description"] =
            Value::String(bound_description(selection, TOOL_DESCRIPTION_MAX_CHARS));
    }
    if let Some(schema) = tool.get_mut("inputSchema") {
        compact_input_descriptions(schema);
        if name == "edit_project_files" {
            compact_primary_editor_schema(schema);
        }
        if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            for (field, property) in properties {
                if let (Some(description), Some(Value::String(copy))) = (
                    common_input_description(&name, field),
                    property.get_mut("description"),
                ) {
                    *copy = description.to_string();
                }
            }
        }
        if let Some(envelope) = schema.pointer_mut("/properties/_wc") {
            strip_wrapper_descriptions(envelope);
            envelope["description"] = Value::String(
                "Optional invocation sidecars; omit when unused. Never grants authority.".into(),
            );
        }
    }
}

fn compact_primary_editor_schema(schema: &mut Value) {
    // `tools/list` is only the model-selection copy. The direct editor already
    // carries one bounded top-level purpose, while the discriminated `changes`
    // variants repeat explanatory prose across edit/create/delete/rename and
    // nested exact/range edit forms. Keep every structural constraint, bound,
    // required field and discriminator, but omit that duplicated nested copy.
    // Canonical/full discovery and ToolRuntime parsing retain the exact schema.
    if let Some(changes) = schema.pointer_mut("/properties/changes/items") {
        strip_schema_descriptions(changes);
    }
}

pub(super) fn strip_schema_descriptions(schema: &mut Value) {
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    object.remove("description");
    for keyword in [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "dependencies",
    ] {
        if let Some(children) = object.get_mut(keyword).and_then(Value::as_object_mut) {
            for child in children.values_mut() {
                strip_schema_descriptions(child);
            }
        }
    }
    for keyword in [
        "items",
        "prefixItems",
        "allOf",
        "anyOf",
        "oneOf",
        "additionalItems",
        "additionalProperties",
        "unevaluatedItems",
        "unevaluatedProperties",
        "propertyNames",
        "contains",
        "not",
        "if",
        "then",
        "else",
    ] {
        if let Some(child) = object.get_mut(keyword) {
            if let Some(children) = child.as_array_mut() {
                for child in children {
                    strip_schema_descriptions(child);
                }
            } else {
                strip_schema_descriptions(child);
            }
        }
    }
}

fn strip_wrapper_descriptions(schema: &mut Value) {
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    object.remove("description");
    if let Some(properties) = object.get_mut("properties").and_then(Value::as_object_mut) {
        for property in properties.values_mut() {
            strip_wrapper_descriptions(property);
        }
    }
    if let Some(items) = object.get_mut("items") {
        strip_wrapper_descriptions(items);
    }
}

fn common_input_description(tool: &str, field: &str) -> Option<&'static str> {
    Some(match (tool, field) {
        ("run_process", "cwd") => {
            "Project-relative cwd; omit, empty or '.' for root."
        }
        ("run_process", "timeout_secs") => {
            "Total runtime seconds; default 60, clamped to 604800 (7 days)."
        }
        ("run_process" | "run_shell", "assertion_name") => {
            "Validation label; reuse after a fix to correlate evidence. Inert unless execution is validation-like."
        }
        _ => return None,
    })
}

fn compact_input_descriptions(schema: &mut Value) {
    // Traverse schema positions only: const/default/enum/examples may contain
    // business data named "description" that must never be rewritten.
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    if let Some(Value::String(description)) = object.get_mut("description") {
        *description = bound_description(description, INPUT_DESCRIPTION_MAX_CHARS);
    }
    for keyword in [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
        "dependencies",
    ] {
        if let Some(children) = object.get_mut(keyword).and_then(Value::as_object_mut) {
            for child in children.values_mut() {
                compact_input_descriptions(child);
            }
        }
    }
    for keyword in [
        "items",
        "prefixItems",
        "allOf",
        "anyOf",
        "oneOf",
        "additionalItems",
        "additionalProperties",
        "unevaluatedItems",
        "unevaluatedProperties",
        "propertyNames",
        "contains",
        "not",
        "if",
        "then",
        "else",
    ] {
        if let Some(child) = object.get_mut(keyword) {
            if let Some(children) = child.as_array_mut() {
                for child in children {
                    compact_input_descriptions(child);
                }
            } else {
                compact_input_descriptions(child);
            }
        }
    }
}

pub(super) fn bound_description(description: &str, max_chars: usize) -> String {
    let description = description.trim();
    if description.chars().count() <= max_chars {
        return description.to_string();
    }
    // Prefer complete sentences; periods in foo.rs, v0.4.0, and context keys
    // are not sentence boundaries. Fall back to a Unicode-safe word prefix.
    let prefix: String = description.chars().take(max_chars - 1).collect();
    if let Some(end) = prefix
        .char_indices()
        .filter_map(|(index, ch)| {
            let end = index + ch.len_utf8();
            (matches!(ch, '.' | '!' | '?')
                && description[end..]
                    .chars()
                    .next()
                    .is_none_or(char::is_whitespace))
            .then_some(end)
        })
        .next_back()
    {
        return prefix[..end].to_string();
    }
    let end = prefix
        .rfind(char::is_whitespace)
        .filter(|index| *index > 0)
        .unwrap_or(prefix.len());
    format!("{}…", prefix[..end].trim_end())
}
