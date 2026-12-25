use schemars::JsonSchema;
use serde_json::{json, Map, Value};

use webcodex_core::runtime_contract::{
    ContinuationCarrier, ContinuationKind, GeneratedFollowUpKind, CONTINUATION_CARRIER_VALUES,
    CONTINUATION_KIND_VALUES, GENERATED_FOLLOW_UP_KIND_VALUES, RECOVERY_KIND_VALUES,
};
use webcodex_core::workflow_session_contract::{
    SESSION_INBOX_ACK_REQUIRED_ATTENTION_INSTRUCTION, SESSION_INBOX_ACK_REQUIRED_ATTENTION_REASON,
};

use crate::schema_generation::typed_host_schema;

fn cargo_diagnostic_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "severity": { "type": "string", "enum": ["error", "warning", "unknown"] },
            "code": { "type": "string", "maxLength": 64 },
            "file": { "type": "string", "maxLength": 512 },
            "line": { "type": "integer", "minimum": 1 },
            "column": { "type": "integer", "minimum": 1 },
            "message": { "type": "string", "maxLength": 240 }
        },
        "required": ["severity", "message"]
    })
}

pub(super) fn failed_test_detail_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "name": { "type": "string", "maxLength": 240 },
            "failure_kind": { "type": "string", "enum": ["assertion", "panic", "unknown"] },
            "file": { "anyOf": [{"type": "string", "maxLength": 512}, {"type": "null"}] },
            "line": { "anyOf": [{"type": "integer", "minimum": 1}, {"type": "null"}] },
            "column": { "anyOf": [{"type": "integer", "minimum": 1}, {"type": "null"}] }
        },
        "required": ["name", "failure_kind", "file", "line", "column"]
    })
}

pub(super) fn validation_source_state_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Never certifies current source, regardless of execution outcome. Uncrossed covers only canonical potential mutation dispatches in one live Control Project epoch, not external/process writes or an immutable snapshot.",
        "properties": {
            "freshness": {"type": "string", "enum": ["unproven", "stale"]},
            "observed_mutation_fence": {"type": "string", "enum": ["uncrossed", "crossed", "unknown"]},
            "start_fence": {
                "type": "object", "additionalProperties": false,
                "properties": {
                    "epoch": {"type": "string", "pattern": "^[0-9a-fA-F]{32}$", "maxLength": 32},
                    "generation": {"type": "integer", "minimum": 0, "maximum": webcodex_core::validation_source::MAX_SOURCE_GENERATION},
                    "quiescent": {"type": "boolean"}
                },
                "required": ["epoch", "generation", "quiescent"]
            }
        },
        "required": ["freshness", "observed_mutation_fence"]
    })
}

pub fn schema_type(kind: &str, description: &str) -> Value {
    json!({
        "type": kind,
        "description": description,
    })
}

pub fn nullable_schema(kind: &str, description: &str) -> Value {
    json!({
        "anyOf": [
            { "type": kind },
            { "type": "null" }
        ],
        "description": description,
    })
}

pub fn continuation_semantics_schema(
    kind: ContinuationKind,
    carrier: ContinuationCarrier,
    description: &str,
) -> Value {
    debug_assert!(CONTINUATION_KIND_VALUES.contains(&kind.as_str()));
    debug_assert!(CONTINUATION_CARRIER_VALUES.contains(&carrier.as_str()));
    json!({
        "type": "object",
        "description": description,
        "additionalProperties": false,
        "properties": {
            "kind": {"type": "string", "const": kind.as_str()},
            "carrier": {"type": "string", "const": carrier.as_str()}
        },
        "required": ["kind", "carrier"]
    })
}

/// Schema for an advisory parser-ready next tool call. The shape never grants
/// authority or executes the tool. follow_up_kind is intentionally first-class
/// because it changes whether a Host may continue mechanically without a new
/// model decision. Domain schemas remain responsible for bounded arguments.
pub fn suggested_tool_call_schema(
    follow_up_kind: GeneratedFollowUpKind,
    tool: &'static str,
    arguments: Value,
    description: &str,
) -> Value {
    debug_assert!(GENERATED_FOLLOW_UP_KIND_VALUES.contains(&follow_up_kind.as_str()));
    json!({
        "type": "object",
        "description": description,
        "additionalProperties": false,
        "properties": {
            "follow_up_kind": {"type": "string", "const": follow_up_kind.as_str()},
            "tool": {"type": "string", "const": tool},
            "arguments": arguments
        },
        "required": ["follow_up_kind", "tool", "arguments"]
    })
}

/// Recognize the canonical schema shape for one parser-ready SuggestedToolCall.
///
/// This is intentionally structural rather than a model-visible marker keyword:
/// adapters use it to project only formally declared action edges and never scan
/// arbitrary tool output for user/plugin objects that happen to contain tool
/// and arguments keys.
pub fn suggested_tool_call_schema_target(schema: &Value) -> Option<&str> {
    if schema.get("type").and_then(Value::as_str) != Some("object")
        || schema.get("additionalProperties").and_then(Value::as_bool) != Some(false)
    {
        return None;
    }
    let properties = schema.get("properties")?.as_object()?;
    if properties.len() != 3
        || !properties.contains_key("follow_up_kind")
        || !properties.contains_key("tool")
        || !properties.contains_key("arguments")
    {
        return None;
    }
    let required = schema.get("required")?.as_array()?;
    if required.len() != 3
        || !required
            .iter()
            .any(|field| field.as_str() == Some("follow_up_kind"))
        || !required.iter().any(|field| field.as_str() == Some("tool"))
        || !required
            .iter()
            .any(|field| field.as_str() == Some("arguments"))
    {
        return None;
    }
    let follow_up_kind = properties.get("follow_up_kind")?;
    if follow_up_kind.get("type").and_then(Value::as_str) != Some("string")
        || !GENERATED_FOLLOW_UP_KIND_VALUES.contains(&follow_up_kind.get("const")?.as_str()?)
    {
        return None;
    }
    let tool = properties.get("tool")?;
    if tool.get("type").and_then(Value::as_str) != Some("string") {
        return None;
    }
    tool.get("const").and_then(Value::as_str)
}
pub fn job_activity_schema() -> Value {
    let mut schema =
        typed_host_schema::<Option<webcodex_core::runner_protocol::ShellJobActivity>>();
    schema["description"] = json!("Runner-owned bounded current activity for an active Job. Observation only: it never replaces canonical status, proves completion, or grants retry/continuation authority. null means unavailable, terminal, or temporarily untrusted during recovery.");
    schema
}

pub fn observe_job_continuation_schema() -> Value {
    suggested_tool_call_schema(
        GeneratedFollowUpKind::FallbackRecovery,
        "observe_jobs",
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "page": {"type":"boolean"},
                            "job_id": {"type": "string", "minLength": 1},
                            "after_observation_token": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": webcodex_core::job_observation::MAX_JOB_OBSERVATION_TOKEN_LEN
                            }
                        },
                        "required": ["job_id"]
                    }
                },
                "tail_lines": {"type":"integer", "minimum":1},
                "wait_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": webcodex_core::runtime_contract::MAX_JOB_OBSERVATION_WAIT_SECS
                },
                "wake_on": {"type": "string", "const": "terminal"}
            },
            "required": ["items"]
        }),
        "Bounded next-call hint for observing the exact already-started Job. Advisory only: it grants no authority, is not a retry token, and never starts background polling.",
    )
}

pub fn array_schema(items: Value, description: &str) -> Value {
    json!({
        "type": "array",
        "items": items,
        "description": description,
    })
}

pub fn open_object_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "additionalProperties": true,
    })
}

pub fn authority_profile_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "additionalProperties": false,
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["trusted_agent", "restricted", "invalid"],
                "description": "Canonical authority mode. trusted_agent auto-authorizes consequential tools after hard safety checks; restricted requires human authorization; invalid means the configuration failed to resolve (fail closed)."
            },
            "source": {
                "type": "string",
                "description": "Where the resolved mode came from (default, env:WEBCODEX_AUTHORITY_MODE, rejected_legacy_env:WEBCODEX_PERMISSION_MODE)."
            },
            "project_write": {
                "type": "boolean",
                "description": "Project file writes execute without human approval."
            },
            "shell": {
                "type": "boolean",
                "description": "Shell and async jobs execute without human approval."
            },
            "git": {
                "type": "boolean",
                "description": "Project git operations execute without human approval."
            },
            "network": {
                "type": "boolean",
                "description": "Network-using project commands execute without human approval."
            },
            "package_install": {
                "type": "boolean",
                "description": "Dependency installation executes without human approval."
            },
            "service_control": {
                "type": "boolean",
                "description": "Local service control executes without human approval."
            },
            "release": {
                "type": "string",
                "enum": ["user_task_scoped", "human_approval"],
                "description": "External release actions: user_task_scoped executes when the user task explicitly includes the action and target; human_approval requires an operator decision."
            },
            "human_approval_required": {
                "type": "boolean",
                "description": "True when consequential tools require a human authorization step."
            }
        },
        "required": [
            "mode",
            "source",
            "project_write",
            "shell",
            "git",
            "network",
            "package_install",
            "service_control",
            "release",
            "human_approval_required"
        ]
    })
}

pub(super) fn permission_decision_schema() -> Value {
    open_object_schema("Permission decision metadata for high-risk tools after hard safety checks pass. Never includes stdout, stderr, env, tokens, secrets, or raw input content.")
}

pub fn search_context_line_schema() -> Value {
    json!({
        "type": "object",
        "description": "A context line adjacent to a search match.",
        "properties": {
            "line": {
                "type": "integer",
                "description": "1-based line number."
            },
            "text": {
                "type": "string",
                "description": "Line text."
            }
        },
        "required": ["line", "text"],
        "additionalProperties": true
    })
}

pub fn search_match_schema() -> Value {
    let context_lines = array_schema(search_context_line_schema(), "Context lines.");
    let read_hint = json!({
        "type": "object",
        "description": "Ready-to-use bounded expansion range around this match. Reuse the outer match path and the same project; canonical results also repeat path here, while sparse model-facing results omit that duplicate path. This hint performs no read and contains no additional file content.",
        "properties": {
            "path": {
                "type": "string",
                "description": "Same trusted project-relative file path as the match; omitted from sparse model-facing results when identical to the outer match path."
            },
            "start_line": {
                "type": "integer",
                "minimum": 1,
                "description": "Deterministic 1-based expansion start, up to 20 lines before the match."
            },
            "limit": {
                "type": "integer",
                "const": 80,
                "description": "Deterministic bounded line count for read_files expansion."
            }
        },
        "required": ["start_line", "limit"],
        "additionalProperties": false
    });
    json!({
        "type": "object",
        "description": "Search match with path, 1-based line, preview, optional requested context lines, and deterministic search-to-read continuation metadata. Canonical results include both context arrays even when empty; sparse model-facing results omit empty arrays only.",
        "properties": {
            "path": {
                "type": "string",
                "description": "Project-relative file path."
            },
            "line": {
                "type": "integer",
                "description": "1-based match line number."
            },
            "preview": {
                "type": "string",
                "description": "Matched line preview."
            },
            "context_before": context_lines.clone(),
            "context_after": context_lines,
            "read_hint": read_hint,
        },
        "required": ["path", "line", "preview", "read_hint"],
        "additionalProperties": true
    })
}

pub(super) fn session_hint_schema() -> Value {
    json!({
        "type": "object",
        "description": "Optional lightweight hint that the recorder session has open guidance, question, todo, or risk messages. Counts only; never includes message text.",
        "properties": {
            "has_open_messages": {
                "type": "boolean",
                "description": "True when any counted open Session message exists or an otherwise uncounted open message requires acknowledgement."
            },
            "open_counts": {
                "type": "object",
                "description": "Open message counts by counted kind.",
                "properties": {
                    "guidance": { "type": "integer", "minimum": 0 },
                    "question": { "type": "integer", "minimum": 0 },
                    "todo": { "type": "integer", "minimum": 0 },
                    "risk": { "type": "integer", "minimum": 0 }
                },
                "required": ["guidance", "question", "todo", "risk"],
                "additionalProperties": false
            },
            "highest_priority": {
                "type": "string",
                "enum": ["low", "normal", "high"],
                "description": "Highest priority among counted open messages."
            },
            "attention_required": {
                "type": "boolean",
                "const": true,
                "description": "Counts-only fallback marker for an open Session message requiring model-context acknowledgement; may be omitted when the same response already fully projects or ACK-suppresses the required message set."
            },
            "attention_reason": {
                "type": "string",
                "enum": [SESSION_INBOX_ACK_REQUIRED_ATTENTION_REASON],
                "description": "Stable reason for the strong counts-only attention fallback; omitted for ordinary hints and when the same response already fully covers the ACK-required message set."
            },
            "attention_instruction": {
                "type": "string",
                "enum": [SESSION_INBOX_ACK_REQUIRED_ATTENTION_INSTRUCTION],
                "description": "Short fixed counts-only fallback instruction; never contains Session message body text and may be omitted when session_attention already fully covers the ACK-required message set."
            },
            "suggested_next_tool": {
                "type": "string",
                "enum": ["read_session_discussion_summary"],
                "description": "Tool to call when the model needs the bounded message details."
            }
        },
        "required": [
            "has_open_messages",
            "open_counts",
            "highest_priority",
            "suggested_next_tool"
        ],
        "additionalProperties": false
    })
}

pub fn recovery_kind_schema() -> Value {
    json!({
        "type": "string",
        "enum": RECOVERY_KIND_VALUES,
        "description": "Closed model-facing class of the next safe recovery action. retry_same means exact idempotent replay only; outcome_unknown is never ordinary retry authority."
    })
}

fn cargo_test_diagnostics_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "properties": {
            "available": schema_type(
                "boolean",
                "True when a test result summary or at least one safe failed test name was parsed.",
            ),
            "parser": {
                "type": "string",
                "enum": ["structured_validation_parser"],
                "description": "Stable structured validation parser v3 identifier."
            },
            "reason": nullable_schema(
                "string",
                "Why diagnostics are unavailable, when available is false.",
            ),
            "diagnostic_count": nullable_schema(
                "integer",
                "Prefer test_summary.failed; otherwise the number of safely captured failed test names.",
            ),
            "diagnostics": {
                "type": "array",
                "maxItems": 20,
                "items": cargo_diagnostic_schema(),
                "description": "Bounded sorted, deduplicated compiler diagnostics when the validation parser provides them."
            },
            "returned_diagnostic_count": {
                "type": "integer",
                "minimum": 0,
                "maximum": 20
            },
            "diagnostics_truncated": schema_type(
                "boolean",
                "True when the diagnostic list or captured validation excerpt is incomplete.",
            ),
            "invalid_diagnostics_omitted": {
                "type": "integer",
                "minimum": 0,
                "description": "Diagnostic headers omitted because they could not be represented safely."
            },
            "test_summary": {
                "type": "object",
                "description": "Aggregated structured test result summary counts from bounded validation evidence.",
                "properties": {
                    "passed": nullable_schema("integer", "Aggregated passed test count."),
                    "failed": nullable_schema("integer", "Aggregated failed test count."),
                    "ignored": nullable_schema("integer", "Aggregated ignored test count."),
                },
                "additionalProperties": false,
            },
            "failed_test_details": {
                "type": "array",
                "maxItems": 20,
                "items": failed_test_detail_schema(),
                "description": "Up to 20 unique failed-test details in deterministic first-seen order. Conservative assertion, panic, or unknown evidence without payload bodies."
            },
            "failed_test_details_truncated": schema_type(
                "boolean",
                "True when more than 20 unique safe names were seen, or the bounded excerpt was truncated and the aggregated summary failed count exceeds captured details.",
            ),
            "truncated": schema_type(
                "boolean",
                "Whether the parsed stdout_tail and/or stderr_tail input was truncated.",
            ),
        },
        "additionalProperties": false,
    })
}

fn passive_failure_diagnostics_schema() -> Value {
    use webcodex_core::validation_evidence::{PASSIVE_MAX_DIAGNOSTICS, PASSIVE_MAX_FAILED_TESTS};
    let mut schema = cargo_test_diagnostics_schema(
        "Safe parser evidence, at most 8 KiB. For missing/truncated evidence use observe_jobs.",
    );
    let fields = schema["properties"].as_object_mut().unwrap();
    for field in [
        "parser",
        "reason",
        "invalid_diagnostics_omitted",
        "truncated",
    ] {
        fields.remove(field);
    }
    fields.get_mut("diagnostics").unwrap()["maxItems"] = json!(PASSIVE_MAX_DIAGNOSTICS);
    fields.get_mut("returned_diagnostic_count").unwrap()["maximum"] =
        json!(PASSIVE_MAX_DIAGNOSTICS);
    fields.get_mut("failed_test_details").unwrap()["maxItems"] = json!(PASSIVE_MAX_FAILED_TESTS);
    // The generic decoration appears on many schemas; retain selection/bounds
    // in one description instead of repeating full explicit-observation prose.
    for field in fields.values_mut() {
        if let Some(object) = field.as_object_mut() {
            object.remove("description");
        }
    }
    // Count names already express these facts; do not repeat them in each
    // embedded passive schema alongside the explicit-observation descriptions.
    if let Some(counts) = fields.get_mut("test_summary").unwrap()["properties"].as_object_mut() {
        for count in counts.values_mut() {
            count.as_object_mut().unwrap().remove("description");
        }
    }
    schema["required"] = json!([
        "available",
        "diagnostics",
        "returned_diagnostic_count",
        "diagnostics_truncated",
        "failed_test_details",
        "failed_test_details_truncated"
    ]);
    schema
}

pub(super) fn passive_job_attention_schema() -> Value {
    let details = suggested_tool_call_schema(
        GeneratedFollowUpKind::FallbackRecovery,
        "observe_jobs",
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "job_id": {"type": "string", "minLength": 1, "maxLength": 128}
                        },
                        "required": ["job_id"]
                    }
                }
            },
            "required": ["items"]
        }),
        "Read bounded details of this Job only if passive evidence is insufficient.",
    );
    let validation = json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Historical validation proof; source_state independently describes the mutation fence.",
        "properties": {
            "tool": {"type": "string", "maxLength": 64},
            "kind": {"type": "string", "enum": ["format", "check", "lint", "test", "validation", "build", "release"]},
            "state": {"type": "string", "enum": ["pending", "running", "completed", "timed_out", "cancelled", "lost"]},
            "passed": nullable_schema("boolean", "Authoritative validation verdict; null is unproven."),
            "tests_detected": nullable_schema("boolean", "Tests detected by authoritative evidence."),
            "tests_run_count": nullable_schema("integer", "Proven executed-test count, else null."),
            "zero_tests_run": nullable_schema("boolean", "Whether zero tests ran; null if unproven."),
            "test_count_assertion": cargo_test_count_assertion_schema(),
            "require_tests": {"type": "boolean"},
            "no_run": {"type": "boolean"},
            "validation_target_id": {"type": "string", "maxLength": 256},
            "source_state": validation_source_state_schema(),
            "diagnostics": passive_failure_diagnostics_schema()
        },
        "required": ["kind", "source_state"]
    });
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Changed Jobs in the exact authenticated Window/Project/Workflow Session. Passive only: never starts, retries, waits or polls.",
        "properties": {
            "items": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "job_id": {"type": "string", "minLength": 1, "maxLength": 128},
                        "tool": {"type": "string", "maxLength": 64},
                        "status": {"type": "string", "maxLength": 64},
                        "state": {"type": "string", "enum": ["active", "terminal"]},
                        "recovery_state": {"type": "string", "maxLength": 64},
                        "recovery_reason_code": {"type": "string", "maxLength": 128},
                        "outcome": {"type": "string", "enum": ["passed", "failed", "timed_out", "cancelled"], "description": "Terminal execution outcome. Without state/status, any validation also passed; source_state never certifies current source."},
                        "exit_code": nullable_schema("integer", "Known terminal exit code, else null."),
                        "command_ok": nullable_schema("boolean", "Process success only; see validation for proof."),
                        "validation": validation,
                        "details": details
                    },
                    "required": ["job_id", "tool"],
                    "oneOf": [
                        {
                            "required": ["status", "state"],
                            "properties": {"validation": {"required": ["tool", "state", "passed"]}}
                        },
                        {
                            "required": ["outcome"],
                            "properties": {
                                "outcome": {"const": "passed"},
                                "status": {"enum": []}, "state": {"enum": []},
                                "exit_code": {"enum": []}, "command_ok": {"enum": []}, "details": {"enum": []},
                                "recovery_state": {"enum": []}, "recovery_reason_code": {"enum": []},
                                "validation": {
                                    "properties": {
                                        "state": {"enum": []}, "passed": {"enum": []}, "diagnostics": {"enum": []},
                                        "source_state": {
                                            "properties": {
                                                "freshness": {"const": "unproven"},
                                                "observed_mutation_fence": {"const": "uncrossed"}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    ]
                }
            }
        },
        "required": ["items"]
    })
}

fn add_optional_output_property(schema: &mut Value, name: &str, property_schema: &Value) {
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        properties
            .entry(name.to_string())
            .or_insert_with(|| property_schema.clone());
    } else if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
        let mut properties = Map::new();
        properties.insert(name.to_string(), property_schema.clone());
        schema["properties"] = Value::Object(properties);
    }
    for keyword in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get_mut(keyword).and_then(Value::as_array_mut) {
            for branch in branches {
                add_optional_output_property(branch, name, property_schema);
            }
        }
    }
    for keyword in ["then", "else"] {
        if let Some(branch) = schema.get_mut(keyword) {
            add_optional_output_property(branch, name, property_schema);
        }
    }
}

pub(super) fn add_passive_job_attention_to_envelope(schema: &mut Value) {
    let attention = passive_job_attention_schema();
    add_passive_job_attention_to_envelope_with_schema(schema, &attention);
}

fn add_passive_job_attention_to_envelope_with_schema(schema: &mut Value, attention: &Value) {
    if let Some(output) = schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
        .and_then(|properties| properties.get_mut("output"))
    {
        add_optional_output_property(output, "job_attention", attention);
    }
    for keyword in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get_mut(keyword).and_then(Value::as_array_mut) {
            for branch in branches {
                add_passive_job_attention_to_envelope_with_schema(branch, attention);
            }
        }
    }
    for keyword in ["then", "else"] {
        if let Some(branch) = schema.get_mut(keyword) {
            add_passive_job_attention_to_envelope_with_schema(branch, attention);
        }
    }
}

pub fn wrapped_output_schema(output_properties: Vec<(&str, Value)>) -> Value {
    let properties = output_properties
        .into_iter()
        .map(|(name, schema)| (name.to_string(), schema))
        .collect::<Map<_, _>>();
    wrapped_output_schema_from_properties(properties)
}

/// Build the existing sparse ToolResult envelope from a canonical typed payload.
///
/// The DTO owns property names, nested shapes, enums, and structural bounds. Its
/// `required` list is intentionally not lifted into `ToolResult.output`: runtime
/// failures/not-started/outcome-unknown projections remain sparse, and generic
/// runtime decorations remain legal. Overrides are reserved for explicit model
/// projection boundaries such as intentionally-open nested LSP payloads.
pub fn wrapped_typed_output_schema<T: JsonSchema>(overrides: Vec<(&str, Value)>) -> Value {
    let schema = typed_host_schema::<T>();
    let mut properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .expect("typed output payload JsonSchema must be an object");
    for (name, replacement) in overrides {
        assert!(
            properties.contains_key(name),
            "typed output payload has no property {name}"
        );
        properties.insert(name.to_string(), replacement);
    }
    wrapped_output_schema_from_properties(properties)
}

fn wrapped_output_schema_from_properties(mut properties: Map<String, Value>) -> Value {
    properties.extend([
        (
            "trace_ref".to_string(),
            schema_type(
                "string",
                "Opaque operator diagnostic reference emitted only on eligible failed calls while full tracing is enabled. Read with read_tool_trace; on Adaptive Runtime invoke that target through call_runtime_tool. Never a native path.",
            ),
        ),
        ("session_hint".to_string(), session_hint_schema()),
        ("permission".to_string(), permission_decision_schema()),
        ("recovery_kind".to_string(), recovery_kind_schema()),
    ]);
    json!({
        "type": "object",
        "properties": {
            "success": { "type": "boolean" },
            "output": {
                "type": "object",
                "properties": properties,
                "additionalProperties": true
            },
            "error": {
                "anyOf": [
                    { "type": "string" },
                    { "type": "null" }
                ]
            }
        },
        "required": ["success"],
        "additionalProperties": true,
        "allOf": [
            {
                "if": {
                    "properties": {"success": {"const": true}},
                    "required": ["success"]
                },
                "then": {
                    "properties": {
                        "output": {
                            "properties": {
                                "recovery_kind": {
                                    "type": "null",
                                    "const": "__forbidden_on_success__"
                                }
                            }
                        }
                    }
                }
            }
        ]
    })
}

pub fn default_output_schema() -> Value {
    wrapped_output_schema(vec![])
}

pub fn cargo_test_count_assertion_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "minimum_tests": {
                "type": "integer",
                "minimum": 1,
                "maximum": webcodex_core::runner_protocol::CARGO_TEST_MIN_TESTS_MAX,
                "description": "Caller minimum combining require_tests and min_tests."
            },
            "actual_tests_run": {
                "anyOf": [
                    {"type": "integer", "minimum": 0},
                    {"type": "null"}
                ],
                "description": "Proven executed count; null if complete count evidence is unavailable."
            },
            "status": {
                "type": "string",
                "enum": ["passed", "failed", "unproven"]
            },
            "reason_code": {
                "type": "string",
                "enum": ["minimum_satisfied", "minimum_not_met", "test_count_unproven"]
            },
            "evidence_reason_code": {
                "type": "string",
                "enum": ["complete_summary", "output_truncated", "partial_harness_summary", "no_complete_summary", "incomplete_stream"],
                "description": "Why count evidence is proven/unavailable; diagnostic only, never changes the verdict."
            }
        },
        "required": ["minimum_tests", "actual_tests_run", "status", "reason_code", "evidence_reason_code"]
    })
}
