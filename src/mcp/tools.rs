use super::response::{mcp_runtime_tool_result, rpc_error, rpc_result};
use super::{scope_forbidden, McpOutcome};
use crate::auth::AuthContext;
pub(super) use crate::model_surface::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME;
use crate::model_surface::{project_tool_result_suggested_calls, SuggestedToolCallRoute};
use crate::tool_request_trace::ToolRequestLifecycle;
use crate::tool_runtime::kernel::{
    ToolCallContext, ToolCallErrorStatus, ToolCallRequest as KernelToolCallRequest,
    ToolInvocationMetadata, ToolProtocolCapabilities, ToolTransport,
};
use crate::tool_runtime::model_ergonomics_telemetry::ModelErgonomicsRecord;
use crate::tool_runtime::{ToolResult, ToolRuntime, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use webcodex_tool_contracts::registry::ToolDescriptor;

mod call;
pub(super) use call::handle_call;
mod invocation;
use invocation::MCP_INVOCATION_ENVELOPE_FIELD;
pub(super) use invocation::{parse_mcp_invocation_envelope, McpInvocationEnvelope};

pub(super) fn filter_descriptors_for_oauth(
    mut specs: Vec<ToolDescriptor>,
    auth: Option<&AuthContext>,
) -> Vec<ToolDescriptor> {
    specs.retain(|spec| {
        crate::tool_runtime::kernel::runtime_tool_scope_allows_discovery(auth, &spec.name)
    });
    specs
}

#[cfg(test)]
pub(crate) fn adaptive_runtime_gateway_input_schema_for_test() -> Value {
    json!({
        "type": "object",
        "properties": {
            "tool": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "description": "Exact admitted runtime tool whose manifest permits gateway execution. Tools requiring individual Host review never allow fallback."
            },
            "arguments": {
                "type": "object",
                "description": "Arguments for the selected runtime tool. Discover its contract before calling when it is not already known.",
                "additionalProperties": true
            }
        },
        "required": ["tool", "arguments"],
        "additionalProperties": false
    })
}

fn mcp_adaptive_runtime_gateway_target_route(
    target: &str,
) -> crate::model_surface::AdaptiveRuntimeGatewayTargetRoute {
    crate::model_surface::adaptive_runtime_gateway_target_route(target)
}

pub(super) fn mcp_suggested_tool_call_route(target: &str) -> SuggestedToolCallRoute {
    if target == ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME {
        return SuggestedToolCallRoute::Unavailable;
    }
    crate::model_surface::suggested_tool_call_route(target, false)
}

fn unwrap_adaptive_runtime_gateway_arguments(arguments: Value) -> Result<(String, Value), String> {
    let mut outer = arguments
        .as_object()
        .cloned()
        .ok_or_else(|| "adaptive runtime gateway arguments must be an object".to_string())?;
    let target = outer
        .remove("tool")
        .and_then(|value| value.as_str().map(str::trim).map(str::to_string))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            "adaptive runtime gateway field 'tool' must be a non-empty string".to_string()
        })?;
    let mut target_arguments = outer.remove("arguments").unwrap_or_else(|| json!({}));
    if target_arguments.is_null() {
        target_arguments = json!({});
    }
    let target_object = target_arguments.as_object_mut().ok_or_else(|| {
        "adaptive runtime gateway field 'arguments' must be an object".to_string()
    })?;
    if target_object.contains_key(MCP_INVOCATION_ENVELOPE_FIELD) {
        return Err(
            "adaptive runtime gateway target 'arguments' must contain canonical business arguments only"
                .to_string(),
        );
    }
    if let Some(key) = outer.keys().next() {
        return Err(format!(
            "unsupported adaptive runtime gateway field '{key}'"
        ));
    }
    Ok((target, target_arguments))
}

fn adaptive_runtime_gateway_unknown_target(target: &str) -> ToolResult {
    ToolResult::err_with_output(
        format!("unknown adaptive runtime tool '{target}'"),
        json!({
            "error_kind": "unknown_tool",
            "execution_state": "not_started",
            "state_changed": false,
            "target_tool": target,
            "recovery_kind": "fix_input"
        }),
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct McpToolCallParams {
    pub(super) name: String,
    #[serde(default)]
    pub(super) arguments: Value,
}

pub(super) fn tool_name_from_params(params: &Value) -> Option<String> {
    let name = params.get("name").and_then(Value::as_str)?;
    if name == ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME {
        return params["arguments"]["tool"]
            .as_str()
            .map(str::to_string)
            .or_else(|| Some(name.to_string()));
    }
    Some(name.to_string())
}

pub(super) fn project_from_tool_call_params(params: &Value) -> Option<String> {
    if params.get("name").and_then(Value::as_str) == Some(ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME) {
        return params["arguments"]["arguments"]["project"]
            .as_str()
            .map(str::to_string);
    }
    params["arguments"]["project"].as_str().map(str::to_string)
}

fn project_mcp_runtime_status_input_schema(input_schema: &mut Value) {
    let Some(compact) = input_schema
        .pointer_mut("/properties/compact")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    compact.insert("default".to_string(), json!(true));
    compact.insert(
        "description".to_string(),
        json!("MCP defaults to sparse status. Set false for full diagnostics; summary_only=true still selects sparse."),
    );
}

fn project_mcp_model_default_input_schema(tool_name: &str, input_schema: &mut Value) {
    match tool_name {
        "get_runtime_status" => project_mcp_runtime_status_input_schema(input_schema),
        "list_projects" => {
            if let Some(summary) = input_schema
                .pointer_mut("/properties/summary_only")
                .and_then(Value::as_object_mut)
            {
                summary.insert("default".to_string(), json!(true));
                summary.insert("description".to_string(), json!("MCP defaults to a Project identity/path/state summary. Set false for revision, shell, policy and smoke capabilities."));
            }
        }
        "observe_jobs" => {
            if let Some(summary) = input_schema
                .pointer_mut("/properties/summary_only")
                .and_then(Value::as_object_mut)
            {
                summary.insert("default".to_string(), json!(true));
                summary.insert("description".to_string(), json!("MCP defaults to compact proven-success validation logs. Set false to expand retained logs from the original cursor. Failures, unknown results and ordinary commands keep full evidence."));
            }
            if let Some(wake_on) = input_schema
                .pointer_mut("/properties/wake_on")
                .and_then(Value::as_object_mut)
            {
                wake_on.insert("default".to_string(), json!("meaningful_change"));
                wake_on.insert("description".to_string(), json!("MCP defaults to meaningful_change (ignores pure heartbeats). Set change for all updates; terminal/all_terminal for completion. Missing tokens return an immediate baseline."));
            }
        }
        _ => {}
    }
}

fn project_mcp_model_manifest_defaults(result: &mut ToolResult) {
    if !result.success {
        return;
    }
    let tool_name = result.output["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if let Some(input_schema) = result.output.get_mut("input_schema") {
        project_mcp_model_default_input_schema(&tool_name, input_schema);
    }
}

/// MCP-only omission defaults, after direct/gateway admission resolves the same
/// canonical tool identity. Explicit values and canonical HTTP defaults survive.
pub(super) fn project_mcp_model_argument_defaults(tool_name: &str, arguments: &mut Value) {
    let field = match tool_name {
        "get_runtime_status" => "compact",
        "observe_jobs" | "list_projects" => "summary_only",
        _ => return,
    };
    if arguments.is_null() {
        *arguments = json!({});
    }
    if let Some(arguments) = arguments.as_object_mut() {
        arguments.entry(field).or_insert(json!(true));
        if tool_name == "observe_jobs" {
            arguments
                .entry("wake_on")
                .or_insert(json!("meaningful_change"));
        }
    }
}

pub(super) fn mcp_tool_descriptor_json(descriptor: ToolDescriptor, compact: bool) -> Value {
    if !compact {
        let spec = descriptor.into_spec();
        return mcp_tool_spec_json(spec, false);
    }
    let input_schema = descriptor.input_schema();
    let annotations = descriptor.annotations();
    mcp_tool_parts_json(
        descriptor.name,
        descriptor.description,
        input_schema,
        None,
        annotations,
    )
}

fn mcp_tool_spec_json(spec: ToolSpec, compact: bool) -> Value {
    mcp_tool_parts_json(
        spec.name,
        spec.description,
        spec.input_schema,
        (!compact).then_some(spec.output_schema),
        spec.annotations,
    )
}

fn mcp_tool_parts_json(
    name: String,
    mut description: String,
    mut input_schema: Value,
    output_schema: Option<Value>,
    annotations: Value,
) -> Value {
    let compact = output_schema.is_none();
    let tool_name = name.clone();
    project_mcp_model_default_input_schema(&tool_name, &mut input_schema);
    if tool_name == "get_runtime_status" {
        description
            .push_str(" MCP defaults to sparse status; compact=false opts into full diagnostics.");
    }
    if tool_name == "observe_jobs" {
        description.push_str(" MCP defaults: wake_on=meaningful_change, summary_only=true.");
    }
    let mut value = json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": annotations,
    });
    if let Some(schema) = output_schema {
        value["outputSchema"] = schema;
    }
    if compact {
        super::discovery::compact_tool(&mut value);
    }
    value
}
