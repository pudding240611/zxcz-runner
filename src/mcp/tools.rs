use super::presentation;
use super::response::{
    mcp_runtime_tool_result_fallback, mcp_stateless_result, rpc_error, rpc_result,
    McpToolResultPresentation,
};
use super::{scope_forbidden, McpOutcome};
use crate::auth::AuthContext;
pub(super) use crate::model_surface::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME;
use crate::model_surface::{
    project_suggested_tool_call_schema, project_tool_result_suggested_calls, SuggestedToolCallRoute,
};
use crate::tool_request_trace::ToolRequestLifecycle;
use crate::tool_runtime::kernel::{
    check_runtime_tool_scope, ToolCallContext, ToolCallErrorStatus,
    ToolCallRequest as KernelToolCallRequest, ToolInvocationMetadata, ToolProtocolCapabilities,
    ToolTransport,
};
use crate::tool_runtime::model_ergonomics_telemetry::ModelErgonomicsRecord;
use crate::tool_runtime::tool_definition::{
    runtime_tool_operator_extension_family, ToolOperatorExtensionFamily,
};
use crate::tool_runtime::{ToolResult, ToolRuntime, ToolSpec};
use serde::Deserialize;
use serde_json::{json, Value};
use webcodex_tool_contracts::registry::{self as tool_registry, ToolDescriptor};

mod call;
pub(super) use call::handle_call;
mod invocation;
use invocation::{
    mcp_invocation_fields_for_surface, validate_mcp_invocation_envelope_for_target,
    MCP_INVOCATION_ENVELOPE_FIELD,
};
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

// Discovery projection only. Canonical operator-extension specs still own
// direct compatibility, capability-aware manifests, and gateway admission.
fn stateless_advertised_operator_extension_descriptors_for_auth(
    stateless_2026: bool,
    auth: Option<&AuthContext>,
) -> Vec<ToolDescriptor> {
    if !stateless_2026 {
        return Vec::new();
    }
    tool_registry::stateless_operator_extension_tool_descriptors()
        .into_iter()
        .filter(
            |spec| match runtime_tool_operator_extension_family(&spec.name) {
                Some(ToolOperatorExtensionFamily::TraceDiagnostics) => {
                    check_runtime_tool_scope(auth, &spec.name).is_ok()
                }
                _ => false,
            },
        )
        .collect()
}

pub(super) fn adaptive_runtime_gateway_tool_json(compact: bool) -> Value {
    mcp_tool_parts_json(
        ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME.to_string(),
        "Call one runtime tool admitted by Adaptive Runtime through the generic gateway. Follow the exact tool manifest's allowed route. Operations requiring individual Host review cannot use this gateway even when their callable is unloaded or the Host refuses it; refresh tools/list and retain normal Host review. Ordinary direct tools may fall back here only when their callable is unavailable. Canonical argument validation, scopes, Project authority, permission gates, Runner capability, protocol capability admission, and effects remain enforced.".to_string(),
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
        }),
        (!compact).then(|| json!({
            "type": "object",
            "description": "Normal MCP result for the selected runtime tool.",
            "additionalProperties": true
        })),
        json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            // The gateway also admits open-world native execution targets.
            // Its descriptor must conservatively cover their possible effects.
            "openWorldHint": true
        }),
    )
}

#[cfg(test)]
pub(crate) fn adaptive_runtime_gateway_input_schema_for_test() -> Value {
    adaptive_runtime_gateway_tool_json(false)["inputSchema"].take()
}

fn mcp_adaptive_runtime_gateway_target_route(
    target: &str,
    stateless_2026: bool,
) -> crate::model_surface::AdaptiveRuntimeGatewayTargetRoute {
    use crate::model_surface::AdaptiveRuntimeGatewayTargetRoute;

    if stateless_2026 && runtime_tool_operator_extension_family(target).is_some() {
        let (availability, gateway_tool) =
            crate::model_surface::adaptive_runtime_tool_invocation_route_with_operator_extension(
                target, true,
            );
        return match (availability, gateway_tool) {
            (crate::model_surface::TOOL_SURFACE_AVAILABILITY_DIRECT, None) => {
                AdaptiveRuntimeGatewayTargetRoute::Direct
            }
            (
                crate::model_surface::TOOL_SURFACE_AVAILABILITY_GATEWAY,
                Some(ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME),
            ) => AdaptiveRuntimeGatewayTargetRoute::Gateway,
            _ => AdaptiveRuntimeGatewayTargetRoute::Unknown,
        };
    }
    crate::model_surface::adaptive_runtime_gateway_target_route(target)
}

#[cfg(test)]
pub(crate) fn adaptive_runtime_gateway_target_admitted_for_test(
    target: &str,
    stateless_2026: bool,
) -> bool {
    matches!(
        mcp_adaptive_runtime_gateway_target_route(target, stateless_2026),
        crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Gateway
            | crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Direct
    )
}

pub(super) fn mcp_suggested_tool_call_route(
    target: &str,
    stateless_2026: bool,
) -> SuggestedToolCallRoute {
    if target == ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME {
        return SuggestedToolCallRoute::Unavailable;
    }
    let operator_extension_admitted =
        stateless_2026 && runtime_tool_operator_extension_family(target).is_some();
    crate::model_surface::suggested_tool_call_route(target, operator_extension_admitted)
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
            "adaptive runtime gateway target 'arguments' must contain canonical business arguments only; put invocation metadata in outer '_wc'"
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

/// Test helper for legacy/non-stateless tools/list rendering.
#[cfg(test)]
pub(super) fn mcp_tools_list_payload_with_compact(compact: bool) -> Value {
    mcp_tools_list_payload_with_features_for_auth(compact, false, false, None)
}

#[cfg(test)]
pub(super) fn mcp_tools_list_payload_with_compact_and_app(
    compact: bool,
    app_enabled: bool,
) -> Value {
    mcp_tools_list_payload_with_features_for_auth(compact, app_enabled, false, None)
}

#[cfg(test)]
pub(super) fn mcp_tools_list_payload_with_features_for_auth(
    compact: bool,
    _app_enabled: bool,
    stateless_2026: bool,
    auth: Option<&AuthContext>,
) -> Value {
    mcp_tools_list_payload_with_exposure(
        compact,
        stateless_2026,
        auth,
        super::tool_exposure::ToolExposure {
            goals: true,
            agent_continuation: true,
            job_continuation: true,
        },
    )
}

fn mcp_tools_list_payload_with_exposure(
    compact: bool,
    stateless_2026: bool,
    auth: Option<&AuthContext>,
    exposure: super::tool_exposure::ToolExposure,
) -> Value {
    let mut specs = filter_descriptors_for_oauth(
        crate::model_surface::adaptive_runtime_direct_tool_descriptors(),
        auth,
    );
    specs
        .extend(stateless_advertised_operator_extension_descriptors_for_auth(stateless_2026, auth));
    specs.retain(|spec| exposure.allows(&spec.name));

    let mut tools = specs
        .into_iter()
        .map(|spec| mcp_tool_descriptor_json(spec, compact, false))
        .collect::<Vec<_>>();
    // Project once from canonical schemas. Re-projecting an already wrapped
    // gateway SuggestedToolCall can mistake the gateway itself for its target.
    for tool in &mut tools {
        if let Some(schema) = tool.get_mut("outputSchema") {
            project_suggested_tool_call_schema(schema, &|name| {
                exposure.route(
                    super::request_policy::McpSurface::Adaptive,
                    name,
                    stateless_2026,
                )
            });
        }
    }
    json!({ "tools": tools })
}

fn invocation_envelope_schema(tool_name: &str, full: bool) -> Value {
    let allowed = mcp_invocation_fields_for_surface(tool_name, full);
    let mut properties = serde_json::Map::new();
    if allowed.contains(&"compact_execution") {
        properties.insert("compact_execution".to_string(), json!({
            "type":"boolean", "default":false,
            "description":"For run_process, run_shell and observe_jobs only. Opt in to output.execution (or items[].execution) control facts and separate details. Only outcome=passed proves execution success; outer success may mean acceptance. Retains logs. Does not wait, retry or authorize dependent work."
        }));
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "description": "Optional untrusted model-supplied WebCodex invocation sidecars. Omit when unused. Never grants authority, changes the business target, or supplies Host/Window trust.",
        "properties": properties
    })
}

pub(super) fn add_invocation_envelope_input_schema(
    tool_name: &str,
    input_schema: &mut Value,
    full: bool,
) {
    let envelope = invocation_envelope_schema(tool_name, full);
    if envelope["properties"]
        .as_object()
        .is_none_or(|fields| fields.is_empty())
    {
        return;
    }
    if let Some(properties) = input_schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        properties.insert(MCP_INVOCATION_ENVELOPE_FIELD.to_string(), envelope);
    }
}

pub(super) fn add_stateless_workflow_recorder_metadata(payload: &mut Value) {
    let Some(tools) = payload.get_mut("tools").and_then(Value::as_array_mut) else {
        return;
    };
    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        if let Some(input_schema) = tool.get_mut("inputSchema") {
            add_invocation_envelope_input_schema(&name, input_schema, true);
        }
        super::execution_control::add_output_schema(tool, &name);
    }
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

fn project_mcp_model_manifest_defaults(result: &mut ToolResult, _context_sidecars: bool) {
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

pub(super) fn mcp_tool_descriptor_json(
    descriptor: ToolDescriptor,
    compact: bool,
    _app_enabled: bool,
) -> Value {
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

#[cfg(test)]
pub(super) fn mcp_runtime_tool_result(
    _tool_name: &str,
    _as_image_requested: bool,
    result: ToolResult,
) -> Value {
    mcp_runtime_tool_result_fallback(result, false, McpToolResultPresentation::Standard)
}

pub(super) async fn handle_list_with_runtime(
    runtime: &ToolRuntime,
    id: Option<Value>,
    auth: Option<&AuthContext>,
    stateless_2026: bool,
    compact_schemas: bool,
) -> McpOutcome {
    handle_list_inner(
        id,
        auth,
        stateless_2026,
        compact_schemas,
        runtime
            .runtime_info
            .mcp_tool_exposure
            .resolve(super::request_policy::McpSurface::Adaptive, auth),
    )
    .await
}

#[cfg(test)]
pub(super) async fn handle_list(
    id: Option<Value>,
    auth: Option<&AuthContext>,
    stateless_2026: bool,
    compact_schemas: bool,
    _app_enabled: bool,
) -> McpOutcome {
    handle_list_inner(
        id,
        auth,
        stateless_2026,
        compact_schemas,
        super::tool_exposure::ToolExposure::ALL,
    )
    .await
}

async fn handle_list_inner(
    id: Option<Value>,
    auth: Option<&AuthContext>,
    stateless_2026: bool,
    compact_schemas: bool,
    exposure: super::tool_exposure::ToolExposure,
) -> McpOutcome {
    let mut result =
        mcp_tools_list_payload_with_exposure(compact_schemas, stateless_2026, auth, exposure);
    if let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) {
        tools.push(adaptive_runtime_gateway_tool_json(compact_schemas));
    }
    if stateless_2026 {
        add_stateless_workflow_recorder_metadata(&mut result);
    }
    if compact_schemas {
        if let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) {
            for tool in tools {
                super::discovery::compact_tool(tool);
            }
        }
    }
    McpOutcome::Ok(rpc_result(
        id,
        if stateless_2026 {
            mcp_stateless_result(result, true)
        } else {
            result
        },
    ))
}
