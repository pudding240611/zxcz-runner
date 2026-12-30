mod cli;
#[cfg(test)]
pub(crate) use cli::parse_call_line_for_test;
mod discovery;
mod http_metadata;
mod protocol;
mod request_policy;
mod resources;
mod response;
pub(crate) mod tool_exposure;
mod tools;

#[cfg(test)]
pub(crate) use tools::adaptive_runtime_gateway_input_schema_for_test;

use crate::action_audit::{ActionAudit, ActionAuditRecord};
use crate::auth::AuthContext;
use crate::json_error;
use crate::json_measurement::serialized_json_len;
use crate::tool_request_trace::{
    estimate_json_bytes, jsonrpc_id_safe, new_trace_id, scope_active_trace,
    RequestCompletionTiming, ToolRequestLifecycle,
};
use crate::tool_runtime::model_ergonomics_telemetry::{
    ModelErgonomicsRecord, ModelErgonomicsTimer,
};
#[cfg(test)]
use crate::tool_runtime::ToolResult;
use crate::tool_runtime::ToolRuntime;
use http_metadata::validate_http_protocol;
#[cfg(test)]
use http_metadata::{MCP_PROTOCOL_VERSION_HEADER, MCP_UNSUPPORTED_PROTOCOL_VERSION};
use protocol::{JsonRpcRequest, MCP_INFO_METHODS, MCP_PROTOCOL_VERSION};
use response::{rpc_error, rpc_result};
use salvo::prelude::*;
use serde_json::{json, Value};
use std::sync::Arc;

/// Hard upper bound on a single MCP JSON-RPC dispatch, applied in `mcp_post`.
///
/// Chosen above every per-tool wait (sync agent waits are clamped to
/// `wait_timeout_secs <= 120` plus a few seconds of margin), so it can only
/// fire when a dispatch path hangs without its own bound. Its job is to turn
/// an otherwise-permanently-silent HTTP request into an explicit JSON-RPC
/// error the client can surface.
const MCP_DISPATCH_HARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(150);

const SURFACE_LABEL_ZXCZ_V1: &str = "zxcz-v1";

fn runtime(depot: &Depot) -> Option<Arc<ToolRuntime>> {
    depot.obtain::<Arc<ToolRuntime>>().ok().cloned()
}

#[allow(clippy::too_many_arguments)]
fn finalize_mcp_tool_observability(
    trace: &ToolRequestLifecycle,
    runtime: &ToolRuntime,
    audit: Option<&ActionAudit>,
    audit_event: Option<(
        ActionAuditRecord,
        crate::action_audit::ActionAuditRecordTiming,
    )>,
    model_ergonomics: Option<&ModelErgonomicsRecord>,
    timing: RequestCompletionTiming,
    streaming: bool,
    continuity_eligible: bool,
    outcome_class: &'static str,
    metric_client_id: Option<&str>,
) {
    let finalize_started = std::time::Instant::now();
    let meaningful = audit_event
        .as_ref()
        .is_some_and(|(event, _)| event.window_meaningful);

    if let Some(record) = model_ergonomics {
        crate::tool_runtime::runtime_metrics::observe_tool_call(
            runtime.metrics.as_ref(),
            record,
            crate::tool_runtime::runtime_metrics::ToolCallMetricContext {
                surface: SURFACE_LABEL_ZXCZ_V1,
                client_id: metric_client_id,
            },
        );
    }
    if audit_event.is_some() {
        crate::tool_runtime::runtime_metrics::observe_mcp_call(
            runtime.metrics.as_ref(),
            crate::tool_runtime::runtime_metrics::McpCallMetricObservation {
                elapsed_ms: timing.elapsed_ms,
                surface: SURFACE_LABEL_ZXCZ_V1,
                client_id: metric_client_id.map(str::to_string),
                outcome_class,
                meaningful,
                streaming,
            },
        );
    }

    if let (Some(audit), Some((event, audit_timing))) = (audit, audit_event) {
        audit.record_with_completion(
            event,
            audit_timing,
            timing,
            None,
            streaming,
            continuity_eligible,
        );
    }
    crate::tool_request_trace::record_phase_latency_for(
        Some(&trace.correlation_trace_id()),
        "request_finalize",
        finalize_started,
        "completed",
    );
}

/// Outcome of handling a single MCP JSON-RPC request.
#[derive(Debug)]
enum McpOutcome {
    /// A normal JSON-RPC result. HTTP 200 with the body.
    Ok(Value),
    /// A JSON-RPC protocol error. HTTP 400 with the error body.
    BadRequest(Value),
    /// A JSON-RPC notification (request without an `id` member). Per the
    /// JSON-RPC 2.0 and MCP specs the server MUST NOT reply with a
    /// JSON-RPC response body. The HTTP wrapper acknowledges with 202 and
    /// an empty body.
    Notification,
    /// The HTTP request authenticated, but the credential lacks the scope
    /// needed by this JSON-RPC method or tool.
    Forbidden {
        body: Value,
        required_scope: Option<&'static str>,
    },
}

/// Payload-free measurements of the final MCP tool result, after surface
/// projection. UTF-8 text bytes and JSON bytes are proxies, never Host tokens.
fn mcp_tool_response_audit_summary(result: &Value) -> Option<Value> {
    let content = result.get("content")?.as_array()?;
    let mut text_utf8_bytes = 0_u64;
    let mut text_blocks = 0_u64;
    let mut non_text_blocks = 0_u64;
    for block in content {
        if block.get("type")?.as_str()? == "text" {
            text_utf8_bytes = text_utf8_bytes
                .checked_add(u64::try_from(block.get("text")?.as_str()?.len()).ok()?)?;
            text_blocks = text_blocks.checked_add(1)?;
        } else {
            non_text_blocks = non_text_blocks.checked_add(1)?;
        }
    }
    let structured_json_bytes = result
        .get("structuredContent")
        .map(serialized_json_len)
        .transpose()
        .ok()?;
    Some(json!({
        "schema_version": 1,
        "surface": SURFACE_LABEL_ZXCZ_V1,
        "result_json_bytes": serialized_json_len(result).ok()?,
        "text_utf8_bytes": text_utf8_bytes,
        "structured_json_bytes": structured_json_bytes,
        "text_blocks": text_blocks,
        "non_text_blocks": non_text_blocks,
    }))
}

fn mcp_tools_list_audit_summary(result: &Value, compact_schemas: bool) -> Option<Value> {
    let tools = result.get("tools")?.as_array()?;
    let serialized_tools_bytes = serialized_json_len(&result["tools"]).ok()? as u64;
    let serialized_result_bytes = serialized_json_len(result).ok()? as u64;
    Some(json!({
        "transport": "mcp",
        "tool_surface": {
            "schema_version": 1,
            "surface": SURFACE_LABEL_ZXCZ_V1,
            "compact_schemas": compact_schemas,
            "tool_count": tools.len() as u64,
            "serialized_tools_bytes": serialized_tools_bytes,
            "serialized_result_bytes": serialized_result_bytes,
            "gateway_tool_included": false
        }
    }))
}

#[handler]
pub async fn mcp_info(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(config) = crate::auth::get_config(depot) else {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server configuration not available",
        ));
        return;
    };
    if let Err((status, _, message)) = crate::auth::require_mcp_request_authority(req, &config) {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
        res.status_code(status);
        if status == StatusCode::FORBIDDEN {
            crate::auth::middleware::mark_policy_refused(res);
        }
        res.render(json_error(status, message));
        return;
    }
    if let Err(message) = request_policy::validate_singleton_mcp_headers(req.headers()) {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(json_error(StatusCode::BAD_REQUEST, message));
        return;
    }
    let auth_required = config.is_auth_enabled();
    res.render(Json(json!({
        "name": "zxcz-runner",
        "version": env!("CARGO_PKG_VERSION"),
        "protocol": "mcp",
        "surface": SURFACE_LABEL_ZXCZ_V1,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http-jsonrpc",
        "endpoint": "/mcp",
        "methods": MCP_INFO_METHODS,
        "auth": {
            "type": "bearer",
            "required": auth_required,
            "header": "Authorization: Bearer <shared_key_or_wc_pat>"
        }
    })));
}

#[derive(Debug, Clone, Default)]
struct McpToolJobAuditCorrelation {
    async_job_id: Option<String>,
    observed_job_ids: Vec<String>,
    resolved_project: Option<String>,
}

fn safe_audit_job_id(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|job_id| zxcz_core::workflow_session_contract::is_safe_job_id(job_id))
        .map(str::to_string)
}

fn safe_audit_project(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|project| {
            !project.is_empty()
                && project.chars().count() <= 512
                && !project.chars().any(char::is_control)
        })
        .map(str::to_string)
}

fn mcp_tool_job_audit_correlation(
    tool_name: Option<&str>,
    body: &Value,
) -> McpToolJobAuditCorrelation {
    let Some(output) = body.pointer("/result/structuredContent/output") else {
        return McpToolJobAuditCorrelation::default();
    };
    if tool_name == Some("observe_jobs") {
        let mut observed_job_ids = Vec::new();
        let mut resolved_project: Option<String> = None;
        let mut project_ambiguous = false;
        if let Some(items) = output.get("items").and_then(Value::as_array) {
            for item in items.iter().take(8) {
                let original_item = item.get("details").unwrap_or(item);
                let item_output = original_item
                    .get("output")
                    .filter(|value| value.is_object());
                let job_id = safe_audit_job_id(
                    item.pointer("/execution/job_id")
                        .or_else(|| original_item.get("job_id"))
                        .or_else(|| item_output.and_then(|output| output.get("job_id"))),
                );
                if let Some(job_id) = job_id {
                    if !observed_job_ids.contains(&job_id) {
                        observed_job_ids.push(job_id);
                    }
                    let project = safe_audit_project(
                        item_output
                            .and_then(|output| output.get("project"))
                            .or_else(|| original_item.get("project")),
                    );
                    match (resolved_project.as_deref(), project.as_deref()) {
                        (None, Some(project)) if !project_ambiguous => {
                            resolved_project = Some(project.to_string());
                        }
                        (Some(existing), Some(project)) if existing == project => {}
                        (_, None) | (Some(_), Some(_)) => {
                            resolved_project = None;
                            project_ambiguous = true;
                        }
                        (None, Some(_)) => {}
                    }
                }
            }
        }
        return McpToolJobAuditCorrelation {
            async_job_id: None,
            observed_job_ids,
            resolved_project: (!project_ambiguous).then_some(resolved_project).flatten(),
        };
    }

    let execution_facts = output.get("execution").map(|execution| {
        json!({
            "job_id": execution.get("job_id"),
            "execution_state": execution.get("state"),
            "promoted_to_job": output.pointer("/details/promoted_to_job")
        })
    });
    McpToolJobAuditCorrelation {
        async_job_id: crate::tool_runtime::job_audit::execution_job_id_for_audit(
            tool_name,
            execution_facts.as_ref().unwrap_or(output),
        ),
        observed_job_ids: Vec::new(),
        resolved_project: None,
    }
}

fn mcp_tool_action_audit_ids(
    success: bool,
    correlation: &crate::tool_runtime::ToolCallCorrelation,
    jobs: Option<&McpToolJobAuditCorrelation>,
) -> Option<Value> {
    if !success {
        return None;
    }
    let mut ids = serde_json::Map::new();
    if let Some(client_id) = &correlation.status_runner {
        ids.insert(
            "status_runner_sha256".into(),
            Value::String(crate::action_audit_sessions::runner_digest(client_id)),
        );
    }
    if let Some(jobs) = jobs {
        if let Some(job_id) = jobs.async_job_id.as_deref() {
            ids.insert(
                "async_job_id".to_string(),
                Value::String(job_id.to_string()),
            );
        }
        if !jobs.observed_job_ids.is_empty() {
            ids.insert(
                "observed_job_ids".to_string(),
                Value::Array(
                    jobs.observed_job_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
    }
    (!ids.is_empty()).then_some(Value::Object(ids))
}

#[handler]
pub async fn mcp_post(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let mut guard = ToolRequestLifecycle::new("mcp", new_trace_id(), "-", "POST /mcp", None);
    guard.received();
    let Some(authority_config) = crate::auth::get_config(depot) else {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        guard.parsed("http_validation_error");
        guard.response_serialized(
            status.as_u16(),
            None,
            Some(false),
            None,
            "http_validation_error",
        );
        res.status_code(status);
        res.render(json_error(status, "Server configuration not available"));
        guard.handler_returned(
            status.as_u16(),
            None,
            Some(false),
            None,
            "http_validation_error",
        );
        return;
    };
    if let Err((status, _, message)) =
        crate::auth::middleware::require_mcp_json_request(req, &authority_config)
    {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
        guard.parsed("http_validation_error");
        guard.response_serialized(
            status.as_u16(),
            None,
            Some(false),
            None,
            "http_validation_error",
        );
        res.status_code(status);
        if status == StatusCode::FORBIDDEN {
            crate::auth::middleware::mark_policy_refused(res);
        }
        res.render(json_error(status, message));
        guard.handler_returned(
            status.as_u16(),
            None,
            Some(false),
            None,
            "http_validation_error",
        );
        return;
    }

    let Some(runtime) = runtime(depot) else {
        guard.response_serialized(500, None, Some(false), None, "error_runtime_missing");
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render(json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Tool runtime not configured",
        ));
        guard.handler_returned(500, None, Some(false), None, "error_runtime_missing");
        return;
    };
    let raw_payload = match req.payload().await {
        Ok(bytes) => bytes,
        Err(e) => {
            guard.set_jsonrpc_id("none");
            guard.parsed("parse_error");
            let body = rpc_error(None, -32700, format!("Parse error: {}", e));
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(400, estimated, Some(false), None, "parse_error");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(body));
            guard.handler_returned(400, estimated, Some(false), None, "parse_error");
            return;
        }
    };
    let payload_utf8 = match std::str::from_utf8(raw_payload) {
        Ok(text) => text,
        Err(_) => {
            guard.set_jsonrpc_id("none");
            guard.parsed("parse_error");
            let body = rpc_error(
                None,
                -32700,
                "Parse error: request body must be valid UTF-8",
            );
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(400, estimated, Some(false), None, "parse_error");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(body));
            guard.handler_returned(400, estimated, Some(false), None, "parse_error");
            return;
        }
    };
    let request: JsonRpcRequest = match serde_json::from_str(payload_utf8) {
        Ok(request) => request,
        Err(e) => {
            guard.set_jsonrpc_id("none");
            guard.parsed("parse_error");
            let body = rpc_error(None, -32700, format!("Parse error: {}", e));
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(400, estimated, Some(false), None, "parse_error");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(body));
            guard.handler_returned(400, estimated, Some(false), None, "parse_error");
            return;
        }
    };

    guard.set_jsonrpc_id(jsonrpc_id_safe(request.id.as_ref()));
    guard.set_method(request.method.clone());
    let tool_name = if request.method == "tools/call" {
        tools::tool_name_from_params(&request.params)
    } else {
        None
    };
    guard.set_tool_name(tool_name.clone());
    if let Err(body) = validate_http_protocol(req, &request) {
        guard.parsed("protocol_error");
        let estimated = estimate_json_bytes(&body);
        guard.response_serialized(400, estimated, Some(false), None, "protocol_error");
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Json(body));
        guard.handler_returned(400, estimated, Some(false), None, "protocol_error");
        return;
    }
    let (policy_selection, _surface, default_project) =
        match request_policy::validate_singleton_mcp_headers(req.headers())
            .and_then(|()| request_policy::resolve(req.headers(), runtime.mcp_host_policy))
            .and_then(|policy| {
                let surface = request_policy::resolve_surface(req.headers())?;
                let project = request_policy::resolve_default_project(req.headers())?;
                Ok((policy, surface, project))
            }) {
            Ok(selection) => selection,
            Err(message) => {
                guard.parsed("request_policy_error");
                let body = rpc_error(request.id.clone(), -32600, message);
                let estimated = estimate_json_bytes(&body);
                guard.response_serialized(
                    400,
                    estimated,
                    Some(false),
                    None,
                    "request_policy_error",
                );
                res.status_code(StatusCode::BAD_REQUEST);
                res.render(Json(body));
                guard.handler_returned(400, estimated, Some(false), None, "request_policy_error");
                return;
            }
        };
    let policy = policy_selection.effective;
    let runtime = if policy == runtime.mcp_host_policy
        && policy_selection.profile_source == runtime.mcp_host_profile_source
    {
        runtime
    } else {
        Arc::new(
            runtime
                .as_ref()
                .clone()
                .with_request_mcp_host_policy(policy_selection),
        )
    };
    let auth = depot.obtain::<crate::auth::AuthContext>().ok().cloned();
    let window = match crate::client_window::mcp_window(
        req,
        &request.params,
        auth.as_ref(),
        true,
        request.method == "initialize",
    ) {
        Ok(window) => window,
        Err(message) => {
            guard.parsed("client_window_error");
            let body = rpc_error(request.id.clone(), -32600, message);
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(400, estimated, Some(false), None, "client_window_error");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(body));
            guard.handler_returned(400, estimated, Some(false), None, "client_window_error");
            return;
        }
    };
    let observed_window = window
        .identity
        .as_ref()
        .filter(|identity| request.method != "tools/list" || identity.source() != "mcp");
    guard.set_client_window(observed_window);
    guard.capture_mcp_host_policy(&policy_selection);
    guard.parsed("ok");
    let server_trace_id = guard.correlation_trace_id();

    let audit = if request.method == "tools/call" && request.id.is_some() {
        let audit = ActionAudit::start(req, depot, "/mcp", "toolsCall")
            .with_window(window.identity.as_ref(), Some(&server_trace_id));
        Some((
            audit,
            tool_name.clone().unwrap_or_else(|| "unknown".to_string()),
            tools::project_from_tool_call_params(&request.params),
        ))
    } else {
        None
    };
    let build_audit_event = |success: bool,
                             status: StatusCode,
                             error: Option<String>,
                             model_ergonomics: Option<&ModelErgonomicsRecord>,
                             correlation: &crate::tool_runtime::ToolCallCorrelation,
                             jobs: Option<&McpToolJobAuditCorrelation>|
     -> Option<(
        ActionAuditRecord,
        crate::action_audit::ActionAuditRecordTiming,
    )> {
        if let Some((audit, tool, project)) = audit.as_ref() {
            let mut summary = json!({ "transport": "mcp" });
            if let Some(telemetry) =
                model_ergonomics.and_then(|record| serde_json::to_value(record).ok())
            {
                summary["model_ergonomics"] = telemetry;
            }
            if let Some(job_trace) = correlation.job_audit_summary() {
                summary["job_trace"] = job_trace;
            }
            let mut event = ActionAuditRecord::new(tool.clone(), success, status)
                .error(error)
                .summary(summary)
                .meaningful(
                    zxcz_tool_contracts::runtime_tool_activity_interaction(tool).is_meaningful(),
                );
            if let Some(ids) = mcp_tool_action_audit_ids(success, correlation, jobs) {
                event = event.ids(ids);
            }
            event.project = correlation
                .resolved_project
                .clone()
                .or_else(|| project.clone());
            Some((event, audit.capture_record_timing()))
        } else {
            None
        }
    };

    let tools_list_audit = if request.method == "tools/list" && request.id.is_some() {
        Some(
            ActionAudit::start(req, depot, "/mcp", "toolsList")
                .with_window(observed_window, Some(&server_trace_id)),
        )
    } else {
        None
    };
    let compact_schemas = runtime.runtime_info.mcp_compact_schemas;

    let request_id = request.id.clone();
    let mut hard_timeout_model_ergonomics = tool_name.as_deref().and_then(|name| {
        ModelErgonomicsTimer::start_with_arguments(name, &request.params["arguments"])
    });
    let mut tool_correlation = crate::tool_runtime::ToolCallCorrelation::default();
    let mut model_ergonomics = None;
    let mut canonical_result: Option<crate::tool_runtime::ToolResult> = None;
    let active_trace_id = Some(server_trace_id.clone());
    let outcome = match tokio::time::timeout(
        MCP_DISPATCH_HARD_TIMEOUT,
        scope_active_trace(
            active_trace_id,
            Box::pin(handle_mcp_request_inner(
                &runtime,
                request,
                auth.as_ref(),
                window.identity.as_ref(),
                Some(&mut guard),
                Some(&mut model_ergonomics),
                Some(&mut tool_correlation),
                Some(&mut canonical_result),
                default_project.as_deref(),
            )),
        ),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => {
            let body = rpc_error(
                request_id,
                -32000,
                format!(
                    "server-side dispatch exceeded {}s hard limit; the tool may still be running — check job status before retrying",
                    MCP_DISPATCH_HARD_TIMEOUT.as_secs()
                ),
            );
            let timeout_model_ergonomics = hard_timeout_model_ergonomics.take().map(|timer| {
                timer
                    .finish()
                    .record_for_pre_result_failure("dispatch_hard_timeout")
            });
            let audit_event = build_audit_event(
                false,
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("mcp dispatch hard timeout".to_string()),
                timeout_model_ergonomics.as_ref(),
                &tool_correlation,
                None,
            );
            guard.capture_payload("final_response", &body);
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(500, estimated, Some(false), None, "dispatch_hard_timeout");
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(body));
            let timing =
                guard.handler_returned(500, estimated, Some(false), None, "dispatch_hard_timeout");
            finalize_mcp_tool_observability(
                &guard,
                &runtime,
                audit.as_ref().map(|(audit, _, _)| audit),
                audit_event,
                timeout_model_ergonomics.as_ref(),
                timing,
                false,
                false,
                "unknown",
                tool_correlation.metric_client_id.as_deref(),
            );
            return;
        }
    };

    if tool_correlation.status_runner.is_some() {
        let eligible = auth
            .as_ref()
            .is_some_and(|a| a.personal_user_id().is_some());
        if !eligible
            || !window
                .identity
                .as_ref()
                .is_some_and(|w| w.source() == "openai-session")
        {
            tool_correlation.status_runner = None;
        }
    }

    let job_correlation = match &outcome {
        McpOutcome::Ok(body) => mcp_tool_job_audit_correlation(tool_name.as_deref(), body),
        _ => McpToolJobAuditCorrelation::default(),
    };
    if tool_correlation.resolved_project.is_none() {
        tool_correlation.resolved_project = job_correlation.resolved_project.clone();
    }

    if let Some(audit) = tools_list_audit.as_ref() {
        match &outcome {
            McpOutcome::Ok(body) => {
                let summary = body
                    .get("result")
                    .and_then(|result| mcp_tools_list_audit_summary(result, compact_schemas));
                let mut event = ActionAuditRecord::new(
                    "mcp_tools_list",
                    summary.is_some(),
                    if summary.is_some() {
                        StatusCode::OK
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    },
                );
                if let Some(summary) = summary {
                    event = event.summary(summary);
                }
                audit.record(event);
            }
            McpOutcome::BadRequest(_) => audit.record(
                ActionAuditRecord::new("mcp_tools_list", false, StatusCode::BAD_REQUEST)
                    .summary(json!({"transport": "mcp"})),
            ),
            McpOutcome::Forbidden { .. } => audit.record(
                ActionAuditRecord::new("mcp_tools_list", false, StatusCode::FORBIDDEN)
                    .summary(json!({"transport": "mcp"})),
            ),
            McpOutcome::Notification => {}
        }
    }

    if matches!(outcome, McpOutcome::Ok(_)) {
        if let Some(session_id) = window.issued_session_id.as_deref() {
            crate::client_window::set_mcp_session_header(res, session_id);
        }
    }

    match outcome {
        McpOutcome::Ok(mut body) => {
            let tool_success = body
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("success").or_else(|| s.get("ok")))
                .and_then(|v| v.as_bool());
            let audit_success = tool_success.unwrap_or(true);
            let mut audit_event = build_audit_event(
                audit_success,
                StatusCode::OK,
                if audit_success {
                    None
                } else {
                    body["result"]["structuredContent"]["error"]
                        .as_str()
                        .map(str::to_string)
                },
                model_ergonomics.as_ref(),
                &tool_correlation,
                Some(&job_correlation),
            );
            cli::project_response_for_zxcz_v1(tool_name.as_deref(), &mut body, canonical_result);
            if let Some((event, _)) = audit_event.as_mut() {
                if let Some(measurement) =
                    body.get("result").and_then(mcp_tool_response_audit_summary)
                {
                    event.summary["response_projection"] = measurement;
                }
            }
            guard.capture_payload("final_response", &body);
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(200, estimated, Some(true), tool_success, "ok");
            res.render(Json(body));
            let timing = guard.handler_returned(200, estimated, Some(true), tool_success, "ok");
            finalize_mcp_tool_observability(
                &guard,
                &runtime,
                audit.as_ref().map(|(audit, _, _)| audit),
                audit_event,
                model_ergonomics.as_ref(),
                timing,
                false,
                true,
                if audit_success { "success" } else { "failure" },
                tool_correlation.metric_client_id.as_deref(),
            );
        }
        McpOutcome::BadRequest(body) => {
            let audit_event = build_audit_event(
                false,
                StatusCode::BAD_REQUEST,
                body["error"]["message"].as_str().map(str::to_string),
                model_ergonomics.as_ref(),
                &tool_correlation,
                None,
            );
            guard.capture_payload("final_response", &body);
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(400, estimated, Some(false), None, "bad_request");
            res.status_code(StatusCode::BAD_REQUEST);
            res.render(Json(body));
            let timing = guard.handler_returned(400, estimated, Some(false), None, "bad_request");
            finalize_mcp_tool_observability(
                &guard,
                &runtime,
                audit.as_ref().map(|(audit, _, _)| audit),
                audit_event,
                model_ergonomics.as_ref(),
                timing,
                false,
                true,
                "failure",
                tool_correlation.metric_client_id.as_deref(),
            );
        }
        McpOutcome::Forbidden {
            body,
            required_scope,
        } => {
            let audit_event = build_audit_event(
                false,
                StatusCode::FORBIDDEN,
                Some(format!(
                    "insufficient scope: {}",
                    required_scope.unwrap_or("unknown")
                )),
                model_ergonomics.as_ref(),
                &tool_correlation,
                None,
            );
            guard.capture_payload("final_response", &body);
            let estimated = estimate_json_bytes(&body);
            guard.response_serialized(403, estimated, Some(false), None, "forbidden");
            res.status_code(StatusCode::FORBIDDEN);
            crate::auth::middleware::mark_policy_refused(res);
            res.render(Json(body));
            let timing = guard.handler_returned(403, estimated, Some(false), None, "forbidden");
            finalize_mcp_tool_observability(
                &guard,
                &runtime,
                audit.as_ref().map(|(audit, _, _)| audit),
                audit_event,
                model_ergonomics.as_ref(),
                timing,
                false,
                true,
                "failure",
                tool_correlation.metric_client_id.as_deref(),
            );
        }
        McpOutcome::Notification => {
            guard.response_serialized(202, Some(0), Some(true), None, "notification");
            res.status_code(StatusCode::ACCEPTED);
            guard.handler_returned(202, Some(0), Some(true), None, "notification");
        }
    }
}

/// Core MCP JSON-RPC dispatch. Pure (no HTTP types) so it can be unit tested.
#[cfg(test)]
async fn handle_mcp_request(
    runtime: &ToolRuntime,
    request: JsonRpcRequest,
    auth: Option<&AuthContext>,
) -> McpOutcome {
    handle_mcp_request_inner(runtime, request, auth, None, None, None, None, None, None).await
}

const ZXCZ_V1_PROTOCOL_VERSION: &str = "1.1";
const ZXCZ_V1_DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;

pub(crate) fn zxcz_v1_sub_repo_git_tools(
    git_snapshot_supported: bool,
    internal_posix_script_supported: bool,
    git_read_native_supported: bool,
    supported_tools: &[String],
) -> Vec<&'static str> {
    if !git_snapshot_supported {
        return Vec::new();
    }
    let candidates: &[&str] = if internal_posix_script_supported {
        &[
            "get_git_status",
            "read_workspace_changes",
            "review_changes",
            "read_git_log",
            "read_git_blob",
            "read_git_refs",
        ]
    } else if git_read_native_supported {
        &["get_git_status", "read_git_log", "read_git_blob"]
    } else {
        &["get_git_status"]
    };
    candidates
        .iter()
        .copied()
        .filter(|tool| supported_tools.iter().any(|supported| supported == tool))
        .collect()
}

async fn attach_zxcz_v1_capabilities(
    payload: &mut Value,
    runtime: &ToolRuntime,
    auth: Option<&AuthContext>,
    exposure: tool_exposure::ToolExposure,
    default_project: Option<&str>,
) {
    let Some(capabilities) = payload
        .get_mut("capabilities")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let (
        metadata_source,
        os,
        arch,
        max_output_bytes,
        host_privacy_tier,
        git_snapshot_supported,
        internal_posix_script_supported,
        sub_repo_file_read_supported,
        git_read_native_supported,
        managed_worktrees_supported,
        remote_checkpoints_supported,
    ) = match runtime
        .resolve_handshake_runner_metadata(default_project, auth)
        .await
    {
        Some(runner) => match (runner.os, runner.arch) {
            (Some(os), Some(arch)) => (
                "runner",
                os,
                arch,
                runner.max_output_bytes,
                runner.host_privacy_tier,
                runner.git_snapshot_v1,
                runner.internal_posix_script,
                runner.sub_repo_file_read_v1,
                runner.git_read_native_v1,
                runner.managed_worktree && runner.managed_worktree_remove,
                runner.remote_checkpoints_v1,
            ),
            _ => (
                "server",
                std::env::consts::OS.to_string(),
                std::env::consts::ARCH.to_string(),
                runner.max_output_bytes,
                runner.host_privacy_tier,
                runner.git_snapshot_v1,
                runner.internal_posix_script,
                runner.sub_repo_file_read_v1,
                runner.git_read_native_v1,
                runner.managed_worktree && runner.managed_worktree_remove,
                runner.remote_checkpoints_v1,
            ),
        },
        None => (
            "server",
            std::env::consts::OS.to_string(),
            std::env::consts::ARCH.to_string(),
            ZXCZ_V1_DEFAULT_MAX_OUTPUT_BYTES,
            None,
            default_project.is_none(),
            default_project.is_none(),
            false,
            default_project.is_none(),
            false,
            false,
        ),
    };
    let supported_tools = cli::supported_tool_names(auth, default_project.is_some(), exposure);
    let sub_repo_git_tools = zxcz_v1_sub_repo_git_tools(
        git_snapshot_supported,
        internal_posix_script_supported,
        git_read_native_supported,
        &supported_tools,
    );
    let sub_repo_file_tools: Vec<&str> = if sub_repo_file_read_supported
        && supported_tools
            .iter()
            .any(|supported| supported == "read_files")
    {
        vec!["read_files"]
    } else {
        Vec::new()
    };
    let experimental = capabilities
        .entry("experimental".to_string())
        .or_insert_with(|| json!({}));
    if let Some(experimental) = experimental.as_object_mut() {
        let mut zxcz_caps = json!({
            "surface": SURFACE_LABEL_ZXCZ_V1,
            "protocol_version": ZXCZ_V1_PROTOCOL_VERSION,
            "current_admission_seq": runtime.current_execution_admission_seq(),
            "metadata_source": metadata_source,
            "os": os,
            "arch": arch,
            "max_output_bytes": max_output_bytes,
            "supported_tools": supported_tools,
            "git_snapshot": git_snapshot_supported,
            "multi_repo": git_snapshot_supported,
            "remote_checkpoints": remote_checkpoints_supported,
            "managed_worktrees": managed_worktrees_supported,
            "sub_repo_git_tools": sub_repo_git_tools,
            "sub_repo_file_tools": sub_repo_file_tools,
        });
        if let Some(tier) = host_privacy_tier {
            zxcz_caps["host_privacy_tier"] = json!(tier);
            let scope = match tier {
                zxcz_core::runner_protocol::HostPrivacyTier::OsNamespace => {
                    "linux_user_uts_mount_shared_net_pid"
                }
                zxcz_core::runner_protocol::HostPrivacyTier::EnvAndRedaction => {
                    "env_and_redaction_only"
                }
                zxcz_core::runner_protocol::HostPrivacyTier::Partial => "partial",
                zxcz_core::runner_protocol::HostPrivacyTier::Off => "none",
            };
            zxcz_caps["os_isolation_scope"] = json!(scope);
        }
        experimental.insert("zxcz".to_string(), zxcz_caps);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mcp_request_inner(
    runtime: &ToolRuntime,
    request: JsonRpcRequest,
    auth: Option<&AuthContext>,
    window: Option<&crate::client_window::ClientWindow>,
    lifecycle: Option<&mut ToolRequestLifecycle>,
    model_ergonomics_out: Option<&mut Option<ModelErgonomicsRecord>>,
    correlation_out: Option<&mut crate::tool_runtime::ToolCallCorrelation>,
    canonical_result_out: Option<&mut Option<crate::tool_runtime::ToolResult>>,
    default_project: Option<&str>,
) -> McpOutcome {
    let exposure = runtime.runtime_info.mcp_tool_exposure.resolve(auth);
    let runtime_resource_method =
        matches!(request.method.as_str(), "resources/list" | "resources/read");

    if auth.is_some()
        && (matches!(
            request.method.as_str(),
            "initialize" | "ping" | "tools/list" | "notifications/initialized"
        ) || runtime_resource_method)
    {
        if let Some(outcome) = require_mcp_scope(auth, crate::auth::SCOPE_RUNTIME_READ) {
            return outcome;
        }
    }

    let is_hub_internal_rpc = matches!(
        request.method.as_str(),
        "zxcz/capture_checkpoint"
            | "zxcz/restore_checkpoint"
            | "zxcz/delete_checkpoints"
            | "zxcz/prepare_managed_worktree"
            | "zxcz/remove_managed_worktree"
    );

    if auth.is_some() && is_hub_internal_rpc {
        if let Err(description) = crate::auth::middleware::require_hub_control_plane_caller(auth) {
            return scope_forbidden(auth, None, description);
        }
        if let Some(outcome) = require_mcp_scope(auth, zxcz_core::authority::SCOPE_PROJECT_WRITE) {
            return outcome;
        }
    }

    if auth.is_some_and(|auth| !auth.is_bootstrap())
        && !is_hub_internal_rpc
        && !matches!(
            request.method.as_str(),
            "initialize"
                | "ping"
                | "tools/list"
                | "tools/call"
                | "notifications/initialized"
                | "resources/list"
                | "resources/read"
        )
    {
        return scope_forbidden(
            auth,
            None,
            "authenticated caller cannot call unknown MCP methods",
        );
    }

    if request.id.is_none() {
        return McpOutcome::Notification;
    }

    if request.jsonrpc.as_deref().unwrap_or("2.0") != "2.0" {
        return McpOutcome::BadRequest(rpc_error(request.id, -32600, "jsonrpc must be '2.0'"));
    }

    let id = request.id.clone();
    let response = match request.method.as_str() {
        "initialize" => {
            let mut payload = protocol::initialize_payload();
            payload["instructions"] = cli::initialize_instructions(default_project);
            attach_zxcz_v1_capabilities(&mut payload, runtime, auth, exposure, default_project)
                .await;
            rpc_result(id, payload)
        }
        "ping" => rpc_result(id, json!({})),
        "tools/list" => {
            let result = cli::tools_list_with_exposure(auth, default_project.is_some(), exposure);
            return McpOutcome::Ok(rpc_result(id, result));
        }
        "resources/list" => return resources::handle_list(id),
        "resources/read" => return resources::handle_read(request.params, id),
        "tools/call" => {
            return tools::handle_call(
                runtime,
                request.params,
                id,
                auth,
                window,
                lifecycle,
                model_ergonomics_out,
                correlation_out,
                canonical_result_out,
                default_project,
            )
            .await;
        }
        "notifications/initialized" => rpc_result(id, json!({})),
        "zxcz/capture_checkpoint"
        | "zxcz/restore_checkpoint"
        | "zxcz/delete_checkpoints"
        | "zxcz/prepare_managed_worktree"
        | "zxcz/remove_managed_worktree" => {
            return handle_hub_internal_rpc(
                runtime,
                &request.method,
                request.params,
                id,
                auth,
                default_project,
            )
            .await;
        }
        _ => {
            let body = rpc_error(id, -32601, format!("Method not found: {}", request.method));
            return McpOutcome::BadRequest(body);
        }
    };
    McpOutcome::Ok(response)
}

async fn handle_hub_internal_rpc(
    runtime: &ToolRuntime,
    method: &str,
    params: Value,
    id: Option<Value>,
    auth: Option<&AuthContext>,
    default_project: Option<&str>,
) -> McpOutcome {
    let Some(obj) = params.as_object() else {
        return McpOutcome::BadRequest(rpc_error(id, -32602, "params must be a JSON object"));
    };
    let resolve_project_arg = || -> Result<String, McpOutcome> {
        obj.get("project")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .or(default_project)
            .map(str::to_string)
            .ok_or_else(|| {
                McpOutcome::BadRequest(rpc_error(
                    id.clone(),
                    -32602,
                    "missing required field 'project'",
                ))
            })
    };
    let result = match method {
        "zxcz/capture_checkpoint" => {
            let project = match resolve_project_arg() {
                Ok(p) => p,
                Err(outcome) => return outcome,
            };
            let Some(turn_id) = obj.get("turn_id").and_then(Value::as_str) else {
                return McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    "missing required field 'turn_id'",
                ));
            };
            let max_bytes = match obj.get("max_new_file_size_bytes") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_u64() {
                    Some(n) => Some(n),
                    None => {
                        return McpOutcome::BadRequest(rpc_error(
                            id,
                            -32602,
                            "max_new_file_size_bytes must be a positive integer",
                        ));
                    }
                },
            };
            runtime
                .capture_checkpoint(&project, turn_id, max_bytes, auth)
                .await
        }
        "zxcz/restore_checkpoint" => {
            let project = match resolve_project_arg() {
                Ok(p) => p,
                Err(outcome) => return outcome,
            };
            let Some(turn_id) = obj.get("turn_id").and_then(Value::as_str) else {
                return McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    "missing required field 'turn_id'",
                ));
            };
            runtime.restore_checkpoint(&project, turn_id, auth).await
        }
        "zxcz/delete_checkpoints" => {
            let project = match resolve_project_arg() {
                Ok(p) => p,
                Err(outcome) => return outcome,
            };
            let Some(raw_cutoff) = obj.get("keep_newer_than") else {
                return McpOutcome::BadRequest(rpc_error(
                    id,
                    -32602,
                    "missing required field 'keep_newer_than'",
                ));
            };
            let cutoff = match crate::tool_runtime::checkpoints::parse_keep_newer_than(raw_cutoff) {
                Ok(ts) => ts,
                Err(error) => return McpOutcome::BadRequest(rpc_error(id, -32602, error)),
            };
            runtime.delete_checkpoints(&project, cutoff, auth).await
        }
        "zxcz/prepare_managed_worktree" => {
            let parse_opt_non_empty_str = |field: &str| -> Result<Option<String>, McpOutcome> {
                match obj.get(field) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
                    Some(Value::String(_)) => Err(McpOutcome::BadRequest(rpc_error(
                        id.clone(),
                        -32602,
                        format!("field '{field}' must be a non-empty string"),
                    ))),
                    Some(_) => Err(McpOutcome::BadRequest(rpc_error(
                        id.clone(),
                        -32602,
                        format!("field '{field}' must be a string"),
                    ))),
                }
            };
            let client_id = match parse_opt_non_empty_str("client_id") {
                Ok(v) => v,
                Err(outcome) => return outcome,
            };
            let path = match parse_opt_non_empty_str("path") {
                Ok(v) => v,
                Err(outcome) => return outcome,
            };
            let explicit_project = match parse_opt_non_empty_str("project") {
                Ok(v) => v,
                Err(outcome) => return outcome,
            };
            let base_ref = obj
                .get("base_ref")
                .and_then(Value::as_str)
                .map(str::to_string);
            let operation_id = obj
                .get("operation_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            let resume_project_id = obj
                .get("resume_project_id")
                .and_then(Value::as_str)
                .map(str::to_string);
            let expected_source_identity = match (
                obj.get("expected_source_project_id")
                    .and_then(Value::as_str),
                obj.get("expected_source_root_fingerprint")
                    .and_then(Value::as_str),
            ) {
                (Some(pid), Some(fp)) => Some((pid.to_string(), fp.to_string())),
                (None, None) => None,
                _ => {
                    return McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        "expected_source_project_id and expected_source_root_fingerprint must be provided together",
                    ));
                }
            };
            if let Some(project) = explicit_project {
                runtime
                    .prepare_managed_worktree_for_project(
                        &project,
                        client_id,
                        path,
                        base_ref,
                        operation_id,
                        resume_project_id,
                        expected_source_identity,
                        auth,
                    )
                    .await
            } else if let Some(path) = path {
                let Some(client_id) = client_id else {
                    return McpOutcome::BadRequest(rpc_error(
                        id,
                        -32602,
                        "missing required field 'client_id'",
                    ));
                };
                runtime
                    .prepare_managed_worktree(
                        client_id,
                        path,
                        base_ref,
                        operation_id,
                        resume_project_id,
                        expected_source_identity,
                        auth,
                    )
                    .await
            } else {
                let project = match resolve_project_arg() {
                    Ok(p) => p,
                    Err(outcome) => return outcome,
                };
                runtime
                    .prepare_managed_worktree_for_project(
                        &project,
                        client_id,
                        None,
                        base_ref,
                        operation_id,
                        resume_project_id,
                        expected_source_identity,
                        auth,
                    )
                    .await
            }
        }
        "zxcz/remove_managed_worktree" => {
            let project = match resolve_project_arg() {
                Ok(p) => p,
                Err(outcome) => return outcome,
            };
            let force = obj.get("force").and_then(Value::as_bool).unwrap_or(false);
            runtime.remove_managed_worktree(&project, force, auth).await
        }
        _ => unreachable!("hub internal rpc method checked above"),
    };
    McpOutcome::Ok(rpc_result(
        id,
        json!({
            "success": result.success,
            "output": result.output,
            "error": result.error,
        }),
    ))
}

fn require_mcp_scope(auth: Option<&AuthContext>, scope: &'static str) -> Option<McpOutcome> {
    let auth = auth?;
    if auth.has_scope(scope) {
        return None;
    }
    Some(scope_forbidden(
        Some(auth),
        Some(scope),
        format!("missing required scope: {}", scope),
    ))
}

fn scope_forbidden(
    auth: Option<&AuthContext>,
    required_scope: Option<&'static str>,
    description: impl Into<String>,
) -> McpOutcome {
    let body = crate::auth::scope_forbidden_body(auth, required_scope, description);
    McpOutcome::Forbidden {
        body,
        required_scope,
    }
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;

/// Exercise the `zxcz-v1` adapter from the shared local Runner test harness.
#[cfg(test)]
pub(crate) async fn cli_call_with_model_for_test(
    runtime: &ToolRuntime,
    tool: &str,
    arguments: Value,
    auth: &AuthContext,
) -> (Value, Value) {
    let params = if cli::is_direct(tool) {
        json!({"name": tool, "arguments": arguments})
    } else {
        json!({"name": "call_runtime_tool", "arguments": {"tool": tool, "arguments": arguments}})
    };
    let request = JsonRpcRequest {
        jsonrpc: Some("2.0".into()),
        method: "tools/call".into(),
        id: Some(json!(1)),
        params,
    };
    let mut canonical_result: Option<ToolResult> = None;
    let outcome = handle_mcp_request_inner(
        runtime,
        request,
        Some(auth),
        None,
        None,
        None,
        None,
        Some(&mut canonical_result),
        None,
    )
    .await;
    let McpOutcome::Ok(mut body) = outcome else {
        panic!("{outcome:?}")
    };
    let model = body["result"]["structuredContent"].clone();
    cli::project_response_for_zxcz_v1(Some(tool), &mut body, canonical_result);
    (model, body)
}

#[cfg(test)]
pub(crate) async fn cli_call_for_test(
    runtime: &ToolRuntime,
    tool: &str,
    arguments: Value,
    auth: &AuthContext,
) -> Value {
    cli_call_with_model_for_test(runtime, tool, arguments, auth)
        .await
        .1
}

/// Model results use this surface's recovery routes before text rendering.
#[cfg(test)]
pub(crate) fn cli_model_output_schema_for_test(tool: &str) -> Value {
    let mut schema = crate::tool_runtime::registry::output_schema_for_tool(tool);
    crate::model_surface::project_suggested_tool_call_schema(&mut schema, &|name| {
        cli::suggested_route(name)
    });
    schema
}
