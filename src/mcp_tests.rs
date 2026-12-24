use super::*;
use crate::runner_protocol::{
    RunnerCapabilities, RunnerPollRequest, RunnerProjectSummary, RunnerRegisterRequest,
    RunnerResultRequest,
};

#[test]
fn mcp_job_audit_correlation_keeps_only_stable_job_identity() {
    let handoff = json!({
        "result": {
            "structuredContent": {
                "success": true,
                "output": {
                    "promoted_to_job": true,
                    "job_id": "wc_job_background_123",
                    "observation_token": "opaque-token-must-not-be-recorded"
                }
            }
        }
    });
    let correlated = mcp_tool_job_audit_correlation(Some("run_shell"), &handoff);
    assert_eq!(
        correlated.async_job_id.as_deref(),
        Some("wc_job_background_123")
    );
    assert!(correlated.observed_job_ids.is_empty());

    let sparse_pending = json!({
        "result": {
            "structuredContent": {
                "success": true,
                "output": {
                    "execution_state": "pending",
                    "continuation": {
                        "tool": "observe_jobs",
                        "arguments": {"items": [{"job_id": "wc_job_sparse_pending_123"}]}
                    }
                }
            }
        }
    });
    let correlated = mcp_tool_job_audit_correlation(Some("run_process"), &sparse_pending);
    assert_eq!(
        correlated.async_job_id.as_deref(),
        Some("wc_job_sparse_pending_123"),
        "model-sparse pending handoff must retain originating Job identity in ActionAudit"
    );

    let observed = json!({
        "result": {
            "structuredContent": {
                "success": true,
                "output": {
                    "items": [
                        {"job_id": "wc_job_background_123", "project": "agent:special:demo", "observation_token": "one"},
                        {"job_id": "wc_job_second_456", "project": "agent:special:demo", "observation_token": "two"},
                        {"job_id": "wc_job_background_123", "project": "agent:special:demo", "observation_token": "duplicate"},
                        {"job_id": "../unsafe"}
                    ]
                }
            }
        }
    });
    let correlated = mcp_tool_job_audit_correlation(Some("observe_jobs"), &observed);
    assert_eq!(
        correlated.observed_job_ids,
        vec![
            "wc_job_background_123".to_string(),
            "wc_job_second_456".to_string()
        ]
    );
    assert!(correlated.async_job_id.is_none());
    assert_eq!(
        correlated.resolved_project.as_deref(),
        Some("agent:special:demo")
    );

    let mixed_projects = json!({
        "result": {"structuredContent": {"success": true, "output": {"items": [
            {"job_id": "wc_job_background_123", "project": "agent:special:demo"},
            {"job_id": "wc_job_second_456", "project": "agent:special:other"}
        ]}}}
    });
    assert!(
        mcp_tool_job_audit_correlation(Some("observe_jobs"), &mixed_projects)
            .resolved_project
            .is_none(),
        "a multi-Project observe_jobs call must not be assigned to one Project"
    );

    let ids = mcp_tool_action_audit_ids(
        true,
        &crate::tool_runtime::ToolCallCorrelation::default(),
        Some(&correlated),
    )
    .unwrap();
    assert_eq!(
        ids,
        json!({"observed_job_ids":["wc_job_background_123","wc_job_second_456"]})
    );
    assert!(!ids.to_string().contains("token"));
}

fn test_runtime() -> ToolRuntime {
    ToolRuntime::new_for_tests()
}

/// Build a runtime with an explicit MCP startup snapshot, so tests assert the
/// frozen values instead of holding process-global env guards across requests.
fn test_runtime_with_mcp_snapshot(
    compact_schemas: bool,
    apps_enabled: bool,
    text_json_compat_enabled: bool,
) -> ToolRuntime {
    ToolRuntime::new(
        std::sync::Arc::new(crate::runner_http::RunnerRegistry::default()),
        std::sync::Arc::new(crate::tool_runtime::RuntimeInfo {
            mcp_compact_schemas: compact_schemas,
            mcp_apps_enabled: apps_enabled,
            mcp_text_json_compat_enabled: text_json_compat_enabled,
            ..Default::default()
        }),
    )
}

fn test_runtime_with_mcp_settings(compact_schemas: bool, apps_enabled: bool) -> ToolRuntime {
    test_runtime_with_mcp_snapshot(compact_schemas, apps_enabled, false)
}

fn rpc(method: &str, id: Option<Value>, params: Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: Some("2.0".to_string()),
        method: method.to_string(),
        params,
        id,
    }
}

fn adaptive_runtime_gateway_params(tool: &str, arguments: Value) -> Value {
    json!({
        "name": crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
        "arguments": {"tool": tool, "arguments": arguments}
    })
}

fn mcp_2026_params(mut params: Value) -> Value {
    params
        .as_object_mut()
        .expect("MCP params must be an object")
        .insert(
            "_meta".to_string(),
            json!({
                "io.modelcontextprotocol/protocolVersion": MCP_STATELESS_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            }),
        );
    params
}

fn mcp_2026_ui_params(mut params: Value) -> Value {
    params
        .as_object_mut()
        .expect("MCP params must be an object")
        .insert(
            "_meta".to_string(),
            json!({
                "io.modelcontextprotocol/protocolVersion": MCP_STATELESS_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": {
                        "io.modelcontextprotocol/ui": {
                            "mimeTypes": ["text/html;profile=mcp-app"]
                        }
                    }
                }
            }),
        );
    params
}

#[path = "mcp_tests/cli.rs"]
mod cli;
#[path = "mcp_tests/conformance.rs"]
mod conformance;
#[path = "mcp_tests/execution_control.rs"]
mod execution_control;
#[path = "mcp_tests/execution_feedback.rs"]
mod execution_feedback;
#[path = "mcp_tests/experience_baseline.rs"]
mod experience_baseline;
#[path = "mcp_tests/fixed_scope.rs"]
mod fixed_scope;
#[path = "mcp_tests/http_transport.rs"]
mod http_transport;
#[path = "mcp_tests/model_ergonomics.rs"]
mod model_ergonomics;
#[path = "mcp_tests/model_surface.rs"]
mod model_surface;
#[path = "mcp_tests/project_discovery.rs"]
mod project_discovery;
#[path = "mcp_tests/protocol.rs"]
mod protocol;
#[path = "mcp_tests/request_policy.rs"]
mod request_policy;
#[path = "mcp_tests/response.rs"]
mod response_tests;
#[path = "mcp_tests/runner_discovery.rs"]
mod runner_discovery;
#[path = "mcp_tests/runtime_tools.rs"]
mod runtime_tools;
#[path = "mcp_tests/structured_failure.rs"]
mod structured_failure;
#[path = "mcp_tests/tool_exposure.rs"]
mod tool_exposure;
#[path = "mcp_tests/tools.rs"]
mod tools;
#[path = "mcp_tests/zxcz_v1.rs"]
mod zxcz_v1;

// =========================================================================
// HTTP integration tests — exercise the real Salvo router + AuthMiddleware.
// =========================================================================

use crate::test_support::{seed_user, test_config, test_db};
use salvo::test::{ResponseExt, TestClient};
use salvo::Service;

fn build_test_router(
    config: Arc<crate::Config>,
    db: Arc<crate::Database>,
    runtime: Arc<ToolRuntime>,
) -> Router {
    Router::new()
        .hoop(affix_state::inject(config))
        .hoop(affix_state::inject(db))
        .hoop(affix_state::inject(runtime))
        .push(
            Router::with_path("mcp")
                .hoop(crate::AuthMiddleware)
                .get(mcp_info)
                .post(mcp_post),
        )
}

fn effective_status(resp: &Response) -> StatusCode {
    resp.status_code.unwrap_or(StatusCode::OK)
}

async fn handle_with_app_policy(
    runtime: &ToolRuntime,
    request: JsonRpcRequest,
    auth: Option<&crate::auth::AuthContext>,
    enabled: bool,
) -> McpOutcome {
    let protocol_era = super::inferred_protocol_era(&request);
    super::handle_mcp_request_with_lifecycle(
        runtime,
        request,
        auth,
        protocol_era,
        None,
        None,
        None,
        crate::model_surface::effective_mcp_compact_schemas(
            crate::config::mcp_compact_schemas_override(),
        ),
        enabled,
        None,
    )
    .await
}
