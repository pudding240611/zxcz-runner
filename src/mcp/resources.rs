//! Slim MCP resource surface. Bundled MCP Apps and artifact/snapshot resources
//! are retired; `resources/list` returns an empty catalog and `resources/read`
//! returns standard resource-not-found.

use super::protocol::request_client_capabilities;
use super::response::{mcp_stateless_result, rpc_error, rpc_error_with_data, rpc_result};
use super::McpOutcome;
use serde_json::{json, Value};

const MCP_UI_EXTENSION: &str = "io.modelcontextprotocol/ui";
const MCP_UI_RESOURCE_MIME_TYPE: &str = "text/html;profile=mcp-app";

pub(super) fn request_supports_mcp_apps(params: &Value) -> bool {
    let Some(extension) = request_client_capabilities(params)
        .and_then(|capabilities| capabilities.get("extensions"))
        .and_then(|extensions| extensions.get(MCP_UI_EXTENSION))
        .and_then(Value::as_object)
    else {
        return false;
    };
    match extension.get("mimeTypes").and_then(Value::as_array) {
        Some(mime_types) => mime_types
            .iter()
            .any(|mime| mime.as_str() == Some(MCP_UI_RESOURCE_MIME_TYPE)),
        None => false,
    }
}

pub(super) fn mcp_app_enabled(
    server_apps_enabled: bool,
    stateless_2026: bool,
    params: &Value,
) -> bool {
    server_apps_enabled && stateless_2026 && request_supports_mcp_apps(params)
}

pub(super) fn server_capabilities(apps_enabled: bool) -> Value {
    let mut capabilities = json!({
        "tools": { "listChanged": false },
        "resources": { "listChanged": false, "subscribe": false }
    });
    if apps_enabled {
        capabilities["extensions"] = json!({
            MCP_UI_EXTENSION: {
                "mimeTypes": [MCP_UI_RESOURCE_MIME_TYPE]
            }
        });
    }
    capabilities
}

pub(super) fn handle_list(id: Option<Value>) -> McpOutcome {
    let result = json!({ "resources": [] });
    McpOutcome::Ok(rpc_result(id, mcp_stateless_result(result, true)))
}

fn resource_not_found(id: Option<Value>, uri: &str) -> McpOutcome {
    McpOutcome::BadRequest(rpc_error_with_data(
        id,
        -32602,
        format!("Resource not found: {uri}"),
        json!({ "uri": uri }),
    ))
}

pub(super) fn handle_read(params: Value, id: Option<Value>) -> McpOutcome {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return McpOutcome::BadRequest(rpc_error(id, -32602, "Invalid params: uri is required"));
    };
    resource_not_found(id, uri)
}
