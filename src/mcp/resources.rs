//! Slim MCP resource surface. Bundled MCP Apps and artifact/snapshot resources
//! are retired; `resources/list` returns an empty catalog and `resources/read`
//! returns standard resource-not-found.

use super::response::{rpc_error, rpc_error_with_data, rpc_result};
use super::McpOutcome;
use serde_json::{json, Value};

pub(super) fn handle_list(id: Option<Value>) -> McpOutcome {
    McpOutcome::Ok(rpc_result(id, json!({ "resources": [] })))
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
