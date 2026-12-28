use super::protocol::{JsonRpcRequest, MCP_SUPPORTED_PROTOCOL_VERSIONS};
use super::response::rpc_error_with_data;
use salvo::prelude::Request;
use serde_json::{json, Value};

pub(super) const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
pub(super) const MCP_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

pub(super) fn request_header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn unsupported_protocol_version(id: Option<Value>, requested: &str) -> Value {
    rpc_error_with_data(
        id,
        MCP_UNSUPPORTED_PROTOCOL_VERSION,
        format!("Unsupported MCP protocol version: {requested}"),
        json!({
            "supported": MCP_SUPPORTED_PROTOCOL_VERSIONS,
            "requested": requested,
        }),
    )
}

/// Validate optional `Mcp-Protocol-Version` HTTP header on `POST /mcp`.
/// Omission is allowed for standard `zxcz-v1` streamable HTTP clients.
pub(super) fn validate_http_protocol(req: &Request, request: &JsonRpcRequest) -> Result<(), Value> {
    if let Some(header_version) = request_header(req, MCP_PROTOCOL_VERSION_HEADER) {
        if !MCP_SUPPORTED_PROTOCOL_VERSIONS.contains(&header_version) {
            return Err(unsupported_protocol_version(
                request.id.clone(),
                header_version,
            ));
        }
    }
    Ok(())
}
