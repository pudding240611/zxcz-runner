use serde::Deserialize;
use serde_json::{json, Value};

pub(super) const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
pub(super) const MCP_CLIENT_PROTOCOL_VERSION_2025_03: &str = "2025-03-26";
pub(super) const MCP_SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &[MCP_PROTOCOL_VERSION, MCP_CLIENT_PROTOCOL_VERSION_2025_03];

/// Single source of truth for the JSON-RPC methods advertised by `GET /mcp`.
/// Must match the facade router; pinned by `mcp_info_advertised_methods_match_dispatch`.
pub(super) const MCP_INFO_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "notifications/initialized",
];

#[derive(Debug, Deserialize)]
pub(super) struct JsonRpcRequest {
    #[serde(default)]
    pub(super) jsonrpc: Option<String>,
    pub(super) method: String,
    #[serde(default)]
    pub(super) params: Value,
    #[serde(default)]
    pub(super) id: Option<Value>,
}

pub(super) fn initialize_payload() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {
                "listChanged": false
            },
            "resources": {
                "subscribe": false,
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "zxcz-runner",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}
