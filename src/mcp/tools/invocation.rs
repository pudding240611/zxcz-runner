//! Canonical MCP invocation metadata. On `zxcz-v1`, `_wc` and legacy sidecar
//! fields are rejected rather than silently ignored.
use super::ToolInvocationMetadata;
use serde_json::Value;

pub(super) const MCP_INVOCATION_ENVELOPE_FIELD: &str = "_wc";

#[derive(Debug, Default)]
pub(in crate::mcp) struct McpInvocationEnvelope {
    pub(in crate::mcp) metadata: ToolInvocationMetadata,
}

pub(in crate::mcp) fn parse_mcp_invocation_envelope(
    arguments: &mut Value,
) -> Result<McpInvocationEnvelope, String> {
    let Some(object) = arguments.as_object_mut() else {
        return Ok(McpInvocationEnvelope::default());
    };
    if object.contains_key(MCP_INVOCATION_ENVELOPE_FIELD) {
        return Err("Invocation sidecars are unavailable on the zxcz-v1 surface".to_string());
    }
    for legacy in [
        "_session_id",
        "_recording_session_id",
        "_ack_session_message_ids",
        "_ack_ref",
        "_resolve_session_message",
        "_window_reply",
        "_context_request",
        "_control",
    ] {
        if object.contains_key(legacy) {
            return Err(format!(
                "legacy MCP invocation field '{legacy}' is no longer supported"
            ));
        }
    }
    Ok(McpInvocationEnvelope::default())
}
