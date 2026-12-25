//! Canonical MCP invocation metadata. Parse `_wc` directly into runtime types;
//! the business arguments and runtime authorization remain separate.
use super::{ToolInvocationMetadata, ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME};
use serde_json::Value;

pub(super) const MCP_INVOCATION_ENVELOPE_FIELD: &str = "_wc";

#[derive(Debug, Default)]
pub(in crate::mcp) struct McpInvocationEnvelope {
    pub(in crate::mcp) metadata: ToolInvocationMetadata,
}

pub(super) fn mcp_invocation_envelope_supported_fields(tool: &str) -> Vec<&'static str> {
    if tool == ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME
        || crate::tool_runtime::execution_control::supported(tool)
    {
        vec!["compact_execution"]
    } else {
        Vec::new()
    }
}

pub(super) fn mcp_invocation_fields_for_surface(tool: &str, full: bool) -> Vec<&'static str> {
    if !full {
        return Vec::new();
    }
    mcp_invocation_envelope_supported_fields(tool)
}

fn unsupported_invocation_field(field: &str, tool: &str, allowed: &[&'static str]) -> String {
    // Unknown envelope keys are untrusted caller text. Reflect only short,
    // ASCII identifier-like typos; never echo long, multiline or opaque keys.
    let field = if !field.is_empty()
        && field.len() <= 64
        && field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        field
    } else {
        "<redacted>"
    };
    let supported = if allowed.is_empty() {
        "none".to_string()
    } else {
        allowed.join(", ")
    };
    format!("unsupported _wc field '{field}' for tool '{tool}'; supported _wc fields: {supported}")
}

pub(super) fn validate_mcp_invocation_envelope_for_target(
    envelope: &McpInvocationEnvelope,
    tool: &str,
) -> Result<(), String> {
    let allowed = mcp_invocation_envelope_supported_fields(tool);
    if envelope.metadata.compact_execution && !allowed.contains(&"compact_execution") {
        return Err(unsupported_invocation_field(
            "compact_execution",
            tool,
            &allowed,
        ));
    }
    Ok(())
}

pub(in crate::mcp) fn parse_mcp_invocation_envelope(
    tool_name: &str,
    arguments: &mut Value,
    full_invocation: bool,
) -> Result<McpInvocationEnvelope, String> {
    let Some(object) = arguments.as_object_mut() else {
        return Ok(McpInvocationEnvelope::default());
    };
    if !full_invocation && !object.contains_key(MCP_INVOCATION_ENVELOPE_FIELD) {
        return Ok(McpInvocationEnvelope::default());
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
                "legacy MCP invocation field '{legacy}' is no longer supported; use '_wc'"
            ));
        }
    }

    let Some(value) = object.remove(MCP_INVOCATION_ENVELOPE_FIELD) else {
        return Ok(McpInvocationEnvelope::default());
    };
    let Value::Object(mut envelope) = value else {
        return Err("field '_wc' must be a closed invocation metadata object".to_string());
    };
    let allowed = mcp_invocation_fields_for_surface(tool_name, full_invocation);
    if let Some(key) = envelope.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(unsupported_invocation_field(key, tool_name, &allowed));
    }

    let compact_execution = match envelope.remove("compact_execution") {
        None => false,
        Some(Value::Bool(value)) => value,
        Some(_) => return Err("_wc.compact_execution must be a boolean".to_string()),
    };
    let parsed = McpInvocationEnvelope {
        metadata: ToolInvocationMetadata {
            compact_execution,
            discovery_tools: None,
        },
    };
    debug_assert!(envelope.is_empty());
    Ok(parsed)
}
