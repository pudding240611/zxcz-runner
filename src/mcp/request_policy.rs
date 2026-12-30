//! Connection-configured, request-local MCP ergonomics for `zxcz-v1`.
//! These headers are preferences, never capability or authority claims.
//!
//! Only canonical `X-Zxcz-MCP-*` headers are recognized; legacy
//! `X-WebCodex-MCP-*` headers are retired and ignored.
use crate::mcp_host::{
    McpHostConfig, McpHostPolicySelection, McpHostPolicySource, McpHostProfile,
    McpHostRuntimePolicy,
};
use salvo::http::HeaderMap;

pub(super) const PROFILE_HEADER: &str = "x-zxcz-mcp-profile";
pub(super) const BUDGET_HEADER: &str = "x-zxcz-mcp-budget-secs";
pub(super) const SURFACE_HEADER: &str = "x-zxcz-mcp-surface";
pub(super) const PROJECT_HEADER: &str = "x-zxcz-mcp-project";
pub(super) const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
pub(super) const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
pub(super) const ACTION_ID_HEADER: &str = "x-zxcz-action-id";
pub(super) const PARENT_ACTION_ID_HEADER: &str = "x-zxcz-parent-action-id";

/// Enforce anti-smuggling header invariants on `/mcp`:
/// - `Mcp-Session-Id` must appear at most once and contain bounded ASCII without commas/controls.
/// - Every `X-Zxcz-MCP-*` header (known or unknown) must appear at most once.
/// - Optional `X-Zxcz-Action-Id` and `X-Zxcz-Parent-Action-Id` must appear at most once and be valid UUIDv7.
pub(super) fn validate_singleton_mcp_headers(headers: &HeaderMap) -> Result<(), &'static str> {
    if let Some(session_id) = singleton(headers, MCP_SESSION_ID_HEADER)? {
        if session_id.is_empty()
            || session_id.len() > 256
            || session_id.contains(',')
            || session_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(
                "Mcp-Session-Id must be a single bounded token without whitespace or commas",
            );
        }
    }
    if let Some(proto) = singleton(headers, MCP_PROTOCOL_VERSION_HEADER)? {
        if proto.is_empty()
            || proto.len() > 64
            || proto.contains(',')
            || proto.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(
                "Mcp-Protocol-Version must be a single bounded token without whitespace or commas",
            );
        }
    }

    let mut seen_zxcz_mcp = std::collections::HashSet::new();
    for name in headers.keys() {
        let lower = name.as_str();
        if !lower.starts_with("x-zxcz-mcp-") {
            continue;
        }
        if !seen_zxcz_mcp.insert(lower) || headers.get_all(name).iter().count() > 1 {
            return Err("X-Zxcz-MCP-* headers must not be repeated");
        }
        if let Some(raw) = headers.get(name) {
            let text = raw
                .to_str()
                .map_err(|_| "X-Zxcz-MCP-* headers must contain ASCII text")?;
            if text.contains(',') || text.chars().any(char::is_control) {
                return Err("X-Zxcz-MCP-* headers must be a single value without commas");
            }
        }
    }

    for (header, err_msg) in [
        (
            ACTION_ID_HEADER,
            "X-Zxcz-Action-Id must be a single valid UUIDv7",
        ),
        (
            PARENT_ACTION_ID_HEADER,
            "X-Zxcz-Parent-Action-Id must be a single valid UUIDv7",
        ),
    ] {
        if let Some(raw) = singleton(headers, header)? {
            if crate::action_audit::validate_uuidv7(raw).is_none() {
                return Err(err_msg);
            }
        }
    }

    Ok(())
}

/// Canonical `zxcz-v1` MCP surface. Legacy `adaptive` and `cli` surfaces are retired.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum McpSurface {
    #[default]
    ZxczV1,
}

pub(super) fn resolve_surface(headers: &HeaderMap) -> Result<McpSurface, &'static str> {
    match singleton(headers, SURFACE_HEADER)? {
        None | Some("zxcz-v1") => Ok(McpSurface::ZxczV1),
        Some(_) => Err("X-Zxcz-MCP-Surface must be zxcz-v1"),
    }
}

pub(super) fn resolve_default_project(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let Some(value) = singleton(headers, PROJECT_HEADER)? else {
        return Ok(None);
    };
    // A saved server-issued reference is principal/root-bound. A configured
    // runtime ID has exactly the same resolver semantics as an explicit tool
    // argument. Never accept short names or infer a target from discovery.
    let reference = matches!(
        zxcz_core::model_reference::parse_model_reference(
            value,
            zxcz_core::model_reference::ModelReferenceKind::Project,
        ),
        Some(Ok(_))
    );
    let runtime_id = value
        .strip_prefix("agent:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(runner, project)| {
            !runner.is_empty() && !project.is_empty() && !project.contains(':')
        });
    if value.len() > 512
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
        || !(reference || runtime_id)
    {
        return Err("X-Zxcz-MCP-Project must be a bounded ~p<n> project_ref or full agent:<runner>:<project> id");
    }
    Ok(Some(value.to_string()))
}

/// Resolve every request independently. Omission uses the deployment snapshot;
/// no ClientWindow, Session, brand, credential or preceding request is consulted.
/// A client may select a different waiting strategy, but cannot enlarge the
/// deployment's Host budget. This does not change any execution lifetime.
pub(super) fn resolve(
    headers: &HeaderMap,
    default: McpHostRuntimePolicy,
) -> Result<McpHostPolicySelection, &'static str> {
    let profile = singleton(headers, PROFILE_HEADER)?;
    let budget = singleton(headers, BUDGET_HEADER)?;
    let source = |present| {
        if present {
            McpHostPolicySource::RequestHeader
        } else {
            McpHostPolicySource::Deployment
        }
    };
    let profile_source = source(profile.is_some());
    let budget_source = source(budget.is_some());
    let profile = match profile {
        None => default.profile,
        Some("direct") => McpHostProfile::Direct,
        Some(_) => return Err("X-Zxcz-MCP-Profile must be direct"),
    };
    let requested_budget_secs = budget
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or("X-Zxcz-MCP-Budget-Secs must be a positive integer")
        })
        .transpose()?;
    let effective =
        if profile_source == McpHostPolicySource::Deployment && requested_budget_secs.is_none() {
            default
        } else {
            McpHostConfig {
                profile,
                host_budget_secs: Some(
                    requested_budget_secs
                        .unwrap_or(default.host_budget_secs)
                        .min(default.host_budget_secs),
                ),
            }
            .runtime_policy()
            .with_timing_overrides(default.request_timing_overrides())
        };
    Ok(McpHostPolicySelection {
        effective,
        profile_source,
        budget_source,
        requested_budget_secs,
        deployment_budget_secs: default.host_budget_secs,
    })
}

fn singleton<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("MCP request policy headers must not be repeated");
    }
    value
        .to_str()
        .map(|value| Some(value.trim()))
        .map_err(|_| "MCP request policy headers must contain ASCII text")
}

#[cfg(test)]
mod tests {
    use super::*;
    use salvo::http::HeaderValue;

    #[test]
    fn singleton_mcp_headers_reject_duplicates_and_non_v7_action_ids() {
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(MCP_SESSION_ID_HEADER, HeaderValue::from_static("sess-123"));
        ok_headers.insert(SURFACE_HEADER, HeaderValue::from_static("zxcz-v1"));
        ok_headers.insert(
            ACTION_ID_HEADER,
            HeaderValue::from_static("0195a3f2-7c40-7000-8000-000000000001"),
        );
        ok_headers.insert(
            PARENT_ACTION_ID_HEADER,
            HeaderValue::from_static("0195a3f2-7c40-7000-8000-000000000002"),
        );
        assert!(validate_singleton_mcp_headers(&ok_headers).is_ok());

        let mut dup_session = HeaderMap::new();
        dup_session.append(MCP_SESSION_ID_HEADER, HeaderValue::from_static("a"));
        dup_session.append(MCP_SESSION_ID_HEADER, HeaderValue::from_static("b"));
        assert!(validate_singleton_mcp_headers(&dup_session).is_err());

        let mut dup_zxcz = HeaderMap::new();
        dup_zxcz.append("x-zxcz-mcp-custom", HeaderValue::from_static("1"));
        dup_zxcz.append("x-zxcz-mcp-custom", HeaderValue::from_static("2"));
        assert!(validate_singleton_mcp_headers(&dup_zxcz).is_err());

        let mut v4_action = HeaderMap::new();
        v4_action.insert(
            ACTION_ID_HEADER,
            HeaderValue::from_static("550e8400-e29b-41d4-a716-446655440000"),
        );
        assert!(validate_singleton_mcp_headers(&v4_action).is_err());
    }
}
