//! Connection-configured, request-local MCP ergonomics for `zxcz-v1`.
//! These headers are preferences, never capability or authority claims.
//!
//! During migration, both `X-Zxcz-MCP-*` (canonical) and `X-WebCodex-MCP-*`
//! (legacy alias) are accepted. If both headers are sent with differing values,
//! resolution fails closed.
use crate::mcp_host::{
    McpHostConfig, McpHostPolicySelection, McpHostPolicySource, McpHostProfile,
    McpHostRuntimePolicy,
};
use salvo::http::HeaderMap;

pub(super) const PROFILE_HEADER: &str = "x-zxcz-mcp-profile";
pub(super) const BUDGET_HEADER: &str = "x-zxcz-mcp-budget-secs";
pub(super) const SURFACE_HEADER: &str = "x-zxcz-mcp-surface";
pub(super) const PROJECT_HEADER: &str = "x-zxcz-mcp-project";

pub(super) const LEGACY_PROFILE_HEADER: &str = "x-webcodex-mcp-profile";
pub(super) const LEGACY_BUDGET_HEADER: &str = "x-webcodex-mcp-budget-secs";
pub(super) const LEGACY_SURFACE_HEADER: &str = "x-webcodex-mcp-surface";
pub(super) const LEGACY_PROJECT_HEADER: &str = "x-webcodex-mcp-project";

/// Canonical `zxcz-v1` MCP surface. Legacy `adaptive` and `cli` surfaces are retired.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum McpSurface {
    #[default]
    ZxczV1,
}

pub(super) fn resolve_surface(headers: &HeaderMap) -> Result<McpSurface, &'static str> {
    match singleton_dual_stack(headers, SURFACE_HEADER, LEGACY_SURFACE_HEADER)? {
        None | Some("zxcz-v1") => Ok(McpSurface::ZxczV1),
        Some(_) => Err("X-Zxcz-MCP-Surface must be zxcz-v1"),
    }
}

pub(super) fn resolve_default_project(headers: &HeaderMap) -> Result<Option<String>, &'static str> {
    let Some(value) = singleton_dual_stack(headers, PROJECT_HEADER, LEGACY_PROJECT_HEADER)? else {
        return Ok(None);
    };
    // A saved server-issued reference is principal/root-bound. A configured
    // runtime ID has exactly the same resolver semantics as an explicit tool
    // argument. Never accept short names or infer a target from discovery.
    let reference = matches!(
        webcodex_core::model_reference::parse_model_reference(
            value,
            webcodex_core::model_reference::ModelReferenceKind::Project,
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
    let profile = singleton_dual_stack(headers, PROFILE_HEADER, LEGACY_PROFILE_HEADER)?;
    let budget = singleton_dual_stack(headers, BUDGET_HEADER, LEGACY_BUDGET_HEADER)?;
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

fn singleton_dual_stack<'a>(
    headers: &'a HeaderMap,
    primary: &str,
    legacy: &str,
) -> Result<Option<&'a str>, &'static str> {
    let primary_value = singleton(headers, primary)?;
    let legacy_value = singleton(headers, legacy)?;
    match (primary_value, legacy_value) {
        (Some(p), Some(l)) if p == l => Ok(Some(p)),
        (Some(_), Some(_)) => Err("Conflicting X-Zxcz-MCP-* and X-WebCodex-MCP-* headers"),
        (Some(p), None) => Ok(Some(p)),
        (None, Some(l)) => Ok(Some(l)),
        (None, None) => Ok(None),
    }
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
