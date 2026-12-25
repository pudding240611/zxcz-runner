//! Kernel capability and scope admission. Checks do not dispatch or record effects.

use super::{ToolCallErrorStatus, ToolCallOutcome, ToolProtocolCapabilities};
use crate::auth::scopes::OAuthToolScopePolicy;
use crate::auth::AuthContext;
use crate::tool_runtime::tool_definition::{
    runtime_tool_operator_extension_family, ToolOperatorExtensionFamily,
};

/// Shared scope projection for authenticated discovery surfaces. Operator
/// extensions always require their declared authority.
pub(crate) fn runtime_tool_scope_allows_discovery(
    auth: Option<&AuthContext>,
    tool_name: &str,
) -> bool {
    let requires_check = auth.is_some()
        || runtime_tool_operator_extension_family(tool_name).is_some()
        || matches!(
            crate::auth::scopes::oauth_scope_policy_for_runtime_tool(tool_name),
            OAuthToolScopePolicy::RequireAny(_)
        );
    !requires_check || check_runtime_tool_scope(auth, tool_name).is_ok()
}

pub(crate) fn check_runtime_tool_scope(
    auth: Option<&AuthContext>,
    tool_name: &str,
) -> Result<(), ToolCallErrorStatus> {
    let policy = crate::auth::scopes::oauth_scope_policy_for_runtime_tool(tool_name);
    let Some(auth) = auth else {
        let required_explicit_scope = match policy {
            OAuthToolScopePolicy::RequireAny(scopes) => {
                if scopes
                    .iter()
                    .copied()
                    .all(crate::auth::scopes::scope_requires_explicit_unauthenticated_authority)
                {
                    return Err(ToolCallErrorStatus::InsufficientScope {
                        required_scope: None,
                        description: format!("missing any required scope: {}", scopes.join(", ")),
                    });
                }
                None
            }
            OAuthToolScopePolicy::Require(scope) if scope == crate::auth::SCOPE_ADMIN => {
                Some(scope)
            }
            OAuthToolScopePolicy::RequireAll(scopes) => scopes
                .iter()
                .copied()
                .find(|scope| *scope == crate::auth::SCOPE_ADMIN),
            _ => None,
        };
        if let Some(scope) = required_explicit_scope {
            return Err(ToolCallErrorStatus::InsufficientScope {
                required_scope: Some(scope),
                description: format!("missing required scope: {scope}"),
            });
        }
        return Ok(());
    };

    match policy {
        OAuthToolScopePolicy::RequireAny(scopes) => {
            if scopes.iter().copied().any(|scope| auth.has_scope(scope)) {
                Ok(())
            } else {
                Err(ToolCallErrorStatus::InsufficientScope {
                    required_scope: None,
                    description: format!("missing any required scope: {}", scopes.join(", ")),
                })
            }
        }
        OAuthToolScopePolicy::Require(scope) => {
            if auth.has_scope(scope) {
                Ok(())
            } else {
                Err(ToolCallErrorStatus::InsufficientScope {
                    required_scope: Some(scope),
                    description: format!("missing required scope: {}", scope),
                })
            }
        }
        OAuthToolScopePolicy::RequireAll(scopes) => {
            if let Some(scope) = scopes.iter().copied().find(|scope| !auth.has_scope(scope)) {
                Err(ToolCallErrorStatus::InsufficientScope {
                    required_scope: Some(scope),
                    description: format!("missing required scope: {}", scope),
                })
            } else {
                Ok(())
            }
        }
        OAuthToolScopePolicy::Unknown => {
            if auth.is_bootstrap() {
                Ok(())
            } else {
                Err(ToolCallErrorStatus::InsufficientScope {
                    required_scope: None,
                    description: "runtime tool has no declared scope policy".to_string(),
                })
            }
        }
    }
}

pub(super) fn check_protocol_capabilities(
    tool_name: &str,
    capabilities: ToolProtocolCapabilities,
) -> Result<(), ToolCallOutcome> {
    let operator_extension_family = runtime_tool_operator_extension_family(tool_name);
    if matches!(
        operator_extension_family,
        Some(ToolOperatorExtensionFamily::TraceDiagnostics)
    ) && !capabilities.trace_diagnostics
    {
        return Err(ToolCallOutcome::rejected(
            ToolCallErrorStatus::InvalidArguments {
                message: "Tool trace diagnostics are available only on Stateless MCP 2026"
                    .to_string(),
            },
        ));
    }
    Ok(())
}
