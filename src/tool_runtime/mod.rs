//! Tool Runtime — unified execution layer for MCP and REST.
//!
//! Protocol adapters call `ToolRuntime::call_tool_with_invocation_metadata()` or
//! `ToolRuntime::dispatch_with_auth()`. No HTTP framework types here — pure Rust I/O.

pub mod activity;
pub(crate) mod admin_dashboard;
mod changes;
mod discovery_tools;
mod dispatch;
mod edit_outcome;
mod edit_tool_telemetry;
pub(crate) mod execution_admissions;
pub(crate) mod execution_control;
mod execution_outcome;
mod file_tools;
pub(crate) mod files;
mod git;
mod git_committed;
mod git_review;
mod git_review_snapshot;
mod git_tools;
mod helpers;
mod hygiene;
mod hygiene_tools;
pub(crate) mod job_audit;
mod job_query;
mod job_tools;
mod jobs;
pub(crate) mod kernel;
mod mcp_timing;
pub(crate) mod model_ergonomics_telemetry;
pub(crate) mod observations;
mod observe_jobs;
mod patch;
mod patch_tools;
pub(crate) mod permissions;
mod presentation;
mod process;
mod project_resolution;
mod project_tools;
mod projection_text;
mod projects;
mod read_cache;
mod read_files;
mod read_revisions;
mod result_projection;
pub(crate) mod return_timing;
mod review_changes;
mod runner_authorization;
mod runner_config;
mod runtime;
mod runtime_compatibility;
mod runtime_info;
pub(crate) mod runtime_metrics;
mod search_project_texts;
mod shell;
mod shell_tools;
mod structured_execution;
mod surface;
mod trace_diagnostics;
mod workspace_reads;

use crate::auth::AuthContext;
use sha2::{Digest, Sha256};

#[cfg(test)]
pub(crate) use git::{framed_clean_show_changes_test_stdout, framed_show_changes_test_block};
#[cfg(test)]
pub(crate) use helpers::bounded_head_tail;
pub(crate) use helpers::{bounded_tail, COMMAND_OUTPUT_MAX_LINES, COMMAND_STDIO_TAIL_CHARS};
#[cfg(test)]
pub(crate) use project_resolution::ProjectResolverErrorKind;
pub(crate) use project_resolution::{
    runner_local_project_id, runner_project_runtime_id, ProjectResolverError, ResolvedProject,
};
#[cfg(test)]
pub(crate) use read_revisions::ReadRevisionTarget;
pub(crate) use tool_audit::session_log_result_for_tool as audit_safe_result_for_tool;
#[cfg(test)]
pub(crate) use webcodex_core::project_listing as file_listing;
#[cfg(test)]
pub(crate) use webcodex_tool_contracts::tool_call;
#[cfg(test)]
pub(crate) use webcodex_tool_contracts::tool_catalog;
pub(crate) use webcodex_tool_contracts::{metadata, registry, tool_definition, tool_inputs};
pub(crate) use webcodex_tool_runtime_contracts::{tool_audit, tool_result};

#[cfg(test)]
pub(crate) use webcodex_tool_contracts::MODEL_TOOL_DESCRIPTION_MAX_CHARS;

#[cfg(test)]
pub use crate::apply_edits_shared::ApplyTextLineScope;
#[cfg(test)]
pub(crate) use permissions::{AuthorityMode, PermissionEvaluator};
#[cfg(test)]
pub(crate) use projects::{ConsoleProjectInventoryPage, ConsoleProjectInventoryRow};
#[cfg(test)]
pub(crate) use runner_authorization::required_runner_capability;
pub use runtime::ToolRuntime;
#[cfg(test)]
pub(crate) use runtime_compatibility::build_alignment_name;
pub(crate) use runtime_info::ListRunnersOptions;
pub use runtime_info::RuntimeInfo;
#[cfg(test)]
pub(crate) use runtime_info::{RunnerInventoryPage, RunnerInventoryRow};
#[cfg(test)]
pub use tool_definition::is_known_tool_name;
#[cfg(test)]
pub(crate) use tool_definition::{
    known_tool_names, model_hidden_tool_names, runtime_tool_category as tool_manifest_category,
    RunnerCapabilityRequirement,
};
pub use webcodex_tool_contracts::tool_call::{
    ObserveJobsItem, ObserveJobsWakeOn, ReadFilesItem, SearchPatternMode, SearchProjectTextsQuery,
    SearchResultMode, ToolCall,
};
pub(crate) use webcodex_tool_contracts::tool_call::{TOOL_CALL_PARAMS_FIELD, TOOL_CALL_TOOL_FIELD};
#[cfg(test)]
pub use webcodex_tool_contracts::tool_inputs::{
    ApplyFileChangeInput, ApplyFileChangeKind, ApplyTextEditInput, ApplyTextEditKind,
};
pub use webcodex_tool_contracts::tool_inputs::{
    ExecutionPurpose, ExecutionShell, ListToolsOptions,
};
pub use webcodex_tool_contracts::ToolSpec;
pub use webcodex_tool_runtime_contracts::tool_result::ToolResult;
pub(crate) use webcodex_tool_runtime_contracts::tool_result::{
    ContinuationCarrier, ContinuationKind, ContinuationSemantics, RecoveryKind, SuggestedToolCall,
    RECOVERY_KIND_VALUES,
};

#[cfg(test)]
pub(crate) use registry::{registered_tool_specs, stateless_operator_extension_tool_specs};
#[cfg(test)]
pub(crate) use surface::registered_tool_categories;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ToolCallCorrelation {
    pub(crate) resolved_project: Option<String>,
    pub(crate) status_runner: Option<String>,
    /// Bounded content-free Job trace captured from Server-held canonical state.
    /// ActionAudit-only; never projected to the model or used as execution authority.
    pub(crate) job_audit: Option<job_audit::JobAuditTrace>,
}

impl ToolCallCorrelation {
    pub(crate) fn job_audit_summary(&self) -> Option<serde_json::Value> {
        self.job_audit
            .as_ref()
            .and_then(|trace| serde_json::to_value(trace).ok())
    }
}

fn stable_authority_id(value: Option<&str>, error: &str) -> Result<String, String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| error.to_string())
}

fn stable_caller_authority_identity(
    auth: Option<&AuthContext>,
) -> Result<(&'static str, String), String> {
    let (authority_kind, authority_id) = match auth {
        None => ("local-dev", "local-dev".to_string()),
        Some(auth) if auth.is_bootstrap => ("bootstrap", "server-bootstrap".to_string()),
        Some(auth) if auth.is_shared_key() => (
            "shared-key-group",
            stable_authority_id(
                auth.shared_key_hash.as_deref(),
                "shared-key authority has no stable group identity",
            )?,
        ),
        Some(auth) if auth.is_project_credential() || auth.is_agent_token() => (
            "project-grant",
            stable_authority_id(
                auth.project_grant_id.as_deref(),
                "project-grant authority has no stable grant identity",
            )?,
        ),
        Some(auth) if auth.is_open_anonymous() => ("open-anonymous", "open-anonymous".to_string()),
        Some(auth)
            if matches!(
                auth.kind,
                crate::auth::AuthKind::ApiToken | crate::auth::AuthKind::AccountCredential
            ) =>
        {
            (
                "managed-user",
                stable_authority_id(
                    auth.user_id.as_deref(),
                    "managed caller has no stable user identity",
                )?,
            )
        }
        Some(_) => {
            return Err("authenticated caller has no canonical authority identity".to_string());
        }
    };
    Ok((authority_kind, authority_id))
}

fn hash_authority_identity(domain: &[u8], kind: &str, id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(id.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub(crate) fn caller_authority_fingerprint(auth: Option<&AuthContext>) -> Result<String, String> {
    let (authority_kind, authority_id) = stable_caller_authority_identity(auth)?;
    Ok(hash_authority_identity(
        b"webcodex.workflow-session-authority.v1\0",
        authority_kind,
        &authority_id,
    ))
}

pub(crate) fn project_reference_principal_fingerprint(
    auth: Option<&AuthContext>,
) -> Result<String, String> {
    let (authority_kind, authority_id) = stable_caller_authority_identity(auth)?;
    Ok(hash_authority_identity(
        b"webcodex.project-reference-principal.v1\0",
        authority_kind,
        &authority_id,
    ))
}

pub(crate) fn runtime_observation_principal(
    auth: Option<&AuthContext>,
) -> Result<(String, String), String> {
    let Some(auth) = auth else {
        return Ok(("dev".to_string(), "dev".to_string()));
    };
    if auth.is_bootstrap {
        return Ok((
            "bootstrap".to_string(),
            auth.user_id
                .as_deref()
                .or(auth.username.as_deref())
                .unwrap_or("bootstrap")
                .to_string(),
        ));
    }
    let id = if matches!(auth.kind, crate::auth::AuthKind::OpenAnonymous) {
        Some("open-anonymous".to_string())
    } else {
        auth.api_key_id
            .as_deref()
            .or(auth.user_id.as_deref())
            .or(auth.username.as_deref())
            .or(auth.allowed_client_id.as_deref())
            .or(auth.shared_key_hash.as_deref())
            .or(auth.project_grant_id.as_deref())
            .map(str::to_string)
    };
    let Some(principal_id) = id else {
        return Err(
            "runtime_observation_unavailable: authenticated caller has no stable principal id"
                .to_string(),
        );
    };
    let principal_kind = auth.principal_kind();
    Ok((principal_kind.to_string(), principal_id))
}

#[cfg(test)]
mod tests;
