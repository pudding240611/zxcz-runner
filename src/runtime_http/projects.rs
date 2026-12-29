use super::{parse_json_body, render_result, require_runtime};
use crate::action_audit::ActionAudit;
use salvo::prelude::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ResolveOrRegisterProjectRequest {
    client_id: String,
    path: String,
}

/// `POST /api/projects/resolve-or-register` — hidden operator path bootstrap.
/// The request carries only an exact Runner identity and path, then delegates to
/// the same ModelHidden ToolRuntime convergence primitive used by workflow
/// bootstrap. The Server never writes Runner project TOML here.
#[handler]
pub async fn projects_resolve_or_register(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let audit = ActionAudit::start(
        req,
        depot,
        "/api/projects/resolve-or-register",
        "resolveOrRegisterProject",
    );
    let Some(runtime) = require_runtime(depot, res) else {
        return;
    };
    let Some(body) = parse_json_body::<ResolveOrRegisterProjectRequest>(req, res).await else {
        return;
    };
    let auth = depot.obtain::<crate::auth::AuthContext>().ok().cloned();
    let result = runtime
        .resolve_or_register_project(body.client_id, body.path, auth.as_ref())
        .await;
    render_result(res, &audit, "resolve_or_register_project", None, result);
}

#[derive(Debug, Deserialize)]
struct PrepareManagedWorktreeRequest {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default)]
    operation_id: Option<String>,
    #[serde(default)]
    resume_project_id: Option<String>,
    #[serde(default)]
    expected_source_project_id: Option<String>,
    #[serde(default)]
    expected_source_root_fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RemoveManagedWorktreeRequest {
    project: String,
    #[serde(default)]
    force: bool,
}

/// `POST /api/projects/managed-worktree/prepare` — Hub-only internal managed
/// worktree creation/resume. Intentionally absent from model-visible `tools/list`.
#[handler]
pub async fn projects_prepare_managed_worktree(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let audit = ActionAudit::start(
        req,
        depot,
        "/api/projects/managed-worktree/prepare",
        "prepareManagedWorktree",
    );
    let Some(runtime) = require_runtime(depot, res) else {
        return;
    };
    let auth = depot.obtain::<crate::auth::AuthContext>().ok().cloned();
    if let Err(description) =
        crate::auth::middleware::require_hub_control_plane_caller(auth.as_ref())
    {
        crate::auth::middleware::render_scope_forbidden(res, auth.as_ref(), None, description);
        return;
    }
    let Some(body) = parse_json_body::<PrepareManagedWorktreeRequest>(req, res).await else {
        return;
    };
    let expected_source_identity = match (
        body.expected_source_project_id,
        body.expected_source_root_fingerprint,
    ) {
        (Some(id), Some(fp)) => Some((id, fp)),
        (None, None) => None,
        _ => {
            render_result(
                res,
                &audit,
                "prepare_managed_worktree",
                None,
                crate::tool_runtime::ToolResult::err_with_output(
                    "expected_source_project_id and expected_source_root_fingerprint must be provided together",
                    serde_json::json!({
                        "error_kind": "invalid_request",
                        "state_changed": false,
                    }),
                ),
            );
            return;
        }
    };
    let result = if let Some(project) = body.project {
        if project.trim().is_empty() {
            crate::tool_runtime::ToolResult::err_with_output(
                "field 'project' must be a non-empty string",
                serde_json::json!({
                    "error_kind": "invalid_request",
                    "state_changed": false,
                }),
            )
        } else if body
            .client_id
            .as_deref()
            .is_some_and(|c| c.trim().is_empty())
        {
            crate::tool_runtime::ToolResult::err_with_output(
                "field 'client_id' must be a non-empty string",
                serde_json::json!({
                    "error_kind": "invalid_request",
                    "state_changed": false,
                }),
            )
        } else if body.path.as_deref().is_some_and(|p| p.trim().is_empty()) {
            crate::tool_runtime::ToolResult::err_with_output(
                "field 'path' must be a non-empty string",
                serde_json::json!({
                    "error_kind": "invalid_request",
                    "state_changed": false,
                }),
            )
        } else {
            runtime
                .prepare_managed_worktree_for_project(
                    &project,
                    body.client_id,
                    body.path,
                    body.base_ref,
                    body.operation_id,
                    body.resume_project_id,
                    expected_source_identity,
                    auth.as_ref(),
                )
                .await
        }
    } else if let Some(path) = body.path {
        let Some(client_id) = body.client_id.filter(|c| !c.trim().is_empty()) else {
            render_result(
                res,
                &audit,
                "prepare_managed_worktree",
                None,
                crate::tool_runtime::ToolResult::err_with_output(
                    "missing required field 'client_id'",
                    serde_json::json!({
                        "error_kind": "invalid_request",
                        "state_changed": false,
                    }),
                ),
            );
            return;
        };
        runtime
            .prepare_managed_worktree(
                client_id,
                path,
                body.base_ref,
                body.operation_id,
                body.resume_project_id,
                expected_source_identity,
                auth.as_ref(),
            )
            .await
    } else {
        crate::tool_runtime::ToolResult::err_with_output(
            "missing required field 'path' or 'project'",
            serde_json::json!({
                "error_kind": "invalid_request",
                "state_changed": false,
            }),
        )
    };
    render_result(res, &audit, "prepare_managed_worktree", None, result);
}

/// `POST /api/projects/managed-worktree/remove` — Hub-only internal managed
/// worktree removal with active-job and live-process guards.
#[handler]
pub async fn projects_remove_managed_worktree(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) {
    let audit = ActionAudit::start(
        req,
        depot,
        "/api/projects/managed-worktree/remove",
        "removeManagedWorktree",
    );
    let Some(runtime) = require_runtime(depot, res) else {
        return;
    };
    let auth = depot.obtain::<crate::auth::AuthContext>().ok().cloned();
    if let Err(description) =
        crate::auth::middleware::require_hub_control_plane_caller(auth.as_ref())
    {
        crate::auth::middleware::render_scope_forbidden(res, auth.as_ref(), None, description);
        return;
    }
    let Some(body) = parse_json_body::<RemoveManagedWorktreeRequest>(req, res).await else {
        return;
    };
    let project = body.project.clone();
    let result = runtime
        .remove_managed_worktree(&body.project, body.force, auth.as_ref())
        .await;
    render_result(
        res,
        &audit,
        "remove_managed_worktree",
        Some(project),
        result,
    );
}
