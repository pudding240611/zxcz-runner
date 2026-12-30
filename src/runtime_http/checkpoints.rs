use super::{parse_json_body, render_result, require_runtime};
use crate::action_audit::ActionAudit;
use crate::tool_runtime::checkpoints::parse_keep_newer_than;
use crate::tool_runtime::ToolResult;
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct CaptureCheckpointRequest {
    project: String,
    turn_id: String,
    #[serde(default)]
    max_new_file_size_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RestoreCheckpointRequest {
    project: String,
    turn_id: String,
}

#[derive(Debug, Deserialize)]
struct DeleteCheckpointsRequest {
    project: String,
    keep_newer_than: Value,
}

/// `POST /api/checkpoints/capture` — Hub-only internal remote Git checkpoint capture.
#[handler]
pub async fn checkpoints_capture(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let audit = ActionAudit::start(req, depot, "/api/checkpoints/capture", "captureCheckpoint");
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
    let Some(body) = parse_json_body::<CaptureCheckpointRequest>(req, res).await else {
        return;
    };
    let project = body.project.clone();
    let result = runtime
        .capture_checkpoint(
            &body.project,
            &body.turn_id,
            body.max_new_file_size_bytes,
            auth.as_ref(),
        )
        .await;
    render_result(res, &audit, "capture_checkpoint", Some(project), result);
}

/// `POST /api/checkpoints/restore` — Hub-only internal remote Git checkpoint restore.
#[handler]
pub async fn checkpoints_restore(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let audit = ActionAudit::start(req, depot, "/api/checkpoints/restore", "restoreCheckpoint");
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
    let Some(body) = parse_json_body::<RestoreCheckpointRequest>(req, res).await else {
        return;
    };
    let project = body.project.clone();
    let result = runtime
        .restore_checkpoint(&body.project, &body.turn_id, auth.as_ref())
        .await;
    render_result(res, &audit, "restore_checkpoint", Some(project), result);
}

/// `POST /api/checkpoints/delete` — Hub-only internal remote Git checkpoint pruning.
#[handler]
pub async fn checkpoints_delete(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let audit = ActionAudit::start(req, depot, "/api/checkpoints/delete", "deleteCheckpoints");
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
    let Some(body) = parse_json_body::<DeleteCheckpointsRequest>(req, res).await else {
        return;
    };
    let cutoff = match parse_keep_newer_than(&body.keep_newer_than) {
        Ok(cutoff) => cutoff,
        Err(error) => {
            render_result(
                res,
                &audit,
                "delete_checkpoints",
                Some(body.project),
                ToolResult::err_with_output(
                    error.clone(),
                    json!({
                        "error_kind": "invalid_arguments",
                        "message": error,
                        "state_changed": false,
                    }),
                ),
            );
            return;
        }
    };
    let project = body.project.clone();
    let result = runtime
        .delete_checkpoints(&body.project, cutoff, auth.as_ref())
        .await;
    render_result(res, &audit, "delete_checkpoints", Some(project), result);
}
