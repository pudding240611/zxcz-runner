//! Hub-only internal remote Git checkpoint RPCs (`capture_checkpoint`,
//! `restore_checkpoint`, `delete_checkpoints`).
//!
//! Dispatches structured project-bound Runner operations
//! (`project_checkpoint_capture`, `project_checkpoint_restore`,
//! `project_checkpoint_delete`) gated on `RunnerFeature::RemoteCheckpointsV1`
//! without requiring `allow_raw_shell = true`. Deliberately absent from
//! model-visible `tools/list` and `call_runtime_tool`.

use std::time::Duration;

use serde_json::{json, Value};

use crate::auth::AuthContext;

use super::{runner_local_project_id, RecoveryKind, ToolResult, ToolRuntime};

/// Default per-file threshold for skipping oversized untracked files during
/// `capture_checkpoint` (10 MiB, modeled after jj's `snapshot.max-new-file-size`).
pub(crate) const DEFAULT_MAX_NEW_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ALLOWED_NEW_FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;
const CHECKPOINT_OP_WAIT_SECS: u64 = 60;

fn checkpoint_error(
    error_kind: &str,
    message: impl Into<String>,
    state_changed: Option<bool>,
) -> ToolResult {
    let message = message.into();
    ToolResult::err_with_output(
        message.clone(),
        json!({
            "error_kind": error_kind,
            "message": message,
            "state_changed": state_changed,
        }),
    )
}

/// Validate a single Git ref path segment (`<project>` or `<turn_id>`) so it
/// can never traverse refs (`..`) or form invalid Git ref names.
pub(crate) fn validate_checkpoint_ref_segment(label: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("{label} must be 1..=128 characters"));
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
    {
        return Err(format!("{label} is not a valid Git ref segment"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{label} may contain only ASCII letters, digits, '.', '_', and '-'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Parse `keep_newer_than` from either a Unix timestamp integer (seconds) or an
/// RFC 3339 timestamp string.
pub(crate) fn parse_keep_newer_than(value: &Value) -> Result<i64, String> {
    if let Some(ts) = value.as_i64() {
        if ts < 0 {
            return Err("keep_newer_than must be a non-negative Unix timestamp".to_string());
        }
        return Ok(ts);
    }
    if let Some(text) = value.as_str() {
        let trimmed = text.trim();
        if let Ok(ts) = trimmed.parse::<i64>() {
            if ts < 0 {
                return Err("keep_newer_than must be a non-negative Unix timestamp".to_string());
            }
            return Ok(ts);
        }
        let parsed = chrono::DateTime::parse_from_rfc3339(trimmed).map_err(|_| {
            "keep_newer_than must be a Unix timestamp (seconds) or RFC 3339 timestamp".to_string()
        })?;
        return Ok(parsed.timestamp());
    }
    Err("keep_newer_than must be a Unix timestamp (seconds) or RFC 3339 timestamp".to_string())
}

impl ToolRuntime {
    async fn dispatch_checkpoint_project_op(
        &self,
        kind: &str,
        project: &str,
        mut payload: Value,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        if let Err(msg) = crate::auth::middleware::require_hub_control_plane_caller(auth) {
            return checkpoint_error("authorization_denied", msg, Some(false));
        }
        let resolved = match self.resolve_project_input_for_auth(project, auth).await {
            Ok(resolved) => resolved,
            Err(error) => return checkpoint_error("project_resolution_failed", error, Some(false)),
        };
        let client_id = resolved.config.client_id.clone();
        let Some(local_project_id) =
            runner_local_project_id(&resolved.resolved_id).map(str::to_string)
        else {
            return checkpoint_error("invalid_arguments", "invalid project id", Some(false));
        };
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("project_id".to_string(), json!(local_project_id));
            if let Some(inc) = resolved.registration_incarnation.as_deref() {
                obj.insert("expected_registration_incarnation".to_string(), json!(inc));
            }
            if let Some(fp) = resolved.root_fingerprint.as_deref() {
                obj.insert("expected_root_fingerprint".to_string(), json!(fp));
            }
        }
        let access = crate::runner_http::runner_access_from_auth(auth);
        if let Err(error) = self
            .runner_registry
            .assert_runner_access(access.as_ref(), &client_id)
            .await
        {
            return checkpoint_error("authorization_denied", error, Some(false));
        }
        let payload_str = match serde_json::to_string(&payload) {
            Ok(s) => s,
            Err(error) => {
                return checkpoint_error(
                    "invalid_arguments",
                    format!("failed to serialize checkpoint payload: {error}"),
                    Some(false),
                );
            }
        };
        let (request_id, rx) = match self
            .runner_registry
            .enqueue_project_op(client_id, kind, payload_str, "tool_runtime".to_string())
            .await
        {
            Ok(pair) => pair,
            Err(error) => {
                let error_kind = if error.starts_with("capability_unavailable:") {
                    "agent_capability_unavailable"
                } else {
                    "agent_unavailable"
                };
                return checkpoint_error(error_kind, error, Some(false));
            }
        };
        let response =
            match tokio::time::timeout(Duration::from_secs(CHECKPOINT_OP_WAIT_SECS), rx).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) | Err(_) => {
                    if self
                        .runner_registry
                        .cancel_request_dispatch_state(&request_id)
                        .await
                        == Some(false)
                    {
                        return checkpoint_error(
                            "checkpoint_operation_not_started",
                            "checkpoint operation was not started",
                            Some(false),
                        );
                    }
                    return checkpoint_error(
                        "operation_indeterminate",
                        "checkpoint operation timed out with unknown outcome",
                        None,
                    )
                    .with_recovery(RecoveryKind::Reobserve);
                }
            };
        if let Some(err) = response.error.as_ref() {
            return checkpoint_error("checkpoint_operation_failed", err.clone(), None);
        }
        let stdout = response.stdout.as_deref().unwrap_or("");
        let parsed: Value = match serde_json::from_str(stdout) {
            Ok(v) => v,
            Err(error) => {
                return checkpoint_error(
                    "checkpoint_operation_failed",
                    format!("failed to parse Runner checkpoint response: {error}"),
                    None,
                );
            }
        };
        if response.exit_code != Some(0) {
            let code = parsed
                .get("error_code")
                .and_then(Value::as_str)
                .unwrap_or("checkpoint_operation_failed")
                .to_string();
            return ToolResult::err_with_output(code, parsed);
        }
        ToolResult::ok(parsed)
    }

    /// Hub-only internal RPC: capture a non-intrusive workspace checkpoint tree
    /// under `refs/zxcz/checkpoints/<project>/<turn_id>`.
    pub(crate) async fn capture_checkpoint(
        &self,
        project: &str,
        turn_id: &str,
        max_new_file_size_bytes: Option<u64>,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        let turn_id = match validate_checkpoint_ref_segment("turn_id", turn_id) {
            Ok(id) => id,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let max_bytes = max_new_file_size_bytes.unwrap_or(DEFAULT_MAX_NEW_FILE_SIZE_BYTES);
        if max_bytes == 0 || max_bytes > MAX_ALLOWED_NEW_FILE_SIZE_BYTES {
            return checkpoint_error(
                "invalid_arguments",
                format!(
                    "max_new_file_size_bytes must be between 1 and {MAX_ALLOWED_NEW_FILE_SIZE_BYTES}"
                ),
                Some(false),
            );
        }
        self.dispatch_checkpoint_project_op(
            "project_checkpoint_capture",
            project,
            json!({
                "turn_id": turn_id,
                "max_new_file_size_bytes": max_bytes,
            }),
            auth,
        )
        .await
    }

    /// Hub-only internal RPC: restore a workspace to a captured checkpoint via
    /// tree-to-tree diff without wiping `.gitignore`d build caches.
    pub(crate) async fn restore_checkpoint(
        &self,
        project: &str,
        turn_id: &str,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        let turn_id = match validate_checkpoint_ref_segment("turn_id", turn_id) {
            Ok(id) => id,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        self.dispatch_checkpoint_project_op(
            "project_checkpoint_restore",
            project,
            json!({
                "turn_id": turn_id,
            }),
            auth,
        )
        .await
    }

    /// Hub-only internal RPC: prune checkpoint refs older than `keep_newer_than_unix`.
    pub(crate) async fn delete_checkpoints(
        &self,
        project: &str,
        keep_newer_than_unix: i64,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        if keep_newer_than_unix < 0 {
            return checkpoint_error(
                "invalid_arguments",
                "keep_newer_than must be a non-negative Unix timestamp",
                Some(false),
            );
        }
        self.dispatch_checkpoint_project_op(
            "project_checkpoint_delete",
            project,
            json!({
                "keep_newer_than_unix": keep_newer_than_unix,
            }),
            auth,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_ref_segment_validation_rejects_traversal_and_shell_metachars() {
        assert!(validate_checkpoint_ref_segment("turn_id", "turn-01_abc.2").is_ok());
        for bad in [
            "",
            ".hidden",
            "trailing.",
            "foo.lock",
            "a..b",
            "a/b",
            "turn;rm -rf /",
            "turn$(id)",
            "turn with space",
        ] {
            assert!(
                validate_checkpoint_ref_segment("turn_id", bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_keep_newer_than_accepts_unix_int_string_and_rfc3339() {
        assert_eq!(
            parse_keep_newer_than(&json!(1700000000)).unwrap(),
            1700000000
        );
        assert_eq!(
            parse_keep_newer_than(&json!("1700000000")).unwrap(),
            1700000000
        );
        assert_eq!(
            parse_keep_newer_than(&json!("2025-01-01T00:00:00Z")).unwrap(),
            1735689600
        );
        assert!(parse_keep_newer_than(&json!(-5)).is_err());
        assert!(parse_keep_newer_than(&json!("not-a-timestamp")).is_err());
    }
}
