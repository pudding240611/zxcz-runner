//! Native search path preflight and Runner metadata revision tracking.

use super::output::CommandResult;
use super::shell::cwd_allowed;
use super::RunnerPolicy;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
use zxcz_core::runner_operation::RunnerShellOperation;
use zxcz_core::runner_protocol::{
    ClaudeCodeProviderStatus, ToolProvidersStatus, EXTERNAL_SEARCH_REQUEST_PREFIX,
};

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExternalShutdownOutcome {
    pub(crate) connections: usize,
    pub(crate) timed_out: usize,
    pub(crate) failures: usize,
}

pub(crate) enum ExternalRoute {
    Native,
    Handled(CommandResult),
}

pub(crate) struct ExternalToolRouter {
    metadata_revision: AtomicU64,
    sent_status_revision: AtomicU64,
    claimed_status_revision: AtomicU64,
}

impl ExternalToolRouter {
    pub(crate) fn new() -> Self {
        Self {
            metadata_revision: AtomicU64::new(1),
            sent_status_revision: AtomicU64::new(0),
            claimed_status_revision: AtomicU64::new(0),
        }
    }

    pub(crate) fn shutdown_until(&self, _deadline: Instant) -> ExternalShutdownOutcome {
        ExternalShutdownOutcome::default()
    }

    fn status_with_revision(&self) -> (ToolProvidersStatus, u64) {
        (
            ToolProvidersStatus {
                strategy: "native".to_string(),
                claude_code: ClaudeCodeProviderStatus {
                    enabled: false,
                    version: None,
                    available: false,
                    process_state: "not_started".to_string(),
                    discovered_tool_names: Vec::new(),
                    capabilities: BTreeMap::new(),
                    last_error_code: None,
                    last_call: None,
                },
                config_reload: Default::default(),
            },
            self.metadata_revision.load(Ordering::SeqCst),
        )
    }

    pub(crate) fn configuration_status_changed(&self) {
        self.metadata_revision.fetch_add(1, Ordering::SeqCst);
    }

    /// Claim one changed status revision for an existing transport message.
    /// Snapshotting completes before the caller performs any network I/O.
    pub(crate) fn claim_status_update(&self) -> Option<(ToolProvidersStatus, u64)> {
        if self.claimed_status_revision.load(Ordering::SeqCst) != 0 {
            return None;
        }
        let (status, revision) = self.status_with_revision();
        if revision <= self.sent_status_revision.load(Ordering::SeqCst) {
            return None;
        }
        self.claimed_status_revision
            .compare_exchange(0, revision, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| (status, revision))
    }

    pub(crate) fn mark_status_reported(&self, revision: u64) {
        self.sent_status_revision
            .fetch_max(revision, Ordering::SeqCst);
        let _ = self.claimed_status_revision.compare_exchange(
            revision,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    pub(crate) fn release_status_update(&self, revision: u64) {
        let _ = self.claimed_status_revision.compare_exchange(
            revision,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    pub(crate) fn registration_status(&self) -> (ToolProvidersStatus, u64) {
        self.status_with_revision()
    }

    pub(crate) fn route_with_shutdown(
        &self,
        policy: &RunnerPolicy,
        operation: &RunnerShellOperation,
        _shutdown: Option<&AtomicBool>,
    ) -> ExternalRoute {
        if operation.command.lines().next() != Some(EXTERNAL_SEARCH_REQUEST_PREFIX) {
            return ExternalRoute::Native;
        }
        let started = Instant::now();
        let parsed_payload = operation
            .stdin
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        if parsed_payload.as_ref().is_some_and(|payload| {
            search_path_is_missing(policy, operation.cwd.as_deref(), payload)
        }) {
            return ExternalRoute::Handled(search_path_not_found_result(started));
        }
        ExternalRoute::Native
    }
}

fn resolve_under_project(project_root: &Path, relative: &str) -> Result<PathBuf, String> {
    zxcz_core::validation_bridge::validate_project_relative_path(relative)?;
    let root = std::fs::canonicalize(project_root)
        .map_err(|_| "project root is not accessible".to_string())?;
    if !root.is_dir() {
        return Err("project root is not a directory".to_string());
    }
    let mut ancestor = root.join(relative);
    let mut missing_components = Vec::new();
    loop {
        match std::fs::symlink_metadata(&ancestor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let component = ancestor
                    .file_name()
                    .ok_or_else(|| "path has no accessible ancestor".to_string())?;
                missing_components.push(component.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| "path has no accessible ancestor".to_string())?
                    .to_path_buf();
            }
            Err(_) => return Err("path is not accessible".to_string()),
        }
    }
    let canonical_ancestor = std::fs::canonicalize(&ancestor)
        .map_err(|_| "path ancestor is not accessible".to_string())?;
    if !canonical_ancestor.starts_with(&root) {
        return Err("path escapes project root".to_string());
    }
    let mut candidate = canonical_ancestor;
    for component in missing_components.iter().rev() {
        candidate.push(component);
    }
    Ok(candidate)
}

fn search_path_is_missing(policy: &RunnerPolicy, cwd: Option<&str>, payload: &Value) -> bool {
    let Some(root) = cwd.and_then(|cwd| Path::new(cwd).canonicalize().ok()) else {
        return false;
    };
    if cwd_allowed(policy, &root).is_err() {
        return false;
    }
    let relative = payload.get("path").and_then(Value::as_str).unwrap_or(".");
    let Ok(target) = resolve_under_project(&root, relative) else {
        return false;
    };
    matches!(
        std::fs::symlink_metadata(target),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn search_path_not_found_result(started: Instant) -> CommandResult {
    let stdout = json!({
        zxcz_core::legacy_compat::WIRE_SEARCH_MARKER_KEY: {
            "backend": "native",
            "feature_unavailable": false,
            "path_status": "not_found",
        }
    })
    .to_string();
    CommandResult {
        exit_code: Some(2),
        stdout: Some(stdout),
        stderr: Some(String::new()),
        duration_ms: Some(started.elapsed().as_millis() as u64),
        error: None,
    }
}
