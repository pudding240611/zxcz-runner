use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use tokio::time::Instant;
use webcodex_workspace::file_read_range::{self, EffectiveRange, FileReadRange, ReadFileReason};

#[cfg(test)]
use super::file_listing;
#[cfg(test)]
use super::helpers::bounded_tail;
#[cfg(test)]
use super::helpers::run_command_sync;
use super::helpers::{
    looks_like_command_timeout, shell_escape_simple, validate_limited_cleanup_paths,
    validate_project_relative_path,
};
use super::read_revisions::{ReadRevisionLookupError, MAX_JSON_SAFE_INTEGER};
use super::shell::{dispatch_uncertainty_lifecycle, runner_command_lifecycle};
use super::tool_inputs::{
    ApplyFileChangeInput, ApplyFileChangeKind, ApplyTextEditInput, ApplyTextEditKind,
};
use super::tool_result::ToolResult;
use super::{SearchPatternMode, SearchProjectTextsQuery, SearchResultMode, ToolRuntime};
use crate::project_overview::{
    effective_project_overview_limit, effective_project_overview_max_depth,
    normalize_project_overview_path,
};
use crate::projects::ProjectConfig;
use crate::runner_protocol::{
    ShellCommandExecutionState, ShellFileOpRequest, ShellRunRequest, ShellRunResponse,
    EXTERNAL_SEARCH_REQUEST_PREFIX,
};

mod inspection;
mod mutations;
mod search;

pub(crate) use inspection::{
    build_read_file_success, effective_read_file_range, slice_read_file_range, FileReadFailure,
    FileReadOutcome, ProjectFileReader,
};
#[cfg(test)]
pub(crate) use inspection::{
    page_file_list_entries, parse_file_list_entries, LIST_TRACKED_SOURCE_MAX_BYTES,
};
#[cfg(test)]
pub(crate) use mutations::validate_edit_file_path;
#[cfg(test)]
use search::search_head_resolution_shell;
#[cfg(all(test, unix))]
pub(crate) use search::search_project_text_command_with_head_fallbacks;
#[cfg(test)]
pub(crate) use search::DEFAULT_SEARCH_HEAD_ABSOLUTE_CANDIDATES;
#[cfg(test)]
pub(crate) use search::{
    resolve_search_head_command, search_agent_timeout_budget, search_project_text_command,
    search_project_text_outcome, MAX_SEARCH_CONTEXT_LINES, MAX_SEARCH_GLOBS, MAX_SEARCH_GLOB_BYTES,
    SEARCH_OUTPUT_BYTE_BUDGET,
};
pub(crate) use search::{SearchOptions, SearchOutcome, DEFAULT_SEARCH_TIMEOUT_SECS};

// Edit limits and the sensitive-path guard are shared with the Runner binary.
#[cfg(test)]
pub(crate) use crate::apply_edits_shared::is_lowercase_hex_sha256 as is_hex_sha256;
pub(crate) use crate::apply_edits_shared::{
    is_sensitive_edit_path, MAX_APPLY_FILE_CHANGES, MAX_APPLY_TEXT_EDITS,
    MAX_APPLY_TEXT_EDIT_FIELD_BYTES,
};

pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

impl ToolRuntime {
    // Phase 4: native Runner JSON file ops
    // -------------------------------------------------------------------------
    //
    // Structured edits and project artifact tools run through the owning Runner.
    // The server never reads or writes the Runner project filesystem directly.
    // Arguments travel as JSON in a native Runner file-op payload; the agent
    // performs validation and returns one JSON object on stdout.

    #[cfg(test)]
    pub(crate) async fn run_runner_json_file_op(
        &self,
        client_id: String,
        cwd: String,
        path: String,
        op: &str,
        payload: Value,
        tool_name: &str,
    ) -> Result<Value, String> {
        let serialized = serde_json::to_string(&payload)
            .map_err(|e| format!("failed to serialize file-op payload: {}", e))?;
        let wait_timeout = 60_u64;
        let (request_id, rx) = self
            .runner_registry
            .enqueue_file_op(
                ShellFileOpRequest {
                    op: op.to_string(),
                    client_id,
                    path: path.clone(),
                    cwd: Some(cwd),
                    content: Some(serialized),
                    max_bytes: None,
                    old_text: None,
                    pattern: None,
                    expected_sha256: None,
                    expected_prefix: None,
                    start_line: None,
                    end_line: None,
                    line: None,
                    create_dirs: false,
                    wait_timeout_secs: wait_timeout,
                },
                "tool_runtime".to_string(),
            )
            .await?;
        let resp = match tokio::time::timeout(Duration::from_secs(wait_timeout + 4), rx).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(_)) => {
                self.runner_registry.cancel_request(&request_id).await;
                return Err(format!("Runner {} request was dropped", tool_name));
            }
            Err(_) => {
                self.runner_registry.cancel_request(&request_id).await;
                return Err(format!("timed out waiting for Runner {}", tool_name));
            }
        };
        if let Some(e) = resp.error {
            return Err(e);
        }
        if resp.exit_code != Some(0) {
            return Err(resp.stderr.unwrap_or_else(|| {
                format!("Runner {} failed with code {:?}", tool_name, resp.exit_code)
            }));
        }
        let stdout = resp.stdout.unwrap_or_default();
        let stdout = stdout.trim();
        serde_json::from_str(stdout).map_err(|e| {
            format!(
                "Runner {} returned invalid JSON: {} (got: {})",
                tool_name,
                e,
                &stdout[..stdout.len().min(200)]
            )
        })
    }
}
