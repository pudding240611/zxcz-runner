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
    list_project_files_page_result, parse_file_list_entries, LIST_TRACKED_SOURCE_MAX_BYTES,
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

impl ToolRuntime {}
