use super::tool_result::ToolResult;

mod blob;
mod diff_hunks;
pub(super) mod log;
mod mutations;
pub(super) mod refs;
pub(super) mod shared;
pub(super) mod show_changes;

#[cfg(test)]
pub(crate) use self::blob::{
    git_blob_read_command, parse_git_blob_output, slice_git_blob_text, validate_git_blob_commit,
    validate_git_blob_path, MAX_GIT_BLOB_BYTES,
};
#[cfg(test)]
pub(crate) use self::diff_hunks::{
    git_diff_hunks_command, parse_git_diff_hunks, GIT_DIFF_HUNKS_CONTINUATION_MAX_BYTES,
    MAX_MAX_HUNK_LINES,
};
#[cfg(test)]
pub(crate) use self::log::{
    git_log_command, git_log_command_at_head_with_options, git_log_command_with_options,
    normalize_git_log_limit, normalize_git_log_skip, parse_git_log_commits,
};
#[cfg(test)]
pub(crate) use self::refs::{
    git_refs_command, git_refs_scan_limit, normalize_git_refs_limit, parse_git_refs_output,
    validate_git_ref_prefix, validate_git_ref_query, GIT_REFS_PAYLOAD_BUDGET_BYTES,
};
#[cfg(all(test, unix))]
pub(crate) use self::show_changes::SHOW_CHANGES_DIFF_BYTES;
#[cfg(test)]
pub(crate) use self::show_changes::{
    apply_show_changes_session, collect_show_changes_untracked_previews_for_root,
    framed_clean_show_changes_test_stdout, framed_show_changes_test_block,
    non_git_show_changes_payload, parse_show_changes_output,
    parse_show_changes_output_with_observation, parse_show_changes_status_observation,
    parse_status_header, show_changes_command, show_changes_untracked_paths,
    split_show_changes_stdout, ShowChangesStdout, SHOW_CHANGES_DIFF_STAT_BYTES,
    SHOW_CHANGES_HEAD_BYTES, SHOW_CHANGES_MAX_STATUS_FILES, SHOW_CHANGES_OUTPUT_BUDGET_BYTES,
    SHOW_CHANGES_SENTINEL,
};

pub(crate) fn sparsify_complete_git_review_success(tool_name: &str, result: &mut ToolResult) {
    if !result.success {
        return;
    }
    let Some(output) = result.output.as_object_mut() else {
        return;
    };
    match tool_name {
        "read_git_diff_hunks" => self::diff_hunks::sparsify_complete_git_diff_hunks_output(output),
        "read_workspace_changes" => {
            self::show_changes::sparsify_complete_show_changes_output(output)
        }
        _ => {}
    }
}
