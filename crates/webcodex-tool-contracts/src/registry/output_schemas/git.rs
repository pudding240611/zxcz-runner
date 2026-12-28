use serde_json::{json, Value};

use super::common::{
    array_schema, nullable_schema, open_object_schema, schema_type, suggested_tool_call_schema,
    wrapped_output_schema,
};
use webcodex_core::runtime_contract::GeneratedFollowUpKind;

fn git_log_suggested_call_schema() -> Value {
    suggested_tool_call_schema(
        GeneratedFollowUpKind::MechanicallyFollowable,
        "read_git_log",
        json!({
            "type": "object",
            "description": "Parser-ready read_git_log arguments for the next page of the same exact history snapshot.",
            "additionalProperties": false,
            "properties": {
                "project": {"type": "string", "minLength": 1},
                "sub_repo": {"type": "string", "minLength": 1, "maxLength": 256},
                "head_commit": {
                    "type": "string",
                    "minLength": 40,
                    "maxLength": 40,
                    "pattern": "^[0-9a-f]{40}$"
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "skip": {"type": "integer", "minimum": 0, "maximum": 10000},
                "first_parent": {"type": "boolean"},
                "continuation": {"type": "string", "minLength": 1, "maxLength": 128},
                "session_id": {"type": "string", "pattern": "^wc_sess_([A-Za-z0-9_-]{16}|[0-9a-f]{32})$"}
            },
            "required": ["project", "head_commit", "limit", "skip"]
        }),
        "Parser-ready advisory read_git_log call for the next page of the same exact commit snapshot. It grants no Project or Session authority.",
    )
}

fn show_changes_diff_hunk_schema() -> Value {
    json!({
        "type": "object",
        "description": "One bounded diff hunk. source_completeness is the single authoritative statement about whether the returned hunk is proven source-complete.",
        "additionalProperties": true,
        "properties": {
            "source_completeness": {
                "type": "string",
                "enum": ["complete", "unknown"],
                "description": "complete means producer metadata and parsing prove this returned hunk source-complete; unknown means the system cannot prove completeness."
            }
        },
        "required": ["source_completeness"]
    })
}

fn show_changes_diff_file_schema() -> Value {
    json!({
        "type": "object",
        "description": "One changed file with bounded diff hunks.",
        "additionalProperties": true,
        "properties": {
            "hunks": {
                "type": "array",
                "items": show_changes_diff_hunk_schema()
            }
        }
    })
}

pub(super) fn output_schema_for_tool(name: &str) -> Option<Value> {
    match name {
        "get_git_status" => Some(wrapped_output_schema(vec![
            (
                "exit_code",
                nullable_schema("integer", "Git command exit code."),
            ),
            ("stdout", schema_type("string", "Git porcelain status stdout (without branch header line).")),
            ("stderr", schema_type("string", "Git command stderr.")),
            (
                "is_git_repo",
                schema_type("boolean", "Whether the target directory is inside a Git worktree."),
            ),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            (
                "branch",
                nullable_schema("string", "Current branch name when attached; null when detached or non-Git."),
            ),
            (
                "head",
                nullable_schema("string", "Current 40-hex HEAD commit SHA when present."),
            ),
            (
                "upstream",
                nullable_schema("string", "Configured upstream tracking branch when present."),
            ),
            (
                "ahead",
                schema_type("integer", "Commits ahead of upstream (0 when absent)."),
            ),
            (
                "behind",
                schema_type("integer", "Commits behind upstream (0 when absent)."),
            ),
            (
                "clean",
                schema_type("boolean", "True when the repository worktree has no dirty/untracked entries."),
            ),
            (
                "counts",
                open_object_schema("Structured porcelain status counts (total, staged, unstaged, untracked, conflicted, modified, added, deleted, renamed, copied)."),
            ),
            (
                "truncated",
                schema_type("boolean", "Whether stdout was truncated by max_output_bytes."),
            ),
            (
                "total_bytes",
                nullable_schema("integer", "Exact total raw bytes of porcelain status output before truncation, when known."),
            ),
            (
                "returned_bytes",
                schema_type("integer", "Returned byte length of stdout."),
            ),
            (
                "sub_repos",
                array_schema(
                    open_object_schema("Immediate child Git repository summary discovered under a non-Git parent root."),
                    "Immediate child Git repositories discovered when the project root is not itself a Git worktree.",
                ),
            ),
            (
                "sub_repos_truncated",
                schema_type("boolean", "True when immediate child repository discovery hit its count or deadline cap."),
            ),
        ])),
        "review_changes" => Some(wrapped_output_schema(vec![
            ("project", schema_type("string", "Runtime project input.")),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            ("snapshot", nullable_schema("object", "Exact retained Git review snapshot identity, scope/source fence, completeness, and reuse state.")),
            ("summary", nullable_schema("object", "Initial-page bounded review summary; continuation pages may omit it.")),
            ("files", array_schema(open_object_schema("Bounded changed-file metadata."), "Initial-page changed files; continuation pages may return an empty array.")),
            ("signals", array_schema(open_object_schema("Bounded deterministic or Session review signal."), "Initial-page review signals; continuation pages may return an empty array.")),
            ("diff", nullable_schema("object", "Bounded review patch. has_more includes fragments; only outer next_call continues this snapshot. Workspace basis is head_to_frozen_workspace.")),
            ("continuation", nullable_schema("string", "Opaque same-snapshot review continuation, or null when no bounded page continuation is available.")),
            (
                "next_call",
                {
                    let call = suggested_tool_call_schema(
                        GeneratedFollowUpKind::MechanicallyFollowable,
                        "review_changes",
                        crate::input_schema_for_tool("review_changes"),
                        "Parser-ready same-snapshot review_changes continuation. The Server has already fixed the scope, projection, and continuation identity, so the Host may follow it mechanically while ordinary authorization and stale-snapshot checks still apply.",
                    );
                    json!({"anyOf": [call, {"type": "null"}]})
                },
            ),
            ("reason_code", nullable_schema("string", "Stable failure/stale reason when review cannot proceed.")),
        ])),
        "read_git_log" => Some(wrapped_output_schema(vec![
            ("project", schema_type("string", "Runtime project id.")),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            (
                "head_commit",
                json!({
                    "anyOf": [
                        {
                            "type": "string",
                            "minLength": 40,
                            "maxLength": 40,
                            "pattern": "^[0-9a-f]{40}$"
                        },
                        {"type": "null"}
                    ],
                    "description": "Exact canonical 40-hex commit snapshot used for this page; null only for an unborn repository."
                }),
            ),
            ("limit", schema_type("integer", "Effective commit limit.")),
            ("skip", schema_type("integer", "Effective commit offset.")),
            ("count", schema_type("integer", "Returned commit count.")),
            (
                "truncated",
                schema_type("boolean", "Whether more commits were available."),
            ),
            (
                "next_skip",
                nullable_schema(
                    "integer",
                    "Domain metadata for the next commit offset when safe forward progress exists inside the 10000 skip bound. Models should continue through suggested_call, which also carries the exact head_commit snapshot fence; null on the final page or at the skip ceiling.",
                ),
            ),
            (
                "commits",
                array_schema(
                    json!({
                        "type": "object",
                        "description": "Git commit summary.",
                        "additionalProperties": true,
                        "properties": {
                            "hash": schema_type("string", "Full commit SHA."),
                            "short_hash": schema_type("string", "Abbreviated commit SHA."),
                            "parents": array_schema(
                                schema_type("string", "Parent commit SHA."),
                                "Ordered parent commit SHAs (empty for root commits)."
                            ),
                            "subject": schema_type("string", "Commit subject line."),
                            "author_name": schema_type("string", "Author name."),
                            "author_email": schema_type("string", "Author email."),
                            "author_date": schema_type("string", "Author ISO-8601 date."),
                            "refs": array_schema(schema_type("string", "Ref name."), "Short ref decorations.")
                        }
                    }),
                    "Recent commits.",
                ),
            ),
            ("suggested_call", git_log_suggested_call_schema()),
        ])),
        "read_git_blob" => Some(wrapped_output_schema(vec![
            ("project", schema_type("string", "Runtime project id.")),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            ("commit", schema_type("string", "Resolved exact commit SHA.")),
            ("path", schema_type("string", "Normalized project-relative file path.")),
            ("text", schema_type("string", "Bounded UTF-8 file text for the requested line slice.")),
            ("start_line", schema_type("integer", "1-based first returned line number (0 when empty).")),
            ("end_line", schema_type("integer", "1-based last returned line number (0 when empty).")),
            ("total_lines", schema_type("integer", "Total line count of the committed file.")),
            ("byte_length", schema_type("integer", "Total byte length of the committed file.")),
            ("truncated", schema_type("boolean", "Whether returned text was bounded by start_line/end_line or max_result_bytes.")),
        ])),
        "read_git_refs" => Some(wrapped_output_schema(vec![
            ("project", schema_type("string", "Runtime project id.")),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            (
                "ref_kind",
                json!({
                    "type": "string",
                    "enum": ["local", "remote"],
                    "description": "Closed ref namespace: local (refs/heads) or remote (refs/remotes)."
                }),
            ),
            (
                "refs",
                array_schema(
                    json!({
                        "type": "object",
                        "description": "Sanitized Git ref entry.",
                        "additionalProperties": false,
                        "properties": {
                            "name": schema_type("string", "Namespace-stripped ref name (preserves <remote>/<branch> for remote refs)."),
                            "full_ref": schema_type("string", "Full canonical ref name under refs/heads/ or refs/remotes/."),
                            "commit": schema_type("string", "Resolved 40/64-hex commit SHA."),
                            "is_head": schema_type("boolean", "True when this local ref is the currently checked-out HEAD branch."),
                            "is_symbolic": schema_type("boolean", "True when this ref is a symbolic pointer such as origin/HEAD.")
                        },
                        "required": ["name", "full_ref", "commit"]
                    }),
                    "Bounded list of matching Git refs.",
                ),
            ),
            ("count", schema_type("integer", "Returned ref count.")),
            (
                "truncated",
                schema_type("boolean", "True when more matching refs could remain unreturned due to limit, scan cap, stdout cap, or 64 KiB response byte budget."),
            ),
        ])),
        "read_workspace_changes" => Some(wrapped_output_schema(vec![
            ("project", schema_type("string", "Runtime project id.")),
            (
                "git_available",
                schema_type(
                    "boolean",
                    "Whether git-backed inspection was available. False for non-git projects.",
                ),
            ),
            (
                "non_git_project",
                schema_type(
                    "boolean",
                    "True when the project directory is not inside a git repository.",
                ),
            ),
            (
                "git_error",
                nullable_schema(
                    "string",
                    "Short summary when git-backed inspection is unavailable; null otherwise.",
                ),
            ),
            (
                "branch",
                nullable_schema(
                    "string",
                    "Current git branch from porcelain status; null for detached or unavailable Git state.",
                ),
            ),
            (
                "upstream_status",
                json!({
                    "type": "string",
                    "enum": ["available", "absent", "gone", "unobserved"],
                    "description": "Whether a tracking branch is available, absent, gone, or unobserved."
                }),
            ),
            (
                "upstream_reason_code",
                nullable_schema(
                    "string",
                    "Stable reason code for gone or unobserved upstream state.",
                ),
            ),
            (
                "upstream",
                nullable_schema("string", "Configured upstream tracking branch when observed."),
            ),
            (
                "ahead",
                nullable_schema("integer", "Commits ahead of an available upstream."),
            ),
            (
                "behind",
                nullable_schema("integer", "Commits behind an available upstream."),
            ),
            (
                "head",
                json!({
                    "type": "object",
                    "description": "Current HEAD commit metadata.",
                    "properties": {
                        "commit": nullable_schema("string", "Full HEAD commit hash when observed."),
                        "short": nullable_schema("string", "Short HEAD commit hash when observed."),
                        "summary": nullable_schema("string", "HEAD commit subject when observed.")
                    },
                    "required": ["commit", "short", "summary"],
                    "additionalProperties": false
                }),
            ),
            (
                "status_observation",
                json!({
                    "type": "object",
                    "description": "Independent git status execution and repository-probe result.",
                    "properties": {
                        "status": {
                            "type": "string",
                            "enum": ["observed", "non_git", "command_failed", "output_unavailable"]
                        },
                        "reason_code": nullable_schema("string", "Stable reason code when status was not observed."),
                        "exit_code": nullable_schema("integer", "Exit code from git status itself."),
                        "repository_probe": {
                            "type": "string",
                            "enum": ["inside_worktree", "outside_worktree", "unavailable"]
                        },
                        "repository_probe_exit_code": nullable_schema("integer", "Exit code from the explicit repository probe.")
                    },
                    "required": [
                        "status", "reason_code", "exit_code", "repository_probe",
                        "repository_probe_exit_code"
                    ],
                    "additionalProperties": false
                }),
            ),
            (
                "clean",
                nullable_schema(
                    "boolean",
                    "Whether the worktree is clean when Git was observed; null otherwise.",
                ),
            ),
            (
                "counts",
                json!({
                    "type": "object",
                    "description": "Parsed status counts. conflicted is null when Git status was not observed.",
                    "properties": {
                        "modified": schema_type("integer", "Modified file count."),
                        "added": schema_type("integer", "Added file count."),
                        "deleted": schema_type("integer", "Deleted file count."),
                        "renamed": schema_type("integer", "Renamed file count."),
                        "copied": schema_type("integer", "Copied file count."),
                        "untracked": schema_type("integer", "Untracked file count."),
                        "conflicted": nullable_schema("integer", "Conflict count when observed; null otherwise."),
                        "staged": schema_type("integer", "Staged file count."),
                        "unstaged": schema_type("integer", "Unstaged file count.")
                    },
                    "required": [
                        "modified", "added", "deleted", "renamed", "copied",
                        "untracked", "conflicted", "staged", "unstaged"
                    ],
                    "additionalProperties": false
                }),
            ),
            (
                "files",
                array_schema(open_object_schema("Changed file status."), "Changed files."),
            ),
            (
                "files_total",
                nullable_schema(
                    "integer",
                    "Exact count of all status entries, even when the returned file records were bounded by the production-side limit. Null when status was not observed.",
                ),
            ),
            (
                "files_returned",
                schema_type(
                    "integer",
                    "Number of changed-file records actually returned (files.len()).",
                ),
            ),
            (
                "files_truncated",
                schema_type(
                    "boolean",
                    "Whether the returned file records were bounded by the production-side limit.",
                ),
            ),
            (
                "files_limit",
                schema_type(
                    "integer",
                    "Production-side cap on returned changed-file records.",
                ),
            ),
            (
                "transport_safe",
                schema_type(
                    "boolean",
                    "Whether the production-side output stayed within the transport budget so no tail-retention truncation occurred.",
                ),
            ),
            (
                "output_budget_bytes",
                schema_type(
                    "integer",
                    "Production-side stdout budget in bytes the command is constructed to stay under.",
                ),
            ),
            (
                "output_truncated",
                schema_type(
                    "boolean",
                    "Whether the returned workspace summary is incomplete because of output bounds or protected/invalid diff path omissions; never inferred from a truncation marker string.",
                ),
            ),
            (
                "truncation_reasons",
                array_schema(
                    schema_type("string", "Stable reason code for an output truncation."),
                    "Reasons workspace summary content was bounded, unavailable, or omitted by path policy.",
                ),
            ),
            (
                "diff_stat",
                schema_type("string", "Git diff --stat output."),
            ),
            (
                "diff_exit",
                nullable_schema(
                    "integer",
                    "Real full `git diff` exit code captured by the production-side loop; null when unavailable.",
                ),
            ),
            (
                "diff_status",
                json!({
                    "type": "object",
                    "description": "Structured full `git diff` observation: observed (exit captured), command_failed (non-zero exit), or output_unavailable.",
                    "properties": {
                        "status": {
                            "type": "string",
                            "enum": ["observed", "command_failed", "output_unavailable"]
                        },
                        "exit_code": nullable_schema("integer", "Full git diff exit code when observed.")
                    },
                    "required": ["status", "exit_code"],
                    "additionalProperties": false
                }),
            ),
            (
                "diff_stat_exit",
                nullable_schema(
                    "integer",
                    "Real `git diff --stat` exit code; null when unavailable.",
                ),
            ),
            (
                "diff_stat_status",
                json!({
                    "type": "object",
                    "description": "Structured `git diff --stat` observation. This inspection status is independent from transport_safe and participates in tool success for confirmed Git worktrees.",
                    "properties": {
                        "status": {
                            "type": "string",
                            "enum": ["observed", "command_failed", "output_unavailable"]
                        },
                        "exit_code": nullable_schema(
                            "integer",
                            "Real git diff --stat exit code when observed."
                        ),
                        "reason_code": nullable_schema(
                            "string",
                            "Stable reason code when diff-stat did not succeed."
                        )
                    },
                    "required": ["status", "exit_code", "reason_code"],
                    "additionalProperties": false
                }),
            ),
            (
                "head_exit",
                nullable_schema(
                    "integer",
                    "Real `git log -1` HEAD metadata exit code; null when unavailable.",
                ),
            ),
            (
                "hunks",
                array_schema(
                    show_changes_diff_file_schema(),
                    "Diff hunks. source_completeness is authoritative for each returned hunk; top-level truncation metadata describes omitted records/content outside that per-hunk proof.",
                ),
            ),
            (
                "hunk_count",
                schema_type("integer", "Returned bounded diff hunk count."),
            ),
            (
                "hunks_truncated",
                schema_type("boolean", "Whether diff hunks are incomplete because of limits or protected/invalid paths."),
            ),
            (
                "diff_policy_files_omitted",
                json!({
                    "type": "integer",
                    "minimum": 1,
                    "description": "File diffs omitted because either path is protected, invalid, or cannot be verified for a no-hunk diff. Present only when positive. Ordinary patches remain available; omitted content is not authorized for recovery."
                }),
            ),
            (
                "untracked_previews",
                array_schema(
                    open_object_schema("Bounded untracked file preview or skip reason."),
                    "Untracked file previews.",
                ),
            ),
            (
                "untracked_previews_truncated",
                schema_type(
                    "boolean",
                    "Whether the untracked preview file list was bounded/truncated.",
                ),
            ),
            (
                "warnings",
                array_schema(open_object_schema("Review warning."), "Warnings."),
            ),
            (
                "suggested_next_actions",
                array_schema(
                    schema_type("string", "Suggested action."),
                    "Suggested actions.",
                ),
            ),
            (
                "verdict",
                open_object_schema("Operator-friendly review verdict: status pass/warn/fail, blocking, blocking_reasons, warning_reasons, and suggested_next_actions. Additive UX summary only; does not change safety semantics."),
            ),
            (
                "session",
                nullable_schema("object", "Optional session activity summary."),
            ),
            (
                "exit_code",
                nullable_schema("integer", "Git inspection command exit code."),
            ),
            ("stderr", schema_type("string", "Bounded Git inspection stderr.")),
            (
                "sub_repo",
                nullable_schema("string", "Normalized relative sub-repository path when targeted."),
            ),
            (
                "sub_repos",
                array_schema(
                    open_object_schema("Immediate child Git repository summary discovered under a non-Git parent root."),
                    "Immediate child Git repositories discovered when the project root is not itself a Git worktree.",
                ),
            ),
            (
                "sub_repos_truncated",
                schema_type("boolean", "True when immediate child repository discovery hit its count or deadline cap."),
            ),
            (
                "truncated",
                schema_type("boolean", "Normalized alias for whether workspace summary output was truncated."),
            ),
            (
                "total_bytes",
                nullable_schema("integer", "Exact raw stdout byte length reported by the Runner before truncation, when known."),
            ),
        ])),
        _ => None,
    }
}
