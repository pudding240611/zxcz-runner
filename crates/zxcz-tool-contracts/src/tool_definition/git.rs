use super::RunnerCapabilityRequirement::GitOrShell;
use super::{
    adaptive_runtime_direct, change_summary_like, git_like, model_spec, runner_project_read_def,
    ToolDefinition, TOOL_CATEGORY_GIT,
};
use crate::metadata::ToolPathHint::{None as NoPath, SinglePath};

pub(super) const SUMMARY_DEFINITIONS: &[ToolDefinition] = &[
    adaptive_runtime_direct(
        change_summary_like(git_like(model_spec(
            runner_project_read_def(
                "review_changes",
                super::ToolAuditPolicy::typed_fields(&[
                    super::ToolAuditResultField::value("project"),
                    super::ToolAuditResultField::value("snapshot"),
                    super::ToolAuditResultField::value("continuation"),
                    super::ToolAuditResultField::value("reason_code"),
                    super::ToolAuditResultField::array_len("signal_count", "signals"),
                    super::ToolAuditResultField::array_len("file_count", "files"),
                ])
                .session_input(super::ToolAuditSessionInputPolicy::OmitTopLevel(&[
                    "continuation",
                ])),
                TOOL_CATEGORY_GIT,
                GitOrShell,
                NoPath,
                super::ToolSessionEvidencePolicy::NONE
                    .review(super::ToolReviewEvidence::DiffReview)
                    .diff_review(super::ToolDiffReviewEvidence::Always),
            )
            .with_composition_policy(super::ToolCompositionPolicy::Parallel),
            "Review a fenced Git snapshot with three-line context. Workspace is the net HEAD-to-worktree patch, including staged/untracked contents, not an index-only plan. Committed scope pins commits/merge-base. Follow only next_call with unchanged inputs; workspace changes fail closed. Use get_git_status for cleanliness.",
        ).with_discovery_keywords(&["inspect", "review", "git", "changes", "code", "diff", "审查", "查看", "代码", "变动", "修改", "差异"]))),
        120,
        super::ToolDirectReason::CoreWorkflow,
    ),
    change_summary_like(git_like(
            model_spec(
                runner_project_read_def(
                    "read_workspace_changes",
                    super::ToolAuditPolicy::TYPED_CANONICAL.context(
                        super::ToolAuditContextPolicy::Fields(&[
                            super::ToolAuditResultField::value("clean"),
                            super::ToolAuditResultField::value("branch"),
                            super::ToolAuditResultField::value("head"),
                            super::ToolAuditResultField::value("upstream"),
                            super::ToolAuditResultField::value("ahead"),
                            super::ToolAuditResultField::value("behind"),
                            super::ToolAuditResultField::value("counts"),
                            super::ToolAuditResultField::value("changed_files"),
                        ]),
                    ),
                    TOOL_CATEGORY_GIT,
                    GitOrShell,
                    NoPath,
                    super::ToolSessionEvidencePolicy::NONE
                        .review(super::ToolReviewEvidence::WorkspaceReview)
                        .diff_review(super::ToolDiffReviewEvidence::ArgumentBool("include_diff")),
                )
                .with_composition_policy(super::ToolCompositionPolicy::Parallel),
                "Read a structured workspace summary: Git branch, HEAD, staged/unstaged/untracked files and diff statistics, without a patch by default. Optional include_diff adds bounded unstaged hunks and safe untracked previews, not a complete staged patch. Protected or unverifiable tracked-file patches are omitted before capture, with explicit omitted counts and incomplete flags. Ordinary code review uses review_changes; recent Session event history is opt-in. Read-only.",
            ).with_discovery_keywords(&["workspace", "summary", "changes", "modified", "files", "工作区", "汇总", "变动", "修改", "文件"]),
        )),
];
pub(super) const DETAIL_DEFINITIONS: &[ToolDefinition] = &[
    git_like(model_spec(
        runner_project_read_def(
            "get_git_status",
            super::ToolAuditPolicy::TYPED_CANONICAL
                .context(super::ToolAuditContextPolicy::WorkingTreeStatus),
            TOOL_CATEGORY_GIT,
            GitOrShell,
            NoPath,
            super::ToolSessionEvidencePolicy::NONE.review(super::ToolReviewEvidence::WorkspaceReview),
        )
        .with_composition_policy(super::ToolCompositionPolicy::Parallel)
        .with_host_orchestration_hint(
            super::ToolHostOrchestrationHint::independent_parallel_read(),
        ),
        "Read current Git dirty/staged/untracked status for one exact Project without generating a review diff; use review_changes for patch content.",
    ).with_discovery_keywords(&["check", "clean", "dirty", "working", "tree", "staged", "unstaged", "untracked", "status", "changes", "工作区", "干净", "状态", "暂存", "未暂存", "变动", "修改"])),
    git_like(model_spec(
        runner_project_read_def(
            "read_git_log",
            super::ToolAuditPolicy::TYPED_CANONICAL.context(
                super::ToolAuditContextPolicy::Fields(&[
                    super::ToolAuditResultField::value("commits"),
                    super::ToolAuditResultField::value("head_commit"),
                    super::ToolAuditResultField::value("next_skip"),
                    super::ToolAuditResultField::value("suggested_call"),
                    super::ToolAuditResultField::value("truncated"),
                ]),
            ),
            TOOL_CATEGORY_GIT,
            GitOrShell,
            NoPath,
            super::ToolSessionEvidencePolicy::NONE,
        ).with_composition_policy(super::ToolCompositionPolicy::Parallel),
        "Return bounded structured recent git commit history for a project. The first page resolves current HEAD to one exact 40-hex head_commit and reads that commit snapshot; later pages may supply the same head_commit so branch movement or rewrites cannot drift the traversal. When truncated and bounded forward progress is available, suggested_call is the sole parser-ready continuation and carries project, exact head_commit, effective limit, next skip, and Session identity when present. next_skip remains domain metadata only; null means the final page or the existing 10000 skip bound prevents a safe forward page. If the exact commit snapshot is no longer available, fail closed rather than falling back to current HEAD. Retained-tail or malformed source records also fail closed. Does not return commit bodies or modify the worktree.",
    )),
    git_like(model_spec(
        runner_project_read_def(
            "read_git_blob",
            super::ToolAuditPolicy::typed_fields(&[
                super::ToolAuditResultField::value("project"),
                super::ToolAuditResultField::value("commit"),
                super::ToolAuditResultField::value("path"),
                super::ToolAuditResultField::value("start_line"),
                super::ToolAuditResultField::value("end_line"),
                super::ToolAuditResultField::value("total_lines"),
                super::ToolAuditResultField::value("byte_length"),
                super::ToolAuditResultField::value("truncated"),
            ]),
            TOOL_CATEGORY_GIT,
            GitOrShell,
            SinglePath,
            super::ToolSessionEvidencePolicy::NONE,
        )
        .with_composition_policy(super::ToolCompositionPolicy::Parallel)
        .with_host_orchestration_hint(
            super::ToolHostOrchestrationHint::independent_parallel_read(),
        ),
        "Read one bounded UTF-8 file from an exact Git commit snapshot (HEAD or 40/64-hex commit SHA) without modifying the worktree. Enforces project-relative path validation, sensitive-path denial, 512 KiB source size cap, binary/NUL rejection, and optional 1-based inclusive start_line/end_line and max_result_bytes slicing. Read-only.",
    ).with_discovery_keywords(&["git", "commit", "file", "history", "snapshot", "提交", "历史", "文件", "快照"])),
    git_like(model_spec(
        runner_project_read_def(
            "read_git_refs",
            super::ToolAuditPolicy::typed_fields(&[
                super::ToolAuditResultField::value("project"),
                super::ToolAuditResultField::value("sub_repo"),
                super::ToolAuditResultField::value("ref_kind"),
                super::ToolAuditResultField::value("count"),
                super::ToolAuditResultField::value("truncated"),
            ]),
            TOOL_CATEGORY_GIT,
            GitOrShell,
            NoPath,
            super::ToolSessionEvidencePolicy::NONE,
        )
        .with_composition_policy(super::ToolCompositionPolicy::Parallel)
        .with_host_orchestration_hint(
            super::ToolHostOrchestrationHint::independent_parallel_read(),
        ),
        "List bounded local (refs/heads) or remote (refs/remotes) Git refs for a project or validated sub_repo without executing hooks/filters or mutating repo state. Supports optional ref prefix and case-insensitive substring query filters, runtime-clamped limit (default 100, 1..=500), and a 64 KiB serialized result cap. Marks checked-out local branch with is_head and symbolic refs (e.g. origin/HEAD) with is_symbolic. Read-only.",
    ).with_discovery_keywords(&["git", "refs", "branch", "branches", "remote", "local", "分支", "引用"])),
];
