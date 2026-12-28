use super::RunnerCapabilityRequirement::{FileRead, Shell};
use super::{
    adaptive_runtime_direct, model_spec, runner_project_read_def, ToolDefinition,
    TOOL_CATEGORY_FILE, TOOL_CATEGORY_PROJECT,
};
use crate::metadata::ToolPathHint::None as NoPath;

pub(super) const SEARCH_DEFINITIONS: &[ToolDefinition] = &[
    model_spec(
        runner_project_read_def(
            "read_project_overview",
            super::ToolAuditPolicy::TYPED_CANONICAL,
            TOOL_CATEGORY_PROJECT,
            FileRead,
            NoPath,
            super::ToolSessionEvidencePolicy::NONE.review(super::ToolReviewEvidence::ReadOnlyInspection),
        ).with_composition_policy(super::ToolCompositionPolicy::Parallel),
        "Deterministic, bounded, metadata-only project overview. With the root/default scope it performs conservative project discovery from tracked state; with an explicit eligible path such as cache or build it can inspect ignored/generated directories through the bounded filesystem walk, while high-volume target/node_modules scopes remain excluded. Returns conventional project types, manifests, key files, roots, and direct children. Reads no file contents, uses no LLM, and is not semantic/LSP analysis; use read_files for exact file contents.",
    ).with_discovery_keywords(&["project", "overview", "structure", "manifests", "language", "framework", "项目", "概览", "结构", "清单", "框架"]),
    model_spec(
        runner_project_read_def(
            "list_project_files",
            super::ToolAuditPolicy::TYPED_CANONICAL,
            TOOL_CATEGORY_FILE,
            FileRead,
            NoPath,
            super::ToolSessionEvidencePolicy::NONE.review(super::ToolReviewEvidence::ReadOnlyInspection),
        ),
        "List one live Project directory, including named generated/non-Git directories. Returns sorted project-relative paths and file/dir kinds. Follow next_call for another page; offsets are not snapshots, so concurrent directory changes can shift entries. Both transport and response byte budgets may shorten a page. Older Runners require a complete listing source or fail closed. Use search_project_texts for content, and read_files for a known file. Do not enumerate directories merely to confirm a known path.",
    ).with_discovery_keywords(&["list", "directory", "folder", "entries", "files", "列出", "目录", "文件夹", "文件"]),
    adaptive_runtime_direct(
        model_spec(
            runner_project_read_def(
                "search_project_texts",
                super::ToolAuditPolicy::TYPED_CANONICAL
                    .session_input(super::ToolAuditSessionInputPolicy::SearchProjectTexts),
                TOOL_CATEGORY_FILE,
                Shell,
                NoPath,
                super::ToolSessionEvidencePolicy::NONE.review(super::ToolReviewEvidence::Search).exploration(super::ToolExplorationEvidence::SearchBatch),
            )
            .with_composition_policy(super::ToolCompositionPolicy::Parallel)
            .with_host_orchestration_hint(
                super::ToolHostOrchestrationHint::independent_parallel_read()
                    .with_native_batch_field("queries"),
            ),
            "Batch-capable project-text search for 1..8 predetermined independent queries with bounded structured results, protected-path policy, and isolated failures. One absolute batch deadline covers queueing/retries; timeout_secs is an item ceiling capped by remaining batch budget and retries do not reset it. For broad discovery prefer files_with_matches/count or a small low-context match set. A complete zero-result query with include_globs may return zero_match_hint=include_globs_excluded_matches after one bounded path-private diagnostic; broaden only the include filter deliberately. For one small known-scope search, native rg is first-class. Queries default to regex; prefer pattern_mode=literal for exact text. Batch only independent queries and keep result-dependent follow-ups sequential. Use the returned suggested_call for whole-query continuation; truncated individual queries must be narrowed.",
        ).with_discovery_keywords(&["find", "search", "occurrences", "symbol", "function", "text", "source", "files", "grep", "regex", "搜索", "检索", "查找", "函数名", "符号", "文本", "内容", "文件"]),
        40,
        super::ToolDirectReason::CoreWorkflow,
    ),
];

pub(super) const READ_DEFINITIONS: &[ToolDefinition] = &[
    adaptive_runtime_direct(
        model_spec(
            runner_project_read_def(
                "read_files",
                super::ToolAuditPolicy::TYPED_CANONICAL,
                TOOL_CATEGORY_FILE,
                FileRead,
                NoPath,
                super::ToolSessionEvidencePolicy::NONE.review(super::ToolReviewEvidence::ReadOnlyInspection).exploration(super::ToolExplorationEvidence::ReadBatch),
            )
            .with_composition_policy(super::ToolCompositionPolicy::Parallel)
            .with_host_orchestration_hint(
                super::ToolHostOrchestrationHint::independent_parallel_read()
                    .with_native_batch_field("items"),
            ),
            "Batch/snapshot-aware project inspect with read_revision, snapshot-bound continuation, batching, protected-path policy, range normalization, and bounded recovery. When the target symbol/test/implementation region is known, prefer bounded targeted ranges and batch related ranges already known to be needed; do not read an entire large file merely because the budget permits it. A small known one-off observation without downstream snapshot dependency may use native file commands. Items expose read_revision for the full-file snapshot. Partial reads return suggested_call; continued ranges are fenced to that read_revision and Runtime rejects a continuation if the snapshot changed. The call binds the exact resolved Project and business session_id. Zero progress may suggest larger max_result_bytes; the 512 KiB hard cap exposes no fake continuation.",
        ).with_discovery_keywords(&["read", "source", "file", "contents", "inspect", "snapshot", "batch", "range", "读取", "阅读", "源码", "文件", "内容", "批量", "行范围"]),
        50,
        super::ToolDirectReason::CoreWorkflow,
    ),
];
