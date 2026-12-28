//! Canonical category projection, recommended flows, and task intents.

use super::tool_definition::{ToolManifestIntent, ToolRecommendedFlow};
use super::tool_policy::lookup_tool_definition;
use std::collections::BTreeMap;

/// Group an already-admitted selection by each ToolDefinition's sole category.
/// This is presentation, not admission: callers own visibility, protocol and
/// authority filtering. Unknown names are omitted; repeated names are deduplicated.
/// Both categories and members are sorted so registry order cannot cause drift.
pub fn group_tool_names_by_category<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<&'static str, Vec<&'a str>> {
    let mut categories: BTreeMap<&'static str, Vec<&'a str>> = BTreeMap::new();
    for name in names {
        if let Some(definition) = lookup_tool_definition(name) {
            categories
                .entry(definition.category)
                .or_default()
                .push(name);
        }
    }
    for members in categories.values_mut() {
        members.sort_unstable();
        members.dedup();
    }
    categories
}

/// Hidden editing specialists that remain available only through exact
/// read_tool_manifest lookup followed by the canonical gateway. They are excluded
/// from ordinary tools/list, intent ranking, and recommended edit routing.
pub const EXACT_MANIFEST_SPECIALIST_TOOL_NAMES: &[&str] = &[];

/// Model-visible read specialists omitted from ordinary direct routing.
pub const EXACT_DISCOVERY_SPECIALIST_TOOL_NAMES: &[&str] = &[];

/// Review specialists omitted from ordinary intent ranking/recommended flows.
/// Category and exact discovery retain them behind the canonical gateway.
pub const ORDINARY_DISCOVERY_DEMOTED_REVIEW_TOOL_NAMES: &[&str] = &["read_workspace_changes"];

/// Retain domain recipes without recommending an unavailable model operation.
/// This projection follows static ToolDefinition visibility, never workflow
/// guidance or environment settings.
pub fn model_visible_recommended_flows() -> impl Iterator<Item = &'static ToolRecommendedFlow> {
    TOOL_RECOMMENDED_FLOWS.iter().filter(|flow| {
        flow.tools.iter().all(|name| {
            lookup_tool_definition(name)
                .is_some_and(|definition| definition.visibility.is_model_visible())
        })
    })
}

pub const TOOL_RECOMMENDED_FLOWS: &[ToolRecommendedFlow] = &[
    ToolRecommendedFlow {
        name: "discovery",
        summary: "Discovery: if the user gives an exact Runner client_id, resolve its registered path/query before treating it as absent. Use resolve_workspace, get_runtime_status/list_projects for that Runner, and list_runners only for an unknown machine.",
        manifest_purpose:
            "Exact Runner targeting: resolve_workspace locates registered paths; get_runtime_status(client_id=...) inspects health and list_projects(client_id=...) lists candidates. Use list_runners for an unknown machine. Ambiguity needs explicit choice, never automatic first-match selection.",
        tools: &[
            "resolve_workspace",
            "get_runtime_status",
            "list_runners",
            "list_projects",
            "read_project_overview",
            "read_files",
            "search_project_texts",
            "run_process",
            "run_shell",
        ],
    },
    ToolRecommendedFlow {
        name: "execution_lifetime",
        summary: "Execution selection: run_process and run_shell are Runner-owned sync-first and continue with observe_jobs.",
        manifest_purpose:
            "Choose execution by form, lifetime, start mode, and continuation rather than duration. Runner-owned sync-first run_process and run_shell keep the same execution when handed off and continue with observe_jobs.",
        tools: &[
            "run_process",
            "run_shell",
            "observe_jobs",
            "stop_job",
        ],
    },
    ToolRecommendedFlow {
        name: "inspect",
        summary: "Inspect: choose the simplest sufficient primitive. Native commands are first-class for small bounded observations; use search_project_texts/read_files when batching, path policy, bounded structured results, snapshot/continuation, or portable Runtime semantics help.",
        manifest_purpose:
            "For small bounded observations, native commands are first-class: run_process for one literal-argv executable and run_shell for shell grammar or a short related chain. Use search_project_texts/read_files when their batching, path policy, bounded structured result, read_revision, snapshot continuation, or portable Runtime semantics materially help.",
        tools: &[
            "search_project_texts",
            "read_files",
            "run_process",
            "run_shell",
            "review_changes",
        ],
    },
    ToolRecommendedFlow {
        name: "edit",
        summary:
            "Edit: read_files -> edit_project_files -> review_changes. Existing-file changes use read_revision fences; exact and deterministic range edits share one primary editor.",
        manifest_purpose:
            "Use read_files for the exact source/read_revision, edit_project_files for mutation, then review_changes for one authoritative Git snapshot and bounded diff page. read_workspace_changes remains an exact-name specialist/internal building block rather than an ordinary routing choice.",
        tools: &[
            "read_files",
            "edit_project_files",
            "review_changes",
        ],
    },
    ToolRecommendedFlow {
        name: "validate",
        summary:
            "Validate: run native execution primitives directly: prefer run_process for one literal-argv executable and run_shell when shell grammar/output shaping is required.",
        manifest_purpose:
            "Native validation is first-class: prefer run_process for one literal-argv executable and run_shell when shell grammar/output shaping is required. Keep independent failure/permission boundaries separate.",
        tools: &[
            "observe_jobs",
            "run_process",
            "run_shell",
        ],
    },
    ToolRecommendedFlow {
        name: "review",
        summary: "Review: use review_changes as the primary ordinary workspace or committed review surface; continue only with its same-snapshot token when needed. Hygiene stays authoritative and separate.",
        manifest_purpose: "Use review_changes for ordinary read-only Git review: one exact snapshot returns summary, signals, file metadata, and the first bounded diff page; follow only its returned continuation. read_workspace_changes remains an exact-discovery specialist/internal projection. check_workspace_hygiene remains separate and authoritative.",
        tools: &[
            "review_changes",
            "check_workspace_hygiene",
            "run_process",
        ],
    },
];

/// Ordered selection for ordinary coding discovery under Adaptive Runtime.
///
/// This ranks useful capabilities for `read_tool_manifest(intent="coding")`; it does
/// not define direct admission. ToolDefinition rank remains the direct SSOT.
pub const CODING_INTENT_TOOL_NAMES: &[&str] = &[
    "read_project_overview",
    "search_project_texts",
    "read_files",
    // Canonical project editor. Patch/whole-file specialists require
    // exact-name discovery and are intentionally absent from ordinary coding.
    "edit_project_files",
    // Ordinary execution specialists.
    "run_process",
    "run_shell",
    "observe_jobs",
    // Primary ordinary review plus authoritative hygiene.
    "review_changes",
    "check_workspace_hygiene",
];

/// Stable task-intent views for `read_tool_manifest(intent=...)`.
/// Ordered lists are ranked for model selection; not a substitute for category.
/// Intent views only filter and rank discovery output; they do not change tool
/// behavior, policy, permissions, or execution semantics.
pub const TOOL_MANIFEST_INTENTS: &[ToolManifestIntent] = &[
    ToolManifestIntent {
        name: "maintenance",
        purpose: "Locate exact Runners/Projects, inspect health and cached Git, then explicitly preview or mutate registration/configuration.",
        tools: &[
            "resolve_workspace",
            "list_runners",
            "list_projects",
            "get_runtime_status",
            "get_git_status",
            "check_runner_config",
            "unregister_projects",
            "unregister_project",
            "reload_runner_config",
        ],
    },
    ToolManifestIntent {
        name: "coding",
        purpose: "Default coding loop: inspect, make reliable scoped changes, validate, review.",
        tools: CODING_INTENT_TOOL_NAMES,
    },
    ToolManifestIntent {
        name: "audit",
        purpose: "Read-only audit: locate existing work, inspect code/Git and hygiene.",
        tools: &[
            "resolve_workspace",
            "read_project_overview",
            "read_files",
            "search_project_texts",
            "list_project_files",
            "get_git_status",
            "read_git_log",
            "read_git_blob",
            "read_git_refs",
            "review_changes",
            "check_workspace_hygiene",
            "read_tool_manifest",
        ],
    },
    ToolManifestIntent {
        name: "exploration",
        purpose: "Light repository exploration without shell/jobs or default write paths.",
        tools: &[
            "list_projects",
            "get_runtime_status",
            "read_project_overview",
            "list_project_files",
            "search_project_texts",
            "read_files",
            "get_git_status",
            "read_git_log",
            "read_git_blob",
            "read_git_refs",
            "read_tool_manifest",
        ],
    },
    ToolManifestIntent {
        name: "release",
        purpose: "Release closeout checks: hygiene, jobs status, changes.",
        tools: &[
            "get_runtime_status",
            "get_git_status",
            "check_workspace_hygiene",
            "observe_jobs",
            "list_jobs",
            "review_changes",
        ],
    },
    ToolManifestIntent {
        name: "discovery",
        purpose: "Runtime and project discovery before choosing a work intent.",
        tools: &[
            "read_tool_manifest",
            "list_tools",
            "resolve_workspace",
            "get_runtime_status",
            "list_runners",
            "list_projects",
            "read_project_overview",
        ],
    },
];

pub fn available_tool_manifest_intent_names() -> Vec<&'static str> {
    TOOL_MANIFEST_INTENTS
        .iter()
        .map(|intent| intent.name)
        .collect()
}

/// Resolve a caller-supplied intent name.
///
/// Returns `Ok(None)` for empty/whitespace input (treated as no intent).
/// Returns `Err(raw)` when a non-empty name does not match a known intent.
pub fn resolve_tool_manifest_intent(
    name: &str,
) -> Result<Option<&'static ToolManifestIntent>, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let normalized = trimmed.to_ascii_lowercase().replace('-', "_");
    match TOOL_MANIFEST_INTENTS
        .iter()
        .find(|intent| intent.name == normalized)
    {
        Some(intent) => Ok(Some(intent)),
        None => Err(trimmed.to_string()),
    }
}
