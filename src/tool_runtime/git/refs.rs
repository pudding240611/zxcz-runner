//! Bounded read-only Git ref listing (`read_git_refs`) for root and `sub_repo` targets.

use serde_json::{json, Map, Value};
use webcodex_tool_contracts::GitRefKind;
use webcodex_workspace::file_read_normalize::{
    json_value_fits, MODEL_RESULT_ENVELOPE_RESERVE_BYTES,
};

use super::super::helpers::shell_escape_simple;
use super::super::tool_result::ToolResult;
use super::super::{ProjectResolverError, ResolvedProject, ToolRuntime};
use super::shared::{is_git_object_hex, SUB_REPO_CONTAINMENT_EXIT, SUB_REPO_NOT_GIT_EXIT};

pub(crate) const DEFAULT_GIT_REFS_LIMIT: usize = 100;
pub(crate) const MAX_GIT_REFS_LIMIT: usize = 500;
pub(crate) const MAX_GIT_REFS_SCAN: usize = 2_000;
pub(crate) const MAX_GIT_REFS_FILTER_BYTES: usize = 256;
pub(crate) const GIT_REFS_MAX_RESULT_BYTES: usize = 64 * 1024;
pub(crate) const GIT_REFS_PAYLOAD_BUDGET_BYTES: usize =
    GIT_REFS_MAX_RESULT_BYTES - MODEL_RESULT_ENVELOPE_RESERVE_BYTES;
const GIT_REFS_MAX_STDERR_BYTES: usize = 2 * 1024;
const GIT_REFS_START_MARKER: &str = "__WEBCODEX_GIT_REFS_START__";
const GIT_REFS_END_MARKER: &str = "__WEBCODEX_GIT_REFS_END__";
const GIT_REFS_SAFE_ENV_PREFIX: &str = "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=3 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=false GIT_CONFIG_KEY_1=core.hooksPath GIT_CONFIG_VALUE_1=/dev/null GIT_CONFIG_KEY_2=core.pager GIT_CONFIG_VALUE_2=cat; export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_TERMINAL_PROMPT GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 GIT_CONFIG_KEY_2 GIT_CONFIG_VALUE_2; ";

pub(crate) fn normalize_git_refs_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(DEFAULT_GIT_REFS_LIMIT)
        .clamp(1, MAX_GIT_REFS_LIMIT)
}

pub(crate) fn validate_git_ref_prefix(raw: &str) -> Result<String, &'static str> {
    let bad = raw.is_empty()
        || raw.len() > MAX_GIT_REFS_FILTER_BYTES
        || raw.starts_with(['-', '/'])
        || ["\0", "\\", "..", "//", "@{"]
            .iter()
            .any(|s| raw.contains(s))
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "~^:?*[".contains(c));
    let trimmed = raw.trim_end_matches('/');
    if bad
        || trimmed.is_empty()
        || trimmed
            .split('/')
            .any(|s| s.is_empty() || s.starts_with('.') || s.ends_with(".lock"))
    {
        return Err("invalid_prefix");
    }
    Ok(raw.to_string())
}

pub(crate) fn validate_git_ref_query(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_GIT_REFS_FILTER_BYTES
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
    {
        return Err("invalid_query");
    }
    Ok(raw.to_lowercase())
}

fn ref_namespace(ref_kind: GitRefKind) -> (&'static str, &'static str) {
    match ref_kind {
        GitRefKind::Local => ("refs/heads", "refs/heads/"),
        GitRefKind::Remote => ("refs/remotes", "refs/remotes/"),
    }
}

fn git_refs_for_each_pattern(ref_kind: GitRefKind, prefix: Option<&str>) -> (String, bool) {
    let (base, _) = ref_namespace(ref_kind);
    match prefix {
        None => (base.to_string(), false),
        Some(p) if p.ends_with('/') => (format!("{base}/{}", p.trim_end_matches('/')), false),
        Some(p) => match p.rsplit_once('/') {
            Some((dir, _)) => (format!("{base}/{dir}"), true),
            None => (base.to_string(), true),
        },
    }
}

pub(crate) fn git_refs_scan_limit(
    limit: usize,
    prefix: Option<&str>,
    query: Option<&str>,
) -> usize {
    if query.is_some() || git_refs_for_each_pattern(GitRefKind::Local, prefix).1 {
        MAX_GIT_REFS_SCAN.max(limit.saturating_add(1))
    } else {
        limit.saturating_add(1)
    }
}

fn git_refs_boundary_prelude(is_sub_repo: bool) -> String {
    let (e, ng) = (SUB_REPO_CONTAINMENT_EXIT, SUB_REPO_NOT_GIT_EXIT);
    let root_guard = if is_sub_repo {
        String::new()
    } else {
        format!(
            "wc_cwd_phys=$(pwd -P) || exit {e}; case \"$wc_cwd_phys\" in /) wc_proj_prefix=/ ;; *) wc_proj_prefix=\"$wc_cwd_phys/\" ;; esac; GIT_CEILING_DIRECTORIES=$(dirname \"$wc_cwd_phys\"); export GIT_CEILING_DIRECTORIES; wc_top=$(git -c core.fsmonitor=false rev-parse --show-toplevel 2>/dev/null || true); [ -n \"$wc_top\" ] || exit {ng}; wc_top_phys=$(cd -- \"$wc_top\" 2>/dev/null && pwd -P) || exit {e}; [ \"$wc_top_phys\" = \"$wc_cwd_phys\" ] || exit {e}; wc_gd=$(git -c core.fsmonitor=false rev-parse --absolute-git-dir 2>/dev/null || true); wc_cd=$(git -c core.fsmonitor=false rev-parse --git-common-dir 2>/dev/null || true); [ -n \"$wc_gd\" ] && [ -n \"$wc_cd\" ] || exit {e}; case \"$wc_cd\" in /*) ;; *) wc_cd=$(cd -- \"$wc_cd\" 2>/dev/null && pwd -P) || exit {e} ;; esac; wc_gd_phys=$(cd -- \"$wc_gd\" 2>/dev/null && pwd -P) || exit {e}; wc_cd_phys=$(cd -- \"$wc_cd\" 2>/dev/null && pwd -P) || exit {e}; case \"$wc_gd_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; case \"$wc_cd_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; [ ! -L \"$wc_gd_phys/HEAD\" ] && [ ! -L \"$wc_gd_phys/commondir\" ] || exit {e}; "
        )
    };
    format!(
        "{root_guard}for __rd in \"$wc_gd_phys\" \"$wc_cd_phys\"; do [ ! -L \"$__rd/packed-refs\" ] && [ ! -L \"$__rd/reftable\" ] && [ ! -L \"$__rd/refs\" ] || exit {e}; for __rs in refs reftable; do if [ -d \"$__rd/$__rs\" ]; then __rl=$(find \"$__rd/$__rs\" -type l 2>/dev/null | head -n 1); [ -z \"$__rl\" ] || exit {e}; fi; done; done; "
    )
}

pub(crate) fn git_refs_command(
    ref_kind: GitRefKind,
    prefix: Option<&str>,
    scan_limit: usize,
    is_sub_repo: bool,
) -> String {
    let pattern_q = shell_escape_simple(&git_refs_for_each_pattern(ref_kind, prefix).0);
    let prelude = git_refs_boundary_prelude(is_sub_repo);
    format!(
        "{GIT_REFS_SAFE_ENV_PREFIX}{prelude}printf '{GIT_REFS_START_MARKER}\\0'; git -c core.fsmonitor=false -c core.hooksPath=/dev/null for-each-ref --sort=refname --count={scan_limit} --format='%(refname)%00%(objectname)%00%(HEAD)%00%(symref)%00' -- {pattern_q}; wcrefs_st=$?; if [ \"$wcrefs_st\" -ne 0 ]; then exit \"$wcrefs_st\"; fi; printf '{GIT_REFS_END_MARKER}\\0'"
    )
}

fn is_sanitized_ref_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !["\0", "\\", "..", "//"].iter().any(|s| name.contains(s))
        && !name.chars().any(char::is_control)
        && name.split('/').all(|seg| !seg.is_empty() && seg != ".")
}

fn envelope_overhead_bytes(project: &str, sub_repo: Option<&str>, ref_kind: GitRefKind) -> usize {
    let mut shell = json!({
        "project": project, "ref_kind": ref_kind.as_str(),
        "refs": [], "count": MAX_GIT_REFS_LIMIT, "truncated": false,
    });
    if let Some(sub) = sub_repo {
        shell["sub_repo"] = json!(sub);
    }
    let mut remaining = GIT_REFS_PAYLOAD_BUDGET_BYTES;
    if json_value_fits(&shell, &mut remaining) {
        GIT_REFS_PAYLOAD_BUDGET_BYTES - remaining
    } else {
        GIT_REFS_PAYLOAD_BUDGET_BYTES
    }
}

fn bounded_stderr_summary(stderr: &str) -> String {
    let cleaned: String = stderr
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    if cleaned.len() <= GIT_REFS_MAX_STDERR_BYTES {
        return cleaned;
    }
    let mut cut = GIT_REFS_MAX_STDERR_BYTES;
    while cut > 0 && !cleaned.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...[truncated]", &cleaned[..cut])
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_git_refs_output(
    stdout: &str,
    stdout_truncated: bool,
    project: &str,
    sub_repo: Option<&str>,
    ref_kind: GitRefKind,
    prefix: Option<&str>,
    query_lower: Option<&str>,
    limit: usize,
    scan_limit: usize,
    payload_budget_bytes: usize,
) -> (Vec<Value>, bool) {
    let (after_start, has_start) = match stdout.strip_prefix(&format!("{GIT_REFS_START_MARKER}\0"))
    {
        Some(rest) => (rest, true),
        None => (stdout.split_once('\n').map_or("", |(_, tail)| tail), false),
    };
    let (body, has_end) = match after_start.strip_suffix(&format!("{GIT_REFS_END_MARKER}\0")) {
        Some(body) => (body, true),
        None => (
            after_start.rsplit_once('\n').map_or("", |(lines, _)| lines),
            false,
        ),
    };

    let (_, ns_prefix) = ref_namespace(ref_kind);
    let mut remaining_budget =
        payload_budget_bytes.saturating_sub(envelope_overhead_bytes(project, sub_repo, ref_kind));
    let mut refs = Vec::new();
    let mut raw_records_seen = 0usize;
    let mut truncated = stdout_truncated || !has_start || !has_end;

    for line in body.split('\n').filter(|l| !l.is_empty()) {
        raw_records_seen = raw_records_seen.saturating_add(1);
        let mut f = line.split('\0');
        let (Some(full_ref), Some(commit), Some(head), Some(symref), Some(""), None) =
            (f.next(), f.next(), f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let Some(name) = full_ref.strip_prefix(ns_prefix) else {
            continue;
        };
        let is_symbolic = !symref.is_empty();
        if !is_sanitized_ref_name(name)
            || !is_git_object_hex(commit)
            || (is_symbolic && !(symref.starts_with("refs/") && is_sanitized_ref_name(symref)))
            || prefix.is_some_and(|p| !name.starts_with(p))
            || query_lower.is_some_and(|q| !name.to_lowercase().contains(q))
        {
            continue;
        }
        if refs.len() >= limit {
            truncated = true;
            break;
        }
        let mut map = Map::from_iter([
            ("name".to_string(), json!(name)),
            ("full_ref".to_string(), json!(full_ref)),
            ("commit".to_string(), json!(commit)),
        ]);
        if ref_kind == GitRefKind::Local && head == "*" {
            map.insert("is_head".to_string(), json!(true));
        }
        if is_symbolic {
            map.insert("is_symbolic".to_string(), json!(true));
        }
        let entry = Value::Object(map);
        let Some(mut trial) = remaining_budget.checked_sub(usize::from(!refs.is_empty())) else {
            truncated = true;
            break;
        };
        if !json_value_fits(&entry, &mut trial) {
            truncated = true;
            break;
        }
        remaining_budget = trial;
        refs.push(entry);
    }

    (refs, truncated || raw_records_seen >= scan_limit)
}

pub(crate) fn refs_error(
    project: &str,
    sub_repo: Option<&str>,
    reason: &'static str,
) -> ToolResult {
    let mut output = json!({"project": project, "error_kind": reason, "state_changed": false});
    if let Some(sub) = sub_repo {
        output["sub_repo"] = json!(sub);
    }
    ToolResult::err_with_output(format!("read_git_refs failed: {reason}"), output)
}

impl ToolRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn read_git_refs(
        &self,
        project: String,
        sub_repo: Option<String>,
        ref_kind: GitRefKind,
        prefix: Option<String>,
        query: Option<String>,
        limit: Option<usize>,
        _session_id: Option<String>,
        project_resolution: Option<Result<ResolvedProject, ProjectResolverError>>,
    ) -> ToolResult {
        let validated_prefix = match prefix.as_deref().map(validate_git_ref_prefix).transpose() {
            Ok(p) => p,
            Err(r) => return refs_error(&project, None, r),
        };
        let query_lower = match query.as_deref().map(validate_git_ref_query).transpose() {
            Ok(q) => q,
            Err(r) => return refs_error(&project, None, r),
        };
        let target = match self
            .resolve_git_target_with_resolved(&project, sub_repo.as_deref(), project_resolution)
            .await
        {
            Ok(t) => t,
            Err(super::shared::GitTargetError::Project(err)) if sub_repo.is_none() => {
                return ToolResult::err(err);
            }
            Err(err) => return err.into_tool_result(),
        };
        let supports_posix = self
            .runner_registry
            .get_runner_feature_set(&target.config.client_id)
            .await
            .is_ok_and(|f| f.supports(crate::runner_http::RunnerFeature::InternalPosixScript));
        if target.sub_repo.is_some() && !supports_posix {
            return refs_error(
                &project,
                target.sub_repo.as_deref(),
                "capability_unavailable",
            );
        }
        let limit = normalize_git_refs_limit(limit);
        let scan_limit =
            git_refs_scan_limit(limit, validated_prefix.as_deref(), query_lower.as_deref());
        let command = target.wrap_git_command(
            git_refs_command(
                ref_kind,
                validated_prefix.as_deref(),
                scan_limit,
                target.sub_repo.is_some(),
            ),
            true,
        );
        let output = match self
            .run_resolved_project_command_capture(&target.config, command, 30, None, supports_posix)
            .await
        {
            Ok(out) => out,
            Err(e) => return ToolResult::err(e),
        };
        if let Some(reason) = target.containment_error(output.exit_code) {
            return refs_error(&project, target.sub_repo.as_deref(), reason);
        }
        match output.exit_code {
            Some(SUB_REPO_CONTAINMENT_EXIT) => {
                return refs_error(&project, None, "invalid_repository_boundary");
            }
            Some(SUB_REPO_NOT_GIT_EXIT) => {
                return refs_error(&project, None, "not_a_git_repository")
            }
            Some(0) => {}
            _ => {
                return ToolResult::err_with_output(
                    "read_git_refs failed: git_for_each_ref_failed",
                    json!({
                        "project": project, "sub_repo": target.sub_repo,
                        "ref_kind": ref_kind.as_str(), "error_kind": "git_for_each_ref_failed",
                        "exit_code": output.exit_code, "stderr": bounded_stderr_summary(&output.stderr),
                        "state_changed": false,
                    }),
                );
            }
        }
        let (refs, truncated) = parse_git_refs_output(
            &output.stdout,
            output.stdout_truncated,
            &project,
            target.sub_repo.as_deref(),
            ref_kind,
            validated_prefix.as_deref(),
            query_lower.as_deref(),
            limit,
            scan_limit,
            GIT_REFS_PAYLOAD_BUDGET_BYTES,
        );
        let mut payload = json!({
            "project": project, "ref_kind": ref_kind.as_str(),
            "refs": refs, "count": refs.len(), "truncated": truncated,
        });
        if let Some(sub) = target.sub_repo.as_deref() {
            payload["sub_repo"] = json!(sub);
        }
        ToolResult::ok(payload)
    }
}
