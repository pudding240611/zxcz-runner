use super::git::shared::ValidatedGitTarget;
use super::helpers::shell_escape_simple;
use super::ToolRuntime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommittedGitScope {
    pub(crate) requested_base: String,
    pub(crate) requested_head: String,
    pub(crate) merge_base: String,
    pub(crate) base_is_ancestor: bool,
    pub(crate) commit_count: u64,
    pub(crate) files_changed: u64,
    pub(crate) insertions: u64,
    pub(crate) deletions: u64,
    pub(crate) binary_files: u64,
}

/// Canonical SHA-1 empty tree object recognized natively by `git diff`.
pub(crate) const EMPTY_GIT_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

pub(crate) fn normalize_exact_commit_id(value: &str) -> Result<String, &'static str> {
    if value.len() != 40 || !value.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err("invalid_commit_id");
    }
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn normalize_commit_selector(value: &str) -> Result<String, &'static str> {
    if value == "HEAD" {
        return Ok("HEAD".to_string());
    }
    normalize_exact_commit_id(value)
}

pub(crate) fn select_single_commit_diff_base(
    parents: &[String],
    parent_policy: Option<&str>,
    parent_commit: Option<&str>,
) -> Result<String, &'static str> {
    if let Some(policy) = parent_policy {
        if !matches!(policy, "first_parent" | "exact") {
            return Err("invalid_parent_policy");
        }
    }
    let normalized_parent_commit = match parent_commit {
        Some(value) => Some(normalize_exact_commit_id(value)?),
        None => None,
    };
    match parents {
        [] => {
            if normalized_parent_commit.is_some() || parent_policy == Some("exact") {
                return Err("root_commit_has_no_parent");
            }
            Ok(EMPTY_GIT_TREE_SHA1.to_string())
        }
        [single_parent] => {
            if let Some(expected_parent) = normalized_parent_commit {
                if expected_parent != *single_parent {
                    return Err("parent_commit_mismatch");
                }
            }
            Ok(single_parent.clone())
        }
        [first_parent, ..] => match (parent_policy, normalized_parent_commit) {
            (Some("first_parent"), None) => Ok(first_parent.clone()),
            (Some("first_parent"), Some(expected)) if expected == *first_parent => {
                Ok(first_parent.clone())
            }
            (Some("first_parent"), Some(_)) => Err("parent_commit_mismatch"),
            (Some("exact"), Some(expected))
                if parents.iter().any(|candidate| candidate == &expected) =>
            {
                Ok(expected)
            }
            (Some("exact"), Some(_)) => Err("parent_commit_not_a_parent"),
            (Some("exact"), None) => Err("merge_commit_parent_commit_required"),
            _ => Err("merge_commit_parent_policy_required"),
        },
    }
}

#[cfg(test)]
pub(crate) fn committed_single_commit_probe_command(commit_selector: &str) -> String {
    let commit_q = shell_escape_simple(commit_selector);
    format!(
        concat!(
            "{prefix}",
            "if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then printf 'status=not_git\\n'; exit 0; fi; ",
            "resolved=$(git rev-parse --verify {commit_q}'^{{commit}}' 2>/dev/null) || {{ printf 'status=commit_not_found\\n'; exit 0; }}; ",
            "parents_line=$(git rev-list --parents -n 1 \"$resolved\" 2>/dev/null) || {{ printf 'status=parents_unavailable\\n'; exit 0; }}; ",
            "printf 'status=ok\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\""
        ),
        prefix = committed_git_discovery_prefix(),
        commit_q = commit_q,
    )
}

pub(crate) fn parse_single_commit_probe(
    stdout: &str,
) -> Result<(String, Vec<String>), &'static str> {
    match parse_scope_value(stdout, "status") {
        Some("ok") => {}
        Some("not_git") => return Err("not_a_git_repository"),
        Some("commit_not_found") => return Err("head_commit_missing_or_not_commit"),
        Some("parents_unavailable") => return Err("scope_observation_unavailable"),
        _ => return Err("scope_observation_unavailable"),
    }
    let commit = normalize_exact_commit_id(
        parse_scope_value(stdout, "commit").ok_or("scope_observation_unavailable")?,
    )
    .map_err(|_| "scope_observation_unavailable")?;
    let parents_line =
        parse_scope_value(stdout, "parents_line").ok_or("scope_observation_unavailable")?;
    let mut tokens = parents_line.split_whitespace();
    let first = tokens
        .next()
        .ok_or("scope_observation_unavailable")
        .and_then(normalize_exact_commit_id)
        .map_err(|_| "scope_observation_unavailable")?;
    if first != commit {
        return Err("scope_observation_mismatch");
    }
    let parents = tokens
        .map(|token| normalize_exact_commit_id(token).map_err(|_| "scope_observation_unavailable"))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((commit, parents))
}

#[cfg(test)]
pub(crate) fn committed_single_commit_stats_command(
    base_tree_or_commit: &str,
    head: &str,
) -> String {
    let isolated_view =
        committed_git_isolated_view_setup(head, "printf 'status=git_view_unavailable\\n'; exit 0");
    let base_q = shell_escape_simple(base_tree_or_commit);
    let head_q = shell_escape_simple(head);
    let stats_producer = format!(
        "git --no-pager -c core.quotePath=false diff --no-ext-diff --no-textconv --find-renames --numstat {base_q} {head_q}"
    );
    let stats_pipeline = checked_git_pipeline_to_file(
        &stats_producer,
        "awk 'BEGIN{f=0;a=0;d=0;b=0} {f++; if ($1==\"-\" || $2==\"-\") b++; else {a+=$1; d+=$2}} END{printf \"files_changed=%d\\ninsertions=%d\\ndeletions=%d\\nbinary_files=%d\\n\",f,a,d,b}'",
        "scope_stats",
        "printf 'status=diff_failed\\n'; exit 0",
    );
    format!(
        concat!(
            "{prefix}",
            "if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then printf 'status=not_git\\n'; exit 0; fi; ",
            "{isolated_view}",
            "{stats_pipeline}",
            "stats=$(cat \"$view/scope_stats.out\" 2>/dev/null) || {{ printf 'status=stats_failed\\n'; exit 0; }}; ",
            "printf 'status=ok\\nrequested_base=%s\\nrequested_head=%s\\nmerge_base=%s\\nbase_is_ancestor=true\\ncommit_count=1\\n%s' ",
            "{base_q} {head_q} {base_q} \"$stats\""
        ),
        prefix = committed_git_discovery_prefix(),
        isolated_view = isolated_view,
        stats_pipeline = stats_pipeline,
        base_q = base_q,
        head_q = head_q,
    )
}

pub(crate) fn committed_git_discovery_prefix() -> &'static str {
    concat!(
        "export LC_ALL=C GIT_PAGER=cat GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 ",
        "GIT_OPTIONAL_LOCKS=0 GIT_ATTR_NOSYSTEM=1 GIT_CONFIG_COUNT=0; ",
        "unset GIT_EXTERNAL_DIFF GIT_DIFF_OPTS GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE ",
        "GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR ",
        "GIT_CEILING_DIRECTORIES GIT_ATTR_SOURCE GIT_CONFIG GIT_CONFIG_PARAMETERS ",
        "GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM GIT_CONFIG_NOSYSTEM GIT_SHALLOW_FILE ",
        "GIT_NAMESPACE; "
    )
}

/// Single-hop commit scope resolution: resolve the commit selector, inspect
/// parents, enforce parent selection rules, and collect `--numstat` in the same
/// Runner script. Rust re-validates `select_single_commit_diff_base` over the
/// returned parents list before trusting the computed scope.
pub(crate) fn committed_single_commit_scope_command(
    commit_selector: &str,
    parent_policy: Option<&str>,
    parent_commit: Option<&str>,
) -> String {
    let commit_q = shell_escape_simple(commit_selector);
    let policy_q = shell_escape_simple(parent_policy.unwrap_or(""));
    let parent_q = shell_escape_simple(parent_commit.unwrap_or(""));
    let isolated_view = committed_git_isolated_view_setup_ref(
        "\"$resolved\"",
        "printf 'status=git_view_unavailable\\n'; exit 0",
    );
    let stats_pipeline = checked_git_pipeline_to_file(
        "git --no-pager -c core.quotePath=false diff --no-ext-diff --no-textconv --find-renames --numstat \"$diff_base\" \"$resolved\"",
        "awk 'BEGIN{f=0;a=0;d=0;b=0} {f++; if ($1==\"-\" || $2==\"-\") b++; else {a+=$1; d+=$2}} END{printf \"files_changed=%d\\ninsertions=%d\\ndeletions=%d\\nbinary_files=%d\\n\",f,a,d,b}'",
        "scope_stats",
        "printf 'status=diff_failed\\n'; exit 0",
    );
    format!(
        concat!(
            "{prefix}",
            "if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then printf 'status=not_git\\n'; exit 0; fi; ",
            "resolved=$(git rev-parse --verify {commit_q}'^{{commit}}' 2>/dev/null) || {{ printf 'status=commit_not_found\\n'; exit 0; }}; ",
            "parents_line=$(git rev-list --parents -n 1 \"$resolved\" 2>/dev/null) || {{ printf 'status=parents_unavailable\\n'; exit 0; }}; ",
            "policy={policy_q}; expected_parent={parent_q}; ",
            "if [ -n \"$policy\" ] && [ \"$policy\" != first_parent ] && [ \"$policy\" != exact ]; then printf 'status=invalid_parent_policy\\n'; exit 0; fi; ",
            "IFS=' '; set -- $parents_line; ",
            "if [ $# -lt 1 ] || [ \"$1\" != \"$resolved\" ]; then printf 'status=scope_observation_mismatch\\n'; exit 0; fi; ",
            "shift; parent_count=$#; diff_base=''; ",
            "if [ \"$parent_count\" -eq 0 ]; then ",
            "  if [ -n \"$expected_parent\" ] || [ \"$policy\" = exact ]; then printf 'status=root_commit_has_no_parent\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; fi; ",
            "  diff_base={empty_tree}; ",
            "elif [ \"$parent_count\" -eq 1 ]; then ",
            "  if [ -n \"$expected_parent\" ] && [ \"$expected_parent\" != \"$1\" ]; then printf 'status=parent_commit_mismatch\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; fi; ",
            "  diff_base=\"$1\"; ",
            "else ",
            "  if [ \"$policy\" = first_parent ]; then ",
            "    if [ -z \"$expected_parent\" ] || [ \"$expected_parent\" = \"$1\" ]; then diff_base=\"$1\"; ",
            "    else printf 'status=parent_commit_mismatch\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; fi; ",
            "  elif [ \"$policy\" = exact ]; then ",
            "    if [ -z \"$expected_parent\" ]; then printf 'status=merge_commit_parent_commit_required\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; fi; ",
            "    found=0; for p in \"$@\"; do if [ \"$p\" = \"$expected_parent\" ]; then found=1; break; fi; done; ",
            "    if [ \"$found\" -eq 1 ]; then diff_base=\"$expected_parent\"; ",
            "    else printf 'status=parent_commit_not_a_parent\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; fi; ",
            "  else ",
            "    printf 'status=merge_commit_parent_policy_required\\ncommit=%s\\nparents_line=%s\\n' \"$resolved\" \"$parents_line\"; exit 0; ",
            "  fi; ",
            "fi; ",
            "{isolated_view}",
            "{stats_pipeline}",
            "stats=$(cat \"$view/scope_stats.out\" 2>/dev/null) || {{ printf 'status=stats_failed\\n'; exit 0; }}; ",
            "printf 'status=ok\\ncommit=%s\\nparents_line=%s\\nrequested_base=%s\\nrequested_head=%s\\nmerge_base=%s\\nbase_is_ancestor=true\\ncommit_count=1\\n%s' ",
            "\"$resolved\" \"$parents_line\" \"$diff_base\" \"$resolved\" \"$diff_base\" \"$stats\""
        ),
        prefix = committed_git_discovery_prefix(),
        commit_q = commit_q,
        policy_q = policy_q,
        parent_q = parent_q,
        empty_tree = EMPTY_GIT_TREE_SHA1,
        isolated_view = isolated_view,
        stats_pipeline = stats_pipeline,
    )
}

pub(crate) fn committed_git_isolated_view_setup(head: &str, failure: &str) -> String {
    committed_git_isolated_view_setup_ref(&shell_escape_simple(head), failure)
}

fn committed_git_isolated_view_setup_ref(head_expr: &str, failure: &str) -> String {
    format!(
        concat!(
            "object_dir=$(git rev-parse --path-format=absolute --git-path objects 2>/dev/null) || {{ {failure}; }}; ",
            "view=$(mktemp -d /tmp/webcodex-git-review.XXXXXX 2>/dev/null) || {{ {failure}; }}; ",
            "cleanup_git_review_view() {{ rm -rf -- \"$view\"; }}; ",
            "trap cleanup_git_review_view EXIT; trap 'exit 130' HUP INT TERM; ",
            "mkdir -p \"$view/refs\" \"$view/objects/info\" \"$view/worktree\" || {{ {failure}; }}; ",
            "for __od in \"$object_dir\"/pack \"$object_dir\"/[0-9a-f][0-9a-f]; do ",
            "  if [ -d \"$__od\" ] && [ ! -L \"$__od\" ]; then ln -s -- \"$__od\" \"$view/objects/${{__od##*/}}\" || {{ {failure}; }}; fi; ",
            "done; ",
            "printf 'ref: refs/heads/unused\\n' >\"$view/HEAD\" || {{ {failure}; }}; ",
            "printf '[core]\\n\\trepositoryformatversion = 0\\n\\tbare = true\\n\\tattributesFile = /dev/null\\n' >\"$view/config\" || {{ {failure}; }}; ",
            "unset GIT_ALTERNATE_OBJECT_DIRECTORIES; ",
            "export GIT_DIR=\"$view\" GIT_OBJECT_DIRECTORY=\"$view/objects\" GIT_INDEX_FILE=\"$view/index\" GIT_WORK_TREE=\"$view/worktree\" ",
            "GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1; ",
            "git read-tree {head_expr} >/dev/null 2>&1 || {{ {failure}; }}; ",
            "git ls-files -z -- .gitattributes ':(glob)**/.gitattributes' >\"$view/attr.paths\" || {{ {failure}; }}; ",
            "git checkout-index -z --stdin --prefix=\"$view/worktree/\" <\"$view/attr.paths\" || {{ {failure}; }}; ",
            "cd \"$view/worktree\" || {{ {failure}; }}; "
        ),
        failure = failure,
        head_expr = head_expr,
    )
}

pub(crate) fn checked_git_pipeline_to_file(
    producer: &str,
    consumer: &str,
    stem: &str,
    failure: &str,
) -> String {
    debug_assert!(stem
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_'));
    format!(
        concat!(
            "rm -f \"$view/{stem}.status\" \"$view/{stem}.out\"; ",
            "{{ {producer}; producer_exit=$?; printf '%s\\n' \"$producer_exit\" >\"$view/{stem}.status\"; }} | ",
            "{consumer} >\"$view/{stem}.out\"; ",
            "consumer_exit=$?; ",
            "producer_exit=$(cat \"$view/{stem}.status\" 2>/dev/null || true); ",
            "if [ \"$consumer_exit\" -ne 0 ] || [ \"$producer_exit\" != 0 ]; then {failure}; fi; "
        ),
        producer = producer,
        consumer = consumer,
        stem = stem,
        failure = failure,
    )
}

pub(crate) fn committed_git_scope_command(base: &str, head: &str) -> String {
    let isolated_view =
        committed_git_isolated_view_setup(head, "printf 'status=git_view_unavailable\\n'; exit 0");
    let head_q = shell_escape_simple(head);
    let stats_producer = format!(
        "git --no-pager -c core.quotePath=false diff --no-ext-diff --no-textconv --find-renames --numstat \"$merge_base\" {head_q}"
    );
    let stats_pipeline = checked_git_pipeline_to_file(
        &stats_producer,
        "awk 'BEGIN{f=0;a=0;d=0;b=0} {f++; if ($1==\"-\" || $2==\"-\") b++; else {a+=$1; d+=$2}} END{printf \"files_changed=%d\\ninsertions=%d\\ndeletions=%d\\nbinary_files=%d\\n\",f,a,d,b}'",
        "scope_stats",
        "printf 'status=diff_failed\\n'; exit 0",
    );
    format!(
        concat!(
            "{prefix}",
            "if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then printf 'status=not_git\\n'; exit 0; fi; ",
            "base_type=$(git cat-file -t {base_q} 2>/dev/null || true); ",
            "if [ \"$base_type\" != commit ]; then printf 'status=base_not_commit\\n'; exit 0; fi; ",
            "head_type=$(git cat-file -t {head_q} 2>/dev/null || true); ",
            "if [ \"$head_type\" != commit ]; then printf 'status=head_not_commit\\n'; exit 0; fi; ",
            "{isolated_view}",
            "merge_bases=$(git merge-base --all {base_q} {head_q} 2>/dev/null || true); ",
            "if [ -z \"$merge_bases\" ]; then printf 'status=no_merge_base\\n'; exit 0; fi; ",
            "merge_base_count=$(printf '%s\\n' \"$merge_bases\" | awk 'NF{{n++}} END{{print n+0}}'); ",
            "if [ \"$merge_base_count\" -ne 1 ]; then printf 'status=ambiguous_merge_base\\n'; exit 0; fi; ",
            "merge_base=$merge_bases; ",
            "if git merge-base --is-ancestor {base_q} {head_q} >/dev/null 2>&1; then base_is_ancestor=true; ",
            "else ancestor_exit=$?; if [ \"$ancestor_exit\" -eq 1 ]; then base_is_ancestor=false; else printf 'status=ancestor_failed\\n'; exit 0; fi; fi; ",
            "commit_count=$(git rev-list --count \"$merge_base..{head}\" 2>/dev/null) || {{ printf 'status=rev_list_failed\\n'; exit 0; }}; ",
            "{stats_pipeline}",
            "stats=$(cat \"$view/scope_stats.out\" 2>/dev/null) || {{ printf 'status=stats_failed\\n'; exit 0; }}; ",
            "printf 'status=ok\\nrequested_base=%s\\nrequested_head=%s\\nmerge_base=%s\\nbase_is_ancestor=%s\\ncommit_count=%s\\n%s' ",
            "{base_q} {head_q} \"$merge_base\" \"$base_is_ancestor\" \"$commit_count\" \"$stats\""
        ),
        prefix = committed_git_discovery_prefix(),
        isolated_view = isolated_view,
        stats_pipeline = stats_pipeline,
        base_q = shell_escape_simple(base),
        head_q = head_q,
        head = head,
    )
}

fn parse_scope_value<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    stdout.lines().find_map(|line| {
        let (field, value) = line.split_once('=')?;
        (field == key).then_some(value)
    })
}

fn parse_u64_scope(stdout: &str, key: &str) -> Option<u64> {
    parse_scope_value(stdout, key)?.parse().ok()
}

pub(crate) fn parse_committed_git_scope(stdout: &str) -> Result<CommittedGitScope, &'static str> {
    match parse_scope_value(stdout, "status") {
        Some("ok") => {}
        Some("not_git") => return Err("not_a_git_repository"),
        Some("base_not_commit") => return Err("base_commit_missing_or_not_commit"),
        Some("head_not_commit") => return Err("head_commit_missing_or_not_commit"),
        Some("no_merge_base") => return Err("no_merge_base"),
        Some("ambiguous_merge_base") => return Err("ambiguous_merge_base"),
        Some("invalid_parent_policy") => return Err("invalid_parent_policy"),
        Some("git_view_unavailable") => return Err("git_isolated_view_unavailable"),
        Some("ancestor_failed") => return Err("merge_base_ancestor_check_failed"),
        Some("rev_list_failed") => return Err("commit_count_unavailable"),
        Some("diff_failed") | Some("stats_failed") => return Err("git_diff_failed"),
        _ => return Err("scope_observation_unavailable"),
    }
    let requested_base = normalize_exact_commit_id(
        parse_scope_value(stdout, "requested_base").ok_or("scope_observation_unavailable")?,
    )
    .map_err(|_| "scope_observation_unavailable")?;
    let requested_head = normalize_exact_commit_id(
        parse_scope_value(stdout, "requested_head").ok_or("scope_observation_unavailable")?,
    )
    .map_err(|_| "scope_observation_unavailable")?;
    let merge_base = normalize_exact_commit_id(
        parse_scope_value(stdout, "merge_base").ok_or("scope_observation_unavailable")?,
    )
    .map_err(|_| "scope_observation_unavailable")?;
    let base_is_ancestor = match parse_scope_value(stdout, "base_is_ancestor") {
        Some("true") => true,
        Some("false") => false,
        _ => return Err("scope_observation_unavailable"),
    };
    Ok(CommittedGitScope {
        requested_base,
        requested_head,
        merge_base,
        base_is_ancestor,
        commit_count: parse_u64_scope(stdout, "commit_count")
            .ok_or("scope_observation_unavailable")?,
        files_changed: parse_u64_scope(stdout, "files_changed")
            .ok_or("scope_observation_unavailable")?,
        insertions: parse_u64_scope(stdout, "insertions").ok_or("scope_observation_unavailable")?,
        deletions: parse_u64_scope(stdout, "deletions").ok_or("scope_observation_unavailable")?,
        binary_files: parse_u64_scope(stdout, "binary_files")
            .ok_or("scope_observation_unavailable")?,
    })
}

impl ToolRuntime {
    pub(crate) async fn resolve_committed_git_scope_for_target(
        &self,
        target: &ValidatedGitTarget,
        base_commit: &str,
        head_commit: &str,
    ) -> Result<CommittedGitScope, &'static str> {
        let base = normalize_exact_commit_id(base_commit)?;
        let head = normalize_exact_commit_id(head_commit)?;
        let command = target.wrap_git_command(committed_git_scope_command(&base, &head), true);
        let output = self
            .run_resolved_project_command_capture(&target.config, command, 30, None, true)
            .await
            .map_err(|_| "scope_observation_unavailable")?;
        if let Some(reason) = target.containment_error(output.exit_code) {
            return Err(reason);
        }
        if output.exit_code != Some(0) || output.error.is_some() {
            return Err("scope_observation_unavailable");
        }
        let scope = parse_committed_git_scope(&output.stdout)?;
        if scope.requested_base != base || scope.requested_head != head {
            return Err("scope_observation_mismatch");
        }
        Ok(scope)
    }

    pub(crate) async fn resolve_single_commit_git_scope_for_target(
        &self,
        target: &ValidatedGitTarget,
        commit_selector: &str,
        parent_policy: Option<&str>,
        parent_commit: Option<&str>,
    ) -> Result<CommittedGitScope, &'static str> {
        let selector = normalize_commit_selector(commit_selector)?;
        if let Some(policy) = parent_policy {
            if !matches!(policy, "first_parent" | "exact") {
                return Err("invalid_parent_policy");
            }
        }
        let normalized_parent_commit = match parent_commit {
            Some(parent) => Some(normalize_exact_commit_id(parent)?),
            None => None,
        };
        let command = target.wrap_git_command(
            committed_single_commit_scope_command(
                &selector,
                parent_policy,
                normalized_parent_commit.as_deref(),
            ),
            true,
        );
        let output = self
            .run_resolved_project_command_capture(&target.config, command, 30, None, true)
            .await
            .map_err(|_| "scope_observation_unavailable")?;
        if let Some(reason) = target.containment_error(output.exit_code) {
            return Err(reason);
        }
        if output.exit_code != Some(0) || output.error.is_some() {
            return Err("scope_observation_unavailable");
        }
        let status = parse_scope_value(&output.stdout, "status");
        if status != Some("ok") {
            return Err(match status {
                Some("not_git") => "not_a_git_repository",
                Some("commit_not_found") => "head_commit_missing_or_not_commit",
                Some("parents_unavailable") => "scope_observation_unavailable",
                Some("invalid_parent_policy") => "invalid_parent_policy",
                Some("root_commit_has_no_parent") => "root_commit_has_no_parent",
                Some("parent_commit_mismatch") => "parent_commit_mismatch",
                Some("parent_commit_not_a_parent") => "parent_commit_not_a_parent",
                Some("merge_commit_parent_commit_required") => {
                    "merge_commit_parent_commit_required"
                }
                Some("merge_commit_parent_policy_required") => {
                    "merge_commit_parent_policy_required"
                }
                Some("git_view_unavailable") => "git_isolated_view_unavailable",
                Some("diff_failed") | Some("stats_failed") => "git_diff_failed",
                Some("scope_observation_mismatch") => "scope_observation_mismatch",
                _ => "scope_observation_unavailable",
            });
        }
        // Re-verify commit + parent selection in Rust as the authoritative check.
        let (resolved_commit, parents) = parse_single_commit_probe(&output.stdout)?;
        let expected_diff_base = select_single_commit_diff_base(
            &parents,
            parent_policy,
            normalized_parent_commit.as_deref(),
        )?;
        let scope = parse_committed_git_scope(&output.stdout)?;
        if scope.requested_base != expected_diff_base || scope.requested_head != resolved_commit {
            return Err("scope_observation_mismatch");
        }
        Ok(scope)
    }
}
