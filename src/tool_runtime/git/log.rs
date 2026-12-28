use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::super::git_committed::normalize_exact_commit_id;
use super::super::tool_result::{SuggestedToolCall, ToolResult};
use super::super::ToolRuntime;
use super::shared::{is_git_object_hex, is_lower_hex};

const DEFAULT_GIT_LOG_LIMIT: usize = 20;
const MAX_GIT_LOG_LIMIT: usize = 100;
const MAX_GIT_LOG_SKIP: usize = 10_000;
const GIT_LOG_FIELD_SEP: char = '\0';
const GIT_LOG_FIELD_COUNT: usize = 8;
const GIT_LOG_SNAPSHOT_MARKER: &str = "__WEBCODEX_GIT_LOG_HEAD__=";
const GIT_LOG_SNAPSHOT_UNAVAILABLE_EXIT: i32 = 42;
const GIT_LOG_CONTINUATION_PREFIX: &str = "wclg1.";

pub(crate) fn encode_git_log_continuation(
    resolved_project: &str,
    sub_repo: Option<&str>,
    head_commit: &str,
    first_parent: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex-git-log-v1\0");
    hasher.update(resolved_project.as_bytes());
    hasher.update(b"\0");
    if let Some(sub) = sub_repo {
        hasher.update(b"1:");
        hasher.update(sub.as_bytes());
    } else {
        hasher.update(b"0:");
    }
    hasher.update(b"\0");
    hasher.update(head_commit.as_bytes());
    hasher.update(if first_parent { b"\01" } else { b"\00" });
    let digest = hasher.finalize();
    let mut token = String::with_capacity(GIT_LOG_CONTINUATION_PREFIX.len() + 32);
    token.push_str(GIT_LOG_CONTINUATION_PREFIX);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut token, "{byte:02x}");
    }
    token
}

pub(crate) fn validate_git_log_continuation(
    token: &str,
    resolved_project: &str,
    sub_repo: Option<&str>,
    head_commit: Option<&str>,
    first_parent: bool,
) -> Result<(), &'static str> {
    let Some(hex) = token.strip_prefix(GIT_LOG_CONTINUATION_PREFIX) else {
        return Err("invalid_continuation");
    };
    if !is_lower_hex(hex, 32) {
        return Err("invalid_continuation");
    }
    let Some(head_commit) = head_commit else {
        return Err("continuation_mismatch");
    };
    let expected =
        encode_git_log_continuation(resolved_project, sub_repo, head_commit, first_parent);
    if token != expected {
        return Err("continuation_mismatch");
    }
    Ok(())
}

pub(crate) fn normalize_git_log_limit(limit: Option<usize>) -> usize {
    limit
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_GIT_LOG_LIMIT)
        .min(MAX_GIT_LOG_LIMIT)
}

pub(crate) fn normalize_git_log_skip(skip: Option<usize>) -> usize {
    skip.unwrap_or(0).min(MAX_GIT_LOG_SKIP)
}

pub(crate) fn git_log_next_skip(
    skip: usize,
    returned_count: usize,
    truncated: bool,
) -> Option<usize> {
    if !truncated || returned_count == 0 {
        return None;
    }
    skip.checked_add(returned_count)
        .filter(|next| *next > skip && *next <= MAX_GIT_LOG_SKIP)
}

const GIT_LOG_SAFE_ENV_PREFIX: &str = "GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_COUNT=3 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=false GIT_CONFIG_KEY_1=log.showSignature GIT_CONFIG_VALUE_1=false GIT_CONFIG_KEY_2=core.pager GIT_CONFIG_VALUE_2=cat; export GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 GIT_CONFIG_KEY_1 GIT_CONFIG_VALUE_1 GIT_CONFIG_KEY_2 GIT_CONFIG_VALUE_2; ";

fn git_log_invocation(head: &str, limit: usize, skip: usize, first_parent: bool) -> String {
    let limit_plus_one = limit.saturating_add(1);
    let first_parent_flag = if first_parent { " --first-parent" } else { "" };
    format!(
        "git log --no-show-signature{first_parent_flag} -z --decorate=short --date=iso-strict --pretty=tformat:'%H%x00%h%x00%P%x00%D%x00%an%x00%ae%x00%aI%x00%s' -n {limit_plus_one} --skip {skip} {head}",
    )
}

/// First-page command: resolve movable HEAD exactly once, then traverse only
/// that exact commit. The snapshot marker is emitted last so retained-tail
/// truncation cannot silently substitute a different snapshot identity.
#[cfg(test)]
pub(crate) fn git_log_command(limit: usize, skip: usize) -> String {
    git_log_command_with_options(limit, skip, false)
}

pub(crate) fn git_log_command_with_options(
    limit: usize,
    skip: usize,
    first_parent: bool,
) -> String {
    let log = git_log_invocation("\"$wclog_head\"", limit, skip, first_parent);
    format!(
        concat!(
            "{safe_env}",
            "wclog_head=$(git rev-parse --verify 'HEAD^{{commit}}' 2>/dev/null) || {{ ",
            "wclog_ref=$(git symbolic-ref -q HEAD 2>/dev/null || true); ",
            "if [ -n \"$wclog_ref\" ] && ! git show-ref --verify --quiet \"$wclog_ref\"; then ",
            "printf '{marker}unborn\\0'; exit 0; fi; ",
            "printf 'git log HEAD snapshot unavailable\\n' >&2; exit {snapshot_exit}; ",
            "}}; ",
            "{log}; wclog_status=$?; ",
            "if [ \"$wclog_status\" -ne 0 ]; then exit \"$wclog_status\"; fi; ",
            "printf '{marker}%s\\0' \"$wclog_head\""
        ),
        safe_env = GIT_LOG_SAFE_ENV_PREFIX,
        marker = GIT_LOG_SNAPSHOT_MARKER,
        snapshot_exit = GIT_LOG_SNAPSHOT_UNAVAILABLE_EXIT,
        log = log,
    )
}

pub(crate) fn git_log_command_at_head_with_options(
    head_commit: &str,
    limit: usize,
    skip: usize,
    first_parent: bool,
) -> String {
    debug_assert!(normalize_exact_commit_id(head_commit).is_ok());
    let log = git_log_invocation(head_commit, limit, skip, first_parent);
    format!(
        concat!(
            "{safe_env}",
            "wclog_type=$(git cat-file -t {head} 2>/dev/null || true); ",
            "if [ \"$wclog_type\" != commit ]; then ",
            "printf 'git log snapshot unavailable\\n' >&2; exit {snapshot_exit}; fi; ",
            "{log}; wclog_status=$?; ",
            "if [ \"$wclog_status\" -ne 0 ]; then exit \"$wclog_status\"; fi; ",
            "printf '{marker}{head}\\0'"
        ),
        safe_env = GIT_LOG_SAFE_ENV_PREFIX,
        head = head_commit,
        snapshot_exit = GIT_LOG_SNAPSHOT_UNAVAILABLE_EXIT,
        log = log,
        marker = GIT_LOG_SNAPSHOT_MARKER,
    )
}

fn parse_git_log_refs(decorations: &str) -> Vec<String> {
    decorations
        .split(',')
        .flat_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else if let Some((head, branch)) = trimmed.split_once(" -> ") {
                vec![head.trim().to_string(), branch.trim().to_string()]
            } else if let Some(tag) = trimmed.strip_prefix("tag: ") {
                vec![tag.trim().to_string()]
            } else {
                vec![trimmed.to_string()]
            }
        })
        .collect()
}

pub(crate) fn parse_git_log_commits(
    stdout: &str,
    limit: usize,
) -> Result<(Vec<Value>, bool), &'static str> {
    if stdout.is_empty() {
        return Ok((Vec::new(), false));
    }
    let body = stdout
        .strip_suffix(GIT_LOG_FIELD_SEP)
        .ok_or("git log source ended inside a record; retry with a smaller limit")?;
    let tokens: Vec<&str> = body.split(GIT_LOG_FIELD_SEP).collect();
    if tokens.is_empty() || tokens.len() % GIT_LOG_FIELD_COUNT != 0 {
        return Err("git log source is incomplete or malformed; retry with a smaller limit");
    }
    let mut commits = Vec::new();
    let mut truncated = false;
    for fields in tokens.chunks_exact(GIT_LOG_FIELD_COUNT) {
        if !is_git_object_hex(fields[0])
            || fields[1].is_empty()
            || !fields[1].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("git log source is incomplete or malformed; retry with a smaller limit");
        }
        let parents = fields[2]
            .split_whitespace()
            .filter(|parent| !parent.is_empty())
            .map(|parent| {
                if is_git_object_hex(parent) {
                    Ok(parent.to_string())
                } else {
                    Err("git log source is incomplete or malformed; retry with a smaller limit")
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        if commits.len() >= limit {
            truncated = true;
            break;
        }
        commits.push(json!({
            "hash": fields[0],
            "short_hash": fields[1],
            "parents": parents,
            "subject": fields[7],
            "author_name": fields[4],
            "author_email": fields[5],
            "author_date": fields[6],
            "refs": parse_git_log_refs(fields[3]),
        }));
    }
    Ok((commits, truncated))
}

fn parse_git_log_page(
    stdout: &str,
    limit: usize,
) -> Result<(Option<String>, Vec<Value>, bool), &'static str> {
    let source = stdout
        .strip_suffix(GIT_LOG_FIELD_SEP)
        .ok_or("git log snapshot marker is incomplete or missing")?;
    let (commit_source, marker) = source
        .rsplit_once(GIT_LOG_FIELD_SEP)
        .map_or(("", source), |(commits, marker)| (commits, marker));
    let snapshot = marker
        .strip_prefix(GIT_LOG_SNAPSHOT_MARKER)
        .ok_or("git log snapshot marker is incomplete or missing")?;
    if snapshot == "unborn" {
        if !commit_source.is_empty() {
            return Err("unborn git log snapshot unexpectedly contained commits");
        }
        return Ok((None, Vec::new(), false));
    }
    let head_commit = normalize_exact_commit_id(snapshot)
        .map_err(|_| "git log snapshot marker contained an invalid commit id")?;
    let commit_source = if commit_source.is_empty() {
        String::new()
    } else {
        format!("{commit_source}{GIT_LOG_FIELD_SEP}")
    };
    let (commits, truncated) = parse_git_log_commits(&commit_source, limit)?;
    Ok((Some(head_commit), commits, truncated))
}

fn git_log_suggested_call(
    project: &str,
    sub_repo: Option<&str>,
    head_commit: &str,
    limit: usize,
    next_skip: usize,
    first_parent: bool,
    session_id: Option<&str>,
) -> Value {
    let mut arguments = Map::new();
    arguments.insert("project".to_string(), json!(project));
    if let Some(sub_repo) = sub_repo {
        arguments.insert("sub_repo".to_string(), json!(sub_repo));
        arguments.insert(
            "continuation".to_string(),
            json!(encode_git_log_continuation(
                project,
                Some(sub_repo),
                head_commit,
                first_parent,
            )),
        );
    }
    arguments.insert("head_commit".to_string(), json!(head_commit));
    arguments.insert("limit".to_string(), json!(limit));
    arguments.insert("skip".to_string(), json!(next_skip));
    if first_parent {
        arguments.insert("first_parent".to_string(), json!(true));
    }
    if let Some(session_id) = session_id {
        arguments.insert("session_id".to_string(), json!(session_id));
    }
    SuggestedToolCall::mechanically_followable("read_git_log", Value::Object(arguments)).to_value()
}

impl ToolRuntime {
    #[allow(clippy::too_many_arguments)]
    async fn try_git_log_native(
        &self,
        project: &str,
        target: &super::shared::ValidatedGitTarget,
        head_commit: Option<&str>,
        limit: usize,
        skip: usize,
        first_parent: bool,
        session_id: Option<&str>,
    ) -> Option<ToolResult> {
        let supports_native = match self
            .runner_registry
            .get_runner_feature_set(&target.config.client_id)
            .await
        {
            Ok(features) => features.supports(crate::runner_http::RunnerFeature::GitReadNativeV1),
            Err(error) => return Some(ToolResult::err(error)),
        };
        if !supports_native {
            return None;
        }
        let Some(runner_project_id) =
            crate::tool_runtime::runner_local_project_id(&target.resolved_project)
        else {
            return Some(ToolResult::err(
                "read_git_log could not bind the resolved Project to a Runner-local project id",
            ));
        };
        let Some(runner_view) = self
            .runner_registry
            .get_runner_view(&target.config.client_id)
            .await
        else {
            return Some(ToolResult::err(format!(
                "unknown shell client: {}",
                target.config.client_id
            )));
        };
        let project_path = target
            .parent_project_path
            .clone()
            .unwrap_or_else(|| target.config.path.clone());
        let req = webcodex_core::git_read_native::GitLogRequest {
            project_path: project_path.clone(),
            sub_repo: target.sub_repo.clone(),
            head_commit: head_commit.map(str::to_string),
            limit,
            skip,
            first_parent,
        };
        let payload = match serde_json::to_string(&req) {
            Ok(p) => p,
            Err(_) => return Some(ToolResult::err("failed to serialize git_log request")),
        };
        let (request_id, rx) = match self
            .runner_registry
            .enqueue_project_git_log(
                target.config.client_id.clone(),
                payload,
                runner_project_id,
                &project_path,
                &runner_view.runner_instance_id,
                "tool_runtime".to_string(),
            )
            .await
        {
            Ok(pair) => pair,
            Err(error) => return Some(ToolResult::err(error)),
        };
        let resp = match tokio::time::timeout(std::time::Duration::from_secs(32), rx).await {
            Ok(Ok(resp)) => resp,
            _ => {
                self.runner_registry.cancel_request(&request_id).await;
                return Some(ToolResult::err_with_output(
                    "git log native request timed out or disconnected",
                    json!({
                        "project": project,
                        "error_kind": "source_incomplete",
                        "state_changed": false,
                    }),
                ));
            }
        };
        if resp.stdout_truncated || resp.exit_code != Some(0) || resp.error.is_some() {
            return Some(ToolResult::err_with_output(
                "git log native response was incomplete or unavailable",
                json!({
                    "project": project,
                    "error_kind": "source_incomplete",
                    "state_changed": false,
                }),
            ));
        }
        let parsed: webcodex_core::git_read_native::GitLogResponse =
            match serde_json::from_str(resp.stdout.as_deref().unwrap_or_default()) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Some(ToolResult::err_with_output(
                        "git log native response could not be parsed",
                        json!({
                            "project": project,
                            "error_kind": "source_incomplete",
                            "state_changed": false,
                        }),
                    ))
                }
            };
        match parsed.status.as_str() {
            "ok" => {}
            "invalid_sub_repo" => {
                return Some(ToolResult::err_with_output(
                    "read_git_log failed: invalid_sub_repo",
                    json!({
                        "project": project,
                        "sub_repo": target.sub_repo,
                        "error_kind": "invalid_sub_repo",
                        "state_changed": false,
                    }),
                ));
            }
            "not_a_git_repository" => {
                if let Some(sub) = target.sub_repo.as_deref() {
                    return Some(ToolResult::err_with_output(
                        "read_git_log failed: not_a_git_repository",
                        json!({
                            "project": project,
                            "sub_repo": sub,
                            "error_kind": "not_a_git_repository",
                            "state_changed": false,
                        }),
                    ));
                }
                return Some(ToolResult::err_with_output(
                    "git log snapshot is unavailable",
                    json!({
                        "project": project,
                        "head_commit": head_commit,
                        "error_kind": "snapshot_unavailable",
                        "state_changed": false,
                    }),
                ));
            }
            "snapshot_unavailable" => {
                return Some(ToolResult::err_with_output(
                    "git log snapshot is unavailable",
                    json!({
                        "project": project,
                        "head_commit": head_commit,
                        "error_kind": "snapshot_unavailable",
                        "state_changed": false,
                    }),
                ));
            }
            "source_incomplete" => {
                return Some(ToolResult::err_with_output(
                    "git log source is incomplete or malformed; retry with a smaller limit",
                    json!({
                        "project": project,
                        "error_kind": "source_incomplete",
                        "state_changed": false,
                    }),
                ));
            }
            _ => {
                return Some(ToolResult {
                    success: false,
                    output: json!({
                        "project": project,
                        "head_commit": head_commit,
                        "limit": limit,
                        "skip": skip,
                        "exit_code": parsed.exit_code,
                        "stderr": parsed.stderr.unwrap_or_default(),
                    }),
                    error: Some("git log failed".to_string()),
                });
            }
        }
        let commits: Vec<Value> = parsed
            .commits
            .into_iter()
            .map(|c| {
                json!({
                    "hash": c.hash,
                    "short_hash": c.short_hash,
                    "parents": c.parents,
                    "subject": c.subject,
                    "author_name": c.author_name,
                    "author_email": c.author_email,
                    "author_date": c.author_date,
                    "refs": c.refs,
                })
            })
            .collect();
        let next_skip = git_log_next_skip(skip, commits.len(), parsed.truncated);
        let mut out = json!({
            "project": project,
            "head_commit": parsed.head_commit,
            "limit": limit,
            "skip": skip,
            "count": commits.len(),
            "truncated": parsed.truncated,
            "next_skip": next_skip,
            "commits": commits,
        });
        if let Some(sub) = target.sub_repo.as_deref() {
            out["sub_repo"] = json!(sub);
        }
        if let (Some(next_skip), Some(resolved_head)) = (next_skip, parsed.head_commit.as_deref()) {
            out["suggested_call"] = git_log_suggested_call(
                &target.resolved_project,
                target.sub_repo.as_deref(),
                resolved_head,
                limit,
                next_skip,
                first_parent,
                session_id,
            );
        }
        Some(ToolResult::ok(out))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn git_log(
        &self,
        project: String,
        sub_repo: Option<String>,
        head_commit: Option<String>,
        limit: Option<usize>,
        skip: Option<usize>,
        first_parent: Option<bool>,
        continuation: Option<String>,
        session_id: Option<String>,
    ) -> ToolResult {
        let first_parent = first_parent.unwrap_or(false);
        let head_commit = match head_commit {
            Some(value) => match normalize_exact_commit_id(&value) {
                Ok(value) => Some(value),
                Err(reason) => {
                    return ToolResult::err_with_output(
                        format!("read_git_log failed: {reason}"),
                        json!({
                            "project": project,
                            "error_kind": reason,
                            "state_changed": false,
                        }),
                    )
                }
            },
            None => None,
        };
        let target = match self.resolve_git_target(&project, sub_repo.as_deref()).await {
            Ok(target) => target,
            Err(super::shared::GitTargetError::Project(err)) if sub_repo.is_none() => {
                return ToolResult::err(err)
            }
            Err(error) => return error.into_tool_result(),
        };
        let limit = normalize_git_log_limit(limit);
        let skip = normalize_git_log_skip(skip);
        if let Some(token) = continuation.as_deref() {
            if let Err(reason) = validate_git_log_continuation(
                token,
                &target.resolved_project,
                target.sub_repo.as_deref(),
                head_commit.as_deref(),
                first_parent,
            ) {
                return ToolResult::err_with_output(
                    format!("read_git_log failed: {reason}"),
                    json!({
                        "project": project,
                        "sub_repo": target.sub_repo,
                        "error_kind": reason,
                        "state_changed": false,
                    }),
                );
            }
        } else if target.sub_repo.is_some() && head_commit.is_some() && skip > 0 {
            return ToolResult::err_with_output(
                "read_git_log failed: continuation_mismatch",
                json!({
                    "project": project,
                    "sub_repo": target.sub_repo,
                    "error_kind": "continuation_mismatch",
                    "state_changed": false,
                }),
            );
        }
        if let Some(native_result) = self
            .try_git_log_native(
                &project,
                &target,
                head_commit.as_deref(),
                limit,
                skip,
                first_parent,
                session_id.as_deref(),
            )
            .await
        {
            return native_result;
        }
        let command = head_commit.as_deref().map_or_else(
            || git_log_command_with_options(limit, skip, first_parent),
            |head| git_log_command_at_head_with_options(head, limit, skip, first_parent),
        );
        let command = target.wrap_git_command(command, true);
        let output = match self
            .run_resolved_project_command_capture(
                &target.config,
                command,
                30,
                None,
                target.sub_repo.is_some(),
            )
            .await
        {
            Ok(output) => output,
            Err(e) => return ToolResult::err(e),
        };
        if let Some(reason) = target.containment_error(output.exit_code) {
            return ToolResult::err_with_output(
                format!("read_git_log failed: {reason}"),
                json!({
                    "project": project,
                    "sub_repo": target.sub_repo,
                    "error_kind": reason,
                    "state_changed": false,
                }),
            );
        }
        if output.exit_code == Some(GIT_LOG_SNAPSHOT_UNAVAILABLE_EXIT) {
            return ToolResult::err_with_output(
                "git log snapshot is unavailable",
                json!({
                    "project": project,
                    "head_commit": head_commit,
                    "error_kind": "snapshot_unavailable",
                    "state_changed": false,
                }),
            );
        }
        if output.exit_code != Some(0) {
            return ToolResult {
                success: false,
                output: json!({
                    "project": project,
                    "head_commit": head_commit,
                    "limit": limit,
                    "skip": skip,
                    "exit_code": output.exit_code,
                    "stderr": output.stderr,
                }),
                error: Some("git log failed".to_string()),
            };
        }
        let (head_commit, commits, truncated) = match parse_git_log_page(&output.stdout, limit) {
            Ok(page) => page,
            Err(error) => {
                return ToolResult::err_with_output(
                    error,
                    json!({
                        "project": project,
                        "error_kind": "source_incomplete",
                        "state_changed": false,
                    }),
                );
            }
        };
        let next_skip = git_log_next_skip(skip, commits.len(), truncated);
        let mut payload = json!({
            "project": project,
            "head_commit": head_commit,
            "limit": limit,
            "skip": skip,
            "count": commits.len(),
            "truncated": truncated,
            "next_skip": next_skip,
            "commits": commits,
        });
        if let Some(sub) = target.sub_repo.as_deref() {
            payload["sub_repo"] = json!(sub);
        }
        if let (Some(next_skip), Some(head_commit)) = (next_skip, head_commit.as_deref()) {
            payload["suggested_call"] = git_log_suggested_call(
                &target.resolved_project,
                target.sub_repo.as_deref(),
                head_commit,
                limit,
                next_skip,
                first_parent,
                session_id.as_deref(),
            );
        }
        ToolResult::ok(payload)
    }
}
