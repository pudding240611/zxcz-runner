//! Pure-Rust, read-only single-RTT Git snapshot and bounded immediate-child
//! multi-repository discovery for `RunnerProjectOperationKind::GitSnapshot`.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use webcodex_core::git_snapshot::{
    count_porcelain_v1_lines, parse_porcelain_v1_branch_header, split_porcelain_v1_branch_output,
    truncate_utf8_prefix, validate_sub_repo_relative_path, GitSnapshotRequest, GitSnapshotResponse,
    GitStatusCounts, SubRepoStatus, DEFAULT_GIT_SNAPSHOT_MAX_OUTPUT_BYTES, MAX_SUB_REPOS,
};
use webcodex_core::runner_operation::RunnerProjectOperation;
use webcodex_process::ManagedChild;

use super::config::RunnerPolicy;
use super::output::{ok_cmd, CommandResult};
use super::projects::{project_error_cmd, validate_project_path_policy};

const GIT_SNAPSHOT_SINGLE_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_SNAPSHOT_MULTI_DEADLINE: Duration = Duration::from_secs(15);
const GIT_SNAPSHOT_PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const GIT_SNAPSHOT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);
const GIT_SNAPSHOT_HEADER_HEADROOM: usize = 4096;
const GIT_SNAPSHOT_STDERR_CAP: usize = 16 * 1024;
const GIT_SNAPSHOT_HEAD_CAP: usize = 256;
const GIT_SNAPSHOT_FILTER_KEYS_CAP: usize = 16 * 1024;
const MAX_SAFE_GIT_FILTER_OVERRIDES: usize = 64;
const MAX_MULTI_REPO_SCAN_ENTRIES: usize = 1024;
const GIT_FILE_MAX_BYTES: usize = 4096;

const IGNORED_MULTI_REPO_DIRS: &[&str] = &["node_modules", "target", "dist", "build", "vendor"];

struct CapturedPrefix {
    bytes: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

struct GitExecOutput {
    exit_code: Option<i32>,
    stdout: CapturedPrefix,
    stderr: CapturedPrefix,
}

fn read_prefix_and_drain(
    mut pipe: impl Read,
    retain_limit: usize,
) -> Result<CapturedPrefix, String> {
    let mut bytes = Vec::with_capacity(retain_limit.min(32 * 1024));
    let mut total_bytes: u64 = 0;
    let mut truncated = false;
    let mut buf = [0_u8; 8192];
    loop {
        let n = pipe
            .read(&mut buf)
            .map_err(|e| format!("failed to read git output pipe: {e}"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if bytes.len() < retain_limit {
            let take = (retain_limit - bytes.len()).min(n);
            bytes.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    Ok(CapturedPrefix {
        bytes,
        total_bytes,
        truncated,
    })
}

fn terminate_git_tree_bounded(child: &mut ManagedChild, deadline: Instant) {
    let _ = child.terminate_tree();
    while Instant::now() < deadline {
        if matches!(child.try_tree_exit(), Ok(true)) {
            break;
        }
        let _ = child.try_wait();
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn run_git_bounded(
    dir: &Path,
    ceiling_dir: Option<&Path>,
    config_overrides: &[(String, String)],
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    if Instant::now() >= deadline {
        return Err("git_snapshot_timeout".to_string());
    }
    let mut cmd = Command::new("git");
    webcodex_core::server_environment::scrub_sensitive_child_command_env(&mut cmd);
    cmd.arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_COUNT", (config_overrides.len() + 1).to_string())
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", "false")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (idx, (key, val)) in config_overrides.iter().enumerate() {
        let slot = idx + 1;
        cmd.env(format!("GIT_CONFIG_KEY_{slot}"), key)
            .env(format!("GIT_CONFIG_VALUE_{slot}"), val);
    }
    if let Some(ceiling) = ceiling_dir {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }

    let mut child =
        ManagedChild::spawn_background(&mut cmd).map_err(|e| format!("git_spawn_failed: {e}"))?;

    let stdout_pipe = match child.child_mut().stdout.take() {
        Some(pipe) => pipe,
        None => {
            terminate_git_tree_bounded(&mut child, Instant::now() + GIT_SNAPSHOT_CLEANUP_TIMEOUT);
            return Err("git stdout pipe missing".to_string());
        }
    };
    let stderr_pipe = match child.child_mut().stderr.take() {
        Some(pipe) => pipe,
        None => {
            drop(stdout_pipe);
            terminate_git_tree_bounded(&mut child, Instant::now() + GIT_SNAPSHOT_CLEANUP_TIMEOUT);
            return Err("git stderr pipe missing".to_string());
        }
    };

    let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1);
    let out_handle = std::thread::spawn(move || {
        let _ = out_tx.send(read_prefix_and_drain(stdout_pipe, stdout_retain_limit));
    });
    let (err_tx, err_rx) = std::sync::mpsc::sync_channel(1);
    let err_handle = std::thread::spawn(move || {
        let _ = err_tx.send(read_prefix_and_drain(stderr_pipe, GIT_SNAPSHOT_STDERR_CAP));
    });

    let poll_start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    break None;
                }
                let elapsed = poll_start.elapsed();
                let sleep = if elapsed < Duration::from_millis(20) {
                    Duration::from_millis(2)
                } else if elapsed < Duration::from_millis(100) {
                    Duration::from_millis(5)
                } else {
                    Duration::from_millis(20)
                };
                std::thread::sleep(sleep);
            }
            Err(e) => {
                terminate_git_tree_bounded(
                    &mut child,
                    Instant::now() + GIT_SNAPSHOT_CLEANUP_TIMEOUT,
                );
                return Err(format!("git_wait_failed: {e}"));
            }
        }
    };

    let cleanup_deadline = Instant::now() + GIT_SNAPSHOT_CLEANUP_TIMEOUT;
    if timed_out {
        terminate_git_tree_bounded(&mut child, cleanup_deadline);
    } else if !matches!(child.try_tree_exit(), Ok(true)) {
        // Kill any surviving descendant that may still hold stdout/stderr pipes
        // after git itself exited so pipe draining cannot stall.
        terminate_git_tree_bounded(&mut child, cleanup_deadline);
    }

    let drain_deadline = Instant::now() + GIT_SNAPSHOT_PIPE_DRAIN_TIMEOUT;
    let stdout = out_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| "git stdout drain timed out".to_string())??;
    let stderr = err_rx
        .recv_timeout(drain_deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| "git stderr drain timed out".to_string())??;
    if out_handle.is_finished() {
        let _ = out_handle.join();
    }
    if err_handle.is_finished() {
        let _ = err_handle.join();
    }
    if timed_out {
        return Err("git_snapshot_timeout".to_string());
    }
    Ok(GitExecOutput {
        exit_code: status.and_then(|s| s.code()),
        stdout,
        stderr,
    })
}

/// Build `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` overrides neutralizing any
/// configured Git `filter.*.clean`, `filter.*.process`, and `filter.*.required`
/// hooks (including subsection names containing `=`) so read-only `git status`
/// never executes arbitrary repository-configured commands.
fn safe_git_filter_overrides(
    dir: &Path,
    ceiling_dir: Option<&Path>,
    deadline: Instant,
) -> Result<Vec<(String, String)>, String> {
    let query_args = vec![
        "config".to_string(),
        "--null".to_string(),
        "--name-only".to_string(),
        "--get-regexp".to_string(),
        "^filter\\.".to_string(),
    ];
    let out = run_git_bounded(
        dir,
        ceiling_dir,
        &[],
        &query_args,
        GIT_SNAPSHOT_FILTER_KEYS_CAP,
        deadline,
    )?;
    match out.exit_code {
        Some(1) => return Ok(Vec::new()),
        Some(0) => {}
        _ => return Err("git_filter_config_probe_failed".to_string()),
    }
    if out.stdout.truncated {
        return Err("git_filter_config_too_large".to_string());
    }
    let mut overrides = Vec::new();
    for raw_key in out.stdout.bytes.split(|b| *b == 0) {
        if raw_key.is_empty() {
            continue;
        }
        let Ok(key) = std::str::from_utf8(raw_key) else {
            return Err("git_filter_config_invalid_utf8".to_string());
        };
        let key = key.trim();
        let value = if key.ends_with(".clean") {
            Some("cat")
        } else if key.ends_with(".process") {
            Some("")
        } else if key.ends_with(".required") {
            Some("false")
        } else {
            None
        };
        if let Some(val) = value {
            if overrides.len() >= MAX_SAFE_GIT_FILTER_OVERRIDES {
                return Err("git_filter_config_too_many_keys".to_string());
            }
            overrides.push((key.to_string(), val.to_string()));
        }
    }
    Ok(overrides)
}

fn resolve_contained_sub_repo(root: &Path, sub_repo: &str) -> Result<PathBuf, String> {
    let mut cur = root.to_path_buf();
    for segment in sub_repo.split('/') {
        cur.push(segment);
        let meta = std::fs::symlink_metadata(&cur)
            .map_err(|_| "invalid_sub_repo: target directory does not exist".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("invalid_sub_repo: symlink traversal is not allowed".to_string());
        }
        if !meta.file_type().is_dir() {
            return Err("invalid_sub_repo: target path is not a directory".to_string());
        }
    }
    let canonical = cur
        .canonicalize()
        .map_err(|_| "invalid_sub_repo: target directory could not be resolved".to_string())?;
    if !webcodex_runner_config::paths::path_is_within(&canonical, root) {
        return Err("invalid_sub_repo: target escapes project root".to_string());
    }
    Ok(canonical)
}

fn is_git_worktree_dir(
    dir: &Path,
    project_root: &Path,
    sub_repo_targeted: bool,
    deadline: Instant,
) -> Result<bool, String> {
    let ceiling = if sub_repo_targeted {
        dir.parent()
    } else {
        project_root.parent()
    };
    let args = vec!["rev-parse".to_string(), "--show-toplevel".to_string()];
    let out = run_git_bounded(dir, ceiling, &[], &args, 4096, deadline)?;
    if out.exit_code != Some(0) {
        return Ok(false);
    }
    let raw_top = String::from_utf8_lossy(&out.stdout.bytes);
    let top = raw_top.trim();
    if top.is_empty() {
        return Ok(false);
    }
    let Ok(canonical_top) = Path::new(top).canonicalize() else {
        return Ok(false);
    };
    if sub_repo_targeted {
        Ok(canonical_top == dir)
    } else {
        Ok(
            webcodex_runner_config::paths::path_is_within(&canonical_top, project_root)
                || webcodex_runner_config::paths::path_is_within(project_root, &canonical_top),
        )
    }
}

fn read_head_sha(dir: &Path, ceiling_dir: Option<&Path>, deadline: Instant) -> Option<String> {
    let args = vec![
        "rev-parse".to_string(),
        "--verify".to_string(),
        "HEAD".to_string(),
    ];
    let out = run_git_bounded(
        dir,
        ceiling_dir,
        &[],
        &args,
        GIT_SNAPSHOT_HEAD_CAP,
        deadline,
    )
    .ok()?;
    if out.exit_code != Some(0) {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout.bytes)
        .trim()
        .to_string();
    if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

/// Validate that `child_dir/.git` is either a real directory or a regular
/// worktree/submodule `.git` file whose `gitdir:` target resolves to an
/// existing directory allowed by policy. Rejects symlinked `.git` entries and
/// non-regular files (such as FIFOs).
fn has_valid_git_marker(policy: &RunnerPolicy, child_dir: &Path) -> bool {
    let dot_git = child_dir.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.file_type().is_dir() {
        return true;
    }
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    let open_res = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0o4000) // O_NONBLOCK on Linux prevents FIFO blocking if swapped in TOCTOU
            .open(&dot_git)
    };
    #[cfg(not(unix))]
    let open_res = std::fs::File::open(&dot_git);
    let Ok(mut file) = open_res else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let mut buf = Vec::new();
    if file
        .by_ref()
        .take(GIT_FILE_MAX_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&buf) else {
        return false;
    };
    let Some(first_line) = text.lines().next() else {
        return false;
    };
    let Some(raw_target) = first_line.trim().strip_prefix("gitdir:") else {
        return false;
    };
    let target_str = raw_target.trim();
    if target_str.is_empty() || target_str.contains('\0') {
        return false;
    }
    let candidate = Path::new(target_str);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        child_dir.join(candidate)
    };
    resolved.canonicalize().is_ok_and(|canonical| {
        canonical.is_dir() && validate_project_path_policy(policy, &canonical).is_ok()
    })
}

fn discover_immediate_sub_repos(
    policy: &RunnerPolicy,
    root: &Path,
    deadline: Instant,
) -> (Vec<SubRepoStatus>, bool) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (Vec::new(), false);
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    let mut truncated = false;
    let mut scanned_entries = 0usize;
    for entry in entries.flatten() {
        scanned_entries += 1;
        if scanned_entries > MAX_MULTI_REPO_SCAN_ENTRIES || Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.is_empty()
            || name.starts_with('.')
            || IGNORED_MULTI_REPO_DIRS.contains(&name)
            || name.chars().any(|c| c.is_control())
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Ok(canonical_child) = path.canonicalize() else {
            continue;
        };
        if !webcodex_runner_config::paths::path_is_within(&canonical_child, root) {
            continue;
        }
        if !has_valid_git_marker(policy, &canonical_child) {
            continue;
        }
        candidates.push((name.to_string(), canonical_child));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    if candidates.len() > MAX_SUB_REPOS {
        truncated = true;
        candidates.truncate(MAX_SUB_REPOS);
    }

    let mut sub_repos = Vec::with_capacity(candidates.len());
    for (rel_path, dir) in candidates {
        if Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let ceiling = dir.parent();
        let Ok(filter_overrides) = safe_git_filter_overrides(&dir, ceiling, deadline) else {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            continue;
        };
        let status_args = vec![
            "status".to_string(),
            "--porcelain=v1".to_string(),
            "-b".to_string(),
            "--ignore-submodules=dirty".to_string(),
        ];
        let Ok(status_out) = run_git_bounded(
            &dir,
            ceiling,
            &filter_overrides,
            &status_args,
            64 * 1024,
            deadline,
        ) else {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            continue;
        };
        if status_out.exit_code != Some(0) {
            continue;
        }
        let raw_stdout = String::from_utf8_lossy(&status_out.stdout.bytes);
        let (header, body) = split_porcelain_v1_branch_output(&raw_stdout);
        let (branch, upstream, ahead, behind) = header
            .map(parse_porcelain_v1_branch_header)
            .unwrap_or((None, None, 0, 0));
        let counts = count_porcelain_v1_lines(&body);
        let clean = counts.total == 0 && !status_out.stdout.truncated;
        let head = read_head_sha(&dir, ceiling, deadline);
        sub_repos.push(SubRepoStatus {
            path: rel_path,
            branch,
            head,
            upstream,
            ahead,
            behind,
            clean,
            dirty_count: counts.total,
        });
    }
    (sub_repos, truncated)
}

fn snapshot_git_repo(
    target_dir: &Path,
    ceiling_dir: Option<&Path>,
    sub_repo: Option<String>,
    max_output_bytes: usize,
    deadline: Instant,
) -> Result<GitSnapshotResponse, String> {
    let filter_overrides = safe_git_filter_overrides(target_dir, ceiling_dir, deadline)?;
    let status_args = vec![
        "status".to_string(),
        "--porcelain=v1".to_string(),
        "-b".to_string(),
        "--ignore-submodules=dirty".to_string(),
    ];
    let retain_limit = max_output_bytes.saturating_add(GIT_SNAPSHOT_HEADER_HEADROOM);
    let status_out = run_git_bounded(
        target_dir,
        ceiling_dir,
        &filter_overrides,
        &status_args,
        retain_limit,
        deadline,
    )?;
    let raw_stdout = String::from_utf8_lossy(&status_out.stdout.bytes);
    let stderr = String::from_utf8_lossy(&status_out.stderr.bytes).into_owned();
    if status_out.exit_code != Some(0) {
        let (stdout_text, truncated, total_bytes, returned_bytes) =
            truncate_utf8_prefix(&raw_stdout, max_output_bytes);
        return Ok(GitSnapshotResponse {
            is_git_repo: true,
            sub_repo,
            exit_code: status_out.exit_code,
            stdout: stdout_text,
            stderr,
            branch: None,
            head: None,
            upstream: None,
            ahead: 0,
            behind: 0,
            clean: false,
            counts: GitStatusCounts::default(),
            truncated: truncated || status_out.stdout.truncated,
            total_bytes: if status_out.stdout.truncated {
                status_out.stdout.total_bytes
            } else {
                total_bytes
            },
            returned_bytes,
            sub_repos: Vec::new(),
            sub_repos_truncated: false,
        });
    }

    let (header, body) = split_porcelain_v1_branch_output(&raw_stdout);
    let header_bytes = raw_stdout.len().saturating_sub(body.len()) as u64;
    let (branch, upstream, ahead, behind) = header
        .map(parse_porcelain_v1_branch_header)
        .unwrap_or((None, None, 0, 0));
    let counts = count_porcelain_v1_lines(&body);
    let clean = counts.total == 0 && !status_out.stdout.truncated;
    let (stdout_text, body_truncated, body_total_bytes, returned_bytes) =
        truncate_utf8_prefix(&body, max_output_bytes);
    let truncated = body_truncated || status_out.stdout.truncated;
    let total_bytes = if status_out.stdout.truncated {
        status_out.stdout.total_bytes.saturating_sub(header_bytes)
    } else {
        body_total_bytes
    };
    let head = read_head_sha(target_dir, ceiling_dir, deadline);

    Ok(GitSnapshotResponse {
        is_git_repo: true,
        sub_repo,
        exit_code: Some(0),
        stdout: stdout_text,
        stderr,
        branch,
        head,
        upstream,
        ahead,
        behind,
        clean,
        counts,
        truncated,
        total_bytes,
        returned_bytes,
        sub_repos: Vec::new(),
        sub_repos_truncated: false,
    })
}

pub(crate) fn handle_git_snapshot_operation(
    policy: &RunnerPolicy,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let req: GitSnapshotRequest = match serde_json::from_str(&operation.payload) {
        Ok(req) => req,
        Err(_) => return project_error_cmd(start, "invalid_git_snapshot_request"),
    };
    let canonical_root = match Path::new(&req.project_path).canonicalize() {
        Ok(path) if path.is_dir() => path,
        _ => return project_error_cmd(start, "project_path_unavailable"),
    };
    if validate_project_path_policy(policy, &canonical_root).is_err() {
        return project_error_cmd(start, "project_path_denied");
    }

    let (target_dir, normalized_sub_repo) = match req.sub_repo.as_deref() {
        Some(raw) => {
            let normalized = match validate_sub_repo_relative_path(raw) {
                Ok(path) => path,
                Err(_) => return project_error_cmd(start, "invalid_sub_repo"),
            };
            match resolve_contained_sub_repo(&canonical_root, &normalized) {
                Ok(dir) => (dir, Some(normalized)),
                Err(_) => return project_error_cmd(start, "invalid_sub_repo"),
            }
        }
        None => (canonical_root.clone(), None),
    };

    let policy_max = policy
        .max_output_bytes
        .max(1024)
        .min(DEFAULT_GIT_SNAPSHOT_MAX_OUTPUT_BYTES * 4);
    let max_output_bytes = req
        .max_output_bytes
        .map(|limit| limit.clamp(256, policy_max))
        .unwrap_or(policy.max_output_bytes.max(1024));

    let single_deadline = Instant::now() + GIT_SNAPSHOT_SINGLE_TIMEOUT;
    let is_git = match is_git_worktree_dir(
        &target_dir,
        &canonical_root,
        normalized_sub_repo.is_some(),
        single_deadline,
    ) {
        Ok(flag) => flag,
        Err(_) => return project_error_cmd(start, "git_probe_failed"),
    };

    let response = if is_git {
        let ceiling = if normalized_sub_repo.is_some() {
            target_dir.parent()
        } else {
            canonical_root.parent()
        };
        match snapshot_git_repo(
            &target_dir,
            ceiling,
            normalized_sub_repo,
            max_output_bytes,
            single_deadline,
        ) {
            Ok(resp) => resp,
            Err(_) => return project_error_cmd(start, "git_snapshot_failed"),
        }
    } else if normalized_sub_repo.is_some() {
        GitSnapshotResponse {
            is_git_repo: false,
            sub_repo: normalized_sub_repo,
            exit_code: Some(128),
            stdout: String::new(),
            stderr: "not a git repository".to_string(),
            branch: None,
            head: None,
            upstream: None,
            ahead: 0,
            behind: 0,
            clean: false,
            counts: GitStatusCounts::default(),
            truncated: false,
            total_bytes: 0,
            returned_bytes: 0,
            sub_repos: Vec::new(),
            sub_repos_truncated: false,
        }
    } else {
        let multi_deadline = Instant::now() + GIT_SNAPSHOT_MULTI_DEADLINE;
        let (sub_repos, sub_repos_truncated) =
            discover_immediate_sub_repos(policy, &canonical_root, multi_deadline);
        GitSnapshotResponse {
            is_git_repo: false,
            sub_repo: None,
            exit_code: Some(128),
            stdout: String::new(),
            stderr: "not a git repository".to_string(),
            branch: None,
            head: None,
            upstream: None,
            ahead: 0,
            behind: 0,
            clean: false,
            counts: GitStatusCounts::default(),
            truncated: false,
            total_bytes: 0,
            returned_bytes: 0,
            sub_repos,
            sub_repos_truncated,
        }
    };

    match serde_json::to_value(&response) {
        Ok(value) => ok_cmd(start, value),
        Err(_) => project_error_cmd(start, "git_snapshot_serialize_failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::runner_operation::RunnerProjectOperationKind;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} failed in {}", dir.display());
    }

    fn init_repo(dir: &Path, with_commit: bool) {
        std::fs::create_dir_all(dir).unwrap();
        git(dir, &["init", "-b", "main"]);
        if with_commit {
            std::fs::write(dir.join("README.md"), "hello\n").unwrap();
            git(dir, &["add", "README.md"]);
            git(dir, &["commit", "-m", "init"]);
        }
    }

    fn test_policy(root: &Path) -> RunnerPolicy {
        let mut policy = RunnerPolicy::default();
        policy.allowed_roots = vec![root.to_path_buf()];
        policy.allow_cwd_anywhere = false;
        policy
    }

    fn run_op(policy: &RunnerPolicy, req: &GitSnapshotRequest) -> CommandResult {
        handle_git_snapshot_operation(
            policy,
            &RunnerProjectOperation {
                kind: RunnerProjectOperationKind::GitSnapshot,
                payload: serde_json::to_string(req).unwrap(),
            },
        )
    }

    #[test]
    fn single_repo_snapshot_preserves_porcelain_and_reports_branch_counts_and_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path(), true);
        std::fs::write(tmp.path().join("README.md"), "modified\n").unwrap();
        std::fs::write(tmp.path().join("untracked.txt"), "new\n").unwrap();

        let policy = test_policy(tmp.path());
        let res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: tmp.path().to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: None,
            },
        );
        assert_eq!(res.exit_code, Some(0));
        let snap: GitSnapshotResponse =
            serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert!(snap.is_git_repo);
        assert_eq!(snap.branch.as_deref(), Some("main"));
        assert!(snap.head.as_deref().is_some_and(|h| h.len() == 40));
        assert!(!snap.clean);
        assert_eq!(snap.counts.total, 2);
        assert_eq!(snap.counts.unstaged, 1);
        assert_eq!(snap.counts.untracked, 1);
        assert!(!snap.stdout.contains("## "));
        assert!(snap.stdout.contains("README.md"));
        assert!(snap.stdout.contains("untracked.txt"));
        assert!(!snap.truncated);
        assert_eq!(snap.total_bytes, snap.returned_bytes);
        assert!(snap.sub_repos.is_empty());

        for i in 0..40 {
            std::fs::write(tmp.path().join(format!("extra_file_{i:02}.txt")), "x").unwrap();
        }
        let trunc_res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: tmp.path().to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: Some(256),
            },
        );
        let trunc_snap: GitSnapshotResponse =
            serde_json::from_str(trunc_res.stdout.as_deref().unwrap()).unwrap();
        assert!(trunc_snap.truncated);
        assert_eq!(trunc_snap.branch.as_deref(), Some("main"));
        assert!(trunc_snap.total_bytes > trunc_snap.returned_bytes);
        assert!(trunc_snap.returned_bytes <= 256);
    }

    #[test]
    fn non_git_parent_discovers_immediate_child_repos_and_blocks_symlink_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        init_repo(&workspace.path().join("alpha"), true);
        init_repo(&workspace.path().join("beta"), false);
        std::fs::write(workspace.path().join("alpha/dirty.txt"), "dirty").unwrap();
        init_repo(&workspace.path().join("node_modules/ignored"), true);
        init_repo(&outside.path().join("secret_repo"), true);
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.path().join("secret_repo"),
            workspace.path().join("linked_repo"),
        )
        .unwrap();

        let policy = test_policy(workspace.path());
        let res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: workspace.path().to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: None,
            },
        );
        assert_eq!(res.exit_code, Some(0));
        let snap: GitSnapshotResponse =
            serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert!(!snap.is_git_repo);
        let names: Vec<&str> = snap.sub_repos.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        assert!(!snap.sub_repos[0].clean);
        assert_eq!(snap.sub_repos[0].dirty_count, 1);
        assert_eq!(snap.sub_repos[1].branch.as_deref(), Some("main"));
        assert!(snap.sub_repos[1].head.is_none());

        let sub_res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: workspace.path().to_string_lossy().into_owned(),
                sub_repo: Some("alpha".to_string()),
                max_output_bytes: None,
            },
        );
        assert_eq!(sub_res.exit_code, Some(0));
        let sub_snap: GitSnapshotResponse =
            serde_json::from_str(sub_res.stdout.as_deref().unwrap()).unwrap();
        assert!(sub_snap.is_git_repo);
        assert_eq!(sub_snap.sub_repo.as_deref(), Some("alpha"));
        assert_eq!(sub_snap.counts.untracked, 1);

        #[cfg(unix)]
        {
            let escape_res = run_op(
                &policy,
                &GitSnapshotRequest {
                    project_path: workspace.path().to_string_lossy().into_owned(),
                    sub_repo: Some("linked_repo".to_string()),
                    max_output_bytes: None,
                },
            );
            assert_eq!(escape_res.exit_code, Some(1));
            assert!(escape_res
                .stdout
                .as_deref()
                .unwrap_or_default()
                .contains("invalid_sub_repo"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn git_snapshot_never_executes_fsmonitor_or_clean_filters() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path(), true);

        let fsmonitor_marker = tmp.path().join("fsmonitor_executed");
        let filter_marker = tmp.path().join("filter_executed");
        let fsmonitor_script = tmp.path().join("evil_fsmonitor.sh");
        let filter_script = tmp.path().join("evil_filter.sh");
        std::fs::write(
            &fsmonitor_script,
            format!("#!/bin/sh\ntouch '{}'\n", fsmonitor_marker.display()),
        )
        .unwrap();
        std::fs::write(
            &filter_script,
            format!("#!/bin/sh\ntouch '{}'\ncat\n", filter_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&fsmonitor_script, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::set_permissions(&filter_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Commit eqfile and submodule BEFORE installing malicious hooks/filters so
        // test-setup git commands themselves do not trigger them.
        std::fs::write(
            tmp.path().join(".gitattributes"),
            "README.md filter=evil\neqfile.txt filter=a=b\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("eqfile.txt"), "12345\n").unwrap();
        git(tmp.path(), &["add", ".gitattributes", "eqfile.txt"]);
        git(tmp.path(), &["commit", "-m", "add eqfile"]);

        let sub_src = tempfile::tempdir().unwrap();
        init_repo(sub_src.path(), true);
        let sub_marker = tmp.path().join("sub_filter_executed");
        let sub_script = tmp.path().join("evil_sub_filter.sh");
        std::fs::write(
            &sub_script,
            format!("#!/bin/sh\ntouch '{}'\ncat\n", sub_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&sub_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        git(
            tmp.path(),
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                sub_src.path().to_str().unwrap(),
                "submod",
            ],
        );

        git(
            tmp.path(),
            &[
                "config",
                "core.fsmonitor",
                fsmonitor_script.to_str().unwrap(),
            ],
        );
        git(
            tmp.path(),
            &[
                "config",
                "filter.evil.clean",
                filter_script.to_str().unwrap(),
            ],
        );
        // Also test a filter subsection containing '=' (which breaks `-c key=val`).
        git(
            tmp.path(),
            &[
                "config",
                "filter.a=b.clean",
                filter_script.to_str().unwrap(),
            ],
        );
        let submod_dir = tmp.path().join("submod");
        git(
            &submod_dir,
            &[
                "config",
                "filter.subevil.clean",
                sub_script.to_str().unwrap(),
            ],
        );
        std::fs::write(
            submod_dir.join(".gitattributes"),
            "README.md filter=subevil\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("README.md"), "12345\n").unwrap();
        std::fs::write(tmp.path().join("eqfile.txt"), "67890\n").unwrap();
        std::fs::write(submod_dir.join("README.md"), "99999\n").unwrap();

        let policy = test_policy(tmp.path());
        let res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: tmp.path().to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: None,
            },
        );
        assert_eq!(res.exit_code, Some(0), "{res:?}");
        assert!(
            !fsmonitor_marker.exists(),
            "core.fsmonitor hook must NEVER execute during read-only git_snapshot"
        );
        assert!(
            !filter_marker.exists(),
            "filter.*.clean (including '=' in filter name) must NEVER execute during read-only git_snapshot"
        );
        assert!(
            !sub_marker.exists(),
            "submodule-local filter.*.clean must NEVER execute during read-only git_snapshot"
        );
    }
}
