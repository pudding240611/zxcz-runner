//! Native Runner-side structured remote Git checkpoint operations:
//! - `project_checkpoint_capture`
//! - `project_checkpoint_restore`
//! - `project_checkpoint_delete`
//!
//! Runs directly on the Runner without requiring `allow_raw_shell = true`,
//! verifies project registration identity (project ID, registration incarnation,
//! root fingerprint) and `.git` / `gitdir` / `common-dir` ownership before any
//! side effect, parses Git paths strictly via `-z` (NUL-delimited raw bytes),
//! and materializes/deletes restored files via `O_NOFOLLOW` directory FDs
//! without ever invoking `git checkout-index -f`.

use std::ffi::{CString, OsStr};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use zxcz_core::runner_operation::RunnerProjectOperation;
use zxcz_runner_config::paths::{path_is_within, paths_equal};

use super::super::config::RunnerPolicy;
use super::super::shell::canonicalize_existing;
use super::catalog::{parse_runner_project_toml, project_root_fingerprint};
use super::lifecycle::lifecycle_config_path;
use super::registration::{
    validate_project_op_id, validate_project_path_policy, validate_windows_project_root,
};
use super::{lock_project_registry_write, structured_project_error_cmd, RunnerProjectFile};
use crate::zxcz_runner::output::{ok_cmd, CommandResult};

const DEFAULT_MAX_NEW_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ALLOWED_NEW_FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;

fn valid_project_root_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(zxcz_core::runner_protocol::PROJECT_ROOT_FINGERPRINT_PREFIX)
        .is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn valid_git_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn validate_ref_segment(label: &str, value: &str) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("invalid_request");
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
    {
        return Err("invalid_request");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        let _ = label;
        return Err("invalid_request");
    }
    Ok(trimmed.to_string())
}

struct VerifiedCheckpointProject {
    project_id: String,
    project_root: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
}

/// Safe Git command builder: disables hooks, fsmonitor, global/system config,
/// prompts, pathspec magic, and path quoting.
fn safe_git_command(work_tree: &Path) -> Command {
    let mut cmd = Command::new("git");
    zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut cmd);
    cmd.current_dir(work_tree)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.quotepath=false",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run_git_bytes(
    work_tree: &Path,
    extra_envs: &[(&str, &OsStr)],
    args: &[&OsStr],
    stdin_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, &'static str> {
    let mut cmd = safe_git_command(work_tree);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|_| "checkpoint_git_failed")?;
    if let Some(input) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input)
                .map_err(|_| "checkpoint_git_failed")?;
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|_| "checkpoint_git_failed")?;
    if !output.status.success() {
        return Err("checkpoint_git_failed");
    }
    Ok(output.stdout)
}

fn run_git_text(
    work_tree: &Path,
    extra_envs: &[(&str, &OsStr)],
    args: &[&str],
) -> Result<String, &'static str> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let bytes = run_git_bytes(work_tree, extra_envs, &os_args, None)?;
    String::from_utf8(bytes)
        .map(|s| s.trim().to_string())
        .map_err(|_| "checkpoint_git_failed")
}

/// Verify project registration, identity bindings, and `.git` / `gitdir` /
/// `common-dir` ownership before executing any checkpoint side effect.
fn verify_checkpoint_project(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    payload: &serde_json::Map<String, serde_json::Value>,
) -> Result<VerifiedCheckpointProject, &'static str> {
    let project_id = payload
        .get("project_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| validate_project_op_id(id).is_ok())
        .ok_or("invalid_request")?;

    let expected_incarnation = match payload.get("expected_registration_incarnation") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.as_str()),
        Some(_) => return Err("invalid_request"),
    };
    let expected_fingerprint = match payload.get("expected_root_fingerprint") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if valid_project_root_fingerprint(s) => Some(s.as_str()),
        Some(_) => return Err("invalid_request"),
    };

    let config_path =
        lifecycle_config_path(project_registry_dir, project_id).map_err(|_| "invalid_request")?;
    let content = std::fs::read_to_string(&config_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            "project_not_found"
        } else {
            "project_registry_read_failed"
        }
    })?;
    let project: RunnerProjectFile =
        parse_runner_project_toml(&content).map_err(|_| "project_registry_read_failed")?;
    if project.disabled {
        return Err("project_disabled");
    }
    if let Some(exp_inc) = expected_incarnation {
        if project.registration_incarnation.as_deref() != Some(exp_inc) {
            return Err("checkpoint_project_identity_changed");
        }
    }

    let project_root =
        canonicalize_existing(Path::new(&project.path)).map_err(|_| "project_path_not_found")?;
    if validate_windows_project_root(&project_root).is_err()
        || validate_project_path_policy(policy, &project_root).is_err()
    {
        return Err("path_outside_allowed_roots");
    }
    if let Some(exp_fp) = expected_fingerprint {
        if project_root_fingerprint(&project_root) != exp_fp {
            return Err("checkpoint_project_identity_changed");
        }
    }

    // Verify project root is the exact Git toplevel (no parent-repo escape).
    let toplevel = run_git_text(&project_root, &[], &["rev-parse", "--show-toplevel"])
        .map_err(|_| "project_not_git_root")?;
    let toplevel_canon =
        canonicalize_existing(Path::new(&toplevel)).map_err(|_| "project_not_git_root")?;
    if !paths_equal(&toplevel_canon, &project_root) {
        return Err("project_not_git_root");
    }

    let raw_git_dir = run_git_text(&project_root, &[], &["rev-parse", "--absolute-git-dir"])
        .map_err(|_| "git_dir_outside_project")?;
    let raw_common_dir = run_git_text(&project_root, &[], &["rev-parse", "--git-common-dir"])
        .map_err(|_| "git_dir_outside_project")?;
    let git_dir =
        canonicalize_existing(Path::new(&raw_git_dir)).map_err(|_| "git_dir_outside_project")?;
    let common_dir_candidate = if Path::new(&raw_common_dir).is_absolute() {
        PathBuf::from(&raw_common_dir)
    } else {
        project_root.join(&raw_common_dir)
    };
    let common_dir =
        canonicalize_existing(&common_dir_candidate).map_err(|_| "git_dir_outside_project")?;

    let dot_git = project_root.join(".git");
    let dot_git_meta =
        std::fs::symlink_metadata(&dot_git).map_err(|_| "git_dir_outside_project")?;
    if dot_git_meta.file_type().is_symlink() {
        return Err("git_dir_outside_project");
    }

    if project.managed_worktree {
        // Managed worktree: `.git` is a pointer file, `common_dir` MUST be the
        // verified `managed_source/.git` directory and `git_dir` MUST live
        // inside `common_dir/worktrees/`.
        let source_raw = project
            .managed_source
            .as_deref()
            .ok_or("git_dir_outside_project")?;
        let source_root =
            canonicalize_existing(Path::new(source_raw)).map_err(|_| "git_dir_outside_project")?;
        let expected_source_git = source_root.join(".git");
        let source_git_meta = std::fs::symlink_metadata(&expected_source_git)
            .map_err(|_| "git_dir_outside_project")?;
        if source_git_meta.file_type().is_symlink() || !source_git_meta.is_dir() {
            return Err("git_dir_outside_project");
        }
        let expected_common =
            canonicalize_existing(&expected_source_git).map_err(|_| "git_dir_outside_project")?;
        if !paths_equal(&common_dir, &expected_common)
            || !path_is_within(&git_dir, &expected_common.join("worktrees"))
        {
            return Err("git_dir_outside_project");
        }
    } else {
        // Ordinary project: `.git` MUST be a real directory directly inside
        // `project_root` (reject `.git` pointer files redirecting outside!).
        if !dot_git_meta.is_dir() {
            return Err("git_dir_outside_project");
        }
        let expected_git =
            canonicalize_existing(&dot_git).map_err(|_| "git_dir_outside_project")?;
        if !paths_equal(&git_dir, &expected_git) || !paths_equal(&common_dir, &expected_git) {
            return Err("git_dir_outside_project");
        }
    }

    // Reject symlinked objects directory or alternates injection.
    let objects_dir = common_dir.join("objects");
    let obj_meta =
        std::fs::symlink_metadata(&objects_dir).map_err(|_| "git_dir_outside_project")?;
    if obj_meta.file_type().is_symlink() || !obj_meta.is_dir() {
        return Err("git_dir_outside_project");
    }
    let alternates = objects_dir.join("info").join("alternates");
    if std::fs::symlink_metadata(&alternates).is_ok() {
        return Err("git_dir_outside_project");
    }

    Ok(VerifiedCheckpointProject {
        project_id: project_id.to_string(),
        project_root,
        git_dir,
        common_dir,
    })
}

/// Snapshot non-ignored workspace state into a temporary index, skipping
/// untracked regular files larger than `max_bytes`. Returns `(tree_oid, skipped_count)`.
fn build_filtered_workspace_tree(
    verified: &VerifiedCheckpointProject,
    max_bytes: u64,
) -> Result<(String, u64), &'static str> {
    let tmp_dir = tempfile::Builder::new()
        .prefix("zxcz-ckpt-idx-")
        .tempdir()
        .map_err(|_| "checkpoint_git_failed")?;
    let tmp_index = tmp_dir.path().join("index");
    let index_env = [("GIT_INDEX_FILE", tmp_index.as_os_str())];

    let head = run_git_text(
        &verified.project_root,
        &[],
        &["rev-parse", "--verify", "HEAD"],
    )
    .ok();
    if let Some(ref head_sha) = head {
        run_git_text(
            &verified.project_root,
            &index_env,
            &["read-tree", head_sha.as_str()],
        )?;
    } else {
        run_git_text(
            &verified.project_root,
            &index_env,
            &["read-tree", "--empty"],
        )?;
    }

    // Stage tracked modifications & deletions.
    run_git_text(
        &verified.project_root,
        &index_env,
        &["add", "-u", "--", "."],
    )?;

    // Enumerate untracked non-ignored files strictly with `-z` (NUL-delimited raw bytes).
    let untracked_raw = run_git_bytes(
        &verified.project_root,
        &index_env,
        &[
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("-z"),
        ],
        None,
    )?;

    let mut skipped_count: u64 = 0;
    let mut to_add_nul = Vec::new();
    for raw_rel in untracked_raw.split(|&b| b == 0) {
        if raw_rel.is_empty() {
            continue;
        }
        let rel_path = Path::new(OsStr::from_bytes(raw_rel));
        let full_path = verified.project_root.join(rel_path);
        let Ok(meta) = std::fs::symlink_metadata(&full_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            to_add_nul.extend_from_slice(raw_rel);
            to_add_nul.push(0);
        } else if meta.is_file() {
            if meta.len() > max_bytes {
                skipped_count += 1;
            } else {
                to_add_nul.extend_from_slice(raw_rel);
                to_add_nul.push(0);
            }
        }
    }

    if !to_add_nul.is_empty() {
        run_git_bytes(
            &verified.project_root,
            &index_env,
            &[
                OsStr::new("update-index"),
                OsStr::new("--add"),
                OsStr::new("-z"),
                OsStr::new("--stdin"),
            ],
            Some(&to_add_nul),
        )?;
    }

    let tree_oid = run_git_text(&verified.project_root, &index_env, &["write-tree"])?;
    if !valid_git_object_id(&tree_oid) {
        return Err("checkpoint_git_failed");
    }
    Ok((tree_oid, skipped_count))
}

// ---------------------------------------------------------------------------
// Symlink-free FD-anchored filesystem helpers (`openat` / `unlinkat` / `renameat`)
// ---------------------------------------------------------------------------

fn open_root_dir_fd(root: &Path) -> Result<OwnedFd, &'static str> {
    let c_root = CString::new(root.as_os_str().as_bytes()).map_err(|_| "invalid_request")?;
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn split_rel_path_components(raw_rel: &[u8]) -> Result<(Vec<CString>, CString), &'static str> {
    if raw_rel.is_empty() || raw_rel.starts_with(b"/") {
        return Err("restore_invalid_path");
    }
    let mut parts = Vec::new();
    for seg in raw_rel.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." || seg == b".." || seg.contains(&0) {
            return Err("restore_invalid_path");
        }
        let c = CString::new(seg).map_err(|_| "restore_invalid_path")?;
        parts.push(c);
    }
    let leaf = parts.pop().ok_or("restore_invalid_path")?;
    Ok((parts, leaf))
}

/// Walk `dirs` from `root_fd` using `O_NOFOLLOW | O_DIRECTORY`. When `create` is
/// true, missing intermediate directories are created with `mkdirat`. Returns an
/// explicit `restore_path_type_conflict` if any intermediate component is a
/// symlink or regular file.
fn walk_parent_dirs_nofollow(
    root_fd: &OwnedFd,
    dirs: &[CString],
    create: bool,
) -> Result<Option<OwnedFd>, &'static str> {
    let mut current_fd = unsafe { libc::fcntl(root_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if current_fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    let mut owned = unsafe { OwnedFd::from_raw_fd(current_fd) };
    for comp in dirs {
        let mut next = unsafe {
            libc::openat(
                owned.as_raw_fd(),
                comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) if !create => return Ok(None),
                Some(libc::ENOENT) if create => {
                    let mk = unsafe { libc::mkdirat(owned.as_raw_fd(), comp.as_ptr(), 0o755) };
                    if mk != 0 {
                        let mk_err = std::io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err("restore_path_type_conflict");
                        }
                    }
                    next = unsafe {
                        libc::openat(
                            owned.as_raw_fd(),
                            comp.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if next < 0 {
                        return Err("restore_path_type_conflict");
                    }
                }
                Some(libc::ENOTDIR) | Some(libc::ELOOP) => {
                    return Err("restore_path_type_conflict");
                }
                _ => return Err("checkpoint_restore_failed"),
            }
        }
        current_fd = next;
        owned = unsafe { OwnedFd::from_raw_fd(current_fd) };
    }
    Ok(Some(owned))
}

fn unlink_rel_nofollow(root_fd: &OwnedFd, raw_rel: &[u8]) -> Result<(), &'static str> {
    let (parents, leaf) = split_rel_path_components(raw_rel)?;
    let Some(parent_fd) = walk_parent_dirs_nofollow(root_fd, &parents, false)? else {
        return Ok(());
    };
    let ret = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err("checkpoint_restore_failed");
        }
    }
    // Prune now-empty parent directories upward without crossing root_fd.
    for depth in (0..parents.len()).rev() {
        let Some(anc_fd) = walk_parent_dirs_nofollow(root_fd, &parents[..depth], false)? else {
            break;
        };
        let rm = unsafe {
            libc::unlinkat(
                anc_fd.as_raw_fd(),
                parents[depth].as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
        if rm != 0 {
            break;
        }
    }
    Ok(())
}

/// Materialize one blob or symlink from Git directly into `root_fd` without
/// `checkout-index -f` and without following symlinks on any path component.
/// Refuses to overwrite a non-empty directory (protecting `.gitignore`d caches).
fn materialize_entry_nofollow(
    verified: &VerifiedCheckpointProject,
    root_fd: &OwnedFd,
    raw_rel: &[u8],
    dst_mode: &str,
    dst_oid: &str,
) -> Result<(), &'static str> {
    let (parents, leaf) = split_rel_path_components(raw_rel)?;
    let parent_fd =
        walk_parent_dirs_nofollow(root_fd, &parents, true)?.ok_or("checkpoint_restore_failed")?;

    // Check existing leaf via fstatat(AT_SYMLINK_NOFOLLOW): NEVER recursively
    // remove a directory that may contain .gitignored build caches!
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_ret = unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_ret == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        let rm =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) };
        if rm != 0 {
            return Err("restore_non_empty_dir_conflict");
        }
    }

    let blob_bytes = run_git_bytes(
        &verified.project_root,
        &[("GIT_DIR", verified.git_dir.as_os_str())],
        &[
            OsStr::new("cat-file"),
            OsStr::new("blob"),
            OsStr::new(dst_oid),
        ],
        None,
    )?;

    if dst_mode == "120000" {
        let target = CString::new(blob_bytes).map_err(|_| "restore_invalid_path")?;
        let _ = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0) };
        let sym = unsafe { libc::symlinkat(target.as_ptr(), parent_fd.as_raw_fd(), leaf.as_ptr()) };
        if sym != 0 {
            return Err("checkpoint_restore_failed");
        }
        return Ok(());
    }

    let mode: libc::mode_t = if dst_mode == "100755" { 0o755 } else { 0o644 };
    let tmp_name = CString::new(format!(".zxcz-ckpt-tmp-{}", uuid::Uuid::new_v4()))
        .map_err(|_| "checkpoint_restore_failed")?;
    let tmp_fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if tmp_fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = unsafe { std::fs::File::from_raw_fd(tmp_fd) };
        file.write_all(&blob_bytes)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err("checkpoint_restore_failed");
    }
    let ren = unsafe {
        libc::renameat(
            parent_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            parent_fd.as_raw_fd(),
            leaf.as_ptr(),
        )
    };
    if ren != 0 {
        let _ = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        return Err("checkpoint_restore_failed");
    }
    Ok(())
}

struct RawDiffEntry {
    status: u8,
    dst_mode: String,
    dst_oid: String,
    path: Vec<u8>,
}

/// Parse `git diff-tree -r --raw --no-renames -z` output strictly on NUL bytes.
fn parse_raw_diff_tree_z(raw: &[u8]) -> Result<Vec<RawDiffEntry>, &'static str> {
    let mut entries = Vec::new();
    let mut iter = raw.split(|&b| b == 0);
    while let Some(meta_bytes) = iter.next() {
        if meta_bytes.is_empty() {
            break;
        }
        let path_bytes = iter.next().ok_or("checkpoint_restore_failed")?;
        let meta = std::str::from_utf8(meta_bytes).map_err(|_| "checkpoint_restore_failed")?;
        let meta = meta.strip_prefix(':').ok_or("checkpoint_restore_failed")?;
        let mut fields = meta.split_whitespace();
        let _src_mode = fields.next().ok_or("checkpoint_restore_failed")?;
        let dst_mode = fields
            .next()
            .ok_or("checkpoint_restore_failed")?
            .to_string();
        let _src_oid = fields.next().ok_or("checkpoint_restore_failed")?;
        let dst_oid = fields
            .next()
            .ok_or("checkpoint_restore_failed")?
            .to_string();
        let status_str = fields.next().ok_or("checkpoint_restore_failed")?;
        let status = *status_str
            .as_bytes()
            .first()
            .ok_or("checkpoint_restore_failed")?;
        entries.push(RawDiffEntry {
            status,
            dst_mode,
            dst_oid,
            path: path_bytes.to_vec(),
        });
    }
    Ok(entries)
}

pub(crate) fn handle_checkpoint_capture_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _guard = lock_project_registry_write();
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|v| v.as_object().cloned())
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let turn_id = match payload
        .get("turn_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("invalid_request")
        .and_then(|s| validate_ref_segment("turn_id", s))
    {
        Ok(id) => id,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let max_bytes = match payload.get("max_new_file_size_bytes") {
        None | Some(serde_json::Value::Null) => DEFAULT_MAX_NEW_FILE_SIZE_BYTES,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=MAX_ALLOWED_NEW_FILE_SIZE_BYTES).contains(&n) => n,
            _ => {
                return structured_project_error_cmd(
                    start,
                    "invalid_request",
                    false,
                    serde_json::json!({}),
                );
            }
        },
    };
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let (tree_oid, skipped_files_count) = match build_filtered_workspace_tree(&verified, max_bytes)
    {
        Ok(pair) => pair,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let created_at_unix = chrono::Utc::now().timestamp();
    let commit_date = format!("{created_at_unix} +0000");
    let commit_msg = format!("zxcz checkpoint {turn_id}\nmax-new-file-size-bytes: {max_bytes}\n");
    let commit_oid = match run_git_text(
        &verified.project_root,
        &[
            ("GIT_DIR", verified.git_dir.as_os_str()),
            ("GIT_AUTHOR_NAME", OsStr::new("zxcz")),
            ("GIT_AUTHOR_EMAIL", OsStr::new("checkpoint@zxcz.local")),
            ("GIT_COMMITTER_NAME", OsStr::new("zxcz")),
            ("GIT_COMMITTER_EMAIL", OsStr::new("checkpoint@zxcz.local")),
            ("GIT_AUTHOR_DATE", OsStr::new(&commit_date)),
            ("GIT_COMMITTER_DATE", OsStr::new(&commit_date)),
        ],
        &["commit-tree", &tree_oid, "-m", &commit_msg],
    ) {
        Ok(oid) if valid_git_object_id(&oid) => oid,
        _ => {
            return structured_project_error_cmd(
                start,
                "checkpoint_capture_failed",
                false,
                serde_json::json!({}),
            );
        }
    };

    let ref_name = format!("refs/zxcz/checkpoints/{}/{turn_id}", verified.project_id);
    if run_git_text(
        &verified.project_root,
        &[("GIT_DIR", verified.common_dir.as_os_str())],
        &["update-ref", "--no-deref", &ref_name, &commit_oid],
    )
    .is_err()
    {
        return structured_project_error_cmd(
            start,
            "checkpoint_capture_failed",
            false,
            serde_json::json!({}),
        );
    }

    ok_cmd(
        start,
        serde_json::json!({
            "project": format!("agent:{client_id}:{}", verified.project_id),
            "turn_id": turn_id,
            "ref_name": ref_name,
            "tree_oid": tree_oid,
            "commit_oid": commit_oid,
            "skipped_files_count": skipped_files_count,
            "max_new_file_size_bytes": max_bytes,
            "created_at_unix": created_at_unix,
        }),
    )
}

pub(crate) fn handle_checkpoint_restore_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _guard = lock_project_registry_write();
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|v| v.as_object().cloned())
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let turn_id = match payload
        .get("turn_id")
        .and_then(serde_json::Value::as_str)
        .ok_or("invalid_request")
        .and_then(|s| validate_ref_segment("turn_id", s))
    {
        Ok(id) => id,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let ref_name = format!("refs/zxcz/checkpoints/{}/{turn_id}", verified.project_id);
    let commit_spec = format!("{ref_name}^{{commit}}");
    let target_commit = match run_git_text(
        &verified.project_root,
        &[("GIT_DIR", verified.common_dir.as_os_str())],
        &["rev-parse", "--verify", &commit_spec],
    ) {
        Ok(oid) if valid_git_object_id(&oid) => oid,
        _ => {
            return structured_project_error_cmd(
                start,
                "checkpoint_not_found",
                false,
                serde_json::json!({ "turn_id": turn_id }),
            );
        }
    };
    let tree_spec = format!("{target_commit}^{{tree}}");
    let target_tree = match run_git_text(
        &verified.project_root,
        &[("GIT_DIR", verified.common_dir.as_os_str())],
        &["rev-parse", "--verify", &tree_spec],
    ) {
        Ok(oid) if valid_git_object_id(&oid) => oid,
        _ => {
            return structured_project_error_cmd(
                start,
                "checkpoint_restore_failed",
                false,
                serde_json::json!({}),
            );
        }
    };

    // Read max_new_file_size_bytes recorded at capture time so oversized
    // untracked files skipped at capture are also excluded from current_tree.
    let commit_body = run_git_text(
        &verified.project_root,
        &[("GIT_DIR", verified.common_dir.as_os_str())],
        &["log", "-1", "--format=%B", &target_commit],
    )
    .unwrap_or_default();
    let max_bytes = commit_body
        .lines()
        .find_map(|line| line.strip_prefix("max-new-file-size-bytes:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| (1..=MAX_ALLOWED_NEW_FILE_SIZE_BYTES).contains(&n))
        .unwrap_or(DEFAULT_MAX_NEW_FILE_SIZE_BYTES);

    let (current_tree, _) = match build_filtered_workspace_tree(&verified, max_bytes) {
        Ok(pair) => pair,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let diff_raw = match run_git_bytes(
        &verified.project_root,
        &[("GIT_DIR", verified.git_dir.as_os_str())],
        &[
            OsStr::new("diff-tree"),
            OsStr::new("-r"),
            OsStr::new("--raw"),
            OsStr::new("--no-renames"),
            OsStr::new("-z"),
            OsStr::new(&current_tree),
            OsStr::new(&target_tree),
        ],
        None,
    ) {
        Ok(raw) => raw,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let entries = match parse_raw_diff_tree_z(&diff_raw) {
        Ok(entries) => entries,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let root_fd = match open_root_dir_fd(&verified.project_root) {
        Ok(fd) => fd,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    // Pre-check all A/M/T targets for non-empty directory conflicts BEFORE
    // mutating the workspace so a conflict fails cleanly with state_changed=false.
    for entry in &entries {
        if matches!(entry.status, b'A' | b'M' | b'T') {
            let (parents, leaf) = match split_rel_path_components(&entry.path) {
                Ok(pair) => pair,
                Err(code) => {
                    return structured_project_error_cmd(start, code, false, serde_json::json!({}));
                }
            };
            let parent_opt = match walk_parent_dirs_nofollow(&root_fd, &parents, false) {
                Ok(opt) => opt,
                Err(code) => {
                    return structured_project_error_cmd(start, code, false, serde_json::json!({}));
                }
            };
            if let Some(parent_fd) = parent_opt {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let stat_ret = unsafe {
                    libc::fstatat(
                        parent_fd.as_raw_fd(),
                        leaf.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if stat_ret == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    // Check if directory contains any entry (including .gitignored caches)
                    // that is NOT scheduled for deletion in Pass 1.
                    let full_dir = verified
                        .project_root
                        .join(Path::new(OsStr::from_bytes(&entry.path)));
                    if let Ok(mut rd) = std::fs::read_dir(&full_dir) {
                        if rd.next().is_some() {
                            return structured_project_error_cmd(
                                start,
                                "restore_non_empty_dir_conflict",
                                false,
                                serde_json::json!({
                                    "turn_id": turn_id,
                                }),
                            );
                        }
                    }
                }
            }
        }
    }

    let mut files_deleted: u64 = 0;
    let mut files_restored: u64 = 0;

    // Pass 1: apply all deletions via O_NOFOLLOW + unlinkat.
    for entry in &entries {
        if entry.status == b'D' {
            if let Err(code) = unlink_rel_nofollow(&root_fd, &entry.path) {
                return structured_project_error_cmd(
                    start,
                    code,
                    files_deleted > 0,
                    serde_json::json!({}),
                );
            }
            files_deleted += 1;
        }
    }

    // Pass 2: materialize all additions, modifications, and type changes via
    // O_NOFOLLOW parent FDs and direct Git blob reads (never checkout-index -f).
    for entry in &entries {
        if matches!(entry.status, b'A' | b'M' | b'T') {
            if let Err(code) = materialize_entry_nofollow(
                &verified,
                &root_fd,
                &entry.path,
                &entry.dst_mode,
                &entry.dst_oid,
            ) {
                return structured_project_error_cmd(
                    start,
                    code,
                    files_deleted > 0 || files_restored > 0,
                    serde_json::json!({}),
                );
            }
            files_restored += 1;
        }
    }

    ok_cmd(
        start,
        serde_json::json!({
            "project": format!("agent:{client_id}:{}", verified.project_id),
            "turn_id": turn_id,
            "ref_name": ref_name,
            "restored": true,
            "target_tree": target_tree,
            "previous_tree": current_tree,
            "files_restored": files_restored,
            "files_deleted": files_deleted,
        }),
    )
}

pub(crate) fn handle_checkpoint_delete_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _guard = lock_project_registry_write();
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|v| v.as_object().cloned())
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let Some(cutoff_unix) = payload
        .get("keep_newer_than_unix")
        .and_then(serde_json::Value::as_i64)
        .filter(|&ts| ts >= 0)
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let prefix = format!("refs/zxcz/checkpoints/{}/", verified.project_id);
    let refs_text = match run_git_text(
        &verified.project_root,
        &[("GIT_DIR", verified.common_dir.as_os_str())],
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname) %(committerdate:unix)",
            &prefix,
        ],
    ) {
        Ok(text) => text,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let mut deleted_count: u64 = 0;
    let mut kept_count: u64 = 0;
    for line in refs_text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(ref_name), Some(oid), Some(ts_str)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(ts) = ts_str.parse::<i64>() else {
            continue;
        };
        if ts < cutoff_unix {
            if run_git_text(
                &verified.project_root,
                &[("GIT_DIR", verified.common_dir.as_os_str())],
                &["update-ref", "--no-deref", "-d", ref_name, oid],
            )
            .is_ok()
            {
                deleted_count += 1;
            } else {
                kept_count += 1;
            }
        } else {
            kept_count += 1;
        }
    }

    ok_cmd(
        start,
        serde_json::json!({
            "project": format!("agent:{client_id}:{}", verified.project_id),
            "cutoff_unix": cutoff_unix,
            "deleted_count": deleted_count,
            "kept_count": kept_count,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zxcz_core::runner_operation::RunnerProjectOperationKind;

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn policy_no_raw_shell(root: &Path) -> RunnerPolicy {
        let mut policy = RunnerPolicy::default();
        policy.allow_raw_shell = false;
        policy.allow_cwd_anywhere = false;
        policy.allowed_roots = vec![root.canonicalize().unwrap()];
        policy
    }

    fn write_project_record(registry: &Path, id: &str, path: &Path, incarnation: &str) {
        std::fs::create_dir_all(registry).unwrap();
        let toml = format!(
            "id = \"{id}\"\npath = \"{}\"\nallow_patch = true\nregistration_incarnation = \"{incarnation}\"\n",
            path.canonicalize().unwrap().to_string_lossy()
        );
        std::fs::write(registry.join(format!("{id}.toml")), toml).unwrap();
    }

    fn op(kind: RunnerProjectOperationKind, payload: serde_json::Value) -> RunnerProjectOperation {
        RunnerProjectOperation {
            kind,
            payload: payload.to_string(),
        }
    }

    #[test]
    fn native_checkpoints_work_with_allow_raw_shell_false_handle_special_chars_and_preserve_caches()
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        std::fs::write(
            repo.join(".gitignore"),
            "node_modules/\ntarget/\ncache_dir/\n",
        )
        .unwrap();
        std::fs::write(repo.join("src.txt"), "v1\n").unwrap();
        git_ok(&repo, &["add", ".gitignore", "src.txt"]);
        git_ok(
            &repo,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "init",
            ],
        );

        let incarnation = "11111111-1111-4111-8111-111111111111";
        write_project_record(&registry, "demo", &repo, incarnation);
        let policy = policy_no_raw_shell(tmp.path());
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());

        // Seed .gitignored caches + special-character filename + oversized binary.
        std::fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        std::fs::write(repo.join("node_modules/pkg/index.js"), "cached-js").unwrap();
        std::fs::create_dir_all(repo.join("target/debug")).unwrap();
        std::fs::write(repo.join("target/debug/build.o"), "cached-obj").unwrap();
        let special_name = "weird \"quote\" \\slash\ttab.txt";
        std::fs::write(repo.join(special_name), "special-v1\n").unwrap();
        std::fs::write(repo.join("big.bin"), vec![0u8; 2048]).unwrap();

        // Stale incarnation must fail closed.
        let stale = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "demo",
                    "turn_id": "turn-1",
                    "max_new_file_size_bytes": 1024,
                    "expected_registration_incarnation": "00000000-0000-4000-8000-000000000000",
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(stale.exit_code, Some(0));
        let stale_json: serde_json::Value =
            serde_json::from_str(stale.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(
            stale_json["error_code"],
            "checkpoint_project_identity_changed"
        );

        // Capture succeeds even with allow_raw_shell = false!
        let cap = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "demo",
                    "turn_id": "turn-1",
                    "max_new_file_size_bytes": 1024,
                    "expected_registration_incarnation": incarnation,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap.exit_code, Some(0), "{cap:?}");
        let cap_json: serde_json::Value =
            serde_json::from_str(cap.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(cap_json["skipped_files_count"], 1);
        let created_at = cap_json["created_at_unix"].as_i64().unwrap();

        // Replace `src.txt` with a directory containing a .gitignored cache ->
        // restore must fail closed with `restore_non_empty_dir_conflict` instead
        // of recursively deleting the directory!
        std::fs::remove_file(repo.join("src.txt")).unwrap();
        std::fs::create_dir_all(repo.join("src.txt/node_modules")).unwrap();
        std::fs::write(repo.join("src.txt/node_modules/keep.js"), "precious").unwrap();
        let conflict = handle_checkpoint_restore_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointRestore,
                serde_json::json!({
                    "project_id": "demo",
                    "turn_id": "turn-1",
                    "expected_registration_incarnation": incarnation,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(conflict.exit_code, Some(0));
        let conflict_json: serde_json::Value =
            serde_json::from_str(conflict.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(
            conflict_json["error_code"],
            "restore_non_empty_dir_conflict"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("src.txt/node_modules/keep.js")).unwrap(),
            "precious"
        );

        // Clean up the conflicting dir and test normal restore.
        std::fs::remove_dir_all(repo.join("src.txt")).unwrap();
        std::fs::write(repo.join("src.txt"), "v2-broken\n").unwrap();
        std::fs::remove_file(repo.join(special_name)).unwrap();
        std::fs::write(repo.join("extra.txt"), "delete-me\n").unwrap();

        let restored = handle_checkpoint_restore_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointRestore,
                serde_json::json!({
                    "project_id": "demo",
                    "turn_id": "turn-1",
                    "expected_registration_incarnation": incarnation,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(restored.exit_code, Some(0), "{restored:?}");
        assert_eq!(
            std::fs::read_to_string(repo.join("src.txt")).unwrap(),
            "v1\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join(special_name)).unwrap(),
            "special-v1\n"
        );
        assert!(repo.join("big.bin").exists());
        assert!(!repo.join("extra.txt").exists());
        assert_eq!(
            std::fs::read_to_string(repo.join("node_modules/pkg/index.js")).unwrap(),
            "cached-js"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("target/debug/build.o")).unwrap(),
            "cached-obj"
        );

        // Delete checkpoints older than created_at + 10.
        let del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "demo",
                    "keep_newer_than_unix": created_at + 10,
                    "expected_registration_incarnation": incarnation,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(del.exit_code, Some(0), "{del:?}");
        let del_json: serde_json::Value =
            serde_json::from_str(del.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(del_json["deleted_count"], 1);
    }

    #[test]
    fn native_checkpoints_reject_malicious_dot_git_pointer_outside_project() {
        let tmp = tempfile::tempdir().unwrap();
        let outside_repo = tmp.path().join("outside");
        let victim_dir = tmp.path().join("victim");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&outside_repo).unwrap();
        std::fs::create_dir_all(&victim_dir).unwrap();

        git_ok(&outside_repo, &["init"]);
        std::fs::write(
            victim_dir.join(".git"),
            format!("gitdir: {}\n", outside_repo.join(".git").display()),
        )
        .unwrap();
        write_project_record(
            &registry,
            "victim",
            &victim_dir,
            "22222222-2222-4222-8222-222222222222",
        );
        let policy = policy_no_raw_shell(tmp.path());

        let res = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "victim",
                    "turn_id": "turn-1",
                }),
            ),
        );
        assert_ne!(res.exit_code, Some(0));
        let json: serde_json::Value = serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(json["error_code"], "git_dir_outside_project");
    }
}
