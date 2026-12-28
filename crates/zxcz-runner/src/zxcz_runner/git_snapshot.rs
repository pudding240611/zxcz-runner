//! Pure-Rust, read-only single-RTT Git snapshot and bounded immediate-child
//! multi-repository discovery for `RunnerProjectOperationKind::GitSnapshot`.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zxcz_core::git_snapshot::{
    count_porcelain_v1_lines, parse_porcelain_v1_branch_header, split_porcelain_v1_branch_output,
    truncate_utf8_prefix, validate_sub_repo_relative_path, GitSnapshotRequest, GitSnapshotResponse,
    GitStatusCounts, SubRepoStatus, DEFAULT_GIT_SNAPSHOT_MAX_OUTPUT_BYTES, MAX_SUB_REPOS,
    MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES,
};
use zxcz_core::runner_operation::RunnerProjectOperation;
use zxcz_process::ManagedChild;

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
const GIT_SNAPSHOT_CONFIG_LIST_CAP: usize = 256 * 1024;
const MAX_SAFE_GIT_CONFIG_PAIRS: usize = 128;
#[cfg(not(unix))]
const GIT_SNAPSHOT_FILTER_KEYS_CAP: usize = 16 * 1024;
#[cfg(not(unix))]
const MAX_SAFE_GIT_FILTER_OVERRIDES: usize = 64;
const MAX_MULTI_REPO_SCAN_ENTRIES: usize = 1024;
const GIT_FILE_MAX_BYTES: usize = 4096;
const GIT_HEAD_FILE_MAX_BYTES: usize = 1024;
const GIT_AUX_FILE_MAX_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const GIT_PACKED_REFS_COPY_MAX_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const GIT_INDEX_COPY_MAX_BYTES: usize = 8 * 1024 * 1024;
#[cfg(unix)]
const GIT_OBJECTS_COPY_MAX_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_FROZEN_OBJECT_FILES: usize = 512;
#[cfg(unix)]
const MAX_SHARED_INDEX_FILES: usize = 8;
#[cfg(unix)]
const MAX_FROZEN_LOOSE_REFS: usize = 256;
#[cfg(unix)]
const MAX_FROZEN_REFS_SCAN_ENTRIES: usize = 512;
#[cfg(unix)]
const MAX_FROZEN_LOOSE_REFS_BYTES: usize = 512 * 1024;
#[cfg(unix)]
const MAX_FROZEN_REFS_DEPTH: usize = 8;
#[cfg(unix)]
const MAX_FROZEN_REFTABLE_FILES: usize = 64;
#[cfg(unix)]
const MAX_OBJECTS_DIR_SCAN_ENTRIES: usize = 512;
#[cfg(unix)]
const MAX_OBJECTS_PACK_SCAN_ENTRIES: usize = 4096;

const IGNORED_MULTI_REPO_DIRS: &[&str] = &["node_modules", "target", "dist", "build", "vendor"];
const SCRUBBED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_REPLACE_REF_BASE",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
];

struct ValidatedGitRepo {
    toplevel: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
}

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

fn run_git_bounded_with_env(
    dir: &Path,
    ceiling_dir: Option<&Path>,
    config_overrides: &[(String, String)],
    extra_env: &[(&str, &std::ffi::OsStr)],
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    run_git_bounded_impl(
        Some(dir),
        #[cfg(unix)]
        None,
        ceiling_dir,
        config_overrides,
        extra_env,
        args,
        stdout_retain_limit,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_git_bounded_impl(
    dir: Option<&Path>,
    #[cfg(unix)] pinned_cwd_fd: Option<std::os::unix::io::RawFd>,
    ceiling_dir: Option<&Path>,
    config_overrides: &[(String, String)],
    extra_env: &[(&str, &std::ffi::OsStr)],
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    if Instant::now() >= deadline {
        return Err("git_snapshot_timeout".to_string());
    }
    let mut cmd = Command::new("git");
    zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut cmd);
    crate::zxcz_runner::host_privacy::apply_host_privacy_env_to_command(
        &mut cmd,
        &crate::zxcz_runner::host_privacy::active_host_privacy_config(),
    );
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    if let Some(dir) = dir {
        cmd.arg("-C").arg(dir);
    }
    cmd.args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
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
    for (key, val) in extra_env {
        cmd.env(key, val);
    }
    if let Some(ceiling) = ceiling_dir {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    #[cfg(unix)]
    if let Some(fd) = pinned_cwd_fd {
        use std::os::unix::process::CommandExt;
        // Safety: `libc::fchdir` is async-signal-safe and `fd` remains open
        // in the parent across `spawn_background` (and closes on exec via O_CLOEXEC).
        unsafe {
            cmd.pre_exec(move || {
                if libc::fchdir(fd) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = ManagedChild::spawn_with_options(
        &mut cmd,
        crate::zxcz_runner::host_privacy::active_spawn_options(),
    )
    .map_err(|e| format!("git_spawn_failed: {e}"))?;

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

#[cfg(not(unix))]
fn run_git_bounded(
    dir: &Path,
    ceiling_dir: Option<&Path>,
    config_overrides: &[(String, String)],
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    run_git_bounded_with_env(
        dir,
        ceiling_dir,
        config_overrides,
        &[],
        args,
        stdout_retain_limit,
        deadline,
    )
}

enum NonblockReadOutcome {
    Ok(Vec<u8>),
    TooLarge,
    Failed,
}

/// Safely open and read a bounded regular file without following symlinks or
/// blocking on a TOCTOU-swapped FIFO (using atomic `libc::O_NONBLOCK | libc::O_NOFOLLOW`
/// on Unix, including Linux and Darwin/macOS), distinguishing size-budget overflow
/// from open/type/read failures.
fn read_regular_file_nonblock_outcome(path: &Path, max_bytes: usize) -> NonblockReadOutcome {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return NonblockReadOutcome::Failed;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return NonblockReadOutcome::Failed;
    }
    #[cfg(unix)]
    let open_res = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    };
    #[cfg(not(unix))]
    let open_res = std::fs::File::open(path);
    let Ok(mut file) = open_res else {
        return NonblockReadOutcome::Failed;
    };
    if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return NonblockReadOutcome::Failed;
    }
    let mut buf = Vec::new();
    if file
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return NonblockReadOutcome::Failed;
    }
    if buf.len() > max_bytes {
        return NonblockReadOutcome::TooLarge;
    }
    NonblockReadOutcome::Ok(buf)
}

fn read_regular_file_nonblock(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    match read_regular_file_nonblock_outcome(path, max_bytes) {
        NonblockReadOutcome::Ok(buf) => Some(buf),
        NonblockReadOutcome::TooLarge | NonblockReadOutcome::Failed => None,
    }
}

#[cfg(unix)]
fn validate_no_symlink_contained(
    policy: &RunnerPolicy,
    path: &Path,
    expect_dir: bool,
) -> Result<PathBuf, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "git_repo_path_denied".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("git_repo_path_denied".to_string());
    }
    if expect_dir && !meta.file_type().is_dir() {
        return Err("git_repo_path_denied".to_string());
    }
    if !expect_dir && !meta.file_type().is_file() {
        return Err("git_repo_path_denied".to_string());
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| "git_repo_path_denied".to_string())?;
    validate_project_path_policy(policy, &canonical)
        .map_err(|_| "git_repo_path_denied".to_string())?;
    Ok(canonical)
}

#[cfg(unix)]
fn verify_pack_dir_regular_entries(pack_dir: &Path) -> Result<(), String> {
    let pack_entries =
        std::fs::read_dir(pack_dir).map_err(|_| "git_repo_path_denied".to_string())?;
    for (pack_idx, pack_entry_res) in pack_entries.enumerate() {
        if pack_idx >= MAX_OBJECTS_PACK_SCAN_ENTRIES {
            return Err("git_repo_path_denied".to_string());
        }
        let pack_entry = pack_entry_res.map_err(|_| "git_repo_path_denied".to_string())?;
        let pack_meta = std::fs::symlink_metadata(pack_entry.path())
            .map_err(|_| "git_repo_path_denied".to_string())?;
        if pack_meta.file_type().is_symlink() || !pack_meta.file_type().is_file() {
            return Err("git_repo_path_denied".to_string());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn try_copy_subdir_regular_files(
    src_dir: &Path,
    dst_dir: &Path,
    remaining_files: &mut usize,
    remaining_bytes: &mut usize,
    deadline: Instant,
) -> Result<bool, String> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir(dst_dir).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(dst_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    let entries = std::fs::read_dir(src_dir).map_err(|_| "git_repo_path_denied".to_string())?;
    for (idx, entry_res) in entries.enumerate() {
        if Instant::now() >= deadline {
            return Err("git_snapshot_timeout".to_string());
        }
        if idx >= MAX_OBJECTS_PACK_SCAN_ENTRIES {
            return Ok(false);
        }
        let entry = entry_res.map_err(|_| "git_repo_path_denied".to_string())?;
        let path = entry.path();
        let meta =
            std::fs::symlink_metadata(&path).map_err(|_| "git_repo_path_denied".to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("git_repo_path_denied".to_string());
        }
        if *remaining_files == 0 || meta.len() as usize > *remaining_bytes {
            return Ok(false);
        }
        let read_outcome = read_regular_file_nonblock_outcome(&path, *remaining_bytes);
        if Instant::now() >= deadline {
            return Err("git_snapshot_timeout".to_string());
        }
        let bytes = match read_outcome {
            NonblockReadOutcome::Ok(bytes) => bytes,
            NonblockReadOutcome::TooLarge => return Ok(false),
            NonblockReadOutcome::Failed => return Err("git_repo_path_denied".to_string()),
        };
        *remaining_files -= 1;
        *remaining_bytes = remaining_bytes.saturating_sub(bytes.len());
        std::fs::write(dst_dir.join(entry.file_name()), bytes)
            .map_err(|_| "git_frozen_dir_failed".to_string())?;
    }
    if Instant::now() >= deadline {
        return Err("git_snapshot_timeout".to_string());
    }
    Ok(true)
}

#[cfg(unix)]
fn prepare_frozen_objects_dir(
    policy: &RunnerPolicy,
    src_objects_dir: &Path,
    frozen_git_dir: &Path,
    pinned_dirs: &mut Vec<(PathBuf, (u64, u64))>,
    deadline: Instant,
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let src_objects_dir = validate_no_symlink_contained(policy, src_objects_dir, true)?;
    let info_src = src_objects_dir.join("info");
    if std::fs::symlink_metadata(&info_src).is_ok() {
        let validated_info = validate_no_symlink_contained(policy, &info_src, true)?;
        if !zxcz_runner_config::paths::path_is_within(&validated_info, &src_objects_dir) {
            return Err("git_repo_path_denied".to_string());
        }
    }

    // Fail closed if objects/info/alternates exists (regular file, symlink, or
    // dangling symlink): transitive or mutable alternates cannot be safely
    // pinned across Git object reads.
    let alt_path = src_objects_dir.join("info/alternates");
    if std::fs::symlink_metadata(&alt_path).is_ok() {
        return Err("git_repo_path_denied".to_string());
    }

    let obj_meta = std::fs::symlink_metadata(&src_objects_dir)
        .map_err(|_| "git_repo_path_denied".to_string())?;
    pinned_dirs.push((src_objects_dir.clone(), (obj_meta.dev(), obj_meta.ino())));

    let frozen_objects_dir = frozen_git_dir.join("objects");
    std::fs::create_dir(&frozen_objects_dir).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(&frozen_objects_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    let frozen_info_dir = frozen_objects_dir.join("info");
    std::fs::create_dir(&frozen_info_dir).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(&frozen_info_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let mut pinned_object_subdirs = Vec::new();
    let mut remaining_files = MAX_FROZEN_OBJECT_FILES;
    let mut remaining_bytes = GIT_OBJECTS_COPY_MAX_BYTES;
    let entries =
        std::fs::read_dir(&src_objects_dir).map_err(|_| "git_repo_path_denied".to_string())?;
    for (idx, entry_res) in entries.enumerate() {
        if idx >= MAX_OBJECTS_DIR_SCAN_ENTRIES {
            return Err("git_repo_path_denied".to_string());
        }
        if Instant::now() >= deadline {
            return Err("git_snapshot_timeout".to_string());
        }
        let entry = entry_res.map_err(|_| "git_repo_path_denied".to_string())?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let is_hex_shard =
            name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if name != "pack" && !is_hex_shard {
            continue;
        }
        let sub_path = entry.path();
        let validated_sub = validate_no_symlink_contained(policy, &sub_path, true)?;
        if !zxcz_runner_config::paths::path_is_within(&validated_sub, &src_objects_dir) {
            return Err("git_repo_path_denied".to_string());
        }
        let sub_meta = std::fs::symlink_metadata(&validated_sub)
            .map_err(|_| "git_repo_path_denied".to_string())?;
        pinned_dirs.push((validated_sub.clone(), (sub_meta.dev(), sub_meta.ino())));

        let dst_sub = frozen_objects_dir.join(name);
        // Prefer copying regular object/pack files directly into the 0700 frozen
        // objects dir (eliminating live-file TOCTOU for small/medium repos).
        // Large repos exceeding the copy budget fall back to validated shard/pack
        // links with pre/post directory-inode and regular-entry verification.
        let mut sub_files = remaining_files;
        let mut sub_bytes = remaining_bytes;
        if try_copy_subdir_regular_files(
            &validated_sub,
            &dst_sub,
            &mut sub_files,
            &mut sub_bytes,
            deadline,
        )? {
            remaining_files = sub_files;
            remaining_bytes = sub_bytes;
        } else {
            let _ = std::fs::remove_dir_all(&dst_sub);
            verify_pack_dir_regular_entries(&validated_sub)?;
            pinned_object_subdirs.push(validated_sub.clone());
            symlink(&validated_sub, &dst_sub).map_err(|_| "git_frozen_dir_failed".to_string())?;
        }
    }
    Ok((frozen_objects_dir, pinned_object_subdirs))
}

#[cfg(unix)]
fn copy_refs_tree_bounded(
    policy: &RunnerPolicy,
    src_dir: &Path,
    dst_dir: &Path,
    remaining_entries: &mut usize,
    remaining_files: &mut usize,
    remaining_bytes: &mut usize,
    depth: usize,
    deadline: Instant,
) -> Result<bool, String> {
    use std::os::unix::fs::PermissionsExt;

    if depth > MAX_FROZEN_REFS_DEPTH || Instant::now() >= deadline {
        return Ok(false);
    }
    std::fs::create_dir(dst_dir).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(dst_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let entries = std::fs::read_dir(src_dir).map_err(|_| "git_repo_path_denied".to_string())?;
    for entry_res in entries {
        if *remaining_entries == 0 || Instant::now() >= deadline {
            return Ok(false);
        }
        *remaining_entries -= 1;
        let entry = entry_res.map_err(|_| "git_repo_path_denied".to_string())?;
        let path = entry.path();
        let meta =
            std::fs::symlink_metadata(&path).map_err(|_| "git_repo_path_denied".to_string())?;
        if meta.file_type().is_symlink() {
            return Err("git_repo_path_denied".to_string());
        }
        let dst = dst_dir.join(entry.file_name());
        if meta.file_type().is_dir() {
            let validated_sub = validate_no_symlink_contained(policy, &path, true)?;
            if !copy_refs_tree_bounded(
                policy,
                &validated_sub,
                &dst,
                remaining_entries,
                remaining_files,
                remaining_bytes,
                depth + 1,
                deadline,
            )? {
                return Ok(false);
            }
        } else if meta.file_type().is_file() {
            if *remaining_files == 0 {
                return Ok(false);
            }
            let validated_file = validate_no_symlink_contained(policy, &path, false)?;
            let cap = (*remaining_bytes).min(4096);
            let Some(bytes) = read_regular_file_nonblock(&validated_file, cap) else {
                return Ok(false);
            };
            *remaining_files -= 1;
            *remaining_bytes = remaining_bytes.saturating_sub(bytes.len());
            std::fs::write(&dst, bytes).map_err(|_| "git_frozen_dir_failed".to_string())?;
        } else {
            return Err("git_repo_path_denied".to_string());
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn copy_single_ref_if_present(
    policy: &RunnerPolicy,
    common_dir: &Path,
    frozen_git_dir: &Path,
    ref_rel: &str,
) -> Result<(), String> {
    if !ref_rel.starts_with("refs/") || ref_rel.contains('\0') || ref_rel.contains('\\') {
        return Ok(());
    }
    let mut cur = common_dir.to_path_buf();
    for seg in ref_rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("git_repo_path_denied".to_string());
        }
        cur.push(seg);
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err("git_repo_path_denied".to_string()),
        };
        if meta.file_type().is_symlink() {
            return Err("git_repo_path_denied".to_string());
        }
    }
    let validated = validate_no_symlink_contained(policy, &cur, false)?;
    let bytes = read_regular_file_nonblock(&validated, 4096)
        .ok_or_else(|| "git_repo_path_denied".to_string())?;
    let dst = frozen_git_dir.join(ref_rel);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "git_frozen_dir_failed".to_string())?;
    }
    std::fs::write(dst, bytes).map_err(|_| "git_frozen_dir_failed".to_string())?;
    Ok(())
}

#[cfg(unix)]
fn copy_reftable_bounded(
    policy: &RunnerPolicy,
    src_dir: &Path,
    dst_dir: &Path,
    deadline: Instant,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir(dst_dir).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(dst_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    let mut remaining_bytes = GIT_PACKED_REFS_COPY_MAX_BYTES;
    let entries = std::fs::read_dir(src_dir).map_err(|_| "git_repo_path_denied".to_string())?;
    for (idx, entry_res) in entries.enumerate() {
        if idx >= MAX_FROZEN_REFTABLE_FILES || Instant::now() >= deadline {
            return Err("git_repo_path_denied".to_string());
        }
        let entry = entry_res.map_err(|_| "git_repo_path_denied".to_string())?;
        let validated = validate_no_symlink_contained(policy, &entry.path(), false)?;
        let bytes = read_regular_file_nonblock(&validated, remaining_bytes)
            .ok_or_else(|| "git_repo_path_denied".to_string())?;
        remaining_bytes = remaining_bytes.saturating_sub(bytes.len());
        std::fs::write(dst_dir.join(entry.file_name()), bytes)
            .map_err(|_| "git_frozen_dir_failed".to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
fn probe_safe_git_config_file(
    policy: &RunnerPolicy,
    src_config: &Path,
    frozen_git_dir: &Path,
    probe_name: &str,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::PermissionsExt;

    match std::fs::symlink_metadata(src_config) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("git_repo_path_denied".to_string()),
    }
    let validated = validate_no_symlink_contained(policy, src_config, false)?;
    let bytes = read_regular_file_nonblock(&validated, GIT_SNAPSHOT_CONFIG_LIST_CAP)
        .ok_or_else(|| "git_config_list_failed".to_string())?;

    let probe_path = frozen_git_dir.join(probe_name);
    std::fs::write(&probe_path, &bytes).map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::set_permissions(&probe_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let null_path = std::ffi::OsStr::new("/dev/null");
    let config_args = vec![
        "config".to_string(),
        "--file".to_string(),
        probe_path.to_string_lossy().into_owned(),
        "--no-includes".to_string(),
        "--list".to_string(),
        "--null".to_string(),
    ];
    let cfg_out = run_git_bounded_with_env(
        frozen_git_dir,
        None,
        &[],
        &[
            ("GIT_CONFIG_NOSYSTEM", std::ffi::OsStr::new("1")),
            ("GIT_CONFIG_GLOBAL", null_path),
        ],
        &config_args,
        GIT_SNAPSHOT_CONFIG_LIST_CAP,
        deadline,
    );
    let _ = std::fs::remove_file(&probe_path);
    let cfg_out = cfg_out?;
    if cfg_out.exit_code != Some(0) || cfg_out.stdout.truncated {
        return Err("git_config_list_failed".to_string());
    }
    Ok(cfg_out.stdout.bytes)
}

#[cfg(unix)]
struct FrozenGitContext {
    _tempdir: tempfile::TempDir,
    frozen_git_dir: PathBuf,
    work_tree_fd: std::fs::File,
    common_dir_path: PathBuf,
    pinned_dirs: Vec<(PathBuf, (u64, u64))>,
    pinned_object_subdirs: Vec<PathBuf>,
    objects_dir: PathBuf,
    index_file: PathBuf,
    config_pairs: Vec<(String, String)>,
}

#[cfg(unix)]
fn verify_pinned_dir_inode(path: &Path, expected: (u64, u64)) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).map_err(|_| "git_repo_path_denied".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err("git_repo_path_denied".to_string());
    }
    if (meta.dev(), meta.ino()) != expected {
        return Err("git_repo_path_denied".to_string());
    }
    if path
        .canonicalize()
        .map_err(|_| "git_repo_path_denied".to_string())?
        != path
    {
        return Err("git_repo_path_denied".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn verify_frozen_context_unchanged(ctx: &FrozenGitContext) -> Result<(), String> {
    for (path, expected) in &ctx.pinned_dirs {
        verify_pinned_dir_inode(path, *expected)?;
    }
    for obj_subdir in &ctx.pinned_object_subdirs {
        verify_pack_dir_regular_entries(obj_subdir)?;
    }
    if std::fs::symlink_metadata(ctx.common_dir_path.join("objects/info/alternates")).is_ok() {
        return Err("git_repo_path_denied".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn parse_git_config_key(key: &str) -> Option<(String, Option<&str>, String)> {
    let first_dot = key.find('.')?;
    let last_dot = key.rfind('.')?;
    if first_dot == 0 || last_dot + 1 >= key.len() {
        return None;
    }
    let section = key[..first_dot].to_ascii_lowercase();
    let var = key[last_dot + 1..].to_ascii_lowercase();
    let subsection = if first_dot == last_dot {
        None
    } else {
        Some(&key[first_dot + 1..last_dot])
    };
    Some((section, subsection, var))
}

/// Build an isolated, immutable `0700` `GIT_DIR` snapshot containing only
/// allowlisted non-executable Git configuration (`GIT_CONFIG_KEY_n`/`VALUE_n`
/// plus minimal `[core]`/`[extensions]` header). Because the subsequent
/// `git status` process runs with `GIT_DIR=<frozen>`, `GIT_CONFIG_NOSYSTEM=1`,
/// and `GIT_CONFIG_GLOBAL=/dev/null`, it never reads the mutable repository
/// `.git/config` or `.git/info/attributes` at all, structurally preventing
/// config-probe-to-status TOCTOU filter/fsmonitor execution.
#[cfg(unix)]
fn prepare_frozen_git_context(
    policy: &RunnerPolicy,
    repo: &ValidatedGitRepo,
    deadline: Instant,
) -> Result<FrozenGitContext, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let canonical_wt = validate_no_symlink_contained(policy, &repo.toplevel, true)?;
    let work_tree_fd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&canonical_wt)
        .map_err(|_| "git_repo_path_denied".to_string())?;
    let wt_meta = work_tree_fd
        .metadata()
        .map_err(|_| "git_repo_path_denied".to_string())?;
    let work_tree_id = (wt_meta.dev(), wt_meta.ino());
    let canonical_common = validate_no_symlink_contained(policy, &repo.common_dir, true)?;
    let common_meta = std::fs::symlink_metadata(&canonical_common)
        .map_err(|_| "git_repo_path_denied".to_string())?;
    let common_dir_id = (common_meta.dev(), common_meta.ino());
    let src_objects_dir =
        validate_no_symlink_contained(policy, &canonical_common.join("objects"), true)?;
    let raw_index = repo.git_dir.join("index");
    let validated_index = if std::fs::symlink_metadata(&raw_index).is_ok() {
        Some(validate_no_symlink_contained(policy, &raw_index, false)?)
    } else {
        None
    };

    let head_bytes =
        read_regular_file_nonblock(&repo.git_dir.join("HEAD"), GIT_HEAD_FILE_MAX_BYTES)
            .ok_or_else(|| "git_head_unreadable".to_string())?;
    let head_text = std::str::from_utf8(&head_bytes).unwrap_or_default().trim();
    let current_branch = head_text.strip_prefix("ref: refs/heads/");

    let tempdir = tempfile::Builder::new()
        .prefix("webcodex-git-snap-")
        .tempdir()
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    let frozen_git_dir = tempdir.path().to_path_buf();
    std::fs::set_permissions(&frozen_git_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let index_file = match validated_index {
        Some(src_idx) => {
            // Fail closed on oversize, symlink/FIFO, or unreadable index rather
            // than falling back to opening the mutable live index path.
            let bytes = read_regular_file_nonblock(&src_idx, GIT_INDEX_COPY_MAX_BYTES)
                .ok_or_else(|| "git_repo_path_denied".to_string())?;
            let mut remaining_index_bytes = GIT_INDEX_COPY_MAX_BYTES.saturating_sub(bytes.len());
            let dst = frozen_git_dir.join("index");
            std::fs::write(&dst, bytes).map_err(|_| "git_frozen_dir_failed".to_string())?;

            // Copy split-index backing files (`sharedindex.*`), newest mtime first,
            // within the same byte cap so split-index repos stay readable without live git_dir.
            let mut shared_candidates: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
            if let Ok(git_dir_entries) = std::fs::read_dir(&repo.git_dir) {
                for (scan_idx, entry_res) in git_dir_entries.enumerate() {
                    if scan_idx >= MAX_OBJECTS_DIR_SCAN_ENTRIES {
                        break;
                    }
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let name_os = entry.file_name();
                    let Some(name) = name_os.to_str() else {
                        continue;
                    };
                    if !name.starts_with("sharedindex.") {
                        continue;
                    }
                    let p = entry.path();
                    let mtime = std::fs::symlink_metadata(&p)
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    shared_candidates.push((mtime, name.to_string(), p));
                }
            }
            shared_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (_, name, path) in shared_candidates.into_iter().take(MAX_SHARED_INDEX_FILES) {
                let validated_shared = validate_no_symlink_contained(policy, &path, false)?;
                let shared_bytes =
                    read_regular_file_nonblock(&validated_shared, remaining_index_bytes)
                        .ok_or_else(|| "git_repo_path_denied".to_string())?;
                remaining_index_bytes = remaining_index_bytes.saturating_sub(shared_bytes.len());
                std::fs::write(frozen_git_dir.join(name), shared_bytes)
                    .map_err(|_| "git_frozen_dir_failed".to_string())?;
            }
            dst
        }
        None => frozen_git_dir.join("index"),
    };

    let mut pinned_dirs = vec![
        (canonical_wt, work_tree_id),
        (canonical_common.clone(), common_dir_id),
    ];
    let (objects_dir, pinned_object_subdirs) = prepare_frozen_objects_dir(
        policy,
        &src_objects_dir,
        &frozen_git_dir,
        &mut pinned_dirs,
        deadline,
    )?;

    let mut probed_config_bytes = probe_safe_git_config_file(
        policy,
        &repo.common_dir.join("config"),
        &frozen_git_dir,
        "config.probe",
        deadline,
    )?;
    if repo.git_dir != repo.common_dir {
        let wt_cfg_bytes = probe_safe_git_config_file(
            policy,
            &repo.git_dir.join("config.worktree"),
            &frozen_git_dir,
            "config.worktree.probe",
            deadline,
        )?;
        if !wt_cfg_bytes.is_empty() {
            if !probed_config_bytes.is_empty() && !probed_config_bytes.ends_with(&[0]) {
                probed_config_bytes.push(0);
            }
            probed_config_bytes.extend_from_slice(&wt_cfg_bytes);
        }
    }

    let mut obj_fmt: Option<String> = None;
    let mut ref_storage: Option<String> = None;
    let mut branch_remote: Option<String> = None;
    let mut branch_merge: Option<String> = None;
    let mut config_pairs: Vec<(String, String)> = Vec::new();
    let mut remote_fetches: Vec<(String, String, String)> = Vec::new();

    for entry in probed_config_bytes.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(entry_str) = std::str::from_utf8(entry) else {
            continue;
        };
        let (raw_key, val) = match entry_str.split_once('\n') {
            Some((k, v)) => (k, v),
            None => (entry_str, "true"),
        };
        let Some((section, subsection, var)) = parse_git_config_key(raw_key) else {
            continue;
        };
        match (section.as_str(), subsection, var.as_str()) {
            ("extensions", None, "objectformat") if matches!(val, "sha1" | "sha256") => {
                obj_fmt = Some(val.to_string());
            }
            ("extensions", None, "refstorage") if matches!(val, "files" | "reftable") => {
                ref_storage = Some(val.to_string());
            }
            (
                "core",
                None,
                "filemode" | "ignorecase" | "precomposeunicode" | "autocrlf" | "eol" | "symlinks"
                | "quotepath" | "sparsecheckout" | "sparsecheckoutcone",
            ) => {
                if config_pairs.len() < MAX_SAFE_GIT_CONFIG_PAIRS {
                    config_pairs.push((raw_key.to_string(), val.to_string()));
                }
            }
            ("branch", Some(sub), "remote") if current_branch == Some(sub) => {
                branch_remote = Some(val.to_string());
                if config_pairs.len() < MAX_SAFE_GIT_CONFIG_PAIRS {
                    config_pairs.push((raw_key.to_string(), val.to_string()));
                }
            }
            ("branch", Some(sub), "merge") if current_branch == Some(sub) => {
                branch_merge = Some(val.to_string());
                if config_pairs.len() < MAX_SAFE_GIT_CONFIG_PAIRS {
                    config_pairs.push((raw_key.to_string(), val.to_string()));
                }
            }
            ("remote", Some(sub), "fetch") => {
                if remote_fetches.len() < MAX_SAFE_GIT_CONFIG_PAIRS {
                    remote_fetches.push((sub.to_string(), raw_key.to_string(), val.to_string()));
                }
            }
            _ => {}
        }
    }
    let mut wanted_remote_fetch_specs: Vec<String> = Vec::new();
    if let Some(ref wanted_remote) = branch_remote {
        for (rem_name, key, val) in remote_fetches {
            if rem_name == *wanted_remote {
                wanted_remote_fetch_specs.push(val.clone());
                if config_pairs.len() < MAX_SAFE_GIT_CONFIG_PAIRS {
                    config_pairs.push((key, val));
                }
            }
        }
    }

    let mut cfg_contents = String::from("[core]\n");
    if obj_fmt.is_some() || ref_storage.is_some() {
        cfg_contents.push_str("\trepositoryformatversion = 1\n[extensions]\n");
        if let Some(fmt) = obj_fmt {
            cfg_contents.push_str(&format!("\tobjectformat = {fmt}\n"));
        }
        if let Some(storage) = ref_storage {
            cfg_contents.push_str(&format!("\trefstorage = {storage}\n"));
        }
    } else {
        cfg_contents.push_str("\trepositoryformatversion = 0\n");
    }
    std::fs::write(frozen_git_dir.join("config"), cfg_contents)
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    std::fs::write(frozen_git_dir.join("HEAD"), &head_bytes)
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let refs_src = repo.common_dir.join("refs");
    if std::fs::symlink_metadata(&refs_src).is_ok() {
        let validated_refs = validate_no_symlink_contained(policy, &refs_src, true)?;
        let frozen_refs = frozen_git_dir.join("refs");
        let mut remaining_entries = MAX_FROZEN_REFS_SCAN_ENTRIES;
        let mut remaining_files = MAX_FROZEN_LOOSE_REFS;
        let mut remaining_bytes = MAX_FROZEN_LOOSE_REFS_BYTES;
        if !copy_refs_tree_bounded(
            policy,
            &validated_refs,
            &frozen_refs,
            &mut remaining_entries,
            &mut remaining_files,
            &mut remaining_bytes,
            0,
            deadline,
        )? {
            // Never fall back to symlinking live `refs/`: instead copy only the
            // active HEAD ref and configured upstream tracking ref (packed-refs
            // is already snapshotted separately).
            let _ = std::fs::remove_dir_all(&frozen_refs);
            std::fs::create_dir(&frozen_refs).map_err(|_| "git_frozen_dir_failed".to_string())?;
            std::fs::set_permissions(&frozen_refs, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| "git_frozen_dir_failed".to_string())?;
            if let Some(head_ref) = head_text.strip_prefix("ref: ") {
                copy_single_ref_if_present(
                    policy,
                    &canonical_common,
                    &frozen_git_dir,
                    head_ref.trim(),
                )?;
            }
            if let (Some(rem), Some(merge)) = (branch_remote.as_deref(), branch_merge.as_deref()) {
                for upstream_rel in
                    map_merge_ref_via_fetch_specs(rem, merge, &wanted_remote_fetch_specs)
                {
                    copy_single_ref_if_present(
                        policy,
                        &canonical_common,
                        &frozen_git_dir,
                        &upstream_rel,
                    )?;
                }
            }
        }
    }
    let reftable_src = repo.common_dir.join("reftable");
    if std::fs::symlink_metadata(&reftable_src).is_ok() {
        let validated_dir = validate_no_symlink_contained(policy, &reftable_src, true)?;
        copy_reftable_bounded(
            policy,
            &validated_dir,
            &frozen_git_dir.join("reftable"),
            deadline,
        )?;
    }
    for file_name in ["packed-refs", "shallow"] {
        let src = repo.common_dir.join(file_name);
        if std::fs::symlink_metadata(&src).is_ok() {
            let validated_file = validate_no_symlink_contained(policy, &src, false)?;
            // Fail closed when packed-refs/shallow exceeds copy cap or is unreadable
            // instead of symlinking the live mutable file into frozen_git_dir.
            let bytes = read_regular_file_nonblock(&validated_file, GIT_PACKED_REFS_COPY_MAX_BYTES)
                .ok_or_else(|| "git_repo_path_denied".to_string())?;
            std::fs::write(frozen_git_dir.join(file_name), bytes)
                .map_err(|_| "git_frozen_dir_failed".to_string())?;
        }
    }
    let info_dir = frozen_git_dir.join("info");
    if std::fs::create_dir(&info_dir).is_ok() {
        if let Some(exclude) = read_regular_file_nonblock(
            &repo.common_dir.join("info/exclude"),
            GIT_AUX_FILE_MAX_BYTES,
        ) {
            let _ = std::fs::write(info_dir.join("exclude"), exclude);
        }
        if let Some(sparse) = read_regular_file_nonblock(
            &repo.git_dir.join("info/sparse-checkout"),
            GIT_AUX_FILE_MAX_BYTES,
        ) {
            let _ = std::fs::write(info_dir.join("sparse-checkout"), sparse);
        }
    }

    Ok(FrozenGitContext {
        _tempdir: tempdir,
        frozen_git_dir,
        work_tree_fd,
        common_dir_path: canonical_common,
        pinned_dirs,
        pinned_object_subdirs,
        objects_dir,
        index_file,
        config_pairs,
    })
}

#[cfg(unix)]
fn run_frozen_git_bounded(
    ctx: &FrozenGitContext,
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    run_frozen_git_bounded_with_env(ctx, &[], args, stdout_retain_limit, deadline)
}

#[cfg(unix)]
fn run_frozen_git_bounded_with_env(
    ctx: &FrozenGitContext,
    extra_env: &[(&str, &std::ffi::OsStr)],
    args: &[String],
    stdout_retain_limit: usize,
    deadline: Instant,
) -> Result<GitExecOutput, String> {
    use std::os::unix::io::AsRawFd;
    verify_frozen_context_unchanged(ctx)?;
    let null_path = std::ffi::OsStr::new("/dev/null");
    let mut env_pairs: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("GIT_DIR", ctx.frozen_git_dir.as_os_str()),
        ("GIT_WORK_TREE", std::ffi::OsStr::new(".")),
        ("GIT_OBJECT_DIRECTORY", ctx.objects_dir.as_os_str()),
        ("GIT_INDEX_FILE", ctx.index_file.as_os_str()),
        ("GIT_CONFIG_NOSYSTEM", std::ffi::OsStr::new("1")),
        ("GIT_CONFIG_GLOBAL", null_path),
        ("GIT_ATTR_NOSYSTEM", std::ffi::OsStr::new("1")),
    ];
    env_pairs.extend_from_slice(extra_env);
    let out = run_git_bounded_impl(
        None,
        Some(ctx.work_tree_fd.as_raw_fd()),
        None,
        &ctx.config_pairs,
        &env_pairs,
        args,
        stdout_retain_limit,
        deadline,
    )?;
    verify_frozen_context_unchanged(ctx)?;
    Ok(out)
}

/// Build `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` overrides neutralizing any
/// configured Git `filter.*.clean`, `filter.*.process`, and `filter.*.required`
/// hooks (including subsection names containing `=`) so read-only `git status`
/// never executes arbitrary repository-configured commands on non-Unix hosts.
#[cfg(not(unix))]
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
    if !zxcz_runner_config::paths::path_is_within(&canonical, root) {
        return Err("invalid_sub_repo: target escapes project root".to_string());
    }
    Ok(canonical)
}

/// Pre-validate `.git` marker (`dir`, `gitdir:` target, and optional `commondir`)
/// purely in Rust BEFORE spawning any Git subprocess, returning
/// `(canonical_toplevel, canonical_git_dir, canonical_common_dir)`.
fn validate_git_marker_at_dir(
    policy: &RunnerPolicy,
    project_root: &Path,
    candidate_dir: &Path,
    require_within_project_root: bool,
) -> Result<Option<(PathBuf, PathBuf, PathBuf)>, String> {
    let dot_git = candidate_dir.join(".git");
    let meta = match std::fs::symlink_metadata(&dot_git) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("git_repo_path_denied".to_string()),
    };
    if meta.file_type().is_symlink() {
        return Err("git_repo_path_denied".to_string());
    }
    let canonical_top = candidate_dir
        .canonicalize()
        .map_err(|_| "git_repo_path_denied".to_string())?;
    if validate_project_path_policy(policy, &canonical_top).is_err() {
        return Err("git_repo_path_denied".to_string());
    }
    let canonical_git_dir = if meta.file_type().is_dir() {
        dot_git
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?
    } else if meta.file_type().is_file() {
        let buf = read_regular_file_nonblock(&dot_git, GIT_FILE_MAX_BYTES)
            .ok_or_else(|| "git_repo_path_denied".to_string())?;
        let text = std::str::from_utf8(&buf).map_err(|_| "git_repo_path_denied".to_string())?;
        let first_line = text
            .lines()
            .next()
            .ok_or_else(|| "git_repo_path_denied".to_string())?;
        let raw_target = first_line
            .trim()
            .strip_prefix("gitdir:")
            .ok_or_else(|| "git_repo_path_denied".to_string())?;
        let target_str = raw_target.trim();
        if target_str.is_empty() || target_str.contains('\0') {
            return Err("git_repo_path_denied".to_string());
        }
        let target_path = Path::new(target_str);
        let resolved = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            candidate_dir.join(target_path)
        };
        let canonical = resolved
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?;
        if !canonical.is_dir() {
            return Err("git_repo_path_denied".to_string());
        }
        canonical
    } else {
        return Err("git_repo_path_denied".to_string());
    };

    if validate_project_path_policy(policy, &canonical_git_dir).is_err() {
        return Err("git_repo_path_denied".to_string());
    }
    if require_within_project_root
        && !zxcz_runner_config::paths::path_is_within(&canonical_git_dir, project_root)
    {
        return Err("git_repo_path_denied".to_string());
    }

    let commondir_file = canonical_git_dir.join("commondir");
    let canonical_common_dir = if std::fs::symlink_metadata(&commondir_file).is_ok() {
        let cm_meta = std::fs::symlink_metadata(&commondir_file)
            .map_err(|_| "git_repo_path_denied".to_string())?;
        if cm_meta.file_type().is_symlink() || !cm_meta.file_type().is_file() {
            return Err("git_repo_path_denied".to_string());
        }
        let buf = read_regular_file_nonblock(&commondir_file, GIT_FILE_MAX_BYTES)
            .ok_or_else(|| "git_repo_path_denied".to_string())?;
        let text = std::str::from_utf8(&buf)
            .map_err(|_| "git_repo_path_denied".to_string())?
            .trim();
        if text.is_empty() || text.contains('\0') {
            return Err("git_repo_path_denied".to_string());
        }
        let cm_path = Path::new(text);
        let resolved_cm = if cm_path.is_absolute() {
            cm_path.to_path_buf()
        } else {
            canonical_git_dir.join(cm_path)
        };
        let canonical_cm = resolved_cm
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?;
        if !canonical_cm.is_dir() || validate_project_path_policy(policy, &canonical_cm).is_err() {
            return Err("git_repo_path_denied".to_string());
        }
        if require_within_project_root
            && !zxcz_runner_config::paths::path_is_within(&canonical_cm, project_root)
        {
            return Err("git_repo_path_denied".to_string());
        }
        canonical_cm
    } else {
        canonical_git_dir.clone()
    };

    Ok(Some((
        canonical_top,
        canonical_git_dir,
        canonical_common_dir,
    )))
}

fn find_validated_git_marker(
    policy: &RunnerPolicy,
    project_root: &Path,
    dir: &Path,
    exact_dir_match: bool,
) -> Result<Option<(PathBuf, PathBuf, PathBuf)>, String> {
    if exact_dir_match {
        return validate_git_marker_at_dir(policy, project_root, dir, true);
    }
    let mut cur = Some(dir);
    let mut depth = 0usize;
    while let Some(path) = cur {
        depth += 1;
        if depth > 64 {
            return Ok(None);
        }
        if !zxcz_runner_config::paths::path_is_within(path, project_root)
            || validate_project_path_policy(policy, path).is_err()
        {
            return Ok(None);
        }
        if let Some(found) = validate_git_marker_at_dir(policy, project_root, path, false)? {
            return Ok(Some(found));
        }
        if path == project_root {
            break;
        }
        cur = path.parent();
    }
    Ok(None)
}

#[cfg(unix)]
fn parse_git_bool(raw: &str) -> Option<bool> {
    let v = raw.trim().to_ascii_lowercase();
    match v.as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        other => {
            let body = other
                .strip_prefix('+')
                .or_else(|| other.strip_prefix('-'))
                .unwrap_or(other);
            let digits = body.strip_suffix(['k', 'm', 'g']).unwrap_or(body);
            let parsed = if let Some(hex) = digits.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else if digits.starts_with('0') && digits.len() > 1 {
                u64::from_str_radix(&digits[1..], 8).ok()
            } else {
                digits.parse::<u64>().ok()
            };
            parsed.map(|n| n != 0)
        }
    }
}

#[cfg(unix)]
fn map_merge_ref_via_fetch_specs(rem: &str, merge: &str, fetch_specs: &[String]) -> Vec<String> {
    if rem == "." {
        return vec![merge.to_string()];
    }
    let mut mapped = Vec::new();
    for raw_spec in fetch_specs {
        let spec = raw_spec.trim();
        if spec.starts_with('^') {
            continue;
        }
        let spec = spec.strip_prefix('+').unwrap_or(spec);
        let Some((src, dst)) = spec.split_once(':') else {
            continue;
        };
        if dst.is_empty() {
            continue;
        }
        if src == merge {
            mapped.push(dst.to_string());
        } else if let (Some((sp, ss)), Some((dp, ds))) = (src.split_once('*'), dst.split_once('*'))
        {
            if !ss.contains('*')
                && !ds.contains('*')
                && merge.len() >= sp.len() + ss.len()
                && merge.starts_with(sp)
                && merge.ends_with(ss)
            {
                let mid = &merge[sp.len()..merge.len() - ss.len()];
                mapped.push(format!("{dp}{mid}{ds}"));
            }
        }
    }
    if mapped.is_empty() {
        let fallback = if let Some(short) = merge.strip_prefix("refs/heads/") {
            format!("refs/remotes/{rem}/{short}")
        } else {
            format!("refs/remotes/{rem}/{merge}")
        };
        mapped.push(fallback);
    }
    mapped
}

#[cfg(unix)]
fn probe_configured_worktree_safe(
    policy: &RunnerPolicy,
    git_dir: &Path,
    common_dir: &Path,
    deadline: Instant,
) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::PermissionsExt;

    let tempdir = tempfile::Builder::new()
        .prefix("webcodex-git-wt-")
        .tempdir()
        .map_err(|_| "git_frozen_dir_failed".to_string())?;
    let probe_dir = tempdir.path();
    std::fs::set_permissions(probe_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| "git_frozen_dir_failed".to_string())?;

    let mut bytes = probe_safe_git_config_file(
        policy,
        &common_dir.join("config"),
        probe_dir,
        "config.probe",
        deadline,
    )?;
    if git_dir != common_dir {
        let wt = probe_safe_git_config_file(
            policy,
            &git_dir.join("config.worktree"),
            probe_dir,
            "config.worktree.probe",
            deadline,
        )?;
        if !wt.is_empty() {
            if !bytes.is_empty() && !bytes.ends_with(&[0]) {
                bytes.push(0);
            }
            bytes.extend_from_slice(&wt);
        }
    }

    let mut worktree: Option<String> = None;
    let mut is_bare = false;
    for entry in bytes.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(entry_str) = std::str::from_utf8(entry) else {
            continue;
        };
        let (raw_key, val) = match entry_str.split_once('\n') {
            Some((k, v)) => (k, v),
            None => (entry_str, "true"),
        };
        if let Some((section, None, var)) = parse_git_config_key(raw_key) {
            if section == "core" && var == "worktree" && !val.trim().is_empty() {
                worktree = Some(val.trim().to_string());
            } else if section == "core" && var == "bare" {
                if let Some(parsed) = parse_git_bool(val) {
                    is_bare = parsed;
                }
            }
        }
    }
    let Some(raw_wt) = worktree else {
        if is_bare {
            return Err("git_bare_repo_without_worktree".to_string());
        }
        return Ok(None);
    };
    let wt_path = Path::new(&raw_wt);
    let resolved = if wt_path.is_absolute() {
        wt_path.to_path_buf()
    } else {
        git_dir.join(wt_path)
    };
    let canonical = resolved
        .canonicalize()
        .map_err(|_| "git_worktree_outside_target".to_string())?;
    if !canonical.is_dir() || validate_project_path_policy(policy, &canonical).is_err() {
        return Err("git_worktree_outside_target".to_string());
    }
    Ok(Some(canonical))
}

/// Verify that `dir` is a Git worktree whose toplevel, absolute git-dir, and
/// git-common-dir all resolve inside `policy` (`allowed_roots`) and satisfy
/// worktree containment (`exact_dir_match` rejects `core.worktree` escapes and
/// non-root subdirectories for `sub_repo` and multi-repo auto-discovery).
fn resolve_validated_git_repo(
    policy: &RunnerPolicy,
    dir: &Path,
    project_root: &Path,
    exact_dir_match: bool,
    deadline: Instant,
) -> Result<Option<ValidatedGitRepo>, String> {
    let Some((marker_top, canonical_git_dir, canonical_common_dir)) =
        find_validated_git_marker(policy, project_root, dir, exact_dir_match)?
    else {
        return Ok(None);
    };

    #[cfg(unix)]
    let (canonical_top, canonical_git_dir, canonical_common_dir) = {
        let head_path = canonical_git_dir.join("HEAD");
        match std::fs::symlink_metadata(&head_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err("git_repo_path_denied".to_string());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("git_repo_path_denied".to_string()),
        }
        // Probe `core.worktree` exclusively from a validated `--no-includes`
        // config copy instead of spawning `git rev-parse` against live `.git`.
        let effective_top = match probe_configured_worktree_safe(
            policy,
            &canonical_git_dir,
            &canonical_common_dir,
            deadline,
        ) {
            Ok(Some(wt)) => wt,
            Ok(None) => marker_top,
            Err(err) if err == "git_bare_repo_without_worktree" => return Ok(None),
            Err(err) => return Err(err),
        };
        (effective_top, canonical_git_dir, canonical_common_dir)
    };

    #[cfg(not(unix))]
    let (canonical_top, canonical_git_dir, canonical_common_dir) = {
        let _ = (marker_top, canonical_git_dir, canonical_common_dir);
        let ceiling = if exact_dir_match {
            dir.parent()
        } else {
            project_root.parent()
        };
        let args = vec![
            "rev-parse".to_string(),
            "--show-toplevel".to_string(),
            "--absolute-git-dir".to_string(),
            "--git-common-dir".to_string(),
        ];
        let out = run_git_bounded(dir, ceiling, &[], &args, 8192, deadline)?;
        if out.exit_code != Some(0) {
            return Ok(None);
        }
        if out.stdout.truncated {
            return Err("git_probe_invalid_output".to_string());
        }
        let raw = String::from_utf8_lossy(&out.stdout.bytes);
        let mut lines = raw.lines().map(str::trim).filter(|line| !line.is_empty());
        let (Some(top_str), Some(git_dir_str), Some(common_dir_str), None) =
            (lines.next(), lines.next(), lines.next(), lines.next())
        else {
            return Err("git_probe_invalid_output".to_string());
        };
        let canonical_top = Path::new(top_str)
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?;
        let canonical_git_dir = Path::new(git_dir_str)
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?;
        let common_path = Path::new(common_dir_str);
        let resolved_common = if common_path.is_absolute() {
            common_path.to_path_buf()
        } else {
            dir.join(common_path)
        };
        let canonical_common_dir = resolved_common
            .canonicalize()
            .map_err(|_| "git_repo_path_denied".to_string())?;
        (canonical_top, canonical_git_dir, canonical_common_dir)
    };

    if validate_project_path_policy(policy, &canonical_top).is_err()
        || validate_project_path_policy(policy, &canonical_git_dir).is_err()
        || validate_project_path_policy(policy, &canonical_common_dir).is_err()
    {
        return Err("git_repo_path_denied".to_string());
    }

    if exact_dir_match
        && (!zxcz_runner_config::paths::path_is_within(&canonical_git_dir, project_root)
            || !zxcz_runner_config::paths::path_is_within(&canonical_common_dir, project_root))
    {
        return Err("git_repo_path_denied".to_string());
    }

    let worktree_ok = if exact_dir_match {
        canonical_top == dir
            && zxcz_runner_config::paths::path_is_within(&canonical_top, project_root)
    } else {
        zxcz_runner_config::paths::path_is_within(&canonical_top, project_root)
            || zxcz_runner_config::paths::path_is_within(project_root, &canonical_top)
    };
    if !worktree_ok {
        return Err("git_worktree_outside_target".to_string());
    }

    Ok(Some(ValidatedGitRepo {
        toplevel: canonical_top,
        git_dir: canonical_git_dir,
        common_dir: canonical_common_dir,
    }))
}

#[cfg(unix)]
fn read_head_sha_frozen(
    ctx: &FrozenGitContext,
    deadline: Instant,
) -> Result<Option<String>, String> {
    let args = vec![
        "rev-parse".to_string(),
        "--verify".to_string(),
        "HEAD".to_string(),
    ];
    let out = run_frozen_git_bounded(ctx, &args, GIT_SNAPSHOT_HEAD_CAP, deadline)?;
    if out.exit_code != Some(0) {
        return Ok(None);
    }
    let sha = String::from_utf8_lossy(&out.stdout.bytes)
        .trim()
        .to_string();
    if (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(sha))
    } else {
        Ok(None)
    }
}

#[cfg(not(unix))]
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
    if (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

/// Validate that `child_dir/.git` is either a real directory or a regular
/// worktree/submodule `.git` file whose `gitdir:` and optional `commondir`
/// targets resolve inside `policy` and `project_root`.
fn has_valid_git_marker(policy: &RunnerPolicy, project_root: &Path, child_dir: &Path) -> bool {
    validate_git_marker_at_dir(policy, project_root, child_dir, true)
        .is_ok_and(|git_dir| git_dir.is_some())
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
    for entry_res in entries {
        scanned_entries += 1;
        if scanned_entries > MAX_MULTI_REPO_SCAN_ENTRIES || Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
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
        if !zxcz_runner_config::paths::path_is_within(&canonical_child, root) {
            continue;
        }
        if !has_valid_git_marker(policy, root, &canonical_child) {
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
        // Validate worktree toplevel (blocking crafted core.worktree escapes)
        // and gitdir/commondir containment BEFORE running git status.
        let Ok(Some(validated)) = resolve_validated_git_repo(policy, &dir, root, true, deadline)
        else {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            continue;
        };
        let ceiling = dir.parent();
        // `--ignore-submodules=dirty` is load-bearing: it prevents git status
        // from recursing into submodule worktrees or reading submodule configs.
        let status_args = vec![
            "status".to_string(),
            "--porcelain=v1".to_string(),
            "-b".to_string(),
            "--ignore-submodules=dirty".to_string(),
        ];
        #[cfg(unix)]
        let (status_out, head) = {
            let _ = ceiling;
            let Ok(frozen) = prepare_frozen_git_context(policy, &validated, deadline) else {
                if Instant::now() >= deadline {
                    truncated = true;
                    break;
                }
                continue;
            };
            let Ok(out) = run_frozen_git_bounded(&frozen, &status_args, 64 * 1024, deadline) else {
                if Instant::now() >= deadline {
                    truncated = true;
                    break;
                }
                continue;
            };
            if out.exit_code != Some(0) {
                continue;
            }
            let Ok(head) = read_head_sha_frozen(&frozen, deadline) else {
                if Instant::now() >= deadline {
                    truncated = true;
                    break;
                }
                continue;
            };
            (out, head)
        };
        #[cfg(not(unix))]
        let (status_out, head) = {
            let _ = &validated;
            let Ok(filter_overrides) = safe_git_filter_overrides(&dir, ceiling, deadline) else {
                if Instant::now() >= deadline {
                    truncated = true;
                    break;
                }
                continue;
            };
            let Ok(out) = run_git_bounded(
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
            if out.exit_code != Some(0) {
                continue;
            }
            let head = read_head_sha(&dir, ceiling, deadline);
            (out, head)
        };
        let raw_stdout = String::from_utf8_lossy(&status_out.stdout.bytes);
        let (header, body) = split_porcelain_v1_branch_output(&raw_stdout);
        let (branch, upstream, ahead, behind) = header
            .map(parse_porcelain_v1_branch_header)
            .unwrap_or((None, None, 0, 0));
        let counts = count_porcelain_v1_lines(&body);
        let clean = counts.total == 0 && !status_out.stdout.truncated;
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
    policy: &RunnerPolicy,
    target_dir: &Path,
    validated: &ValidatedGitRepo,
    ceiling_dir: Option<&Path>,
    sub_repo: Option<String>,
    max_output_bytes: usize,
    deadline: Instant,
) -> Result<GitSnapshotResponse, String> {
    // `--ignore-submodules=dirty` is load-bearing: it prevents git status from
    // recursing into submodule worktrees or reading submodule-local configs.
    let status_args = vec![
        "status".to_string(),
        "--porcelain=v1".to_string(),
        "-b".to_string(),
        "--ignore-submodules=dirty".to_string(),
    ];
    let retain_limit = max_output_bytes.saturating_add(GIT_SNAPSHOT_HEADER_HEADROOM);
    #[cfg(unix)]
    let frozen = {
        let _ = ceiling_dir;
        prepare_frozen_git_context(policy, validated, deadline)?
    };
    #[cfg(unix)]
    let status_out = run_frozen_git_bounded(&frozen, &status_args, retain_limit, deadline)?;
    #[cfg(not(unix))]
    let status_out = {
        let _ = validated;
        let filter_overrides = safe_git_filter_overrides(target_dir, ceiling_dir, deadline)?;
        run_git_bounded(
            target_dir,
            ceiling_dir,
            &filter_overrides,
            &status_args,
            retain_limit,
            deadline,
        )?
    };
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
    #[cfg(unix)]
    let head = {
        let _ = target_dir;
        read_head_sha_frozen(&frozen, deadline)?
    };
    #[cfg(not(unix))]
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
        .map(|limit| limit.clamp(MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES, policy_max))
        .unwrap_or(policy.max_output_bytes.max(1024));

    let single_deadline = Instant::now() + GIT_SNAPSHOT_SINGLE_TIMEOUT;
    let validated_repo = match resolve_validated_git_repo(
        policy,
        &target_dir,
        &canonical_root,
        normalized_sub_repo.is_some(),
        single_deadline,
    ) {
        Ok(repo) => repo,
        Err(code) => {
            let err_code = match code.as_str() {
                "git_repo_path_denied" => "git_repo_path_denied",
                "git_worktree_outside_target" => "git_worktree_outside_target",
                _ => "git_probe_failed",
            };
            return project_error_cmd(start, err_code);
        }
    };

    let response = if let Some(ref validated) = validated_repo {
        let ceiling = if normalized_sub_repo.is_some() {
            target_dir.parent()
        } else {
            canonical_root.parent()
        };
        match snapshot_git_repo(
            policy,
            &target_dir,
            validated,
            ceiling,
            normalized_sub_repo,
            max_output_bytes,
            single_deadline,
        ) {
            Ok(resp) => resp,
            Err(code) if code == "git_repo_path_denied" => {
                return project_error_cmd(start, "git_repo_path_denied");
            }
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

mod native_read;
pub(crate) use native_read::{handle_git_blob_operation, handle_git_log_operation};

#[cfg(test)]
mod tests {
    use super::*;
    use zxcz_core::runner_operation::RunnerProjectOperationKind;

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

    #[test]
    fn git_snapshot_rejects_external_gitdir_and_core_worktree_escape() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        // Case 1: explicit snapshot where project/.git points to a gitdir outside allowed_roots.
        let ext_repo = outside.path().join("ext_repo");
        init_repo(&ext_repo, true);
        let sneaky_project = workspace.path().join("sneaky_project");
        std::fs::create_dir_all(&sneaky_project).unwrap();
        std::fs::write(
            sneaky_project.join(".git"),
            format!("gitdir: {}\n", ext_repo.join(".git").display()),
        )
        .unwrap();

        let policy = test_policy(workspace.path());
        let res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: sneaky_project.to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: None,
            },
        );
        assert_eq!(res.exit_code, Some(1), "external gitdir must fail closed");
        assert!(
            res.stdout
                .as_deref()
                .unwrap_or_default()
                .contains("git_repo_path_denied"),
            "unexpected error payload: {:?}",
            res.stdout
        );

        // Case 2: multi-repo auto-discovery skips child repo whose core.worktree
        // redirects outside the child directory (even if inside workspace or outside).
        let parent = workspace.path().join("multi_parent");
        let good_child = parent.join("good");
        init_repo(&good_child, true);

        let escaped_child = parent.join("escaped_wt");
        init_repo(&escaped_child, true);
        let outside_wt = outside.path().join("outside_wt");
        std::fs::create_dir_all(&outside_wt).unwrap();
        std::fs::write(outside_wt.join("secret.txt"), "topsecret\n").unwrap();
        git(
            &escaped_child,
            &["config", "core.worktree", outside_wt.to_str().unwrap()],
        );

        let multi_res = run_op(
            &policy,
            &GitSnapshotRequest {
                project_path: parent.to_string_lossy().into_owned(),
                sub_repo: None,
                max_output_bytes: None,
            },
        );
        assert_eq!(multi_res.exit_code, Some(0), "{multi_res:?}");
        let snap: GitSnapshotResponse =
            serde_json::from_str(multi_res.stdout.as_deref().unwrap()).unwrap();
        assert!(!snap.is_git_repo);
        let names: Vec<&str> = snap.sub_repos.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            names,
            vec!["good"],
            "child repo with escaped core.worktree must be excluded from discovery"
        );

        // Case 3 (Unix): symlinked .git/objects pointing outside allowed_roots must fail closed.
        #[cfg(unix)]
        {
            let sym_obj_repo = workspace.path().join("symlink_objects_repo");
            init_repo(&sym_obj_repo, true);
            let ext_objects = outside.path().join("ext_objects");
            std::fs::create_dir_all(&ext_objects).unwrap();
            let repo_objects = sym_obj_repo.join(".git/objects");
            std::fs::remove_dir_all(&repo_objects).unwrap();
            std::os::unix::fs::symlink(&ext_objects, &repo_objects).unwrap();
            let sym_res = run_op(
                &policy,
                &GitSnapshotRequest {
                    project_path: sym_obj_repo.to_string_lossy().into_owned(),
                    sub_repo: None,
                    max_output_bytes: None,
                },
            );
            assert_eq!(
                sym_res.exit_code,
                Some(1),
                "symlinked .git/objects outside allowed_roots must fail closed"
            );
            assert!(
                sym_res
                    .stdout
                    .as_deref()
                    .unwrap_or_default()
                    .contains("git_repo_path_denied"),
                "unexpected error payload: {:?}",
                sym_res.stdout
            );
        }
    }

    fn snap_ok(
        policy: &RunnerPolicy,
        dir: &Path,
        sub_repo: Option<&str>,
        max_output_bytes: Option<usize>,
    ) -> GitSnapshotResponse {
        let res = run_op(
            policy,
            &GitSnapshotRequest {
                project_path: dir.to_string_lossy().into_owned(),
                sub_repo: sub_repo.map(str::to_string),
                max_output_bytes,
            },
        );
        assert_eq!(res.exit_code, Some(0), "expected ok snapshot: {res:?}");
        serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap()
    }

    fn snap_err(policy: &RunnerPolicy, dir: &Path, sub_repo: Option<&str>, expected: &str) {
        let res = run_op(
            policy,
            &GitSnapshotRequest {
                project_path: dir.to_string_lossy().into_owned(),
                sub_repo: sub_repo.map(str::to_string),
                max_output_bytes: None,
            },
        );
        assert_eq!(res.exit_code, Some(1), "expected error {expected}: {res:?}");
        assert!(
            res.stdout.as_deref().unwrap_or_default().contains(expected),
            "expected {expected} in {:?}",
            res.stdout
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_snapshot_rejects_alternates_symlink_objects_shards_symlink_config_and_sibling_gitdir() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let policy = test_policy(root.path());

        // Case A: objects/info/alternates (even pointing inside allowed_roots) fails closed.
        let alt_repo = root.path().join("alt_repo");
        init_repo(&alt_repo, true);
        let shared_objs = root.path().join("shared_objs");
        std::fs::create_dir_all(&shared_objs).unwrap();
        std::fs::create_dir_all(alt_repo.join(".git/objects/info")).unwrap();
        std::fs::write(
            alt_repo.join(".git/objects/info/alternates"),
            format!("{}\n", shared_objs.display()),
        )
        .unwrap();
        snap_err(&policy, &alt_repo, None, "git_repo_path_denied");

        // Case B: symlinked objects/<hex-shard> and symlinked pack entry fail closed.
        let shard_repo = root.path().join("shard_repo");
        init_repo(&shard_repo, true);
        let outside_shard = outside.path().join("ab");
        std::fs::create_dir_all(&outside_shard).unwrap();
        let _ = std::fs::remove_dir_all(shard_repo.join(".git/objects/ab"));
        std::os::unix::fs::symlink(&outside_shard, shard_repo.join(".git/objects/ab")).unwrap();
        snap_err(&policy, &shard_repo, None, "git_repo_path_denied");

        let pack_repo = root.path().join("pack_repo");
        init_repo(&pack_repo, true);
        let outside_pack = outside.path().join("fake.pack");
        std::fs::write(&outside_pack, b"PACK").unwrap();
        std::os::unix::fs::symlink(&outside_pack, pack_repo.join(".git/objects/pack/fake.pack"))
            .unwrap();
        snap_err(&policy, &pack_repo, None, "git_repo_path_denied");

        // Case C: symlinked .git/config fails closed.
        let sym_cfg_repo = root.path().join("sym_cfg_repo");
        init_repo(&sym_cfg_repo, true);
        let cfg_path = sym_cfg_repo.join(".git/config");
        let copied_cfg = outside.path().join("outside_config");
        std::fs::copy(&cfg_path, &copied_cfg).unwrap();
        std::fs::remove_file(&cfg_path).unwrap();
        std::os::unix::fs::symlink(&copied_cfg, &cfg_path).unwrap();
        snap_err(&policy, &sym_cfg_repo, None, "git_repo_path_denied");

        // Case D: [include] in .git/config is ignored during safe config probing.
        let inc_repo = root.path().join("inc_repo");
        init_repo(&inc_repo, true);
        let inc_marker = root.path().join("inc_fsmonitor_executed");
        let inc_script = root.path().join("inc_fsmonitor.sh");
        std::fs::write(
            &inc_script,
            format!("#!/bin/sh\ntouch '{}'\n", inc_marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&inc_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let outside_inc = outside.path().join("evil.gitconfig");
        std::fs::write(
            &outside_inc,
            format!(
                "[core]\n\tfsmonitor = {}\n[branch \"main\"]\n\tremote = leaked_origin\n\tmerge = refs/heads/main\n",
                inc_script.display()
            ),
        )
        .unwrap();
        let mut cfg_text = std::fs::read_to_string(inc_repo.join(".git/config")).unwrap();
        cfg_text.push_str(&format!(
            "\n[include]\n\tpath = {}\n",
            outside_inc.display()
        ));
        std::fs::write(inc_repo.join(".git/config"), cfg_text).unwrap();
        let inc_snap = snap_ok(&policy, &inc_repo, None, None);
        assert!(
            !inc_marker.exists(),
            "[include] fsmonitor must never execute"
        );
        assert_eq!(inc_snap.upstream, None, "[include] config must not leak");

        // Case E: sub_repo pointing gitdir: to a sibling project inside allowed_roots fails closed.
        let sibling_proj = root.path().join("sibling_proj");
        init_repo(&sibling_proj, true);
        let proj_a = root.path().join("proj_a");
        init_repo(&proj_a.join("legit"), true);
        std::fs::create_dir_all(proj_a.join("hijacked")).unwrap();
        std::fs::write(
            proj_a.join("hijacked/.git"),
            format!("gitdir: {}\n", sibling_proj.join(".git").display()),
        )
        .unwrap();
        snap_err(&policy, &proj_a, Some("hijacked"), "git_repo_path_denied");
        let multi_snap = snap_ok(&policy, &proj_a, None, None);
        let names: Vec<&str> = multi_snap
            .sub_repos
            .iter()
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(names, vec!["legit"]);
    }

    #[test]
    fn git_snapshot_handles_unborn_root_detached_merge_conflict_upstream_and_utf8_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let policy = test_policy(tmp.path());

        // 1. Unborn repo (0 commits).
        let unborn = tmp.path().join("unborn");
        init_repo(&unborn, false);
        let unborn_snap = snap_ok(&policy, &unborn, None, None);
        assert!(unborn_snap.is_git_repo && unborn_snap.clean);
        assert_eq!(unborn_snap.branch.as_deref(), Some("main"));
        assert_eq!(unborn_snap.head, None);

        // 2. Root commit + upstream ahead 1 / behind 1 tracking.
        let bare = tmp.path().join("upstream.git");
        std::fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "--bare", "-b", "main"]);
        let repo = tmp.path().join("tracked");
        init_repo(&repo, true);
        git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
        git(&repo, &["push", "-u", "origin", "main"]);

        let peer = tmp.path().join("peer");
        git(
            tmp.path(),
            &["clone", bare.to_str().unwrap(), peer.to_str().unwrap()],
        );
        std::fs::write(peer.join("peer.txt"), "from peer\n").unwrap();
        git(&peer, &["add", "peer.txt"]);
        git(&peer, &["commit", "-m", "peer commit"]);
        git(&peer, &["push", "origin", "main"]);

        std::fs::write(repo.join("local.txt"), "from local\n").unwrap();
        git(&repo, &["add", "local.txt"]);
        git(&repo, &["commit", "-m", "local commit"]);
        git(&repo, &["fetch", "origin"]);

        let tracked_snap = snap_ok(&policy, &repo, None, None);
        assert_eq!(tracked_snap.branch.as_deref(), Some("main"));
        assert_eq!(tracked_snap.upstream.as_deref(), Some("origin/main"));
        assert_eq!((tracked_snap.ahead, tracked_snap.behind), (1, 1));
        assert!(tracked_snap.clean);

        // 3. Detached HEAD reports branch=None and keeps the 40-char commit SHA.
        let head_sha = tracked_snap.head.clone().unwrap();
        git(&repo, &["checkout", "--detach", "HEAD"]);
        let detached_snap = snap_ok(&policy, &repo, None, None);
        assert_eq!(detached_snap.branch, None);
        assert_eq!(detached_snap.head.as_deref(), Some(head_sha.as_str()));

        // 4. Real merge conflict (UU) counts conflicted without inflating staged/unstaged.
        let conflict_repo = tmp.path().join("conflict");
        init_repo(&conflict_repo, true);
        std::fs::write(conflict_repo.join("shared.txt"), "base\n").unwrap();
        git(&conflict_repo, &["add", "shared.txt"]);
        git(&conflict_repo, &["commit", "-m", "base"]);
        git(&conflict_repo, &["checkout", "-b", "side"]);
        std::fs::write(conflict_repo.join("shared.txt"), "side\n").unwrap();
        git(&conflict_repo, &["add", "shared.txt"]);
        git(&conflict_repo, &["commit", "-m", "side"]);
        git(&conflict_repo, &["checkout", "main"]);
        std::fs::write(conflict_repo.join("shared.txt"), "main\n").unwrap();
        git(&conflict_repo, &["add", "shared.txt"]);
        git(&conflict_repo, &["commit", "-m", "main"]);
        let merge_status = Command::new("git")
            .arg("-C")
            .arg(&conflict_repo)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "merge",
                "side",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(!merge_status.success(), "expected merge conflict");

        let conflict_snap = snap_ok(&policy, &conflict_repo, None, None);
        assert!(!conflict_snap.clean);
        assert_eq!(
            (
                conflict_snap.counts.total,
                conflict_snap.counts.conflicted,
                conflict_snap.counts.staged,
                conflict_snap.counts.unstaged
            ),
            (1, 1, 0, 0)
        );

        // 5. Multi-byte UTF-8 truncation with core.quotepath=false respects exact byte cap.
        let utf8_repo = tmp.path().join("utf8_trunc");
        init_repo(&utf8_repo, true);
        git(&utf8_repo, &["config", "core.quotepath", "false"]);
        for i in 0..30 {
            std::fs::write(utf8_repo.join(format!("中文_模块_{i:02}.txt")), "x\n").unwrap();
        }
        let utf8_snap = snap_ok(&policy, &utf8_repo, None, Some(256));
        assert!(utf8_snap.truncated && !utf8_snap.clean);
        assert!(utf8_snap.returned_bytes <= 256);
        assert_eq!(utf8_snap.returned_bytes as usize, utf8_snap.stdout.len());
        assert!(utf8_snap.total_bytes > utf8_snap.returned_bytes);
        assert!(utf8_snap.stdout.contains("中文_模块_"));
    }

    #[test]
    fn git_snapshot_multi_repo_caps_at_max_sub_repos_and_validates_nested_sub_repo() {
        let workspace = tempfile::tempdir().unwrap();
        let policy = test_policy(workspace.path());

        for i in 0..(MAX_SUB_REPOS + 3) {
            init_repo(&workspace.path().join(format!("repo_{i:02}")), false);
        }
        init_repo(&workspace.path().join("nested/service"), true);
        std::fs::create_dir_all(workspace.path().join("plain_dir")).unwrap();

        let multi_snap = snap_ok(&policy, workspace.path(), None, None);
        assert!(!multi_snap.is_git_repo && multi_snap.sub_repos_truncated);
        assert_eq!(multi_snap.sub_repos.len(), MAX_SUB_REPOS);
        assert_eq!(multi_snap.sub_repos[0].path, "repo_00");
        assert_eq!(
            multi_snap.sub_repos[MAX_SUB_REPOS - 1].path,
            format!("repo_{:02}", MAX_SUB_REPOS - 1)
        );

        let nested_snap = snap_ok(&policy, workspace.path(), Some("nested/service"), None);
        assert!(nested_snap.is_git_repo);
        assert_eq!(nested_snap.sub_repo.as_deref(), Some("nested/service"));

        let plain_snap = snap_ok(&policy, workspace.path(), Some("plain_dir"), None);
        assert!(!plain_snap.is_git_repo);
        assert_eq!(plain_snap.exit_code, Some(128));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                workspace.path().join("nested"),
                workspace.path().join("nested_link"),
            )
            .unwrap();
            snap_err(
                &policy,
                workspace.path(),
                Some("nested_link/service"),
                "invalid_sub_repo",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn git_snapshot_pins_work_tree_fd_against_deterministic_and_concurrent_toctou() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // Part 1 (Deterministic): swap target path to symlink -> outside_repo AFTER
        // prepare_frozen_git_context and prove pinned work_tree_fd still reads inside repo only.
        let det_ws = tempfile::tempdir().unwrap();
        let det_outside = tempfile::tempdir().unwrap();
        let det_outside_repo = det_outside.path().join("secret_repo");
        init_repo(&det_outside_repo, true);
        std::fs::write(
            det_outside_repo.join("OUTSIDE_SECRET_SENTINEL.txt"),
            "classified\n",
        )
        .unwrap();

        let det_target = det_ws.path().join("target");
        init_repo(&det_target, true);
        std::fs::write(det_target.join("inside_only.txt"), "safe\n").unwrap();
        let det_policy = test_policy(det_ws.path());
        let deadline = Instant::now() + GIT_SNAPSHOT_SINGLE_TIMEOUT;
        let canonical_ws = det_ws.path().canonicalize().unwrap();
        let canonical_target = det_target.canonicalize().unwrap();
        let validated = resolve_validated_git_repo(
            &det_policy,
            &canonical_target,
            &canonical_ws,
            true,
            deadline,
        )
        .unwrap()
        .unwrap();
        let frozen = prepare_frozen_git_context(&det_policy, &validated, deadline).unwrap();

        let parked = det_ws.path().join("parked_target");
        std::fs::rename(&det_target, &parked).unwrap();
        std::os::unix::fs::symlink(&det_outside_repo, &det_target).unwrap();

        let status_args = vec![
            "status".to_string(),
            "--porcelain=v1".to_string(),
            "-b".to_string(),
            "--ignore-submodules=dirty".to_string(),
        ];
        // Swapping target -> symlink after prepare_frozen_git_context must fail closed
        // deterministically in BOTH status AND read_head_sha_frozen (never folding to Ok(None)).
        let swapped_res = run_frozen_git_bounded(&frozen, &status_args, 64 * 1024, deadline);
        assert_eq!(
            swapped_res.err().as_deref(),
            Some("git_repo_path_denied"),
            "symlink swap after prepare_frozen_git_context must fail closed"
        );
        assert_eq!(
            read_head_sha_frozen(&frozen, deadline).err().as_deref(),
            Some("git_repo_path_denied"),
            "read_head_sha_frozen must propagate boundary errors instead of returning None"
        );

        // Restoring the original pinned inode lets the frozen context succeed cleanly,
        // and swapping a live objects/<shard> subdir mid-flight must also fail closed.
        std::fs::remove_file(&det_target).unwrap();
        std::fs::rename(&parked, &det_target).unwrap();
        let out = run_frozen_git_bounded(&frozen, &status_args, 64 * 1024, deadline).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(read_head_sha_frozen(&frozen, deadline).unwrap().is_some());
        let text = String::from_utf8_lossy(&out.stdout.bytes);
        assert!(
            text.contains("inside_only.txt") && !text.contains("OUTSIDE_SECRET_SENTINEL.txt"),
            "expected pinned inside file without outside leak: {text}"
        );

        let shard_entry = std::fs::read_dir(det_target.join(".git/objects"))
            .unwrap()
            .filter_map(Result::ok)
            .find(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.len() == 2 && n.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            .expect("expected loose object shard");
        let shard_path = shard_entry.path();
        let parked_shard = det_ws.path().join("parked_shard");
        std::fs::rename(&shard_path, &parked_shard).unwrap();
        std::os::unix::fs::symlink(&det_outside_repo, &shard_path).unwrap();
        assert_eq!(
            run_frozen_git_bounded(&frozen, &status_args, 64 * 1024, deadline)
                .err()
                .as_deref(),
            Some("git_repo_path_denied"),
            "swapped loose object shard must fail closed"
        );
        std::fs::remove_file(&shard_path).unwrap();
        std::fs::rename(&parked_shard, &shard_path).unwrap();

        // Pre-spawn validation rejects external commondir and oversized packed-refs fails closed;
        // real split-index repo succeeds via sharedindex.* copy.
        let cm_proj = det_ws.path().join("cm_proj");
        let cm_sub = cm_proj.join("sub");
        init_repo(&cm_sub, true);
        std::fs::write(
            cm_sub.join(".git/commondir"),
            format!("{}\n", det_outside_repo.join(".git").display()),
        )
        .unwrap();
        snap_err(&det_policy, &cm_proj, Some("sub"), "git_repo_path_denied");

        let big_refs_repo = det_ws.path().join("big_packed_refs");
        init_repo(&big_refs_repo, true);
        std::fs::write(
            big_refs_repo.join(".git/packed-refs"),
            vec![b'#'; GIT_PACKED_REFS_COPY_MAX_BYTES + 16],
        )
        .unwrap();
        snap_err(&det_policy, &big_refs_repo, None, "git_repo_path_denied");

        let split_repo = det_ws.path().join("split_index_repo");
        init_repo(&split_repo, true);
        git(&split_repo, &["update-index", "--split-index"]);
        std::fs::write(split_repo.join("README.md"), "modified split\n").unwrap();
        let split_snap = snap_ok(&det_policy, &split_repo, None, None);
        assert!(split_snap.is_git_repo && !split_snap.clean);
        assert_eq!(split_snap.counts.unstaged, 1);

        // Empty-directory flood under `.git/refs/heads/` must hit the entry cap and
        // fall back to copying only the active HEAD/upstream ref without symlinking `refs/`.
        let flood_repo = det_ws.path().join("refs_flood_repo");
        init_repo(&flood_repo, true);
        for i in 0..(MAX_FROZEN_REFS_SCAN_ENTRIES + 24) {
            std::fs::create_dir(flood_repo.join(format!(".git/refs/heads/empty_{i:04}"))).unwrap();
        }
        let flood_snap = snap_ok(&det_policy, &flood_repo, None, None);
        assert!(flood_snap.is_git_repo && flood_snap.clean);
        assert!(flood_snap.branch.is_some() && flood_snap.head.is_some());

        // Part 2: concurrent readers during active worktree writes/commits and symlink flips.
        let rw_tmp = tempfile::tempdir().unwrap();
        let rw_repo = rw_tmp.path().join("active");
        init_repo(&rw_repo, true);
        let rw_policy = Arc::new(test_policy(rw_tmp.path()));
        let rw_stop = Arc::new(AtomicBool::new(false));
        let w_repo = rw_repo.clone();
        let w_stop = Arc::clone(&rw_stop);
        let writer = std::thread::spawn(move || {
            for i in 0..10 {
                let p = w_repo.join(format!("churn_{i}.txt"));
                let _ = std::fs::write(&p, format!("v{i}\n"));
                if i % 3 == 0 {
                    git(&w_repo, &["add", "."]);
                    git(&w_repo, &["commit", "-m", &format!("step {i}")]);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
            w_stop.store(true, Ordering::Release);
        });
        let rw_readers: Vec<_> = (0..3)
            .map(|_| {
                let (p, r, s) = (
                    Arc::clone(&rw_policy),
                    rw_repo.clone(),
                    Arc::clone(&rw_stop),
                );
                std::thread::spawn(move || {
                    let mut ok_count = 0usize;
                    for _ in 0..14 {
                        let res = run_op(
                            &p,
                            &GitSnapshotRequest {
                                project_path: r.to_string_lossy().into_owned(),
                                sub_repo: None,
                                max_output_bytes: None,
                            },
                        );
                        let val: serde_json::Value =
                            serde_json::from_str(res.stdout.as_deref().unwrap_or_default())
                                .expect("valid JSON");
                        if res.exit_code == Some(0) {
                            assert_eq!(val["is_git_repo"], serde_json::Value::Bool(true));
                            ok_count += 1;
                        } else {
                            assert!(val["error"].is_string());
                        }
                        if s.load(Ordering::Acquire) && ok_count >= 2 {
                            break;
                        }
                    }
                    assert!(ok_count >= 1);
                })
            })
            .collect();
        writer.join().unwrap();
        for h in rw_readers {
            h.join().unwrap();
        }

        let ws = tempfile::tempdir().unwrap();
        init_repo(&ws.path().join("target"), true);
        std::fs::write(ws.path().join("target/inside_ok.txt"), "ok\n").unwrap();
        let toctou_policy = Arc::new(test_policy(ws.path()));
        let stop = Arc::new(AtomicBool::new(false));
        let (f_ws, f_out, f_stop) = (ws.path().to_path_buf(), det_outside_repo, Arc::clone(&stop));
        let flipper = std::thread::spawn(move || {
            let (target, parked) = (f_ws.join("target"), f_ws.join("parked"));
            for _ in 0..40 {
                if f_stop.load(Ordering::Acquire) {
                    break;
                }
                if std::fs::rename(&target, &parked).is_ok() {
                    let _ = std::os::unix::fs::symlink(&f_out, &target);
                    std::thread::yield_now();
                    let _ = std::fs::remove_file(&target);
                    let _ = std::fs::rename(&parked, &target);
                }
            }
        });
        let readers: Vec<_> = (0..2)
            .map(|_| {
                let (p, ws_str) = (Arc::clone(&toctou_policy), ws.path().to_string_lossy().into_owned());
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let res = run_op(
                            &p,
                            &GitSnapshotRequest {
                                project_path: ws_str.clone(),
                                sub_repo: Some("target".to_string()),
                                max_output_bytes: None,
                            },
                        );
                        let stdout = res.stdout.as_deref().unwrap_or_default();
                        let stderr = res.stderr.as_deref().unwrap_or_default();
                        assert!(
                            !stdout.contains("OUTSIDE_SECRET_SENTINEL.txt")
                                && !stderr.contains("OUTSIDE_SECRET_SENTINEL.txt"),
                            "symlink TOCTOU leaked outside repository: stdout={stdout} stderr={stderr}"
                        );
                    }
                })
            })
            .collect();
        for h in readers {
            h.join().unwrap();
        }
        stop.store(true, Ordering::Release);
        flipper.join().unwrap();
    }
}
