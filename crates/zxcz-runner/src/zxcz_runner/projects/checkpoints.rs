//! Native Runner-side structured remote Git checkpoint operations:
//! - `project_checkpoint_capture`
//! - `project_checkpoint_restore`
//! - `project_checkpoint_delete`
//!
//! Security & durability invariants:
//! - Runs directly on the Runner without requiring `allow_raw_shell = true`.
//! - Requires explicit `project_id`, `expected_registration_incarnation`, and
//!   `expected_root_fingerprint` bindings before any side effect.
//! - Pins the verified project root via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
//!   (`OwnedFd`) and verifies `.git` / `gitdir` / `common-dir` ownership.
//! - Builds an isolated temporary `SafeGitDir` with a clean `config` (never
//!   reading repo `.git/config` hooks/filters/fsmonitor) and writes
//!   `* -filter -diff -merge -text` into `$SAFE_GIT_DIR/info/attributes`
//!   (highest-precedence Git attributes override) so malicious `.gitattributes`
//!   cannot execute custom filter drivers.
//! - Releases the global project registry write lock before running slow Git I/O,
//!   enforces bounded timeouts/output caps on every Git subprocess, parses Git
//!   paths strictly via `-z` (NUL bytes), pre-checks scheduled deletions before
//!   conflict rejection, and streams restored blobs directly into `O_NOFOLLOW`
//!   temp files before atomic `renameat`.

use std::collections::HashSet;
use std::ffi::{CString, OsStr};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zxcz_core::runner_operation::RunnerProjectOperation;
use zxcz_runner_config::paths::path_is_within;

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
const CHECKPOINT_GIT_TIMEOUT: Duration = Duration::from_secs(30);
const CHECKPOINT_GIT_STDOUT_CAP: usize = 32 * 1024 * 1024;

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

fn validate_ref_segment(value: &str) -> Result<String, &'static str> {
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
        return Err("invalid_request");
    }
    Ok(trimmed.to_string())
}

struct VerifiedCheckpointProject {
    project_id: String,
    project_root: PathBuf,
    root_fd: OwnedFd,
    git_dir: PathBuf,
    git_dir_fd: OwnedFd,
    common_dir: PathBuf,
    common_dir_fd: OwnedFd,
    objects_dir: PathBuf,
    objects_dir_fd: OwnedFd,
    refs_fd: Option<OwnedFd>,
    reftable_fd: Option<OwnedFd>,
}

impl VerifiedCheckpointProject {
    /// Re-verify that `project_root`, `git_dir`, `common_dir`, `objects_dir`,
    /// `refs`, and (when present) `reftable` still point to the exact
    /// `(st_dev, st_ino)` inodes pinned at verification time.
    fn verify_dir_identities(&self) -> Result<(), &'static str> {
        let check_one = |path: &Path, fd: &OwnedFd| -> Result<(), &'static str> {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|_| "checkpoint_project_identity_changed")?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
                return Err("checkpoint_project_identity_changed");
            }
            #[allow(clippy::unnecessary_cast)]
            if (st.st_dev as u64) != meta.dev() || (st.st_ino as u64) != meta.ino() {
                return Err("checkpoint_project_identity_changed");
            }
            Ok(())
        };
        check_one(&self.project_root, &self.root_fd)?;
        check_one(&self.git_dir, &self.git_dir_fd)?;
        check_one(&self.common_dir, &self.common_dir_fd)?;
        check_one(&self.objects_dir, &self.objects_dir_fd)?;
        if let Some(ref rfd) = self.refs_fd {
            check_one(&self.common_dir.join("refs"), rfd)?;
        }
        if let Some(ref tfd) = self.reftable_fd {
            check_one(&self.common_dir.join("reftable"), tfd)?;
        }
        Ok(())
    }
}

/// Open a child directory directly beneath `parent_fd` via
/// `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
/// When `create_if_missing` is true and `ENOENT` is returned, creates the
/// directory safely with `mkdirat` and re-opens it with `O_NOFOLLOW`.
fn open_subdir_fd_nofollow(
    parent_fd: &OwnedFd,
    name: &str,
    create_if_missing: bool,
) -> Result<Option<OwnedFd>, &'static str> {
    let c_name = CString::new(name).map_err(|_| "checkpoint_git_failed")?;
    let mut fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOENT) if create_if_missing => {
                let mk = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0o755) };
                if mk != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                    return Err("checkpoint_git_failed");
                }
                fd = unsafe {
                    libc::openat(
                        parent_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err("git_dir_outside_project");
                }
            }
            Some(libc::ENOENT) => return Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => return Err("git_dir_outside_project"),
            _ => return Err("checkpoint_git_failed"),
        }
    }
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Open and read a regular (non-symlink) file directly beneath `dir_fd` via
/// `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)` so a malicious
/// FIFO/named pipe can never block before `fstat` enforces `S_ISREG`.
/// Returns `Ok(None)` on `ENOENT`, `Err("git_dir_outside_project")` on symlink
/// (`ELOOP`) or non-regular file (FIFO/socket/device/dir), and
/// `Ok(Some((bytes, mode_0777)))` on success.
fn read_regular_file_at_nofollow(
    dir_fd: &OwnedFd,
    name: &str,
) -> Result<Option<(Vec<u8>, u32)>, &'static str> {
    let c_name = CString::new(name).map_err(|_| "checkpoint_git_failed")?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) => Err("git_dir_outside_project"),
            _ => Err("checkpoint_git_failed"),
        };
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err("checkpoint_git_failed");
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err("git_dir_outside_project");
    }
    let mode = (st.st_mode & 0o777) as u32;
    let mut buf = Vec::new();
    const MAX_META_FILE_BYTES: u64 = 16 * 1024 * 1024;
    let mut limited = file.take(MAX_META_FILE_BYTES + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|_| "checkpoint_git_failed")?;
    if buf.len() as u64 > MAX_META_FILE_BYTES {
        return Err("checkpoint_git_failed");
    }
    Ok(Some((buf, mode)))
}

/// Bind a verified directory `OwnedFd` to `/proc/<runner_pid>/fd/<raw_fd>` on
/// Linux so child Git processes follow the parent's already-verified kernel
/// directory inode (zero TOCTOU while keeping `O_CLOEXEC` intact).
fn fd_bound_dir_path(fd: &OwnedFd, fallback: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let _ = fallback;
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            fd.as_raw_fd()
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        fallback.to_path_buf()
    }
}

/// RAII lock file for `<common_dir>/packed-refs.lock` anchored at
/// `common_dir_fd` via `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`.
struct PackedRefsLockGuard {
    common_dir_fd: OwnedFd,
    lock_file: Option<std::fs::File>,
    committed: bool,
}

impl PackedRefsLockGuard {
    fn acquire(common_dir_fd: &OwnedFd) -> Result<Self, &'static str> {
        let dup_dir = unsafe { libc::fcntl(common_dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_dir < 0 {
            return Err("checkpoint_git_failed");
        }
        let owned_dir = unsafe { OwnedFd::from_raw_fd(dup_dir) };
        let lock_name = CString::new("packed-refs.lock").map_err(|_| "checkpoint_git_failed")?;
        let lock_fd = unsafe {
            libc::openat(
                owned_dir.as_raw_fd(),
                lock_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if lock_fd < 0 {
            return Err("checkpoint_git_failed");
        }
        let lock_file = unsafe { std::fs::File::from_raw_fd(lock_fd) };
        Ok(Self {
            common_dir_fd: owned_dir,
            lock_file: Some(lock_file),
            committed: false,
        })
    }

    fn commit_bytes(&mut self, new_bytes: &[u8], mode: u32) -> Result<(), &'static str> {
        let Some(mut file) = self.lock_file.take() else {
            return Err("checkpoint_git_failed");
        };
        file.write_all(new_bytes)
            .map_err(|_| "checkpoint_git_failed")?;
        #[allow(clippy::unnecessary_cast)]
        if unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o777) as libc::mode_t) } != 0 {
            return Err("checkpoint_git_failed");
        }
        file.sync_all().map_err(|_| "checkpoint_git_failed")?;
        drop(file);
        let lock_name = CString::new("packed-refs.lock").map_err(|_| "checkpoint_git_failed")?;
        let target_name = CString::new("packed-refs").map_err(|_| "checkpoint_git_failed")?;
        let rc = unsafe {
            libc::renameat(
                self.common_dir_fd.as_raw_fd(),
                lock_name.as_ptr(),
                self.common_dir_fd.as_raw_fd(),
                target_name.as_ptr(),
            )
        };
        if rc != 0 {
            return Err("checkpoint_git_failed");
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for PackedRefsLockGuard {
    fn drop(&mut self) {
        let _ = self.lock_file.take();
        if !self.committed {
            if let Ok(lock_name) = CString::new("packed-refs.lock") {
                unsafe {
                    libc::unlinkat(self.common_dir_fd.as_raw_fd(), lock_name.as_ptr(), 0);
                }
            }
        }
    }
}

/// Publish a loose checkpoint ref directly beneath `refs_fd` (`zxcz/checkpoints/<project_id>/<turn_id>`)
/// via `mkdirat` + `openat(O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)` + `fsync` + `renameat`,
/// eliminating external mutable-path `git update-ref` on both Linux and macOS.
fn publish_loose_checkpoint_ref_nofollow(
    refs_fd: &OwnedFd,
    project_id: &str,
    turn_id: &str,
    commit_oid: &str,
) -> Result<(), &'static str> {
    let zxcz_fd =
        open_subdir_fd_nofollow(refs_fd, "zxcz", true)?.ok_or("checkpoint_capture_failed")?;
    let ckpt_fd = open_subdir_fd_nofollow(&zxcz_fd, "checkpoints", true)?
        .ok_or("checkpoint_capture_failed")?;
    let proj_fd =
        open_subdir_fd_nofollow(&ckpt_fd, project_id, true)?.ok_or("checkpoint_capture_failed")?;

    let lock_name =
        CString::new(format!("{turn_id}.lock")).map_err(|_| "checkpoint_capture_failed")?;
    let target_name = CString::new(turn_id).map_err(|_| "checkpoint_capture_failed")?;

    let lock_fd = unsafe {
        libc::openat(
            proj_fd.as_raw_fd(),
            lock_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if lock_fd < 0 {
        return Err("checkpoint_capture_failed");
    }
    let mut lock_file = unsafe { std::fs::File::from_raw_fd(lock_fd) };
    let payload = format!("{commit_oid}\n");
    if lock_file.write_all(payload.as_bytes()).is_err() || lock_file.sync_all().is_err() {
        drop(lock_file);
        unsafe {
            libc::unlinkat(proj_fd.as_raw_fd(), lock_name.as_ptr(), 0);
        }
        return Err("checkpoint_capture_failed");
    }
    drop(lock_file);
    let rc = unsafe {
        libc::renameat(
            proj_fd.as_raw_fd(),
            lock_name.as_ptr(),
            proj_fd.as_raw_fd(),
            target_name.as_ptr(),
        )
    };
    if rc != 0 {
        unsafe {
            libc::unlinkat(proj_fd.as_raw_fd(), lock_name.as_ptr(), 0);
        }
        return Err("checkpoint_capture_failed");
    }
    Ok(())
}

/// RAII per-ref lock (`<turn_id>.lock`) beneath `refs/zxcz/checkpoints/<project_id>`
/// so loose ref deletion cannot race with concurrent `capture_checkpoint`.
struct LooseRefLockGuard {
    proj_fd: OwnedFd,
    lock_name: CString,
    target_name: CString,
    has_loose: bool,
}

impl LooseRefLockGuard {
    fn acquire(refs_fd: &OwnedFd, project_id: &str, turn_id: &str) -> Result<Self, &'static str> {
        let zxcz_fd =
            open_subdir_fd_nofollow(refs_fd, "zxcz", true)?.ok_or("checkpoint_git_failed")?;
        let ckpt_fd = open_subdir_fd_nofollow(&zxcz_fd, "checkpoints", true)?
            .ok_or("checkpoint_git_failed")?;
        let proj_fd =
            open_subdir_fd_nofollow(&ckpt_fd, project_id, true)?.ok_or("checkpoint_git_failed")?;
        let lock_name =
            CString::new(format!("{turn_id}.lock")).map_err(|_| "checkpoint_git_failed")?;
        let target_name = CString::new(turn_id).map_err(|_| "checkpoint_git_failed")?;
        let fd = unsafe {
            libc::openat(
                proj_fd.as_raw_fd(),
                lock_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if fd < 0 {
            return Err("checkpoint_git_failed");
        }
        unsafe { libc::close(fd) };
        Ok(Self {
            proj_fd,
            lock_name,
            target_name,
            has_loose: false,
        })
    }

    fn verify_loose_matches(
        &mut self,
        turn_id: &str,
        expected_oid: &str,
    ) -> Result<bool, &'static str> {
        match read_regular_file_at_nofollow(&self.proj_fd, turn_id)? {
            Some((bytes, _)) => {
                if String::from_utf8_lossy(&bytes).trim() == expected_oid {
                    self.has_loose = true;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            None => {
                self.has_loose = false;
                Ok(true)
            }
        }
    }

    fn unlink_loose_if_present(&self) -> Result<bool, &'static str> {
        if !self.has_loose {
            return Ok(false);
        }
        let rc = unsafe { libc::unlinkat(self.proj_fd.as_raw_fd(), self.target_name.as_ptr(), 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            return Err("checkpoint_git_failed");
        }
        Ok(true)
    }
}

impl Drop for LooseRefLockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::unlinkat(self.proj_fd.as_raw_fd(), self.lock_name.as_ptr(), 0);
        }
    }
}

/// Remove ALL entries matching `ref_name` (regardless of shadowed older OID,
/// plus any immediately following `^<peeled_oid>` line) from raw `packed-refs`
/// bytes so deleting a loose ref never resurrects an older packed entry.
fn remove_ref_name_from_packed_refs(content: &[u8], ref_name: &str) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(content.len());
    let mut removed = false;
    let mut skip_peeled = false;
    for line in content.split_inclusive(|&b| b == b'\n') {
        if skip_peeled && line.starts_with(b"^") {
            skip_peeled = false;
            continue;
        }
        skip_peeled = false;
        let trimmed = std::str::from_utf8(line).ok().map(str::trim_end);
        if let Some(text) = trimmed {
            if let Some((_oid, name)) = text.split_once(' ') {
                if name == ref_name {
                    removed = true;
                    skip_peeled = true;
                    continue;
                }
            }
        }
        out.extend_from_slice(line);
    }
    (out, removed)
}

fn packed_refs_contains_exact(content: &[u8], ref_name: &str, expected_oid: &str) -> bool {
    for line in content.split_inclusive(|&b| b == b'\n') {
        if let Some(text) = std::str::from_utf8(line).ok().map(str::trim_end) {
            if let Some((oid, name)) = text.split_once(' ') {
                if oid == expected_oid && name == ref_name {
                    return true;
                }
            }
        }
    }
    false
}

/// Maximum non-NUL byte length of a `120000` symlink target passed to
/// `symlinkat(2)` (`PATH_MAX - 1`, i.e. 4095 on Linux and 1023 on macOS,
/// leaving room for the trailing NUL terminator).
const MAX_SYMLINK_TARGET_BYTES: u64 = (libc::PATH_MAX as u64).saturating_sub(1);

/// Pre-check ALL `A`/`M`/`T` target blob OIDs (BOTH regular files AND `120000`
/// symlinks) via a single isolated `git cat-file --batch-check` call BEFORE any
/// Pass 1 deletions or disk writes occur. Also eagerly loads and validates all
/// `120000` symlink targets (non-empty, `<= 4096` bytes, no interior NUL) so
/// Pass 2 can `symlinkat` directly without mid-restore failures.
fn verify_restore_target_blobs_bounded(
    safe: &SafeGitDir,
    entries: &[RawDiffEntry],
    max_blob_bytes: u64,
) -> Result<std::collections::HashMap<String, CString>, &'static str> {
    let mut oids_input = Vec::new();
    let mut checked_modes: Vec<(&str, &str)> = Vec::new();
    for entry in entries {
        if matches!(entry.status, b'A' | b'M' | b'T') {
            oids_input.extend_from_slice(entry.dst_oid.as_bytes());
            oids_input.push(b'\n');
            checked_modes.push((entry.dst_mode.as_str(), entry.dst_oid.as_str()));
        }
    }
    if checked_modes.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let out = run_git_bytes_bounded(
        &safe.work_tree,
        &safe.base_envs(),
        &[
            OsStr::new("cat-file"),
            OsStr::new("--batch-check=%(objecttype) %(objectsize)"),
        ],
        Some(&oids_input),
    )?;
    let text = String::from_utf8(out).map_err(|_| "checkpoint_restore_failed")?;
    let mut seen = 0usize;
    let mut symlink_oids: Vec<&str> = Vec::new();
    for (line, &(mode, oid)) in text.lines().zip(checked_modes.iter()) {
        let mut parts = line.split_whitespace();
        let (Some(obj_type), Some(size_str)) = (parts.next(), parts.next()) else {
            return Err("checkpoint_restore_failed");
        };
        if obj_type != "blob" {
            return Err("checkpoint_restore_failed");
        }
        let size = size_str
            .parse::<u64>()
            .map_err(|_| "checkpoint_restore_failed")?;
        if mode == "120000" {
            if size == 0 || size > MAX_SYMLINK_TARGET_BYTES {
                return Err("restore_invalid_path");
            }
            symlink_oids.push(oid);
        } else if size > max_blob_bytes {
            return Err("checkpoint_blob_too_large");
        }
        seen += 1;
    }
    if seen != checked_modes.len() {
        return Err("checkpoint_restore_failed");
    }

    let mut symlink_targets = std::collections::HashMap::new();
    for oid in symlink_oids {
        if symlink_targets.contains_key(oid) {
            continue;
        }
        let blob_bytes = run_git_bytes_bounded(
            &safe.work_tree,
            &safe.base_envs(),
            &[OsStr::new("cat-file"), OsStr::new("blob"), OsStr::new(oid)],
            None,
        )?;
        if blob_bytes.is_empty() || blob_bytes.len() as u64 > MAX_SYMLINK_TARGET_BYTES {
            return Err("restore_invalid_path");
        }
        let c_target = CString::new(blob_bytes).map_err(|_| "restore_invalid_path")?;
        symlink_targets.insert(oid.to_string(), c_target);
    }
    Ok(symlink_targets)
}

/// Isolated temporary `GIT_DIR` with a clean minimal `config` and highest-
/// precedence `info/attributes` (`* -filter -diff -merge -text`) so Git never
/// reads repository-configured filters, hooks, or fsmonitor commands.
///
/// When `scratch_objects` is enabled (used by `restore_checkpoint`), Git writes
/// any temporary index/tree blobs exclusively into a throwaway `TempDir`
/// (`GIT_OBJECT_DIRECTORY`) while reading existing objects via
/// `GIT_ALTERNATE_OBJECT_DIRECTORIES`, guaranteeing zero writes to the real
/// repository object database during restore pre-check.
struct SafeGitDir {
    _tempdir: tempfile::TempDir,
    git_dir: PathBuf,
    work_tree: PathBuf,
    objects_dir: PathBuf,
    scratch_objects_dir: Option<PathBuf>,
}

impl SafeGitDir {
    fn create(verified: &VerifiedCheckpointProject) -> Result<Self, &'static str> {
        Self::create_inner(verified, false)
    }

    fn create_read_only_objects(
        verified: &VerifiedCheckpointProject,
    ) -> Result<Self, &'static str> {
        Self::create_inner(verified, true)
    }

    fn create_inner(
        verified: &VerifiedCheckpointProject,
        scratch_objects: bool,
    ) -> Result<Self, &'static str> {
        let tempdir = tempfile::Builder::new()
            .prefix("zxcz-ckpt-gitdir-")
            .tempdir()
            .map_err(|_| "checkpoint_git_failed")?;
        let safe_gd = tempdir.path().to_path_buf();

        // Read only safe format extensions from `common_dir_fd/config` via
        // `openat(O_NOFOLLOW)` (never opening string paths) and parse via a
        // short-lived private copy with `--no-includes`.
        let (obj_fmt, ref_st) = if let Some((cfg_bytes, _)) =
            read_regular_file_at_nofollow(&verified.common_dir_fd, "config")?
        {
            let probe_cfg = safe_gd.join("config.probe");
            std::fs::write(&probe_cfg, &cfg_bytes).map_err(|_| "checkpoint_git_failed")?;
            let probe_str = probe_cfg.to_str().ok_or("checkpoint_git_failed")?;
            let obj = run_git_text_bounded(
                &verified.project_root,
                &[],
                &[
                    "config",
                    "--file",
                    probe_str,
                    "--no-includes",
                    "--get",
                    "extensions.objectformat",
                ],
            )
            .ok();
            let refs = run_git_text_bounded(
                &verified.project_root,
                &[],
                &[
                    "config",
                    "--file",
                    probe_str,
                    "--no-includes",
                    "--get",
                    "extensions.refstorage",
                ],
            )
            .ok();
            let _ = std::fs::remove_file(&probe_cfg);
            (obj, refs)
        } else {
            (None, None)
        };

        let mut cfg_text = String::from("[core]\n");
        let has_ext = matches!(obj_fmt.as_deref(), Some("sha1" | "sha256"))
            || matches!(ref_st.as_deref(), Some("files" | "reftable"));
        if has_ext {
            cfg_text.push_str("\trepositoryformatversion = 1\n[extensions]\n");
            if let Some(fmt @ ("sha1" | "sha256")) = obj_fmt.as_deref() {
                cfg_text.push_str(&format!("\tobjectformat = {fmt}\n"));
            }
            if let Some(st @ ("files" | "reftable")) = ref_st.as_deref() {
                cfg_text.push_str(&format!("\trefstorage = {st}\n"));
            }
        } else {
            cfg_text.push_str("\trepositoryformatversion = 0\n");
        }
        std::fs::write(safe_gd.join("config"), cfg_text).map_err(|_| "checkpoint_git_failed")?;

        // Read HEAD directly from verified `git_dir_fd` via `openat(O_NOFOLLOW)`.
        let Some((head_bytes, _)) = read_regular_file_at_nofollow(&verified.git_dir_fd, "HEAD")?
        else {
            return Err("git_dir_outside_project");
        };
        std::fs::write(safe_gd.join("HEAD"), &head_bytes).map_err(|_| "checkpoint_git_failed")?;

        // Symlink refs / reftable directly to their independently pinned FDs
        // (`/proc/<runner_pid>/fd/<refs_fd>` on Linux, verified path on non-Linux).
        if let Some(ref rfd) = verified.refs_fd {
            std::os::unix::fs::symlink(
                fd_bound_dir_path(rfd, &verified.common_dir.join("refs")),
                safe_gd.join("refs"),
            )
            .map_err(|_| "checkpoint_git_failed")?;
        } else if verified.reftable_fd.is_none() {
            // Create an empty `refs` directory INSIDE the temporary `safe_gd`
            // ONLY (never mutating the real repo) so Git recognizes `safe_gd`
            // as a valid repository for read-only lookups against `packed-refs`.
            std::fs::create_dir(safe_gd.join("refs")).map_err(|_| "checkpoint_git_failed")?;
        }
        if let Some(ref tfd) = verified.reftable_fd {
            std::os::unix::fs::symlink(
                fd_bound_dir_path(tfd, &verified.common_dir.join("reftable")),
                safe_gd.join("reftable"),
            )
            .map_err(|_| "checkpoint_git_failed")?;
        }
        for name in ["packed-refs", "shallow"] {
            if let Some((bytes, _)) = read_regular_file_at_nofollow(&verified.common_dir_fd, name)?
            {
                std::fs::write(safe_gd.join(name), &bytes).map_err(|_| "checkpoint_git_failed")?;
            }
        }

        // Write info/exclude (read via O_NOFOLLOW from common_dir_fd/info) AND
        // highest-precedence info/attributes disabling all custom filters/encodings.
        let info_dir = safe_gd.join("info");
        std::fs::create_dir_all(&info_dir).map_err(|_| "checkpoint_git_failed")?;
        if let Ok(c_info) = CString::new("info") {
            let info_fd = unsafe {
                libc::openat(
                    verified.common_dir_fd.as_raw_fd(),
                    c_info.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if info_fd >= 0 {
                let owned_info = unsafe { OwnedFd::from_raw_fd(info_fd) };
                if let Ok(Some((exclude_bytes, _))) =
                    read_regular_file_at_nofollow(&owned_info, "exclude")
                {
                    let _ = std::fs::write(info_dir.join("exclude"), &exclude_bytes);
                }
            }
        }
        std::fs::write(
            info_dir.join("attributes"),
            "* -filter -diff -merge -text -working-tree-encoding\n",
        )
        .map_err(|_| "checkpoint_git_failed")?;

        let real_objects_dir = fd_bound_dir_path(&verified.objects_dir_fd, &verified.objects_dir);
        let scratch_objects_dir = if scratch_objects {
            // On Unix, `GIT_ALTERNATE_OBJECT_DIRECTORIES` is colon-delimited;
            // fail closed if the real objects path contains `:` so we never
            // mis-split or fall back to mutating the real object store.
            if real_objects_dir.as_os_str().as_bytes().contains(&b':') {
                return Err("checkpoint_git_failed");
            }
            let scratch = safe_gd.join("scratch-objects");
            std::fs::create_dir(&scratch).map_err(|_| "checkpoint_git_failed")?;
            Some(scratch)
        } else {
            None
        };

        Ok(Self {
            _tempdir: tempdir,
            git_dir: safe_gd,
            work_tree: fd_bound_dir_path(&verified.root_fd, &verified.project_root),
            objects_dir: real_objects_dir,
            scratch_objects_dir,
        })
    }

    fn base_envs(&self) -> Vec<(&'static str, &OsStr)> {
        if let Some(ref scratch) = self.scratch_objects_dir {
            vec![
                ("GIT_DIR", self.git_dir.as_os_str()),
                ("GIT_WORK_TREE", self.work_tree.as_os_str()),
                ("GIT_OBJECT_DIRECTORY", scratch.as_os_str()),
                (
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                    self.objects_dir.as_os_str(),
                ),
            ]
        } else {
            vec![
                ("GIT_DIR", self.git_dir.as_os_str()),
                ("GIT_WORK_TREE", self.work_tree.as_os_str()),
                ("GIT_OBJECT_DIRECTORY", self.objects_dir.as_os_str()),
            ]
        }
    }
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
        .stderr(Stdio::null());
    cmd
}

/// Run a bounded Git command in its own private process group (`ManagedChild`)
/// with a SINGLE unified deadline covering stdin writing, stdout reading, and
/// child exit. On timeout, terminates the entire process group (`-pgid`) and
/// uses bounded channel `recv_timeout` so inherited pipe FDs can never hang
/// the Runner.
fn run_git_bytes_bounded(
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
    let mut child = zxcz_process::ManagedChild::spawn_with_options(
        &mut cmd,
        crate::zxcz_runner::host_privacy::stage2_spawn_options(),
    )
    .map_err(|_| "checkpoint_git_failed")?;
    let deadline = Instant::now() + CHECKPOINT_GIT_TIMEOUT;

    let writer_rx = if let Some(input) = stdin_bytes {
        let mut stdin = child
            .child_mut()
            .stdin
            .take()
            .ok_or("checkpoint_git_failed")?;
        let owned_input = input.to_vec();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let res = stdin
                .write_all(&owned_input)
                .map_err(|_| "checkpoint_git_failed");
            let _ = tx.send(res);
        });
        Some(rx)
    } else {
        None
    };

    let stdout_pipe = child
        .child_mut()
        .stdout
        .take()
        .ok_or("checkpoint_git_failed")?;
    let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout_pipe.take((CHECKPOINT_GIT_STDOUT_CAP as u64) + 1);
        let res = match limited.read_to_end(&mut buf) {
            Ok(_) if buf.len() > CHECKPOINT_GIT_STDOUT_CAP => {
                Err("checkpoint_git_output_too_large")
            }
            Ok(_) => Ok(buf),
            Err(_) => Err("checkpoint_git_failed"),
        };
        let _ = stdout_tx.send(res);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.terminate_tree();
                    let _ = child.wait_tree_exit(Duration::from_millis(500));
                    let _ = child.try_wait();
                    return Err("checkpoint_git_timeout");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.terminate_tree();
                let _ = child.wait_tree_exit(Duration::from_millis(500));
                return Err("checkpoint_git_failed");
            }
        }
    };
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(200));
    if let Some(rx) = writer_rx {
        rx.recv_timeout(remaining)
            .map_err(|_| "checkpoint_git_timeout")??;
    }
    let stdout = stdout_rx
        .recv_timeout(remaining)
        .map_err(|_| "checkpoint_git_timeout")??;
    if !status.success() {
        return Err("checkpoint_git_failed");
    }
    Ok(stdout)
}

fn run_git_text_bounded(
    work_tree: &Path,
    extra_envs: &[(&str, &OsStr)],
    args: &[&str],
) -> Result<String, &'static str> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let bytes = run_git_bytes_bounded(work_tree, extra_envs, &os_args, None)?;
    String::from_utf8(bytes)
        .map(|s| s.trim().to_string())
        .map_err(|_| "checkpoint_git_failed")
}

/// Stream a Git blob directly from `git cat-file blob <oid>` into `dest_file`
/// in its own private process group (`ManagedChild`) under a SINGLE unified
/// deadline covering both streaming I/O and child exit, with a bounded size cap.
fn stream_git_blob_to_file(
    safe: &SafeGitDir,
    oid: &str,
    dest_file: &mut std::fs::File,
) -> Result<(), &'static str> {
    let mut cmd = safe_git_command(&safe.work_tree);
    for (k, v) in safe.base_envs() {
        cmd.env(k, v);
    }
    cmd.args(["cat-file", "blob", oid]);
    let mut child = zxcz_process::ManagedChild::spawn_with_options(
        &mut cmd,
        crate::zxcz_runner::host_privacy::stage2_spawn_options(),
    )
    .map_err(|_| "checkpoint_git_failed")?;
    let deadline = Instant::now() + CHECKPOINT_GIT_TIMEOUT;

    let stdout = child
        .child_mut()
        .stdout
        .take()
        .ok_or("checkpoint_git_failed")?;
    let mut dest_clone = dest_file.try_clone().map_err(|_| {
        let _ = child.terminate_tree();
        let _ = child.wait_tree_exit(Duration::from_millis(500));
        "checkpoint_restore_failed"
    })?;
    let (copy_tx, copy_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut limited = stdout.take(MAX_ALLOWED_NEW_FILE_SIZE_BYTES + 1);
        let res =
            std::io::copy(&mut limited, &mut dest_clone).map_err(|_| "checkpoint_restore_failed");
        let _ = copy_tx.send(res);
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.terminate_tree();
                    let _ = child.wait_tree_exit(Duration::from_millis(500));
                    let _ = child.try_wait();
                    return Err("checkpoint_git_timeout");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.terminate_tree();
                let _ = child.wait_tree_exit(Duration::from_millis(500));
                return Err("checkpoint_git_failed");
            }
        }
    };
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(200));
    let copied = copy_rx
        .recv_timeout(remaining)
        .map_err(|_| "checkpoint_git_timeout")??;
    if copied > MAX_ALLOWED_NEW_FILE_SIZE_BYTES {
        return Err("checkpoint_blob_too_large");
    }
    if !status.success() {
        return Err("checkpoint_git_failed");
    }
    Ok(())
}

fn open_root_dir_fd_nofollow(root: &Path) -> Result<OwnedFd, &'static str> {
    let c_root = CString::new(root.as_os_str().as_bytes()).map_err(|_| "invalid_request")?;
    let fd = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err("project_path_not_found");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Verify project registration, mandatory identity bindings (project ID +
/// incarnation + root fingerprint), pin `root_fd` (`O_NOFOLLOW | O_DIRECTORY`),
/// and verify `.git` / `gitdir` / `common-dir` ownership. Releases the global
/// project registry lock immediately after reading the TOML.
fn verify_checkpoint_project(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    payload: &serde_json::Map<String, serde_json::Value>,
    create_missing_refs: bool,
) -> Result<VerifiedCheckpointProject, &'static str> {
    let project_id = payload
        .get("project_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| validate_project_op_id(id).is_ok())
        .ok_or("invalid_request")?;

    // Mandatory identity bindings: reject requests missing incarnation or root fingerprint.
    let expected_incarnation = payload
        .get("expected_registration_incarnation")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or("invalid_request")?;
    let expected_fingerprint = payload
        .get("expected_root_fingerprint")
        .and_then(serde_json::Value::as_str)
        .filter(|s| valid_project_root_fingerprint(s))
        .ok_or("invalid_request")?;

    // Hold global registry lock ONLY while reading the project TOML (microseconds).
    let project: RunnerProjectFile = {
        let _guard = lock_project_registry_write();
        let config_path = lifecycle_config_path(project_registry_dir, project_id)
            .map_err(|_| "invalid_request")?;
        let content = std::fs::read_to_string(&config_path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                "project_not_found"
            } else {
                "project_registry_read_failed"
            }
        })?;
        parse_runner_project_toml(&content).map_err(|_| "project_registry_read_failed")?
    };

    if project.disabled {
        return Err("project_disabled");
    }
    if project.registration_incarnation.as_deref() != Some(expected_incarnation) {
        return Err("checkpoint_project_identity_changed");
    }

    let project_root =
        canonicalize_existing(Path::new(&project.path)).map_err(|_| "project_path_not_found")?;
    if validate_windows_project_root(&project_root).is_err()
        || validate_project_path_policy(policy, &project_root).is_err()
    {
        return Err("path_outside_allowed_roots");
    }
    if project_root_fingerprint(&project_root) != expected_fingerprint {
        return Err("checkpoint_project_identity_changed");
    }

    // Pin the verified project root via O_NOFOLLOW | O_DIRECTORY and verify
    // (st_dev, st_ino) against the canonical path (cross-platform cast for macOS i32 st_dev).
    let root_fd = open_root_dir_fd_nofollow(&project_root)?;
    let path_meta =
        std::fs::symlink_metadata(&project_root).map_err(|_| "project_path_not_found")?;
    let mut fd_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(root_fd.as_raw_fd(), &mut fd_stat) } != 0 {
        return Err("project_path_not_found");
    }
    #[allow(clippy::unnecessary_cast)]
    if (fd_stat.st_dev as u64) != path_meta.dev() || (fd_stat.st_ino as u64) != path_meta.ino() {
        return Err("checkpoint_project_identity_changed");
    }

    // Resolve and strictly verify `.git`, `gitdir`, `common-dir`, and `objects`.
    let dot_git = project_root.join(".git");
    let dot_git_meta =
        std::fs::symlink_metadata(&dot_git).map_err(|_| "git_dir_outside_project")?;
    if dot_git_meta.file_type().is_symlink() {
        return Err("git_dir_outside_project");
    }

    let (git_dir, common_dir) = if project.managed_worktree {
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

        // Parse `.git` pointer file directly via `openat(O_NOFOLLOW | O_NONBLOCK)` + `S_ISREG`.
        let Some((ptr_bytes, _)) = read_regular_file_at_nofollow(&root_fd, ".git")? else {
            return Err("git_dir_outside_project");
        };
        let ptr_text = String::from_utf8(ptr_bytes).map_err(|_| "git_dir_outside_project")?;
        let raw_target = ptr_text
            .trim()
            .strip_prefix("gitdir:")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("git_dir_outside_project")?;
        let target_path = if Path::new(raw_target).is_absolute() {
            PathBuf::from(raw_target)
        } else {
            project_root.join(raw_target)
        };
        let resolved_gd =
            canonicalize_existing(&target_path).map_err(|_| "git_dir_outside_project")?;
        if !path_is_within(&resolved_gd, &expected_common.join("worktrees")) {
            return Err("git_dir_outside_project");
        }
        // Verify reciprocal linked-worktree pointers via `openat(O_NOFOLLOW | O_NONBLOCK)`:
        // 1) `<gitdir>/gitdir` must resolve back to THIS worktree's `.git`
        // 2) `<gitdir>/commondir` must resolve to `expected_common`
        let resolved_gd_fd = open_root_dir_fd_nofollow(&resolved_gd)?;
        let Some((back_ptr_bytes, _)) = read_regular_file_at_nofollow(&resolved_gd_fd, "gitdir")?
        else {
            return Err("git_dir_outside_project");
        };
        let back_ptr_raw =
            String::from_utf8(back_ptr_bytes).map_err(|_| "git_dir_outside_project")?;
        let back_ptr_trimmed = back_ptr_raw.trim();
        let back_ptr_target = if Path::new(back_ptr_trimmed).is_absolute() {
            PathBuf::from(back_ptr_trimmed)
        } else {
            resolved_gd.join(back_ptr_trimmed)
        };
        let resolved_back_ptr =
            canonicalize_existing(&back_ptr_target).map_err(|_| "git_dir_outside_project")?;
        let canonical_dot_git =
            canonicalize_existing(&dot_git).map_err(|_| "git_dir_outside_project")?;
        if resolved_back_ptr != canonical_dot_git {
            return Err("git_dir_outside_project");
        }
        let Some((common_ptr_bytes, _)) =
            read_regular_file_at_nofollow(&resolved_gd_fd, "commondir")?
        else {
            return Err("git_dir_outside_project");
        };
        let common_ptr_raw =
            String::from_utf8(common_ptr_bytes).map_err(|_| "git_dir_outside_project")?;
        let common_ptr_trimmed = common_ptr_raw.trim();
        let common_ptr_target = if Path::new(common_ptr_trimmed).is_absolute() {
            PathBuf::from(common_ptr_trimmed)
        } else {
            resolved_gd.join(common_ptr_trimmed)
        };
        let resolved_common_ptr =
            canonicalize_existing(&common_ptr_target).map_err(|_| "git_dir_outside_project")?;
        if resolved_common_ptr != expected_common {
            return Err("git_dir_outside_project");
        }
        (resolved_gd, expected_common)
    } else {
        if !dot_git_meta.is_dir() {
            return Err("git_dir_outside_project");
        }
        let expected_git =
            canonicalize_existing(&dot_git).map_err(|_| "git_dir_outside_project")?;
        (expected_git.clone(), expected_git)
    };

    let git_dir_fd = open_root_dir_fd_nofollow(&git_dir)?;
    let gd_meta = std::fs::symlink_metadata(&git_dir).map_err(|_| "git_dir_outside_project")?;
    let mut gd_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(git_dir_fd.as_raw_fd(), &mut gd_stat) } != 0 {
        return Err("git_dir_outside_project");
    }
    #[allow(clippy::unnecessary_cast)]
    if (gd_stat.st_dev as u64) != gd_meta.dev() || (gd_stat.st_ino as u64) != gd_meta.ino() {
        return Err("git_dir_outside_project");
    }

    let common_dir_fd = open_root_dir_fd_nofollow(&common_dir)?;
    let common_meta =
        std::fs::symlink_metadata(&common_dir).map_err(|_| "git_dir_outside_project")?;
    let mut common_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(common_dir_fd.as_raw_fd(), &mut common_stat) } != 0 {
        return Err("git_dir_outside_project");
    }
    #[allow(clippy::unnecessary_cast)]
    if (common_stat.st_dev as u64) != common_meta.dev()
        || (common_stat.st_ino as u64) != common_meta.ino()
    {
        return Err("git_dir_outside_project");
    }

    let objects_dir = common_dir.join("objects");
    let obj_meta =
        std::fs::symlink_metadata(&objects_dir).map_err(|_| "git_dir_outside_project")?;
    if obj_meta.file_type().is_symlink() || !obj_meta.is_dir() {
        return Err("git_dir_outside_project");
    }
    let objects_dir_fd = open_root_dir_fd_nofollow(&objects_dir)?;
    let mut obj_stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(objects_dir_fd.as_raw_fd(), &mut obj_stat) } != 0 {
        return Err("git_dir_outside_project");
    }
    #[allow(clippy::unnecessary_cast)]
    if (obj_stat.st_dev as u64) != obj_meta.dev() || (obj_stat.st_ino as u64) != obj_meta.ino() {
        return Err("git_dir_outside_project");
    }
    let alternates = objects_dir.join("info").join("alternates");
    if std::fs::symlink_metadata(&alternates).is_ok() {
        return Err("git_dir_outside_project");
    }

    let reftable_fd = open_subdir_fd_nofollow(&common_dir_fd, "reftable", false)?;
    let refs_fd = open_subdir_fd_nofollow(
        &common_dir_fd,
        "refs",
        create_missing_refs && reftable_fd.is_none(),
    )?;

    let verified = VerifiedCheckpointProject {
        project_id: project_id.to_string(),
        project_root,
        root_fd,
        git_dir,
        git_dir_fd,
        common_dir,
        common_dir_fd,
        objects_dir,
        objects_dir_fd,
        refs_fd,
        reftable_fd,
    };
    verified.verify_dir_identities()?;
    Ok(verified)
}

/// Snapshot non-ignored workspace state into a temporary index using `SafeGitDir`
/// (clean config + `* -filter -diff -merge -text` attributes), skipping untracked
/// regular files larger than `max_bytes`. Returns `(tree_oid, skipped_count)`.
fn build_filtered_workspace_tree(
    verified: &VerifiedCheckpointProject,
    safe: &SafeGitDir,
    max_bytes: u64,
) -> Result<(String, u64), &'static str> {
    let tmp_dir = tempfile::Builder::new()
        .prefix("zxcz-ckpt-idx-")
        .tempdir()
        .map_err(|_| "checkpoint_git_failed")?;
    let tmp_index = tmp_dir.path().join("index");

    let base = safe.base_envs();
    let mut envs = base.clone();
    envs.push(("GIT_INDEX_FILE", tmp_index.as_os_str()));

    let head =
        run_git_text_bounded(&safe.work_tree, &base, &["rev-parse", "--verify", "HEAD"]).ok();
    if let Some(ref head_sha) = head {
        run_git_text_bounded(&safe.work_tree, &envs, &["read-tree", head_sha.as_str()])?;
    } else {
        run_git_text_bounded(&safe.work_tree, &envs, &["read-tree", "--empty"])?;
    }

    // Stage tracked modifications & deletions inside the safe frozen GIT_DIR.
    run_git_text_bounded(&safe.work_tree, &envs, &["add", "-u", "--", "."])?;

    // Enumerate untracked non-ignored files strictly with `-z` (NUL-delimited raw bytes).
    let untracked_raw = run_git_bytes_bounded(
        &safe.work_tree,
        &envs,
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
        let Ok((parents, leaf)) = split_rel_path_components(raw_rel) else {
            continue;
        };
        let Ok(Some(parent_fd)) =
            walk_parent_dirs_nofollow(&verified.root_fd, &parents, false, None)
        else {
            continue;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            continue;
        }
        let file_type = st.st_mode & libc::S_IFMT;
        if file_type == libc::S_IFLNK {
            to_add_nul.extend_from_slice(raw_rel);
            to_add_nul.push(0);
        } else if file_type == libc::S_IFREG {
            if (st.st_size as u64) > max_bytes {
                skipped_count += 1;
            } else {
                to_add_nul.extend_from_slice(raw_rel);
                to_add_nul.push(0);
            }
        }
    }

    if !to_add_nul.is_empty() {
        run_git_bytes_bounded(
            &safe.work_tree,
            &envs,
            &[
                OsStr::new("update-index"),
                OsStr::new("--add"),
                OsStr::new("-z"),
                OsStr::new("--stdin"),
            ],
            Some(&to_add_nul),
        )?;
    }

    let tree_oid = run_git_text_bounded(&safe.work_tree, &envs, &["write-tree"])?;
    if !valid_git_object_id(&tree_oid) {
        return Err("checkpoint_git_failed");
    }
    // Verify every blob in the captured tree (including tracked files) obeys
    // `MAX_ALLOWED_NEW_FILE_SIZE_BYTES` so every captured checkpoint is
    // guaranteed restorable without mid-restore blob-size failure.
    let ls_tree = run_git_bytes_bounded(
        &safe.work_tree,
        &base,
        &[
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("-l"),
            OsStr::new("-z"),
            OsStr::new(&tree_oid),
        ],
        None,
    )?;
    for record in ls_tree.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            return Err("checkpoint_git_failed");
        };
        let header =
            std::str::from_utf8(&record[..tab_pos]).map_err(|_| "checkpoint_git_failed")?;
        let mut fields = header.split_whitespace();
        let (_mode, Some(obj_type), _oid, Some(size_str)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err("checkpoint_git_failed");
        };
        if obj_type == "blob" {
            let size = size_str
                .parse::<u64>()
                .map_err(|_| "checkpoint_git_failed")?;
            if size > MAX_ALLOWED_NEW_FILE_SIZE_BYTES {
                return Err("checkpoint_blob_too_large");
            }
        }
    }
    Ok((tree_oid, skipped_count))
}

// ---------------------------------------------------------------------------
// Symlink-free FD-anchored filesystem helpers (`openat` / `unlinkat` / `renameat`)
// ---------------------------------------------------------------------------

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
/// true, missing intermediate directories are created with `mkdirat`. Returns
/// `restore_path_type_conflict` if any intermediate component is a symlink or file.
fn walk_parent_dirs_nofollow(
    root_fd: &OwnedFd,
    dirs: &[CString],
    create: bool,
    mut mutated: Option<&mut bool>,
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
                    if mk == 0 {
                        if let Some(m) = mutated.as_deref_mut() {
                            *m = true;
                        }
                    } else {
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

/// Pre-check parent directory walk for restore (`A`/`M`/`T` entries): if an
/// ancestor component is currently a non-directory (`ENOTDIR`), allow it ONLY
/// when that exact ancestor relative path is scheduled for deletion (`D`) in
/// Pass 1 (supporting legitimate tracked file -> directory swaps such as
/// `p` -> `p/file`). Symlinks (`ELOOP`) and non-scheduled files still fail closed.
fn walk_parent_dirs_precheck_nofollow(
    root_fd: &OwnedFd,
    dirs: &[CString],
    scheduled_deletes: &HashSet<Vec<u8>>,
) -> Result<Option<OwnedFd>, &'static str> {
    let mut current_fd = unsafe { libc::fcntl(root_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if current_fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    let mut owned = unsafe { OwnedFd::from_raw_fd(current_fd) };
    let mut prefix: Vec<u8> = Vec::new();
    for comp in dirs {
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(comp.as_bytes());

        let next = unsafe {
            libc::openat(
                owned.as_raw_fd(),
                comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENOENT) => return Ok(None),
                Some(libc::ENOTDIR) => {
                    if scheduled_deletes.contains(&prefix) {
                        return Ok(None);
                    }
                    return Err("restore_path_type_conflict");
                }
                Some(libc::ELOOP) => return Err("restore_path_type_conflict"),
                _ => return Err("checkpoint_restore_failed"),
            }
        }
        current_fd = next;
        owned = unsafe { OwnedFd::from_raw_fd(current_fd) };
    }
    Ok(Some(owned))
}

#[cfg(target_os = "linux")]
#[inline]
unsafe fn clear_thread_errno() {
    *libc::__errno_location() = 0;
}

#[cfg(target_os = "macos")]
#[inline]
unsafe fn clear_thread_errno() {
    *libc::__error() = 0;
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[inline]
unsafe fn clear_thread_errno() {}

/// Recursively inspect a directory under `root_fd` and return `Ok(())` ONLY if
/// every file inside it is present in `scheduled_deletes` (so Pass 1 will empty
/// it cleanly). Fails closed on any non-scheduled file (including `.gitignored`
/// caches) or on any `read_dir` / `openat` IO error.
fn verify_dir_emptied_by_scheduled_deletes(
    dir_fd: &OwnedFd,
    rel_prefix: &[u8],
    scheduled_deletes: &HashSet<Vec<u8>>,
) -> Result<(), &'static str> {
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return Err("checkpoint_restore_failed");
    }

    let result = (|| -> Result<(), &'static str> {
        loop {
            unsafe { clear_thread_errno() };
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                if std::io::Error::last_os_error().raw_os_error().unwrap_or(0) != 0 {
                    return Err("checkpoint_restore_failed");
                }
                break;
            }
            let name_cstr = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_bytes = name_cstr.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let mut child_rel = Vec::with_capacity(rel_prefix.len() + 1 + name_bytes.len());
            child_rel.extend_from_slice(rel_prefix);
            child_rel.push(b'/');
            child_rel.extend_from_slice(name_bytes);

            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_cstr.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err("checkpoint_restore_failed");
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                let sub_fd = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        name_cstr.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if sub_fd < 0 {
                    return Err("checkpoint_restore_failed");
                }
                let sub_owned = unsafe { OwnedFd::from_raw_fd(sub_fd) };
                verify_dir_emptied_by_scheduled_deletes(&sub_owned, &child_rel, scheduled_deletes)?;
            } else if !scheduled_deletes.contains(&child_rel) {
                return Err("restore_non_empty_dir_conflict");
            }
        }
        Ok(())
    })();

    unsafe { libc::closedir(dirp) };
    result
}

fn unlink_rel_nofollow(
    root_fd: &OwnedFd,
    raw_rel: &[u8],
    mutated: &mut bool,
) -> Result<(), &'static str> {
    let (parents, leaf) = split_rel_path_components(raw_rel)?;
    let Some(parent_fd) = walk_parent_dirs_nofollow(root_fd, &parents, false, None)? else {
        return Ok(());
    };
    let ret = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0) };
    if ret == 0 {
        *mutated = true;
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err("checkpoint_restore_failed");
        }
    }
    // Prune now-empty parent directories upward without crossing root_fd.
    for depth in (0..parents.len()).rev() {
        let Some(anc_fd) = walk_parent_dirs_nofollow(root_fd, &parents[..depth], false, None)?
        else {
            break;
        };
        let rm = unsafe {
            libc::unlinkat(
                anc_fd.as_raw_fd(),
                parents[depth].as_ptr(),
                libc::AT_REMOVEDIR,
            )
        };
        if rm == 0 {
            *mutated = true;
        } else {
            break;
        }
    }
    Ok(())
}

/// Recursively remove an empty directory tree beneath `parent_fd`/`leaf`
/// bottom-up using ONLY `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` and
/// `unlinkat(..., AT_REMOVEDIR)`. Never deletes any file or symlink; fails
/// closed with `restore_non_empty_dir_conflict` if any non-directory entry
/// remains. Sets `*mutated = true` on every successful `AT_REMOVEDIR` so a
/// mid-tree failure never misreports `state_changed: false`.
fn remove_empty_dir_tree_nofollow(
    parent_fd: &OwnedFd,
    leaf: &CString,
    mutated: &mut bool,
) -> Result<(), &'static str> {
    let dir_fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err("restore_non_empty_dir_conflict");
    }
    let owned_dir = unsafe { OwnedFd::from_raw_fd(dir_fd) };
    let dup_fd = unsafe { libc::fcntl(owned_dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err("checkpoint_restore_failed");
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return Err("checkpoint_restore_failed");
    }

    let subdirs_res = (|| -> Result<Vec<CString>, &'static str> {
        let mut subdirs = Vec::new();
        loop {
            unsafe { clear_thread_errno() };
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                if std::io::Error::last_os_error().raw_os_error().unwrap_or(0) != 0 {
                    return Err("checkpoint_restore_failed");
                }
                break;
            }
            let name_cstr = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_bytes = name_cstr.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    owned_dir.as_raw_fd(),
                    name_cstr.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err("checkpoint_restore_failed");
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err("restore_non_empty_dir_conflict");
            }
            subdirs.push(name_cstr.to_owned());
        }
        Ok(subdirs)
    })();
    unsafe { libc::closedir(dirp) };

    for child in subdirs_res? {
        remove_empty_dir_tree_nofollow(&owned_dir, &child, mutated)?;
    }
    drop(owned_dir);

    let rm = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) };
    if rm != 0 {
        return Err("restore_non_empty_dir_conflict");
    }
    *mutated = true;
    Ok(())
}

/// Stream a blob or symlink from Git directly into `root_fd` without
/// `checkout-index -f` and without following symlinks on any path component.
fn materialize_entry_nofollow(
    safe: &SafeGitDir,
    root_fd: &OwnedFd,
    raw_rel: &[u8],
    dst_mode: &str,
    dst_oid: &str,
    symlink_targets: &std::collections::HashMap<String, CString>,
    mutated: &mut bool,
) -> Result<(), &'static str> {
    let (parents, leaf) = split_rel_path_components(raw_rel)?;
    let parent_fd = walk_parent_dirs_nofollow(root_fd, &parents, true, Some(mutated))?
        .ok_or("checkpoint_restore_failed")?;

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
        remove_empty_dir_tree_nofollow(&parent_fd, &leaf, mutated)?;
    }

    if dst_mode == "120000" {
        let target = symlink_targets
            .get(dst_oid)
            .ok_or("checkpoint_restore_failed")?;
        let unlinked = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0) };
        if unlinked == 0 {
            *mutated = true;
        }
        let sym = unsafe { libc::symlinkat(target.as_ptr(), parent_fd.as_raw_fd(), leaf.as_ptr()) };
        if sym != 0 {
            return Err("checkpoint_restore_failed");
        }
        *mutated = true;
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
    let stream_res = {
        let mut file = unsafe { std::fs::File::from_raw_fd(tmp_fd) };
        stream_git_blob_to_file(safe, dst_oid, &mut file)
    };
    if let Err(code) = stream_res {
        let rm = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        if rm != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            *mutated = true;
        }
        return Err(code);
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
        let rm = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), tmp_name.as_ptr(), 0) };
        if rm != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            *mutated = true;
        }
        return Err("checkpoint_restore_failed");
    }
    *mutated = true;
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
        .and_then(validate_ref_segment)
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
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload, true) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let safe = match SafeGitDir::create(&verified) {
        Ok(s) => s,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(start, code, false, serde_json::json!({}));
    }

    let (tree_oid, skipped_files_count) =
        match build_filtered_workspace_tree(&verified, &safe, max_bytes) {
            Ok(pair) => pair,
            Err(code) => {
                return structured_project_error_cmd(start, code, false, serde_json::json!({}));
            }
        };

    let created_at_unix = chrono::Utc::now().timestamp();
    let commit_date = format!("{created_at_unix} +0000");
    let commit_msg = format!("zxcz checkpoint {turn_id}\nmax-new-file-size-bytes: {max_bytes}\n");
    let base = safe.base_envs();
    let commit_oid = match run_git_text_bounded(
        &safe.work_tree,
        &[
            base[0],
            base[1],
            base[2],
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

    // Publish checkpoint ref with zero mutable-path TOCTOU:
    // - `files` backend (all platforms): write directly beneath `refs_fd` via
    //   `openat(O_CREAT | O_EXCL | O_NOFOLLOW)` + `fsync` + `renameat`.
    // - `reftable` backend: FD-bound `SafeGitDir` on Linux; fail closed on
    //   non-Linux platforms that lack `/proc/fd` directory binding.
    let ref_name = format!("refs/zxcz/checkpoints/{}/{turn_id}", verified.project_id);
    if verified.reftable_fd.is_some() {
        #[cfg(target_os = "linux")]
        {
            if run_git_text_bounded(
                &safe.work_tree,
                &safe.base_envs(),
                &[
                    "-c",
                    "gc.auto=0",
                    "-c",
                    "core.logAllRefUpdates=false",
                    "update-ref",
                    "--no-deref",
                    &ref_name,
                    &commit_oid,
                ],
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
        }
        #[cfg(not(target_os = "linux"))]
        {
            return structured_project_error_cmd(
                start,
                "checkpoint_reftable_unsupported_platform",
                false,
                serde_json::json!({}),
            );
        }
    } else {
        let Some(ref refs_fd) = verified.refs_fd else {
            return structured_project_error_cmd(
                start,
                "checkpoint_capture_failed",
                false,
                serde_json::json!({}),
            );
        };
        if let Err(code) = publish_loose_checkpoint_ref_nofollow(
            refs_fd,
            &verified.project_id,
            &turn_id,
            &commit_oid,
        ) {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    }
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(start, code, true, serde_json::json!({}));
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
        .and_then(validate_ref_segment)
    {
        Ok(id) => id,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload, false) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let safe = match SafeGitDir::create_read_only_objects(&verified) {
        Ok(s) => s,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(start, code, false, serde_json::json!({}));
    }

    let ref_name = format!("refs/zxcz/checkpoints/{}/{turn_id}", verified.project_id);
    let commit_spec = format!("{ref_name}^{{commit}}");
    let target_commit = match run_git_text_bounded(
        &safe.work_tree,
        &safe.base_envs(),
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
    let target_tree = match run_git_text_bounded(
        &safe.work_tree,
        &safe.base_envs(),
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

    let commit_body = run_git_text_bounded(
        &safe.work_tree,
        &safe.base_envs(),
        &["log", "-1", "--format=%B", &target_commit],
    )
    .unwrap_or_default();
    let max_bytes = commit_body
        .lines()
        .find_map(|line| line.strip_prefix("max-new-file-size-bytes:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| (1..=MAX_ALLOWED_NEW_FILE_SIZE_BYTES).contains(&n))
        .unwrap_or(DEFAULT_MAX_NEW_FILE_SIZE_BYTES);

    let (current_tree, _) = match build_filtered_workspace_tree(&verified, &safe, max_bytes) {
        Ok(pair) => pair,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    let diff_raw = match run_git_bytes_bounded(
        &safe.work_tree,
        &safe.base_envs(),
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

    // Pre-check 1: verify every target blob (regular files AND 120000 symlinks)
    // exists, obeys size caps, and has valid symlink target bytes BEFORE any
    // Pass 1 deletions or disk mutations.
    let symlink_targets =
        match verify_restore_target_blobs_bounded(&safe, &entries, MAX_ALLOWED_NEW_FILE_SIZE_BYTES)
        {
            Ok(targets) => targets,
            Err(code) => {
                return structured_project_error_cmd(
                    start,
                    code,
                    false,
                    serde_json::json!({ "turn_id": turn_id }),
                );
            }
        };

    // Pre-check 2: build scheduled deletion set so legitimate tracked
    // file <-> directory swaps succeed while non-scheduled / .gitignored files
    // (including pre-existing files on `A` paths!) fail closed with zero mutations.
    let scheduled_deletes: HashSet<Vec<u8>> = entries
        .iter()
        .filter(|e| e.status == b'D')
        .map(|e| e.path.clone())
        .collect();

    for entry in &entries {
        if matches!(entry.status, b'A' | b'M' | b'T') {
            let (parents, leaf) = match split_rel_path_components(&entry.path) {
                Ok(pair) => pair,
                Err(code) => {
                    return structured_project_error_cmd(start, code, false, serde_json::json!({}));
                }
            };
            let parent_opt = match walk_parent_dirs_precheck_nofollow(
                &verified.root_fd,
                &parents,
                &scheduled_deletes,
            ) {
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
                if stat_ret == 0 {
                    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                        let dir_fd = unsafe {
                            libc::openat(
                                parent_fd.as_raw_fd(),
                                leaf.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                        };
                        if dir_fd < 0 {
                            return structured_project_error_cmd(
                                start,
                                "checkpoint_restore_failed",
                                false,
                                serde_json::json!({}),
                            );
                        }
                        let owned_dir = unsafe { OwnedFd::from_raw_fd(dir_fd) };
                        if let Err(code) = verify_dir_emptied_by_scheduled_deletes(
                            &owned_dir,
                            &entry.path,
                            &scheduled_deletes,
                        ) {
                            return structured_project_error_cmd(
                                start,
                                code,
                                false,
                                serde_json::json!({ "turn_id": turn_id }),
                            );
                        }
                    } else if entry.status == b'A' {
                        // Target is marked `A` (absent from `current_tree`, e.g.
                        // `.gitignored` or skipped oversized untracked file), yet
                        // an existing file/symlink/FIFO/device occupies the path
                        // on disk. Fail closed rather than silently overwriting it.
                        return structured_project_error_cmd(
                            start,
                            "restore_path_type_conflict",
                            false,
                            serde_json::json!({ "turn_id": turn_id }),
                        );
                    }
                }
            }
        }
    }

    let mut files_deleted: u64 = 0;
    let mut files_restored: u64 = 0;
    let mut disk_mutated = false;

    // Pass 1: apply all deletions via O_NOFOLLOW + unlinkat anchored at root_fd.
    for entry in &entries {
        if entry.status == b'D' {
            if let Err(code) =
                unlink_rel_nofollow(&verified.root_fd, &entry.path, &mut disk_mutated)
            {
                return structured_project_error_cmd(
                    start,
                    code,
                    disk_mutated,
                    serde_json::json!({}),
                );
            }
            files_deleted += 1;
            disk_mutated = true;
        }
    }

    // Pass 2: stream-materialize all additions, modifications, and type changes.
    for entry in &entries {
        if matches!(entry.status, b'A' | b'M' | b'T') {
            if let Err(code) = materialize_entry_nofollow(
                &safe,
                &verified.root_fd,
                &entry.path,
                &entry.dst_mode,
                &entry.dst_oid,
                &symlink_targets,
                &mut disk_mutated,
            ) {
                return structured_project_error_cmd(
                    start,
                    code,
                    disk_mutated,
                    serde_json::json!({}),
                );
            }
            files_restored += 1;
            disk_mutated = true;
        }
    }
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(start, code, disk_mutated, serde_json::json!({}));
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
    let verified = match verify_checkpoint_project(policy, project_registry_dir, &payload, false) {
        Ok(v) => v,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };

    // Acquire Git's standard `packed-refs.lock` in `common_dir_fd` BEFORE
    // reading `packed-refs` via `openat(O_NOFOLLOW)` (rejecting symlinks and
    // recording the original file mode so `fchmod` preserves it on commit).
    let mut packed_lock = match PackedRefsLockGuard::acquire(&verified.common_dir_fd) {
        Ok(lock) => lock,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    let (initial_packed_refs, orig_packed_mode) =
        match read_regular_file_at_nofollow(&verified.common_dir_fd, "packed-refs") {
            Ok(Some((bytes, mode))) => (Some(bytes), mode),
            Ok(None) => (None, 0o644),
            Err(code) => {
                return structured_project_error_cmd(start, code, false, serde_json::json!({}));
            }
        };

    let safe = match SafeGitDir::create(&verified) {
        Ok(s) => s,
        Err(code) => {
            return structured_project_error_cmd(start, code, false, serde_json::json!({}));
        }
    };
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(start, code, false, serde_json::json!({}));
    }

    let prefix = format!("refs/zxcz/checkpoints/{}/", verified.project_id);
    let refs_text = match run_git_text_bounded(
        &safe.work_tree,
        &safe.base_envs(),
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
    let mut working_packed_refs = initial_packed_refs.clone();
    let mut packed_refs_changed = false;

    if verified.reftable_fd.is_some() {
        #[cfg(not(target_os = "linux"))]
        {
            return structured_project_error_cmd(
                start,
                "checkpoint_reftable_unsupported_platform",
                false,
                serde_json::json!({}),
            );
        }
        #[cfg(target_os = "linux")]
        for line in refs_text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(ref_name), Some(oid), Some(ts_str)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(ts) = ts_str.parse::<i64>() else {
                continue;
            };
            if ts < cutoff_unix {
                if run_git_text_bounded(
                    &safe.work_tree,
                    &safe.base_envs(),
                    &[
                        "-c",
                        "gc.auto=0",
                        "-c",
                        "core.logAllRefUpdates=false",
                        "update-ref",
                        "--no-deref",
                        "-d",
                        ref_name,
                        oid,
                    ],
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
    } else {
        // `files` backend: follow Git's exact lock protocol:
        // 1) Acquire per-ref `<turn_id>.lock` under `refs_fd` while holding
        //    `packed-refs.lock`.
        // 2) Verify current effective OID still matches `oid`, and filter ALL
        //    matching `ref_name` lines (including shadowed older OIDs) from
        //    the in-memory `packed-refs` buffer.
        // 3) While STILL holding `packed-refs.lock` and `<turn_id>.lock`, unlink
        //    all loose refs FIRST (propagating any non-ENOENT error).
        // 4) Commit `packed-refs` via `renameat("packed-refs.lock", "packed-refs")`,
        //    then release per-ref `<turn_id>.lock`s.
        let mut locked_refs: Vec<(LooseRefLockGuard, bool)> = Vec::new();
        let mut packed_target_count: u64 = 0;
        for line in refs_text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(ref_name), Some(oid), Some(ts_str)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(ts) = ts_str.parse::<i64>() else {
                continue;
            };
            if ts < cutoff_unix {
                let Some(turn_seg) = ref_name.strip_prefix(&prefix) else {
                    kept_count += 1;
                    continue;
                };
                if validate_ref_segment(turn_seg).is_err() {
                    kept_count += 1;
                    continue;
                }
                let Some(ref refs_fd) = verified.refs_fd else {
                    // Real `.git/refs/` does not exist: verify via `fstatat`
                    // under `packed-refs.lock` that `refs` is STILL absent
                    // (`ENOENT`) so no loose ref can exist, then remove the
                    // verified OID directly from `packed-refs` without ever
                    // creating `.git/refs/`.
                    let mut refs_st: libc::stat = unsafe { std::mem::zeroed() };
                    let c_refs = CString::new("refs").unwrap();
                    let stat_rc = unsafe {
                        libc::fstatat(
                            verified.common_dir_fd.as_raw_fd(),
                            c_refs.as_ptr(),
                            &mut refs_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    if stat_rc == 0
                        || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
                    {
                        return structured_project_error_cmd(
                            start,
                            "checkpoint_git_failed",
                            false,
                            serde_json::json!({}),
                        );
                    }
                    let packed_matches = working_packed_refs
                        .as_deref()
                        .is_some_and(|buf| packed_refs_contains_exact(buf, ref_name, oid));
                    if !packed_matches {
                        kept_count += 1;
                        continue;
                    }
                    if let Some(ref current_packed) = working_packed_refs {
                        let (next_packed, removed) =
                            remove_ref_name_from_packed_refs(current_packed, ref_name);
                        if removed {
                            working_packed_refs = Some(next_packed);
                            packed_refs_changed = true;
                            packed_target_count += 1;
                        } else {
                            kept_count += 1;
                        }
                    } else {
                        kept_count += 1;
                    }
                    continue;
                };
                let Ok(mut lock_guard) =
                    LooseRefLockGuard::acquire(refs_fd, &verified.project_id, turn_seg)
                else {
                    kept_count += 1;
                    continue;
                };
                let Ok(loose_ok) = lock_guard.verify_loose_matches(turn_seg, oid) else {
                    kept_count += 1;
                    continue;
                };
                if !loose_ok {
                    kept_count += 1;
                    continue;
                }
                if !lock_guard.has_loose {
                    // Not loose: verify `packed-refs` still matches the expected OID.
                    let packed_matches = working_packed_refs
                        .as_deref()
                        .is_some_and(|buf| packed_refs_contains_exact(buf, ref_name, oid));
                    if !packed_matches {
                        kept_count += 1;
                        continue;
                    }
                }
                let packed_removed = if let Some(ref current_packed) = working_packed_refs {
                    let (next_packed, removed) =
                        remove_ref_name_from_packed_refs(current_packed, ref_name);
                    if removed {
                        working_packed_refs = Some(next_packed);
                        packed_refs_changed = true;
                    }
                    removed
                } else {
                    false
                };
                if lock_guard.has_loose || packed_removed {
                    if packed_removed {
                        packed_target_count += 1;
                    }
                    locked_refs.push((lock_guard, packed_removed));
                } else {
                    kept_count += 1;
                }
            } else {
                kept_count += 1;
            }
        }

        // Unlink all loose refs FIRST while still holding `packed-refs.lock`
        // and every per-ref `<turn_id>.lock`. Track `only_loose_deleted`
        // separately from `exists_in_packed` because a ref with a shadowed
        // `packed-refs` entry is only truly deleted once `renameat` commits.
        let mut only_loose_deleted: u64 = 0;
        let mut any_loose_unlinked = false;
        for (lock_guard, exists_in_packed) in &locked_refs {
            match lock_guard.unlink_loose_if_present() {
                Ok(true) => {
                    any_loose_unlinked = true;
                    if !*exists_in_packed {
                        only_loose_deleted += 1;
                    }
                }
                Ok(false) => {}
                Err(code) => {
                    return structured_project_error_cmd(
                        start,
                        code,
                        any_loose_unlinked,
                        serde_json::json!({ "deleted_count": only_loose_deleted }),
                    );
                }
            }
        }
        if packed_refs_changed {
            if verified.refs_fd.is_none() {
                let mut refs_st: libc::stat = unsafe { std::mem::zeroed() };
                let c_refs = CString::new("refs").unwrap();
                let stat_rc = unsafe {
                    libc::fstatat(
                        verified.common_dir_fd.as_raw_fd(),
                        c_refs.as_ptr(),
                        &mut refs_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if stat_rc == 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
                {
                    return structured_project_error_cmd(
                        start,
                        "checkpoint_git_failed",
                        any_loose_unlinked,
                        serde_json::json!({ "deleted_count": only_loose_deleted }),
                    );
                }
            }
            if let Err(code) = verified.verify_dir_identities() {
                return structured_project_error_cmd(
                    start,
                    code,
                    any_loose_unlinked,
                    serde_json::json!({ "deleted_count": only_loose_deleted }),
                );
            }
            if let Some(new_bytes) = working_packed_refs.take() {
                if let Err(code) = packed_lock.commit_bytes(&new_bytes, orig_packed_mode) {
                    return structured_project_error_cmd(
                        start,
                        code,
                        any_loose_unlinked,
                        serde_json::json!({ "deleted_count": only_loose_deleted }),
                    );
                }
            }
        }
        deleted_count = only_loose_deleted + packed_target_count;
        drop(locked_refs);
    }

    drop(packed_lock);

    // Final directory identity verification AFTER `packed-refs` commit completes.
    if let Err(code) = verified.verify_dir_identities() {
        return structured_project_error_cmd(
            start,
            code,
            deleted_count > 0,
            serde_json::json!({ "deleted_count": deleted_count }),
        );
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
        RunnerPolicy {
            allow_raw_shell: false,
            allow_cwd_anywhere: false,
            allowed_roots: vec![root.canonicalize().unwrap()],
            ..RunnerPolicy::default()
        }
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
    fn native_checkpoints_work_with_allow_raw_shell_false_block_custom_filters_and_preserve_caches()
    {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let registry = tmp.path().join("registry");
        let filter_marker = tmp.path().join("filter-executed.txt");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        std::fs::write(repo.join(".gitignore"), "node_modules/\ntarget/\n").unwrap();
        std::fs::write(repo.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
        std::fs::write(repo.join("src.txt"), "v1\n").unwrap();
        git_ok(&repo, &["add", ".gitignore", ".gitattributes", "src.txt"]);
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
        // Configure a malicious clean filter in the repo's .git/config AFTER
        // initial commit: SafeGitDir + info/attributes `* -filter` MUST prevent
        // this from ever executing during checkpoint capture!
        git_ok(
            &repo,
            &[
                "config",
                "filter.evil.clean",
                &format!("touch {} && cat", filter_marker.display()),
            ],
        );

        let incarnation = "11111111-1111-4111-8111-111111111111";
        write_project_record(&registry, "demo", &repo, incarnation);
        let policy = policy_no_raw_shell(tmp.path());
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());

        // Missing identity bindings must be rejected fail-closed.
        let missing_id = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({ "project_id": "demo", "turn_id": "turn-0" }),
            ),
        );
        assert_ne!(missing_id.exit_code, Some(0));

        // Seed .gitignored caches + special-character filename + oversized binary.
        std::fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        std::fs::write(repo.join("node_modules/pkg/index.js"), "cached-js").unwrap();
        std::fs::create_dir_all(repo.join("target/debug")).unwrap();
        std::fs::write(repo.join("target/debug/build.o"), "cached-obj").unwrap();
        let special_name = "weird \"quote\" \\slash\ttab.txt";
        std::fs::write(repo.join(special_name), "special-v1\n").unwrap();
        std::fs::write(repo.join("big.bin"), vec![0u8; 2048]).unwrap();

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
        assert!(
            !filter_marker.exists(),
            "malicious repo filter.evil.clean MUST NOT execute during checkpoint capture"
        );
        let cap_json: serde_json::Value =
            serde_json::from_str(cap.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(cap_json["skipped_files_count"], 1);
        let created_at = cap_json["created_at_unix"].as_i64().unwrap();

        // 1. Legitimate tracked file <-> directory swap (only tracked/non-ignored file inside dir):
        //    must SUCCEED because `src.txt/sub.txt` is in scheduled_deletes!
        std::fs::remove_file(repo.join("src.txt")).unwrap();
        std::fs::create_dir_all(repo.join("src.txt")).unwrap();
        std::fs::write(repo.join("src.txt/sub.txt"), "swap-me\n").unwrap();
        let swapped = handle_checkpoint_restore_operation(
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
        assert_eq!(swapped.exit_code, Some(0), "{swapped:?}");
        assert_eq!(
            std::fs::read_to_string(repo.join("src.txt")).unwrap(),
            "v1\n"
        );

        // 2. Directory containing a .gitignored cache at target path MUST fail closed!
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

        // Clean up the conflicting dir and test normal restore + delete.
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
        let inc = "22222222-2222-4222-8222-222222222222";
        write_project_record(&registry, "victim", &victim_dir, inc);
        let fp = project_root_fingerprint(&victim_dir.canonicalize().unwrap());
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
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(res.exit_code, Some(0));
        let json: serde_json::Value = serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(json["error_code"], "git_dir_outside_project");
    }

    #[test]
    fn native_checkpoints_delete_removes_packed_refs_and_supports_sha256_repos() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-sha256");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init", "--object-format=sha256"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("hello.txt"), "v1\n").unwrap();
        git_ok(&repo, &["add", "hello.txt"]);
        git_ok(&repo, &["commit", "-m", "init"]);

        let inc = "33333333-3333-4333-8333-333333333333";
        write_project_record(&registry, "sha256proj", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        let cap = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "sha256proj",
                    "turn_id": "turn-packed",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap.exit_code, Some(0), "sha256 capture: {:?}", cap.stdout);
        let cap_json: serde_json::Value =
            serde_json::from_str(cap.stdout.as_deref().unwrap()).unwrap();
        let ref_name = cap_json["ref_name"].as_str().unwrap().to_string();

        // Pack all refs into `packed-refs` so the checkpoint ref is no longer loose,
        // and explicitly set mode 0644 to verify `fchmod` preserves original permissions.
        git_ok(&repo, &["pack-refs", "--all"]);
        let packed_path = repo.join(".git").join("packed-refs");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&packed_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Delete checkpoints with a future cutoff and verify the packed ref is
        // genuinely removed from the real repository's `git show-ref` and mode preserved.
        let del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "sha256proj",
                    "keep_newer_than_unix": chrono::Utc::now().timestamp() + 3600,
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(del.exit_code, Some(0), "packed delete: {:?}", del.stdout);
        let del_json: serde_json::Value =
            serde_json::from_str(del.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(del_json["deleted_count"], 1);
        if packed_path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&packed_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "packed-refs permissions must be preserved");
        }

        let show_ref = Command::new("git")
            .current_dir(&repo)
            .args(["show-ref", "--verify", "--quiet", &ref_name])
            .status()
            .expect("git show-ref");
        assert!(
            !show_ref.success(),
            "packed checkpoint ref {ref_name} must be removed from real repo"
        );

        // Symlinked `packed-refs` must be rejected fail-closed (`O_NOFOLLOW`).
        let outside_target = tmp.path().join("outside-packed");
        std::fs::write(&outside_target, "# decoy\n").unwrap();
        let _ = std::fs::remove_file(&packed_path);
        std::os::unix::fs::symlink(&outside_target, &packed_path).unwrap();
        let sym_del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "sha256proj",
                    "keep_newer_than_unix": chrono::Utc::now().timestamp() + 3600,
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(sym_del.exit_code, Some(0));
        let sym_json: serde_json::Value =
            serde_json::from_str(sym_del.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(sym_json["error_code"], "git_dir_outside_project");
    }

    #[test]
    fn native_checkpoints_restore_refuses_to_overwrite_existing_gitignored_file_on_add_path() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-ignore-add");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("keep.txt"), "base\n").unwrap();
        std::fs::write(repo.join("secret.env"), "ckpt-v1\n").unwrap();
        git_ok(&repo, &["add", "keep.txt", "secret.env"]);
        git_ok(&repo, &["commit", "-m", "init"]);

        let inc = "44444444-4444-4444-8444-444444444444";
        write_project_record(&registry, "igproj", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        // Capture checkpoint while `secret.env` is tracked.
        let cap = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "igproj",
                    "turn_id": "turn-1",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap.exit_code, Some(0));

        // Later, untrack `secret.env`, add it to `.gitignore`, and write local
        // ignored data to `secret.env`, plus create a new file `extra.txt` (which
        // would be `D` on restore).
        git_ok(&repo, &["rm", "--cached", "secret.env"]);
        std::fs::write(repo.join(".gitignore"), "secret.env\n").unwrap();
        git_ok(&repo, &["add", ".gitignore"]);
        git_ok(&repo, &["commit", "-m", "ignore secret.env"]);
        std::fs::write(repo.join("secret.env"), "local-precious-ignored\n").unwrap();
        std::fs::write(repo.join("extra.txt"), "should-not-be-deleted\n").unwrap();

        // Snapshot the real `.git/objects` file set before restore pre-check.
        fn collect_rel_files(root: &Path) -> std::collections::BTreeSet<PathBuf> {
            let mut out = std::collections::BTreeSet::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if let Ok(rel) = p.strip_prefix(root) {
                            out.insert(rel.to_path_buf());
                        }
                    }
                }
            }
            out
        }
        let objects_root = repo.join(".git").join("objects");
        let objects_before = collect_rel_files(&objects_root);

        // Restore must fail closed in pre-check because `secret.env` is `A`
        // (omitted from current_tree) yet exists on disk — and MUST NOT delete
        // `extra.txt`, overwrite `secret.env`, or write any objects into real `.git/objects`.
        let res = handle_checkpoint_restore_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointRestore,
                serde_json::json!({
                    "project_id": "igproj",
                    "turn_id": "turn-1",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(res.exit_code, Some(0));
        let json: serde_json::Value = serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(json["error_code"], "restore_path_type_conflict");
        assert_eq!(json["state_changed"], false);
        assert_eq!(
            std::fs::read_to_string(repo.join("secret.env")).unwrap(),
            "local-precious-ignored\n"
        );
        assert!(repo.join("extra.txt").exists());
        assert_eq!(
            collect_rel_files(&objects_root),
            objects_before,
            "failed restore pre-check must leave real .git/objects completely untouched"
        );

        // Read-only restore lookup must also NOT create a missing `.git/refs` directory.
        git_ok(&repo, &["pack-refs", "--all"]);
        std::fs::remove_dir_all(repo.join(".git").join("refs")).unwrap();
        let missing_res = handle_checkpoint_restore_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointRestore,
                serde_json::json!({
                    "project_id": "igproj",
                    "turn_id": "turn-does-not-exist",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(missing_res.exit_code, Some(0));
        let missing_json: serde_json::Value =
            serde_json::from_str(missing_res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(missing_json["error_code"], "checkpoint_not_found");
        assert_eq!(missing_json["state_changed"], false);
        assert!(
            !repo.join(".git").join("refs").exists(),
            "read-only restore pre-check must not create missing .git/refs directory"
        );
    }

    #[test]
    fn native_checkpoints_delete_expired_packed_refs_when_refs_dir_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-packed-only");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("a.txt"), "v1\n").unwrap();
        git_ok(&repo, &["add", "a.txt"]);
        git_ok(&repo, &["commit", "-m", "init"]);

        let inc = "88888888-8888-4888-8888-888888888888";
        write_project_record(&registry, "packonly", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        let cap_old = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "packonly",
                    "turn_id": "turn-old",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap_old.exit_code, Some(0));

        // Sleep 2s so `turn-new` has a strictly newer commit timestamp than `turn-old`.
        std::thread::sleep(std::time::Duration::from_secs(2));
        let cutoff_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        std::thread::sleep(std::time::Duration::from_secs(1));

        std::fs::write(repo.join("a.txt"), "v2\n").unwrap();
        let cap_new = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "packonly",
                    "turn_id": "turn-new",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap_new.exit_code, Some(0));

        // Pack all refs and remove `.git/refs/` completely.
        git_ok(&repo, &["pack-refs", "--all"]);
        std::fs::remove_dir_all(repo.join(".git").join("refs")).unwrap();
        assert!(!repo.join(".git").join("refs").exists());

        let del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "packonly",
                    "keep_newer_than_unix": cutoff_unix,
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(
            del.exit_code,
            Some(0),
            "delete packed-only: {:?}",
            del.stdout
        );
        let del_json: serde_json::Value =
            serde_json::from_str(del.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(del_json["deleted_count"], 1);
        assert_eq!(del_json["kept_count"], 1);
        assert!(
            !repo.join(".git").join("refs").exists(),
            "delete_checkpoints must not create missing .git/refs directory"
        );
        let packed_after = std::fs::read_to_string(repo.join(".git").join("packed-refs")).unwrap();
        assert!(
            !packed_after.contains("refs/zxcz/checkpoints/packonly/turn-old"),
            "expired packed checkpoint must be removed from packed-refs"
        );
        assert!(
            packed_after.contains("refs/zxcz/checkpoints/packonly/turn-new"),
            "non-expired packed checkpoint must remain in packed-refs"
        );
    }

    #[test]
    fn native_checkpoints_reject_fifo_metadata_without_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-fifo");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
        git_ok(&repo, &["add", "a.txt"]);
        git_ok(&repo, &["commit", "-m", "init"]);

        // Replace `.git/packed-refs` with a named pipe (FIFO) with no writer.
        let fifo_path = repo.join(".git").join("packed-refs");
        let _ = std::fs::remove_file(&fifo_path);
        let c_fifo = CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let inc = "55555555-5555-4555-8555-555555555555";
        write_project_record(&registry, "fifoproj", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        let del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "fifoproj",
                    "keep_newer_than_unix": chrono::Utc::now().timestamp() + 3600,
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_ne!(del.exit_code, Some(0));
        let json: serde_json::Value = serde_json::from_str(del.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(json["error_code"], "git_dir_outside_project");
    }

    #[test]
    fn native_checkpoints_restore_precheck_blocks_oversized_blob_before_deleting_any_files() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-precheck-blob");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("payload.bin"), vec![b'x'; 256]).unwrap();
        git_ok(&repo, &["add", "payload.bin"]);
        git_ok(&repo, &["commit", "-m", "init"]);

        let inc = "66666666-6666-4666-8666-666666666666";
        write_project_record(&registry, "blobproj", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        let verified = verify_checkpoint_project(
            &policy,
            &registry,
            serde_json::json!({
                "project_id": "blobproj",
                "expected_registration_incarnation": inc,
                "expected_root_fingerprint": fp,
            })
            .as_object()
            .unwrap(),
            false,
        )
        .unwrap();
        let safe = SafeGitDir::create(&verified).unwrap();
        let blob_oid = run_git_text_bounded(
            &safe.work_tree,
            &safe.base_envs(),
            &["rev-parse", "HEAD:payload.bin"],
        )
        .unwrap();

        let entries = vec![RawDiffEntry {
            status: b'A',
            dst_mode: "100644".to_string(),
            dst_oid: blob_oid,
            path: b"payload.bin".to_vec(),
        }];
        assert_eq!(
            verify_restore_target_blobs_bounded(&safe, &entries, 128),
            Err("checkpoint_blob_too_large")
        );
        assert!(verify_restore_target_blobs_bounded(&safe, &entries, 256).is_ok());

        // Deleting a loose ref that shadows an older packed ref of the same
        // turn_id MUST remove both so the older packed ref never resurfaces.
        let cap1 = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "blobproj",
                    "turn_id": "turn-shadow",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap1.exit_code, Some(0));
        git_ok(&repo, &["pack-refs", "--all"]);

        // Mutate workspace and re-capture the SAME `turn-shadow` (new loose OID
        // shadowing the older packed OID in `packed-refs`).
        std::fs::write(repo.join("payload.bin"), vec![b'y'; 256]).unwrap();
        let cap2 = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "blobproj",
                    "turn_id": "turn-shadow",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap2.exit_code, Some(0));
        let cap2_json: serde_json::Value =
            serde_json::from_str(cap2.stdout.as_deref().unwrap()).unwrap();
        let shadow_ref = cap2_json["ref_name"].as_str().unwrap().to_string();

        let del = handle_checkpoint_delete_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointDelete,
                serde_json::json!({
                    "project_id": "blobproj",
                    "keep_newer_than_unix": chrono::Utc::now().timestamp() + 3600,
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(del.exit_code, Some(0));
        let show = Command::new("git")
            .current_dir(&repo)
            .args(["show-ref", "--verify", "--quiet", &shadow_ref])
            .status()
            .expect("git show-ref");
        assert!(
            !show.success(),
            "shadowed older packed ref must not resurface after deleting loose ref"
        );
    }

    #[test]
    fn native_checkpoints_restore_dir_with_empty_subdir_to_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo-dir-to-file");
        let registry = tmp.path().join("registry");
        std::fs::create_dir_all(&repo).unwrap();

        git_ok(&repo, &["init"]);
        git_ok(&repo, &["config", "user.email", "t@example.com"]);
        git_ok(&repo, &["config", "user.name", "T"]);
        std::fs::write(repo.join("foo"), "regular-file-content\n").unwrap();
        git_ok(&repo, &["add", "foo"]);
        git_ok(&repo, &["commit", "-m", "foo as regular file"]);

        let inc = "77777777-7777-4777-8777-777777777777";
        write_project_record(&registry, "d2fproj", &repo, inc);
        let fp = project_root_fingerprint(&repo.canonicalize().unwrap());
        let policy = policy_no_raw_shell(tmp.path());

        let cap = handle_checkpoint_capture_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointCapture,
                serde_json::json!({
                    "project_id": "d2fproj",
                    "turn_id": "turn-file",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(cap.exit_code, Some(0));

        // Replace `foo` with a directory containing tracked file `foo/a.txt`
        // AND an empty nested subdirectory `foo/empty/nested/`.
        std::fs::remove_file(repo.join("foo")).unwrap();
        std::fs::create_dir_all(repo.join("foo").join("empty").join("nested")).unwrap();
        std::fs::write(repo.join("foo").join("a.txt"), "inside-dir\n").unwrap();

        let res = handle_checkpoint_restore_operation(
            &policy,
            &registry,
            "c1",
            &op(
                RunnerProjectOperationKind::CheckpointRestore,
                serde_json::json!({
                    "project_id": "d2fproj",
                    "turn_id": "turn-file",
                    "expected_registration_incarnation": inc,
                    "expected_root_fingerprint": fp,
                }),
            ),
        );
        assert_eq!(
            res.exit_code,
            Some(0),
            "dir-to-file restore: {:?}",
            res.stdout
        );
        assert!(repo.join("foo").is_file());
        assert_eq!(
            std::fs::read_to_string(repo.join("foo")).unwrap(),
            "regular-file-content\n"
        );

        // Verify partial empty-subdir removal sets `mutated = true` even when
        // removing the top-level directory subsequently fails.
        let partial_root = tmp.path().join("partial-dir-mut");
        let sub_empty = partial_root.join("foo").join("empty");
        std::fs::create_dir_all(&sub_empty).unwrap();
        let root_fd = open_root_dir_fd_nofollow(&partial_root).unwrap();
        // Make `partial_root` read-only so `foo/empty` can be removed, then
        // removing `foo` itself fails with EACCES.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&partial_root, std::fs::Permissions::from_mode(0o555))
                .unwrap();
        }
        let mut mutated = false;
        let leaf = CString::new("foo").unwrap();
        let rm_res = remove_empty_dir_tree_nofollow(&root_fd, &leaf, &mut mutated);
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&partial_root, std::fs::Permissions::from_mode(0o755));
        }
        assert!(rm_res.is_err());
        assert!(
            mutated,
            "partial empty-subdir removal must set mutated=true so state_changed is never false"
        );

        // Verify `materialize_entry_nofollow` marks `mutated = true` when
        // `mkdirat` creates a new parent directory before blob streaming fails,
        // AND when symlink replacement unlinks an existing entry before
        // `symlinkat` fails.
        let payload_val = serde_json::json!({
            "project_id": "d2fproj",
            "expected_registration_incarnation": inc,
            "expected_root_fingerprint": fp,
        });
        let verified =
            verify_checkpoint_project(&policy, &registry, payload_val.as_object().unwrap(), false)
                .unwrap();
        let safe = SafeGitDir::create(&verified).unwrap();
        let empty_symlinks = std::collections::HashMap::new();
        let mut mk_mutated = false;
        let mk_res = materialize_entry_nofollow(
            &safe,
            &verified.root_fd,
            b"newly_created_parent/missing_blob.txt",
            "100644",
            "0000000000000000000000000000000000000000",
            &empty_symlinks,
            &mut mk_mutated,
        );
        assert!(mk_res.is_err());
        assert!(repo.join("newly_created_parent").is_dir());
        assert!(
            mk_mutated,
            "mkdirat creating a new parent dir before write failure must set mutated=true"
        );

        std::fs::write(repo.join("old_for_symlink"), "old\n").unwrap();
        let mut bad_symlinks = std::collections::HashMap::new();
        bad_symlinks.insert("deadbeef".to_string(), CString::new("").unwrap());
        let mut sym_mutated = false;
        let sym_res = materialize_entry_nofollow(
            &safe,
            &verified.root_fd,
            b"old_for_symlink",
            "120000",
            "deadbeef",
            &bad_symlinks,
            &mut sym_mutated,
        );
        assert!(sym_res.is_err());
        assert!(!repo.join("old_for_symlink").exists());
        assert!(
            sym_mutated,
            "unlinking an existing entry before symlinkat failure must set mutated=true"
        );
    }
}
