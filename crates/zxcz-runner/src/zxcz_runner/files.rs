use super::config::RunnerPolicy;
use super::output::CommandResult;
use super::shell::cwd_allowed;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zxcz_core::runner_operation::{RunnerFileOperation, RunnerFilePayload};
use zxcz_runner_config::DEFAULT_MAX_OUTPUT_BYTES;
use zxcz_workspace::file_read_range::{self, ReadFileReason};
use zxcz_workspace::project_overview::build_project_overview;

fn is_secret_or_extra_sensitive_path(path: &str, extra_globs: &[String]) -> bool {
    zxcz_core::sensitive_paths::is_secret_path(path)
        || zxcz_runner_config::path_matches_any_sensitive_glob(path, extra_globs)
}

fn is_sensitive_edit_or_extra_path(path: &str, extra_globs: &[String]) -> bool {
    zxcz_core::apply_edits_shared::is_sensitive_edit_path(path)
        || zxcz_runner_config::path_matches_any_sensitive_glob(path, extra_globs)
}

pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

pub(crate) fn resolve_requested_path(
    policy: &RunnerPolicy,
    cwd: Option<&str>,
    path: &str,
) -> Result<PathBuf, String> {
    if path.trim().is_empty() {
        return Err("path cannot be empty".to_string());
    }
    let raw_path = PathBuf::from(path);
    let resolved = if raw_path.is_absolute() {
        raw_path
    } else {
        let base = cwd
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
        base.join(raw_path)
    };
    if zxcz_core::sensitive_paths::is_host_identity_path(&resolved.to_string_lossy())
        || resolved.canonicalize().ok().is_some_and(|canon| {
            zxcz_core::sensitive_paths::is_host_identity_path(&canon.to_string_lossy())
        })
    {
        return Err("path is restricted by host privacy policy".to_string());
    }
    let mut parent_for_policy = if resolved.exists() {
        resolved.clone()
    } else {
        resolved
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| resolved.clone())
    };
    while !parent_for_policy.exists() {
        let Some(parent) = parent_for_policy.parent() else {
            break;
        };
        parent_for_policy = parent.to_path_buf();
    }
    cwd_allowed(policy, &parent_for_policy)?;
    Ok(resolved)
}

#[cfg(test)]
pub(crate) fn is_basic_file_request_kind(kind: &str) -> bool {
    matches!(
        kind,
        "file_read"
            | "file_untracked_preview"
            | "file_write"
            | "file_list"
            | "file_list_page"
            | "file_project_overview"
            | "file_delete_project_files"
    )
}

pub(crate) fn handle_basic_file_request(
    policy: &RunnerPolicy,
    operation: &RunnerFileOperation,
    resolved: &Path,
    start: Instant,
) -> CommandResult {
    let request = operation.payload();
    match operation {
        RunnerFileOperation::Read(_) => handle_file_read_request(policy, request, resolved, start),
        RunnerFileOperation::Write(_) => {
            handle_file_write_request(policy, request, resolved, start)
        }
        RunnerFileOperation::List(_) => handle_file_list_request(resolved, start),
        RunnerFileOperation::ListPage(_) => directory_page::handle(request, resolved, start),
        RunnerFileOperation::ProjectOverview(_) => handle_project_overview_request(request, start),
        RunnerFileOperation::DeleteProjectFiles(_) => {
            handle_delete_project_files_request(policy, request, resolved, start)
        }
        _ => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some("file operation is not a basic file request".to_string()),
        },
    }
}

const MAX_DELETE_PROJECT_FILES_PATHS: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteProjectFilesPayload {
    paths: Vec<String>,
}

fn validate_delete_project_file_path(path: &str, extra_globs: &[String]) -> bool {
    if path.is_empty() || path == "." || path.contains('\0') {
        return false;
    }
    let raw = Path::new(path);
    if raw.is_absolute() || is_sensitive_edit_or_extra_path(path, extra_globs) {
        return false;
    }
    raw.components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
}

fn canonical_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cursor = Some(path);
    while let Some(candidate) = cursor {
        match candidate.canonicalize() {
            Ok(canonical) => return Some(canonical),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                cursor = candidate.parent();
            }
            Err(_) => return None,
        }
    }
    None
}

fn delete_project_files_error(start: Instant, message: &'static str) -> CommandResult {
    CommandResult {
        exit_code: None,
        stdout: None,
        stderr: None,
        duration_ms: Some(start.elapsed().as_millis() as u64),
        error: Some(message.to_string()),
    }
}

fn handle_delete_project_files_request(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    resolved_project_root: &Path,
    start: Instant,
) -> CommandResult {
    let Some(payload) = request
        .content
        .as_deref()
        .and_then(|raw| serde_json::from_str::<DeleteProjectFilesPayload>(raw).ok())
    else {
        return delete_project_files_error(start, "invalid delete_project_files payload");
    };
    if payload.paths.is_empty()
        || payload.paths.len() > MAX_DELETE_PROJECT_FILES_PATHS
        || payload.paths.iter().any(|path| {
            !validate_delete_project_file_path(path, &policy.extra_sensitive_path_globs)
        })
    {
        return delete_project_files_error(
            start,
            "delete_project_files request contains a refused path",
        );
    }
    let canonical_root = match resolved_project_root.canonicalize() {
        Ok(root) => root,
        Err(_) => {
            return delete_project_files_error(
                start,
                "delete_project_files project root is unavailable",
            )
        }
    };

    for path in &payload.paths {
        let target = canonical_root.join(path);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) => {
                if metadata.file_type().is_dir() {
                    return delete_project_files_error(
                        start,
                        "delete_project_files refuses directory targets",
                    );
                }
                let containment = if metadata.file_type().is_symlink() {
                    target
                        .parent()
                        .and_then(|parent| parent.canonicalize().ok())
                } else {
                    target.canonicalize().ok()
                };
                if !containment.as_ref().is_some_and(|candidate| {
                    zxcz_runner_config::paths::path_is_within(candidate, &canonical_root)
                }) {
                    return delete_project_files_error(
                        start,
                        "delete_project_files target is outside the project",
                    );
                }
                if let Some(candidate) = containment.as_ref() {
                    if let Ok(rel) = candidate.strip_prefix(&canonical_root) {
                        let canonical_rel = if metadata.file_type().is_symlink() {
                            target
                                .file_name()
                                .map(|name| rel.join(name))
                                .unwrap_or_else(|| rel.to_path_buf())
                        } else {
                            rel.to_path_buf()
                        };
                        let rel_str = canonical_rel
                            .components()
                            .filter_map(|c| c.as_os_str().to_str())
                            .collect::<Vec<_>>()
                            .join("/");
                        if !rel_str.is_empty()
                            && is_sensitive_edit_or_extra_path(
                                &rel_str,
                                &policy.extra_sensitive_path_globs,
                            )
                        {
                            return delete_project_files_error(
                                start,
                                "delete_project_files request contains a refused path",
                            );
                        }
                    }
                }
                match std::fs::remove_file(&target) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return delete_project_files_error(start, "delete_project_files failed")
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(ancestor) =
                    canonical_existing_ancestor(target.parent().unwrap_or(&canonical_root))
                else {
                    return delete_project_files_error(
                        start,
                        "delete_project_files parent is unavailable",
                    );
                };
                if !zxcz_runner_config::paths::path_is_within(&ancestor, &canonical_root) {
                    return delete_project_files_error(
                        start,
                        "delete_project_files target is outside the project",
                    );
                }
            }
            Err(_) => return delete_project_files_error(start, "delete_project_files failed"),
        }
    }

    let output = serde_json::json!({
        "deleted_paths": payload.paths,
    });
    CommandResult {
        exit_code: Some(0),
        stdout: Some(output.to_string()),
        stderr: Some(String::new()),
        duration_ms: Some(start.elapsed().as_millis() as u64),
        error: None,
    }
}

#[derive(Debug, Default, Deserialize)]
struct ProjectOverviewRunnerOptions {
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

fn handle_project_overview_request(request: &RunnerFilePayload, start: Instant) -> CommandResult {
    let Some(project_root) = request.cwd.as_deref() else {
        return CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some("project_overview request missing project root".to_string()),
        };
    };
    let requested_path = request.path.as_str();
    let options = match request.content.as_deref() {
        Some(payload) => match serde_json::from_str::<ProjectOverviewRunnerOptions>(payload) {
            Ok(options) => options,
            Err(error) => {
                return CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(format!("invalid project_overview options: {error}")),
                }
            }
        },
        None => ProjectOverviewRunnerOptions::default(),
    };
    match build_project_overview(
        Path::new(project_root),
        requested_path,
        options.max_depth,
        options.limit,
    ) {
        Ok(output) => CommandResult {
            exit_code: Some(0),
            stdout: Some(output.to_string()),
            stderr: Some(String::new()),
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: None,
        },
        Err(error) => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(error),
        },
    }
}

fn read_file_reason_from_io(error: &std::io::Error) -> ReadFileReason {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::EISDIR) {
        return ReadFileReason::NotFile;
    }
    if error.to_string().contains("not an ordinary file") {
        return ReadFileReason::NotFile;
    }
    match error.kind() {
        std::io::ErrorKind::NotFound => ReadFileReason::NotFound,
        std::io::ErrorKind::PermissionDenied => ReadFileReason::PermissionDenied,
        std::io::ErrorKind::InvalidData => ReadFileReason::InvalidUtf8,
        _ => ReadFileReason::IoError,
    }
}

fn read_file_reason_message(reason: ReadFileReason) -> String {
    format!("read_file failed: {}", reason.as_str())
}

fn relative_path_escapes_root_lexically(path: &str) -> bool {
    let mut depth: isize = 0;
    for component in Path::new(path).components() {
        match component {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return true,
        }
    }
    false
}

const MAX_CONFINED_SYMLINK_HOPS: usize = 40;

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(
                    out.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(component.as_os_str());
                }
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

enum PendingPathStep {
    Parent,
    Normal(std::ffi::OsString),
}

fn push_relative_steps_front(
    pending: &mut std::collections::VecDeque<PendingPathStep>,
    path: &Path,
) {
    let mut steps = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => steps.push(PendingPathStep::Parent),
            std::path::Component::Normal(seg) => {
                steps.push(PendingPathStep::Normal(seg.to_os_string()))
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    for step in steps.into_iter().rev() {
        pending.push_front(step);
    }
}

fn classify_escaped_target(
    base: &Path,
    pending: &std::collections::VecDeque<PendingPathStep>,
) -> ReadFileReason {
    let mut full = base.to_path_buf();
    for step in pending {
        match step {
            PendingPathStep::Parent => full.push(".."),
            PendingPathStep::Normal(seg) => full.push(seg),
        }
    }
    let normalized = lexical_normalize_path(&full);
    if zxcz_core::sensitive_paths::is_host_identity_path(&normalized.to_string_lossy()) {
        ReadFileReason::SensitivePath
    } else {
        ReadFileReason::OutsideProject
    }
}

fn strip_boundary_prefix_if_non_escaping<'a>(
    abs_path: &'a Path,
    canonical_boundary: &Path,
    raw_boundary: &Path,
) -> Option<&'a Path> {
    if let Ok(rel) = abs_path.strip_prefix(canonical_boundary) {
        return Some(rel);
    }
    if let Ok(rel) = abs_path.strip_prefix(raw_boundary) {
        if !relative_path_escapes_root_lexically(&rel.to_string_lossy()) {
            return Some(rel);
        }
    }
    None
}

/// Resolve `candidate` strictly component-by-component within
/// `canonical_boundary` without ever issuing `stat`/`lstat`/`read_link`
/// outside `canonical_boundary`.
///
/// - Any lexical or intermediate symlink hop that leaves `canonical_boundary`
///   immediately fails with `SensitivePath` (for host-identity targets such as
///   `/etc/machine-info`) or `OutsideProject`, even if a subsequent component
///   would bounce back into `canonical_boundary` (closing external path
///   existence side channels on both success and failure paths).
/// - Legitimate dangling symlinks whose resolved target remains strictly inside
///   `canonical_boundary` (and is neither a host-identity nor a secret path)
///   return `read_file_reason_from_io(&err)` (e.g. `NotFound`).
#[cfg(not(unix))]
fn resolve_confined_path(
    canonical_boundary: &Path,
    raw_boundary: &Path,
    candidate: &Path,
    extra_globs: &[String],
) -> Result<PathBuf, ReadFileReason> {
    let mut pending: std::collections::VecDeque<PendingPathStep> =
        std::collections::VecDeque::new();
    let mut current = canonical_boundary.to_path_buf();

    if candidate.is_absolute() {
        let Some(rel) =
            strip_boundary_prefix_if_non_escaping(candidate, canonical_boundary, raw_boundary)
        else {
            return Err(classify_escaped_target(candidate, &pending));
        };
        push_relative_steps_front(&mut pending, rel);
    } else {
        push_relative_steps_front(&mut pending, candidate);
    }

    let mut hops = 0usize;
    while let Some(step) = pending.pop_front() {
        match step {
            PendingPathStep::Parent => {
                if current == canonical_boundary {
                    return Err(classify_escaped_target(&current.join(".."), &pending));
                }
                current.pop();
            }
            PendingPathStep::Normal(seg) => {
                let next = current.join(&seg);
                if zxcz_core::sensitive_paths::is_host_identity_path(&next.to_string_lossy()) {
                    return Err(ReadFileReason::SensitivePath);
                }
                match std::fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_CONFINED_SYMLINK_HOPS {
                            return Err(ReadFileReason::IoError);
                        }
                        let Ok(link_target) = std::fs::read_link(&next) else {
                            return Err(ReadFileReason::OutsideProject);
                        };
                        if link_target.is_absolute() {
                            if let Some(rel) = strip_boundary_prefix_if_non_escaping(
                                &link_target,
                                canonical_boundary,
                                raw_boundary,
                            ) {
                                current = canonical_boundary.to_path_buf();
                                push_relative_steps_front(&mut pending, rel);
                            } else {
                                return Err(classify_escaped_target(&link_target, &pending));
                            }
                        } else {
                            push_relative_steps_front(&mut pending, &link_target);
                        }
                    }
                    Ok(meta) => {
                        if !pending.is_empty() && !meta.file_type().is_dir() {
                            let mut final_path = next;
                            for rem in &pending {
                                match rem {
                                    PendingPathStep::Parent => final_path.push(".."),
                                    PendingPathStep::Normal(s) => final_path.push(s),
                                }
                            }
                            let normalized = lexical_normalize_path(&final_path);
                            if zxcz_core::sensitive_paths::is_host_identity_path(
                                &normalized.to_string_lossy(),
                            ) {
                                return Err(ReadFileReason::SensitivePath);
                            }
                            if !zxcz_runner_config::paths::path_is_within(
                                &normalized,
                                canonical_boundary,
                            ) {
                                return Err(ReadFileReason::OutsideProject);
                            }
                            return Err(ReadFileReason::IoError);
                        }
                        current = next;
                    }
                    Err(err) => {
                        let mut final_path = next;
                        for rem in &pending {
                            match rem {
                                PendingPathStep::Parent => final_path.push(".."),
                                PendingPathStep::Normal(s) => final_path.push(s),
                            }
                        }
                        let normalized = lexical_normalize_path(&final_path);
                        if zxcz_core::sensitive_paths::is_host_identity_path(
                            &normalized.to_string_lossy(),
                        ) {
                            return Err(ReadFileReason::SensitivePath);
                        }
                        if !zxcz_runner_config::paths::path_is_within(
                            &normalized,
                            canonical_boundary,
                        ) {
                            return Err(ReadFileReason::OutsideProject);
                        }
                        if let Ok(rel) = normalized.strip_prefix(canonical_boundary) {
                            if is_secret_or_extra_sensitive_path(
                                &rel.to_string_lossy(),
                                extra_globs,
                            ) {
                                return Err(ReadFileReason::SensitivePath);
                            }
                        }
                        return Err(read_file_reason_from_io(&err));
                    }
                }
            }
        }
    }

    if zxcz_core::sensitive_paths::is_host_identity_path(&current.to_string_lossy()) {
        return Err(ReadFileReason::SensitivePath);
    }
    if !zxcz_runner_config::paths::path_is_within(&current, canonical_boundary) {
        return Err(ReadFileReason::OutsideProject);
    }
    Ok(current)
}

#[cfg(unix)]
fn readlinkat_confined(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> std::io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let mut cap = 1024usize;
    const MAX_CAP: usize = 64 * 1024;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe {
            libc::readlinkat(
                dir_fd,
                name.as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let len = n as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_vec(buf)));
        }
        if cap >= MAX_CAP {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "symlink target too long",
            ));
        }
        cap = (cap * 2).min(MAX_CAP);
    }
}

#[cfg(unix)]
fn classify_unopened_tail(
    canonical_boundary: &Path,
    next: &Path,
    pending: &std::collections::VecDeque<PendingPathStep>,
    extra_globs: &[String],
    io_err: Option<&std::io::Error>,
) -> ReadFileReason {
    let mut final_path = next.to_path_buf();
    for rem in pending {
        match rem {
            PendingPathStep::Parent => final_path.push(".."),
            PendingPathStep::Normal(s) => final_path.push(s),
        }
    }
    let normalized = lexical_normalize_path(&final_path);
    if zxcz_core::sensitive_paths::is_host_identity_path(&normalized.to_string_lossy()) {
        return ReadFileReason::SensitivePath;
    }
    if !zxcz_runner_config::paths::path_is_within(&normalized, canonical_boundary) {
        return ReadFileReason::OutsideProject;
    }
    if let Ok(rel) = normalized.strip_prefix(canonical_boundary) {
        if is_secret_or_extra_sensitive_path(&rel.to_string_lossy(), extra_globs) {
            return ReadFileReason::SensitivePath;
        }
    }
    io_err.map_or(ReadFileReason::IoError, read_file_reason_from_io)
}

/// TOCTOU-free dirfd-confined path resolution and regular-file open on Unix.
///
/// Walks `candidate` component by component relative to the pinned `boundary_fd`
/// using `fstatat(AT_SYMLINK_NOFOLLOW)`, `readlinkat`, and `openat(O_NOFOLLOW |
/// O_CLOEXEC)` so a concurrently swapped ancestor directory can never redirect
/// resolution outside `canonical_boundary` or leak external path existence.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn open_confined_regular_file_unix(
    boundary_fd: std::os::fd::RawFd,
    canonical_boundary: &Path,
    raw_boundary: &Path,
    candidate: &Path,
    request_path: &str,
    enclosing_project_root: Option<&Path>,
    is_sub_repo: bool,
    extra_globs: &[String],
    before_leaf: impl FnOnce(),
) -> Result<(std::fs::File, PathBuf), ReadFileReason> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let mut pending: std::collections::VecDeque<PendingPathStep> =
        std::collections::VecDeque::new();
    let mut dir_stack: Vec<OwnedFd> = Vec::new();
    let mut current = canonical_boundary.to_path_buf();

    if candidate.is_absolute() {
        let Some(rel) =
            strip_boundary_prefix_if_non_escaping(candidate, canonical_boundary, raw_boundary)
        else {
            return Err(classify_escaped_target(candidate, &pending));
        };
        push_relative_steps_front(&mut pending, rel);
    } else {
        push_relative_steps_front(&mut pending, candidate);
    }

    let mut hops = 0usize;
    while let Some(step) = pending.pop_front() {
        match step {
            PendingPathStep::Parent => {
                if dir_stack.is_empty() {
                    return Err(classify_escaped_target(&current.join(".."), &pending));
                }
                dir_stack.pop();
                current.pop();
            }
            PendingPathStep::Normal(seg) => {
                let next = current.join(&seg);
                if zxcz_core::sensitive_paths::is_host_identity_path(&next.to_string_lossy()) {
                    return Err(ReadFileReason::SensitivePath);
                }
                let c_seg =
                    CString::new(seg.as_bytes()).map_err(|_| ReadFileReason::InvalidPath)?;
                let cur_fd = dir_stack.last().map_or(boundary_fd, AsRawFd::as_raw_fd);
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                let rc = unsafe {
                    libc::fstatat(
                        cur_fd,
                        c_seg.as_ptr(),
                        st.as_mut_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(classify_unopened_tail(
                        canonical_boundary,
                        &next,
                        &pending,
                        extra_globs,
                        Some(&err),
                    ));
                }
                let mode = unsafe { st.assume_init().st_mode } & libc::S_IFMT;
                if mode == libc::S_IFLNK {
                    hops += 1;
                    if hops > MAX_CONFINED_SYMLINK_HOPS {
                        return Err(ReadFileReason::IoError);
                    }
                    let Ok(link_target) = readlinkat_confined(cur_fd, &c_seg) else {
                        return Err(ReadFileReason::OutsideProject);
                    };
                    if link_target.is_absolute() {
                        if let Some(rel) = strip_boundary_prefix_if_non_escaping(
                            &link_target,
                            canonical_boundary,
                            raw_boundary,
                        ) {
                            dir_stack.clear();
                            current = canonical_boundary.to_path_buf();
                            push_relative_steps_front(&mut pending, rel);
                        } else {
                            return Err(classify_escaped_target(&link_target, &pending));
                        }
                    } else {
                        push_relative_steps_front(&mut pending, &link_target);
                    }
                    continue;
                }

                if !pending.is_empty() {
                    if mode != libc::S_IFDIR {
                        return Err(classify_unopened_tail(
                            canonical_boundary,
                            &next,
                            &pending,
                            extra_globs,
                            None,
                        ));
                    }
                    let fd = unsafe {
                        libc::openat(
                            cur_fd,
                            c_seg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::ELOOP) {
                            return Err(ReadFileReason::OutsideProject);
                        }
                        return Err(classify_unopened_tail(
                            canonical_boundary,
                            &next,
                            &pending,
                            extra_globs,
                            Some(&err),
                        ));
                    }
                    dir_stack.push(unsafe { OwnedFd::from_raw_fd(fd) });
                    current = next;
                    continue;
                }

                // Final leaf component: enforce containment and secret-path
                // policies before opening directly relative to the pinned `cur_fd`.
                if zxcz_core::sensitive_paths::is_host_identity_path(&next.to_string_lossy()) {
                    return Err(ReadFileReason::SensitivePath);
                }
                if !zxcz_runner_config::paths::path_is_within(&next, canonical_boundary) {
                    return Err(ReadFileReason::OutsideProject);
                }
                if let Some(project_root) = enclosing_project_root {
                    if !zxcz_runner_config::paths::path_is_within(&next, project_root) {
                        return Err(ReadFileReason::OutsideProject);
                    }
                }
                let boundary_rel = next
                    .strip_prefix(canonical_boundary)
                    .map_err(|_| ReadFileReason::InvalidPath)?;
                if is_secret_or_extra_sensitive_path(request_path, extra_globs)
                    || is_secret_or_extra_sensitive_path(
                        &boundary_rel.to_string_lossy(),
                        extra_globs,
                    )
                {
                    return Err(ReadFileReason::SensitivePath);
                }
                if let Some(project_root) = enclosing_project_root {
                    let project_rel = next
                        .strip_prefix(project_root)
                        .map_err(|_| ReadFileReason::InvalidPath)?;
                    if is_secret_or_extra_sensitive_path(
                        &project_rel.to_string_lossy(),
                        extra_globs,
                    ) {
                        return Err(ReadFileReason::SensitivePath);
                    }
                }
                if mode != libc::S_IFREG {
                    return Err(ReadFileReason::NotFile);
                }

                before_leaf();

                let fd = unsafe {
                    libc::openat(
                        cur_fd,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        return Err(if is_sub_repo {
                            ReadFileReason::OutsideProject
                        } else {
                            read_file_reason_from_io(&err)
                        });
                    }
                    if err.raw_os_error() == Some(libc::EISDIR) {
                        return Err(ReadFileReason::NotFile);
                    }
                    if err.kind() == std::io::ErrorKind::NotFound
                        && !super::file_access::unix_dir_still_current(&current, cur_fd)
                    {
                        return Err(if is_sub_repo {
                            ReadFileReason::OutsideProject
                        } else {
                            ReadFileReason::IoError
                        });
                    }
                    return Err(read_file_reason_from_io(&err));
                }
                let file = unsafe { std::fs::File::from_raw_fd(fd) };
                let meta = file
                    .metadata()
                    .map_err(|err| read_file_reason_from_io(&err))?;
                if !meta.is_file() || meta.file_type().is_symlink() {
                    return Err(ReadFileReason::NotFile);
                }
                if !super::file_access::unix_dir_still_current(&current, cur_fd) {
                    return Err(if is_sub_repo {
                        ReadFileReason::OutsideProject
                    } else {
                        ReadFileReason::IoError
                    });
                }
                return Ok((file, next));
            }
        }
    }

    // Request named the boundary directory itself (no leaf file component).
    Err(ReadFileReason::NotFile)
}

#[cfg(test)]
pub(crate) fn open_file_read_target_in_project_with_hook(
    request: &RunnerFilePayload,
    resolved: &Path,
    before_leaf: impl FnOnce(),
) -> Result<(std::fs::File, PathBuf), ReadFileReason> {
    open_file_read_target_in_project_with_policy_and_hook(&[], request, resolved, before_leaf)
}

pub(crate) fn open_file_read_target_in_project_with_policy_and_hook(
    extra_globs: &[String],
    request: &RunnerFilePayload,
    resolved: &Path,
    before_leaf: impl FnOnce(),
) -> Result<(std::fs::File, PathBuf), ReadFileReason> {
    let raw_project_root = request.cwd.as_deref().ok_or(ReadFileReason::InvalidPath)?;
    let raw_project_root_path = Path::new(raw_project_root);
    let project_root = raw_project_root_path
        .canonicalize()
        .map_err(|error| read_file_reason_from_io(&error))?;

    if let Some(raw_sub_repo) = request.sub_repo.as_deref() {
        let norm_sub_repo = zxcz_core::git_snapshot::validate_sub_repo_relative_path(raw_sub_repo)
            .map_err(|_| ReadFileReason::InvalidPath)?;
        let sub_as_dir = format!("{norm_sub_repo}/x");
        if is_secret_or_extra_sensitive_path(&norm_sub_repo, extra_globs)
            || is_secret_or_extra_sensitive_path(&sub_as_dir, extra_globs)
            || zxcz_workspace::path_policy::project_overview_protected_path(&norm_sub_repo)
            || zxcz_workspace::path_policy::project_overview_protected_path(&sub_as_dir)
        {
            return Err(ReadFileReason::SensitivePath);
        }
        if request.path.is_empty() || request.path.contains(['\\', '\0']) {
            return Err(ReadFileReason::InvalidPath);
        }
        if Path::new(&request.path).is_absolute()
            || relative_path_escapes_root_lexically(&request.path)
        {
            return Err(ReadFileReason::OutsideProject);
        }
        let sub_repo_path = project_root.join(&norm_sub_repo);
        #[cfg(unix)]
        let (root_fd, sub_fd, canonical_sub_repo) = {
            use std::os::fd::AsRawFd;
            let root_fd = super::file_access::open_unix_directory_pinned(&project_root)
                .map_err(|error| read_file_reason_from_io(&error))?;
            let sub_fd = super::file_access::open_subdir_under_pinned_dir_unix(
                root_fd.as_raw_fd(),
                Path::new(&norm_sub_repo),
            )
            .map_err(|error| {
                if error.raw_os_error() == Some(libc::ELOOP) {
                    ReadFileReason::OutsideProject
                } else {
                    read_file_reason_from_io(&error)
                }
            })?;
            super::file_access::verify_pinned_sub_repo_git_worktree_unix(
                sub_fd.as_raw_fd(),
                &sub_repo_path,
                &project_root,
            )
            .map_err(|code| {
                if code == "not_a_git_repository" {
                    ReadFileReason::InvalidPath
                } else {
                    ReadFileReason::OutsideProject
                }
            })?;
            let canonical_sub_repo = sub_repo_path
                .canonicalize()
                .map_err(|error| read_file_reason_from_io(&error))?;
            if !zxcz_runner_config::paths::path_is_within(&canonical_sub_repo, &project_root)
                || !super::file_access::unix_dir_still_current(&sub_repo_path, sub_fd.as_raw_fd())
            {
                return Err(ReadFileReason::OutsideProject);
            }
            (root_fd, sub_fd, canonical_sub_repo)
        };
        #[cfg(not(unix))]
        let canonical_sub_repo = {
            let mut cursor = project_root.clone();
            for segment in norm_sub_repo.split('/') {
                cursor.push(segment);
                let meta = std::fs::symlink_metadata(&cursor)
                    .map_err(|error| read_file_reason_from_io(&error))?;
                if meta.file_type().is_symlink() {
                    return Err(ReadFileReason::OutsideProject);
                }
            }
            let dot_git_meta = std::fs::symlink_metadata(sub_repo_path.join(".git"))
                .map_err(|error| read_file_reason_from_io(&error))?;
            if dot_git_meta.file_type().is_symlink() {
                return Err(ReadFileReason::OutsideProject);
            }
            let canonical_sub_repo = sub_repo_path
                .canonicalize()
                .map_err(|error| read_file_reason_from_io(&error))?;
            if !zxcz_runner_config::paths::path_is_within(&canonical_sub_repo, &project_root) {
                return Err(ReadFileReason::OutsideProject);
            }
            canonical_sub_repo
        };
        let candidate = sub_repo_path.join(&request.path);
        if zxcz_core::sensitive_paths::is_host_identity_path(&candidate.to_string_lossy()) {
            return Err(ReadFileReason::SensitivePath);
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let (file, target) = open_confined_regular_file_unix(
                sub_fd.as_raw_fd(),
                &canonical_sub_repo,
                &sub_repo_path,
                &candidate,
                &request.path,
                Some(&project_root),
                true,
                extra_globs,
                before_leaf,
            )?;
            if !super::file_access::unix_dir_still_current(&sub_repo_path, sub_fd.as_raw_fd())
                || !super::file_access::unix_dir_still_current(&project_root, root_fd.as_raw_fd())
            {
                return Err(ReadFileReason::OutsideProject);
            }
            return Ok((file, target));
        }
        #[cfg(not(unix))]
        {
            let target = resolve_confined_path(
                &canonical_sub_repo,
                &sub_repo_path,
                &candidate,
                extra_globs,
            )?;
            if !zxcz_runner_config::paths::path_is_within(&target, &canonical_sub_repo)
                || !zxcz_runner_config::paths::path_is_within(&target, &project_root)
            {
                return Err(ReadFileReason::OutsideProject);
            }
            if zxcz_core::sensitive_paths::is_host_identity_path(&target.to_string_lossy()) {
                return Err(ReadFileReason::SensitivePath);
            }
            let sub_relative = target
                .strip_prefix(&canonical_sub_repo)
                .map_err(|_| ReadFileReason::InvalidPath)?;
            let project_relative = target
                .strip_prefix(&project_root)
                .map_err(|_| ReadFileReason::InvalidPath)?;
            if is_secret_or_extra_sensitive_path(&request.path, extra_globs)
                || is_secret_or_extra_sensitive_path(&sub_relative.to_string_lossy(), extra_globs)
                || is_secret_or_extra_sensitive_path(
                    &project_relative.to_string_lossy(),
                    extra_globs,
                )
            {
                return Err(ReadFileReason::SensitivePath);
            }
            if !target.is_file() {
                return Err(ReadFileReason::NotFile);
            }
            let _ = before_leaf;
            let file = super::file_access::open_regular_file(&target)
                .map_err(|error| read_file_reason_from_io(&error))?;
            return Ok((file, target));
        }
    }

    if zxcz_core::sensitive_paths::is_host_identity_path(&request.path)
        || zxcz_core::sensitive_paths::is_host_identity_path(&resolved.to_string_lossy())
    {
        return Err(ReadFileReason::SensitivePath);
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let root_fd = super::file_access::open_unix_directory_pinned(&project_root)
            .map_err(|error| read_file_reason_from_io(&error))?;
        let (file, target) = open_confined_regular_file_unix(
            root_fd.as_raw_fd(),
            &project_root,
            raw_project_root_path,
            resolved,
            &request.path,
            None,
            false,
            extra_globs,
            before_leaf,
        )?;
        if !super::file_access::unix_dir_still_current(&project_root, root_fd.as_raw_fd()) {
            return Err(ReadFileReason::IoError);
        }
        Ok((file, target))
    }
    #[cfg(not(unix))]
    {
        let target =
            resolve_confined_path(&project_root, raw_project_root_path, resolved, extra_globs)?;
        if zxcz_core::sensitive_paths::is_host_identity_path(&target.to_string_lossy()) {
            return Err(ReadFileReason::SensitivePath);
        }
        if !zxcz_runner_config::paths::path_is_within(&target, &project_root) {
            return Err(ReadFileReason::OutsideProject);
        }
        let relative = target
            .strip_prefix(&project_root)
            .map_err(|_| ReadFileReason::InvalidPath)?;
        if is_secret_or_extra_sensitive_path(&request.path, extra_globs)
            || is_secret_or_extra_sensitive_path(&relative.to_string_lossy(), extra_globs)
        {
            return Err(ReadFileReason::SensitivePath);
        }
        if !target.is_file() {
            return Err(ReadFileReason::NotFile);
        }
        let _ = before_leaf;
        let file = super::file_access::open_regular_file(&target)
            .map_err(|error| read_file_reason_from_io(&error))?;
        Ok((file, target))
    }
}

pub(super) fn open_file_read_target_in_project(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    resolved: &Path,
) -> Result<(std::fs::File, PathBuf), ReadFileReason> {
    open_file_read_target_in_project_with_policy_and_hook(
        &policy.extra_sensitive_path_globs,
        request,
        resolved,
        || {},
    )
}

fn handle_file_read_request(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    resolved: &Path,
    start: Instant,
) -> CommandResult {
    let (file, _) = match open_file_read_target_in_project(policy, request, resolved) {
        Ok(opened) => opened,
        Err(reason) => {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: Some(read_file_reason_message(reason)),
            };
        }
    };
    handle_opened_file_read_request(policy, request, file, start)
}

pub(super) fn handle_opened_file_read_request(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    file: std::fs::File,
    start: Instant,
) -> CommandResult {
    // The transport cap (`max_bytes`) is clamped to the shared content budget so
    // the runner never emits a range the server's model output limit cannot
    // hold. The server always sends an explicit `start_line`/`end_line` for
    // `read_file`, so this branch returns the canonical v1 envelope.
    let max = request
        .max_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .min(policy.max_output_bytes);
    let (Some(start_line), Some(end_line)) = (request.start_line, request.end_line) else {
        return CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some("invalid line range for file_read".to_string()),
        };
    };
    handle_file_read_range_request(file, start_line, end_line, max, start)
}

#[derive(Serialize)]
struct FileReadRangeEnvelope<'a> {
    format: &'static str,
    content: &'a str,
    sha256: &'a str,
    total_lines: usize,
    start_line: usize,
    limit: usize,
}

struct BoundedJsonVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl std::io::Write for BoundedJsonVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match self.buf.len().checked_add(data.len()) {
            Some(next) if next <= self.limit => {
                if next > self.buf.capacity() {
                    let target = self
                        .buf
                        .capacity()
                        .saturating_mul(2)
                        .max(next)
                        .min(self.limit);
                    self.buf
                        .reserve_exact(target.saturating_sub(self.buf.len()));
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            _ => {
                self.exceeded = true;
                Err(std::io::Error::from(std::io::ErrorKind::WriteZero))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn handle_file_read_range_request(
    file: std::fs::File,
    start_line: usize,
    end_line: usize,
    max: usize,
    start: Instant,
) -> CommandResult {
    if start_line == 0 || end_line < start_line {
        return CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some("invalid line range for file_read".to_string()),
        };
    }

    // Reconstruct the shared effective range from the runner's inclusive
    // 1-based line window. The shared core owns line-counting, full-file
    // SHA-256, empty-line semantics, and content-budget enforcement, so the
    // runner no longer maintains its own range algorithm.
    let limit = end_line.saturating_sub(start_line).saturating_add(1);
    let range = zxcz_workspace::file_read_range::EffectiveRange::new(Some(start_line), Some(limit));
    match file_read_range::read_range_from_with_budget(file, range, max) {
        Ok(result) => {
            let envelope = FileReadRangeEnvelope {
                format: zxcz_core::legacy_compat::WIRE_FILE_READ_RANGE_FORMAT,
                content: &result.content,
                sha256: &result.sha256,
                total_lines: result.total_lines,
                start_line: result.start_line,
                limit: result.limit,
            };
            let output_cap = max.min(file_read_range::MAX_SERIALIZED_OUTPUT_BYTES);
            let mut writer = BoundedJsonVecWriter {
                buf: Vec::with_capacity(result.content.len().saturating_add(256).min(output_cap)),
                limit: output_cap,
                exceeded: false,
            };
            if serde_json::to_writer(&mut writer, &envelope).is_err() {
                if writer.exceeded {
                    return CommandResult {
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        duration_ms: Some(start.elapsed().as_millis() as u64),
                        error: Some("range output too large".to_string()),
                    };
                }
                return CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(read_file_reason_message(ReadFileReason::IoError)),
                };
            }
            CommandResult {
                exit_code: Some(0),
                stdout: Some(String::from_utf8(writer.buf).expect("JSON serialization is UTF-8")),
                stderr: Some(String::new()),
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: None,
            }
        }
        Err(error) => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(read_file_reason_message(error.reason)),
        },
    }
}

fn handle_file_write_request(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    resolved: &Path,
    start: Instant,
) -> CommandResult {
    if !policy.extra_sensitive_path_globs.is_empty() {
        let normalized_resolved = lexical_normalize_path(resolved);
        let mut candidates: Vec<String> = vec![request.path.clone()];
        if let Some(cwd) = request.cwd.as_deref() {
            let raw_cwd = lexical_normalize_path(Path::new(cwd));
            if let Ok(rel) = normalized_resolved.strip_prefix(&raw_cwd) {
                candidates.push(rel.to_string_lossy().into_owned());
            }
            if let Ok(canon_cwd) = Path::new(cwd).canonicalize() {
                if let Ok(rel) = normalized_resolved.strip_prefix(&canon_cwd) {
                    candidates.push(rel.to_string_lossy().into_owned());
                }
                if let (Some(parent), Some(name)) = (resolved.parent(), resolved.file_name()) {
                    if let Some(canon_parent) = canonical_existing_ancestor(parent) {
                        let tail = parent
                            .strip_prefix(&canon_parent)
                            .ok()
                            .map(|t| canon_parent.join(t).join(name))
                            .unwrap_or_else(|| canon_parent.join(name));
                        if let Ok(rel) = tail.strip_prefix(&canon_cwd) {
                            candidates.push(rel.to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }
        if candidates.iter().any(|candidate| {
            zxcz_runner_config::path_matches_any_sensitive_glob(
                candidate,
                &policy.extra_sensitive_path_globs,
            )
        }) {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: Some("refusing to write sensitive path".to_string()),
            };
        }
    }
    let content = request.content.clone().unwrap_or_default();
    if content.len() > policy.max_output_bytes {
        return CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(format!(
                "content too large: {} bytes exceeds max_output_bytes {}",
                content.len(),
                policy.max_output_bytes
            )),
        };
    }
    if let Some(expected) = request.expected_sha256.as_deref() {
        match std::fs::read(resolved) {
            Ok(existing) => {
                let actual = sha256_hex_bytes(&existing);
                if !actual.eq_ignore_ascii_case(expected) {
                    return CommandResult {
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        duration_ms: Some(start.elapsed().as_millis() as u64),
                        error: Some(format!(
                            "expected_sha256 mismatch: expected {}, actual {}",
                            expected, actual
                        )),
                    };
                }
            }
            Err(e) => {
                return CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(format!(
                        "failed to read existing file for expected_sha256 {}: {}",
                        resolved.display(),
                        e
                    )),
                };
            }
        }
    }
    if request.create_dirs {
        if let Some(parent) = resolved.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(format!(
                        "failed to create parent directory {}: {}",
                        parent.display(),
                        e
                    )),
                };
            }
        }
    }
    match std::fs::write(resolved, content.as_bytes()) {
        Ok(()) => CommandResult {
            exit_code: Some(0),
            stdout: Some(content.len().to_string()),
            stderr: Some(String::new()),
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: None,
        },
        Err(e) => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(format!("failed to write {}: {}", resolved.display(), e)),
        },
    }
}

fn handle_file_list_request(resolved: &Path, start: Instant) -> CommandResult {
    match std::fs::read_dir(resolved) {
        Ok(entries) => {
            let mut names = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let suffix = entry
                    .file_type()
                    .ok()
                    .filter(|t| t.is_dir())
                    .map(|_| "/")
                    .unwrap_or("");
                names.push(format!("{}{}", name, suffix));
            }
            names.sort();
            CommandResult {
                exit_code: Some(0),
                stdout: Some(format!("{}\n", names.join("\n"))),
                stderr: Some(String::new()),
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: None,
            }
        }
        Err(e) => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(format!("failed to list {}: {}", resolved.display(), e)),
        },
    }
}

mod directory_page;

const UNTRACKED_PREVIEW_MAX_BYTES: usize = 8192;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UntrackedPreviewMeta {
    #[serde(default)]
    sub_repo: Option<String>,
}

fn untracked_preview_json(payload: serde_json::Value, start: Instant) -> CommandResult {
    CommandResult {
        exit_code: Some(0),
        stdout: Some(payload.to_string()),
        stderr: Some(String::new()),
        duration_ms: Some(start.elapsed().as_millis() as u64),
        error: None,
    }
}

fn untracked_preview_skip(
    reason: &'static str,
    bytes: Option<u64>,
    start: Instant,
) -> CommandResult {
    untracked_preview_json(
        serde_json::json!({"status": "skip", "reason": reason, "bytes": bytes}),
        start,
    )
}

fn path_is_protected(policy: &RunnerPolicy, path: &str) -> bool {
    is_secret_or_extra_sensitive_path(path, &policy.extra_sensitive_path_globs)
        || zxcz_workspace::path_policy::project_overview_protected_path(path)
}

pub(crate) fn handle_untracked_preview_request(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    start: Instant,
) -> CommandResult {
    handle_untracked_preview_request_with_hook(policy, request, start, || {})
}

pub(crate) fn handle_untracked_preview_request_with_hook(
    policy: &RunnerPolicy,
    request: &RunnerFilePayload,
    start: Instant,
    before_leaf: impl FnOnce(),
) -> CommandResult {
    let rel = request.path.as_str();
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains(['\\', '\0'])
        || rel.chars().any(char::is_control)
        || rel
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return untracked_preview_skip("sensitive_or_excluded_path", None, start);
    }
    let sub_repo = match request.content.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let Ok(meta) = serde_json::from_str::<UntrackedPreviewMeta>(raw) else {
                return untracked_preview_skip("read_error", None, start);
            };
            match meta.sub_repo.as_deref() {
                Some(raw_sub) => {
                    let Ok(norm) =
                        zxcz_core::git_snapshot::validate_sub_repo_relative_path(raw_sub)
                    else {
                        return untracked_preview_skip("sensitive_or_excluded_path", None, start);
                    };
                    if path_is_protected(policy, &norm)
                        || path_is_protected(policy, &format!("{norm}/x"))
                    {
                        return untracked_preview_skip("sensitive_or_excluded_path", None, start);
                    }
                    Some(norm)
                }
                None => None,
            }
        }
        _ => None,
    };
    let combined = sub_repo
        .as_deref()
        .map_or_else(|| rel.to_string(), |s| format!("{s}/{rel}"));
    if path_is_protected(policy, rel) || path_is_protected(policy, &combined) {
        return untracked_preview_skip("sensitive_or_excluded_path", None, start);
    }
    let Some(cwd) = request.cwd.as_deref().filter(|c| !c.trim().is_empty()) else {
        return untracked_preview_skip("read_error", None, start);
    };
    let Ok(canonical_root) = Path::new(cwd).canonicalize() else {
        return untracked_preview_skip("read_error", None, start);
    };
    let abs_candidate = canonical_root.join(&combined);
    if zxcz_core::sensitive_paths::is_host_identity_path(&abs_candidate.to_string_lossy())
        || abs_candidate.canonicalize().ok().is_some_and(|canon| {
            zxcz_core::sensitive_paths::is_host_identity_path(&canon.to_string_lossy())
        })
    {
        return untracked_preview_skip("sensitive_or_excluded_path", None, start);
    }
    #[cfg(not(unix))]
    {
        let _ = before_leaf;
        return untracked_preview_skip(
            if cwd_allowed(policy, &canonical_root).is_err() {
                "sensitive_or_excluded_path"
            } else {
                "read_error"
            },
            None,
            start,
        );
    }
    #[cfg(unix)]
    {
        use base64::Engine as _;
        use std::io::Read as _;
        use std::os::fd::AsRawFd;

        let root_fd = match super::file_access::open_unix_directory_pinned(&canonical_root) {
            Ok(fd) => fd,
            Err(err) => {
                return untracked_preview_skip(
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        "sensitive_or_excluded_path"
                    } else {
                        "read_error"
                    },
                    None,
                    start,
                );
            }
        };
        if cwd_allowed(policy, &canonical_root).is_err()
            || !super::file_access::unix_dir_still_current(&canonical_root, root_fd.as_raw_fd())
        {
            return untracked_preview_skip("sensitive_or_excluded_path", None, start);
        }
        let cap = request
            .max_bytes
            .unwrap_or(UNTRACKED_PREVIEW_MAX_BYTES)
            .min(UNTRACKED_PREVIEW_MAX_BYTES)
            .min(policy.max_output_bytes);
        let file_res = if let Some(sub) = sub_repo.as_deref() {
            let sub_path = canonical_root.join(sub);
            let sub_fd = match super::file_access::open_subdir_under_pinned_dir_unix(
                root_fd.as_raw_fd(),
                Path::new(sub),
            ) {
                Ok(fd) => fd,
                Err(err) => {
                    let reason = if err.kind() == std::io::ErrorKind::NotFound {
                        "not_a_git_repository"
                    } else {
                        "invalid_sub_repo"
                    };
                    return untracked_preview_json(
                        serde_json::json!({"status": "error", "reason": reason}),
                        start,
                    );
                }
            };
            if let Err(reason) = super::file_access::verify_pinned_sub_repo_git_worktree_unix(
                sub_fd.as_raw_fd(),
                &sub_path,
                &canonical_root,
            ) {
                return untracked_preview_json(
                    serde_json::json!({"status": "error", "reason": reason}),
                    start,
                );
            }
            super::file_access::open_regular_file_from_pinned_dir_unix(
                sub_fd.as_raw_fd(),
                &sub_path,
                Path::new(rel),
                before_leaf,
            )
        } else {
            super::file_access::open_regular_file_from_pinned_dir_unix(
                root_fd.as_raw_fd(),
                &canonical_root,
                Path::new(rel),
                before_leaf,
            )
        };
        let file = match file_res {
            Ok(f) => f,
            Err(err) => {
                let reason = if err.raw_os_error() == Some(libc::ELOOP) {
                    "sensitive_or_excluded_path"
                } else if err.kind() == std::io::ErrorKind::NotFound {
                    "not_found"
                } else {
                    "read_error"
                };
                return untracked_preview_skip(reason, None, start);
            }
        };
        if !super::file_access::unix_dir_still_current(&canonical_root, root_fd.as_raw_fd()) {
            return untracked_preview_skip("sensitive_or_excluded_path", None, start);
        }
        let mut buf =
            Vec::with_capacity(cap.saturating_add(1).min(UNTRACKED_PREVIEW_MAX_BYTES + 1));
        if file
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return untracked_preview_skip("read_error", None, start);
        }
        if buf.len() > cap {
            return untracked_preview_skip("too_large", Some(buf.len() as u64), start);
        }
        if crate::zxcz_runner::host_privacy::runtime_redaction_enabled() {
            let Ok(text) = std::str::from_utf8(&buf) else {
                return untracked_preview_skip("binary", Some(buf.len() as u64), start);
            };
            let mut redacted = crate::zxcz_runner::host_privacy::redact_file_content(text);
            if redacted.len() > cap {
                let mut end = cap;
                while end > 0 && !redacted.is_char_boundary(end) {
                    end -= 1;
                }
                redacted.truncate(end);
            }
            buf = redacted.into_bytes();
        }
        untracked_preview_json(
            serde_json::json!({"status": "ok", "bytes": buf.len(), "content_base64": base64::engine::general_purpose::STANDARD.encode(&buf)}),
            start,
        )
    }
}
