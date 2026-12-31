//! Deterministic, zero-LLM command output folding and reversible redacted log
//! spilling for high-noise test/build output.
//!
//! Safety invariants:
//! - Redaction (`host_privacy`) MUST run unconditionally on any log payload
//!   written to disk, regardless of `runtime_redaction_enabled()`.
//! - Short outputs and unrecognized command outputs pass through byte-for-byte
//!   unchanged.
//! - Failure blocks, diagnostics, stack traces, and summary lines are always
//!   preserved verbatim.
//! - Logs spill only into a validated, process-owned `.command-logs/` directory
//!   at the project root (using Unix `dirfd` / `openat` / `fstat` / `fchmod` /
//!   `unlinkat` to prevent TOCTOU races), keeping the path readable via
//!   existing project-confined `read_files` without adding any new tool.

#[cfg(unix)]
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MIN_LINES_TO_FOLD: usize = 40;
const MIN_BYTES_TO_FOLD: usize = 2048;
const MIN_NOISE_LINES_TO_FOLD: usize = 15;
const MIN_CONSECUTIVE_NOISE_RUN: usize = 3;
const CONTEXT_LINES_BEFORE_SIGNAL_OK: usize = 2;
const CONTEXT_LINES_AFTER_SIGNAL_OK: usize = 3;
const CONTEXT_LINES_BEFORE_SIGNAL_FAILED: usize = 4;
const CONTEXT_LINES_AFTER_SIGNAL_FAILED: usize = 6;
const FAILED_TAIL_PROTECT_LINES: usize = 20;

pub(crate) const COMMAND_LOGS_SUBDIR: &str = ".command-logs";
pub(crate) const DEFAULT_MAX_COMMAND_LOG_FILES: usize = 64;
pub(crate) const DEFAULT_MAX_COMMAND_LOG_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

static COMMAND_LOG_LOCK: Mutex<()> = Mutex::new(());
static MONOTONIC_TS_NANOS: AtomicU64 = AtomicU64::new(0);
static LOG_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FoldOutcome {
    pub(crate) text: String,
    pub(crate) folded_lines: usize,
    pub(crate) total_lines: usize,
    pub(crate) did_fold: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CommandLogLimits {
    pub(crate) max_files: usize,
    pub(crate) max_total_bytes: u64,
}

impl Default for CommandLogLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_COMMAND_LOG_FILES,
            max_total_bytes: DEFAULT_MAX_COMMAND_LOG_TOTAL_BYTES,
        }
    }
}

/// Conservatively fold high-noise test/build output lines while preserving all
/// failure signals, context lines, and summaries verbatim.
///
/// When `exit_code != Some(0)`, context windows around signal lines are widened
/// and the trailing tail of the output is protected unconditionally so failure
/// diagnostics remain intact.
pub(crate) fn fold_command_output(text: &str, exit_code: Option<i32>) -> FoldOutcome {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let total_lines = lines.len();

    if total_lines < MIN_LINES_TO_FOLD && text.len() < MIN_BYTES_TO_FOLD {
        return FoldOutcome {
            text: text.to_string(),
            folded_lines: 0,
            total_lines,
            did_fold: false,
        };
    }

    let failed_command = exit_code != Some(0);
    let context_before = if failed_command {
        CONTEXT_LINES_BEFORE_SIGNAL_FAILED
    } else {
        CONTEXT_LINES_BEFORE_SIGNAL_OK
    };
    let context_after = if failed_command {
        CONTEXT_LINES_AFTER_SIGNAL_FAILED
    } else {
        CONTEXT_LINES_AFTER_SIGNAL_OK
    };

    let mut is_noise = vec![false; total_lines];
    let mut protected = vec![false; total_lines];
    let mut in_cargo_failures_section = false;

    if failed_command {
        let tail_start = total_lines.saturating_sub(FAILED_TAIL_PROTECT_LINES);
        for slot in &mut protected[tail_start..total_lines] {
            *slot = true;
        }
    }

    for (idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();

        if trimmed == "failures:" {
            in_cargo_failures_section = true;
        }

        if in_cargo_failures_section || is_signal_line(trimmed) {
            let start = idx.saturating_sub(context_before);
            let end = (idx + context_after + 1).min(total_lines);
            for slot in &mut protected[start..end] {
                *slot = true;
            }
            if trimmed.starts_with("test result:") {
                in_cargo_failures_section = false;
            }
            continue;
        }

        if is_foldable_noise_line(line, trimmed) {
            is_noise[idx] = true;
        }
    }

    let mut foldable_count = 0usize;
    for idx in 0..total_lines {
        if protected[idx] {
            is_noise[idx] = false;
        } else if is_noise[idx] {
            foldable_count += 1;
        }
    }

    if foldable_count < MIN_NOISE_LINES_TO_FOLD {
        return FoldOutcome {
            text: text.to_string(),
            folded_lines: 0,
            total_lines,
            did_fold: false,
        };
    }

    let mut out = String::with_capacity(text.len() / 2);
    let mut folded_lines = 0usize;
    let mut idx = 0usize;
    while idx < total_lines {
        if !is_noise[idx] {
            out.push_str(lines[idx]);
            idx += 1;
            continue;
        }
        let run_start = idx;
        while idx < total_lines && is_noise[idx] {
            idx += 1;
        }
        let run_len = idx - run_start;
        if run_len >= MIN_CONSECUTIVE_NOISE_RUN {
            folded_lines += run_len;
            out.push_str(&format!("[... folded {run_len} noise lines ...]\n"));
        } else {
            for line in &lines[run_start..idx] {
                out.push_str(line);
            }
        }
    }

    if folded_lines == 0 {
        return FoldOutcome {
            text: text.to_string(),
            folded_lines: 0,
            total_lines,
            did_fold: false,
        };
    }

    FoldOutcome {
        text: out,
        folded_lines,
        total_lines,
        did_fold: true,
    }
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

fn contains_error_or_warning_keyword(text: &str) -> bool {
    const LOWER_KEYWORDS: &[&str] = &[
        "error",
        "err!",
        "warn",
        "fail",
        "panic",
        "exception",
        "traceback",
        "assertion",
        "fatal",
    ];
    LOWER_KEYWORDS
        .iter()
        .any(|kw| contains_ascii_case_insensitive(text, kw))
}

fn is_signal_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    const SIGNAL_NEEDLES: &[&str] = &[
        "FAILED",
        "FAIL ",
        "error[",
        "error:",
        "Error:",
        "ERROR",
        "npm ERR!",
        "ERR!",
        "panicked at",
        "AssertionError",
        "assertion",
        "stack backtrace:",
        "thread '",
        "warning:",
        "Warning:",
        "WARN",
        "Exception",
        "Traceback",
        "failures:",
        "test result:",
        "Test Files",
        "Tests  ",
        "Summary [",
        "Ran all test suites",
        "Finished ",
        "All tests passed!",
        "Some tests failed.",
        "No tests ran",
    ];
    if trimmed.starts_with("---- ") && trimmed.ends_with(" ----") {
        return true;
    }
    SIGNAL_NEEDLES.iter().any(|needle| trimmed.contains(needle))
}

fn is_npm_http_fetch_noise(trimmed: &str) -> bool {
    if !trimmed.starts_with("npm http fetch ") {
        return false;
    }
    // Format: "npm http fetch <METHOD> <STATUS> <URL> ..."
    // Only fold when the HTTP status token itself is 200 or 304 so 4xx/5xx
    // diagnostics whose URL or timing happens to contain "200" are preserved.
    let mut parts = trimmed.split_whitespace();
    let _npm = parts.next();
    let _http = parts.next();
    let _fetch = parts.next();
    let _method = parts.next();
    matches!(parts.next(), Some("200" | "304"))
}

fn is_foldable_noise_line(raw_line: &str, trimmed: &str) -> bool {
    if trimmed.is_empty() || contains_error_or_warning_keyword(raw_line) {
        return false;
    }

    // Flutter test progress lines may contain '\r' frame redraws on a single
    // line; only fold when EVERY non-empty carriage-return frame is a clean
    // Flutter progress frame without failure counts, summaries, or errors.
    if raw_line.contains('\r') {
        return is_flutter_progress_line(raw_line);
    }

    // 1. cargo test / cargo nextest passing lines
    if trimmed.starts_with("test ")
        && (trimmed.ends_with(" ... ok") || trimmed.ends_with(" ... ignored"))
    {
        return true;
    }
    if trimmed.starts_with("PASS [") {
        return true;
    }

    // 2. vitest / vp test / jest passing lines
    if trimmed.starts_with("✓ ")
        || trimmed.starts_with("✔ ")
        || trimmed.starts_with("√ ")
        || trimmed.starts_with("PASS ")
    {
        return true;
    }

    // 3. cargo build / pnpm / npm progress & repetitive build lines
    if is_npm_http_fetch_noise(trimmed) {
        return true;
    }
    const BUILD_PROGRESS_PREFIXES: &[&str] = &[
        "Compiling ",
        "Checking ",
        "Downloading ",
        "Downloaded ",
        "Updating ",
        "Locking ",
        "Adding ",
        "Fetching ",
        "Progress: resolved ",
        "Packages: +",
        "Resolving packages...",
    ];
    if BUILD_PROGRESS_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }

    // 4. flutter test progress lines: e.g. "00:01 +12: loading ..."
    if is_flutter_progress_line(trimmed) {
        return true;
    }

    // 5. tsc verbose module resolution lines
    if trimmed.starts_with("======== Resolving module ")
        || trimmed.starts_with("======== Module name ")
    {
        return true;
    }

    false
}

fn is_flutter_progress_line(raw_line: &str) -> bool {
    let mut saw_frame = false;
    for frame in raw_line.split('\r') {
        let trimmed = frame.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_flutter_progress_frame(trimmed) {
            return false;
        }
        saw_frame = true;
    }
    saw_frame
}

fn is_flutter_progress_frame(trimmed: &str) -> bool {
    if contains_error_or_warning_keyword(trimmed) || is_signal_line(trimmed) {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    let time_prefix = bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2] == b':'
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && bytes[5] == b' '
        && bytes[6] == b'+';
    if !time_prefix {
        return false;
    }
    let rest = &trimmed[7..];
    let digit_count = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_count == 0 {
        return false;
    }
    !trimmed.contains(" -")
}

/// Persist the already-redacted command output under `<base_root>/.command-logs/`
/// with `0700` directory permissions, `0600` file permissions, symlink and
/// ownership checks (using `dirfd` / `openat` / `fstat` / `fchmod` / `unlinkat`
/// on Unix to prevent TOCTOU races), a self-healing `.gitignore` file to keep
/// `git status` clean, and serialized FIFO file-count / total-byte eviction
/// with rollback on eviction failure.
///
/// Returns the controlled project-relative path (`.command-logs/cmd-...log`).
pub(crate) fn spill_redacted_command_log(
    base_root: &Path,
    redacted_full: &str,
    limits: CommandLogLimits,
) -> io::Result<String> {
    let payload_bytes = redacted_full.len() as u64;
    if limits.max_files == 0 || payload_bytes > limits.max_total_bytes {
        return Err(io::Error::other(
            "command log payload exceeds configured retention budget",
        ));
    }

    let _guard = COMMAND_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64;
    let prev = MONOTONIC_TS_NANOS.load(Ordering::Relaxed);
    let ts_nanos = now_nanos.max(prev.saturating_add(1));
    MONOTONIC_TS_NANOS.store(ts_nanos, Ordering::Relaxed);
    let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = format!("cmd-{ts_nanos:020}-{seq:08}-{pid}.log");

    #[cfg(unix)]
    {
        unix_store::spill_unix_locked(base_root, &file_name, redacted_full.as_bytes(), limits)?;
    }

    #[cfg(not(unix))]
    {
        non_unix_store::spill_non_unix_locked(
            base_root,
            &file_name,
            redacted_full.as_bytes(),
            limits,
        )?;
    }

    Ok(format!("{COMMAND_LOGS_SUBDIR}/{file_name}"))
}

#[cfg(unix)]
mod unix_store {
    use super::*;
    use std::ffi::CStr;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    fn current_euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn path_to_cstring(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
    }

    fn name_to_cstring(name: &str) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains interior NUL"))
    }

    fn open_owned_dir_fd(path: &Path) -> io::Result<OwnedFd> {
        let c_path = path_to_cstring(path)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        validate_dir_fd(owned.as_raw_fd())?;
        Ok(owned)
    }

    fn validate_dir_fd(fd: RawFd) -> io::Result<()> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target is not a directory",
            ));
        }
        if st.st_uid != current_euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory is not owned by current runner user",
            ));
        }
        Ok(())
    }

    fn open_or_create_logs_dir_fd(base_fd: RawFd) -> io::Result<OwnedFd> {
        let sub = name_to_cstring(COMMAND_LOGS_SUBDIR)?;
        let mk = unsafe { libc::mkdirat(base_fd, sub.as_ptr(), 0o700) };
        if mk != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(err);
            }
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(base_fd, sub.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        validate_dir_fd(owned.as_raw_fd())?;
        if unsafe { libc::fchmod(owned.as_raw_fd(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }

    fn set_errno(val: libc::c_int) {
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = val;
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        unsafe {
            *libc::__error() = val;
        }
    }

    fn ensure_gitignore_at(dir_fd: RawFd) -> io::Result<()> {
        let c_name = name_to_cstring(".gitignore")?;
        let ro_fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if ro_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(ro_fd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(owned.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && st.st_nlink == 1
                && st.st_uid == current_euid()
            {
                let mut buf = Vec::new();
                let mut file = fs::File::from(owned);
                let _ = std::io::Read::by_ref(&mut file)
                    .take(64)
                    .read_to_end(&mut buf);
                if buf == b"*\n" || buf == b"*\r\n" {
                    let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
                    return Ok(());
                }
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err);
            }
        }

        // Atomically create a fresh temporary file inside `dir_fd` and replace
        // `.gitignore` via `renameat` (never reopen `.gitignore` by name with
        // `O_TRUNC`, which would be vulnerable to hardlink/swap TOCTOU).
        let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".gitignore.tmp.{}.{}", std::process::id(), seq);
        let c_tmp = name_to_cstring(&tmp_name)?;
        let wr_fd = unsafe {
            libc::openat(
                dir_fd,
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if wr_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(wr_fd) };
        let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) };
        let mut file = fs::File::from(owned);
        if let Err(err) = file.write_all(b"*\n").and_then(|()| file.flush()) {
            drop(file);
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
        drop(file);

        if unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_name.as_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
        Ok(())
    }

    fn write_log_file_at(dir_fd: RawFd, file_name: &str, payload: &[u8]) -> io::Result<()> {
        let c_name = name_to_cstring(file_name)?;
        let fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let _ = unsafe { libc::fchmod(owned.as_raw_fd(), 0o600) };
        let mut file = fs::File::from(owned);
        if let Err(err) = file.write_all(payload).and_then(|()| file.flush()) {
            drop(file);
            unsafe {
                libc::unlinkat(dir_fd, c_name.as_ptr(), 0);
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn enforce_fifo_at(
        dir_fd: RawFd,
        limits: CommandLogLimits,
        protected_name: Option<&str>,
    ) -> io::Result<()> {
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err);
        }

        let mut entries: Vec<(String, CString, u64)> = Vec::new();
        let mut total_bytes = 0u64;
        loop {
            set_errno(0);
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    unsafe {
                        libc::closedir(dirp);
                    }
                    return Err(err);
                }
                break;
            }
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let Ok(name_str) = c_name.to_str() else {
                continue;
            };
            if name_str == "." || name_str == ".." || !name_str.ends_with(".log") {
                continue;
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                unsafe {
                    libc::closedir(dirp);
                }
                return Err(err);
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                continue;
            }
            let len = st.st_size.max(0) as u64;
            total_bytes = total_bytes.saturating_add(len);
            entries.push((name_str.to_string(), c_name.to_owned(), len));
        }
        unsafe {
            libc::closedir(dirp);
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut file_count = entries.len();
        for (name, c_name, len) in entries {
            if file_count <= limits.max_files && total_bytes <= limits.max_total_bytes {
                break;
            }
            if protected_name.is_some_and(|keep| keep == name)
                && limits.max_files >= 1
                && len <= limits.max_total_bytes
            {
                continue;
            }
            if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) } == 0 {
                file_count = file_count.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(len);
            }
        }

        if file_count > limits.max_files || total_bytes > limits.max_total_bytes {
            return Err(io::Error::other(
                "failed to satisfy command log FIFO retention limits",
            ));
        }
        Ok(())
    }

    pub(super) fn spill_unix_locked(
        base_root: &Path,
        file_name: &str,
        payload: &[u8],
        limits: CommandLogLimits,
    ) -> io::Result<()> {
        let base_fd = open_owned_dir_fd(base_root)?;
        let logs_fd = open_or_create_logs_dir_fd(base_fd.as_raw_fd())?;
        ensure_gitignore_at(logs_fd.as_raw_fd())?;
        write_log_file_at(logs_fd.as_raw_fd(), file_name, payload)?;
        if let Err(err) = enforce_fifo_at(logs_fd.as_raw_fd(), limits, Some(file_name)) {
            if let Ok(c_name) = name_to_cstring(file_name) {
                let rc = unsafe { libc::unlinkat(logs_fd.as_raw_fd(), c_name.as_ptr(), 0) };
                if rc != 0 {
                    let unlink_err = io::Error::last_os_error();
                    if unlink_err.raw_os_error() != Some(libc::ENOENT) {
                        tracing::warn!(
                            error = %unlink_err,
                            "failed to roll back newly spilled command log after FIFO enforcement error"
                        );
                    }
                }
            }
            return Err(err);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn enforce_fifo_dir_path(
        log_dir: &Path,
        limits: CommandLogLimits,
        protected_name: Option<&str>,
    ) -> io::Result<()> {
        let fd = open_owned_dir_fd(log_dir)?;
        enforce_fifo_at(fd.as_raw_fd(), limits, protected_name)
    }
}

#[cfg(not(unix))]
mod non_unix_store {
    use super::*;
    use std::fs::{DirBuilder, OpenOptions};
    use std::path::PathBuf;

    pub(super) fn spill_non_unix_locked(
        base_root: &Path,
        file_name: &str,
        payload: &[u8],
        limits: CommandLogLimits,
    ) -> io::Result<()> {
        let base_meta = fs::symlink_metadata(base_root)?;
        if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "base_root must be a real directory",
            ));
        }
        let log_dir = base_root.join(COMMAND_LOGS_SUBDIR);
        match DirBuilder::new().create(&log_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let dir_meta = fs::symlink_metadata(&log_dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                ".command-logs must be a real directory",
            ));
        }
        let gitignore = log_dir.join(".gitignore");
        let needs_write = match fs::read_to_string(&gitignore) {
            Ok(existing) => !existing.lines().any(|line| line.trim() == "*"),
            Err(_) => true,
        };
        if needs_write {
            fs::write(&gitignore, b"*\n")?;
        }
        let path = log_dir.join(file_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        if let Err(err) = file.write_all(payload).and_then(|()| file.flush()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        drop(file);
        if let Err(err) = enforce_fifo_non_unix(&log_dir, limits, Some(file_name)) {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn enforce_fifo_non_unix(
        log_dir: &Path,
        limits: CommandLogLimits,
        protected_name: Option<&str>,
    ) -> io::Result<()> {
        let mut entries: Vec<(String, PathBuf, u64)> = Vec::new();
        let mut total_bytes = 0u64;
        for entry in fs::read_dir(log_dir)? {
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("log") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let len = meta.len();
            total_bytes = total_bytes.saturating_add(len);
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push((name, path, len));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut file_count = entries.len();
        for (name, path, len) in entries {
            if file_count <= limits.max_files && total_bytes <= limits.max_total_bytes {
                break;
            }
            if protected_name.is_some_and(|keep| keep == name)
                && limits.max_files >= 1
                && len <= limits.max_total_bytes
            {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                file_count = file_count.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(len);
            }
        }
        if file_count > limits.max_files || total_bytes > limits.max_total_bytes {
            return Err(io::Error::other(
                "failed to satisfy command log FIFO retention limits",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn enforce_fifo_log_limits(
    log_dir: &Path,
    limits: CommandLogLimits,
    protected_path: Option<&Path>,
) -> io::Result<()> {
    let _guard = COMMAND_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let protected_name = protected_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    #[cfg(unix)]
    {
        unix_store::enforce_fifo_dir_path(log_dir, limits, protected_name)
    }
    #[cfg(not(unix))]
    {
        non_unix_store::enforce_fifo_non_unix(log_dir, limits, protected_name)
    }
}

/// Conservative upper bound on the length of a single-line log pointer so we
/// never spill a log file when `max_output_bytes` cannot fit the pointer line.
pub(crate) fn estimated_max_pointer_bytes(
    folded_lines: usize,
    total_lines: usize,
    raw_truncated: bool,
) -> usize {
    let sample_path =
        format!("{COMMAND_LOGS_SUBDIR}/cmd-00000000000000000000-00000000-9999999999.log");
    format_log_pointer(folded_lines, total_lines, raw_truncated, Some(&sample_path))
        .map_or(0, |s| s.len() + 2)
}

/// Format the concise single-line pointer appended to folded/truncated output.
pub(crate) fn format_log_pointer(
    folded_lines: usize,
    total_lines: usize,
    raw_truncated: bool,
    relative_log_path: Option<&str>,
) -> Option<String> {
    let scope = if raw_truncated {
        "retained redacted tail log"
    } else {
        "full redacted log"
    };
    match (folded_lines > 0, relative_log_path) {
        (true, Some(rel_path)) => Some(format!(
            "[output folded: {folded_lines} lines omitted; {scope} ({total_lines} lines): {rel_path}]"
        )),
        (true, None) => {
            if raw_truncated {
                Some(format!(
                    "[output folded: {folded_lines} lines omitted out of {total_lines} retained lines]"
                ))
            } else {
                Some(format!(
                    "[output folded: {folded_lines} lines omitted out of {total_lines} lines]"
                ))
            }
        }
        (false, Some(rel_path)) => Some(format!(
            "[output truncated; {scope} ({total_lines} lines): {rel_path}]"
        )),
        (false, None) => None,
    }
}
