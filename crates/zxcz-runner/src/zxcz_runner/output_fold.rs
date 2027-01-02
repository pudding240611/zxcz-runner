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
#[cfg(unix)]
use std::fs;
use std::io;
#[cfg(unix)]
use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Mutex;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

const MIN_LINES_TO_FOLD: usize = 40;
const MIN_BYTES_TO_FOLD: usize = 2048;
const MIN_NOISE_LINES_TO_FOLD: usize = 15;
const MIN_CONSECUTIVE_NOISE_RUN: usize = 3;
const CONTEXT_LINES_BEFORE_SIGNAL_OK: usize = 2;
const CONTEXT_LINES_BEFORE_SIGNAL_FAILED: usize = 4;
const FAILED_TAIL_PROTECT_LINES: usize = 20;

pub(crate) const COMMAND_LOGS_SUBDIR: &str = ".command-logs";
pub(crate) const DEFAULT_MAX_COMMAND_LOG_FILES: usize = 64;
pub(crate) const DEFAULT_MAX_COMMAND_LOG_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
static MONOTONIC_TS_NANOS: Mutex<u64> = Mutex::new(0);
#[cfg(unix)]
static LOG_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FoldOutcome {
    pub(crate) text: String,
    pub(crate) folded_lines: usize,
    pub(crate) total_lines: usize,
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

/// Admit simple invocations of tools with known progress formats. Shell
/// compounds, pipelines, wrappers and output inspection commands keep the
/// normal presentation even when their output looks like test progress.
pub(super) fn command_supports_folding(command: &str) -> bool {
    if command.chars().any(|ch| {
        matches!(
            ch,
            '\n' | '\r'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '`'
                | '$'
                | '('
                | ')'
                | '\\'
                | '\''
                | '"'
                | '#'
        )
    }) {
        return false;
    }
    let mut words = command.split_ascii_whitespace();
    matches!(
        (words.next(), words.next(), words.next()),
        (Some("cargo"), Some("test" | "build" | "check"), _)
            | (Some("cargo"), Some("nextest"), Some("run"))
            | (Some("vp" | "flutter"), Some("test"), _)
            | (
                Some("npm" | "pnpm"),
                Some("install" | "ci" | "build" | "test"),
                _
            )
            | (Some("npm" | "pnpm"), Some("run"), Some("test" | "build"))
            | (Some("pnpm"), Some("exec"), Some("vitest" | "jest" | "tsc"))
            | (Some("vitest" | "jest" | "tsc"), _, _)
    )
}

/// Fold only the initial progress section. Once diagnostics or other output
/// follow progress, preserve the remainder, even when it repeats a progress
/// pattern inside a failure block.
pub(crate) fn fold_command_output(text: &str, exit_code: Option<i32>) -> FoldOutcome {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let total_lines = lines.len();
    let unfolded = || FoldOutcome {
        text: text.to_string(),
        folded_lines: 0,
        total_lines,
    };
    if total_lines < MIN_LINES_TO_FOLD && text.len() < MIN_BYTES_TO_FOLD {
        return unfolded();
    }

    let failed_command = exit_code != Some(0);
    let context_before = if failed_command {
        CONTEXT_LINES_BEFORE_SIGNAL_FAILED
    } else {
        CONTEXT_LINES_BEFORE_SIGNAL_OK
    };
    let mut fold_end = if failed_command {
        total_lines.saturating_sub(FAILED_TAIL_PROTECT_LINES)
    } else {
        total_lines
    };
    let mut is_noise = vec![false; total_lines];
    let mut saw_progress = false;
    for (idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();
        let noise = is_foldable_noise_line(line, trimmed);
        let prelude = !saw_progress && is_progress_prelude(trimmed);
        if is_signal_line(trimmed) || (!noise && !trimmed.is_empty() && !prelude) {
            fold_end = fold_end.min(idx.saturating_sub(context_before));
            break;
        }
        is_noise[idx] = noise;
        saw_progress |= noise;
    }
    is_noise[fold_end..].fill(false);

    if is_noise.iter().filter(|&&noise| noise).count() < MIN_NOISE_LINES_TO_FOLD {
        return unfolded();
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

    if folded_lines == 0 || out.len() >= text.len() {
        return unfolded();
    }

    FoldOutcome {
        text: out,
        folded_lines,
        total_lines,
    }
}

fn is_progress_prelude(line: &str) -> bool {
    if line.starts_with("RUN  v") || line.starts_with("npm info using ") {
        return true;
    }
    let mut words = line.split_ascii_whitespace();
    matches!(words.next(), Some("running" | "Starting"))
        && words
            .next()
            .is_some_and(|count| count.bytes().all(|b| b.is_ascii_digit()))
        && matches!(words.next(), Some("test" | "tests"))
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

/// An owned project directory pinned before invoking the shell.
pub(crate) struct CommandLogRoot {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
}

impl CommandLogRoot {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let fd = unix_store::open_owned_dir_fd(path)?;
            Ok(Self {
                path: path.to_path_buf(),
                fd,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Persist already-redacted output and return the controlled relative path.
    pub(crate) fn spill(
        &self,
        redacted_full: &str,
        limits: CommandLogLimits,
    ) -> io::Result<String> {
        if limits.max_files == 0 || redacted_full.len() as u64 > limits.max_total_bytes {
            return Err(io::Error::other(
                "command log payload exceeds retention budget",
            ));
        }
        #[cfg(unix)]
        {
            unix_store::spill(self, redacted_full.as_bytes(), limits)
        }
        #[cfg(not(unix))]
        {
            let _ = (redacted_full, limits);
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) fn spill_redacted_command_log(
    base_root: &Path,
    redacted_full: &str,
    limits: CommandLogLimits,
) -> io::Result<String> {
    CommandLogRoot::open(&base_root.canonicalize()?)?.spill(redacted_full, limits)
}

#[cfg(unix)]
mod unix_store {
    use super::*;
    use crate::zxcz_runner::file_access::{open_unix_directory_pinned, unix_dir_still_current};
    use std::ffi::CStr;
    use std::io::Read;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    fn current_euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn name_to_cstring(name: &str) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains interior NUL"))
    }

    const DIR_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    pub(super) fn open_owned_dir_fd(path: &Path) -> io::Result<OwnedFd> {
        let fd = open_unix_directory_pinned(path)?;
        validate_dir_fd(fd.as_raw_fd())?;
        Ok(fd)
    }

    fn verify_store(root: &CommandLogRoot, logs_fd: RawFd) -> io::Result<()> {
        if !unix_dir_still_current(&root.path, root.fd.as_raw_fd())
            || !unix_dir_still_current(&root.path.join(COMMAND_LOGS_SUBDIR), logs_fd)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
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
        let fd = unsafe { libc::openat(base_fd, sub.as_ptr(), DIR_FLAGS) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        validate_dir_fd(owned.as_raw_fd())?;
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
                std::io::Read::by_ref(&mut file)
                    .take(64)
                    .read_to_end(&mut buf)?;
                if st.st_mode & 0o7777 == 0o600 && (buf == b"*\n" || buf == b"*\r\n") {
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
        if let Err(err) = write_private_file(owned, b"*\n") {
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }

        if unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_name.as_ptr()) } != 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
        Ok(())
    }

    fn write_private_file(fd: OwnedFd, payload: &[u8]) -> io::Result<()> {
        if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        fs::File::from(fd).write_all(payload)
    }

    fn write_log_file_at(dir_fd: RawFd, file_name: &str, payload: &[u8]) -> io::Result<()> {
        let name = name_to_cstring(file_name)?;
        let temporary = name_to_cstring(&format!(".{file_name}.tmp"))?;
        let fd = unsafe {
            libc::openat(
                dir_fd,
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let result =
            write_private_file(unsafe { OwnedFd::from_raw_fd(fd) }, payload).and_then(|()| {
                // Publish a complete file atomically without replacing an existing log.
                if unsafe { libc::linkat(dir_fd, temporary.as_ptr(), dir_fd, name.as_ptr(), 0) }
                    != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        unsafe { libc::unlinkat(dir_fd, temporary.as_ptr(), 0) };
        result
    }

    fn is_log_name(name: &str) -> bool {
        let Some(fields) = name
            .strip_prefix("cmd-")
            .and_then(|n| n.strip_suffix(".log"))
        else {
            return false;
        };
        let mut fields = fields.split('-');
        matches!(fields.next(), Some(ts) if ts.len() == 20 && ts.bytes().all(|b| b.is_ascii_digit()))
            && matches!(fields.next(), Some(seq) if (8..=20).contains(&seq.len()) && seq.bytes().all(|b| b.is_ascii_digit()))
            && matches!(fields.next(), Some(pid) if !pid.is_empty() && pid.len() <= 10 && pid.bytes().all(|b| b.is_ascii_digit()))
            && fields.next().is_none()
    }

    pub(super) fn enforce_fifo_at(
        dir_fd: RawFd,
        limits: CommandLogLimits,
        protected_name: Option<&str>,
    ) -> io::Result<()> {
        let dup_fd = unsafe { libc::openat(dir_fd, c".".as_ptr(), DIR_FLAGS) };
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
        let mut scanned = 0;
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
            scanned += 1;
            if scanned > 4096 {
                unsafe { libc::closedir(dirp) };
                return Err(io::Error::other(
                    "command log directory scan limit exceeded",
                ));
            }
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let Ok(name_str) = c_name.to_str() else {
                continue;
            };
            if name_str
                .strip_prefix('.')
                .and_then(|n| n.strip_suffix(".tmp"))
                .is_some_and(is_log_name)
            {
                if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) } != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        unsafe { libc::closedir(dirp) };
                        return Err(err);
                    }
                }
                continue;
            }
            if !is_log_name(name_str) {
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

    pub(super) fn spill(
        root: &CommandLogRoot,
        payload: &[u8],
        limits: CommandLogLimits,
    ) -> io::Result<String> {
        if !unix_dir_still_current(&root.path, root.fd.as_raw_fd()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let logs_fd = open_or_create_logs_dir_fd(root.fd.as_raw_fd())?;
        // Independent Runner processes can share this directory. Avoid blocking
        // shell completion on another process holding the storage lock.
        let raw_fd = logs_fd.as_raw_fd();
        if unsafe { libc::flock(raw_fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let timestamp = {
            let mut previous = MONOTONIC_TS_NANOS.lock().unwrap_or_else(|e| e.into_inner());
            *previous = now.max(previous.saturating_add(1));
            *previous
        };
        let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed) % 100_000_000;
        let pid = std::process::id();
        let file_name = format!("cmd-{timestamp:020}-{seq:08}-{pid}.log");

        verify_store(root, raw_fd)?;
        if unsafe { libc::fchmod(raw_fd, 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        ensure_gitignore_at(raw_fd)?;
        write_log_file_at(raw_fd, &file_name, payload)?;
        let validation = verify_store(root, raw_fd)
            .and_then(|()| enforce_fifo_at(raw_fd, limits, Some(&file_name)))
            .and_then(|()| verify_store(root, raw_fd));
        if let Err(err) = validation {
            if let Ok(c_name) = name_to_cstring(&file_name) {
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
        Ok(format!("{COMMAND_LOGS_SUBDIR}/{file_name}"))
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

#[cfg(all(test, unix))]
pub(crate) fn enforce_fifo_log_limits(
    log_dir: &Path,
    limits: CommandLogLimits,
    protected_path: Option<&Path>,
) -> io::Result<()> {
    let protected_name = protected_path
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    unix_store::enforce_fifo_dir_path(&log_dir.canonicalize()?, limits, protected_name)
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
            "[folded {folded_lines} lines; {scope} ({total_lines}): {rel_path}]"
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
