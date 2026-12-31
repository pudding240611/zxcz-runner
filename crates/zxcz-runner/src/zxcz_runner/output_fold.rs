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
//!   inside the command's `cwd` (readable via existing project-confined
//!   `read_files` without introducing any new tool or exposing host paths).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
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
    ];
    if trimmed.starts_with("---- ") && trimmed.ends_with(" ----") {
        return true;
    }
    SIGNAL_NEEDLES.iter().any(|needle| trimmed.contains(needle))
}

fn is_foldable_noise_line(raw_line: &str, trimmed: &str) -> bool {
    if trimmed.is_empty() || contains_error_or_warning_keyword(raw_line) {
        return false;
    }

    // Flutter test progress lines may contain '\r' frame redraws on a single
    // line; only fold when EVERY non-empty carriage-return frame is a clean
    // Flutter progress frame without failure counts or error keywords.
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
        "npm http fetch ",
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
    if contains_error_or_warning_keyword(trimmed) {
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
    // Must have at least one pass-count digit after '+', followed by ':' or
    // space (e.g. "+12:" or "+12 ~1:"), and MUST NOT contain a failure count
    // like " -1".
    let rest = &trimmed[7..];
    let digit_count = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_count == 0 {
        return false;
    }
    !trimmed.contains(" -")
}

/// Persist the already-redacted command output under `<cwd_path>/.command-logs/`
/// with `0700` directory permissions, `0600` file permissions, symlink and
/// ownership checks on Unix, a `.gitignore` file to keep `git status` clean,
/// and serialized FIFO file-count / total-byte eviction.
///
/// Returns the controlled project-relative path (`.command-logs/cmd-...log`).
pub(crate) fn spill_redacted_command_log(
    cwd_path: &Path,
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

    validate_owned_real_dir(cwd_path)?;
    let log_dir = cwd_path.join(COMMAND_LOGS_SUBDIR);
    ensure_private_owned_dir(&log_dir)?;
    ensure_private_gitignore(&log_dir)?;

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
    let path = log_dir.join(&file_name);

    let mut file = open_private_log_file(&path)?;
    if let Err(err) = file
        .write_all(redacted_full.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(err);
    }
    drop(file);

    enforce_fifo_log_limits_locked(&log_dir, limits, Some(&path))?;
    Ok(format!("{COMMAND_LOGS_SUBDIR}/{file_name}"))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn validate_owned_real_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target directory must be a real non-symlink directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target directory is not owned by current runner user",
            ));
        }
    }
    Ok(())
}

fn ensure_private_owned_dir(dir: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }

    validate_owned_real_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(dir)?;
        if (meta.permissions().mode() & 0o777) != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn ensure_private_gitignore(log_dir: &Path) -> io::Result<()> {
    let gitignore = log_dir.join(".gitignore");
    match fs::symlink_metadata(&gitignore) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".command-logs/.gitignore must be a regular file",
                ));
            }
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut file = open_private_log_file(&gitignore)?;
    if let Err(err) = file.write_all(b"*\n").and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&gitignore);
        return Err(err);
    }
    Ok(())
}

fn open_private_log_file(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Remove oldest `.log` files in `log_dir` until both `max_files` and
/// `max_total_bytes` are satisfied. Non-`.log` entries (such as `.gitignore`)
/// are ignored.
#[cfg(test)]
pub(crate) fn enforce_fifo_log_limits(
    log_dir: &Path,
    limits: CommandLogLimits,
    protected_path: Option<&Path>,
) -> io::Result<()> {
    let _guard = COMMAND_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    enforce_fifo_log_limits_locked(log_dir, limits, protected_path)
}

fn enforce_fifo_log_limits_locked(
    log_dir: &Path,
    limits: CommandLogLimits,
    protected_path: Option<&Path>,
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
        let sort_key = entry.file_name().to_string_lossy().into_owned();
        entries.push((sort_key, path, len));
    }

    // Filenames are prefixed with monotonic zero-padded nanosecond timestamps
    // and process-wide sequence numbers, so lexicographical order is exact FIFO.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut file_count = entries.len();
    for (_, path, len) in entries {
        if file_count <= limits.max_files && total_bytes <= limits.max_total_bytes {
            break;
        }
        if protected_path.is_some_and(|keep| keep == path)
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

    Ok(())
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
