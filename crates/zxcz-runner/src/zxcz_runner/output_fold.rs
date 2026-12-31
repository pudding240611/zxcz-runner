//! Deterministic, zero-LLM command output folding and reversible redacted log
//! spilling for high-noise test/build output.
//!
//! Safety invariants:
//! - Redaction (`host_privacy`) MUST run before folding and before writing any
//!   log file to disk.
//! - Short outputs and unrecognized command outputs pass through byte-for-byte
//!   unchanged.
//! - Failure blocks, diagnostics, stack traces, and summary lines are always
//!   preserved verbatim.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MIN_LINES_TO_FOLD: usize = 40;
const MIN_BYTES_TO_FOLD: usize = 2048;
const MIN_NOISE_LINES_TO_FOLD: usize = 15;
const MIN_CONSECUTIVE_NOISE_RUN: usize = 3;
const CONTEXT_LINES_BEFORE_SIGNAL: usize = 2;
const CONTEXT_LINES_AFTER_SIGNAL: usize = 3;

pub(crate) const DEFAULT_MAX_COMMAND_LOG_FILES: usize = 64;
pub(crate) const DEFAULT_MAX_COMMAND_LOG_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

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
pub(crate) fn fold_command_output(redacted_text: &str) -> FoldOutcome {
    let lines: Vec<&str> = redacted_text.split_inclusive('\n').collect();
    let total_lines = lines.len();

    if total_lines < MIN_LINES_TO_FOLD && redacted_text.len() < MIN_BYTES_TO_FOLD {
        return FoldOutcome {
            text: redacted_text.to_string(),
            folded_lines: 0,
            total_lines,
            did_fold: false,
        };
    }

    let mut is_noise = vec![false; total_lines];
    let mut protected = vec![false; total_lines];
    let mut in_cargo_failures_section = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();

        if trimmed == "failures:" {
            in_cargo_failures_section = true;
        }

        if in_cargo_failures_section || is_signal_line(trimmed) {
            let start = idx.saturating_sub(CONTEXT_LINES_BEFORE_SIGNAL);
            let end = (idx + CONTEXT_LINES_AFTER_SIGNAL + 1).min(total_lines);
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
            text: redacted_text.to_string(),
            folded_lines: 0,
            total_lines,
            did_fold: false,
        };
    }

    let mut out = String::with_capacity(redacted_text.len() / 2);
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
            text: redacted_text.to_string(),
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
    if trimmed.is_empty() {
        return false;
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

    // 4. flutter test progress lines: e.g. "00:01 +12: loading ..." (only when no "-N" failure count)
    if is_flutter_progress_line(trimmed) {
        return true;
    }

    // 5. tsc verbose module resolution lines
    if trimmed.starts_with("======== Resolving module ")
        || trimmed.starts_with("======== Module name ")
    {
        return true;
    }

    // 6. Carriage-return progress bar redraw lines without signal keywords
    if raw_line.contains('\r') && !raw_line.ends_with('\r') {
        return true;
    }

    false
}

fn is_flutter_progress_line(trimmed: &str) -> bool {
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
    // Never fold flutter test lines that include a failure count like "+12 -1:"
    !trimmed.contains(" -")
}

/// Resolve the default controlled `command-logs/` directory under the runner's
/// temporary state directory.
pub(crate) fn default_command_logs_dir() -> PathBuf {
    std::env::temp_dir()
        .join("zxcz-runner")
        .join("command-logs")
}

/// Persist the already-redacted full command output to `log_dir` with `0700`
/// directory permissions and `0600` file permissions on Unix, enforcing FIFO
/// file-count and total-byte caps.
pub(crate) fn spill_redacted_command_log(
    log_dir: &Path,
    redacted_full: &str,
    limits: CommandLogLimits,
) -> std::io::Result<PathBuf> {
    ensure_private_dir(log_dir)?;

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = LOG_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = format!("cmd-{ts_ms:016}-{pid}-{seq:06}.log");
    let path = log_dir.join(file_name);

    let mut file = open_private_log_file(&path)?;
    file.write_all(redacted_full.as_bytes())?;
    file.flush()?;
    drop(file);

    let _ = enforce_fifo_log_limits(log_dir, limits, Some(&path));
    Ok(path)
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn open_private_log_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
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
/// `max_total_bytes` are satisfied (keeping `protected_path` if possible).
pub(crate) fn enforce_fifo_log_limits(
    log_dir: &Path,
    limits: CommandLogLimits,
    protected_path: Option<&Path>,
) -> std::io::Result<()> {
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
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let len = meta.len();
        total_bytes = total_bytes.saturating_add(len);
        let sort_key = entry.file_name().to_string_lossy().into_owned();
        entries.push((sort_key, path, len));
    }

    // Filenames are prefixed with zero-padded millisecond timestamps + sequence,
    // so lexicographical order is deterministic FIFO order.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut file_count = entries.len();
    for (_, path, len) in entries {
        if file_count <= limits.max_files && total_bytes <= limits.max_total_bytes {
            break;
        }
        if protected_path.is_some_and(|keep| keep == path) && file_count == 1 {
            break;
        }
        if fs::remove_file(&path).is_ok() {
            file_count = file_count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(len);
        }
    }

    Ok(())
}

/// Format the concise single-line pointer appended to folded/truncated output.
pub(crate) fn format_log_pointer(
    folded_lines: usize,
    total_lines: usize,
    log_path: Option<&Path>,
) -> Option<String> {
    match (folded_lines > 0, log_path) {
        (true, Some(path)) => Some(format!(
            "[output folded: {folded_lines} lines omitted; full redacted log ({total_lines} lines): {}]",
            path.display()
        )),
        (true, None) => Some(format!(
            "[output folded: {folded_lines} lines omitted out of {total_lines} lines]"
        )),
        (false, Some(path)) => Some(format!(
            "[output truncated; full redacted log ({total_lines} lines): {}]",
            path.display()
        )),
        (false, None) => None,
    }
}
