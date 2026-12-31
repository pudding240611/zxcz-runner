use super::*;
use crate::zxcz_runner::output_fold::{
    enforce_fifo_log_limits, spill_redacted_command_log, CommandLogLimits,
};
use crate::zxcz_runner::output_text::{
    normalize_captured_output_text_with_log_dir, CapturedOutputEncoding, FullStreamUtf8Validity,
    LeadingBom, OutputTextSource,
};
use std::fs;
use std::path::PathBuf;

fn valid_utf8_encoding() -> CapturedOutputEncoding {
    CapturedOutputEncoding {
        full_stream_utf8: FullStreamUtf8Validity::Valid,
        leading_bom: LeadingBom::None,
    }
}

fn extract_spilled_log_path(output: &str) -> Option<PathBuf> {
    let marker = "full redacted log (";
    let line = output.lines().find(|l| l.contains(marker))?;
    let (_, after_colon) = line.rsplit_once("): ")?;
    let path_str = after_colon.strip_suffix(']')?;
    Some(PathBuf::from(path_str))
}

#[test]
fn cargo_test_folds_200_passing_lines_and_preserves_failure_and_full_log() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join("command-logs");

    let mut raw = String::new();
    raw.push_str("running 201 tests\n");
    for i in 0..200 {
        raw.push_str(&format!("test suite::case_{i:03} ... ok\n"));
    }
    raw.push_str("test suite::broken_case ... FAILED\n\n");
    raw.push_str("failures:\n\n");
    raw.push_str("---- suite::broken_case stdout ----\n");
    raw.push_str("thread 'suite::broken_case' panicked at src/lib.rs:42:9:\n");
    raw.push_str("assertion `left == right` failed\n");
    raw.push_str("  left: 1\n");
    raw.push_str(" right: 2\n");
    raw.push_str("stack backtrace:\n");
    raw.push_str("   0: rust_begin_unwind\n\n");
    raw.push_str("failures:\n");
    raw.push_str("    suite::broken_case\n\n");
    raw.push_str("test result: FAILED. 200 passed; 1 failed; 0 ignored; 0 measured\n");

    let (presented, truncated) = normalize_captured_output_text_with_log_dir(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(log_dir.as_path()),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(
        presented.len() < raw.len() / 2,
        "folded output ({}) should be significantly smaller than raw ({})",
        presented.len(),
        raw.len()
    );
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("test suite::broken_case ... FAILED"));
    assert!(presented.contains("panicked at src/lib.rs:42:9:"));
    assert!(presented.contains("assertion `left == right` failed"));
    assert!(presented.contains("stack backtrace:"));
    assert!(presented.contains("test result: FAILED. 200 passed; 1 failed;"));

    let log_path = extract_spilled_log_path(&presented)
        .expect("folded output must include full redacted log pointer");
    assert!(log_path.starts_with(&log_dir));
    let full_log = fs::read_to_string(&log_path).expect("read spilled full log");
    assert!(full_log.contains("test suite::case_000 ... ok"));
    assert!(full_log.contains("test suite::case_199 ... ok"));
    assert!(full_log.contains("test suite::broken_case ... FAILED"));
}

#[test]
fn vitest_folds_150_passing_lines_and_keeps_summary() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join("command-logs");

    let mut raw = String::new();
    raw.push_str(" RUN  v2.1.0 /workspace/demo\n");
    for i in 0..150 {
        raw.push_str(&format!(" ✓ src/module_{i:03}.test.ts (3 tests) 12ms\n"));
    }
    raw.push_str("\n Test Files  150 passed (150)\n");
    raw.push_str("      Tests  450 passed (450)\n");

    let (presented, truncated) = normalize_captured_output_text_with_log_dir(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(log_dir.as_path()),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(presented.len() < raw.len() / 2);
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("Test Files  150 passed (150)"));
    assert!(presented.contains("Tests  450 passed (450)"));
    assert!(extract_spilled_log_path(&presented).is_some());
}

#[test]
fn ordinary_and_short_outputs_pass_through_byte_for_byte() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join("command-logs");

    let short_output = "file_a.rs\nfile_b.rs\nCargo.toml\n";
    let (presented_short, truncated_short) = normalize_captured_output_text_with_log_dir(
        short_output.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(log_dir.as_path()),
        CommandLogLimits::default(),
    );
    assert!(!truncated_short);
    assert_eq!(presented_short, short_output);
    assert!(
        !log_dir.exists(),
        "unfolded short output must not spill logs"
    );

    let mut git_diff = String::new();
    for i in 0..80 {
        git_diff.push_str(&format!("+let line_{i} = {i};\n"));
    }
    let (presented_diff, truncated_diff) = normalize_captured_output_text_with_log_dir(
        git_diff.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(log_dir.as_path()),
        CommandLogLimits::default(),
    );
    assert!(!truncated_diff);
    assert_eq!(presented_diff, git_diff);
    assert!(!log_dir.exists(), "unrecognized output must not spill logs");
}

#[test]
fn host_privacy_redaction_runs_before_folding_and_log_spill() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join("command-logs");

    // Register a synthetic RFC 5737 proxy/secret fingerprint in ShellConfig
    // and activate host privacy redaction.
    let synthetic_secret_proxy = "http://tester:s3cr3t-canary-token@198.51.100.42:8080";
    let mut shell = ShellConfig::default();
    shell.host_privacy.redact_host_fingerprints = true;
    shell.env.insert(
        "HTTPS_PROXY".to_string(),
        synthetic_secret_proxy.to_string(),
    );
    zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

    let mut raw = String::new();
    raw.push_str("running 60 tests\n");
    for i in 0..60 {
        raw.push_str(&format!("test net::case_{i:03} ... ok\n"));
    }
    raw.push_str(&format!(
        "error: proxy handshake failed via {synthetic_secret_proxy}\n"
    ));
    raw.push_str("test result: FAILED. 60 passed; 1 failed;\n");

    let (presented, _) = normalize_captured_output_text_with_log_dir(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(log_dir.as_path()),
        CommandLogLimits::default(),
    );

    // Restore default host privacy state after capturing.
    let default_shell = ShellConfig::default();
    zxcz_runner::host_privacy::sync_active_host_privacy(
        &default_shell.host_privacy,
        &default_shell,
    );

    assert!(
        !presented.contains("s3cr3t-canary-token"),
        "folded summary must not leak raw secret fingerprint"
    );
    let log_path = extract_spilled_log_path(&presented).expect("log path expected");
    let spilled = fs::read_to_string(&log_path).expect("read spilled log");
    assert!(
        !spilled.contains("s3cr3t-canary-token"),
        "spilled full log must be redacted before writing to disk"
    );
}

#[test]
fn command_log_store_enforces_fifo_limits_and_private_permissions() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join("command-logs");
    let limits = CommandLogLimits {
        max_files: 3,
        max_total_bytes: 2048,
    };

    let mut created = Vec::new();
    for i in 0..5 {
        let payload = format!("log entry {i}\n").repeat(10);
        let path =
            spill_redacted_command_log(&log_dir, &payload, limits).expect("spill command log");
        created.push(path);
    }

    let remaining: Vec<PathBuf> = fs::read_dir(&log_dir)
        .expect("read log_dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    assert_eq!(remaining.len(), 3, "FIFO file cap should retain newest 3");
    assert!(!created[0].exists(), "oldest file should be evicted");
    assert!(!created[1].exists(), "second oldest file should be evicted");
    assert!(created[2].exists());
    assert!(created[3].exists());
    assert!(created[4].exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "command-logs directory must be 0700");
        for path in &remaining {
            let file_mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "spilled log file must be 0600");
        }
    }

    // Verify byte-cap eviction as well.
    let tight_limits = CommandLogLimits {
        max_files: 10,
        max_total_bytes: 150,
    };
    enforce_fifo_log_limits(&log_dir, tight_limits, Some(&created[4])).expect("enforce byte cap");
    let total_bytes: u64 = fs::read_dir(&log_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum();
    assert!(total_bytes <= 150 || fs::read_dir(&log_dir).unwrap().count() == 1);
}

#[test]
fn unwritable_log_dir_degrades_gracefully_without_failing() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let blocking_file = temp.path().join("not-a-directory");
    fs::write(&blocking_file, b"blocker").expect("write blocking file");

    let mut raw = String::new();
    for i in 0..80 {
        raw.push_str(&format!("test graceful::case_{i:03} ... ok\n"));
    }
    raw.push_str("test result: ok. 80 passed; 0 failed;\n");

    let (presented, truncated) = normalize_captured_output_text_with_log_dir(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(blocking_file.as_path()),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("[output folded:"));
    assert!(!presented.contains("full redacted log"));
    assert!(presented.contains("test result: ok. 80 passed; 0 failed;"));
}

#[test]
fn real_shell_execution_folds_noisy_test_output_and_preserves_exit_code() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let policy = RunnerPolicy {
        allow_cwd_anywhere: true,
        ..RunnerPolicy::default()
    };
    let shell = ShellConfig::default();

    let cmd = r#"i=0; while [ $i -lt 120 ]; do echo "test e2e::case_$i ... ok"; i=$((i+1)); done; echo "test e2e::boom ... FAILED"; echo "test result: FAILED. 120 passed; 1 failed;"; exit 1"#;
    let result = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(temp.path().to_str().unwrap()),
        cmd,
        None,
        10,
        None,
    );

    assert_eq!(result.exit_code, Some(1));
    let stdout = result.stdout.expect("stdout present");
    assert!(stdout.contains("[... folded "));
    assert!(stdout.contains("test e2e::boom ... FAILED"));
    assert!(stdout.contains("test result: FAILED. 120 passed; 1 failed;"));
}
