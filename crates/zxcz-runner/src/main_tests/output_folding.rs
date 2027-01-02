use super::*;
use crate::zxcz_runner::file_dispatch::handle_file_request;
use crate::zxcz_runner::output_fold::{
    enforce_fifo_log_limits, spill_redacted_command_log, CommandLogLimits, COMMAND_LOGS_SUBDIR,
};
use crate::zxcz_runner::output_text::{
    normalize_captured_output_text_with_truncation,
    normalize_shell_output_text_with_folding_and_limits, CapturedOutputEncoding,
    FullStreamUtf8Validity, LeadingBom, OutputTextSource,
};
use std::fs;
use std::process::Command;

fn valid_utf8_encoding() -> CapturedOutputEncoding {
    CapturedOutputEncoding {
        full_stream_utf8: FullStreamUtf8Validity::Valid,
        leading_bom: LeadingBom::None,
    }
}

fn extract_spilled_log_rel_path(output: &str) -> Option<String> {
    let line = output.lines().find(|l| {
        l.contains("full redacted log (") || l.contains("retained redacted tail log (")
    })?;
    let (_, after_colon) = line.rsplit_once("): ")?;
    let path_str = after_colon.strip_suffix(']')?;
    Some(path_str.to_string())
}

// Exercise the real shell dispatch with deterministic tool output and a
// child-only PATH. The fixture has the same stdin/stdout ownership as cargo.
fn cargo_fixture(dir: &Path, script: &str) -> ShellConfig {
    use std::os::unix::fs::PermissionsExt;

    let tool_dir = dir.join("fixture-bin");
    fs::create_dir(&tool_dir).unwrap();
    let cargo = tool_dir.join("cargo");
    fs::write(&cargo, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(cargo, fs::Permissions::from_mode(0o700)).unwrap();
    ShellConfig {
        path_prepend: vec![tool_dir],
        ..ShellConfig::default()
    }
}

fn file_read_request_for(
    cwd: &Path,
    rel_path: &str,
    start_line: usize,
    end_line: usize,
) -> RunnerRequest {
    RunnerRequest {
        sub_repo: None,
        computer_control_epoch: None,
        login: false,
        shell: None,
        request_id: "req-output-fold-read".to_string(),
        client_id: "agent-1".to_string(),
        kind: "file_read".to_string(),
        job_id: None,
        cwd: Some(cwd.to_string_lossy().to_string()),
        path: Some(rel_path.to_string()),
        content: None,
        max_bytes: Some(16 * 1024),
        expected_sha256: None,
        expected_prefix: None,
        start_line: Some(start_line),
        end_line: Some(end_line),
        create_dirs: false,
        command: String::new(),
        process: None,
        script: None,
        stdin: None,
        timeout_secs: 30,
        requested_by: "tester".to_string(),
        created_at: 0,
        validation: None,
        lsp: None,
        job_context: None,
        mcp_gateway: None,
        plugin_gateway: None,
        coding_agent: None,
        persistent_shell: None,
    }
}

struct HostPrivacyResetGuard {
    previous: zxcz_runner_config::HostPrivacyConfig,
}

impl HostPrivacyResetGuard {
    fn capture() -> Self {
        Self {
            previous: zxcz_runner::host_privacy::active_host_privacy_config(),
        }
    }
}

impl Drop for HostPrivacyResetGuard {
    fn drop(&mut self) {
        let mut restore_shell = ShellConfig::default();
        restore_shell.host_privacy = self.previous.clone();
        zxcz_runner::host_privacy::sync_active_host_privacy(
            &restore_shell.host_privacy,
            &restore_shell,
        );
    }
}

#[test]
fn cargo_test_folds_200_passing_lines_and_preserves_failure_and_full_log() {
    let temp = tempfile::tempdir().expect("create tempdir");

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

    let (presented, truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(101),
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

    let rel_path = extract_spilled_log_rel_path(&presented)
        .expect("folded output must include full redacted log pointer");
    assert!(
        rel_path.starts_with(&format!("{COMMAND_LOGS_SUBDIR}/cmd-")),
        "pointer must be a controlled project-relative path, got: {rel_path}"
    );
    assert!(
        !presented.contains(&temp.path().to_string_lossy().to_string()),
        "pointer must not leak host absolute temp path"
    );

    let full_log = fs::read_to_string(temp.path().join(&rel_path)).expect("read spilled full log");
    assert!(full_log.contains("test suite::case_000 ... ok"));
    assert!(full_log.contains("test suite::case_199 ... ok"));
    assert!(full_log.contains("test suite::broken_case ... FAILED"));
}

#[test]
fn vitest_folds_150_passing_lines_and_keeps_summary() {
    let temp = tempfile::tempdir().expect("create tempdir");

    let mut raw = String::new();
    raw.push_str(" RUN  v2.1.0 /workspace/demo\n");
    for i in 0..150 {
        raw.push_str(&format!(" ✓ src/module_{i:03}.test.ts (3 tests) 12ms\n"));
    }
    raw.push_str("\n Test Files  150 passed (150)\n");
    raw.push_str("      Tests  450 passed (450)\n");

    let (presented, truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(presented.len() < raw.len() / 2);
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("Test Files  150 passed (150)"));
    assert!(presented.contains("Tests  450 passed (450)"));
    assert!(extract_spilled_log_rel_path(&presented).is_some());
}

#[test]
fn flutter_cr_progress_folds_safely_while_arbitrary_cr_and_errors_are_preserved() {
    let temp = tempfile::tempdir().expect("create tempdir");

    // Clean Flutter carriage-return progress frames fold, while failure lines
    // with "-1" and npm ERR! lines containing '\r' are never folded.
    let mut raw = String::new();
    for i in 0..60 {
        raw.push_str(&format!(
            "00:01 +{i}: loading test/a.dart\r00:01 +{next}: test/case_{i}.dart\n",
            next = i + 1
        ));
    }
    raw.push_str("00:02 +60 -1: test/broken.dart [E]\n");
    raw.push_str("progress\rnpm ERR! code E401\n");

    let (presented, truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(1),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("00:02 +60 -1: test/broken.dart [E]"));
    assert!(presented.contains("npm ERR! code E401"));

    // Arbitrary unknown command with '\r' redraws must NOT be folded.
    let mut unknown_cr = String::new();
    for i in 0..60 {
        unknown_cr.push_str(&format!("custom step {i}\rdetail {i}\n"));
    }
    let (presented_unknown, _) = normalize_shell_output_text_with_folding_and_limits(
        unknown_cr.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );
    assert_eq!(presented_unknown, unknown_cr);
}

#[test]
fn ordinary_and_short_outputs_pass_through_byte_for_byte() {
    let temp = tempfile::tempdir().expect("create tempdir");

    let short_output = "file_a.rs\nfile_b.rs\nCargo.toml\n";
    let (presented_short, truncated_short) = normalize_shell_output_text_with_folding_and_limits(
        short_output.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );
    assert!(!truncated_short);
    assert_eq!(presented_short, short_output);
    assert!(
        !temp.path().join(COMMAND_LOGS_SUBDIR).exists(),
        "unfolded short output must not create .command-logs"
    );

    let mut git_diff = String::new();
    for i in 0..80 {
        git_diff.push_str(&format!("+let line_{i} = {i};\n"));
    }
    let (presented_diff, truncated_diff) = normalize_shell_output_text_with_folding_and_limits(
        git_diff.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );
    assert!(!truncated_diff);
    assert_eq!(presented_diff, git_diff);
    assert!(
        !temp.path().join(COMMAND_LOGS_SUBDIR).exists(),
        "unrecognized output must not create .command-logs"
    );
}

#[test]
fn host_privacy_redaction_runs_unconditionally_for_spilled_logs() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = HostPrivacyResetGuard::capture();

    let synthetic_secret_proxy = "http://tester:s3cr3t-canary-token@198.51.100.42:8080";
    let mut raw = String::new();
    raw.push_str("running 60 tests\n");
    for i in 0..60 {
        raw.push_str(&format!("test net::case_{i:03} ... ok\n"));
    }
    raw.push_str(&format!(
        "error: proxy handshake failed via {synthetic_secret_proxy}\n"
    ));
    raw.push_str("Authorization: Bearer synthetic-auth-header-canary\n");
    raw.push_str("bare proxy password fixture: s3cr3t-canary-token\n");
    raw.push_str("https://tester:unregistered-url-canary@example.invalid/resource\n");
    raw.push_str("test result: FAILED. 60 passed; 1 failed;\n");

    // Case 1: runtime redaction enabled -> both presented summary and disk log redacted.
    {
        let temp = tempfile::tempdir().expect("create tempdir");
        let mut shell = ShellConfig::default();
        shell.host_privacy.redact_host_fingerprints = true;
        shell.env.insert(
            "HTTPS_PROXY".to_string(),
            synthetic_secret_proxy.to_string(),
        );
        zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

        let (presented, _) = normalize_shell_output_text_with_folding_and_limits(
            raw.as_bytes(),
            false,
            64 * 1024,
            OutputTextSource::LocalProcess,
            valid_utf8_encoding(),
            Some(temp.path()),
            Some(101),
            CommandLogLimits::default(),
        );
        assert!(
            !presented.contains(synthetic_secret_proxy),
            "folded summary must not leak raw secret fingerprint"
        );
        let rel_path = extract_spilled_log_rel_path(&presented).expect("log path expected");
        let spilled = fs::read_to_string(temp.path().join(&rel_path)).expect("read spilled log");
        assert!(!spilled.contains("synthetic-auth-header-canary"));
        assert!(!spilled.contains("unregistered-url-canary"));
        assert!(spilled.contains("test result: FAILED."));
        assert!(
            !spilled.contains("s3cr3t-canary-token"),
            "spilled full log must be redacted before writing to disk"
        );
    }

    // Case 2: runtime redaction disabled -> disk log STILL unconditionally redacted.
    {
        let temp = tempfile::tempdir().expect("create tempdir");
        let mut shell = ShellConfig::default();
        shell.host_privacy.redact_host_fingerprints = false;
        shell.env.insert(
            "HTTPS_PROXY".to_string(),
            synthetic_secret_proxy.to_string(),
        );
        zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);
        assert!(!zxcz_runner::host_privacy::runtime_redaction_enabled());

        let (presented, _) = normalize_shell_output_text_with_folding_and_limits(
            raw.as_bytes(),
            false,
            64 * 1024,
            OutputTextSource::LocalProcess,
            valid_utf8_encoding(),
            Some(temp.path()),
            Some(101),
            CommandLogLimits::default(),
        );
        let rel_path = extract_spilled_log_rel_path(&presented).expect("log path expected");
        let spilled = fs::read_to_string(temp.path().join(&rel_path)).expect("read spilled log");
        assert!(!spilled.contains("synthetic-auth-header-canary"));
        assert!(!spilled.contains("unregistered-url-canary"));
        assert!(
            !spilled.contains("s3cr3t-canary-token"),
            "spilled log must remain redacted even when runtime_redaction_enabled() is false"
        );
    }
}

#[test]
fn raw_truncated_output_labels_retained_tail_and_reserves_pointer_budget() {
    let temp = tempfile::tempdir().expect("create tempdir");

    let mut raw = String::new();
    for i in 0..80 {
        raw.push_str(&format!("test tail::case_{i:03} ... ok\n"));
    }
    raw.push_str("test result: ok. 80 passed; 0 failed;\n");

    let tight_budget = 260;
    let (presented, truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        true,
        tight_budget,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );

    assert!(truncated);
    assert!(
        presented.len() <= tight_budget,
        "output length {} must stay within budget {}",
        presented.len(),
        tight_budget
    );
    assert!(
        presented.contains("retained redacted tail log ("),
        "raw-truncated spill must honestly say 'retained redacted tail log', got: {presented}"
    );
    assert!(
        !presented.contains("full redacted log ("),
        "raw-truncated spill must not falsely claim 'full redacted log'"
    );
    let rel_path = extract_spilled_log_rel_path(&presented).expect("pointer must remain intact");
    assert!(temp.path().join(rel_path).exists());

    // When budget is too tiny to fit a pointer, do not write an orphan log file.
    let tiny_temp = tempfile::tempdir().expect("create tiny tempdir");
    let (tiny_presented, tiny_truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        true,
        60,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(tiny_temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );
    assert!(tiny_truncated);
    assert!(tiny_presented.len() <= 60);
    assert!(
        !tiny_temp.path().join(COMMAND_LOGS_SUBDIR).exists(),
        "must not spill orphan log file when pointer cannot fit in max_output_bytes"
    );
}

#[test]
fn command_log_store_enforces_fifo_limits_private_permissions_and_single_file_cap() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let limits = CommandLogLimits {
        max_files: 3,
        max_total_bytes: 2048,
    };

    let mut created = Vec::new();
    for i in 0..5 {
        let payload = format!("log entry {i}\n").repeat(10);
        let rel =
            spill_redacted_command_log(temp.path(), &payload, limits).expect("spill command log");
        created.push(temp.path().join(rel));
    }

    let log_dir = temp.path().join(COMMAND_LOGS_SUBDIR);
    let remaining_logs: Vec<PathBuf> = fs::read_dir(&log_dir)
        .expect("read log_dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("log"))
        .collect();
    assert_eq!(
        remaining_logs.len(),
        3,
        "FIFO file cap should retain newest 3 .log files"
    );
    assert!(log_dir.join(".gitignore").exists());
    let stale = log_dir.join(format!(
        ".{}.tmp",
        created[0].file_name().unwrap().to_string_lossy()
    ));
    fs::write(&stale, "incomplete fixture").unwrap();
    assert!(!created[0].exists(), "oldest file should be evicted");
    assert!(!created[1].exists(), "second oldest file should be evicted");
    assert!(created[2].exists());
    assert!(created[3].exists());
    assert!(created[4].exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, ".command-logs directory must be 0700");
        let gitignore_mode = fs::metadata(log_dir.join(".gitignore"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(gitignore_mode, 0o600, ".gitignore must be 0600");
        for path in &remaining_logs {
            let file_mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "spilled log file must be 0600");
        }
    }

    // Single payload larger than max_total_bytes must be rejected without exceeding cap.
    let oversized_err = spill_redacted_command_log(
        temp.path(),
        &"x".repeat(300),
        CommandLogLimits {
            max_files: 5,
            max_total_bytes: 200,
        },
    );
    assert!(
        oversized_err.is_err(),
        "oversized single payload must not be spilled"
    );

    // Byte-cap eviction must strictly enforce total_bytes <= max_total_bytes.
    let tight_limits = CommandLogLimits {
        max_files: 10,
        max_total_bytes: 150,
    };
    enforce_fifo_log_limits(&log_dir, tight_limits, Some(&created[4])).expect("enforce byte cap");
    assert!(!stale.exists());
    let total_bytes: u64 = fs::read_dir(&log_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("log"))
        .filter_map(|p| fs::metadata(p).ok())
        .map(|m| m.len())
        .sum();
    assert!(
        total_bytes <= 150,
        "retained .log bytes ({total_bytes}) must stay <= 150"
    );
}

#[test]
fn competing_log_writer_respects_directory_lock() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let log_dir = root.join(COMMAND_LOGS_SUBDIR);
    fs::create_dir(&log_dir).unwrap();

    let lock = fs::File::open(&log_dir).unwrap();
    fs2::FileExt::lock_exclusive(&lock).unwrap();
    let result = spill_redacted_command_log(root, "fixture\n", CommandLogLimits::default());
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(fs::read_dir(&log_dir).unwrap().count(), 0);

    drop(lock);
    let path = spill_redacted_command_log(root, "fixture\n", CommandLogLimits::default()).unwrap();
    assert_eq!(fs::read_to_string(root.join(path)).unwrap(), "fixture\n");
}

#[test]
fn unwritable_or_symlink_log_dir_degrades_gracefully_without_failing() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let blocking_file = temp.path().join("not-a-directory");
    fs::write(&blocking_file, b"blocker").expect("write blocking file");

    let mut raw = String::new();
    for i in 0..80 {
        raw.push_str(&format!("test graceful::case_{i:03} ... ok\n"));
    }
    raw.push_str("test result: ok. 80 passed; 0 failed;\n");

    let (presented, truncated) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(blocking_file.as_path()),
        Some(0),
        CommandLogLimits::default(),
    );

    assert!(!truncated);
    assert!(presented.contains("[... folded "));
    assert!(presented.contains("[output folded:"));
    assert!(!presented.contains("full redacted log"));
    assert!(presented.contains("test result: ok. 80 passed; 0 failed;"));

    #[cfg(unix)]
    {
        let sym_temp = tempfile::tempdir().expect("create tempdir");
        let outside = tempfile::tempdir().expect("create outside tempdir");
        std::os::unix::fs::symlink(outside.path(), sym_temp.path().join(COMMAND_LOGS_SUBDIR))
            .expect("create symlink");
        let (sym_presented, _) = normalize_shell_output_text_with_folding_and_limits(
            raw.as_bytes(),
            false,
            64 * 1024,
            OutputTextSource::LocalProcess,
            valid_utf8_encoding(),
            Some(sym_temp.path()),
            Some(0),
            CommandLogLimits::default(),
        );
        assert!(sym_presented.contains("[output folded:"));
        assert!(
            !sym_presented.contains("full redacted log"),
            "symlink .command-logs must be refused and degrade gracefully"
        );
        assert_eq!(
            fs::read_dir(outside.path()).unwrap().count(),
            0,
            "must never write through symlink .command-logs"
        );
    }
}

#[test]
fn real_shell_e2e_folds_spills_reads_via_file_read_and_keeps_git_status_clean() {
    let temp = tempfile::tempdir().expect("create tempdir");

    // Initialize a real git repository to verify `.command-logs/.gitignore`
    // keeps `git status --porcelain` completely clean.
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(temp.path())
        .status()
        .expect("git init");
    assert!(git_init.success());

    let policy = project_policy(temp.path());
    let fixture = tempfile::tempdir().unwrap();
    let script = r#"i=0; while [ $i -lt 120 ]; do echo "test e2e::case_$i ... ok"; i=$((i+1)); done; echo "test e2e::boom ... FAILED"; printf '%s\n' 'stack backtrace:'; i=0; while [ $i -lt 50 ]; do echo "PASS fixture frame $i"; i=$((i+1)); done; echo "test result: FAILED. 120 passed; 1 failed;"; exit 7"#;
    let shell = cargo_fixture(fixture.path(), script);
    let registry = temp.path().join(".git");
    let result = run_profile_shell(
        &policy,
        &shell,
        &registry,
        &PreparedShellProfileCache::default(),
        temp.path(),
        "cargo test",
    );

    assert_eq!(result.exit_code, Some(7));
    let stdout = result.stdout.expect("stdout present");
    assert!(stdout.contains("[... folded "));
    assert!(stdout.contains("test e2e::boom ... FAILED"));
    assert!(stdout.contains("test result: FAILED. 120 passed; 1 failed;"));

    let stack = format!(
        "stack backtrace:\n{}",
        (0..50)
            .map(|i| format!("PASS fixture frame {i}\n"))
            .collect::<String>(),
    );
    assert!(stdout.contains(&stack));

    let rel_path = extract_spilled_log_rel_path(&stdout)
        .expect("shell output must include relative .command-logs pointer");
    assert!(rel_path.starts_with(&format!("{COMMAND_LOGS_SUBDIR}/cmd-")));

    // Read back the spilled redacted log via the production confined file_read
    // handler with line offsets.
    let read_res = handle_file_request(
        &policy,
        &file_read_request_for(temp.path(), &rel_path, 1, 25),
    );
    assert_eq!(
        read_res.exit_code,
        Some(0),
        "file_read failed for {rel_path}: {:?}",
        read_res
    );
    let read_json: serde_json::Value =
        serde_json::from_str(read_res.stdout.as_deref().expect("json stdout"))
            .expect("parse file_read json");
    let content = read_json["content"].as_str().expect("content string");
    assert!(content.contains("test e2e::case_0 ... ok"));
    assert!(content.contains("test e2e::case_24 ... ok"));

    // Verify git status remains clean because `.command-logs/.gitignore` ignores `*`.
    let git_status = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(temp.path())
        .output()
        .expect("git status");
    assert!(git_status.status.success());
    assert!(
        git_status.stdout.is_empty(),
        "git status should stay clean, got: {}",
        String::from_utf8_lossy(&git_status.stdout)
    );
}

#[test]
fn real_shell_ordinary_commands_pass_through_without_spilling_logs() {
    let temp = tempfile::tempdir().expect("create tempdir");
    fs::write(temp.path().join("alpha.txt"), "hello\n").unwrap();
    fs::write(temp.path().join("beta.txt"), "world\n").unwrap();

    let lookalike = "test demo::case_001 ... ok\n".repeat(80);
    fs::write(temp.path().join("progress.txt"), &lookalike).unwrap();

    let policy = project_policy(temp.path());
    let shell = ShellConfig::default();

    let ls_res = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(temp.path().to_str().unwrap()),
        "ls -1",
        None,
        10,
        None,
    );
    assert_eq!(ls_res.exit_code, Some(0));
    let ls_out = ls_res.stdout.expect("ls stdout");
    assert!(ls_out.contains("alpha.txt"));
    assert!(ls_out.contains("beta.txt"));
    assert!(!ls_out.contains("[... folded "));
    let cat = run_profile_shell(
        &policy,
        &shell,
        temp.path(),
        &PreparedShellProfileCache::default(),
        temp.path(),
        "cat progress.txt",
    );
    assert_eq!(cat.stdout.as_deref(), Some(lookalike.as_str()));
    assert!(
        !temp.path().join(COMMAND_LOGS_SUBDIR).exists(),
        "ordinary ls command must not create .command-logs"
    );
}

#[test]
fn shared_non_shell_normalizer_does_not_fold_or_spill_logs() {
    let mut raw = String::new();
    for i in 0..80 {
        raw.push_str(&format!("test proc::case_{i:03} ... ok\n"));
    }
    raw.push_str("test result: ok. 80 passed; 0 failed;\n");

    let (presented, truncated) = normalize_captured_output_text_with_truncation(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
    );
    assert!(!truncated);
    assert_eq!(
        presented, raw,
        "shared normalizer for run_process/run_script must pass through verbatim"
    );
}

#[test]
fn unterminated_trailing_credential_prefix_is_scrubbed_before_disk_spill() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = HostPrivacyResetGuard::capture();

    let temp = tempfile::tempdir().expect("create tempdir");
    let progress = "test auth::case_001 ... ok\n".repeat(60);
    for (tail, canary) in [
        (
            "connecting via http://tester:s3cr3t-half-cut-token",
            "s3cr3t-half-cut-token",
        ),
        ("connecting via http://tester:123098456", "123098456"),
        (
            "Authorization: Bearer synthetic-auth-canary",
            "synthetic-auth-canary",
        ),
    ] {
        let raw = format!("{progress}{tail}");
        let (presented, _) = normalize_shell_output_text_with_folding_and_limits(
            raw.as_bytes(),
            false,
            64 * 1024,
            OutputTextSource::LocalProcess,
            valid_utf8_encoding(),
            Some(temp.path()),
            Some(-1),
            CommandLogLimits::default(),
        );
        let rel_path = extract_spilled_log_rel_path(&presented).expect("log path expected");
        let spilled = fs::read_to_string(temp.path().join(&rel_path)).expect("read spilled log");
        assert!(!spilled.contains(canary), "spilled credential fragment");
    }
}

#[test]
fn subdir_cwd_shell_spills_to_project_root_and_reads_via_project_root_file_read() {
    let project = tempfile::tempdir().expect("create project tempdir");
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(project.path())
        .status()
        .expect("git init");
    assert!(git_init.success());

    let subdir = project.path().join("packages").join("foo");
    fs::create_dir_all(&subdir).expect("create subdir");

    let policy = project_policy(project.path());
    let fixture = tempfile::tempdir().unwrap();

    let script = r#"i=0; while [ $i -lt 80 ]; do echo "test sub::case_$i ... ok"; i=$((i+1)); done; echo "test result: ok. 80 passed; 0 failed;""#;
    let shell = cargo_fixture(fixture.path(), script);
    let result = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(subdir.to_str().unwrap()),
        "cargo test",
        None,
        10,
        None,
    );

    assert_eq!(result.exit_code, Some(0));
    let stdout = result.stdout.expect("stdout present");
    let rel_path = extract_spilled_log_rel_path(&stdout).expect("log pointer expected");
    assert!(rel_path.starts_with(&format!("{COMMAND_LOGS_SUBDIR}/cmd-")));
    assert!(
        !subdir.join(COMMAND_LOGS_SUBDIR).exists(),
        "subdirectory must not get its own .command-logs when enclosed by project root"
    );

    // Read the spilled log using the PROJECT ROOT as the `file_read` base.
    let read_res = handle_file_request(
        &policy,
        &file_read_request_for(project.path(), &rel_path, 1, 20),
    );
    assert_eq!(
        read_res.exit_code,
        Some(0),
        "project-root file_read must succeed for {rel_path}: {:?}",
        read_res
    );
    let read_json: serde_json::Value =
        serde_json::from_str(read_res.stdout.as_deref().expect("json stdout"))
            .expect("parse file_read json");
    assert!(read_json["content"]
        .as_str()
        .unwrap()
        .contains("test sub::case_0 ... ok"));

    let git_status = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(project.path())
        .output()
        .expect("git status");
    assert!(git_status.status.success());
    assert!(git_status.stdout.is_empty());
}

#[test]
fn replaced_project_path_does_not_retarget_spill() {
    use crate::zxcz_runner::output_fold::CommandLogRoot;

    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir(&project).unwrap();
    let pinned = CommandLogRoot::open(&project.canonicalize().unwrap()).unwrap();
    let previous = temp.path().join("previous");
    fs::rename(&project, &previous).unwrap();
    fs::create_dir(&project).unwrap();

    assert!(pinned
        .spill("redacted fixture\n", CommandLogLimits::default())
        .is_err());
    assert!(!project.join(COMMAND_LOGS_SUBDIR).exists());
    assert!(!previous.join(COMMAND_LOGS_SUBDIR).exists());
}

#[test]
fn failure_diagnostics_take_priority_over_pointer_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let progress = "test suite::repeat ... ok\n".repeat(60);
    let diagnostic = format!("error: failure\n{}", "stack frame\n".repeat(40));
    let raw = format!("{progress}{diagnostic}");
    let budget = diagnostic.len() + 140;
    let (rendered, _) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        budget,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(1),
        CommandLogLimits::default(),
    );
    assert!(rendered.contains(&diagnostic));
    assert!(extract_spilled_log_rel_path(&rendered).is_none());
    assert!(!temp.path().join(COMMAND_LOGS_SUBDIR).exists());
}

#[test]
fn oversized_failed_shell_output_keeps_a_readable_retained_tail() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = HostPrivacyResetGuard::capture();
    let project = tempfile::tempdir().unwrap();
    let fixture = tempfile::tempdir().unwrap();
    let mut shell = cargo_fixture(
        fixture.path(),
        r#"i=0; while [ "$i" -lt 100 ]; do printf 'stack frame %03d\n' "$i"; i=$((i+1)); done; exit 7"#,
    );
    shell.host_privacy.redact_host_fingerprints = false;
    zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);
    let mut policy = project_policy(project.path());
    policy.max_output_bytes = 400;

    let result = zxcz_runner::run_shell(
        &policy,
        &shell,
        project.path().to_str(),
        "cargo test",
        None,
        10,
        None,
    );

    assert_eq!(result.exit_code, Some(7));
    let stdout = result.stdout.unwrap();
    assert!(stdout.len() <= policy.max_output_bytes);
    assert!(stdout.contains("stack frame 099\n"));
    assert!(stdout.contains("retained redacted tail log"));
    let log = project
        .path()
        .join(extract_spilled_log_rel_path(&stdout).unwrap());
    let retained = fs::read_to_string(log).unwrap();
    assert!(retained.contains("stack frame 080\n"));
    assert!(retained.ends_with("stack frame 099\n"));
}

#[test]
fn gitignore_self_heals_when_empty_or_missing_wildcard() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let log_dir = temp.path().join(COMMAND_LOGS_SUBDIR);
    fs::create_dir_all(&log_dir).expect("create .command-logs");
    fs::write(log_dir.join(".gitignore"), "# empty\n").expect("write incomplete .gitignore");

    let _rel = spill_redacted_command_log(temp.path(), "sample log\n", CommandLogLimits::default())
        .expect("spill log");
    let gitignore = fs::read_to_string(log_dir.join(".gitignore")).expect("read .gitignore");
    assert!(
        gitignore.lines().any(|line| line.trim() == "*"),
        "expected .gitignore to self-heal with '*', got: {gitignore:?}"
    );
}

#[test]
fn npm_http_fetch_4xx_5xx_and_flutter_summary_lines_are_preserved() {
    let temp = tempfile::tempdir().expect("create tempdir");

    let mut npm_raw = String::new();
    for i in 0..50 {
        npm_raw.push_str(&format!(
            "npm http fetch GET 200 https://registry.example.test/pkg-{i} 12ms\n"
        ));
    }
    npm_raw.push_str("npm http fetch GET 404 https://registry.example.test/missing-pkg 18ms\n");
    npm_raw.push_str("npm http fetch GET 503 https://registry.example.test/down-pkg 25ms\n");

    let (npm_out, _) = normalize_shell_output_text_with_folding_and_limits(
        npm_raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(1),
        CommandLogLimits::default(),
    );
    assert!(npm_out.contains("[... folded "));
    assert!(npm_out.contains("npm http fetch GET 404"));
    assert!(npm_out.contains("npm http fetch GET 503"));

    let mut flutter_raw = String::new();
    for i in 0..50 {
        flutter_raw.push_str(&format!("00:01 +{i}: test/case_{i}.dart\n"));
    }
    flutter_raw.push_str("00:02 +50: All tests passed!\n");

    let (flutter_out, _) = normalize_shell_output_text_with_folding_and_limits(
        flutter_raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(0),
        CommandLogLimits::default(),
    );
    assert!(flutter_out.contains("[... folded "));
    assert!(
        flutter_out.contains("00:02 +50: All tests passed!"),
        "Flutter final summary must be preserved, got: {flutter_out}"
    );
}

#[test]
fn timeout_stderr_preserves_spilled_log_pointer_within_small_budget() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let mut policy = project_policy(temp.path());
    policy.max_output_bytes = 3000;
    let fixture = tempfile::tempdir().unwrap();

    // Emit 80 noisy lines to stderr, then sleep past the 1s timeout.
    let script = r#"i=0; while [ $i -lt 80 ]; do echo "test slow::case_$i ... ok" 1>&2; i=$((i+1)); done; sleep 5"#;
    let shell = cargo_fixture(fixture.path(), script);
    let result = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(temp.path().to_str().unwrap()),
        "cargo test",
        None,
        1,
        None,
    );

    assert_eq!(result.exit_code, Some(-1));
    let stderr = result.stderr.expect("stderr present");
    assert!(
        stderr.len() <= policy.max_output_bytes,
        "stderr len {} exceeded budget {}",
        stderr.len(),
        policy.max_output_bytes
    );
    assert!(
        stderr.contains("command timed out after"),
        "timeout diagnostic must be present, got: {stderr}"
    );
    let rel_path = extract_spilled_log_rel_path(&stderr)
        .expect("timeout stderr must preserve spilled log pointer without truncating it away");
    assert!(temp.path().join(rel_path).exists());
}

#[test]
fn unterminated_bare_secret_token_prefix_is_scrubbed_via_host_privacy() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _reset = HostPrivacyResetGuard::capture();

    let bare_secret = "z9x8c7v6-unique-r3-proxy-secret-token";
    let synthetic_proxy = format!("http://r3user:{bare_secret}@198.51.100.77:8080");
    let mut shell = ShellConfig::default();
    shell.host_privacy.redact_host_fingerprints = true;
    shell.env.insert("HTTPS_PROXY".to_string(), synthetic_proxy);
    zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

    let temp = tempfile::tempdir().expect("create tempdir");
    let mut raw = String::new();
    for i in 0..60 {
        raw.push_str(&format!("test bare::case_{i:03} ... ok\n"));
    }
    // Emit ONLY the bare prefix of the registered credential (no "http://",
    // no trailing '\n') at EOF.
    let half_prefix = &bare_secret[..18];
    raw.push_str("leaked tail=");
    raw.push_str(half_prefix);

    let (presented, _) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(-1),
        CommandLogLimits::default(),
    );

    assert!(!presented.contains(half_prefix));
    let rel_path = extract_spilled_log_rel_path(&presented).expect("log path expected");
    let spilled = fs::read_to_string(temp.path().join(&rel_path)).expect("read spilled log");
    assert!(
        !spilled.contains(half_prefix),
        "spilled log must scrub bare registered credential prefix at EOF"
    );
}

#[test]
fn nested_git_subrepo_and_non_git_project_resolve_to_project_root() {
    let outer = tempfile::tempdir().expect("create outer tempdir");
    let policy = project_policy(outer.path());
    let fixture = tempfile::tempdir().unwrap();

    // Case 1: Non-Git project under broader `allowed_roots = [outer]`.
    let non_git_project = outer.path().join("non_git_project");
    let non_git_sub = non_git_project.join("packages").join("foo");
    fs::create_dir_all(&non_git_sub).expect("create non_git_sub");
    fs::write(
        non_git_project.join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .expect("write Cargo.toml");

    let script = r#"i=0; while [ $i -lt 60 ]; do echo "test ng::case_$i ... ok"; i=$((i+1)); done; echo "test result: ok. 60 passed; 0 failed;""#;
    let shell = cargo_fixture(fixture.path(), script);
    let res1 = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(non_git_sub.to_str().unwrap()),
        "cargo test",
        None,
        10,
        None,
    );
    assert_eq!(res1.exit_code, Some(0));
    let rel1 = extract_spilled_log_rel_path(res1.stdout.as_deref().unwrap()).expect("pointer");
    assert!(!outer.path().join(COMMAND_LOGS_SUBDIR).exists());
    let read1 = handle_file_request(
        &project_policy(&non_git_project),
        &file_read_request_for(&non_git_project, &rel1, 1, 10),
    );
    assert_eq!(read1.exit_code, Some(0), "read1 failed: {:?}", read1);

    // Case 2: Outer Git project containing a nested Git subrepo.
    let git_project = outer.path().join("git_project");
    let nested_subrepo = git_project.join("nested_subrepo");
    fs::create_dir_all(&nested_subrepo).expect("create nested_subrepo");
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&git_project)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&nested_subrepo)
        .status()
        .unwrap()
        .success());

    let res2 = zxcz_runner::run_shell(
        &policy,
        &shell,
        Some(nested_subrepo.to_str().unwrap()),
        "cargo test",
        None,
        10,
        None,
    );
    assert_eq!(res2.exit_code, Some(0));
    let rel2 = extract_spilled_log_rel_path(res2.stdout.as_deref().unwrap()).expect("pointer");
    assert!(!nested_subrepo.join(COMMAND_LOGS_SUBDIR).exists());
    let read2 = handle_file_request(
        &project_policy(&git_project),
        &file_read_request_for(&git_project, &rel2, 1, 10),
    );
    assert_eq!(read2.exit_code, Some(0), "read2 failed: {:?}", read2);
}

#[test]
fn gitignore_with_negation_rule_is_atomically_healed_and_keeps_git_status_clean() {
    let project = tempfile::tempdir().expect("create project tempdir");
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(project.path())
        .status()
        .unwrap()
        .success());

    let log_dir = project.path().join(COMMAND_LOGS_SUBDIR);
    fs::create_dir_all(&log_dir).expect("create .command-logs");
    fs::write(log_dir.join(".gitignore"), "*\n!*.log\n").expect("write poisoned .gitignore");

    let _rel =
        spill_redacted_command_log(project.path(), "sample log\n", CommandLogLimits::default())
            .expect("spill log");
    let healed = fs::read_to_string(log_dir.join(".gitignore")).expect("read healed .gitignore");
    assert_eq!(healed, "*\n");

    let git_status = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(project.path())
        .output()
        .expect("git status");
    assert!(git_status.status.success());
    assert!(git_status.stdout.is_empty());
}

#[test]
fn npm_http_fetch_404_with_200_in_url_is_not_folded() {
    let temp = tempfile::tempdir().expect("create tempdir");
    let mut raw = String::new();
    for i in 0..50 {
        raw.push_str(&format!(
            "npm http fetch GET 200 https://registry.example.test/pkg-{i} 12ms\n"
        ));
    }
    raw.push_str("npm http fetch GET 404 https://registry.example.test/pkg-200 200ms\n");

    let (out, _) = normalize_shell_output_text_with_folding_and_limits(
        raw.as_bytes(),
        false,
        64 * 1024,
        OutputTextSource::LocalProcess,
        valid_utf8_encoding(),
        Some(temp.path()),
        Some(1),
        CommandLogLimits::default(),
    );
    assert!(out.contains("[... folded "));
    assert!(out.contains("npm http fetch GET 404 https://registry.example.test/pkg-200 200ms"));
}
