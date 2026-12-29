#[test]
fn show_changes_command_is_read_only() {
    let without_diff = show_changes_command(false, 20, 80);
    let with_diff = show_changes_command(true, 20, 80);
    assert!(
        without_diff.len() <= crate::runner_protocol::RAW_SHELL_COMMAND_MAX_BYTES,
        "include_diff=false command is {} bytes",
        without_diff.len()
    );
    assert!(
        with_diff.len() <= crate::runner_protocol::RAW_SHELL_COMMAND_MAX_BYTES,
        "include_diff=true command is {} bytes",
        with_diff.len()
    );
    eprintln!(
        "show_changes_command_lengths without_diff={} with_diff={}",
        without_diff.len(),
        with_diff.len()
    );
    for cmd in [&without_diff, &with_diff] {
        assert!(cmd.contains("git status --porcelain=v1 -b"));
        assert!(cmd.contains("git log -1"));
        assert!(cmd.contains("git diff --no-ext-diff --no-textconv --stat"));
        assert!(cmd.contains("LC_ALL=C; export LC_ALL"));
        assert!(!cmd.contains("head_buf=$("), "HEAD must be streamed: {cmd}");
        assert!(
            !cmd.contains("stat_buf=$("),
            "diff-stat must be streamed: {cmd}"
        );
        assert!(
            !cmd.contains("while IFS= read -r hline"),
            "HEAD subject must not be read into an unbounded shell variable: {cmd}"
        );
        assert!(
            !cmd.contains("head_buf="),
            "HEAD must not accumulate an unbounded multi-line buffer: {cmd}"
        );
        assert!(
            cmd.contains("head_subject=$(git log -1 --format=%s \"$head_commit\" 2>/dev/null | dd bs=1 count=$((head_subject_limit+1)) 2>/dev/null)"),
            "HEAD subject producer must be byte-bounded before command substitution: {cmd}"
        );
        assert!(
            cmd.contains(&format!(
                "head_subject_limit=$(({}-head_prefix_bytes))",
                SHOW_CHANGES_HEAD_BYTES
            )),
            "HEAD subject limit must derive from the remaining frame budget: {cmd}"
        );
        let forbidden = ["python3", "-c"].join(" ");
        assert!(
            !cmd.contains(&forbidden),
            "read_workspace_changes command must not invoke a Python helper: {cmd}"
        );
        for forbidden in [
            " clean",
            " restore",
            " add",
            " commit",
            " reset",
            " checkout",
            " push",
            " stash",
            " merge",
            " rebase",
            " rm ",
        ] {
            assert!(
                !cmd.contains(forbidden),
                "read_workspace_changes command must not contain '{}': {}",
                forbidden,
                cmd
            );
        }
    }
}

#[test]
fn workspace_diff_sensitive_guard_omits_binary_without_text_hunks() {
    for secret in [".env", "zz.pem"] {
        let tmp = tempfile::tempdir().unwrap();
        init_git_repo(tmp.path());
        for path in ["ordinary.bin", secret] {
            fs::write(tmp.path().join(path), b"\0synthetic-before").unwrap();
        }
        git_test_command_ok(tmp.path(), "git add . && git commit -m fixture");
        for path in ["ordinary.bin", secret] {
            fs::write(tmp.path().join(path), b"\0synthetic-after").unwrap();
        }
        let (exit, stdout, stderr, _) =
            run_command_sync(&show_changes_command(true, 20, 80), tmp.path(), 30);
        assert_eq!(exit, 0, "{stderr}");
        let frames = split_show_changes_stdout(&stdout, true);
        assert!(
            !frames.diff.contains(secret),
            "protected binary diff was returned before parsing: {:?}",
            frames.diff
        );
        assert!(
            frames.diff.contains("Binary files a/ordinary.bin and b/ordinary.bin differ"),
            "ordinary binary diff should remain visible: {:?}",
            frames.diff
        );
        assert_eq!(frames.diff_policy_files_omitted, Some(1));
        let output = bounded_show_changes_output_from_frames(
            &frames, tmp.path(), true, 20, 80, &stderr,
        );
        assert_eq!(output["diff_policy_files_omitted"], 1);
        assert_eq!(output["hunks_truncated"], true);
        assert!(
            output["truncation_reasons"].as_array().unwrap().contains(
                &json!("diff_protected_paths_omitted")
            ),
            "{output}"
        );
        assert_show_changes_envelope_value_matches_schema(&output, "binary sensitive omission");
    }
}

#[test]
fn workspace_diff_sensitive_guard_filters_before_runner_capture() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    for path in [
        ".env",
        "runner.toml",
        "cert.pem",
        "config/AGENT.TOML",
        "secrets/config.py",
        ".env.example",
        "ordinary ü.txt",
    ] {
        if let Some(parent) = tmp.path().join(path).parent() {
            fs::create_dir_all(parent).unwrap();
        }
        commit_file(tmp.path(), path, "old synthetic value\n", "track fixture");
        let content = if zxcz_core::sensitive_paths::is_secret_path(path) {
            "PROTECTED_DIFF_SENTINEL\n"
        } else {
            "PUBLIC_DIFF_SENTINEL\n"
        };
        fs::write(tmp.path().join(path), content).unwrap();
    }
    let command = show_changes_command(true, 20, 80);
    let (exit, stdout, stderr, _) = run_command_sync(&command, tmp.path(), 30);
    assert_eq!(exit, 0, "{stderr}");
    assert!(!stdout.contains("PROTECTED_DIFF_SENTINEL"));
    assert!(stdout.contains("PUBLIC_DIFF_SENTINEL"));
    let frames = split_show_changes_stdout(&stdout, true);
    let output =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), true, 20, 80, &stderr);
    assert_eq!(output["hunk_count"], 2);
    assert_eq!(output["diff_policy_files_omitted"], 5);
    assert!(output["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| {
            warning["reason_code"] == "diff_protected_paths_omitted"
                && warning["message"].is_string()
        }));
    assert_eq!(output["hunks_truncated"], true);
    assert!(output["truncation_reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("diff_protected_paths_omitted")));
    assert!(output.get("diff_review_handoff").is_none());
    assert_show_changes_envelope_value_matches_schema(&output, "protected diff omission");
    assert!(output["hunks"].as_array().unwrap().iter().all(|file| {
        !zxcz_core::sensitive_paths::is_secret_path(file["path"].as_str().unwrap())
    }));
    let limited = bounded_show_changes_output(tmp.path(), true, 1, 80);
    assert_eq!(limited["hunk_count"], 1);
    assert_eq!(limited["diff_policy_files_omitted"], 5);
    assert!(limited["truncation_reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("diff_hunk_count_limit")));
    assert!(limited.get("diff_review_handoff").is_none());
    assert_show_changes_envelope_value_matches_schema(
        &limited,
        "protected and bounded diff omission",
    );
}

#[test]
fn workspace_diff_sensitive_guard_filters_both_rename_sides_in_parser() {
    for (old, new) in [
        ("ordinary.txt", ".env"),
        ("secrets/old.py", "ordinary.py"),
        ("ordinary.txt", "runner.toml"),
    ] {
        let diff = format!("diff --git a/{old} b/{new}\nrename from {old}\nrename to {new}\n--- a/{old}\n+++ b/{new}\n@@ -1 +1 @@\n-old\n+PROTECTED_DIFF_SENTINEL\n");
        let output = parse_show_changes_output(
            "demo",
            "## main\n M ordinary.txt\n",
            "",
            "",
            Some(&diff),
            20,
            80,
            Some(0),
            "",
        );
        assert!(!output.to_string().contains("PROTECTED_DIFF_SENTINEL"));
        assert_eq!(output["hunk_count"], 0);
    }
}

#[cfg(unix)]
#[test]
fn workspace_diff_sensitive_guard_decodes_quoted_paths_before_capture() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let protected = [".env.example\n", "toKens/config.py", "config/.KEY"];
    let safe = [
        "quote\"name.txt",
        "tab\tname.txt",
        "line\nname.txt",
        "ordinary ü.txt",
        ".env.example",
    ];
    for path in protected.iter().chain(safe.iter()) {
        fs::create_dir_all(tmp.path().join(path).parent().unwrap()).unwrap();
        fs::write(tmp.path().join(path), "old\n").unwrap();
    }
    git_test_command_ok(tmp.path(), "git add . && git commit -m fixture");
    for path in protected.iter().chain(safe.iter()) {
        fs::write(
            tmp.path().join(path),
            if protected.contains(path) {
                "PROTECTED_DIFF_SENTINEL\n"
            } else {
                "PUBLIC_DIFF_SENTINEL\n"
            },
        )
        .unwrap();
    }
    let (exit, stdout, stderr, _) =
        run_command_sync(&show_changes_command(true, 20, 80), tmp.path(), 30);
    assert_eq!(exit, 0, "{stderr}");
    assert!(!stdout.contains("PROTECTED_DIFF_SENTINEL"));
    assert_eq!(stdout.matches("+PUBLIC_DIFF_SENTINEL").count(), safe.len());
    let frames = split_show_changes_stdout(&stdout, true);
    let output =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), true, 20, 80, &stderr);
    assert_eq!(output["diff_policy_files_omitted"], protected.len());
    let mut actual = output["hunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    let mut expected = safe.to_vec();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn workspace_diff_sensitive_guard_preserves_path_identity_across_repeated_headers() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let cases = [
        ("a/.env.example", "b/.env.example", true),
        (r#""a/.env.example\n""#, r#""b/.env.example\n""#, false),
        (
            r#""a/secrets\\config.py""#,
            r#""b/secrets\\config.py""#,
            false,
        ),
        ("a/ordinary.txt", "b/.env", false),
        ("a/.env", "b/ordinary.txt", false),
        ("a/ordinary.txt", "b/ordinary.txt", true),
        (
            r#""a/to\342\204\252ens/config.py""#,
            r#""b/to\342\204\252ens/config.py""#,
            false,
        ),
        (r#""a/quote\"name.txt""#, r#""b/quote\"name.txt""#, true),
        (r#""a/tab\tname.txt""#, r#""b/tab\tname.txt""#, true),
        ("a/old.txt", "b/new.txt", true),
    ];
    // Feed Git-formatted paths without requiring Windows to create filenames
    // containing quotes, tabs or newlines. All other Git observations stay real.
    let mut diff = String::new();
    for (index, (old, new, _)) in cases.iter().enumerate() {
        diff.push_str(&format!(
            "diff --git {old} {new}\n--- {old}\n+++ {new}\n@@ -1 +1 @@\n-before\n+PATH_POLICY_CASE_{index}\n"
        ));
    }
    let git_fixture = format!(
        "git() {{ for argument in \"$@\"; do case \"$argument\" in --unified=*) printf '%s' {}; return 0 ;; esac; done; command git \"$@\"; }};\n",
        shell_single_quote(&diff),
    );
    let allowed_count = cases.iter().filter(|(_, _, allowed)| *allowed).count();
    for max_hunks in [cases.len(), 1] {
        let command = format!(
            "{git_fixture}{}",
            show_changes_command(true, max_hunks, 80)
        );
        let (exit, stdout, stderr) = run_command_full_capture(&command, tmp.path(), 30);
        assert_eq!(exit, 0, "{stderr}\n{stdout}");
        assert!(stdout.len() <= SHOW_CHANGES_OUTPUT_BUDGET_BYTES);
        let frames = split_show_changes_stdout(&stdout, true);
        assert!(frames.framing_valid);
        assert_eq!(frames.diff_exit, Some(0));
        assert_eq!(frames.diff_bytes, Some(frames.diff.len()));
        assert_eq!(
            frames.diff_policy_files_omitted,
            Some(cases.len() - allowed_count),
            "protected paths must still be counted after the output limit"
        );
        assert_eq!(
            frames.diff_hunks_returned,
            Some(allowed_count.min(max_hunks))
        );
        assert_eq!(frames.diff_trunc_hunk_count, Some(allowed_count > max_hunks));
        assert_eq!(frames.diff_trunc_bytes, Some(false));
        let mut admitted = 0;
        for (index, (_, _, allowed)) in cases.iter().enumerate() {
            let emitted = *allowed && admitted < max_hunks;
            if *allowed {
                admitted += 1;
            }
            assert_eq!(
                stdout.contains(&format!("+PATH_POLICY_CASE_{index}\n")),
                emitted,
                "path case {index}, max_hunks={max_hunks}"
            );
        }
    }
}

#[test]
fn show_changes_command_emits_bounded_metadata_frames() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    for i in 0..3 {
        std::fs::write(tmp.path().join(format!("new{i}.txt")), "x\n").unwrap();
    }
    std::fs::write(tmp.path().join("README.md"), "hello\nchanged\n").unwrap();
    let cmd = show_changes_command(true, 2, 5);
    let (exit, stdout, stderr, _) = run_command_sync(&cmd, tmp.path(), 30);
    assert_eq!(
        exit, 0,
        "command failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("## "), "missing branch header: {stdout}");
    assert!(
        stdout.contains("files_total="),
        "missing files_total: {stdout}"
    );
    assert!(
        stdout.contains("files_returned="),
        "missing files_returned: {stdout}"
    );
    assert!(
        stdout.contains("files_limit="),
        "missing files_limit: {stdout}"
    );
    assert!(
        stdout.contains("diff_hunks_returned="),
        "missing diff meta: {stdout}"
    );
    assert!(
        stdout.contains("diff_hunks_truncated="),
        "missing diff truncation: {stdout}"
    );
    for field in [
        "status_bytes=",
        "head_bytes=",
        "diff_stat_bytes=",
        "diff_trunc_hunk_count=",
        "diff_trunc_hunk_lines=",
        "diff_trunc_bytes=",
        "diff_trunc_bytes_in_hunk=",
        "diff_bytes=",
    ] {
        assert!(stdout.contains(field), "missing {field}: {stdout}");
    }
    // No raw placeholder may leak into the generated command.
    assert!(
        !cmd.contains("__SENTINEL__"),
        "sentinel placeholder leaked: {cmd}"
    );
    assert!(
        !cmd.contains("__HUNK_LIMIT__") && !cmd.contains("__LINE_LIMIT__"),
        "limit placeholder leaked: {cmd}"
    );
}

#[test]
fn show_changes_bounds_status_files_and_keeps_totals_exact() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    // Exceed the production status-file cap by many untracked files.
    let cap = 200usize;
    let total = cap + 50;
    for i in 0..total {
        std::fs::write(tmp.path().join(format!("u{i}.txt")), "x\n").unwrap();
    }
    let output = bounded_show_changes_output(tmp.path(), true, 4, 80);
    assert_eq!(
        output["files_total"].as_u64(),
        Some(total as u64),
        "files_total must count every entry: {output}"
    );
    assert_eq!(
        output["files_returned"].as_u64(),
        Some(cap as u64),
        "files_returned must hit the cap: {output}"
    );
    assert_eq!(
        output["files_truncated"], true,
        "must report truncation: {output}"
    );
    assert_eq!(
        output["files_limit"].as_u64(),
        Some(cap as u64),
        "files_limit must equal the cap: {output}"
    );
    let files = output["files"].as_array().unwrap();
    assert_eq!(
        files.len(),
        cap,
        "files array length must equal returned: {output}"
    );
    // Per-category counts must reflect ALL entries, not the truncated subset.
    assert_eq!(
        output["counts"]["untracked"].as_u64(),
        Some(total as u64),
        "untracked count must be exact over all entries: {output}"
    );
    assert_eq!(output["clean"], false, "truncated dirty repo is not clean");
    // The production-side count cap fired, so output_truncated is true with a
    // stable reason; the bound is still provably transport-safe.
    assert_eq!(output["transport_safe"], true);
    assert_eq!(output["output_truncated"], true);
    let reasons = output["truncation_reasons"]
        .as_array()
        .expect("truncation reasons array");
    assert!(
        reasons
            .iter()
            .any(|r| r.as_str() == Some("status_file_count_limit")),
        "expected status_file_count_limit reason: {reasons:?}"
    );
    assert_show_changes_envelope_value_matches_schema(&output, "bounded status");
}

/// Build a long (but <= NAME_MAX) leaf filename so a *real* >256 KiB `git
/// status` can be produced from many tracked files in a single flat directory,
/// without relying on a single path exceeding filesystem limits. Each name is
/// ~237 printable chars plus a per-file suffix and `.x`, staying under the
/// 255-byte NAME_MAX.
fn long_leaf_name(i: usize) -> String {
    format!("{}{i}.x", "g".repeat(234))
}

#[test]
fn show_changes_status_over_retention_floor_keeps_branch_header_observable() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    // A *real* >256 KiB status: ~1200 tracked files with long (~237-byte)
    // names in a single flat directory, committed and then modified. The full
    // status legitimately exceeds the ordinary Runner result-retention
    // compatibility floor, not just the count limit.
    let dir = tmp.path().join("d");
    std::fs::create_dir_all(&dir).unwrap();
    let total = 1200usize;
    for i in 0..total {
        let path = dir.join(long_leaf_name(i));
        std::fs::write(&path, "x\n").unwrap();
    }
    let (add_exit, _, add_stderr, _) = run_command_sync("git add -A", tmp.path(), 30);
    assert_eq!(add_exit, 0, "git add failed: {add_stderr}");
    // Use `-q` so the commit summary (which can be very large for many files)
    // does not flood stdout under the synchronous command runner.
    let (commit_exit, _, commit_stderr, _) = run_command_sync("git commit -qm add", tmp.path(), 30);
    assert_eq!(commit_exit, 0, "git commit failed: {commit_stderr}");
    for i in 0..total {
        let path = dir.join(long_leaf_name(i));
        std::fs::write(&path, "y\nx\n").unwrap();
    }
    // First assert the *unbounded* raw status actually exceeds 256 KiB. The raw
    // status legitimately exceeds the OS pipe buffer, so use the full-capture
    // helper that drains the pipes concurrently (the polling helper deadlocks).
    let (raw_exit, raw_stdout, raw_stderr) =
        run_command_full_capture("git status --porcelain=v1 -b", tmp.path(), 30);
    assert_eq!(
        raw_exit, 0,
        "raw status failed\nstdout:\n{raw_stdout}\nstderr:\n{raw_stderr}"
    );
    let raw_status_bytes = raw_stdout.len();
    assert!(
        raw_status_bytes > ORDINARY_RUNNER_RESULT_RETENTION_COMPAT_BYTES,
        "raw status must exceed the ordinary Runner result-retention compatibility floor; got {raw_status_bytes} bytes"
    );
    // The bounded show_changes command must stay within the production budget.
    // Its output is also larger than the pipe buffer, so use full capture.
    let cmd = show_changes_command(false, 20, 80);
    let (exit, stdout, stderr) = run_command_full_capture(&cmd, tmp.path(), 30);
    assert_eq!(
        exit, 0,
        "command failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let bounded_stdout_bytes = stdout.len();
    assert!(
        bounded_stdout_bytes <= SHOW_CHANGES_OUTPUT_BUDGET_BYTES,
        "bounded stdout must stay within the production budget; got {bounded_stdout_bytes} bytes (budget {})",
        SHOW_CHANGES_OUTPUT_BUDGET_BYTES
    );
    // Simulate the ordinary Runner per-stream result-retention compatibility
    // floor. This is not a polling/WebSocket/QUIC wire-body or frame ceiling.
    let retained = simulate_runner_result_retention_tail(
        &stdout,
        ORDINARY_RUNNER_RESULT_RETENTION_COMPAT_BYTES,
    );
    assert_eq!(
        retained, stdout,
        "bounded output must be unchanged by ordinary Runner result retention"
    );
    let frames = split_show_changes_stdout(&retained, false);
    assert!(
        frames
            .status
            .lines()
            .any(|line| parse_status_header(line).is_some()),
        "branch header must survive ordinary Runner result retention: {retained}"
    );
    let observation =
        parse_show_changes_status_observation(&frames.status, &frames.status_result, "");
    assert!(observation.status_observed());
    // Totals stay exact even though records were bounded.
    assert_eq!(frames.files_total, Some(total));
    assert_eq!(frames.files_truncated, Some(true));
    assert!(frames.files_returned.unwrap_or(0) <= SHOW_CHANGES_MAX_STATUS_FILES);
    // Parse the structured output to assert transport/truncation fields.
    let output = parse_show_changes_output_with_observation(
        "demo",
        &frames.status,
        &frames.head,
        &frames.stat,
        None,
        20,
        80,
        Some(exit),
        &stderr,
        observation,
        &frames,
    );
    assert_eq!(output["transport_safe"], true);
    assert_eq!(output["output_truncated"], true);
    let reasons = output["truncation_reasons"]
        .as_array()
        .expect("truncation reasons array");
    assert!(
        reasons
            .iter()
            .any(|r| r.as_str() == Some("status_file_count_limit")
                || r.as_str() == Some("status_byte_budget")),
        "expected a status count or byte budget reason: {reasons:?}"
    );
    assert_show_changes_envelope_value_matches_schema(&output, "256k status");
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[test]
fn show_changes_head_fields_match_git_in_sh_and_bash() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let subject = "fix: preserve labelled HEAD fields exactly";
    commit_file(tmp.path(), "README.md", "hello\n", subject);

    let expected = |git_command: &str| {
        let (exit, stdout, stderr) = run_command_full_capture(git_command, tmp.path(), 30);
        assert_eq!(exit, 0, "{git_command} failed: {stderr}");
        stdout.trim_end_matches('\n').to_string()
    };
    let expected_commit = expected("git rev-parse HEAD");
    let expected_short = expected("git rev-parse --short HEAD");
    let expected_summary = expected("git log -1 --format=%s");
    let command = show_changes_command(false, 20, 80);

    for shell in ["sh", "bash"] {
        let wrapped = format!("{shell} -c {}", shell_single_quote(&command));
        let (exit, stdout, stderr) = run_command_full_capture(&wrapped, tmp.path(), 30);
        assert_eq!(exit, 0, "{shell} failed: {stderr}\n{stdout}");
        let frames = split_show_changes_stdout(&stdout, false);
        assert_eq!(frames.head_bytes, Some(frames.head.len()));
        let output =
            bounded_show_changes_output_from_frames(&frames, tmp.path(), false, 20, 80, &stderr);
        assert_eq!(
            output["head"]["commit"].as_str(),
            Some(expected_commit.as_str()),
            "{shell} commit"
        );
        assert_eq!(
            output["head"]["short"].as_str(),
            Some(expected_short.as_str()),
            "{shell} short"
        );
        assert_eq!(
            output["head"]["summary"].as_str(),
            Some(expected_summary.as_str()),
            "{shell} summary"
        );
        assert_eq!(output["transport_safe"], true, "{shell}: {output}");
        eprintln!(
            "head_shell={shell} commit={expected_commit} short={expected_short} summary={expected_summary}"
        );
    }
}

#[test]
fn show_changes_unborn_repository_emits_empty_complete_head_frame() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let command = show_changes_command(false, 20, 80);
    let wrapped = format!("sh -c {}", shell_single_quote(&command));
    let (exit, stdout, stderr) = run_command_full_capture(&wrapped, tmp.path(), 30);
    assert_eq!(
        exit, 0,
        "unborn read_workspace_changes failed: {stderr}\n{stdout}"
    );
    assert!(stdout.len() <= SHOW_CHANGES_OUTPUT_BUDGET_BYTES);
    let frames = split_show_changes_stdout(&stdout, false);
    assert!(frames.head.is_empty());
    assert!(frames.head_exit.is_some_and(|value| value != 0));
    assert_eq!(frames.head_truncated, Some(false));
    assert_eq!(frames.head_bytes, Some(0));
    let output =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), false, 20, 80, &stderr);
    assert_eq!(output["head"]["commit"], Value::Null);
    assert_eq!(output["head"]["short"], Value::Null);
    assert_eq!(output["head"]["summary"], Value::Null);
    assert_eq!(output["transport_safe"], true);
}

#[test]
fn show_changes_crlf_diff_bytes_match_parsed_frame_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "crlf.txt", "before\r\n", "track CRLF");
    std::fs::write(tmp.path().join("crlf.txt"), b"before\r\nafter\r\n").unwrap();

    let (_, stdout, stderr) = run_bounded_show_changes_full(tmp.path(), true, 20, 80);
    let frames = split_show_changes_stdout(&stdout, true);
    assert!(
        frames.diff.ends_with('\r'),
        "final CR from CRLF diff line was lost: {:?}",
        frames.diff.as_bytes().last()
    );
    assert_eq!(frames.diff_bytes, Some(frames.diff.len()));
    let output =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), true, 20, 80, &stderr);
    assert_eq!(output["transport_safe"], true, "{output}");
    eprintln!(
        "crlf_diff frame_bytes={} metadata_bytes={}",
        frames.diff.len(),
        frames.diff_bytes.unwrap()
    );
}

fn multibyte_status_path(i: usize) -> std::path::PathBuf {
    let mut path = std::path::PathBuf::new();
    for level in 0..3 {
        path.push(format!("{}-{level}", "界".repeat(60)));
    }
    path.push(format!("文件-{i:03}.txt"));
    path
}

#[test]
fn show_changes_bash_utf8_locale_counts_multibyte_status_in_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let total = 500usize;
    for i in 0..total {
        let relative = multibyte_status_path(i);
        let path = tmp.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "before\n").unwrap();
    }
    let (setup_exit, _, setup_stderr) = run_command_full_capture(
        "git config core.quotePath false && git add -A && git commit -qm multibyte",
        tmp.path(),
        60,
    );
    assert_eq!(setup_exit, 0, "setup failed: {setup_stderr}");
    for i in 0..total {
        std::fs::write(tmp.path().join(multibyte_status_path(i)), "after\n").unwrap();
    }
    let (raw_exit, raw_status, raw_stderr) = run_command_full_capture(
        "LC_ALL=zh_CN.utf8 git status --porcelain=v1 -b",
        tmp.path(),
        60,
    );
    assert_eq!(raw_exit, 0, "raw status failed: {raw_stderr}");
    assert!(
        raw_status.len() > ORDINARY_RUNNER_RESULT_RETENTION_COMPAT_BYTES,
        "raw status bytes={}",
        raw_status.len()
    );

    let cmd = show_changes_command(false, 20, 80);
    let bash_cmd = format!("LC_ALL=zh_CN.utf8 bash -c {}", shell_single_quote(&cmd));
    let (exit, stdout, stderr) = run_command_full_capture(&bash_cmd, tmp.path(), 60);
    assert_eq!(exit, 0, "bash command failed: {stderr}");
    assert!(
        stdout.len() <= SHOW_CHANGES_OUTPUT_BUDGET_BYTES,
        "bounded bytes={}",
        stdout.len()
    );
    assert_eq!(
        simulate_runner_result_retention_tail(
            &stdout,
            ORDINARY_RUNNER_RESULT_RETENTION_COMPAT_BYTES,
        )
        .as_bytes(),
        stdout.as_bytes()
    );

    let frames = split_show_changes_stdout(&stdout, false);
    let observation =
        parse_show_changes_status_observation(&frames.status, &frames.status_result, &stderr);
    assert!(observation.status_observed());
    assert!(frames
        .status
        .lines()
        .any(|line| parse_status_header(line).is_some()));
    assert_eq!(frames.files_total, Some(total));
    assert_eq!(frames.counts_modified, Some(total));
    let output =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), false, 20, 80, &stderr);
    assert_eq!(output["transport_safe"], true);
    eprintln!(
        "multibyte_status raw_bytes={} bounded_bytes={}",
        raw_status.len(),
        stdout.len()
    );
}

#[test]
fn show_changes_transport_safe_requires_every_modern_metadata_frame() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "before\n", "initial");
    std::fs::write(tmp.path().join("README.md"), "after\n").unwrap();
    let (_, stdout, stderr) = run_bounded_show_changes_full(tmp.path(), true, 20, 80);
    let frames = split_show_changes_stdout(&stdout, true);
    let complete =
        bounded_show_changes_output_from_frames(&frames, tmp.path(), true, 20, 80, &stderr);
    assert_eq!(complete["transport_safe"], true);

    let mut variants = Vec::new();
    let mut missing_status = frames.clone();
    missing_status.status_bytes = None;
    variants.push(("status", missing_status));
    let mut missing_head = frames.clone();
    missing_head.head_bytes = None;
    variants.push(("head", missing_head));
    let mut missing_stat = frames.clone();
    missing_stat.diff_stat_bytes = None;
    variants.push(("stat", missing_stat));
    let mut missing_diff = frames.clone();
    missing_diff.diff_trunc_bytes = None;
    variants.push(("diff", missing_diff));
    let mut missing_diff_hunk_byte_provenance = frames.clone();
    missing_diff_hunk_byte_provenance.diff_trunc_bytes_in_hunk = None;
    variants.push((
        "diff_hunk_byte_provenance",
        missing_diff_hunk_byte_provenance,
    ));

    for (label, incomplete) in variants {
        let output =
            bounded_show_changes_output_from_frames(&incomplete, tmp.path(), true, 20, 80, &stderr);
        assert_eq!(output["transport_safe"], false, "missing {label} metadata");
    }

    let mut wrong_diff_bytes = frames.clone();
    wrong_diff_bytes.diff_bytes = Some(frames.diff.len() + 1);
    let wrong_diff_output = bounded_show_changes_output_from_frames(
        &wrong_diff_bytes,
        tmp.path(),
        true,
        20,
        80,
        &stderr,
    );
    assert_eq!(wrong_diff_output["transport_safe"], false);

    let mut oversized_stat = frames.clone();
    oversized_stat.stat = "x".repeat(SHOW_CHANGES_DIFF_STAT_BYTES + 1);
    oversized_stat.diff_stat_bytes = Some(oversized_stat.stat.len());
    let oversized_output =
        bounded_show_changes_output_from_frames(&oversized_stat, tmp.path(), true, 20, 80, &stderr);
    assert_eq!(oversized_output["transport_safe"], false);
    eprintln!(
        "invalid_metadata wrong_diff_bytes_transport_safe={} oversized_stat_transport_safe={}",
        wrong_diff_output["transport_safe"], oversized_output["transport_safe"]
    );
}

#[test]
fn show_changes_status_config_error_is_not_reported_clean() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    let (config_exit, _, config_stderr, _) = run_command_sync(
        "git config status.showUntrackedFiles invalid",
        tmp.path(),
        30,
    );
    assert_eq!(
        config_exit, 0,
        "failed to set regression config: {config_stderr}"
    );
    let cmd = show_changes_command(false, 20, 80);
    let (exit, stdout, _stderr, _) = run_command_sync(&cmd, tmp.path(), 30);
    assert_ne!(exit, 0, "status config error must not exit 0");
    let frames = split_show_changes_stdout(&stdout, false);
    let observation =
        parse_show_changes_status_observation(&frames.status, &frames.status_result, &_stderr);
    assert_eq!(observation.as_json()["status"], "command_failed");
    assert_eq!(
        observation.as_json()["reason_code"],
        "git_status_config_error"
    );
    // A failed status must never claim cleanliness.
    let output = parse_show_changes_output(
        "demo",
        &frames.status,
        &frames.head,
        &frames.stat,
        None,
        20,
        80,
        Some(exit),
        &_stderr,
    );
    assert_eq!(output["clean"], Value::Null);
    assert_eq!(output["counts"]["conflicted"], Value::Null);
}

#[test]
fn show_changes_include_diff_false_omits_diff_and_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    std::fs::write(tmp.path().join("README.md"), "hello\nchanged\n").unwrap();
    let output = bounded_show_changes_output(tmp.path(), false, 20, 80);
    assert!(
        output.get("hunks").is_none(),
        "no hunks without include_diff"
    );
    assert!(output.get("hunk_count").is_none());
    assert!(output.get("hunks_truncated").is_none());
    assert!(output.get("diff_review_handoff").is_none());
}

#[test]
fn show_changes_complete_diff_does_not_handoff_to_git_diff_hunks() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    std::fs::write(tmp.path().join("README.md"), "hello\nchanged\n").unwrap();

    let output = bounded_show_changes_output(tmp.path(), true, 20, 80);
    assert_eq!(output["hunks_truncated"], false);
    assert_eq!(
        output["hunks"][0]["hunks"][0]["source_completeness"],
        "complete"
    );
    assert!(output.get("diff_review_handoff").is_none());
    assert!(!output["suggested_next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|action| action
            .as_str()
            .is_some_and(|action| action.contains("read_git_diff_hunks"))));
    assert_show_changes_envelope_value_matches_schema(&output, "complete diff handoff");
}

#[test]
fn show_changes_small_mid_file_edit_stays_within_default_hunk_lines() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let original = (0..240)
        .map(|index| format!("line-{index:03}\n"))
        .collect::<String>();
    commit_file(tmp.path(), "middle.txt", &original, "initial");
    let changed = original.replacen("line-120\n", "line-120 changed\n", 1);
    std::fs::write(tmp.path().join("middle.txt"), changed).unwrap();

    let output = bounded_show_changes_output(tmp.path(), true, 20, 80);
    assert_eq!(output["hunks_truncated"], false, "{output}");
    assert!(output.get("diff_review_handoff").is_none(), "{output}");
    let diff = output["hunks"][0]["hunks"][0]["diff"]
        .as_str()
        .expect("returned hunk diff");
    assert!(
        diff.lines().count() <= 80,
        "ordinary small mid-file change should fit the default hunk line budget: {diff}"
    );
}

#[test]
fn show_changes_complete_model_projection_removes_only_derived_review_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    std::fs::write(tmp.path().join("README.md"), "hello\nchanged\n").unwrap();

    let canonical = bounded_show_changes_output(tmp.path(), true, 20, 80);
    assert_eq!(canonical["transport_safe"], true);
    assert_eq!(canonical["output_truncated"], false);
    assert_eq!(canonical["hunks_truncated"], false);
    assert!(canonical.get("hunk_count").is_some());
    assert!(canonical["hunks"][0]["hunks"][0]
        .get("line_count")
        .is_some());

    let mut projected = ToolResult::ok(canonical.clone());
    sparsify_complete_git_review_success("read_workspace_changes", &mut projected);
    let output = &projected.output;
    for retained in [
        "project",
        "branch",
        "head",
        "counts",
        "files",
        "diff_stat",
        "hunks",
    ] {
        assert!(
            output.get(retained).is_some(),
            "missing retained {retained}: {output}"
        );
    }
    for omitted in [
        "git_available",
        "non_git_project",
        "status_observation",
        "files_total",
        "files_returned",
        "files_truncated",
        "files_limit",
        "transport_safe",
        "output_budget_bytes",
        "output_truncated",
        "truncation_reasons",
        "diff_exit",
        "diff_status",
        "diff_stat_exit",
        "diff_stat_status",
        "head_exit",
        "hunk_count",
        "hunks_truncated",
        "warnings",
        "exit_code",
        "stderr",
    ] {
        assert!(
            output.get(omitted).is_none(),
            "derived {omitted} leaked: {output}"
        );
    }
    assert!(output["hunks"][0].get("old_path").is_none());
    assert!(output["hunks"][0]["hunks"][0].get("line_count").is_none());
    assert!(output["hunks"][0]["hunks"][0].get("truncated").is_none());
    assert_eq!(
        output["hunks"][0]["hunks"][0]["source_completeness"],
        "complete"
    );
    assert!(canonical.get("transport_safe").is_some());
    assert!(canonical.get("hunk_count").is_some());
}

#[test]
fn show_changes_diff_respects_max_hunks() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "a.txt", "a\n", "initial");
    // Three modified files -> three diff hunks; cap at 1.
    for name in ["a.txt", "b.txt", "c.txt"] {
        commit_file(tmp.path(), name, "line\n", "add");
        std::fs::write(tmp.path().join(name), "line\nmore\n").unwrap();
    }
    let output = bounded_show_changes_output(tmp.path(), true, 1, 80);
    assert_eq!(
        output["hunk_count"].as_u64(),
        Some(1),
        "must cap at max_hunks"
    );
    assert_eq!(
        output["hunks_truncated"], true,
        "must report hunk truncation"
    );
    let reasons = output["truncation_reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|r| r == "diff_hunk_count_limit"));
    assert!(!reasons.iter().any(|r| r == "diff_hunk_line_limit"));
    assert!(!reasons.iter().any(|r| r == "diff_byte_budget"));
    assert_eq!(
        output["hunks"][0]["hunks"][0]["source_completeness"], "complete",
        "page-only truncation must not make a returned hunk look source-incomplete"
    );
    assert!(output.get("diff_review_handoff").is_none());
    let actions = output["suggested_next_actions"].as_array().unwrap();
    assert!(!actions
        .iter()
        .any(|action| action == "review workspace changes with read_workspace_changes"));
    assert!(actions.iter().any(|action| action
        == "continue the diff review with review_changes; use paths to narrow scope when useful"));
    assert!(actions
        .iter()
        .any(|action| action == "follow review_changes continuation while diff.has_more=true"));
    assert!(!actions.iter().any(|action| action
        .as_str()
        .is_some_and(|action| action.contains("recovery.current_hunk.next_call"))));
    assert_show_changes_envelope_value_matches_schema(&output, "hunk count handoff");
}

#[test]
fn show_changes_diff_respects_max_hunk_lines() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    // One file with many changed lines -> one big hunk; cap lines at 3.
    let content = (0..20).map(|i| format!("line{i}\n")).collect::<String>();
    commit_file(tmp.path(), "big.txt", &content, "initial");
    std::fs::write(
        tmp.path().join("big.txt"),
        format!("{content}extra\nmore\n"),
    )
    .unwrap();
    let output = bounded_show_changes_output(tmp.path(), true, 20, 3);
    assert_eq!(output["hunk_count"].as_u64(), Some(1));
    let files = output["hunks"].as_array().unwrap();
    let hunks = files[0]["hunks"].as_array().unwrap();
    assert!(!hunks.is_empty(), "expected at least one hunk: {files:?}");
    let lines = hunks[0]["diff"].as_str().unwrap().lines().count();
    // header line + up to 3 content lines = at most 4 lines.
    assert!(lines <= 4, "hunk must be line-bounded: {hunks:?}");
    assert!(hunks[0].get("truncated").is_none());
    assert_eq!(
        hunks[0]["source_completeness"], "unknown",
        "producer-side line truncation must leave completeness explicitly unknown"
    );
    assert_eq!(output["hunks_truncated"], true);
    let reasons = output["truncation_reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|r| r == "diff_hunk_line_limit"));
    assert!(!reasons.iter().any(|r| r == "diff_hunk_count_limit"));
    assert!(!reasons.iter().any(|r| r == "diff_byte_budget"));
    assert!(output.get("diff_review_handoff").is_none());
    let actions = output["suggested_next_actions"].as_array().unwrap();
    assert!(actions.iter().any(|action| action
        == "call review_changes with a larger max_hunk_lines or follow its continuation while diff.has_more=true"));
    assert!(!actions
        .iter()
        .any(|action| action == "follow review_changes continuation while diff.has_more=true"));
    assert_show_changes_envelope_value_matches_schema(&output, "hunk line handoff");
}

#[test]
fn show_changes_combined_hunk_count_and_line_truncation_keeps_both_guidance_paths() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let original = (0..20).map(|i| format!("line-{i}\n")).collect::<String>();
    for name in ["a.txt", "b.txt"] {
        commit_file(tmp.path(), name, &original, "initial");
        let changed = (0..20)
            .map(|i| format!("changed-{name}-{i}\n"))
            .collect::<String>();
        std::fs::write(tmp.path().join(name), changed).unwrap();
    }

    let output = bounded_show_changes_output(tmp.path(), true, 1, 3);
    assert_eq!(output["hunks_truncated"], true);
    let reasons = output["truncation_reasons"].as_array().unwrap();
    assert!(reasons
        .iter()
        .any(|reason| reason == "diff_hunk_count_limit"));
    assert!(reasons
        .iter()
        .any(|reason| reason == "diff_hunk_line_limit"));
    assert_eq!(
        output["hunks"][0]["hunks"][0]["source_completeness"], "unknown",
        "mixed page/line truncation leaves per-hunk source completeness unknown"
    );
    assert!(output.get("diff_review_handoff").is_none());
    let actions = output["suggested_next_actions"].as_array().unwrap();
    assert!(actions
        .iter()
        .any(|action| action == "follow review_changes continuation while diff.has_more=true"));
    assert!(actions.iter().any(|action| action
        == "continue the diff review with review_changes; use paths to narrow scope when useful"));
    assert_show_changes_envelope_value_matches_schema(&output, "combined diff handoff");
}

#[tokio::test]
async fn show_changes_untracked_preview_truncation_does_not_create_diff_handoff() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(tmp.path(), "README.md", "hello\n", "initial");
    for i in 0..6 {
        std::fs::write(
            tmp.path().join(format!("untracked-{i}.txt")),
            format!("u{i}\n"),
        )
        .unwrap();
    }

    let runtime = test_runtime();
    let client_id = "show-untracked-handoff";
    let project = register_runner_project_at_path(&runtime, client_id, "repo", tmp.path()).await;
    let result = run_show_changes_via_agent(&runtime, client_id, project, None, true).await;
    assert!(result.success, "{:?}", result.error);
    assert_show_changes_envelope_matches_schema("untracked-only truncation", &result);
    let output = &result.output;
    assert_eq!(output["hunks_truncated"], false);
    assert_eq!(output["untracked_previews_truncated"], true);
    assert!(output.get("diff_review_handoff").is_none());
    let actions = output["suggested_next_actions"].as_array().unwrap();
    assert!(!actions
        .iter()
        .any(|action| action == "review workspace changes with read_workspace_changes"));
    assert!(actions
        .iter()
        .any(|action| action == "inspect the relevant untracked files separately"));
    assert!(!actions.iter().any(|action| action
        .as_str()
        .is_some_and(|action| action.contains("read_git_diff_hunks"))));
}

#[test]
fn show_changes_large_diff_does_not_depend_on_runner_retained_tail() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let big = (0..50).map(|i| format!("line{i}\n")).collect::<String>();
    commit_file(tmp.path(), "big.txt", &big, "initial");
    // Make a diff with many hunks; the command bounds to max_hunks=1, line=10.
    let modified = (0..50)
        .map(|i| {
            if i % 2 == 0 {
                format!("mod{i}\n")
            } else {
                format!("line{i}\n")
            }
        })
        .collect::<String>();
    std::fs::write(tmp.path().join("big.txt"), modified).unwrap();
    let output = bounded_show_changes_output(tmp.path(), true, 1, 10);
    // The first selected hunk must be present and the diff must be bounded.
    assert_eq!(output["hunk_count"].as_u64(), Some(1));
    // The structured fields (not a tail marker) report truncation.
    assert_eq!(output["hunks_truncated"], true);
    let serialized = serde_json::to_string(&output).unwrap();
    assert!(
        !serialized.contains("[output truncated"),
        "must not rely on transport tail marker: {serialized}"
    );
}

#[test]
fn show_changes_schema_covers_truncation_and_transport_fields() {
    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_workspace_changes");
    let properties = schema["properties"]["output"]["properties"]
        .as_object()
        .expect("read_workspace_changes output properties");
    for field in [
        "files_total",
        "files_returned",
        "files_truncated",
        "files_limit",
        "transport_safe",
        "output_budget_bytes",
        "output_truncated",
        "truncation_reasons",
        "diff_policy_files_omitted",
    ] {
        assert!(
            properties.contains_key(field),
            "missing truncation/transport field {field}"
        );
    }
}

#[tokio::test]
async fn show_changes_include_diff_agent_command_does_not_enqueue_python_helper() {
    let runtime = runtime_with_agent_project("show-native");
    let caps = RunnerCapabilities {
        shell: true,
        internal_posix_script: true,
        ..Default::default()
    };
    register_agent(&runtime, "show-native", None, caps).await;
    let project = agent_test_project_id("show-native");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            let bootstrap = auth_context(None, true);
            runtime
                .dispatch_with_auth(
                    ToolCall::ShowChanges {
                        project,
                        sub_repo: None,
                        session_id: None,
                        include_diff: Some(true),
                        max_hunks: None,
                        max_hunk_lines: None,
                        session_event_limit: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let req = wait_for_patch_agent_request(&runtime, "show-native").await;
    assert_eq!(req.kind, "run_internal_posix_script");
    assert!(req.command.is_empty());
    let payload = req
        .script
        .as_ref()
        .expect("read_workspace_changes must carry a typed internal script");
    assert_eq!(
        payload.language,
        crate::runner_protocol::ShellScriptLanguage::Sh
    );
    assert!(payload.args.is_empty());
    let forbidden = ["python3", "-c"].join(" ");
    assert!(
        !payload.script.contains(&forbidden),
        "read_workspace_changes include_diff must not enqueue a Python helper: {}",
        payload.script
    );
    assert!(payload.script.contains("git diff --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ --unified="));
    let stdout = framed_clean_show_changes_test_stdout("head", true);
    complete_patch_agent_request(&runtime, "show-native", &req.request_id, 0, &stdout, "").await;
    let result = task.await.unwrap();

    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["untracked_previews"], json!([]));
}

#[test]
fn show_changes_clean_worktree() {
    let output = parse_show_changes_output(
            "agent:oe:webcodex",
            "## main...origin/main",
            "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix: route anchor edit file ops through agent dispatch",
            "",
            None,
            20,
            80,
            Some(0),
            "",
        );
    assert_eq!(output["clean"], true);
    assert_eq!(output["branch"], "main");
    assert_eq!(output["head"]["short"], "b47e4fb");
    assert_eq!(output["counts"]["modified"], 0);
    assert!(output["files"].as_array().unwrap().is_empty());
    assert!(output.get("hunks").is_none());
    assert!(output["session"].is_null());
    assert_eq!(output["suggested_next_actions"][0], "no changes detected");
    assert_review_verdict_shape(&output["verdict"]);
    assert_ne!(output["verdict"]["status"], "fail");
    assert_eq!(output["verdict"]["blocking"], false);
}

#[test]
fn show_changes_without_session_id_treats_dirty_workspace_as_advisory() {
    let mut output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main\n M src/lib.rs",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        " src/lib.rs | 2 +-",
        None,
        20,
        80,
        Some(0),
        "",
    );
    apply_show_changes_session(&mut output, None);
    assert_eq!(output["clean"], false);
    assert_eq!(output["counts"]["modified"], 1);
    assert_review_verdict_shape(&output["verdict"]);
    assert_eq!(output["verdict"]["status"], "warn");
    assert_eq!(output["verdict"]["blocking"], false);
    assert_reason_list_contains(&output["verdict"], "warning_reasons", "workspace_dirty");
    assert!(output["session"].is_null());
    assert!(output["suggested_next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "review diff"));
}

#[test]
fn show_changes_with_missing_session_id_returns_warning_not_panic() {
    let mut output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        "",
        None,
        20,
        80,
        Some(0),
        "",
    );
    apply_show_changes_session(&mut output, Some("wc_sess_missing"));
    assert_eq!(output["session"]["found"], false);
    assert_eq!(output["session"]["session_id"], "wc_sess_missing");
    assert!(output["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning["kind"] == "session_not_found"));
    assert_eq!(output["suggested_next_actions"][0], "no changes detected");
}

#[test]
fn show_changes_reports_modified_file() {
    let output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main\n M src/users_http.rs",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        " src/users_http.rs | 2 +-\n 1 file changed, 1 insertion(+), 1 deletion(-)",
        None,
        20,
        80,
        Some(0),
        "",
    );
    assert_eq!(output["clean"], false);
    assert_eq!(output["counts"]["modified"], 1);
    assert_eq!(output["counts"]["unstaged"], 1);
    assert_eq!(output["verdict"]["status"], "warn");
    assert_reason_list_contains(&output["verdict"], "warning_reasons", "workspace_dirty");
    assert_eq!(output["files"][0]["path"], "src/users_http.rs");
    assert_eq!(output["files"][0]["status"], "modified");
    assert_eq!(output["files"][0]["kind"], "tracked");
    assert!(output["diff_stat"]
        .as_str()
        .unwrap()
        .contains("1 file changed"));
}

#[test]
fn show_changes_reports_untracked_file() {
    let output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main\n?? webcodex-anchor-edit-smoke-c99f7de.txt",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        "",
        None,
        20,
        80,
        Some(0),
        "",
    );
    assert_eq!(output["clean"], false);
    assert_eq!(output["counts"]["untracked"], 1);
    assert_eq!(output["counts"]["conflicted"], 0);
    assert_eq!(output["files"][0]["status"], "untracked");
    assert_eq!(output["files"][0]["staged"], false);
    assert_eq!(output["warnings"][0]["kind"], "untracked_smoke_file");
    assert_eq!(output["verdict"]["status"], "warn");
    assert_reason_list_contains(&output["verdict"], "warning_reasons", "workspace_dirty");
    assert!(output["suggested_next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v.as_str().unwrap().contains("untracked")));
}

#[test]
fn show_changes_reports_conflicted_file() {
    let output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main\nUU conflicted.rs",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        "",
        None,
        20,
        80,
        Some(0),
        "",
    );
    assert_eq!(output["clean"], false);
    assert_eq!(output["counts"]["conflicted"], 1);
    assert_eq!(output["counts"]["modified"], 0);
    assert_eq!(output["files"][0]["path"], "conflicted.rs");
    assert_eq!(output["files"][0]["status"], "conflicted");
    assert_eq!(output["files"][0]["kind"], "conflicted");
    assert!(
        output["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["kind"] == "workspace_conflicts"),
        "expected workspace_conflicts warning: {}",
        output["warnings"]
    );
    // A real merge conflict is a hard blocker; ordinary dirty state is advisory.
    assert_eq!(output["verdict"]["status"], "fail");
    assert_reason_list_contains(
        &output["verdict"],
        "blocking_reasons",
        "workspace_conflicts",
    );
    assert_reason_list_contains(&output["verdict"], "warning_reasons", "workspace_dirty");
}

#[test]
fn show_changes_include_diff_true_returns_bounded_hunks() {
    let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 line one
-old
+new
 line three
@@ -10,3 +10,3 @@
 alpha
-beta
+gamma
 omega
";
    let output = parse_show_changes_output(
        "agent:oe:webcodex",
        "## main\n M src/lib.rs",
        "commit=b47e4fb000000000000000000000000000000000\nshort=b47e4fb\nsummary=fix",
        " src/lib.rs | 4 ++--",
        Some(diff),
        1,
        4,
        Some(0),
        "",
    );
    assert_eq!(output["hunk_count"], 1);
    assert_eq!(output["hunks_truncated"], true);
    assert_reason_list_contains(&output["verdict"], "warning_reasons", "truncated_by_limit");
    let hunks = output["hunks"].as_array().unwrap();
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0]["path"], "src/lib.rs");
    assert_eq!(hunks[0]["hunks"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn show_changes_clean_repo_include_diff_false_has_no_untracked_previews() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());

    let output = show_changes_output_from_command(tmp.path(), false);

    assert_eq!(output["clean"], true);
    assert_eq!(output["counts"]["untracked"], 0);
    assert!(output.get("untracked_previews").is_none());
}

#[tokio::test]
async fn show_changes_untracked_text_include_diff_false_omits_preview() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let content = "webcodex untracked preview body";
    fs::write(tmp.path().join("notes.txt"), content).unwrap();

    let output = show_changes_output_from_command(tmp.path(), false);

    assert_eq!(output["counts"]["untracked"], 1);
    assert!(output_has_file(&output, "notes.txt"));
    assert!(output.get("untracked_previews").is_none());
    let serialized = serde_json::to_string(&output).unwrap();
    assert!(
        !serialized.contains(content),
        "include_diff=false leaked untracked file content: {serialized}"
    );
}

#[tokio::test]
async fn show_changes_untracked_text_include_diff_true_returns_bounded_preview() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("notes.txt"), "alpha\nbeta\n").unwrap();

    let output = show_changes_output_from_command(tmp.path(), true);

    assert_eq!(output["counts"]["untracked"], 1);
    assert!(output_has_file(&output, "notes.txt"));
    let preview = preview_for_path(&output, "notes.txt");
    assert_eq!(preview["kind"], "text");
    assert_eq!(preview["line_count"], 2);
    assert_eq!(preview["truncated"], false);
    assert_eq!(preview["lines"][0]["line"], 1);
    assert_eq!(preview["lines"][0]["text"], "alpha");
    assert_eq!(preview["lines"][1]["line"], 2);
    assert_eq!(preview["lines"][1]["text"], "beta");
    assert_eq!(output["hunk_count"], 0);
}

#[tokio::test]
async fn show_changes_untracked_large_file_preview_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("large.txt"), vec![b'x'; 8193]).unwrap();

    let output = show_changes_output_from_command(tmp.path(), true);

    assert_eq!(output["counts"]["untracked"], 1);
    let preview = preview_for_path(&output, "large.txt");
    assert_eq!(preview["kind"], "skipped");
    assert_eq!(preview["reason"], "too_large");
    assert_eq!(preview["byte_count"], 8193);
}

#[tokio::test]
async fn show_changes_untracked_binary_preview_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("binary.bin"), [0, 159, 146, 150]).unwrap();

    let output = show_changes_output_from_command(tmp.path(), true);

    assert_eq!(output["counts"]["untracked"], 1);
    let preview = preview_for_path(&output, "binary.bin");
    assert_eq!(preview["kind"], "skipped");
    assert_eq!(preview["reason"], "binary_or_non_utf8");
}

#[tokio::test]
async fn show_changes_untracked_sensitive_path_preview_is_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("runner.toml"), "RUNNER_TOKEN=secret\n").unwrap();
    fs::write(tmp.path().join("agent.toml"), "API_TOKEN=secret\n").unwrap();

    let output = show_changes_output_from_command(tmp.path(), true);

    assert_eq!(output["counts"]["untracked"], 2);
    for path in ["runner.toml", "agent.toml"] {
        let preview = preview_for_path(&output, path);
        assert_eq!(preview["kind"], "skipped", "{path}");
        assert_eq!(preview["reason"], "sensitive_or_excluded_path", "{path}");
    }
    let serialized = serde_json::to_string(&output).unwrap();
    assert!(!serialized.contains("RUNNER_TOKEN=secret"));
    assert!(
        !serialized.contains("API_TOKEN=secret"),
        "sensitive file content leaked: {serialized}"
    );
    assert_verdict_omits_raw_output_and_sensitive_values(
        &output["verdict"],
        &["RUNNER_TOKEN=secret", "API_TOKEN=secret"],
        "read_workspace_changes sensitive preview verdict",
    );
}

#[tokio::test]
async fn show_changes_untracked_public_dotenv_template_preview_is_visible() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(
        tmp.path().join(".env.example"),
        "PUBLIC_EXAMPLE_MARKER=fake\n",
    )
    .unwrap();

    let output = show_changes_output_from_command(tmp.path(), true);
    let preview = preview_for_path(&output, ".env.example");
    assert_eq!(preview["kind"], "text");
    assert_eq!(preview["lines"][0]["text"], "PUBLIC_EXAMPLE_MARKER=fake");
}

#[test]
fn git_diff_hunks_command_is_read_only_and_scoped_to_paths() {
    let command = git_diff_hunks_command(&["src/lib.rs".to_string()], false).unwrap();
    assert!(command.contains("git diff"));
    assert!(command.contains("--no-ext-diff"));
    assert!(command.contains("--no-textconv"));
    assert!(command.contains("--unified=80 -- 'src/lib.rs'"));
}

#[tokio::test]
async fn git_diff_hunks_rejects_unsafe_paths_before_project_dispatch() {
    let runtime = test_runtime();
    let result = runtime
        .git_diff_hunks(
            "agent:oe:webcodex".to_string(),
            Some(vec!["../outside".to_string()]),
            None,
            None,
            None,
        )
        .await;
    assert!(!result.success);
    assert!(result.error.unwrap().contains("parent traversal"));
}

#[tokio::test]
async fn show_changes_accepts_unique_short_id() {
    let runtime = runtime_with_resolver_projects().await;
    let bootstrap = auth_context(None, true);
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ShowChanges {
                        project: "other-repo".to_string(),
                        sub_repo: None,
                        session_id: None,
                        include_diff: Some(false),
                        max_hunks: None,
                        max_hunk_lines: None,
                        session_event_limit: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let req = wait_for_runner_request_for_client(&runtime, "workstation").await;
    assert_eq!(req.cwd.as_deref(), Some("/root/git/workstation-other-repo"));
    let stdout = framed_clean_show_changes_test_stdout("head", false);
    runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(stdout),
            stderr: Some(String::new()),
            duration_ms: Some(1),
            ..runner_result_request("workstation".to_string(), "inst-workstation".to_string(), req.request_id)
        })
        .await
        .unwrap();
    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["project"], "other-repo");
}

#[tokio::test]
async fn get_git_status_uses_single_rtt_git_snapshot_when_runner_supports_capability() {
    let runtime = std::sync::Arc::new(test_runtime());
    let client_id = "snap-runner";
    let reg = crate::test_support::runner_registration(
        client_id,
        "inst-snap-runner",
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: true,
            ..Default::default()
        },
    );
    runtime.runner_registry.register(reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client_id,
        "inst-snap-runner",
        vec![named_registered_project(
            client_id,
            "demo",
            "Demo",
            "/srv/demo",
            1,
        )],
    )
    .await;

    let bootstrap = auth_context(None, true);
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let bootstrap = bootstrap.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::GitStatus {
                        project: format!("agent:{client_id}:demo"),
                        sub_repo: Some("frontend".to_string()),
                        session_id: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });

    let req = wait_for_runner_request_for_client(&runtime, client_id).await;
    assert_eq!(req.kind, "project_git_snapshot");
    let snap_req: zxcz_core::git_snapshot::GitSnapshotRequest =
        serde_json::from_str(req.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(snap_req.project_path, "/srv/demo");
    assert_eq!(snap_req.sub_repo.as_deref(), Some("frontend"));
    assert_eq!(snap_req.max_output_bytes, None);

    let snap_resp = zxcz_core::git_snapshot::GitSnapshotResponse {
        is_git_repo: true,
        sub_repo: Some("frontend".to_string()),
        exit_code: Some(0),
        stdout: " M src/App.tsx\n".to_string(),
        stderr: String::new(),
        branch: Some("main".to_string()),
        head: Some("a".repeat(40)),
        upstream: Some("origin/main".to_string()),
        ahead: 2,
        behind: 1,
        clean: false,
        counts: zxcz_core::git_snapshot::GitStatusCounts {
            total: 1,
            unstaged: 1,
            modified: 1,
            ..Default::default()
        },
        truncated: false,
        total_bytes: 15,
        returned_bytes: 15,
        sub_repos: Vec::new(),
        sub_repos_truncated: false,
    };
    runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(serde_json::to_string(&snap_resp).unwrap()),
            stderr: Some(String::new()),
            duration_ms: Some(2),
            ..runner_result_request(
                client_id.to_string(),
                "inst-snap-runner".to_string(),
                req.request_id,
            )
        })
        .await
        .unwrap();

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["branch"], "main");
    assert_eq!(result.output["ahead"], 2);
    assert_eq!(result.output["behind"], 1);
    assert_eq!(result.output["stdout"], " M src/App.tsx\n");
    assert_eq!(result.output["sub_repo"], "frontend");
    assert_eq!(result.output["truncated"], false);
    assert_eq!(result.output["total_bytes"], 15);
    let schema = zxcz_tool_contracts::output_schema_for_tool("get_git_status");
    zxcz_tool_contracts::test_support::validate_schema_instance(
        &serde_json::to_value(&result).unwrap(),
        &schema,
    )
    .unwrap();
}

#[tokio::test]
async fn show_changes_sub_repo_bounds_the_preflight_snapshot_stdout() {
    use zxcz_core::git_snapshot::{
        GitSnapshotRequest, GitSnapshotResponse, MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES,
    };

    let runtime = std::sync::Arc::new(test_runtime());
    let client_id = "snap-preflight";
    register_agent_projects(
        &runtime,
        client_id,
        None,
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: true,
            internal_posix_script: true,
            ..Default::default()
        },
        vec![registered_project("demo", "/srv/demo")],
    )
    .await;

    // 1. Direct sub_repo ShowChanges runs in 1 RTT via containment-checked internal POSIX script
    //    without an extra project_git_snapshot preflight round-trip (#22).
    let sub_task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            let bootstrap = auth_context(None, true);
            runtime
                .dispatch_with_auth(
                    ToolCall::ShowChanges {
                        project: format!("agent:{client_id}:demo"),
                        sub_repo: Some("frontend".to_string()),
                        session_id: None,
                        include_diff: Some(false),
                        max_hunks: None,
                        max_hunk_lines: None,
                        session_event_limit: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let request = wait_for_runner_request_for_client(&runtime, client_id).await;
    assert_eq!(request.kind, "run_internal_posix_script");
    assert_eq!(request.cwd.as_deref(), Some("/srv/demo/frontend"));
    runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(framed_clean_show_changes_test_stdout("head", false)),
            ..runner_result_request(client_id.into(), format!("inst-{client_id}"), request.request_id)
        })
        .await
        .unwrap();
    let sub_result = sub_task.await.unwrap();
    assert!(sub_result.success, "{sub_result:?}");
    assert_eq!(sub_result.output["sub_repo"], "frontend");
    assert_eq!(sub_result.output["truncated"], false);

    // 2. Umbrella non-git ShowChanges still bounds its sub_repos discovery snapshot stdout (#17).
    let umbrella_task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            let bootstrap = auth_context(None, true);
            runtime
                .dispatch_with_auth(
                    ToolCall::ShowChanges {
                        project: format!("agent:{client_id}:demo"),
                        sub_repo: None,
                        session_id: None,
                        include_diff: Some(false),
                        max_hunks: None,
                        max_hunk_lines: None,
                        session_event_limit: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let request = wait_for_runner_request_for_client(&runtime, client_id).await;
    assert_eq!(request.kind, "run_internal_posix_script");
    runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(format!(
                "{}{}{}{}",
                framed_show_changes_test_block(
                    'S',
                    "",
                    "status_exit=128\nrepository_probe=outside_worktree\nrepository_probe_exit=128\n",
                ),
                framed_show_changes_test_block('H', "", "head_exit=128\nhead_truncated=0\nhead_bytes=0\n"),
                framed_show_changes_test_block('T', "", "diff_stat_exit=128\ndiff_stat_truncated=0\ndiff_stat_bytes=0\n"),
                framed_show_changes_test_block('N', "", "numstat_exit=128\nnumstat_truncated=0\nnumstat_bytes=0\n"),
            )),
            ..runner_result_request(client_id.into(), format!("inst-{client_id}"), request.request_id)
        })
        .await
        .unwrap();

    let request = wait_for_runner_request_for_client(&runtime, client_id).await;
    assert_eq!(request.kind, "project_git_snapshot");
    let snapshot: GitSnapshotRequest =
        serde_json::from_str(request.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(snapshot.project_path, "/srv/demo");
    assert_eq!(snapshot.sub_repo, None);
    assert_eq!(snapshot.max_output_bytes, Some(MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES));

    let snapshot_response = GitSnapshotResponse {
        is_git_repo: false,
        sub_repo: None,
        exit_code: Some(128),
        stdout: "?".repeat(MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES),
        stderr: String::new(),
        branch: None,
        head: None,
        upstream: None,
        ahead: 0,
        behind: 0,
        clean: true,
        counts: Default::default(),
        truncated: true,
        total_bytes: 8000,
        returned_bytes: MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES as u64,
        sub_repos: Vec::new(),
        sub_repos_truncated: false,
    };
    runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(serde_json::to_string(&snapshot_response).unwrap()),
            ..runner_result_request(client_id.into(), format!("inst-{client_id}"), request.request_id)
        })
        .await
        .unwrap();

    let result = umbrella_task.await.unwrap();
    assert!(result.success, "{result:?}");
    assert_eq!(result.output["non_git_project"], true);
    assert_eq!(result.output["sub_repos"], json!([]));
}

#[tokio::test]
async fn get_git_status_rejects_invalid_sub_repo_and_fails_closed_on_legacy_runner() {
    let runtime = std::sync::Arc::new(test_runtime());
    let client_id = "legacy-runner";
    let reg = crate::test_support::runner_registration(
        client_id,
        "inst-legacy",
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: false,
            ..Default::default()
        },
    );
    runtime.runner_registry.register(reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client_id,
        "inst-legacy",
        vec![named_registered_project(
            client_id,
            "demo",
            "Demo",
            "/srv/demo",
            1,
        )],
    )
    .await;

    let bootstrap = auth_context(None, true);
    let bad = runtime
        .dispatch_with_auth(
            ToolCall::GitStatus {
                project: format!("agent:{client_id}:demo"),
                sub_repo: Some("../escape".to_string()),
                session_id: None,
            },
            Some(&bootstrap),
        )
        .await;
    assert!(!bad.success);
    assert!(bad
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("invalid_sub_repo"));

    let missing_cap = runtime
        .dispatch_with_auth(
            ToolCall::GitStatus {
                project: format!("agent:{client_id}:demo"),
                sub_repo: Some("alpha".to_string()),
                session_id: None,
            },
            Some(&bootstrap),
        )
        .await;
    assert!(!missing_cap.success);
    assert!(missing_cap
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("capability_unavailable"));
}

#[test]
fn structured_response_result_propagates_truncated_and_exact_total_bytes() {
    let resp = crate::runner_protocol::ShellRunResponse {
        success: true,
        request_id: "req-trunc".to_string(),
        client_id: "runner-1".to_string(),
        cwd: Some("/srv/demo".to_string()),
        command_preview: "cat big.log".to_string(),
        exit_code: Some(0),
        stdout: Some("tail...".to_string()),
        stderr: Some(String::new()),
        stdout_truncated: true,
        stderr_truncated: false,
        stdout_total_bytes: Some(300_000),
        stderr_total_bytes: Some(128),
        duration_ms: Some(12),
        error: None,
        request_dispatched: Some(true),
        command_execution_state: Some(
            crate::runner_protocol::ShellCommandExecutionState::Completed,
        ),
    };
    let res = crate::tool_runtime::structured_execution::structured_response_result(
        resp,
        30,
        crate::tool_runtime::structured_execution::StructuredRequestKind::Shell,
    );
    assert!(res.success);
    assert_eq!(res.output["truncated"], true);
    assert_eq!(res.output["total_bytes"], 300_128);

    let legacy_resp = crate::runner_protocol::ShellRunResponse {
        success: true,
        request_id: "req-legacy".to_string(),
        client_id: "runner-1".to_string(),
        cwd: Some("/srv/demo".to_string()),
        command_preview: "echo hi".to_string(),
        exit_code: Some(0),
        stdout: Some("hi\n".to_string()),
        stderr: Some(String::new()),
        stdout_truncated: false,
        stderr_truncated: false,
        stdout_total_bytes: None,
        stderr_total_bytes: None,
        duration_ms: Some(3),
        error: None,
        request_dispatched: Some(true),
        command_execution_state: Some(
            crate::runner_protocol::ShellCommandExecutionState::Completed,
        ),
    };
    let legacy_res = crate::tool_runtime::structured_execution::structured_response_result(
        legacy_resp,
        30,
        crate::tool_runtime::structured_execution::StructuredRequestKind::Shell,
    );
    assert!(legacy_res.success);
    assert_eq!(legacy_res.output["truncated"], false);
    assert!(legacy_res.output.get("total_bytes").is_none());
}

#[cfg(unix)]
async fn register_sub_repo_test_runner(
    runtime: &ToolRuntime,
    client_id: &str,
    root: &std::path::Path,
    git_snapshot_v1: bool,
) -> String {
    register_sub_repo_test_runner_with_privacy_tier(runtime, client_id, root, git_snapshot_v1, None)
        .await
}

#[cfg(unix)]
async fn register_sub_repo_test_runner_with_privacy_tier(
    runtime: &ToolRuntime,
    client_id: &str,
    root: &std::path::Path,
    git_snapshot_v1: bool,
    host_privacy_tier: Option<zxcz_core::runner_protocol::HostPrivacyTier>,
) -> String {
    let mut reg = crate::test_support::runner_registration(
        client_id,
        "inst",
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1,
            internal_posix_script: true,
            ..Default::default()
        },
    );
    if host_privacy_tier.is_some() {
        reg.policy = Some(crate::runner_protocol::RunnerPolicySummary {
            host_privacy_tier,
            ..Default::default()
        });
    }
    runtime.runner_registry.register(reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client_id,
        "inst",
        vec![named_registered_project(
            client_id,
            "multi",
            "Multi",
            root.to_str().unwrap(),
            1,
        )],
    )
    .await;
    format!("agent:{client_id}:multi")
}

#[cfg(unix)]
async fn dispatch_sub_repo_tool(
    runtime: &std::sync::Arc<ToolRuntime>,
    client_id: &str,
    auth: &crate::auth::AuthContext,
    tool: &str,
    args: Value,
) -> ToolResult {
    let call = ToolCall::from_tool_name(tool, args).unwrap();
    let mut task = tokio::spawn({
        let (rt, auth) = (runtime.clone(), auth.clone());
        async move { rt.dispatch_with_auth(call, Some(&auth)).await }
    });
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !task.is_finished() {
        assert!(tokio::time::Instant::now() < deadline, "{tool} timed out");
        if let Some(req) = probe_patch_agent_request(runtime, client_id).await {
            assert_ne!(
                req.kind, "project_git_snapshot",
                "{tool} must not dispatch unhardened project_git_snapshot preflight"
            );
            complete_agent_request_by_running_locally(runtime, client_id, req).await;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }
    (&mut task).await.unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn sub_repo_git_reads_end_to_end_and_security_boundaries() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("workspace");
    let (alpha, beta, outside) = (root.join("alpha"), root.join("beta"), tmp.path().join("outside"));
    for dir in [&alpha, &beta, &outside] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(outside.join("secret.txt"), "TOP_SECRET_OUTSIDE\n").unwrap();
    init_git_repo(&outside);
    commit_file(&outside, "a.txt", "OUTSIDE_LEAK\n", "outside");
    init_git_repo(&alpha);
    commit_file(&alpha, "a.txt", "alpha-base-a\n", "alpha commit 1");
    let git_head = |d: &std::path::Path| {
        let out = std::process::Command::new("git").args(["rev-parse", "HEAD"]).current_dir(d).output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let alpha_base = git_head(&alpha);
    fs::write(alpha.join("b.txt"), "alpha-base-b\n").unwrap();
    fs::write(alpha.join("c.txt"), "alpha-base-c\n").unwrap();
    git_test_command_ok(&alpha, "git add b.txt c.txt && git commit -m 'alpha commit 2'");
    let alpha_head = git_head(&alpha);
    fs::write(alpha.join("a.txt"), "alpha-dirty-a\n").unwrap();
    fs::write(alpha.join("b.txt"), "alpha-dirty-b\n").unwrap();
    fs::write(alpha.join("notes.txt"), "alpha-untracked-line\n").unwrap();
    fs::write(root.join("notes.txt"), "WRONG_PARENT_FILE\n").unwrap();
    symlink(outside.join("secret.txt"), alpha.join("leaf_link")).unwrap();
    fs::create_dir_all(alpha.join("nested")).unwrap();
    symlink(&outside, alpha.join("nested/linkdir")).unwrap();
    init_git_repo(&beta);
    commit_file(&beta, "only_beta.txt", "beta-content\n", "beta commit 1");

    let rt = std::sync::Arc::new(test_runtime());
    let cid = "sub-repo-e2e";
    let project = register_sub_repo_test_runner_with_privacy_tier(
        &rt,
        cid,
        &root,
        true,
        Some(zxcz_core::runner_protocol::HostPrivacyTier::Off),
    )
    .await;
    let legacy = register_sub_repo_test_runner(&rt, "sub-repo-old", &root, false).await;
    let auth = auth_context(None, true);

    // 1. read_git_log pagination bound to sub_repo + cross-sub-repo rejection before Runner dispatch
    let alpha_clone = root.join("alpha_clone");
    git_test_command_ok(
        &root,
        &format!("git clone -q '{}' '{}'", alpha.display(), alpha_clone.display()),
    );
    let log_p1 = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_log", json!({"project": project, "sub_repo": "alpha", "limit": 1})).await;
    assert!(log_p1.success && log_p1.output["sub_repo"] == "alpha" && log_p1.output["commits"][0]["subject"] == "alpha commit 2");
    let log_next = &log_p1.output["suggested_call"];
    assert_eq!(log_next["arguments"]["sub_repo"], "alpha");
    assert!(log_next["arguments"]["continuation"].as_str().is_some_and(|t| t.starts_with("wclg1.")));
    zxcz_tool_contracts::test_support::validate_generated_tool_call_against_registered_input_schema(log_next).unwrap();
    let log_p2 = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_log", log_next["arguments"].clone()).await;
    assert_eq!(log_p2.output["commits"][0]["subject"], "alpha commit 1");
    for bad_sub in ["alpha_clone", "missing_sub"] {
        let mut cross_same_commit = log_next["arguments"].clone();
        cross_same_commit["sub_repo"] = json!(bad_sub);
        let cross_log = rt
            .dispatch_with_auth(
                ToolCall::from_tool_name("read_git_log", cross_same_commit).unwrap(),
                Some(&auth),
            )
            .await;
        assert!(!cross_log.success && cross_log.output["error_kind"] == "continuation_mismatch", "{bad_sub}: {cross_log:?}");
        assert!(probe_patch_agent_request(&rt, cid).await.is_none(), "cross-sub-repo log must not dispatch to Runner");
    }
    let cross_log_stripped = rt
        .dispatch_with_auth(
            ToolCall::from_tool_name("read_git_log", json!({"project": project, "sub_repo": "alpha_clone", "head_commit": alpha_head, "limit": 1, "skip": 1})).unwrap(),
            Some(&auth),
        )
        .await;
    assert!(!cross_log_stripped.success && cross_log_stripped.output["error_kind"] == "continuation_mismatch");
    assert!(probe_patch_agent_request(&rt, cid).await.is_none());

    // 2. read_git_blob inside sub_repo
    let blob = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_blob", json!({"project": project, "sub_repo": "alpha", "commit": "HEAD", "path": "a.txt"})).await;
    assert!(blob.success && blob.output["sub_repo"] == "alpha" && blob.output["text"] == "alpha-base-a\n");

    // 3. review_changes: workspace pagination, cross-sub-repo cursor rejection, committed & commit scopes
    let rev_p1 = dispatch_sub_repo_tool(&rt, cid, &auth, "review_changes", json!({"project": project, "sub_repo": "alpha", "scope": {"kind": "workspace"}, "max_hunks": 1})).await;
    assert!(rev_p1.success && rev_p1.output["sub_repo"] == "alpha");
    let rev_next = &rev_p1.output["next_call"];
    assert_eq!(rev_next["arguments"]["sub_repo"], "alpha");
    zxcz_tool_contracts::test_support::validate_generated_tool_call_against_registered_input_schema(rev_next).unwrap();
    let token = rev_p1.output["continuation"].as_str().unwrap().to_string();
    let cross_rev = dispatch_sub_repo_tool(&rt, cid, &auth, "review_changes", json!({"project": project, "sub_repo": "beta", "scope": {"kind": "workspace"}, "max_hunks": 1, "continuation": token})).await;
    assert!(!cross_rev.success && cross_rev.output["reason_code"] == "snapshot_unavailable");
    let rev_p2 = dispatch_sub_repo_tool(&rt, cid, &auth, "review_changes", rev_next["arguments"].clone()).await;
    assert!(rev_p2.success && rev_p2.output["sub_repo"] == "alpha" && rev_p2.output["snapshot"]["reused"] == true);
    for scope in [
        json!({"kind": "committed", "base_commit": alpha_base, "head_commit": alpha_head}),
        json!({"kind": "commit", "commit": "HEAD"}),
    ] {
        let r1 = dispatch_sub_repo_tool(&rt, cid, &auth, "review_changes", json!({"project": project, "sub_repo": "alpha", "scope": scope, "max_hunks": 1})).await;
        assert!(r1.success && r1.output["sub_repo"] == "alpha");
        let next = &r1.output["next_call"];
        assert_eq!(next["arguments"]["sub_repo"], "alpha");
        let r2 = dispatch_sub_repo_tool(&rt, cid, &auth, "review_changes", next["arguments"].clone()).await;
        assert!(r2.success && r2.output["sub_repo"] == "alpha" && r2.output["snapshot"]["reused"] == true);
    }

    // 4. read_workspace_changes untracked preview uses sub_repo, skips leaf & intermediate symlinks, and blocks outside alternates
    let changes = dispatch_sub_repo_tool(&rt, cid, &auth, "read_workspace_changes", json!({"project": project, "sub_repo": "alpha", "include_diff": true})).await;
    assert!(changes.success && changes.output["sub_repo"] == "alpha");
    assert_eq!(preview_for_path(&changes.output, "notes.txt")["lines"][0]["text"], "alpha-untracked-line");
    assert_eq!(preview_for_path(&changes.output, "leaf_link")["reason"], "sensitive_or_excluded_path");
    assert!(!changes.output.to_string().contains("TOP_SECRET_OUTSIDE"));
    let (probe_exit, probe_stdout, _) = run_command_full_capture(
        &crate::tool_runtime::git::show_changes::show_changes_untracked_preview_probe_command_for_test("nested/linkdir/secret.txt"),
        &alpha,
        10,
    );
    assert_eq!(probe_exit, 0);
    assert_eq!(probe_stdout.trim(), "SKIP\tsensitive_or_excluded_path");
    let alt_file = alpha.join(".git/objects/info/alternates");
    fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
    fs::write(&alt_file, format!("{}\n", outside.join(".git/objects").display())).unwrap();
    let alt_res = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_blob", json!({"project": project, "sub_repo": "alpha", "commit": "HEAD", "path": "a.txt"})).await;
    fs::remove_file(&alt_file).unwrap();
    assert!(!alt_res.success && alt_res.output["error_kind"] == "invalid_sub_repo");

    // 5. Reject traversal, protected sensitive sub_repo dirs (including `.env.example` dir), symlinked object shards, and legacy runners
    let secrets_repo = root.join("secrets");
    fs::create_dir_all(&secrets_repo).unwrap();
    init_git_repo(&secrets_repo);
    commit_file(&secrets_repo, "plain.txt", "SECRET_SUB_REPO_LEAK\n", "secret");
    for (tool, args, expected) in [
        ("read_git_log", json!({"project": project, "sub_repo": "../outside"}), "invalid_sub_repo"),
        ("read_git_blob", json!({"project": project, "sub_repo": "../outside", "commit": "HEAD", "path": "a.txt"}), "invalid_sub_repo"),
        ("review_changes", json!({"project": project, "sub_repo": "../outside", "scope": {"kind": "workspace"}}), "invalid_sub_repo"),
        ("read_git_blob", json!({"project": project, "sub_repo": "secrets", "commit": "HEAD", "path": "plain.txt"}), "invalid_sub_repo"),
        ("read_workspace_changes", json!({"project": project, "sub_repo": "secrets", "include_diff": true}), "invalid_sub_repo"),
        ("read_workspace_changes", json!({"project": project, "sub_repo": ".env.example", "include_diff": true}), "invalid_sub_repo"),
        ("read_git_blob", json!({"project": project, "sub_repo": ".env.example", "commit": "HEAD", "path": "plain.txt"}), "invalid_sub_repo"),
        ("read_git_log", json!({"project": legacy, "sub_repo": "alpha"}), "capability_unavailable"),
        ("read_git_blob", json!({"project": legacy, "sub_repo": "alpha", "commit": "HEAD", "path": "a.txt"}), "capability_unavailable"),
        ("review_changes", json!({"project": legacy, "sub_repo": "alpha", "scope": {"kind": "workspace"}}), "capability_unavailable"),
    ] {
        let res = rt.dispatch_with_auth(ToolCall::from_tool_name(tool, args).unwrap(), Some(&auth)).await;
        assert!(!res.success && res.error.as_deref().unwrap_or_default().contains(expected), "{tool}: {res:?}");
    }

    // 5b. Symlinked object shard inside .git/objects fails closed
    let outside_shard = outside.join("shard_ab");
    fs::create_dir_all(&outside_shard).unwrap();
    let alpha_shard = alpha.join(".git/objects/ab");
    let _ = fs::remove_dir_all(&alpha_shard);
    symlink(&outside_shard, &alpha_shard).unwrap();
    let shard_res = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_blob", json!({"project": project, "sub_repo": "alpha", "commit": "HEAD", "path": "a.txt"})).await;
    fs::remove_file(&alpha_shard).unwrap();
    assert!(!shard_res.success && shard_res.output["error_kind"] == "invalid_sub_repo");

    // 5c. Root-repo workspace freeze preserves valueless boolean `core.autocrlf` (clean CRLF checkout stays clean)
    let crlf_repo = tmp.path().join("crlf_repo");
    fs::create_dir_all(&crlf_repo).unwrap();
    init_git_repo(&crlf_repo);
    let mut crlf_cfg = fs::read_to_string(crlf_repo.join(".git/config")).unwrap();
    crlf_cfg.push_str("\n[core]\n\tautocrlf\n");
    fs::write(crlf_repo.join(".git/config"), crlf_cfg).unwrap();
    fs::write(crlf_repo.join("crlf.txt"), "line1\r\nline2\r\n").unwrap();
    git_test_command_ok(&crlf_repo, "git add crlf.txt && git commit -m crlf");
    let crlf_proj = register_sub_repo_test_runner(&rt, "sub-repo-crlf", &crlf_repo, true).await;
    let crlf_rev = dispatch_sub_repo_tool(&rt, "sub-repo-crlf", &auth, "review_changes", json!({"project": crlf_proj, "scope": {"kind": "workspace"}})).await;
    assert!(crlf_rev.success, "{crlf_rev:?}");
    assert_eq!(crlf_rev.output["files"].as_array().map(Vec::len), Some(0), "clean valueless core.autocrlf checkout must stay clean: {crlf_rev:?}");

    // 6. Deferred-root project rejects cross-sub-repo/stripped log continuation & sensitive sub_repo
    // BEFORE queueing any project_identity_probe on the Runner.
    let deferred_cid = "sub-repo-deferred";
    let deferred_reg = crate::test_support::runner_registration(
        deferred_cid,
        "inst",
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: true,
            internal_posix_script: true,
            ..Default::default()
        },
    );
    rt.runner_registry.register(deferred_reg).await.unwrap();
    let mut deferred_summary =
        named_registered_project(deferred_cid, "multi", "Multi", root.to_str().unwrap(), 1);
    deferred_summary.deferred_root_path = Some(root.to_str().unwrap().to_string());
    deferred_summary.root_fingerprint = None;
    deferred_summary.registration_incarnation =
        Some("00000000-0000-4000-8000-000000000001".to_string());
    deferred_summary.revision = Some(format!("sha256:{}", "a".repeat(64)));
    crate::test_support::apply_project_inventory_snapshot(
        &rt.runner_registry,
        deferred_cid,
        "inst",
        vec![deferred_summary],
    )
    .await;
    let deferred_project = format!("agent:{deferred_cid}:multi");
    // Mint continuation token for the SAME deferred project (bound to `sub_repo = "alpha"`)
    // so only `sub_repo` differs in the replay below.
    let deferred_alpha_token = crate::tool_runtime::git::log::encode_git_log_continuation(
        &deferred_project,
        Some("alpha"),
        &alpha_head,
        false,
    );
    for (tool, args, expected_kind) in [
        (
            "read_git_log",
            json!({
                "project": deferred_project,
                "sub_repo": "missing_sub",
                "head_commit": alpha_head,
                "limit": 1,
                "skip": 1,
                "continuation": deferred_alpha_token,
            }),
            Some("continuation_mismatch"),
        ),
        (
            "read_git_log",
            json!({
                "project": deferred_project,
                "sub_repo": "missing_sub",
                "head_commit": alpha_head,
                "limit": 1,
                "skip": 1,
            }),
            Some("continuation_mismatch"),
        ),
        (
            "get_git_status",
            json!({"project": deferred_project, "sub_repo": ".env.example"}),
            None,
        ),
        (
            "get_git_status",
            json!({"project": deferred_project, "sub_repo": "../outside"}),
            None,
        ),
        (
            "read_workspace_changes",
            json!({"project": deferred_project, "sub_repo": ".env.example", "include_diff": true}),
            None,
        ),
        (
            "read_git_blob",
            json!({"project": deferred_project, "sub_repo": "secrets", "commit": "HEAD", "path": "plain.txt"}),
            None,
        ),
    ] {
        let res = rt
            .dispatch_with_auth(ToolCall::from_tool_name(tool, args).unwrap(), Some(&auth))
            .await;
        assert!(!res.success, "deferred {tool} must fail closed: {res:?}");
        if let Some(kind) = expected_kind {
            assert_eq!(res.output["error_kind"], kind, "{tool}: {res:?}");
        } else {
            assert!(
                res.error.as_deref().unwrap_or_default().contains("invalid_sub_repo"),
                "{tool}: {res:?}"
            );
        }
        assert!(
            probe_patch_agent_request(&rt, deferred_cid).await.is_none(),
            "deferred-root {tool} rejection must not queue project_identity_probe"
        );
    }

    // 7. Symlinked sub_repo fails closed with invalid_sub_repo and never leaks outside content
    fs::remove_dir_all(&alpha).unwrap();
    symlink(&outside, &alpha).unwrap();
    let res = dispatch_sub_repo_tool(&rt, cid, &auth, "read_git_blob", json!({"project": project, "sub_repo": "alpha", "commit": "HEAD", "path": "a.txt"})).await;
    assert!(!res.success && res.output["error_kind"] == "invalid_sub_repo");
    assert!(!res.output.to_string().contains("OUTSIDE_LEAK"));
}

#[cfg(unix)]
#[tokio::test]
async fn untracked_preview_routes_native_capability_and_falls_back_for_legacy_runner() {
    use base64::Engine as _;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    commit_file(&repo, "base.txt", "base\n", "init");
    fs::write(repo.join("hello.txt"), "native-preview-line\n").unwrap();
    fs::write(repo.join("bin.dat"), b"abc\x00def").unwrap();
    fs::write(repo.join("spaced.txt"), "TRIMMED_WRONG\n").unwrap();
    fs::write(repo.join(" spaced.txt "), "EXACT_SPACED_LINE\n").unwrap();
    git_test_command_ok(&repo, "git add spaced.txt && git commit -m spaced");

    let rt = std::sync::Arc::new(test_runtime());
    let native_cid = "native-preview-runner";
    let native_reg = crate::test_support::runner_registration(
        native_cid,
        "inst",
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: true,
            internal_posix_script: true,
            untracked_preview_v1: true,
            ..Default::default()
        },
    );
    rt.runner_registry.register(native_reg).await.unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &rt.runner_registry,
        native_cid,
        "inst",
        vec![named_registered_project(
            native_cid,
            "proj",
            "Proj",
            repo.to_str().unwrap(),
            1,
        )],
    )
    .await;
    let native_proj = format!("agent:{native_cid}:proj");

    // Native runner receives `file_untracked_preview` requests (not shell `dd`), and NUL binary skips cleanly
    let auth = auth_context(None, true);
    let call = ToolCall::from_tool_name(
        "read_workspace_changes",
        json!({"project": native_proj, "include_diff": true}),
    )
    .unwrap();
    let mut task = tokio::spawn({
        let (rt, auth) = (rt.clone(), auth.clone());
        async move { rt.dispatch_with_auth(call, Some(&auth)).await }
    });
    let mut saw_native_preview = 0usize;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !task.is_finished() {
        assert!(tokio::time::Instant::now() < deadline, "native preview timed out");
        if let Some(req) = probe_patch_agent_request(&rt, native_cid).await {
            if req.kind == "file_untracked_preview" {
                saw_native_preview += 1;
                let data = fs::read(repo.join(req.path.as_deref().unwrap())).unwrap();
                let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                let stdout =
                    json!({"status": "ok", "bytes": data.len(), "content_base64": b64}).to_string();
                complete_patch_agent_request(&rt, native_cid, &req.request_id, 0, &stdout, "").await;
            } else {
                complete_agent_request_by_running_locally(&rt, native_cid, req).await;
            }
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    }
    let res = (&mut task).await.unwrap();
    assert!(res.success, "{res:?}");
    assert!(
        saw_native_preview >= 2,
        "Runner with UntrackedPreviewV1 must receive file_untracked_preview ops"
    );
    assert_eq!(
        preview_for_path(&res.output, "hello.txt")["lines"][0]["text"],
        "native-preview-line"
    );
    assert_eq!(
        preview_for_path(&res.output, "bin.dat")["reason"],
        "binary_or_non_utf8"
    );
    assert_eq!(
        preview_for_path(&res.output, " spaced.txt ")["lines"][0]["text"],
        "EXACT_SPACED_LINE"
    );

    // Legacy Runner without UntrackedPreviewV1 and without explicit privacy opt-out fails closed
    let legacy_cid = "legacy-preview-runner";
    let legacy_proj = register_sub_repo_test_runner(&rt, legacy_cid, &repo, true).await;
    let legacy_closed = dispatch_sub_repo_tool(
        &rt,
        legacy_cid,
        &auth,
        "read_workspace_changes",
        json!({"project": legacy_proj, "include_diff": true}),
    )
    .await;
    assert!(legacy_closed.success, "{legacy_closed:?}");
    assert_eq!(
        preview_for_path(&legacy_closed.output, "hello.txt")["reason"],
        "host_privacy_requires_native_preview"
    );

    // Legacy Runner without UntrackedPreviewV1 falls back to POSIX probe when host privacy is explicitly Off
    let legacy_off_cid = "legacy-preview-runner-privacy-off";
    let legacy_off_proj = register_sub_repo_test_runner_with_privacy_tier(
        &rt,
        legacy_off_cid,
        &repo,
        true,
        Some(zxcz_core::runner_protocol::HostPrivacyTier::Off),
    )
    .await;
    let legacy_res = dispatch_sub_repo_tool(
        &rt,
        legacy_off_cid,
        &auth,
        "read_workspace_changes",
        json!({"project": legacy_off_proj, "include_diff": true}),
    )
    .await;
    assert!(legacy_res.success, "{legacy_res:?}");
    assert_eq!(
        preview_for_path(&legacy_res.output, "hello.txt")["lines"][0]["text"],
        "native-preview-line"
    );
    assert_eq!(
        preview_for_path(&legacy_res.output, " spaced.txt ")["lines"][0]["text"],
        "EXACT_SPACED_LINE"
    );
}

#[test]
fn read_git_refs_validates_filters_and_enforces_exact_truncation_and_byte_budget() {
    use crate::tool_runtime::git::{
        git_refs_command, git_refs_scan_limit, normalize_git_refs_limit, parse_git_refs_output,
        validate_git_ref_prefix, validate_git_ref_query, GIT_REFS_PAYLOAD_BUDGET_BYTES,
    };
    use zxcz_tool_contracts::GitRefKind;

    assert_eq!(normalize_git_refs_limit(None), 100);
    assert_eq!(normalize_git_refs_limit(Some(0)), 1);
    assert_eq!(normalize_git_refs_limit(Some(999)), 500);
    assert_eq!(validate_git_ref_prefix("origin/").unwrap(), "origin/");
    assert_eq!(validate_git_ref_prefix("release/v1").unwrap(), "release/v1");
    assert_eq!(validate_git_ref_query("Main").unwrap(), "main");
    for bad in [
        "", "-v", "--all", "/refs/heads", "origin\\main", "../secret", "origin//main",
        "origin\0main", "origin\nmain", "origin/*", "origin/?", "origin/a.lock", ".hidden",
        "foo bar", "a@{1}",
    ] {
        assert!(validate_git_ref_prefix(bad).is_err(), "{bad:?}");
    }
    for bad_q in ["", "a\0b", "a\nb"] {
        assert!(validate_git_ref_query(bad_q).is_err(), "{bad_q:?}");
    }

    let cmd = git_refs_command(GitRefKind::Remote, Some("origin/"), 101, false);
    for needle in [
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0",
        "core.fsmonitor=false",
        "core.hooksPath=/dev/null",
        "GIT_CEILING_DIRECTORIES=",
        "__WEBCODEX_GIT_REFS_START__",
        "-- 'refs/remotes/origin'",
    ] {
        assert!(cmd.contains(needle), "missing {needle}: {cmd}");
    }

    let sha = "a".repeat(40);
    let scan_limit = git_refs_scan_limit(2, None, Some("feat"));
    assert!(scan_limit > 2);
    let run_parse = |s: &str, trunc: bool, kind, q, lim, scan, bud| {
        parse_git_refs_output(s, trunc, "demo", None, kind, None, q, lim, scan, bud)
    };
    let stdout = format!(
        "__WEBCODEX_GIT_REFS_START__\0refs/heads/bad\x07name\0{sha}\0 \0\0\nrefs/heads/main\0{sha}\0*\0\0\nrefs/heads/feat/one\0{sha}\0 \0\0\nrefs/heads/feat/two\0{sha}\0 \0\0\nrefs/heads/feat/three\0{sha}\0 \0\0\n__WEBCODEX_GIT_REFS_END__\0"
    );
    let (refs, truncated) = run_parse(&stdout, false, GitRefKind::Local, Some("feat"), 2, scan_limit, GIT_REFS_PAYLOAD_BUDGET_BYTES);
    assert!(truncated && refs.len() == 2 && refs[0]["name"] == "feat/one" && refs[1]["name"] == "feat/two");

    let exact_out = format!("__WEBCODEX_GIT_REFS_START__\0refs/heads/feat/a\0{sha}\0 \0\0\nrefs/heads/feat/b\0{sha}\0 \0\0\n__WEBCODEX_GIT_REFS_END__\0");
    let (exact_refs, exact_trunc) = run_parse(&exact_out, false, GitRefKind::Local, Some("feat"), 2, 10, GIT_REFS_PAYLOAD_BUDGET_BYTES);
    assert!(!exact_trunc && exact_refs.len() == 2);

    let mal_out = format!("__WEBCODEX_GIT_REFS_START__\0refs/heads/feat/a\0{sha}\0 \0\0\nMALFORMED_LINE\n__WEBCODEX_GIT_REFS_END__\0");
    assert!(run_parse(&mal_out, false, GitRefKind::Local, Some("feat"), 2, 2, GIT_REFS_PAYLOAD_BUDGET_BYTES).1);

    let tail_only = format!("refs/remotes/origin/cut\nrefs/remotes/origin/main\0{sha}\0 \0\0\nrefs/remotes/origin/HEAD\0{sha}\0 \0refs/remotes/origin/main\0\n__WEBCODEX_GIT_REFS_END__\0");
    let (remote_refs, tail_trunc) = run_parse(&tail_only, true, GitRefKind::Remote, None, 10, 11, GIT_REFS_PAYLOAD_BUDGET_BYTES);
    assert!(tail_trunc && remote_refs.len() == 2 && remote_refs[0]["name"] == "origin/main" && remote_refs[0].get("is_symbolic").is_none() && remote_refs[1]["name"] == "origin/HEAD" && remote_refs[1]["is_symbolic"] == true);

    let mut big_stdout = String::from("__WEBCODEX_GIT_REFS_START__\0");
    for i in 0..20 {
        big_stdout.push_str(&format!("refs/heads/b-{i:03}-{}\0{sha}\0 \0\0\n", "x".repeat(40)));
    }
    big_stdout.push_str("__WEBCODEX_GIT_REFS_END__\0");
    let (bounded, byte_trunc) = run_parse(&big_stdout, false, GitRefKind::Local, None, 50, 51, 700);
    assert!(byte_trunc && !bounded.is_empty() && bounded.len() < 20);
    let assembled = json!({"project": "demo", "ref_kind": "local", "refs": bounded, "count": bounded.len(), "truncated": byte_trunc});
    assert!(serde_json::to_vec(&assembled).unwrap().len() <= 700);
}

#[cfg(unix)]
#[tokio::test]
async fn read_git_refs_supports_root_and_sub_repo_and_fails_closed_on_containment_and_legacy() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let (root_repo, umbrella, remote_bare, outside) = (
        tmp.path().join("root_repo"),
        tmp.path().join("umbrella"),
        tmp.path().join("remote.git"),
        tmp.path().join("outside"),
    );
    let alpha = umbrella.join("alpha");
    for d in [&root_repo, &alpha, &remote_bare, &outside] {
        fs::create_dir_all(d).unwrap();
    }
    git_test_command_ok(&remote_bare, "git init --bare -b main");
    init_git_repo(&root_repo);
    commit_file(&root_repo, "README.md", "hello\n", "init");
    git_test_command_ok(&root_repo, "git checkout -b release/v1");
    commit_file(&root_repo, "rel.txt", "v1\n", "release v1");
    git_test_command_ok(&root_repo, "git checkout -b main");
    git_test_command_ok(
        &root_repo,
        &format!("git remote add origin '{}' && git push -q origin main release/v1 && git remote set-head origin main", remote_bare.display()),
    );
    git_test_command_ok(&umbrella, &format!("git clone -q '{}' '{}'", remote_bare.display(), alpha.display()));
    git_test_command_ok(&alpha, "git checkout -b feat/sub-branch");
    commit_file(&alpha, "sub.txt", "sub\n", "sub commit");

    let rt = std::sync::Arc::new(test_runtime());
    let (root_cid, sub_cid, legacy_cid) = ("refs-root", "refs-sub", "refs-legacy");
    let root_proj = register_sub_repo_test_runner(&rt, root_cid, &root_repo, true).await;
    let sub_proj = register_sub_repo_test_runner(&rt, sub_cid, &umbrella, true).await;
    let legacy_proj = register_sub_repo_test_runner(&rt, legacy_cid, &umbrella, false).await;
    let auth = auth_context(None, true);

    let call = |c: &'static str, args: Value| {
        let (rt, auth) = (rt.clone(), auth.clone());
        async move { dispatch_sub_repo_tool(&rt, c, &auth, "read_git_refs", args).await }
    };
    let r_loc = call(root_cid, json!({"project": root_proj, "ref_kind": "local"})).await;
    assert!(r_loc.success && r_loc.output["truncated"] == false, "{r_loc:?}");
    let loc_refs = r_loc.output["refs"].as_array().unwrap();
    assert_eq!(loc_refs.iter().find(|r| r["name"] == "main").unwrap()["is_head"], true);
    assert!(loc_refs.iter().find(|r| r["name"] == "release/v1").unwrap().get("is_head").is_none());

    let r_rem = call(root_cid, json!({"project": root_proj, "ref_kind": "remote", "prefix": "origin/"})).await;
    assert!(r_rem.success, "{r_rem:?}");
    let rem_refs = r_rem.output["refs"].as_array().unwrap();
    assert!(rem_refs.iter().any(|r| r["name"] == "origin/main"));
    assert_eq!(rem_refs.iter().find(|r| r["name"] == "origin/HEAD").unwrap()["is_symbolic"], true);

    let r_q = call(root_cid, json!({"project": root_proj, "ref_kind": "remote", "query": "RELEASE"})).await;
    assert!(r_q.success && r_q.output["count"] == 1 && r_q.output["refs"][0]["name"] == "origin/release/v1");

    let s_loc = call(sub_cid, json!({"project": sub_proj, "sub_repo": "alpha", "ref_kind": "local"})).await;
    assert!(s_loc.success && s_loc.output["sub_repo"] == "alpha", "{s_loc:?}");
    assert_eq!(s_loc.output["refs"].as_array().unwrap().iter().find(|r| r["name"] == "feat/sub-branch").unwrap()["is_head"], true);

    let alt = alpha.join(".git/objects/info/alternates");
    fs::create_dir_all(alt.parent().unwrap()).unwrap();
    fs::write(&alt, format!("{}\n", outside.display())).unwrap();
    let alt_res = call(sub_cid, json!({"project": sub_proj, "sub_repo": "alpha", "ref_kind": "local"})).await;
    fs::remove_file(&alt).unwrap();
    assert!(!alt_res.success && alt_res.output["error_kind"] == "invalid_sub_repo");

    for (args, expected) in [
        (json!({"project": sub_proj, "sub_repo": "../outside", "ref_kind": "local"}), "invalid_sub_repo"),
        (json!({"project": sub_proj, "sub_repo": ".env.example", "ref_kind": "local"}), "invalid_sub_repo"),
        (json!({"project": sub_proj, "sub_repo": "secrets", "ref_kind": "local"}), "invalid_sub_repo"),
        (json!({"project": sub_proj, "ref_kind": "local", "prefix": "--all"}), "invalid_prefix"),
        (json!({"project": legacy_proj, "sub_repo": "alpha", "ref_kind": "local"}), "capability_unavailable"),
    ] {
        let res = rt.dispatch_with_auth(ToolCall::from_tool_name("read_git_refs", args).unwrap(), Some(&auth)).await;
        assert!(!res.success && res.error.as_deref().unwrap_or_default().contains(expected), "{res:?}");
    }

    // 4. Deferred-root project rejects invalid sub_repo & prefix with zero Runner probes
    let deferred_cid = "refs-deferred";
    rt.runner_registry.register(crate::test_support::runner_registration(
        deferred_cid, "inst",
        RunnerCapabilities { shell: true, git: true, git_snapshot_v1: true, internal_posix_script: true, ..Default::default() },
    )).await.unwrap();
    let mut def_sum = named_registered_project(deferred_cid, "multi", "Multi", umbrella.to_str().unwrap(), 1);
    def_sum.deferred_root_path = Some(umbrella.to_str().unwrap().to_string());
    def_sum.root_fingerprint = None;
    def_sum.registration_incarnation = Some("00000000-0000-4000-8000-000000000002".to_string());
    def_sum.revision = Some(format!("sha256:{}", "b".repeat(64)));
    crate::test_support::apply_project_inventory_snapshot(&rt.runner_registry, deferred_cid, "inst", vec![def_sum]).await;
    let def_proj = format!("agent:{deferred_cid}:multi");
    for (args, expected) in [
        (json!({"project": def_proj, "sub_repo": ".env.example", "ref_kind": "local"}), "invalid_sub_repo"),
        (json!({"project": def_proj, "sub_repo": "../outside", "ref_kind": "local"}), "invalid_sub_repo"),
        (json!({"project": def_proj, "ref_kind": "local", "prefix": "--exec=id"}), "invalid_prefix"),
        (json!({"project": def_proj, "ref_kind": "local", "query": "bad\nquery"}), "invalid_query"),
    ] {
        let (res, queued) = tokio::join!(
            rt.dispatch_with_auth(ToolCall::from_tool_name("read_git_refs", args).unwrap(), Some(&auth)),
            probe_patch_agent_request(&rt, deferred_cid),
        );
        assert!(!res.success && res.error.as_deref().unwrap_or_default().contains(expected) && queued.is_none(), "{res:?}");
    }

    // 5. Nested non-Git root dir cannot ascend to parent repo; packed-refs symlink & symlinked sub_repo fail closed
    let nested_non_git = root_repo.join("plain_subdir");
    fs::create_dir_all(&nested_non_git).unwrap();
    let nested_proj = register_sub_repo_test_runner(&rt, "refs-nested", &nested_non_git, true).await;
    let nested_res = dispatch_sub_repo_tool(&rt, "refs-nested", &auth, "read_git_refs", json!({"project": nested_proj, "ref_kind": "local"})).await;
    assert!(!nested_res.success && nested_res.output["error_kind"] == "not_a_git_repository", "{nested_res:?}");

    let packed_link = alpha.join(".git/packed-refs");
    let _ = fs::remove_file(&packed_link);
    symlink(outside.join("secret_refs"), &packed_link).unwrap();
    let packed_res = dispatch_sub_repo_tool(&rt, sub_cid, &auth, "read_git_refs", json!({"project": sub_proj, "sub_repo": "alpha", "ref_kind": "local"})).await;
    let _ = fs::remove_file(&packed_link);
    assert!(!packed_res.success && packed_res.output["error_kind"] == "invalid_sub_repo", "{packed_res:?}");

    fs::remove_dir_all(&alpha).unwrap();
    symlink(&outside, &alpha).unwrap();
    let sym_res = dispatch_sub_repo_tool(&rt, sub_cid, &auth, "read_git_refs", json!({"project": sub_proj, "sub_repo": "alpha", "ref_kind": "local"})).await;
    assert!(!sym_res.success && sym_res.output["error_kind"] == "invalid_sub_repo");
}

#[tokio::test]
async fn read_git_blob_and_log_prefer_native_runner_op_and_fallback_for_legacy_runners() {
    use crate::runner_protocol::RunnerPollRequest;
    use std::sync::Arc;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let alpha = root.join("alpha");
    std::fs::create_dir_all(&alpha).unwrap();
    let git_in = |dir: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}: {:?}", args, out);
    };
    git_in(&alpha, &["init", "-b", "main"]);
    std::fs::write(alpha.join("hello.txt"), "line-1\nline-2\nline-3\n").unwrap();
    git_in(&alpha, &["add", "."]);
    git_in(&alpha, &["commit", "-m", "alpha commit 1"]);
    std::fs::write(alpha.join("hello.txt"), "line-1\nline-2-v2\nline-3\n").unwrap();
    git_in(&alpha, &["add", "."]);
    git_in(&alpha, &["commit", "-m", "alpha commit 2"]);

    let rt = Arc::new(ToolRuntime::new_for_tests());
    let auth = auth_context(None, true);

    // 1. Non-POSIX Runner advertising GitReadNativeV1 (with internal_posix_script = false)
    //    must serve both read_git_blob and read_git_log natively via project_git_blob / project_git_log.
    let native_cid = "native-git-read-runner";
    let native_proj = register_runner_project_at_path_with_capabilities(
        &rt,
        native_cid,
        "umbrella",
        &root,
        RunnerCapabilities {
            shell: true,
            git: true,
            git_snapshot_v1: true,
            git_read_native_v1: true,
            internal_posix_script: false,
            ..Default::default()
        },
    )
    .await;

    // 1a. Native read_git_blob
    let rt_blob = Arc::clone(&rt);
    let auth_blob = auth.clone();
    let blob_proj = native_proj.clone();
    let blob_task = tokio::spawn(async move {
        rt_blob
            .dispatch_with_auth(
                ToolCall::from_tool_name(
                    "read_git_blob",
                    json!({
                        "project": blob_proj,
                        "sub_repo": "alpha",
                        "commit": "HEAD",
                        "path": "hello.txt",
                        "start_line": 2,
                        "end_line": 3,
                    }),
                )
                .unwrap(),
                Some(&auth_blob),
            )
            .await
    });
    let blob_req = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(req) = rt
                .runner_registry
                .poll(RunnerPollRequest {
                    client_id: native_cid.to_string(),
                    runner_instance_id: "inst".to_string(),
                })
                .await
                .unwrap()
            {
                return req;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("timed out waiting for project_git_blob request");
    assert_eq!(blob_req.kind, "project_git_blob");
    let decoded_blob_req: zxcz_core::git_read_native::GitBlobRequest =
        serde_json::from_str(blob_req.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(decoded_blob_req.sub_repo.as_deref(), Some("alpha"));
    assert_eq!(decoded_blob_req.path, "hello.txt");
    let head_sha = "1".repeat(40);
    let blob_resp = zxcz_core::git_read_native::GitBlobResponse {
        status: "ok".to_string(),
        commit: Some(head_sha.clone()),
        text: Some("line-2-v2\nline-3\n".to_string()),
        start_line: 2,
        end_line: 3,
        total_lines: 3,
        byte_length: 23,
        truncated: true,
    };
    rt.runner_registry
        .complete(RunnerResultRequest {
            client_id: native_cid.to_string(),
            runner_instance_id: "inst".to_string(),
            request_id: blob_req.request_id,
            exit_code: Some(0),
            stdout: Some(serde_json::to_string(&blob_resp).unwrap()),
            stderr: Some(String::new()),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: Some(1),
            error: None,
        })
        .await
        .unwrap();
    let blob_res = blob_task.await.unwrap();
    assert!(blob_res.success, "{blob_res:?}");
    assert_eq!(blob_res.output["sub_repo"], "alpha");
    assert_eq!(blob_res.output["text"], "line-2-v2\nline-3\n");
    assert_eq!(blob_res.output["commit"], head_sha);

    // 1b. Native read_git_log
    let rt_log = Arc::clone(&rt);
    let auth_log = auth.clone();
    let log_proj = native_proj.clone();
    let log_task = tokio::spawn(async move {
        rt_log
            .dispatch_with_auth(
                ToolCall::from_tool_name(
                    "read_git_log",
                    json!({
                        "project": log_proj,
                        "sub_repo": "alpha",
                        "limit": 1,
                    }),
                )
                .unwrap(),
                Some(&auth_log),
            )
            .await
    });
    let log_req = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(req) = rt
                .runner_registry
                .poll(RunnerPollRequest {
                    client_id: native_cid.to_string(),
                    runner_instance_id: "inst".to_string(),
                })
                .await
                .unwrap()
            {
                return req;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("timed out waiting for project_git_log request");
    assert_eq!(log_req.kind, "project_git_log");
    let decoded_log_req: zxcz_core::git_read_native::GitLogRequest =
        serde_json::from_str(log_req.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(decoded_log_req.sub_repo.as_deref(), Some("alpha"));
    assert_eq!(decoded_log_req.limit, 1);
    let log_resp = zxcz_core::git_read_native::GitLogResponse {
        status: "ok".to_string(),
        head_commit: Some(head_sha.clone()),
        commits: vec![zxcz_core::git_read_native::GitLogCommit {
            hash: head_sha.clone(),
            short_hash: "1111111".to_string(),
            parents: vec!["2".repeat(40)],
            subject: "alpha commit 2".to_string(),
            author_name: "Tester".to_string(),
            author_email: "tester@example.com".to_string(),
            author_date: "2026-01-01T00:00:00Z".to_string(),
            refs: vec!["HEAD".to_string(), "main".to_string()],
        }],
        truncated: true,
        exit_code: Some(0),
        stderr: None,
    };
    rt.runner_registry
        .complete(RunnerResultRequest {
            client_id: native_cid.to_string(),
            runner_instance_id: "inst".to_string(),
            request_id: log_req.request_id,
            exit_code: Some(0),
            stdout: Some(serde_json::to_string(&log_resp).unwrap()),
            stderr: Some(String::new()),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: Some(1),
            error: None,
        })
        .await
        .unwrap();
    let log_res = log_task.await.unwrap();
    assert!(log_res.success, "{log_res:?}");
    assert_eq!(log_res.output["sub_repo"], "alpha");
    assert_eq!(log_res.output["commits"][0]["subject"], "alpha commit 2");
    assert!(log_res.output["suggested_call"]["arguments"]["continuation"]
        .as_str()
        .unwrap()
        .starts_with("wclg1."));

    // 2. Legacy Runner lacking GitReadNativeV1 gracefully falls back to POSIX script path.
    #[cfg(unix)]
    {
        let legacy_cid = "legacy-git-read-runner";
        let legacy_proj = register_sub_repo_test_runner(&rt, legacy_cid, &root, true).await;
        let legacy_blob = dispatch_sub_repo_tool(
            &rt,
            legacy_cid,
            &auth,
            "read_git_blob",
            json!({"project": legacy_proj, "sub_repo": "alpha", "commit": "HEAD", "path": "hello.txt"}),
        )
        .await;
        assert!(legacy_blob.success, "{legacy_blob:?}");
        assert_eq!(legacy_blob.output["text"], "line-1\nline-2-v2\nline-3\n");

        let legacy_log = dispatch_sub_repo_tool(
            &rt,
            legacy_cid,
            &auth,
            "read_git_log",
            json!({"project": legacy_proj, "sub_repo": "alpha", "limit": 1}),
        )
        .await;
        assert!(legacy_log.success, "{legacy_log:?}");
        assert_eq!(legacy_log.output["commits"][0]["subject"], "alpha commit 2");
    }
}
