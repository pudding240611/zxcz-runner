use super::*;

fn file_read_request(
    cwd: &Path,
    path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: Option<usize>,
) -> RunnerRequest {
    RunnerRequest {
        sub_repo: None,
        computer_control_epoch: None,
        login: false,
        shell: None,
        request_id: "req-file-read".to_string(),
        client_id: "agent-1".to_string(),
        kind: "file_read".to_string(),
        job_id: None,
        cwd: Some(cwd.to_string_lossy().to_string()),
        path: Some(path.to_string()),
        content: None,
        max_bytes,
        expected_sha256: None,
        expected_prefix: None,
        start_line,
        end_line,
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

fn file_read_json(result: CommandResult) -> serde_json::Value {
    assert_eq!(result.exit_code, Some(0), "unexpected result: {:?}", result);
    assert!(
        result.error.is_none(),
        "unexpected error: {:?}",
        result.error
    );
    serde_json::from_str(result.stdout.as_deref().expect("stdout json")).unwrap()
}

#[test]
fn runner_file_read_rejects_missing_or_incomplete_range() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());
    std::fs::write(tmp.path().join("small.txt"), "one\ntwo\n").unwrap();

    for (start_line, end_line) in [(None, None), (Some(1), None), (None, Some(1))] {
        let out = handle_file_request(
            &policy,
            &file_read_request(tmp.path(), "small.txt", start_line, end_line, Some(1024)),
        );
        assert_eq!(out.exit_code, None, "unexpected success: {out:?}");
        assert_eq!(out.error.as_deref(), Some("invalid file request"));
        assert!(out.stdout.is_none());
    }
}

#[cfg(unix)]
#[test]
fn runner_file_read_rejects_symlink_escape_even_when_policy_allows_target() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "outside-secret").unwrap();
    std::os::unix::fs::symlink(&secret, project.path().join("leak.txt")).unwrap();

    for allow_outside in [false, true] {
        let mut policy = project_policy(project.path());
        if allow_outside {
            policy.allowed_roots.push(outside.path().to_path_buf());
        }
        let out = handle_file_request(
            &policy,
            &file_read_request(project.path(), "leak.txt", Some(1), Some(1), Some(1024)),
        );

        assert_eq!(out.exit_code, None);
        assert_eq!(
            out.error.as_deref(),
            Some("read_file failed: outside_project")
        );
        assert!(!out.stdout.unwrap_or_default().contains("outside-secret"));
    }
}

#[test]
fn runner_file_read_range_reads_large_file_subset_under_max_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());
    let mut content = String::new();
    for n in 1..=500 {
        content.push_str(&format!("line-{n:04}\n"));
    }
    let expected_sha256 = sha256_hex_bytes(content.as_bytes());
    std::fs::write(tmp.path().join("large.txt"), content).unwrap();

    let out = file_read_json(handle_file_request(
        &policy,
        &file_read_request(tmp.path(), "large.txt", Some(250), Some(252), Some(1024)),
    ));

    assert_eq!(out["format"], "webcodex.file_read_range.v1");
    assert_eq!(out["content"], "line-0250\nline-0251\nline-0252");
    assert_eq!(out["total_lines"], 500);
    assert_eq!(out["start_line"], 250);
    assert_eq!(out["limit"], 3);
    assert_eq!(out["sha256"], expected_sha256);
}

#[test]
fn runner_file_read_range_output_obeys_max_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());
    std::fs::write(tmp.path().join("limited.txt"), "alpha\nbeta\n").unwrap();

    let out = handle_file_request(
        &policy,
        &file_read_request(tmp.path(), "limited.txt", Some(1), Some(1), Some(4)),
    );

    assert!(out.exit_code.is_none(), "unexpected success: {out:?}");
    assert_eq!(
        out.error.as_deref(),
        Some("read_file failed: range_too_large")
    );
    assert!(out.stdout.is_none());
}

#[test]
fn runner_file_read_range_rejects_serialized_envelope_expansion_before_stdout() {
    for (name, byte, len) in [
        ("nul-byte.txt", 0x00, 48 * 1024),
        ("quote.txt", b'\"', 140 * 1024),
        ("backslash.txt", b'\\', 140 * 1024),
        ("control.txt", 0x01, 48 * 1024),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let policy = project_policy(tmp.path());
        std::fs::write(tmp.path().join(name), vec![byte; len]).unwrap();
        let out = handle_file_request(
            &policy,
            &file_read_request(tmp.path(), name, Some(1), Some(1), Some(512 * 1024)),
        );
        assert!(
            out.exit_code.is_none(),
            "unexpected success for {name}: {out:?}"
        );
        assert_eq!(out.error.as_deref(), Some("range output too large"));
        assert!(
            out.stdout.is_none(),
            "oversized envelope reached stdout for {name}"
        );
    }
}

#[test]
fn runner_file_read_precheck_distinguishes_missing_and_non_file() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());
    std::fs::create_dir(tmp.path().join("directory")).unwrap();

    let missing = handle_file_request(
        &policy,
        &file_read_request(tmp.path(), "missing.txt", Some(1), Some(1), Some(1024)),
    );
    assert_eq!(
        missing.error.as_deref(),
        Some("read_file failed: not_found")
    );
    assert!(missing.stdout.is_none());

    let directory = handle_file_request(
        &policy,
        &file_read_request(tmp.path(), "directory", Some(1), Some(1), Some(1024)),
    );
    assert_eq!(
        directory.error.as_deref(),
        Some("read_file failed: not_file")
    );
    assert!(directory.stdout.is_none());
}

#[test]
fn runner_file_read_range_errors_never_include_absolute_path() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());

    // Missing target: the error must be a stable message, not the resolved
    // absolute path (`resolved.display()`).
    let missing = handle_file_request(
        &policy,
        &file_read_request(tmp.path(), "absent.txt", Some(1), Some(1), Some(128)),
    );
    assert!(missing.exit_code.is_none());
    assert_eq!(
        missing.error.as_deref(),
        Some("read_file failed: not_found")
    );
    let err = missing.error.expect("error");
    assert!(
        !err.contains(tmp.path().to_string_lossy().as_ref()),
        "error leaked absolute path: {err}"
    );
}

#[test]
fn runner_file_read_allows_exact_generated_files_but_protects_secrets_and_git() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = project_policy(tmp.path());
    for (path, allowed) in [
        ("node_modules/foo/package.json", true),
        ("target/result.txt", true),
        (".env.example", true),
        (".ENV.SAMPLE", true),
        (".env", false),
        (".env.example.local", false),
        (".git/config", false),
    ] {
        let target = tmp.path().join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "fixture").unwrap();
        let out = handle_file_request(
            &policy,
            &file_read_request(tmp.path(), path, Some(1), Some(1), Some(1024)),
        );
        if allowed {
            let out = file_read_json(out);
            assert_eq!(out["content"], "fixture");
        } else {
            assert_eq!(
                out.error.as_deref(),
                Some("read_file failed: sensitive_path")
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn runner_file_read_rejects_alias_to_secret_inside_project() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".env"), "fixture").unwrap();
    std::os::unix::fs::symlink(".env", tmp.path().join("alias.txt")).unwrap();
    let out = handle_file_request(
        &project_policy(tmp.path()),
        &file_read_request(tmp.path(), "alias.txt", Some(1), Some(1), Some(1024)),
    );
    assert_eq!(
        out.error.as_deref(),
        Some("read_file failed: sensitive_path")
    );
}

#[cfg(unix)]
#[test]
fn runner_file_read_rejects_canonical_symlink_aliases_to_netrc_and_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join(".netrc"), "machine example login u password p\n").unwrap();
    std::fs::write(root.join(".env"), "SECRET=1\n").unwrap();
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::write(root.join(".ssh/id_rsa"), "PRIVATE KEY\n").unwrap();
    std::fs::create_dir_all(root.join(".aws")).unwrap();
    std::fs::write(root.join(".aws/credentials"), "aws_secret_access_key=x\n").unwrap();
    std::fs::create_dir_all(root.join("certs")).unwrap();
    std::fs::write(root.join("certs/client.p12"), "pkcs12\n").unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();

    // Direct, relative, chained, public-template, and directory symlink aliases
    // must all fail closed after canonical target resolution.
    std::os::unix::fs::symlink(".netrc", root.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink("../.netrc", root.join("sub/readme.md")).unwrap();
    std::os::unix::fs::symlink("notes.txt", root.join("chained.txt")).unwrap();
    std::os::unix::fs::symlink(".env", root.join(".env.example")).unwrap();
    std::os::unix::fs::symlink(".ssh", root.join("docs")).unwrap();
    std::os::unix::fs::symlink(".aws", root.join("cfg")).unwrap();
    std::os::unix::fs::symlink("certs/client.p12", root.join("cert-alias.txt")).unwrap();

    let policy = project_policy(root);
    for path in [
        ".netrc",
        "notes.txt",
        "sub/readme.md",
        "chained.txt",
        ".env.example",
        "docs/id_rsa",
        "cfg/credentials",
        "cert-alias.txt",
    ] {
        let out = handle_file_request(
            &policy,
            &file_read_request(root, path, Some(1), Some(1), Some(1024)),
        );
        assert_eq!(
            out.error.as_deref(),
            Some("read_file failed: sensitive_path"),
            "canonical sensitive target must be rejected for {path}: {out:?}"
        );
        assert!(out.stdout.is_none(), "secret leaked for {path}");
    }
}

#[cfg(unix)]
#[test]
fn runner_file_read_rejects_leaf_replaced_with_outside_symlink_before_open() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let note = project.path().join("note.txt");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&note, "safe-content\n").unwrap();
    std::fs::write(&secret, "outside-secret\n").unwrap();

    let request = file_read_request(project.path(), "note.txt", Some(1), Some(1), Some(1024));
    let webcodex_core::runner_operation::RunnerOperation::File(operation) =
        request.decode_operation().unwrap()
    else {
        panic!("expected file operation");
    };
    let error = crate::webcodex_runner::files::open_file_read_target_in_project_with_hook(
        operation.payload(),
        &note,
        || {
            std::fs::remove_file(&note).unwrap();
            std::os::unix::fs::symlink(&secret, &note).unwrap();
        },
    )
    .unwrap_err();
    assert_eq!(
        error,
        webcodex_workspace::file_read_range::ReadFileReason::IoError
    );
}

#[cfg(unix)]
#[test]
fn runner_file_read_rejects_parent_replaced_with_outside_symlink_before_open() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let sub = project.path().join("sub");
    let moved = project.path().join("sub-moved");
    let outside_dir = outside.path().join("escape");
    std::fs::create_dir(&sub).unwrap();
    std::fs::create_dir(&outside_dir).unwrap();
    let note = sub.join("note.txt");
    std::fs::write(&note, "safe-content\n").unwrap();
    std::fs::write(outside_dir.join("note.txt"), "outside-secret\n").unwrap();

    let request = file_read_request(project.path(), "sub/note.txt", Some(1), Some(1), Some(1024));
    let webcodex_core::runner_operation::RunnerOperation::File(operation) =
        request.decode_operation().unwrap()
    else {
        panic!("expected file operation");
    };
    let error = crate::webcodex_runner::files::open_file_read_target_in_project_with_hook(
        operation.payload(),
        &note,
        || {
            std::fs::rename(&sub, &moved).unwrap();
            std::os::unix::fs::symlink(&outside_dir, &sub).unwrap();
        },
    )
    .unwrap_err();
    assert_eq!(
        error,
        webcodex_workspace::file_read_range::ReadFileReason::IoError
    );
}

#[cfg(unix)]
#[test]
fn runner_file_read_allows_in_project_alias_but_rejects_target_swap_before_open() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let real = project.path().join("real.txt");
    let alias = project.path().join("alias.txt");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&real, "safe-via-alias\n").unwrap();
    std::fs::write(&secret, "outside-secret\n").unwrap();
    std::os::unix::fs::symlink("real.txt", &alias).unwrap();

    let out = file_read_json(handle_file_request(
        &project_policy(project.path()),
        &file_read_request(project.path(), "alias.txt", Some(1), Some(1), Some(1024)),
    ));
    assert_eq!(out["content"], "safe-via-alias");

    let request = file_read_request(project.path(), "alias.txt", Some(1), Some(1), Some(1024));
    let webcodex_core::runner_operation::RunnerOperation::File(operation) =
        request.decode_operation().unwrap()
    else {
        panic!("expected file operation");
    };
    let error = crate::webcodex_runner::files::open_file_read_target_in_project_with_hook(
        operation.payload(),
        &alias,
        || {
            std::fs::remove_file(&real).unwrap();
            std::os::unix::fs::symlink(&secret, &real).unwrap();
        },
    )
    .unwrap_err();
    assert_eq!(
        error,
        webcodex_workspace::file_read_range::ReadFileReason::IoError
    );
}

#[cfg(unix)]
#[test]
fn runner_untracked_preview_enforces_security_toctou_special_files_caps_and_sub_repo() {
    use base64::Engine as _;
    use std::os::unix::{fs::symlink, net::UnixListener};

    let (project, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let policy = project_policy(project.path());
    let outside_secret = outside.path().join("outside.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE\n").unwrap();
    let run = |path: &str, sub: Option<&str>, max: Option<usize>| {
        let mut req = file_read_request(project.path(), path, None, None, max);
        req.kind = "file_untracked_preview".to_string();
        req.content = sub.map(|s| serde_json::json!({"sub_repo": s}).to_string());
        file_read_json(handle_file_request(&policy, &req))
    };
    let decode = |v: &serde_json::Value| {
        base64::engine::general_purpose::STANDARD
            .decode(v["content_base64"].as_str().unwrap())
            .unwrap()
    };
    let mk_payload = |cwd: &Path, path: &str| webcodex_core::runner_operation::RunnerFilePayload {
        sub_repo: None,
        cwd: Some(cwd.to_string_lossy().to_string()),
        path: path.to_string(),
        content: None,
        max_bytes: Some(1024),
        expected_sha256: None,
        expected_prefix: None,
        start_line: None,
        end_line: None,
        create_dirs: false,
    };

    // 1. Leaf symlink, intermediate symlink dir, and deterministic before_leaf TOCTOU swap
    symlink(&outside_secret, project.path().join("leaf_link.txt")).unwrap();
    assert_eq!(
        run("leaf_link.txt", None, None)["reason"],
        "sensitive_or_excluded_path"
    );
    symlink(outside.path(), project.path().join("linkdir")).unwrap();
    assert_eq!(
        run("linkdir/outside.txt", None, None)["reason"],
        "sensitive_or_excluded_path"
    );

    let swap_dir = project.path().join("swapdir");
    std::fs::create_dir_all(&swap_dir).unwrap();
    let swap_file = swap_dir.join("target.txt");
    std::fs::write(&swap_file, "safe\n").unwrap();
    let toctou = file_read_json(
        crate::webcodex_runner::files::handle_untracked_preview_request_with_hook(
            &policy,
            &mk_payload(project.path(), "swapdir/target.txt"),
            std::time::Instant::now(),
            || {
                std::fs::remove_file(&swap_file).unwrap();
                symlink(&outside_secret, &swap_file).unwrap();
            },
        ),
    );
    assert!(
        toctou["reason"] == "sensitive_or_excluded_path"
            && !toctou.to_string().contains("TOP_SECRET_OUTSIDE")
    );

    // 2. Non-blocking special-file rejection: FIFO, Unix socket, subdirectory
    let fifo = project.path().join("pipe.fifo");
    let fifo_c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    assert_eq!(run("pipe.fifo", None, None)["reason"], "read_error");
    let _listener = UnixListener::bind(project.path().join("s.sock")).unwrap();
    assert_eq!(run("s.sock", None, None)["reason"], "read_error");
    std::fs::create_dir_all(project.path().join("subdir")).unwrap();
    assert_eq!(run("subdir", None, None)["reason"], "read_error");

    // 3. Sensitive-credential symlink blocking
    for name in [".env", ".netrc", ".ssh/id_rsa", "secrets/token.txt"] {
        let p = project.path().join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        symlink(&outside_secret, &p).unwrap();
        assert_eq!(
            run(name, None, None)["reason"],
            "sensitive_or_excluded_path",
            "{name}"
        );
    }

    // 4. Oversize cap boundary & 5. Early/late NUL binary bytes
    std::fs::write(project.path().join("exact.txt"), vec![b'a'; 64]).unwrap();
    std::fs::write(project.path().join("over.txt"), vec![b'a'; 65]).unwrap();
    let exact = run("exact.txt", None, Some(64));
    assert!(exact["status"] == "ok" && exact["bytes"] == 64 && decode(&exact).len() == 64);
    assert_eq!(run("over.txt", None, Some(64))["reason"], "too_large");
    std::fs::write(project.path().join("nul_early.bin"), b"\x00abc").unwrap();
    std::fs::write(project.path().join("nul_late.bin"), b"abc\x00").unwrap();
    for name in ["nul_early.bin", "nul_late.bin"] {
        assert!(decode(&run(name, None, Some(64))).contains(&0));
    }

    // 6. Edge-whitespace names, sub_repo git worktree re-check, root-swap TOCTOU, & bad sub_repo
    std::fs::write(project.path().join("spaced.txt"), "TRIMMED_WRONG\n").unwrap();
    std::fs::write(project.path().join(" spaced.txt "), "EXACT_SPACED\n").unwrap();
    assert_eq!(
        decode(&run(" spaced.txt ", None, Some(1024))),
        b"EXACT_SPACED\n"
    );

    let sub = project.path().join("alpha");
    std::fs::create_dir_all(sub.join(".git")).unwrap();
    std::fs::write(sub.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(sub.join("note.txt"), "sub-hello\n").unwrap();
    assert_eq!(
        decode(&run("note.txt", Some("alpha"), Some(1024))),
        b"sub-hello\n"
    );

    let plain_sub = project.path().join("plain_dir");
    std::fs::create_dir_all(&plain_sub).unwrap();
    std::fs::write(plain_sub.join("note.txt"), "plain\n").unwrap();
    let non_git = run("note.txt", Some("plain_dir"), Some(1024));
    assert!(non_git["status"] == "error" && non_git["reason"] == "not_a_git_repository");

    let swap_parent = tempfile::tempdir().unwrap();
    let (sw_root, alt_root) = (
        swap_parent.path().join("proj"),
        swap_parent.path().join("moved"),
    );
    std::fs::create_dir_all(&sw_root).unwrap();
    std::fs::write(sw_root.join("a.txt"), "orig\n").unwrap();
    let root_swapped = file_read_json(
        crate::webcodex_runner::files::handle_untracked_preview_request_with_hook(
            &project_policy(swap_parent.path()),
            &mk_payload(&sw_root, "a.txt"),
            std::time::Instant::now(),
            || {
                std::fs::rename(&sw_root, &alt_root).unwrap();
                std::fs::create_dir_all(&sw_root).unwrap();
            },
        ),
    );
    assert_eq!(root_swapped["reason"], "sensitive_or_excluded_path");

    for bad_sub in ["../outside", ".env.example"] {
        assert_eq!(
            run("note.txt", Some(bad_sub), Some(1024))["reason"],
            "sensitive_or_excluded_path",
            "{bad_sub}"
        );
    }
}

#[cfg(unix)]
#[test]
fn runner_file_read_sub_repo_reads_valid_file_and_enforces_confinement() {
    let project = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let policy = project_policy(project.path());

    // Umbrella root file (ensures omitted sub_repo behavior is unchanged).
    std::fs::write(project.path().join("root.txt"), "root-line\n").unwrap();

    // Two sibling git sub-repos inside the umbrella project.
    let sub_a = project.path().join("sub-a");
    let sub_b = project.path().join("sub-b");
    for repo in [&sub_a, &sub_b] {
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    std::fs::create_dir_all(sub_a.join("src")).unwrap();
    std::fs::write(sub_a.join("src/app.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    std::fs::write(sub_a.join(".netrc"), "machine example login a password b\n").unwrap();
    std::fs::write(sub_b.join("secret.txt"), "sibling-secret\n").unwrap();
    std::fs::write(outside.path().join("outside.txt"), "outside-secret\n").unwrap();

    // Plain non-git directory inside project.
    let plain = project.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("file.txt"), "plain-file\n").unwrap();

    // Symlinks for escape & sensitive-alias regression tests.
    std::os::unix::fs::symlink(sub_b.join("secret.txt"), sub_a.join("leak_sibling.txt")).unwrap();
    std::os::unix::fs::symlink(
        project.path().join("root.txt"),
        sub_a.join("leak_parent.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("outside.txt"),
        sub_a.join("leak_outside.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(sub_a.join(".netrc"), sub_a.join("alias_netrc.txt")).unwrap();
    std::os::unix::fs::symlink(&sub_b, project.path().join("symlink_sub")).unwrap();

    let mk_req = |sub_repo: Option<&str>, path: &str| {
        let mut req = file_read_request(project.path(), path, Some(1), Some(20), Some(4096));
        req.sub_repo = sub_repo.map(str::to_string);
        req
    };

    // 1. Omitted sub_repo still reads umbrella root file normally.
    let root_out = file_read_json(handle_file_request(&policy, &mk_req(None, "root.txt")));
    assert_eq!(root_out["content"], "root-line");

    // 2. Valid sub_repo file read succeeds and returns exact SHA-256.
    let sub_out = file_read_json(handle_file_request(
        &policy,
        &mk_req(Some("sub-a"), "src/app.rs"),
    ));
    assert_eq!(sub_out["content"], "pub fn ok() -> u8 { 1 }");
    assert_eq!(
        sub_out["sha256"],
        sha256_hex_bytes(b"pub fn ok() -> u8 { 1 }\n")
    );

    // 3. Traversal, sibling symlink, parent symlink, outside symlink, and symlink sub_repo all fail closed as outside_project.
    for (sub, path) in [
        ("sub-a", "../sub-b/secret.txt"),
        ("sub-a", "../sub-b/nonexistent.txt"),
        ("sub-a", "../root.txt"),
        ("sub-a", "/etc/passwd"),
        ("sub-a", "leak_sibling.txt"),
        ("sub-a", "leak_parent.txt"),
        ("sub-a", "leak_outside.txt"),
        ("symlink_sub", "secret.txt"),
    ] {
        let res = handle_file_request(&policy, &mk_req(Some(sub), path));
        assert_eq!(res.exit_code, None, "sub={sub} path={path} res={res:?}");
        assert_eq!(
            res.error.as_deref(),
            Some("read_file failed: outside_project"),
            "sub={sub} path={path}"
        );
        assert!(res.stdout.is_none());
    }

    // 4. Symlink alias pointing to .netrc inside sub_repo fails closed as sensitive_path.
    let alias_res = handle_file_request(&policy, &mk_req(Some("sub-a"), "alias_netrc.txt"));
    assert_eq!(alias_res.exit_code, None);
    assert_eq!(
        alias_res.error.as_deref(),
        Some("read_file failed: sensitive_path")
    );
    assert!(alias_res.stdout.is_none());

    // 5. Non-git sub_repo directory is rejected.
    let plain_res = handle_file_request(&policy, &mk_req(Some("plain"), "file.txt"));
    assert_eq!(plain_res.exit_code, None);
    assert_eq!(
        plain_res.error.as_deref(),
        Some("read_file failed: invalid_path")
    );

    // 6. Sensitive sub_repo directory name is rejected before touching filesystem.
    let sens_sub = project.path().join(".env.example");
    std::fs::create_dir_all(sens_sub.join(".git")).unwrap();
    std::fs::write(sens_sub.join("a.txt"), "nope\n").unwrap();
    let sens_res = handle_file_request(&policy, &mk_req(Some(".env.example"), "a.txt"));
    assert_eq!(sens_res.exit_code, None);
    assert_eq!(
        sens_res.error.as_deref(),
        Some("read_file failed: sensitive_path")
    );

    // 7. Dangling symlink and non-directory symlink ancestor escaping sub_repo
    //    must both return outside_project (never not_found or io_error/ENOTDIR).
    std::os::unix::fs::symlink(
        sub_b.join("does_not_exist.txt"),
        sub_a.join("dangling_escape.txt"),
    )
    .unwrap();
    let dangling_res = handle_file_request(&policy, &mk_req(Some("sub-a"), "dangling_escape.txt"));
    assert_eq!(dangling_res.exit_code, None);
    assert_eq!(
        dangling_res.error.as_deref(),
        Some("read_file failed: outside_project")
    );

    let enotdir_res = handle_file_request(
        &policy,
        &mk_req(Some("sub-a"), "leak_outside.txt/child.txt"),
    );
    assert_eq!(enotdir_res.exit_code, None);
    assert_eq!(
        enotdir_res.error.as_deref(),
        Some("read_file failed: outside_project")
    );

    // 8. Empty `.git/` directory without HEAD is rejected as not a real Git worktree.
    let fake_git = project.path().join("fake-git");
    std::fs::create_dir_all(fake_git.join(".git")).unwrap();
    std::fs::write(fake_git.join("a.txt"), "fake\n").unwrap();
    let fake_res = handle_file_request(&policy, &mk_req(Some("fake-git"), "a.txt"));
    assert_eq!(fake_res.exit_code, None);
    assert_eq!(
        fake_res.error.as_deref(),
        Some("read_file failed: invalid_path")
    );

    // 9. Deterministic sub_repo swap TOCTOU: moving sub_repo away before leaf open fails closed.
    let swap_root = tempfile::tempdir().unwrap();
    let swap_sub = swap_root.path().join("sub-swap");
    let moved_sub = swap_root.path().join("sub-moved");
    std::fs::create_dir_all(swap_sub.join(".git")).unwrap();
    std::fs::write(swap_sub.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(swap_sub.join("file.txt"), "orig\n").unwrap();
    let payload = webcodex_core::runner_operation::RunnerFilePayload {
        cwd: Some(swap_root.path().to_string_lossy().into_owned()),
        sub_repo: Some("sub-swap".to_string()),
        path: "file.txt".to_string(),
        content: None,
        max_bytes: Some(4096),
        expected_sha256: None,
        expected_prefix: None,
        start_line: Some(1),
        end_line: Some(10),
        create_dirs: false,
    };
    let toctou_err = crate::webcodex_runner::files::open_file_read_target_in_project_with_hook(
        &payload,
        &swap_sub.join("file.txt"),
        || {
            std::fs::rename(&swap_sub, &moved_sub).unwrap();
            std::fs::create_dir_all(&swap_sub).unwrap();
        },
    )
    .unwrap_err();
    assert_eq!(
        toctou_err,
        webcodex_workspace::file_read_range::ReadFileReason::OutsideProject
    );
}
