use super::super::support::*;

#[test]
fn build_revision_compare_matches_same_commit() {
    assert_eq!(
        compare_build_commits(Some("81f322d5b580"), Some("81f322d5b580")),
        RevisionComparison::Match
    );
}

#[test]
fn build_revision_compare_matches_prefix_commit() {
    assert_eq!(
        compare_build_commits(Some("81f322d5b580"), Some("81f322d")),
        RevisionComparison::Match
    );
    assert_eq!(
        compare_build_commits(Some("81f322d"), Some("81f322d5b580")),
        RevisionComparison::Match
    );
}

#[test]
fn build_revision_compare_reports_mismatch() {
    assert_eq!(
        compare_build_commits(Some("81f322d5b580"), Some("fd156ba92fc7")),
        RevisionComparison::Mismatch {
            local: "81f322d5b580".to_string(),
            remote: "fd156ba92fc7".to_string(),
        }
    );
}

#[test]
fn build_revision_compare_reports_unknown() {
    assert!(matches!(
        compare_build_commits(Some("81f322d5b580"), Some("unknown")),
        RevisionComparison::Unknown { reason } if reason.contains("server runtime did not report")
    ));
    assert!(matches!(
        compare_build_commits(Some(""), Some("81f322d5b580")),
        RevisionComparison::Unknown { reason } if reason.contains("local CLI did not report")
    ));
}

#[test]
fn server_status_includes_remote_build_metadata() {
    let output = json!({
        "version": "0.1.0",
        "build": {
            "git_commit": "81f322d5b580",
            "git_dirty": false,
            "built_at": "1782739890"
        }
    });
    let build = runtime_build_metadata(Some(&output));
    let rendered = render_build_metadata_block("Server build", &build);
    assert!(rendered.contains("Server build:"));
    assert!(rendered.contains("version:    0.1.0"));
    assert!(rendered.contains("commit:     81f322d5b580"));
    assert!(rendered.contains("dirty:      false"));
    assert!(rendered.contains("built_at:   1782739890"));
}

#[test]
fn server_status_reports_revision_match() {
    let local = build_metadata(Some("81f322d5b580"));
    let remote = build_metadata(Some("81f322d"));
    let comparison =
        compare_build_commits(local.git_commit.as_deref(), remote.git_commit.as_deref());
    assert_eq!(comparison, RevisionComparison::Match);
    assert!(server_status_revision_check(&comparison).starts_with("ok:"));
}

#[test]
fn server_status_reports_revision_mismatch() {
    let comparison = compare_build_commits(Some("81f322d5b580"), Some("fd156ba92fc7"));
    let detail = server_status_revision_check(&comparison);
    assert!(detail.starts_with("warning:"));
    assert!(detail.contains("local CLI commit 81f322d5b580"));
    assert!(detail.contains("server runtime commit fd156ba92fc7"));
    assert!(detail.contains("build identity is diagnostic"));
    assert!(detail.contains("compatibility depends on protocol generation and capabilities"));
}

#[test]
fn server_status_handles_missing_remote_build_metadata() {
    let output = json!({"version":"0.1.0"});
    let remote = runtime_build_metadata(Some(&output));
    let comparison = compare_build_commits(Some("81f322d5b580"), remote.git_commit.as_deref());
    let detail = server_status_revision_check(&comparison);
    assert!(detail.starts_with("unknown:"));
    assert!(detail.contains("server runtime did not report build.git_commit"));
    assert!(detail.contains("server may be older than build metadata support"));
}

#[test]
fn server_status_accepts_custom_service_file() {
    let opts = parse_server_status(&args(&[
        "--service-file",
        "/etc/systemd/system/zxcz-canary.service",
    ]))
    .unwrap();
    assert_eq!(
        opts.service_file,
        std::path::PathBuf::from("/etc/systemd/system/zxcz-canary.service")
    );
}

#[test]
fn server_status_url_defaults_from_env_and_maps_wildcards_to_loopback() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    for (listen, expected) in [
        ("127.0.0.1:9090", "http://127.0.0.1:9090"),
        ("0.0.0.0:9091", "http://127.0.0.1:9091"),
        ("[::1]:9092", "http://[::1]:9092"),
        ("[::]:9093", "http://[::1]:9093"),
    ] {
        std::fs::write(
            &env_file,
            format!("ZXCZ_ADDR={listen}\nZXCZ_TOKEN=hidden\n"),
        )
        .unwrap();
        let opts = parse_server_status(&args(&["--env-file", env_file.to_str().unwrap()])).unwrap();
        assert!(!opts.url_explicit);
        assert_eq!(
            crate::zxcz_cli::server::derive_server_status_url(&opts).unwrap(),
            expected
        );
    }
}

#[test]
fn server_status_explicit_url_wins_over_env_address() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    std::fs::write(&env_file, "ZXCZ_ADDR=not-a-socket\nZXCZ_TOKEN=hidden\n").unwrap();
    let opts = parse_server_status(&args(&[
        "--env-file",
        env_file.to_str().unwrap(),
        "--url",
        "http://127.0.0.1:9191",
    ]))
    .unwrap();
    assert!(opts.url_explicit);
    assert_eq!(
        crate::zxcz_cli::server::derive_server_status_url(&opts).unwrap(),
        "http://127.0.0.1:9191"
    );
}

#[tokio::test]
async fn server_status_parses_env_token_posts_and_does_not_print_token() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 16384];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        tx.send(request.clone()).unwrap();
        let body = r#"{"success":true,"output":{"service":"zxcz","auth_enabled":true,"configured_public_url":"https://example.test","tools":{"count":12},"runners":{"online_count":2}}}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    let token = "secret-status-token";
    std::fs::write(&env_file, format!("ZXCZ_TOKEN={}\n", token)).unwrap();
    let opts = parse_server_status(&args(&[
        "--url",
        &format!("http://{}", addr),
        "--no-system-proxy",
        "--env-file",
        env_file.to_str().unwrap(),
    ]))
    .unwrap();
    let output = run_server_status(opts).await.unwrap();
    handle.join().unwrap();
    let request = rx.recv().unwrap();
    assert!(request.starts_with("POST /api/runtime/status "));
    assert!(request
        .to_ascii_lowercase()
        .contains("authorization: bearer secret-status-token"));
    assert!(!output.contains(token));
    assert!(output.contains("Server: running"), "{output}");
    assert!(output.contains("Runners online: 2"), "{output}");
    assert!(output.contains("runner status"), "{output}");
    assert!(output.contains("HTTP reachable:        yes"));
    assert!(output.contains("auth_enabled:          true"));
    assert!(output.contains("configured_public_url: https://example.test"));
    assert!(output.contains("tools.count:           12"));
    assert!(output.contains("runners.online_count:   2"));
}

#[tokio::test]
async fn server_status_token_file_takes_priority_over_env_file() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 16384];
        let n = stream.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).to_string())
            .unwrap();
        let body = r#"{"success":true,"output":{"auth_enabled":true,"configured_public_url":null,"tools":{"count":0},"runners":{"online_count":0}}}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    let token_file = tmp.path().join("token");
    std::fs::write(&env_file, "ZXCZ_TOKEN=env-token\n").unwrap();
    std::fs::write(&token_file, "file-token\n").unwrap();
    let opts = parse_server_status(&args(&[
        "--url",
        &format!("http://{}", addr),
        "--no-system-proxy",
        "--env-file",
        env_file.to_str().unwrap(),
        "--token-file",
        token_file.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    let output = run_server_status(opts).await.unwrap();
    handle.join().unwrap();
    let request = rx.recv().unwrap();
    assert!(request
        .to_ascii_lowercase()
        .contains("authorization: bearer file-token"));
    assert!(!request
        .to_ascii_lowercase()
        .contains("authorization: bearer env-token"));
    assert!(!output.contains("file-token"));
    assert!(!output.contains("env-token"));
}

#[tokio::test]
async fn server_status_connection_failure_reports_unreachable_without_token() {
    let (addr, handle) = spawn_connection_drop_server();

    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    let token = "connection-failure-token";
    std::fs::write(&env_file, format!("ZXCZ_TOKEN={}\n", token)).unwrap();
    let opts = parse_server_status(&args(&[
        "--url",
        &format!("http://{}", addr),
        "--no-system-proxy",
        "--env-file",
        env_file.to_str().unwrap(),
    ]))
    .unwrap();
    let output = run_server_status(opts).await.unwrap();
    handle.join().unwrap();
    assert!(output.contains("HTTP reachable:        no"));
    assert!(output.contains("Server: unreachable"), "{output}");
    assert!(output.contains("zxcz server run --env-file"), "{output}");
    assert!(output.contains("HTTP error:"));
    assert!(!output.contains(token));
}

#[tokio::test]
async fn server_status_non_json_error_reports_status_and_content_type_only() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).unwrap();
        let body = "secret body should not be printed";
        write!(
            stream,
            "HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });
    let opts = parse_server_status(&args(&[
        "--url",
        &format!("http://{}", addr),
        "--no-system-proxy",
    ]))
    .unwrap();
    let output = run_server_status(opts).await.unwrap();
    handle.join().unwrap();
    assert!(output.contains("HTTP reachable:        no"));
    assert!(output.contains("HTTP status:           502"));
    assert!(output.contains("HTTP content-type:     text/html; charset=utf-8"));
    assert!(!output.contains("secret body"));
}

#[test]
fn env_merge_prefers_primary_from_env_file_over_legacy_process_env() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    std::fs::write(
        &env_file,
        "ZXCZ_ADDR=127.0.0.1:8181\nZXCZ_TOKEN=file-primary-token\n",
    )
    .unwrap();
    let opts = parse_server_status(&args(&["--env-file", env_file.to_str().unwrap()])).unwrap();

    // Process sets legacy ZXCZ_ADDR/ZXCZ_TOKEN; env file sets primary ZXCZ_ADDR/ZXCZ_TOKEN.
    // Primary key from env file must win over legacy process env, matching Server semantics.
    let lookup = |key: &str| {
        if key == zxcz_core::legacy_compat::LEGACY_ENV_ADDR {
            Some(std::ffi::OsString::from("127.0.0.1:9999"))
        } else if key == zxcz_core::legacy_compat::LEGACY_ENV_TOKEN {
            Some(std::ffi::OsString::from("env-legacy-token"))
        } else {
            None
        }
    };
    let url = crate::zxcz_cli::server::derive_server_status_url_with_env(&opts, lookup).unwrap();
    assert_eq!(url, "http://127.0.0.1:8181");
    let token = crate::zxcz_cli::server::resolve_status_token_with_env(&opts, lookup).unwrap();
    assert_eq!(token.as_deref(), Some("file-primary-token"));

    // Process sets primary ZXCZ_ADDR/ZXCZ_TOKEN: process env wins over env file for the same key.
    let lookup_primary = |key: &str| match key {
        "ZXCZ_ADDR" => Some(std::ffi::OsString::from("127.0.0.1:7777")),
        "ZXCZ_TOKEN" => Some(std::ffi::OsString::from("env-primary-token")),
        _ => None,
    };
    let url =
        crate::zxcz_cli::server::derive_server_status_url_with_env(&opts, lookup_primary).unwrap();
    assert_eq!(url, "http://127.0.0.1:7777");
    let token =
        crate::zxcz_cli::server::resolve_status_token_with_env(&opts, lookup_primary).unwrap();
    assert_eq!(token.as_deref(), Some("env-primary-token"));
}

#[test]
fn derive_local_server_url_falls_back_to_legacy_zxcz_addr_and_token() {
    let tmp = tempfile::tempdir().unwrap();
    let env_file = tmp.path().join("zxcz.env");
    std::fs::write(
        &env_file,
        "ZXCZ_ADDR=127.0.0.1:8282\nZXCZ_TOKEN=legacy-file-token\n",
    )
    .unwrap();
    let url =
        crate::zxcz_cli::server::derive_local_server_url_with_env(&env_file, |_| None).unwrap();
    assert_eq!(url, "http://127.0.0.1:8282");
    let token = crate::zxcz_cli::server::resolve_effective_env_value_with_env(
        Some(&env_file),
        "ZXCZ_TOKEN",
        "ZXCZ_TOKEN",
        |_| None,
    )
    .unwrap()
    .map(|(v, _)| v);
    assert_eq!(token.as_deref(), Some("legacy-file-token"));
}

#[test]
fn non_json_error_reports_status_and_content_type_only() {
    let body = "<html>".repeat(500);
    let msg = format_error_body(502, "text/html; charset=utf-8", &body);
    assert_eq!(
        msg,
        "request failed: HTTP 502 (content-type: text/html; charset=utf-8)"
    );
    assert!(!msg.contains("<html>"));
}

#[test]
fn token_not_printed_in_json_error() {
    // Simulate a server error body that echoes the token; the formatter
    // must surface the error text but must never have received the bearer
    // token to echo in the first place. We assert the helper does not add
    // any token of its own.
    let msg = format_error_body(500, "application/json", r#"{"error":"bad request"}"#);
    assert!(msg.contains("HTTP 500"));
    assert!(msg.contains("bad request"));
    assert!(!msg.contains("fake-secret"));
}

#[test]
fn server_status_env_file_falls_back_to_zxcz_then_zxcz_env_file() {
    let opts = parse_server_status_with_env(&[], |key| {
        if key == "ZXCZ_ENV_FILE" {
            Some(std::ffi::OsString::from("/etc/zxcz/custom.env"))
        } else if key == zxcz_core::legacy_compat::LEGACY_ENV_ENV_FILE {
            Some(std::ffi::OsString::from("/etc/zxcz/legacy.env"))
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(
        opts.env_file,
        Some(std::path::PathBuf::from("/etc/zxcz/custom.env"))
    );
    assert!(opts.env_file_explicit);

    let legacy_opts = parse_server_status_with_env(&[], |key| match key {
        "ZXCZ_ENV_FILE" => Some(std::ffi::OsString::from("/etc/zxcz/legacy.env")),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        legacy_opts.env_file,
        Some(std::path::PathBuf::from("/etc/zxcz/legacy.env"))
    );
    assert!(legacy_opts.env_file_explicit);
}

#[test]
fn server_status_env_file_rejects_blank_env_var_unless_cli_flag_given() {
    let err = parse_server_status_with_env(&[], |key| match key {
        "ZXCZ_ENV_FILE" => Some(std::ffi::OsString::from("   ")),
        _ => None,
    })
    .unwrap_err();
    assert!(err.contains("ZXCZ_ENV_FILE is set but empty"), "{err}");

    let legacy_err = parse_server_status_with_env(&[], |key| match key {
        "ZXCZ_ENV_FILE" => Some(std::ffi::OsString::from("")),
        _ => None,
    })
    .unwrap_err();
    assert!(
        legacy_err.contains("ZXCZ_ENV_FILE is set but empty"),
        "{legacy_err}"
    );

    let explicit = parse_server_status_with_env(
        &args(&["--env-file", "/tmp/explicit.env"]),
        |key| match key {
            "ZXCZ_ENV_FILE" => Some(std::ffi::OsString::from("   ")),
            _ => None,
        },
    )
    .unwrap();
    assert_eq!(
        explicit.env_file,
        Some(std::path::PathBuf::from("/tmp/explicit.env"))
    );
    assert!(explicit.env_file_explicit);
}

#[test]
fn server_status_default_env_search_prefers_cwd_zxcz_env_and_resolves_port() {
    let dir = tempfile::tempdir().unwrap();
    let cwd_env = dir.path().join("zxcz.env");
    std::fs::write(&cwd_env, "ZXCZ_ADDR=127.0.0.1:19876\nZXCZ_TOKEN=tok\n").unwrap();

    let opts = parse_server_status_with_env_and_cwd(&[], |_| None, dir.path()).unwrap();
    assert_eq!(opts.env_file, Some(cwd_env));
    assert!(!opts.env_file_explicit);
    let url = zxcz_cli::server::derive_server_status_url(&opts).unwrap();
    assert_eq!(url, "http://127.0.0.1:19876");
}

#[test]
fn server_status_default_env_search_merges_missing_keys_across_candidate_files() {
    let dir = tempfile::tempdir().unwrap();
    let cwd_dir = dir.path().join("cwd");
    let home_dir = dir.path().join("home");
    std::fs::create_dir_all(&cwd_dir).unwrap();
    std::fs::create_dir_all(home_dir.join(".zxcz-server")).unwrap();

    let cwd_env = cwd_dir.join("zxcz.env");
    let home_env = home_dir.join(".zxcz-server/zxcz.env");
    std::fs::write(&cwd_env, "ZXCZ_TOKEN=cwd-secret-token\n").unwrap();
    std::fs::write(
        &home_env,
        "ZXCZ_ADDR=127.0.0.1:19877\nZXCZ_TOKEN=home-token-should-lose\n",
    )
    .unwrap();

    let opts = parse_server_status_with_env_and_cwd(
        &[],
        |key| (key == "HOME").then(|| home_dir.as_os_str().to_os_string()),
        &cwd_dir,
    )
    .unwrap();
    assert_eq!(opts.env_file, Some(cwd_env));
    let token = zxcz_cli::server::resolve_status_token_with_env(&opts, |_| None).unwrap();
    assert_eq!(token.as_deref(), Some("cwd-secret-token"));
    let url = zxcz_cli::server::derive_server_status_url_with_env(&opts, |_| None).unwrap();
    assert_eq!(url, "http://127.0.0.1:19877");
}
