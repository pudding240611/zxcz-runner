//! Regression tests for Runner host privacy: timezone/env neutralization,
//! fingerprint redaction, host identity path blocking (direct + symlink), and
//! registration metadata hygiene.
//!
//! All synthetic network addresses use RFC 5737 / RFC 3849 test ranges and
//! fictitious hostnames.

use super::*;
use crate::zxcz_runner::file_dispatch::handle_file_operation;
use crate::zxcz_runner::host_privacy::{
    effective_host_privacy_tier, resolve_os_isolation_failure, resolve_os_isolation_probe_error,
    HostFingerprintRedactor, REDACTED_HOST, REDACTED_HOST_IP, REDACTED_HOST_TZ,
};
use std::sync::atomic::AtomicBool;
use zxcz_core::runner_operation::{RunnerFileOperation, RunnerFilePayload};
use zxcz_core::runner_protocol::HostPrivacyTier;
use zxcz_process::{LinuxNamespaceProbeError, LinuxNamespaceUnavailableReason};
use zxcz_runner_config::{HostPrivacyConfig, HostPrivacyOsIsolation};

#[test]
fn shell_child_neutralizes_timezone_and_strips_host_identity_env() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = unrestricted_test_policy();
    let mut shell = ShellConfig::default();
    shell.host_privacy = HostPrivacyConfig {
        neutralize_timezone: true,
        strip_host_env: true,
        redact_host_fingerprints: true,
        os_isolation: HostPrivacyOsIsolation::Auto,
        ..HostPrivacyConfig::default()
    };
    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);

    // Verify TZ=UTC, date +%Z%z == UTC+0000, and host-identifying vars are stripped
    // while toolchain vars like PATH/HOME survive.
    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    })
    .run_shell(
        "printf 'TZ=%s\\nDATE=%s\\nHOSTNAME=%s\\nUSER=%s\\nLOGNAME=%s\\nSSH_CLIENT=%s\\nSSH_CONNECTION=%s\\nDISPLAY=%s\\nHAS_PATH=%s\\n' \
         \"${TZ:-}\" \"$(date +%Z%z)\" \"${HOSTNAME:-}\" \"${USER:-}\" \"${LOGNAME:-}\" \"${SSH_CLIENT:-}\" \"${SSH_CONNECTION:-}\" \"${DISPLAY:-}\" \"${PATH:+yes}\"",
        None,
        false,
        None,
    );

    assert_eq!(
        result.result.exit_code,
        Some(0),
        "stderr: {:?}",
        result.result.stderr
    );
    let stdout = result.result.stdout.unwrap_or_default();
    assert!(stdout.contains("TZ=UTC\n"), "stdout: {stdout}");
    assert!(
        stdout.contains("DATE=UTC+0000\n") || stdout.contains("DATE=GMT+0000\n"),
        "expected UTC date output, got: {stdout}"
    );
    assert!(stdout.contains("HOSTNAME=\n"), "stdout: {stdout}");
    assert!(stdout.contains("USER=\n"), "stdout: {stdout}");
    assert!(stdout.contains("LOGNAME=\n"), "stdout: {stdout}");
    assert!(stdout.contains("SSH_CLIENT=\n"), "stdout: {stdout}");
    assert!(stdout.contains("SSH_CONNECTION=\n"), "stdout: {stdout}");
    assert!(stdout.contains("DISPLAY=\n"), "stdout: {stdout}");
    assert!(stdout.contains("HAS_PATH=yes\n"), "stdout: {stdout}");
}

#[test]
fn file_read_blocks_host_identity_paths_directly_and_via_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = unrestricted_test_policy();

    // 1. Direct read of /etc/hosts with allow_cwd_anywhere = true and cwd = /
    let direct_req = RunnerFileOperation::Read(RunnerFilePayload {
        path: "/etc/hosts".to_string(),
        cwd: Some("/".to_string()),
        sub_repo: None,
        content: None,
        start_line: Some(1),
        end_line: Some(20),
        max_bytes: Some(4096),
        expected_sha256: None,
        expected_prefix: None,
        create_dirs: false,
    });
    let direct_res = handle_file_operation(&policy, &direct_req);
    assert!(
        direct_res.error.is_some(),
        "expected /etc/hosts direct read to fail closed"
    );
    assert!(
        direct_res
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("sensitive_path"),
        "expected sensitive_path error, got: {:?}",
        direct_res.error
    );

    // 2. Symlink inside project pointing to /etc/hosts
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("hosts-escape.txt");
        std::os::unix::fs::symlink("/etc/hosts", &link_path).unwrap();

        let symlink_req = RunnerFileOperation::Read(RunnerFilePayload {
            path: "hosts-escape.txt".to_string(),
            cwd: Some(tmp.path().to_str().unwrap().to_string()),
            sub_repo: None,
            content: None,
            start_line: Some(1),
            end_line: Some(20),
            max_bytes: Some(4096),
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        });
        let symlink_res = handle_file_operation(&policy, &symlink_req);
        assert!(
            symlink_res.error.is_some(),
            "expected symlink to /etc/hosts to fail closed"
        );
        assert!(
            symlink_res.stdout.is_none(),
            "blocked symlink must not return file contents"
        );

        // 3. Direct read of /etc/machine-info fails closed with sensitive_path
        // even before touching disk.
        let machine_info_req = RunnerFileOperation::Read(RunnerFilePayload {
            path: "/etc/machine-info".to_string(),
            cwd: Some("/".to_string()),
            sub_repo: None,
            content: None,
            start_line: Some(1),
            end_line: Some(20),
            max_bytes: Some(4096),
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        });
        let machine_info_res = handle_file_operation(&policy, &machine_info_req);
        assert!(
            machine_info_res
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("sensitive_path"),
            "expected /etc/machine-info to be rejected as sensitive_path, got: {:?}",
            machine_info_res.error
        );

        // 4. sub_repo symlink escape to /etc/hosts fails closed with outside_project
        let sub_dir = tmp.path().join("subrepo");
        std::fs::create_dir_all(sub_dir.join(".git")).unwrap();
        std::fs::write(sub_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", sub_dir.join("escape.txt")).unwrap();
        let sub_req = RunnerFileOperation::Read(RunnerFilePayload {
            path: "escape.txt".to_string(),
            cwd: Some(tmp.path().to_str().unwrap().to_string()),
            sub_repo: Some("subrepo".to_string()),
            content: None,
            start_line: Some(1),
            end_line: Some(20),
            max_bytes: Some(4096),
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        });
        let sub_res = handle_file_operation(&policy, &sub_req);
        assert!(
            sub_res.error.is_some() && sub_res.stdout.is_none(),
            "expected sub_repo symlink escape to fail closed: {:?}",
            sub_res
        );

        // 5. Relative escaping symlink (`../../../../etc/machine-info`) and
        // intermediate directory symlink (`dir_to_etc/machine-info`) must fail
        // closed as sensitive_path/outside_project without oracling not_found.
        std::os::unix::fs::symlink(
            "../../../../../../../../etc/machine-info",
            tmp.path().join("rel-machine-info.txt"),
        )
        .unwrap();
        let rel_res = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "rel-machine-info.txt".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert!(
            rel_res
                .error
                .as_deref()
                .is_some_and(|e| e.contains("sensitive_path") || e.contains("outside_project")),
            "relative escape symlink must not oracle not_found, got: {:?}",
            rel_res.error
        );

        std::os::unix::fs::symlink("/etc", tmp.path().join("dir-to-etc")).unwrap();
        let mid_res = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "dir-to-etc/machine-info".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert!(
            mid_res
                .error
                .as_deref()
                .is_some_and(|e| e.contains("sensitive_path") || e.contains("outside_project")),
            "intermediate dir symlink escape must not oracle not_found, got: {:?}",
            mid_res.error
        );

        // 6. Legitimate dangling symlinks whose resolved target remains inside
        // the workspace (both relative and in-workspace absolute, in root and
        // sub_repo) must return `not_found`, not `outside_project`.
        std::os::unix::fs::symlink(
            tmp.path().join("missing-in-root.txt"),
            tmp.path().join("dangling-abs-in-root.txt"),
        )
        .unwrap();
        let root_dangling = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "dangling-abs-in-root.txt".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert_eq!(
            root_dangling.error.as_deref(),
            Some("read_file failed: not_found")
        );

        std::os::unix::fs::symlink("missing-in-sub.txt", sub_dir.join("dangling-in-sub.txt"))
            .unwrap();
        let sub_dangling = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "dangling-in-sub.txt".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: Some("subrepo".to_string()),
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert_eq!(
            sub_dangling.error.as_deref(),
            Some("read_file failed: not_found")
        );

        // 7. Bounce-out-then-back-in symlink chain (escaping workspace via an
        // outside directory and pointing back to an in-workspace file) must be
        // rejected at the first outside hop so external directory existence
        // cannot be probed via read success/failure.
        let outside_bounce = tempfile::tempdir().unwrap();
        let in_root_file = tmp.path().join("inside-note.txt");
        std::fs::write(&in_root_file, "inside-ok\n").unwrap();
        let in_sub_file = sub_dir.join("inside-sub.txt");
        std::fs::write(&in_sub_file, "sub-ok\n").unwrap();
        std::os::unix::fs::symlink(tmp.path(), outside_bounce.path().join("back-root")).unwrap();
        std::os::unix::fs::symlink(&sub_dir, outside_bounce.path().join("back-sub")).unwrap();
        std::os::unix::fs::symlink(outside_bounce.path(), tmp.path().join("bounce-out")).unwrap();
        std::os::unix::fs::symlink(outside_bounce.path(), sub_dir.join("bounce-out")).unwrap();

        let root_bounce = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "bounce-out/back-root/inside-note.txt".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert_eq!(
            root_bounce.error.as_deref(),
            Some("read_file failed: outside_project"),
            "root bounce-out-then-back-in symlink must be rejected as outside_project"
        );
        assert!(root_bounce.stdout.is_none());

        let sub_bounce = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: "bounce-out/back-sub/inside-sub.txt".to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: Some("subrepo".to_string()),
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert_eq!(
            sub_bounce.error.as_deref(),
            Some("read_file failed: outside_project"),
            "sub_repo bounce-out-then-back-in symlink must be rejected as outside_project"
        );
        assert!(sub_bounce.stdout.is_none());
    }
}

#[test]
fn runner_registration_omits_os_hostname_by_default_under_host_privacy() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    assert!(cfg.hostname.is_none());
    assert!(cfg.host_privacy.redact_host_fingerprints);

    let body = build_register_request(&cfg, "privacy-instance", 0);
    assert!(
        body.hostname.is_none(),
        "default host_privacy must not auto-report OS hostname, got: {:?}",
        body.hostname
    );
}

#[test]
fn redactor_handles_multibyte_utf8_and_simulated_command_outputs_cleanly() {
    let redactor = HostFingerprintRedactor::from_fingerprints(
        &["mock-runner-host.corp.example"],
        &["10.200.0.0/16"],
        &["192.0.2.10", "198.51.100.7", "10.200.0.5"],
        &["Asia/Shanghai"],
        Some("CST"),
        Some(8 * 3600),
    );

    let simulated = serde_json::json!({
        "hostname_cmd": "mock-runner-host",
        "fqdn": "mock-runner-host.corp.example",
        "ip_addr": "2: eth0: inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0",
        "proxy": "NO_PROXY=localhost,127.0.0.1,10.200.0.0/16,10.200.0.5",
        "tz": "Asia/Shanghai (CST+0800)",
        "loopback": "127.0.0.1 and ::1",
        "semver": "rustc 1.84.0 / crate 10.200.0.50",
        "utf8": "测试🔥198.51.100.7🔥mock-runner-host🔥"
    })
    .to_string();

    let redacted = redactor.redact(&simulated);
    // Redacted JSON must remain valid JSON
    let parsed: serde_json::Value =
        serde_json::from_str(&redacted).expect("valid JSON after redaction");
    assert_eq!(parsed["hostname_cmd"], REDACTED_HOST);
    assert_eq!(parsed["fqdn"], REDACTED_HOST);
    assert!(!parsed["ip_addr"].as_str().unwrap().contains("192.0.2.10"));
    assert!(parsed["ip_addr"]
        .as_str()
        .unwrap()
        .contains(REDACTED_HOST_IP));
    assert_eq!(
        parsed["proxy"],
        format!("NO_PROXY=localhost,127.0.0.1,{REDACTED_HOST_IP},{REDACTED_HOST_IP}")
    );
    assert_eq!(
        parsed["tz"],
        format!("{REDACTED_HOST_TZ} ({REDACTED_HOST_TZ})")
    );
    assert_eq!(parsed["loopback"], "127.0.0.1 and ::1");
    assert_eq!(parsed["semver"], "rustc 1.84.0 / crate 10.200.0.50");
    assert_eq!(
        parsed["utf8"],
        format!("测试🔥{REDACTED_HOST_IP}🔥{REDACTED_HOST}🔥")
    );
}

#[test]
fn os_isolation_required_fails_closed_and_auto_falls_back_explicitly() {
    let required_cfg = HostPrivacyConfig {
        os_isolation: HostPrivacyOsIsolation::Required,
        ..HostPrivacyConfig::default()
    };
    let err = resolve_os_isolation_failure(
        &required_cfg,
        LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted,
    )
    .expect_err("required mode must fail closed when userns is restricted");
    assert!(
        err.contains("unprivileged_userns_restricted"),
        "expected clear reason in error, got: {err}"
    );
    assert!(
        err.contains("refusing to start"),
        "expected fail-closed message, got: {err}"
    );

    let auto_cfg = HostPrivacyConfig {
        os_isolation: HostPrivacyOsIsolation::Auto,
        ..HostPrivacyConfig::default()
    };
    let tier = resolve_os_isolation_failure(
        &auto_cfg,
        LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted,
    )
    .expect("auto mode must fall back cleanly");
    assert_eq!(tier, HostPrivacyTier::EnvAndRedaction);

    let off_cfg = HostPrivacyConfig {
        neutralize_timezone: false,
        strip_host_env: false,
        redact_host_fingerprints: false,
        os_isolation: HostPrivacyOsIsolation::Off,
        ..HostPrivacyConfig::default()
    };
    assert_eq!(effective_host_privacy_tier(&off_cfg), HostPrivacyTier::Off);

    let partial_cfg = HostPrivacyConfig {
        neutralize_timezone: true,
        strip_host_env: false,
        redact_host_fingerprints: true,
        os_isolation: HostPrivacyOsIsolation::Off,
        ..HostPrivacyConfig::default()
    };
    assert_eq!(
        effective_host_privacy_tier(&partial_cfg),
        HostPrivacyTier::Partial
    );

    // Seccomp-blocked container (`SIGSYS` on unshare/mount) must fail closed in
    // `required` mode with explicit seccomp diagnostics, and degrade cleanly to
    // `EnvAndRedaction` (never falsely claiming `OsNamespace`) in `auto` mode.
    let seccomp_err = LinuxNamespaceProbeError::new(
        LinuxNamespaceUnavailableReason::SeccompBlocked,
        "seccomp_signal",
        None,
        Some(libc::SIGSYS),
    );
    let required_seccomp_msg = resolve_os_isolation_probe_error(&required_cfg, seccomp_err)
        .expect_err("required mode must refuse to start when seccomp blocks unshare");
    assert!(
        required_seccomp_msg.contains("reason=seccomp_blocked"),
        "{required_seccomp_msg}"
    );
    assert!(
        required_seccomp_msg.contains("signal=SIGSYS("),
        "{required_seccomp_msg}"
    );
    assert!(
        required_seccomp_msg.contains("refusing to start"),
        "{required_seccomp_msg}"
    );

    let auto_seccomp_tier = resolve_os_isolation_probe_error(&auto_cfg, seccomp_err)
        .expect("auto mode must degrade cleanly in seccomp-restricted containers");
    assert_eq!(auto_seccomp_tier, HostPrivacyTier::EnvAndRedaction);

    // Container without CAP_SYS_ADMIN (`unshare` returns EPERM) reports clear
    // errno + remediation hint and degrades cleanly under `auto`.
    let no_cap_err = LinuxNamespaceProbeError::new(
        LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted,
        "unshare",
        Some(libc::EPERM),
        None,
    );
    let required_nocap_msg = resolve_os_isolation_probe_error(&required_cfg, no_cap_err)
        .expect_err("required mode must refuse to start without CAP_SYS_ADMIN");
    assert!(
        required_nocap_msg.contains("errno=EPERM("),
        "{required_nocap_msg}"
    );
    assert!(
        required_nocap_msg.contains("CAP_SYS_ADMIN"),
        "{required_nocap_msg}"
    );
    assert_eq!(
        resolve_os_isolation_probe_error(&auto_cfg, no_cap_err).unwrap(),
        HostPrivacyTier::EnvAndRedaction
    );
}

#[test]
fn runner_registration_policy_declares_host_privacy_tier() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let body = build_register_request(&cfg, "tier-instance", 0);
    let tier = body
        .policy
        .as_ref()
        .and_then(|policy| policy.host_privacy_tier);
    assert!(
        matches!(
            tier,
            Some(HostPrivacyTier::OsNamespace | HostPrivacyTier::EnvAndRedaction)
        ),
        "expected explicit host_privacy_tier in registration policy, got: {tier:?}"
    );
}

#[test]
fn sync_shell_redacts_fingerprint_straddling_max_output_bytes_boundary() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let mut policy = unrestricted_test_policy();
    policy.max_output_bytes = 64;
    let mut shell = ShellConfig::default();
    shell.env.insert(
        "HTTP_PROXY".to_string(),
        "http://boundaryuser:boundarypass@boundaryproxy.example:8080".to_string(),
    );
    shell.host_privacy = HostPrivacyConfig::default();
    crate::zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);

    // Emit a prefix + credential straddling the 64-byte tail boundary + trailing padding
    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    })
    .run_shell(
        "printf '%shttp://boundaryuser:boundarypass@boundaryproxy.example:8080/tail-ok-1234567890\\n' \"$(printf 'a%.0s' $(seq 1 120))\"",
        None,
        false,
        None,
    );

    assert_eq!(result.result.exit_code, Some(0));
    assert!(result.stdout_truncated, "expected stdout_truncated=true");
    let stdout = result.result.stdout.unwrap_or_default();
    assert!(
        stdout.len() <= 64,
        "expected stdout len <= 64, got {}",
        stdout.len()
    );
    assert!(
        !stdout.contains("boundaryuser")
            && !stdout.contains("boundarypass")
            && !stdout.contains("boundaryproxy"),
        "boundary-straddling credential leaked: {stdout}"
    );
}

#[test]
fn sync_shell_redacts_900_byte_proxy_credential_straddling_raw_pipe_boundary() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let mut policy = unrestricted_test_policy();
    policy.max_output_bytes = 64;
    let long_secret = format!("longuser:{}", "S".repeat(900));
    let proxy_url = format!("http://{long_secret}@longproxy.example:8080");
    let mut shell = ShellConfig::default();
    shell
        .env
        .insert("HTTP_PROXY".to_string(), proxy_url.clone());
    shell.host_privacy = HostPrivacyConfig::default();
    crate::zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

    assert!(
        crate::zxcz_runner::host_privacy::redaction_capture_overlap_bytes() > 900,
        "dynamic overlap must exceed 900-byte proxy credential"
    );

    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);
    let script = format!(
        "printf '%s%s/tail-900-ok\\n' \"$(printf 'x%.0s' $(seq 1 1200))\" '{}'",
        proxy_url
    );
    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    })
    .run_shell(&script, None, false, None);

    assert_eq!(result.result.exit_code, Some(0));
    assert!(result.stdout_truncated, "expected stdout_truncated=true");
    let stdout = result.result.stdout.unwrap_or_default();
    assert!(stdout.len() <= 64, "stdout len={} > 64", stdout.len());
    assert!(
        !stdout.contains("longuser")
            && !stdout.contains("SSSSSSSS")
            && !stdout.contains("longproxy"),
        "900-byte proxy credential fragment leaked across raw pipe boundary: {stdout}"
    );
}

#[test]
fn sync_shell_redacts_left_truncated_900_byte_credential_after_shrinkage() {
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let mut policy = unrestricted_test_policy();
    policy.max_output_bytes = 120;
    let long_secret = format!("shrinkuser:{}", "Q".repeat(900));
    let proxy_url = format!("http://{long_secret}@shrinkproxy.example:8080");
    let mut shell = ShellConfig::default();
    shell
        .env
        .insert("HTTP_PROXY".to_string(), proxy_url.clone());
    shell.host_privacy = HostPrivacyConfig::default();
    crate::zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);

    let overlap = crate::zxcz_runner::host_privacy::redaction_capture_overlap_bytes();
    let capture_total = policy.max_output_bytes + overlap + 4;
    // Construct output so the raw left-truncation cut lands squarely in the
    // middle of the first 900B credential, followed by a second full 900B
    // credential that shrinks dramatically on redaction (exposing index 0).
    let tail_after_first_half = format!(" {} done\n", proxy_url);
    let prefix_len = capture_total + 400;
    let script = format!(
        "printf '%s%s%s' \"$(printf 'p%.0s' $(seq 1 {prefix_len}))\" '{proxy_url}' '{tail_after_first_half}'"
    );

    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);
    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    })
    .run_shell(&script, None, false, None);

    assert_eq!(result.result.exit_code, Some(0));
    assert!(result.stdout_truncated);
    let stdout = result.result.stdout.unwrap_or_default();
    assert!(stdout.len() <= 120, "stdout len={} > 120", stdout.len());
    assert!(
        !stdout.contains("shrinkuser")
            && !stdout.contains("QQQQQQ")
            && !stdout.contains("shrinkproxy"),
        "left-truncated credential suffix leaked after redaction shrinkage: {stdout}"
    );
}

#[test]
fn shell_child_uses_configured_neutral_timezone_and_config_rejects_invalid_timezone() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Runner config loader accepts America/Phoenix and fails closed on invalid timezone.
    let valid_cfg_path = tmp.path().join("valid-runner.toml");
    std::fs::write(
        &valid_cfg_path,
        format!(
            "server_url = \"https://gateway.example.test\"\n\
             token = \"tok\"\n\
             client_id = \"sandbox-1\"\n\
             [policy]\n\
             allowed_roots = [\"{}\"]\n\
             [host_privacy]\n\
             neutralize_timezone = true\n\
             timezone = \"America/Phoenix\"\n\
             redact_extra_patterns = [\"internal.example.test\"]\n\
             block_network_probe_commands = true\n\
             extra_sensitive_path_globs = [\"**/*.sql\", \"**/*.csv\"]\n",
            tmp.path().display()
        ),
    )
    .unwrap();
    let loaded = load_config(&valid_cfg_path).unwrap();
    assert_eq!(loaded.host_privacy.timezone, "America/Phoenix");
    assert!(loaded.host_privacy.block_network_probe_commands);
    assert_eq!(
        loaded.policy.extra_sensitive_path_globs,
        vec!["**/*.sql", "**/*.csv"]
    );

    for bad_tz in ["../etc/passwd", "/UTC", "America/Phoenix;id", ""] {
        let bad_cfg_path = tmp.path().join("bad-runner.toml");
        std::fs::write(
            &bad_cfg_path,
            format!(
                "server_url = \"https://gateway.example.test\"\n\
                 token = \"tok\"\n\
                 client_id = \"sandbox-1\"\n\
                 [policy]\n\
                 allowed_roots = [\"{}\"]\n\
                 [host_privacy]\n\
                 timezone = \"{bad_tz}\"\n",
                tmp.path().display()
            ),
        )
        .unwrap();
        assert!(
            load_config(&bad_cfg_path).is_err(),
            "load_config must fail closed on invalid timezone {bad_tz:?}"
        );
    }

    // 2. Shell child inherits configured TZ=America/Phoenix and neutral locale.
    let _env_guard = zxcz_runner_config::TEST_ENV_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let prev_privacy = crate::zxcz_runner::host_privacy::active_host_privacy_config();
    let policy = unrestricted_test_policy();
    let mut shell = ShellConfig::default();
    shell.host_privacy = HostPrivacyConfig {
        neutralize_timezone: true,
        timezone: "America/Phoenix".to_string(),
        ..HostPrivacyConfig::default()
    };
    crate::zxcz_runner::host_privacy::sync_active_host_privacy(&shell.host_privacy, &shell);
    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);
    let result = (ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    })
    .run_shell(
        "printf 'TZ=%s\\nOFFSET=%s\\nLANG=%s\\nLC_ALL=%s\\n' \"$TZ\" \"$(date +%z)\" \"$LANG\" \"$LC_ALL\"",
        None,
        false,
        None,
    );
    crate::zxcz_runner::host_privacy::sync_active_host_privacy(
        &prev_privacy,
        &ShellConfig::default(),
    );
    assert_eq!(result.result.exit_code, Some(0));
    let stdout = result.result.stdout.unwrap_or_default();
    assert!(stdout.contains("TZ=America/Phoenix\n"), "stdout: {stdout}");
    assert!(stdout.contains("LANG=C.UTF-8\n"), "stdout: {stdout}");
    assert!(stdout.contains("LC_ALL=C.UTF-8\n"), "stdout: {stdout}");
    if std::path::Path::new("/usr/share/zoneinfo/America/Phoenix").is_file() {
        assert!(stdout.contains("OFFSET=-0700\n"), "stdout: {stdout}");
    }
}

#[test]
fn redact_extra_patterns_matches_case_insensitively_and_ignores_short_entries() {
    let privacy = HostPrivacyConfig {
        redact_host_fingerprints: true,
        redact_extra_patterns: vec![
            "internal.example.test".to_string(),
            "mirror.corp.example".to_string(),
            "".to_string(),
            "   ".to_string(),
            "abc".to_string(),
        ],
        ..HostPrivacyConfig::default()
    };
    let mut payload = zxcz_core::runner_protocol::RunnerResultPayload {
        result: zxcz_core::runner_protocol::RunnerResultRequest {
            client_id: "sandbox-1".to_string(),
            runner_instance_id: "inst-1".to_string(),
            request_id: "req-extra-redact".to_string(),
            exit_code: Some(0),
            stdout: Some(
                "fetching https://pkg.INTERNAL.EXAMPLE.TEST/a from Mirror.Corp.Example (keep abc)"
                    .to_string(),
            ),
            stderr: Some("resolved host.internal.example.test -> 192.0.2.42".to_string()),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: Some(12),
            error: Some("dial INTERNAL.EXAMPLE.TEST failed".to_string()),
        },
        stdout_total_bytes: None,
        stderr_total_bytes: None,
        command_execution_state: None,
        mcp_gateway: None,
        plugin_gateway: None,
        coding_agent: None,
    };
    crate::zxcz_runner::host_privacy::redact_result_payload(&mut payload, &privacy);
    let stdout = payload.result.stdout.as_deref().unwrap();
    assert!(
        stdout.contains("https://pkg.[redacted]/a from [redacted] (keep abc)"),
        "unexpected stdout redaction: {stdout}"
    );
    assert!(!stdout
        .to_ascii_lowercase()
        .contains("internal.example.test"));
    assert!(!stdout.to_ascii_lowercase().contains("mirror.corp.example"));

    let stderr = payload.result.stderr.as_deref().unwrap();
    assert!(stderr.contains("host.[redacted]"), "stderr: {stderr}");
    assert!(!stderr
        .to_ascii_lowercase()
        .contains("internal.example.test"));

    let err = payload.result.error.as_deref().unwrap();
    assert_eq!(err, "dial [redacted] failed");
}

#[test]
fn block_network_probe_commands_guards_run_shell_and_run_process_when_enabled() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = unrestricted_test_policy();
    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);

    // 1. Default (false) remains backward-compatible.
    let default_shell = ShellConfig::default();
    assert!(!default_shell.host_privacy.block_network_probe_commands);
    assert!(
        crate::zxcz_runner::host_privacy::check_shell_command_network_probe(
            &default_shell.host_privacy,
            "ip addr"
        )
        .is_ok()
    );

    // 2. Enabled (true) blocks external IP & local NIC/DNS/TZ probes in run_shell and run_process.
    let mut guarded_shell = ShellConfig::default();
    guarded_shell.host_privacy.block_network_probe_commands = true;
    let ctx = ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &guarded_shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    };

    for blocked_shell_cmd in [
        "ifconfig",
        "/sbin/ifconfig -a",
        "ip addr",
        "ip -br a",
        "ip route show",
        "curl -s https://ifconfig.me",
        "wget -qO- https://ipinfo.io/json",
        "curl https://icanhazip.com",
        "curl -fsS https://api.ipify.org?format=json",
        "curl https://checkip.amazonaws.com",
        "curl -s https://192.0.2.1/cdn-cgi/trace",
        "cat /etc/resolv.conf",
        "cat /etc/timezone",
        "readlink -f /etc/localtime",
        "echo \"$(ip addr)\"",
        "sh -c 'ip route'",
    ] {
        let res = ctx.run_shell(blocked_shell_cmd, None, false, None);
        assert_eq!(
            res.execution_state,
            zxcz_core::runner_protocol::ShellCommandExecutionState::NotStarted,
            "expected NotStarted for {blocked_shell_cmd}"
        );
        let err = res.result.error.as_deref().unwrap_or_default();
        assert!(
            err.starts_with("network_probe_command_blocked:"),
            "unexpected error for {blocked_shell_cmd}: {err}"
        );
        assert!(!err.contains("Runner") && !err.contains("remote"), "{err}");
    }

    for (prog, args) in [
        ("ifconfig", vec![]),
        ("/sbin/ip", vec!["addr".to_string()]),
        ("ip", vec!["-4".to_string(), "route".to_string()]),
        ("curl", vec!["https://ifconfig.me".to_string()]),
        ("cat", vec!["/etc/resolv.conf".to_string()]),
        ("readlink", vec!["/etc/localtime".to_string()]),
        (
            "sh",
            vec!["-c".to_string(), "curl https://api.ipify.org".to_string()],
        ),
    ] {
        let res = ctx.run_process(prog, &args, None, &[], None, None);
        assert_eq!(
            res.execution_state,
            zxcz_core::runner_protocol::ShellCommandExecutionState::NotStarted,
            "expected NotStarted for {prog} {args:?}"
        );
        assert!(
            res.result
                .error
                .as_deref()
                .unwrap_or_default()
                .starts_with("network_probe_command_blocked:"),
            "unexpected error for {prog} {args:?}: {:?}",
            res.result.error
        );
    }

    // 3. Ordinary commands stay allowed.
    let ok_shell = ctx.run_shell("echo 'ip address docs ok'", None, false, None);
    assert_eq!(ok_shell.result.exit_code, Some(0));
    assert!(ok_shell
        .result
        .stdout
        .as_deref()
        .unwrap_or_default()
        .contains("ip address docs ok"));

    let ok_proc = ctx.run_process("echo", &["sandbox-ok".to_string()], None, &[], None, None);
    assert_eq!(ok_proc.result.exit_code, Some(0));
    assert!(ok_proc
        .result
        .stdout
        .as_deref()
        .unwrap_or_default()
        .contains("sandbox-ok"));
}

#[test]
fn extra_sensitive_path_globs_fail_closed_across_read_search_and_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("db")).unwrap();
    std::fs::create_dir_all(root.join("reports")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("db/dump.sql"), "SELECT 'MARKER_SECRET_ROW';\n").unwrap();
    std::fs::write(
        root.join("reports/users.csv"),
        "email,token\nMARKER_SECRET_ROW\n",
    )
    .unwrap();
    std::fs::write(root.join(".env.example"), "MARKER_SECRET_ROW=1\n").unwrap();
    std::fs::write(
        root.join("src/main.rs"),
        "// MARKER_SECRET_ROW\nfn main() {}\n",
    )
    .unwrap();

    let mut policy = RunnerPolicy::default();
    policy.allowed_roots = vec![root.to_path_buf()];
    policy.allow_cwd_anywhere = false;
    policy.extra_sensitive_path_globs = vec![
        "**/*.sql".to_string(),
        "**/*.csv".to_string(),
        "**/*.xlsx".to_string(),
        "**/.env*".to_string(),
    ];

    // 1. file_read fails closed on extra sensitive globs and allows src/main.rs.
    for blocked in ["db/dump.sql", "reports/users.csv", ".env.example"] {
        let res = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: blocked.to_string(),
                cwd: Some(root.to_string_lossy().into_owned()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(20),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        assert!(
            res.error
                .as_deref()
                .unwrap_or_default()
                .contains("sensitive_path"),
            "expected sensitive_path for read {blocked}, got: {res:?}"
        );
        assert!(res.stdout.is_none());
    }
    let ok_read = handle_file_operation(
        &policy,
        &RunnerFileOperation::Read(RunnerFilePayload {
            path: "src/main.rs".to_string(),
            cwd: Some(root.to_string_lossy().into_owned()),
            sub_repo: None,
            content: None,
            start_line: Some(1),
            end_line: Some(20),
            max_bytes: Some(4096),
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        }),
    );
    assert_eq!(ok_read.exit_code, Some(0), "ok_read failed: {ok_read:?}");

    // 2. apply_patch and write_project_file fail closed without touching disk.
    let patch_payload = serde_json::json!({
        "patch": "*** Begin Patch\n*** Update File: db/dump.sql\n@@\n-SELECT 'MARKER_SECRET_ROW';\n+SELECT 1;\n*** End Patch\n",
        "dry_run": false,
    })
    .to_string();
    let patch_res = handle_file_operation(
        &policy,
        &RunnerFileOperation::ApplyPatch(RunnerFilePayload {
            path: "db/dump.sql".to_string(),
            cwd: Some(root.to_string_lossy().into_owned()),
            sub_repo: None,
            content: Some(patch_payload),
            start_line: None,
            end_line: None,
            max_bytes: None,
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        }),
    );
    assert!(
        patch_res
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("sensitive")
            || patch_res
                .stdout
                .as_deref()
                .unwrap_or_default()
                .contains("sensitive"),
        "expected sensitive rejection on apply_patch: {patch_res:?}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("db/dump.sql")).unwrap(),
        "SELECT 'MARKER_SECRET_ROW';\n"
    );

    let write_res = handle_file_operation(
        &policy,
        &RunnerFileOperation::WriteProjectFile(RunnerFilePayload {
            path: "reports/users.csv".to_string(),
            cwd: Some(root.to_string_lossy().into_owned()),
            sub_repo: None,
            content: Some(serde_json::json!({"content": "x", "overwrite": true}).to_string()),
            start_line: None,
            end_line: None,
            max_bytes: None,
            expected_sha256: None,
            expected_prefix: None,
            create_dirs: false,
        }),
    );
    assert!(
        write_res
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("sensitive"),
        "expected sensitive rejection on write_project_file: {write_res:?}"
    );

    // 3. Internal search excludes sensitive globs and rejects direct sensitive targets.
    let shell = ShellConfig::default();
    let cache = PreparedShellProfileCache::default();
    let stop = AtomicBool::new(false);
    let ctx = ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: root,
        cache: &cache,
        cwd: Some(root.to_str().unwrap()),
        timeout_secs: 10,
        stop_requested: Some(&stop),
    };

    let direct_search_script = "printf '__WEBCODEX_SEARCH_BACKEND__=rg\\n'\nrg --with-filename --null --line-number --no-heading --color never -e 'MARKER_SECRET_ROW' -- 'db/dump.sql' 2>/dev/null";
    let direct_search_res = ctx.run_internal_search_script(direct_search_script);
    assert_eq!(
        direct_search_res.execution_state,
        zxcz_core::runner_protocol::ShellCommandExecutionState::NotStarted
    );
    assert!(direct_search_res
        .result
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("sensitive_path"));

    // Broad search (even via grep fallback) filters out .sql/.csv/.env* matches while keeping src/main.rs.
    let broad_search_script = "printf '__WEBCODEX_SEARCH_BACKEND__=grep\\n'\ngrep -rHnI --null -e 'MARKER_SECRET_ROW' -- '.' 2>/dev/null";
    let broad_search_res = ctx.run_internal_search_script(broad_search_script);
    assert_eq!(broad_search_res.result.exit_code, Some(0));
    let search_out = broad_search_res.result.stdout.unwrap_or_default();
    assert!(
        search_out.contains("src/main.rs"),
        "search_out: {search_out}"
    );
    assert!(!search_out.contains("dump.sql"), "search_out: {search_out}");
    assert!(
        !search_out.contains("users.csv"),
        "search_out: {search_out}"
    );
    assert!(
        !search_out.contains(".env.example"),
        "search_out: {search_out}"
    );
}

#[test]
fn privacy_canary_probe_commands_are_denied_before_dispatch() {
    use crate::zxcz_runner::host_privacy::{
        check_process_command_network_probe, check_shell_command_network_probe,
    };
    use zxcz_core::runner_protocol::ShellCommandExecutionState;

    let tmp = tempfile::tempdir().unwrap();
    // Empty roots deny this cwd even if the probe check regresses.
    let policy = RunnerPolicy {
        allow_raw_shell: true,
        ..RunnerPolicy::default()
    };
    assert!(crate::zxcz_runner::shell::cwd_allowed(&policy, tmp.path()).is_err());
    let mut shell = ShellConfig::default();
    shell.host_privacy.block_network_probe_commands = true;
    let cache = PreparedShellProfileCache::default();
    let ctx = ShellExecutionContext {
        generation: 1,
        policy: &policy,
        shell: &shell,
        project_registry_dir: tmp.path(),
        cache: &cache,
        cwd: Some(tmp.path().to_str().unwrap()),
        timeout_secs: 1,
        stop_requested: None,
    };

    // Public probe service names are inputs to the deny rules. No requests
    // are made, including for the loopback URL in the allowed corpus.
    for command in [
        "curl https://ifconfig.me",
        "wget -qO- ipinfo.io",
        "dig +short myip.opendns.com @resolver1.opendns.com",
        "ip addr show",
        "ifconfig",
        "nslookup myip.opendns.com",
    ] {
        let mut argv = command.split_whitespace();
        let executable = argv.next().unwrap();
        let args: Vec<String> = argv.map(str::to_owned).collect();
        for outcome in [
            ctx.run_shell(command, None, false, None),
            ctx.run_process(executable, &args, None, &[], None, None),
        ] {
            assert_eq!(
                outcome.execution_state,
                ShellCommandExecutionState::NotStarted,
                "{command}"
            );
            assert!(
                outcome
                    .result
                    .error
                    .as_deref()
                    .is_some_and(|error| error.starts_with("network_probe_command_blocked:")),
                "{command}: {:?}",
                outcome.result.error
            );
        }
    }

    for command in [
        "cargo test",
        "pnpm build",
        "git status",
        "curl http://127.0.0.1:3000/health",
    ] {
        let mut argv = command.split_whitespace();
        let executable = argv.next().unwrap();
        let args: Vec<String> = argv.map(str::to_owned).collect();
        assert_eq!(
            check_shell_command_network_probe(&shell.host_privacy, command),
            Ok(()),
            "{command}"
        );
        assert_eq!(
            check_process_command_network_probe(&shell.host_privacy, executable, &args),
            Ok(()),
            "{command}"
        );
    }
}

#[test]
fn privacy_canary_sensitive_globs_block_only_matching_fixture_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = toml::Value::String(tmp.path().to_str().unwrap().to_owned());
    let config = tmp.path().join("runner.toml");
    std::fs::write(
        &config,
        format!(
            "server_url = \"https://gateway.invalid\"\n\
             token = \"canary-placeholder\"\n\
             client_id = \"canary-runner\"\n\
             project_registry_dir = {root}\n\
             [policy]\n\
             allowed_roots = [{root}]\n\
             [host_privacy]\n\
             extra_sensitive_path_globs = [\"**/*.sql\", \"**/*.csv\", \"**/*.xlsx\", \"**/.env.local\", \"**/.env.production*\"]\n"
        ),
    )
    .unwrap();
    let policy = load_config(&config).unwrap().policy;
    assert_eq!(
        policy.extra_sensitive_path_globs,
        [
            "**/*.sql",
            "**/*.csv",
            "**/*.xlsx",
            "**/.env.local",
            "**/.env.production*"
        ]
    );
    for (path, blocked) in [
        ("db/snapshot.sql", true),
        ("reports/fixture.csv", true),
        ("reports/fixture.xlsx", true),
        (".env.local", true),
        (".env.production", true),
        ("deploy/.env.production.backup", true),
        ("src/app.ts", false),
        ("README.md", false),
        (".env.example", false),
    ] {
        const CONTENT: &str = "canary fixture";
        let fixture = tmp.path().join(path);
        std::fs::create_dir_all(fixture.parent().unwrap()).unwrap();
        std::fs::write(fixture, CONTENT).unwrap();
        let result = handle_file_operation(
            &policy,
            &RunnerFileOperation::Read(RunnerFilePayload {
                path: path.to_string(),
                cwd: Some(tmp.path().to_str().unwrap().to_string()),
                sub_repo: None,
                content: None,
                start_line: Some(1),
                end_line: Some(1),
                max_bytes: Some(4096),
                expected_sha256: None,
                expected_prefix: None,
                create_dirs: false,
            }),
        );
        if blocked {
            assert_eq!(
                result.error.as_deref(),
                Some("read_file failed: sensitive_path"),
                "{path}"
            );
            assert!(result.stdout.is_none(), "{path}");
        } else {
            assert!(result.error.is_none(), "{path}: {:?}", result.error);
            let output: serde_json::Value =
                serde_json::from_str(result.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(output["content"], CONTENT, "{path}");
        }
    }
}
