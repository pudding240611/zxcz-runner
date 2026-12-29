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
    };
    assert_eq!(effective_host_privacy_tier(&off_cfg), HostPrivacyTier::Off);

    let partial_cfg = HostPrivacyConfig {
        neutralize_timezone: true,
        strip_host_env: false,
        redact_host_fingerprints: true,
        os_isolation: HostPrivacyOsIsolation::Off,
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
