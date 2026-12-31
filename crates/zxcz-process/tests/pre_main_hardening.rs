//! Single-threaded integration test for `zxcz_process::pre_main_hardening()`.
//!
//! Runs with `harness = false` so no `libtest` worker threads exist when
//! mutating the process environment and applying OS hardening syscalls.

#[cfg(unix)]
fn main() {
    std::env::set_var("LD_PRELOAD", "/nonexistent/preload.so");
    std::env::set_var("LD_LIBRARY_PATH", "/nonexistent/lib");
    std::env::set_var("LD_AUDIT", "/nonexistent/audit.so");
    std::env::set_var("DYLD_INSERT_LIBRARIES", "/nonexistent/inject.dylib");
    std::env::set_var("DYLD_FALLBACK_LIBRARY_PATH", "/nonexistent/dyld");
    std::env::set_var("ZXCZ_HARDENING_PRESERVE_ME", "keep-value");

    zxcz_process::pre_main_hardening();

    for stripped in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FALLBACK_LIBRARY_PATH",
    ] {
        assert!(
            std::env::var_os(stripped).is_none(),
            "expected {stripped} to be stripped by pre_main_hardening"
        );
    }
    assert_eq!(
        std::env::var("ZXCZ_HARDENING_PRESERVE_ME").as_deref(),
        Ok("keep-value"),
        "unrelated environment variables must be preserved"
    );

    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `limit` is a valid mutable `libc::rlimit`.
    let getrlimit_rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    assert_eq!(getrlimit_rc, 0, "getrlimit(RLIMIT_CORE) failed");
    assert_eq!(limit.rlim_cur, 0, "RLIMIT_CORE soft limit must be 0");
    assert_eq!(limit.rlim_max, 0, "RLIMIT_CORE hard limit must be 0");

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_GET_DUMPABLE` queries the process dumpable flag.
        let get_dumpable = || unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        assert_eq!(get_dumpable(), 0, "PR_GET_DUMPABLE must be 0 on Linux");

        // Verify that Linux user namespace probe + child spawn succeed while
        // the parent remains hardened (`PR_SET_DUMPABLE=0`), never failing
        // with `uid_map EACCES(13)`.
        let tmp = tempfile::tempdir().expect("create temp dir for namespace stage");
        let stage_etc = tmp.path().join("etc-stage");
        std::fs::create_dir(&stage_etc).expect("create etc-stage dir");
        let cfg = zxcz_process::LinuxNamespaceConfig::prepare(Some(&stage_etc))
            .expect("prepare LinuxNamespaceConfig");

        match zxcz_process::probe_linux_namespace_isolation_detailed(&cfg) {
            Ok(()) => {
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 after namespace probe"
                );
                let mut cmd = std::process::Command::new("sh");
                cmd.arg("-c")
                    .arg("uname -n")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let options = zxcz_process::SpawnOptions::new()
                    .with_linux_namespace(std::sync::Arc::new(cfg));
                let mut child = zxcz_process::ManagedChild::spawn_with_options(&mut cmd, options)
                    .expect("spawn isolated child under PR_SET_DUMPABLE=0");
                let mut stdout = String::new();
                use std::io::Read;
                child
                    .child_mut()
                    .stdout
                    .take()
                    .expect("child stdout")
                    .read_to_string(&mut stdout)
                    .expect("read child stdout");
                let status = child.wait().expect("wait isolated child");
                assert!(status.success(), "isolated child failed: {status:?}");
                assert_eq!(
                    stdout.trim(),
                    zxcz_process::SANDBOX_HOSTNAME,
                    "child must run inside isolated UTS namespace"
                );
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 after isolated child spawn"
                );
            }
            Err(err) => {
                assert!(
                    !(err.reason
                        == zxcz_process::LinuxNamespaceUnavailableReason::IdMapUnavailable
                        && err.raw_errno == Some(libc::EACCES)),
                    "PR_SET_DUMPABLE=0 must not cause uid_map/gid_map EACCES(13): {}",
                    err.diagnostic_summary()
                );
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 when probe is unavailable"
                );
            }
        }
    }
}

#[cfg(not(unix))]
fn main() {}
