//! Single-threaded integration test for `zxcz_process::pre_main_hardening()`.
//!
//! Runs with `harness = false` so no `libtest` worker threads exist when
//! mutating the process environment and applying OS hardening syscalls.

#[cfg(unix)]
fn main() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("ZXCZ_HARDENING_ISOLATED_CHILD").is_some() {
        run_isolated_child_checks();
        return;
    }

    #[cfg(target_os = "linux")]
    if let Some(stage_etc) = std::env::var_os("ZXCZ_HARDENING_PROBE_BASELINE") {
        let cfg =
            zxcz_process::LinuxNamespaceConfig::prepare(Some(std::path::Path::new(&stage_etc)))
                .expect("prepare baseline LinuxNamespaceConfig");
        if let Err(err) = zxcz_process::probe_linux_namespace_isolation_detailed(&cfg) {
            println!("{}", err.diagnostic_summary());
        }
        return;
    }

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
                let euid = unsafe { libc::geteuid() };
                eprintln!(
                    "pre_main_hardening: probe=Ok(()) euid={euid} parent_dumpable={}",
                    get_dumpable()
                );
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 after namespace probe"
                );
                let exe = std::env::current_exe().expect("resolve current_exe");
                let mut cmd = std::process::Command::new(exe);
                cmd.env("ZXCZ_HARDENING_ISOLATED_CHILD", "1")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                let options = zxcz_process::SpawnOptions::new()
                    .with_linux_namespace(std::sync::Arc::new(cfg));
                let mut child = zxcz_process::ManagedChild::spawn_with_options(&mut cmd, options)
                    .expect("spawn isolated child under PR_SET_DUMPABLE=0");
                let mut child_stdout = child.child_mut().stdout.take().expect("child stdout");
                let mut child_stderr = child.child_mut().stderr.take().expect("child stderr");
                let (stdout, stderr) = std::thread::scope(|s| {
                    use std::io::Read;
                    let out_handle = s.spawn(move || {
                        let mut buf = String::new();
                        child_stdout
                            .read_to_string(&mut buf)
                            .expect("read child stdout");
                        buf
                    });
                    let err_handle = s.spawn(move || {
                        let mut buf = String::new();
                        child_stderr
                            .read_to_string(&mut buf)
                            .expect("read child stderr");
                        buf
                    });
                    (
                        out_handle.join().expect("stdout reader thread"),
                        err_handle.join().expect("stderr reader thread"),
                    )
                });
                let status = child.wait().expect("wait isolated child");
                assert!(
                    status.success(),
                    "isolated child failed: {status:?}, stdout={stdout:?}, stderr={stderr:?}"
                );
                eprintln!("pre_main_hardening: isolated child ok: {}", stdout.trim());
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 after isolated child spawn"
                );
            }
            Err(err) => {
                eprintln!(
                    "pre_main_hardening: probe=Err({}) parent_dumpable={}",
                    err.diagnostic_summary(),
                    get_dumpable()
                );
                assert!(
                    !matches!(
                        err.stage,
                        "get_dumpable" | "enable_dumpable" | "restore_dumpable"
                    ),
                    "dumpable setup must succeed: {}",
                    err.diagnostic_summary()
                );
                if err.reason == zxcz_process::LinuxNamespaceUnavailableReason::IdMapUnavailable
                    && err.raw_errno == Some(libc::EACCES)
                {
                    // An ordinary exec restores dumpability. Compare against
                    // the same probe without pre_main_hardening to distinguish
                    // a host policy denial from a dumpability regression.
                    let baseline = std::process::Command::new(
                        std::env::current_exe().expect("resolve current_exe"),
                    )
                    .env("ZXCZ_HARDENING_PROBE_BASELINE", &stage_etc)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("run baseline probe");
                    assert!(baseline.status.success(), "baseline probe: {baseline:?}");
                    assert_eq!(
                        baseline.stdout,
                        format!("{}\n", err.diagnostic_summary()).as_bytes(),
                        "dumpable=0 introduced an ID-map permission failure"
                    );
                }
                assert_eq!(
                    get_dumpable(),
                    0,
                    "parent PR_GET_DUMPABLE must remain 0 when probe is unavailable"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn run_isolated_child_checks() {
    let mut name_buf = [0u8; 64];
    let rc = unsafe { libc::gethostname(name_buf.as_mut_ptr().cast(), name_buf.len()) };
    assert_eq!(rc, 0, "gethostname failed in isolated child");
    let nul = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_buf.len());
    let hostname = std::str::from_utf8(&name_buf[..nul]).expect("utf8 hostname");
    assert_eq!(
        hostname,
        zxcz_process::SANDBOX_HOSTNAME,
        "child must run inside isolated UTS namespace"
    );

    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").expect("read /proc/self/uid_map");
    let gid_map = std::fs::read_to_string("/proc/self/gid_map").expect("read /proc/self/gid_map");

    let parse_single_map = |content: &str| -> (u32, u32, u32) {
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            lines.len(),
            1,
            "expected exactly one ID map line, got: {content:?}"
        );
        let mut parts = lines[0].split_whitespace();
        let inside: u32 = parts
            .next()
            .expect("missing inside id")
            .parse()
            .expect("parse inside id");
        let outside: u32 = parts
            .next()
            .expect("missing outside id")
            .parse()
            .expect("parse outside id");
        let length: u32 = parts
            .next()
            .expect("missing length")
            .parse()
            .expect("parse length");
        assert!(
            parts.next().is_none(),
            "unexpected trailing tokens in ID map line: {content:?}"
        );
        (inside, outside, length)
    };
    let (u_in, u_out, u_len) = parse_single_map(&uid_map);
    let (g_in, g_out, g_len) = parse_single_map(&gid_map);
    assert_eq!(
        (u_in, u_out, u_len),
        (euid, euid, 1),
        "unexpected uid_map: {uid_map:?}"
    );
    assert_eq!(
        (g_in, g_out, g_len),
        (egid, egid, 1),
        "unexpected gid_map: {gid_map:?}"
    );
    println!("hostname={hostname} euid={euid} egid={egid} uid_map={u_in}:{u_out}:{u_len} gid_map={g_in}:{g_out}:{g_len}");
}

#[cfg(not(unix))]
fn main() {}
