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
        let dumpable = unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        assert_eq!(dumpable, 0, "PR_GET_DUMPABLE must be 0 on Linux");
    }
}

#[cfg(not(unix))]
fn main() {}
