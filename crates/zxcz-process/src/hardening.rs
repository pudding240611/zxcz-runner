//! Minimal cross-Unix pre-main process hardening.
//!
//! Runs at process startup (before worker threads or secrets are initialized) to
//! reduce memory-disclosure and dynamic-linker injection exposure:
//! - Strips `LD_*` and `DYLD_*` dynamic linker environment variables.
//! - Sets `RLIMIT_CORE` to `0` to suppress core dumps.
//! - On Linux: sets `PR_SET_DUMPABLE` to `0` (`prctl`) to block non-root ptrace
//!   and `/proc/<pid>/mem` reads.
//! - On macOS: calls `ptrace(PT_DENY_ATTACH, ...)` in non-debug builds unless
//!   explicitly disabled via `ZXCZ_ALLOW_DEBUGGER=1`.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

/// Apply process-level startup hardening for Unix server/runner entrypoints.
///
/// Must be called as early as possible in `main()`, while the process is still
/// single-threaded, because it mutates the process environment.
pub fn pre_main_hardening() {
    scrub_dynamic_linker_env();
    if let Err(err) = disable_core_dumps() {
        eprintln!("zxcz process hardening warning: failed to disable core dumps: {err}");
    }
    if let Err(err) = deny_debugger_attach() {
        eprintln!("zxcz process hardening warning: failed to disable debugger attach: {err}");
    }
}

fn is_dynamic_linker_env_key(key: &OsStr) -> bool {
    let bytes = key.as_bytes();
    bytes.starts_with(b"LD_") || bytes.starts_with(b"DYLD_")
}

fn scrub_dynamic_linker_env() {
    let keys: Vec<OsString> = std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| is_dynamic_linker_env_key(key))
        .collect();
    for key in keys {
        std::env::remove_var(key);
    }
}

fn disable_core_dumps() -> std::io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid stack-allocated `libc::rlimit` struct.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn deny_debugger_attach() -> std::io::Result<()> {
    // SAFETY: `PR_SET_DUMPABLE` accepts a single integer flag (0 disables
    // core dumps and non-root ptrace attachment).
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn debugger_attach_allowed() -> bool {
    std::env::var_os("ZXCZ_ALLOW_DEBUGGER")
        .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
}

#[cfg(target_os = "macos")]
fn deny_debugger_attach() -> std::io::Result<()> {
    if cfg!(debug_assertions) || cfg!(test) || debugger_attach_allowed() {
        return Ok(());
    }
    // SAFETY: `PT_DENY_ATTACH` takes pid=0, addr=NULL, data=0 and prevents
    // debuggers from attaching to the current process.
    let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn deny_debugger_attach() -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const CHILD_MARKER_ENV: &str = "ZXCZ_HARDENING_TEST_CHILD";

    #[test]
    fn dynamic_linker_env_key_matcher_covers_ld_and_dyld_prefixes() {
        assert!(is_dynamic_linker_env_key(OsStr::new("LD_PRELOAD")));
        assert!(is_dynamic_linker_env_key(OsStr::new("LD_LIBRARY_PATH")));
        assert!(is_dynamic_linker_env_key(OsStr::new("LD_AUDIT")));
        assert!(is_dynamic_linker_env_key(OsStr::new(
            "DYLD_INSERT_LIBRARIES"
        )));
        assert!(is_dynamic_linker_env_key(OsStr::new("DYLD_LIBRARY_PATH")));
        assert!(!is_dynamic_linker_env_key(OsStr::new("PATH")));
        assert!(!is_dynamic_linker_env_key(OsStr::new("ZXCZ_TOKEN")));
        assert!(!is_dynamic_linker_env_key(OsStr::new("MY_LD_PRELOAD")));
    }

    #[test]
    fn pre_main_hardening_enforces_rlimit_env_scrub_and_dumpable_in_isolated_child() {
        if std::env::var_os(CHILD_MARKER_ENV).is_some() {
            // Set dynamic linker env vars inside the isolated single-threaded
            // child so we exercise scrubbing without triggering ld.so errors
            // during exec.
            std::env::set_var("LD_PRELOAD", "/nonexistent/preload.so");
            std::env::set_var("LD_LIBRARY_PATH", "/nonexistent/lib");
            std::env::set_var("LD_AUDIT", "/nonexistent/audit.so");
            std::env::set_var("DYLD_INSERT_LIBRARIES", "/nonexistent/inject.dylib");
            std::env::set_var("DYLD_FALLBACK_LIBRARY_PATH", "/nonexistent/dyld");
            std::env::set_var("ZXCZ_HARDENING_PRESERVE_ME", "keep-value");

            pre_main_hardening();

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
            return;
        }

        let current_exe = std::env::current_exe().expect("resolve current test binary");
        let output = Command::new(current_exe)
            .args([
                "--exact",
                "hardening::tests::pre_main_hardening_enforces_rlimit_env_scrub_and_dumpable_in_isolated_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_MARKER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn isolated hardening verification child");
        assert!(
            output.status.success(),
            "hardening child failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
