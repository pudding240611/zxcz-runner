//! Minimal cross-Unix pre-main process hardening.
//!
//! Runs at process startup (before worker threads, Tokio runtimes, or secrets
//! are initialized) to reduce memory-disclosure and dynamic-linker injection
//! exposure:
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
/// # Preconditions
///
/// Must be called as the very first step in `fn main()`, **while the process is
/// strictly single-threaded** (before spawning any threads or building a Tokio
/// runtime), because scrubbing dynamic-linker variables mutates the process
/// environment via `std::env::remove_var`.
pub fn pre_main_hardening() {
    scrub_dynamic_linker_env();
    if let Err(err) = disable_core_dumps() {
        eprintln!("zxcz process hardening warning: failed to disable core dumps: {err}");
    }
    if let Err(err) = deny_debugger_attach() {
        eprintln!("zxcz process hardening warning: failed to disable debugger attach: {err}");
    }
}

/// Returns `true` when `key` is a Unix dynamic-linker injection variable
/// (`LD_*` or `DYLD_*`) that must be stripped at startup and rejected from
/// environment files.
pub fn is_dangerous_loader_env_key(key: &str) -> bool {
    is_dynamic_linker_env_bytes(key.as_bytes())
}

fn is_dynamic_linker_env_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"LD_") || bytes.starts_with(b"DYLD_")
}

fn is_dynamic_linker_env_key(key: &OsStr) -> bool {
    is_dynamic_linker_env_bytes(key.as_bytes())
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

    #[test]
    fn dynamic_linker_env_key_matcher_covers_ld_and_dyld_prefixes() {
        assert!(is_dangerous_loader_env_key("LD_PRELOAD"));
        assert!(is_dangerous_loader_env_key("LD_LIBRARY_PATH"));
        assert!(is_dangerous_loader_env_key("LD_AUDIT"));
        assert!(is_dangerous_loader_env_key("DYLD_INSERT_LIBRARIES"));
        assert!(is_dangerous_loader_env_key("DYLD_LIBRARY_PATH"));
        assert!(!is_dangerous_loader_env_key("PATH"));
        assert!(!is_dangerous_loader_env_key("ZXCZ_TOKEN"));
        assert!(!is_dangerous_loader_env_key("MY_LD_PRELOAD"));
    }
}
