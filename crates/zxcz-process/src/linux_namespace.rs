//! Optional Linux unprivileged user/UTS/mount namespace isolation for child
//! processes.
//!
//! When supported by the host kernel, every spawned child enters:
//! - A private UTS namespace with hostname set to `zxcz-sandbox`
//! - A private mount namespace with `/usr/share/zoneinfo/UTC` bind-mounted over
//!   `/etc/localtime`, and read-only neutral masks bind-mounted over
//!   `/etc/timezone`, `/etc/hosts`, and `/etc/hostname` (when present)
//!
//! All paths and UID/GID map strings are pre-allocated before `fork()` so the
//! `pre_exec` hook performs only async-signal-safe syscalls.

use std::ffi::CString;
use std::path::Path;

pub const SANDBOX_HOSTNAME: &str = "zxcz-sandbox";

/// Bounded, non-sensitive diagnostic reason why Linux namespace isolation is
/// unavailable on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxNamespaceUnavailableReason {
    UnsupportedPlatform,
    UnprivilegedUsernsRestricted,
    IdMapUnavailable,
    HostnameIsolationUnavailable,
    MountNamespaceUnavailable,
    UtcZoneinfoUnavailable,
    ProbeFailed,
}

impl LinuxNamespaceUnavailableReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::UnprivilegedUsernsRestricted => "unprivileged_userns_restricted",
            Self::IdMapUnavailable => "uid_gid_map_unavailable",
            Self::HostnameIsolationUnavailable => "uts_hostname_isolation_unavailable",
            Self::MountNamespaceUnavailable => "mount_namespace_unavailable",
            Self::UtcZoneinfoUnavailable => "utc_zoneinfo_unavailable",
            Self::ProbeFailed => "namespace_probe_failed",
        }
    }
}

/// Pre-allocated configuration applied inside a child process between `fork()`
/// and `exec()` on Linux.
#[derive(Debug, Clone)]
pub struct LinuxNamespaceConfig {
    pub(crate) sandbox_hostname: CString,
    pub(crate) uid_map: Vec<u8>,
    pub(crate) gid_map: Vec<u8>,
    pub(crate) utc_zoneinfo: Option<CString>,
    pub(crate) mount_localtime: bool,
    pub(crate) etc_timezone_mask: Option<CString>,
    pub(crate) etc_hosts_mask: Option<CString>,
    pub(crate) etc_hostname_mask: Option<CString>,
}

impl LinuxNamespaceConfig {
    /// Prepare a Linux namespace configuration using pre-created read-only mask
    /// files owned by the Runner process.
    pub fn prepare(
        etc_timezone_mask: Option<&Path>,
        etc_hosts_mask: Option<&Path>,
        etc_hostname_mask: Option<&Path>,
    ) -> Result<Self, String> {
        let sandbox_hostname =
            CString::new(SANDBOX_HOSTNAME).map_err(|_| "invalid sandbox hostname".to_string())?;
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let uid_map = format!("{uid} {uid} 1\n").into_bytes();
        let gid_map = format!("{gid} {gid} 1\n").into_bytes();

        let utc_path = Path::new("/usr/share/zoneinfo/UTC");
        let utc_zoneinfo = if utc_path.is_file() {
            path_to_cstring(utc_path)
        } else {
            None
        };
        let mount_localtime = utc_zoneinfo.is_some() && Path::new("/etc/localtime").exists();

        let etc_timezone_mask = etc_timezone_mask
            .filter(|_| Path::new("/etc/timezone").exists())
            .and_then(path_to_cstring);
        let etc_hosts_mask = etc_hosts_mask
            .filter(|_| Path::new("/etc/hosts").exists())
            .and_then(path_to_cstring);
        let etc_hostname_mask = etc_hostname_mask
            .filter(|_| Path::new("/etc/hostname").exists())
            .and_then(path_to_cstring);

        Ok(Self {
            sandbox_hostname,
            uid_map,
            gid_map,
            utc_zoneinfo,
            mount_localtime,
            etc_timezone_mask,
            etc_hosts_mask,
            etc_hostname_mask,
        })
    }
}

fn path_to_cstring(path: &Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

#[cfg(target_os = "linux")]
const ERR_UNSHARE: i32 = 10;
#[cfg(target_os = "linux")]
const ERR_ID_MAP: i32 = 11;
#[cfg(target_os = "linux")]
const ERR_HOSTNAME: i32 = 12;
#[cfg(target_os = "linux")]
const ERR_MOUNT_PRIVATE: i32 = 13;
#[cfg(target_os = "linux")]
const ERR_MOUNT_LOCALTIME: i32 = 14;
#[cfg(target_os = "linux")]
const ERR_MOUNT_MASKS: i32 = 15;

/// Apply user + UTS + mount namespace isolation inside a freshly forked child
/// process. Uses only async-signal-safe syscalls and zero heap allocations.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_linux_namespace_in_child(cfg: &LinuxNamespaceConfig) -> Result<(), i32> {
    if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWUTS | libc::CLONE_NEWNS) != 0 {
        return Err(ERR_UNSHARE);
    }

    // Write /proc/self/setgroups = "deny" before writing gid_map (required for
    // unprivileged user namespaces on Linux >= 3.19). Ignore ENOENT on older kernels.
    let setgroups_path = b"/proc/self/setgroups\0".as_ptr().cast::<libc::c_char>();
    let sg_fd = libc::open(setgroups_path, libc::O_WRONLY | libc::O_CLOEXEC);
    if sg_fd >= 0 {
        let deny = b"deny";
        let _ = libc::write(sg_fd, deny.as_ptr().cast(), deny.len());
        libc::close(sg_fd);
    }

    let uid_map_path = b"/proc/self/uid_map\0".as_ptr().cast::<libc::c_char>();
    if write_proc_file_raw(uid_map_path, &cfg.uid_map).is_err() {
        return Err(ERR_ID_MAP);
    }
    let gid_map_path = b"/proc/self/gid_map\0".as_ptr().cast::<libc::c_char>();
    if write_proc_file_raw(gid_map_path, &cfg.gid_map).is_err() {
        return Err(ERR_ID_MAP);
    }

    let host_bytes = cfg.sandbox_hostname.as_bytes();
    if libc::sethostname(host_bytes.as_ptr().cast(), host_bytes.len()) != 0 {
        return Err(ERR_HOSTNAME);
    }

    let root = b"/\0".as_ptr().cast::<libc::c_char>();
    if libc::mount(
        std::ptr::null(),
        root,
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        return Err(ERR_MOUNT_PRIVATE);
    }

    if cfg.mount_localtime {
        if let Some(utc_src) = cfg.utc_zoneinfo.as_ref() {
            let dst = b"/etc/localtime\0".as_ptr().cast::<libc::c_char>();
            if libc::mount(
                utc_src.as_ptr(),
                dst,
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) != 0
            {
                return Err(ERR_MOUNT_LOCALTIME);
            }
        }
    }

    if let Some(tz_mask) = cfg.etc_timezone_mask.as_ref() {
        let dst = b"/etc/timezone\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            tz_mask.as_ptr(),
            dst,
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(ERR_MOUNT_MASKS);
        }
    }
    if let Some(hosts_mask) = cfg.etc_hosts_mask.as_ref() {
        let dst = b"/etc/hosts\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            hosts_mask.as_ptr(),
            dst,
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(ERR_MOUNT_MASKS);
        }
    }
    if let Some(hostname_mask) = cfg.etc_hostname_mask.as_ref() {
        let dst = b"/etc/hostname\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            hostname_mask.as_ptr(),
            dst,
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(ERR_MOUNT_MASKS);
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn write_proc_file_raw(path: *const libc::c_char, data: &[u8]) -> Result<(), ()> {
    let fd = libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Err(());
    }
    let written = libc::write(fd, data.as_ptr().cast(), data.len());
    libc::close(fd);
    if written == data.len() as isize {
        Ok(())
    } else {
        Err(())
    }
}

/// Probe whether this host kernel permits unprivileged user+UTS+mount
/// namespace isolation with UTC `/etc/localtime` bind-mounting.
pub fn probe_linux_namespace_isolation(
    cfg: &LinuxNamespaceConfig,
) -> Result<(), LinuxNamespaceUnavailableReason> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        Err(LinuxNamespaceUnavailableReason::UnsupportedPlatform)
    }
    #[cfg(target_os = "linux")]
    {
        if cfg.utc_zoneinfo.is_none() {
            return Err(LinuxNamespaceUnavailableReason::UtcZoneinfoUnavailable);
        }
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(LinuxNamespaceUnavailableReason::ProbeFailed);
        }
        if pid == 0 {
            let code = match unsafe { apply_linux_namespace_in_child(cfg) } {
                Ok(()) => 0,
                Err(code) => code,
            };
            unsafe { libc::_exit(code) };
        }
        let mut status: libc::c_int = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(LinuxNamespaceUnavailableReason::ProbeFailed);
            }
            break;
        }
        if !libc::WIFEXITED(status) {
            return Err(LinuxNamespaceUnavailableReason::ProbeFailed);
        }
        match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            ERR_UNSHARE => Err(LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted),
            ERR_ID_MAP => Err(LinuxNamespaceUnavailableReason::IdMapUnavailable),
            ERR_HOSTNAME => Err(LinuxNamespaceUnavailableReason::HostnameIsolationUnavailable),
            ERR_MOUNT_PRIVATE | ERR_MOUNT_LOCALTIME | ERR_MOUNT_MASKS => {
                Err(LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)
            }
            _ => Err(LinuxNamespaceUnavailableReason::ProbeFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManagedChild, SpawnOptions};
    use std::process::{Command, Stdio};

    #[test]
    fn probe_reports_clear_status_and_isolates_when_supported() {
        let tmp = tempfile::tempdir().unwrap();
        let tz_mask = tmp.path().join("timezone");
        let hosts_mask = tmp.path().join("hosts");
        let hostname_mask = tmp.path().join("hostname");
        std::fs::write(&tz_mask, "UTC\n").unwrap();
        std::fs::write(&hosts_mask, "127.0.0.1 localhost\n::1 localhost\n").unwrap();
        std::fs::write(&hostname_mask, "zxcz-sandbox\n").unwrap();

        let cfg =
            LinuxNamespaceConfig::prepare(Some(&tz_mask), Some(&hosts_mask), Some(&hostname_mask))
                .unwrap();

        match probe_linux_namespace_isolation(&cfg) {
            Ok(()) => {
                let mut cmd = Command::new("sh");
                cmd.arg("-c")
                    .arg("unset TZ; printf '%s|%s' \"$(uname -n)\" \"$(date +%Z%z)\"")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let options = SpawnOptions::new().with_linux_namespace(std::sync::Arc::new(cfg));
                let mut child = ManagedChild::spawn_with_options(&mut cmd, options).unwrap();
                let mut stdout = String::new();
                use std::io::Read;
                child
                    .child_mut()
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut stdout)
                    .unwrap();
                let status = child.wait().unwrap();
                assert!(status.success());
                assert!(
                    stdout == "zxcz-sandbox|UTC+0000" || stdout == "zxcz-sandbox|GMT+0000",
                    "unexpected isolated output: {stdout}"
                );
            }
            Err(reason) => {
                // Restricted kernels (e.g. apparmor_restrict_unprivileged_userns=1)
                // must return a clear bounded reason without panicking.
                assert!(!reason.as_str().is_empty());
            }
        }
    }
}
