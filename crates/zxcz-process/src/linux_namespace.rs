//! Optional Linux unprivileged user/UTS/mount namespace isolation for child
//! processes.
//!
//! When supported by the host kernel, every spawned child enters:
//! - A private UTS namespace with hostname set to `zxcz-sandbox`
//! - A private mount namespace where:
//!   - `/etc` is reconstructed on a read-only `tmpfs` so `/etc/localtime` is a
//!     regular UTC file (never a symlink exposing the host's IANA zone path),
//!     and `/etc/timezone`, `/etc/hostname`, `/etc/hosts` are regular read-only
//!     neutral files, while all other non-sensitive `/etc` entries are preserved
//!   - `/sys/class/net` (when present) is masked by a read-only empty directory
//!
//! All paths, symlink targets, UTC zoneinfo bytes, and UID/GID maps are
//! pre-allocated before `fork()` so the `pre_exec` hook performs only
//! async-signal-safe syscalls with zero heap allocations.

use std::ffi::CString;
use std::path::Path;

pub use crate::linux_sandbox::{
    PreparedLandlockSandbox, PreparedSeccompFilter, SandboxEnforcementMode,
};

pub const SANDBOX_HOSTNAME: &str = "zxcz-sandbox";
pub const SANDBOX_MACHINE_ID: &[u8] = b"00000000000000000000000000000000\n";

/// Bounded, non-sensitive diagnostic reason why Linux namespace isolation is
/// unavailable on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxNamespaceUnavailableReason {
    UnsupportedPlatform,
    UnprivilegedUsernsRestricted,
    SeccompBlocked,
    IdMapUnavailable,
    HostnameIsolationUnavailable,
    MountNamespaceUnavailable,
    UtcZoneinfoUnavailable,
    ProbeVerificationFailed,
    ProbeFailed,
}

impl LinuxNamespaceUnavailableReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::UnprivilegedUsernsRestricted => "unprivileged_userns_restricted",
            Self::SeccompBlocked => "seccomp_blocked",
            Self::IdMapUnavailable => "uid_gid_map_unavailable",
            Self::HostnameIsolationUnavailable => "uts_hostname_isolation_unavailable",
            Self::MountNamespaceUnavailable => "mount_namespace_unavailable",
            Self::UtcZoneinfoUnavailable => "utc_zoneinfo_unavailable",
            Self::ProbeVerificationFailed => "namespace_probe_verification_failed",
            Self::ProbeFailed => "namespace_probe_failed",
        }
    }
}

/// Structured, non-sensitive startup diagnostic describing why Linux namespace
/// isolation did not activate on this host or container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxNamespaceProbeError {
    pub reason: LinuxNamespaceUnavailableReason,
    pub stage: &'static str,
    pub raw_errno: Option<i32>,
    pub signal: Option<i32>,
}

impl LinuxNamespaceProbeError {
    pub const fn new(
        reason: LinuxNamespaceUnavailableReason,
        stage: &'static str,
        raw_errno: Option<i32>,
        signal: Option<i32>,
    ) -> Self {
        Self {
            reason,
            stage,
            raw_errno,
            signal,
        }
    }

    /// Bounded, non-sensitive single-line diagnostic summary suitable for
    /// Runner startup logs and fail-closed error messages.
    pub fn diagnostic_summary(self) -> String {
        let mut out = format!("reason={} stage={}", self.reason.as_str(), self.stage);
        if let Some(errno) = self.raw_errno.filter(|&e| e > 0) {
            out.push_str(&format!(" errno={}({})", errno_label(errno), errno));
        }
        if let Some(sig) = self.signal.filter(|&s| s > 0) {
            out.push_str(&format!(" signal={}({})", signal_label(sig), sig));
        }
        out
    }

    /// Actionable container / bare-metal Linux remediation hint without
    /// disclosing any host-specific paths, usernames, or addresses.
    pub fn remediation_hint(self) -> &'static str {
        match self.reason {
            LinuxNamespaceUnavailableReason::UnsupportedPlatform => {
                "Linux namespace isolation applies only to Linux hosts"
            }
            LinuxNamespaceUnavailableReason::SeccompBlocked if self.stage == "stage2_seccomp" => {
                "the Linux Runner needs seccomp filter support on x86_64 or aarch64 before it can start commands"
            }
            LinuxNamespaceUnavailableReason::SeccompBlocked => {
                "seccomp blocked a namespace syscall; in restricted containers keep host_privacy.os_isolation = \"auto\" (env_and_redaction tier) or allow unshare/mount in the container seccomp profile"
            }
            LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted => match self.raw_errno {
                Some(e) if e == libc::ENOSPC => {
                    "kernel user namespace limit reached (check sysctl user.max_user_namespaces)"
                }
                Some(e) if e == libc::ENOSYS => {
                    "unshare syscall is disabled by seccomp or kernel lacks CONFIG_USER_NS"
                }
                _ => {
                    "the host AppArmor/sysctl or container seccomp policy may restrict unprivileged user namespaces; the dedicated Runner seccomp profile supports setup without CAP_SYS_ADMIN when the host permits it"
                }
            },
            LinuxNamespaceUnavailableReason::IdMapUnavailable => {
                "configuring /proc/self/{setgroups,uid_map,gid_map} failed inside the user namespace (nested container ID-map restriction)"
            }
            LinuxNamespaceUnavailableReason::HostnameIsolationUnavailable => {
                "sethostname failed inside the UTS namespace"
            }
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable => {
                "private mount namespace reconstruction failed (restricted container mount/AppArmor/seccomp policy or read-only staging filesystem)"
            }
            LinuxNamespaceUnavailableReason::UtcZoneinfoUnavailable => {
                "UTC zoneinfo file not found under /usr/share/zoneinfo (install tzdata or use host_privacy.os_isolation = \"auto\")"
            }
            LinuxNamespaceUnavailableReason::ProbeVerificationFailed => {
                "sandbox post-setup self-check failed; refusing to advertise os_namespace"
            }
            LinuxNamespaceUnavailableReason::ProbeFailed => {
                "namespace probe process failed unexpectedly"
            }
        }
    }
}

fn errno_label(errno: i32) -> &'static str {
    match errno {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::EACCES => "EACCES",
        libc::EINVAL => "EINVAL",
        libc::ENOSPC => "ENOSPC",
        libc::ENOSYS => "ENOSYS",
        libc::EROFS => "EROFS",
        libc::EBUSY => "EBUSY",
        libc::ENOMEM => "ENOMEM",
        libc::EIO => "EIO",
        libc::ETIMEDOUT => "ETIMEDOUT",
        _ => "ERRNO",
    }
}

fn signal_label(sig: i32) -> &'static str {
    match sig {
        libc::SIGSYS => "SIGSYS",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGABRT => "SIGABRT",
        _ => "SIG",
    }
}

#[derive(Debug, Clone)]
pub(crate) enum EtcEntryKind {
    Dir,
    File,
    Symlink(CString),
}

#[derive(Debug, Clone)]
pub(crate) struct EtcEntry {
    pub(crate) src_in_stage: CString,
    pub(crate) dst_in_etc: CString,
    pub(crate) kind: EtcEntryKind,
}

/// Pre-allocated configuration applied inside a child process between `fork()`
/// and `exec()` on Linux.
///
/// Isolation scope: `user + UTS + mount namespace (filesystem & UTS fingerprint
/// masking; host network & PID namespaces shared for outbound tool/build traffic)`.
#[derive(Debug, Clone)]
pub struct LinuxNamespaceConfig {
    pub(crate) sandbox_hostname: CString,
    pub(crate) uid_map: Vec<u8>,
    pub(crate) gid_map: Vec<u8>,
    pub(crate) localtime_zoneinfo_bytes: Option<Vec<u8>>,
    pub(crate) timezone_file_bytes: Vec<u8>,
    pub(crate) stage_etc_dir: Option<CString>,
    pub(crate) mask_dbus_machine_id: bool,
    pub(crate) mask_sys_class_net: bool,
    pub(crate) mask_sys_virtual_net: bool,
    pub(crate) mask_sys_fs_cgroup: bool,
    pub(crate) mask_run_zxcz_runner_config: bool,
    pub(crate) etc_entries: Vec<EtcEntry>,
    pub(crate) host_machine_id_bytes: Option<Vec<u8>>,
    pub(crate) pdeathsig: Option<i32>,
}

const MASKED_ETC_NAMES: &[&str] = &[
    "localtime",
    "timezone",
    "hostname",
    "hosts",
    "machine-id",
    "machine-info",
    "zxcz-runner",
    "webcodex",
];

fn validate_namespace_timezone(timezone: &str) -> Result<(), String> {
    if timezone.is_empty()
        || timezone.len() > 64
        || timezone.starts_with('/')
        || timezone.ends_with('/')
        || timezone.contains("..")
        || timezone.contains("//")
        || timezone.contains('\\')
        || timezone
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("invalid namespace timezone identifier".to_string());
    }
    let segments: Vec<&str> = timezone.split('/').collect();
    if segments.is_empty() || segments.len() > 3 {
        return Err("invalid namespace timezone segment count".to_string());
    }
    for segment in segments {
        let bytes = segment.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 32
            || !bytes[0].is_ascii_alphabetic()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return Err("invalid namespace timezone segment".to_string());
        }
    }
    Ok(())
}

fn read_tzif_bytes(path: &Path) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    bytes.starts_with(b"TZif").then_some(bytes)
}

fn resolve_zoneinfo_bytes(timezone: &str) -> Option<Vec<u8>> {
    let configured_path = Path::new("/usr/share/zoneinfo").join(timezone);
    if let Some(bytes) = read_tzif_bytes(&configured_path) {
        return Some(bytes);
    }
    [
        "/usr/share/zoneinfo/UTC",
        "/usr/share/zoneinfo/Etc/UTC",
        "/usr/share/zoneinfo/Etc/GMT",
    ]
    .iter()
    .map(Path::new)
    .find_map(read_tzif_bytes)
}

impl LinuxNamespaceConfig {
    /// Prepare a Linux namespace configuration using a pre-created private
    /// staging directory owned by the Runner process and the default `"UTC"`
    /// neutral timezone.
    pub fn prepare(stage_etc_dir: Option<&Path>) -> Result<Self, String> {
        Self::prepare_with_timezone(stage_etc_dir, "UTC")
    }

    /// Prepare a Linux namespace configuration using a pre-created private
    /// staging directory and an explicit validated IANA neutral timezone.
    ///
    /// `/etc/timezone` is populated with `<timezone>\n` and `/etc/localtime`
    /// with `/usr/share/zoneinfo/<timezone>` TZif bytes (falling back safely
    /// to UTC TZif bytes when the host lacks that zoneinfo file).
    pub fn prepare_with_timezone(
        stage_etc_dir: Option<&Path>,
        timezone: &str,
    ) -> Result<Self, String> {
        validate_namespace_timezone(timezone)?;
        let sandbox_hostname =
            CString::new(SANDBOX_HOSTNAME).map_err(|_| "invalid sandbox hostname".to_string())?;
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let uid_map = format!("{uid} {uid} 1\n").into_bytes();
        let gid_map = format!("{gid} {gid} 1\n").into_bytes();

        let localtime_zoneinfo_bytes = resolve_zoneinfo_bytes(timezone);
        let timezone_file_bytes = format!("{timezone}\n").into_bytes();

        let stage_etc_c = stage_etc_dir.and_then(path_to_cstring);
        let mask_dbus_machine_id = Path::new("/var/lib/dbus/machine-id").exists();
        let mask_sys_class_net = Path::new("/sys/class/net").is_dir();
        let mask_sys_virtual_net = Path::new("/sys/devices/virtual/net").is_dir();
        let mask_sys_fs_cgroup = Path::new("/sys/fs/cgroup").is_dir();
        let mask_run_zxcz_runner_config = Path::new("/run/zxcz-runner/config").is_dir();
        let host_machine_id_bytes = std::fs::read("/etc/machine-id").ok();

        let mut etc_entries = Vec::new();
        if let Some(stage_dir) = stage_etc_dir {
            if let Ok(read_dir) = std::fs::read_dir("/etc") {
                for entry in read_dir.flatten() {
                    let name = entry.file_name();
                    if let Some(name_str) = name.to_str() {
                        if MASKED_ETC_NAMES.contains(&name_str) {
                            continue;
                        }
                    }
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    let Ok(sym_meta) = std::fs::symlink_metadata(entry.path()) else {
                        continue;
                    };
                    let src_path = stage_dir.join(&name);
                    let dst_path = Path::new("/etc").join(&name);
                    let (Some(src_in_stage), Some(dst_in_etc)) =
                        (path_to_cstring(&src_path), path_to_cstring(&dst_path))
                    else {
                        continue;
                    };
                    let kind = if sym_meta.file_type().is_symlink() {
                        match std::fs::read_link(entry.path())
                            .ok()
                            .as_deref()
                            .and_then(path_to_cstring)
                        {
                            Some(target) => EtcEntryKind::Symlink(target),
                            None => continue,
                        }
                    } else if meta.is_dir() {
                        EtcEntryKind::Dir
                    } else if meta.is_file() {
                        EtcEntryKind::File
                    } else {
                        continue;
                    };
                    etc_entries.push(EtcEntry {
                        src_in_stage,
                        dst_in_etc,
                        kind,
                    });
                }
            }
        }

        Ok(Self {
            sandbox_hostname,
            uid_map,
            gid_map,
            localtime_zoneinfo_bytes,
            timezone_file_bytes,
            stage_etc_dir: stage_etc_c,
            mask_dbus_machine_id,
            mask_sys_class_net,
            mask_sys_virtual_net,
            mask_sys_fs_cgroup,
            mask_run_zxcz_runner_config,
            etc_entries,
            host_machine_id_bytes,
            pdeathsig: None,
        })
    }

    /// Explicitly configure a `PR_SET_PDEATHSIG` signal to arm (and re-arm
    /// after `uid_map`/`gid_map` credential commits) inside the child.
    ///
    /// Note: on Linux `PR_SET_PDEATHSIG` is bound to the spawning OS thread
    /// rather than the process thread group, so only callers whose spawning
    /// thread outlives the child (such as synchronous probes or dedicated
    /// supervisor threads) should request an explicit signal here; pre-existing
    /// `PR_GET_PDEATHSIG` settings are always preserved automatically.
    pub fn with_pdeathsig(mut self, signal: i32) -> Self {
        self.pdeathsig = (signal > 0).then_some(signal);
        self
    }
}

fn path_to_cstring(path: &Path) -> Option<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).ok()
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChildNamespaceFailure {
    pub(crate) code: i32,
    pub(crate) errno: i32,
}

#[cfg(target_os = "linux")]
#[inline]
unsafe fn raw_errno() -> i32 {
    *libc::__errno_location()
}

#[cfg(target_os = "linux")]
const ERR_UNSHARE: i32 = 10;
#[cfg(target_os = "linux")]
const ERR_ID_MAP_UID: i32 = 11;
#[cfg(target_os = "linux")]
const ERR_ID_MAP_GID: i32 = 17;
#[cfg(target_os = "linux")]
const ERR_HOSTNAME: i32 = 12;
#[cfg(target_os = "linux")]
const ERR_MOUNT_PRIVATE: i32 = 13;
#[cfg(target_os = "linux")]
const ERR_MOUNT_ETC: i32 = 14;
#[cfg(target_os = "linux")]
const ERR_MOUNT_DBUS_MACHINE_ID: i32 = 18;
#[cfg(target_os = "linux")]
const ERR_MOUNT_NET: i32 = 15;
#[cfg(target_os = "linux")]
const ERR_VERIFY: i32 = 16;
#[cfg(target_os = "linux")]
const ERR_STAGE2_SECCOMP: i32 = 19;
#[cfg(target_os = "linux")]
const ERR_RESTORE_DUMPABLE: i32 = 20;
#[cfg(target_os = "linux")]
const ERR_GET_DUMPABLE: i32 = 21;
#[cfg(target_os = "linux")]
const ERR_ENABLE_DUMPABLE: i32 = 22;
#[cfg(target_os = "linux")]
const ERR_SETGROUPS: i32 = 23;

#[cfg(target_os = "linux")]
unsafe fn write_new_readonly_file(path: *const libc::c_char, data: &[u8]) -> Result<(), i32> {
    let fd = libc::open(
        path,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
        0o444,
    );
    if fd < 0 {
        return Err(raw_errno());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let written = libc::write(fd, data[offset..].as_ptr().cast(), data.len() - offset);
        if written <= 0 {
            let err = if written < 0 { raw_errno() } else { libc::EIO };
            libc::close(fd);
            return Err(err);
        }
        offset += written as usize;
    }
    if libc::close(fd) != 0 {
        return Err(raw_errno());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn write_proc_file_raw(path: *const libc::c_char, data: &[u8]) -> Result<(), i32> {
    let fd = libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Err(raw_errno());
    }
    let written = libc::write(fd, data.as_ptr().cast(), data.len());
    let write_err = if written < 0 {
        Some(raw_errno())
    } else if written != data.len() as isize {
        Some(libc::EIO)
    } else {
        None
    };
    let close_result = libc::close(fd);
    if let Some(err) = write_err {
        return Err(err);
    }
    if close_result != 0 {
        return Err(raw_errno());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[inline]
fn write_id_maps_with_dumpable_restored(
    previous_dumpable: i32,
    mut set_dumpable: impl FnMut(libc::c_ulong) -> Result<(), i32>,
    write_maps: impl FnOnce() -> Result<(), ChildNamespaceFailure>,
) -> Result<(), ChildNamespaceFailure> {
    if previous_dumpable != 0 {
        return write_maps();
    }
    set_dumpable(1).map_err(|errno| ChildNamespaceFailure {
        code: ERR_ENABLE_DUMPABLE,
        errno,
    })?;
    let map_result = write_maps();
    set_dumpable(0).map_err(|errno| ChildNamespaceFailure {
        code: ERR_RESTORE_DUMPABLE,
        errno,
    })?;
    map_result
}

/// Apply user + UTS + mount namespace isolation inside a freshly forked child
/// process. Uses only async-signal-safe syscalls and zero heap allocations.
#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_linux_namespace_in_child(
    cfg: &LinuxNamespaceConfig,
) -> Result<(), ChildNamespaceFailure> {
    apply_linux_namespace_in_child_with_cgroup_policy(cfg, false)
}

#[cfg(target_os = "linux")]
pub(crate) unsafe fn apply_linux_namespace_in_child_with_cgroup_policy(
    cfg: &LinuxNamespaceConfig,
    require_cgroup_ro: bool,
) -> Result<(), ChildNamespaceFailure> {
    let fail = |code: i32| ChildNamespaceFailure {
        code,
        errno: raw_errno(),
    };
    let parent_pid = libc::getppid();
    let mut prev_pdeathsig: libc::c_int = 0;
    let _ = libc::prctl(
        libc::PR_GET_PDEATHSIG,
        (&mut prev_pdeathsig as *mut libc::c_int).cast::<libc::c_void>(),
        0,
        0,
        0,
    );
    if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWUTS | libc::CLONE_NEWNS) != 0 {
        return Err(fail(ERR_UNSHARE));
    }

    // Hardened processes set `PR_SET_DUMPABLE=0` at startup (`pre_main_hardening`),
    // which causes Linux to assign `/proc/self/{setgroups,uid_map,gid_map}`
    // to `root:root` and reject non-root writes with `EACCES`.
    // Temporarily enable `PR_SET_DUMPABLE=1` inside this forked child for the
    // minimal ID-map write window, then immediately restore `PR_SET_DUMPABLE=0`
    // before continuing setup or returning an ID-map error. A restore error
    // takes priority and stops child setup before exec.
    let prev_dumpable = libc::prctl(
        libc::PR_GET_DUMPABLE,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    );
    if prev_dumpable < 0 {
        return Err(fail(ERR_GET_DUMPABLE));
    }
    write_id_maps_with_dumpable_restored(
        prev_dumpable,
        |dumpable| {
            let zero = 0 as libc::c_ulong;
            if libc::prctl(libc::PR_SET_DUMPABLE, dumpable, zero, zero, zero) != 0 {
                return Err(raw_errno());
            }
            Ok(())
        },
        || {
            // Write /proc/self/setgroups = "deny" before writing gid_map (required for
            // unprivileged user namespaces on Linux >= 3.19). Ignore ENOENT on older kernels.
            let setgroups_path = b"/proc/self/setgroups\0".as_ptr().cast::<libc::c_char>();
            match write_proc_file_raw(setgroups_path, b"deny") {
                Ok(()) | Err(libc::ENOENT) => {}
                Err(errno) => {
                    return Err(ChildNamespaceFailure {
                        code: ERR_SETGROUPS,
                        errno,
                    });
                }
            }

            let uid_map_path = b"/proc/self/uid_map\0".as_ptr().cast::<libc::c_char>();
            if let Err(errno) = write_proc_file_raw(uid_map_path, &cfg.uid_map) {
                return Err(ChildNamespaceFailure {
                    code: ERR_ID_MAP_UID,
                    errno,
                });
            }
            let gid_map_path = b"/proc/self/gid_map\0".as_ptr().cast::<libc::c_char>();
            if let Err(errno) = write_proc_file_raw(gid_map_path, &cfg.gid_map) {
                return Err(ChildNamespaceFailure {
                    code: ERR_ID_MAP_GID,
                    errno,
                });
            }
            Ok(())
        },
    )?;

    // Writing uid_map/gid_map commits new credentials in the kernel, which
    // clears `pdeath_signal` (per google/nsjail, Apache-2.0). Re-arm
    // PR_SET_PDEATHSIG whenever one was requested or previously active, and
    // verify the parent did not already exit during the window.
    let target_pdeathsig = cfg.pdeathsig.unwrap_or(prev_pdeathsig);
    if target_pdeathsig > 0 {
        let _ = libc::prctl(
            libc::PR_SET_PDEATHSIG,
            target_pdeathsig as libc::c_ulong,
            0,
            0,
            0,
        );
        if parent_pid > 1 && libc::getppid() != parent_pid {
            libc::kill(libc::getpid(), target_pdeathsig);
        }
    }

    let host_bytes = cfg.sandbox_hostname.as_bytes();
    if libc::sethostname(host_bytes.as_ptr().cast(), host_bytes.len()) != 0 {
        return Err(fail(ERR_HOSTNAME));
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
        return Err(fail(ERR_MOUNT_PRIVATE));
    }

    // Reconstruct /etc on a private tmpfs so /etc/localtime is a regular TZif
    // file (eliminating symlink readlink leakage) and /etc/{timezone,hostname,hosts}
    // are read-only regular files. Lock the entire /etc tmpfs mount MS_RDONLY.
    let (Some(stage_etc), Some(localtime_bytes)) = (
        cfg.stage_etc_dir.as_ref(),
        cfg.localtime_zoneinfo_bytes.as_ref(),
    ) else {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno: libc::ENOENT,
        });
    };
    let etc_path = b"/etc\0".as_ptr().cast::<libc::c_char>();
    let tmpfs = b"tmpfs\0".as_ptr().cast::<libc::c_char>();
    let tmpfs_opts = b"mode=0755,size=16m\0".as_ptr().cast::<libc::c_char>();

    // Bind original /etc to private staging dir before mounting tmpfs over /etc.
    if libc::mount(
        etc_path,
        stage_etc.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        return Err(fail(ERR_MOUNT_ETC));
    }
    if libc::mount(
        tmpfs,
        etc_path,
        tmpfs,
        libc::MS_NOSUID | libc::MS_NODEV,
        tmpfs_opts.cast(),
    ) != 0
    {
        return Err(fail(ERR_MOUNT_ETC));
    }

    // Re-expose all non-masked top-level /etc entries from stage_etc.
    for entry in &cfg.etc_entries {
        match &entry.kind {
            EtcEntryKind::Dir => {
                if libc::mkdir(entry.dst_in_etc.as_ptr(), 0o755) == 0 {
                    let _ = libc::mount(
                        entry.src_in_stage.as_ptr(),
                        entry.dst_in_etc.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    );
                }
            }
            EtcEntryKind::File => {
                let fd = libc::open(
                    entry.dst_in_etc.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                    0o644,
                );
                if fd >= 0 {
                    libc::close(fd);
                    let _ = libc::mount(
                        entry.src_in_stage.as_ptr(),
                        entry.dst_in_etc.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    );
                }
            }
            EtcEntryKind::Symlink(target) => {
                let _ = libc::symlink(target.as_ptr(), entry.dst_in_etc.as_ptr());
            }
        }
    }

    // Detach stage_etc so the original unmasked /etc is no longer reachable.
    // Fail closed if detaching fails so unmasked host /etc never remains accessible.
    if libc::umount2(stage_etc.as_ptr(), libc::MNT_DETACH) != 0 {
        return Err(fail(ERR_MOUNT_ETC));
    }

    // Create regular read-only masked files directly inside the tmpfs /etc.
    if let Err(errno) =
        write_new_readonly_file(b"/etc/localtime\0".as_ptr().cast(), localtime_bytes)
    {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno,
        });
    }
    if let Err(errno) =
        write_new_readonly_file(b"/etc/timezone\0".as_ptr().cast(), &cfg.timezone_file_bytes)
    {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno,
        });
    }
    if let Err(errno) = write_new_readonly_file(
        b"/etc/hosts\0".as_ptr().cast(),
        b"127.0.0.1 localhost\n::1 localhost\n",
    ) {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno,
        });
    }
    if let Err(errno) =
        write_new_readonly_file(b"/etc/hostname\0".as_ptr().cast(), b"zxcz-sandbox\n")
    {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno,
        });
    }
    if let Err(errno) =
        write_new_readonly_file(b"/etc/machine-id\0".as_ptr().cast(), SANDBOX_MACHINE_ID)
    {
        return Err(ChildNamespaceFailure {
            code: ERR_MOUNT_ETC,
            errno,
        });
    }

    // Lock the /etc tmpfs mount read-only so child processes cannot chmod or
    // modify /etc/{localtime,timezone,hosts,hostname,machine-id}.
    if libc::mount(
        std::ptr::null(),
        etc_path,
        std::ptr::null(),
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    ) != 0
    {
        return Err(fail(ERR_MOUNT_ETC));
    }

    // Also mask /var/lib/dbus/machine-id with the read-only synthetic /etc/machine-id
    // when present.
    if cfg.mask_dbus_machine_id {
        let src_mid = b"/etc/machine-id\0".as_ptr().cast::<libc::c_char>();
        let dst_mid = b"/var/lib/dbus/machine-id\0"
            .as_ptr()
            .cast::<libc::c_char>();
        if libc::mount(
            src_mid,
            dst_mid,
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_DBUS_MACHINE_ID));
        }
        let _ = libc::mount(
            std::ptr::null(),
            dst_mid,
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        );
    }

    // Mask /sys/class/net and /sys/devices/virtual/net with independent
    // read-only empty tmpfs mounts so no writable host backing directory exists.
    let empty_tmpfs_opts = b"mode=0555,size=4k\0".as_ptr().cast::<libc::c_char>();
    if cfg.mask_sys_class_net {
        let sys_net = b"/sys/class/net\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            tmpfs,
            sys_net,
            tmpfs,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            empty_tmpfs_opts.cast(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_NET));
        }
        if libc::mount(
            std::ptr::null(),
            sys_net,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_NET));
        }
    }
    if cfg.mask_sys_virtual_net {
        let virt_net = b"/sys/devices/virtual/net\0"
            .as_ptr()
            .cast::<libc::c_char>();
        if libc::mount(
            tmpfs,
            virt_net,
            tmpfs,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            empty_tmpfs_opts.cast(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_NET));
        }
        if libc::mount(
            std::ptr::null(),
            virt_net,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_NET));
        }
    }
    // Isolate /sys/fs/cgroup with a read-only empty tmpfs inside the child
    // mount namespace so a same-UID job cannot tamper with delegated cgroup
    // resource limits (memory.max / pids.max / cgroup.procs).
    if cfg.mask_sys_fs_cgroup {
        let sys_cg = b"/sys/fs/cgroup\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            tmpfs,
            sys_cg,
            tmpfs,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            empty_tmpfs_opts.cast(),
        ) != 0
        {
            if require_cgroup_ro {
                return Err(fail(ERR_MOUNT_NET));
            }
        } else if libc::mount(
            std::ptr::null(),
            sys_cg,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
            && require_cgroup_ro
        {
            return Err(fail(ERR_MOUNT_NET));
        }
    } else if require_cgroup_ro {
        return Err(fail(ERR_MOUNT_NET));
    }

    if cfg.mask_run_zxcz_runner_config {
        let runner_cfg_dir = b"/run/zxcz-runner/config\0".as_ptr().cast::<libc::c_char>();
        if libc::mount(
            tmpfs,
            runner_cfg_dir,
            tmpfs,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            empty_tmpfs_opts.cast(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_ETC));
        }
        if libc::mount(
            std::ptr::null(),
            runner_cfg_dir,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(fail(ERR_MOUNT_ETC));
        }
    }

    Ok(())
}

/// Verify inside the probe child that all promised isolation invariants hold:
/// 1. UTS hostname == `zxcz-sandbox`
/// 2. `/etc/localtime` is a regular non-symlink file
/// 3. `/etc/hosts` cannot be opened for writing (`EROFS`/`EACCES`)
/// 4. `/sys/class/net` (when masked) contains no interface entries
#[cfg(target_os = "linux")]
unsafe fn verify_isolation_in_probe_child(
    cfg: &LinuxNamespaceConfig,
) -> Result<(), ChildNamespaceFailure> {
    let fail_verify = |errno: i32| ChildNamespaceFailure {
        code: ERR_VERIFY,
        errno,
    };
    let mut name_buf = [0u8; 64];
    if libc::gethostname(name_buf.as_mut_ptr().cast(), name_buf.len()) != 0 {
        return Err(fail_verify(raw_errno()));
    }
    let expected = cfg.sandbox_hostname.as_bytes();
    if &name_buf[..expected.len()] != expected || name_buf[expected.len()] != 0 {
        return Err(fail_verify(0));
    }

    let mut st: libc::stat = std::mem::zeroed();
    if libc::lstat(b"/etc/localtime\0".as_ptr().cast(), &mut st) != 0 {
        return Err(fail_verify(raw_errno()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(fail_verify(0));
    }
    // Verify /etc/localtime starts with valid TZif magic and matches UTC zoneinfo.
    let lt_fd = libc::open(
        b"/etc/localtime\0".as_ptr().cast(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if lt_fd < 0 {
        return Err(fail_verify(raw_errno()));
    }
    let mut lt_hdr = [0u8; 4];
    let lt_n = libc::read(lt_fd, lt_hdr.as_mut_ptr().cast(), lt_hdr.len());
    let lt_err = if lt_n < 0 { raw_errno() } else { 0 };
    libc::close(lt_fd);
    if lt_n != 4 || &lt_hdr != b"TZif" {
        return Err(fail_verify(lt_err));
    }

    // Verify /etc/timezone matches the configured neutral timezone bytes.
    let tz_fd = libc::open(
        b"/etc/timezone\0".as_ptr().cast(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if tz_fd < 0 {
        return Err(fail_verify(raw_errno()));
    }
    let mut tz_buf = [0u8; 128];
    let tz_n = libc::read(tz_fd, tz_buf.as_mut_ptr().cast(), tz_buf.len());
    let tz_err = if tz_n < 0 { raw_errno() } else { 0 };
    libc::close(tz_fd);
    if tz_n != cfg.timezone_file_bytes.len() as isize
        || &tz_buf[..tz_n as usize] != cfg.timezone_file_bytes.as_slice()
    {
        return Err(fail_verify(tz_err));
    }

    // Verify /etc/machine-info, /etc/zxcz-runner, and /etc/webcodex are absent.
    for masked in [
        b"/etc/machine-info\0".as_slice(),
        b"/etc/zxcz-runner\0".as_slice(),
        b"/etc/webcodex\0".as_slice(),
    ] {
        let mut mi_st: libc::stat = std::mem::zeroed();
        if libc::lstat(masked.as_ptr().cast(), &mut mi_st) == 0 {
            return Err(fail_verify(0));
        }
    }

    let wr_fd = libc::open(
        b"/etc/hosts\0".as_ptr().cast(),
        libc::O_WRONLY | libc::O_CLOEXEC,
    );
    if wr_fd >= 0 {
        libc::close(wr_fd);
        return Err(fail_verify(0));
    }

    // Verify /etc/machine-id is the synthetic anonymous ID and differs from host.
    let mid_fd = libc::open(
        b"/etc/machine-id\0".as_ptr().cast(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if mid_fd < 0 {
        return Err(fail_verify(raw_errno()));
    }
    let mut mid_buf = [0u8; 64];
    let n = libc::read(mid_fd, mid_buf.as_mut_ptr().cast(), mid_buf.len());
    let mid_err = if n < 0 { raw_errno() } else { 0 };
    libc::close(mid_fd);
    if n != SANDBOX_MACHINE_ID.len() as isize || &mid_buf[..n as usize] != SANDBOX_MACHINE_ID {
        return Err(fail_verify(mid_err));
    }
    if let Some(host_mid) = cfg.host_machine_id_bytes.as_deref() {
        if host_mid != SANDBOX_MACHINE_ID && &mid_buf[..n as usize] == host_mid {
            return Err(fail_verify(0));
        }
    }

    if cfg.mask_dbus_machine_id {
        let dbus_fd = libc::open(
            b"/var/lib/dbus/machine-id\0".as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if dbus_fd < 0 {
            return Err(fail_verify(raw_errno()));
        }
        let mut dbus_buf = [0u8; 64];
        let dn = libc::read(dbus_fd, dbus_buf.as_mut_ptr().cast(), dbus_buf.len());
        let dbus_err = if dn < 0 { raw_errno() } else { 0 };
        libc::close(dbus_fd);
        if dn != SANDBOX_MACHINE_ID.len() as isize || &dbus_buf[..dn as usize] != SANDBOX_MACHINE_ID
        {
            return Err(fail_verify(dbus_err));
        }
    }

    if cfg.mask_sys_class_net {
        if let Err(errno) = verify_empty_readonly_dir(
            b"/sys/class/net\0".as_ptr().cast(),
            b"/sys/class/net/.probe\0".as_ptr().cast(),
        ) {
            return Err(fail_verify(errno));
        }
    }
    if cfg.mask_sys_virtual_net {
        if let Err(errno) = verify_empty_readonly_dir(
            b"/sys/devices/virtual/net\0".as_ptr().cast(),
            b"/sys/devices/virtual/net/.probe\0".as_ptr().cast(),
        ) {
            return Err(fail_verify(errno));
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn verify_empty_readonly_dir(
    dir_path: *const libc::c_char,
    probe_file: *const libc::c_char,
) -> Result<(), i32> {
    // Use raw open + SYS_getdents64 on a stack buffer instead of libc::opendir
    // so the post-fork probe child performs zero heap allocations.
    let fd = libc::open(
        dir_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if fd < 0 {
        return Err(raw_errno());
    }
    let mut buf = [0u8; 4096];
    let mut has_entries = false;
    loop {
        let nread = libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len());
        if nread < 0 {
            let err = raw_errno();
            if err == libc::EINTR {
                continue;
            }
            libc::close(fd);
            return Err(err);
        }
        if nread == 0 {
            break;
        }
        let nread = nread as usize;
        let mut pos = 0usize;
        while pos + 19 <= nread {
            // struct linux_dirent64: d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + d_name[]
            let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            if reclen < 19 || pos + reclen > nread {
                libc::close(fd);
                return Err(libc::EIO);
            }
            let name_slice = &buf[pos + 19..pos + reclen];
            let name_len = name_slice
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_slice.len());
            let d_name = &name_slice[..name_len];
            if d_name != b"." && d_name != b".." {
                has_entries = true;
                break;
            }
            pos += reclen;
        }
        if has_entries {
            break;
        }
    }
    libc::close(fd);
    if has_entries {
        return Err(0);
    }
    let probe_wr = libc::open(
        probe_file,
        libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
        0o600,
    );
    if probe_wr >= 0 {
        libc::close(probe_wr);
        return Err(0);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn classify_child_exit_failure(exit_code: i32, raw_errno: Option<i32>) -> LinuxNamespaceProbeError {
    let raw_errno = raw_errno.filter(|&e| e > 0);
    match exit_code {
        ERR_UNSHARE => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted,
            "unshare",
            raw_errno,
            None,
        ),
        ERR_SETGROUPS => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::IdMapUnavailable,
            "setgroups",
            raw_errno,
            None,
        ),
        ERR_ID_MAP_UID => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::IdMapUnavailable,
            "uid_map",
            raw_errno,
            None,
        ),
        ERR_ID_MAP_GID => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::IdMapUnavailable,
            "gid_map",
            raw_errno,
            None,
        ),
        ERR_HOSTNAME => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::HostnameIsolationUnavailable,
            "sethostname",
            raw_errno,
            None,
        ),
        ERR_MOUNT_PRIVATE => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
            "mount_root_private",
            raw_errno,
            None,
        ),
        ERR_MOUNT_ETC => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
            "mount_etc_tmpfs",
            raw_errno,
            None,
        ),
        ERR_MOUNT_DBUS_MACHINE_ID => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
            "mount_dbus_machine_id",
            raw_errno,
            None,
        ),
        ERR_MOUNT_NET => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
            "mount_sys_net",
            raw_errno,
            None,
        ),
        ERR_VERIFY => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeVerificationFailed,
            "verify_isolation",
            raw_errno,
            None,
        ),
        ERR_STAGE2_SECCOMP => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::SeccompBlocked,
            "stage2_seccomp",
            raw_errno,
            None,
        ),
        ERR_GET_DUMPABLE | ERR_ENABLE_DUMPABLE | ERR_RESTORE_DUMPABLE => {
            let stage = match exit_code {
                ERR_GET_DUMPABLE => "get_dumpable",
                ERR_ENABLE_DUMPABLE => "enable_dumpable",
                _ => "restore_dumpable",
            };
            LinuxNamespaceProbeError::new(
                LinuxNamespaceUnavailableReason::ProbeVerificationFailed,
                stage,
                raw_errno,
                None,
            )
        }
        _ => LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "probe_exit",
            raw_errno,
            None,
        ),
    }
}

#[cfg(target_os = "linux")]
fn classify_child_signal_failure(sig: i32) -> LinuxNamespaceProbeError {
    if sig == libc::SIGSYS {
        LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::SeccompBlocked,
            "seccomp_signal",
            None,
            Some(sig),
        )
    } else {
        LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "probe_signal",
            None,
            Some(sig),
        )
    }
}

#[cfg(target_os = "linux")]
const PROBE_CHILD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(target_os = "linux")]
const PROBE_CHILD_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(5);
#[cfg(target_os = "linux")]
const PROBE_CHILD_KILL_REAP_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

#[cfg(target_os = "linux")]
fn write_probe_failure_to_pipe(write_fd: libc::c_int, failure: ChildNamespaceFailure) {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&failure.code.to_ne_bytes());
    payload[4..8].copy_from_slice(&failure.errno.to_ne_bytes());
    unsafe {
        let _ = libc::write(write_fd, payload.as_ptr().cast(), payload.len());
    }
}

/// Fork a probe child that runs `child_fn`, wait for it with a strict deadline
/// (`SIGKILL` + bounded reap if stuck), drain any non-blocking `(code, errno)`
/// diagnostic payload, and classify exit or signal failures cleanly.
#[cfg(target_os = "linux")]
fn reap_pid_blocking(pid: libc::pid_t) {
    let mut bg_status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(pid, &mut bg_status, 0) };
        if w == pid {
            if libc::WIFEXITED(bg_status) || libc::WIFSIGNALED(bg_status) {
                break;
            }
            continue;
        }
        if w < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
}

#[cfg(target_os = "linux")]
const PROBE_REAPER_MAX_PENDING_PIDS: usize = 256;

#[cfg(target_os = "linux")]
const PROBE_REAPER_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

/// Non-blocking single-PID reap attempt (`waitpid(..., WNOHANG)` with `EINTR`
/// retry). Returns `true` when the child has been fully reaped (or is already
/// `ECHILD`), and `false` if it is still running/unreapable.
#[cfg(target_os = "linux")]
fn try_reap_pid_nonblocking(pid: libc::pid_t) -> bool {
    let mut status: libc::c_int = 0;
    loop {
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return true;
            }
            continue;
        }
        if w == 0 {
            return false;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        // `ECHILD` (already reaped) or non-retryable error: stop tracking.
        return true;
    }
}

/// Event loop for the shared probe reaper thread. Maintains a bounded set of
/// pending PIDs and sweeps all of them with `WNOHANG` so a head-of-line child
/// stuck in an uninterruptible kernel state can never block reaping of
/// subsequently exited probe children.
#[cfg(target_os = "linux")]
fn run_probe_reaper_loop(rx: std::sync::mpsc::Receiver<libc::pid_t>) {
    let mut pending: Vec<libc::pid_t> = Vec::new();
    let mut disconnected = false;
    loop {
        if pending.is_empty() {
            if disconnected {
                break;
            }
            match rx.recv() {
                Ok(pid) => {
                    if !pending.contains(&pid) {
                        pending.push(pid);
                    }
                }
                Err(_) => break,
            }
        }
        while !disconnected && pending.len() < PROBE_REAPER_MAX_PENDING_PIDS {
            match rx.try_recv() {
                Ok(pid) => {
                    if !pending.contains(&pid) {
                        pending.push(pid);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        pending.retain(|&pid| !try_reap_pid_nonblocking(pid));
        if pending.is_empty() {
            continue;
        }
        if disconnected {
            std::thread::sleep(PROBE_REAPER_POLL_INTERVAL);
        } else if pending.len() < PROBE_REAPER_MAX_PENDING_PIDS {
            match rx.recv_timeout(PROBE_REAPER_POLL_INTERVAL) {
                Ok(pid) => {
                    if !pending.contains(&pid) {
                        pending.push(pid);
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    disconnected = true;
                }
            }
        } else {
            std::thread::sleep(PROBE_REAPER_POLL_INTERVAL);
        }
    }
}

/// Ensure a single shared background reaper thread is running BEFORE `fork()`,
/// so hitting container `pids.max` or thread limits cannot silently drop a
/// timed-out probe child and leave a permanent zombie behind.
#[cfg(target_os = "linux")]
fn ensure_probe_reaper_channel() -> Result<&'static std::sync::mpsc::Sender<libc::pid_t>, i32> {
    static REAPER: std::sync::OnceLock<Result<std::sync::mpsc::Sender<libc::pid_t>, i32>> =
        std::sync::OnceLock::new();
    REAPER
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel::<libc::pid_t>();
            std::thread::Builder::new()
                .name("zxcz-ns-probe-reaper".to_string())
                .spawn(move || run_probe_reaper_loop(rx))
                .map(|_| tx)
                .map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))
        })
        .as_ref()
        .map_err(|&errno| errno)
}

#[cfg(target_os = "linux")]
fn run_bounded_probe_child<F>(
    timeout: std::time::Duration,
    child_fn: F,
) -> Result<(), LinuxNamespaceProbeError>
where
    F: FnOnce() -> Result<(), ChildNamespaceFailure>,
{
    let reaper_tx = ensure_probe_reaper_channel().map_err(|errno| {
        LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "reaper_init",
            Some(errno),
            None,
        )
    })?;
    let mut diag_pipe = [-1 as libc::c_int; 2];
    let has_pipe = unsafe { libc::pipe2(diag_pipe.as_mut_ptr(), libc::O_CLOEXEC) } == 0;
    if has_pipe {
        // Keep read end non-blocking in parent so draining after waitpid can
        // never hang even if a grandchild or kernel path left a descriptor open.
        unsafe {
            let flags = libc::fcntl(diag_pipe[0], libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(diag_pipe[0], libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = unsafe { raw_errno() };
        if has_pipe {
            unsafe {
                libc::close(diag_pipe[0]);
                libc::close(diag_pipe[1]);
            }
        }
        return Err(LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "fork",
            Some(err),
            None,
        ));
    }
    if pid == 0 {
        unsafe {
            let _ = libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0,
                0,
                0,
            );
        }
        if has_pipe {
            unsafe { libc::close(diag_pipe[0]) };
        }
        match child_fn() {
            Ok(()) => {
                if has_pipe {
                    unsafe { libc::close(diag_pipe[1]) };
                }
                unsafe { libc::_exit(0) };
            }
            Err(failure) => {
                if has_pipe {
                    write_probe_failure_to_pipe(diag_pipe[1], failure);
                    unsafe { libc::close(diag_pipe[1]) };
                }
                unsafe { libc::_exit(failure.code) };
            }
        }
    }

    if has_pipe {
        unsafe { libc::close(diag_pipe[1]) };
    }

    let deadline = std::time::Instant::now() + timeout;
    let mut status: libc::c_int = 0;
    let mut reaped = false;
    let mut wait_err: Option<i32> = None;
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            reaped = true;
            break;
        }
        if waited < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            wait_err = err.raw_os_error();
            break;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
            }
            let mut reaped_after_kill = false;
            let reap_deadline = std::time::Instant::now() + PROBE_CHILD_KILL_REAP_TIMEOUT;
            loop {
                let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if w == pid {
                    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                        reaped_after_kill = true;
                        break;
                    }
                    continue;
                }
                if w < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::ECHILD) {
                        reaped_after_kill = true;
                    }
                    break;
                }
                if std::time::Instant::now() >= reap_deadline {
                    break;
                }
                std::thread::sleep(PROBE_CHILD_POLL_INTERVAL);
            }
            if !reaped_after_kill {
                // Hand off to the pre-initialized shared reaper thread; if
                // delivery ever fails, fall back to a synchronous blocking reap
                // so a timed-out probe child is never abandoned as a zombie.
                if reaper_tx.send(pid).is_err() {
                    reap_pid_blocking(pid);
                }
            }
            if has_pipe {
                unsafe { libc::close(diag_pipe[0]) };
            }
            return Err(LinuxNamespaceProbeError::new(
                LinuxNamespaceUnavailableReason::ProbeFailed,
                "probe_timeout",
                Some(libc::ETIMEDOUT),
                None,
            ));
        }
        std::thread::sleep(PROBE_CHILD_POLL_INTERVAL.min(deadline - now));
    }

    let mut pipe_errno: Option<i32> = None;
    if has_pipe {
        let mut payload = [0u8; 8];
        let mut filled = 0usize;
        while filled < payload.len() {
            let n = unsafe {
                libc::read(
                    diag_pipe[0],
                    payload[filled..].as_mut_ptr().cast(),
                    payload.len() - filled,
                )
            };
            if n > 0 {
                filled += n as usize;
            } else if n < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            } else {
                break;
            }
        }
        unsafe { libc::close(diag_pipe[0]) };
        if filled == payload.len() {
            let errno = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
            if errno > 0 {
                pipe_errno = Some(errno);
            }
        }
    }

    if !reaped {
        return Err(LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "waitpid",
            wait_err.or(pipe_errno),
            None,
        ));
    }
    if libc::WIFSIGNALED(status) {
        return Err(classify_child_signal_failure(libc::WTERMSIG(status)));
    }
    if !libc::WIFEXITED(status) {
        return Err(LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::ProbeFailed,
            "wait_status",
            pipe_errno,
            None,
        ));
    }
    let code = libc::WEXITSTATUS(status);
    if code == 0 {
        Ok(())
    } else {
        Err(classify_child_exit_failure(code, pipe_errno))
    }
}

/// Probe whether this host kernel permits unprivileged user+UTS+mount
/// namespace isolation and verify every promised isolation invariant, returning
/// structured non-sensitive failure diagnostics when unavailable.
pub fn probe_linux_namespace_isolation_detailed(
    cfg: &LinuxNamespaceConfig,
) -> Result<(), LinuxNamespaceProbeError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        Err(LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::UnsupportedPlatform,
            "platform",
            None,
            None,
        ))
    }
    #[cfg(target_os = "linux")]
    {
        if cfg.localtime_zoneinfo_bytes.is_none() {
            return Err(LinuxNamespaceProbeError::new(
                LinuxNamespaceUnavailableReason::UtcZoneinfoUnavailable,
                "zoneinfo",
                Some(libc::ENOENT),
                None,
            ));
        }
        let filter = prepare_stage2_for_probe()?;
        run_bounded_probe_child(PROBE_CHILD_TIMEOUT, || unsafe {
            apply_linux_namespace_in_child(cfg)?;
            apply_stage2_in_probe(&filter)?;
            verify_isolation_in_probe_child(cfg)
        })
    }
}

#[cfg(target_os = "linux")]
fn prepare_stage2_for_probe() -> Result<PreparedSeccompFilter, LinuxNamespaceProbeError> {
    PreparedSeccompFilter::prepare(SandboxEnforcementMode::HardRequirement)
        .map_err(|err| classify_child_exit_failure(ERR_STAGE2_SECCOMP, err.raw_os_error()))
}

#[cfg(target_os = "linux")]
unsafe fn apply_stage2_in_probe(
    filter: &PreparedSeccompFilter,
) -> Result<(), ChildNamespaceFailure> {
    filter
        .apply_in_child()
        .map_err(|errno| ChildNamespaceFailure {
            code: ERR_STAGE2_SECCOMP,
            errno,
        })
}

/// Check whether the mandatory Linux child filter can be loaded even without
/// namespace isolation. The Runner performs this check before accepting work.
#[cfg(target_os = "linux")]
pub fn probe_linux_stage2_seccomp() -> Result<(), LinuxNamespaceProbeError> {
    let filter = prepare_stage2_for_probe()?;
    run_bounded_probe_child(PROBE_CHILD_TIMEOUT, || unsafe {
        apply_stage2_in_probe(&filter)
    })
    .map_err(|mut error| {
        if error.signal == Some(libc::SIGSYS) {
            // This probe only installs Stage 2. An outer policy can kill
            // the child instead of returning an errno from prctl.
            error.stage = "stage2_seccomp";
        }
        error
    })
}

/// Probe whether this host kernel permits read-only `/sys/fs/cgroup` isolation
/// inside the child mount namespace (required before enabling per-job cgroups v2
/// hard limits so a same-UID job cannot tamper with its own limits).
pub fn probe_linux_namespace_cgroup_ro_isolated(cfg: &LinuxNamespaceConfig) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        false
    }
    #[cfg(target_os = "linux")]
    {
        if cfg.localtime_zoneinfo_bytes.is_none() || !cfg.mask_sys_fs_cgroup {
            return false;
        }
        run_bounded_probe_child(PROBE_CHILD_TIMEOUT, || {
            unsafe { apply_linux_namespace_in_child_with_cgroup_policy(cfg, true)? };
            unsafe { verify_isolation_in_probe_child(cfg) }
        })
        .is_ok()
    }
}

/// Probe whether this host kernel permits unprivileged user+UTS+mount
/// namespace isolation and verify every promised isolation invariant.
pub fn probe_linux_namespace_isolation(
    cfg: &LinuxNamespaceConfig,
) -> Result<(), LinuxNamespaceUnavailableReason> {
    probe_linux_namespace_isolation_detailed(cfg).map_err(|err| err.reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManagedChild, SpawnOptions};
    use std::process::{Command, Stdio};

    #[test]
    fn probe_reports_clear_status_and_isolates_when_supported() {
        let tmp = tempfile::tempdir().unwrap();
        let stage_etc = tmp.path().join("etc-stage");
        std::fs::create_dir(&stage_etc).unwrap();

        let cfg = LinuxNamespaceConfig::prepare(Some(&stage_etc)).unwrap();

        match probe_linux_namespace_isolation(&cfg) {
            Ok(()) => {
                let mut cmd = Command::new("sh");
                cmd.arg("-c")
                    .arg("unset TZ; printf '%s|%s|%s' \"$(uname -n)\" \"$(date +%Z%z)\" \"$(readlink /etc/localtime 2>/dev/null || echo not-symlink)\"")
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
                    stdout == "zxcz-sandbox|UTC+0000|not-symlink"
                        || stdout == "zxcz-sandbox|GMT+0000|not-symlink",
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

    #[test]
    fn prepare_with_timezone_sets_configured_tz_and_falls_back_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let stage_etc = tmp.path().join("etc-stage");
        std::fs::create_dir(&stage_etc).unwrap();

        // Reject malformed timezone identifiers fail-closed.
        for bad in ["", "/UTC", "../etc/passwd", "America/../UTC", "UTC;id"] {
            assert!(
                LinuxNamespaceConfig::prepare_with_timezone(Some(&stage_etc), bad).is_err(),
                "expected prepare_with_timezone to reject {bad:?}"
            );
        }

        // Valid timezone America/Phoenix sets /etc/timezone and loads TZif bytes.
        let phoenix_cfg =
            LinuxNamespaceConfig::prepare_with_timezone(Some(&stage_etc), "America/Phoenix")
                .unwrap();
        assert_eq!(phoenix_cfg.timezone_file_bytes, b"America/Phoenix\n");
        if Path::new("/usr/share/zoneinfo/America/Phoenix").is_file() {
            let expected_tzif = std::fs::read("/usr/share/zoneinfo/America/Phoenix").unwrap();
            assert_eq!(
                phoenix_cfg.localtime_zoneinfo_bytes.as_deref(),
                Some(expected_tzif.as_slice())
            );
        }
        if probe_linux_namespace_isolation(&phoenix_cfg).is_ok() {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg("unset TZ; printf '%s|%s' \"$(cat /etc/timezone)\" \"$(date +%z)\"")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let options =
                SpawnOptions::new().with_linux_namespace(std::sync::Arc::new(phoenix_cfg));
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
            if Path::new("/usr/share/zoneinfo/America/Phoenix").is_file() {
                assert_eq!(stdout, "America/Phoenix|-0700");
            } else {
                assert_eq!(stdout, "America/Phoenix|+0000");
            }
        }

        // Syntactically valid timezone without a zoneinfo file safely falls back to UTC TZif.
        let missing_zone_cfg =
            LinuxNamespaceConfig::prepare_with_timezone(Some(&stage_etc), "Etc/NoSuchZoneFallback")
                .unwrap();
        assert_eq!(
            missing_zone_cfg.timezone_file_bytes,
            b"Etc/NoSuchZoneFallback\n"
        );
        if let Some(utc_bytes) = resolve_zoneinfo_bytes("UTC") {
            assert_eq!(
                missing_zone_cfg.localtime_zoneinfo_bytes.as_deref(),
                Some(utc_bytes.as_slice())
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restricted_container_failure_classification_is_explicit_and_non_sensitive() {
        let eperm = classify_child_exit_failure(ERR_UNSHARE, Some(libc::EPERM));
        assert_eq!(
            eperm.reason,
            LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted
        );
        assert_eq!(eperm.stage, "unshare");
        let summary = eperm.diagnostic_summary();
        assert!(
            summary.contains("reason=unprivileged_userns_restricted"),
            "{summary}"
        );
        assert!(summary.contains("stage=unshare"), "{summary}");
        assert!(summary.contains("errno=EPERM("), "{summary}");
        assert!(eperm.remediation_hint().contains("CAP_SYS_ADMIN"));

        let enospc = classify_child_exit_failure(ERR_UNSHARE, Some(libc::ENOSPC));
        assert!(enospc.remediation_hint().contains("max_user_namespaces"));

        let enosys = classify_child_exit_failure(ERR_UNSHARE, Some(libc::ENOSYS));
        assert!(enosys.diagnostic_summary().contains("errno=ENOSYS("));
        assert!(enosys.remediation_hint().contains("seccomp"));

        let sigsys = classify_child_signal_failure(libc::SIGSYS);
        assert_eq!(
            sigsys.reason,
            LinuxNamespaceUnavailableReason::SeccompBlocked
        );
        let sig_summary = sigsys.diagnostic_summary();
        assert!(
            sig_summary.contains("reason=seccomp_blocked"),
            "{sig_summary}"
        );
        assert!(sig_summary.contains("signal=SIGSYS("), "{sig_summary}");
        assert!(sigsys.remediation_hint().contains("seccomp"));

        let gid_err = classify_child_exit_failure(ERR_ID_MAP_GID, Some(libc::EPERM));
        assert_eq!(
            gid_err.reason,
            LinuxNamespaceUnavailableReason::IdMapUnavailable
        );
        assert_eq!(gid_err.stage, "gid_map");

        let mount_err = classify_child_exit_failure(ERR_MOUNT_ETC, Some(libc::EROFS));
        assert_eq!(
            mount_err.reason,
            LinuxNamespaceUnavailableReason::MountNamespaceUnavailable
        );
        assert_eq!(mount_err.stage, "mount_etc_tmpfs");
        assert!(mount_err.diagnostic_summary().contains("errno=EROFS("));

        let verify_err = classify_child_exit_failure(ERR_VERIFY, None);
        assert_eq!(
            verify_err.reason,
            LinuxNamespaceUnavailableReason::ProbeVerificationFailed
        );
        assert_eq!(verify_err.stage, "verify_isolation");

        let setgroups_err = classify_child_exit_failure(ERR_SETGROUPS, Some(libc::EPERM));
        assert_eq!(
            setgroups_err.reason,
            LinuxNamespaceUnavailableReason::IdMapUnavailable
        );
        assert_eq!(setgroups_err.stage, "setgroups");

        for (code, stage) in [
            (ERR_GET_DUMPABLE, "get_dumpable"),
            (ERR_ENABLE_DUMPABLE, "enable_dumpable"),
            (ERR_RESTORE_DUMPABLE, "restore_dumpable"),
        ] {
            let error = classify_child_exit_failure(code, Some(libc::EPERM));
            assert_eq!(
                error.reason,
                LinuxNamespaceUnavailableReason::ProbeVerificationFailed
            );
            assert_eq!(error.stage, stage);
            assert_eq!(error.raw_errno, Some(libc::EPERM));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bounded_probe_child_handles_eperm_sigsys_and_timeout_without_hanging() {
        // 1. Real child returning ERR_UNSHARE + EPERM over diagnostic pipe.
        let eperm = run_bounded_probe_child(std::time::Duration::from_secs(2), || {
            Err(ChildNamespaceFailure {
                code: ERR_UNSHARE,
                errno: libc::EPERM,
            })
        })
        .expect_err("expected EPERM probe error");
        assert_eq!(
            eperm.reason,
            LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted
        );
        assert_eq!(eperm.stage, "unshare");
        assert_eq!(eperm.raw_errno, Some(libc::EPERM));

        // 2. Real child terminated by SIGSYS (simulating seccomp SCMP_ACT_KILL).
        let sigsys = run_bounded_probe_child(std::time::Duration::from_secs(2), || {
            unsafe {
                libc::raise(libc::SIGSYS);
            }
            Ok(())
        })
        .expect_err("expected SIGSYS seccomp error");
        assert_eq!(
            sigsys.reason,
            LinuxNamespaceUnavailableReason::SeccompBlocked
        );
        assert_eq!(sigsys.signal, Some(libc::SIGSYS));

        // 3. Real stuck child is killed and fully reaped (zero zombie residue)
        // within bounded deadline.
        let mut pid_pipe = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(pid_pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let started = std::time::Instant::now();
        let timeout = run_bounded_probe_child(std::time::Duration::from_millis(80), || {
            let child_pid = unsafe { libc::getpid() };
            let bytes = child_pid.to_ne_bytes();
            unsafe {
                let _ = libc::write(pid_pipe[1], bytes.as_ptr().cast(), bytes.len());
                libc::close(pid_pipe[1]);
                libc::sleep(30);
            }
            Ok(())
        })
        .expect_err("expected probe_timeout error");
        unsafe { libc::close(pid_pipe[1]) };
        let mut pid_bytes = [0u8; 4];
        let n = unsafe { libc::read(pid_pipe[0], pid_bytes.as_mut_ptr().cast(), pid_bytes.len()) };
        unsafe { libc::close(pid_pipe[0]) };
        assert_eq!(n, 4, "child must have reported its pid before sleeping");
        let child_pid = libc::pid_t::from_ne_bytes(pid_bytes);
        assert_eq!(timeout.reason, LinuxNamespaceUnavailableReason::ProbeFailed);
        assert_eq!(timeout.stage, "probe_timeout");
        assert_eq!(timeout.raw_errno, Some(libc::ETIMEDOUT));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "stuck probe child must be reaped promptly, took {:?}",
            started.elapsed()
        );
        // Verify child has been completely reaped (kill(pid, 0) returns ESRCH,
        // NOT 0 which would indicate a live process or unreaped zombie).
        assert_eq!(
            unsafe { libc::kill(child_pid, 0) },
            -1,
            "timed-out probe child pid {child_pid} must be fully reaped (no zombie)"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_probe_reaper_does_not_head_of_line_block_behind_unexited_child() {
        let (tx, rx) = std::sync::mpsc::channel::<libc::pid_t>();
        let reaper = std::thread::spawn(move || run_probe_reaper_loop(rx));

        // Child 1 stays alive (simulating a head-of-line child stuck in kernel
        // wait); Child 2 exits immediately and must still be reaped promptly.
        let pid_slow = unsafe { libc::fork() };
        assert!(pid_slow >= 0, "fork slow child");
        if pid_slow == 0 {
            unsafe {
                libc::sleep(30);
                libc::_exit(0);
            }
        }
        let pid_fast = unsafe { libc::fork() };
        assert!(pid_fast >= 0, "fork fast child");
        if pid_fast == 0 {
            unsafe { libc::_exit(0) };
        }

        tx.send(pid_slow).unwrap();
        tx.send(pid_fast).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut fast_reaped = false;
        while std::time::Instant::now() < deadline {
            if unsafe { libc::kill(pid_fast, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                fast_reaped = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            fast_reaped,
            "exited second probe child must be reaped even while head-of-line child is still alive"
        );
        assert_eq!(
            unsafe { libc::kill(pid_slow, 0) },
            0,
            "first child should still be alive while second child was reaped"
        );

        // Terminate first child and verify the reaper cleans it up and exits.
        unsafe {
            let _ = libc::kill(pid_slow, libc::SIGKILL);
        }
        drop(tx);
        reaper.join().expect("reaper thread must exit cleanly");
        assert_eq!(unsafe { libc::kill(pid_slow, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn masked_etc_names_includes_webcodex_and_zxcz_runner() {
        assert!(MASKED_ETC_NAMES.contains(&"webcodex"));
        assert!(MASKED_ETC_NAMES.contains(&"zxcz-runner"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uid_gid_map_preserves_and_rearms_pr_set_pdeathsig() {
        let stage = tempfile::tempdir().unwrap();
        let cfg = LinuxNamespaceConfig::prepare(Some(stage.path()))
            .expect("prepare namespace config")
            .with_pdeathsig(libc::SIGKILL);
        if probe_linux_namespace_isolation_detailed(&cfg).is_err() {
            // Host/container restricts unprivileged user namespaces.
            return;
        }
        let result = run_bounded_probe_child(std::time::Duration::from_secs(2), || unsafe {
            apply_linux_namespace_in_child(&cfg)?;
            let mut active_sig: libc::c_int = 0;
            if libc::prctl(
                libc::PR_GET_PDEATHSIG,
                (&mut active_sig as *mut libc::c_int).cast::<libc::c_void>(),
                0,
                0,
                0,
            ) != 0
            {
                return Err(ChildNamespaceFailure {
                    code: ERR_VERIFY,
                    errno: raw_errno(),
                });
            }
            if active_sig != libc::SIGKILL {
                return Err(ChildNamespaceFailure {
                    code: ERR_VERIFY,
                    errno: libc::EINVAL,
                });
            }
            Ok(())
        });
        assert!(
            result.is_ok(),
            "PR_SET_PDEATHSIG must stay armed after uid_map/gid_map write: {result:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn id_map_window_restores_dumpable_and_prioritizes_restore_errors() {
        use std::cell::Cell;

        let map_error = Err(ChildNamespaceFailure {
            code: ERR_ID_MAP_GID,
            errno: libc::EINVAL,
        });
        for map_result in [Ok(()), map_error] {
            for restore_result in [Ok(()), Err(libc::EPERM)] {
                let dumpable = Cell::new(0);
                let restore_attempted = Cell::new(false);
                let result = write_id_maps_with_dumpable_restored(
                    0,
                    |value| {
                        if value == 0 {
                            restore_attempted.set(true);
                            restore_result?;
                        }
                        dumpable.set(value);
                        Ok(())
                    },
                    || {
                        assert_eq!(dumpable.get(), 1);
                        map_result
                    },
                );
                assert!(restore_attempted.get());
                match restore_result {
                    Ok(()) => {
                        assert_eq!(dumpable.get(), 0);
                        assert_eq!(result, map_result);
                    }
                    Err(errno) => assert_eq!(
                        result,
                        Err(ChildNamespaceFailure {
                            code: ERR_RESTORE_DUMPABLE,
                            errno,
                        })
                    ),
                }
            }
        }

        let error = write_id_maps_with_dumpable_restored(
            0,
            |value| {
                assert_eq!(value, 1);
                Err(libc::EPERM)
            },
            || panic!("must not write maps if enabling dumpable fails"),
        );
        assert_eq!(
            error,
            Err(ChildNamespaceFailure {
                code: ERR_ENABLE_DUMPABLE,
                errno: libc::EPERM,
            })
        );
        for prev_dumpable in [1, 2] {
            assert_eq!(
                write_id_maps_with_dumpable_restored(
                    prev_dumpable,
                    |_| panic!("must preserve nonzero dumpable state"),
                    || map_error,
                ),
                map_error
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn parse_single_id_map_line(bytes: &[u8]) -> Option<(u32, u32, u32)> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let first = lines.next()?;
        if lines.next().is_some() {
            return None;
        }
        let mut parts = first.split_whitespace();
        let inside = parts.next()?.parse::<u32>().ok()?;
        let outside = parts.next()?.parse::<u32>().ok()?;
        let length = parts.next()?.parse::<u32>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some((inside, outside, length))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uid_gid_map_succeeds_under_pr_set_dumpable_zero_and_restores_dumpable() {
        let stage = tempfile::tempdir().unwrap();
        let mut cfg =
            LinuxNamespaceConfig::prepare(Some(stage.path())).expect("prepare namespace cfg");
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        let run = |cfg: &LinuxNamespaceConfig, initial_dumpable| {
            run_bounded_probe_child(std::time::Duration::from_secs(2), || unsafe {
                let zero = 0 as libc::c_ulong;
                if libc::prctl(
                    libc::PR_SET_DUMPABLE,
                    initial_dumpable as libc::c_ulong,
                    zero,
                    zero,
                    zero,
                ) != 0
                {
                    return Err(ChildNamespaceFailure {
                        code: ERR_VERIFY,
                        errno: raw_errno(),
                    });
                }

                let apply_result = apply_linux_namespace_in_child(cfg);
                // Observe the flag in the same child, before exec or exit,
                // even if namespace setup failed.
                if libc::prctl(libc::PR_GET_DUMPABLE, zero, zero, zero, zero) != initial_dumpable {
                    return Err(ChildNamespaceFailure {
                        code: ERR_RESTORE_DUMPABLE,
                        errno: libc::EINVAL,
                    });
                }
                apply_result?;

                // Verify /proc/self/uid_map and /proc/self/gid_map each
                // contain strictly a single mapping line matching
                // (euid, euid, 1) / (egid, egid, 1).
                for (map_path, expected_id) in [
                    (
                        b"/proc/self/uid_map\0".as_ptr().cast::<libc::c_char>(),
                        euid,
                    ),
                    (
                        b"/proc/self/gid_map\0".as_ptr().cast::<libc::c_char>(),
                        egid,
                    ),
                ] {
                    let fd = libc::open(map_path, libc::O_RDONLY | libc::O_CLOEXEC);
                    if fd < 0 {
                        return Err(ChildNamespaceFailure {
                            code: ERR_VERIFY,
                            errno: raw_errno(),
                        });
                    }
                    let mut buf = [0u8; 128];
                    let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
                    let err = if n < 0 { raw_errno() } else { 0 };
                    libc::close(fd);
                    if n <= 0 {
                        return Err(ChildNamespaceFailure {
                            code: ERR_VERIFY,
                            errno: err,
                        });
                    }
                    if parse_single_id_map_line(&buf[..n as usize])
                        != Some((expected_id, expected_id, 1))
                    {
                        return Err(ChildNamespaceFailure {
                            code: ERR_VERIFY,
                            errno: libc::EINVAL,
                        });
                    }
                }
                Ok(())
            })
        };

        let baseline = run(&cfg, 1);
        let hardened = run(&cfg, 0);
        eprintln!("uid_gid_map_dumpable_test: euid={euid} egid={egid} baseline={baseline:?} hardened={hardened:?}");
        match baseline {
            Ok(()) => {
                hardened.expect("a working baseline must also work with dumpable=0");

                // Fail after the UID map is accepted. The same child checks
                // restoration before reporting the GID-map error.
                cfg.gid_map = b"invalid\n".to_vec();
                let err = run(&cfg, 0).expect_err("malformed GID map must fail");
                assert_eq!(err.stage, "gid_map", "{err:?}");
                assert_eq!(err.raw_errno, Some(libc::EINVAL), "{err:?}");
            }
            Err(baseline_err) => {
                assert!(
                    baseline_err.reason
                        == LinuxNamespaceUnavailableReason::UnprivilegedUsernsRestricted
                        || (baseline_err.reason
                            == LinuxNamespaceUnavailableReason::IdMapUnavailable
                            && matches!(baseline_err.raw_errno, Some(libc::EACCES | libc::EPERM))),
                    "unexpected baseline failure: {baseline_err:?}"
                );
                let hardened_err =
                    hardened.expect_err("host restriction must also apply with dumpable=0");
                assert_eq!(hardened_err.stage, baseline_err.stage);
                assert_eq!(hardened_err.raw_errno, baseline_err.raw_errno);
            }
        }
    }
}
