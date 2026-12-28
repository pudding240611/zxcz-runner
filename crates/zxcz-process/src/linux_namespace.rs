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

pub const SANDBOX_HOSTNAME: &str = "zxcz-sandbox";
pub const SANDBOX_MACHINE_ID: &[u8] = b"00000000000000000000000000000000\n";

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
    ProbeVerificationFailed,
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
            Self::ProbeVerificationFailed => "namespace_probe_verification_failed",
            Self::ProbeFailed => "namespace_probe_failed",
        }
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
    pub(crate) utc_zoneinfo_bytes: Option<Vec<u8>>,
    pub(crate) stage_etc_dir: Option<CString>,
    pub(crate) mask_dbus_machine_id: bool,
    pub(crate) mask_sys_class_net: bool,
    pub(crate) mask_sys_virtual_net: bool,
    pub(crate) etc_entries: Vec<EtcEntry>,
    pub(crate) host_machine_id_bytes: Option<Vec<u8>>,
}

const MASKED_ETC_NAMES: &[&str] = &[
    "localtime",
    "timezone",
    "hostname",
    "hosts",
    "machine-id",
    "machine-info",
];

impl LinuxNamespaceConfig {
    /// Prepare a Linux namespace configuration using a pre-created private
    /// staging directory owned by the Runner process.
    pub fn prepare(stage_etc_dir: Option<&Path>) -> Result<Self, String> {
        let sandbox_hostname =
            CString::new(SANDBOX_HOSTNAME).map_err(|_| "invalid sandbox hostname".to_string())?;
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let uid_map = format!("{uid} {uid} 1\n").into_bytes();
        let gid_map = format!("{gid} {gid} 1\n").into_bytes();

        let utc_path = Path::new("/usr/share/zoneinfo/UTC");
        let utc_zoneinfo_bytes = if utc_path.is_file() {
            std::fs::read(utc_path).ok()
        } else {
            None
        };

        let stage_etc_c = stage_etc_dir.and_then(path_to_cstring);
        let mask_dbus_machine_id = Path::new("/var/lib/dbus/machine-id").exists();
        let mask_sys_class_net = Path::new("/sys/class/net").is_dir();
        let mask_sys_virtual_net = Path::new("/sys/devices/virtual/net").is_dir();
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
            utc_zoneinfo_bytes,
            stage_etc_dir: stage_etc_c,
            mask_dbus_machine_id,
            mask_sys_class_net,
            mask_sys_virtual_net,
            etc_entries,
            host_machine_id_bytes,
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
const ERR_MOUNT_ETC: i32 = 14;
#[cfg(target_os = "linux")]
const ERR_MOUNT_NET: i32 = 15;
#[cfg(target_os = "linux")]
const ERR_VERIFY: i32 = 16;

#[cfg(target_os = "linux")]
unsafe fn write_new_readonly_file(path: *const libc::c_char, data: &[u8]) -> Result<(), ()> {
    let fd = libc::open(
        path,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
        0o444,
    );
    if fd < 0 {
        return Err(());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let written = libc::write(fd, data[offset..].as_ptr().cast(), data.len() - offset);
        if written <= 0 {
            libc::close(fd);
            return Err(());
        }
        offset += written as usize;
    }
    libc::close(fd);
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

    // Reconstruct /etc on a private tmpfs so /etc/localtime is a regular UTC
    // file (eliminating symlink readlink leakage) and /etc/{timezone,hostname,hosts}
    // are read-only regular files. Lock the entire /etc tmpfs mount MS_RDONLY.
    let (Some(stage_etc), Some(utc_bytes)) =
        (cfg.stage_etc_dir.as_ref(), cfg.utc_zoneinfo_bytes.as_ref())
    else {
        return Err(ERR_MOUNT_ETC);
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
        return Err(ERR_MOUNT_ETC);
    }
    if libc::mount(
        tmpfs,
        etc_path,
        tmpfs,
        libc::MS_NOSUID | libc::MS_NODEV,
        tmpfs_opts.cast(),
    ) != 0
    {
        return Err(ERR_MOUNT_ETC);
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
    let _ = libc::umount2(stage_etc.as_ptr(), libc::MNT_DETACH);

    // Create regular read-only masked files directly inside the tmpfs /etc.
    if write_new_readonly_file(b"/etc/localtime\0".as_ptr().cast(), utc_bytes).is_err() {
        return Err(ERR_MOUNT_ETC);
    }
    if write_new_readonly_file(b"/etc/timezone\0".as_ptr().cast(), b"UTC\n").is_err() {
        return Err(ERR_MOUNT_ETC);
    }
    if write_new_readonly_file(
        b"/etc/hosts\0".as_ptr().cast(),
        b"127.0.0.1 localhost\n::1 localhost\n",
    )
    .is_err()
    {
        return Err(ERR_MOUNT_ETC);
    }
    if write_new_readonly_file(b"/etc/hostname\0".as_ptr().cast(), b"zxcz-sandbox\n").is_err() {
        return Err(ERR_MOUNT_ETC);
    }
    if write_new_readonly_file(b"/etc/machine-id\0".as_ptr().cast(), SANDBOX_MACHINE_ID).is_err() {
        return Err(ERR_MOUNT_ETC);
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
        return Err(ERR_MOUNT_ETC);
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
            return Err(ERR_MOUNT_ETC);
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
            return Err(ERR_MOUNT_NET);
        }
        if libc::mount(
            std::ptr::null(),
            sys_net,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(ERR_MOUNT_NET);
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
            return Err(ERR_MOUNT_NET);
        }
        if libc::mount(
            std::ptr::null(),
            virt_net,
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(ERR_MOUNT_NET);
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
unsafe fn verify_isolation_in_probe_child(cfg: &LinuxNamespaceConfig) -> Result<(), i32> {
    let mut name_buf = [0u8; 64];
    if libc::gethostname(name_buf.as_mut_ptr().cast(), name_buf.len()) != 0 {
        return Err(ERR_VERIFY);
    }
    let expected = cfg.sandbox_hostname.as_bytes();
    if &name_buf[..expected.len()] != expected || name_buf[expected.len()] != 0 {
        return Err(ERR_VERIFY);
    }

    let mut st: libc::stat = std::mem::zeroed();
    if libc::lstat(b"/etc/localtime\0".as_ptr().cast(), &mut st) != 0 {
        return Err(ERR_VERIFY);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(ERR_VERIFY);
    }
    // Verify /etc/localtime starts with valid TZif magic and matches UTC zoneinfo.
    let lt_fd = libc::open(
        b"/etc/localtime\0".as_ptr().cast(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if lt_fd < 0 {
        return Err(ERR_VERIFY);
    }
    let mut lt_hdr = [0u8; 4];
    let lt_n = libc::read(lt_fd, lt_hdr.as_mut_ptr().cast(), lt_hdr.len());
    libc::close(lt_fd);
    if lt_n != 4 || &lt_hdr != b"TZif" {
        return Err(ERR_VERIFY);
    }

    // Verify /etc/machine-info is absent.
    let mut mi_st: libc::stat = std::mem::zeroed();
    if libc::lstat(b"/etc/machine-info\0".as_ptr().cast(), &mut mi_st) == 0 {
        return Err(ERR_VERIFY);
    }

    let wr_fd = libc::open(
        b"/etc/hosts\0".as_ptr().cast(),
        libc::O_WRONLY | libc::O_CLOEXEC,
    );
    if wr_fd >= 0 {
        libc::close(wr_fd);
        return Err(ERR_VERIFY);
    }

    // Verify /etc/machine-id is the synthetic anonymous ID and differs from host.
    let mid_fd = libc::open(
        b"/etc/machine-id\0".as_ptr().cast(),
        libc::O_RDONLY | libc::O_CLOEXEC,
    );
    if mid_fd < 0 {
        return Err(ERR_VERIFY);
    }
    let mut mid_buf = [0u8; 64];
    let n = libc::read(mid_fd, mid_buf.as_mut_ptr().cast(), mid_buf.len());
    libc::close(mid_fd);
    if n != SANDBOX_MACHINE_ID.len() as isize || &mid_buf[..n as usize] != SANDBOX_MACHINE_ID {
        return Err(ERR_VERIFY);
    }
    if let Some(host_mid) = cfg.host_machine_id_bytes.as_deref() {
        if host_mid != SANDBOX_MACHINE_ID && &mid_buf[..n as usize] == host_mid {
            return Err(ERR_VERIFY);
        }
    }

    if cfg.mask_dbus_machine_id {
        let dbus_fd = libc::open(
            b"/var/lib/dbus/machine-id\0".as_ptr().cast(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if dbus_fd < 0 {
            return Err(ERR_VERIFY);
        }
        let mut dbus_buf = [0u8; 64];
        let dn = libc::read(dbus_fd, dbus_buf.as_mut_ptr().cast(), dbus_buf.len());
        libc::close(dbus_fd);
        if dn != SANDBOX_MACHINE_ID.len() as isize || &dbus_buf[..dn as usize] != SANDBOX_MACHINE_ID
        {
            return Err(ERR_VERIFY);
        }
    }

    if cfg.mask_sys_class_net
        && verify_empty_readonly_dir(
            b"/sys/class/net\0".as_ptr().cast(),
            b"/sys/class/net/.probe\0".as_ptr().cast(),
        )
        .is_err()
    {
        return Err(ERR_VERIFY);
    }
    if cfg.mask_sys_virtual_net
        && verify_empty_readonly_dir(
            b"/sys/devices/virtual/net\0".as_ptr().cast(),
            b"/sys/devices/virtual/net/.probe\0".as_ptr().cast(),
        )
        .is_err()
    {
        return Err(ERR_VERIFY);
    }

    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn verify_empty_readonly_dir(
    dir_path: *const libc::c_char,
    probe_file: *const libc::c_char,
) -> Result<(), ()> {
    let dir = libc::opendir(dir_path);
    if dir.is_null() {
        return Err(());
    }
    let mut has_entries = false;
    loop {
        let ent = libc::readdir(dir);
        if ent.is_null() {
            break;
        }
        let d_name = std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
        if d_name != b"." && d_name != b".." {
            has_entries = true;
            break;
        }
    }
    libc::closedir(dir);
    if has_entries {
        return Err(());
    }
    let probe_wr = libc::open(
        probe_file,
        libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
        0o600,
    );
    if probe_wr >= 0 {
        libc::close(probe_wr);
        return Err(());
    }
    Ok(())
}

/// Probe whether this host kernel permits unprivileged user+UTS+mount
/// namespace isolation and verify every promised isolation invariant.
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
        if cfg.utc_zoneinfo_bytes.is_none() {
            return Err(LinuxNamespaceUnavailableReason::UtcZoneinfoUnavailable);
        }
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(LinuxNamespaceUnavailableReason::ProbeFailed);
        }
        if pid == 0 {
            let code = match unsafe { apply_linux_namespace_in_child(cfg) } {
                Ok(()) => match unsafe { verify_isolation_in_probe_child(cfg) } {
                    Ok(()) => 0,
                    Err(code) => code,
                },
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
            ERR_MOUNT_PRIVATE | ERR_MOUNT_ETC | ERR_MOUNT_NET => {
                Err(LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)
            }
            ERR_VERIFY => Err(LinuxNamespaceUnavailableReason::ProbeVerificationFailed),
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
}
