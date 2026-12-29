//! Zero-allocation Linux kernel sandboxing primitives (`Landlock` LSM +
//! x32-hardened `seccomp-bpf`) designed to execute inside `CommandExt::pre_exec`
//! right after `fork()` and before `exec()`.
//!
//! Architecture:
//! - **Landlock** (inspired by `nolabs-ai/nono`, Apache-2.0): parent process
//!   probes the kernel Landlock ABI version and pre-opens `O_PATH | O_CLOEXEC`
//!   file descriptors for read-only system roots and authorized writable roots
//!   (project root, `/tmp`, `/dev/null`). The child's `pre_exec` hook performs
//!   only raw `SYS_landlock_*` syscalls with zero heap allocations.
//! - **seccomp-bpf** (inspired by `openai/codex`, Apache-2.0): parent process
//!   compiles a compact BPF program that validates `AUDIT_ARCH_*`, rejects x32
//!   ABI syscalls (`nr & 0x4000_0000 != 0` on `x86_64`), and blocks dangerous
//!   introspection/escape primitives (`ptrace`, `process_vm_readv`,
//!   `process_vm_writev`, `request_key`, `io_uring_*`, and `socket(AF_VSOCK, ...)`).

use std::io;
use std::path::Path;

/// Controls whether a missing or unsupported kernel sandbox feature degrades
/// gracefully or fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxEnforcementMode {
    /// Default: apply sandbox when the host kernel supports it; degrade
    /// smoothly on older kernels or restricted containers without failing spawn.
    #[default]
    BestEffort,
    /// Fail closed if the host kernel lacks support or rejects enforcement.
    HardRequirement,
}

/// Pre-opened, zero-allocation Landlock filesystem sandbox ready for `pre_exec`.
#[derive(Debug)]
pub struct PreparedLandlockSandbox {
    mode: SandboxEnforcementMode,
    #[cfg(target_os = "linux")]
    abi_version: u32,
    #[cfg(target_os = "linux")]
    handled_access_fs: u64,
    #[cfg(target_os = "linux")]
    rules: Vec<PreopenedLandlockRule>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PreopenedLandlockRule {
    fd: std::os::fd::OwnedFd,
    allowed_access: u64,
}

#[cfg(target_os = "linux")]
mod landlock_sys {
    // Landlock syscall numbers are identical on x86_64 and aarch64 (Linux >= 5.13).
    pub(super) const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    pub(super) const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    pub(super) const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    pub(super) const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    pub(super) const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // ABI v1 access rights
    pub(super) const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    pub(super) const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    pub(super) const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    pub(super) const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    pub(super) const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    pub(super) const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    pub(super) const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    pub(super) const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    pub(super) const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    pub(super) const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    pub(super) const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    pub(super) const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    pub(super) const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    // ABI v2
    pub(super) const ACCESS_FS_REFER: u64 = 1 << 13;
    // ABI v3
    pub(super) const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    // ABI v5
    pub(super) const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

    pub(super) const READ_ONLY_DIR_RIGHTS: u64 =
        ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;

    pub(super) const READ_WRITE_FILE_RIGHTS: u64 =
        ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE;

    pub(super) fn handled_fs_rights_for_abi(abi: u32) -> u64 {
        let mut mask = ACCESS_FS_EXECUTE
            | ACCESS_FS_WRITE_FILE
            | ACCESS_FS_READ_FILE
            | ACCESS_FS_READ_DIR
            | ACCESS_FS_REMOVE_DIR
            | ACCESS_FS_REMOVE_FILE
            | ACCESS_FS_MAKE_CHAR
            | ACCESS_FS_MAKE_DIR
            | ACCESS_FS_MAKE_REG
            | ACCESS_FS_MAKE_SOCK
            | ACCESS_FS_MAKE_FIFO
            | ACCESS_FS_MAKE_BLOCK
            | ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            mask |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            mask |= ACCESS_FS_TRUNCATE;
        }
        if abi >= 5 {
            mask |= ACCESS_FS_IOCTL_DEV;
        }
        mask
    }

    #[repr(C)]
    pub(super) struct LandlockRulesetAttr {
        pub(super) handled_access_fs: u64,
    }

    #[repr(C, packed)]
    pub(super) struct LandlockPathBeneathAttr {
        pub(super) allowed_access: u64,
        pub(super) parent_fd: i32,
    }

    pub(super) fn probe_abi_version() -> Result<u32, i32> {
        let ret = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if ret < 0 {
            Err(super::raw_errno())
        } else {
            Ok(ret as u32)
        }
    }
}

#[cfg(target_os = "linux")]
fn raw_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

#[cfg(target_os = "linux")]
fn open_o_path(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

impl PreparedLandlockSandbox {
    /// Prepare a Landlock sandbox in the parent process:
    /// - `/` is granted read-only + execute access;
    /// - each path in `writable_roots` (typically the project root and `/tmp`)
    ///   is granted full read/write/create/remove access;
    /// - `/dev/null` is granted read/write access when present so redirected
    ///   stdio continues to work.
    pub fn prepare(writable_roots: &[&Path], mode: SandboxEnforcementMode) -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = writable_roots;
            match mode {
                SandboxEnforcementMode::BestEffort => Ok(Self { mode }),
                SandboxEnforcementMode::HardRequirement => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Landlock is only supported on Linux",
                )),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let abi_version = match landlock_sys::probe_abi_version() {
                Ok(v) if v >= 3 => v,
                Ok(v) if v >= 1 && mode == SandboxEnforcementMode::BestEffort => v,
                Ok(_) => {
                    return match mode {
                        SandboxEnforcementMode::BestEffort => Ok(Self {
                            mode,
                            abi_version: 0,
                            handled_access_fs: 0,
                            rules: Vec::new(),
                        }),
                        SandboxEnforcementMode::HardRequirement => {
                            // HardRequirement requires ABI >= 3 so LANDLOCK_ACCESS_FS_TRUNCATE
                            // prevents truncating files outside writable_roots.
                            Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
                        }
                    };
                }
                Err(errno)
                    if matches!(errno, libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM)
                        && mode == SandboxEnforcementMode::BestEffort =>
                {
                    return Ok(Self {
                        mode,
                        abi_version: 0,
                        handled_access_fs: 0,
                        rules: Vec::new(),
                    });
                }
                Err(errno) => return Err(io::Error::from_raw_os_error(errno)),
            };

            let handled_access_fs = landlock_sys::handled_fs_rights_for_abi(abi_version);
            let mut rules = Vec::with_capacity(writable_roots.len() + 3);

            // System root `/` read-only + execute.
            let root_fd = open_o_path(Path::new("/"))?;
            rules.push(PreopenedLandlockRule {
                fd: root_fd,
                allowed_access: landlock_sys::READ_ONLY_DIR_RIGHTS & handled_access_fs,
            });

            // `/dev/null` read-write if present (character device, file rights only).
            if let Ok(dev_null_fd) = open_o_path(Path::new("/dev/null")) {
                rules.push(PreopenedLandlockRule {
                    fd: dev_null_fd,
                    allowed_access: landlock_sys::READ_WRITE_FILE_RIGHTS & handled_access_fs,
                });
            }

            // Authorized writable roots (project root, /tmp, etc.).
            for root in writable_roots {
                if !root.is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Landlock writable root must be absolute",
                    ));
                }
                let fd = open_o_path(root)?;
                let is_dir = std::fs::metadata(root).map(|m| m.is_dir()).unwrap_or(false);
                let allowed_access = if is_dir {
                    handled_access_fs
                } else {
                    landlock_sys::READ_WRITE_FILE_RIGHTS & handled_access_fs
                };
                rules.push(PreopenedLandlockRule { fd, allowed_access });
            }

            Ok(Self {
                mode,
                abi_version,
                handled_access_fs,
                rules,
            })
        }
    }

    /// Returns true if the kernel supports Landlock and this sandbox will
    /// actively enforce filesystem restrictions in the child.
    pub fn is_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.abi_version >= 1 && !self.rules.is_empty()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Enforcement mode configured for this sandbox.
    pub fn mode(&self) -> SandboxEnforcementMode {
        self.mode
    }

    /// Apply the prepared Landlock ruleset in a freshly forked child process.
    ///
    /// # Safety
    /// Must only be called in a single-threaded `pre_exec` context. Performs
    /// zero heap allocations and invokes only async-signal-safe syscalls.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn apply_in_child(&self) -> Result<(), i32> {
        use std::os::fd::AsRawFd;

        if self.abi_version == 0 || self.rules.is_empty() {
            return match self.mode {
                SandboxEnforcementMode::BestEffort => Ok(()),
                SandboxEnforcementMode::HardRequirement => Err(libc::ENOSYS),
            };
        }

        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            let err = raw_errno();
            return match self.mode {
                SandboxEnforcementMode::BestEffort => Ok(()),
                SandboxEnforcementMode::HardRequirement => Err(err),
            };
        }

        let attr = landlock_sys::LandlockRulesetAttr {
            handled_access_fs: self.handled_access_fs,
        };
        let ruleset_fd = libc::syscall(
            landlock_sys::SYS_LANDLOCK_CREATE_RULESET,
            (&attr as *const landlock_sys::LandlockRulesetAttr).cast::<libc::c_void>(),
            std::mem::size_of::<landlock_sys::LandlockRulesetAttr>(),
            0u32,
        );
        if ruleset_fd < 0 {
            let err = raw_errno();
            return match self.mode {
                SandboxEnforcementMode::BestEffort
                    if matches!(err, libc::ENOSYS | libc::EOPNOTSUPP) =>
                {
                    Ok(())
                }
                _ => Err(err),
            };
        }
        let ruleset_fd = ruleset_fd as libc::c_int;

        for rule in &self.rules {
            let path_beneath = landlock_sys::LandlockPathBeneathAttr {
                allowed_access: rule.allowed_access,
                parent_fd: rule.fd.as_raw_fd(),
            };
            let ret = libc::syscall(
                landlock_sys::SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                landlock_sys::LANDLOCK_RULE_PATH_BENEATH,
                (&path_beneath as *const landlock_sys::LandlockPathBeneathAttr)
                    .cast::<libc::c_void>(),
                0u32,
            );
            if ret != 0 {
                let err = raw_errno();
                libc::close(ruleset_fd);
                return Err(err);
            }
        }

        let restrict_ret =
            libc::syscall(landlock_sys::SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
        let restrict_err = if restrict_ret != 0 { raw_errno() } else { 0 };
        libc::close(ruleset_fd);
        if restrict_ret != 0 {
            return match self.mode {
                SandboxEnforcementMode::BestEffort
                    if matches!(restrict_err, libc::ENOSYS | libc::EOPNOTSUPP) =>
                {
                    Ok(())
                }
                _ => Err(restrict_err),
            };
        }
        Ok(())
    }
}

/// Raw BPF instruction layout matching Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Pre-compiled, zero-allocation x32-hardened `seccomp-bpf` filter ready for
/// `pre_exec`.
///
/// Blocks:
/// - Foreign / compat architecture syscalls (`arch != AUDIT_ARCH_*`)
/// - x32 ABI syscalls on `x86_64` (`nr & 0x4000_0000 != 0`)
/// - `ptrace`, `process_vm_readv`, `process_vm_writev`, `request_key`
/// - `io_uring_setup`, `io_uring_enter`, `io_uring_register`
/// - `socket(AF_VSOCK, ...)`
#[derive(Debug, Clone)]
pub struct PreparedSeccompFilter {
    mode: SandboxEnforcementMode,
    instructions: Vec<SockFilter>,
}

#[cfg(target_os = "linux")]
mod seccomp_bpf {
    use super::SockFilter;

    // Classic BPF opcodes (from <linux/filter.h>).
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    #[cfg(target_arch = "x86_64")]
    const BPF_JGT: u16 = 0x20;
    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    #[cfg(target_arch = "x86_64")]
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    // Offsets into `struct seccomp_data`.
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    // Kernel `SYSCALL_DEFINE3(socket, int, family, ...)` reads only the low
    // 32-bit `int` of `args[0]`. Select the low-word offset by endianness so
    // non-zero upper 32 bits cannot bypass the AF_VSOCK check.
    #[cfg(target_endian = "little")]
    const OFFSET_ARG0_LOW_U32: u32 = 16;
    #[cfg(target_endian = "big")]
    const OFFSET_ARG0_LOW_U32: u32 = 20;

    const AF_VSOCK: u32 = 40;

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "x86_64")]
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

    // Linux syscall numbers for blocked primitives.
    #[cfg(target_arch = "x86_64")]
    const BLOCKED_SYSCALLS: &[u32] = &[
        101, // ptrace
        310, // process_vm_readv
        311, // process_vm_writev
        249, // request_key
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ];
    #[cfg(target_arch = "x86_64")]
    const SYS_SOCKET_NR: u32 = 41;

    #[cfg(target_arch = "aarch64")]
    const BLOCKED_SYSCALLS: &[u32] = &[
        117, // ptrace
        270, // process_vm_readv
        271, // process_vm_writev
        218, // request_key
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
    ];
    #[cfg(target_arch = "aarch64")]
    const SYS_SOCKET_NR: u32 = 198;

    const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(super) fn build_default_filter() -> Vec<SockFilter> {
        let deny_eperm = bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (libc::EPERM as u32));
        let allow = bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

        let mut insns = Vec::with_capacity(32);

        // 1. Validate architecture (blocks 32-bit compat ABI bypass).
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
        // If arch == expected, jump over deny_eperm (jt=1, jf=0).
        insns.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            EXPECTED_AUDIT_ARCH,
            1,
            0,
        ));
        insns.push(deny_eperm);

        // 2. Load syscall number.
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

        // 3. On x86_64, reject x32 ABI syscalls:
        //    - Flagged x32 ABI bit (`nr & 0x4000_0000 != 0`)
        //    - Pre-Linux-5.4 unflagged x32 syscall range `512..=547` (per seccomp(2))
        #[cfg(target_arch = "x86_64")]
        {
            // If (nr & X32_SYSCALL_BIT) != 0, fall through to deny (jt=0, jf=1).
            insns.push(bpf_jump(BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, 0, 1));
            insns.push(deny_eperm);
            // If 512 <= nr <= 547, return EPERM:
            //   JGE 512 (jt=0, jf=2) -> if nr < 512 skip next 2 instructions
            //   JGT 547 (jt=1, jf=0) -> if nr > 547 skip deny
            //   RET EPERM
            insns.push(bpf_jump(BPF_JMP | BPF_JGE | BPF_K, 512, 0, 2));
            insns.push(bpf_jump(BPF_JMP | BPF_JGT | BPF_K, 547, 1, 0));
            insns.push(deny_eperm);
        }

        // 4. Reject unconditionally blocked syscalls.
        for &nr in BLOCKED_SYSCALLS {
            // If nr == blocked, fall through to deny (jt=0, jf=1).
            insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
            insns.push(deny_eperm);
        }

        // 5. Reject socket(AF_VSOCK, ...): if nr == SYS_socket, inspect the low
        //    32-bit `int family` argument (ignoring upper 32 bits just like the kernel).
        //    Sequence if nr == SYS_socket (3 instructions before allow):
        //      LD arg0_low_u32; JEQ AF_VSOCK (jt=0, jf=1); RET EPERM
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SOCKET_NR, 0, 3));
        insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LOW_U32));
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_VSOCK, 0, 1));
        insns.push(deny_eperm);

        // 6. Default allow.
        insns.push(allow);
        insns
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn build_default_filter() -> Vec<SockFilter> {
        Vec::new()
    }
}

impl PreparedSeccompFilter {
    /// Pre-compile the x32-hardened seccomp-bpf filter in the parent process.
    pub fn prepare(mode: SandboxEnforcementMode) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let instructions = seccomp_bpf::build_default_filter();
            if instructions.is_empty() && mode == SandboxEnforcementMode::HardRequirement {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "seccomp-bpf filter is not supported on this CPU architecture",
                ));
            }
            Ok(Self { mode, instructions })
        }
        #[cfg(not(target_os = "linux"))]
        {
            match mode {
                SandboxEnforcementMode::BestEffort => Ok(Self {
                    mode,
                    instructions: Vec::new(),
                }),
                SandboxEnforcementMode::HardRequirement => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "seccomp-bpf is only supported on Linux",
                )),
            }
        }
    }

    /// Number of compiled BPF instructions (0 when inactive/unsupported).
    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }

    /// Returns true when a compiled BPF program is ready to install.
    pub fn is_active(&self) -> bool {
        !self.instructions.is_empty()
    }

    /// Enforcement mode configured for this filter.
    pub fn mode(&self) -> SandboxEnforcementMode {
        self.mode
    }

    /// Install the pre-compiled seccomp-bpf filter in a freshly forked child.
    ///
    /// # Safety
    /// Must only be called in a single-threaded `pre_exec` context. Performs
    /// zero heap allocations and invokes only async-signal-safe syscalls.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn apply_in_child(&self) -> Result<(), i32> {
        if self.instructions.is_empty() {
            return match self.mode {
                SandboxEnforcementMode::BestEffort => Ok(()),
                SandboxEnforcementMode::HardRequirement => Err(libc::ENOSYS),
            };
        }
        let Ok(len) = u16::try_from(self.instructions.len()) else {
            return Err(libc::EINVAL);
        };
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            let err = raw_errno();
            return match self.mode {
                SandboxEnforcementMode::BestEffort => Ok(()),
                SandboxEnforcementMode::HardRequirement => Err(err),
            };
        }
        let prog = SockFprog {
            len,
            filter: self.instructions.as_ptr(),
        };
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
            0,
            0,
        ) != 0
        {
            let err = raw_errno();
            return match self.mode {
                SandboxEnforcementMode::BestEffort
                    if matches!(err, libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) =>
                {
                    Ok(())
                }
                _ => Err(err),
            };
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{ManagedChild, SpawnOptions};
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    #[test]
    fn landlock_restricts_writes_outside_authorized_roots() {
        let allowed_dir = tempfile::tempdir().unwrap();
        let forbidden_dir = tempfile::tempdir().unwrap();

        // Only authorize `allowed_dir` (NOT `/tmp`) so sibling `forbidden_dir`
        // under `$TMPDIR`/`/tmp` is guaranteed to remain read-only on all CI hosts.
        let sandbox = match PreparedLandlockSandbox::prepare(
            &[allowed_dir.path()],
            SandboxEnforcementMode::BestEffort,
        ) {
            Ok(s) => s,
            Err(err) => panic!("BestEffort Landlock prepare must not fail: {err}"),
        };
        if !sandbox.is_active() {
            // Older kernel without Landlock: BestEffort degrades cleanly.
            return;
        }
        let sandbox = Arc::new(sandbox);

        // 1. Writing inside authorized project root must succeed.
        let allowed_file = allowed_dir.path().join("ok.txt");
        let mut ok_cmd = Command::new("/bin/sh");
        ok_cmd
            .arg("-c")
            .arg("printf ok > \"$1\"")
            .arg("--")
            .arg(&allowed_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ManagedChild::spawn_with_options(
            &mut ok_cmd,
            SpawnOptions::new().with_linux_landlock(Arc::clone(&sandbox)),
        )
        .expect("spawn inside allowed root");
        let status = child.wait().unwrap();
        assert!(status.success(), "write inside allowed root should succeed");
        assert_eq!(std::fs::read_to_string(&allowed_file).unwrap(), "ok");

        // 2. Writing outside authorized roots must be blocked by Landlock (EACCES).
        let forbidden_file = forbidden_dir.path().join("escape.txt");
        let mut deny_cmd = Command::new("/bin/sh");
        deny_cmd
            .arg("-c")
            .arg("printf nope > \"$1\"")
            .arg("--")
            .arg(&forbidden_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ManagedChild::spawn_with_options(
            &mut deny_cmd,
            SpawnOptions::new().with_linux_landlock(sandbox),
        )
        .expect("spawn targeting forbidden root");
        let status = child.wait().unwrap();
        assert!(
            !status.success(),
            "write outside authorized Landlock roots must fail"
        );
        assert!(
            !forbidden_file.exists(),
            "forbidden file must not be created under Landlock"
        );
    }

    #[test]
    fn seccomp_filter_compiles_and_blocks_ptrace_and_af_vsock_while_allowing_normal_exec() {
        let filter = Arc::new(
            PreparedSeccompFilter::prepare(SandboxEnforcementMode::BestEffort)
                .expect("prepare seccomp filter"),
        );
        assert!(filter.is_active());
        assert!(filter.instruction_count() > 10);
        #[cfg(target_arch = "x86_64")]
        {
            // Verify pre-5.4 unflagged x32 range 512..=547 is encoded in the BPF filter.
            assert!(filter.instructions.iter().any(|i| i.k == 512));
            assert!(filter.instructions.iter().any(|i| i.k == 547));
        }

        // Normal command execution must succeed under seccomp-bpf.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("echo seccomp-ok")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ManagedChild::spawn_with_options(
            &mut cmd,
            SpawnOptions::new().with_linux_seccomp(Arc::clone(&filter)),
        )
        .expect("spawn under seccomp");
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "normal shell command must succeed under seccomp"
        );

        // Verify in a forked child that both ptrace and AF_VSOCK (including with
        // non-zero upper 32 bits) fail with EPERM.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let apply_res = unsafe { filter.apply_in_child() };
            if apply_res.is_err() {
                unsafe { libc::_exit(2) };
            }
            // 1. ptrace(PTRACE_TRACEME) must fail with EPERM.
            let pt = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            if pt != -1 || raw_errno() != libc::EPERM {
                unsafe { libc::_exit(5) };
            }
            // 2. AF_VSOCK = 40, SOCK_STREAM = 1 must fail with EPERM.
            let sock = unsafe { libc::socket(40, libc::SOCK_STREAM, 0) };
            if sock >= 0 {
                unsafe {
                    libc::close(sock);
                    libc::_exit(3);
                }
            }
            if raw_errno() != libc::EPERM {
                unsafe { libc::_exit(4) };
            }
            // 3. Raw syscall with non-zero upper 32 bits in args[0] must ALSO fail with EPERM.
            let raw_sock = unsafe {
                libc::syscall(
                    libc::SYS_socket,
                    (1u64 << 32) | 40u64,
                    libc::SOCK_STREAM as u64,
                    0u64,
                )
            };
            if raw_sock >= 0 || raw_errno() != libc::EPERM {
                unsafe { libc::_exit(6) };
            }
            unsafe { libc::_exit(0) };
        }
        let mut wstatus: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut wstatus, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0,
            "child seccomp AF_VSOCK check failed with status={wstatus}"
        );
    }
}
