//! Managed process trees for WebCodex.
//!
//! This crate provides a Unix handle to a child process together with the
//! entire descendant tree that it spawns. The owned entity is the *tree*, not
//! just the direct child: the child is placed in a private process group, and
//! tree-wide termination signals the whole group.
//!
//! The key lifecycle distinctions:
//!
//! 1. [`ManagedChild::wait`] / [`ManagedChild::try_wait`] wait **only** for the
//!    direct child. A tree that owns a running grandchild is *not* considered
//!    exited just because the direct child finished.
//! 2. [`ManagedChild::terminate_tree`] forcibly terminates the entire owned
//!    process tree.
//! 3. [`ManagedChild::wait_tree_exit`] waits until the tree contains no live
//!    processes.
//! 4. [`Drop`] is a fail-safe backstop: it forcibly terminates the tree, but
//!    explicit cleanup must be preferred. It never panics, never blocks for a
//!    long time, and never spawns external commands.
//!
//! This crate deliberately does **not** expose a way to detach the child or
//! hand back the tree: a [`ManagedChild`] owns the tree for its whole life.

#[cfg(not(unix))]
compile_error!("webcodex-process supports only unix targets");

mod program;

pub use program::{
    find_executable_in_path, is_executable_file, resolve_program_in_path, ResolvedProgram,
};

#[cfg(unix)]
pub mod hardening;
#[cfg(unix)]
pub mod linux_cgroup;
#[cfg(unix)]
pub mod linux_namespace;
#[cfg(unix)]
pub mod linux_sandbox;
#[cfg(unix)]
pub mod macos_sandbox;
#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub use hardening::{is_dangerous_loader_env_key, pre_main_hardening};
#[cfg(unix)]
pub use linux_cgroup::{
    parse_proc_cgroup_v2_path, LinuxCgroupLimits, LinuxCgroupV2, DEFAULT_CGROUP_MEMORY_MAX_BYTES,
    DEFAULT_CGROUP_PIDS_MAX,
};
#[cfg(unix)]
pub use linux_namespace::{
    probe_linux_namespace_cgroup_ro_isolated, probe_linux_namespace_isolation,
    probe_linux_namespace_isolation_detailed, LinuxNamespaceConfig, LinuxNamespaceProbeError,
    LinuxNamespaceUnavailableReason, SANDBOX_HOSTNAME,
};
#[cfg(unix)]
pub use linux_sandbox::{
    PreparedLandlockSandbox, PreparedSeccompFilter, SandboxEnforcementMode, SockFilter,
};
#[cfg(unix)]
pub use macos_sandbox::{
    build_sandbox_exec_command, build_seatbelt_policy_and_params, collect_parent_dirs,
    MacOsSeatbeltConfig, MacOsSeatbeltInvocation, DEFAULT_MACOS_DENIED_HOME_SUBDIRS,
};
#[cfg(unix)]
pub use unix::ManagedChild;

impl ManagedChild {
    /// Spawn a noninteractive background process with the usual tree ownership.
    pub fn spawn_background(command: &mut std::process::Command) -> std::io::Result<Self> {
        Self::spawn_with_options(command, SpawnOptions::default())
    }
}

/// Outcome of a graceful tree-termination request
/// ([`ManagedChild::request_terminate_tree`]).
///
/// The three states are deliberately explicit rather than a boolean: callers
/// must be able to distinguish "the graceful signal was delivered" from "the
/// tree had already exited" from "this platform cannot do graceful tree
/// termination at all", because each requires a different follow-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GracefulTermination {
    /// The graceful termination signal was delivered to the owned process tree.
    Requested,
    /// The owned tree had already fully exited before the request.
    AlreadyExited,
    /// Graceful tree termination is not supported on this platform.
    Unsupported,
}

/// Options that influence how a [`ManagedChild`] is spawned.
#[derive(Debug, Clone)]
pub struct SpawnOptions {
    #[cfg(unix)]
    pub(crate) linux_namespace: Option<std::sync::Arc<LinuxNamespaceConfig>>,
    #[cfg(unix)]
    pub(crate) linux_cgroup_limits: Option<LinuxCgroupLimits>,
    #[cfg(unix)]
    pub(crate) linux_landlock: Option<std::sync::Arc<PreparedLandlockSandbox>>,
    #[cfg(unix)]
    pub(crate) linux_seccomp: Option<std::sync::Arc<PreparedSeccompFilter>>,
    #[cfg(target_os = "linux")]
    pub(crate) require_linux_seccomp: bool,
    /// When `true` (default), [`ManagedChild`] assumes exclusive reaping
    /// ownership of the direct child (`wait`/`try_wait` are not called
    /// externally via `waitpid(-1)` or `SIGCHLD` auto-reap), enabling
    /// process-group signaling. Set to `false` when external reapers may run
    /// in the same process to permanently fence numeric `-pgid` signaling.
    pub(crate) exclusive_reap: bool,
}

impl Default for SpawnOptions {
    fn default() -> Self {
        Self {
            #[cfg(unix)]
            linux_namespace: None,
            #[cfg(unix)]
            linux_cgroup_limits: None,
            #[cfg(unix)]
            linux_landlock: None,
            #[cfg(unix)]
            linux_seccomp: None,
            #[cfg(target_os = "linux")]
            require_linux_seccomp: false,
            exclusive_reap: true,
        }
    }
}

impl SpawnOptions {
    /// Default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Control whether [`ManagedChild`] assumes exclusive reaping ownership of
    /// the direct child. Setting `false` permanently fences numeric `-pgid`
    /// signaling from spawn time so only `pidfd_send_signal` or cgroups are used.
    pub fn with_exclusive_reap(mut self, exclusive: bool) -> Self {
        self.exclusive_reap = exclusive;
        self
    }

    /// Attach a pre-probed Linux namespace isolation configuration.
    #[cfg(unix)]
    pub fn with_linux_namespace(mut self, config: std::sync::Arc<LinuxNamespaceConfig>) -> Self {
        self.linux_namespace = Some(config);
        self
    }

    /// Attach optional Linux rootless cgroups v2 resource hard caps
    /// (`memory.max` + `memory.oom.group=1` and `pids.max`). Seamlessly falls
    /// back to standard process-group management when delegation is unavailable.
    #[cfg(unix)]
    pub fn with_linux_cgroup_limits(mut self, limits: LinuxCgroupLimits) -> Self {
        self.linux_cgroup_limits = Some(limits);
        self
    }

    /// Attach a pre-opened zero-allocation Linux Landlock filesystem sandbox.
    #[cfg(unix)]
    pub fn with_linux_landlock(mut self, sandbox: std::sync::Arc<PreparedLandlockSandbox>) -> Self {
        self.linux_landlock = Some(sandbox);
        self
    }

    /// Attach a pre-compiled zero-allocation x32-hardened Linux seccomp-bpf filter.
    #[cfg(unix)]
    pub fn with_linux_seccomp(mut self, filter: std::sync::Arc<PreparedSeccompFilter>) -> Self {
        self.linux_seccomp = Some(filter);
        self
    }

    /// Require the post-setup seccomp filter even when namespace setup is disabled.
    #[cfg(target_os = "linux")]
    pub fn with_required_linux_seccomp(mut self) -> Self {
        self.require_linux_seccomp = true;
        self
    }
}
