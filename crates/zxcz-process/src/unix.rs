//! Unix process-group backend for [`ManagedChild`].
//!
//! The direct child is made the leader of a new process group (`process_group
//! (0)`), so `pgid == child pid`. Descendants inherit the group. Tree-wide
//! termination is `kill(-pgid, SIGKILL)`; an `ESRCH` result means the group no
//! longer exists and is treated as idempotent success.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::{GracefulTermination, SpawnOptions};

/// Poll interval used by `wait_tree_exit` and bounded drop reaping.
const TREE_POLL: Duration = Duration::from_millis(20);
/// Maximum time `Drop` spends trying to reap the direct child after SIGKILL.
const DROP_REAP_TIMEOUT: Duration = Duration::from_millis(200);

/// Process-local reader/writer lock serializing managed child reaping
/// (`.write()`) against `[confirm_or_fence_pgid_ownership -> signal_group]`
/// (`.read()`), preventing intra-process reap/signal races.
static REAP_SIGNAL_LOCK: std::sync::RwLock<()> = std::sync::RwLock::new(());

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static AFTER_PIDFD_PEEK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, target_os = "linux"))]
fn set_after_pidfd_peek_hook(hook: impl FnOnce() + 'static) {
    AFTER_PIDFD_PEEK_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(all(test, target_os = "linux"))]
fn run_after_pidfd_peek_hook() {
    if let Some(hook) = AFTER_PIDFD_PEEK_HOOK.with(|cell| cell.borrow_mut().take()) {
        hook();
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
enum ChildPidfdMessage {
    Fd(std::os::fd::OwnedFd),
    OpenError(i32),
    None,
}

/// A managed child process plus its entire descendant tree.
pub struct ManagedChild {
    child: Child,
    pgid: u32,
    // Sticky once whole-tree exit is confirmed (no live members in the group).
    tree_exited: AtomicBool,
    // Sticky once `-pgid` signaling must never occur again: either whole-tree
    // exit was confirmed, or leader ownership was lost/reaped (e.g. `ECHILD`)
    // so the kernel may recycle `pgid` to an unrelated process group.
    pgid_signal_fenced: AtomicBool,
    // Sticky once the owned process group is confirmed to contain no live
    // members while leader ownership was still held.
    pgid_drained: AtomicBool,
    // Whether this handle assumes exclusive reaping ownership of the direct child.
    exclusive_reap: bool,
    // Non-destructively observed exit status of the direct child via
    // `waitid(P_PID, ..., WEXITED | WNOWAIT)` while descendants may still be
    // draining.
    leader_status: Option<ExitStatus>,
    // True once the direct child has actually been reaped via `waitpid`.
    leader_reaped: bool,
    // Optional ephemeral Linux cgroups v2 leaf for this job.
    cgroup: Option<crate::LinuxCgroupV2>,
    // Linux 5.3+ race-free process handle for the direct child leader
    // (`pidfd_open` + `pidfd_send_signal`), avoiding PID-reuse races when
    // signaling the leader. `None` on older kernels (`ENOSYS`) or restricted
    // environments, gracefully falling back to process-group signaling.
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    leader_start_ticks: Option<u64>,
    #[cfg(test)]
    after_ownership_precheck_hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for ManagedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `std::process::Child` has no `Debug`; print identity only.
        f.debug_struct("ManagedChild")
            .field("id", &self.child.id())
            .finish()
    }
}

impl ManagedChild {
    /// Spawn `command` as the leader of a new private process group.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        Self::spawn_with_options(command, SpawnOptions::default())
    }

    /// Like [`ManagedChild::spawn`], applying optional Linux namespace
    /// isolation in `pre_exec` when configured.
    pub fn spawn_with_options(command: &mut Command, options: SpawnOptions) -> io::Result<Self> {
        // The child becomes the leader of a new process group whose id equals
        // the child's pid; every descendant it spawns inherits the group.
        // Keep this on CommandExt rather than a pre_exec closure when no
        // namespace isolation is requested.
        command.process_group(0);
        #[cfg(target_os = "linux")]
        let seccomp = if options.require_linux_seccomp || options.linux_namespace.is_some() {
            // A namespace child must never exec if Stage 2 failed to install.
            match options.linux_seccomp {
                Some(filter) if filter.mode() == crate::SandboxEnforcementMode::HardRequirement => {
                    Some(filter)
                }
                _ => Some(std::sync::Arc::new(crate::PreparedSeccompFilter::prepare(
                    crate::SandboxEnforcementMode::HardRequirement,
                )?)),
            }
        } else {
            options.linux_seccomp
        };
        #[cfg(target_os = "linux")]
        let cgroup = options
            .linux_cgroup_limits
            .and_then(crate::LinuxCgroupV2::try_create_for_job);
        #[cfg(not(target_os = "linux"))]
        let cgroup: Option<crate::LinuxCgroupV2> = None;

        #[cfg(target_os = "linux")]
        let exclusive_reap = options.exclusive_reap && !sigchld_auto_reaps_children();
        #[cfg(not(target_os = "linux"))]
        let exclusive_reap = options.exclusive_reap;

        #[cfg(target_os = "linux")]
        let pre_exec_consumed = std::sync::Arc::new(AtomicBool::new(false));
        #[cfg(target_os = "linux")]
        let needs_pre_exec = !exclusive_reap
            || cgroup.is_some()
            || options.linux_namespace.is_some()
            || options.linux_landlock.is_some()
            || seccomp.is_some();
        #[cfg(target_os = "linux")]
        let pidfd_pair = if needs_pre_exec {
            try_create_pidfd_socketpair()
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let pidfd_child_raw_fd = pidfd_pair
            .as_ref()
            .map(|(_, child_sock)| std::os::fd::AsRawFd::as_raw_fd(child_sock));
        #[cfg(target_os = "linux")]
        if needs_pre_exec {
            let cgroup_procs_fd = cgroup.as_ref().map(crate::LinuxCgroupV2::clone_procs_fd);
            let ns = options.linux_namespace;
            let landlock = options.linux_landlock;
            let consumed_in_child = std::sync::Arc::clone(&pre_exec_consumed);
            unsafe {
                command.pre_exec(move || {
                    // Refuse reuse of a previously consumed Command so stale
                    // per-spawn cgroup/sandbox bindings can never fire twice.
                    if consumed_in_child.swap(true, Ordering::AcqRel) {
                        return Err(io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    // 0. Atomically open a pidfd for ourselves (`getpid()`)
                    //    before exec and pass it to the parent via SCM_RIGHTS.
                    //    Zero heap allocation; graceful no-op on ENOSYS.
                    if let Some(sock_fd) = pidfd_child_raw_fd {
                        send_self_pidfd_in_child(sock_fd);
                    }
                    // 1. Move child into the ephemeral cgroups v2 leaf BEFORE
                    //    `unshare(CLONE_NEWUSER)` and BEFORE `exec()`.
                    if let Some(ref procs_fd) = cgroup_procs_fd {
                        crate::LinuxCgroupV2::attach_self_in_child(procs_fd).map_err(|errno| {
                            let errno = if errno > 0 { errno } else { libc::EPERM };
                            io::Error::from_raw_os_error(errno)
                        })?;
                    }
                    // 2. User/UTS/mount namespace isolation (including read-only
                    //    /sys/fs/cgroup isolation) runs while mount privileges exist.
                    //    When a cgroup leaf was attached, read-only /sys/fs/cgroup
                    //    isolation is mandatory (fail closed on remount error).
                    if let Some(ref ns) = ns {
                        let require_cgroup_ro = cgroup_procs_fd.is_some();
                        crate::linux_namespace::apply_linux_namespace_in_child_with_cgroup_policy(
                            ns,
                            require_cgroup_ro,
                        )
                        .map_err(|failure| {
                            let errno = if failure.errno > 0 {
                                failure.errno
                            } else {
                                libc::EPERM
                            };
                            io::Error::from_raw_os_error(errno)
                        })?;
                    }
                    // 3. Zero-allocation Landlock filesystem restriction.
                    if let Some(ref landlock) = landlock {
                        landlock.apply_in_child().map_err(|errno| {
                            let errno = if errno > 0 { errno } else { libc::EPERM };
                            io::Error::from_raw_os_error(errno)
                        })?;
                    }
                    // 4. Zero-allocation x32-hardened seccomp-bpf filter.
                    if let Some(ref seccomp) = seccomp {
                        seccomp.apply_in_child().map_err(|errno| {
                            let errno = if errno > 0 { errno } else { libc::EPERM };
                            io::Error::from_raw_os_error(errno)
                        })?;
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = options;
        #[cfg(target_os = "linux")]
        let (child, pgid, pidfd, pgid_signal_fenced, leader_start_ticks) = if needs_pre_exec {
            let spawn_result = command.spawn();
            pre_exec_consumed.store(true, Ordering::Release);
            let parent_sock = pidfd_pair.map(|(parent_sock, child_sock)| {
                drop(child_sock);
                parent_sock
            });
            let child = spawn_result?;
            let pgid = child.id();
            let leader_start_ticks =
                read_proc_stat_pgrp_and_starttime(pgid).map(|(_, start)| start);
            let (pidfd, fenced) = receive_and_verify_pidfd(
                parent_sock.as_ref(),
                pgid,
                leader_start_ticks,
                exclusive_reap,
            );
            (
                child,
                pgid,
                pidfd,
                fenced || !exclusive_reap,
                leader_start_ticks,
            )
        } else {
            // Keep the default `posix_spawn` fast path (preserving native Linux
            // `ENOEXEC` behavior without `pre_exec` forcing `fork + execvp`),
            // and verify post-spawn `pidfd_open` under `PIDFD_SPAWN_LOCK`.
            let _spawn_guard = PIDFD_SPAWN_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let child = command.spawn()?;
            let pgid = child.id();
            let leader_start_ticks =
                read_proc_stat_pgrp_and_starttime(pgid).map(|(_, start)| start);
            let (pidfd, fenced) = open_and_verify_post_spawn_pidfd(pgid, leader_start_ticks);
            (
                child,
                pgid,
                pidfd,
                fenced || !exclusive_reap,
                leader_start_ticks,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let (child, pgid, pgid_signal_fenced) = {
            let child = command.spawn()?;
            let pgid = child.id();
            (child, pgid, !exclusive_reap)
        };
        Ok(Self {
            child,
            pgid,
            tree_exited: AtomicBool::new(false),
            pgid_signal_fenced: AtomicBool::new(pgid_signal_fenced),
            pgid_drained: AtomicBool::new(false),
            exclusive_reap,
            leader_status: None,
            leader_reaped: false,
            cgroup,
            #[cfg(target_os = "linux")]
            pidfd,
            #[cfg(target_os = "linux")]
            leader_start_ticks,
            #[cfg(test)]
            after_ownership_precheck_hook: std::sync::Mutex::new(None),
        })
    }

    /// Spawn a command wrapped in macOS Tier 2 Seatbelt (`/usr/bin/sandbox-exec`)
    /// with process-group ownership preserved. Callers may configure stdio,
    /// environment, and `current_dir` via `configure` before spawn.
    #[cfg(target_os = "macos")]
    pub fn spawn_with_macos_seatbelt<S, I, A, F>(
        program: S,
        args: I,
        seatbelt: &crate::MacOsSeatbeltConfig,
        configure: F,
    ) -> io::Result<Self>
    where
        S: AsRef<std::ffi::OsStr>,
        I: IntoIterator<Item = A>,
        A: AsRef<std::ffi::OsStr>,
        F: FnOnce(&mut Command),
    {
        let mut cmd = crate::macos_sandbox::build_sandbox_exec_command(program, args, seatbelt)?;
        configure(&mut cmd);
        Self::spawn(&mut cmd)
    }

    /// PID of the direct child (which is also the process group id).
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Borrow the underlying [`Child`].
    pub fn child(&self) -> &Child {
        &self.child
    }

    /// Mutably borrow the underlying [`Child`].
    ///
    /// In the default exclusive-reap mode (`SpawnOptions::with_exclusive_reap(true)`),
    /// callers may use `child_mut()` only to access `stdin`/`stdout`/`stderr` pipes
    /// and must never invoke `Child::wait`, `Child::try_wait`, or external `waitpid`
    /// directly. If external reapers may run in the same process, spawn with
    /// `SpawnOptions::new().with_exclusive_reap(false)`.
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    #[cfg(test)]
    fn set_after_ownership_precheck_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self
            .after_ownership_precheck_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(hook));
    }

    fn reap_try_wait_locked(&mut self) -> io::Result<Option<ExitStatus>> {
        self.pgid_signal_fenced.store(true, Ordering::Release);
        let _write_guard = REAP_SIGNAL_LOCK
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let status = self.child.try_wait()?;
        if let Some(s) = status {
            self.leader_status = Some(s);
            self.leader_reaped = true;
        }
        Ok(status)
    }

    #[cfg(target_os = "linux")]
    fn reap_pidfd_nonblocking_locked(&mut self) -> io::Result<Option<ExitStatus>> {
        use std::os::fd::AsRawFd;

        self.pgid_signal_fenced.store(true, Ordering::Release);
        let Some(ref fd) = self.pidfd else {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        };
        let raw_fd = fd.as_raw_fd();
        let _write_guard = REAP_SIGNAL_LOCK
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match waitid_on_pidfd(raw_fd, false, true) {
            Ok(Some(status)) => {
                self.leader_status = Some(status);
                self.leader_reaped = true;
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                self.leader_reaped = true;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Wait only for the direct child.
    ///
    /// This must not be read as "the tree has exited": grandchildren in the
    /// process group may still be running. To wait for the whole tree, use
    /// [`ManagedChild::wait_tree_exit`].
    ///
    /// While live descendants remain in the owned process group, the direct
    /// child's exit status is observed non-destructively (`WNOWAIT`) and the
    /// leader is kept unreaped to pin its PGID against kernel reuse until whole
    /// group exit is confirmed and `-pgid` signaling is atomically fenced.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        // Mirror `std::process::Child::wait`: drop any piped stdin handle
        // before blocking so a child waiting on stdin EOF cannot deadlock.
        drop(self.child.stdin.take());
        if !self.exclusive_reap {
            if self.leader_reaped {
                return self
                    .leader_status
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ECHILD));
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let Some(raw_fd) = self.pidfd.as_ref().map(AsRawFd::as_raw_fd) else {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                };
                let status = match waitid_on_pidfd(raw_fd, true, false) {
                    Ok(Some(status)) => status,
                    Ok(None) => unreachable!("blocking waitid must not return None"),
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                        self.leader_status = None;
                        self.leader_reaped = true;
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                };
                if self.cgroup.is_none() || self.try_tree_exit()? {
                    #[cfg(test)]
                    run_after_pidfd_peek_hook();
                    return match self.reap_pidfd_nonblocking_locked() {
                        Ok(Some(reaped)) => {
                            self.leader_status = Some(reaped);
                            self.leader_reaped = true;
                            Ok(reaped)
                        }
                        Ok(None) => {
                            self.leader_status = None;
                            self.leader_reaped = true;
                            Err(io::Error::from_raw_os_error(libc::ECHILD))
                        }
                        Err(err) => {
                            if err.raw_os_error() == Some(libc::ECHILD) {
                                self.leader_status = None;
                                self.leader_reaped = true;
                            }
                            Err(err)
                        }
                    };
                }
                self.leader_status = Some(status);
                return Ok(status);
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
        }
        if self.leader_reaped {
            return self.child.wait();
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        )))]
        {
            loop {
                if let Some(status) = self.reap_try_wait_locked()? {
                    return Ok(status);
                }
                std::thread::sleep(TREE_POLL);
            }
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        ))]
        {
            let status = match self.leader_status {
                Some(status) => status,
                None => match waitid_peek_leader(self.pgid, true) {
                    Ok(Some(status)) => {
                        self.leader_status = Some(status);
                        status
                    }
                    Ok(None) => unreachable!("blocking waitid must not return None"),
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                        // Leader ownership is lost (e.g. reaped externally):
                        // permanently fence `-pgid` signaling immediately so we
                        // never signal a recycled PGID, without claiming the
                        // whole tree is confirmed drained.
                        self.pgid_signal_fenced.store(true, Ordering::Release);
                        return match self.reap_try_wait_locked()? {
                            Some(status) => Ok(status),
                            None => Err(err),
                        };
                    }
                    Err(err) => return Err(err),
                },
            };
            if self.try_tree_exit()? {
                if let Some(reaped) = self.reap_leader_after_tree_exit()? {
                    return Ok(reaped);
                }
            }
            Ok(status)
        }
    }

    /// Non-blocking check for the direct child.
    ///
    /// Observes leader exit non-destructively while descendants remain live in
    /// the owned process group, reaping the direct child only after whole-tree
    /// exit is confirmed and `-pgid` signaling is permanently disabled.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if !self.exclusive_reap {
            if self.leader_reaped {
                return match self.leader_status {
                    Some(status) => Ok(Some(status)),
                    None => Err(io::Error::from_raw_os_error(libc::ECHILD)),
                };
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                let Some(raw_fd) = self.pidfd.as_ref().map(AsRawFd::as_raw_fd) else {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                };
                let status = match waitid_on_pidfd(raw_fd, false, false) {
                    Ok(None) => return Ok(None),
                    Ok(Some(status)) => status,
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                        self.leader_status = None;
                        self.leader_reaped = true;
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                };
                if self.cgroup.is_none() || self.try_tree_exit()? {
                    #[cfg(test)]
                    run_after_pidfd_peek_hook();
                    return match self.reap_pidfd_nonblocking_locked() {
                        Ok(Some(reaped)) => {
                            self.leader_status = Some(reaped);
                            self.leader_reaped = true;
                            Ok(Some(reaped))
                        }
                        Ok(None) => {
                            self.leader_status = None;
                            self.leader_reaped = true;
                            Err(io::Error::from_raw_os_error(libc::ECHILD))
                        }
                        Err(err) => {
                            if err.raw_os_error() == Some(libc::ECHILD) {
                                self.leader_status = None;
                                self.leader_reaped = true;
                            }
                            Err(err)
                        }
                    };
                }
                self.leader_status = Some(status);
                return Ok(Some(status));
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
        }
        if self.leader_reaped {
            return self.child.try_wait();
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        )))]
        {
            return self.reap_try_wait_locked();
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        ))]
        {
            if self.leader_status.is_none() {
                match waitid_peek_leader(self.pgid, false) {
                    Ok(None) => return Ok(None),
                    Ok(Some(status)) => {
                        self.leader_status = Some(status);
                    }
                    Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                        self.pgid_signal_fenced.store(true, Ordering::Release);
                        return self.reap_try_wait_locked();
                    }
                    Err(err) => return Err(err),
                }
            }
            let status = self.leader_status.expect("leader status observed above");
            if self.try_tree_exit()? {
                if let Some(reaped) = self.reap_leader_after_tree_exit()? {
                    return Ok(Some(reaped));
                }
            }
            Ok(Some(status))
        }
    }

    fn reap_leader_after_tree_exit(&mut self) -> io::Result<Option<ExitStatus>> {
        debug_assert!(self.tree_exited.load(Ordering::Acquire));
        debug_assert!(self.pgid_signal_fenced.load(Ordering::Acquire));
        if self.leader_reaped {
            return Ok(self.leader_status);
        }
        self.reap_try_wait_locked()
    }

    /// Forcefully terminate the entire owned process tree.
    ///
    /// When an ephemeral Linux cgroups v2 leaf is attached, sends `cgroup.kill`
    /// first and also signals the owned process group (`kill(-pgid, SIGKILL)`)
    /// as defense-in-depth / fallback for kernels without `cgroup.kill`.
    /// `ESRCH` (group already gone) is treated as idempotent success.
    /// Re-verify that this handle still exclusively owns the unreaped direct
    /// child leader before issuing any numeric `-pgid` signal or group probe.
    /// If an external `waitpid` reaped the leader after spawn (or `SIGCHLD`
    /// auto-reap is active), atomically fence `-pgid` signaling and return
    /// `false`.
    fn confirm_or_fence_pgid_ownership(&self) -> bool {
        if self.pgid_signal_fenced.load(Ordering::Acquire) {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            if sigchld_auto_reaps_children() {
                self.pgid_signal_fenced.store(true, Ordering::Release);
                return false;
            }
            if let Some(ref fd) = self.pidfd {
                match waitid_peek_pidfd(fd.as_raw_fd()) {
                    PidfdWaitProbe::Owned => return true,
                    PidfdWaitProbe::NotChild => {
                        self.pgid_signal_fenced.store(true, Ordering::Release);
                        return false;
                    }
                    PidfdWaitProbe::Unsupported => {}
                }
            }
            let owned = waitid_peek_leader(self.pgid, false).is_ok()
                && read_proc_stat_pgrp_and_starttime(self.pgid).is_some_and(|(pgrp, start)| {
                    pgrp == self.pgid
                        && self
                            .leader_start_ticks
                            .is_some_and(|expected| start == expected)
                });
            if !owned {
                self.pgid_signal_fenced.store(true, Ordering::Release);
            }
            owned
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        ))]
        {
            let owned = waitid_peek_leader(self.pgid, false).is_ok();
            if !owned {
                self.pgid_signal_fenced.store(true, Ordering::Release);
            }
            owned
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "ios"
        )))]
        {
            let owned = self.exclusive_reap && !self.leader_reaped;
            if !owned {
                self.pgid_signal_fenced.store(true, Ordering::Release);
            }
            owned
        }
    }

    pub fn terminate_tree(&mut self) -> io::Result<()> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(());
        }
        let cgroup_err = self.cgroup.as_ref().and_then(|cg| cg.kill_all().err());
        let pgid_res = {
            let _read_guard = REAP_SIGNAL_LOCK
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.confirm_or_fence_pgid_ownership() {
                match signal_group(self.pgid, libc::SIGKILL) {
                    Ok(true) => Ok(()),
                    Ok(false) => {
                        self.pgid_drained.store(true, Ordering::Release);
                        self.pgid_signal_fenced.store(true, Ordering::Release);
                        if self.cgroup.as_ref().is_none_or(|cg| !cg.is_populated()) {
                            self.tree_exited.store(true, Ordering::Release);
                        }
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            } else if self.cgroup.is_some() {
                Ok(())
            } else {
                #[cfg(target_os = "linux")]
                {
                    if self.leader_reaped {
                        Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "leader already exited while process-group signaling is fenced without cgroup; descendant termination cannot be confirmed",
                        ))
                    } else {
                        match self.signal_leader_pidfd(libc::SIGKILL) {
                            PidfdSignalOutcome::Delivered => Ok(()),
                            PidfdSignalOutcome::Exited => Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "leader already exited while process-group signaling is fenced without cgroup; descendant termination cannot be confirmed",
                            )),
                            PidfdSignalOutcome::Error(errno) => {
                                Err(io::Error::from_raw_os_error(errno))
                            }
                            PidfdSignalOutcome::Fallback => Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "process-group signaling is fenced and no cgroup or pidfd backend is available",
                            )),
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "process-group signaling is fenced and no cgroup or pidfd backend is available",
                    ))
                }
            }
        };
        if let Some(err) = cgroup_err {
            if self.cgroup.as_ref().is_some_and(|cg| cg.is_populated()) {
                return Err(err);
            }
        }
        pgid_res
    }

    /// Non-blocking check whether the owned process tree has fully exited.
    ///
    /// This is the non-blocking counterpart of [`ManagedChild::wait_tree_exit`]:
    /// `Ok(true)` means the group contains no live process right now, `Ok(false)`
    /// means at least one member is still running. Zombies are not considered
    /// live (see [`group_has_live_members`]); callers that hold the only handle
    /// to the direct child should still call `try_wait` to reap it.
    pub fn try_tree_exit(&self) -> io::Result<bool> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(true);
        }
        if let Some(ref cg) = self.cgroup {
            let cgroup_exited = !cg.is_populated();
            let pgid_exited = if !self.confirm_or_fence_pgid_ownership() {
                self.pgid_drained.load(Ordering::Acquire)
            } else {
                #[cfg(test)]
                if let Some(hook) = self
                    .after_ownership_precheck_hook
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    hook();
                }
                let group_exited = !group_has_live_members(self.pgid);
                if !self.confirm_or_fence_pgid_ownership() {
                    return Ok(false);
                }
                if group_exited {
                    self.pgid_drained.store(true, Ordering::Release);
                }
                group_exited
            };
            let exited = cgroup_exited && pgid_exited;
            if exited {
                self.pgid_signal_fenced.store(true, Ordering::Release);
                self.tree_exited.store(true, Ordering::Release);
            }
            return Ok(exited);
        }
        if !self.confirm_or_fence_pgid_ownership() {
            // Leader ownership was already lost so the numeric PGID may have
            // been recycled by the kernel; do not probe an unowned PGID.
            return Ok(false);
        }
        #[cfg(test)]
        if let Some(hook) = self
            .after_ownership_precheck_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            hook();
        }
        let exited = !group_has_live_members(self.pgid);
        if !self.confirm_or_fence_pgid_ownership() {
            return Ok(false);
        }
        if exited {
            self.pgid_drained.store(true, Ordering::Release);
            self.pgid_signal_fenced.store(true, Ordering::Release);
            self.tree_exited.store(true, Ordering::Release);
        }
        Ok(exited)
    }

    /// Request graceful termination of the entire owned process tree.
    ///
    /// Sends `SIGTERM` to the private process group. Returns
    /// [`GracefulTermination::Requested`] when the signal was delivered (or
    /// when a descendant remains populated inside an attached cgroup),
    /// [`GracefulTermination::AlreadyExited`] only when both PGID and any
    /// attached cgroup confirm exit, and an [`io::Error`] for any other failure.
    pub fn request_terminate_tree(&mut self) -> io::Result<GracefulTermination> {
        if self.tree_exited.load(Ordering::Acquire) {
            return Ok(GracefulTermination::AlreadyExited);
        }
        let _read_guard = REAP_SIGNAL_LOCK
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.confirm_or_fence_pgid_ownership() {
            return match self.cgroup.as_ref() {
                Some(cg) if !cg.is_populated() && self.pgid_drained.load(Ordering::Acquire) => {
                    self.tree_exited.store(true, Ordering::Release);
                    Ok(GracefulTermination::AlreadyExited)
                }
                Some(cg) if cg.is_populated() => Ok(GracefulTermination::Requested),
                // Without confirmed PGID drain (or without a cgroup), a fenced
                // PGID means process-group signaling is unavailable. On Linux,
                // if the direct child leader is still unreaped, we can still
                // deliver a single race-free SIGTERM via pidfd_send_signal
                // without ever claiming AlreadyExited or setting tree_exited=true.
                _ => {
                    #[cfg(target_os = "linux")]
                    if !self.leader_reaped
                        && self.signal_leader_pidfd(libc::SIGTERM) == PidfdSignalOutcome::Delivered
                    {
                        return Ok(GracefulTermination::Requested);
                    }
                    Ok(GracefulTermination::Unsupported)
                }
            };
        }
        match signal_group(self.pgid, libc::SIGTERM)? {
            true => Ok(GracefulTermination::Requested),
            false => {
                self.pgid_drained.store(true, Ordering::Release);
                self.pgid_signal_fenced.store(true, Ordering::Release);
                if self.cgroup.as_ref().is_none_or(|cg| !cg.is_populated()) {
                    self.tree_exited.store(true, Ordering::Release);
                    Ok(GracefulTermination::AlreadyExited)
                } else {
                    Ok(GracefulTermination::Requested)
                }
            }
        }
    }

    /// Explicitly terminate any lingering cgroup members and remove the
    /// ephemeral cgroup directory, returning any `cgroup.kill` or `rmdir`
    /// error to the caller (rather than relying silently on `Drop`).
    pub fn cleanup_cgroup(&mut self) -> io::Result<()> {
        if let Some(ref mut cg) = self.cgroup {
            cg.cleanup_with_backoff()
        } else {
            Ok(())
        }
    }

    /// Like [`ManagedChild::cleanup_cgroup`], strictly respecting `deadline`.
    pub fn cleanup_cgroup_until(&mut self, deadline: Instant) -> io::Result<()> {
        if let Some(ref mut cg) = self.cgroup {
            cg.cleanup_with_deadline(deadline)
        } else {
            Ok(())
        }
    }

    /// Wait until the process group (and any attached cgroup) contains no live
    /// processes.
    pub fn wait_tree_exit(&self, timeout: Duration) -> io::Result<bool> {
        if self.try_tree_exit()? {
            return Ok(true);
        }
        if self.cgroup.is_none() && self.pgid_signal_fenced.load(Ordering::Acquire) {
            return Ok(false);
        }
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "tree wait timeout is too large",
            )
        })?;
        loop {
            if self.try_tree_exit()? {
                return Ok(true);
            }
            if self.cgroup.is_none() && self.pgid_signal_fenced.load(Ordering::Acquire) {
                return Ok(false);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(TREE_POLL);
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Best-effort group kill as a fail-safe backstop only while this
        // handle still owns the PGID and has not fenced `-pgid` signaling.
        // Atomically fence `pgid_signal_fenced` before reaping the direct
        // child so no later path can ever signal a recycled PGID.
        {
            let _ = self.cgroup.as_ref().map(|cg| cg.kill_all());
            let _read_guard = REAP_SIGNAL_LOCK
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.confirm_or_fence_pgid_ownership() {
                let _ = signal_group(self.pgid, libc::SIGKILL);
                self.pgid_signal_fenced.store(true, Ordering::Release);
            } else {
                #[cfg(target_os = "linux")]
                if !self.leader_reaped {
                    let _ = self.signal_leader_pidfd(libc::SIGKILL);
                }
            }
        }
        if self.leader_reaped {
            return;
        }
        if !self.exclusive_reap {
            #[cfg(target_os = "linux")]
            if self.pidfd.is_some() {
                let Some(deadline) = Instant::now().checked_add(DROP_REAP_TIMEOUT) else {
                    return;
                };
                loop {
                    match self.reap_pidfd_nonblocking_locked() {
                        Ok(Some(_)) | Err(_) => return,
                        Ok(None) if Instant::now() < deadline => std::thread::sleep(TREE_POLL),
                        Ok(None) => return,
                    }
                }
            }
            return;
        }
        #[cfg(target_os = "macos")]
        if self.tree_exited.load(Ordering::Acquire) {
            match self.reap_try_wait_locked() {
                Ok(Some(_)) => return,
                Err(_) => return,
                Ok(None) if defer_darwin_direct_child_reap(self.child.id()) => return,
                Ok(None) => {}
            }
        }
        let Some(deadline) = Instant::now().checked_add(DROP_REAP_TIMEOUT) else {
            return;
        };
        loop {
            match self.reap_try_wait_locked() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(TREE_POLL),
                Ok(None) => return,
            }
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "ios"
))]
fn waitid_peek_leader(pid: u32, blocking: bool) -> io::Result<Option<ExitStatus>> {
    use std::os::unix::process::ExitStatusExt;

    let id = libc::id_t::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))?;
    let mut flags = libc::WEXITED | libc::WNOWAIT;
    if !blocking {
        flags |= libc::WNOHANG;
    }
    loop {
        // SAFETY: POSIX `waitid` requires zeroing `siginfo_t` before probing
        // with `WNOHANG` so `si_pid == 0` reliably distinguishes "still running".
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::waitid(libc::P_PID, id, &mut info, flags) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let (si_pid, si_status) = extract_waitid_pid_status(&info);
        if si_pid == 0 {
            return Ok(None);
        }
        let raw = match info.si_code {
            libc::CLD_EXITED => (si_status & 0xff) << 8,
            libc::CLD_DUMPED => (si_status & 0x7f) | 0x80,
            libc::CLD_KILLED => si_status & 0x7f,
            _ => si_status,
        };
        return Ok(Some(ExitStatus::from_raw(raw)));
    }
}

#[cfg(target_os = "linux")]
fn extract_waitid_pid_status(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int) {
    // SAFETY: `waitid` populated the child-status fields of `siginfo_t`.
    unsafe { (info.si_pid(), info.si_status()) }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "ios"
))]
fn extract_waitid_pid_status(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int) {
    (info.si_pid, info.si_status)
}

#[cfg(target_os = "macos")]
fn defer_darwin_direct_child_reap(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    std::thread::Builder::new()
        .name("zxcz-child-reaper".to_string())
        .spawn(move || {
            // Once the exact process-group probe has proven the tree has no
            // executable member, only direct-child zombie hygiene remains.
            // Darwin may still report that child as temporarily unreapable, so
            // finish the bounded reap off the caller's already-consumed
            // shutdown deadline instead of re-arming Drop for another 200ms.
            let Some(deadline) = Instant::now().checked_add(DROP_REAP_TIMEOUT) else {
                return;
            };
            loop {
                let mut status = 0;
                let waited = {
                    let _w = REAP_SIGNAL_LOCK.write().unwrap_or_else(|p| p.into_inner());
                    unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) }
                };
                if waited == pid {
                    return;
                }
                if waited < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(TREE_POLL);
            }
        })
        .is_ok()
}

/// Signal a whole process group, reporting whether it still existed.
///
/// Returns `Ok(true)` when the signal was delivered and `Ok(false)` when the
/// owned group has no member that can still execute. Normally that is `ESRCH`;
/// Darwin can instead return `EPERM` for a zombie-only group, which is resolved
/// through the native exact-group liveness probe before being treated as gone.
fn signal_group(pgid: u32, signal: i32) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    let native_pgid = pgid;
    let pgid = i32::try_from(pgid).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "process group id out of range")
    })?;
    // SAFETY: negative pid targets the whole process group. The pgid was
    // recorded from the private group created for this child at spawn time.
    if unsafe { libc::kill(-pgid, signal) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    #[cfg(target_os = "macos")]
    if error.raw_os_error() == Some(libc::EPERM) && !darwin_group_has_live_members(native_pgid) {
        return Ok(false);
    }
    Err(error)
}

/// Whether the group still exists as a POSIX entity (any member, including a
/// zombie). The fast probe for [`group_has_live_members`].
fn group_exists(pgid: u32) -> bool {
    let Some(pgid) = i32::try_from(pgid).ok() else {
        return false;
    };
    // SAFETY: signal 0 performs an existence check without delivering a
    // signal to any process in the group.
    if unsafe { libc::kill(-pgid, 0) } == 0 {
        return true;
    }
    // EPERM means the group exists but belongs to another user — which cannot
    // happen for our own group, but conservatively report it as present. Any
    // other error (notably ESRCH) means the group is gone.
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(code) if code == libc::EPERM
    )
}

/// Whether the group contains any member that can still execute code.
///
/// `kill(-pgid, 0)` reports a zombie as a live member because it still occupies
/// a process table entry. Linux therefore walks `/proc`, while macOS enumerates
/// the exact process group through libproc; both backends ignore zombies when
/// deciding whether any member can still execute code. Other Unix platforms
/// retain the conservative group-exists probe until they have an equivalent
/// native process-state implementation.
fn group_has_live_members(pgid: u32) -> bool {
    if !group_exists(pgid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        proc_dir_has_live_group_members(std::path::Path::new("/proc"), pgid)
    }
    #[cfg(target_os = "macos")]
    {
        darwin_group_has_live_members(pgid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        true
    }
}

#[cfg(target_os = "macos")]
fn darwin_group_has_live_members(pgid: u32) -> bool {
    const MAX_GROUP_PIDS: usize = 16 * 1024;

    let Ok(pgid) = libc::pid_t::try_from(pgid) else {
        return true;
    };
    // `proc_listpgrppids(..., NULL, 0)` returns a sizing count. It may be much
    // larger than this private group's current membership, so cap allocation;
    // a full buffer is treated as possibly truncated and therefore live.
    let required = unsafe { libc::proc_listpgrppids(pgid, std::ptr::null_mut(), 0) };
    if required <= 0 {
        return true;
    }
    let capacity = usize::try_from(required)
        .unwrap_or(MAX_GROUP_PIDS)
        .clamp(1, MAX_GROUP_PIDS);
    let mut pids = vec![0 as libc::pid_t; capacity];
    let Some(buffer_bytes) = capacity
        .checked_mul(std::mem::size_of::<libc::pid_t>())
        .and_then(|bytes| libc::c_int::try_from(bytes).ok())
    else {
        return true;
    };
    let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), buffer_bytes) };
    let Ok(count) = usize::try_from(count) else {
        return true;
    };
    if count >= capacity {
        return true;
    }

    for pid in pids.into_iter().take(count).filter(|pid| *pid > 0) {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        let bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size as libc::c_int,
            )
        };
        if bytes != size as libc::c_int {
            let error = io::Error::last_os_error();
            if bytes == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                // Darwin keeps an unreaped zombie in proc_listpgrppids but
                // proc_pidinfo reports that zombie as ESRCH. The PID is still
                // holding the group identity, yet it can no longer execute
                // code, so it must not keep the owned tree live.
                continue;
            }
            // Any other incomplete query is not proof that this member is
            // dead/zombie. Retry on the next bounded poll instead of
            // prematurely releasing the PGID identity.
            return true;
        }
        let info = unsafe { info.assume_init() };
        if info.pbi_pgid == pgid as u32 && info.pbi_status != libc::SZOMB {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn proc_dir_has_live_group_members(proc_root: &std::path::Path, pgid: u32) -> bool {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        // /proc unavailable or FD-exhausted; conservatively treat group as live.
        return true;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return true;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let stat = match std::fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) =>
            {
                // Process exited between readdir and reading stat.
                continue;
            }
            Err(_) => {
                // Unconfirmed read error (e.g. EMFILE/ENFILE/EIO): conservatively
                // report the group as not yet confirmed drained.
                return true;
            }
        };
        // `/proc/<pid>/stat` is `pid (comm) state ppid pgrp ...`; `comm`
        // may contain spaces and parentheses, so take the tokens after the
        // last `)`: index 0 = state, 1 = ppid, 2 = pgrp.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            return true;
        };
        let mut fields = rest.split_whitespace();
        let state = fields.next().unwrap_or("");
        fields.next(); // ppid, unused
        let Some(entry_pgid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            return true;
        };
        if entry_pgid == pgid && state != "Z" && state != "X" {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod pgid_pinning_tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn leader_stays_unreaped_until_whole_group_exits_to_prevent_pgid_reuse() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("sleep 30 >/dev/null 2>&1 & exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut managed = ManagedChild::spawn(&mut cmd).expect("spawn shell with background child");
        let leader_pid = managed.id() as libc::pid_t;

        // Direct leader exits immediately while the background grandchild keeps
        // running. `wait()` must return the leader's exit status WITHOUT
        // reaping the leader so its zombie continues pinning the PGID.
        let status = managed.wait().expect("observe leader exit");
        assert!(status.success(), "expected exit 0, got {status:?}");
        assert!(
            !managed.leader_reaped,
            "leader must remain unreaped while grandchild is still live in pgid"
        );
        assert!(
            !managed.try_tree_exit().expect("probe live group"),
            "group must still report live grandchild"
        );
        assert_eq!(
            unsafe { libc::kill(leader_pid, 0) },
            0,
            "unreaped leader zombie must still pin pgid in kernel"
        );

        // Terminate the pinned group, confirm full group exit, and verify that
        // `try_wait()` now reaps the leader ONLY after `tree_exited` fences
        // further `-pgid` signals.
        managed.terminate_tree().expect("terminate pinned group");
        assert!(
            managed
                .wait_tree_exit(Duration::from_secs(5))
                .expect("wait tree exit"),
            "process group must drain after SIGKILL"
        );
        assert!(managed.tree_exited.load(Ordering::Acquire));
        let reaped = managed.try_wait().expect("reap leader after tree exit");
        assert!(reaped.is_some());
        assert!(managed.leader_reaped);
        assert_eq!(
            unsafe { libc::kill(leader_pid, 0) },
            -1,
            "leader must be fully reaped after tree_exited is fenced"
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[test]
    fn wait_closes_piped_stdin_before_blocking() {
        let mut cmd = Command::new("cat");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut managed = ManagedChild::spawn(&mut cmd).expect("spawn cat with piped stdin");
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let status = managed.wait().expect("wait must close stdin and return");
            let _ = tx.send(status.success());
        });
        let exited = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("ManagedChild::wait deadlocked instead of closing piped stdin");
        assert!(exited);
        handle.join().expect("join wait thread");
    }

    #[test]
    fn echild_lost_leader_fences_pgid_signaling_without_claiming_tree_exited() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut managed = ManagedChild::spawn(&mut cmd).expect("spawn short-lived leader");
        let leader_pid = managed.id() as libc::pid_t;

        // Reap the direct child externally to simulate lost leader ownership (`ECHILD`).
        let mut raw_status: libc::c_int = 0;
        loop {
            let rc = unsafe { libc::waitpid(leader_pid, &mut raw_status, 0) };
            if rc == leader_pid {
                break;
            }
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            panic!("external waitpid failed: {}", io::Error::last_os_error());
        }

        // `try_wait()` observes `ECHILD` from `waitid` and must immediately fence
        // `-pgid` signaling WITHOUT falsely claiming `tree_exited == true`.
        let _ = managed.try_wait();
        assert!(
            managed.pgid_signal_fenced.load(Ordering::Acquire),
            "ECHILD must permanently fence -pgid signaling"
        );
        assert!(
            !managed.tree_exited.load(Ordering::Acquire),
            "ECHILD must not falsely claim whole tree exited"
        );
        assert!(
            !managed.try_tree_exit().expect("fenced try_tree_exit"),
            "fenced handle must not claim tree exited by probing unowned pgid"
        );
        assert_eq!(
            managed
                .request_terminate_tree()
                .expect("fenced request_terminate_tree"),
            GracefulTermination::Unsupported
        );
        assert!(
            !managed.tree_exited.load(Ordering::Acquire),
            "fenced request_terminate_tree without cgroup must not set tree_exited=true"
        );
        let err = managed
            .terminate_tree()
            .expect_err("fenced terminate_tree without cgroup must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_dir_probe_treats_non_enoent_stat_error_conservatively_as_live() {
        let unique = format!(
            "zxcz-proc-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let pid_missing = root.join("1001");
        let pid_unreadable = root.join("1002");
        std::fs::create_dir_all(&pid_missing).unwrap();
        std::fs::create_dir_all(pid_unreadable.join("stat")).unwrap();

        // `1001/stat` is ENOENT (process exited), `1002/stat` is a directory
        // (EISDIR, non-ENOENT/ESRCH read failure) -> must conservatively return true.
        assert!(
            proc_dir_has_live_group_members(&root, 424242),
            "non-ENOENT/ESRCH stat read error must conservatively report group live"
        );

        // Removing `1002` leaves only `1001` with missing `stat` (ENOENT) -> false.
        std::fs::remove_dir_all(&pid_unreadable).unwrap();
        assert!(
            !proc_dir_has_live_group_members(&root, 424242),
            "ENOENT stat entry must be skipped as exited"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_with_cgroup_limits_succeeds_without_linux_namespace() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("echo cgroup-no-ns")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let options =
            SpawnOptions::new().with_linux_cgroup_limits(crate::LinuxCgroupLimits::default());
        assert!(options.linux_namespace.is_none());
        assert!(options.linux_cgroup_limits.is_some());
        let mut child =
            ManagedChild::spawn_with_options(&mut cmd, options).expect("spawn with cgroup limits");
        let status = child.wait().expect("wait child");
        assert!(status.success());
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum PidfdSignalOutcome {
    Delivered,
    Exited,
    Fallback,
    Error(i32),
}

/// Process-local lock serializing non-`pre_exec` Linux `command.spawn()` +
/// `open_and_verify_post_spawn_pidfd()` so no sibling thread can reuse the same
/// PID during verification.
#[cfg(target_os = "linux")]
static PIDFD_SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "linux")]
fn sigchld_auto_reaps_children() -> bool {
    // SAFETY: Read-only query of the current SIGCHLD disposition.
    unsafe {
        let mut oldact: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut oldact) != 0 {
            return true;
        }
        oldact.sa_sigaction == libc::SIG_IGN || (oldact.sa_flags & libc::SA_NOCLDWAIT) != 0
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidfdWaitProbe {
    Owned,
    NotChild,
    Unsupported,
}

#[cfg(target_os = "linux")]
fn read_proc_stat_pgrp_and_starttime(pid: u32) -> Option<(u32, u64)> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = content.rsplit_once(')')?.1;
    let mut fields = after_comm.split_whitespace();
    // Fields after `)`: 0=state, 1=ppid, 2=pgrp, ..., 19=starttime (field 22 overall).
    let pgrp = fields.nth(2)?.parse::<u32>().ok()?;
    let starttime = fields.nth(16)?.parse::<u64>().ok()?;
    Some((pgrp, starttime))
}

#[cfg(target_os = "linux")]
fn waitid_on_pidfd(
    fd: std::os::fd::RawFd,
    blocking: bool,
    consume: bool,
) -> io::Result<Option<ExitStatus>> {
    use std::os::unix::process::ExitStatusExt;

    const P_PIDFD: libc::idtype_t = 3;
    debug_assert!(!(blocking && consume));
    let mut flags = libc::WEXITED;
    if !consume {
        flags |= libc::WNOWAIT;
    }
    if !blocking {
        flags |= libc::WNOHANG;
    }
    loop {
        // SAFETY: POSIX `waitid` requires zeroing `siginfo_t` before probing
        // with `WNOHANG` so `si_pid == 0` reliably distinguishes "still running".
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::waitid(P_PIDFD, fd as libc::id_t, &mut info, flags) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let (si_pid, si_status) = extract_waitid_pid_status(&info);
        if si_pid == 0 {
            return Ok(None);
        }
        let raw_wait_status = match info.si_code {
            libc::CLD_EXITED => (si_status & 0xff) << 8,
            libc::CLD_KILLED => si_status & 0x7f,
            libc::CLD_DUMPED => (si_status & 0x7f) | 0x80,
            _ => si_status,
        };
        return Ok(Some(ExitStatus::from_raw(raw_wait_status)));
    }
}

#[cfg(target_os = "linux")]
fn waitid_peek_pidfd(fd: std::os::fd::RawFd) -> PidfdWaitProbe {
    const P_PIDFD: libc::idtype_t = 3;
    // SAFETY: Non-destructive `WNOHANG | WNOWAIT` waitid probe on our pidfd.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            P_PIDFD,
            fd as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc == 0 {
        return PidfdWaitProbe::Owned;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS) => PidfdWaitProbe::Unsupported,
        _ => PidfdWaitProbe::NotChild,
    }
}

/// Post-spawn `pidfd_open` verification for the non-`pre_exec` `posix_spawn`
/// path. Returns `(pidfd, pgid_signal_fenced)`.
#[cfg(target_os = "linux")]
fn open_and_verify_post_spawn_pidfd(
    pgid: u32,
    leader_start_ticks: Option<u64>,
) -> (Option<std::os::fd::OwnedFd>, bool) {
    use std::os::fd::{AsRawFd, FromRawFd};

    if sigchld_auto_reaps_children() {
        return (None, true);
    }
    let Ok(raw_pid) = libc::pid_t::try_from(pgid) else {
        return (None, true);
    };
    let verify_fallback_ownership = || {
        waitid_peek_leader(pgid, false).is_ok()
            && read_proc_stat_pgrp_and_starttime(pgid).is_some_and(|(pgrp, start)| {
                pgrp == pgid && leader_start_ticks.is_some_and(|expected| start == expected)
            })
    };
    // SAFETY: `SYS_pidfd_open` opens a close-on-exec pidfd for `raw_pid`.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0 as libc::c_uint) };
    if fd < 0 {
        let err = io::Error::last_os_error().raw_os_error();
        if matches!(err, Some(libc::ENOSYS | libc::EPERM | libc::EACCES)) {
            let owned = verify_fallback_ownership();
            return (None, !owned);
        }
        return (None, true);
    }
    // SAFETY: `fd` is a newly created, owned file descriptor from the kernel.
    let owned_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) };
    let pgid_matches = unsafe { libc::getpgid(raw_pid) } == raw_pid;
    match send_signal_raw_pidfd(owned_fd.as_raw_fd(), 0) {
        PidfdSignalOutcome::Delivered => match waitid_peek_pidfd(owned_fd.as_raw_fd()) {
            PidfdWaitProbe::Owned if pgid_matches => (Some(owned_fd), false),
            PidfdWaitProbe::Unsupported if pgid_matches => {
                let owned = verify_fallback_ownership();
                (None, !owned)
            }
            _ => (None, true),
        },
        PidfdSignalOutcome::Fallback | PidfdSignalOutcome::Error(libc::EPERM | libc::EACCES) => {
            let owned = pgid_matches
                && match waitid_peek_pidfd(owned_fd.as_raw_fd()) {
                    PidfdWaitProbe::Owned => true,
                    PidfdWaitProbe::Unsupported => verify_fallback_ownership(),
                    PidfdWaitProbe::NotChild => false,
                };
            (None, !owned)
        }
        PidfdSignalOutcome::Exited | PidfdSignalOutcome::Error(_) => (None, true),
    }
}

#[cfg(all(test, target_os = "linux"))]
fn should_retain_pidfd_after_probe(outcome: &PidfdSignalOutcome) -> bool {
    *outcome == PidfdSignalOutcome::Delivered
}

#[cfg(target_os = "linux")]
fn send_signal_raw_pidfd(fd: std::os::fd::RawFd, signal: i32) -> PidfdSignalOutcome {
    // SAFETY: `fd` is a valid pidfd, `siginfo` is NULL, and `flags` is 0 per
    // `pidfd_send_signal(2)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if rc == 0 {
        PidfdSignalOutcome::Delivered
    } else {
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        classify_pidfd_send_signal_errno(errno)
    }
}

#[cfg(target_os = "linux")]
fn try_create_pidfd_socketpair() -> Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;

    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element array; `SOCK_CLOEXEC` ensures neither
    // socket leaks across `exec()`.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: Both descriptors were freshly created by `socketpair`.
    unsafe {
        Some((
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        ))
    }
}

/// Async-signal-safe, zero-allocation helper executed in the child's `pre_exec`
/// hook. Opens a pidfd for `getpid()` and sends it to the parent over `sock_fd`
/// via `SCM_RIGHTS`. Failures (e.g. `ENOSYS` on kernels < 5.3) are ignored so
/// the child continues normally and the parent gracefully falls back.
#[cfg(target_os = "linux")]
unsafe fn send_self_pidfd_in_child(sock_fd: libc::c_int) {
    let pfd = libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0 as libc::c_uint);
    if pfd < 0 {
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        let neg_errno = (-errno).to_ne_bytes();
        let _ = libc::send(
            sock_fd,
            neg_errno.as_ptr().cast(),
            neg_errno.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
        return;
    }
    let pfd_int = pfd as libc::c_int;
    let mut byte = [1u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize;
    let mut cmsg_buf = [0u64; 8];
    if cmsg_space <= std::mem::size_of_val(&cmsg_buf) {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if !cmsg.is_null() {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                (&pfd_int as *const libc::c_int).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::c_int>(),
            );
            let _ = libc::sendmsg(sock_fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
        }
    }
    let _ = libc::close(pfd_int);
}

#[cfg(target_os = "linux")]
fn recv_pidfd_from_parent_sock(sock_fd: libc::c_int) -> ChildPidfdMessage {
    use std::os::fd::FromRawFd;

    let mut buf = [0u8; 4];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u64; 8];
    // SAFETY: Stack buffers are properly aligned and sized for one `c_int` fd.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;
        let n = libc::recvmsg(
            sock_fd,
            &mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        );
        if n <= 0 {
            return ChildPidfdMessage::None;
        }
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut fd: libc::c_int = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&mut fd as *mut libc::c_int).cast::<u8>(),
                    std::mem::size_of::<libc::c_int>(),
                );
                if fd >= 0 {
                    return ChildPidfdMessage::Fd(std::os::fd::OwnedFd::from_raw_fd(fd));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        if n == 4 {
            let neg_errno = i32::from_ne_bytes(buf);
            if neg_errno < 0 {
                return ChildPidfdMessage::OpenError(-neg_errno);
            }
        }
    }
    ChildPidfdMessage::None
}

/// Receive the atomically opened child `pidfd` from `parent_sock`, probe
/// `pidfd_send_signal(fd, 0)` capability, and verify direct-child ownership
/// using the same capability/ownership classification as the post-spawn path.
#[cfg(target_os = "linux")]
fn receive_and_verify_pidfd(
    parent_sock: Option<&std::os::fd::OwnedFd>,
    pgid: u32,
    leader_start_ticks: Option<u64>,
    exclusive_reap: bool,
) -> (Option<std::os::fd::OwnedFd>, bool) {
    use std::os::fd::AsRawFd;

    let auto_reap = sigchld_auto_reaps_children();
    let verify_fallback_ownership = || {
        exclusive_reap
            && !auto_reap
            && waitid_peek_leader(pgid, false).is_ok()
            && read_proc_stat_pgrp_and_starttime(pgid).is_some_and(|(pgrp, start)| {
                pgrp == pgid && leader_start_ticks.is_some_and(|expected| start == expected)
            })
    };
    let received = parent_sock
        .map(|sock| recv_pidfd_from_parent_sock(sock.as_raw_fd()))
        .unwrap_or(ChildPidfdMessage::None);
    match received {
        ChildPidfdMessage::Fd(fd) => match send_signal_raw_pidfd(fd.as_raw_fd(), 0) {
            PidfdSignalOutcome::Delivered => {
                if !exclusive_reap {
                    return (Some(fd), true);
                }
                match waitid_peek_pidfd(fd.as_raw_fd()) {
                    PidfdWaitProbe::Owned => (Some(fd), auto_reap),
                    PidfdWaitProbe::Unsupported => (None, !verify_fallback_ownership()),
                    PidfdWaitProbe::NotChild => (None, true),
                }
            }
            PidfdSignalOutcome::Fallback
            | PidfdSignalOutcome::Error(libc::EPERM | libc::EACCES) => {
                let owned = exclusive_reap
                    && !auto_reap
                    && match waitid_peek_pidfd(fd.as_raw_fd()) {
                        PidfdWaitProbe::Owned => true,
                        PidfdWaitProbe::Unsupported => verify_fallback_ownership(),
                        PidfdWaitProbe::NotChild => false,
                    };
                (None, !owned)
            }
            PidfdSignalOutcome::Exited | PidfdSignalOutcome::Error(_) => (None, true),
        },
        ChildPidfdMessage::OpenError(libc::ENOSYS | libc::EPERM | libc::EACCES) => {
            (None, !verify_fallback_ownership())
        }
        ChildPidfdMessage::OpenError(_) | ChildPidfdMessage::None => (None, true),
    }
}

#[cfg(target_os = "linux")]
fn classify_pidfd_send_signal_errno(errno: i32) -> PidfdSignalOutcome {
    match errno {
        libc::ESRCH => PidfdSignalOutcome::Exited,
        libc::ENOSYS => PidfdSignalOutcome::Fallback,
        other => PidfdSignalOutcome::Error(other),
    }
}

#[cfg(target_os = "linux")]
impl ManagedChild {
    /// True when a Linux `pidfd_open` descriptor is held for the direct child.
    #[cfg(test)]
    pub(crate) fn has_pidfd(&self) -> bool {
        self.pidfd.is_some()
    }

    /// Race-free signal delivery to the direct child leader via
    /// `pidfd_send_signal`. Gracefully returns [`PidfdSignalOutcome::Fallback`]
    /// when `pidfd_open` / `pidfd_send_signal` is unavailable (`ENOSYS`).
    fn signal_leader_pidfd(&self, signal: i32) -> PidfdSignalOutcome {
        use std::os::fd::AsRawFd;

        let Some(ref fd) = self.pidfd else {
            return PidfdSignalOutcome::Fallback;
        };
        send_signal_raw_pidfd(fd.as_raw_fd(), signal)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_pidfd_tests {
    use super::*;

    #[test]
    fn pidfd_send_signal_errno_classification_handles_enosys_and_esrch() {
        assert_eq!(
            classify_pidfd_send_signal_errno(libc::ENOSYS),
            PidfdSignalOutcome::Fallback
        );
        assert_eq!(
            classify_pidfd_send_signal_errno(libc::ESRCH),
            PidfdSignalOutcome::Exited
        );
        assert_eq!(
            classify_pidfd_send_signal_errno(libc::EPERM),
            PidfdSignalOutcome::Error(libc::EPERM)
        );
        assert!(should_retain_pidfd_after_probe(
            &PidfdSignalOutcome::Delivered
        ));
        assert!(!should_retain_pidfd_after_probe(
            &PidfdSignalOutcome::Fallback
        ));
        assert!(!should_retain_pidfd_after_probe(
            &PidfdSignalOutcome::Exited
        ));
        assert!(!should_retain_pidfd_after_probe(
            &PidfdSignalOutcome::Error(libc::EPERM)
        ));
    }

    #[test]
    fn pidfd_open_and_send_signal_reap_child_without_pid_reuse_race() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn sleep child");

        if !child.has_pidfd() {
            assert_eq!(child.signal_leader_pidfd(0), PidfdSignalOutcome::Fallback);
            if !child.pgid_signal_fenced.load(Ordering::Acquire) {
                child.terminate_tree().expect("pgid fallback");
                assert!(child.wait_tree_exit(Duration::from_secs(5)).unwrap());
                let _ = child.wait();
            } else {
                assert_eq!(
                    child.terminate_tree().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                let _ = child.child_mut().kill();
                let _ = child.wait();
            }
            return;
        }

        // Signal 0 probes liveness race-free via pidfd.
        assert_eq!(child.signal_leader_pidfd(0), PidfdSignalOutcome::Delivered);

        // Terminate via ManagedChild (uses pidfd_send_signal + process group).
        child.terminate_tree().expect("terminate_tree");
        assert!(child.wait_tree_exit(Duration::from_secs(5)).unwrap());
        let _ = child.wait().expect("reap terminated leader");

        // After reaping, the pidfd permanently reports Exited (ESRCH) even if
        // the kernel reuses the numeric PID.
        assert_eq!(child.signal_leader_pidfd(0), PidfdSignalOutcome::Exited);
    }

    #[test]
    fn request_terminate_tree_delivers_single_sigterm_and_handles_fenced_pgid_pidfd() {
        // Spawn a shell that traps SIGTERM, counts how many SIGTERMs it
        // receives over a short window, prints the count, and exits cleanly.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(
                "count=0; trap 'count=$((count+1))' TERM; echo ready; \
                 i=0; while [ $i -lt 50 ] && [ $count -eq 0 ]; do sleep 0.02; i=$((i+1)); done; \
                 sleep 0.1; echo count=$count",
            )
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn sigterm counter");
        let mut stdout = child.child_mut().stdout.take().expect("piped stdout");
        let mut ready_buf = [0u8; 6];
        std::io::Read::read_exact(&mut stdout, &mut ready_buf).expect("read ready");
        assert_eq!(&ready_buf, b"ready\n");

        // Unfenced PGID: request_terminate_tree sends a single SIGTERM via process group.
        if !child.pgid_signal_fenced.load(Ordering::Acquire) {
            assert_eq!(
                child
                    .request_terminate_tree()
                    .expect("request_terminate_tree"),
                GracefulTermination::Requested
            );
            let status = child.wait().expect("wait sigterm counter");
            assert!(status.success());
            let mut rest = String::new();
            std::io::Read::read_to_string(&mut stdout, &mut rest).expect("read count");
            assert_eq!(
                rest.trim(),
                "count=1",
                "request_terminate_tree must deliver exactly one SIGTERM to the leader"
            );
        } else {
            assert_eq!(
                child
                    .request_terminate_tree()
                    .expect("fenced request_terminate_tree"),
                GracefulTermination::Unsupported
            );
            // The script is bounded (~1.1s); wait for it to finish cleanly
            // without killing only the outer shell and orphaning sleep.
            let _ = child.wait();
        }

        // Fenced PGID without cgroup: when leader is unreaped and pidfd is available,
        // request_terminate_tree delivers SIGTERM via pidfd and returns Requested
        // without marking tree_exited=true.
        let mut cmd2 = Command::new("sleep");
        cmd2.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child2 = ManagedChild::spawn(&mut cmd2).expect("spawn fenced child");
        child2.pgid_signal_fenced.store(true, Ordering::Release);
        let res = child2
            .request_terminate_tree()
            .expect("fenced request_terminate_tree");
        if child2.has_pidfd() {
            assert_eq!(res, GracefulTermination::Requested);
        } else {
            assert_eq!(res, GracefulTermination::Unsupported);
        }
        assert!(
            !child2.tree_exited.load(Ordering::Acquire),
            "fenced PGID without cgroup must never mark tree_exited=true"
        );
        if child2.has_pidfd() {
            child2.terminate_tree().expect("terminate fenced child");
        } else {
            assert_eq!(
                child2.terminate_tree().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let _ = child2.child_mut().kill();
        }
        let _ = child2.wait();
    }

    #[test]
    fn terminate_tree_returns_error_when_leader_reaped_and_fenced_without_cgroup_or_tree_exited() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn short-lived child");
        let status = child.wait().expect("reap leader");
        assert!(status.success());
        child.pgid_signal_fenced.store(true, Ordering::Release);
        child.tree_exited.store(false, Ordering::Release);

        let err = child
            .terminate_tree()
            .expect_err("reaped leader with fenced pgid and tree_exited=false must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn terminate_tree_returns_error_when_fenced_without_cgroup_or_pidfd_and_is_idempotent_after_exit(
    ) {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn fenced no-backend child");
        let saved_pidfd = child.pidfd.take();
        child.pgid_signal_fenced.store(true, Ordering::Release);
        child.tree_exited.store(false, Ordering::Release);

        let err = child
            .terminate_tree()
            .expect_err("fenced terminate_tree without cgroup or pidfd must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Restore pidfd (or unfence) to cleanly reap the test child, then verify
        // terminate_tree() is idempotent Ok(()) once tree_exited is true.
        child.pidfd = saved_pidfd;
        if child.pidfd.is_none() {
            child.pgid_signal_fenced.store(false, Ordering::Release);
        }
        child.terminate_tree().expect("cleanly terminate child");
        let _ = child.wait();
        child.tree_exited.store(true, Ordering::Release);
        child.pidfd = None;
        child.pgid_signal_fenced.store(true, Ordering::Release);
        child
            .terminate_tree()
            .expect("terminate_tree after tree_exited=true must be idempotent Ok(())");
    }

    #[test]
    fn pgid_fallback_terminates_when_pidfd_absent_and_unfenced() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn sleep child");
        child.pidfd = None;
        child.pgid_signal_fenced.store(false, Ordering::Release);
        child.terminate_tree().expect("unfenced pgid fallback");
        assert!(child.wait_tree_exit(Duration::from_secs(5)).unwrap());
        let _ = child.wait();
    }

    #[test]
    fn external_waitpid_reap_fences_pgid_before_signaling() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn short child");
        let pid = child.id() as libc::pid_t;
        let mut status: libc::c_int = 0;
        // Simulate an external `waitpid` reaping the direct child behind ManagedChild's back.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(rc, pid);

        assert_eq!(
            child
                .request_terminate_tree()
                .expect("request_terminate_tree after external reap"),
            GracefulTermination::Unsupported
        );
        assert!(
            child.pgid_signal_fenced.load(Ordering::Acquire),
            "external waitpid reap must immediately fence -pgid signaling"
        );
        assert_eq!(
            child
                .terminate_tree()
                .expect_err("terminate_tree after external reap must fail closed")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn try_tree_exit_post_check_catches_reap_during_probe_window() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn short child");
        let pid = child.id() as libc::pid_t;
        child.set_after_ownership_precheck_hook(move || {
            let mut status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(rc, pid);
        });

        let exited = child.try_tree_exit().expect("try_tree_exit");
        assert!(
            !exited,
            "reap during probe window must not falsely report tree_exited=true"
        );
        assert!(child.pgid_signal_fenced.load(Ordering::Acquire));
        assert!(!child.tree_exited.load(Ordering::Acquire));
        assert_eq!(
            child.terminate_tree().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn non_exclusive_reap_fences_pgid_from_spawn_and_uses_pidfd_only() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn_with_options(
            &mut cmd,
            SpawnOptions::new().with_exclusive_reap(false),
        )
        .expect("spawn non-exclusive child");
        assert!(
            child.pgid_signal_fenced.load(Ordering::Acquire),
            "exclusive_reap=false must fence numeric -pgid from spawn"
        );
        if child.has_pidfd() {
            assert_eq!(
                child.request_terminate_tree().expect("pidfd sigterm"),
                GracefulTermination::Requested
            );
            child.terminate_tree().expect("pidfd sigkill");
            let _ = child.wait();
        } else {
            assert_eq!(
                child.request_terminate_tree().expect("unsupported"),
                GracefulTermination::Unsupported
            );
            assert_eq!(
                child.terminate_tree().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let _ = child.child_mut().kill();
            let _ = child.wait();
        }
    }

    #[test]
    fn non_exclusive_reap_wait_reaps_direct_child_zombie_without_marking_tree_exited() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut child = ManagedChild::spawn_with_options(
            &mut cmd,
            SpawnOptions::new().with_exclusive_reap(false),
        )
        .expect("spawn non-exclusive short child");
        let status = child.wait().expect("wait non-exclusive child");
        assert!(status.success());
        assert!(
            child.leader_reaped,
            "non-exclusive wait() must reap direct child zombie without waiting for Drop"
        );
        assert!(
            !child.tree_exited.load(Ordering::Acquire),
            "non-exclusive wait() without cgroup must keep tree_exited=false"
        );
    }

    #[test]
    fn non_exclusive_reap_external_waitpid_returns_echild_without_reaping_sibling() {
        let mut sibling_cmd = Command::new("sleep");
        sibling_cmd
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut sibling = sibling_cmd.spawn().expect("spawn live sibling");

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut managed = ManagedChild::spawn_with_options(
            &mut cmd,
            SpawnOptions::new().with_exclusive_reap(false),
        )
        .expect("spawn non-exclusive short child");

        // External reaper reaps the direct child before ManagedChild observes it.
        let pid = managed.id() as libc::pid_t;
        let mut raw_status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut raw_status, 0) };
        assert_eq!(rc, pid);

        let try_err = managed
            .try_wait()
            .expect_err("try_wait after external reap must return ECHILD via P_PIDFD");
        assert_eq!(try_err.raw_os_error(), Some(libc::ECHILD));

        let wait_err = managed
            .wait()
            .expect_err("wait after external reap must return ECHILD via P_PIDFD");
        assert_eq!(wait_err.raw_os_error(), Some(libc::ECHILD));

        // Verify the unrelated live sibling was never touched or reaped.
        assert!(
            sibling.try_wait().expect("sibling try_wait").is_none(),
            "unrelated live sibling must remain running"
        );
        let _ = sibling.kill();
        let _ = sibling.wait();
    }

    #[test]
    fn non_exclusive_reap_between_wnowait_and_consume_propagates_echild() {
        let mut sibling_cmd = Command::new("sleep");
        sibling_cmd
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut sibling = sibling_cmd.spawn().expect("spawn live sibling");

        // Case 1: wait() interrupted by external reap between WNOWAIT and consume.
        let mut cmd1 = Command::new("/bin/sh");
        cmd1.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut managed1 = ManagedChild::spawn_with_options(
            &mut cmd1,
            SpawnOptions::new().with_exclusive_reap(false),
        )
        .expect("spawn non-exclusive child 1");
        let pid1 = managed1.id() as libc::pid_t;
        set_after_pidfd_peek_hook(move || {
            let mut raw_status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(pid1, &mut raw_status, 0) };
            assert_eq!(rc, pid1);
        });
        assert_eq!(
            managed1.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(
            managed1.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(
            managed1.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );

        // Case 2: try_wait() interrupted by external reap between WNOWAIT and consume.
        let mut cmd2 = Command::new("/bin/sh");
        cmd2.arg("-c")
            .arg("exit 0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut managed2 = ManagedChild::spawn_with_options(
            &mut cmd2,
            SpawnOptions::new().with_exclusive_reap(false),
        )
        .expect("spawn non-exclusive child 2");
        let pid2 = managed2.id() as libc::pid_t;
        // Wait until child 2 has exited (becomes zombie) before calling try_wait().
        let deadline = Instant::now() + Duration::from_secs(5);
        while waitid_peek_leader(managed2.id(), false)
            .expect("peek child 2")
            .is_none()
        {
            assert!(Instant::now() < deadline, "child 2 did not exit in time");
            std::thread::sleep(Duration::from_millis(10));
        }
        set_after_pidfd_peek_hook(move || {
            let mut raw_status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(pid2, &mut raw_status, 0) };
            assert_eq!(rc, pid2);
        });
        assert_eq!(
            managed2.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(
            managed2.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(
            managed2.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );

        // Verify unrelated live sibling was never touched or reaped.
        assert!(sibling.try_wait().expect("sibling try_wait").is_none());
        let _ = sibling.kill();
        let _ = sibling.wait();
    }
}
