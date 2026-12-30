//! Optional Linux rootless cgroups v2 resource hard caps for per-job child
//! processes (inspired by `nolabs-ai/nono` and `e2b-dev/runtime`, Apache-2.0).
//!
//! When rootless cgroups v2 delegation is available on the host, each job gets
//! an ephemeral sibling sub-cgroup under the delegated jobs parent (respecting
//! Linux's no-internal-process constraint by never placing child cgroups under
//! the Runner's own populated leaf cgroup) enforcing ONLY 2 default hard caps:
//! - `memory.max` + `memory.oom.group = 1` (whole-job OOM kill, no half-dead trees)
//! - `pids.max` (fork-bomb cap)
//!
//! The sub-cgroup and its `cgroup.procs` FD (`Arc<OwnedFd>`, `O_WRONLY | O_CLOEXEC`)
//! are prepared in the parent BEFORE `fork()`, and the child writes `"0\n"`
//! inside `pre_exec` (before `unshare(CLONE_NEWUSER)` and `exec()`) so the
//! child and all its descendants start inside the cgroup with zero attach race.
//!
//! `cgroup.kill` writability is verified before activating; termination prefers
//! `cgroup.kill` with `ManagedChild`'s `kill(-pgid, SIGKILL)` as defense-in-depth,
//! and `cleanup_with_backoff` drains `populated == 0` and retries `rmdir`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Default per-job memory hard cap (2 GiB).
pub const DEFAULT_CGROUP_MEMORY_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default per-job PID hard cap (512 processes/threads).
pub const DEFAULT_CGROUP_PIDS_MAX: u32 = 512;

static CGROUP_JOB_COUNTER: AtomicU64 = AtomicU64::new(1);

/// The 2 per-job resource hard caps enforced via Linux cgroups v2 when
/// rootless delegation is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxCgroupLimits {
    /// Hard memory ceiling written to `memory.max` (bytes). `memory.oom.group`
    /// is always set to `1` alongside it.
    pub memory_max_bytes: u64,
    /// Hard process/thread ceiling written to `pids.max`.
    pub pids_max: u32,
}

impl Default for LinuxCgroupLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: DEFAULT_CGROUP_MEMORY_MAX_BYTES,
            pids_max: DEFAULT_CGROUP_PIDS_MAX,
        }
    }
}

/// Parse the unified cgroups v2 relative path (`0::<rel_path>`) from
/// `/proc/self/cgroup` text.
pub fn parse_proc_cgroup_v2_path(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if trimmed.starts_with('/') {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parse `populated <0|1>` from `cgroup.events`. Returns `true` (populated)
/// conservatively if `populated 0` is not explicitly present.
pub fn parse_cgroup_events_populated(content: &str) -> bool {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("populated ") {
            return rest.trim() != "0";
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn write_existing_cgroup_file(path: &Path, value: &str) -> io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(value.as_bytes())
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct DeferredReaperState {
    queue: std::collections::VecDeque<PathBuf>,
    queued_set: std::collections::HashSet<PathBuf>,
    live_cgroups: usize,
}

#[cfg(target_os = "linux")]
static DEFERRED_REAPER: std::sync::OnceLock<std::sync::Mutex<DeferredReaperState>> =
    std::sync::OnceLock::new();
/// Serializes first-time per-root stale `zxcz-job-*` directory reconciliation
/// so concurrent `try_create_for_job` calls wait until scanning and enrollment
/// finish before reserving slots, and failed `read_dir` never poisons the set.
#[cfg(target_os = "linux")]
static SEEDED_ROOTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
    std::sync::OnceLock::new();
#[cfg(target_os = "linux")]
static INSTANCE_NONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
#[cfg(target_os = "linux")]
const MAX_DEFERRED_CGROUP_CLEANUPS: usize = 256;
#[cfg(target_os = "linux")]
const MAX_DEFERRED_DRAIN_BATCH: usize = 8;

#[cfg(target_os = "linux")]
fn deferred_reaper() -> &'static std::sync::Mutex<DeferredReaperState> {
    DEFERRED_REAPER.get_or_init(|| std::sync::Mutex::new(DeferredReaperState::default()))
}

#[cfg(target_os = "linux")]
fn seeded_roots() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    SEEDED_ROOTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Process-unique 64-bit high-entropy instance nonce so container PID 1
/// restarts or host PID reuse never collide with a previous Runner's
/// `zxcz-job-<pid>-<nonce>-<seq>` directories.
#[cfg(target_os = "linux")]
fn instance_nonce() -> u64 {
    *INSTANCE_NONCE.get_or_init(|| {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            .hash(&mut h);
        std::process::id().hash(&mut h);
        let stack_anchor: usize = 0;
        (&stack_anchor as *const usize as usize).hash(&mut h);
        h.finish()
    })
}

/// Compute the deepest common ancestor directory of two absolute paths.
#[cfg(target_os = "linux")]
fn common_ancestor(a: &Path, b: &Path) -> Option<PathBuf> {
    let mut result = PathBuf::new();
    let mut matched = false;
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            result.push(ca.as_os_str());
            matched = true;
        } else {
            break;
        }
    }
    matched.then_some(result)
}

/// Linux cgroup v2 delegation-containment rule: moving a process from `self_cg`
/// into a child of `target_parent` requires write permission on
/// `common_ancestor(self_cg, target_parent)/cgroup.procs`.
#[cfg(target_os = "linux")]
fn has_common_ancestor_procs_write_access(self_cg: &Path, target_parent: &Path) -> bool {
    let Some(ancestor) = common_ancestor(self_cg, target_parent) else {
        return false;
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(ancestor.join("cgroup.procs"))
        .is_ok()
}

#[cfg(target_os = "linux")]
fn open_dir_fd_nofollow(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid cgroup path"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn flock_retry(fd: std::os::fd::RawFd, op: libc::c_int) -> io::Result<()> {
    loop {
        if unsafe { libc::flock(fd, op) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// RAII guard for a VFS `flock(2)` lock held on an `OwnedFd`.
///
/// Explicitly invokes `flock(LOCK_UN)` on drop before closing the file
/// descriptor. Because `flock(2)` is bound to the kernel open file description
/// (which a concurrent `fork()` may temporarily inherit until `exec` closes
/// `O_CLOEXEC` descriptors), dropping the FD alone without `LOCK_UN` could
/// keep a `LOCK_EX` held until the sibling child finishes `exec`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct FlockGuard(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
impl FlockGuard {
    fn lock(fd: std::os::fd::OwnedFd, op: libc::c_int) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        flock_retry(fd.as_raw_fd(), op)?;
        Ok(Self(fd))
    }
}

#[cfg(target_os = "linux")]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        let _ = flock_retry(self.0.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoveProbeOutcome {
    Removed,
    StillHeldOrBusy,
}

/// Cross-PID-namespace-safe directory probe & removal using VFS `flock(2)`:
/// - Opens `dir` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW`.
/// - Tries `flock(LOCK_EX | LOCK_NB)`: if `EWOULDBLOCK`, another live Runner
///   (in ANY container or PID namespace) still holds `LOCK_SH` on this inode,
///   so we MUST NOT call `remove_dir`.
/// - Only when `LOCK_EX` succeeds do we call `remove_dir` while holding the lock.
#[cfg(target_os = "linux")]
fn try_remove_unheld_job_dir(dir: &Path) -> RemoveProbeOutcome {
    let probe_fd = match open_dir_fd_nofollow(dir) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return RemoveProbeOutcome::Removed,
        Err(_) => return RemoveProbeOutcome::StillHeldOrBusy,
    };
    let Ok(_probe_guard) = FlockGuard::lock(probe_fd, libc::LOCK_EX | libc::LOCK_NB) else {
        return RemoveProbeOutcome::StillHeldOrBusy;
    };
    match std::fs::remove_dir(dir) {
        Ok(()) => RemoveProbeOutcome::Removed,
        Err(err) if err.kind() == io::ErrorKind::NotFound => RemoveProbeOutcome::Removed,
        Err(_) => RemoveProbeOutcome::StillHeldOrBusy,
    }
}

/// Retry `rmdir` on at most `MAX_DEFERRED_DRAIN_BATCH` (8) previously busy
/// cgroup directories in FIFO rotation (O(1) bounded work, zero sleep, O(1)
/// `HashSet` deduplication), using VFS `flock(LOCK_EX | LOCK_NB)` so live
/// cgroup dirs held by any Runner in any PID namespace are never removed.
#[cfg(target_os = "linux")]
pub fn drain_deferred_cleanups() {
    let mut batch = Vec::with_capacity(MAX_DEFERRED_DRAIN_BATCH);
    {
        let Ok(mut state) = deferred_reaper().lock() else {
            return;
        };
        for _ in 0..MAX_DEFERRED_DRAIN_BATCH {
            let Some(dir) = state.queue.pop_front() else {
                break;
            };
            batch.push(dir);
        }
    }
    if batch.is_empty() {
        return;
    }
    let mut removed = Vec::new();
    let mut still_busy = Vec::new();
    for dir in batch {
        match try_remove_unheld_job_dir(&dir) {
            RemoveProbeOutcome::Removed => removed.push(dir),
            RemoveProbeOutcome::StillHeldOrBusy => still_busy.push(dir),
        }
    }
    if let Ok(mut state) = deferred_reaper().lock() {
        for dir in removed {
            state.queued_set.remove(&dir);
        }
        for dir in still_busy {
            // `dir` is still tracked in `queued_set` during the sweep; rotate
            // it to the tail in O(1) without scanning `queue`.
            if state.queued_set.contains(&dir) {
                state.queue.push_back(dir);
            }
        }
    }
}

/// Under an already-held `LOCK_EX` on `parent`, count every real `zxcz-job-*`
/// directory on disk across ALL Runner instances/containers sharing `parent`.
/// If `count >= MAX_DEFERRED_CGROUP_CLEANUPS` (256), attempt to reap any
/// unheld empty `zxcz-job-*` directories right under the lock; return `true`
/// ONLY if the remaining on-disk count is strictly `< 256`.
#[cfg(target_os = "linux")]
fn enforce_on_disk_job_cap_under_root_ex(parent: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    let mut job_dirs = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("zxcz-job-") {
            continue;
        }
        let dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        job_dirs.push(dir);
    }
    if job_dirs.len() < MAX_DEFERRED_CGROUP_CLEANUPS {
        return true;
    }
    let mut remaining = job_dirs.len();
    let mut reaped = Vec::new();
    for dir in job_dirs {
        if try_remove_unheld_job_dir(&dir) == RemoveProbeOutcome::Removed {
            remaining = remaining.saturating_sub(1);
            reaped.push(dir);
        }
    }
    if !reaped.is_empty() {
        if let Ok(mut state) = deferred_reaper().lock() {
            for dir in reaped {
                state.queued_set.remove(&dir);
            }
        }
    }
    remaining < MAX_DEFERRED_CGROUP_CLEANUPS
}

/// Serialized one-time per-root startup reconciliation for `parent`:
/// - Holds `SEEDED_ROOTS` across the entire scan and enrollment so concurrent
///   `try_create_for_job` calls wait until stale entries are accounted for.
/// - Returns `false` (without marking `parent` seeded) if `read_dir` fails,
///   causing admission to fail closed / degrade cleanly to process groups.
/// - Uses `remove_dir` ONLY (never `cgroup.kill`) so live jobs belonging to
///   another Runner sharing `parent` are never killed; any non-empty/busy
///   `zxcz-job-*` directory is enrolled in `DeferredReaperState` toward the
///   256 cap.
#[cfg(target_os = "linux")]
fn reconcile_stale_job_dirs_once(parent: &Path) -> bool {
    let Ok(mut seeded) = seeded_roots().lock() else {
        return false;
    };
    if seeded.contains(parent) {
        return true;
    }
    // Acquire `LOCK_EX` on `parent` via `FlockGuard` so any other Runner (even
    // in another container / PID namespace) currently inside
    // `mkdir -> flock(LOCK_SH)` completes before we scan, and `LOCK_UN` is
    // guaranteed on every exit path even across concurrent `fork()`.
    let Ok(root_fd) = open_dir_fd_nofollow(parent) else {
        return false;
    };
    let Ok(root_guard) = FlockGuard::lock(root_fd, libc::LOCK_EX) else {
        return false;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return false;
    };
    let own_prefix = format!("zxcz-job-{}-{:016x}-", std::process::id(), instance_nonce());
    let mut leftovers = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            // Fail closed on mid-iteration I/O error without poisoning `seeded`.
            return false;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("zxcz-job-") || name_str.starts_with(&own_prefix) {
            continue;
        }
        let dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if try_remove_unheld_job_dir(&dir) == RemoveProbeOutcome::StillHeldOrBusy {
            leftovers.push(dir);
        }
    }
    drop(root_guard);
    if !leftovers.is_empty() {
        let Ok(mut state) = deferred_reaper().lock() else {
            return false;
        };
        for dir in leftovers {
            if state.queued_set.insert(dir.clone()) {
                state.queue.push_back(dir);
            }
        }
    }
    seeded.insert(parent.to_path_buf());
    true
}

/// Atomically reserve a live cgroup slot under the unified reaper lock only
/// when `queued_set.len() + live_cgroups < MAX_DEFERRED_CGROUP_CLEANUPS`.
#[cfg(target_os = "linux")]
fn try_reserve_cgroup_slot() -> bool {
    drain_deferred_cleanups();
    let Ok(mut state) = deferred_reaper().lock() else {
        return false;
    };
    if state.queued_set.len() + state.live_cgroups >= MAX_DEFERRED_CGROUP_CLEANUPS {
        return false;
    }
    state.live_cgroups += 1;
    true
}

#[cfg(target_os = "linux")]
fn release_live_cgroup_slot() {
    if let Ok(mut state) = deferred_reaper().lock() {
        state.live_cgroups = state.live_cgroups.saturating_sub(1);
    }
}

/// Atomically transfer a live cgroup's reserved slot to the deferred cleanup
/// queue under the same mutex so `queued_set.len() + live_cgroups <= 256` is
/// preserved unconditionally with O(1) deduplication.
#[cfg(target_os = "linux")]
fn handoff_live_cgroup_to_deferred(dir: PathBuf) {
    if let Ok(mut state) = deferred_reaper().lock() {
        state.live_cgroups = state.live_cgroups.saturating_sub(1);
        if state.queued_set.insert(dir.clone()) {
            state.queue.push_back(dir);
        }
    }
}

/// Locate a delegated cgroup v2 jobs parent directory that respects Linux's
/// no-internal-process constraint and delegation-containment rule (verifying
/// write permission on the common ancestor's `cgroup.procs`):
/// 1. Explicit `ZXCZ_CGROUP_V2_JOBS_ROOT` inside `/sys/fs/cgroup` if set.
/// 2. Sibling `zxcz-jobs` directory under `self_cgroup.parent()` (e.g., inside
///    a systemd `Delegate=yes` service/scope slice where the Runner itself runs
///    in a sibling leaf and the parent delegates `+memory +pids` to `zxcz-jobs`).
#[cfg(target_os = "linux")]
fn detect_delegated_jobs_cgroup_root() -> Option<PathBuf> {
    let cgroup_fs = Path::new("/sys/fs/cgroup");
    let content = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = parse_proc_cgroup_v2_path(&content)?;
    let trimmed = rel.trim_start_matches('/');
    let self_cg = if trimmed.is_empty() {
        cgroup_fs.to_path_buf()
    } else {
        cgroup_fs.join(trimmed)
    };

    if let Ok(explicit) = std::env::var("ZXCZ_CGROUP_V2_JOBS_ROOT") {
        let explicit_trimmed = explicit.trim();
        if !explicit_trimmed.is_empty() {
            let candidate = PathBuf::from(explicit_trimmed);
            if candidate.starts_with(cgroup_fs)
                && candidate.join("cgroup.controllers").is_file()
                && has_common_ancestor_procs_write_access(&self_cg, &candidate)
            {
                let _ = write_existing_cgroup_file(
                    &candidate.join("cgroup.subtree_control"),
                    "+memory +pids\n",
                );
                return Some(candidate);
            }
        }
    }

    if trimmed.is_empty() {
        return None;
    }
    let delegated_parent = self_cg.parent()?;
    if delegated_parent == cgroup_fs || !delegated_parent.join("cgroup.controllers").is_file() {
        return None;
    }
    // Ensure parent delegates memory + pids to sibling subtrees (succeeds only
    // when delegated_parent itself has no internal processes, e.g. systemd Delegate=yes
    // with Runner placed in a sibling leaf).
    let _ = write_existing_cgroup_file(
        &delegated_parent.join("cgroup.subtree_control"),
        "+memory +pids\n",
    );
    let jobs_dir = delegated_parent.join("zxcz-jobs");
    match std::fs::create_dir(&jobs_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if !jobs_dir.is_dir() {
                return None;
            }
        }
        Err(_) => return None,
    }
    if !has_common_ancestor_procs_write_access(&self_cg, &jobs_dir) {
        return None;
    }
    let _ = write_existing_cgroup_file(&jobs_dir.join("cgroup.subtree_control"), "+memory +pids\n");
    if jobs_dir.join("cgroup.controllers").is_file() {
        Some(jobs_dir)
    } else {
        None
    }
}

/// An ephemeral per-job cgroups v2 sub-cgroup owned by a `ManagedChild`.
#[derive(Debug)]
pub struct LinuxCgroupV2 {
    dir: PathBuf,
    #[cfg(target_os = "linux")]
    procs_fd: Arc<std::os::fd::OwnedFd>,
    /// Shared VFS `flock(LOCK_SH)` guard (`O_CLOEXEC`) held on `dir` for the
    /// lifetime of this cgroup so no other Runner (in any PID namespace) can
    /// remove the directory while this Runner owns it, with explicit `LOCK_UN`
    /// on release or drop.
    #[cfg(target_os = "linux")]
    dir_lock: Option<FlockGuard>,
    handed_off_or_cleaned: bool,
}

impl LinuxCgroupV2 {
    /// Attempt to create an ephemeral per-job cgroup under the delegated jobs
    /// cgroup v2 parent, enforce ALL requested `limits`, verify `cgroup.kill`
    /// writability, and pre-open `cgroup.procs` (`O_WRONLY | O_CLOEXEC`) for
    /// race-free `pre_exec` attachment.
    ///
    /// Returns `None` seamlessly when rootless cgroups v2 delegation is
    /// unavailable, capacity is saturated (`queued + live >= 256`), or any
    /// required controller/file cannot be verified.
    pub fn try_create_for_job(limits: LinuxCgroupLimits) -> Option<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = limits;
            None
        }
        #[cfg(target_os = "linux")]
        {
            let parent = detect_delegated_jobs_cgroup_root()?;
            Self::try_create_for_job_under_root(&parent, limits)
        }
    }

    #[cfg(target_os = "linux")]
    fn try_create_for_job_under_root(parent: &Path, limits: LinuxCgroupLimits) -> Option<Self> {
        if !reconcile_stale_job_dirs_once(parent) {
            return None;
        }
        if !try_reserve_cgroup_slot() {
            eprintln!(
                "zxcz-process: cgroup reaper capacity reached ({}); degrading new job to process-group isolation",
                MAX_DEFERRED_CGROUP_CLEANUPS
            );
            return None;
        }
        Self::try_create_under_with_slot(parent, limits, true)
    }

    #[cfg(target_os = "linux")]
    fn rollback_created_dir(dir: &Path, slot_reserved: bool) {
        match std::fs::remove_dir(dir) {
            Ok(()) => {
                if slot_reserved {
                    release_live_cgroup_slot();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if slot_reserved {
                    release_live_cgroup_slot();
                }
            }
            Err(_) => {
                if slot_reserved {
                    handoff_live_cgroup_to_deferred(dir.to_path_buf());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(test), allow(dead_code))]
    fn try_create_under(parent: &Path, limits: LinuxCgroupLimits) -> Option<Self> {
        Self::try_create_under_with_slot(parent, limits, false)
    }

    /// Acquire a short-lived `FlockGuard(LOCK_EX)` on `parent`, enforce the
    /// cross-instance 256 on-disk `zxcz-job-*` cap, create a fresh job
    /// directory, and lock it with `FlockGuard(LOCK_SH | LOCK_NB)` before
    /// explicitly unlocking `parent`.
    #[cfg(target_os = "linux")]
    fn try_create_locked_job_dir(
        parent: &Path,
        slot_reserved: bool,
    ) -> Option<(PathBuf, FlockGuard)> {
        let Ok(root_fd) = open_dir_fd_nofollow(parent) else {
            if slot_reserved {
                release_live_cgroup_slot();
            }
            return None;
        };
        let Ok(root_guard) = FlockGuard::lock(root_fd, libc::LOCK_EX) else {
            if slot_reserved {
                release_live_cgroup_slot();
            }
            return None;
        };
        if !enforce_on_disk_job_cap_under_root_ex(parent) {
            if slot_reserved {
                release_live_cgroup_slot();
            }
            return None;
        }

        let seq = CGROUP_JOB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(
            "zxcz-job-{}-{:016x}-{seq}",
            std::process::id(),
            instance_nonce()
        ));
        if std::fs::create_dir(&dir).is_err() {
            if slot_reserved {
                release_live_cgroup_slot();
            }
            return None;
        }
        let dir_lock = match open_dir_fd_nofollow(&dir)
            .and_then(|fd| FlockGuard::lock(fd, libc::LOCK_SH | libc::LOCK_NB))
        {
            Ok(guard) => guard,
            Err(_) => {
                drop(root_guard);
                Self::rollback_created_dir(&dir, slot_reserved);
                return None;
            }
        };
        // `job_dir` is now locked with `LOCK_SH`; explicitly unlock `parent`
        // (`LOCK_UN`) and close `root_fd`.
        drop(root_guard);
        Some((dir, dir_lock))
    }

    #[cfg(target_os = "linux")]
    fn try_create_under_with_slot(
        parent: &Path,
        limits: LinuxCgroupLimits,
        slot_reserved: bool,
    ) -> Option<Self> {
        use std::ffi::CString;
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;

        let (dir, dir_lock) = Self::try_create_locked_job_dir(parent, slot_reserved)?;

        let mut dir_lock_opt = Some(dir_lock);
        let cleanup = |d: &Path, lock: &mut Option<FlockGuard>| {
            // Drops `FlockGuard`, calling `flock(LOCK_UN)` before `close` and `remove_dir`.
            drop(lock.take());
            Self::rollback_created_dir(d, slot_reserved);
        };

        // Verify `cgroup.kill` exists and is openable for write (without writing "1").
        if std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("cgroup.kill"))
            .is_err()
        {
            cleanup(&dir, &mut dir_lock_opt);
            return None;
        }

        // All requested limits MUST apply to existing kernel cgroup control files;
        // partial enforcement cleans up and falls back cleanly to process groups.
        if limits.memory_max_bytes > 0
            && (write_existing_cgroup_file(
                &dir.join("memory.max"),
                &format!("{}\n", limits.memory_max_bytes),
            )
            .is_err()
                || write_existing_cgroup_file(&dir.join("memory.oom.group"), "1\n").is_err())
        {
            cleanup(&dir, &mut dir_lock_opt);
            return None;
        }

        if limits.pids_max > 0
            && write_existing_cgroup_file(&dir.join("pids.max"), &format!("{}\n", limits.pids_max))
                .is_err()
        {
            cleanup(&dir, &mut dir_lock_opt);
            return None;
        }

        let procs_path = dir.join("cgroup.procs");
        let Ok(c_procs) = CString::new(procs_path.as_os_str().as_bytes()) else {
            cleanup(&dir, &mut dir_lock_opt);
            return None;
        };
        let fd = unsafe { libc::open(c_procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            cleanup(&dir, &mut dir_lock_opt);
            return None;
        }
        let procs_fd = Arc::new(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });

        Some(Self {
            dir,
            procs_fd,
            dir_lock: dir_lock_opt,
            handed_off_or_cleaned: false,
        })
    }

    /// Directory path of this job's cgroup v2 leaf.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Clone the `Arc<OwnedFd>` handle to `cgroup.procs` (`O_CLOEXEC`) so the
    /// `pre_exec` closure holds an owned, non-dangling FD reference.
    #[cfg(target_os = "linux")]
    pub(crate) fn clone_procs_fd(&self) -> Arc<std::os::fd::OwnedFd> {
        Arc::clone(&self.procs_fd)
    }

    /// Attach the current child process into this cgroup inside `pre_exec` by
    /// writing `"0\n"` to the pre-opened `cgroup.procs` FD.
    ///
    /// # Safety
    /// Performs a single async-signal-safe `write(2)` syscall with zero heap
    /// allocations.
    #[cfg(target_os = "linux")]
    pub(crate) unsafe fn attach_self_in_child(procs_fd: &std::os::fd::OwnedFd) -> Result<(), i32> {
        use std::os::fd::AsRawFd;
        let buf = b"0\n";
        let ret = libc::write(procs_fd.as_raw_fd(), buf.as_ptr().cast(), buf.len());
        if ret == buf.len() as isize {
            Ok(())
        } else {
            Err(*libc::__errno_location())
        }
    }

    /// Returns `true` if `cgroup.events` reports any live process in this
    /// cgroup (or if `cgroup.events` cannot be read).
    pub fn is_populated(&self) -> bool {
        match std::fs::read_to_string(self.dir.join("cgroup.events")) {
            Ok(content) => parse_cgroup_events_populated(&content),
            Err(_) => true,
        }
    }

    /// Atomically kill every process in this cgroup via `cgroup.kill`
    /// (Linux >= 5.14). Treats `NotFound` (cgroup already removed) as
    /// idempotent success and propagates real I/O or permission errors.
    pub fn kill_all(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            match write_existing_cgroup_file(&self.dir.join("cgroup.kill"), "1\n") {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(())
        }
    }

    /// Explicitly unlock (`LOCK_UN`) and drop the held VFS `dir_lock` guard
    /// before attempting `remove_dir` or deferred handoff so no concurrent
    /// pre-exec fork can retain our shared lock.
    fn release_dir_lock(&mut self) {
        #[cfg(target_os = "linux")]
        drop(self.dir_lock.take());
    }

    /// Explicitly kill any remaining processes in this cgroup, drain until
    /// `populated == 0` with bounded backoff strictly honoring `deadline`, and
    /// retry `rmdir` on `EBUSY`. When `deadline` is already reached, performs
    /// one non-blocking `cgroup.kill` + `remove_dir` attempt with zero sleep.
    ///
    /// On failure, immediately hands ownership of the directory off to the
    /// deferred reaper and marks this handle handed off so subsequent `Drop`
    /// is a 0 ms O(1) no-op and never re-sleeps past the caller's deadline.
    pub fn cleanup_with_deadline(&mut self, deadline: std::time::Instant) -> io::Result<()> {
        if self.handed_off_or_cleaned {
            return Ok(());
        }
        self.release_dir_lock();
        #[cfg(target_os = "linux")]
        drain_deferred_cleanups();
        let mut last_err = self.kill_all().err();
        const BACKOFF_MS: &[u64] = &[5, 10, 20, 40, 50, 50];
        for &delay_ms in BACKOFF_MS {
            if !self.is_populated() {
                match std::fs::remove_dir(&self.dir) {
                    Ok(()) => {
                        self.handed_off_or_cleaned = true;
                        #[cfg(target_os = "linux")]
                        release_live_cgroup_slot();
                        return Ok(());
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        self.handed_off_or_cleaned = true;
                        #[cfg(target_os = "linux")]
                        release_live_cgroup_slot();
                        return Ok(());
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(delay_ms).min(remaining));
            if let Err(err) = self.kill_all() {
                last_err = Some(err);
            }
        }
        match std::fs::remove_dir(&self.dir) {
            Ok(()) => {
                self.handed_off_or_cleaned = true;
                #[cfg(target_os = "linux")]
                release_live_cgroup_slot();
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.handed_off_or_cleaned = true;
                #[cfg(target_os = "linux")]
                release_live_cgroup_slot();
                Ok(())
            }
            Err(err) => {
                self.handed_off_or_cleaned = true;
                #[cfg(target_os = "linux")]
                handoff_live_cgroup_to_deferred(self.dir.clone());
                Err(last_err.unwrap_or(err))
            }
        }
    }

    /// Explicitly kill any remaining processes in this cgroup, drain until
    /// `populated == 0` with bounded backoff, and retry `rmdir` on `EBUSY`.
    pub fn cleanup_with_backoff(&mut self) -> io::Result<()> {
        self.cleanup_with_deadline(
            std::time::Instant::now() + std::time::Duration::from_millis(175),
        )
    }
}

impl Drop for LinuxCgroupV2 {
    fn drop(&mut self) {
        if self.handed_off_or_cleaned {
            return;
        }
        // Fallback when dropped without an explicit `cleanup_cgroup_until`:
        // zero-sleep kill + non-blocking rmdir + immediate deferred handoff.
        let _ = self.cleanup_with_deadline(std::time::Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_cgroup_v2_path_extracts_unified_hierarchy() {
        assert_eq!(
            parse_proc_cgroup_v2_path("0::/user.slice/user-1000.slice/session-1.scope\n"),
            Some("/user.slice/user-1000.slice/session-1.scope".to_string())
        );
        assert_eq!(
            parse_proc_cgroup_v2_path("12:pids:/foo\n0::/\n"),
            Some("/".to_string())
        );
        assert_eq!(parse_proc_cgroup_v2_path("12:pids:/foo\n"), None);
    }

    #[test]
    fn parse_cgroup_events_populated_handles_zero_one_and_malformed() {
        assert!(!parse_cgroup_events_populated("populated 0\nfrozen 0\n"));
        assert!(parse_cgroup_events_populated("populated 1\nfrozen 0\n"));
        assert!(parse_cgroup_events_populated("frozen 0\n"));
    }

    #[test]
    fn default_limits_have_only_memory_and_pids_caps() {
        let limits = LinuxCgroupLimits::default();
        assert_eq!(limits.memory_max_bytes, DEFAULT_CGROUP_MEMORY_MAX_BYTES);
        assert_eq!(limits.pids_max, DEFAULT_CGROUP_PIDS_MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn try_create_under_missing_or_partial_root_cleans_up_and_degrades_to_none() {
        let missing = Path::new("/nonexistent-zxcz-cgroup-root-xyz");
        assert!(LinuxCgroupV2::try_create_under(missing, LinuxCgroupLimits::default()).is_none());

        let tmp = tempfile::tempdir().unwrap();
        assert!(
            LinuxCgroupV2::try_create_under(tmp.path(), LinuxCgroupLimits::default()).is_none()
        );
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            0,
            "failed partial cgroup setup must clean up its directory"
        );
    }

    #[cfg(target_os = "linux")]
    static REAPER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(target_os = "linux")]
    #[test]
    fn rollback_rmdir_failure_transfers_reserved_slot_to_deferred_reaper() {
        let _guard = REAPER_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let non_empty = tmp.path().join("busy-rollback-cg");
        std::fs::create_dir(&non_empty).unwrap();
        std::fs::write(non_empty.join("marker"), b"1").unwrap();

        assert!(try_reserve_cgroup_slot());
        let (live_before, queued_before) = {
            let st = deferred_reaper().lock().unwrap();
            (st.live_cgroups, st.queued_set.len())
        };

        // `remove_dir` fails on non-empty dir -> must transfer the reserved slot
        // into `DeferredReaperState` rather than dropping it.
        LinuxCgroupV2::rollback_created_dir(&non_empty, true);

        let (live_after, queued_after, contains) = {
            let st = deferred_reaper().lock().unwrap();
            (
                st.live_cgroups,
                st.queued_set.len(),
                st.queued_set.contains(&non_empty),
            )
        };
        assert_eq!(live_after, live_before - 1);
        assert_eq!(queued_after, queued_before + 1);
        assert!(contains);

        // Clean up test entry from global reaper state so other tests stay isolated.
        std::fs::remove_file(non_empty.join("marker")).unwrap();
        drain_deferred_cleanups();
        assert!(!non_empty.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_reconcile_cleans_stale_job_dirs_and_accounts_leftovers_in_reaper() {
        let _guard = REAPER_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let stale_empty = tmp.path().join("zxcz-job-99999999-0000000000000000-0");
        let stale_busy = tmp.path().join("zxcz-job-99999999-0000000000000000-1");
        std::fs::create_dir(&stale_empty).unwrap();
        std::fs::create_dir(&stale_busy).unwrap();
        std::fs::write(stale_busy.join("marker"), b"1").unwrap();

        let live_before = deferred_reaper().lock().unwrap().live_cgroups;

        // Real job-creation entry point under `tmp`: reconciles stale `zxcz-job-*`
        // dirs, then fails control-file verification (`cgroup.kill` missing) and
        // cleanly rolls back its own newly created dir and reserved live slot.
        assert!(LinuxCgroupV2::try_create_for_job_under_root(
            tmp.path(),
            LinuxCgroupLimits::default()
        )
        .is_none());

        // Empty stale dir was removed immediately; busy stale dir was enrolled
        // in `DeferredReaperState`; failed new job released its reserved live slot.
        assert!(!stale_empty.exists());
        assert!(stale_busy.exists());
        {
            let st = deferred_reaper().lock().unwrap();
            assert_eq!(st.live_cgroups, live_before);
            assert!(st.queued_set.contains(&stale_busy));
        }

        // Once the busy dir becomes empty, `drain_deferred_cleanups` reaps it.
        std::fs::remove_file(stale_busy.join("marker")).unwrap();
        drain_deferred_cleanups();
        assert!(!stale_busy.exists());
        assert!(!deferred_reaper()
            .lock()
            .unwrap()
            .queued_set
            .contains(&stale_busy));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_reconcile_handles_same_pid_old_nonce_and_concurrent_admission_under_cap() {
        let _guard = REAPER_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let pid = std::process::id();
        // Simulate a previous Runner instance that ran with the SAME PID (e.g.
        // container PID 1 restart) but a different nonce, plus 256 busy dirs
        // saturating the global 256 cap.
        let same_pid_old_empty = tmp
            .path()
            .join(format!("zxcz-job-{pid}-0000000000000000-0"));
        std::fs::create_dir(&same_pid_old_empty).unwrap();

        let mut busy_dirs = Vec::with_capacity(MAX_DEFERRED_CGROUP_CLEANUPS);
        for i in 0..MAX_DEFERRED_CGROUP_CLEANUPS {
            let d = tmp
                .path()
                .join(format!("zxcz-job-{pid}-0000000000000001-{i}"));
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("marker"), b"1").unwrap();
            busy_dirs.push(d);
        }

        // Concurrent first-time admission must serialize behind `SEEDED_ROOTS`
        // so every thread observes all 256 enrolled dirs and creates 0 new dirs.
        std::thread::scope(|s| {
            for _ in 0..4 {
                let root = tmp.path();
                s.spawn(move || {
                    assert!(LinuxCgroupV2::try_create_for_job_under_root(
                        root,
                        LinuxCgroupLimits::default()
                    )
                    .is_none());
                });
            }
        });

        assert!(
            !same_pid_old_empty.exists(),
            "same-PID old-nonce empty dir must be reaped"
        );
        // No new `zxcz-job-<pid>-<current_nonce>-*` directory was created.
        let own_prefix = format!("zxcz-job-{pid}-{:016x}-", instance_nonce());
        for entry in std::fs::read_dir(tmp.path()).unwrap().flatten() {
            assert!(
                !entry.file_name().to_string_lossy().starts_with(&own_prefix),
                "concurrent admission must not bypass 256 cap during initial reconcile"
            );
        }

        // Clean up the 256 test dirs from global reaper state so other tests stay isolated.
        for d in &busy_dirs {
            let _ = std::fs::remove_file(d.join("marker"));
        }
        for _ in 0..(MAX_DEFERRED_CGROUP_CLEANUPS / MAX_DEFERRED_DRAIN_BATCH + 2) {
            drain_deferred_cleanups();
        }
        for d in &busy_dirs {
            assert!(!d.exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_reconcile_preserves_flock_held_same_pid_dir_across_namespaces_and_reaps_on_unlock() {
        use std::os::fd::AsRawFd;

        let _guard = REAPER_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // Simulate another container running as the SAME numeric PID (e.g. PID 1)
        // with a different nonce, holding `flock(LOCK_SH)` on its newly created
        // empty cgroup directory.
        let pid = std::process::id();
        let sibling_dir = tmp
            .path()
            .join(format!("zxcz-job-{pid}-deadbeefdeadbeef-1"));
        std::fs::create_dir(&sibling_dir).unwrap();
        let sibling_lock_fd = open_dir_fd_nofollow(&sibling_dir).expect("open sibling dir");
        flock_retry(sibling_lock_fd.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB)
            .expect("acquire LOCK_SH");

        let _ =
            LinuxCgroupV2::try_create_for_job_under_root(tmp.path(), LinuxCgroupLimits::default());

        // Even though `owner_pid == my_pid`, `LOCK_SH` proves another live
        // Runner holds this inode: MUST NOT be removed and MUST be enrolled.
        assert!(
            sibling_dir.exists(),
            "flock-held empty cgroup dir must not be removed even with identical PID"
        );
        assert!(deferred_reaper()
            .lock()
            .unwrap()
            .queued_set
            .contains(&sibling_dir));

        // Background drain while `LOCK_SH` is held also leaves it intact.
        drain_deferred_cleanups();
        assert!(sibling_dir.exists());

        // Once the holder unlocks and drops its FD, `drain_deferred_cleanups`
        // immediately removes the directory and frees its slot.
        flock_retry(sibling_lock_fd.as_raw_fd(), libc::LOCK_UN).expect("unlock");
        drop(sibling_lock_fd);
        drain_deferred_cleanups();
        assert!(!sibling_dir.exists());
        assert!(!deferred_reaper()
            .lock()
            .unwrap()
            .queued_set
            .contains(&sibling_dir));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cross_instance_shared_root_enforces_256_on_disk_cap_under_root_lock_ex() {
        use std::os::fd::AsRawFd;

        let _guard = REAPER_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // First call seeds `tmp` while it is empty (simulating Runner A starting
        // on an empty shared `jobs_root`).
        let _ =
            LinuxCgroupV2::try_create_for_job_under_root(tmp.path(), LinuxCgroupLimits::default());

        // Now simulate a second independent Runner instance creating 256 live
        // `flock(LOCK_SH)`-held job dirs in the same shared `jobs_root` AFTER
        // Runner A already completed its initial scan.
        let mut sibling_locks = Vec::with_capacity(MAX_DEFERRED_CGROUP_CLEANUPS);
        let mut sibling_dirs = Vec::with_capacity(MAX_DEFERRED_CGROUP_CLEANUPS);
        for i in 0..MAX_DEFERRED_CGROUP_CLEANUPS {
            let d = tmp
                .path()
                .join(format!("zxcz-job-424242-cafebabecafebabe-{i}"));
            std::fs::create_dir(&d).unwrap();
            let fd = open_dir_fd_nofollow(&d).expect("open sibling dir");
            flock_retry(fd.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB).expect("LOCK_SH");
            sibling_locks.push(fd);
            sibling_dirs.push(d);
        }

        // Runner A must observe all 256 on-disk dirs under `LOCK_EX` and refuse
        // BEFORE even attempting `mkdir` (verified by both `try_create_locked_job_dir`
        // returning `None` and `CGROUP_JOB_COUNTER` remaining unchanged).
        let seq_before = CGROUP_JOB_COUNTER.load(Ordering::Relaxed);
        assert!(LinuxCgroupV2::try_create_locked_job_dir(tmp.path(), false).is_none());
        assert!(LinuxCgroupV2::try_create_for_job_under_root(
            tmp.path(),
            LinuxCgroupLimits::default()
        )
        .is_none());
        assert_eq!(
            CGROUP_JOB_COUNTER.load(Ordering::Relaxed),
            seq_before,
            "257th attempt must be rejected before allocating a sequence number or calling mkdir"
        );
        let total_on_disk = std::fs::read_dir(tmp.path()).unwrap().count();
        assert_eq!(
            total_on_disk, MAX_DEFERRED_CGROUP_CLEANUPS,
            "shared root must strictly enforce 256 total zxcz-job-* dirs across instances"
        );

        // Unlocking one dir allows `enforce_on_disk_job_cap_under_root_ex` to
        // reap it on demand, dropping on-disk count to 255. Now race TWO threads
        // simultaneously for the single remaining 256th slot: strictly ONE must
        // succeed and total on-disk dirs must stay exactly 256.
        let released_fd = sibling_locks.pop().unwrap();
        let released_dir = sibling_dirs.pop().unwrap();
        flock_retry(released_fd.as_raw_fd(), libc::LOCK_UN).expect("unlock");
        drop(released_fd);

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let root_a = tmp.path().to_path_buf();
        let root_b = tmp.path().to_path_buf();
        let b_a = Arc::clone(&barrier);
        let b_b = Arc::clone(&barrier);
        let t1 = std::thread::spawn(move || {
            b_a.wait();
            LinuxCgroupV2::try_create_locked_job_dir(&root_a, false)
        });
        let t2 = std::thread::spawn(move || {
            b_b.wait();
            LinuxCgroupV2::try_create_locked_job_dir(&root_b, false)
        });
        let winners: Vec<(PathBuf, FlockGuard)> = [t1.join().unwrap(), t2.join().unwrap()]
            .into_iter()
            .flatten()
            .collect();
        assert!(
            !released_dir.exists(),
            "unlocked stale dir must be reaped under root LOCK_EX"
        );
        assert_eq!(
            winners.len(),
            1,
            "exactly one racing thread may claim the 256th slot (255 -> 256)"
        );
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            MAX_DEFERRED_CGROUP_CLEANUPS,
            "total on-disk dirs must stay strictly capped at 256 after concurrent race"
        );
        let seq_after_race = CGROUP_JOB_COUNTER.load(Ordering::Relaxed);
        assert!(
            LinuxCgroupV2::try_create_locked_job_dir(tmp.path(), false).is_none(),
            "257th attempt after race must be rejected"
        );
        assert_eq!(
            CGROUP_JOB_COUNTER.load(Ordering::Relaxed),
            seq_after_race,
            "257th attempt after race must not attempt mkdir"
        );

        // Clean up winner and test locks.
        for (dir, guard) in winners {
            drop(guard);
            let _ = std::fs::remove_dir(&dir);
        }
        for fd in sibling_locks {
            let _ = flock_retry(fd.as_raw_fd(), libc::LOCK_UN);
            drop(fd);
        }
    }
}
