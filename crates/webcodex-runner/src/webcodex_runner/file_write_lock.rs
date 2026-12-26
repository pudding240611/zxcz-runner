//! Bounded per-canonical-root write lock table serializing concurrent Runner
//! file mutations across overlapping or nested project roots without deadlocks.

use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Strict ceiling on simultaneously held distinct file-mutation root locks.
pub(crate) const MAX_ACTIVE_FILE_WRITE_LOCKS: usize = 256;
/// Maximum time a concurrent file mutation waits for an overlapping root lock.
pub(crate) const FILE_WRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileWriteLockError {
    InvalidRoot,
    RootChanged,
    Busy,
    Timeout,
}

impl FileWriteLockError {
    pub(crate) fn error_kind(self) -> &'static str {
        match self {
            Self::InvalidRoot => "invalid_project_root",
            Self::RootChanged => "stale_project_root",
            Self::Busy => "file_write_lock_busy",
            Self::Timeout => "file_write_lock_timeout",
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::InvalidRoot => {
                "file mutation target root could not be resolved; no files were modified"
            }
            Self::RootChanged => {
                "project root identity changed while waiting for write lock; no files were modified"
            }
            Self::Busy => {
                "Runner file write lock capacity is saturated; no files were modified"
            }
            Self::Timeout => {
                "timed out waiting for concurrent file mutation on the same project root; no files were modified"
            }
        }
    }
}

#[derive(Default)]
struct LockTableState {
    next_token: u64,
    active: Vec<(u64, PathBuf)>,
}

pub(crate) struct ProjectFileWriteLockTable {
    state: Mutex<LockTableState>,
    condvar: Condvar,
    max_active: usize,
    timeout: Duration,
}

pub(crate) struct ProjectFileWriteGuard<'a> {
    table: &'a ProjectFileWriteLockTable,
    token: u64,
}

impl Drop for ProjectFileWriteGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.table.state.lock().unwrap_or_else(|poisoned| {
            tracing::warn!("file write lock table mutex poisoned on drop; recovering");
            poisoned.into_inner()
        });
        if let Some(pos) = state.active.iter().position(|(t, _)| *t == self.token) {
            state.active.swap_remove(pos);
        }
        self.table.condvar.notify_all();
    }
}

fn roots_overlap(a: &Path, b: &Path) -> bool {
    webcodex_runner_config::paths::path_is_within(a, b)
        || webcodex_runner_config::paths::path_is_within(b, a)
}

/// Canonicalize `raw` directly if it exists, or canonicalize its nearest
/// existing ancestor and re-attach remaining normal components (for legacy
/// absolute writes to not-yet-created subdirectories).
fn canonicalize_lock_root(raw: &Path) -> Result<PathBuf, FileWriteLockError> {
    if raw.as_os_str().is_empty() {
        return Err(FileWriteLockError::InvalidRoot);
    }
    if let Ok(canonical) = std::fs::canonicalize(raw) {
        return Ok(canonical);
    }
    let mut suffix = Vec::new();
    let mut cursor = raw;
    while let Some(name) = cursor.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if let Ok(mut base) = std::fs::canonicalize(parent) {
            for part in suffix.into_iter().rev() {
                base.push(part);
            }
            return Ok(base);
        }
        cursor = parent;
    }
    Err(FileWriteLockError::InvalidRoot)
}

impl ProjectFileWriteLockTable {
    pub(crate) fn new(max_active: usize, timeout: Duration) -> Self {
        Self {
            state: Mutex::new(LockTableState::default()),
            condvar: Condvar::new(),
            max_active,
            timeout,
        }
    }

    /// Acquire an exclusive non-overlapping lock for `raw_root` and re-verify
    /// that `raw_root` still resolves to the exact same canonical path once the
    /// lock is held (preventing symlink-swap TOCTOU across lock acquisition).
    pub(crate) fn acquire_for_raw_root(
        &self,
        raw_root: &Path,
    ) -> Result<ProjectFileWriteGuard<'_>, FileWriteLockError> {
        let initial_canonical = canonicalize_lock_root(raw_root)?;
        let guard = self.acquire_canonical(initial_canonical.clone())?;
        let verified_canonical = canonicalize_lock_root(raw_root)?;
        if verified_canonical != initial_canonical {
            drop(guard);
            return Err(FileWriteLockError::RootChanged);
        }
        Ok(guard)
    }

    pub(crate) fn acquire_canonical(
        &self,
        canonical_root: PathBuf,
    ) -> Result<ProjectFileWriteGuard<'_>, FileWriteLockError> {
        let deadline = Instant::now() + self.timeout;
        let mut state = self.state.lock().unwrap_or_else(|poisoned| {
            tracing::warn!("file write lock table mutex poisoned on acquire; recovering");
            poisoned.into_inner()
        });
        loop {
            let overlaps = state
                .active
                .iter()
                .any(|(_, active_root)| roots_overlap(active_root, &canonical_root));
            if !overlaps {
                if state.active.len() >= self.max_active {
                    return Err(FileWriteLockError::Busy);
                }
                state.next_token = state.next_token.wrapping_add(1).max(1);
                let token = state.next_token;
                state.active.push((token, canonical_root));
                return Ok(ProjectFileWriteGuard { table: self, token });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(FileWriteLockError::Timeout);
            }
            let (next_state, wait_res) = self
                .condvar
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| {
                    tracing::warn!("file write lock condvar poisoned; recovering");
                    poisoned.into_inner()
                });
            state = next_state;
            if wait_res.timed_out()
                && state
                    .active
                    .iter()
                    .any(|(_, active_root)| roots_overlap(active_root, &canonical_root))
            {
                return Err(FileWriteLockError::Timeout);
            }
        }
    }
}

pub(crate) fn global_file_write_locks() -> &'static ProjectFileWriteLockTable {
    static TABLE: OnceLock<ProjectFileWriteLockTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        ProjectFileWriteLockTable::new(MAX_ACTIVE_FILE_WRITE_LOCKS, FILE_WRITE_LOCK_TIMEOUT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn write_lock_table_enforces_cap_timeout_nested_overlap_and_poison_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let a_sub = a.join("sub");
        let b = tmp.path().join("b");
        let c = tmp.path().join("c");
        for dir in [&a, &a_sub, &b, &c] {
            std::fs::create_dir_all(dir).unwrap();
        }

        let table = Arc::new(ProjectFileWriteLockTable::new(2, Duration::from_millis(60)));

        // Disjoint roots a and b can be held concurrently.
        let ga = table.acquire_for_raw_root(&a).expect("lock a");
        let gb = table.acquire_for_raw_root(&b).expect("lock b");

        // Cap of 2 reached -> distinct root c returns Busy immediately.
        assert_eq!(
            table.acquire_for_raw_root(&c).err(),
            Some(FileWriteLockError::Busy)
        );

        // Nested root a/sub overlaps with a -> times out instead of running concurrently.
        assert_eq!(
            table.acquire_for_raw_root(&a_sub).err(),
            Some(FileWriteLockError::Timeout)
        );

        // Dropping ga frees both overlap and slot capacity.
        drop(ga);
        let ga_sub = table
            .acquire_for_raw_root(&a_sub)
            .expect("nested root acquired after parent released");
        // Parent root a now overlaps with active child a/sub.
        assert_eq!(
            table.acquire_for_raw_root(&a).err(),
            Some(FileWriteLockError::Timeout)
        );
        drop(ga_sub);
        drop(gb);

        // Poison recovery on the table mutex.
        let t_poison = Arc::clone(&table);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = t_poison.state.lock().unwrap();
            panic!("simulated mutex poison");
        }));
        let _recovered = table
            .acquire_for_raw_root(&c)
            .expect("lock table recovers cleanly after poison");
    }
}
