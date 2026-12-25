//! Private recovery file for the Server admission fence. It lives in the data
//! snapshot so a restarted Server remains closed until the original owner ends
//! the lease. File contents are never included in diagnostics or ordinary logs.
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use webcodex_runner_registry::{MaintenanceStore, SavedMaintenanceLease};

const FILE: &str = "upgrade-maintenance.secret";
const MAX_BYTES: usize = 4096;

pub(crate) struct FileMaintenanceStore {
    path: PathBuf,
}

impl std::fmt::Debug for FileMaintenanceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileMaintenanceStore")
            .finish_non_exhaustive()
    }
}

impl FileMaintenanceStore {
    pub(crate) fn new(data_dir: &Path) -> Result<Self, String> {
        let metadata =
            fs::symlink_metadata(data_dir).map_err(|_| "maintenance data directory unavailable")?;
        if !metadata.is_dir() || metadata.is_symlink() {
            return Err("unsafe maintenance data directory".into());
        }
        Ok(Self {
            path: data_dir.join(FILE),
        })
    }

    fn check_file(path: &Path) -> Result<(), String> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "maintenance file unavailable")?;
        if !metadata.is_file() || metadata.is_symlink() || metadata.len() > MAX_BYTES as u64 {
            return Err("unsafe maintenance file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
                return Err("unsafe maintenance file permissions".into());
            }
            let parent = fs::metadata(path.parent().ok_or("maintenance parent unavailable")?)
                .map_err(|_| "maintenance parent unavailable")?;
            if metadata.uid() != parent.uid() {
                return Err("maintenance file owner mismatch".into());
            }
        }
        Ok(())
    }

    fn sync_parent(&self) -> Result<(), String> {
        #[cfg(unix)]
        File::open(self.path.parent().ok_or("maintenance parent unavailable")?)
            .and_then(|file| file.sync_all())
            .map_err(|_| String::from("maintenance directory sync failed"))?;
        Ok(())
    }
}

impl MaintenanceStore for FileMaintenanceStore {
    fn load(&self) -> Result<Option<SavedMaintenanceLease>, String> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("maintenance file metadata unavailable".into()),
            Ok(_) => Self::check_file(&self.path)?,
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options
            .open(&self.path)
            .map_err(|_| "maintenance file unreadable")?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| "maintenance file read failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("maintenance file exceeds bound".into());
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| "maintenance file invalid".into())
    }

    fn save(&self, lease: &SavedMaintenanceLease) -> Result<(), String> {
        if self.path.exists() {
            Self::check_file(&self.path)?;
        }
        let bytes = serde_json::to_vec(lease).map_err(|_| "maintenance serialization failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("maintenance file exceeds bound".into());
        }
        let parent = self.path.parent().ok_or("maintenance parent unavailable")?;
        let temporary = parent.join(format!(
            ".upgrade-maintenance-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| "maintenance temporary file unavailable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let owner = fs::metadata(parent).map_err(|_| "maintenance parent unavailable")?;
            let current = file
                .metadata()
                .map_err(|_| "maintenance temporary file unavailable")?;
            if current.uid() != owner.uid() || current.gid() != owner.gid() {
                use std::os::fd::AsRawFd;
                if unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) } != 0 {
                    return Err("maintenance file owner could not be set".into());
                }
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| "maintenance file permissions could not be set")?;
        }
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "maintenance file write failed")?;
        drop(file);
        Self::check_file(&temporary)?;
        fs::rename(&temporary, &self.path).map_err(|_| "maintenance file replace failed")?;
        self.sync_parent()
    }

    fn clear(&self) -> Result<(), String> {
        Self::check_file(&self.path)?;
        fs::remove_file(&self.path).map_err(|_| "maintenance file remove failed")?;
        // A failed directory sync may leave the old fence on disk after a
        // crash, which is safe; reopening admission after unlink is safe too.
        let _ = self.sync_parent();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use webcodex_runner_registry::{MaintenanceScope, RunnerAccess, RunnerRegistry};

    #[tokio::test]
    async fn restart_restores_gate_until_original_token_ends_it() {
        let data = tempfile::tempdir().unwrap();
        let mut first = RunnerRegistry::default();
        first
            .attach_maintenance_store(Arc::new(FileMaintenanceStore::new(data.path()).unwrap()))
            .await
            .unwrap();
        let bootstrap = RunnerAccess {
            global_visibility: true,
            owner_bypass: true,
            username: None,
            group: None,
        };
        let grant = first
            .begin_maintenance(
                MaintenanceScope::AllRuntimes,
                "bootstrap",
                &"a".repeat(64),
                &bootstrap,
            )
            .await
            .unwrap();
        assert!(data.path().join(FILE).is_file());
        drop(first);

        let mut second = RunnerRegistry::default();
        second
            .attach_maintenance_store(Arc::new(FileMaintenanceStore::new(data.path()).unwrap()))
            .await
            .unwrap();
        assert_ne!(
            grant.server_epoch,
            second.observation_epoch_for_maintenance()
        );
        assert!(second.admit_runtime_call().await.is_err());
        assert!(second
            .begin_maintenance(
                MaintenanceScope::AllRuntimes,
                "other",
                &"b".repeat(64),
                &bootstrap
            )
            .await
            .is_err());
        second
            .end_maintenance("bootstrap", grant.token())
            .await
            .unwrap();
        assert!(!data.path().join(FILE).exists());
        assert!(second.admit_runtime_call().await.is_ok());

        let mut third = RunnerRegistry::default();
        third
            .attach_maintenance_store(Arc::new(FileMaintenanceStore::new(data.path()).unwrap()))
            .await
            .unwrap();
        assert!(third.admit_runtime_call().await.is_ok());
    }

    #[tokio::test]
    async fn invalid_recovery_file_aborts_startup() {
        let data = tempfile::tempdir().unwrap();
        fs::write(data.path().join(FILE), b"not-json").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(data.path().join(FILE), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut registry = RunnerRegistry::default();
        assert!(registry
            .attach_maintenance_store(Arc::new(FileMaintenanceStore::new(data.path()).unwrap()))
            .await
            .is_err());
    }
}
