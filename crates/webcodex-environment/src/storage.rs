use crate::{EnvironmentRecord, SetupDiagnostic, SetupJournal, SetupResultValue};
use fs2::FileExt;
use serde::{de::DeserializeOwned, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_STATE_BYTES: u64 = 1024 * 1024;

pub fn default_environment_dir() -> SetupResultValue<PathBuf> {
    webcodex_runner_config::paths::default_client_config_base_dir()
        .map(|base| base.join("environment"))
        .map_err(|_| {
            SetupDiagnostic::new(
                "home_unavailable",
                "Could not determine this user's configuration directory",
                "Set an explicit environment directory",
            )
        })
}

#[derive(Clone)]
pub struct EnvironmentStore {
    root: PathBuf,
}
pub struct EnvironmentLock {
    _file: File,
}

impl Drop for EnvironmentLock {
    fn drop(&mut self) {
        // Do not rely only on close-on-drop for the setup fence. Explicitly
        // release the advisory lock so reacquisition has the same semantics on
        // every supported filesystem/OS before the descriptor is closed.
        let _ = fs2::FileExt::unlock(&self._file);
    }
}

impl EnvironmentStore {
    pub fn open(root: PathBuf) -> SetupResultValue<Self> {
        if !root.is_absolute() {
            return Err(SetupDiagnostic::new(
                "state_path",
                "Environment directory must be absolute",
                "Select an absolute path owned by the project user",
            ));
        }
        ensure_private_directory(&root)?;
        Ok(Self { root })
    }
    /// Existing metadata-only access; validates without creating or repairing state.
    pub(crate) fn existing(root: PathBuf) -> SetupResultValue<Self> {
        validate_existing_private_directory(&root)?;
        Ok(Self { root })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    /// Open a saved environment for observation without creating directories.
    pub fn open_existing(root: PathBuf) -> SetupResultValue<Option<Self>> {
        if !root.is_absolute() {
            return Err(SetupDiagnostic::new(
                "state_path",
                "Environment directory must be absolute",
                "Select an absolute path owned by the project user",
            ));
        }
        let missing = match std::fs::symlink_metadata(&root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => return Err(SetupDiagnostic::io()),
            Ok(_) => false,
        };
        for ancestor in root.ancestors() {
            let metadata = match std::fs::symlink_metadata(ancestor) {
                Err(error) if missing && error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(SetupDiagnostic::io()),
                Ok(metadata) => metadata,
            };
            if is_link(&metadata) || !metadata.is_dir() {
                return Err(SetupDiagnostic::io());
            }
        }
        if missing {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(&root).map_err(|_| SetupDiagnostic::io())?;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(SetupDiagnostic::io());
            }
        }
        Ok(Some(Self { root }))
    }
    /// Observe using the setup fence already installed by a mutation. Missing
    /// or unreadable fences fail closed rather than changing the environment.
    pub fn lock_existing(&self) -> SetupResultValue<EnvironmentLock> {
        let file = open_existing_private(&self.root.join("setup.lock"), true)?;
        file.try_lock_exclusive().map_err(|_| {
            SetupDiagnostic::new(
                "setup_busy",
                "Another process owns environment setup",
                "Wait for the existing setup operation to finish",
            )
        })?;
        Ok(EnvironmentLock { _file: file })
    }
    pub fn lock(&self) -> SetupResultValue<EnvironmentLock> {
        let path = self.root.join("setup.lock");
        let file = match open_private(&path, true) {
            Ok(file) => file,
            Err(_) if path.exists() => open_existing_private(&path, true)?,
            Err(error) => return Err(error),
        };
        file.try_lock_exclusive().map_err(|_| {
            SetupDiagnostic::new(
                "setup_busy",
                "Another process owns environment setup",
                "Wait for the existing setup operation to finish",
            )
        })?;
        Ok(EnvironmentLock { _file: file })
    }
    pub fn load_journal(&self) -> SetupResultValue<Option<SetupJournal>> {
        self.read_json("setup.json")
    }
    pub fn save_journal(&self, journal: &SetupJournal) -> SetupResultValue<()> {
        self.write_json("setup.json", journal)
    }
    pub fn load_environment(&self) -> SetupResultValue<Option<EnvironmentRecord>> {
        self.read_json("environment.json")
    }
    pub fn save_environment(&self, record: &EnvironmentRecord) -> SetupResultValue<()> {
        self.write_json("environment.json", record)
    }
    pub(crate) fn read_json<T: DeserializeOwned>(&self, name: &str) -> SetupResultValue<Option<T>> {
        let path = self.root.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(SetupDiagnostic::io()),
            Ok(_) => {
                let bytes = read_private(&path)?;
                serde_json::from_slice(&bytes).map(Some).map_err(|_| {
                    SetupDiagnostic::new(
                        "state_invalid",
                        "Saved environment state is invalid",
                        "Restore a valid state backup; do not delete credentials or rerun pairing",
                    )
                })
            }
        }
    }
    pub(crate) fn write_json<T: Serialize>(&self, name: &str, value: &T) -> SetupResultValue<()> {
        let bytes = serde_json::to_vec_pretty(value).map_err(|_| SetupDiagnostic::io())?;
        atomic_private_write(&self.root.join(name), &bytes)
    }
}

pub(crate) fn ensure_private_directory(path: &Path) -> SetupResultValue<()> {
    validate_directory_ancestors(path)?;
    let created = !path.exists();
    if created {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|_| SetupDiagnostic::io())?;
    }
    validate_existing_private_directory(path)
}

/// Validate without creating directories, changing ACLs, or opening write handles.
pub(crate) fn validate_directory_ancestors(path: &Path) -> SetupResultValue<()> {
    for parent in path.ancestors() {
        match std::fs::symlink_metadata(parent) {
            Ok(metadata) if is_link(&metadata) || !metadata.is_dir() => {
                return Err(SetupDiagnostic::new(
                    "unsafe_path",
                    "Configuration path contains a link or a non-directory",
                    "Choose a real directory owned by the project user",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(SetupDiagnostic::io()),
        }
    }
    Ok(())
}

pub(crate) fn validate_existing_private_directory(path: &Path) -> SetupResultValue<()> {
    validate_directory_ancestors(path)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SetupDiagnostic::io())?;
    if !metadata.is_dir() || is_link(&metadata) {
        return Err(SetupDiagnostic::io());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).map_err(|_| SetupDiagnostic::io())?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(SetupDiagnostic::new(
                "state_permissions",
                "Environment directory must be private and owned by this user",
                "Correct the directory ownership and permissions before resuming",
            ));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn private_store_still_rejects_symlinked_ancestors() {
        let temp = crate::test_tempdir().unwrap();
        let real = temp.path().join("real");
        ensure_private_directory(&real).unwrap();
        let alias = temp.path().join("alias");
        symlink(&real, &alias).unwrap();
        assert_eq!(
            ensure_private_directory(&alias.join("environment"))
                .unwrap_err()
                .code,
            "unsafe_path"
        );
        assert!(!real.join("environment").exists());
    }
}

pub(crate) fn is_link(metadata: &std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

fn validate_private_file(file: &File) -> SetupResultValue<()> {
    let metadata = file.metadata().map_err(|_| SetupDiagnostic::io())?;
    if !metadata.is_file() {
        return Err(SetupDiagnostic::io());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(SetupDiagnostic::io());
        }
    }
    Ok(())
}

pub(crate) fn open_existing_private(path: &Path, writable: bool) -> SetupResultValue<File> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SetupDiagnostic::io())?;
    if is_link(&metadata) || !metadata.is_file() {
        return Err(SetupDiagnostic::io());
    }
    let mut options = OpenOptions::new();
    options.read(true).write(writable);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| SetupDiagnostic::io())?;
    validate_private_file(&file)?;
    Ok(file)
}

pub(crate) fn open_private(path: &Path, create_new: bool) -> SetupResultValue<File> {
    if !create_new {
        return open_existing_private(path, true);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| SetupDiagnostic::io())?;
    validate_private_file(&file)?;
    Ok(file)
}

pub(crate) fn read_private(path: &Path) -> SetupResultValue<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SetupDiagnostic::io())?;
    if !metadata.is_file() || is_link(&metadata) || metadata.len() > MAX_STATE_BYTES {
        return Err(SetupDiagnostic::io());
    }
    let mut file = open_existing_private(path, false)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SetupDiagnostic::io())?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(SetupDiagnostic::io());
    }
    Ok(bytes)
}

/// Read an existing legacy configuration or registry source during migration.
/// Rejects symlinks, reparse points, non-regular files, oversize files, foreign
/// owners, and world-writable files while accepting legacy 0644 project registry
/// files and inherited Windows user-profile ACLs before tightening on copy.
pub(crate) fn read_legacy_source(path: &Path) -> SetupResultValue<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| SetupDiagnostic::io())?;
    if !metadata.is_file() || is_link(&metadata) || metadata.len() > MAX_STATE_BYTES {
        return Err(SetupDiagnostic::io());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path).map_err(|_| SetupDiagnostic::io())?;
    let opened = file.metadata().map_err(|_| SetupDiagnostic::io())?;
    if !opened.is_file() {
        return Err(SetupDiagnostic::io());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.uid() != unsafe { libc::geteuid() }
            || opened.mode() & 0o002 != 0
            || opened.nlink() != 1
        {
            return Err(SetupDiagnostic::io());
        }
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| SetupDiagnostic::io())?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(SetupDiagnostic::io());
    }
    Ok(bytes)
}

pub(crate) fn atomic_private_write(path: &Path, bytes: &[u8]) -> SetupResultValue<()> {
    let parent = path.parent().ok_or_else(SetupDiagnostic::io)?;
    ensure_private_directory(parent)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if is_link(&metadata) || !metadata.is_file() {
            return Err(SetupDiagnostic::io());
        }
    }
    let temporary = parent.join(format!(".setup-{}", uuid::Uuid::new_v4().simple()));
    let mut file = open_private(&temporary, true)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| SetupDiagnostic::io())?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(|_| SetupDiagnostic::io())?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| SetupDiagnostic::io())?;
    Ok(())
}
