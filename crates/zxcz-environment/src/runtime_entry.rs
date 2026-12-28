//! File checks for managed service environment files.
use std::path::Path;

/// Validate the installer-managed env file before its values enter a process.
pub fn validate_service_env_file(path: &Path) -> Result<(), String> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "service env file is unavailable")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        return Err("service env file is not a bounded regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|_| "service env file is unreadable")?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "service env file is unreadable")?;
    if bytes.len() > 1024 * 1024 || std::str::from_utf8(&bytes).is_err() {
        return Err("service env file is invalid".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_env_file_rejects_directory_and_oversize() {
        let dir = tempfile::tempdir().unwrap();
        assert!(validate_service_env_file(dir.path()).is_err());
        let file = dir.path().join("env");
        std::fs::write(&file, vec![b'x'; 1024 * 1024 + 1]).unwrap();
        assert!(validate_service_env_file(&file).is_err());
    }
}
