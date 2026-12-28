//! Executable resolution shared by WebCodex process consumers.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// A program name resolved to a concrete executable file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedProgram {
    /// Native executable file.
    Native(PathBuf),
}

/// Resolve `name` against a `PATH`-style `OsStr` into a concrete program file.
pub fn resolve_program_in_path(name: &str, path: &OsStr) -> Option<ResolvedProgram> {
    find_executable_in_path(name, path).map(ResolvedProgram::Native)
}

/// Search `path` (a `PATH`-style `OsStr`) for the first directory containing an
/// executable named `name`, and return its full path.
///
/// Unifies the LSP supervisor's `find_executable_in_path` (used for both env
/// `PATH` lookup and profile-path resolution) with the validation executor's
/// `which_in_path`. Callers that need the ambient `PATH` should read
/// `std::env::var_os("PATH")` and pass it here.
pub fn find_executable_in_path(name: &str, path: &OsStr) -> Option<PathBuf> {
    for directory in std::env::split_paths(path) {
        let candidate = directory.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// True when `path` is a regular file that is executable.
///
/// On Unix this requires any execute bit (`& 0o111`).
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
