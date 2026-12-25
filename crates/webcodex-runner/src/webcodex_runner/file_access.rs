//! Pinned non-symlink file reads shared by configured instructions and format planning.

use std::fs::File;
use std::io;
use std::path::Path;

fn metadata_is_link_like(metadata: &std::fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

// File authority names ordinary files, not redirectable filesystem
// trees. Resolve the path through pinned directory handles so an ancestor
// cannot be swapped to a symlink between validation and open.
pub(crate) fn open_regular_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        open_regular_file_unix(path, || {})
    }
    #[cfg(not(unix))]
    {
        unsupported_regular_file_open(path)
    }
}

#[cfg(any(test, not(unix)))]
pub(crate) fn unsupported_regular_file_open(_path: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure configured instruction reads are unsupported on this platform",
    ))
}

#[cfg(unix)]
pub(crate) fn open_regular_file_unix(path: &Path, before_leaf: impl FnOnce()) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};

    let parent_path = path
        .parent()
        .ok_or_else(|| io::Error::other("instruction path must name an absolute file"))?;
    let parent = open_unix_directory(parent_path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::other("instruction parent is unavailable")
        } else {
            error
        }
    })?;
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::other("instruction path must name an absolute file"))?;
    let leaf = CString::new(std::os::unix::ffi::OsStrExt::as_bytes(leaf))
        .map_err(|_| io::Error::other("instruction path contains NUL"))?;

    before_leaf();

    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound
            && !unix_parent_still_current(parent_path, parent.as_raw_fd())
        {
            return Err(io::Error::other(
                "instruction parent changed during observation",
            ));
        }
        return Err(error);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata_is_link_like(&metadata) {
        return Err(io::Error::other(
            "instruction handle is not an ordinary file",
        ));
    }
    if !unix_parent_still_current(parent_path, parent.as_raw_fd()) {
        return Err(io::Error::other(
            "instruction parent changed during observation",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn open_unix_directory(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    if !path.is_absolute() {
        return Err(io::Error::other("instruction parent must be absolute"));
    }
    let root_fd = unsafe { libc::open(b"/\0".as_ptr().cast(), unix_directory_open_flags()) };
    if root_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut directory = unsafe { OwnedFd::from_raw_fd(root_fd) };
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::other(
                    "instruction path must be absolute without parent traversal",
                ));
            }
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::other("instruction path contains NUL"))?;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                unix_directory_open_flags(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        directory = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    Ok(directory)
}

#[cfg(unix)]
fn unix_parent_still_current(path: &Path, expected_fd: std::os::fd::RawFd) -> bool {
    use std::os::fd::AsRawFd;

    let Ok(current) = open_unix_directory(path) else {
        return false;
    };
    unix_fd_identity(current.as_raw_fd())
        .zip(unix_fd_identity(expected_fd))
        .is_some_and(|(current, expected)| current == expected)
}

#[cfg(unix)]
fn unix_fd_identity(fd: std::os::fd::RawFd) -> Option<(u64, u64)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    Some((stat.st_dev as u64, stat.st_ino as u64))
}

#[cfg(unix)]
fn unix_directory_open_flags() -> libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = libc::O_PATH;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix",
        target_os = "fuchsia"
    ))]
    let access = libc::O_SEARCH;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix",
        target_os = "fuchsia"
    )))]
    let access = libc::O_RDONLY;

    access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
}
