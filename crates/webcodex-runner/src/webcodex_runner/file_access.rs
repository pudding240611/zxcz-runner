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
pub(crate) fn open_unix_directory_pinned(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    open_unix_directory(path)
}

#[cfg(unix)]
pub(crate) fn unix_dir_still_current(path: &Path, expected_fd: std::os::fd::RawFd) -> bool {
    unix_parent_still_current(path, expected_fd)
}

#[cfg(unix)]
fn fstatat_mode_nofollow(
    fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> io::Result<libc::mode_t> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { st.assume_init().st_mode } & libc::S_IFMT)
}

#[cfg(unix)]
fn openat_dir_component_nofollow(
    parent_fd: std::os::fd::RawFd,
    component: &std::ffi::OsStr,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let name = CString::new(component.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))?;
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), unix_directory_open_flags()) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTDIR)
            && fstatat_mode_nofollow(parent_fd, &name).ok() == Some(libc::S_IFLNK)
        {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        return Err(err);
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn open_subdir_under_pinned_dir_unix(
    root_fd: std::os::fd::RawFd,
    rel_dir: &Path,
) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd;
    let mut cur: Option<std::os::fd::OwnedFd> = None;
    for component in rel_dir.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid rel_dir",
            ));
        };
        cur = Some(openat_dir_component_nofollow(
            cur.as_ref().map_or(root_fd, AsRawFd::as_raw_fd),
            name,
        )?);
    }
    cur.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty rel_dir"))
}

/// Verify on the already-pinned `sub_fd` that `sub_repo` is still a real Git worktree
/// confined inside `canonical_root` (rejecting plain replaced dirs, symlinked `.git`/`HEAD`,
/// and `objects/info/alternates`).
#[cfg(unix)]
pub(crate) fn verify_pinned_sub_repo_git_worktree_unix(
    sub_fd: std::os::fd::RawFd,
    sub_path: &Path,
    canonical_root: &Path,
) -> Result<(), &'static str> {
    use std::ffi::CStr;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd, FromRawFd};

    let dot_git = CStr::from_bytes_with_nul(b".git\0").unwrap();
    let mode = fstatat_mode_nofollow(sub_fd, dot_git).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            "not_a_git_repository"
        } else {
            "invalid_sub_repo"
        }
    })?;
    let git_dir_fd = if mode == libc::S_IFDIR {
        openat_dir_component_nofollow(sub_fd, std::ffi::OsStr::new(".git"))
            .map_err(|_| "invalid_sub_repo")?
    } else if mode == libc::S_IFREG {
        let fd = unsafe {
            libc::openat(
                sub_fd,
                dot_git.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("invalid_sub_repo");
        }
        let mut raw = Vec::new();
        unsafe { File::from_raw_fd(fd) }
            .take(4096)
            .read_to_end(&mut raw)
            .map_err(|_| "invalid_sub_repo")?;
        let target = std::str::from_utf8(&raw)
            .ok()
            .and_then(|t| t.lines().next()?.strip_prefix("gitdir:"))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or("invalid_sub_repo")?;
        let target_path = if Path::new(target).is_absolute() {
            std::path::PathBuf::from(target)
        } else {
            sub_path.join(target)
        };
        let canon = target_path.canonicalize().map_err(|_| "invalid_sub_repo")?;
        if !webcodex_runner_config::paths::path_is_within(&canon, canonical_root) {
            return Err("invalid_sub_repo");
        }
        open_unix_directory(&canon).map_err(|_| "invalid_sub_repo")?
    } else {
        return Err("invalid_sub_repo");
    };
    // Require HEAD to exist as a regular non-symlink file so an empty `.git/`
    // directory cannot masquerade as a real Git worktree.
    let head = CStr::from_bytes_with_nul(b"HEAD\0").unwrap();
    match fstatat_mode_nofollow(git_dir_fd.as_raw_fd(), head) {
        Ok(m) if m == libc::S_IFREG => {}
        Ok(_) => return Err("invalid_sub_repo"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err("not_a_git_repository"),
        Err(_) => return Err("invalid_sub_repo"),
    }
    let commondir = CStr::from_bytes_with_nul(b"commondir\0").unwrap();
    if fstatat_mode_nofollow(git_dir_fd.as_raw_fd(), commondir).ok() == Some(libc::S_IFLNK) {
        return Err("invalid_sub_repo");
    }
    let alt = CStr::from_bytes_with_nul(b"objects/info/alternates\0").unwrap();
    if fstatat_mode_nofollow(git_dir_fd.as_raw_fd(), alt).is_ok() {
        return Err("invalid_sub_repo");
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_regular_file_from_pinned_dir_unix(
    base_fd: std::os::fd::RawFd,
    base_path: &Path,
    rel_path: &Path,
    before_leaf: impl FnOnce(),
) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, PathBuf};

    if !base_path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "base_path must be absolute",
        ));
    }
    let mut parts = Vec::new();
    for component in rel_path.components() {
        match component {
            Component::Normal(name) => parts.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid rel_path",
                ))
            }
        }
    }
    let Some((leaf, dirs)) = parts.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty rel_path",
        ));
    };
    let mut owned_parent: Option<OwnedFd> = None;
    let mut parent_path = PathBuf::from(base_path);
    for dir in dirs {
        owned_parent = Some(openat_dir_component_nofollow(
            owned_parent.as_ref().map_or(base_fd, AsRawFd::as_raw_fd),
            dir,
        )?);
        parent_path.push(dir);
    }
    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "leaf contains NUL"))?;
    before_leaf();
    let parent_raw = owned_parent.as_ref().map_or(base_fd, AsRawFd::as_raw_fd);
    let fd = unsafe {
        libc::openat(
            parent_raw,
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound
            && !unix_parent_still_current(&parent_path, parent_raw)
        {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        return Err(err);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata_is_link_like(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not an ordinary regular file",
        ));
    }
    if !unix_parent_still_current(&parent_path, parent_raw) {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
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
