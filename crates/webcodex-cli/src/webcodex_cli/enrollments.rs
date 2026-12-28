//! Per-device enrollment storage: one directory per (server, user).
//!
//! A device logs into a server once, storing its local descriptor and tokens:
//!
//! ```text
//! ~/.config/webcodex/
//!   https_api.example.com/
//!     alice/
//!       server.toml               canonical server_url, username, device, time
//!       runner.toml               the Runner token lives here, inline
//!       webcodex-user-token
//!       project-registry/
//! ```
//!
//! Server identity is the *canonical URL*, not the directory name. Every
//! identity comparison goes through [`canonical_server_url`].

#[cfg(test)]
use std::path::Component;
use std::path::{Path, PathBuf};

use webcodex_runner_config::paths;

/// Directory-name prefix reserved for in-progress and salvaged state.
pub(crate) const INTERNAL_DIR_PREFIX: &str = ".";

/// Where device enrollments live when no explicit directory is given.
pub(crate) fn default_base_dir() -> Result<PathBuf, String> {
    paths::default_client_config_base_dir()
}

/// A server URL reduced to the exact identity WebCodex uses for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanonicalServerUrl {
    /// Canonical text form used for identity comparisons.
    pub(crate) url: String,
    /// Filesystem-safe directory name. Lossy — never compare with this.
    pub(crate) slug: String,
}

/// Parse a server URL into its canonical identity.
pub(crate) fn canonical_server_url(raw: &str) -> Result<CanonicalServerUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("server URL cannot be empty".to_string());
    }
    let parsed =
        url::Url::parse(trimmed).map_err(|_| format!("not a valid server URL: {trimmed}"))?;

    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(format!("server URL must use http or https, got {scheme}"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("server URL must not contain a username or password".to_string());
    }
    if parsed.query().is_some() {
        return Err("server URL must not contain a query string".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("server URL must not contain a fragment".to_string());
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(format!(
            "server URL must point at the server root, got path {}",
            parsed.path()
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| format!("server URL has no host: {trimmed}"))?
        .trim_end_matches('.')
        .to_lowercase();
    if host.is_empty() {
        return Err(format!("server URL has no host: {trimmed}"));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = parsed.port().filter(|port| *port != default_port);

    let url = match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };

    let host_slug = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .replace(':', "-");
    let slug = match port {
        Some(port) => format!("{scheme}_{host_slug}_{port}"),
        None => format!("{scheme}_{host_slug}"),
    };

    Ok(CanonicalServerUrl { url, slug })
}

/// Verify one already-resolved path component and create it if it is missing.
#[cfg(test)]
fn ensure_component(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(format!(
            "{} is a symlink; refusing to store credentials through it",
            path.display()
        )),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "{} is not a directory; refusing to store credentials there",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path)
                .map_err(|error| format!("failed to create {}: {error}", path.display()))?;
            let meta = std::fs::symlink_metadata(path)
                .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
            if meta.is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "{} was replaced while it was being created",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(error) => Err(format!("failed to inspect {}: {error}", path.display())),
    }
}

/// Walk `path` component by component, requiring every existing part to be a
/// real directory and creating the missing tail one level at a time.
#[cfg(test)]
pub(crate) fn ensure_real_directory_tree(path: &Path) -> Result<PathBuf, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|error| format!("failed to read the working directory: {error}"))?;
        let cwd = cwd
            .canonicalize()
            .map_err(|error| format!("failed to resolve the working directory: {error}"))?;
        cwd.join(path)
    };

    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return Err(format!(
                        "{} climbs above the filesystem root",
                        absolute.display()
                    ));
                }
            }
            Component::Normal(name) => {
                resolved.push(name);
                ensure_component(&resolved)?;
            }
        }
    }

    let canonical = resolved
        .canonicalize()
        .map_err(|error| format!("failed to resolve {}: {error}", resolved.display()))?;
    if canonical != resolved {
        return Err(format!(
            "{} resolves to {}; refusing to store credentials there",
            resolved.display(),
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Resolve the directory that holds every user for one server, creating it if
/// needed, and refuse anything that could place it outside `base`.
#[cfg(test)]
pub(crate) fn resolve_enrollment_parent(
    base: &Path,
    canonical: &CanonicalServerUrl,
) -> Result<PathBuf, String> {
    let canonical_base = ensure_real_directory_tree(base)?;

    let server_dir = canonical_base.join(&canonical.slug);
    match std::fs::symlink_metadata(&server_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "{} is not a directory; refusing to store credentials there",
                server_dir.display()
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&server_dir)
                .map_err(|error| format!("failed to create {}: {error}", server_dir.display()))?;
        }
        Err(error) => {
            return Err(format!(
                "failed to inspect {}: {error}",
                server_dir.display()
            ));
        }
    }

    let resolved = server_dir
        .canonicalize()
        .map_err(|error| format!("failed to resolve {}: {error}", server_dir.display()))?;
    if resolved.parent() != Some(canonical_base.as_path()) {
        return Err(format!(
            "{} does not live directly under {}",
            resolved.display(),
            canonical_base.display()
        ));
    }
    Ok(resolved)
}

/// Validate a username for use as a directory component.
pub(crate) fn user_slug(username: &str) -> Result<String, String> {
    let trimmed = username.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(INTERNAL_DIR_PREFIX)
        || trimmed.len() > 80
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "username '{username}' cannot be used as a local directory name"
        ));
    }
    Ok(trimmed.to_lowercase())
}

/// Paths for one (server, user) enrollment on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrollmentPaths {
    pub(crate) dir: PathBuf,
    pub(crate) descriptor: PathBuf,
    pub(crate) runner_config: PathBuf,
    pub(crate) project_registry_dir: PathBuf,
    pub(crate) user_token: PathBuf,
}

impl EnrollmentPaths {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            descriptor: dir.join("server.toml"),
            runner_config: dir.join(webcodex_runner_config::paths::RUNNER_CONFIG_FILE),
            project_registry_dir: dir
                .join(webcodex_runner_config::paths::PROJECT_REGISTRY_DIR_NAME),
            user_token: dir.join("webcodex-user-token"),
            dir,
        }
    }

    #[cfg(test)]
    pub(crate) fn resolve(base: &Path, server_url: &str, username: &str) -> Result<Self, String> {
        let server = canonical_server_url(server_url)?;
        let user = user_slug(username)?;
        Ok(Self::new(base.join(server.slug).join(user)))
    }
}

/// An enrollment as recorded on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Enrollment {
    pub(crate) server_url: String,
    pub(crate) username: String,
    pub(crate) device: String,
    pub(crate) logged_in_at: Option<String>,
    pub(crate) paths: EnrollmentPaths,
}

#[cfg(test)]
pub(crate) fn descriptor_toml(
    server_url: &str,
    username: &str,
    device: &str,
    logged_in_at: &str,
) -> String {
    format!(
        "# Written by `webcodex login`. The directory name is only an index;\n\
         # this file is the authoritative record of the enrollment.\n\
         server_url = {}\n\
         username = {}\n\
         device = {}\n\
         logged_in_at = {}\n",
        toml_string(server_url),
        toml_string(username),
        toml_string(device),
        toml_string(logged_in_at),
    )
}

#[cfg(test)]
fn toml_string(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn descriptor_field(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(key)?;
        let rest = rest.trim_start().strip_prefix('=')?.trim();
        let rest = rest.strip_prefix('"')?;
        let rest = rest.strip_suffix('"')?;
        Some(rest.replace("\\\"", "\"").replace("\\\\", "\\"))
    })
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

fn is_internal_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_none_or(|name| name.starts_with(INTERNAL_DIR_PREFIX))
}

fn read_enrollment(dir: PathBuf) -> Option<Enrollment> {
    if !is_real_dir(&dir) {
        return None;
    }
    let mut paths = EnrollmentPaths::new(dir);
    paths.project_registry_dir =
        match webcodex_runner_config::paths::select_project_registry_dir(&paths.dir) {
            Ok(path) => path,
            Err(error) => {
                eprintln!(
                    "warning: refusing ambiguous enrollment layout {}: {error}",
                    paths.dir.display()
                );
                return None;
            }
        };
    if !is_regular_file(&paths.descriptor) {
        return None;
    }
    let content = std::fs::read_to_string(&paths.descriptor).ok()?;
    let server_url = descriptor_field(&content, "server_url")?;
    let username = descriptor_field(&content, "username")?;
    let canonical = canonical_server_url(&server_url).ok()?;
    let user = user_slug(&username).ok()?;

    let user_dir_name = paths.dir.file_name()?.to_str()?;
    let server_dir_name = paths.dir.parent()?.file_name()?.to_str()?;
    if canonical.slug != server_dir_name || user != user_dir_name {
        return None;
    }

    Some(Enrollment {
        server_url: canonical.url,
        username,
        device: descriptor_field(&content, "device").unwrap_or_default(),
        logged_in_at: descriptor_field(&content, "logged_in_at"),
        paths,
    })
}

fn real_subdirs(parent: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| !is_internal_name(&entry.file_name()))
        .map(|entry| entry.path())
        .filter(|path| is_real_dir(path))
        .collect();
    dirs.sort();
    dirs
}

/// Every enrollment recorded under `base`, sorted by server then user.
pub(crate) fn list_enrollments(base: &Path) -> Vec<Enrollment> {
    let mut found = Vec::new();
    for server_dir in real_subdirs(base) {
        for user_dir in real_subdirs(&server_dir) {
            if let Some(enrollment) = read_enrollment(user_dir) {
                found.push(enrollment);
            }
        }
    }
    found
}

/// Enrollments for one server, matched on canonical URL.
pub(crate) fn enrollments_for_server(base: &Path, server_url: &str) -> Vec<Enrollment> {
    let Ok(wanted) = canonical_server_url(server_url) else {
        return Vec::new();
    };
    list_enrollments(base)
        .into_iter()
        .filter(|enrollment| enrollment.server_url == wanted.url)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(raw: &str) -> String {
        canonical_server_url(raw).unwrap().url
    }

    #[test]
    fn scheme_is_part_of_server_identity() {
        assert_ne!(
            canon("http://api.example.com"),
            canon("https://api.example.com")
        );
        assert_eq!(
            canonical_server_url("http://api.example.com").unwrap().slug,
            "http_api.example.com"
        );
        assert_eq!(
            canonical_server_url("https://api.example.com")
                .unwrap()
                .slug,
            "https_api.example.com"
        );
    }

    #[test]
    fn default_ports_normalize_and_other_ports_stay_distinct() {
        assert_eq!(
            canon("https://api.example.com:443"),
            canon("https://api.example.com")
        );
        assert_eq!(
            canon("http://api.example.com:80"),
            canon("http://api.example.com")
        );
        assert_ne!(
            canon("https://api.example.com:8443"),
            canon("https://api.example.com")
        );
        assert_ne!(
            canon("https://api.example.com:8443"),
            canon("https://api.example.com:9443")
        );
        assert_eq!(
            canonical_server_url("https://api.example.com:8443")
                .unwrap()
                .slug,
            "https_api.example.com_8443"
        );
        assert_ne!(
            canon("http://api.example.com:443"),
            canon("https://api.example.com")
        );
    }

    #[test]
    fn host_spelling_variants_are_the_same_server() {
        let expected = canon("https://api.example.com");
        for variant in [
            "https://api.example.com/",
            "https://API.Example.COM",
            "https://api.example.com.",
            "  https://api.example.com  ",
            "https://api.example.com:443/",
        ] {
            assert_eq!(canon(variant), expected, "{variant}");
        }
    }

    #[test]
    fn urls_with_meaning_we_would_have_to_drop_are_rejected() {
        for raw in [
            "https://api.example.com/path-a",
            "https://api.example.com/path-b",
            "https://api.example.com/?a=b",
            "https://api.example.com/#frag",
            "https://user@api.example.com",
            "https://user:pw@api.example.com",
            "ftp://api.example.com",
            "file:///tmp",
            "not a url",
            "",
        ] {
            assert!(
                canonical_server_url(raw).is_err(),
                "should have been rejected: {raw:?}"
            );
        }
    }

    #[test]
    fn ipv6_literals_stay_path_safe_and_keep_their_identity() {
        let canonical = canonical_server_url("http://[::1]:8443").unwrap();
        assert_eq!(canonical.url, "http://[::1]:8443");
        assert!(!canonical.slug.contains(':'), "{}", canonical.slug);
        assert!(!canonical.slug.contains('['), "{}", canonical.slug);
        assert_eq!(canonical.slug, "http_--1_8443");
        assert_ne!(canon("http://[::1]:8443"), canon("https://[::1]:8443"));
    }

    #[test]
    fn user_slug_rejects_path_escapes_and_the_reserved_prefix() {
        assert_eq!(user_slug("Alice").unwrap(), "alice");
        for bad in [
            "",
            "..",
            ".",
            "a/b",
            "../../etc",
            ".staging-x",
            ".backup",
            "a b",
        ] {
            assert!(
                user_slug(bad).is_err(),
                "should have been rejected: {bad:?}"
            );
        }
    }

    fn seed(base: &Path, server: &str, user: &str) -> EnrollmentPaths {
        let paths = EnrollmentPaths::resolve(base, server, user).unwrap();
        std::fs::create_dir_all(&paths.dir).unwrap();
        let canonical = canonical_server_url(server).unwrap();
        std::fs::write(
            &paths.descriptor,
            descriptor_toml(&canonical.url, user, "laptop", "t"),
        )
        .unwrap();
        paths
    }

    #[test]
    fn http_and_https_are_separate_enrollments() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        seed(base, "http://api.example.com", "alice");
        seed(base, "https://api.example.com", "alice");
        assert_eq!(list_enrollments(base).len(), 2);

        let secure = enrollments_for_server(base, "https://api.example.com");
        assert_eq!(secure.len(), 1);
        assert_eq!(secure[0].server_url, "https://api.example.com");

        let plain = enrollments_for_server(base, "http://api.example.com");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].server_url, "http://api.example.com");
    }

    #[test]
    fn enrollment_listing_ignores_retired_registry_layout() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = seed(temp.path(), "https://api.example.com", "alice");
        std::fs::create_dir_all(paths.dir.join("projects.d")).unwrap();

        let listed = list_enrollments(temp.path());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].server_url, "https://api.example.com");
    }

    #[test]
    fn lookup_matches_canonical_url_not_the_lossy_slug() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        seed(base, "https://api.example.com", "alice");
        seed(base, "https://api.example.com:8443", "alice");

        for variant in [
            "https://api.example.com/",
            "https://API.EXAMPLE.COM",
            "https://api.example.com:443",
        ] {
            let hits = enrollments_for_server(base, variant);
            assert_eq!(hits.len(), 1, "{variant}: {hits:?}");
            assert_eq!(hits[0].server_url, "https://api.example.com");
        }

        let ported = enrollments_for_server(base, "https://api.example.com:8443");
        assert_eq!(ported.len(), 1);
        assert_eq!(ported[0].server_url, "https://api.example.com:8443");
    }

    #[test]
    fn one_server_can_hold_several_users() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        seed(base, "https://api.example.com", "alice");
        seed(base, "https://api.example.com", "bob");
        let hits = enrollments_for_server(base, "https://api.example.com");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].username, "alice");
        assert_eq!(hits[1].username, "bob");
    }

    #[test]
    fn internal_directories_are_never_listed_as_enrollments() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let real = seed(base, "https://api.example.com", "alice");
        let server_dir = real.dir.parent().unwrap().to_path_buf();

        for name in [
            ".staging-abc123",
            ".backup-abc123",
            ".recovery-alice-abc123",
        ] {
            let dir = server_dir.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("server.toml"),
                descriptor_toml("https://api.example.com", "alice", "laptop", "t"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(base.join(".staging-server")).unwrap();

        let listed = list_enrollments(base);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].paths.dir, real.dir);
        assert_eq!(
            enrollments_for_server(base, "https://api.example.com").len(),
            1
        );
    }

    #[test]
    fn malformed_descriptors_are_ignored() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let server_dir = base.join("https_api.example.com");

        for (user, body) in [
            ("no-username", "server_url = \"https://api.example.com\"\n"),
            ("no-server", "username = \"alice\"\n"),
            ("empty", ""),
            ("garbage", "}}}not toml{{{\n"),
            (
                "bad-server",
                "server_url = \"ftp://api.example.com\"\nusername = \"alice\"\n",
            ),
            (
                "bad-user",
                "server_url = \"https://api.example.com\"\nusername = \"../escape\"\n",
            ),
        ] {
            let dir = server_dir.join(user);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("server.toml"), body).unwrap();
        }
        std::fs::create_dir_all(server_dir.join("no-descriptor")).unwrap();

        assert!(
            list_enrollments(base).is_empty(),
            "{:?}",
            list_enrollments(base)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directories_and_descriptors_are_ignored() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = &temp.path().join("config");
        std::fs::create_dir_all(base).unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(outside.join("alice")).unwrap();
        std::fs::write(
            outside.join("alice/server.toml"),
            descriptor_toml("https://api.example.com", "alice", "laptop", "t"),
        )
        .unwrap();

        std::os::unix::fs::symlink(&outside, base.join("https_evil.example.com")).unwrap();

        let server_dir = base.join("https_api.example.com");
        std::fs::create_dir_all(&server_dir).unwrap();
        std::os::unix::fs::symlink(outside.join("alice"), server_dir.join("alice")).unwrap();

        let linked_descriptor = server_dir.join("bob");
        std::fs::create_dir_all(&linked_descriptor).unwrap();
        std::os::unix::fs::symlink(
            outside.join("alice/server.toml"),
            linked_descriptor.join("server.toml"),
        )
        .unwrap();

        assert!(
            list_enrollments(base).is_empty(),
            "{:?}",
            list_enrollments(base)
        );
    }

    #[test]
    fn descriptor_fields_cannot_redirect_the_enrollment_path() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let paths = EnrollmentPaths::resolve(base, "https://api.example.com", "alice").unwrap();
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(
            &paths.descriptor,
            descriptor_toml("https://other.example.com", "mallory", "laptop", "t"),
        )
        .unwrap();

        assert!(list_enrollments(base).is_empty());
    }

    #[test]
    fn descriptor_server_identity_must_match_server_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let paths = EnrollmentPaths::resolve(base, "https://api.example.com", "alice").unwrap();
        std::fs::create_dir_all(&paths.dir).unwrap();

        for server in [
            "https://other.example.com",
            "http://api.example.com",
            "https://api.example.com:8443",
        ] {
            std::fs::write(
                &paths.descriptor,
                descriptor_toml(server, "alice", "d", "t"),
            )
            .unwrap();
            assert!(
                list_enrollments(base).is_empty(),
                "{server} should not have been listed under {}",
                paths.dir.display()
            );
        }

        std::fs::write(
            &paths.descriptor,
            descriptor_toml("https://api.example.com", "alice", "d", "t"),
        )
        .unwrap();
        assert_eq!(list_enrollments(base).len(), 1);
    }

    #[test]
    fn descriptor_username_must_match_user_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let paths = EnrollmentPaths::resolve(base, "https://api.example.com", "alice").unwrap();
        std::fs::create_dir_all(&paths.dir).unwrap();

        for username in ["mallory", "alice2", "alic"] {
            std::fs::write(
                &paths.descriptor,
                descriptor_toml("https://api.example.com", username, "d", "t"),
            )
            .unwrap();
            assert!(
                list_enrollments(base).is_empty(),
                "{username} should not have been listed under {}",
                paths.dir.display()
            );
        }

        std::fs::write(
            &paths.descriptor,
            descriptor_toml("https://api.example.com", "Alice", "d", "t"),
        )
        .unwrap();
        let listed = list_enrollments(base);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].username, "Alice");
    }

    #[test]
    fn mismatched_descriptor_is_not_listed_or_selected_by_logout() {
        let temp = tempfile::TempDir::new().unwrap();
        let base = temp.path();
        let dir = base.join("https_api.example.com").join("alice");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("server.toml"),
            descriptor_toml("https://other.example.com", "mallory", "laptop", "t"),
        )
        .unwrap();

        assert!(list_enrollments(base).is_empty());
        for server in ["https://api.example.com", "https://other.example.com"] {
            assert!(
                enrollments_for_server(base, server).is_empty(),
                "{server} selected a mismatched descriptor"
            );
        }
        assert!(dir.exists());
    }
}
