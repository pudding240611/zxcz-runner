//! Central Unix platform directory policy shared by `zxcz` and
//! `zxcz-runner`.
//!
//! Both binaries agree on where per-user configuration, credentials, runner
//! state, and logs live on Unix (Linux and macOS):
//!
//! - Configuration and credentials: `$XDG_CONFIG_HOME/zxcz-runner`, else
//!   `/etc/zxcz-runner` for effective-root, else `$HOME/.zxcz-runner`.
//! - Runner state and logs: `$XDG_STATE_HOME/zxcz-runner`, else
//!   `$HOME/.local/state/zxcz-runner`, else `$TMPDIR/zxcz-runner`.
//!
//! Configuration lookup never falls back to the current working directory; when
//! no usable per-user directory exists the caller gets a `Result` error.

use std::path::{Path, PathBuf};

/// Canonical Runner configuration filename.
pub const RUNNER_CONFIG_FILE: &str = "runner.toml";
/// Canonical directory name for Runner project registries.
pub const PROJECT_REGISTRY_DIR_NAME: &str = "project-registry";

fn path_entry_exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("failed to inspect {}: {error}", path.display())),
    }
}

/// Return the canonical Runner config when it exists in this directory.
pub fn existing_runner_config_path(dir: &Path) -> Result<Option<PathBuf>, String> {
    let runner = dir.join(RUNNER_CONFIG_FILE);
    Ok(path_entry_exists(&runner)?.then_some(runner))
}

/// Resolve the canonical Runner config path for one authoritative directory.
pub fn resolve_runner_config_path(dir: &Path) -> Result<PathBuf, String> {
    Ok(dir.join(RUNNER_CONFIG_FILE))
}

/// Select the canonical Runner project registry beneath `base`.
pub fn select_project_registry_dir(base: &Path) -> Result<PathBuf, String> {
    Ok(base.join(PROJECT_REGISTRY_DIR_NAME))
}
/// Per-user home directory (`HOME`).
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.as_os_str().is_empty())
        .map(PathBuf::from)
}

/// Effective-root detection on Unix.
pub fn is_effective_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(effective) = parts.next() {
                    return effective == "0";
                }
            }
        }
    }
    std::env::var("USER").is_ok_and(|u| u == "root")
}

/// Base directory for per-user zxcz-runner configuration and credentials
/// (client profiles, `runner.toml`, Runner project registry, token files).
///
/// - Unix (root): `/etc/zxcz-runner`
/// - Unix (user): `$XDG_CONFIG_HOME/zxcz-runner`, else `$HOME/.zxcz-runner`.
///   When `HOME` is also missing the caller gets an error (never `.`).
pub fn default_client_config_base_dir() -> Result<PathBuf, String> {
    // An explicit XDG_CONFIG_HOME wins even for root, matching the historical
    // CLI behavior (see `omitted_scope_hosted_status_keeps_xdg_profile_paths_for_root`).
    if let Some(config_home) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(config_home).join("zxcz-runner"));
    }
    if is_effective_root() {
        return Ok(PathBuf::from("/etc/zxcz-runner"));
    }
    let home = home_dir().ok_or_else(|| {
        "cannot determine user home: set HOME to derive the zxcz-runner config directory"
            .to_string()
    })?;
    Ok(home.join(".zxcz-runner"))
}

/// Base directory for per-user zxcz-runner state: hosted Runner state
/// (`runner.toml`), Runner logs, checkpoints and recovery data.
///
/// - Unix: `$XDG_STATE_HOME/zxcz-runner`, else `$HOME/.local/state/zxcz-runner`,
///   else `$TMPDIR/zxcz-runner` (existing behavior preserved).
pub fn default_client_state_base_dir() -> Result<PathBuf, String> {
    if let Some(state_home) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(state_home).join("zxcz-runner"));
    }
    if let Some(home) = home_dir() {
        return Ok(home.join(".local/state/zxcz-runner"));
    }
    // Existing Unix behavior: a volatile temp location is better than a
    // relative path for state that can be regenerated.
    Ok(std::env::temp_dir().join("zxcz-runner"))
}

/// The per-user home as an absolute path, for deriving systemd user service
/// paths. Mirrors the historical `current_user_home` contract.
pub fn user_home() -> Result<PathBuf, String> {
    let home =
        home_dir().ok_or_else(|| "HOME is required to derive user service paths".to_string())?;
    if !home.is_absolute() {
        return Err("HOME must be an absolute path to derive user service paths".to_string());
    }
    Ok(home)
}

/// The per-user config root (`~/.config` equivalent), absolute.
pub fn user_config_home() -> Result<PathBuf, String> {
    if let Some(config_home) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let config_home = PathBuf::from(config_home);
        if !config_home.is_absolute() {
            return Err(
                "XDG_CONFIG_HOME must be an absolute path to derive user service paths".to_string(),
            );
        }
        return Ok(config_home);
    }
    Ok(user_home()?.join(".config"))
}

/// Compare two paths for equality (exact on Unix).
pub fn paths_equal(a: &Path, b: &Path) -> bool {
    a == b
}

/// True when `path` equals `root` or lives underneath it.
pub fn path_is_within(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

/// Detect an explicit parent component in the raw project path spelling.
pub fn project_path_has_parent_traversal(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
}

/// Validate the raw project path before any canonicalization or filesystem I/O.
pub fn validate_project_path_ingress(path: &Path) -> Result<(), String> {
    if project_path_has_parent_traversal(path) {
        return Err("project path must not contain parent traversal".to_string());
    }
    Ok(())
}

/// System directories that must never become project roots through the broad
/// `allow_cwd_anywhere` relaxation. An explicit allowed root still authorizes
/// these paths intentionally.
const DANGEROUS_PROJECT_ROOTS: &[&str] = &[
    "/",
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/var",
    #[cfg(target_os = "macos")]
    "/private/etc",
    #[cfg(target_os = "macos")]
    "/private/var",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
];

/// Retained for caller compatibility; always `true` on Unix.
pub fn project_path_probe_allowed(candidate: &Path, target: Option<&Path>) -> bool {
    let _ = (candidate, target);
    true
}

pub fn canonicalize_project_candidate(candidate: &Path, target: &Path) -> Option<PathBuf> {
    if !project_path_probe_allowed(candidate, Some(target)) {
        return None;
    }
    candidate.canonicalize().ok()
}

/// Canonicalize the `allowed_roots` entries that can currently provide path
/// authority.
///
/// `allowed_roots` is an OR-set of independent authority candidates. A stale,
/// unmounted, unreadable, non-directory, or otherwise unresolvable candidate
/// cannot authorize anything, but it must not poison another usable root.
/// Callers still apply the authoritative path policy after this projection;
/// an empty result therefore remains fail-closed unless that policy explicitly
/// permits the target through `allow_cwd_anywhere`.
pub fn canonicalize_usable_allowed_roots(roots: &[PathBuf], target: &Path) -> Vec<PathBuf> {
    roots
        .iter()
        .filter_map(|root| canonicalize_project_candidate(root, target))
        .filter(|root| root.is_dir())
        .collect()
}

/// Authoritative pure path-policy check for Runner project registration.
///
/// `canonical_path` and `canonical_allowed_roots` must already be canonicalized
/// by the caller.
pub fn validate_project_path_policy(
    canonical_path: &Path,
    canonical_allowed_roots: &[PathBuf],
    allow_cwd_anywhere: bool,
) -> Result<(), String> {
    let path_str = canonical_path.to_string_lossy();

    if canonical_allowed_roots
        .iter()
        .any(|root| path_is_within(canonical_path, root))
    {
        return Ok(());
    }

    if !allow_cwd_anywhere {
        return Err(format!(
            "path {} is outside allowed_roots and allow_cwd_anywhere is false",
            path_str
        ));
    }

    for dangerous in DANGEROUS_PROJECT_ROOTS {
        let dangerous_root = Path::new(dangerous);
        let is_dangerous = if dangerous_root == Path::new("/") {
            paths_equal(canonical_path, dangerous_root)
        } else {
            path_is_within(canonical_path, dangerous_root)
        };
        if is_dangerous {
            return Err(format!(
                "path {} is under a dangerous system root; register it under an explicit allowed_roots entry if intended",
                path_str
            ));
        }
    }

    Ok(())
}

/// Stable filesystem-independent identity string for a path, used for project
/// id hashing and registry comparisons (raw Unix path bytes).
pub fn normalize_path_identity(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    String::from_utf8_lossy(path.as_os_str().as_bytes()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Single shared env-test lock for the whole crate: `lib.rs` tests and
    // `paths` tests both mutate process environment variables and must
    // serialize against each other.
    use crate::TEST_ENV_LOCK;

    static TEST_TEMP_ID: AtomicU64 = AtomicU64::new(1);

    fn test_temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "zxcz-runner-config-{label}-{}-{}",
            std::process::id(),
            TEST_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn runner_config_path_uses_only_canonical_name() {
        let dir = test_temp_dir("canonical-config");
        std::fs::write(dir.join("agent.toml"), "retired").unwrap();

        assert_eq!(
            resolve_runner_config_path(&dir).unwrap(),
            dir.join(RUNNER_CONFIG_FILE)
        );
        assert_eq!(existing_runner_config_path(&dir).unwrap(), None);

        let current = dir.join(RUNNER_CONFIG_FILE);
        std::fs::write(&current, "current").unwrap();
        assert_eq!(existing_runner_config_path(&dir).unwrap(), Some(current));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn project_registry_selection_uses_only_canonical_layout() {
        let temp = test_temp_dir("canonical-registry");
        std::fs::create_dir(temp.join("projects.d")).unwrap();
        assert_eq!(
            select_project_registry_dir(&temp).unwrap(),
            temp.join(PROJECT_REGISTRY_DIR_NAME)
        );
        std::fs::remove_dir_all(temp).unwrap();
    }
    /// RAII restore for environment variables: restores the previous value
    /// (or removes the variable) on drop, even if the test panics.
    struct EnvVarRestore {
        name: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarRestore {
        fn set(name: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(name);
            std::env::set_var(name, value);
            EnvVarRestore { name, previous }
        }

        fn remove(name: &'static str) -> Self {
            let previous = std::env::var_os(name);
            std::env::remove_var(name);
            EnvVarRestore { name, previous }
        }
    }

    impl Drop for EnvVarRestore {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }

    #[test]
    fn home_dir_prefers_home_on_unix() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::set("HOME", "/home/alice");
        let _u = EnvVarRestore::remove("USERPROFILE");
        assert_eq!(home_dir(), Some(PathBuf::from("/home/alice")));

        let _h2 = EnvVarRestore::set("HOME", "/home/bob");
        let _u2 = EnvVarRestore::set("USERPROFILE", "D:\\Users\\alice");
        assert_eq!(home_dir(), Some(PathBuf::from("/home/bob")));
    }

    #[test]
    fn home_dir_ignores_userprofile_when_home_is_absent() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::remove("HOME");
        let _u = EnvVarRestore::set("USERPROFILE", "C:\\Users\\alice");
        assert_eq!(home_dir(), None);
    }

    #[test]
    fn config_base_never_falls_back_to_current_directory() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::remove("HOME");
        let _u = EnvVarRestore::remove("USERPROFILE");
        let _a = EnvVarRestore::remove("APPDATA");
        let _x = EnvVarRestore::remove("XDG_CONFIG_HOME");
        // On Unix, effective root intentionally uses the system config scope
        // even without HOME; non-root must still fail closed rather than use CWD.
        if is_effective_root() {
            assert_eq!(
                default_client_config_base_dir().unwrap(),
                PathBuf::from("/etc/zxcz-runner")
            );
        } else {
            assert!(default_client_config_base_dir().is_err());
        }
    }

    #[test]
    fn config_base_honors_xdg_on_unix() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::set("HOME", "/home/alice");
        let _x = EnvVarRestore::set("XDG_CONFIG_HOME", "/tmp/cfg");
        assert_eq!(
            default_client_config_base_dir().unwrap(),
            PathBuf::from("/tmp/cfg/zxcz-runner")
        );
        let _x2 = EnvVarRestore::remove("XDG_CONFIG_HOME");
        if is_effective_root() {
            assert_eq!(
                default_client_config_base_dir().unwrap(),
                PathBuf::from("/etc/zxcz-runner")
            );
        } else {
            assert_eq!(
                default_client_config_base_dir().unwrap(),
                PathBuf::from("/home/alice/.zxcz-runner")
            );
        }
    }

    #[test]
    fn state_base_honors_xdg_on_unix() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::set("HOME", "/home/alice");
        let _x = EnvVarRestore::set("XDG_STATE_HOME", "/tmp/state");
        assert_eq!(
            default_client_state_base_dir().unwrap(),
            PathBuf::from("/tmp/state/zxcz-runner")
        );
        let _x2 = EnvVarRestore::remove("XDG_STATE_HOME");
        assert_eq!(
            default_client_state_base_dir().unwrap(),
            PathBuf::from("/home/alice/.local/state/zxcz-runner")
        );
    }

    #[test]
    fn raw_project_ingress_rejects_parent_traversal_before_canonicalization() {
        for rejected in ["repo/../other", "../repo"] {
            let error = validate_project_path_ingress(Path::new(rejected)).unwrap_err();
            assert!(error.contains("parent traversal"), "{rejected}: {error}");
        }
        validate_project_path_ingress(Path::new("repo/.../child"))
            .expect("three dots are an ordinary path component");
    }

    #[test]
    fn project_path_policy_keeps_dangerous_roots_fail_closed_under_cwd_anywhere() {
        let error = validate_project_path_policy(Path::new("/etc"), &[], true).unwrap_err();
        assert!(error.contains("dangerous system root"), "{error}");

        validate_project_path_policy(Path::new("/tmp/zxcz-project"), &[], true)
            .expect("ordinary paths remain allowed by allow_cwd_anywhere");

        validate_project_path_policy(Path::new("/etc"), &[PathBuf::from("/etc")], true)
            .expect("an explicit allowed root must intentionally authorize /etc");
    }

    #[test]
    fn state_base_falls_back_to_temp_only_when_no_home_anywhere() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _h = EnvVarRestore::remove("HOME");
        let _x = EnvVarRestore::remove("XDG_STATE_HOME");
        let base = default_client_state_base_dir().unwrap();
        assert!(base.is_absolute(), "state fallback must stay absolute");
        assert_eq!(base, std::env::temp_dir().join("zxcz-runner"));
    }

    #[test]
    fn user_config_home_uses_home_when_xdg_is_absent() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _x = EnvVarRestore::remove("XDG_CONFIG_HOME");
        let _h = EnvVarRestore::set("HOME", "/c/Users/alice");
        assert_eq!(
            user_config_home().unwrap(),
            PathBuf::from("/c/Users/alice/.config")
        );
    }

    #[test]
    fn path_identity_is_case_sensitive_on_unix() {
        assert_eq!(
            normalize_path_identity(Path::new("/home/alice/proj")),
            "/home/alice/proj"
        );
        assert!(paths_equal(
            Path::new("/home/alice/proj"),
            Path::new("/home/alice/proj")
        ));
        assert!(!paths_equal(
            Path::new("/home/alice/proj"),
            Path::new("/HOME/ALICE/PROJ")
        ));
    }
}
