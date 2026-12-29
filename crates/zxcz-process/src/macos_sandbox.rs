//! Tier 2 native macOS Seatbelt (`sandbox-exec`) isolation for Darwin/Xcode
//! workloads.
//!
//! Compiles on all Unix targets (including Linux) so SBPL policy generation,
//! `-D` parameter binding, and ancestor-directory metadata traversal rules can
//! be unit-tested cross-platform without requiring a macOS host.
//!
//! Design:
//! - Parameterized SBPL (`-D KEY=VALUE`, inspired by `openai/codex`, Apache-2.0)
//!   so untrusted/arbitrary workspace paths are never interpolated into SBPL source.
//! - Ancestor directory metadata traversal (`collect_parent_dirs`, inspired by
//!   `nolabs-ai/nono`, Apache-2.0) so `stat()`/`lstat()` traversal along parent
//!   directories of the project root succeeds without granting read access to
//!   unrelated sibling directories.
//! - Denies writes outside authorized writable roots (project root + temp dirs)
//!   and denies reads of sensitive credential directories (`~/.ssh`, `~/.aws`,
//!   `~/.gnupg`, `~/.kube`, `~/.config/gcloud`, `~/.docker`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Default sensitive subdirectories under `$HOME` blocked from reads in Tier 2
/// macOS Seatbelt sandboxes.
pub const DEFAULT_MACOS_DENIED_HOME_SUBDIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gcloud",
    ".docker",
];

/// Configuration for a Tier 2 macOS Seatbelt sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsSeatbeltConfig {
    /// Absolute directories where file writes/creates/deletes are permitted
    /// (typically the authorized project root and `/tmp` / `$TMPDIR`).
    pub writable_roots: Vec<PathBuf>,
    /// Absolute directories/files explicitly blocked from file reads
    /// (e.g., `~/.ssh`, `~/.aws`).
    pub denied_read_paths: Vec<PathBuf>,
    /// Whether outbound network access is allowed (default `true` for builds/tools).
    pub allow_network: bool,
}

/// Return `true` if `candidate` is safely confined inside a recognized system
/// temporary root (`/tmp`, `/private/tmp`, `/var/folders`, `/private/var/folders`)
/// or inside `project_root`, preventing a broad `TMPDIR` (such as `/` or `$HOME`)
/// from widening Seatbelt write grants.
fn is_safe_seatbelt_tmpdir(candidate: &Path, project_root: &Path) -> bool {
    if !candidate.is_absolute() {
        return false;
    }
    let resolved = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    let resolved_project =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());

    let allowed_bases: [&Path; 5] = [
        Path::new("/tmp"),
        Path::new("/private/tmp"),
        Path::new("/var/folders"),
        Path::new("/private/var/folders"),
        resolved_project.as_path(),
    ];
    allowed_bases
        .iter()
        .any(|base| resolved == *base || resolved.starts_with(base))
}

impl MacOsSeatbeltConfig {
    /// Build a default Tier 2 Seatbelt configuration for one project root and
    /// optional user home directory (used to populate sensitive read-deny paths).
    pub fn for_project(project_root: PathBuf, home_dir: Option<&Path>) -> Self {
        let env_tmpdir = std::env::var("TMPDIR").ok();
        Self::for_project_with_tmpdir(project_root, home_dir, env_tmpdir.as_deref())
    }

    pub(crate) fn for_project_with_tmpdir(
        project_root: PathBuf,
        home_dir: Option<&Path>,
        tmpdir: Option<&str>,
    ) -> Self {
        let mut writable_roots = vec![
            project_root.clone(),
            PathBuf::from("/tmp"),
            PathBuf::from("/private/tmp"),
        ];
        if let Some(raw_tmpdir) = tmpdir.map(str::trim).filter(|s| !s.is_empty()) {
            let candidate = PathBuf::from(raw_tmpdir);
            if is_safe_seatbelt_tmpdir(&candidate, &project_root) {
                writable_roots.push(candidate);
            }
        }
        let denied_read_paths = home_dir
            .map(|home| {
                DEFAULT_MACOS_DENIED_HOME_SUBDIRS
                    .iter()
                    .map(|rel| home.join(rel))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            writable_roots,
            denied_read_paths,
            allow_network: true,
        }
    }
}

/// Rendered, parameterized `sandbox-exec` policy and `-D` bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsSeatbeltInvocation {
    /// SBPL policy text referencing only `(param "...")` keys (no raw path interpolation).
    pub policy: String,
    /// Ordered `(key, value)` pairs passed as `-D key=value` to `/usr/bin/sandbox-exec`.
    pub params: Vec<(String, String)>,
}

impl MacOsSeatbeltInvocation {
    /// Build the exact argv prefix for `/usr/bin/sandbox-exec` (excluding the
    /// executable path itself and the wrapped child command).
    pub fn sandbox_exec_prefix_args(&self) -> Vec<String> {
        let mut args = Vec::with_capacity(2 + self.params.len() * 2);
        args.push("-p".to_string());
        args.push(self.policy.clone());
        for (key, value) in &self.params {
            args.push("-D".to_string());
            args.push(format!("{key}={value}"));
        }
        args
    }
}

/// Collect all deduplicated ancestor directories of `paths` (excluding `/` and
/// the paths themselves) in deterministic sorted order.
///
/// Seatbelt requires `(allow file-read-metadata (literal ...))` on each parent
/// directory along the path to an authorized project root so `realpath`/`getcwd`
/// and build tools can traverse to the workspace without exposing sibling entries.
pub fn collect_parent_dirs(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut ancestors = BTreeSet::new();
    for path in paths {
        let mut cursor = path.parent();
        while let Some(dir) = cursor {
            if dir.as_os_str().is_empty() || dir == Path::new("/") {
                break;
            }
            ancestors.insert(dir.to_path_buf());
            cursor = dir.parent();
        }
    }
    ancestors.into_iter().collect()
}

fn validate_seatbelt_path(label: &str, path: &Path) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let text = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if text.is_empty() || text.contains('\0') {
        return Err(format!("{label} must not be empty or contain NUL"));
    }
    let trimmed = if text.len() > 1 {
        text.trim_end_matches('/')
    } else {
        text
    };
    Ok(trimmed.to_string())
}

/// Expand a path into its normalized logical path, its canonicalized target (if
/// it currently exists on disk), and macOS `/private` firmlink aliases when
/// applicable, so symlinked or aliased paths cannot bypass Seatbelt rules.
fn expand_seatbelt_path_variants(label: &str, path: &Path) -> Result<Vec<String>, String> {
    let mut variants = BTreeSet::new();
    let logical = validate_seatbelt_path(label, path)?;
    variants.insert(logical.clone());
    if let Some(rest) = logical.strip_prefix("/var/") {
        variants.insert(format!("/private/var/{rest}"));
    } else if logical == "/var" {
        variants.insert("/private/var".to_string());
    } else if let Some(rest) = logical.strip_prefix("/tmp/") {
        variants.insert(format!("/private/tmp/{rest}"));
    } else if logical == "/tmp" {
        variants.insert("/private/tmp".to_string());
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        if let Ok(canonical_str) = validate_seatbelt_path(label, &canonical) {
            variants.insert(canonical_str);
        }
    }
    Ok(variants.into_iter().collect())
}

/// Generate a parameterized macOS Seatbelt (SBPL) policy and `-D` parameter list.
pub fn build_seatbelt_policy_and_params(
    config: &MacOsSeatbeltConfig,
) -> Result<MacOsSeatbeltInvocation, String> {
    if config.writable_roots.is_empty() {
        return Err("at least one writable_root is required".to_string());
    }

    let mut params = Vec::new();
    let mut policy = String::from(
        "(version 1)\n\
         (deny default)\n\
         (import \"bsd.sb\")\n\
         (allow process*)\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow mach-lookup)\n\
         (allow file-read*)\n\
         (allow file-write* (literal \"/dev/null\"))\n\
         (allow file-write* (literal \"/dev/zero\"))\n\
         (allow file-write* (literal \"/dev/tty\"))\n",
    );

    if config.allow_network {
        policy.push_str("(allow network*)\n");
    }

    // Grant ancestor metadata traversal for all writable roots.
    let ancestors = collect_parent_dirs(&config.writable_roots);
    for (idx, dir) in ancestors.iter().enumerate() {
        let value = validate_seatbelt_path("ancestor_dir", dir)?;
        let key = format!("ANCESTOR_DIR_{idx}");
        policy.push_str(&format!(
            "(allow file-read-metadata (literal (param \"{key}\")))\n"
        ));
        params.push((key, value));
    }

    // Grant write access ONLY within authorized writable roots (including resolved aliases).
    let mut writable_variants = BTreeSet::new();
    for root in &config.writable_roots {
        for variant in expand_seatbelt_path_variants("writable_root", root)? {
            writable_variants.insert(variant);
        }
    }
    for (idx, value) in writable_variants.into_iter().enumerate() {
        let key = format!("WRITABLE_ROOT_{idx}");
        policy.push_str(&format!(
            "(allow file-write* (subpath (param \"{key}\")))\n"
        ));
        params.push((key, value));
    }

    // Explicitly deny reads of sensitive credential paths (both logical and
    // resolved/canonical targets so symlinked credential dirs cannot bypass deny).
    let mut denied_variants = BTreeSet::new();
    for denied in &config.denied_read_paths {
        for variant in expand_seatbelt_path_variants("denied_read_path", denied)? {
            denied_variants.insert(variant);
        }
    }
    for (idx, value) in denied_variants.into_iter().enumerate() {
        let key = format!("DENY_READ_{idx}");
        policy.push_str(&format!("(deny file-read* (subpath (param \"{key}\")))\n"));
        params.push((key, value));
    }

    Ok(MacOsSeatbeltInvocation { policy, params })
}

/// Build a `std::process::Command` wrapping `program` and `args` inside
/// `/usr/bin/sandbox-exec` using the parameterized Tier 2 Seatbelt policy.
///
/// Callers may attach `.current_dir(...)`, `.envs(...)`, and stdio pipes to the
/// returned `Command` before passing it to `ManagedChild::spawn`.
pub fn build_sandbox_exec_command<S, I, A>(
    program: S,
    args: I,
    config: &MacOsSeatbeltConfig,
) -> std::io::Result<std::process::Command>
where
    S: AsRef<std::ffi::OsStr>,
    I: IntoIterator<Item = A>,
    A: AsRef<std::ffi::OsStr>,
{
    let invocation = build_seatbelt_policy_and_params(config)
        .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
    let mut cmd = std::process::Command::new("/usr/bin/sandbox-exec");
    for arg in invocation.sandbox_exec_prefix_args() {
        cmd.arg(arg);
    }
    cmd.arg("--");
    cmd.arg(program);
    cmd.args(args);
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_parent_dirs_deduplicates_and_excludes_root() {
        let dirs = collect_parent_dirs(&[
            PathBuf::from("/Users/alice/work/repo"),
            PathBuf::from("/Users/alice/work/other"),
            PathBuf::from("/private/tmp"),
        ]);
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/Users"),
                PathBuf::from("/Users/alice"),
                PathBuf::from("/Users/alice/work"),
                PathBuf::from("/private"),
            ]
        );
    }

    #[test]
    fn seatbelt_policy_uses_parameterized_bindings_and_blocks_sensitive_reads() {
        let cfg = MacOsSeatbeltConfig::for_project(
            PathBuf::from("/Users/alice/work/my \"quoted\" repo"),
            Some(Path::new("/Users/alice")),
        );
        let inv = build_seatbelt_policy_and_params(&cfg).expect("build seatbelt policy");

        // Untrusted path characters must NEVER be interpolated into the SBPL policy text.
        assert!(!inv.policy.contains("my \"quoted\" repo"));
        assert!(inv
            .policy
            .contains("(allow file-write* (subpath (param \"WRITABLE_ROOT_0\")))"));
        assert!(inv
            .policy
            .contains("(allow file-read-metadata (literal (param \"ANCESTOR_DIR_0\")))"));
        assert!(inv
            .policy
            .contains("(deny file-read* (subpath (param \"DENY_READ_0\")))"));

        // Verify -D bindings carry the raw paths safely.
        assert!(inv.params.iter().any(|(k, v)| {
            k == "WRITABLE_ROOT_0" && v == "/Users/alice/work/my \"quoted\" repo"
        }));
        assert!(inv.params.iter().any(|(_, v)| v == "/Users/alice/.ssh"));
        assert!(inv.params.iter().any(|(_, v)| v == "/Users/alice/.aws"));

        let prefix = inv.sandbox_exec_prefix_args();
        assert_eq!(prefix[0], "-p");
        assert!(prefix.contains(&"-D".to_string()));
    }

    #[test]
    fn seatbelt_rejects_relative_paths_fail_closed() {
        let cfg = MacOsSeatbeltConfig {
            writable_roots: vec![PathBuf::from("relative/repo")],
            denied_read_paths: Vec::new(),
            allow_network: true,
        };
        assert!(build_seatbelt_policy_and_params(&cfg).is_err());
    }

    #[test]
    fn seatbelt_ignores_broad_tmpdir_and_allows_confined_tmpdir() {
        let project = PathBuf::from("/Users/alice/work/repo");
        let home = Path::new("/Users/alice");

        for broad in ["/", "/Users/alice", "/Users", "/etc"] {
            let cfg = MacOsSeatbeltConfig::for_project_with_tmpdir(
                project.clone(),
                Some(home),
                Some(broad),
            );
            assert!(
                !cfg.writable_roots.contains(&PathBuf::from(broad)),
                "broad TMPDIR '{broad}' must not be granted Seatbelt write access"
            );
        }

        for safe in [
            "/var/folders/ab/cd1234/T",
            "/private/var/folders/ab/cd1234/T",
            "/Users/alice/work/repo/.tmp",
        ] {
            let cfg = MacOsSeatbeltConfig::for_project_with_tmpdir(
                project.clone(),
                Some(home),
                Some(safe),
            );
            assert!(
                cfg.writable_roots.contains(&PathBuf::from(safe)),
                "confined TMPDIR '{safe}' should be allowed"
            );
        }
    }
}
