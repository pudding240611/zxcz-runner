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
    ".orbstack",
];

/// Keychain / security Mach services explicitly blocked in Tier 2 macOS
/// Seatbelt profiles so sandboxed build jobs cannot query macOS Keychain
/// credentials or trigger authorization prompts.
pub const DENIED_MACOS_KEYCHAIN_MACH_SERVICES: &[&str] = &[
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.security.keychaind",
    "com.apple.secd",
    "com.apple.security.agent",
];

// Paths that can change subsequent shell, Git, or agent behavior. A suffix
// rule also covers nested repositories and paths absent at profile creation.
const DANGEROUS_FILES: &[&str] = &[
    ".git/hooks",
    ".git/config",
    ".claude/settings.json",
    ".bashrc",
    ".zshrc",
    ".profile",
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

/// Check whether an ALREADY-CANONICALIZED `resolved` path is safely confined to:
/// - a subdirectory inside `resolved_project`, OR
/// - a subdirectory strictly beneath `/private/tmp` or `/tmp` (depth >= 1), OR
/// - a Darwin per-user temporary directory at least 3 levels deep under
///   `/private/var/folders` (specifically `/private/var/folders/<a>/<b>/T` and
///   its subdirectories; never the broad `/private/var/folders` root).
fn is_confined_canonical_tmpdir(resolved: &Path, resolved_project: Option<&Path>) -> bool {
    use std::path::Component;

    if !resolved.is_absolute() {
        return false;
    }
    if let Some(project) = resolved_project {
        if resolved.starts_with(project) {
            return true;
        }
    }
    for tmp_root in [Path::new("/private/tmp"), Path::new("/tmp")] {
        if let Ok(rel) = resolved.strip_prefix(tmp_root) {
            let depth = rel
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count();
            if depth >= 1 {
                return true;
            }
        }
    }
    if let Ok(rel) = resolved.strip_prefix(Path::new("/private/var/folders")) {
        let segs: Vec<&std::ffi::OsStr> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        // Darwin per-user TMPDIR has the shape `/private/var/folders/<xx>/<hash>/T[/...]`.
        if segs.len() >= 3 && !segs[0].is_empty() && !segs[1].is_empty() && segs[2] == "T" {
            return true;
        }
    }
    false
}

/// Canonicalize `candidate` fail-closed and return the canonicalized path only
/// when it is safely confined. Never falls back to an unresolved raw path.
fn resolve_safe_seatbelt_tmpdir(candidate: &Path, project_root: &Path) -> Option<PathBuf> {
    if !candidate.is_absolute() {
        return None;
    }
    let resolved = std::fs::canonicalize(candidate).ok()?;
    let resolved_project = std::fs::canonicalize(project_root).ok();
    if is_confined_canonical_tmpdir(&resolved, resolved_project.as_deref()) {
        Some(resolved)
    } else {
        None
    }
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
            if let Some(canonical_tmpdir) = resolve_safe_seatbelt_tmpdir(&candidate, &project_root)
            {
                writable_roots.push(canonical_tmpdir);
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

// The policy patterns contain fixed ASCII names. Spell out both cases so the
// same names are covered on case-sensitive and case-insensitive volumes.
fn dangerous_path_pattern(path: &str) -> String {
    let mut pattern = String::from("/");
    for ch in path.chars() {
        if ch == '.' {
            pattern.push_str("\\.");
        } else if ch.is_ascii_lowercase() {
            pattern.push('[');
            pattern.push(ch);
            pattern.push(ch.to_ascii_uppercase());
            pattern.push(']');
        } else {
            pattern.push(ch);
        }
    }
    pattern
}

/// Generate a default-deny parameterized macOS Seatbelt (SBPL) policy and
/// `-D` parameter list (inspired by `eugene1g/agent-safehouse` and
/// `nolabs-ai/nono`, Apache-2.0):
/// - Tightens broad `(allow process*)`, `(allow sysctl-read)`,
///   `(allow mach-lookup)`, `(allow file-read*)`, and `(allow network*)` into
///   explicit minimal allowlists;
/// - Explicitly blocks cross-process `process-info-pidinfo` (`argv`/`env`
///   snooping), the 5 Keychain Mach services, and Docker/OrbStack/SSH-agent
///   Unix sockets;
/// - Preserves `-D` parameter bindings so workspace paths are never interpolated
///   into SBPL source.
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
         ;; Process & signal: allow fork/exec and same-sandbox inspection only.\n\
         (allow process-fork)\n\
         (allow process-exec)\n\
         (allow process-info* (target same-sandbox))\n\
         (allow signal (target same-sandbox))\n\
         (deny process-info-pidinfo)\n\
         (allow process-info-pidinfo (target same-sandbox))\n\
         (deny process-info-setcontrol)\n\
         (allow process-info-setcontrol (target self))\n\
         ;; Minimal safe sysctl-read allowlist (blocks kern.proc / kern.procargs2).\n\
         (allow sysctl-read\n\
           (sysctl-name-prefix \"hw.\")\n\
           (sysctl-name \"kern.ostype\")\n\
           (sysctl-name \"kern.osrelease\")\n\
           (sysctl-name \"kern.osversion\")\n\
           (sysctl-name \"kern.osproductversion\")\n\
           (sysctl-name \"kern.version\")\n\
           (sysctl-name \"kern.maxproc\")\n\
           (sysctl-name \"kern.maxfiles\")\n\
           (sysctl-name \"kern.argmax\")\n\
           (sysctl-name \"kern.ngroups\")\n\
           (sysctl-name \"kern.boottime\")\n\
           (sysctl-name \"kern.clockrate\")\n\
           (sysctl-name \"kern.usrstack\")\n\
           (sysctl-name \"kern.safeboot\")\n\
           (sysctl-name-prefix \"machdep.cpu.\")\n\
           (sysctl-name \"vm.pagesize\")\n\
           (sysctl-name \"vm.loadavg\")\n\
           (sysctl-name-prefix \"security.mac.sandbox.\"))\n\
         ;; Minimal system Mach services; explicitly deny all 5 Keychain services.\n\
         (allow mach-lookup\n\
           (global-name \"com.apple.system.logger\")\n\
           (global-name \"com.apple.system.notification_center\")\n\
           (global-name \"com.apple.system.opendirectoryd.libinfo\")\n\
           (global-name \"com.apple.system.opendirectoryd.membership\")\n\
           (global-name \"com.apple.CoreServices.coreservicesd\")\n\
           (global-name \"com.apple.distributed_notifications@Uv3\")\n\
           (global-name \"com.apple.trustd.agent\")\n\
           (global-name \"com.apple.ocspd\")\n\
           (global-name \"com.apple.cfprefsd.daemon\")\n\
           (global-name \"com.apple.cfprefsd.agent\")\n\
           (global-name \"com.apple.diagnosticd\")\n\
           (global-name \"com.apple.logd\"))\n\
         (deny mach-lookup\n\
           (global-name \"com.apple.SecurityServer\")\n\
           (global-name \"com.apple.securityd\")\n\
           (global-name \"com.apple.security.keychaind\")\n\
           (global-name \"com.apple.secd\")\n\
           (global-name \"com.apple.security.agent\"))\n\
         ;; Explicit system read-only allowlist (never broad file-read*).\n\
         (allow file-read*\n\
           (subpath \"/System\")\n\
           (subpath \"/usr\")\n\
           (subpath \"/bin\")\n\
           (subpath \"/sbin\")\n\
           (subpath \"/Library/Developer\")\n\
           (subpath \"/Library/Frameworks\")\n\
           (subpath \"/Library/Apple\")\n\
           (subpath \"/Applications/Xcode.app\")\n\
           (subpath \"/opt/homebrew\")\n\
           (subpath \"/private/etc/ssl\")\n\
           (subpath \"/private/etc/paths.d\")\n\
           (literal \"/private/etc/paths\")\n\
           (literal \"/private/etc/resolv.conf\")\n\
           (literal \"/private/etc/hosts\")\n\
           (literal \"/private/etc/protocols\")\n\
           (literal \"/private/etc/services\")\n\
           (literal \"/private/etc/passwd\")\n\
           (literal \"/private/etc/group\")\n\
           (literal \"/private/etc/localtime\")\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/random\")\n\
           (literal \"/dev/urandom\")\n\
           (literal \"/dev/tty\")\n\
           (literal \"/dev/dtracehelper\"))\n\
         (allow file-read-metadata\n\
           (literal \"/\")\n\
           (literal \"/private\")\n\
           (literal \"/private/etc\")\n\
           (literal \"/private/var\")\n\
           (literal \"/private/tmp\")\n\
           (literal \"/etc\")\n\
           (literal \"/var\")\n\
           (literal \"/tmp\")\n\
           (literal \"/dev\"))\n\
         (allow file-write*\n\
           (literal \"/dev/null\")\n\
           (literal \"/dev/zero\")\n\
           (literal \"/dev/tty\"))\n",
    );

    if config.allow_network {
        policy.push_str(
            "(allow network-outbound (remote ip))\n\
             (allow network-inbound (local ip))\n\
             (allow network-bind (local ip))\n\
             (allow system-socket)\n",
        );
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

    // Grant read & write access ONLY within authorized writable roots (including resolved aliases).
    let mut writable_variants = BTreeSet::new();
    for root in &config.writable_roots {
        for variant in expand_seatbelt_path_variants("writable_root", root)? {
            writable_variants.insert(variant);
        }
    }
    for (idx, value) in writable_variants.into_iter().enumerate() {
        let key = format!("WRITABLE_ROOT_{idx}");
        policy.push_str(&format!(
            "(allow file-read* (subpath (param \"{key}\")))\n\
             (allow file-write* (subpath (param \"{key}\")))\n"
        ));
        params.push((key, value));
    }

    // Explicitly deny reads/writes of sensitive credential paths (both logical
    // and resolved/canonical targets so symlinked credential dirs cannot bypass deny).
    let mut denied_variants = BTreeSet::new();
    for denied in &config.denied_read_paths {
        for variant in expand_seatbelt_path_variants("denied_read_path", denied)? {
            denied_variants.insert(variant);
        }
    }
    for (idx, value) in denied_variants.into_iter().enumerate() {
        let key = format!("DENY_READ_{idx}");
        policy.push_str(&format!(
            "(deny file-read* (subpath (param \"{key}\")))\n\
             (deny file-write* (subpath (param \"{key}\")))\n"
        ));
        params.push((key, value));
    }

    // Match complete path components, including on case-insensitive volumes.
    // The read policy still permits Git to inspect its config and hooks.
    for path in DANGEROUS_FILES {
        let pattern = dangerous_path_pattern(path);
        let end = if *path == ".git/hooks" { "(/|$)" } else { "$" };
        policy.push_str(&format!("(deny file-write* (regex #\"{pattern}{end}\"))\n"));
    }

    // Moving the enclosing directory would also move denied files. Match
    // only the .git and .claude directory entries for this operation, so
    // writes to the index, objects, refs and unrelated settings still work.
    for directory in [".git", ".claude"] {
        let pattern = dangerous_path_pattern(directory);
        policy.push_str(&format!(
            "(deny file-write-unlink (regex #\"{pattern}$\"))\n"
        ));
    }

    // Existing symlink targets reachable through authorized roots need the
    // same write restriction, even when the resolved path has a different name.
    let mut resolved_dangerous = BTreeSet::new();
    for root in &config.writable_roots {
        for &path in DANGEROUS_FILES {
            if let Ok(target) = std::fs::canonicalize(root.join(path)) {
                resolved_dangerous.insert((target, path == ".git/hooks"));
            }
        }
    }
    for (idx, (target, subtree)) in resolved_dangerous.into_iter().enumerate() {
        let key = format!("DENY_WRITE_{idx}");
        let filter = if subtree { "subpath" } else { "literal" };
        policy.push_str(&format!(
            "(deny file-write* ({filter} (param \"{key}\")))\n"
        ));
        params.push((key, validate_seatbelt_path("dangerous_file", &target)?));
    }

    // Explicitly block Docker, OrbStack, Colima, and SSH-agent Unix sockets
    // on both filesystem and `network-outbound` unix-socket channels (placed
    // last so deny overrides `/tmp` / `/private/tmp` writable roots).
    policy.push_str(
        "(deny file-read* file-write*\n\
           (literal \"/var/run/docker.sock\")\n\
           (literal \"/private/var/run/docker.sock\")\n\
           (regex #\"^/private/tmp/com\\.apple\\.launchd\\.[^/]+/Listeners$\")\n\
           (regex #\"^/tmp/com\\.apple\\.launchd\\.[^/]+/Listeners$\")\n\
           (regex #\"^/private/var/folders/[^/]+/[^/]+/T/ssh-[^/]+/agent\\.[0-9]+$\")\n\
           (regex #\"^/tmp/ssh-[^/]+/agent\\.[0-9]+$\")\n\
           (regex #\"/\\.docker/run/docker\\.sock$\")\n\
           (regex #\"/\\.orbstack/run/docker\\.sock$\")\n\
           (regex #\"/\\.colima/[^/]+/docker\\.sock$\")\n\
           (regex #\"/Library/Containers/com\\.docker\\.docker/Data/docker\\.raw\\.sock$\"))\n\
         (deny network-outbound\n\
           (remote unix-socket (path-literal \"/var/run/docker.sock\"))\n\
           (remote unix-socket (path-literal \"/private/var/run/docker.sock\"))\n\
           (remote unix-socket (path-regex #\"^/private/tmp/com\\.apple\\.launchd\\.[^/]+/Listeners$\"))\n\
           (remote unix-socket (path-regex #\"^/tmp/com\\.apple\\.launchd\\.[^/]+/Listeners$\"))\n\
           (remote unix-socket (path-regex #\"^/private/var/folders/[^/]+/[^/]+/T/ssh-[^/]+/agent\\.[0-9]+$\"))\n\
           (remote unix-socket (path-regex #\"^/tmp/ssh-[^/]+/agent\\.[0-9]+$\"))\n\
           (remote unix-socket (path-regex #\"/\\.docker/run/docker\\.sock$\"))\n\
           (remote unix-socket (path-regex #\"/\\.orbstack/run/docker\\.sock$\"))\n\
           (remote unix-socket (path-regex #\"/\\.colima/[^/]+/docker\\.sock$\"))\n\
           (remote unix-socket (path-regex #\"/Library/Containers/com\\.docker\\.docker/Data/docker\\.raw\\.sock$\")))\n",
    );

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
    fn seatbelt_write_denials_cover_dangerous_paths_and_resolved_targets() {
        let project = tempfile::tempdir().unwrap();
        let dot_git = project.path().join(".git");
        std::fs::create_dir(&dot_git).unwrap();
        let config = project.path().join("config-target");
        std::fs::write(&config, "[core]\n").unwrap();
        std::os::unix::fs::symlink(&config, dot_git.join("config")).unwrap();
        let cfg = MacOsSeatbeltConfig::for_project(project.path().into(), None);
        let inv = build_seatbelt_policy_and_params(&cfg).unwrap();
        let last_root_allow = inv.policy.rfind("(allow file-write*").unwrap();
        let denials = &inv.policy[last_root_allow..];
        for regex in [
            r"/\.[gG][iI][tT]/[hH][oO][oO][kK][sS](/|$)",
            r"/\.[gG][iI][tT]/[cC][oO][nN][fF][iI][gG]$",
            r"/\.[cC][lL][aA][uU][dD][eE]/[sS][eE][tT][tT][iI][nN][gG][sS]\.[jJ][sS][oO][nN]$",
            r"/\.[bB][aA][sS][hH][rR][cC]$",
            r"/\.[zZ][sS][hH][rR][cC]$",
            r"/\.[pP][rR][oO][fF][iI][lL][eE]$",
        ] {
            assert!(denials.contains(&format!("(deny file-write* (regex #\"{regex}\"))")));
        }
        let config = config.canonicalize().unwrap();
        let (key, _) = inv
            .params
            .iter()
            .find(|(key, value)| key.starts_with("DENY_WRITE_") && Path::new(value) == config)
            .unwrap();
        assert!(denials.contains(&format!("(deny file-write* (literal (param \"{key}\")))")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_blocks_protected_writes_but_allows_normal_repository_writes() {
        let project = tempfile::tempdir().unwrap();
        let init = std::process::Command::new("/usr/bin/git")
            .args(["init", "--quiet"])
            .current_dir(project.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        std::fs::create_dir_all(project.path().join(".git/hooks")).unwrap();
        std::fs::create_dir_all(project.path().join(".claude")).unwrap();
        let git_config = std::fs::read(project.path().join(".git/config")).unwrap();
        let cfg = MacOsSeatbeltConfig::for_project(project.path().into(), None);
        let script = r#"
            set -eu
            for path in .git/hooks/new-hook .git/config .claude/settings.json .bashrc .zshrc .profile; do
                if (printf blocked > "$path") 2>/dev/null; then exit 1; fi
            done
            if /bin/mv .git moved-git 2>/dev/null; then exit 2; fi
            if /bin/mv .claude moved-claude 2>/dev/null; then exit 3; fi
            printf allowed > src.rs
            /usr/bin/git add src.rs
            /usr/bin/git -c user.name=Canary -c user.email=canary@example.test \
                -c commit.gpgsign=false commit -m canary
            printf changed > src.rs
            /usr/bin/git checkout -- src.rs
        "#;
        let output = build_sandbox_exec_command("/bin/sh", ["-c", script], &cfg)
            .unwrap()
            .current_dir(project.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read(project.path().join(".git/config")).unwrap(),
            git_config
        );
        assert_eq!(
            std::fs::read(project.path().join("src.rs")).unwrap(),
            b"allowed"
        );
    }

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
    fn seatbelt_ignores_broad_or_unresolved_tmpdir_and_allows_confined_canonical_tmpdir() {
        let project_dir = tempfile::tempdir().expect("project tempdir");
        let project = project_dir
            .path()
            .canonicalize()
            .expect("canonical project");
        let project_tmp = project.join(".tmp");
        std::fs::create_dir_all(&project_tmp).expect("create project .tmp");
        let home = Path::new("/Users/alice");

        // Broad or non-existent TMPDIR values must be rejected fail-closed.
        for rejected in [
            "/",
            "/etc",
            "/var/folders",
            "/private/var/folders",
            "/private/var/folders/ab",
            "/private/var/folders/ab/cd1234",
            "/nonexistent/path/that/fails/canonicalize",
        ] {
            let cfg = MacOsSeatbeltConfig::for_project_with_tmpdir(
                project.clone(),
                Some(home),
                Some(rejected),
            );
            assert!(
                !cfg.writable_roots.contains(&PathBuf::from(rejected)),
                "broad or unresolved TMPDIR '{rejected}' must not be granted Seatbelt write access"
            );
        }

        // Canonicalized project subdirectory is allowed and stored canonicalized.
        let cfg = MacOsSeatbeltConfig::for_project_with_tmpdir(
            project.clone(),
            Some(home),
            Some(project_tmp.to_str().unwrap()),
        );
        assert!(cfg.writable_roots.contains(&project_tmp));

        // Direct confinement check for Darwin /private/var/folders/<xx>/<hash>/T hierarchy.
        assert!(!is_confined_canonical_tmpdir(
            Path::new("/private/var/folders"),
            Some(&project),
        ));
        assert!(!is_confined_canonical_tmpdir(
            Path::new("/private/var/folders/ab"),
            Some(&project),
        ));
        assert!(!is_confined_canonical_tmpdir(
            Path::new("/private/var/folders/ab/cd1234"),
            Some(&project),
        ));
        assert!(is_confined_canonical_tmpdir(
            Path::new("/private/var/folders/ab/cd1234/T"),
            Some(&project),
        ));
        assert!(is_confined_canonical_tmpdir(
            Path::new("/private/var/folders/ab/cd1234/T/sub"),
            Some(&project),
        ));
        assert!(is_confined_canonical_tmpdir(
            Path::new("/private/tmp/zxcz-job-1"),
            Some(&project),
        ));
    }

    #[test]
    fn seatbelt_policy_enforces_default_deny_and_blocks_pidinfo_keychain_and_agent_sockets() {
        let cfg = MacOsSeatbeltConfig::for_project(
            PathBuf::from("/Users/alice/work/repo"),
            Some(Path::new("/Users/alice")),
        );
        let inv = build_seatbelt_policy_and_params(&cfg).expect("build seatbelt policy");
        let p = &inv.policy;

        // No overly broad blanket allow rules remain.
        assert!(
            !p.contains("(allow process*)"),
            "broad process* must be removed"
        );
        assert!(
            !p.contains("(allow sysctl-read)\n"),
            "broad sysctl-read must be removed"
        );
        assert!(
            !p.contains("(allow mach-lookup)\n"),
            "broad mach-lookup must be removed"
        );
        assert!(
            !p.contains("(allow file-read*)\n"),
            "broad file-read* must be removed"
        );
        assert!(
            !p.contains("(allow network*)"),
            "broad network* must be removed"
        );

        // Cross-process argv/env snooping explicitly denied; only same-sandbox permitted.
        assert!(p.contains("(deny process-info-pidinfo)\n"));
        assert!(p.contains("(allow process-info-pidinfo (target same-sandbox))\n"));
        assert!(p.contains("(allow process-info* (target same-sandbox))"));

        // All 5 Keychain Mach services explicitly denied.
        for svc in DENIED_MACOS_KEYCHAIN_MACH_SERVICES {
            assert!(
                p.contains(&format!("(global-name \"{svc}\")")),
                "Keychain Mach service '{svc}' must be explicitly denied"
            );
        }
        assert!(p.contains("(deny mach-lookup\n"));

        // Docker, OrbStack, and SSH-agent sockets explicitly blocked on both
        // filesystem and `network-outbound` unix-socket channels.
        assert!(p.contains("(deny file-read* file-write*\n"));
        assert!(p.contains("(deny network-outbound\n"));
        assert!(p.contains("(remote unix-socket (path-literal \"/var/run/docker.sock\"))"));
        for pattern in [
            "/var/run/docker.sock",
            "/private/var/run/docker.sock",
            "\\.docker/run/docker\\.sock",
            "\\.orbstack/run/docker\\.sock",
            "com\\.apple\\.launchd\\.",
            "agent\\.[0-9]+",
        ] {
            assert!(
                p.contains(pattern),
                "socket deny rule missing pattern '{pattern}'"
            );
        }

        // Parameterized writable roots get both read and write, never raw interpolation.
        assert!(p.contains("(allow file-read* (subpath (param \"WRITABLE_ROOT_0\")))"));
        assert!(p.contains("(allow file-write* (subpath (param \"WRITABLE_ROOT_0\")))"));

        // allow_network = false omits IP network allow rules.
        let no_net = MacOsSeatbeltConfig {
            allow_network: false,
            ..cfg
        };
        let no_net_inv = build_seatbelt_policy_and_params(&no_net).expect("build no-net policy");
        assert!(!no_net_inv
            .policy
            .contains("(allow network-outbound (remote ip))"));
    }
}
