//! Shared project-path sensitivity policy.
//!
//! Four separate predicates used to encode this, one per surface (search,
//! search globs, artifacts, edits). They disagreed in ways that mattered: the
//! edit path did not stop `*.pem`/`*.key`, the artifact path did not stop
//! Runner config files, and the search paths were case-sensitive, so a file
//! literally named `.ENV` was excluded from one surface but not another.
//!
//! The path policies serve distinct purposes:
//!
//! - [`is_secret_path`] — content that must not be read or written through the
//!   tool surface at all (credentials, keys, agent configuration, Git control data).
//! - [`is_bulk_excluded_path`] — high-volume, low-signal trees that search and
//!   listing skip for noise and cost reasons. These are *not* secret;
//!   `read_file` of a specific path inside them stays allowed.
//! - [`is_protected_write_path`] — files and directories that configure
//!   subsequent Git, shell, or agent execution.
//!
//! The policies match on whole path components and are case-insensitive, so `.ENV` and
//! `ID_RSA.PEM` cannot slip past on a case-preserving filesystem.

/// Credential trees, credential files, and Git integrity-sensitive control data.
pub const SECRET_COMPONENTS: &[&str] = &[
    ".git",
    ".git-credentials",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".ssh",
    ".aws",
    ".zxcz-server",
    ".zxcz-runner",
    crate::legacy_compat::LEGACY_SENSITIVE_DIR_SERVER,
    crate::legacy_compat::LEGACY_SENSITIVE_DIR_ROOT,
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "secrets",
    "tokens",
    "project-registry",
    "projects.d",
];

/// Component prefixes that mark a credential or Runner-config file.
///
/// `.env` as a prefix also covers `.env.local`, `.env.production`, and the
/// like. Runner config names and `zxcz.env` (plus legacy env files) are prefixes so editor and
/// backup suffixes (`runner.toml.swp`, `agent.toml.bak`) remain protected.
pub const SECRET_PREFIXES: &[&str] = &[
    ".env",
    "runner.toml",
    "agent.toml",
    "zxcz.env",
    crate::legacy_compat::LEGACY_ENV_FILENAME,
];

/// Conventional dotenv template filenames intended to be public developer examples.
pub const PUBLIC_DOTENV_TEMPLATE_COMPONENTS: &[&str] =
    &[".env.example", ".env.sample", ".env.template", ".env.dist"];

/// True only for the small conventional dotenv template allowlist.
/// Matching is exact and case-insensitive; derived variants stay protected.
pub fn is_public_dotenv_template_component(component: &str) -> bool {
    PUBLIC_DOTENV_TEMPLATE_COMPONENTS
        .iter()
        .any(|template| component.eq_ignore_ascii_case(template))
}

/// Component suffixes that mark key material or a credential backup.
pub const SECRET_SUFFIXES: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".env", ".toml.bak"];

/// High-volume trees that search and listing skip. Not secret.
const BULK_COMPONENTS: &[&str] = &["target", "node_modules"];

/// System files and kernel trees that expose Runner host identity, timezone,
/// or network configuration (IP addresses, interfaces, DNS, hostname).
pub const HOST_IDENTITY_EXACT_PATHS: &[&str] = &[
    "/etc/hostname",
    "/etc/hosts",
    "/etc/timezone",
    "/etc/localtime",
    "/etc/resolv.conf",
    "/etc/machine-id",
    "/etc/machine-info",
    "/var/lib/dbus/machine-id",
    "/proc/sys/kernel/hostname",
    "/proc/sys/kernel/domainname",
];

/// System directory prefixes whose subtrees expose Runner network/interface
/// configuration or symlink targets of `/etc/localtime` and `/etc/resolv.conf`.
pub const HOST_IDENTITY_DIR_PREFIXES: &[&str] = &[
    "/proc/net",
    "/proc/self/net",
    "/proc/thread-self",
    "/sys/class/net",
    "/run/systemd/resolve",
    "/run/resolvconf",
    "/etc/resolvconf",
    "/usr/share/zoneinfo",
];

/// Normalize a slash-delimited absolute path lexically (collapsing redundant
/// slashes, `.`, and `..` segments) and lowercase it for case-insensitive matching.
fn normalize_absolute_system_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if !trimmed.starts_with('/') && !trimmed.starts_with('\\') {
        return None;
    }
    let mut stack: Vec<String> = Vec::new();
    for segment in trimmed.split(['/', '\\']) {
        match segment {
            "" | "." => continue,
            ".." => {
                stack.pop();
            }
            normal => stack.push(normal.to_ascii_lowercase()),
        }
    }
    Some(format!("/{}", stack.join("/")))
}

/// True when `path` is an absolute system path that exposes Runner host
/// identity, hostname, timezone, or network/interface topology.
pub fn is_host_identity_path(path: &str) -> bool {
    let Some(normalized) = normalize_absolute_system_path(path) else {
        return false;
    };
    if HOST_IDENTITY_EXACT_PATHS.contains(&normalized.as_str()) {
        return true;
    }
    if HOST_IDENTITY_DIR_PREFIXES.iter().any(|prefix| {
        normalized == *prefix
            || normalized
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    if normalized == "/proc/self/environ" {
        return true;
    }
    // Block `/proc/<pid|self>/net/**`, `/proc/<pid|self>/environ`,
    // `/proc/<pid|self>/task/<tid>/net/**`, and `/proc/<pid|self>/task/<tid>/environ`
    if let Some(rest) = normalized.strip_prefix("/proc/") {
        if let Some((pid_part, tail)) = rest.split_once('/') {
            let is_pid_or_self = pid_part == "self"
                || (!pid_part.is_empty() && pid_part.bytes().all(|b| b.is_ascii_digit()));
            if is_pid_or_self {
                if tail == "net" || tail.starts_with("net/") || tail == "environ" {
                    return true;
                }
                if let Some(task_rest) = tail.strip_prefix("task/") {
                    if let Some((tid_part, task_tail)) = task_rest.split_once('/') {
                        if !tid_part.is_empty()
                            && tid_part.bytes().all(|b| b.is_ascii_digit())
                            && (task_tail == "net"
                                || task_tail.starts_with("net/")
                                || task_tail == "environ")
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    // Block `/sys/**/net` and `/sys/**/net/**` (e.g. canonicalized
    // `/sys/devices/pci.../net/eth0/address` behind `/sys/class/net/*`)
    if let Some(sys_rest) = normalized.strip_prefix("/sys/") {
        if sys_rest.split('/').any(|segment| segment == "net") {
            return true;
        }
    }
    false
}

/// True when any component names credentials, key material, Runner configuration
/// or Git integrity-sensitive control data, or when `path` targets a host
/// identity/network/timezone system path. Deny both reads and writes for these.
pub fn is_secret_path(path: &str) -> bool {
    if is_host_identity_path(path) {
        return true;
    }
    let components = path_components(path).collect::<Vec<_>>();
    let basename_index = components.len().saturating_sub(1);
    components.iter().enumerate().any(|(index, component)| {
        SECRET_COMPONENTS.contains(&component.as_str())
            || (SECRET_PREFIXES
                .iter()
                .any(|prefix| component.starts_with(prefix))
                && !(index == basename_index && is_public_dotenv_template_component(component)))
            || SECRET_SUFFIXES
                .iter()
                .any(|suffix| component.ends_with(suffix))
    })
}

/// True for protected Git hooks and configuration, shell startup files, and
/// Claude settings. Match nested paths and descendants of protected names,
/// including when a protected name has been created as a directory.
pub fn is_protected_write_path(path: &str) -> bool {
    let mut previous = String::new();
    for component in path
        .split(std::path::is_separator)
        .filter(|component| !component.is_empty() && *component != ".")
        .map(str::to_lowercase)
    {
        if matches!(
            (previous.as_str(), component.as_str()),
            (".git", "hooks" | "config")
                | (".claude", "settings.json")
                | (_, ".bashrc" | ".zshrc" | ".profile")
        ) {
            return true;
        }
        previous = component;
    }
    false
}

/// True when any component of `path` names a high-volume tree that bulk
/// operations (search, recursive listing) skip. These are not secret — a
/// direct `read_file` of a path inside them is still allowed.
pub fn is_bulk_excluded_path(path: &str) -> bool {
    path_components(path).any(|component| BULK_COMPONENTS.contains(&component.as_str()))
}

/// True when a bulk operation should skip `path`, for either reason.
pub fn is_bulk_skipped_path(path: &str) -> bool {
    is_secret_path(path) || is_bulk_excluded_path(path)
}

/// True when a literal (non-wildcard) component of an include glob names a
/// protected path, i.e. the caller is explicitly reaching for something the
/// bulk surfaces would otherwise skip.
///
/// Components containing glob metacharacters are ignored: `*.rs` must not be
/// read as an attempt to target `*.key`. A whole-glob match is checked first so
/// that patterns like `**/.env` are caught even though `**` is a wildcard.
pub fn glob_targets_protected_path(glob: &str) -> bool {
    let normalized = glob.strip_prefix("./").unwrap_or(glob);
    let lowered = normalized.to_lowercase();
    let last = lowered.rsplit('/').next().unwrap_or(&lowered);
    if SECRET_PREFIXES
        .iter()
        .any(|prefix| last.starts_with(prefix))
        || SECRET_SUFFIXES.iter().any(|suffix| last.ends_with(suffix))
    {
        return true;
    }
    lowered
        .split('/')
        .filter(|component| !component.contains(['*', '?', '[', ']']))
        .any(|component| {
            SECRET_COMPONENTS.contains(&component)
                || BULK_COMPONENTS.contains(&component)
                || SECRET_PREFIXES
                    .iter()
                    .any(|prefix| component.starts_with(prefix))
                || SECRET_SUFFIXES
                    .iter()
                    .any(|suffix| component.ends_with(suffix))
        })
}

fn path_components(path: &str) -> impl Iterator<Item = String> + '_ {
    path.split(['/', '\\'])
        .filter(|component| !component.is_empty() && *component != "." && *component != "..")
        .map(str::to_lowercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_write_paths_match_complete_components() {
        for blocked in [
            ".git/hooks",
            "pkg/.GIT/Hooks/pre-commit",
            ".git/config",
            "nested/.claude/SETTINGS.json",
            ".bashrc",
            ".zshrc",
            "nested/.profile",
        ] {
            assert!(is_protected_write_path(blocked), "{blocked}");
        }
        for allowed in [
            "src/lib.rs",
            ".bashrc.example",
            ".zshrc.template",
            ".claude/settings.local.json",
            ".git/index",
            ".git/objects/ab/object",
            ".git/refs/heads/main",
        ] {
            assert!(!is_protected_write_path(allowed), "{allowed}");
        }
        #[cfg(unix)]
        assert!(!is_protected_write_path(r"notes\.profile"));
    }

    #[test]
    fn secret_paths_cover_every_rule_the_four_predicates_had_between_them() {
        for path in [
            ".git/config",
            ".git/HEAD",
            // exact credential directories
            "secrets/key.txt",
            "tokens/agent",
            "project-registry/demo.toml",
            "projects.d/demo.toml",
            // Runner configuration, canonical and legacy
            "runner.toml",
            "config/runner.toml",
            "agent.toml",
            "config/agent.toml",
            "zxcz.env",
            "webcodex.env",
            ".zxcz-server/zxcz.env",
            ".zxcz-server/webcodex.db",
            ".zxcz-runner/clients/work/token",
            ".webcodex-server/webcodex.env",
            ".webcodex/token",
            // dotenv family
            ".env",
            ".env.local",
            "app/.env.production",
            // key material — the edit path used to miss these entirely
            "certs/server.pem",
            "certs/server.key",
            "certs/client.p12",
            "certs/client.pfx",
            // standard credential files and key stores
            ".netrc",
            "sub/.NETRC",
            "_netrc",
            ".npmrc",
            ".pypirc",
            ".pgpass",
            ".git-credentials",
            ".ssh/id_rsa",
            "keys/id_ed25519",
            ".aws/credentials",
            // credential backups
            "runner.toml.bak",
            "agent.toml.bak",
            "deploy.env",
        ] {
            assert!(is_secret_path(path), "expected secret: {path}");
        }
    }

    #[test]
    fn secret_matching_is_case_insensitive() {
        // The search predicates used to be case-sensitive, so a file named
        // `.ENV` was protected on some surfaces and exposed on others.
        for path in [
            ".ENV",
            "Certs/Server.PEM",
            "SECRETS/token",
            "Runner.TOML",
            "Agent.TOML",
        ] {
            assert!(is_secret_path(path), "expected secret: {path}");
        }
    }

    #[test]
    fn public_dotenv_templates_are_exact_case_insensitive_exceptions() {
        for path in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".ENV.EXAMPLE",
            ".Env.Sample",
        ] {
            assert!(
                is_public_dotenv_template_component(path),
                "expected public dotenv template: {path}"
            );
            assert!(!is_secret_path(path), "unexpected secret template: {path}");
        }
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            ".env.development",
            ".env.test",
            ".env.example.local",
            ".env.example.bak",
            ".env.production.example",
        ] {
            assert!(is_secret_path(path), "expected secret dotenv path: {path}");
        }
        assert!(is_secret_path("secrets/.env.example"));
        assert!(is_secret_path(".git/.env.example"));
        assert!(is_secret_path(".env.example/nested.txt"));
        assert!(is_secret_path("config/.env.sample/value.txt"));
    }

    #[test]
    fn ordinary_project_files_are_not_secret() {
        for path in [
            "src/main.rs",
            "README.md",
            "Cargo.toml",
            "docs/environment.md",
            "keyboard.rs",
            "src/envelope.rs",
        ] {
            assert!(!is_secret_path(path), "unexpected secret: {path}");
        }
    }

    #[test]
    fn bulk_trees_are_skipped_but_not_secret() {
        // Reading a specific file inside these stays allowed; only bulk
        // operations skip them.
        for path in ["target/debug/app", "node_modules/pkg/i.js"] {
            assert!(is_bulk_excluded_path(path), "expected bulk: {path}");
            assert!(!is_secret_path(path), "must not be secret: {path}");
            assert!(is_bulk_skipped_path(path));
        }
    }

    #[test]
    fn traversal_components_do_not_mask_a_secret_tail() {
        assert!(is_secret_path("../.env"));
        assert!(is_secret_path("./secrets/key"));
        assert!(is_secret_path("a/../.env"));
    }

    #[test]
    fn globs_targeting_protected_paths_are_detected() {
        for glob in [
            ".env",
            "**/.env",
            ".env.*",
            "**/.env.*",
            "agent.toml",
            "**/agent.toml",
            "runner.toml",
            "**/runner.toml",
            "*.pem",
            "**/*.pem",
            "*.key",
            "**/*.KEY",
            "secrets/**",
            "project-registry/**",
            "projects.d/**",
            "**/.netrc",
            ".ssh/**",
            "*.p12",
            "./**/.env",
        ] {
            assert!(
                glob_targets_protected_path(glob),
                "expected protected: {glob}"
            );
        }
    }

    #[test]
    fn host_identity_system_paths_are_blocked_and_project_paths_stay_allowed() {
        for blocked in [
            "/etc/hostname",
            "/etc/hosts",
            "/etc/timezone",
            "/etc/localtime",
            "/etc/resolv.conf",
            "/etc/machine-id",
            "/etc/machine-info",
            "/var/lib/dbus/machine-id",
            "/proc/net",
            "/proc/net/fib_trie",
            "/proc/net/if_inet6",
            "/proc/net/tcp",
            "/proc/self/net/route",
            "/proc/self/task/1234/environ",
            "/proc/self/task/1234/net/if_inet6",
            "/proc/self/task/1234/net/fib_trie",
            "/proc/1234/net/dev",
            "/proc/1234/task/5678/net/fib_trie",
            "/proc/1234/task/5678/environ",
            "/proc/self/environ",
            "/proc/1234/environ",
            "/proc/thread-self/net/dev",
            "/proc/sys/kernel/hostname",
            "/proc/sys/kernel/domainname",
            "/sys/class/net",
            "/sys/class/net/eth0/address",
            "/sys/devices/pci0000:00/0000:00:03.0/virtio0/net/eth0/address",
            "/run/systemd/resolve/stub-resolv.conf",
            "/usr/share/zoneinfo/Asia/Shanghai",
            "/etc//./hosts",
            "/tmp/../etc/hosts",
            "/ETC/HOSTNAME",
        ] {
            assert!(
                is_host_identity_path(blocked),
                "expected blocked: {blocked}"
            );
            assert!(is_secret_path(blocked), "expected secret: {blocked}");
        }
        for allowed in [
            "etc/hosts",
            "docs/hosts.md",
            "src/hostname.rs",
            "fixtures/resolv.conf",
            "/tmp/project/src/hosts.rs",
            "/srv/work/net/tcp.rs",
        ] {
            assert!(
                !is_host_identity_path(allowed),
                "unexpected host path block: {allowed}"
            );
            assert!(!is_secret_path(allowed), "unexpected secret: {allowed}");
        }
    }

    #[test]
    fn ordinary_globs_are_not_treated_as_protected() {
        for glob in ["**/*.rs", "src/**", "*.md", "docs/**/*.txt", "**/mod.rs"] {
            assert!(
                !glob_targets_protected_path(glob),
                "unexpected protected: {glob}"
            );
        }
    }
}
