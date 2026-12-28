//! Shared workspace path policy used by always-on inspection and optional snapshots.

/// Return true for project-relative paths that must be excluded from broad
/// workspace inspection/snapshot surfaces. This remains broader than the core
/// secret-path classifier because checkpoints also skip bulk/private components.
pub fn sensitive_path(path: &str) -> bool {
    webcodex_core::sensitive_paths::is_secret_path(path)
        || path_components(path)
            .any(|part| is_workspace_private_component(&part) || is_workspace_bulk_component(&part))
}

/// Return true for paths that an explicit project-overview scope must never
/// expose. Generated/high-volume directories are intentionally not classified
/// as protected here; the overview walker applies a separate bounded noise policy.
pub fn project_overview_protected_path(path: &str) -> bool {
    webcodex_core::sensitive_paths::is_secret_path(path)
        || path_components(path).any(|part| {
            is_workspace_private_component(&part)
                || matches!(part.as_str(), ".pypirc" | ".ssh" | ".aws")
                || part.ends_with(".p12")
                || part.ends_with(".pfx")
        })
}

fn is_workspace_private_component(part: &str) -> bool {
    matches!(
        part,
        ".npmrc"
            | ".netrc"
            | "secret"
            | "token"
            | "credentials"
            | "credential"
            | "passwords"
            | "password"
            | "id_rsa"
            | "id_ed25519"
    )
}

fn is_workspace_bulk_component(part: &str) -> bool {
    matches!(part, "target" | "node_modules")
}

fn path_components(path: &str) -> impl Iterator<Item = String> + '_ {
    path.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .map(str::to_ascii_lowercase)
}

#[cfg(test)]
mod tests {
    use super::{project_overview_protected_path, sensitive_path};

    #[test]
    fn preserves_workspace_private_and_bulk_path_policy() {
        for path in [
            ".git/config",
            "target/debug/app",
            "node_modules/pkg/index.js",
            "project-registry/demo.toml",
            "projects.d/demo.toml",
            "runner.toml",
            "nested/.env.local",
            "keys/id_ed25519",
            "certs/client.pem",
            "secrets/token.txt",
        ] {
            assert!(sensitive_path(path), "{path}");
        }
        for protected in [
            ".git/config",
            "project-registry/demo.toml",
            "runner.toml",
            "nested/.env.local",
            "keys/id_ed25519",
            "certs/client.pem",
            "secrets/token.txt",
        ] {
            assert!(project_overview_protected_path(protected), "{protected}");
            assert!(
                crate::project_overview::normalize_project_overview_path(protected).is_err(),
                "{protected}"
            );
        }
        for high_volume in ["target/debug/app", "node_modules/pkg/index.js"] {
            assert!(
                !project_overview_protected_path(high_volume),
                "{high_volume}"
            );
            let error =
                crate::project_overview::normalize_project_overview_path(high_volume).unwrap_err();
            assert!(error.contains("high-volume"), "{high_volume}: {error}");
            assert!(!error.contains("sensitive"), "{high_volume}: {error}");
        }
        for template in [".env.example", ".ENV.SAMPLE", ".env.template", ".env.dist"] {
            assert!(!sensitive_path(template), "{template}");
            assert!(!project_overview_protected_path(template), "{template}");
            assert!(crate::project_overview::normalize_project_overview_path(template).is_ok());
        }
        assert!(project_overview_protected_path("secrets/.env.example"));
        assert!(!sensitive_path("src/lib.rs"));
        assert!(!sensitive_path("docs/architecture.md"));
    }

    #[test]
    fn path_policy_blocks_backslash_case_nested_template_dir_and_extra_private_trees() {
        // Backslash / mixed-separator traversal and redundant dot segments must stay blocked.
        for path in [
            r"nested\.env.local",
            r"foo\..\secrets\api.txt",
            r"sub\.ssh\id_rsa",
            r"a\.aws\credentials",
            "./.env",
            "a/./.git/HEAD",
            "a//secrets//token.json",
            "dir/.env.example/nested.txt",
            "sub/.ENV.SAMPLE/child",
        ] {
            assert!(
                project_overview_protected_path(path),
                "expected protected path: {path}"
            );
        }

        // Case-insensitive variants of private dotfiles, credentials, and PKCS12 bundles.
        for path in [
            ".NPMRC",
            "pkg/.NETRC",
            "home/.PYPIRC",
            "keys/ID_RSA",
            "keys/ID_ED25519",
            "certs/client.P12",
            "certs/client.PFX",
            "deploy/CREDENTIALS/prod.json",
            "deploy/PASSWORDS/db.txt",
            "nested/.SSH/config",
            "nested/.AWS/config",
        ] {
            assert!(
                project_overview_protected_path(path),
                "expected case-insensitive protected path: {path}"
            );
        }

        // Bulk directories stay distinct from protected paths for project_overview scope errors.
        for bulk in [r"a\target\release", r"web\node_modules\pkg"] {
            assert!(sensitive_path(bulk), "expected sensitive bulk: {bulk}");
            assert!(
                !project_overview_protected_path(bulk),
                "bulk path must not be misclassified as protected: {bulk}"
            );
        }

        // Benign paths whose basenames merely contain substrings remain allowed.
        for benign in [
            "src/tokenizer.rs",
            "src/secret_scanner.rs",
            "docs/credentials_guide.md",
            "config/.env.example",
            "config/.env.template",
        ] {
            assert!(
                !project_overview_protected_path(benign),
                "unexpected protected match: {benign}"
            );
        }
    }

    #[test]
    fn path_policy_handles_trailing_slashes_mixed_separators_traversal_and_special_chars() {
        // Trailing slashes and mixed separators on protected directories/files stay blocked
        // specifically by the sensitive-path policy (distinct from OS traversal semantics).
        for protected in [
            ".env/",
            ".ssh/",
            "secrets/",
            ".git/",
            "keys/id_rsa/",
            r"a/b\secrets/key.txt",
            r"sub\.env.local/",
            r"pkg/..\.aws\config",
            r"src\..\secret",
            r"nested/dir\tokens\api/",
        ] {
            assert!(
                project_overview_protected_path(protected),
                "expected protected path: {protected}"
            );
            let err = crate::project_overview::normalize_project_overview_path(protected)
                .expect_err(&format!(
                    "overview path must reject protected path: {protected}"
                ));
            #[cfg(unix)]
            assert!(
                err.contains("sensitive-path policy"),
                "expected sensitive-path policy on Unix for {protected}, got: {err}"
            );
            #[cfg(not(unix))]
            assert!(
                err.contains("sensitive-path policy") || err.contains("parent traversal"),
                "unexpected error for protected path {protected}: {err}"
            );
        }

        // POSIX parent traversal (`..`) escapes are rejected with the parent-traversal error.
        for escape in ["../outside", "src/../../outside", "a/.."] {
            let err = crate::project_overview::normalize_project_overview_path(escape)
                .expect_err(&format!("overview path must reject escape: {escape}"));
            assert!(
                err.contains("parent traversal"),
                "expected parent traversal error for {escape}, got: {err}"
            );
        }

        // Absolute paths and NUL bytes are rejected with explicit normalization errors.
        let abs_err = crate::project_overview::normalize_project_overview_path("/etc/passwd")
            .expect_err("absolute path must fail");
        assert!(abs_err.contains("project-relative"), "got: {abs_err}");
        let nul_err = crate::project_overview::normalize_project_overview_path("src/a\0b.rs")
            .expect_err("NUL path must fail");
        assert!(nul_err.contains("NUL"), "got: {nul_err}");

        // Deep legitimate subpaths containing spaces, Unicode, and punctuation remain allowed.
        for benign_deep in [
            "packages/my app/src (v2)/@scope/file+1.rs",
            "services/核心 模块/sub-dir/v1.2.3/handler.rs",
            "docs/design notes/2026-q1/README.md",
            "apps/web-ui/components/button [primary].tsx",
        ] {
            assert!(
                !sensitive_path(benign_deep),
                "benign deep path marked sensitive: {benign_deep}"
            );
            assert!(
                !project_overview_protected_path(benign_deep),
                "benign deep path marked protected: {benign_deep}"
            );
            assert!(
                crate::project_overview::normalize_project_overview_path(benign_deep).is_ok(),
                "benign deep path rejected by overview normalization: {benign_deep}"
            );
        }
    }
}
