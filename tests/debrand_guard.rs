//! Offline regression guard preventing `webcodex`, `t3code`, or `t3-code`
//! brand leakage from re-entering `zxcz-runner`.
//!
//! Only the explicitly allowlisted legacy-compatibility modules, security
//! denylist/masking tests, and fork provenance docs may mention `webcodex`.
//! `t3code` and `t3-code` are forbidden everywhere.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const SCAN_ROOTS: &[&str] = &["src", "crates", "scripts", "deploy", "docs", "tests"];

/// Exact repository-relative paths allowed to reference legacy `webcodex`
/// names for zero-downtime in-place upgrade compatibility, security masking
/// of legacy host paths, or fork provenance documentation.
const WEBCODEX_ALLOWLIST: &[&str] = &[
    // Centralized read-only legacy compatibility vocabulary.
    "crates/zxcz-core/src/legacy_compat.rs",
    "crates/zxcz-admin/src/legacy_compat.rs",
    // Security masking / Landlock / env-scrubbing / sensitive-path tests.
    "crates/zxcz-core/src/server_environment.rs",
    "crates/zxcz-core/src/sensitive_paths.rs",
    "crates/zxcz-process/src/linux_namespace.rs",
    "crates/zxcz-process/src/linux_sandbox.rs",
    "crates/zxcz-runner/src/zxcz_runner/shell/desktop_mcp_env_tests.rs",
    // Legacy config / DB / env / MCP-header / systemd / token compatibility tests.
    "src/config.rs",
    "src/mcp_tests/zxcz_v1.rs",
    "crates/zxcz-admin/src/tests.rs",
    "crates/zxcz-store/src/schema_compatibility_tests.rs",
    "crates/zxcz-environment/src/upgrade.rs",
    "crates/zxcz-cli/src/zxcz_cli/controller.rs",
    "crates/zxcz-cli/src/zxcz_cli/profiles.rs",
    "crates/zxcz-cli/src/zxcz_cli/server.rs",
    "crates/zxcz-cli/src/zxcz_cli/service.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/profiles.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/server/service.rs",
    // Legacy Docker bootstrap migration support & test.
    "deploy/docker/bootstrap.sh",
    "scripts/tests/test_server_docker_bootstrap.py",
    // Fork provenance and compatibility policy documentation.
    "docs/zxcz-code-fork.md",
    "docs/compatibility-policy.md",
    // This guard test itself.
    "tests/debrand_guard.rs",
];

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn zero_forbidden_brand_leakage_across_repository() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let allowlist: BTreeSet<&str> = WEBCODEX_ALLOWLIST.iter().copied().collect();

    let mut webcodex_violations = Vec::new();
    let mut t3_violations = Vec::new();

    for root_rel in SCAN_ROOTS {
        let root_abs = manifest_dir.join(root_rel);
        if !root_abs.exists() {
            continue;
        }
        let mut files = Vec::new();
        collect_files(&root_abs, &mut files);
        files.sort();

        for file in files {
            let rel = file
                .strip_prefix(&manifest_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let Ok(content) = fs::read_to_string(&file) else {
                continue;
            };
            let lower = content.to_ascii_lowercase();

            if rel != "tests/debrand_guard.rs"
                && (lower.contains("t3code") || lower.contains("t3-code"))
            {
                t3_violations.push(rel.clone());
            }

            if lower.contains("webcodex") && !allowlist.contains(rel.as_str()) {
                webcodex_violations.push(rel);
            }
        }
    }

    // Verify `.gitignore` comments use canonical `ZXCZ_*` names (legacy ignore patterns remain).
    let gitignore = fs::read_to_string(manifest_dir.join(".gitignore")).expect("read .gitignore");
    for (idx, line) in gitignore.lines().enumerate() {
        if line.trim_start().starts_with('#') && line.to_ascii_lowercase().contains("webcodex") {
            webcodex_violations.push(format!(".gitignore:{}", idx + 1));
        }
    }

    assert!(
        t3_violations.is_empty(),
        "forbidden t3code/t3-code brand references found in: {t3_violations:#?}"
    );
    assert!(
        webcodex_violations.is_empty(),
        "unexpected webcodex brand references found outside legacy_compat allowlist: {webcodex_violations:#?}"
    );
}
