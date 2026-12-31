//! Offline regression guard preventing `webcodex`, `t3code`, or `t3-code`
//! brand leakage from re-entering `zxcz-runner`.
//!
//! Only the explicitly allowlisted legacy-compatibility modules, security
//! denylist/masking tests, and fork provenance docs may mention `webcodex`.
//! `t3code` and `t3-code` are forbidden everywhere.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const SCAN_ROOTS: &[&str] = &[
    "src", "crates", "scripts", "deploy", "docs", "tests", ".github",
];

const SKIP_ROOT_ENTRIES: &[&str] = &[".git", ".gitignore", "target", "node_modules"];

const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "gz", "tar", "woff", "woff2", "ttf",
    "otf", "bin", "wasm", "docx", "pyc",
];

/// Exact repository-relative paths allowed to reference legacy `webcodex`
/// names for zero-downtime in-place upgrade compatibility, security masking
/// of legacy host paths, or fork provenance documentation.
const WEBCODEX_ALLOWLIST: &[&str] = &[
    // Centralized read-only legacy compatibility vocabulary.
    "crates/zxcz-core/src/legacy_compat.rs",
    "crates/zxcz-admin/src/legacy_compat.rs",
    // Security masking / Landlock / env-scrubbing / sensitive-path tests & rules.
    "crates/zxcz-core/src/server_environment.rs",
    "crates/zxcz-core/src/sensitive_paths.rs",
    "crates/zxcz-process/src/linux_namespace.rs",
    "crates/zxcz-process/src/linux_sandbox.rs",
    "crates/zxcz-runner/src/zxcz_runner/shell/desktop_mcp_env_tests.rs",
    "scripts/release_check.sh",
    ".dockerignore",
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
    // Legacy Docker bootstrap, systemd unit migration & historical upgrade E2E.
    "deploy/docker/bootstrap.sh",
    "deploy/zxcz-runner-server.service.example",
    "scripts/prepare_server_deployment_assets.py",
    "scripts/tests/test_server_docker_bootstrap.py",
    "scripts/e2e_session_continuity_ws.py",
    "scripts/e2e_session_upgrade.py",
    // Fork provenance, deployment migration, and compatibility policy documentation.
    "AGENTS.md",
    "README.md",
    "docs/DEPLOYMENT.md",
    "docs/DEPLOYMENT.zh-CN.md",
    "docs/zxcz-code-fork.md",
    "docs/compatibility-policy.md",
    // This guard test itself.
    "tests/debrand_guard.rs",
];

fn is_binary_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            BINARY_EXTENSIONS
                .iter()
                .any(|b| b.eq_ignore_ascii_case(ext))
        })
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(root)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", root.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("dir entry error in {}: {e}", root.display()));
        let path = entry.path();
        let file_type = entry
            .file_type()
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", path.display()));
        if file_type.is_dir() {
            if path.file_name().is_some_and(|n| n == "__pycache__") {
                continue;
            }
            collect_files(&path, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn zero_forbidden_brand_leakage_across_repository() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let allowlist: BTreeSet<&str> = WEBCODEX_ALLOWLIST.iter().copied().collect();

    let mut files = Vec::new();
    for root_rel in SCAN_ROOTS {
        let root_abs = manifest_dir.join(root_rel);
        let meta = fs::symlink_metadata(&root_abs)
            .unwrap_or_else(|e| panic!("failed to stat scan root {}: {e}", root_abs.display()));
        assert!(
            meta.is_dir(),
            "expected scan root {} to be a directory",
            root_abs.display()
        );
        collect_files(&root_abs, &mut files);
    }
    let cargo_lock = manifest_dir.join("Cargo.lock");
    let lock_meta = fs::symlink_metadata(&cargo_lock)
        .unwrap_or_else(|e| panic!("mandatory Cargo.lock missing or unreadable: {e}"));
    assert!(
        lock_meta.file_type().is_file(),
        "Cargo.lock must be a regular file, not a symlink or directory"
    );

    let scan_root_set: BTreeSet<&str> = SCAN_ROOTS.iter().copied().collect();
    let skip_root_set: BTreeSet<&str> = SKIP_ROOT_ENTRIES.iter().copied().collect();
    for entry in fs::read_dir(&manifest_dir).expect("read repository root") {
        let entry = entry.expect("read repository root entry");
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if skip_root_set.contains(name_str.as_ref()) || scan_root_set.contains(name_str.as_ref()) {
            continue;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .unwrap_or_else(|e| panic!("failed to stat {}: {e}", path.display()));
        if file_type.is_file() {
            files.push(path);
        } else if file_type.is_dir() {
            collect_files(&path, &mut files);
        } else if file_type.is_symlink() {
            panic!("unexpected root symlink: {}", path.display());
        }
    }
    files.sort();

    let mut webcodex_violations = Vec::new();
    let mut t3_violations = Vec::new();

    for file in files {
        if is_binary_file(&file) {
            continue;
        }
        let rel = file
            .strip_prefix(&manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("failed to read UTF-8 source file {rel}: {e}"));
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
