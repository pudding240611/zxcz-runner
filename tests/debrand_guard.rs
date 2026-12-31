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
    // Security masking / Landlock tests covering legacy `/etc/webcodex`.
    "crates/zxcz-process/src/linux_namespace.rs",
    "crates/zxcz-process/src/linux_sandbox.rs",
    "crates/zxcz-process/tests/managed_child.rs",
    // Legacy security denylist & env scrubbing unit tests.
    "crates/zxcz-core/src/server_environment.rs",
    "crates/zxcz-core/src/sensitive_paths.rs",
    "crates/zxcz-core/src/desktop_runtime_contract/tests.rs",
    // Legacy config / DB / env / systemd / token compatibility tests.
    "src/config.rs",
    "src/runtime_http_tests.rs",
    "src/mcp_tests/zxcz_v1.rs",
    "src/mcp_tests/http_transport.rs",
    "src/mcp_tests/project_discovery.rs",
    "src/server_shutdown/tests.rs",
    "src/test_support.rs",
    "src/tool_request_trace/diagnostics/tests.rs",
    "src/tool_runtime/tests/cli_runtime_projection.rs",
    "src/tool_runtime/tests/cli_runtime_snapshots/README.md",
    "src/tool_runtime/tests/files/artifacts_and_reads.rs",
    "src/tool_runtime/tests/files/listing_and_parsing.rs",
    "src/tool_runtime/tests/files/search.rs",
    "src/tool_runtime/tests/git/diff_hunks.rs",
    "src/tool_runtime/tests/git/read_and_review.rs",
    "src/tool_runtime/tests/git/show_changes.rs",
    "src/tool_runtime/tests/hygiene.rs",
    "src/tool_runtime/tests/jobs.rs",
    "src/tool_runtime/tests/metadata.rs",
    "src/tool_runtime/tests/observe_jobs.rs",
    "src/tool_runtime/tests/process.rs",
    "src/tool_runtime/tests/project_references.rs",
    "src/tool_runtime/tests/reconnect.rs",
    "src/tool_runtime/tests/schema/definitions.rs",
    "src/tool_runtime/tests/schema/discovery.rs",
    "src/tool_runtime/tests/search_project_texts.rs",
    "src/tool_runtime/tests/support/files.rs",
    "src/tool_runtime/tests/support/runner.rs",
    "src/tool_runtime/tests/targeted_inventory.rs",
    "src/tool_runtime/tests/targeted_inventory/bounded_discovery.rs",
    "crates/zxcz-admin/src/tests.rs",
    "crates/zxcz-cli/src/environment/tests.rs",
    "crates/zxcz-cli/src/zxcz_cli/controller.rs",
    "crates/zxcz-cli/src/zxcz_cli/profiles.rs",
    "crates/zxcz-cli/src/zxcz_cli/server.rs",
    "crates/zxcz-cli/src/zxcz_cli/service.rs",
    "crates/zxcz-cli/src/zxcz_cli/test_support.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/controller_runner_observation.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/controller_tui.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/ops.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/profiles.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/server/env.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/server/init.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/server/service.rs",
    "crates/zxcz-cli/src/zxcz_cli/tests/server/status.rs",
    "crates/zxcz-environment/src/engine/tests.rs",
    "crates/zxcz-environment/src/inventory/tests/diagnostic_configuration.rs",
    "crates/zxcz-environment/src/unified_update/install/prepare/native_tests.rs",
    "crates/zxcz-environment/src/unified_update/tests.rs",
    "crates/zxcz-environment/src/upgrade.rs",
    "crates/zxcz-runner-registry/src/tests.rs",
    "crates/zxcz-runner-registry/src/tests/project_projection.rs",
    "crates/zxcz-runner/src/main_tests.rs",
    "crates/zxcz-runner/src/main_tests/dispatch_shell.rs",
    "crates/zxcz-runner/src/main_tests/host_privacy.rs",
    "crates/zxcz-runner/src/main_tests/isolated_env.rs",
    "crates/zxcz-runner/src/main_tests/runner_config.rs",
    "crates/zxcz-runner/src/main_tests/shell_config.rs",
    "crates/zxcz-runner/src/main_tests/shell_profiles.rs",
    "crates/zxcz-runner/src/zxcz_runner/job_manager_tests.rs",
    "crates/zxcz-runner/src/zxcz_runner/shell/desktop_mcp_env_tests.rs",
    "crates/zxcz-runner/src/zxcz_runner/shell_tests.rs",
    "crates/zxcz-runner/src/zxcz_runner/transport_tests/transport_semantics.rs",
    "crates/zxcz-store/src/db_tests.rs",
    "crates/zxcz-store/src/project_reference_tests.rs",
    "crates/zxcz-store/src/schema_compatibility_tests.rs",
    "crates/zxcz-tool-contracts/src/test_support.rs",
    "crates/zxcz-tool-contracts/src/tests/tool_call_contracts.rs",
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

    assert!(
        t3_violations.is_empty(),
        "forbidden t3code/t3-code brand references found in: {t3_violations:#?}"
    );
    assert!(
        webcodex_violations.is_empty(),
        "unexpected webcodex brand references found outside legacy_compat allowlist: {webcodex_violations:#?}"
    );
}
