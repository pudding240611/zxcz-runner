use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zxcz_core::runner_operation::RunnerProjectOperation;
use zxcz_runner_config::paths::paths_equal;

use super::super::config::RunnerPolicy;
use super::super::job_manager::JobManager;
use super::super::shell::canonicalize_existing;
use super::catalog::{
    effective_registration_source, parse_runner_project_toml, project_lineage, project_revision,
    project_root_fingerprint, project_wire_kind, run_git_bounded,
    AUTO_REGISTERED_REGISTRATION_SOURCE,
};
use super::lifecycle::{lifecycle_config_path, unregister_project_config, ProjectUnregisterError};
use super::registration::{
    bounded_project_name, build_project_toml_with_registration_source, choose_auto_project_id,
    load_project_files_for_path_resolution, projects_matching_canonical_path,
    resolve_managed_source_project, sanitized_project_basename, toml_basic_string,
    validate_model_network_project_ingress_authority, validate_project_op_id,
    validate_project_path_policy, validate_windows_project_root, write_project_toml_atomic,
    ProjectTomlWriteError,
};
use super::{lock_project_registry_write, structured_project_error_cmd, RunnerProjectFile};
use crate::zxcz_runner::output::{ok_cmd, CommandResult};

const MANAGED_WORKTREE_GIT_TIMEOUT: Duration = Duration::from_secs(20);
const MANAGED_WORKTREE_NAMESPACE: &str = ".webcodex-worktrees";

/// The slug is routing text, not recovery identity. Only a registered exact
/// operation establishes whether an occupied path is ours or a collision.
fn choose_managed_destination(
    root: &Path,
    source: &Path,
    operation_id: &str,
    projects: &[RunnerProjectFile],
) -> Result<PathBuf, &'static str> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"webcodex/managed-worktree-routing/v1\0");
    hash.update(operation_id.as_bytes());
    let digest = format!("{:x}", hash.finalize());
    for length in [8, 12, 16, 24, 32, 48, 64] {
        let candidate = root.join(format!(
            "{}-{}",
            sanitized_project_basename(source),
            &digest[..length]
        ));
        match std::fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(_) => return Err("managed_worktree_recovery_conflict"),
            Ok(_) => {}
        }
        let existing =
            canonicalize_existing(&candidate).map_err(|_| "managed_worktree_recovery_conflict")?;
        let matches = projects_matching_canonical_path(projects, &existing);
        let [project] = matches.as_slice() else {
            return Err("managed_worktree_recovery_conflict");
        };
        let other = project
            .managed_operation_id
            .as_deref()
            .filter(|id| project.managed_worktree && uuid::Uuid::parse_str(id).is_ok())
            .ok_or("managed_worktree_recovery_conflict")?;
        if other == operation_id {
            return Ok(candidate);
        }
    }
    Err("managed_worktree_recovery_conflict")
}

fn managed_worktree_error(
    start: Instant,
    error_kind: &'static str,
    state_changed: bool,
    base_ref: Option<&str>,
    base_sha: Option<&str>,
    source_dirty: Option<bool>,
) -> CommandResult {
    structured_project_error_cmd(
        start,
        error_kind,
        state_changed,
        serde_json::json!({
            "base_ref": base_ref,
            "base_sha": base_sha,
            "source_dirty": source_dirty,
        }),
    )
}

/// Run a Git command with isolated global/system config, disabled hooks and
/// fsmonitor, isolated `core.attributesFile` (`* -filter -diff -merge -text
/// -working-tree-encoding`), AND explicit CLI overrides clearing every
/// `filter.<name>.{clean,smudge,process,required}` entry present in the
/// repository config so neither checkout nor `git status` can execute custom
/// repository filters (including in linked worktrees where `info/attributes`
/// lives in shared `commondir`).
fn run_managed_worktree_git_isolated(
    cwd: &Path,
    args: &[&str],
) -> Result<std::process::Output, &'static str> {
    let temp = tempfile::Builder::new()
        .prefix("zxcz-wt-git-")
        .tempdir()
        .map_err(|_| "worktree_git_failed")?;
    let attrs_path = temp.path().join("attributes");
    std::fs::write(
        &attrs_path,
        "* -filter -diff -merge -text -working-tree-encoding\n",
    )
    .map_err(|_| "worktree_git_failed")?;
    let gitconfig_path = temp.path().join("gitconfig");
    std::fs::write(
        &gitconfig_path,
        format!(
            "[core]\n\tfsmonitor = false\n\thooksPath = /dev/null\n\tattributesFile = {}\n",
            attrs_path.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .map_err(|_| "worktree_git_failed")?;

    // Enumerate any repo-configured `filter.<driver>.*` keys via pure config
    // read (never executes filters) so we can neutralize every driver via CLI
    // `-c` overrides (higher precedence than `.git/config`).
    let mut filter_overrides: Vec<String> = Vec::new();
    let mut cfg_cmd = std::process::Command::new("git");
    zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut cfg_cmd);
    let cfg_out = cfg_cmd
        .current_dir(cwd)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &gitconfig_path)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "config",
            "--name-only",
            "--get-regexp",
            "^filter\\.",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|_| "worktree_git_failed")?;
    if cfg_out.status.success() {
        let mut drivers = std::collections::BTreeSet::new();
        for line in String::from_utf8_lossy(&cfg_out.stdout).lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("filter.") {
                if let Some((driver, _key)) = rest.rsplit_once('.') {
                    if !driver.is_empty() {
                        drivers.insert(driver.to_string());
                    }
                }
            }
        }
        for driver in drivers {
            filter_overrides.push(format!("filter.{driver}.clean="));
            filter_overrides.push(format!("filter.{driver}.smudge="));
            filter_overrides.push(format!("filter.{driver}.process="));
            filter_overrides.push(format!("filter.{driver}.required=false"));
        }
    } else if cfg_out.status.code() != Some(1) {
        // `git config --get-regexp` exits 1 when no keys match; any other error fails closed.
        return Err("worktree_git_failed");
    }

    let mut cmd = std::process::Command::new("git");
    zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut cmd);
    cmd.current_dir(cwd)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &gitconfig_path)
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("-c")
        .arg(format!("core.attributesFile={}", attrs_path.display()));
    for ov in &filter_overrides {
        cmd.arg("-c").arg(ov);
    }
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    cmd.output().map_err(|_| "worktree_git_failed")
}

fn managed_worktree_git_text_isolated(path: &Path, args: &[&str]) -> Result<String, &'static str> {
    let output = run_managed_worktree_git_isolated(path, args)?;
    if !output.status.success() {
        return Err("worktree_git_failed");
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_string())
        .map_err(|_| "worktree_git_failed")
}

fn managed_worktree_git_text(path: &Path, args: &[&str]) -> Result<String, &'static str> {
    let mut safe_args = Vec::with_capacity(args.len() + 4);
    safe_args.extend_from_slice(&[
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ]);
    safe_args.extend_from_slice(args);
    let output = run_git_bounded(path, &safe_args, MANAGED_WORKTREE_GIT_TIMEOUT, None)
        .map_err(|_| "worktree_git_failed")?;
    if !output.status.success() || output.stdout_capped || output.stderr_capped {
        return Err("worktree_git_failed");
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_string())
        .map_err(|_| "worktree_git_failed")
}

fn exact_git_commit(source: &Path, base_ref: &str) -> Result<String, &'static str> {
    let commit_ref = format!("{base_ref}^{{commit}}");
    let output = run_git_bounded(
        source,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            commit_ref.as_str(),
        ],
        MANAGED_WORKTREE_GIT_TIMEOUT,
        None,
    )
    .map_err(|_| "base_ref_resolution_failed")?;
    if !output.status.success() || output.stdout_capped {
        return Err("base_ref_resolution_failed");
    }
    let sha = String::from_utf8(output.stdout)
        .map_err(|_| "base_ref_resolution_failed")?
        .trim()
        .to_string();
    if !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("base_ref_resolution_failed");
    }
    Ok(sha.to_ascii_lowercase())
}

fn managed_worktree_namespace_candidate(
    policy: &RunnerPolicy,
    source: &Path,
) -> Result<PathBuf, &'static str> {
    if policy.managed_worktree_root.is_some() {
        let root = validate_configured_managed_worktree_root(policy, Some(source))?;
        return Ok(root);
    }
    let mut roots =
        zxcz_runner_config::paths::canonicalize_usable_allowed_roots(&policy.allowed_roots, source);
    roots.sort_by_key(|root| std::cmp::Reverse(root.components().count()));
    for root in roots {
        if !zxcz_runner_config::paths::path_is_within(source, &root) {
            continue;
        }

        let candidate = root.join(MANAGED_WORKTREE_NAMESPACE);
        if zxcz_runner_config::paths::path_is_within(&candidate, source) {
            continue;
        }
        return Ok(candidate);
    }
    if policy.allow_cwd_anywhere {
        let parent = source.parent().ok_or("managed_worktree_root_unavailable")?;
        let parent =
            canonicalize_existing(parent).map_err(|_| "managed_worktree_root_unavailable")?;
        if !paths_equal(&parent, source) {
            return Ok(parent.join(MANAGED_WORKTREE_NAMESPACE));
        }
    }
    Err("managed_worktree_root_unavailable")
}

fn validate_configured_managed_worktree_root(
    policy: &RunnerPolicy,
    source: Option<&Path>,
) -> Result<PathBuf, &'static str> {
    let Some(configured) = policy.managed_worktree_root.as_ref() else {
        return Err("managed_worktree_root_unavailable");
    };
    let metadata =
        std::fs::symlink_metadata(configured).map_err(|_| "managed_worktree_root_unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("managed_worktree_root_unsafe");
    }
    let root =
        canonicalize_existing(configured).map_err(|_| "managed_worktree_root_unavailable")?;
    if !paths_equal(&root, configured)
        || source.is_some_and(|source| zxcz_runner_config::paths::path_is_within(&root, source))
        || validate_project_path_policy(policy, &root).is_err()
    {
        return Err("managed_worktree_root_unsafe");
    }
    Ok(root)
}

/// Materialize the Runner-owned managed-worktree namespace inside the current
/// Runner filesystem policy. The caller never selects this destination, but the
/// resulting Project must remain usable by the ordinary file/shell/process paths,
/// which continue to enforce `allowed_roots`.
fn ensure_managed_worktree_root(
    policy: &RunnerPolicy,
    source: &Path,
) -> Result<PathBuf, &'static str> {
    if policy.managed_worktree_root.is_some() {
        return managed_worktree_namespace_candidate(policy, source);
    }
    let candidate = managed_worktree_namespace_candidate(policy, source)?;
    match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("managed_worktree_root_unsafe");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::create_dir(&candidate) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("managed_worktree_root_unavailable"),
            }
        }
        Err(_) => return Err("managed_worktree_root_unavailable"),
    }

    let root =
        canonicalize_existing(&candidate).map_err(|_| "managed_worktree_root_unavailable")?;
    if !paths_equal(&root, &candidate)
        || validate_project_path_policy(policy, &root).is_err()
        || zxcz_runner_config::paths::path_is_within(&root, source)
    {
        return Err("managed_worktree_root_unsafe");
    }
    Ok(root)
}
fn valid_project_root_fingerprint(value: &str) -> bool {
    value
        .strip_prefix(zxcz_core::runner_protocol::PROJECT_ROOT_FINGERPRINT_PREFIX)
        .is_some_and(|digest| {
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// Render an already-authorized managed-worktree destination for Git's CLI.
///
/// Rust canonicalization commonly returns `\\?\C:\...` on Windows. Win32
/// filesystem APIs accept that identity, but Git for Windows does not reliably
/// accept the verbatim-disk spelling as a `git worktree add` destination. Keep
/// canonical PathBuf values for policy, registry, recovery, and identity checks;
/// only the child-process argv gets the equivalent ordinary local-disk spelling.
pub(super) fn managed_worktree_git_cli_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn source_mentions_worktree_path(source: &Path, worktree: &Path) -> Result<bool, &'static str> {
    let listing = managed_worktree_git_text(source, &["worktree", "list", "--porcelain"])?;
    Ok(listing
        .lines()
        .filter_map(|line| line.strip_prefix("worktree "))
        .any(|path| paths_equal(Path::new(path), worktree)))
}

fn managed_worktree_project_toml(
    id: &str,
    name: &str,
    worktree: &str,
    source: &str,
    source_project_id: &str,
    source_root_fingerprint: &str,
    base_ref: &str,
    base_sha: &str,
    operation_id: &str,
) -> String {
    let mut content = build_project_toml_with_registration_source(
        id,
        name,
        worktree,
        Some(AUTO_REGISTERED_REGISTRATION_SOURCE),
        &None,
        true,
    );
    content.push_str("managed_worktree = true\n");
    content.push_str(&format!(
        "registration_incarnation = \"{}\"\n",
        uuid::Uuid::new_v4()
    ));
    content.push_str(&format!("managed_source = {}\n", toml_basic_string(source)));
    content.push_str(&format!(
        "managed_source_project_id = {}\n",
        toml_basic_string(source_project_id)
    ));
    content.push_str(&format!(
        "managed_source_root_fingerprint = {}\n",
        toml_basic_string(source_root_fingerprint)
    ));
    content.push_str(&format!(
        "managed_base_ref = {}\n",
        toml_basic_string(base_ref)
    ));
    content.push_str(&format!(
        "managed_base_sha = {}\n",
        toml_basic_string(base_sha)
    ));
    content.push_str(&format!(
        "managed_operation_id = {}\n",
        toml_basic_string(operation_id)
    ));
    content
}

fn managed_worktree_success(
    start: Instant,
    client_id: &str,
    project: &RunnerProjectFile,
    worktree: &Path,
    base_ref: &str,
    base_sha: &str,
    source_dirty: bool,
    outcome: &'static str,
    registered: bool,
    changed: bool,
) -> CommandResult {
    ok_cmd(
        start,
        serde_json::json!({
            "id": format!("agent:{}:{}", client_id, project.id),
            "agent_project_id": project.id,
            "client_id": client_id,
            "name": project.name,
            "path": worktree.to_string_lossy(),
            "kind": project_wire_kind(project),
            "registration_source": effective_registration_source(project).as_str(),
            "description": project.description,
            "allow_patch": project.allow_patch,
            "disabled": project.disabled,
            "revision": project_revision(project),
            "root_fingerprint": project_root_fingerprint(worktree),
            "registration_incarnation": project.registration_incarnation,
            "lineage": project_lineage(project),
            "source": "managed_worktree",
            "outcome": outcome,
            "registered": registered,
            "created_config": registered,
            "changed": changed,
            "recovered": outcome == "managed_worktree_recovered",
            "managed": true,
            "base_ref": base_ref,
            "base_sha": base_sha,
            "source_dirty": source_dirty,
        }),
    )
}

fn resume_managed_worktree(
    start: Instant,
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    source_root: &Path,
    source_dirty: bool,
    requested_base_ref: Option<&str>,
    resume_project_id: &str,
) -> CommandResult {
    if policy.managed_worktree_root.is_some()
        && validate_configured_managed_worktree_root(policy, Some(source_root)).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_root_unsafe",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    }
    if validate_project_op_id(resume_project_id).is_err() {
        return managed_worktree_error(
            start,
            "invalid_request",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    }
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                requested_base_ref,
                None,
                Some(source_dirty),
            )
        }
    };
    let Some(project) = projects
        .iter()
        .find(|project| project.id == resume_project_id)
        .cloned()
    else {
        return managed_worktree_error(
            start,
            "managed_worktree_resume_mismatch",
            false,
            requested_base_ref,
            None,
            Some(source_dirty),
        );
    };
    let stored_base_sha = project.managed_base_sha.as_deref().filter(|sha| {
        matches!(sha.len(), 40 | 64) && sha.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    let stored_source = project
        .managed_source
        .as_deref()
        .and_then(|path| canonicalize_existing(Path::new(path)).ok());
    if project.disabled
        || !project.managed_worktree
        || stored_base_sha.is_none()
        || stored_source
            .as_ref()
            .is_none_or(|source| !paths_equal(source, source_root))
    {
        return managed_worktree_error(
            start,
            "managed_worktree_resume_mismatch",
            false,
            requested_base_ref,
            stored_base_sha,
            Some(source_dirty),
        );
    }
    if let (Some(stored_source_project_id), Some(stored_source_root_fingerprint)) = (
        project.managed_source_project_id.as_deref(),
        project.managed_source_root_fingerprint.as_deref(),
    ) {
        let current_lineage = resolve_managed_source_project(&projects, source_root);
        if current_lineage.as_ref().is_err()
            || current_lineage
                .as_ref()
                .is_ok_and(|(source_project_id, source_root_fingerprint)| {
                    source_project_id != stored_source_project_id
                        || source_root_fingerprint != stored_source_root_fingerprint
                })
        {
            return managed_worktree_error(
                start,
                "managed_worktree_resume_mismatch",
                false,
                requested_base_ref,
                stored_base_sha,
                Some(source_dirty),
            );
        }
    }
    let base_sha = stored_base_sha.expect("validated managed base SHA");
    if let Some(base_ref) = requested_base_ref {
        match exact_git_commit(source_root, base_ref) {
            Ok(resolved) if resolved == base_sha => {}
            Ok(_) => {
                return managed_worktree_error(
                    start,
                    "managed_worktree_resume_base_mismatch",
                    false,
                    Some(base_ref),
                    Some(base_sha),
                    Some(source_dirty),
                )
            }
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(base_ref),
                    Some(base_sha),
                    Some(source_dirty),
                )
            }
        }
    }
    let worktree = match canonicalize_existing(Path::new(&project.path)) {
        Ok(worktree) => worktree,
        Err(_) => {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    // Persisted provenance proves identity, not current filesystem authority.
    // Re-apply the current Runner policy so narrowing allowed_roots takes effect
    // for exact resume just as it does for ordinary Projects.
    if validate_windows_project_root(&worktree).is_err()
        || validate_project_path_policy(policy, &worktree).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_recovery_conflict",
            false,
            project.managed_base_ref.as_deref(),
            Some(base_sha),
            Some(source_dirty),
        );
    }
    let head = match managed_worktree_git_text(&worktree, &["rev-parse", "HEAD"]) {
        Ok(head) => head,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    let listed = match source_mentions_worktree_path(source_root, &worktree) {
        Ok(listed) => listed,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                project.managed_base_ref.as_deref(),
                Some(base_sha),
                Some(source_dirty),
            )
        }
    };
    let head_descends_from_base = if head == base_sha {
        true
    } else {
        match run_git_bounded(
            &worktree,
            &["merge-base", "--is-ancestor", base_sha, head.as_str()],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            None,
        ) {
            Ok(output) => output.status.success(),
            Err(_) => false,
        }
    };
    if !head_descends_from_base || !listed {
        return managed_worktree_error(
            start,
            "managed_worktree_recovery_conflict",
            false,
            project.managed_base_ref.as_deref(),
            Some(base_sha),
            Some(source_dirty),
        );
    }
    let projected_base_ref = project
        .managed_base_ref
        .as_deref()
        .unwrap_or(requested_base_ref.unwrap_or("HEAD"));
    managed_worktree_success(
        start,
        client_id,
        &project,
        &worktree,
        projected_base_ref,
        base_sha,
        source_dirty,
        "managed_worktree_recovered",
        false,
        false,
    )
}

/// Internal Server↔Runner operation that owns Git/ref/path semantics for managed
/// worktrees. It is intentionally not model-visible; successful output is fed
/// back through the ordinary registered runtime Project authority path.
pub(crate) fn handle_prepare_managed_worktree_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _registry_guard = lock_project_registry_write();
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|payload| payload.as_object().cloned())
    else {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    };
    // Optional project-share parent-root grant forwarded by the Server. It
    // authorizes the *source* the worktree derives from, judged on the
    // Runner's own canonical resolution before any side effect; the derived
    // sibling destination is a Runner-owned namespace and is not required to
    // live inside the grant. Ordinary credentials omit the field and keep the
    // exact previous payload. Malformed scopes fail closed.
    let granted_roots = match payload.get("project_root_scopes") {
        None => None,
        Some(serde_json::Value::Array(items)) => {
            if items.is_empty() {
                return managed_worktree_error(start, "invalid_request", false, None, None, None);
            }
            let mut roots = Vec::with_capacity(items.len());
            for item in items {
                let Some(root) = item.as_str().filter(|root| {
                    !root.is_empty() && !root.contains('\0') && Path::new(root).is_absolute()
                }) else {
                    return managed_worktree_error(
                        start,
                        "invalid_request",
                        false,
                        None,
                        None,
                        None,
                    );
                };
                roots.push(PathBuf::from(root));
            }
            Some(roots)
        }
        Some(_) => {
            return managed_worktree_error(start, "invalid_request", false, None, None, None)
        }
    };
    let expected_field_counts = if granted_roots.is_some() {
        [5usize, 7]
    } else {
        [4usize, 6]
    };
    if !expected_field_counts.contains(&payload.len()) {
        return managed_worktree_error(start, "invalid_request", false, None, None, None);
    }
    let Some(path) = payload
        .get("path")
        .and_then(serde_json::Value::as_str)
        .filter(|path| !path.is_empty() && !path.contains('\0') && Path::new(path).is_absolute())
    else {
        return managed_worktree_error(start, "invalid_project_path", false, None, None, None);
    };
    let requested_base_ref = match payload.get("base_ref") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value))
            if !value.trim().is_empty() && value.len() <= 1024 && !value.contains('\0') =>
        {
            Some(value.clone())
        }
        _ => return managed_worktree_error(start, "invalid_base_ref", false, None, None, None),
    };
    let base_ref = requested_base_ref
        .clone()
        .unwrap_or_else(|| "HEAD".to_string());
    let resume_project_id = match payload.get("resume_project_id") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
        _ => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    let Some(operation_id) = payload
        .get("operation_id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| uuid::Uuid::parse_str(value).is_ok())
    else {
        return managed_worktree_error(
            start,
            "invalid_request",
            false,
            Some(&base_ref),
            None,
            None,
        );
    };
    let expected_source_identity = match (
        payload.get("expected_source_project_id"),
        payload.get("expected_source_root_fingerprint"),
    ) {
        (None, None) => None,
        (
            Some(serde_json::Value::String(project_id)),
            Some(serde_json::Value::String(root_fingerprint)),
        ) if validate_project_op_id(project_id).is_ok()
            && valid_project_root_fingerprint(root_fingerprint) =>
        {
            Some((project_id.as_str(), root_fingerprint.as_str()))
        }
        _ => {
            return managed_worktree_error(
                start,
                "invalid_request",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    if validate_windows_project_root(Path::new(path)).is_err() {
        return managed_worktree_error(
            start,
            "invalid_project_path",
            false,
            Some(&base_ref),
            None,
            None,
        );
    }
    if let Err(error_kind) =
        validate_model_network_project_ingress_authority(policy, Path::new(path))
    {
        return managed_worktree_error(start, error_kind, false, Some(&base_ref), None, None);
    }
    let source = match canonicalize_existing(Path::new(path)) {
        Ok(source) if source.is_dir() && source.to_str().is_some() => source,
        _ => {
            return managed_worktree_error(
                start,
                "project_path_not_found",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    if validate_windows_project_root(&source).is_err()
        || validate_project_path_policy(policy, &source).is_err()
    {
        return managed_worktree_error(
            start,
            "path_outside_allowed_roots",
            false,
            Some(&base_ref),
            None,
            None,
        );
    }
    if let Some(granted_roots) = &granted_roots {
        // Share-grant admission is judged on the Runner's own canonical
        // resolution of the source before any git invocation or registry
        // write: a source that resolved inside the grant at Server-fence time
        // but elsewhere here fails closed. Roots are compared in canonical form
        // too, so unresolved text or a Windows verbatim prefix cannot decide it;
        // an unresolvable root stays denied. The derived worktree destination is
        // not part of this check; allowed_roots above still governs it.
        let admitted = granted_roots.iter().any(|root| {
            zxcz_runner_config::paths::canonicalize_project_candidate(root, &source)
                .is_some_and(|root| zxcz_runner_config::paths::path_is_within(&source, &root))
        });
        if !admitted {
            return managed_worktree_error(
                start,
                "project_path_outside_granted_roots",
                false,
                Some(&base_ref),
                None,
                None,
            );
        }
    }
    let source_root = match managed_worktree_git_text(&source, &["rev-parse", "--show-toplevel"])
        .ok()
        .and_then(|root| canonicalize_existing(Path::new(&root)).ok())
    {
        Some(root) if paths_equal(&root, &source) => root,
        _ => {
            return managed_worktree_error(
                start,
                "source_not_git_repository",
                false,
                Some(&base_ref),
                None,
                None,
            )
        }
    };
    let source_dirty =
        match managed_worktree_git_text_isolated(&source_root, &["status", "--porcelain"]) {
            Ok(status) => !status.is_empty(),
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "source_git_status_failed",
                    false,
                    Some(&base_ref),
                    None,
                    None,
                )
            }
        };
    let source_projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                None,
                Some(source_dirty),
            )
        }
    };
    let (source_project_id, source_root_fingerprint) =
        match resolve_managed_source_project(&source_projects, &source_root) {
            Ok(lineage) => lineage,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(&base_ref),
                    None,
                    Some(source_dirty),
                )
            }
        };
    // Validated before the resume short-circuit so a resume is anchored to the
    // registered source identity too, not only to the stored source path.
    if expected_source_identity.is_some_and(|(expected_project_id, expected_root_fingerprint)| {
        expected_project_id != source_project_id
            || expected_root_fingerprint != source_root_fingerprint
    }) {
        return structured_project_error_cmd(
            start,
            "managed_worktree_source_identity_changed",
            false,
            serde_json::json!({
                "base_ref": base_ref,
                "source_dirty": source_dirty,
                "source_project_id": source_project_id,
                "source_root_fingerprint": source_root_fingerprint,
            }),
        );
    }
    if let Some(resume_project_id) = resume_project_id {
        return resume_managed_worktree(
            start,
            policy,
            project_registry_dir,
            client_id,
            &source_root,
            source_dirty,
            requested_base_ref.as_deref(),
            resume_project_id,
        );
    }
    let base_sha = match exact_git_commit(&source_root, &base_ref) {
        Ok(sha) => sha,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                None,
                Some(source_dirty),
            )
        }
    };
    let managed_root = match ensure_managed_worktree_root(policy, &source_root) {
        Ok(root) => root,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                false,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    let destination =
        match load_project_files_for_path_resolution(project_registry_dir).and_then(|projects| {
            choose_managed_destination(&managed_root, &source_root, operation_id, &projects)
        }) {
            Ok(path) => path,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    false,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
    let mut created_worktree = false;
    let canonical_worktree = if destination.exists() {
        let Ok(existing) = canonicalize_existing(&destination) else {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        };
        let head = match managed_worktree_git_text(&existing, &["rev-parse", "HEAD"]) {
            Ok(head) => head,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let listed = match source_mentions_worktree_path(&source_root, &existing) {
            Ok(listed) => listed,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        if head != base_sha || !listed {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        existing
    } else {
        match source_mentions_worktree_path(&source_root, &destination) {
            Ok(true) => {
                return managed_worktree_error(
                    start,
                    "managed_worktree_recovery_conflict",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
            Ok(false) => {}
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    false,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        }
        let destination_string = managed_worktree_git_cli_path(&destination);
        // Step 1: create worktree metadata without checking out any files.
        let add_result = run_managed_worktree_git_isolated(
            &source_root,
            &[
                "worktree",
                "add",
                "--no-checkout",
                "--detach",
                destination_string.as_str(),
                base_sha.as_str(),
            ],
        );
        // Step 2: materialize files using isolated global config + attributes
        // + CLI filter overrides (never mutating shared `commondir/info/attributes`).
        let add_result = match add_result {
            Ok(output) if output.status.success() => run_managed_worktree_git_isolated(
                &destination,
                &["checkout", "--force", "--quiet", "HEAD"],
            ),
            other => other,
        };
        match &add_result {
            Ok(output) if output.status.success() => created_worktree = true,
            Ok(_) if !destination.exists() => {
                return match source_mentions_worktree_path(&source_root, &destination) {
                    Ok(false) => managed_worktree_error(
                        start,
                        "worktree_creation_failed",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Ok(true) => managed_worktree_error(
                        start,
                        "managed_worktree_recovery_conflict",
                        true,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Err(_) => managed_worktree_error(
                        start,
                        "operation_indeterminate",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                };
            }
            Err(_) if !destination.exists() => {
                return match source_mentions_worktree_path(&source_root, &destination) {
                    Ok(true) => managed_worktree_error(
                        start,
                        "managed_worktree_recovery_conflict",
                        true,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                    Ok(false) | Err(_) => managed_worktree_error(
                        start,
                        "operation_indeterminate",
                        false,
                        Some(&base_ref),
                        Some(&base_sha),
                        Some(source_dirty),
                    ),
                };
            }
            Ok(_) | Err(_) => {}
        }
        let worktree = match canonicalize_existing(&destination) {
            Ok(worktree) => worktree,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let head = match managed_worktree_git_text(&worktree, &["rev-parse", "HEAD"]) {
            Ok(head) => head,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        let listed = match source_mentions_worktree_path(&source_root, &worktree) {
            Ok(listed) => listed,
            Err(_) => {
                return managed_worktree_error(
                    start,
                    "operation_indeterminate",
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
        if head != base_sha || !listed {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        worktree
    };
    if canonical_worktree
        .parent()
        .is_none_or(|parent| !paths_equal(parent, &managed_root))
        || validate_project_path_policy(policy, &canonical_worktree).is_err()
    {
        return managed_worktree_error(
            start,
            "managed_worktree_root_unsafe",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    }
    let projects = match load_project_files_for_path_resolution(project_registry_dir) {
        Ok(projects) => projects,
        Err(error) => {
            return managed_worktree_error(
                start,
                error,
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    let matches = projects_matching_canonical_path(&projects, &canonical_worktree);
    if matches.len() > 1 {
        return managed_worktree_error(
            start,
            "ambiguous_project_path",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    }
    if let Some(project) = matches.into_iter().next() {
        let same_operation = project.managed_worktree
            && project.managed_operation_id.as_deref() == Some(operation_id)
            && project.managed_base_sha.as_deref() == Some(base_sha.as_str())
            && project.managed_source.as_deref() == source_root.to_str()
            && project.managed_source_project_id.as_deref() == Some(source_project_id.as_str())
            && project.managed_source_root_fingerprint.as_deref()
                == Some(source_root_fingerprint.as_str());
        if project.disabled || !same_operation {
            return managed_worktree_error(
                start,
                "managed_worktree_recovery_conflict",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            );
        }
        return managed_worktree_success(
            start,
            client_id,
            &project,
            &canonical_worktree,
            &base_ref,
            &base_sha,
            source_dirty,
            "managed_worktree_recovered",
            false,
            false,
        );
    }
    let project_id =
        match choose_auto_project_id(project_registry_dir, &projects, &canonical_worktree) {
            Ok(id) => id,
            Err(error) => {
                return managed_worktree_error(
                    start,
                    error,
                    true,
                    Some(&base_ref),
                    Some(&base_sha),
                    Some(source_dirty),
                )
            }
        };
    let Some(worktree_string) = canonical_worktree.to_str() else {
        return managed_worktree_error(
            start,
            "invalid_project_path",
            true,
            Some(&base_ref),
            Some(&base_sha),
            Some(source_dirty),
        );
    };
    let source_string = source_root.to_str().expect("validated UTF-8 source path");
    let content = managed_worktree_project_toml(
        &project_id,
        &bounded_project_name(&canonical_worktree),
        worktree_string,
        source_string,
        &source_project_id,
        &source_root_fingerprint,
        &base_ref,
        &base_sha,
        operation_id,
    );
    match write_project_toml_atomic(project_registry_dir, &project_id, &content, false) {
        Ok(_) => {}
        Err(ProjectTomlWriteError::BeforeRename) => {
            return managed_worktree_error(
                start,
                "worktree_registration_failed",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
        Err(ProjectTomlWriteError::AfterRename) => {
            return managed_worktree_error(
                start,
                "operation_indeterminate",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    }
    let project = match parse_runner_project_toml(&content) {
        Ok(project) => project,
        Err(_) => {
            return managed_worktree_error(
                start,
                "operation_indeterminate",
                true,
                Some(&base_ref),
                Some(&base_sha),
                Some(source_dirty),
            )
        }
    };
    managed_worktree_success(
        start,
        client_id,
        &project,
        &canonical_worktree,
        &base_ref,
        &base_sha,
        source_dirty,
        if created_worktree {
            "managed_worktree_created"
        } else {
            "managed_worktree_recovered"
        },
        true,
        true,
    )
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum LiveProcessCwdCheck {
    Clear,
    Busy { pid: u32 },
    ScanFailed,
}

/// Fail-closed scan of `/proc/<pid>/cwd` on Linux to prevent removing a managed
/// worktree directory while a live process still has its working directory
/// inside that worktree.
#[cfg(target_os = "linux")]
fn check_linux_live_process_cwd(worktree: &Path) -> LiveProcessCwdCheck {
    use std::collections::{HashMap, HashSet};
    use std::os::unix::fs::MetadataExt;

    let self_pid = std::process::id();
    let self_sid = unsafe { libc::getsid(0) };
    let self_pgid = unsafe { libc::getpgrp() };
    let self_uid = match std::fs::metadata("/proc/self") {
        Ok(meta) => meta.uid(),
        Err(_) => return LiveProcessCwdCheck::ScanFailed,
    };
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return LiveProcessCwdCheck::ScanFailed,
    };

    // Snapshot (pid -> ppid) so we can detect ALL descendants (arbitrarily deep
    // children/grandchildren/...) of this Runner without any fixed depth cap.
    let mut pids = Vec::new();
    let mut ppid_map: HashMap<u32, u32> = HashMap::new();
    for entry in entries {
        let Ok(entry) = entry else {
            return LiveProcessCwdCheck::ScanFailed;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if let Ok(status) = std::fs::read_to_string(entry.path().join("status")) {
            if let Some(ppid) = status.lines().find_map(|line| {
                line.strip_prefix("PPid:")
                    .and_then(|v| v.trim().parse::<u32>().ok())
            }) {
                ppid_map.insert(pid, ppid);
            }
        }
        pids.push((pid, entry.path()));
    }
    if pids.is_empty() {
        return LiveProcessCwdCheck::ScanFailed;
    }

    let is_descendant_of_self = |start_pid: u32| -> bool {
        let mut cursor = start_pid;
        let mut visited = HashSet::new();
        while visited.insert(cursor) {
            let Some(&parent) = ppid_map.get(&cursor) else {
                return false;
            };
            if parent == self_pid {
                return true;
            }
            if parent == 0 || parent == cursor {
                return false;
            }
            cursor = parent;
        }
        false
    };

    let parse_proc_stat = |proc_dir: &Path| -> Option<(char, u64)> {
        let stat_text = std::fs::read_to_string(proc_dir.join("stat")).ok()?;
        let rparen = stat_text.rfind(')')?;
        let rest = stat_text.get(rparen + 1..)?.trim_start();
        let mut fields = rest.split_whitespace();
        let state = fields.next()?.chars().next()?;
        // Field 3 is `state` (index 0 in `rest`); field 22 is `starttime` (index 19 in `rest`).
        let starttime = fields.nth(18)?.parse::<u64>().ok()?;
        Some((state, starttime))
    };
    let self_starttime = parse_proc_stat(Path::new("/proc/self")).map(|(_, st)| st);
    let proc_is_exited_or_zombie = |proc_dir: &Path| -> bool {
        if !proc_dir.exists() {
            return true;
        }
        match std::fs::read_to_string(proc_dir.join("stat")) {
            Ok(stat_text) => stat_text
                .rfind(')')
                .and_then(|idx| stat_text.get(idx + 1..))
                .and_then(|rest| rest.trim_start().chars().next())
                .is_some_and(|state| matches!(state, 'Z' | 'X' | 'x')),
            Err(err) => matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)),
        }
    };

    for (pid, proc_dir) in pids {
        if pid == self_pid {
            continue;
        }
        let cwd_link = proc_dir.join("cwd");
        match std::fs::read_link(&cwd_link) {
            Ok(target) => {
                if zxcz_runner_config::paths::path_is_within(&target, worktree) {
                    return LiveProcessCwdCheck::Busy { pid };
                }
                if let Ok(canonical) = std::fs::canonicalize(&target) {
                    if zxcz_runner_config::paths::path_is_within(&canonical, worktree) {
                        return LiveProcessCwdCheck::Busy { pid };
                    }
                }
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)) => {
                // Skip ONLY if the process is confirmed exited or a dead/zombie
                // (`Z`/`X`) entry; a live process whose cwd was unlinked still
                // yields ENOENT on `/proc/<pid>/cwd` and must fail closed.
                if !proc_is_exited_or_zombie(&proc_dir) {
                    return LiveProcessCwdCheck::ScanFailed;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                if proc_is_exited_or_zombie(&proc_dir) {
                    continue;
                }
                // Fail closed on ANY descendant (any depth) or same-session/pgid
                // process whose cwd cannot be inspected.
                let pid_i32 = pid as libc::pid_t;
                let same_session_or_pgid = (self_sid > 0
                    && unsafe { libc::getsid(pid_i32) } == self_sid)
                    || (self_pgid > 0 && unsafe { libc::getpgid(pid_i32) } == self_pgid);
                if is_descendant_of_self(pid) || same_session_or_pgid {
                    return LiveProcessCwdCheck::ScanFailed;
                }
                match std::fs::metadata(&proc_dir) {
                    Ok(meta) if meta.uid() != self_uid => {
                        // Process owned by another OS user (e.g. root PID 1).
                    }
                    Ok(_) => {
                        // For same-UID non-dumpable processes in a distinct
                        // session/pgid, allow skipping ONLY pre-existing host
                        // daemons (such as systemd --user / gpg-agent) that
                        // started strictly before this Runner process; any
                        // concurrent/newer unreadable live process fails closed.
                        match (self_starttime, parse_proc_stat(&proc_dir)) {
                            (Some(runner_start), Some((state, proc_start)))
                                if !matches!(state, 'Z' | 'X' | 'x')
                                    && proc_start < runner_start => {}
                            _ => return LiveProcessCwdCheck::ScanFailed,
                        }
                    }
                    Err(meta_err)
                        if matches!(
                            meta_err.raw_os_error(),
                            Some(libc::ENOENT) | Some(libc::ESRCH)
                        ) && !proc_dir.exists() =>
                    {
                        // Confirmed exited.
                    }
                    _ => return LiveProcessCwdCheck::ScanFailed,
                }
            }
            Err(_) => {
                // Any non-exit IO error fails closed.
                return LiveProcessCwdCheck::ScanFailed;
            }
        }
    }
    LiveProcessCwdCheck::Clear
}

/// Controlled Hub-only removal of a Runner-managed Git worktree.
///
/// Enforces:
/// 1. Target project is registered and has `managed_worktree = true`.
/// 2. No active or queued Runner jobs reference the project or its worktree path.
/// 3. On Linux, fail-closed scan of `/proc/<pid>/cwd` confirms no live process
///    is currently positioned inside the worktree directory.
/// 4. Unless `force == true`, refuses to delete a dirty worktree before mutating
///    either Git or the project registry.
pub(crate) fn handle_remove_managed_worktree_operation(
    policy: &RunnerPolicy,
    project_registry_dir: &Path,
    client_id: &str,
    jobs: &JobManager,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let _registry_guard = lock_project_registry_write();
    let Some(payload) = serde_json::from_str::<serde_json::Value>(&operation.payload)
        .ok()
        .and_then(|value| value.as_object().cloned())
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let Some(project_id) = payload
        .get("project_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| validate_project_op_id(id).is_ok())
    else {
        return structured_project_error_cmd(
            start,
            "invalid_request",
            false,
            serde_json::json!({}),
        );
    };
    let force = match payload.get("force") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(flag)) => *flag,
        Some(_) => {
            return structured_project_error_cmd(
                start,
                "invalid_request",
                false,
                serde_json::json!({}),
            );
        }
    };
    let expected_registration_incarnation = match payload.get("expected_registration_incarnation") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
        Some(_) => {
            return structured_project_error_cmd(
                start,
                "invalid_request",
                false,
                serde_json::json!({}),
            );
        }
    };
    let expected_root_fingerprint = match payload.get("expected_root_fingerprint") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) if valid_project_root_fingerprint(value) => {
            Some(value.as_str())
        }
        Some(_) => {
            return structured_project_error_cmd(
                start,
                "invalid_request",
                false,
                serde_json::json!({}),
            );
        }
    };
    for key in payload.keys() {
        if !matches!(
            key.as_str(),
            "project_id"
                | "force"
                | "expected_registration_incarnation"
                | "expected_root_fingerprint"
        ) {
            return structured_project_error_cmd(
                start,
                "invalid_request",
                false,
                serde_json::json!({}),
            );
        }
    }

    let config_path = match lifecycle_config_path(project_registry_dir, project_id) {
        Ok(path) => path,
        Err(_) => {
            return structured_project_error_cmd(
                start,
                "invalid_request",
                false,
                serde_json::json!({}),
            );
        }
    };
    let config_content = match std::fs::read_to_string(&config_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return structured_project_error_cmd(
                start,
                "project_not_found",
                false,
                serde_json::json!({ "project_id": project_id }),
            );
        }
        Err(_) => {
            return structured_project_error_cmd(
                start,
                "project_registry_read_failed",
                false,
                serde_json::json!({ "project_id": project_id }),
            );
        }
    };
    let project = match parse_runner_project_toml(&config_content) {
        Ok(project) => project,
        Err(_) => {
            return structured_project_error_cmd(
                start,
                "project_registry_read_failed",
                false,
                serde_json::json!({ "project_id": project_id }),
            );
        }
    };
    if !project.managed_worktree {
        return structured_project_error_cmd(
            start,
            "not_managed_worktree",
            false,
            serde_json::json!({ "project_id": project_id }),
        );
    }
    if let Some(expected_incarnation) = expected_registration_incarnation {
        if project.registration_incarnation.as_deref() != Some(expected_incarnation) {
            return structured_project_error_cmd(
                start,
                "managed_worktree_identity_changed",
                false,
                serde_json::json!({ "project_id": project_id }),
            );
        }
    }
    let Some(source_raw) = project.managed_source.as_deref() else {
        return structured_project_error_cmd(
            start,
            "managed_worktree_source_missing",
            false,
            serde_json::json!({ "project_id": project_id }),
        );
    };
    let source_root = match canonicalize_existing(Path::new(source_raw)) {
        Ok(path) => path,
        Err(_) => {
            return structured_project_error_cmd(
                start,
                "managed_worktree_source_missing",
                false,
                serde_json::json!({ "project_id": project_id }),
            );
        }
    };

    let worktree_raw = Path::new(&project.path);
    let worktree_exists = worktree_raw.exists();
    let worktree_canonical = if worktree_exists {
        match canonicalize_existing(worktree_raw) {
            Ok(path) => path,
            Err(_) => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_root_unsafe",
                    false,
                    serde_json::json!({ "project_id": project_id }),
                );
            }
        }
    } else {
        worktree_raw.to_path_buf()
    };

    if worktree_exists
        && (validate_windows_project_root(&worktree_canonical).is_err()
            || validate_project_path_policy(policy, &worktree_canonical).is_err())
    {
        return structured_project_error_cmd(
            start,
            "managed_worktree_root_unsafe",
            false,
            serde_json::json!({ "project_id": project_id }),
        );
    }
    if worktree_exists {
        if let Some(expected_fp) = expected_root_fingerprint {
            if project_root_fingerprint(&worktree_canonical) != expected_fp {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_identity_changed",
                    false,
                    serde_json::json!({ "project_id": project_id }),
                );
            }
        }
    }

    // 1. Atomically verify no active/queued Runner job targets this worktree
    //    AND install a deletion fence under `JobManager.lifecycle` so no new
    //    job can be admitted or started while removal runs.
    let Some(_removal_fence) =
        jobs.try_begin_worktree_removal(client_id, project_id, &worktree_canonical)
    else {
        return structured_project_error_cmd(
            start,
            "managed_worktree_busy_active_jobs",
            false,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree_canonical.to_string_lossy(),
            }),
        );
    };

    // 2. On Linux, fail-closed scan of /proc/<pid>/cwd for live processes inside the worktree.
    #[cfg(target_os = "linux")]
    if worktree_exists {
        match check_linux_live_process_cwd(&worktree_canonical) {
            LiveProcessCwdCheck::Clear => {}
            LiveProcessCwdCheck::Busy { pid } => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_busy_live_process",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                        "pid": pid,
                    }),
                );
            }
            LiveProcessCwdCheck::ScanFailed => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_proc_scan_failed",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
        }
    }

    // 3. When force == false and the worktree still exists, check cleanliness
    //    and ensure HEAD has no unreferenced commits on a detached HEAD before mutating.
    //    Force status.showUntrackedFiles=all so repo-local config cannot hide untracked files.
    if worktree_exists && !force {
        match managed_worktree_git_text_isolated(
            &worktree_canonical,
            &[
                "-c",
                "status.showUntrackedFiles=all",
                "status",
                "--porcelain",
                "--untracked-files=all",
            ],
        ) {
            Ok(status) if !status.is_empty() => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_dirty",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
            Ok(_) => {}
            Err(_) => {
                return structured_project_error_cmd(
                    start,
                    "worktree_git_failed",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
        }
        // Protect commits on a detached HEAD that are not reachable from any
        // persistent ref (branch/tag/remote/checkpoint) or the original base SHA.
        let head_sha = match managed_worktree_git_text(
            &worktree_canonical,
            &["rev-parse", "--verify", "HEAD"],
        ) {
            Ok(sha) => sha,
            Err(_) => {
                return structured_project_error_cmd(
                    start,
                    "worktree_git_failed",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
        };
        // Always verify HEAD is reachable from a persistent ref that will
        // survive worktree removal (even if HEAD == base_sha, since the original
        // branch may have been force-pushed or deleted since creation).
        let reachable = managed_worktree_git_text(
            &source_root,
            &[
                "for-each-ref",
                "--contains",
                head_sha.as_str(),
                "--format=%(refname)",
                "refs/heads",
                "refs/tags",
                "refs/remotes",
                "refs/zxcz/checkpoints",
            ],
        );
        match reachable {
            Ok(refs) if refs.trim().is_empty() => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_unreferenced_commits",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                        "head": head_sha,
                    }),
                );
            }
            Ok(_) => {}
            Err(_) => {
                return structured_project_error_cmd(
                    start,
                    "worktree_git_failed",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
        }
    }

    // 4. Atomically unregister the Runner project TOML BEFORE removing the
    // worktree so no concurrent job dispatch can resolve this project while
    // `git worktree remove` runs, then re-verify no active job slipped in.
    match unregister_project_config(&config_path) {
        Ok(()) => {}
        Err(ProjectUnregisterError::BeforeRename) => {
            return structured_project_error_cmd(
                start,
                "worktree_unregister_failed",
                false,
                serde_json::json!({
                    "project_id": project_id,
                    "path": worktree_canonical.to_string_lossy(),
                }),
            );
        }
        Err(ProjectUnregisterError::AfterRename) => {
            return structured_project_error_cmd(
                start,
                "operation_indeterminate",
                true,
                serde_json::json!({
                    "project_id": project_id,
                    "path": worktree_canonical.to_string_lossy(),
                }),
            );
        }
    }

    // Re-check active jobs after TOML unregistration to close the TOCTOU window.
    if jobs.has_active_job_for_project_or_path(client_id, project_id, &worktree_canonical) {
        let _ = write_project_toml_atomic(project_registry_dir, project_id, &config_content, true);
        return structured_project_error_cmd(
            start,
            "managed_worktree_busy_active_jobs",
            false,
            serde_json::json!({
                "project_id": project_id,
                "path": worktree_canonical.to_string_lossy(),
            }),
        );
    }

    // 5. Remove the Git worktree (or prune stale metadata if directory is already absent).
    let mut git_removed = false;
    if worktree_exists {
        let cli_path = managed_worktree_git_cli_path(&worktree_canonical);
        let args: Vec<&str> = if force {
            vec![
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "worktree",
                "remove",
                "--force",
                cli_path.as_str(),
            ]
        } else {
            vec![
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "status.showUntrackedFiles=all",
                "worktree",
                "remove",
                cli_path.as_str(),
            ]
        };
        let remove_res = run_git_bounded(&source_root, &args, MANAGED_WORKTREE_GIT_TIMEOUT, None);
        match remove_res {
            Ok(output) if output.status.success() => {
                git_removed = true;
            }
            _ => {
                let _ = write_project_toml_atomic(
                    project_registry_dir,
                    project_id,
                    &config_content,
                    true,
                );
                let state_changed = !worktree_canonical.exists();
                return structured_project_error_cmd(
                    start,
                    "worktree_removal_failed",
                    state_changed,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
        }
    } else {
        let _ = run_git_bounded(
            &source_root,
            &[
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "worktree",
                "prune",
            ],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            None,
        );
    }

    ok_cmd(
        start,
        serde_json::json!({
            "id": format!("agent:{}:{}", client_id, project_id),
            "agent_project_id": project_id,
            "client_id": client_id,
            "path": worktree_canonical.to_string_lossy(),
            "removed": true,
            "git_removed": git_removed,
            "unregistered": true,
            "state_changed": true,
        }),
    )
}
