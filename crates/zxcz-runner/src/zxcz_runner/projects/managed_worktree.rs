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

/// Resolve `(git_dir, common_dir)` directly from `worktree_root/.git` without
/// executing any Git subprocess or trusting repository `.git/config`.
fn resolve_worktree_git_dirs(worktree_root: &Path) -> Result<(PathBuf, PathBuf), &'static str> {
    let dot_git = worktree_root.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).map_err(|_| "worktree_git_failed")?;
    if meta.file_type().is_symlink() {
        return Err("worktree_git_failed");
    }
    if meta.is_dir() {
        let gd = canonicalize_existing(&dot_git).map_err(|_| "worktree_git_failed")?;
        return Ok((gd.clone(), gd));
    }
    if !meta.is_file() {
        return Err("worktree_git_failed");
    }
    let ptr = std::fs::read_to_string(&dot_git).map_err(|_| "worktree_git_failed")?;
    let raw_target = ptr
        .trim()
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("worktree_git_failed")?;
    let target = if Path::new(raw_target).is_absolute() {
        PathBuf::from(raw_target)
    } else {
        worktree_root.join(raw_target)
    };
    let git_dir = canonicalize_existing(&target).map_err(|_| "worktree_git_failed")?;
    let commondir_file = git_dir.join("commondir");
    let common_dir = if let Ok(raw_cd) = std::fs::read_to_string(&commondir_file) {
        let trimmed = raw_cd.trim();
        let cd_path = if Path::new(trimmed).is_absolute() {
            PathBuf::from(trimmed)
        } else {
            git_dir.join(trimmed)
        };
        canonicalize_existing(&cd_path).map_err(|_| "worktree_git_failed")?
    } else {
        git_dir.clone()
    };
    Ok((git_dir, common_dir))
}

/// Run a Git command inside its own private process group (`ManagedChild`) with
/// a unified timeout (`MANAGED_WORKTREE_GIT_TIMEOUT`) and bounded channel wait.
fn run_git_cmd_pgid_bounded(
    mut cmd: std::process::Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>), &'static str> {
    use std::io::Read;

    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child =
        zxcz_process::ManagedChild::spawn(&mut cmd).map_err(|_| "worktree_git_failed")?;
    let deadline = Instant::now() + timeout;
    let stdout_pipe = child
        .child_mut()
        .stdout
        .take()
        .ok_or("worktree_git_failed")?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    const MAX_GIT_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout_pipe.take((MAX_GIT_OUTPUT_BYTES as u64) + 1);
        let res = match limited.read_to_end(&mut buf) {
            Ok(_) if buf.len() > MAX_GIT_OUTPUT_BYTES => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "git stdout truncated",
            )),
            Ok(_) => Ok(buf),
            Err(e) => Err(e),
        };
        let _ = tx.send(res);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.terminate_tree();
                    let _ = child.wait_tree_exit(Duration::from_millis(500));
                    let _ = child.try_wait();
                    return Err("worktree_git_failed");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.terminate_tree();
                let _ = child.wait_tree_exit(Duration::from_millis(500));
                return Err("worktree_git_failed");
            }
        }
    };
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(200));
    let stdout = rx
        .recv_timeout(remaining)
        .map_err(|_| "worktree_git_failed")?
        .map_err(|_| "worktree_git_failed")?;
    Ok((status, stdout))
}

/// Run `checkout` or `status` against `worktree_root` using a temporary
/// isolated `$TMP_GIT_DIR` with:
/// - clean empty `config` (never reads repo-local `.git/config`)
/// - highest-precedence `$TMP_GIT_DIR/info/attributes` (`* -filter -diff
///   -merge -text -working-tree-encoding`), which overrides in-tree
///   `.gitattributes` without touching shared `commondir/info/attributes`
/// - PGID-isolated bounded execution (`MANAGED_WORKTREE_GIT_TIMEOUT`)
///
/// When `sync_index_back` is true and the command succeeds, atomically copies
/// `$TMP_GIT_DIR/index` back to the worktree's real `git_dir/index`.
fn run_managed_worktree_git_isolated(
    worktree_root: &Path,
    args: &[&str],
    sync_index_back: bool,
) -> Result<(std::process::ExitStatus, Vec<u8>), &'static str> {
    let (real_git_dir, common_dir) = resolve_worktree_git_dirs(worktree_root)?;
    let temp = tempfile::Builder::new()
        .prefix("zxcz-wt-gitdir-")
        .tempdir()
        .map_err(|_| "worktree_git_failed")?;
    let tmp_gd = temp.path().join("gitdir");
    std::fs::create_dir_all(tmp_gd.join("info")).map_err(|_| "worktree_git_failed")?;

    // Extract ONLY safe whitelisted repository format extensions (objectformat
    // sha1/sha256, refstorage files/reftable) from common_dir/config via
    // --no-includes so SHA-256 repositories work while repo-local hooks/filters
    // remain completely excluded.
    let read_safe_ext = |key: &str| -> Option<String> {
        let cfg_file = common_dir.join("config");
        if !cfg_file.is_file() {
            return None;
        }
        let mut c = std::process::Command::new("git");
        zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut c);
        c.current_dir(worktree_root)
            .env("LC_ALL", "C")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "config",
                "--file",
                cfg_file.to_str()?,
                "--no-includes",
                "--get",
                key,
            ]);
        let (st, out) = run_git_cmd_pgid_bounded(c, MANAGED_WORKTREE_GIT_TIMEOUT).ok()?;
        if !st.success() {
            return None;
        }
        String::from_utf8(out).ok().map(|s| s.trim().to_string())
    };
    let obj_fmt = read_safe_ext("extensions.objectformat");
    let ref_st = read_safe_ext("extensions.refstorage");
    let has_ext = matches!(obj_fmt.as_deref(), Some("sha1" | "sha256"))
        || matches!(ref_st.as_deref(), Some("files" | "reftable"));
    let mut cfg_text = String::from("[core]\n\tfsmonitor = false\n\thooksPath = /dev/null\n");
    if has_ext {
        cfg_text.push_str("\trepositoryformatversion = 1\n[extensions]\n");
        if let Some(fmt @ ("sha1" | "sha256")) = obj_fmt.as_deref() {
            cfg_text.push_str(&format!("\tobjectformat = {fmt}\n"));
        }
        if let Some(st @ ("files" | "reftable")) = ref_st.as_deref() {
            cfg_text.push_str(&format!("\trefstorage = {st}\n"));
        }
    } else {
        cfg_text.push_str("\trepositoryformatversion = 0\n");
    }
    std::fs::write(tmp_gd.join("config"), cfg_text).map_err(|_| "worktree_git_failed")?;

    // Highest-precedence info/attributes (overrides in-tree `.gitattributes`).
    std::fs::write(
        tmp_gd.join("info").join("attributes"),
        "* -filter -diff -merge -text -working-tree-encoding\n",
    )
    .map_err(|_| "worktree_git_failed")?;

    let exclude_src = common_dir.join("info").join("exclude");
    if exclude_src.is_file() {
        let _ = std::fs::copy(&exclude_src, tmp_gd.join("info").join("exclude"));
    }

    // Copy HEAD and index (if present) from the worktree's own gitdir.
    std::fs::copy(real_git_dir.join("HEAD"), tmp_gd.join("HEAD"))
        .map_err(|_| "worktree_git_failed")?;
    let real_index = real_git_dir.join("index");
    if real_index.is_file() {
        std::fs::copy(&real_index, tmp_gd.join("index")).map_err(|_| "worktree_git_failed")?;
    }

    #[cfg(unix)]
    for name in ["refs", "reftable"] {
        let src = common_dir.join(name);
        if src.is_dir() {
            let _ = std::os::unix::fs::symlink(&src, tmp_gd.join(name));
        }
    }
    for name in ["packed-refs", "shallow"] {
        let src = common_dir.join(name);
        if src.is_file() {
            let _ = std::fs::copy(&src, tmp_gd.join(name));
        }
    }

    let mut cmd = std::process::Command::new("git");
    zxcz_core::server_environment::scrub_sensitive_child_command_env(&mut cmd);
    cmd.current_dir(worktree_root)
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_DIR", &tmp_gd)
        .env("GIT_WORK_TREE", worktree_root)
        .env("GIT_OBJECT_DIRECTORY", common_dir.join("objects"))
        .args(args);

    let (status, stdout) = run_git_cmd_pgid_bounded(cmd, MANAGED_WORKTREE_GIT_TIMEOUT)?;
    if sync_index_back && status.success() {
        let tmp_index = tmp_gd.join("index");
        if tmp_index.is_file() {
            let staged_idx = real_git_dir.join(format!("index.zxcz-tmp-{}", std::process::id()));
            std::fs::copy(&tmp_index, &staged_idx).map_err(|_| "worktree_git_failed")?;
            std::fs::rename(&staged_idx, &real_index).map_err(|_| {
                let _ = std::fs::remove_file(&staged_idx);
                "worktree_git_failed"
            })?;
        }
    }
    Ok((status, stdout))
}

/// Check whether `worktree_root` has any `160000` gitlink (submodule) entry
/// whose directory is populated or initialized (contains any entry or `.git`),
/// without spawning any submodule Git process.
fn worktree_has_populated_submodule(worktree_root: &Path) -> Result<bool, &'static str> {
    let (status, stdout) =
        run_managed_worktree_git_isolated(worktree_root, &["ls-files", "--stage", "-z"], false)?;
    if !status.success() {
        return Err("worktree_git_failed");
    }
    for record in stdout.split(|&b| b == 0) {
        if !record.starts_with(b"160000 ") {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let rel_bytes = &record[tab_pos + 1..];
        let Ok(rel_str) = std::str::from_utf8(rel_bytes) else {
            return Err("worktree_git_failed");
        };
        if rel_str.is_empty()
            || Path::new(rel_str).is_absolute()
            || Path::new(rel_str)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("worktree_git_failed");
        }
        let sub_path = worktree_root.join(rel_str);
        if let Ok(meta) = std::fs::symlink_metadata(&sub_path) {
            if meta.file_type().is_symlink() {
                return Ok(true);
            }
            if meta.is_dir() {
                let mut rd = std::fs::read_dir(&sub_path).map_err(|_| "worktree_git_failed")?;
                if rd.next().is_some() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn managed_worktree_git_text_isolated(path: &Path, args: &[&str]) -> Result<String, &'static str> {
    let (status, stdout) = run_managed_worktree_git_isolated(path, args, false)?;
    if !status.success() {
        return Err("worktree_git_failed");
    }
    String::from_utf8(stdout)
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
    let source_dirty = match managed_worktree_git_text_isolated(
        &source_root,
        &[
            "-c",
            "status.submoduleSummary=false",
            "status",
            "--porcelain",
            "--ignore-submodules=all",
        ],
    ) {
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
        let add_result = run_git_bounded(
            &source_root,
            &[
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "worktree",
                "add",
                "--no-checkout",
                "--detach",
                destination_string.as_str(),
                base_sha.as_str(),
            ],
            MANAGED_WORKTREE_GIT_TIMEOUT,
            None,
        );
        // Step 2: materialize files using an isolated `$TMP_GIT_DIR` with clean
        // config and highest-precedence `$TMP_GIT_DIR/info/attributes` (never
        // touching shared `commondir/info/attributes`), syncing the updated
        // index back atomically. If isolation or checkout fails, immediately
        // roll back the `--no-checkout` worktree and abort before registration.
        if let Ok(output) = &add_result {
            if output.status.success() {
                match run_managed_worktree_git_isolated(
                    &destination,
                    &["checkout", "--force", "--quiet", "HEAD"],
                    true,
                ) {
                    Ok((co_status, _)) if co_status.success() => {}
                    _ => {
                        let _ = run_git_bounded(
                            &source_root,
                            &[
                                "-c",
                                "core.fsmonitor=false",
                                "-c",
                                "core.hooksPath=/dev/null",
                                "worktree",
                                "remove",
                                "--force",
                                destination_string.as_str(),
                            ],
                            MANAGED_WORKTREE_GIT_TIMEOUT,
                            None,
                        );
                        let _ = std::fs::remove_dir_all(&destination);
                        return managed_worktree_error(
                            start,
                            "worktree_creation_failed",
                            false,
                            Some(&base_ref),
                            Some(&base_sha),
                            Some(source_dirty),
                        );
                    }
                }
            }
        }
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

#[derive(Debug, PartialEq, Eq)]
enum LiveProcessCwdCheck {
    Clear,
    Busy { pid: u32 },
    ScanFailed,
}

/// Fail-closed scan of live processes whose `cwd` lies inside `worktree`.
/// Implemented natively on Linux (`/proc/<pid>/cwd`) and macOS
/// (`proc_listpids` + `proc_pidinfo(PROC_PIDVNODEPATHINFO)`). On unsupported
/// platforms, `force == false` fails closed.
fn check_live_process_cwd(worktree: &Path, force: bool) -> LiveProcessCwdCheck {
    #[cfg(target_os = "linux")]
    {
        let _ = force;
        check_linux_live_process_cwd(worktree)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = force;
        check_macos_live_process_cwd(worktree)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = worktree;
        if force {
            LiveProcessCwdCheck::Clear
        } else {
            LiveProcessCwdCheck::ScanFailed
        }
    }
}

/// Fail-closed scan of same-UID live processes on macOS via libproc
/// (`proc_listpids` + `proc_pidinfo(PROC_PIDTBSDINFO / PROC_PIDVNODEPATHINFO)`).
#[cfg(target_os = "macos")]
fn check_macos_live_process_cwd(worktree: &Path) -> LiveProcessCwdCheck {
    use std::ffi::CStr;

    // XNU `<sys/proc_info.h>`: `PROC_ALL_PIDS` is not exported by `libc 0.2.186`.
    const XNU_PROC_ALL_PIDS: u32 = 1;

    let self_pid = std::process::id() as libc::pid_t;
    let self_uid = unsafe { libc::geteuid() };

    let buf_bytes = unsafe { libc::proc_listpids(XNU_PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if buf_bytes <= 0 {
        return LiveProcessCwdCheck::ScanFailed;
    }
    let count = (buf_bytes as usize) / std::mem::size_of::<libc::pid_t>() + 64;
    let mut pids: Vec<libc::pid_t> = vec![0; count];
    let filled = unsafe {
        libc::proc_listpids(
            XNU_PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast::<libc::c_void>(),
            (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if filled <= 0 {
        return LiveProcessCwdCheck::ScanFailed;
    }
    let n = (filled as usize) / std::mem::size_of::<libc::pid_t>();
    for &pid in &pids[..n] {
        if pid <= 0 || pid == self_pid {
            continue;
        }
        let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let bsd_sz = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let bsd_ret = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut bsd as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
                bsd_sz,
            )
        };
        if bsd_ret <= 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if matches!(err, Some(libc::ESRCH) | Some(libc::ENOENT)) {
                continue;
            }
            if err == Some(libc::EPERM) {
                continue;
            }
            return LiveProcessCwdCheck::ScanFailed;
        }
        if bsd.pbi_status == libc::SZOMB || bsd.pbi_uid != self_uid {
            continue;
        }
        let mut vnode: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
        let vnode_sz = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
        let vnode_ret = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDVNODEPATHINFO,
                0,
                (&mut vnode as *mut libc::proc_vnodepathinfo).cast::<libc::c_void>(),
                vnode_sz,
            )
        };
        if vnode_ret <= 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if matches!(err, Some(libc::ESRCH) | Some(libc::ENOENT)) {
                continue;
            }
            return LiveProcessCwdCheck::ScanFailed;
        }
        // `libc::vnode_info_path::vip_path` has type `[[c_char; 32]; 32]`;
        // read as a bounded byte slice via `from_bytes_until_nul` to avoid
        // pointer type mismatch and prevent out-of-bounds reads if non-NUL.
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(
                vnode.pvi_cdir.vip_path.as_ptr().cast::<u8>(),
                std::mem::size_of_val(&vnode.pvi_cdir.vip_path),
            )
        };
        let Ok(raw_cdir) = CStr::from_bytes_until_nul(raw_bytes) else {
            return LiveProcessCwdCheck::ScanFailed;
        };
        let Ok(cdir_str) = raw_cdir.to_str() else {
            return LiveProcessCwdCheck::ScanFailed;
        };
        if cdir_str.is_empty() {
            return LiveProcessCwdCheck::ScanFailed;
        }
        let target = Path::new(cdir_str);
        if zxcz_runner_config::paths::path_is_within(target, worktree) {
            return LiveProcessCwdCheck::Busy { pid: pid as u32 };
        }
        if let Ok(canonical) = std::fs::canonicalize(target) {
            if zxcz_runner_config::paths::path_is_within(&canonical, worktree) {
                return LiveProcessCwdCheck::Busy { pid: pid as u32 };
            }
        }
    }
    LiveProcessCwdCheck::Clear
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
                // Fail closed on ANY descendant (any depth), same-session/pgid,
                // or same-UID live process whose cwd cannot be confirmed outside
                // the worktree (no starttime exemption).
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

    // 2. Fail-closed scan of live external processes whose cwd lies inside the
    //    worktree (Linux `/proc/<pid>/cwd`, macOS `proc_pidinfo`, fail-closed
    //    when `!force` on other platforms).
    if worktree_exists {
        match check_live_process_cwd(&worktree_canonical, force) {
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
                "-c",
                "status.submoduleSummary=false",
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--ignore-submodules=all",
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
        // Protect populated/initialized submodules when force == false without
        // invoking any submodule Git subprocess.
        match worktree_has_populated_submodule(&worktree_canonical) {
            Ok(true) => {
                return structured_project_error_cmd(
                    start,
                    "managed_worktree_has_submodules",
                    false,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                    }),
                );
            }
            Ok(false) => {}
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
        if let Err(rollback_err) =
            write_project_toml_atomic(project_registry_dir, project_id, &config_content, true)
        {
            let rollback_err_label = match rollback_err {
                ProjectTomlWriteError::BeforeRename => "before_rename",
                ProjectTomlWriteError::AfterRename => "after_rename",
            };
            return structured_project_error_cmd(
                start,
                "operation_indeterminate",
                true,
                serde_json::json!({
                    "project_id": project_id,
                    "path": worktree_canonical.to_string_lossy(),
                    "reason": "managed_worktree_busy_active_jobs",
                    "registry_rollback_succeeded": false,
                    "rollback_error": rollback_err_label,
                }),
            );
        }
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
    //    Always pass `--force` here because Runner already performed isolated
    //    cleanliness and ref-reachability checks under the deletion fence, so
    //    Git must not run an unisolated internal `status` pass.
    let mut git_removed = false;
    if worktree_exists {
        let cli_path = managed_worktree_git_cli_path(&worktree_canonical);
        let args: Vec<&str> = vec![
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "remove",
            "--force",
            cli_path.as_str(),
        ];
        let remove_res = run_git_bounded(&source_root, &args, MANAGED_WORKTREE_GIT_TIMEOUT, None);
        match remove_res {
            Ok(output) if output.status.success() => {
                git_removed = true;
            }
            _ => {
                // `git worktree remove` was already invoked and may have
                // partially deleted worktree files even if the root directory
                // still exists; NEVER infer `state_changed: false` from
                // `worktree_canonical.exists()`, and surface any registry
                // rollback failure explicitly.
                let rollback_res = write_project_toml_atomic(
                    project_registry_dir,
                    project_id,
                    &config_content,
                    true,
                );
                let (rollback_ok, rollback_err) = match rollback_res {
                    Ok(_) => (true, None),
                    Err(ProjectTomlWriteError::BeforeRename) => (false, Some("before_rename")),
                    Err(ProjectTomlWriteError::AfterRename) => (false, Some("after_rename")),
                };
                return structured_project_error_cmd(
                    start,
                    "operation_indeterminate",
                    true,
                    serde_json::json!({
                        "project_id": project_id,
                        "path": worktree_canonical.to_string_lossy(),
                        "reason": "worktree_removal_failed",
                        "registry_rollback_succeeded": rollback_ok,
                        "rollback_error": rollback_err,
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
