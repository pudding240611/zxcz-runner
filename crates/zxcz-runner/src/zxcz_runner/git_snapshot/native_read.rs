//! Pure-Rust native Runner operations for `read_git_blob` (`project_git_blob`)
//! and `read_git_log` (`project_git_log`), built directly on `FrozenGitContext`
//! with zero temporary files, zero base64 stdout overhead, and zero shell pipelines.

use super::*;
use zxcz_core::git_read_native::{
    is_git_object_hex, normalize_git_blob_max_result_bytes, parse_git_log_refs,
    slice_git_blob_text, validate_git_blob_commit, validate_git_blob_path, GitBlobRequest,
    GitBlobResponse, GitLogCommit, GitLogRequest, GitLogResponse, MAX_GIT_BLOB_BYTES,
    MAX_GIT_LOG_LIMIT, MAX_GIT_LOG_RESPONSE_BYTES, MAX_GIT_LOG_SKIP, MAX_GIT_LOG_SUBJECT_BYTES,
};

const GIT_LOG_NATIVE_STDOUT_CAP: usize = 4 * 1024 * 1024;
const GIT_LOG_FIELD_COUNT: usize = 8;

fn is_protected_sub_repo(policy: &RunnerPolicy, norm: &str) -> bool {
    let as_dir = format!("{norm}/x");
    zxcz_core::sensitive_paths::is_secret_path(norm)
        || zxcz_core::sensitive_paths::is_secret_path(&as_dir)
        || zxcz_runner_config::path_matches_any_sensitive_glob(
            norm,
            &policy.extra_sensitive_path_globs,
        )
        || zxcz_runner_config::path_matches_any_sensitive_glob(
            &as_dir,
            &policy.extra_sensitive_path_globs,
        )
        || zxcz_workspace::path_policy::project_overview_protected_path(norm)
        || zxcz_workspace::path_policy::project_overview_protected_path(&as_dir)
}

fn is_sensitive_blob_path(policy: &RunnerPolicy, path: &str) -> bool {
    zxcz_core::sensitive_paths::is_secret_path(path)
        || zxcz_runner_config::path_matches_any_sensitive_glob(
            path,
            &policy.extra_sensitive_path_globs,
        )
}

fn resolve_native_git_target(
    policy: &RunnerPolicy,
    project_path: &str,
    sub_repo: Option<&str>,
    deadline: Instant,
) -> Result<(PathBuf, PathBuf, Option<String>, Option<ValidatedGitRepo>), &'static str> {
    let canonical_root = Path::new(project_path)
        .canonicalize()
        .ok()
        .filter(|path| path.is_dir())
        .ok_or("project_path_unavailable")?;
    if validate_project_path_policy(policy, &canonical_root).is_err() {
        return Err("project_path_denied");
    }
    let (target_dir, normalized_sub_repo) = match sub_repo {
        Some(raw) => {
            let normalized =
                validate_sub_repo_relative_path(raw).map_err(|_| "invalid_sub_repo")?;
            if is_protected_sub_repo(policy, &normalized) {
                return Err("invalid_sub_repo");
            }
            let dir = resolve_contained_sub_repo(&canonical_root, &normalized)
                .map_err(|_| "invalid_sub_repo")?;
            (dir, Some(normalized))
        }
        None => (canonical_root.clone(), None),
    };
    let validated = resolve_validated_git_repo(
        policy,
        &target_dir,
        &canonical_root,
        normalized_sub_repo.is_some(),
        deadline,
    )
    .map_err(|code| match code.as_str() {
        "git_repo_path_denied" | "git_worktree_outside_target" if normalized_sub_repo.is_some() => {
            "invalid_sub_repo"
        }
        _ => "git_probe_failed",
    })?;
    Ok((canonical_root, target_dir, normalized_sub_repo, validated))
}

struct NativeGitRunner<'a> {
    #[cfg(unix)]
    frozen: FrozenGitContext,
    #[cfg(not(unix))]
    dir: &'a Path,
    #[cfg(not(unix))]
    git_dir: PathBuf,
    #[cfg(not(unix))]
    work_tree: PathBuf,
    #[cfg(not(unix))]
    common_dir: PathBuf,
    #[cfg(not(unix))]
    ceiling: Option<&'a Path>,
    #[cfg(not(unix))]
    overrides: Vec<(String, String)>,
    #[cfg(unix)]
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> NativeGitRunner<'a> {
    fn open(
        policy: &RunnerPolicy,
        dir: &'a Path,
        validated: &ValidatedGitRepo,
        ceiling: Option<&'a Path>,
        deadline: Instant,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        {
            let _ = (dir, ceiling);
            let frozen = prepare_frozen_git_context(policy, validated, deadline)?;
            Ok(Self {
                frozen,
                _marker: std::marker::PhantomData,
            })
        }
        #[cfg(not(unix))]
        {
            // Verify objects/, objects/info/, and objects/pack/ are real non-symlink
            // directories contained within common_dir and Runner policy, and fail
            // closed on objects/info/alternates.
            let objects_path = validated.common_dir.join("objects");
            let obj_meta = std::fs::symlink_metadata(&objects_path)
                .map_err(|_| "git_repo_path_denied".to_string())?;
            if obj_meta.file_type().is_symlink() || !obj_meta.file_type().is_dir() {
                return Err("git_repo_path_denied".to_string());
            }
            let canonical_objects = objects_path
                .canonicalize()
                .map_err(|_| "git_repo_path_denied".to_string())?;
            if !zxcz_runner_config::paths::path_is_within(&canonical_objects, &validated.common_dir)
                || validate_project_path_policy(policy, &canonical_objects).is_err()
            {
                return Err("git_repo_path_denied".to_string());
            }
            for sub in ["info", "pack"] {
                let sub_path = canonical_objects.join(sub);
                if let Ok(meta) = std::fs::symlink_metadata(&sub_path) {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err("git_repo_path_denied".to_string());
                    }
                    let canon_sub = sub_path
                        .canonicalize()
                        .map_err(|_| "git_repo_path_denied".to_string())?;
                    if !zxcz_runner_config::paths::path_is_within(&canon_sub, &canonical_objects)
                        || validate_project_path_policy(policy, &canon_sub).is_err()
                    {
                        return Err("git_repo_path_denied".to_string());
                    }
                }
            }
            if std::fs::symlink_metadata(canonical_objects.join("info/alternates")).is_ok() {
                return Err("git_repo_path_denied".to_string());
            }
            let mut overrides = safe_git_filter_overrides(dir, ceiling, deadline)?;
            overrides.push(("log.showSignature".to_string(), "false".to_string()));
            overrides.push(("core.pager".to_string(), "cat".to_string()));
            Ok(Self {
                dir,
                git_dir: validated.git_dir.clone(),
                work_tree: validated.toplevel.clone(),
                common_dir: validated.common_dir.clone(),
                ceiling,
                overrides,
            })
        }
    }

    fn verify_loose_object_regular(&self, oid: &str) -> Result<(), &'static str> {
        if oid.len() < 3 {
            return Err("blob_unavailable");
        }
        let objects_dir = {
            #[cfg(unix)]
            {
                self.frozen.common_dir_path.join("objects")
            }
            #[cfg(not(unix))]
            {
                self.common_dir.join("objects")
            }
        };
        let loose = objects_dir.join(&oid[..2]).join(&oid[2..]);
        match std::fs::symlink_metadata(&loose) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                Err("blob_unavailable")
            }
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("blob_unavailable"),
        }
    }

    fn run(
        &self,
        extra_env: &[(&str, &std::ffi::OsStr)],
        args: &[String],
        stdout_cap: usize,
        deadline: Instant,
    ) -> Result<GitExecOutput, String> {
        #[cfg(unix)]
        {
            run_frozen_git_bounded_with_env(&self.frozen, extra_env, args, stdout_cap, deadline)
        }
        #[cfg(not(unix))]
        {
            let mut env_pairs: Vec<(&str, &std::ffi::OsStr)> = vec![
                ("GIT_DIR", self.git_dir.as_os_str()),
                ("GIT_WORK_TREE", self.work_tree.as_os_str()),
                ("GIT_COMMON_DIR", self.common_dir.as_os_str()),
                ("GIT_CONFIG_NOSYSTEM", std::ffi::OsStr::new("1")),
                ("GIT_CONFIG_GLOBAL", std::ffi::OsStr::new("NUL")),
                ("GIT_ATTR_NOSYSTEM", std::ffi::OsStr::new("1")),
            ];
            env_pairs.extend_from_slice(extra_env);
            run_git_bounded_with_env(
                self.dir,
                self.ceiling,
                &self.overrides,
                &env_pairs,
                args,
                stdout_cap,
                deadline,
            )
        }
    }
}

fn blob_status_resp(status: &str, byte_length: usize) -> GitBlobResponse {
    GitBlobResponse {
        status: status.to_string(),
        commit: None,
        text: None,
        start_line: 0,
        end_line: 0,
        total_lines: 0,
        byte_length,
        truncated: false,
    }
}

fn serialize_response<T: serde::Serialize>(
    start: Instant,
    value: &T,
    err_code: &'static str,
) -> CommandResult {
    match serde_json::to_value(value) {
        Ok(json) => ok_cmd(start, json),
        Err(_) => project_error_cmd(start, err_code),
    }
}

fn compute_repo_full_path(
    target_dir: &Path,
    toplevel: &Path,
    rel_path: &str,
) -> Result<String, &'static str> {
    if target_dir == toplevel {
        return Ok(rel_path.to_string());
    }
    let prefix = target_dir
        .strip_prefix(toplevel)
        .map_err(|_| "blob_unavailable")?;
    let mut parts = Vec::new();
    for component in prefix.components() {
        let std::path::Component::Normal(seg) = component else {
            return Err("blob_unavailable");
        };
        let s = seg.to_str().ok_or("blob_unavailable")?;
        if s.is_empty() || s.contains(['\0', '\n', '\r']) {
            return Err("blob_unavailable");
        }
        parts.push(s);
    }
    if parts.is_empty() {
        Ok(rel_path.to_string())
    } else {
        Ok(format!("{}/{rel_path}", parts.join("/")))
    }
}

fn parse_ls_tree_single_entry(
    raw: &[u8],
    expected_path: &str,
) -> Result<Option<(String, String, String)>, &'static str> {
    let mut matched: Option<(String, String, String)> = None;
    let mut count = 0usize;
    for entry in raw.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab_pos) = entry.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let Ok(meta) = std::str::from_utf8(&entry[..tab_pos]) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(&entry[tab_pos + 1..]) else {
            continue;
        };
        if path != expected_path {
            continue;
        }
        let mut fields = meta.split_whitespace();
        let (Some(mode), Some(otype), Some(oid)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err("blob_unavailable");
        };
        count += 1;
        matched = Some((mode.to_string(), otype.to_string(), oid.to_string()));
    }
    if count > 1 {
        return Err("blob_unavailable");
    }
    Ok(matched)
}

pub(crate) fn handle_git_blob_operation(
    policy: &RunnerPolicy,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let req: GitBlobRequest = match serde_json::from_str(&operation.payload) {
        Ok(req) => req,
        Err(_) => return project_error_cmd(start, "invalid_git_blob_request"),
    };
    let normalized_commit = match validate_git_blob_commit(&req.commit) {
        Ok(c) => c,
        Err(reason) => {
            return serialize_response(start, &blob_status_resp(reason, 0), "git_blob_serialize")
        }
    };
    let normalized_path = match validate_git_blob_path(&req.path) {
        Ok(p) => p,
        Err(reason) => {
            return serialize_response(start, &blob_status_resp(reason, 0), "git_blob_serialize")
        }
    };
    if req.start_line == Some(0)
        || req.end_line == Some(0)
        || req.start_line.zip(req.end_line).is_some_and(|(s, e)| e < s)
    {
        return serialize_response(
            start,
            &blob_status_resp("invalid_line_range", 0),
            "git_blob_serialize",
        );
    }
    let max_result_bytes = normalize_git_blob_max_result_bytes(req.max_result_bytes);
    let deadline = Instant::now() + GIT_SNAPSHOT_SINGLE_TIMEOUT;

    let (canonical_root, target_dir, normalized_sub_repo, validated_opt) =
        match resolve_native_git_target(
            policy,
            &req.project_path,
            req.sub_repo.as_deref(),
            deadline,
        ) {
            Ok(resolved) => resolved,
            Err("invalid_sub_repo") => {
                return serialize_response(
                    start,
                    &blob_status_resp("invalid_sub_repo", 0),
                    "git_blob_serialize",
                )
            }
            Err(code) => return project_error_cmd(start, code),
        };
    if is_sensitive_blob_path(policy, &normalized_path) {
        return serialize_response(
            start,
            &blob_status_resp("sensitive_path", 0),
            "git_blob_serialize",
        );
    }
    if let Some(sub) = normalized_sub_repo.as_deref() {
        if is_sensitive_blob_path(policy, &format!("{sub}/{normalized_path}")) {
            return serialize_response(
                start,
                &blob_status_resp("sensitive_path", 0),
                "git_blob_serialize",
            );
        }
    }
    let Some(validated) = validated_opt else {
        return serialize_response(
            start,
            &blob_status_resp("not_a_git_repository", 0),
            "git_blob_serialize",
        );
    };
    let full_path = match compute_repo_full_path(&target_dir, &validated.toplevel, &normalized_path)
    {
        Ok(p) => p,
        Err(reason) => {
            return serialize_response(start, &blob_status_resp(reason, 0), "git_blob_serialize")
        }
    };
    if is_sensitive_blob_path(policy, &full_path) {
        return serialize_response(
            start,
            &blob_status_resp("sensitive_path", 0),
            "git_blob_serialize",
        );
    }

    let ceiling = if normalized_sub_repo.is_some() {
        target_dir.parent()
    } else {
        canonical_root.parent()
    };
    let runner = match NativeGitRunner::open(policy, &target_dir, &validated, ceiling, deadline) {
        Ok(runner) => runner,
        Err(_) => {
            return serialize_response(
                start,
                &blob_status_resp("blob_unavailable", 0),
                "git_blob_serialize",
            )
        }
    };

    // 1. Resolve commit SHA strictly.
    let commit_spec = format!("{normalized_commit}^{{commit}}");
    let rev_args = vec!["rev-parse".to_string(), "--verify".to_string(), commit_spec];
    let rev_out = match runner.run(&[], &rev_args, 256, deadline) {
        Ok(out) => out,
        Err(_) => {
            return serialize_response(
                start,
                &blob_status_resp("blob_unavailable", 0),
                "git_blob_serialize",
            )
        }
    };
    if rev_out.exit_code != Some(0) || rev_out.stdout.truncated {
        return serialize_response(
            start,
            &blob_status_resp("commit_not_found", 0),
            "git_blob_serialize",
        );
    }
    let resolved_commit = String::from_utf8_lossy(&rev_out.stdout.bytes)
        .trim()
        .to_ascii_lowercase();
    if !is_git_object_hex(&resolved_commit) {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", 0),
            "git_blob_serialize",
        );
    }

    // 2. Verify tree entry via literal pathspec (zero glob expansion).
    let ls_args = vec![
        "ls-tree".to_string(),
        "-z".to_string(),
        "--full-tree".to_string(),
        resolved_commit.clone(),
        "--".to_string(),
        full_path.clone(),
    ];
    let ls_out = match runner.run(
        &[("GIT_LITERAL_PATHSPECS", std::ffi::OsStr::new("1"))],
        &ls_args,
        16 * 1024,
        deadline,
    ) {
        Ok(out) => out,
        Err(_) => {
            return serialize_response(
                start,
                &blob_status_resp("blob_unavailable", 0),
                "git_blob_serialize",
            )
        }
    };
    if ls_out.exit_code != Some(0) || ls_out.stdout.truncated {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", 0),
            "git_blob_serialize",
        );
    }
    let (tree_mode, tree_type, blob_oid) =
        match parse_ls_tree_single_entry(&ls_out.stdout.bytes, &full_path) {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                return serialize_response(
                    start,
                    &blob_status_resp("path_not_a_blob", 0),
                    "git_blob_serialize",
                )
            }
            Err(reason) => {
                return serialize_response(
                    start,
                    &blob_status_resp(reason, 0),
                    "git_blob_serialize",
                )
            }
        };
    if tree_mode == "120000" {
        return serialize_response(
            start,
            &blob_status_resp("symlink_not_supported", 0),
            "git_blob_serialize",
        );
    }
    if (tree_mode != "100644" && tree_mode != "100755") || tree_type != "blob" {
        return serialize_response(
            start,
            &blob_status_resp("path_not_a_blob", 0),
            "git_blob_serialize",
        );
    }
    if !is_git_object_hex(&blob_oid) || runner.verify_loose_object_regular(&blob_oid).is_err() {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", 0),
            "git_blob_serialize",
        );
    }

    // 3. Check blob byte size before materializing bytes.
    let size_args = vec!["cat-file".to_string(), "-s".to_string(), blob_oid.clone()];
    let size_out = match runner.run(&[], &size_args, 128, deadline) {
        Ok(out) => out,
        Err(_) => {
            return serialize_response(
                start,
                &blob_status_resp("blob_unavailable", 0),
                "git_blob_serialize",
            )
        }
    };
    if size_out.exit_code != Some(0) || size_out.stdout.truncated {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", 0),
            "git_blob_serialize",
        );
    }
    let Ok(byte_length) = String::from_utf8_lossy(&size_out.stdout.bytes)
        .trim()
        .parse::<usize>()
    else {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", 0),
            "git_blob_serialize",
        );
    };
    if byte_length > MAX_GIT_BLOB_BYTES {
        return serialize_response(
            start,
            &blob_status_resp("blob_too_large", byte_length),
            "git_blob_serialize",
        );
    }

    // 4. Stream blob directly in memory (zero temp files, zero base64/awk).
    let cat_args = vec!["cat-file".to_string(), "blob".to_string(), blob_oid];
    let cat_out = match runner.run(&[], &cat_args, MAX_GIT_BLOB_BYTES + 1, deadline) {
        Ok(out) => out,
        Err(_) => {
            return serialize_response(
                start,
                &blob_status_resp("blob_unavailable", byte_length),
                "git_blob_serialize",
            )
        }
    };
    if cat_out.exit_code != Some(0) {
        return serialize_response(
            start,
            &blob_status_resp("blob_unavailable", byte_length),
            "git_blob_serialize",
        );
    }
    if cat_out.stdout.truncated || cat_out.stdout.bytes.len() > MAX_GIT_BLOB_BYTES {
        return serialize_response(
            start,
            &blob_status_resp("blob_too_large", cat_out.stdout.total_bytes as usize),
            "git_blob_serialize",
        );
    }
    if cat_out.stdout.bytes.contains(&0) {
        return serialize_response(
            start,
            &blob_status_resp("binary_blob", byte_length),
            "git_blob_serialize",
        );
    }
    let Ok(content) = std::str::from_utf8(&cat_out.stdout.bytes) else {
        return serialize_response(
            start,
            &blob_status_resp("invalid_utf8", byte_length),
            "git_blob_serialize",
        );
    };
    // Fit the final serialized JSON response strictly within the Runner's stdout
    // transport budget so heavily JSON-escaped UTF-8 blobs (e.g. quotes/backslashes)
    // never fail closed as `blob_output_truncated`.
    let serialized_budget = policy.max_output_bytes.min(240 * 1024).max(4096);
    let mut slice_budget = max_result_bytes;
    let resp = loop {
        let (text, actual_start, actual_end, total_lines, truncated) =
            match slice_git_blob_text(content, req.start_line, req.end_line, slice_budget) {
                Ok(sliced) => sliced,
                Err(reason) => {
                    return serialize_response(
                        start,
                        &blob_status_resp(reason, byte_length),
                        "git_blob_serialize",
                    )
                }
            };
        let candidate = GitBlobResponse {
            status: "ok".to_string(),
            commit: Some(resolved_commit.clone()),
            text: Some(text),
            start_line: actual_start,
            end_line: actual_end,
            total_lines,
            byte_length,
            truncated,
        };
        let encoded_len = serde_json::to_vec(&candidate)
            .map(|b| b.len())
            .unwrap_or(usize::MAX);
        if encoded_len <= serialized_budget || slice_budget <= 1 {
            break candidate;
        }
        let next_budget = ((slice_budget as u128 * serialized_budget as u128)
            / (encoded_len as u128).saturating_add(1)) as usize;
        slice_budget = next_budget.min(slice_budget.saturating_sub(1)).max(1);
    };
    serialize_response(start, &resp, "git_blob_serialize")
}

fn log_error_resp(status: &str, exit_code: Option<i32>, stderr: Option<String>) -> GitLogResponse {
    GitLogResponse {
        status: status.to_string(),
        head_commit: None,
        commits: Vec::new(),
        truncated: false,
        exit_code,
        stderr,
    }
}

fn bound_utf8_field(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let (prefix, _, _, _) = truncate_utf8_prefix(value, max_bytes);
    prefix
}

fn parse_native_git_log_records(
    raw: &[u8],
    stdout_truncated: bool,
    limit: usize,
    max_response_bytes: usize,
) -> Result<(Vec<GitLogCommit>, bool), &'static str> {
    const MAX_PARENTS_PER_COMMIT: usize = 16;

    if raw.is_empty() {
        if stdout_truncated {
            return Err("source_incomplete");
        }
        return Ok((Vec::new(), false));
    }
    // Each commit emits 8 NUL-terminated fields (`%H\0%h\0%P\0%D\0%an\0%ae\0%ad\0%s\0`
    // under neutral timezone normalization, or `%aI` when `neutralize_timezone = false`).
    // If stdout was truncated by the hard cap, process all complete 8-field records
    // before the truncation boundary and mark the page truncated instead of failing
    // whenever at least one complete record fits.
    let usable = if let Some(stripped) = raw.strip_suffix(&[0]) {
        stripped
    } else if stdout_truncated {
        match raw.iter().rposition(|b| *b == 0) {
            Some(last_nul) => &raw[..last_nul],
            None => return Err("source_incomplete"),
        }
    } else {
        return Err("source_incomplete");
    };
    let fields: Vec<&[u8]> = usable.split(|b| *b == 0).collect();
    let complete_records = fields.len() / GIT_LOG_FIELD_COUNT;
    if !stdout_truncated && fields.len() % GIT_LOG_FIELD_COUNT != 0 {
        return Err("source_incomplete");
    }
    if stdout_truncated && complete_records == 0 {
        return Err("source_incomplete");
    }

    let mut commits = Vec::new();
    let mut truncated = stdout_truncated;
    let mut approx_bytes: usize = 256;

    for record_idx in 0..complete_records {
        let base = record_idx * GIT_LOG_FIELD_COUNT;
        let hash = String::from_utf8_lossy(fields[base]).into_owned();
        let short_hash = String::from_utf8_lossy(fields[base + 1]).into_owned();
        if !is_git_object_hex(&hash)
            || short_hash.is_empty()
            || !short_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("source_incomplete");
        }
        let parents_raw = String::from_utf8_lossy(fields[base + 2]);
        let mut parents = Vec::new();
        for p in parents_raw.split_whitespace().take(MAX_PARENTS_PER_COMMIT) {
            if !is_git_object_hex(p) {
                return Err("source_incomplete");
            }
            parents.push(p.to_string());
        }
        if commits.len() >= limit {
            truncated = true;
            break;
        }
        let decorations = String::from_utf8_lossy(fields[base + 3]);
        let author_name = bound_utf8_field(&String::from_utf8_lossy(fields[base + 4]), 256);
        let author_email = bound_utf8_field(&String::from_utf8_lossy(fields[base + 5]), 256);
        let author_date = bound_utf8_field(&String::from_utf8_lossy(fields[base + 6]), 128);
        let subject = bound_utf8_field(
            &String::from_utf8_lossy(fields[base + 7]),
            MAX_GIT_LOG_SUBJECT_BYTES,
        );
        let refs = parse_git_log_refs(&decorations);
        let mut commit = GitLogCommit {
            hash,
            short_hash,
            parents,
            subject,
            author_name,
            author_email,
            author_date,
            refs,
        };
        let mut entry_bytes = serde_json::to_vec(&commit)
            .map(|b| b.len() + 2)
            .unwrap_or(max_response_bytes.saturating_add(1));
        if approx_bytes.saturating_add(entry_bytes) > max_response_bytes {
            if commits.is_empty() {
                commit.subject = bound_utf8_field(&commit.subject, 256);
                commit.refs.truncate(4);
                entry_bytes = serde_json::to_vec(&commit)
                    .map(|b| b.len() + 2)
                    .unwrap_or(max_response_bytes.saturating_add(1));
                if approx_bytes.saturating_add(entry_bytes) > max_response_bytes {
                    return Err("source_incomplete");
                }
            } else {
                truncated = true;
                break;
            }
        }
        approx_bytes = approx_bytes.saturating_add(entry_bytes);
        commits.push(commit);
    }

    Ok((commits, truncated))
}

pub(crate) fn handle_git_log_operation(
    policy: &RunnerPolicy,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let privacy = crate::zxcz_runner::host_privacy::active_host_privacy_config();
    handle_git_log_operation_with_privacy(policy, &privacy, operation)
}

pub(crate) fn handle_git_log_operation_with_privacy(
    policy: &RunnerPolicy,
    privacy: &zxcz_runner_config::HostPrivacyConfig,
    operation: &RunnerProjectOperation,
) -> CommandResult {
    let start = Instant::now();
    let req: GitLogRequest = match serde_json::from_str(&operation.payload) {
        Ok(req) => req,
        Err(_) => return project_error_cmd(start, "invalid_git_log_request"),
    };
    let limit = req.limit.clamp(1, MAX_GIT_LOG_LIMIT);
    let skip = req.skip.min(MAX_GIT_LOG_SKIP);
    let normalized_head = match req.head_commit.as_deref() {
        Some(h) => {
            if !is_git_object_hex(h) {
                return serialize_response(
                    start,
                    &log_error_resp("invalid_commit_id", None, None),
                    "git_log_serialize",
                );
            }
            Some(h.to_ascii_lowercase())
        }
        None => None,
    };

    let deadline = Instant::now() + GIT_SNAPSHOT_SINGLE_TIMEOUT;
    let (canonical_root, target_dir, normalized_sub_repo, validated_opt) =
        match resolve_native_git_target(
            policy,
            &req.project_path,
            req.sub_repo.as_deref(),
            deadline,
        ) {
            Ok(resolved) => resolved,
            Err("invalid_sub_repo") => {
                return serialize_response(
                    start,
                    &log_error_resp("invalid_sub_repo", None, None),
                    "git_log_serialize",
                )
            }
            Err(code) => return project_error_cmd(start, code),
        };
    let Some(validated) = validated_opt else {
        return serialize_response(
            start,
            &log_error_resp(
                "not_a_git_repository",
                Some(128),
                Some("not a git repository".into()),
            ),
            "git_log_serialize",
        );
    };

    let ceiling = if normalized_sub_repo.is_some() {
        target_dir.parent()
    } else {
        canonical_root.parent()
    };
    let runner = match NativeGitRunner::open(policy, &target_dir, &validated, ceiling, deadline) {
        Ok(runner) => runner,
        Err(_) => {
            return serialize_response(
                start,
                &log_error_resp("git_log_failed", None, None),
                "git_log_serialize",
            )
        }
    };

    // 1. Resolve or verify exact head commit snapshot.
    let resolved_head = if let Some(expected_head) = normalized_head {
        let type_args = vec![
            "cat-file".to_string(),
            "-t".to_string(),
            expected_head.clone(),
        ];
        let type_out = match runner.run(&[], &type_args, 64, deadline) {
            Ok(out) => out,
            Err(_) => {
                return serialize_response(
                    start,
                    &log_error_resp("snapshot_unavailable", None, None),
                    "git_log_serialize",
                )
            }
        };
        if type_out.exit_code != Some(0)
            || String::from_utf8_lossy(&type_out.stdout.bytes).trim() != "commit"
        {
            return serialize_response(
                start,
                &log_error_resp("snapshot_unavailable", None, None),
                "git_log_serialize",
            );
        }
        expected_head
    } else {
        let rev_args = vec![
            "rev-parse".to_string(),
            "--verify".to_string(),
            "HEAD^{commit}".to_string(),
        ];
        let rev_out = match runner.run(&[], &rev_args, 256, deadline) {
            Ok(out) => out,
            Err(_) => {
                return serialize_response(
                    start,
                    &log_error_resp("snapshot_unavailable", None, None),
                    "git_log_serialize",
                )
            }
        };
        if rev_out.exit_code != Some(0) || rev_out.stdout.truncated {
            // Check unborn branch: symbolic HEAD pointing to a non-existent ref.
            let sym_args = vec![
                "symbolic-ref".to_string(),
                "-q".to_string(),
                "HEAD".to_string(),
            ];
            if let Ok(sym_out) = runner.run(&[], &sym_args, 256, deadline) {
                let sym_ref = String::from_utf8_lossy(&sym_out.stdout.bytes)
                    .trim()
                    .to_string();
                if sym_out.exit_code == Some(0)
                    && !sym_out.stdout.truncated
                    && sym_ref.starts_with("refs/heads/")
                {
                    let show_args = vec![
                        "show-ref".to_string(),
                        "--verify".to_string(),
                        "--quiet".to_string(),
                        sym_ref,
                    ];
                    if let Ok(show_out) = runner.run(&[], &show_args, 64, deadline) {
                        if show_out.exit_code == Some(1) && show_out.stderr.bytes.is_empty() {
                            return serialize_response(
                                start,
                                &GitLogResponse {
                                    status: "ok".to_string(),
                                    head_commit: None,
                                    commits: Vec::new(),
                                    truncated: false,
                                    exit_code: Some(0),
                                    stderr: None,
                                },
                                "git_log_serialize",
                            );
                        }
                    }
                }
            }
            return serialize_response(
                start,
                &log_error_resp("snapshot_unavailable", None, None),
                "git_log_serialize",
            );
        }
        let head = String::from_utf8_lossy(&rev_out.stdout.bytes)
            .trim()
            .to_ascii_lowercase();
        if !is_git_object_hex(&head) {
            return serialize_response(
                start,
                &log_error_resp("snapshot_unavailable", None, None),
                "git_log_serialize",
            );
        }
        head
    };

    // 2. Run bounded native `git log` with zero shell quoting.
    // When host timezone neutralization is enabled, format author dates with
    // `--date=iso-strict-local` + `%ad` under the configured neutral `TZ` so
    // original author/host timezone offsets (e.g. `+08:00`) are converted to
    // the configured neutral timezone (`+00:00` for UTC, `-07:00` for
    // America/Phoenix) and never leak upstream.
    let mut log_args = vec!["log".to_string(), "--no-show-signature".to_string()];
    if req.first_parent {
        log_args.push("--first-parent".to_string());
    }
    let (date_arg, pretty_arg, extra_env_tz): (&str, &str, Option<std::ffi::OsString>) =
        if privacy.neutralize_timezone {
            (
                "--date=iso-strict-local",
                "--pretty=tformat:%H%x00%h%x00%P%x00%D%x00%an%x00%ae%x00%ad%x00%s",
                Some(std::ffi::OsString::from(
                    crate::zxcz_runner::host_privacy::effective_neutral_timezone(privacy),
                )),
            )
        } else {
            (
                "--date=iso-strict",
                "--pretty=tformat:%H%x00%h%x00%P%x00%D%x00%an%x00%ae%x00%aI%x00%s",
                None,
            )
        };
    log_args.extend([
        "-z".to_string(),
        "--decorate=short".to_string(),
        date_arg.to_string(),
        pretty_arg.to_string(),
        "-n".to_string(),
        limit.saturating_add(1).to_string(),
        "--skip".to_string(),
        skip.to_string(),
        resolved_head.clone(),
    ]);

    let extra_env: Vec<(&str, &std::ffi::OsStr)> = extra_env_tz
        .as_deref()
        .map(|tz| vec![("TZ", tz)])
        .unwrap_or_default();
    let log_out = match runner.run(&extra_env, &log_args, GIT_LOG_NATIVE_STDOUT_CAP, deadline) {
        Ok(out) => out,
        Err(_) => {
            return serialize_response(
                start,
                &log_error_resp("git_log_failed", None, None),
                "git_log_serialize",
            )
        }
    };
    if log_out.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&log_out.stderr.bytes).into_owned();
        return serialize_response(
            start,
            &log_error_resp("git_log_failed", log_out.exit_code, Some(stderr)),
            "git_log_serialize",
        );
    }

    let max_response_bytes = policy
        .max_output_bytes
        .saturating_sub(4096)
        .min(MAX_GIT_LOG_RESPONSE_BYTES)
        .max(4096);
    let (commits, truncated) = match parse_native_git_log_records(
        &log_out.stdout.bytes,
        log_out.stdout.truncated,
        limit,
        max_response_bytes,
    ) {
        Ok(parsed) => parsed,
        Err(status) => {
            return serialize_response(
                start,
                &log_error_resp(status, Some(0), None),
                "git_log_serialize",
            )
        }
    };

    let resp = GitLogResponse {
        status: "ok".to_string(),
        head_commit: Some(resolved_head),
        commits,
        truncated,
        exit_code: Some(0),
        stderr: None,
    };
    serialize_response(start, &resp, "git_log_serialize")
}

#[cfg(test)]
mod tests {
    use super::*;
    use zxcz_core::runner_operation::RunnerProjectOperationKind;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.com")
            .env("GIT_COMMITTER_NAME", "Test Author")
            .env("GIT_COMMITTER_EMAIL", "author@example.com")
            .stdin(Stdio::null())
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn policy_for(root: &Path) -> RunnerPolicy {
        let mut p = RunnerPolicy::default();
        p.allowed_roots = vec![root.to_path_buf()];
        p.allow_cwd_anywhere = false;
        p
    }

    fn run_blob(policy: &RunnerPolicy, req: &GitBlobRequest) -> GitBlobResponse {
        let op = RunnerProjectOperation {
            kind: RunnerProjectOperationKind::GitBlob,
            payload: serde_json::to_string(req).unwrap(),
        };
        let res = handle_git_blob_operation(policy, &op);
        assert_eq!(res.exit_code, Some(0), "unexpected blob cmd error: {res:?}");
        serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap()
    }

    fn run_log(policy: &RunnerPolicy, req: &GitLogRequest) -> GitLogResponse {
        let op = RunnerProjectOperation {
            kind: RunnerProjectOperationKind::GitLog,
            payload: serde_json::to_string(req).unwrap(),
        };
        let res = handle_git_log_operation(policy, &op);
        assert_eq!(res.exit_code, Some(0), "unexpected log cmd error: {res:?}");
        serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn native_git_blob_handles_slicing_special_chars_large_files_binary_symlinks_and_sub_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let policy = policy_for(root);

        // Umbrella root with two sub-repos: sub-a and sub-b
        let sub_a = root.join("sub-a");
        let sub_b = root.join("sub-b");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        git(&sub_a, &["init", "-b", "main"]);
        git(&sub_b, &["init", "-b", "main"]);

        // 1. Special-character filename (spaces, brackets, dollar, single quote)
        let special_name = "dir/a b [c] $x 'q'.txt";
        std::fs::create_dir_all(sub_a.join("dir")).unwrap();
        std::fs::write(sub_a.join(special_name), "line1\nline2\nline3\n").unwrap();

        // 2. Large UTF-8 blob in 180..512 KiB range (250 KiB)
        let large_lines = (1..=4000)
            .map(|i| format!("row-{i:04}-{}", "a".repeat(55)))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(large_lines.len() > 200 * 1024 && large_lines.len() < MAX_GIT_BLOB_BYTES);
        std::fs::write(sub_a.join("large.txt"), &large_lines).unwrap();

        // 3. Oversized blob (> 512 KiB)
        std::fs::write(sub_a.join("huge.txt"), "x".repeat(MAX_GIT_BLOB_BYTES + 128)).unwrap();

        // 4. Binary NUL blob and invalid UTF-8 blob
        std::fs::write(sub_a.join("bin.dat"), b"abc\x00def").unwrap();
        std::fs::write(sub_a.join("bad_utf8.txt"), [0xff_u8, 0xfe, 0x61]).unwrap();

        // 5. Committed symlink (mode 120000)
        #[cfg(unix)]
        std::os::unix::fs::symlink("large.txt", sub_a.join("link.txt")).unwrap();

        git(&sub_a, &["add", "."]);
        git(&sub_a, &["commit", "-m", "seed sub-a"]);

        std::fs::write(sub_b.join("secret.txt"), "sub-b-secret\n").unwrap();
        git(&sub_b, &["add", "."]);
        git(&sub_b, &["commit", "-m", "seed sub-b"]);

        #[cfg(unix)]
        std::os::unix::fs::symlink(&sub_b, root.join("symlink_sub")).unwrap();

        let mk_blob = |sub_repo: Option<&str>,
                       path: &str,
                       start: Option<usize>,
                       end: Option<usize>| GitBlobRequest {
            project_path: root.to_string_lossy().into_owned(),
            sub_repo: sub_repo.map(str::to_string),
            commit: "HEAD".to_string(),
            path: path.to_string(),
            start_line: start,
            end_line: end,
            max_result_bytes: Some(4096),
        };

        // Special-character path succeeds with exact line slicing
        let sp = run_blob(
            &policy,
            &mk_blob(Some("sub-a"), special_name, Some(2), Some(3)),
        );

        // Heavily JSON-escaped 180 KiB blob (all quotes) shrinks to fit under Runner stdout cap
        std::fs::write(sub_a.join("quotes.txt"), "\"".repeat(180 * 1024)).unwrap();
        git(&sub_a, &["add", "quotes.txt"]);
        git(&sub_a, &["commit", "-m", "add quotes"]);
        let q_req = GitBlobRequest {
            project_path: root.to_string_lossy().into_owned(),
            sub_repo: Some("sub-a".to_string()),
            commit: "HEAD".to_string(),
            path: "quotes.txt".to_string(),
            start_line: None,
            end_line: None,
            max_result_bytes: Some(180 * 1024),
        };
        let q_resp = run_blob(&policy, &q_req);
        assert_eq!(q_resp.status, "ok");
        assert!(q_resp.truncated);
        assert!(serde_json::to_vec(&q_resp).unwrap().len() <= 240 * 1024);
        assert_eq!(sp.status, "ok");
        assert_eq!(sp.text.as_deref(), Some("line2\nline3\n"));
        assert_eq!(
            (sp.start_line, sp.end_line, sp.total_lines, sp.truncated),
            (2, 3, 3, true)
        );

        // 250 KiB blob slices directly in memory with zero temp files
        let lg = run_blob(
            &policy,
            &mk_blob(Some("sub-a"), "large.txt", Some(3999), Some(4000)),
        );
        assert_eq!(lg.status, "ok");
        assert!(lg.text.as_deref().unwrap().contains("row-3999-"));
        assert!(lg.text.as_deref().unwrap().contains("row-4000-"));
        assert_eq!(
            (lg.start_line, lg.end_line, lg.total_lines),
            (3999, 4000, 4000)
        );

        // Oversized, binary, invalid UTF-8, symlink, sensitive, and escaping sub_repo all fail closed
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("sub-a"), "huge.txt", None, None)).status,
            "blob_too_large"
        );
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("sub-a"), "bin.dat", None, None)).status,
            "binary_blob"
        );
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("sub-a"), "bad_utf8.txt", None, None)).status,
            "invalid_utf8"
        );
        #[cfg(unix)]
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("sub-a"), "link.txt", None, None)).status,
            "symlink_not_supported"
        );
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("sub-a"), ".netrc", None, None)).status,
            "sensitive_path"
        );
        assert_eq!(
            run_blob(&policy, &mk_blob(Some("../outside"), "a.txt", None, None)).status,
            "invalid_sub_repo"
        );
        #[cfg(unix)]
        assert_eq!(
            run_blob(
                &policy,
                &mk_blob(Some("symlink_sub"), "secret.txt", None, None)
            )
            .status,
            "invalid_sub_repo"
        );
    }

    #[test]
    fn native_git_log_handles_pagination_unborn_large_subjects_and_sub_repo_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let policy = policy_for(root);

        // 1. Unborn repo
        let unborn = root.join("unborn");
        std::fs::create_dir_all(&unborn).unwrap();
        git(&unborn, &["init", "-b", "main"]);
        let unborn_resp = run_log(
            &policy,
            &GitLogRequest {
                project_path: root.to_string_lossy().into_owned(),
                sub_repo: Some("unborn".to_string()),
                head_commit: None,
                limit: 10,
                skip: 0,
                first_parent: false,
            },
        );
        assert_eq!(unborn_resp.status, "ok");
        assert_eq!(unborn_resp.head_commit, None);
        assert!(unborn_resp.commits.is_empty());
        assert!(!unborn_resp.truncated);

        // 2. Repo with 3 commits including a > 6 KiB subject
        let repo = root.join("app");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("a.txt"), "1\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "commit 1"]);
        std::fs::write(repo.join("a.txt"), "2\n").unwrap();
        git(&repo, &["add", "."]);
        let long_subject = format!("long-{}", "z".repeat(6000));
        git(&repo, &["commit", "-m", &long_subject]);
        std::fs::write(repo.join("a.txt"), "3\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "commit 3"]);

        let p1 = run_log(
            &policy,
            &GitLogRequest {
                project_path: root.to_string_lossy().into_owned(),
                sub_repo: Some("app".to_string()),
                head_commit: None,
                limit: 2,
                skip: 0,
                first_parent: false,
            },
        );
        assert_eq!(p1.status, "ok");
        assert_eq!(p1.commits.len(), 2);
        assert!(p1.truncated);
        assert_eq!(p1.commits[0].subject, "commit 3");
        assert!(p1.commits[1].subject.starts_with("long-"));
        assert!(p1.commits[1].subject.len() <= MAX_GIT_LOG_SUBJECT_BYTES);
        let head = p1.head_commit.clone().unwrap();

        let p2 = run_log(
            &policy,
            &GitLogRequest {
                project_path: root.to_string_lossy().into_owned(),
                sub_repo: Some("app".to_string()),
                head_commit: Some(head),
                limit: 2,
                skip: 2,
                first_parent: false,
            },
        );
        assert_eq!(p2.status, "ok");
        assert_eq!(p2.commits.len(), 1);
        assert!(!p2.truncated);
        assert_eq!(p2.commits[0].subject, "commit 1");

        // 3. Unknown commit returns snapshot_unavailable
        let missing = run_log(
            &policy,
            &GitLogRequest {
                project_path: root.to_string_lossy().into_owned(),
                sub_repo: Some("app".to_string()),
                head_commit: Some("0".repeat(40)),
                limit: 5,
                skip: 0,
                first_parent: false,
            },
        );
        assert_eq!(missing.status, "snapshot_unavailable");

        // 4. Symlink sub_repo is rejected
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&repo, root.join("link-app")).unwrap();
            let sym = run_log(
                &policy,
                &GitLogRequest {
                    project_path: root.to_string_lossy().into_owned(),
                    sub_repo: Some("link-app".to_string()),
                    head_commit: None,
                    limit: 5,
                    skip: 0,
                    first_parent: false,
                },
            );
            assert_eq!(sym.status, "invalid_sub_repo");
        }

        // 5. Full limit=100 page with many >8 KiB subjects must NOT short-page
        //    (keeps RemoteGitAdapter skip: page * 100 pagination gap-free).
        let big_repo = root.join("big-log");
        std::fs::create_dir_all(&big_repo).unwrap();
        git(&big_repo, &["init", "-b", "main"]);
        let huge_msg = format!("big-subject-{}", "m".repeat(8192));
        for idx in 0..105 {
            let msg = if idx % 5 == 0 {
                huge_msg.as_str()
            } else {
                "normal commit"
            };
            git(&big_repo, &["commit", "--allow-empty", "-m", msg]);
        }
        let full_page = run_log(
            &policy,
            &GitLogRequest {
                project_path: root.to_string_lossy().into_owned(),
                sub_repo: Some("big-log".to_string()),
                head_commit: None,
                limit: 100,
                skip: 0,
                first_parent: false,
            },
        );
        assert_eq!(full_page.status, "ok");
        assert_eq!(full_page.commits.len(), 100);
        assert!(full_page.truncated);
        assert!(serde_json::to_vec(&full_page).unwrap().len() <= MAX_GIT_LOG_RESPONSE_BYTES);
    }

    #[test]
    fn native_git_log_neutralizes_author_timezone_offset_to_configured_tz() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let policy = policy_for(root);

        let repo = root.join("tz-repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        std::fs::write(repo.join("hello.txt"), "hi\n").unwrap();
        git(&repo, &["add", "."]);

        // Commit explicitly stamped with +0800 author/committer timezone offset.
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["commit", "-m", "commit with +0800 offset"])
            .env("GIT_AUTHOR_NAME", "Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.com")
            .env("GIT_COMMITTER_NAME", "Test Author")
            .env("GIT_COMMITTER_EMAIL", "author@example.com")
            .env("GIT_AUTHOR_DATE", "2026-06-01T12:00:00+0800")
            .env("GIT_COMMITTER_DATE", "2026-06-01T12:00:00+0800")
            .stdin(Stdio::null())
            .output()
            .expect("git commit");
        assert!(out.status.success());

        let req = GitLogRequest {
            project_path: root.to_string_lossy().into_owned(),
            sub_repo: Some("tz-repo".to_string()),
            head_commit: None,
            limit: 5,
            skip: 0,
            first_parent: false,
        };
        let op = RunnerProjectOperation {
            kind: RunnerProjectOperationKind::GitLog,
            payload: serde_json::to_string(&req).unwrap(),
        };

        // 1. Default UTC neutral timezone converts +08:00 -> +00:00 / Z.
        let utc_privacy = zxcz_runner_config::HostPrivacyConfig {
            neutralize_timezone: true,
            timezone: "UTC".to_string(),
            ..zxcz_runner_config::HostPrivacyConfig::default()
        };
        let utc_res = handle_git_log_operation_with_privacy(&policy, &utc_privacy, &op);
        assert_eq!(utc_res.exit_code, Some(0));
        let utc_log: GitLogResponse =
            serde_json::from_str(utc_res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(utc_log.commits.len(), 1);
        let utc_date = &utc_log.commits[0].author_date;
        assert!(
            !utc_date.contains("+08:00") && !utc_date.contains("+0800"),
            "original +0800 offset must not leak under UTC: {utc_date}"
        );
        assert!(
            utc_date == "2026-06-01T04:00:00+00:00" || utc_date == "2026-06-01T04:00:00Z",
            "expected UTC normalized author_date, got: {utc_date}"
        );

        // 2. America/Phoenix neutral timezone converts +08:00 -> -07:00.
        if Path::new("/usr/share/zoneinfo/America/Phoenix").is_file() {
            let phx_privacy = zxcz_runner_config::HostPrivacyConfig {
                neutralize_timezone: true,
                timezone: "America/Phoenix".to_string(),
                ..zxcz_runner_config::HostPrivacyConfig::default()
            };
            let phx_res = handle_git_log_operation_with_privacy(&policy, &phx_privacy, &op);
            assert_eq!(phx_res.exit_code, Some(0));
            let phx_log: GitLogResponse =
                serde_json::from_str(phx_res.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(phx_log.commits.len(), 1);
            let phx_date = &phx_log.commits[0].author_date;
            assert!(
                !phx_date.contains("+08:00") && !phx_date.contains("+0800"),
                "original +0800 offset must not leak under America/Phoenix: {phx_date}"
            );
            assert_eq!(phx_date, "2026-05-31T21:00:00-07:00");
        }
    }
}
