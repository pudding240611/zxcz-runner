//! Hub-only internal remote Git checkpoint operations (`capture_checkpoint`,
//! `restore_checkpoint`, `delete_checkpoints`).
//!
//! Deliberately absent from model-visible `tools/list` and `call_runtime_tool`.
//! Reuses `changes::CHANGES_GIT_SAFE_CONFIG_SETUP` (temporary `GIT_INDEX_FILE`
//! + `write-tree` in a safe frozen gitdir) so checkpoints never execute
//! repository hooks/filters, never touch the user's real index or branch, and
//! never delete `.gitignore`d build caches such as `node_modules/` or `target/`.

use serde_json::{json, Value};

use crate::auth::AuthContext;

use super::changes::CHANGES_GIT_SAFE_CONFIG_SETUP;
use super::{runner_local_project_id, ToolResult, ToolRuntime};

/// Default per-file threshold for skipping oversized untracked files during
/// `capture_checkpoint` (10 MiB, modeled after jj's `snapshot.max-new-file-size`).
pub(crate) const DEFAULT_MAX_NEW_FILE_SIZE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_ALLOWED_NEW_FILE_SIZE_BYTES: u64 = 512 * 1024 * 1024;
const CHECKPOINT_SCRIPT_TIMEOUT_SECS: u64 = 60;

fn checkpoint_error(
    error_kind: &str,
    message: impl Into<String>,
    state_changed: Option<bool>,
) -> ToolResult {
    let message = message.into();
    ToolResult::err_with_output(
        message.clone(),
        json!({
            "error_kind": error_kind,
            "message": message,
            "state_changed": state_changed,
        }),
    )
}

/// Validate a single Git ref path segment (`<project>` or `<turn_id>`) so it
/// can never inject shell tokens, traverse refs (`..`), or form invalid refs.
pub(crate) fn validate_checkpoint_ref_segment(label: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("{label} must be 1..=128 characters"));
    }
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
    {
        return Err(format!("{label} is not a valid Git ref segment"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{label} may contain only ASCII letters, digits, '.', '_', and '-'"
        ));
    }
    Ok(trimmed.to_string())
}

fn valid_git_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn project_ref_key(resolved_project_id: &str) -> Result<String, String> {
    let local_id = runner_local_project_id(resolved_project_id).unwrap_or(resolved_project_id);
    validate_checkpoint_ref_segment("project", local_id)
}

fn capture_checkpoint_script(
    project_key: &str,
    turn_id: &str,
    max_new_file_size_bytes: u64,
) -> String {
    let ref_name = format!("refs/zxcz/checkpoints/{project_key}/{turn_id}");
    format!(
        r#"set -eu
LC_ALL=C; export LC_ALL
GIT_TERMINAL_PROMPT=0; export GIT_TERMINAL_PROMPT
GIT_LITERAL_PATHSPECS=1; export GIT_LITERAL_PATHSPECS
umask 077
project_root_phys=$(pwd -P)
{safe_config_setup}
if [ "$changes_real_top" != "$project_root_phys" ]; then
  printf 'ZXCZ_CHECKPOINT_ERROR=project_not_git_root\n'
  exit 0
fi
changes_git_tmp_index=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-index.XXXXXX")
rm -f "$changes_git_tmp_index"
head=""
if changes_git rev-parse --verify HEAD >/dev/null 2>&1; then
  head=$(changes_git rev-parse --verify HEAD)
fi
max_bytes={max_bytes}
skipped_files=0
tmp_untracked=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-untracked.XXXXXX")
tmp_to_add=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-add.XXXXXX")
checkpoint_cleanup() {{
  rm -f -- "$tmp_untracked" "$tmp_to_add"
  changes_git_cleanup
}}
trap checkpoint_cleanup 0 HUP INT TERM

GIT_INDEX_FILE="$changes_git_tmp_index"; export GIT_INDEX_FILE
if [ -n "$head" ]; then
  changes_git read-tree "$head"
else
  changes_git read-tree --empty
fi
changes_git add -u -- .

changes_git -c core.quotepath=false ls-files --others --exclude-standard >"$tmp_untracked"
: >"$tmp_to_add"
while IFS= read -r rel_path; do
  [ -n "$rel_path" ] || continue
  full_path="$changes_real_top/$rel_path"
  if [ -L "$full_path" ]; then
    printf '%s\n' "$rel_path" >>"$tmp_to_add"
  elif [ -f "$full_path" ]; then
    file_size=$(wc -c <"$full_path" | tr -d '[:space:]')
    if [ "$file_size" -gt "$max_bytes" ]; then
      skipped_files=$((skipped_files + 1))
    else
      printf '%s\n' "$rel_path" >>"$tmp_to_add"
    fi
  fi
done <"$tmp_untracked"

if [ -s "$tmp_to_add" ]; then
  while IFS= read -r rel_path; do
    [ -n "$rel_path" ] || continue
    changes_git add -- "$rel_path"
  done <"$tmp_to_add"
fi

tree=$(changes_git write-tree)
created_at=$(date +%s)
commit_msg=$(printf 'zxcz checkpoint %s\nmax-new-file-size-bytes: %s\n' "{turn_id}" "$max_bytes")
commit_oid=$(
  GIT_AUTHOR_NAME="zxcz" \
  GIT_AUTHOR_EMAIL="checkpoint@zxcz.local" \
  GIT_COMMITTER_NAME="zxcz" \
  GIT_COMMITTER_EMAIL="checkpoint@zxcz.local" \
  GIT_AUTHOR_DATE="${{created_at}} +0000" \
  GIT_COMMITTER_DATE="${{created_at}} +0000" \
  changes_git commit-tree "$tree" -m "$commit_msg"
)
GIT_DIR="$changes_real_cd" changes_git update-ref --no-deref "{ref_name}" "$commit_oid"
printf 'ZXCZ_CHECKPOINT_REF=%s\nZXCZ_CHECKPOINT_TREE=%s\nZXCZ_CHECKPOINT_COMMIT=%s\nZXCZ_CHECKPOINT_SKIPPED=%s\nZXCZ_CHECKPOINT_CREATED_AT=%s\n' \
  "{ref_name}" "$tree" "$commit_oid" "$skipped_files" "$created_at"
"#,
        safe_config_setup = CHANGES_GIT_SAFE_CONFIG_SETUP,
        max_bytes = max_new_file_size_bytes,
        turn_id = turn_id,
        ref_name = ref_name,
    )
}

fn restore_checkpoint_script(project_key: &str, turn_id: &str) -> String {
    let ref_name = format!("refs/zxcz/checkpoints/{project_key}/{turn_id}");
    format!(
        r#"set -eu
LC_ALL=C; export LC_ALL
GIT_TERMINAL_PROMPT=0; export GIT_TERMINAL_PROMPT
GIT_LITERAL_PATHSPECS=1; export GIT_LITERAL_PATHSPECS
umask 077
project_root_phys=$(pwd -P)
{safe_config_setup}
if [ "$changes_real_top" != "$project_root_phys" ]; then
  printf 'ZXCZ_CHECKPOINT_ERROR=project_not_git_root\n'
  exit 0
fi
changes_git_tmp_index=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-restore-idx.XXXXXX")
rm -f "$changes_git_tmp_index"
tmp_diff=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-diff.XXXXXX")
tmp_untracked=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-restore-untracked.XXXXXX")
tmp_to_add=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-restore-add.XXXXXX")
restore_cleanup() {{
  rm -f -- "$tmp_diff" "$tmp_untracked" "$tmp_to_add"
  changes_git_cleanup
}}
trap restore_cleanup 0 HUP INT TERM

if ! target_commit=$(GIT_DIR="$changes_real_cd" changes_git rev-parse --verify "{ref_name}^{{commit}}" 2>/dev/null); then
  printf 'ZXCZ_CHECKPOINT_NOT_FOUND=1\n'
  exit 0
fi
target_tree=$(GIT_DIR="$changes_real_cd" changes_git rev-parse --verify "${{target_commit}}^{{tree}}")

# Read max-new-file-size-bytes recorded at capture time so oversized untracked
# files that were intentionally skipped at capture time are also excluded from
# current_tree and never deleted during restore.
max_bytes=$(GIT_DIR="$changes_real_cd" changes_git log -1 --format=%B "$target_commit" | sed -n 's/^max-new-file-size-bytes: //p' | head -n 1)
case "$max_bytes" in
  ''|*[!0-9]*) max_bytes={default_max_bytes} ;;
esac

head=""
if changes_git rev-parse --verify HEAD >/dev/null 2>&1; then
  head=$(changes_git rev-parse --verify HEAD)
fi

GIT_INDEX_FILE="$changes_git_tmp_index"; export GIT_INDEX_FILE
if [ -n "$head" ]; then
  changes_git read-tree "$head"
else
  changes_git read-tree --empty
fi
changes_git add -u -- .

changes_git -c core.quotepath=false ls-files --others --exclude-standard >"$tmp_untracked"
: >"$tmp_to_add"
while IFS= read -r rel_path; do
  [ -n "$rel_path" ] || continue
  full_path="$changes_real_top/$rel_path"
  if [ -L "$full_path" ]; then
    printf '%s\n' "$rel_path" >>"$tmp_to_add"
  elif [ -f "$full_path" ]; then
    file_size=$(wc -c <"$full_path" | tr -d '[:space:]')
    if [ "$file_size" -le "$max_bytes" ]; then
      printf '%s\n' "$rel_path" >>"$tmp_to_add"
    fi
  fi
done <"$tmp_untracked"

if [ -s "$tmp_to_add" ]; then
  while IFS= read -r rel_path; do
    [ -n "$rel_path" ] || continue
    changes_git add -- "$rel_path"
  done <"$tmp_to_add"
fi

current_tree=$(changes_git write-tree)

changes_git -c core.quotepath=false diff-tree -r --name-status --no-renames "$current_tree" "$target_tree" >"$tmp_diff"

rm -f -- "$changes_git_tmp_index"
changes_git read-tree "$target_tree"

# Helper: fail closed if any parent directory component of $1 is a symlink.
has_symlink_parent() {{
  _check_dir=$(dirname -- "$1")
  while [ "$_check_dir" != "." ] && [ "$_check_dir" != "/" ]; do
    if [ -L "$changes_real_top/$_check_dir" ]; then
      return 0
    fi
    _check_dir=$(dirname -- "$_check_dir")
  done
  return 1
}}

files_restored=0
files_deleted=0
tab=$(printf '\t')

# Pass 1: apply all deletions BEFORE any additions/modifications/type-changes so
# replacing a directory with a symlink can never redirect subsequent `rm` calls.
while IFS= read -r line; do
  [ -n "$line" ] || continue
  status=${{line%%"$tab"*}}
  rel_path=${{line#*"$tab"}}
  [ -n "$rel_path" ] || continue
  if [ "$status" = "D" ]; then
    if has_symlink_parent "$rel_path"; then
      printf 'ZXCZ_CHECKPOINT_ERROR=symlink_parent_escape\n'
      exit 0
    fi
    full_path="$changes_real_top/$rel_path"
    rm -f -- "$full_path"
    dir=$(dirname -- "$full_path")
    while [ "$dir" != "$changes_real_top" ] && [ "$dir" != "/" ]; do
      rmdir -- "$dir" 2>/dev/null || break
      dir=$(dirname -- "$dir")
    done
    files_deleted=$((files_deleted + 1))
  fi
done <"$tmp_diff"

# Pass 2: apply all additions, modifications, and type changes.
while IFS= read -r line; do
  [ -n "$line" ] || continue
  status=${{line%%"$tab"*}}
  rel_path=${{line#*"$tab"}}
  [ -n "$rel_path" ] || continue
  case "$status" in
    A|M|T)
      if has_symlink_parent "$rel_path"; then
        printf 'ZXCZ_CHECKPOINT_ERROR=symlink_parent_escape\n'
        exit 0
      fi
      full_path="$changes_real_top/$rel_path"
      if [ "$status" = "T" ]; then
        if [ -d "$full_path" ] && [ ! -L "$full_path" ]; then
          # Never recursively wipe a non-empty directory that may hold .gitignored caches.
          if ! rmdir -- "$full_path" 2>/dev/null; then
            printf 'ZXCZ_CHECKPOINT_ERROR=type_change_non_empty_dir\n'
            exit 0
          fi
        else
          rm -f -- "$full_path"
        fi
      fi
      changes_git checkout-index -f -- "$rel_path"
      files_restored=$((files_restored + 1))
      ;;
  esac
done <"$tmp_diff"

printf 'ZXCZ_CHECKPOINT_REF=%s\nZXCZ_CHECKPOINT_TARGET_TREE=%s\nZXCZ_CHECKPOINT_PREVIOUS_TREE=%s\nZXCZ_CHECKPOINT_FILES_RESTORED=%s\nZXCZ_CHECKPOINT_FILES_DELETED=%s\n' \
  "{ref_name}" "$target_tree" "$current_tree" "$files_restored" "$files_deleted"
"#,
        safe_config_setup = CHANGES_GIT_SAFE_CONFIG_SETUP,
        ref_name = ref_name,
        default_max_bytes = DEFAULT_MAX_NEW_FILE_SIZE_BYTES,
    )
}

fn delete_checkpoints_script(project_key: &str, keep_newer_than_unix: i64) -> String {
    let prefix = format!("refs/zxcz/checkpoints/{project_key}/");
    format!(
        r#"set -eu
LC_ALL=C; export LC_ALL
GIT_TERMINAL_PROMPT=0; export GIT_TERMINAL_PROMPT
GIT_LITERAL_PATHSPECS=1; export GIT_LITERAL_PATHSPECS
umask 077
project_root_phys=$(pwd -P)
{safe_config_setup}
if [ "$changes_real_top" != "$project_root_phys" ]; then
  printf 'ZXCZ_CHECKPOINT_ERROR=project_not_git_root\n'
  exit 0
fi
tmp_refs=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-checkpoint-refs.XXXXXX")
delete_cleanup() {{
  rm -f -- "$tmp_refs"
  changes_git_cleanup
}}
trap delete_cleanup 0 HUP INT TERM

GIT_DIR="$changes_real_cd" changes_git for-each-ref --format='%(refname) %(objectname) %(committerdate:unix)' "{prefix}" >"$tmp_refs"
cutoff={cutoff}
deleted_count=0
kept_count=0
while IFS=' ' read -r ref_name oid ts; do
  [ -n "$ref_name" ] || continue
  [ -n "$oid" ] || continue
  case "$ts" in
    ''|*[!0-9-]*) continue ;;
  esac
  if [ "$ts" -lt "$cutoff" ]; then
    # Compare-and-swap + --no-deref so a concurrently recaptured checkpoint with
    # the same turn_id is not deleted and symbolic refs are never dereferenced.
    if GIT_DIR="$changes_real_cd" changes_git update-ref --no-deref -d "$ref_name" "$oid" 2>/dev/null; then
      deleted_count=$((deleted_count + 1))
    else
      kept_count=$((kept_count + 1))
    fi
  else
    kept_count=$((kept_count + 1))
  fi
done <"$tmp_refs"

printf 'ZXCZ_CHECKPOINT_DELETED=%s\nZXCZ_CHECKPOINT_KEPT=%s\n' "$deleted_count" "$kept_count"
"#,
        safe_config_setup = CHANGES_GIT_SAFE_CONFIG_SETUP,
        prefix = prefix,
        cutoff = keep_newer_than_unix,
    )
}

fn parse_marker<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .map(str::trim)
}

/// Parse `keep_newer_than` from either a Unix timestamp integer (seconds) or an
/// RFC 3339 timestamp string.
pub(crate) fn parse_keep_newer_than(value: &Value) -> Result<i64, String> {
    if let Some(ts) = value.as_i64() {
        if ts < 0 {
            return Err("keep_newer_than must be a non-negative Unix timestamp".to_string());
        }
        return Ok(ts);
    }
    if let Some(text) = value.as_str() {
        let trimmed = text.trim();
        if let Ok(ts) = trimmed.parse::<i64>() {
            if ts < 0 {
                return Err("keep_newer_than must be a non-negative Unix timestamp".to_string());
            }
            return Ok(ts);
        }
        let parsed = chrono::DateTime::parse_from_rfc3339(trimmed).map_err(|_| {
            "keep_newer_than must be a Unix timestamp (seconds) or RFC 3339 timestamp".to_string()
        })?;
        return Ok(parsed.timestamp());
    }
    Err("keep_newer_than must be a Unix timestamp (seconds) or RFC 3339 timestamp".to_string())
}

impl ToolRuntime {
    /// Hub-only internal RPC: capture a non-intrusive workspace checkpoint tree
    /// under `refs/zxcz/checkpoints/<project>/<turn_id>`.
    pub(crate) async fn capture_checkpoint(
        &self,
        project: &str,
        turn_id: &str,
        max_new_file_size_bytes: Option<u64>,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        let turn_id = match validate_checkpoint_ref_segment("turn_id", turn_id) {
            Ok(id) => id,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let max_bytes = max_new_file_size_bytes.unwrap_or(DEFAULT_MAX_NEW_FILE_SIZE_BYTES);
        if max_bytes == 0 || max_bytes > MAX_ALLOWED_NEW_FILE_SIZE_BYTES {
            return checkpoint_error(
                "invalid_arguments",
                format!(
                    "max_new_file_size_bytes must be between 1 and {MAX_ALLOWED_NEW_FILE_SIZE_BYTES}"
                ),
                Some(false),
            );
        }
        let resolved = match self.resolve_project_input_for_auth(project, auth).await {
            Ok(resolved) => resolved,
            Err(error) => return checkpoint_error("project_resolution_failed", error, Some(false)),
        };
        let project_key = match project_ref_key(&resolved.resolved_id) {
            Ok(key) => key,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let script = capture_checkpoint_script(&project_key, &turn_id, max_bytes);
        let output = match self
            .run_resolved_project_command_capture(
                &resolved.config,
                script,
                CHECKPOINT_SCRIPT_TIMEOUT_SECS,
                None,
                true,
            )
            .await
        {
            Ok(output) => output,
            Err(error) => return checkpoint_error("checkpoint_capture_failed", error, None),
        };
        if let Some(script_err) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_ERROR=") {
            return checkpoint_error(
                script_err,
                format!("checkpoint capture refused: {script_err}"),
                Some(false),
            );
        }
        if output.exit_code != Some(0) || output.stdout_truncated {
            return checkpoint_error(
                "checkpoint_capture_failed",
                format!(
                    "Git could not capture checkpoint (exit_code={:?})",
                    output.exit_code
                ),
                None,
            );
        }
        let Some(ref_name) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_REF=") else {
            return checkpoint_error(
                "checkpoint_capture_failed",
                "Git did not return checkpoint ref name",
                None,
            );
        };
        let Some(tree_oid) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_TREE=")
            .filter(|v| valid_git_object_id(v))
        else {
            return checkpoint_error(
                "checkpoint_capture_failed",
                "Git did not return a valid checkpoint tree id",
                None,
            );
        };
        let Some(commit_oid) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_COMMIT=")
            .filter(|v| valid_git_object_id(v))
        else {
            return checkpoint_error(
                "checkpoint_capture_failed",
                "Git did not return a valid checkpoint commit id",
                None,
            );
        };
        let skipped_files_count = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_SKIPPED=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let created_at_unix = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_CREATED_AT=")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);

        ToolResult::ok(json!({
            "project": resolved.resolved_id,
            "turn_id": turn_id,
            "ref_name": ref_name,
            "tree_oid": tree_oid,
            "commit_oid": commit_oid,
            "skipped_files_count": skipped_files_count,
            "max_new_file_size_bytes": max_bytes,
            "created_at_unix": created_at_unix,
        }))
    }

    /// Hub-only internal RPC: restore a workspace to a captured checkpoint via
    /// tree-to-tree diff without wiping `.gitignore`d build caches.
    pub(crate) async fn restore_checkpoint(
        &self,
        project: &str,
        turn_id: &str,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        let turn_id = match validate_checkpoint_ref_segment("turn_id", turn_id) {
            Ok(id) => id,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let resolved = match self.resolve_project_input_for_auth(project, auth).await {
            Ok(resolved) => resolved,
            Err(error) => return checkpoint_error("project_resolution_failed", error, Some(false)),
        };
        let project_key = match project_ref_key(&resolved.resolved_id) {
            Ok(key) => key,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let script = restore_checkpoint_script(&project_key, &turn_id);
        let output = match self
            .run_resolved_project_command_capture(
                &resolved.config,
                script,
                CHECKPOINT_SCRIPT_TIMEOUT_SECS,
                None,
                true,
            )
            .await
        {
            Ok(output) => output,
            Err(error) => return checkpoint_error("checkpoint_restore_failed", error, None),
        };
        if let Some(script_err) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_ERROR=") {
            let state_changed = if script_err == "project_not_git_root" {
                Some(false)
            } else {
                None
            };
            return checkpoint_error(
                script_err,
                format!("checkpoint restore refused: {script_err}"),
                state_changed,
            );
        }
        if output.exit_code != Some(0) || output.stdout_truncated {
            return checkpoint_error(
                "checkpoint_restore_failed",
                format!(
                    "Git could not restore checkpoint (exit_code={:?})",
                    output.exit_code
                ),
                None,
            );
        }
        if parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_NOT_FOUND=") == Some("1") {
            return checkpoint_error(
                "checkpoint_not_found",
                format!("checkpoint for turn_id '{turn_id}' not found"),
                Some(false),
            );
        }
        let Some(ref_name) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_REF=") else {
            return checkpoint_error(
                "checkpoint_restore_failed",
                "Git did not return restored checkpoint ref name",
                None,
            );
        };
        let Some(target_tree) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_TARGET_TREE=")
            .filter(|v| valid_git_object_id(v))
        else {
            return checkpoint_error(
                "checkpoint_restore_failed",
                "Git did not return a valid target tree id",
                None,
            );
        };
        let previous_tree = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_PREVIOUS_TREE=")
            .filter(|v| valid_git_object_id(v));
        let files_restored = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_FILES_RESTORED=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let files_deleted = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_FILES_DELETED=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);

        ToolResult::ok(json!({
            "project": resolved.resolved_id,
            "turn_id": turn_id,
            "ref_name": ref_name,
            "restored": true,
            "target_tree": target_tree,
            "previous_tree": previous_tree,
            "files_restored": files_restored,
            "files_deleted": files_deleted,
        }))
    }

    /// Hub-only internal RPC: prune checkpoint refs older than `keep_newer_than_unix`.
    pub(crate) async fn delete_checkpoints(
        &self,
        project: &str,
        keep_newer_than_unix: i64,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        if keep_newer_than_unix < 0 {
            return checkpoint_error(
                "invalid_arguments",
                "keep_newer_than must be a non-negative Unix timestamp",
                Some(false),
            );
        }
        let resolved = match self.resolve_project_input_for_auth(project, auth).await {
            Ok(resolved) => resolved,
            Err(error) => return checkpoint_error("project_resolution_failed", error, Some(false)),
        };
        let project_key = match project_ref_key(&resolved.resolved_id) {
            Ok(key) => key,
            Err(error) => return checkpoint_error("invalid_arguments", error, Some(false)),
        };
        let script = delete_checkpoints_script(&project_key, keep_newer_than_unix);
        let output = match self
            .run_resolved_project_command_capture(
                &resolved.config,
                script,
                CHECKPOINT_SCRIPT_TIMEOUT_SECS,
                None,
                true,
            )
            .await
        {
            Ok(output) => output,
            Err(error) => return checkpoint_error("checkpoint_delete_failed", error, None),
        };
        if let Some(script_err) = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_ERROR=") {
            return checkpoint_error(
                script_err,
                format!("checkpoint delete refused: {script_err}"),
                Some(false),
            );
        }
        if output.exit_code != Some(0) || output.stdout_truncated {
            return checkpoint_error(
                "checkpoint_delete_failed",
                format!(
                    "Git could not delete checkpoints (exit_code={:?})",
                    output.exit_code
                ),
                None,
            );
        }
        let deleted_count = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_DELETED=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let kept_count = parse_marker(&output.stdout, "ZXCZ_CHECKPOINT_KEPT=")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);

        ToolResult::ok(json!({
            "project": resolved.resolved_id,
            "cutoff_unix": keep_newer_than_unix,
            "deleted_count": deleted_count,
            "kept_count": kept_count,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_ref_segment_validation_rejects_traversal_and_shell_metachars() {
        assert!(validate_checkpoint_ref_segment("turn_id", "turn-01_abc.2").is_ok());
        for bad in [
            "",
            ".hidden",
            "trailing.",
            "foo.lock",
            "a..b",
            "a/b",
            "turn;rm -rf /",
            "turn$(id)",
            "turn with space",
        ] {
            assert!(
                validate_checkpoint_ref_segment("turn_id", bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_keep_newer_than_accepts_unix_int_string_and_rfc3339() {
        assert_eq!(
            parse_keep_newer_than(&json!(1700000000)).unwrap(),
            1700000000
        );
        assert_eq!(
            parse_keep_newer_than(&json!("1700000000")).unwrap(),
            1700000000
        );
        assert_eq!(
            parse_keep_newer_than(&json!("2025-01-01T00:00:00Z")).unwrap(),
            1735689600
        );
        assert!(parse_keep_newer_than(&json!(-5)).is_err());
        assert!(parse_keep_newer_than(&json!("not-a-timestamp")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_scripts_capture_skip_large_restore_preserving_gitignore_and_delete() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(repo)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).to_string()
        };

        git(&["init"]);
        std::fs::write(repo.join(".gitignore"), "node_modules/\ntarget/\n").unwrap();
        std::fs::write(repo.join("src.txt"), "v1\n").unwrap();
        git(&["add", ".gitignore", "src.txt"]);
        git(&[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "initial",
        ]);

        // Seed .gitignored build caches + small untracked + oversized untracked binary.
        std::fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        std::fs::write(repo.join("node_modules/pkg/index.js"), "cached-js").unwrap();
        std::fs::create_dir_all(repo.join("target/debug")).unwrap();
        std::fs::write(repo.join("target/debug/build.o"), "cached-obj").unwrap();
        std::fs::write(repo.join("small.txt"), "small-v1\n").unwrap();
        std::fs::write(repo.join("big.bin"), vec![0u8; 2048]).unwrap();

        let run_sh = |dir: &std::path::Path, script: String| -> String {
            let out = Command::new("sh")
                .current_dir(dir)
                .arg("-c")
                .arg(script)
                .stdin(Stdio::null())
                .output()
                .expect("sh script");
            assert!(
                out.status.success(),
                "script failed (code={:?}):\nstdout={}\nstderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).to_string()
        };

        // Subdirectory inside a parent Git repo must fail closed as project_not_git_root.
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        let sub_out = run_sh(
            &repo.join("sub"),
            capture_checkpoint_script("demo", "turn-sub", 1024),
        );
        assert_eq!(
            parse_marker(&sub_out, "ZXCZ_CHECKPOINT_ERROR="),
            Some("project_not_git_root")
        );
        std::fs::remove_dir(repo.join("sub")).unwrap();

        // 1. Capture checkpoint with max_new_file_size_bytes = 1024.
        let capture_out = run_sh(repo, capture_checkpoint_script("demo", "turn-1", 1024));
        assert_eq!(
            parse_marker(&capture_out, "ZXCZ_CHECKPOINT_REF="),
            Some("refs/zxcz/checkpoints/demo/turn-1")
        );
        assert_eq!(
            parse_marker(&capture_out, "ZXCZ_CHECKPOINT_SKIPPED="),
            Some("1")
        );
        assert!(valid_git_object_id(
            parse_marker(&capture_out, "ZXCZ_CHECKPOINT_TREE=").unwrap()
        ));
        let created_at: i64 = parse_marker(&capture_out, "ZXCZ_CHECKPOINT_CREATED_AT=")
            .unwrap()
            .parse()
            .unwrap();

        // 2. Mutate workspace after capture.
        std::fs::write(repo.join("src.txt"), "v2-broken\n").unwrap();
        std::fs::remove_file(repo.join("small.txt")).unwrap();
        std::fs::write(repo.join("extra.txt"), "should-be-deleted\n").unwrap();
        std::fs::create_dir_all(repo.join("nested")).unwrap();
        std::fs::write(repo.join("nested/tmp.txt"), "remove-me\n").unwrap();

        // 3. Restore checkpoint via tree-to-tree diff.
        let restore_out = run_sh(repo, restore_checkpoint_script("demo", "turn-1"));
        assert_eq!(
            parse_marker(&restore_out, "ZXCZ_CHECKPOINT_FILES_RESTORED="),
            Some("2")
        );
        // Only extra.txt and nested/tmp.txt are deleted; big.bin was skipped at capture and MUST survive!
        assert_eq!(
            parse_marker(&restore_out, "ZXCZ_CHECKPOINT_FILES_DELETED="),
            Some("2")
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("src.txt")).unwrap(),
            "v1\n"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("small.txt")).unwrap(),
            "small-v1\n"
        );
        assert!(
            repo.join("big.bin").exists(),
            "oversized untracked file skipped during capture must NOT be deleted on restore"
        );
        assert!(!repo.join("extra.txt").exists());
        assert!(!repo.join("nested").exists());
        // .gitignored build caches MUST remain intact.
        assert_eq!(
            std::fs::read_to_string(repo.join("node_modules/pkg/index.js")).unwrap(),
            "cached-js"
        );
        assert_eq!(
            std::fs::read_to_string(repo.join("target/debug/build.o")).unwrap(),
            "cached-obj"
        );

        // 4. Delete checkpoints older than created_at + 10.
        let keep_out = run_sh(repo, delete_checkpoints_script("demo", created_at));
        assert_eq!(
            parse_marker(&keep_out, "ZXCZ_CHECKPOINT_DELETED="),
            Some("0")
        );
        assert_eq!(parse_marker(&keep_out, "ZXCZ_CHECKPOINT_KEPT="), Some("1"));

        let delete_out = run_sh(repo, delete_checkpoints_script("demo", created_at + 10));
        assert_eq!(
            parse_marker(&delete_out, "ZXCZ_CHECKPOINT_DELETED="),
            Some("1")
        );
        assert_eq!(
            parse_marker(&delete_out, "ZXCZ_CHECKPOINT_KEPT="),
            Some("0")
        );

        // Restoring after deletion reports not found cleanly.
        let missing_out = run_sh(repo, restore_checkpoint_script("demo", "turn-1"));
        assert_eq!(
            parse_marker(&missing_out, "ZXCZ_CHECKPOINT_NOT_FOUND="),
            Some("1")
        );
    }
}
