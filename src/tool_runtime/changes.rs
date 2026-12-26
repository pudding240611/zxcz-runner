//! Bounded Git safe-config and workspace-freeze observation helpers.
//!
//! Shared by `read_workspace_changes` and `review_changes` to snapshot
//! repository state under read-only authority without executing configured
//! Git clean/process filters or fsmonitor hooks.

use serde_json::json;

use super::ToolResult;

/// Keep workspace observations under read authority even when repository
/// configuration defines executable clean/process filters or an fsmonitor hook.
/// The command-scope overlay preserves ordinary Git config (autocrlf, sparse
/// checkout, ignores, etc.) while replacing only execution-bearing filters with
/// identity/no-op behavior for this observation.
pub(super) const CHANGES_GIT_SAFE_CONFIG_SETUP: &str = r#"changes_git_overlay=$(mktemp "${TMPDIR:-/tmp}/webcodex-changes-config.XXXXXX")
changes_git_filter_keys=$(mktemp "${TMPDIR:-/tmp}/webcodex-changes-filter-keys.XXXXXX")
changes_git_tmp_index=
changes_git_review_status_tmp=
changes_git_untracked_tmp=
changes_git_cleanup() {
  rm -f -- "$changes_git_overlay" "$changes_git_filter_keys"
  if [ -n "$changes_git_tmp_index" ]; then rm -f -- "$changes_git_tmp_index"; fi
  if [ -n "$changes_git_review_status_tmp" ]; then rm -f -- "$changes_git_review_status_tmp"; fi
  if [ -n "$changes_git_untracked_tmp" ]; then rm -f -- "$changes_git_untracked_tmp"; fi
}
trap changes_git_cleanup 0 HUP INT TERM
: >"$changes_git_overlay"
set +e
git config --null --name-only --get-regexp '^filter\.' >"$changes_git_filter_keys"
changes_git_filter_status=$?
set -e
if [ "$changes_git_filter_status" -ne 0 ] && [ "$changes_git_filter_status" -ne 1 ]; then
  exit 71
fi
if [ -s "$changes_git_filter_keys" ]; then
  CHANGES_GIT_OVERLAY="$changes_git_overlay" xargs -0 -n 1 sh -c '
    key=$1
    case "$key" in
      *.clean) value=cat ;;
      *.process) value= ;;
      *.required) value=false ;;
      *) exit 0 ;;
    esac
    git config --file "$CHANGES_GIT_OVERLAY" -- "$key" "$value"
  ' sh <"$changes_git_filter_keys"
fi
changes_git() {
  git -c include.path="$changes_git_overlay" -c core.fsmonitor=false "$@"
}
"#;

/// Build a bounded workspace observation for direct and compound reviews.
pub(in crate::tool_runtime) fn workspace_freeze_command(capture_review_status: bool) -> String {
    format!(
        r#"set -eu
LC_ALL=C; export LC_ALL
GIT_TERMINAL_PROMPT=0; export GIT_TERMINAL_PROMPT
umask 077
{safe_config_setup}
changes_git_tmp_index=$(mktemp "${{TMPDIR:-/tmp}}/webcodex-changes-index.XXXXXX")
rm -f "$changes_git_tmp_index"
head=""
if changes_git rev-parse --verify HEAD >/dev/null 2>&1; then
  head=$(changes_git rev-parse --verify HEAD)
fi
tree=$(
  set -e
  GIT_INDEX_FILE="$changes_git_tmp_index"; export GIT_INDEX_FILE
  if [ -n "$head" ]; then
    changes_git read-tree "$head"
  else
    changes_git read-tree --empty
  fi
  changes_git add -A -- .
  changes_git write-tree
)
printf 'WEBCODEX_WORKSPACE_HEAD=%s\nWEBCODEX_WORKSPACE_TREE=%s\n' "$head" "$tree"
{review_status}
"#,
        safe_config_setup = CHANGES_GIT_SAFE_CONFIG_SETUP,
        review_status = if capture_review_status {
            r#"changes_git_review_status_tmp=$(mktemp "${TMPDIR:-/tmp}/webcodex-review-status.XXXXXX")
changes_git --no-optional-locks status --porcelain=v2 --branch --untracked-files=all --ignore-submodules=none >"$changes_git_review_status_tmp"
status_fingerprint=$(changes_git hash-object --no-filters -- "$changes_git_review_status_tmp")
printf 'WEBCODEX_WORKSPACE_STATUS=%s\n' "$status_fingerprint""#
        } else {
            ""
        },
    )
}

pub(in crate::tool_runtime) fn parse_workspace_freeze(
    stdout: &str,
    capture_review_status: bool,
) -> Result<(Option<String>, String, Option<String>), ToolResult> {
    let mut head = None;
    let mut tree = None;
    let mut status_fingerprint = None;
    for line in stdout.lines() {
        if let Some(value) = line.strip_prefix("WEBCODEX_WORKSPACE_HEAD=") {
            if !value.is_empty() {
                if !valid_git_object_id(value) {
                    return Err(changes_runtime_error(
                        "changes_snapshot_failed",
                        "Git returned an invalid workspace HEAD id",
                    ));
                }
                head = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("WEBCODEX_WORKSPACE_TREE=") {
            tree = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("WEBCODEX_WORKSPACE_STATUS=") {
            if !valid_git_object_id(value) {
                return Err(changes_runtime_error(
                    "changes_snapshot_failed",
                    "Git returned an invalid review status fingerprint",
                ));
            }
            status_fingerprint = Some(value.to_string());
        }
    }
    let Some(tree) = tree else {
        return Err(changes_runtime_error(
            "changes_snapshot_failed",
            "Git did not return a frozen workspace tree id",
        ));
    };
    if !valid_git_object_id(&tree) {
        return Err(changes_runtime_error(
            "changes_snapshot_failed",
            "Git returned an invalid frozen workspace tree id",
        ));
    }
    if capture_review_status && status_fingerprint.is_none() {
        return Err(changes_runtime_error(
            "changes_snapshot_failed",
            "Git did not return workspace review status",
        ));
    }
    Ok((head, tree, status_fingerprint))
}

fn changes_runtime_error(error_kind: &str, message: impl Into<String>) -> ToolResult {
    let message = message.into();
    ToolResult::err_with_output(
        message.clone(),
        json!({
            "error_kind": error_kind,
            "message": message,
        }),
    )
}

fn valid_git_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl super::ToolRuntime {
    #[cfg(test)]
    pub(crate) async fn freeze_workspace_git_state(
        &self,
        project: &str,
        capture_review_status: bool,
    ) -> Result<(Option<String>, String, Option<String>), ToolResult> {
        let output = self
            .run_project_internal_posix_script_capture(
                project,
                workspace_freeze_command(capture_review_status),
                60,
                None,
            )
            .await
            .map_err(|error| changes_runtime_error("changes_snapshot_failed", error))?;
        if output.exit_code != Some(0) || output.stdout_truncated {
            return Err(changes_runtime_error(
                "changes_snapshot_failed",
                "Git could not freeze the workspace tree",
            ));
        }
        parse_workspace_freeze(&output.stdout, capture_review_status)
    }
}
