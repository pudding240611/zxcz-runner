//! Bounded Git safe-config and workspace-freeze observation helpers.
//!
//! Shared by `read_workspace_changes` and `review_changes` to snapshot
//! repository state under read-only authority without executing configured
//! Git clean/process filters or fsmonitor hooks.

use serde_json::json;

use super::ToolResult;

/// Keep workspace observations under read authority without executing
/// repository-configured hooks, fsmonitor, or clean/process filters by
/// running Git against a private minimal frozen gitdir.
pub(super) const CHANGES_GIT_SAFE_CONFIG_SETUP: &str = r#"changes_frozen_gd=$(mktemp -d "${TMPDIR:-/tmp}/webcodex-freeze-gitdir.XXXXXX")
changes_git_tmp_index=
changes_git_review_status_tmp=
changes_git_cleanup() {
  rm -rf -- "$changes_frozen_gd"
  if [ -n "$changes_git_tmp_index" ]; then rm -f -- "$changes_git_tmp_index"; fi
  if [ -n "$changes_git_review_status_tmp" ]; then rm -f -- "$changes_git_review_status_tmp"; fi
}
trap changes_git_cleanup 0 HUP INT TERM
changes_real_top=$(command git -c core.fsmonitor=false rev-parse --show-toplevel 2>/dev/null)
changes_real_gd=$(command git -c core.fsmonitor=false rev-parse --absolute-git-dir 2>/dev/null)
changes_real_cd=$(command git -c core.fsmonitor=false rev-parse --git-common-dir 2>/dev/null)
case "$changes_real_cd" in /*) ;; *) changes_real_cd=$(cd -- "$changes_real_cd" && pwd -P) ;; esac
changes_real_gd=$(cd -- "$changes_real_gd" && pwd -P)
changes_real_top=$(cd -- "$changes_real_top" && pwd -P)
if [ -L "$changes_real_gd/HEAD" ] || [ ! -f "$changes_real_gd/HEAD" ] || [ -L "$changes_real_cd/objects" ] || [ ! -d "$changes_real_cd/objects" ]; then exit 72; fi
changes_obj_phys=$(cd -- "$changes_real_cd/objects" && pwd -P)
if [ -e "$changes_obj_phys/info/alternates" ] || [ -L "$changes_obj_phys/info/alternates" ]; then exit 72; fi
unset GIT_ALTERNATE_OBJECT_DIRECTORIES
for __oe in "$changes_obj_phys"/*; do
  [ -e "$__oe" ] || [ -L "$__oe" ] || continue
  [ ! -L "$__oe" ] || exit 72
  case "${__oe##*/}" in
    pack|[0-9a-f][0-9a-f])
      [ -d "$__oe" ] || exit 72
      for __of in "$__oe"/*; do
        [ -e "$__of" ] || [ -L "$__of" ] || continue
        [ ! -L "$__of" ] && [ -f "$__of" ] || exit 72
      done ;;
  esac
done
changes_obj_fmt=$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null command git -c core.fsmonitor=false config --no-includes --get extensions.objectformat 2>/dev/null || true)
changes_ref_st=$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null command git -c core.fsmonitor=false config --no-includes --get extensions.refstorage 2>/dev/null || true)
{
  printf '[core]\n'
  if [ "$changes_obj_fmt" = sha1 ] || [ "$changes_obj_fmt" = sha256 ] || [ "$changes_ref_st" = files ] || [ "$changes_ref_st" = reftable ]; then
    printf '\trepositoryformatversion = 1\n[extensions]\n'
    if [ "$changes_obj_fmt" = sha1 ] || [ "$changes_obj_fmt" = sha256 ]; then printf '\tobjectformat = %s\n' "$changes_obj_fmt"; fi
    if [ "$changes_ref_st" = files ] || [ "$changes_ref_st" = reftable ]; then printf '\trefstorage = %s\n' "$changes_ref_st"; fi
  else
    printf '\trepositoryformatversion = 0\n'
  fi
} >"$changes_frozen_gd/config"
for __ck in filemode ignorecase precomposeunicode autocrlf eol symlinks quotepath sparsecheckout sparsecheckoutcone; do
  if __cv=$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null command git -c core.fsmonitor=false config --no-includes --get "core.$__ck" 2>/dev/null); then
    if [ -n "$__cv" ]; then
      command git config --file "$changes_frozen_gd/config" -- "core.$__ck" "$__cv"
    elif [ "$__ck" != eol ] && [ "$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null command git -c core.fsmonitor=false config --no-includes --type=bool --get "core.$__ck" 2>/dev/null || true)" = true ]; then
      command git config --file "$changes_frozen_gd/config" -- "core.$__ck" true
    fi
  fi
done
cp -- "$changes_real_gd/HEAD" "$changes_frozen_gd/HEAD"
for __gdir in refs reftable; do
  if [ -d "$changes_real_cd/$__gdir" ] && [ ! -L "$changes_real_cd/$__gdir" ]; then
    ln -s -- "$(cd -- "$changes_real_cd/$__gdir" && pwd -P)" "$changes_frozen_gd/$__gdir"
  fi
done
for __gf in packed-refs shallow; do
  if [ -f "$changes_real_cd/$__gf" ] && [ ! -L "$changes_real_cd/$__gf" ]; then
    cp -- "$changes_real_cd/$__gf" "$changes_frozen_gd/$__gf"
  fi
done
mkdir -p "$changes_frozen_gd/info"
if [ -f "$changes_real_cd/info/exclude" ] && [ ! -L "$changes_real_cd/info/exclude" ]; then
  cp -- "$changes_real_cd/info/exclude" "$changes_frozen_gd/info/exclude"
fi
if [ -f "$changes_real_gd/info/sparse-checkout" ] && [ ! -L "$changes_real_gd/info/sparse-checkout" ]; then
  cp -- "$changes_real_gd/info/sparse-checkout" "$changes_frozen_gd/info/sparse-checkout"
fi
GIT_DIR="$changes_frozen_gd"; export GIT_DIR
GIT_WORK_TREE="$changes_real_top"; export GIT_WORK_TREE
GIT_OBJECT_DIRECTORY="$changes_obj_phys"; export GIT_OBJECT_DIRECTORY
GIT_INDEX_FILE="$changes_real_gd/index"; export GIT_INDEX_FILE
GIT_CONFIG_NOSYSTEM=1; export GIT_CONFIG_NOSYSTEM
GIT_CONFIG_GLOBAL=/dev/null; export GIT_CONFIG_GLOBAL
GIT_ATTR_NOSYSTEM=1; export GIT_ATTR_NOSYSTEM
changes_git() {
  command git -c core.fsmonitor=false -c core.hooksPath=/dev/null "$@"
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
