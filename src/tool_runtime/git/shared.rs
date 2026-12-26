use super::super::git_committed::committed_git_discovery_prefix;
use super::super::helpers::shell_escape_simple;
use super::super::ProjectResolverError;

pub(crate) const SUB_REPO_CONTAINMENT_EXIT: i32 = 72;
pub(crate) const SUB_REPO_NOT_GIT_EXIT: i32 = 73;

#[derive(Debug, Clone)]
pub(crate) struct ValidatedGitTarget {
    pub(crate) resolved_project: String,
    pub(crate) config: crate::projects::ProjectConfig,
    pub(crate) parent_project_path: Option<String>,
    pub(crate) sub_repo: Option<String>,
    pub(crate) is_git_repo: bool,
    pub(crate) preflight_exit_code: Option<i32>,
}

impl ValidatedGitTarget {
    pub(crate) fn containment_prelude(&self, require_git_repo: bool) -> Option<String> {
        Some(sub_repo_containment_prelude(
            self.parent_project_path.as_deref()?,
            self.sub_repo.as_deref()?,
            require_git_repo,
        ))
    }

    pub(crate) fn wrap_git_command(&self, command: String, require_git_repo: bool) -> String {
        inject_sub_repo_prelude(
            command,
            self.containment_prelude(require_git_repo).as_deref(),
        )
    }

    pub(crate) fn containment_error(&self, exit_code: Option<i32>) -> Option<&'static str> {
        self.sub_repo.as_ref()?;
        match exit_code {
            Some(SUB_REPO_CONTAINMENT_EXIT) => Some("invalid_sub_repo"),
            Some(SUB_REPO_NOT_GIT_EXIT) => Some("not_a_git_repository"),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum GitTargetError {
    InvalidSubRepo(String),
    CapabilityUnavailable(&'static str),
    Project(ProjectResolverError),
    Runtime(String),
}

impl GitTargetError {
    pub(crate) fn into_tool_result(self) -> super::super::tool_result::ToolResult {
        match self {
            Self::InvalidSubRepo(msg) | Self::Runtime(msg) => {
                super::super::tool_result::ToolResult::err(msg)
            }
            Self::CapabilityUnavailable(msg) => super::super::tool_result::ToolResult::err(msg),
            Self::Project(err) => err.into_tool_result(),
        }
    }

    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidSubRepo(_) => "invalid_sub_repo",
            Self::CapabilityUnavailable(_) => "capability_unavailable",
            Self::Project(_) => "project_unavailable",
            Self::Runtime(_) => "sub_repo_unavailable",
        }
    }
}

/// POSIX shell containment prelude for validated `sub_repo` targets.
pub(crate) fn sub_repo_containment_prelude(
    parent_project_path: &str,
    sub_repo: &str,
    require_git_repo: bool,
) -> String {
    let parent_q = shell_escape_simple(parent_project_path);
    let segment_checks: String = sub_repo
        .split('/')
        .map(|seg| {
            format!(
                "wc_cur=\"$wc_cur/\"{}; [ ! -L \"$wc_cur\" ] && [ -d \"$wc_cur\" ] || exit {SUB_REPO_CONTAINMENT_EXIT}; ",
                shell_escape_simple(seg)
            )
        })
        .collect();
    let git_checks = if require_git_repo {
        format!(
            "wc_top=$(git -c core.fsmonitor=false rev-parse --show-toplevel 2>/dev/null || true); \
             [ -n \"$wc_top\" ] || exit {SUB_REPO_NOT_GIT_EXIT}; \
             wc_top_phys=$(cd -- \"$wc_top\" 2>/dev/null && pwd -P) || exit {e}; \
             [ \"$wc_top_phys\" = \"$wc_sub_phys\" ] || exit {e}; \
             wc_gd=$(git -c core.fsmonitor=false rev-parse --absolute-git-dir 2>/dev/null || true); \
             wc_cd=$(git -c core.fsmonitor=false rev-parse --git-common-dir 2>/dev/null || true); \
             [ -n \"$wc_gd\" ] && [ -n \"$wc_cd\" ] || exit {e}; \
             case \"$wc_cd\" in /*) ;; *) wc_cd=$(cd -- \"$wc_cd\" 2>/dev/null && pwd -P) || exit {e} ;; esac; \
             wc_gd_phys=$(cd -- \"$wc_gd\" 2>/dev/null && pwd -P) || exit {e}; \
             wc_cd_phys=$(cd -- \"$wc_cd\" 2>/dev/null && pwd -P) || exit {e}; \
             case \"$wc_gd_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; \
             case \"$wc_cd_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; \
             [ ! -L \"$wc_gd_phys/HEAD\" ] && [ ! -L \"$wc_gd_phys/commondir\" ] && [ ! -L \"$wc_cd_phys/objects\" ] && [ -d \"$wc_cd_phys/objects\" ] || exit {e}; \
             wc_obj_phys=$(cd -- \"$wc_cd_phys/objects\" 2>/dev/null && pwd -P) || exit {e}; \
             case \"$wc_obj_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; \
             [ ! -e \"$wc_obj_phys/info/alternates\" ] && [ ! -L \"$wc_obj_phys/info/alternates\" ] || exit {e}; \
             unset GIT_ALTERNATE_OBJECT_DIRECTORIES; \
             for __oe in \"$wc_obj_phys\"/*; do \
               [ -e \"$__oe\" ] || [ -L \"$__oe\" ] || continue; \
               [ ! -L \"$__oe\" ] || exit {e}; \
               case \"${{__oe##*/}}\" in \
                 pack|[0-9a-f][0-9a-f]) \
                   [ -d \"$__oe\" ] || exit {e}; \
                   for __of in \"$__oe\"/*; do \
                     [ -e \"$__of\" ] || [ -L \"$__of\" ] || continue; \
                     [ ! -L \"$__of\" ] && [ -f \"$__of\" ] || exit {e}; \
                   done ;; \
               esac; \
             done; \
             cd -- \"$wc_sub_phys\" || exit {e}; \
             GIT_DIR=\"$wc_gd_phys\"; GIT_WORK_TREE=\"$wc_sub_phys\"; GIT_OBJECT_DIRECTORY=\"$wc_obj_phys\"; \
             GIT_CONFIG_NOSYSTEM=1; GIT_CONFIG_GLOBAL=/dev/null; \
             export GIT_DIR GIT_WORK_TREE GIT_OBJECT_DIRECTORY GIT_CONFIG_NOSYSTEM GIT_CONFIG_GLOBAL; ",
            e = SUB_REPO_CONTAINMENT_EXIT,
        )
    } else {
        String::new()
    };
    format!(
        "wc_proj_phys=$(cd -- {parent_q} 2>/dev/null && pwd -P) || exit {e}; \
         case \"$wc_proj_phys\" in /) wc_proj_prefix=/ ;; *) wc_proj_prefix=\"$wc_proj_phys/\" ;; esac; \
         wc_cur=\"$wc_proj_phys\"; {segment_checks}\
         wc_sub_phys=$(cd -- \"$wc_cur\" 2>/dev/null && pwd -P) || exit {e}; \
         case \"$wc_sub_phys/\" in \"$wc_proj_prefix\"*) ;; *) exit {e} ;; esac; \
         wc_cwd_phys=$(pwd -P) || exit {e}; \
         [ \"$wc_cwd_phys\" = \"$wc_sub_phys\" ] || exit {e}; \
         GIT_CEILING_DIRECTORIES=$(dirname \"$wc_sub_phys\"); export GIT_CEILING_DIRECTORIES; {git_checks}",
        e = SUB_REPO_CONTAINMENT_EXIT,
    )
}

pub(crate) fn inject_sub_repo_prelude(command: String, prelude: Option<&str>) -> String {
    let Some(prelude) = prelude else {
        return command;
    };
    let discovery = committed_git_discovery_prefix();
    match command.strip_prefix(discovery) {
        Some(rest) => format!("{discovery}{prelude}{rest}"),
        None => format!("{prelude}{command}"),
    }
}

pub(super) fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn is_git_object_hex(value: &str) -> bool {
    is_lower_hex(value, 40) || is_lower_hex(value, 64)
}

pub(super) fn parse_status_result_field<'a>(result: &'a str, key: &str) -> Option<&'a str> {
    result.lines().find_map(|line| {
        let (field, value) = line.split_once('=')?;
        (field == key).then_some(value.trim())
    })
}

pub(super) fn parse_optional_usize(result: &str, key: &str) -> Option<usize> {
    parse_status_result_field(result, key).and_then(|v| v.parse::<usize>().ok())
}

pub(super) fn parse_optional_bool(result: &str, key: &str) -> Option<bool> {
    parse_status_result_field(result, key).and_then(|v| match v {
        "0" | "false" => Some(false),
        "1" | "true" => Some(true),
        _ => None,
    })
}

fn parse_fixed_decimal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub(super) fn strip_wire_lf(value: &str) -> Option<String> {
    if value.is_empty() {
        Some(String::new())
    } else {
        value.strip_suffix('\n').map(ToOwned::to_owned)
    }
}

/// Consume one length-framed Git block from the end, without interpreting its metadata.
/// The caller owns the expected frame order and validates each operation's budgets.
pub(super) fn take_wire_block<'a>(
    remaining: &mut &'a str,
    magic: &[u8; 6],
    kind: u8,
) -> Option<(&'a str, &'a str)> {
    let bytes = remaining.as_bytes();
    let trailer_start = bytes.len().checked_sub(30)?;
    let trailer = bytes.get(trailer_start..)?;
    if trailer.get(..6)? != magic
        || trailer.get(6).copied()? != kind
        || trailer.get(7).copied()? != b':'
        || trailer.get(18).copied()? != b':'
        || trailer.get(29).copied()? != b'\n'
    {
        return None;
    }
    let data_wire_bytes = parse_fixed_decimal(trailer.get(8..18)?)?;
    let meta_wire_bytes = parse_fixed_decimal(trailer.get(19..29)?)?;
    let meta_start = trailer_start.checked_sub(meta_wire_bytes)?;
    let data_start = meta_start.checked_sub(data_wire_bytes)?;
    let data = std::str::from_utf8(bytes.get(data_start..meta_start)?).ok()?;
    let meta = std::str::from_utf8(bytes.get(meta_start..trailer_start)?).ok()?;
    *remaining = remaining.get(..data_start)?;
    Some((data, meta))
}
