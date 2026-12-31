//! Pure parsing shared by Server startup and read-only configuration projections,
//! plus canonical child-process sensitive environment sanitization.
//! Parsing deliberately preserves the established runtime grammar and does not
//! load files, expand variables, or modify process environment.

use std::ffi::OsString;
use std::process::Command;

/// Desktop injects provider credentials under these private source names. Only
/// explicit MCP env_from_env mappings may inherit them, not ordinary child processes.
pub const DESKTOP_MCP_ENV_PREFIX: &str = "ZXCZ_DESKTOP_MCP_";
/// Legacy prefix retained defensively for child-process environment scrubbing.
pub use crate::legacy_compat::LEGACY_DESKTOP_MCP_ENV_PREFIX;

/// Retired control-plane tunnel environment variables that must never be
/// loaded or forwarded into Server, Runner, Git, or project child processes.
pub const RETIRED_TUNNEL_ENV_KEYS: [&str; 2] = ["CONTROL_PLANE_TUNNEL_ID", "CONTROL_PLANE_API_KEY"];

/// Sensitive environment keys that must never reach project or Git child processes.
/// Retains both `ZXCZ_*` and legacy credential keys defensively.
pub const SENSITIVE_CHILD_ENV_KEYS: [&str; 12] = [
    "ZXCZ_TOKEN",
    "ZXCZ_PAT",
    "ZXCZ_AGENT_TOKEN",
    "ZXCZ_USER_TOKEN",
    "ZXCZ_ACCOUNT_CREDENTIAL",
    crate::legacy_compat::LEGACY_ENV_TOKEN,
    crate::legacy_compat::LEGACY_ENV_PAT,
    crate::legacy_compat::LEGACY_ENV_AGENT_TOKEN,
    crate::legacy_compat::LEGACY_ENV_USER_TOKEN,
    crate::legacy_compat::LEGACY_ENV_ACCOUNT_CREDENTIAL,
    "AUTHORIZATION",
    "CONTROL_PLANE_API_KEY",
];

fn scrub_sensitive_child_command_env_with_keys(
    cmd: &mut Command,
    ambient_keys: impl IntoIterator<Item = OsString>,
) {
    for key in SENSITIVE_CHILD_ENV_KEYS {
        cmd.env_remove(key);
    }
    for key in RETIRED_TUNNEL_ENV_KEYS {
        cmd.env_remove(key);
    }
    for key in ambient_keys {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with(DESKTOP_MCP_ENV_PREFIX)
            || upper.starts_with(LEGACY_DESKTOP_MCP_ENV_PREFIX)
        {
            cmd.env_remove(key);
        }
    }
}

/// Strip canonical sensitive credentials, retired tunnel credentials, and any
/// ambient desktop MCP credential entries from a `std::process::Command`.
pub fn scrub_sensitive_child_command_env(cmd: &mut Command) {
    scrub_sensitive_child_command_env_with_keys(cmd, std::env::vars_os().map(|(key, _)| key));
}

pub fn parse_env_file_line(line: &str) -> Option<Result<(String, String), String>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line.strip_prefix("export ").unwrap_or(line).trim();
    let Some((key, value)) = line.split_once('=') else {
        return Some(Err("missing '='".to_string()));
    };
    let key = key.trim();
    if key.is_empty()
        || !key
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
    {
        return Some(Err(format!("invalid env key '{}'", key)));
    }
    let value = value.trim();
    let value = if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    };
    Some(Ok((key.to_string(), value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_runtime_grammar_without_expansion_or_comment_reinterpretation() {
        assert_eq!(
            parse_env_file_line("export ZXCZ_DATA='relative data'"),
            Some(Ok(("ZXCZ_DATA".into(), "relative data".into())))
        );
        assert_eq!(
            parse_env_file_line("ZXCZ_DATA=$HOME/data # literal"),
            Some(Ok(("ZXCZ_DATA".into(), "$HOME/data # literal".into())))
        );
        assert!(parse_env_file_line("lowercase=value").unwrap().is_err());
        assert_eq!(parse_env_file_line("# comment"), None);
        assert_eq!(
            parse_env_file_line("ZXCZ_DATA='"),
            Some(Ok(("ZXCZ_DATA".into(), "'".into())))
        );
    }

    #[test]
    fn scrub_sensitive_child_command_env_removes_all_sensitive_and_desktop_mcp_keys() {
        let mut cmd = Command::new("git");
        scrub_sensitive_child_command_env_with_keys(
            &mut cmd,
            [
                OsString::from("PATH"),
                OsString::from("Zxcz_Desktop_Mcp_Token_0"),
                OsString::from("ZXCZ_DESKTOP_MCP_API_KEY"),
                OsString::from("WebCodex_Desktop_Mcp_Token_0"),
                OsString::from("WEBCODEX_DESKTOP_MCP_API_KEY"),
            ],
        );
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .map(|(key, value)| (key.to_string_lossy().into_owned(), value.is_some()))
            .collect();
        for key in SENSITIVE_CHILD_ENV_KEYS {
            assert_eq!(envs.get(key), Some(&false), "expected {key} removed");
        }
        for key in RETIRED_TUNNEL_ENV_KEYS {
            assert_eq!(envs.get(key), Some(&false), "expected {key} removed");
        }
        assert_eq!(envs.get("Zxcz_Desktop_Mcp_Token_0"), Some(&false));
        assert_eq!(envs.get("ZXCZ_DESKTOP_MCP_API_KEY"), Some(&false));
        assert_eq!(envs.get("WebCodex_Desktop_Mcp_Token_0"), Some(&false));
        assert_eq!(envs.get("WEBCODEX_DESKTOP_MCP_API_KEY"), Some(&false));
        assert!(!envs.contains_key("PATH"));
    }
}
