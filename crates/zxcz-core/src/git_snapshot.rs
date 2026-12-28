//! Shared typed contracts for single-RTT read-only Git snapshots and bounded
//! immediate-child multi-repository discovery.

use serde::{Deserialize, Serialize};

pub const MAX_SUB_REPOS: usize = 32;
pub const MAX_SUB_REPO_PATH_BYTES: usize = 256;
pub const DEFAULT_GIT_SNAPSHOT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
pub const MIN_GIT_SNAPSHOT_MAX_OUTPUT_BYTES: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitStatusCounts {
    pub total: usize,
    pub staged: usize,
    pub unstaged: usize,
    pub untracked: usize,
    pub conflicted: usize,
    pub modified: usize,
    pub added: usize,
    pub deleted: usize,
    pub renamed: usize,
    pub copied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubRepoStatus {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    pub ahead: u64,
    pub behind: u64,
    pub clean: bool,
    pub dirty_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshotRequest {
    pub project_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSnapshotResponse {
    pub is_git_repo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_repo: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    pub ahead: u64,
    pub behind: u64,
    pub clean: bool,
    pub counts: GitStatusCounts,
    pub truncated: bool,
    pub total_bytes: u64,
    pub returned_bytes: u64,
    #[serde(default)]
    pub sub_repos: Vec<SubRepoStatus>,
    #[serde(default)]
    pub sub_repos_truncated: bool,
}

/// Validate a caller-supplied relative sub-repository path. Rejects absolute
/// paths, drive prefixes, backslashes, `..`, `.`, `.git` segments, control
/// characters, and oversized paths before any filesystem traversal.
pub fn validate_sub_repo_relative_path(raw: &str) -> Result<String, &'static str> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("invalid_sub_repo: sub_repo must be a safe POSIX relative path");
    }
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > MAX_SUB_REPO_PATH_BYTES {
        return Err("invalid_sub_repo: sub_repo must be a non-empty bounded relative path");
    }
    if trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err("invalid_sub_repo: sub_repo must be a safe POSIX relative path");
    }
    let mut normalized = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment == ".git" {
            return Err("invalid_sub_repo: sub_repo contains forbidden path segment");
        }
        normalized.push(segment);
    }
    if normalized.is_empty() || normalized.len() > 8 {
        return Err("invalid_sub_repo: sub_repo depth is out of bounds");
    }
    Ok(normalized.join("/"))
}

/// Parse a `git status --porcelain=v1 -b` branch header (`## ...`).
/// Returns `(branch, upstream, ahead, behind)`.
pub fn parse_porcelain_v1_branch_header(
    header_line: &str,
) -> (Option<String>, Option<String>, u64, u64) {
    let rest = header_line
        .strip_prefix("## ")
        .unwrap_or(header_line)
        .trim();
    if rest.is_empty() {
        return (None, None, 0, 0);
    }
    if let Some(unborn) = rest
        .strip_prefix("No commits yet on ")
        .or_else(|| rest.strip_prefix("Initial commit on "))
    {
        let branch = unborn.trim();
        return ((!branch.is_empty()).then(|| branch.to_string()), None, 0, 0);
    }
    if rest.starts_with("HEAD (no branch)") {
        return (None, None, 0, 0);
    }
    let (branch_part, bracket_part) = match rest.rfind(" [") {
        Some(idx) if rest.ends_with(']') => (&rest[..idx], Some(&rest[idx + 2..rest.len() - 1])),
        _ => (rest, None),
    };
    let (branch, upstream) = match branch_part.split_once("...") {
        Some((b, u)) => (
            (!b.trim().is_empty()).then(|| b.trim().to_string()),
            (!u.trim().is_empty()).then(|| u.trim().to_string()),
        ),
        None => (
            (!branch_part.trim().is_empty()).then(|| branch_part.trim().to_string()),
            None,
        ),
    };
    let mut ahead = 0_u64;
    let mut behind = 0_u64;
    if let Some(bracket) = bracket_part {
        for part in bracket.split(',') {
            let part = part.trim();
            if let Some(n) = part.strip_prefix("ahead ") {
                if let Ok(parsed) = n.trim().parse::<u64>() {
                    ahead = parsed;
                }
            } else if let Some(n) = part.strip_prefix("behind ") {
                if let Ok(parsed) = n.trim().parse::<u64>() {
                    behind = parsed;
                }
            }
        }
    }
    (branch, upstream, ahead, behind)
}

/// Split `git status --porcelain=v1 -b` output into `(header_line, pure_porcelain_body)`
/// so `stdout` stays 100% compatible with `git status --porcelain` consumers.
pub fn split_porcelain_v1_branch_output(raw: &str) -> (Option<&str>, String) {
    let mut header = None;
    let mut body = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        if header.is_none() && line.starts_with("## ") {
            header = Some(line.trim_end_matches(&['\r', '\n'][..]));
        } else {
            body.push_str(line);
        }
    }
    (header, body)
}

/// Classify porcelain v1 file status lines using the exact same counting
/// semantics as `read_workspace_changes`.
pub fn count_porcelain_v1_lines(porcelain_body: &str) -> GitStatusCounts {
    let mut counts = GitStatusCounts::default();
    for line in porcelain_body.lines() {
        if line.len() < 2 || line.starts_with("## ") {
            continue;
        }
        let bytes = line.as_bytes();
        let x = bytes[0] as char;
        let y = bytes[1] as char;
        counts.total += 1;
        let label = match (x, y) {
            ('?', '?') => {
                counts.untracked += 1;
                "untracked"
            }
            ('U', 'U')
            | ('A', 'A')
            | ('D', 'D')
            | ('A', 'U')
            | ('U', 'A')
            | ('D', 'U')
            | ('U', 'D') => {
                counts.conflicted += 1;
                "conflicted"
            }
            _ if x == 'R' || y == 'R' => {
                counts.renamed += 1;
                "renamed"
            }
            _ if x == 'C' || y == 'C' => {
                counts.copied += 1;
                "copied"
            }
            _ if x == 'D' || y == 'D' => {
                counts.deleted += 1;
                "deleted"
            }
            _ if x == 'A' || y == 'A' => {
                counts.added += 1;
                "added"
            }
            _ => {
                counts.modified += 1;
                "modified"
            }
        };
        if label != "untracked" && label != "conflicted" {
            if x != ' ' && x != '?' {
                counts.staged += 1;
            }
            if y != ' ' && y != '?' {
                counts.unstaged += 1;
            }
        }
    }
    counts
}

/// UTF-8 safe prefix truncation returning `(slice, truncated, total_bytes, returned_bytes)`.
pub fn truncate_utf8_prefix(text: &str, max_bytes: usize) -> (String, bool, u64, u64) {
    let total_bytes = text.len() as u64;
    if text.len() <= max_bytes {
        return (text.to_string(), false, total_bytes, total_bytes);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = text[..end].to_string();
    let returned = truncated.len() as u64;
    (truncated, true, total_bytes, returned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_repo_validation_rejects_traversal_and_special_paths() {
        assert_eq!(
            validate_sub_repo_relative_path("frontend").unwrap(),
            "frontend"
        );
        assert_eq!(
            validate_sub_repo_relative_path("packages/web/").unwrap(),
            "packages/web"
        );
        for bad in [
            "",
            "/",
            "/etc",
            "../escape",
            "a/../b",
            ".",
            ".git",
            "a/.git",
            "a\\b",
            "C:foo",
            "bad\nname",
            "\tfrontend",
            "frontend\n",
            "\rpackages/web",
        ] {
            assert!(validate_sub_repo_relative_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn branch_header_and_porcelain_counts_preserve_exact_semantics() {
        assert_eq!(
            parse_porcelain_v1_branch_header("## main...origin/main [ahead 3, behind 2]"),
            (Some("main".into()), Some("origin/main".into()), 3, 2)
        );
        assert_eq!(
            parse_porcelain_v1_branch_header("## No commits yet on main"),
            (Some("main".into()), None, 0, 0)
        );
        assert_eq!(
            parse_porcelain_v1_branch_header("## HEAD (no branch)"),
            (None, None, 0, 0)
        );
        let raw = "## main...origin/main [ahead 1]\nM  staged.rs\n M unstaged.rs\n?? new.txt\nUU conflict.rs\n";
        let (hdr, body) = split_porcelain_v1_branch_output(raw);
        assert_eq!(hdr, Some("## main...origin/main [ahead 1]"));
        assert!(!body.contains("## "));
        let counts = count_porcelain_v1_lines(&body);
        assert_eq!(counts.total, 4);
        assert_eq!(counts.staged, 1);
        assert_eq!(counts.unstaged, 1);
        assert_eq!(counts.untracked, 1);
        assert_eq!(counts.conflicted, 1);
        assert_eq!(counts.modified, 2);
    }
}
