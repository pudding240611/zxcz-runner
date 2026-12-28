//! Shared typed contracts and pure helpers for native read-only Runner Git
//! operations (`RunnerProjectOperationKind::GitBlob` and `GitLog`).

use serde::{Deserialize, Serialize};

pub const MAX_GIT_BLOB_BYTES: usize = 512 * 1024;
pub const DEFAULT_GIT_BLOB_RESULT_BYTES: usize = 65_536;
pub const MAX_GIT_BLOB_RESULT_BYTES: usize = 180 * 1024;

pub const DEFAULT_GIT_LOG_LIMIT: usize = 20;
pub const MAX_GIT_LOG_LIMIT: usize = 100;
pub const MAX_GIT_LOG_SKIP: usize = 10_000;
/// Cap individual commit subject bytes in native `read_git_log` so a full
/// `limit = 100` page fits comfortably within the 240 KiB JSON budget without
/// producing short pages for `skip: page * 100` consumers.
pub const MAX_GIT_LOG_SUBJECT_BYTES: usize = 1024;
/// Cap ref decorations per commit in native `read_git_log`.
pub const MAX_GIT_LOG_REFS_PER_COMMIT: usize = 16;
/// Cap individual ref decoration length in native `read_git_log`.
pub const MAX_GIT_LOG_REF_BYTES: usize = 128;
/// Target serialized JSON payload ceiling for a single native `read_git_log`
/// response, kept safely under Runner's 256 KiB stdout retention cap.
pub const MAX_GIT_LOG_RESPONSE_BYTES: usize = 240 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBlobRequest {
    pub project_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_repo: Option<String>,
    pub commit: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_result_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitBlobResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default)]
    pub start_line: usize,
    #[serde(default)]
    pub end_line: usize,
    #[serde(default)]
    pub total_lines: usize,
    #[serde(default)]
    pub byte_length: usize,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLogRequest {
    pub project_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    pub limit: usize,
    pub skip: usize,
    #[serde(default)]
    pub first_parent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLogCommit {
    pub hash: String,
    pub short_hash: String,
    pub parents: Vec<String>,
    pub subject: String,
    pub author_name: String,
    pub author_email: String,
    pub author_date: String,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLogResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    #[serde(default)]
    pub commits: Vec<GitLogCommit>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

pub fn is_git_object_hex(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_git_blob_commit(commit: &str) -> Result<String, &'static str> {
    if commit == "HEAD" {
        return Ok("HEAD".to_string());
    }
    if is_git_object_hex(commit) {
        return Ok(commit.to_ascii_lowercase());
    }
    Err("invalid_commit_id")
}

pub fn validate_git_blob_path(path: &str) -> Result<String, &'static str> {
    if path.is_empty() || path.len() > 512 {
        return Err("invalid_path");
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(char::is_control)
    {
        return Err("invalid_path");
    }
    if path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err("invalid_path");
    }
    if crate::sensitive_paths::is_secret_path(path) {
        return Err("sensitive_path");
    }
    Ok(path.to_string())
}

pub fn normalize_git_blob_max_result_bytes(max_result_bytes: Option<usize>) -> usize {
    max_result_bytes
        .unwrap_or(DEFAULT_GIT_BLOB_RESULT_BYTES)
        .clamp(1, MAX_GIT_BLOB_RESULT_BYTES)
}

pub fn slice_git_blob_text(
    content: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_result_bytes: usize,
) -> Result<(String, usize, usize, usize, bool), &'static str> {
    if start_line == Some(0) || end_line == Some(0) {
        return Err("invalid_line_range");
    }
    if let (Some(start), Some(end)) = (start_line, end_line) {
        if end < start {
            return Err("invalid_line_range");
        }
    }
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let total_lines = lines.len();
    if total_lines == 0 {
        return Ok((String::new(), 0, 0, 0, false));
    }
    let eff_start = start_line.unwrap_or(1);
    if eff_start > total_lines {
        return Ok((String::new(), 0, 0, total_lines, eff_start > 1));
    }
    let eff_end = end_line.unwrap_or(total_lines).min(total_lines);
    let mut text = String::new();
    let mut returned_lines = 0usize;
    let mut byte_truncated = false;
    for line in &lines[(eff_start - 1)..eff_end] {
        if !text.is_empty() && text.len().saturating_add(line.len()) > max_result_bytes {
            byte_truncated = true;
            break;
        }
        if text.is_empty() && line.len() > max_result_bytes {
            let mut cut = max_result_bytes.min(line.len());
            while cut > 0 && !line.is_char_boundary(cut) {
                cut -= 1;
            }
            text.push_str(&line[..cut]);
            returned_lines = 1;
            byte_truncated = true;
            break;
        }
        text.push_str(line);
        returned_lines += 1;
    }
    let actual_start = if returned_lines > 0 { eff_start } else { 0 };
    let actual_end = if returned_lines > 0 {
        eff_start + returned_lines - 1
    } else {
        0
    };
    let truncated = byte_truncated || actual_start > 1 || actual_end < total_lines;
    Ok((text, actual_start, actual_end, total_lines, truncated))
}

pub fn parse_git_log_refs(decorations: &str) -> Vec<String> {
    decorations
        .split(',')
        .flat_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else if let Some((head, branch)) = trimmed.split_once(" -> ") {
                vec![head.trim().to_string(), branch.trim().to_string()]
            } else if let Some(tag) = trimmed.strip_prefix("tag: ") {
                vec![tag.trim().to_string()]
            } else {
                vec![trimmed.to_string()]
            }
        })
        .take(MAX_GIT_LOG_REFS_PER_COMMIT)
        .map(|ref_name| {
            if ref_name.len() <= MAX_GIT_LOG_REF_BYTES {
                ref_name
            } else {
                let mut end = MAX_GIT_LOG_REF_BYTES;
                while end > 0 && !ref_name.is_char_boundary(end) {
                    end -= 1;
                }
                ref_name[..end].to_string()
            }
        })
        .collect()
}
