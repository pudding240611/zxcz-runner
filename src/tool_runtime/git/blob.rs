//! Bounded read-only Git committed file inspection (`read_git_blob`).
//!
//! Enforces project-relative path validation, canonical sensitive-path denial,
//! commit SHA validation (`HEAD` or 40/64-hex), Git tree-mode regular-file
//! checks (rejecting symlinks `120000`, directories, and submodules), 512 KiB
//! size cap, ASCII transport framing (`base64` with POSIX `od` hex fallback)
//! so Runner stdout conversion cannot silently corrupt invalid UTF-8 bytes,
//! unconditional NUL/UTF-8 rejection (no dependency on `iconv`), and bounded
//! line/byte slicing without modifying the worktree.

use base64::Engine;
use serde_json::json;

use super::super::git_committed::committed_git_discovery_prefix;
use super::super::helpers::shell_escape_simple;
use super::super::tool_result::ToolResult;
use super::super::ToolRuntime;

pub(crate) const MAX_GIT_BLOB_BYTES: usize = 512 * 1024;
pub(crate) const DEFAULT_GIT_BLOB_RESULT_BYTES: usize = 65_536;
/// Fits base64-encoded payloads (4/3 expansion + framing) strictly below Runner's
/// 256 KiB `DEFAULT_MAX_OUTPUT_BYTES` and Server's 256 KiB retention limit.
pub(crate) const MAX_GIT_BLOB_RESULT_BYTES: usize = 180 * 1024;
const GIT_BLOB_TRANSPORT_SAFE_BYTES: usize = 180 * 1024;
/// Fallback cap when `base64` is absent and POSIX `od -An -tx1` hex framing (2x) is used.
const GIT_BLOB_HEX_TRANSPORT_SAFE_BYTES: usize = 80 * 1024;
const GIT_BLOB_START_MARKER: &str = "@@WEBCODEX_GIT_BLOB_START@@";
const GIT_BLOB_END_MARKER: &str = "@@WEBCODEX_GIT_BLOB_END@@";

/// Mandatory POSIX `od -v -An -tu1 | awk` validator enforcing RFC 3629 UTF-8 and
/// rejecting NUL bytes (exit 2 = binary NUL, exit 3 = invalid UTF-8, exit 4 = non-numeric token)
/// with zero dependency on `iconv`.
const POSIX_UTF8_AND_NUL_VALIDATOR_AWK: &str = concat!(
    "BEGIN { rem = 0; min = 0; max = 0; } ",
    "{ for (i = 1; i <= NF; i++) { ",
    "if ($i !~ /^[0-9]+$/) exit 4; ",
    "b = $i + 0; ",
    "if (b == 0) exit 2; ",
    "if (rem > 0) { ",
    "if (b < min || b > max) exit 3; ",
    "rem--; min = 128; max = 191; ",
    "} else if (b < 128) { ",
    "} else if (b >= 194 && b <= 223) { rem = 1; min = 128; max = 191; ",
    "} else if (b == 224) { rem = 2; min = 160; max = 191; ",
    "} else if ((b >= 225 && b <= 236) || b == 238 || b == 239) { rem = 2; min = 128; max = 191; ",
    "} else if (b == 237) { rem = 2; min = 128; max = 159; ",
    "} else if (b == 240) { rem = 3; min = 144; max = 191; ",
    "} else if (b >= 241 && b <= 243) { rem = 3; min = 128; max = 191; ",
    "} else if (b == 244) { rem = 3; min = 128; max = 143; ",
    "} else { exit 3; } ",
    "} } ",
    "END { if (rem != 0) exit 3; }",
);

pub(crate) fn validate_git_blob_commit(commit: &str) -> Result<String, &'static str> {
    if commit == "HEAD" {
        return Ok("HEAD".to_string());
    }
    if (commit.len() == 40 || commit.len() == 64)
        && commit.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return Ok(commit.to_ascii_lowercase());
    }
    Err("invalid_commit_id")
}

pub(crate) fn validate_git_blob_path(path: &str) -> Result<String, &'static str> {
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

pub(crate) fn normalize_git_blob_max_result_bytes(max_result_bytes: Option<usize>) -> usize {
    max_result_bytes
        .unwrap_or(DEFAULT_GIT_BLOB_RESULT_BYTES)
        .clamp(1, MAX_GIT_BLOB_RESULT_BYTES)
}

pub(crate) fn slice_git_blob_text(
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

pub(crate) fn git_blob_read_command(
    commit: &str,
    path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_result_bytes: usize,
) -> String {
    let commit_q = shell_escape_simple(commit);
    let path_q = shell_escape_simple(path);
    let eff_start = start_line.unwrap_or(1);
    let eff_end = end_line.unwrap_or(0);
    let transport_budget = max_result_bytes.min(GIT_BLOB_TRANSPORT_SAFE_BYTES);
    format!(
        concat!(
            "{prefix}",
            "if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then printf 'status=not_git\\n'; exit 0; fi; ",
            "resolved=$(git rev-parse --verify {commit_q}'^{{commit}}' 2>/dev/null) || {{ printf 'status=commit_not_found\\n'; exit 0; }}; ",
            "prefix_dir=$(git -c core.quotePath=false rev-parse --show-prefix 2>/dev/null) || {{ printf 'status=not_git\\n'; exit 0; }}; ",
            "if [ \"$(printf '%s' \"$prefix_dir\" | wc -l | awk '{{ print $1 + 0 }}')\" -ne 0 ]; then printf 'status=blob_unavailable\\n'; exit 0; fi; ",
            "full_path=\"${{prefix_dir}}\"{path_q}; ",
            "export EXPECTED_TREE_PATH=\"$full_path\"; ",
            "parsed_entry=$(GIT_LITERAL_PATHSPECS=1 git ls-tree -z --full-tree \"$resolved\" -- \"$full_path\" 2>/dev/null | tr '\\000' '\\n' | LC_ALL=C awk '{{ tab = index($0, \"\\t\"); if (tab == 0) next; meta = substr($0, 1, tab - 1); p = substr($0, tab + 1); if (p == ENVIRON[\"EXPECTED_TREE_PATH\"]) {{ count++; n = split(meta, f, \" \"); if (n >= 3) {{ mode = f[1]; otype = f[2]; oid = f[3]; }} }} }} END {{ if (count == 1 && mode != \"\" && otype != \"\" && oid != \"\") printf \"%s %s %s\\n\", mode, otype, oid; }}'); ",
            "unset EXPECTED_TREE_PATH; ",
            "if [ -z \"$parsed_entry\" ]; then printf 'status=not_a_blob\\n'; exit 0; fi; ",
            "tree_mode=$(printf '%s\\n' \"$parsed_entry\" | awk '{{ print $1 }}'); ",
            "tree_type=$(printf '%s\\n' \"$parsed_entry\" | awk '{{ print $2 }}'); ",
            "blob_oid=$(printf '%s\\n' \"$parsed_entry\" | awk '{{ print $3 }}'); ",
            "if [ \"$tree_mode\" = 120000 ]; then printf 'status=symlink_not_supported\\n'; exit 0; fi; ",
            "if [ \"$tree_mode\" != 100644 ] && [ \"$tree_mode\" != 100755 ]; then printf 'status=not_a_blob\\n'; exit 0; fi; ",
            "if [ \"$tree_type\" != blob ]; then printf 'status=not_a_blob\\n'; exit 0; fi; ",
            "case \"$blob_oid\" in ''|*[!0-9a-fA-F]*) printf 'status=blob_unavailable\\n'; exit 0;; esac; ",
            "obj_size=$(git cat-file -s \"$blob_oid\" 2>/dev/null || true); ",
            "case \"$obj_size\" in ''|*[!0-9]*) printf 'status=blob_unavailable\\n'; exit 0;; esac; ",
            "if [ \"$obj_size\" -gt {max_blob_bytes} ]; then printf 'status=blob_too_large\\nbyte_length=%s\\n' \"$obj_size\"; exit 0; fi; ",
            "tmpf=$(mktemp \"${{TMPDIR:-/tmp}}/webcodex-git-blob.XXXXXX\" 2>/dev/null) || {{ printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "encf=$(mktemp \"${{TMPDIR:-/tmp}}/webcodex-git-blob-enc.XXXXXX\" 2>/dev/null) || {{ rm -f -- \"$tmpf\"; printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "slicef=''; odrcf=''; ",
            "cleanup_blob() {{ rm -f -- \"$tmpf\" \"$encf\" ${{slicef:+\"$slicef\"}} ${{odrcf:+\"$odrcf\"}}; }}; ",
            "trap cleanup_blob EXIT; trap 'exit 130' HUP INT TERM; ",
            "git cat-file blob \"$blob_oid\" >\"$tmpf\" 2>/dev/null || {{ printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "if command -v base64 >/dev/null 2>&1; then enc=base64; cap={transport_safe_bytes}; budget={transport_budget}; ",
            "else enc=hex; cap={hex_safe_bytes}; budget={transport_budget}; if [ \"$budget\" -gt {hex_safe_bytes} ]; then budget={hex_safe_bytes}; fi; fi; ",
            "if [ \"$obj_size\" -le \"$cap\" ]; then ",
            "srcf=\"$tmpf\"; payload_bytes=\"$obj_size\"; total_lines=0; pre_sliced=0; single_line_cut=0; ",
            "else ",
            "slicef=$(mktemp \"${{TMPDIR:-/tmp}}/webcodex-git-blob-slice.XXXXXX\" 2>/dev/null) || {{ printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "odrcf=$(mktemp \"${{TMPDIR:-/tmp}}/webcodex-git-blob-rc.XXXXXX\" 2>/dev/null) || {{ printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "{{ od -v -An -tu1 <\"$tmpf\"; printf '%s\\n' \"$?\" >\"$odrcf\"; }} | LC_ALL=C awk '{utf8_awk}'; ",
            "awk_rc=$?; od_rc=$(cat \"$odrcf\" 2>/dev/null || true); ",
            "if [ \"$awk_rc\" -eq 2 ]; then printf 'status=binary_blob\\nbyte_length=%s\\n' \"$obj_size\"; exit 0; fi; ",
            "if [ \"$awk_rc\" -eq 3 ]; then printf 'status=invalid_utf8\\nbyte_length=%s\\n' \"$obj_size\"; exit 0; fi; ",
            "if [ \"$awk_rc\" -ne 0 ] || [ \"$od_rc\" != \"0\" ]; then printf 'status=blob_unavailable\\n'; exit 0; fi; ",
            "total_lines=$(LC_ALL=C awk 'END {{ print NR + 0 }}' \"$tmpf\" 2>/dev/null) || {{ printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "has_nl=$(tail -c 1 \"$tmpf\" 2>/dev/null | wc -l | awk '{{ print $1 + 0 }}'); ",
            "single_line_cut=0; ",
            "LC_ALL=C awk -v s={eff_start} -v e={eff_end} -v maxb=\"$budget\" -v tot=\"$total_lines\" -v hnl=\"$has_nl\" 'NR>=s && (e==0 || NR<=e) {{ line=(NR<tot || hnl==1) ? ($0 \"\\n\") : $0; if (b==0 && length(line)>maxb) {{ printf \"%s\", substr(line, 1, maxb); exit 42; }} if (b>0 && b+length(line)>maxb) exit 0; printf \"%s\", line; b+=length(line); if (b>=maxb) exit 0; }}' \"$tmpf\" >\"$slicef\"; ",
            "slice_rc=$?; ",
            "if [ \"$slice_rc\" -eq 42 ]; then single_line_cut=1; elif [ \"$slice_rc\" -ne 0 ]; then printf 'status=blob_unavailable\\n'; exit 0; fi; ",
            "srcf=\"$slicef\"; pre_sliced=1; ",
            "payload_bytes=$(wc -c <\"$slicef\" 2>/dev/null | awk '{{ print $1 + 0 }}'); ",
            "fi; ",
            "case \"$payload_bytes\" in ''|*[!0-9]*) printf 'status=blob_unavailable\\n'; exit 0;; esac; ",
            "if [ \"$enc\" = base64 ]; then enc_raw=$(base64 <\"$srcf\" 2>/dev/null) && printf '%s' \"$enc_raw\" | tr -d '\\r\\n' >\"$encf\"; ",
            "else enc_raw=$(od -v -An -tx1 <\"$srcf\" 2>/dev/null) && printf '%s' \"$enc_raw\" | tr -d ' \\t\\r\\n' >\"$encf\"; fi || {{ unset enc_raw; printf 'status=blob_unavailable\\n'; exit 0; }}; ",
            "unset enc_raw; ",
            "if [ \"$payload_bytes\" -gt 0 ] && [ ! -s \"$encf\" ]; then printf 'status=blob_unavailable\\n'; exit 0; fi; ",
            "printf 'status=ok\\ncommit=%s\\nbyte_length=%s\\npayload_bytes=%s\\ntotal_lines=%s\\npre_sliced=%s\\nsingle_line_cut=%s\\nencoding=%s\\n{start_marker}\\n' \"$resolved\" \"$obj_size\" \"$payload_bytes\" \"$total_lines\" \"$pre_sliced\" \"$single_line_cut\" \"$enc\"; ",
            "cat \"$encf\" && printf '\\n{end_marker}\\n'"
        ),
        prefix = committed_git_discovery_prefix(),
        commit_q = commit_q,
        path_q = path_q,
        max_blob_bytes = MAX_GIT_BLOB_BYTES,
        transport_safe_bytes = GIT_BLOB_TRANSPORT_SAFE_BYTES,
        hex_safe_bytes = GIT_BLOB_HEX_TRANSPORT_SAFE_BYTES,
        transport_budget = transport_budget,
        utf8_awk = POSIX_UTF8_AND_NUL_VALIDATOR_AWK,
        start_marker = GIT_BLOB_START_MARKER,
        end_marker = GIT_BLOB_END_MARKER,
        eff_start = eff_start,
        eff_end = eff_end,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedGitBlobOutput {
    pub(crate) commit: String,
    pub(crate) byte_length: usize,
    pub(crate) total_lines: usize,
    pub(crate) pre_sliced: bool,
    pub(crate) single_line_cut: bool,
    pub(crate) content: String,
}

fn parse_header_field<'a>(header: &'a str, key: &str) -> Option<&'a str> {
    header.lines().find_map(|line| {
        let (field, value) = line.split_once('=')?;
        (field == key).then_some(value)
    })
}

fn decode_hex_bytes(encoded: &str) -> Result<Vec<u8>, &'static str> {
    let mut cleaned = Vec::with_capacity(encoded.len());
    for byte in encoded.bytes() {
        if !byte.is_ascii_whitespace() {
            cleaned.push(byte);
        }
    }
    if cleaned.len() % 2 != 0 {
        return Err("blob_unavailable");
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or("blob_unavailable")?;
        let lo = hex_nibble(pair[1]).ok_or("blob_unavailable")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_payload_bytes(encoding: &str, encoded: &str) -> Result<Vec<u8>, &'static str> {
    match encoding {
        "base64" => {
            let cleaned: String = encoded
                .chars()
                .filter(|ch| !ch.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(cleaned)
                .map_err(|_| "blob_unavailable")
        }
        "hex" => decode_hex_bytes(encoded),
        _ => Err("blob_unavailable"),
    }
}

pub(crate) fn parse_git_blob_output(stdout: &str) -> Result<ParsedGitBlobOutput, &'static str> {
    let (header, rest) = match stdout.split_once(GIT_BLOB_START_MARKER) {
        Some((header, rest)) => (header, Some(rest)),
        None => (stdout, None),
    };
    match parse_header_field(header, "status") {
        Some("ok") => {}
        Some("not_git") => return Err("not_a_git_repository"),
        Some("commit_not_found") => return Err("commit_not_found"),
        Some("symlink_not_supported") => return Err("symlink_not_supported"),
        Some("not_a_blob") => return Err("path_not_a_blob"),
        Some("blob_too_large") => return Err("blob_too_large"),
        Some("binary_blob") => return Err("binary_blob"),
        Some("invalid_utf8") => return Err("invalid_utf8"),
        _ => return Err("blob_unavailable"),
    }
    let commit = parse_header_field(header, "commit")
        .ok_or("blob_unavailable")
        .and_then(validate_git_blob_commit)?;
    if commit == "HEAD" {
        return Err("blob_unavailable");
    }
    let byte_length = parse_header_field(header, "byte_length")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("blob_unavailable")?;
    if byte_length > MAX_GIT_BLOB_BYTES {
        return Err("blob_too_large");
    }
    let payload_bytes = parse_header_field(header, "payload_bytes")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("blob_unavailable")?;
    if payload_bytes > MAX_GIT_BLOB_BYTES {
        return Err("blob_unavailable");
    }
    let header_total_lines = parse_header_field(header, "total_lines")
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or("blob_unavailable")?;
    let pre_sliced = parse_header_field(header, "pre_sliced") == Some("1");
    let single_line_cut = parse_header_field(header, "single_line_cut") == Some("1");
    let encoding = parse_header_field(header, "encoding").ok_or("blob_unavailable")?;
    let rest = rest.ok_or("blob_unavailable")?;
    let after_start = rest.strip_prefix('\n').ok_or("blob_unavailable")?;
    let end_needle = format!("\n{GIT_BLOB_END_MARKER}");
    let (encoded_payload, trailing) = after_start
        .rsplit_once(&end_needle)
        .ok_or("blob_unavailable")?;
    if !trailing.trim().is_empty() {
        return Err("blob_unavailable");
    }
    let raw_bytes = decode_payload_bytes(encoding, encoded_payload)?;
    if raw_bytes.contains(&0) {
        return Err("binary_blob");
    }
    if raw_bytes.len() != payload_bytes {
        return Err("blob_unavailable");
    }
    if !pre_sliced && payload_bytes != byte_length {
        return Err("blob_unavailable");
    }
    let content = if pre_sliced && single_line_cut {
        match std::str::from_utf8(&raw_bytes) {
            Ok(text) => text.to_string(),
            Err(err)
                if err.error_len().is_none()
                    && raw_bytes.len().saturating_sub(err.valid_up_to()) <= 3 =>
            {
                std::str::from_utf8(&raw_bytes[..err.valid_up_to()])
                    .map_err(|_| "invalid_utf8")?
                    .to_string()
            }
            Err(_) => return Err("invalid_utf8"),
        }
    } else {
        std::str::from_utf8(&raw_bytes)
            .map_err(|_| "invalid_utf8")?
            .to_string()
    };
    let total_lines = if pre_sliced {
        header_total_lines
    } else {
        content.split_inclusive('\n').count()
    };
    Ok(ParsedGitBlobOutput {
        commit,
        byte_length,
        total_lines,
        pre_sliced,
        single_line_cut,
        content,
    })
}

fn read_git_blob_failure(project: &str, commit: &str, path: &str, error_kind: &str) -> ToolResult {
    ToolResult::err_with_output(
        format!("read_git_blob failed: {error_kind}"),
        json!({
            "project": project,
            "commit": commit,
            "path": path,
            "error_kind": error_kind,
            "state_changed": false,
        }),
    )
}

impl ToolRuntime {
    #[allow(clippy::too_many_arguments)]
    async fn try_read_git_blob_native(
        &self,
        project: &str,
        target: &super::shared::ValidatedGitTarget,
        commit: &str,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
        max_bytes: usize,
    ) -> Option<ToolResult> {
        let supports_native = match self
            .runner_registry
            .get_runner_feature_set(&target.config.client_id)
            .await
        {
            Ok(features) => features.supports(crate::runner_http::RunnerFeature::GitReadNativeV1),
            Err(error) => return Some(ToolResult::err(error)),
        };
        if !supports_native {
            return None;
        }
        let Some(runner_project_id) =
            crate::tool_runtime::runner_local_project_id(&target.resolved_project)
        else {
            return Some(read_git_blob_failure(
                project,
                commit,
                path,
                "blob_unavailable",
            ));
        };
        let Some(runner_view) = self
            .runner_registry
            .get_runner_view(&target.config.client_id)
            .await
        else {
            return Some(ToolResult::err(format!(
                "unknown shell client: {}",
                target.config.client_id
            )));
        };
        let project_path = target
            .parent_project_path
            .clone()
            .unwrap_or_else(|| target.config.path.clone());
        let req = webcodex_core::git_read_native::GitBlobRequest {
            project_path: project_path.clone(),
            sub_repo: target.sub_repo.clone(),
            commit: commit.to_string(),
            path: path.to_string(),
            start_line,
            end_line,
            max_result_bytes: Some(max_bytes),
        };
        let payload = match serde_json::to_string(&req) {
            Ok(p) => p,
            Err(_) => {
                return Some(read_git_blob_failure(
                    project,
                    commit,
                    path,
                    "blob_unavailable",
                ))
            }
        };
        let (request_id, rx) = match self
            .runner_registry
            .enqueue_project_git_blob(
                target.config.client_id.clone(),
                payload,
                runner_project_id,
                &project_path,
                &runner_view.runner_instance_id,
                "tool_runtime".to_string(),
            )
            .await
        {
            Ok(pair) => pair,
            Err(error) => return Some(ToolResult::err(error)),
        };
        let resp = match tokio::time::timeout(std::time::Duration::from_secs(32), rx).await {
            Ok(Ok(resp)) => resp,
            _ => {
                self.runner_registry.cancel_request(&request_id).await;
                return Some(read_git_blob_failure(
                    project,
                    commit,
                    path,
                    "blob_unavailable",
                ));
            }
        };
        if resp.stdout_truncated {
            return Some(read_git_blob_failure(
                project,
                commit,
                path,
                "blob_output_truncated",
            ));
        }
        if resp.exit_code != Some(0) || resp.error.is_some() {
            return Some(read_git_blob_failure(
                project,
                commit,
                path,
                "blob_unavailable",
            ));
        }
        let parsed: webcodex_core::git_read_native::GitBlobResponse =
            match serde_json::from_str(resp.stdout.as_deref().unwrap_or_default()) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Some(read_git_blob_failure(
                        project,
                        commit,
                        path,
                        "blob_unavailable",
                    ))
                }
            };
        if parsed.status != "ok" {
            return Some(read_git_blob_failure(project, commit, path, &parsed.status));
        }
        let Some(resolved_commit) = parsed
            .commit
            .filter(|c| webcodex_core::git_read_native::is_git_object_hex(c))
        else {
            return Some(read_git_blob_failure(
                project,
                commit,
                path,
                "blob_unavailable",
            ));
        };
        let Some(text) = parsed.text else {
            return Some(read_git_blob_failure(
                project,
                commit,
                path,
                "blob_unavailable",
            ));
        };
        let mut out = json!({
            "project": project,
            "commit": resolved_commit,
            "path": path,
            "text": text,
            "start_line": parsed.start_line,
            "end_line": parsed.end_line,
            "total_lines": parsed.total_lines,
            "byte_length": parsed.byte_length,
            "truncated": parsed.truncated,
        });
        if let Some(sub) = target.sub_repo.as_deref() {
            out["sub_repo"] = json!(sub);
        }
        Some(ToolResult::ok(out))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn read_git_blob(
        &self,
        project: String,
        sub_repo: Option<String>,
        commit: String,
        path: String,
        start_line: Option<usize>,
        end_line: Option<usize>,
        max_result_bytes: Option<usize>,
    ) -> ToolResult {
        let normalized_commit = match validate_git_blob_commit(&commit) {
            Ok(commit) => commit,
            Err(reason) => return read_git_blob_failure(&project, &commit, &path, reason),
        };
        let normalized_path = match validate_git_blob_path(&path) {
            Ok(path) => path,
            Err(reason) => {
                return read_git_blob_failure(&project, &normalized_commit, &path, reason);
            }
        };
        if start_line == Some(0)
            || end_line == Some(0)
            || start_line
                .zip(end_line)
                .is_some_and(|(start, end)| end < start)
        {
            return read_git_blob_failure(
                &project,
                &normalized_commit,
                &normalized_path,
                "invalid_line_range",
            );
        }
        let max_bytes = normalize_git_blob_max_result_bytes(max_result_bytes);
        let target = match self.resolve_git_target(&project, sub_repo.as_deref()).await {
            Ok(target) => target,
            Err(error) => return error.into_tool_result(),
        };
        if let Some(sub) = target.sub_repo.as_deref() {
            if crate::sensitive_paths::is_secret_path(&format!("{sub}/{normalized_path}")) {
                return read_git_blob_failure(
                    &project,
                    &normalized_commit,
                    &normalized_path,
                    "sensitive_path",
                );
            }
        }
        if let Some(native_result) = self
            .try_read_git_blob_native(
                &project,
                &target,
                &normalized_commit,
                &normalized_path,
                start_line,
                end_line,
                max_bytes,
            )
            .await
        {
            return native_result;
        }
        let command = target.wrap_git_command(
            git_blob_read_command(
                &normalized_commit,
                &normalized_path,
                start_line,
                end_line,
                max_bytes,
            ),
            true,
        );
        let output = match self
            .run_resolved_project_command_capture(&target.config, command, 30, None, true)
            .await
        {
            Ok(output) => output,
            Err(error) => return ToolResult::err(error),
        };
        if let Some(reason) = target.containment_error(output.exit_code) {
            return read_git_blob_failure(&project, &normalized_commit, &normalized_path, reason);
        }
        if output.stdout_truncated {
            return read_git_blob_failure(
                &project,
                &normalized_commit,
                &normalized_path,
                "blob_output_truncated",
            );
        }
        if output.exit_code != Some(0) || output.error.is_some() {
            return read_git_blob_failure(
                &project,
                &normalized_commit,
                &normalized_path,
                "blob_unavailable",
            );
        }
        let parsed = match parse_git_blob_output(&output.stdout) {
            Ok(parsed) => parsed,
            Err(reason) => {
                return read_git_blob_failure(
                    &project,
                    &normalized_commit,
                    &normalized_path,
                    reason,
                );
            }
        };
        let (text, actual_start, actual_end, total_lines, truncated) = if parsed.pre_sliced {
            let eff_start = start_line.unwrap_or(1);
            let (sliced, rel_start, rel_end, _, byte_trunc) =
                match slice_git_blob_text(&parsed.content, Some(1), None, max_bytes) {
                    Ok(res) => res,
                    Err(reason) => {
                        return read_git_blob_failure(
                            &project,
                            &parsed.commit,
                            &normalized_path,
                            reason,
                        );
                    }
                };
            let actual_start = if rel_start > 0 {
                eff_start + rel_start - 1
            } else {
                0
            };
            let actual_end = if rel_end > 0 {
                eff_start + rel_end - 1
            } else {
                0
            };
            let truncated = byte_trunc
                || parsed.single_line_cut
                || actual_start > 1
                || actual_end < parsed.total_lines
                || parsed.content.len() < parsed.byte_length;
            (
                sliced,
                actual_start,
                actual_end,
                parsed.total_lines,
                truncated,
            )
        } else {
            match slice_git_blob_text(&parsed.content, start_line, end_line, max_bytes) {
                Ok(res) => res,
                Err(reason) => {
                    return read_git_blob_failure(
                        &project,
                        &parsed.commit,
                        &normalized_path,
                        reason,
                    );
                }
            }
        };
        let mut payload = json!({
            "project": project,
            "commit": parsed.commit,
            "path": normalized_path,
            "text": text,
            "start_line": actual_start,
            "end_line": actual_end,
            "total_lines": total_lines,
            "byte_length": parsed.byte_length,
            "truncated": truncated,
        });
        if let Some(sub) = target.sub_repo.as_deref() {
            payload["sub_repo"] = json!(sub);
        }
        ToolResult::ok(payload)
    }
}
