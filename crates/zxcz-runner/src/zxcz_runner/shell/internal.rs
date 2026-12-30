//! Runner-owned POSIX/search script execution.

use super::*;

impl ShellExecutionContext<'_> {
    pub(crate) fn run_internal_search_script(&self, script: &str) -> ShellCommandResult {
        let extra_globs = &self.policy.extra_sensitive_path_globs;
        if extra_globs.is_empty() {
            return self.run_internal_posix_script_impl(script, true);
        }
        // Fail closed before spawning ripgrep/grep if the search explicitly
        // targets a path matching any operator-configured sensitive glob.
        if search_script_explicit_target_matches_sensitive_glob(script, extra_globs) {
            return ShellCommandResult::not_started(CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some(
                    "sensitive_path: search target is restricted by sensitive path policy"
                        .to_string(),
                ),
            });
        }
        // Inject case-insensitive ripgrep negative globs via a Runner-owned
        // temporary RIPGREP_CONFIG_PATH so normal searches skip sensitive files
        // without opening them.
        let _rg_cfg_guard = match build_extra_ripgrep_ignore_config(extra_globs) {
            Ok(file) => file,
            Err(_) => {
                return ShellCommandResult::not_started(CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(0),
                    error: Some(
                        "sensitive_path: failed to prepare sensitive-path search filter"
                            .to_string(),
                    ),
                });
            }
        };
        let rg_cfg_path = _rg_cfg_guard.path().to_string_lossy();
        let escaped_rg_cfg = format!("'{}'", rg_cfg_path.replace('\'', "'\\''"));
        let wrapped_script =
            format!("RIPGREP_CONFIG_PATH={escaped_rg_cfg}\nexport RIPGREP_CONFIG_PATH\n{script}");
        let mut res = self.run_internal_posix_script_impl(&wrapped_script, true);
        // Post-filter stdout fail-closed so grep fallback and explicit user
        // include globs (which override RIPGREP_CONFIG_PATH in ripgrep) can
        // never expose matches from sensitive paths.
        if let Some(stdout) = res.result.stdout.as_mut() {
            *stdout = filter_internal_search_stdout(
                stdout,
                script.contains("--files-with-matches"),
                extra_globs,
            );
        }
        res
    }
    pub(crate) fn run_internal_posix_script(&self, script: &str) -> ShellCommandResult {
        self.run_internal_posix_script_impl(script, false)
    }
    pub(super) fn run_internal_posix_script_impl(
        &self,
        script: &str,
        _search_compat: bool,
    ) -> ShellCommandResult {
        let payload = ShellScriptPayload {
            language: ShellScriptLanguage::Sh,
            script: script.to_string(),
            args: Vec::new(),
        };
        self.run_script(&payload, None, None)
    }
}

fn build_extra_ripgrep_ignore_config(
    extra_globs: &[String],
) -> std::io::Result<tempfile::NamedTempFile> {
    let mut file = tempfile::Builder::new()
        .prefix("zxcz-rg-sensitive-")
        .tempfile()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600));
    }
    for glob in extra_globs {
        let normalized = glob.trim().replace('\\', "/");
        if normalized.is_empty() {
            continue;
        }
        writeln!(file, "--iglob=!{normalized}")?;
        if !normalized.contains('/') {
            writeln!(file, "--iglob=!**/{normalized}")?;
        }
    }
    file.flush()?;
    Ok(file)
}

fn parse_single_quoted_shell_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    if let Some(mut rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        loop {
            let end = rest.find('\'')?;
            out.push_str(&rest[..end]);
            rest = &rest[end + 1..];
            // POSIX single-quote escape sequence `'\''` -> literal `'`.
            if let Some(after_escape) = rest.strip_prefix("\\''") {
                out.push('\'');
                rest = after_escape;
            } else {
                break;
            }
        }
        return Some(out);
    }
    trimmed.split_whitespace().next().map(str::to_string)
}

pub(super) fn search_script_explicit_target_matches_sensitive_glob(
    script: &str,
    extra_globs: &[String],
) -> bool {
    for line in script.lines() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("rg ") || trimmed.starts_with("grep ")) {
            continue;
        }
        let Some((_, after_sep)) = trimmed.rsplit_once(" -- ") else {
            continue;
        };
        let Some(target) = parse_single_quoted_shell_token(after_sep) else {
            continue;
        };
        let cleaned = target.trim().trim_start_matches("./").trim_end_matches('/');
        if cleaned.is_empty() || cleaned == "." {
            continue;
        }
        if zxcz_runner_config::path_matches_any_sensitive_glob(cleaned, extra_globs) {
            return true;
        }
    }
    false
}

pub(super) fn filter_internal_search_stdout(
    stdout: &str,
    files_with_matches_mode: bool,
    extra_globs: &[String],
) -> String {
    let Some(first_nl) = stdout.find('\n') else {
        return stdout.to_string();
    };
    let header = &stdout[..=first_nl];
    let body = &stdout[first_nl + 1..];
    if body.is_empty() {
        return stdout.to_string();
    }
    let is_rg_backend = header.contains("=rg");
    if files_with_matches_mode && is_rg_backend && body.contains('\0') {
        let trailing_nul = body.ends_with('\0');
        let mut kept: Vec<&str> = Vec::new();
        for item in body.split('\0') {
            if item.is_empty() {
                continue;
            }
            if !zxcz_runner_config::path_matches_any_sensitive_glob(item, extra_globs) {
                kept.push(item);
            }
        }
        let mut out = String::with_capacity(header.len() + body.len());
        out.push_str(header);
        if !kept.is_empty() {
            out.push_str(&kept.join("\0"));
            if trailing_nul {
                out.push('\0');
            }
        }
        return out;
    }

    let mut out = String::with_capacity(stdout.len());
    out.push_str(header);
    let mut pending_sep: Option<&str> = None;
    let mut emitted_any = false;
    for raw_line in body.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line == "--" {
            if emitted_any {
                pending_sep = Some(raw_line);
            }
            continue;
        }
        let candidate_path = if let Some((path_part, _)) = line.split_once('\0') {
            path_part
        } else {
            line
        };
        if zxcz_runner_config::path_matches_any_sensitive_glob(candidate_path, extra_globs) {
            continue;
        }
        if let Some(sep) = pending_sep.take() {
            out.push_str(sep);
        }
        out.push_str(raw_line);
        emitted_any = true;
    }
    out
}
