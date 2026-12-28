//! `logout` / `status` — device enrollment status and removal commands.
//!
//! One-time pairing enrollment (`login --code` / `/api/pairing/enroll`) has been
//! retired along with `pairing_http`.

use std::path::{Path, PathBuf};

use super::enrollments::{
    canonical_server_url, default_base_dir, enrollments_for_server, list_enrollments, Enrollment,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogoutOptions {
    pub(crate) server_url: String,
    pub(crate) username: Option<String>,
    pub(crate) all: bool,
    pub(crate) base_dir: PathBuf,
    pub(crate) yes: bool,
    pub(crate) json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusOptions {
    pub(crate) base_dir: PathBuf,
    pub(crate) json: bool,
}

pub(crate) fn render_status(enrollments: &[Enrollment], json: bool) -> Result<String, String> {
    if json {
        let rows: Vec<_> = enrollments
            .iter()
            .map(|enrollment| {
                serde_json::json!({
                    "server_url": enrollment.server_url,
                    "username": enrollment.username,
                    "device": enrollment.device,
                    "logged_in_at": enrollment.logged_in_at,
                    "dir": enrollment.paths.dir.to_string_lossy(),
                })
            })
            .collect();
        return serde_json::to_string_pretty(&serde_json::json!({ "enrollments": rows }))
            .map_err(|error| error.to_string());
    }
    if enrollments.is_empty() {
        return Ok("Not logged in to any server.\n".to_string());
    }
    let width = enrollments
        .iter()
        .map(|enrollment| enrollment.server_url.len())
        .max()
        .unwrap_or(0)
        .max(6);
    let mut out = String::from("Logged in:\n\n");
    for enrollment in enrollments {
        out.push_str(&format!(
            "  {:width$}  {}  ({})\n",
            enrollment.server_url,
            enrollment.username,
            enrollment.device,
            width = width
        ));
    }
    Ok(out)
}

/// Enrollments a logout would remove.
pub(crate) fn logout_targets(opts: &LogoutOptions) -> Vec<Enrollment> {
    let candidates = enrollments_for_server(&opts.base_dir, &opts.server_url);
    if let Some(username) = opts.username.as_deref() {
        return candidates
            .into_iter()
            .filter(|connection| connection.username.eq_ignore_ascii_case(username))
            .collect();
    }
    if opts.all || candidates.len() <= 1 {
        return candidates;
    }
    Vec::new()
}

/// Remove one connection directory.
pub(crate) fn remove_connection(base: &Path, connection: &Enrollment) -> Result<(), String> {
    let dir = &connection.paths.dir;
    let base = base
        .canonicalize()
        .map_err(|error| format!("failed to resolve {}: {error}", base.display()))?;

    let meta = std::fs::symlink_metadata(dir)
        .map_err(|error| format!("failed to inspect {}: {error}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "refusing to remove {}: not a directory",
            dir.display()
        ));
    }

    let resolved = dir
        .canonicalize()
        .map_err(|error| format!("failed to resolve {}: {error}", dir.display()))?;
    if !resolved.starts_with(&base) {
        return Err(format!(
            "refusing to remove {}: outside {}",
            resolved.display(),
            base.display()
        ));
    }
    if resolved
        .strip_prefix(&base)
        .map(|rest| rest.components().count())
        != Ok(2)
    {
        return Err(format!(
            "refusing to remove {}: not a connection directory",
            resolved.display()
        ));
    }

    std::fs::remove_dir_all(&resolved)
        .map_err(|error| format!("failed to remove {}: {error}", resolved.display()))?;

    if let Some(server_dir) = resolved.parent() {
        if std::fs::read_dir(server_dir).is_ok_and(|mut entries| entries.next().is_none()) {
            let _ = std::fs::remove_dir(server_dir);
        }
    }
    Ok(())
}

pub(crate) fn all_enrollments(base: &Path) -> Vec<Enrollment> {
    list_enrollments(base)
}

pub(crate) fn base_dir_or_default(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    explicit.map(Ok).unwrap_or_else(default_base_dir)
}

pub(crate) fn run_logout(opts: LogoutOptions) -> Result<String, String> {
    canonical_server_url(&opts.server_url)?;
    let candidates = enrollments_for_server(&opts.base_dir, &opts.server_url);
    if opts.username.is_none() && !opts.all && candidates.len() > 1 {
        let mut users = candidates
            .iter()
            .map(|connection| connection.username.clone())
            .collect::<Vec<_>>();
        users.sort_by_key(|username| username.to_ascii_lowercase());
        users.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
        let server_url = candidates
            .first()
            .map(|connection| connection.server_url.as_str())
            .unwrap_or(opts.server_url.as_str());
        if opts.json {
            let output = serde_json::to_string_pretty(&serde_json::json!({
                "error": "multiple_users",
                "server_url": server_url,
                "users": users,
                "hint": "Choose one user with --user USER, or explicitly choose every saved user with --all."
            }))
            .map_err(|error| error.to_string())?;
            return Err(output);
        }
        return Err(format!(
            "multiple local users are logged in to {server_url}:\n  {}\n\nChoose one user:\n  webcodex logout {server_url} --user <USER>\n\nOr explicitly choose every saved user:\n  webcodex logout {server_url} --all",
            users.join("\n  ")
        ));
    }
    let targets = logout_targets(&opts);
    if targets.is_empty() {
        return Err(format!("not logged in to {}", opts.server_url));
    }
    if !opts.yes {
        let names: Vec<String> = targets
            .iter()
            .map(|connection| format!("{} as {}", connection.server_url, connection.username))
            .collect();
        return Err(format!(
            "this removes {} connection(s):\n  {}\n\nRe-run with --yes to confirm.",
            targets.len(),
            names.join("\n  ")
        ));
    }
    for connection in &targets {
        remove_connection(&opts.base_dir, connection)?;
    }
    if opts.json {
        let rows: Vec<_> = targets
            .iter()
            .map(|connection| {
                serde_json::json!({
                    "server_url": connection.server_url,
                    "username": connection.username,
                })
            })
            .collect();
        return serde_json::to_string_pretty(&serde_json::json!({ "removed": rows }))
            .map_err(|error| error.to_string());
    }
    Ok(format!("Removed {} connection(s).\n", targets.len()))
}

pub(crate) fn run_status(opts: StatusOptions) -> Result<String, String> {
    render_status(&all_enrollments(&opts.base_dir), opts.json)
}
