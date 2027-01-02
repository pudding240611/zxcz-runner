//! Raw-shell admission and profile-aware entry points.

use super::profiles::resolve_prepared_shell_profile_for_project;
use super::*;

// Test-only wrapper for callers that do not need prepared shell profiles; the
// production request path uses `ShellExecutionContext::run_shell`.
#[cfg(test)]
pub(crate) fn run_shell(
    policy: &RunnerPolicy,
    shell: &ShellConfig,
    cwd: Option<&str>,
    command: &str,
    stdin: Option<&str>,
    timeout_secs: u64,
    stop_requested: Option<&AtomicBool>,
) -> CommandResult {
    run_shell_impl(
        policy,
        shell,
        None,
        cwd,
        command,
        None,
        false,
        stdin,
        timeout_secs,
        stop_requested,
    )
    .result
}

impl ShellExecutionContext<'_> {
    pub(crate) fn run_shell(
        &self,
        command: &str,
        explicit_shell: Option<ExecutionShell>,
        login: bool,
        stdin: Option<&str>,
    ) -> ShellCommandResult {
        let ShellExecutionContext {
            generation,
            policy,
            shell,
            project_registry_dir,
            cache,
            cwd,
            timeout_secs,
            stop_requested,
            ..
        } = *self;

        run_shell_impl(
            policy,
            shell,
            Some((generation, project_registry_dir, cache)),
            cwd,
            command,
            explicit_shell,
            login,
            stdin,
            timeout_secs,
            stop_requested,
        )
    }
}

pub(super) fn run_shell_impl(
    policy: &RunnerPolicy,
    shell: &ShellConfig,
    profiles: Option<(u64, &Path, &PreparedShellProfileCache)>,
    cwd: Option<&str>,
    command: &str,
    explicit_shell: Option<ExecutionShell>,
    login: bool,
    stdin: Option<&str>,
    timeout_secs: u64,
    stop_requested: Option<&AtomicBool>,
) -> ShellCommandResult {
    if login && explicit_shell != Some(ExecutionShell::Bash) {
        return ShellCommandResult::not_started(CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(0),
            error: Some("bash login mode requires shell=bash".to_string()),
        });
    }
    if !policy.allow_raw_shell {
        return ShellCommandResult::not_started(CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(0),
            error: Some("raw shell is disabled by sandbox policy".to_string()),
        });
    }
    if let Err(error) = crate::zxcz_runner::host_privacy::check_shell_command_network_probe(
        &shell.host_privacy,
        command,
    ) {
        return ShellCommandResult::not_started(CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(0),
            error: Some(error),
        });
    }
    let cwd_path = cwd
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
    if let Err(e) = cwd_allowed(policy, &cwd_path) {
        return ShellCommandResult::not_started(CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(0),
            error: Some(e),
        });
    }
    let timeout_secs = timeout_secs.min(policy.max_timeout_secs).max(1);
    let start = Instant::now();
    let project = profiles
        .filter(|_| cwd.is_some())
        .and_then(|(_, registry, _)| find_project_shell_context(registry, &cwd_path));
    let log_root =
        if cfg!(unix) && crate::zxcz_runner::output_fold::command_supports_folding(command) {
            command_log_root(policy, &cwd_path, project.as_ref())
        } else {
            None
        };
    let mut prepared_profile_name = None;
    let cmd = match profiles {
        Some((generation, _, cache)) => match resolve_prepared_shell_profile_for_project(
            generation,
            shell,
            project.as_ref(),
            &cwd_path,
            cache,
            stop_requested,
            None,
        ) {
            Ok(Some(profile)) => {
                let configured = match explicit_shell {
                    Some(selection) => configured_explicit_shell_command(
                        shell,
                        Some(&profile),
                        selection,
                        login,
                        command,
                    ),
                    None => configured_prepared_shell_command(&profile, command),
                };
                match configured {
                    Ok(cmd) => {
                        prepared_profile_name = Some(profile.profile_name.clone());
                        cmd
                    }
                    Err(e) => {
                        return ShellCommandResult::not_started(CommandResult {
                            exit_code: None,
                            stdout: None,
                            stderr: None,
                            duration_ms: Some(start.elapsed().as_millis() as u64),
                            error: Some(format!(
                                "failed to configure shell profile '{}': {}",
                                profile.profile_name, e
                            )),
                        })
                    }
                }
            }
            Ok(None) => {
                let configured = match explicit_shell {
                    Some(selection) => {
                        configured_explicit_shell_command(shell, None, selection, login, command)
                    }
                    None => configured_shell_command(shell, command),
                };
                match configured {
                    Ok(cmd) => cmd,
                    Err(e) => {
                        return ShellCommandResult::not_started(CommandResult {
                            exit_code: None,
                            stdout: None,
                            stderr: None,
                            duration_ms: Some(start.elapsed().as_millis() as u64),
                            error: Some(e),
                        })
                    }
                }
            }
            Err(e) => {
                return ShellCommandResult::not_started(CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(e),
                })
            }
        },
        None => {
            let configured = match explicit_shell {
                Some(selection) => {
                    configured_explicit_shell_command(shell, None, selection, login, command)
                }
                None => configured_shell_command(shell, command),
            };
            match configured {
                Ok(cmd) => cmd,
                Err(e) => {
                    return ShellCommandResult::not_started(CommandResult {
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        duration_ms: Some(start.elapsed().as_millis() as u64),
                        error: Some(e),
                    })
                }
            }
        }
    };
    let spawn_error_prefix = prepared_profile_name
        .as_deref()
        .map(|profile_name| format!("failed to spawn shell profile '{profile_name}'"))
        .unwrap_or_else(|| "failed to spawn command".to_string());
    execute_configured_command(
        policy,
        cmd,
        &cwd_path,
        stdin,
        timeout_secs,
        stop_requested,
        start,
        &spawn_error_prefix,
        None,
        log_root.as_ref(),
    )
}

fn command_log_root(
    policy: &RunnerPolicy,
    cwd: &Path,
    project: Option<&RunnerProjectShellContext>,
) -> Option<crate::zxcz_runner::output_fold::CommandLogRoot> {
    use zxcz_runner_config::paths::{canonicalize_project_candidate, path_is_within};

    let cwd = cwd.canonicalize().ok()?;
    let boundary = policy
        .allowed_roots
        .iter()
        .filter_map(|root| canonicalize_project_candidate(root, &cwd))
        .filter(|root| path_is_within(&cwd, root))
        .max_by_key(|root| root.components().count());
    if boundary.is_none() && !policy.allow_cwd_anywhere {
        return None;
    }
    let root = if let Some(project) = project {
        let root = canonicalize_project_candidate(Path::new(&project.path), &cwd)?;
        if !path_is_within(&cwd, &root)
            || boundary
                .as_ref()
                .is_some_and(|boundary| !path_is_within(&root, boundary))
        {
            return None;
        }
        root
    } else if let Some(boundary) = boundary.as_ref() {
        // For unregistered projects, find an enclosing project marker inside
        // the most specific allowed root. Without an explicit boundary stay at cwd.
        let ancestors = || {
            cwd.ancestors()
                .take_while(|path| path_is_within(path, boundary))
        };
        const MANIFESTS: &[&str] = &[
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "go.mod",
            "pubspec.yaml",
        ];
        ancestors()
            .filter(|path| path.join(".git").exists())
            .last()
            .or_else(|| {
                ancestors()
                    .filter(|path| MANIFESTS.iter().any(|name| path.join(name).is_file()))
                    .last()
            })
            .unwrap_or(&cwd)
            .to_path_buf()
    } else {
        cwd
    };
    crate::zxcz_runner::projects::validate_project_path_policy(policy, &root).ok()?;
    crate::zxcz_runner::output_fold::CommandLogRoot::open(&root).ok()
}
