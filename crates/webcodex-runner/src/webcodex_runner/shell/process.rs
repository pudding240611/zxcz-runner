//! Structured process execution.

use super::*;

struct ProcessOutputOptions<'a> {
    env_overrides: &'a [(&'a str, &'a str)],
    env_removals: &'a [&'a str],
    on_started: Option<&'a dyn Fn()>,
    on_prepared: Option<&'a dyn Fn() -> Result<(), String>>,
    exact_utf8: bool,
    deadline: Option<Instant>,
}

impl ShellExecutionContext<'_> {
    #[cfg(windows)]
    pub(crate) fn resolve_process_executable(&self, executable: &str) -> Result<String, String> {
        if !self.policy.allow_raw_shell {
            return Err("structured process execution is disabled by local Runner policy".into());
        }
        let cwd_path = self
            .cwd
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
        cwd_allowed(self.policy, &cwd_path)?;
        let profile = resolve_prepared_shell_profile_with_deadline(
            self.generation,
            self.shell,
            self.project_registry_dir,
            &cwd_path,
            self.cwd.is_some(),
            self.cache,
            self.stop_requested,
            None,
        )?;
        let resolved =
            resolve_process_program(self.shell, profile.as_deref(), executable, Some(&cwd_path))?;
        resolved
            .into_string()
            .map_err(|_| "structured process executable path is not valid UTF-8".to_string())
    }

    /// Apply Runner-owned semantic environment overrides after shell/profile
    /// preparation and before native spawn. These values are internal invariants,
    /// never caller/model-provided environment input.
    pub(crate) fn run_process(
        &self,
        executable: &str,
        args: &[String],
        stdin: Option<&str>,
        env_overrides: &[(&str, &str)],
        on_started: Option<&dyn Fn()>,
        on_prepared: Option<&dyn Fn() -> Result<(), String>>,
    ) -> ShellCommandResult {
        self.run_process_with_output(
            executable,
            args,
            stdin,
            ProcessOutputOptions {
                env_overrides,
                env_removals: &[],
                on_started,
                on_prepared,
                exact_utf8: false,
                deadline: None,
            },
        )
    }

    fn run_process_with_output(
        &self,
        executable: &str,
        args: &[String],
        stdin: Option<&str>,
        options: ProcessOutputOptions<'_>,
    ) -> ShellCommandResult {
        let ProcessOutputOptions {
            env_overrides,
            env_removals,
            on_started,
            on_prepared,
            exact_utf8,
            deadline,
        } = options;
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

        // Structured execution intentionally receives the same policy treatment
        // as run_shell. Absence of shell syntax is not a permission bypass.
        if !policy.allow_raw_shell {
            return ShellCommandResult::not_started(CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some(
                    "structured process execution is disabled by local Runner policy".into(),
                ),
            });
        }
        let cwd_path = cwd
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
        if let Err(error) = cwd_allowed(policy, &cwd_path) {
            return ShellCommandResult::not_started(CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some(error),
            });
        }
        let timeout_secs = timeout_secs.min(policy.max_timeout_secs).max(1);
        let start = Instant::now();
        let profile = match resolve_prepared_shell_profile_with_deadline(
            generation,
            shell,
            project_registry_dir,
            &cwd_path,
            cwd.is_some(),
            cache,
            stop_requested,
            deadline,
        ) {
            Ok(profile) => profile,
            Err(error) => {
                return ShellCommandResult::not_started(CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(error),
                })
            }
        };
        let mut cmd =
            match configured_process_command(shell, profile.as_deref(), executable, args, Some(&cwd_path))
            {
                Ok(cmd) => cmd,
                Err(error) => {
                    return ShellCommandResult::not_started(CommandResult {
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        duration_ms: Some(start.elapsed().as_millis() as u64),
                        error: Some(error),
                    })
                }
            };
        for key in env_removals {
            cmd.env_remove(key);
        }
        for (key, value) in env_overrides {
            cmd.env(key, value);
        }
        if let Some(on_prepared) = on_prepared {
            if let Err(error) = on_prepared() {
                return ShellCommandResult::not_started(CommandResult {
                    exit_code: None,
                    stdout: None,
                    stderr: None,
                    duration_ms: Some(start.elapsed().as_millis() as u64),
                    error: Some(error),
                });
            }
        }
        super::execution::execute_configured_command_with_output(
            policy,
            cmd,
            &cwd_path,
            stdin,
            timeout_secs,
            stop_requested,
            start,
            "failed to spawn structured process",
            on_started,
            exact_utf8,
            deadline,
        )
    }
}
