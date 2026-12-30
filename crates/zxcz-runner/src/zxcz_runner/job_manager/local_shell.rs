//! Local Shell Job admission, profile resolution and stdin-safe command preparation.

use super::shell_worker::PreparedShellJob;
use super::*;

impl JobManager {
    pub(super) fn start_shell_job(&self, start: PendingJobStart) {
        let PendingJobStart {
            generation,
            policy,
            shell,
            project_registry_dir,
            operation,
            ..
        } = start;
        let RunnerJobOperation::StartShell(request) = &operation else {
            self.fail_job(&operation, "operation_removed_in_zxcz_runner".to_string());
            return;
        };
        let job_id = request.job_id.clone();
        let cwd = request.cwd.clone();
        let raw_command = request.command.clone();
        let explicit_shell = request.shell;
        let login = request.login;
        let timeout_secs = request.timeout_secs;
        let context = request.context.clone();

        if login && explicit_shell != Some(ExecutionShell::Bash) {
            self.fail_job(
                &operation,
                "bash login mode requires shell=bash".to_string(),
            );
            return;
        }
        if !policy.allow_raw_shell {
            self.fail_job(
                &operation,
                "raw shell is disabled by sandbox policy".to_string(),
            );
            return;
        }
        if let Err(error) = crate::zxcz_runner::host_privacy::check_shell_command_network_probe(
            &shell.host_privacy,
            &raw_command,
        ) {
            self.fail_job(&operation, error);
            return;
        }
        if context.ssh_resource.is_some() {
            self.fail_job(&operation, "operation_removed_in_zxcz_runner".to_string());
            return;
        }
        let cwd_path = cwd
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")));
        if let Err(e) = cwd_allowed(&policy, &cwd_path) {
            self.fail_job(&operation, e);
            return;
        }
        let prepared_profile = match resolve_prepared_shell_profile(
            generation,
            &shell,
            &project_registry_dir,
            &cwd_path,
            cwd.is_some(),
            &self.prepared_profiles,
            Some(self.shutting_down.as_ref()),
        ) {
            Ok(profile) => profile,
            Err(e) => {
                self.fail_job(&operation, e);
                return;
            }
        };
        let configured = match explicit_shell {
            Some(selection) => configured_explicit_shell_command(
                &shell,
                prepared_profile.as_deref(),
                selection,
                login,
                &raw_command,
            ),
            None => match prepared_profile.as_deref() {
                Some(profile) => configured_prepared_shell_job_command(profile, &raw_command),
                None => configured_shell_job_command(&shell, &raw_command),
            },
        };
        let mut command = match configured {
            Ok(command) => command,
            Err(error) => {
                self.fail_job(&operation, error);
                return;
            }
        };
        // Raw Shell Jobs have no stdin payload. Never inherit the Runner's
        // parent-liveness pipe.
        command
            .current_dir(&cwd_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.start_prepared_shell_job(PreparedShellJob {
            job_id,
            operation,
            policy,
            timeout_secs,
            command,
            prepared_profile,
        });
    }
}
