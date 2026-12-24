//! Typed Job requests and their validation, independent of live Registry state.

use super::super::jobs::{command_preview, process_preview};
use super::super::validation::validate_run_request;
use super::*;
use crate::RunnerFeatureSet;
use webcodex_core::runner_operation::{
    RunnerJobProcessOperation, RunnerJobShellOperation, RunnerJobSkillResourceOperation,
};
use webcodex_core::runner_protocol::{
    validate_process_argv, ShellJobCodexMetadata, ShellJobContext, ShellRunRequest,
    PROCESS_CWD_MAX_BYTES, PROCESS_STDIN_MAX_BYTES, PROCESS_TIMEOUT_MAX_SECS,
    STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS, STRUCTURED_EXECUTION_TIMEOUT_MIN_SECS,
};

/// An internal start request. HTTP operation DTOs are adapted at their boundary;
/// callers cannot attach parameters belonging to a different execution shape.
#[derive(Debug, Clone)]
pub struct JobStartRequest {
    pub client_id: String,
    pub cwd: Option<String>,
    pub timeout_secs: u64,
    pub execution: JobStartExecution,
    pub context: JobStartContext,
    pub codex: Option<ShellJobCodexMetadata>,
}

impl JobStartRequest {
    pub fn new(client_id: impl Into<String>, execution: JobStartExecution) -> Self {
        Self {
            client_id: client_id.into(),
            cwd: None,
            timeout_secs: 120,
            execution,
            context: JobStartContext::default(),
            codex: None,
        }
    }

    pub fn shell(client_id: impl Into<String>, command: impl Into<String>) -> Self {
        Self::new(
            client_id,
            JobStartExecution::Shell {
                command: command.into(),
                target: JobShellTarget::default(),
            },
        )
    }
}

/// Shared authority and observation context. Execution parameters live only in
/// `JobStartExecution`; descriptive shell metadata never selects a shell.
#[derive(Debug, Clone, Default)]
pub struct JobStartContext {
    pub project_id: Option<String>,
    pub session_id: Option<String>,
    pub project_cwd: Option<String>,
    pub purpose: Option<String>,
    pub shell: Option<String>,
    pub visibility: ShellJobVisibility,
}

#[derive(Debug, Clone)]
pub enum JobShellTarget {
    Local {
        shell: Option<ExecutionShell>,
        login: bool,
    },
}

impl Default for JobShellTarget {
    fn default() -> Self {
        Self::Local {
            shell: None,
            login: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JobValidationCorrelation {
    pub validation_identity: Option<String>,
    pub validation_tool: Option<String>,
    pub assertion_name: Option<String>,
}

#[derive(Debug, Clone)]
pub enum JobStartExecution {
    Shell {
        command: String,
        target: JobShellTarget,
    },
    Process {
        process: ShellProcessArgv,
        stdin: Option<String>,
        correlation: JobValidationCorrelation,
    },
    SkillResource {
        request: RunnerSkillExecutionRequest,
        correlation: JobValidationCorrelation,
    },
}

pub(super) struct JobStartPlan {
    pub client_id: String,
    pub request_id: String,
    pub created_at: i64,
    pub visibility: ShellJobVisibility,
    context: ShellJobContext,
    timeout_secs: u64,
    execution: JobStartExecution,
}

impl JobStartPlan {
    pub fn new(request: JobStartRequest) -> Result<Self, ExecutionAdmissionError> {
        let JobStartRequest {
            client_id,
            cwd,
            timeout_secs,
            execution,
            context,
            ..
        } = request;
        let normalized_job_cwd = cwd.map(|cwd| cwd.trim().to_string());
        let request_id = next_request_id();
        let created_at = now_ts();
        let safe_command_preview = match &execution {
            JobStartExecution::Shell { command, target } => {
                if matches!(target, JobShellTarget::Local { shell, login: true }
                    if *shell != Some(ExecutionShell::Bash))
                {
                    return Err(ExecutionAdmissionError::invalid_request(
                        "bash login mode requires local shell=bash",
                    ));
                }
                validate_run_request(&ShellRunRequest {
                    login: false,
                    client_id: client_id.clone(),
                    cwd: normalized_job_cwd.clone(),
                    command: command.clone(),
                    stdin: None,
                    timeout_secs,
                    wait_timeout_secs: 0,
                })
                .map_err(ExecutionAdmissionError::invalid_request)?;
                command_preview(command)
            }
            JobStartExecution::Process { process, stdin, .. } => {
                validate_process_argv(process).map_err(ExecutionAdmissionError::invalid_request)?;
                validate_structured_job_common(
                    normalized_job_cwd.as_deref(),
                    stdin.as_deref(),
                    timeout_secs,
                    PROCESS_TIMEOUT_MAX_SECS,
                )
                .map_err(ExecutionAdmissionError::invalid_request)?;
                process_preview(&process.executable, process.args.iter().map(String::as_str))
            }
            JobStartExecution::SkillResource { request, .. } => {
                request.validate().map_err(|error| {
                    ExecutionAdmissionError::invalid_request(format!(
                        "invalid Runner Skill execution request: {error}"
                    ))
                })?;
                validate_structured_job_common(
                    normalized_job_cwd.as_deref(),
                    None,
                    timeout_secs,
                    STRUCTURED_EXECUTION_TIMEOUT_MAX_SECS,
                )
                .map_err(ExecutionAdmissionError::invalid_request)?;
                format!("trusted Skill resource {}", request.path)
            }
        };
        Ok(Self {
            client_id,
            request_id,
            created_at,
            timeout_secs,
            execution,
            visibility: context.visibility,
            context: ShellJobContext {
                runtime_project_id: context.project_id,
                workflow_session_id: context.session_id,
                ssh_resource: None,
                project_cwd: context.project_cwd,
                cwd: normalized_job_cwd,
                purpose: context.purpose,
                shell: context.shell,
                command_preview: safe_command_preview,
                validation_steps: Vec::new(),
                validation: None,
                structured_execution: None,
            },
        })
    }

    pub fn job_kind(&self) -> &'static str {
        match self.execution {
            JobStartExecution::Shell { .. } => "shell",
            JobStartExecution::Process { .. } => "run_process",
            JobStartExecution::SkillResource { .. } => "run_skill_resource",
        }
    }

    pub fn into_operation(self, job_id: String) -> RunnerJobOperation {
        let Self {
            execution,
            context,
            timeout_secs,
            ..
        } = self;
        let cwd = context.cwd.clone();
        let correlation = match &execution {
            JobStartExecution::Process { correlation, .. }
            | JobStartExecution::SkillResource { correlation, .. } => correlation.clone(),
            JobStartExecution::Shell { .. } => JobValidationCorrelation::default(),
        };
        let mut operation = match execution {
            JobStartExecution::Shell { command, target } => {
                let JobShellTarget::Local { shell, login } = target;
                RunnerJobOperation::StartShell(RunnerJobShellOperation {
                    job_id,
                    cwd,
                    command,
                    shell,
                    login,
                    timeout_secs,
                    context,
                })
            }
            JobStartExecution::Process { process, stdin, .. } => {
                RunnerJobOperation::StartProcess(RunnerJobProcessOperation {
                    job_id,
                    cwd,
                    process,
                    stdin,
                    timeout_secs,
                    context,
                })
            }
            JobStartExecution::SkillResource { request, .. } => {
                RunnerJobOperation::StartSkillResource(RunnerJobSkillResourceOperation {
                    job_id,
                    cwd,
                    request,
                    timeout_secs,
                    context,
                })
            }
        };
        // The canonical operation owns execution facts; this boundary supplies
        // only the already-normalized correlation fields.
        let metadata = operation
            .expected_structured_execution()
            .map(|mut metadata| {
                metadata.validation_identity = correlation.validation_identity;
                metadata.validation_tool = correlation.validation_tool;
                metadata.assertion_name = correlation.assertion_name;
                metadata
            });
        operation
            .context_mut()
            .expect("Job start always has context")
            .structured_execution = metadata;
        operation
    }

    pub fn admission_requirements(&self) -> JobAdmissionRequirements {
        use JobStartExecution as Execution;
        let client_id = &self.client_id;
        let mut required = JobAdmissionRequirements(vec![JobAdmissionRequirement::AsyncJobs]);
        let structured = !matches!(self.execution, Execution::Shell { .. });
        if let Execution::Shell {
            target: JobShellTarget::Local { shell, login },
            ..
        } = &self.execution
        {
            required.capability(
                shell.is_some(),
                RunnerFeature::ExplicitShellSelection,
                format!(
                    "capability_unavailable: runner {client_id} does not support explicit_shell_selection"
                ),
            );
            required.capability(
                *login,
                RunnerFeature::BashLoginShell,
                format!(
                    "capability_unavailable: runner {client_id} does not support bash_login_shell"
                ),
            );
        }
        required.capability(
            structured,
            RunnerFeature::StructuredExecutionJobs,
            format!(
                "capability_unavailable: runner {client_id} does not support structured_execution_jobs"
            ),
        );
        if matches!(self.execution, Execution::SkillResource { .. }) {
            required.capability(
                true,
                RunnerFeature::SkillResourceExecution,
                format!(
                    "capability_unavailable: runner {client_id} does not support skill_resource_execution"
                ),
            );
        }
        required
    }
}

/// Ordered prerequisites are derived without touching Registry state. They are
/// checked against the current Runner under the same lock as enqueue/insert.
pub(super) struct JobAdmissionRequirements(Vec<JobAdmissionRequirement>);

enum JobAdmissionRequirement {
    AsyncJobs,
    Capability {
        feature: RunnerFeature,
        diagnostic: String,
    },
}

impl JobAdmissionRequirements {
    fn capability(&mut self, needed: bool, feature: RunnerFeature, diagnostic: String) {
        if needed {
            self.0.push(JobAdmissionRequirement::Capability {
                feature,
                diagnostic,
            });
        }
    }

    pub fn check(
        &self,
        client_id: &str,
        features: &RunnerFeatureSet,
    ) -> Result<(), ExecutionAdmissionError> {
        for requirement in &self.0 {
            match requirement {
                JobAdmissionRequirement::AsyncJobs
                    if !(features.supports(RunnerFeature::AsyncJobs)
                        || features.supports(RunnerFeature::AsyncShellJobs)) =>
                {
                    return Err(ExecutionAdmissionError::async_jobs_unavailable(client_id));
                }
                JobAdmissionRequirement::Capability {
                    feature,
                    diagnostic,
                } if !features.supports(*feature) => {
                    return Err(ExecutionAdmissionError::capability_unavailable(
                        diagnostic.clone(),
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn validate_structured_job_common(
    cwd: Option<&str>,
    stdin: Option<&str>,
    timeout_secs: u64,
    timeout_max_secs: u64,
) -> Result<(), String> {
    if let Some(stdin) = stdin {
        if stdin.len() > PROCESS_STDIN_MAX_BYTES {
            return Err(format!(
                "stdin is too large; maximum is {PROCESS_STDIN_MAX_BYTES} bytes"
            ));
        }
        if stdin.contains('\0') {
            return Err("stdin cannot contain NUL bytes".to_string());
        }
    }
    if let Some(cwd) = cwd {
        if cwd.len() > PROCESS_CWD_MAX_BYTES {
            return Err(format!(
                "cwd is too long; maximum is {PROCESS_CWD_MAX_BYTES} bytes"
            ));
        }
        if cwd.contains('\0') {
            return Err("cwd cannot contain NUL bytes".to_string());
        }
    }
    if !(STRUCTURED_EXECUTION_TIMEOUT_MIN_SECS..=timeout_max_secs).contains(&timeout_secs) {
        return Err(format!(
            "timeout_secs must be between {STRUCTURED_EXECUTION_TIMEOUT_MIN_SECS} and {timeout_max_secs}"
        ));
    }
    Ok(())
}
