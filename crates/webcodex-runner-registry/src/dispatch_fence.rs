//! Complete admission-time identities for requests that must not retarget at dequeue.
use super::state::RunnerRecord;
use super::RunnerFeature;
use webcodex_core::runner_operation::{
    RunnerFileOperation, RunnerOperation, RunnerProjectOperationKind,
};

#[derive(Debug, Clone)]
pub(super) struct ProjectDispatchFence {
    pub(super) owner: Option<String>,
    pub(super) project_id: String,
    pub(super) cwd: String,
    // Runtime file reads/mutations bind the exact Runner process.
    pub(super) runner_instance_id: Option<String>,
}

/// One request has one applicable identity constraint. A provider or project
/// fence cannot be partially filled, or combined with an unrelated fence.
/// Admission validates it against the existing canonical RunnerOperation before
/// mutating the queue; dequeue independently checks the current registration.
#[derive(Debug, Clone)]
pub(super) enum PendingDispatchFence {
    Unfenced,
    Project(ProjectDispatchFence),
    ProjectIdentity {
        runner_instance_id: String,
        project_id: String,
        path: String,
        revision: String,
        incarnation: String,
        access: Option<crate::RunnerAccess>,
    },
    RunnerInstruction {
        runner_instance_id: String,
    },
    RunnerConfig {
        runner_instance_id: String,
    },
}

impl PendingDispatchFence {
    pub(super) fn validate_operation(
        &self,
        operation: &RunnerOperation,
    ) -> Result<(), &'static str> {
        let valid = match (self, operation) {
            (Self::Unfenced, RunnerOperation::Project(op))
                if matches!(
                    op.kind,
                    RunnerProjectOperationKind::ProbeIdentity
                        | RunnerProjectOperationKind::GitBlob
                        | RunnerProjectOperationKind::GitLog
                ) =>
            {
                false
            }
            (
                Self::ProjectIdentity {
                    project_id,
                    path,
                    revision,
                    incarnation,
                    ..
                },
                RunnerOperation::Project(op),
            ) => {
                op.kind == RunnerProjectOperationKind::ProbeIdentity
                    && serde_json::from_str::<serde_json::Value>(&op.payload).is_ok_and(|v| {
                        v == serde_json::json!({"project_id":project_id,
                            "path":path,"revision":revision,"incarnation":incarnation})
                    })
            }
            (Self::Unfenced, operation) => !matches!(
                operation,
                RunnerOperation::RunnerInstruction(_) | RunnerOperation::RunnerConfig(_)
            ),
            (Self::Project(fence), RunnerOperation::File(_)) => {
                !fence.project_id.is_empty()
                    && !fence.cwd.is_empty()
                    && fence
                        .runner_instance_id
                        .as_ref()
                        .is_none_or(|id| !id.is_empty())
            }
            (Self::Project(fence), RunnerOperation::Project(op))
                if matches!(
                    op.kind,
                    RunnerProjectOperationKind::GitBlob | RunnerProjectOperationKind::GitLog
                ) =>
            {
                !fence.project_id.is_empty()
                    && !fence.cwd.is_empty()
                    && fence
                        .runner_instance_id
                        .as_ref()
                        .is_none_or(|id| !id.is_empty())
                    && serde_json::from_str::<serde_json::Value>(&op.payload).is_ok_and(|v| {
                        v.get("project_path").and_then(serde_json::Value::as_str)
                            == Some(fence.cwd.as_str())
                    })
            }
            (
                Self::RunnerInstruction { runner_instance_id },
                RunnerOperation::RunnerInstruction(_),
            )
            | (Self::RunnerConfig { runner_instance_id }, RunnerOperation::RunnerConfig(_)) => {
                !runner_instance_id.is_empty()
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err("pending dispatch fence is missing or inconsistent with the Runner operation")
        }
    }

    /// Synchronous domains share rejection handling.
    pub(super) fn synchronous_rejection(
        &self,
        operation: &RunnerOperation,
        runner: Option<&RunnerRecord>,
    ) -> Option<String> {
        if let Err(message) = self.validate_operation(operation) {
            let code = match operation {
                RunnerOperation::File(_) | RunnerOperation::Project(_) => "stale_project",
                _ => "runner_replaced",
            };
            return Some(format!("{code}: {message}"));
        }
        match self {
            Self::Unfenced => None,
            Self::ProjectIdentity {
                runner_instance_id,
                project_id,
                path,
                revision,
                incarnation,
                access,
            } => {
                let valid = runner.is_some_and(|runner| {
                    runner.runner_instance_id == *runner_instance_id
                        && runner.disconnected_at.is_none()
                        && crate::now_ts().saturating_sub(runner.last_seen)
                            <= crate::RUNNER_ONLINE_WINDOW_SECS
                        && runner.project_inventory.status.sync_state == "complete"
                        && runner.supports(RunnerFeature::ProjectPathRegistration)
                        && access.as_ref().is_none_or(|a| {
                            super::access_control::assert_runner_access(Some(a), runner).is_ok()
                        })
                        && runner.projects.iter().any(|p| {
                            p.id == *project_id
                                && p.deferred_root_path.as_ref() == Some(path)
                                && p.revision.as_ref() == Some(revision)
                                && p.registration_incarnation.as_ref() == Some(incarnation)
                        })
                });
                (!valid).then(|| {
                    "stale_project: Project identity observation target changed before dispatch"
                        .into()
                })
            }
            Self::Project(fence) => fence.rejection(operation, runner),
            Self::RunnerInstruction { runner_instance_id } => control_rejection(
                runner,
                runner_instance_id,
                RunnerFeature::InstructionRuntime,
                "instruction observation",
                "capability_unavailable",
                "Runner instruction-runtime capability changed before dispatch",
            ),
            Self::RunnerConfig { runner_instance_id } => control_rejection(
                runner,
                runner_instance_id,
                RunnerFeature::RunnerConfigControl,
                "config operation",
                "capability_unavailable",
                "Runner config-control capability changed before dispatch",
            ),
        }
    }
}

fn control_rejection(
    runner: Option<&RunnerRecord>,
    runner_instance_id: &str,
    required: RunnerFeature,
    subject: &str,
    capability_code: &str,
    capability_message: &str,
) -> Option<String> {
    let Some(runner) = runner else {
        return Some(format!(
            "runner_replaced: Exact Runner disappeared before {subject} dispatch"
        ));
    };
    if runner.runner_instance_id != runner_instance_id {
        return Some(format!(
            "runner_replaced: Exact Runner changed before {subject} dispatch"
        ));
    }
    (!runner.runner_features.supports(required))
        .then(|| format!("{capability_code}: {capability_message}"))
}

impl ProjectDispatchFence {
    fn rejection(
        &self,
        operation: &RunnerOperation,
        runner: Option<&RunnerRecord>,
    ) -> Option<String> {
        let stale_project = || {
            format!(
                "stale_project: target project {} is no longer registered at the resolved path",
                self.project_id
            )
        };
        let Some(runner) = runner else {
            return Some(stale_project());
        };
        if self
            .runner_instance_id
            .as_ref()
            .is_some_and(|expected| runner.runner_instance_id != *expected)
        {
            return Some("stale_runner: target Runner changed before project file dispatch".into());
        }
        if runner.owner != self.owner {
            return Some("stale_authority: target Runner owner changed before dispatch".into());
        }
        let required = match operation {
            RunnerOperation::File(RunnerFileOperation::Read(_)) => RunnerFeature::FileRead,
            RunnerOperation::Project(op)
                if matches!(
                    op.kind,
                    RunnerProjectOperationKind::GitBlob | RunnerProjectOperationKind::GitLog
                ) =>
            {
                RunnerFeature::GitReadNativeV1
            }
            _ => RunnerFeature::FileWrite,
        };
        if !runner.runner_features.supports(required) {
            return Some(format!(
                "stale_authority: target Runner no longer advertises {} before dispatch",
                required.as_wire_name()
            ));
        }
        if matches!(
            operation,
            RunnerOperation::File(RunnerFileOperation::Read(payload)) if payload.sub_repo.is_some()
        ) && !runner
            .runner_features
            .supports(RunnerFeature::SubRepoFileReadV1)
        {
            return Some(format!(
                "stale_authority: target Runner no longer advertises {} before dispatch",
                RunnerFeature::SubRepoFileReadV1.as_wire_name()
            ));
        }
        (!runner.projects.iter().any(|project| {
            !project.disabled && project.id == self.project_id && project.path == self.cwd
        }))
        .then(stale_project)
    }
}
