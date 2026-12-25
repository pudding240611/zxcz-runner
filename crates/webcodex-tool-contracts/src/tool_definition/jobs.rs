use super::RunnerCapabilityRequirement::{Shell, StructuredProcess};
use super::ToolVisibility::ModelVisible;
use super::{
    adaptive_runtime_direct, model_spec, permission_risk, ToolDeclaration, ToolDefinition,
    PERMISSION_RISK_JOB, TOOL_CATEGORY_EXECUTION, TOOL_CATEGORY_JOB,
};
use crate::metadata::{
    ToolPathHint::None as NoPath,
    ToolRisk::{JobRun, Read},
    JOB_RUN, PROJECT_READ, RUNTIME_READ, TOOL_PROVIDER_CONTROL, TOOL_PROVIDER_NATIVE,
    TOOL_PROVIDER_RUNNER,
};

pub(super) const EXECUTION_DEFINITIONS: &[ToolDefinition] = &[
    adaptive_runtime_direct(
        model_spec(
            ToolDeclaration {
                name: "run_process",
                audit: super::ToolAuditPolicy::TYPED_CANONICAL
                    .session_input(super::ToolAuditSessionInputPolicy::OmitTopLevel(&[
                        "executable",
                        "args",
                        "stdin",
                        "process_summary",
                    ]))
                    .execution(super::ToolAuditExecutionPolicy::DIRECT_ARGV_TEST_COUNTS),
                visibility: ModelVisible,
                category: TOOL_CATEGORY_EXECUTION,
                runner_capability: Some(StructuredProcess),
                provider_id: TOOL_PROVIDER_RUNNER,
                semantic: super::ToolSemanticContract {
                    effect: super::ToolEffect::Execute,
                    risk: JobRun,
                    approval: super::ToolApprovalPolicy::Standard,
                    idempotency: super::ToolIdempotency::NonIdempotent,
                },
                required_scope: Some(JOB_RUN),
                requires_project: true,
                path_hint: NoPath,
                destructive: true,
                shell_like: true,
                session_evidence: super::ToolSessionEvidencePolicy::NONE,
            }.define(),
            "Run native executable literal argv under Runner ownership; run_shell takes shell grammar. Pending: retain returned Job/continuation; observe_jobs for Job recovery. Never redispatch pending or outcome_unknown; inspect existing execution. Runner replacement cannot inherit it.",
        ).with_discovery_keywords(&["start", "run", "execute", "executable", "literal", "arguments", "argv", "program", "command", "启动", "运行", "执行", "程序", "字面量", "参数", "命令"])
        .with_execution(super::ToolExecutionContract::new(
            super::ToolExecutionForm::NativeArgv,
            super::ToolExecutionLifetime::Runner,
            super::ToolExecutionStart::SyncFirst,
            super::ToolExecutionContinuation::ObserveJobs,
        )),
        70,
        super::ToolDirectReason::CoreWorkflow,
    ),
    adaptive_runtime_direct(
        model_spec(
            ToolDeclaration {
                name: "run_shell",
                audit: super::ToolAuditPolicy::TYPED_CANONICAL
                    .session_input(super::ToolAuditSessionInputPolicy::OmitTopLevel(&[
                        "command",
                        "command_summary",
                    ]))
                    .execution(super::ToolAuditExecutionPolicy::TEST_COUNTS),
                visibility: ModelVisible,
                category: TOOL_CATEGORY_EXECUTION,
                runner_capability: Some(Shell),
                provider_id: TOOL_PROVIDER_RUNNER,
                semantic: super::ToolSemanticContract {
                    effect: super::ToolEffect::Execute,
                    risk: JobRun,
                    approval: super::ToolApprovalPolicy::Standard,
                    idempotency: super::ToolIdempotency::NonIdempotent,
                },
                required_scope: Some(JOB_RUN),
                requires_project: true,
                path_hint: NoPath,
                destructive: true,
                shell_like: true,
                session_evidence: super::ToolSessionEvidencePolicy::NONE,
            }.define(),
            "Run shell grammar or a short related command chain; run_process takes literal argv. Local Jobs are Runner-owned. Pending: retain returned Job/continuation; observe_jobs for Job recovery. Never redispatch pending or outcome_unknown; inspect existing execution. Prefer structured source editors. Runner replacement cannot inherit local Jobs.",
        ).with_discovery_keywords(&["run", "execute", "shell", "command", "pipeline", "pipes", "terminal", "bash", "powershell", "运行", "执行", "命令", "管道", "终端"])
        .with_execution(super::ToolExecutionContract::new(
            super::ToolExecutionForm::ShellCommand,
            super::ToolExecutionLifetime::Runner,
            super::ToolExecutionStart::SyncFirst,
            super::ToolExecutionContinuation::ObserveJobs,
        )),
        75,
        super::ToolDirectReason::CoreWorkflow,
    ),
    permission_risk(
        model_spec(
            ToolDeclaration {
                name: "stop_job",
                audit: super::ToolAuditPolicy::TYPED_CANONICAL,
                visibility: ModelVisible,
                category: TOOL_CATEGORY_JOB,
                runner_capability: None,
                provider_id: TOOL_PROVIDER_NATIVE,
                semantic: super::ToolSemanticContract {
                    effect: super::ToolEffect::Mutate,
                    risk: JobRun,
                    approval: super::ToolApprovalPolicy::Standard,
                    idempotency: super::ToolIdempotency::DesiredState,
                },
                required_scope: Some(JOB_RUN),
                requires_project: true,
                path_hint: NoPath,
                destructive: true,
                shell_like: false,
                session_evidence: super::ToolSessionEvidencePolicy::NONE,
            }.define(),
            "Stop one existing WebCodex Job by job_id. Requires confirm=true and preserves project/session ownership; log bodies are not returned.",
        ).with_discovery_keywords(&["cancel", "stop", "terminate", "job", "process", "取消", "停止", "终止", "作业", "进程"]),
        PERMISSION_RISK_JOB,
    ),
    adaptive_runtime_direct(
        model_spec(
            ToolDeclaration {
                name: "observe_jobs",
                audit: super::ToolAuditPolicy::TYPED_CANONICAL
                    .session_input(super::ToolAuditSessionInputPolicy::ObserveJobs),
                visibility: ModelVisible,
                category: TOOL_CATEGORY_JOB,
                runner_capability: None,
                provider_id: TOOL_PROVIDER_NATIVE,
                semantic: super::ToolSemanticContract {
                    effect: super::ToolEffect::Observe,
                    risk: Read,
                    approval: super::ToolApprovalPolicy::None,
                    idempotency: super::ToolIdempotency::PureRead,
                },
                required_scope: Some(RUNTIME_READ),
                requires_project: false,
                path_hint: NoPath,
                destructive: false,
                shell_like: false,
                session_evidence: super::ToolSessionEvidencePolicy::NONE,
            }.define()
            .with_activity(
                super::ToolActivityPresentation::Transport,
                super::ToolActivityInteraction::Meaningful,
            )
            .with_host_orchestration_hint(
                super::ToolHostOrchestrationHint::sequential().with_native_batch_field("items"),
            ),
            "Read Jobs by job_id or observation_ref; no list_jobs needed. wait_secs defaults to 0; wake_on defaults to terminal, waiting without a token. change/meaningful_change need after_observation_token to wait. Reuse observation_token as after_observation_token for incremental logs. Terminal is not success: inspect exit status. Never redispatch to observe.",
        ).with_discovery_keywords(&["observe", "poll", "job", "progress", "output", "logs", "status", "观察", "作业", "进度", "输出", "日志", "状态"]),
        80,
        super::ToolDirectReason::CoreWorkflow,
    ),
];

pub(super) const LISTING_DEFINITIONS: &[ToolDefinition] = &[
    adaptive_runtime_direct(model_spec(
        ToolDeclaration {
            name: "list_jobs",
            audit: super::ToolAuditPolicy::TYPED_CANONICAL.session_input(
                super::ToolAuditSessionInputPolicy::OmitTopLevel(&["project", "session_id"]),
            ),
            visibility: ModelVisible,
            category: TOOL_CATEGORY_JOB,
            runner_capability: None,
            provider_id: TOOL_PROVIDER_NATIVE,
            semantic: super::ToolSemanticContract {
                effect: super::ToolEffect::Observe,
                risk: Read,
                approval: super::ToolApprovalPolicy::None,
                idempotency: super::ToolIdempotency::PureRead,
            },
            required_scope: Some(RUNTIME_READ),
            requires_project: false,
            path_hint: NoPath,
            destructive: false,
            shell_like: false,
            session_evidence: super::ToolSessionEvidencePolicy::NONE,
        }.define()
        .with_activity(
            super::ToolActivityPresentation::Support,
            super::ToolActivityInteraction::Meaningful,
        ),
        "Recovery and inventory primitive for caller-visible Jobs, not the normal continuation step. Exact project/session_id/status filters combine with AND before limit; no stdout/stderr bodies. Known Job: retain its identity/continuation and use observe_jobs for logs/details/recovery; do not list first or poll inventory.",
    ).with_discovery_keywords(&["list", "background", "jobs", "tasks", "running", "列出", "后台", "作业", "任务", "运行"]), 79, super::ToolDirectReason::CoreWorkflow),
    model_spec(
        ToolDeclaration {
            name: "fence_execution_requests",
            audit: super::ToolAuditPolicy::TYPED_CANONICAL,
            visibility: ModelVisible,
            category: TOOL_CATEGORY_JOB,
            runner_capability: None,
            provider_id: TOOL_PROVIDER_CONTROL,
            semantic: super::ToolSemanticContract {
                effect: super::ToolEffect::Mutate,
                risk: Read,
                approval: super::ToolApprovalPolicy::None,
                idempotency: super::ToolIdempotency::Keyed,
            },
            required_scope: Some(PROJECT_READ),
            requires_project: true,
            path_hint: NoPath,
            destructive: false,
            shell_like: false,
            session_evidence: super::ToolSessionEvidencePolicy::NONE,
        }.define()
        .with_activity(
            super::ToolActivityPresentation::Support,
            super::ToolActivityInteraction::NonMeaningful,
        ),
        "Atomically inspect and tombstone-fence 1..32 execution client_request_id entries for one exact Project. Existing admissions return their exact recorded state, admission_seq, and job_id when assigned. Absent entries return fenced_not_admitted (sent_after_seq >= min_retained_seq) or evicted_unknown (earlier history evicted) and insert a durable fenced_cancelled tombstone when capacity allows; if unresolved executions fill all slots, evicted_unknown returns admission_seq: null without inserting a tombstone. Never retries or dispatches commands.",
    ).with_discovery_keywords(&["fence", "execution", "tombstone", "request", "recovery", "围栏", "执行", "恢复"]),
];
