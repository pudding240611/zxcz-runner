use super::RunnerCapabilityRequirement::{Shell, StructuredProcess};
use super::ToolVisibility::{ModelHidden, ModelVisible};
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
        "Atomically inspect and tombstone-fence 1..32 execution client_request_id entries for one exact Project. Existing admissions return their exact recorded state, admission_seq, and job_id when assigned. Absent entries insert a durable fenced_cancelled tombstone in the same SQLite IMMEDIATE transaction and return fenced_not_admitted when sent_after_seq >= min_retained_seq, or evicted_unknown when earlier history was evicted. Prevents late in-flight execution requests from starting after cancellation or recovery; never retries or dispatches commands.",
    ).with_discovery_keywords(&["fence", "execution", "tombstone", "request", "recovery", "围栏", "执行", "恢复"]),
    adaptive_runtime_direct(model_spec(
            ToolDeclaration {
                name: "present_job_terminal_continuation",
                audit: super::ToolAuditPolicy::typed_fields(&[
                    super::ToolAuditResultField::pointer("wait_id", "/job_terminal_continuation/wait_id"),
                    super::ToolAuditResultField::pointer("job_id", "/job_terminal_continuation/job_id"),
                    super::ToolAuditResultField::pointer("state", "/job_terminal_continuation/state"),
                    super::ToolAuditResultField::pointer("delivery_state", "/job_terminal_continuation/delivery_state"),
                    super::ToolAuditResultField::pointer("automatic_resume_available", "/job_terminal_continuation/automatic_resume_available"),
                    super::ToolAuditResultField::value("error_kind"),
                ]),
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
            }.define(),
            "Present one exact caller-owned still-waiting Job terminal wait as a bounded MCP App continuation card through this dedicated callable, not call_runtime_tool. Use this only when no independent work remains and progress is blocked on that terminal transition. After successful presentation, produce a normal final assistant response and let the current turn finalize promptly; the card/tool result alone does not end the assistant turn. Do not keep polling or wait for the later follow-up in that presenting turn. An already-triggered wait should be handled in the current turn instead. Requires explicit wait_id, independently re-authorizes the wait and underlying Job visibility, never infers identity from Project, Session, ClientWindow, peer identity, credential, or recent activity, and never changes Job execution or terminal truth. Automatic readiness requires a separately verified unattended Host and an exact live authorized binding; dispatch acceptance is not a fresh turn or completed consume. Uncertain delivery is not permission to resend or retry execution.",
        ), 78, super::ToolDirectReason::Continuation),

    ToolDeclaration {
        name: "bind_job_terminal_continuation",
        audit: super::ToolAuditPolicy::typed_fields(&[
            super::ToolAuditResultField::pointer("wait_id", "/job_terminal_continuation/wait_id"),
            super::ToolAuditResultField::pointer("job_id", "/job_terminal_continuation/job_id"),
            super::ToolAuditResultField::pointer("delivery_state", "/job_terminal_continuation/delivery_state"),
            super::ToolAuditResultField::value("state_changed"),
            super::ToolAuditResultField::value("error_kind"),
        ]),
        visibility: ModelHidden,
        category: TOOL_CATEGORY_JOB,
        runner_capability: None,
        provider_id: TOOL_PROVIDER_NATIVE,
        semantic: super::ToolSemanticContract {
            effect: super::ToolEffect::Mutate,
            risk: Read,
            approval: super::ToolApprovalPolicy::None,
            idempotency: super::ToolIdempotency::DesiredState,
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
        super::ToolActivityInteraction::NonMeaningful,
    ),
    ToolDeclaration {
        name: "get_job_terminal_continuation_state",
        audit: super::ToolAuditPolicy::typed_fields(&[
            super::ToolAuditResultField::pointer("wait_id", "/job_terminal_continuation/wait_id"),
            super::ToolAuditResultField::pointer("job_id", "/job_terminal_continuation/job_id"),
            super::ToolAuditResultField::pointer("state", "/job_terminal_continuation/state"),
            super::ToolAuditResultField::pointer("delivery_state", "/job_terminal_continuation/delivery_state"),
            super::ToolAuditResultField::value("error_kind"),
        ]),
        visibility: ModelHidden,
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
        super::ToolActivityInteraction::NonMeaningful,
    ),
    ToolDeclaration {
        name: "prepare_job_terminal_continuation",
        audit: super::ToolAuditPolicy::typed_fields(&[
            super::ToolAuditResultField::value("wait_id"),
            super::ToolAuditResultField::value("job_id"),
            super::ToolAuditResultField::value("attempt_id"),
            super::ToolAuditResultField::value("delivery_state"),
            super::ToolAuditResultField::value("dispatch_observation"),
            super::ToolAuditResultField::value("state_changed"),
            super::ToolAuditResultField::value("error_kind"),
        ]),
        visibility: ModelHidden,
        category: TOOL_CATEGORY_JOB,
        runner_capability: None,
        provider_id: TOOL_PROVIDER_NATIVE,
        semantic: super::ToolSemanticContract {
            effect: super::ToolEffect::Mutate,
            risk: Read,
            approval: super::ToolApprovalPolicy::None,
            idempotency: super::ToolIdempotency::FencedReplay,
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
        super::ToolActivityInteraction::NonMeaningful,
    ),
    ToolDeclaration {
        name: "finish_job_terminal_continuation",
        audit: super::ToolAuditPolicy::typed_fields(&[
            super::ToolAuditResultField::value("wait_id"),
            super::ToolAuditResultField::value("job_id"),
            super::ToolAuditResultField::value("attempt_id"),
            super::ToolAuditResultField::value("delivery_state"),
            super::ToolAuditResultField::value("dispatch_observation"),
            super::ToolAuditResultField::value("state_changed"),
            super::ToolAuditResultField::value("error_kind"),
        ]),
        visibility: ModelHidden,
        category: TOOL_CATEGORY_JOB,
        runner_capability: None,
        provider_id: TOOL_PROVIDER_NATIVE,
        semantic: super::ToolSemanticContract {
            effect: super::ToolEffect::Mutate,
            risk: Read,
            approval: super::ToolApprovalPolicy::None,
            idempotency: super::ToolIdempotency::FencedReplay,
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
        super::ToolActivityInteraction::NonMeaningful,
    ),
    ToolDeclaration {
        name: "unbind_job_terminal_continuation",
        audit: super::ToolAuditPolicy::typed_fields(&[
            super::ToolAuditResultField::pointer("wait_id", "/job_terminal_continuation/wait_id"),
            super::ToolAuditResultField::pointer("job_id", "/job_terminal_continuation/job_id"),
            super::ToolAuditResultField::pointer("delivery_state", "/job_terminal_continuation/delivery_state"),
            super::ToolAuditResultField::value("state_changed"),
            super::ToolAuditResultField::value("error_kind"),
        ]),
        visibility: ModelHidden,
        category: TOOL_CATEGORY_JOB,
        runner_capability: None,
        provider_id: TOOL_PROVIDER_NATIVE,
        semantic: super::ToolSemanticContract {
            effect: super::ToolEffect::Mutate,
            risk: Read,
            approval: super::ToolApprovalPolicy::None,
            idempotency: super::ToolIdempotency::FencedReplay,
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
        super::ToolActivityInteraction::NonMeaningful,
    ),
    ToolDeclaration {
        name: "read_job_tail",
        audit: super::ToolAuditPolicy::TYPED_CANONICAL,
        visibility: ModelHidden,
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
    }.define(),
];
