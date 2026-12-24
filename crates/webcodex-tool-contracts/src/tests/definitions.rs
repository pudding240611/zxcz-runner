use super::*;

#[test]
fn tool_definition_source_has_no_module_wide_dead_code_allowance() {
    let source = include_str!("../tool_definition.rs");
    assert!(
        !source.contains("#![allow(dead_code)]"),
        "tool_definition.rs must not use a module-wide dead_code allowance"
    );
}

#[test]
fn tool_definition_helpers_preserve_order_lookup_and_hidden_partition() {
    // Exact registration sets are owned by the exhaustive registration test;
    // this test covers ordering and helper APIs rather than repeating set checks.
    let definition_order = tool_definitions()
        .map(|definition| definition.name)
        .collect::<Vec<_>>();
    let hidden_names = model_hidden_tool_names().collect::<BTreeSet<_>>();
    let definition_hidden_names = tool_definitions()
        .filter(|definition| definition.visibility.is_model_hidden())
        .map(|definition| definition.name)
        .collect::<BTreeSet<_>>();
    for name in known_tool_names() {
        assert!(
            lookup_tool_definition(name).is_some(),
            "{name} missing ToolDefinition lookup"
        );
    }
    assert_eq!(definition_order, known_tool_names().collect::<Vec<_>>());
    assert_eq!(hidden_names, definition_hidden_names);

    let specs = registered_tool_specs();
    let spec_order = specs
        .iter()
        .map(|spec| spec.name.clone())
        .collect::<Vec<_>>();
    let visible_definition_order = model_visible_tool_definitions()
        .map(|definition| definition.name.to_string())
        .collect::<Vec<_>>();
    assert_eq!(visible_definition_order, spec_order);
    assert_eq!(registered_tool_names(), visible_definition_order);
}

#[test]
fn experimental_code_mode_is_absent_without_feature() {
    for name in [
        "execute_code_mode",
        "execute_effectful_code_mode",
        "execute_mutating_code_mode",
    ] {
        assert!(lookup_tool_definition(name).is_none(), "{name}");
        assert!(!known_tool_names().any(|known| known == name), "{name}");
        assert!(
            !registered_tool_specs().iter().any(|spec| spec.name == name),
            "{name}"
        );
        assert!(group_tool_names_by_category([name]).is_empty());
        assert!(
            TOOL_MANIFEST_INTENTS
                .iter()
                .all(|intent| !intent.tools.contains(&name)),
            "{name}"
        );
        assert!(
            TOOL_RECOMMENDED_FLOWS
                .iter()
                .all(|flow| !flow.tools.contains(&name)),
            "{name}"
        );
        assert!(!is_adaptive_runtime_direct_tool(name), "{name}");
    }
}

#[test]
fn final_changes_requires_the_typed_internal_posix_runner_capability() {
    for name in ["present_work_result", "read_changed_file_diff"] {
        let requirement = runtime_tool_runner_capability(name)
            .unwrap_or_else(|| panic!("{name} must require its real Runner execution capability"));
        assert_eq!(
            requirement,
            RunnerCapabilityRequirement::InternalPosixScript
        );
        assert_eq!(requirement.label(), "internal_posix_script");
        assert_eq!(
            requirement.registry_capabilities(),
            &["internal_posix_script"]
        );
    }
}

#[test]
fn tool_definitions_are_activity_semantics_ssot() {
    use ToolActivityInteraction::{Meaningful, NonMeaningful};
    use ToolActivityKind::{Edit, None as NoKind, Read, Review, Run, Search};
    use ToolActivityPresentation::{Support, Transport, Work};

    for (name, presentation, interaction, kind) in [
        ("read_files", Work, Meaningful, Read),
        ("search_project_texts", Work, Meaningful, Search),
        ("edit_project_files", Work, Meaningful, Edit),
        ("run_process", Work, Meaningful, Run),
        ("run_shell", Work, Meaningful, Run),
        ("read_workspace_changes", Work, Meaningful, Review),
        ("finish_coding_task", Work, Meaningful, Review),
        ("observe_jobs", Transport, Meaningful, NoKind),
        ("list_jobs", Support, Meaningful, NoKind),
        ("read_session_handoff", Support, Meaningful, NoKind),
        ("get_session_handoff_state", Support, NonMeaningful, NoKind),
        ("work_on_project", Support, Meaningful, NoKind),
        ("read_validation_summary", Support, Meaningful, NoKind),
        ("get_runtime_status", Support, NonMeaningful, NoKind),
        ("read_tool_manifest", Support, NonMeaningful, NoKind),
        ("sync_goal_plan", Transport, NonMeaningful, NoKind),
        (
            "bootstrap_agent_conversation",
            Transport,
            NonMeaningful,
            NoKind,
        ),
        ("consume_agent_wake", Transport, NonMeaningful, NoKind),
        (
            "get_agent_continuation_state",
            Transport,
            NonMeaningful,
            NoKind,
        ),
    ] {
        assert_eq!(
            runtime_tool_activity_semantics(name),
            ToolActivitySemantics {
                presentation,
                interaction,
                kind,
            },
            "{name}"
        );
    }

    for name in [
        "get_runtime_status",
        "list_tools",
        "list_runners",
        "list_projects",
        "read_tool_manifest",
        "read_tool_trace",
        "sync_goal_plan",
        "bootstrap_agent_conversation",
        "consume_agent_wake",
        "get_work_result_state",
        "send_work_result_message",
        "get_session_handoff_state",
        "get_agent_wait_state",
        "bind_agent_continuation",
        "recover_agent_continuation_endpoint",
        "get_agent_continuation_state",
        "acquire_agent_continuation_wake",
        "prepare_agent_continuation_wake",
        "finish_agent_continuation_wake",
        "unbind_agent_continuation",
        "bind_job_terminal_continuation",
        "get_job_terminal_continuation_state",
        "prepare_job_terminal_continuation",
        "finish_job_terminal_continuation",
        "unbind_job_terminal_continuation",
    ] {
        assert_eq!(
            runtime_tool_activity_interaction(name),
            NonMeaningful,
            "legacy non-meaningful behavior changed for {name}"
        );
    }

    assert_eq!(
        runtime_tool_activity_semantics("unknown_open_world_tool"),
        ToolActivitySemantics {
            presentation: Work,
            interaction: Meaningful,
            kind: NoKind,
        },
        "unknown names must preserve the legacy conservative meaningful default"
    );

    let hidden = lookup_tool_definition("read_job_tail").expect("read_job_tail definition");
    assert!(hidden.visibility.is_model_hidden());
    let hidden_activity = hidden.activity_semantics();
    assert_eq!(hidden_activity.presentation, Work);
    assert_eq!(hidden_activity.interaction, Meaningful);
}

#[test]
fn execution_selection_contract_is_canonical_closed_and_sparse() {
    use ToolExecutionContinuation::ObserveJobs;
    use ToolExecutionForm::{NativeArgv, ShellCommand};
    use ToolExecutionLifetime::Runner;
    use ToolExecutionStart::SyncFirst;

    let cases = [
        (
            "run_process",
            ToolExecutionContract::new(NativeArgv, Runner, SyncFirst, ObserveJobs),
        ),
        (
            "run_shell",
            ToolExecutionContract::new(ShellCommand, Runner, SyncFirst, ObserveJobs),
        ),
    ];
    for (name, expected) in cases {
        let definition = lookup_tool_definition(name).unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(definition.execution, Some(expected), "{name}");
        assert_eq!(
            runtime_tool_execution_contract(name),
            Some(expected),
            "{name}"
        );
    }

    for name in [
        "read_files",
        "edit_project_files",
        "read_workspace_changes",
        "observe_jobs",
        "stop_job",
    ] {
        assert_eq!(runtime_tool_execution_contract(name), None, "{name}");
    }
}

#[test]
fn host_orchestration_hints_are_static_guidance_independent_from_nested_composition() {
    use ToolCompositionPolicy::{Denied, Parallel, Sequential};
    use ToolHostConcurrencyHint::{IndependentParallelRead, Sequential as HostSequential};

    let cases = [
        (
            "read_files",
            Parallel,
            IndependentParallelRead,
            Some("items"),
            false,
        ),
        (
            "search_project_texts",
            Parallel,
            IndependentParallelRead,
            Some("queries"),
            false,
        ),
        (
            "get_git_status",
            Parallel,
            IndependentParallelRead,
            None,
            false,
        ),
        (
            "get_runtime_status",
            Denied,
            IndependentParallelRead,
            None,
            false,
        ),
        (
            "edit_project_files",
            Sequential,
            HostSequential,
            Some("changes"),
            false,
        ),
        ("observe_jobs", Denied, HostSequential, Some("items"), false),
    ];

    for (name, composition, concurrency, native_batch_field, compound_preferred) in cases {
        let definition = lookup_tool_definition(name).unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(definition.composition, composition, "{name}");
        assert_eq!(
            definition.host_orchestration.concurrency, concurrency,
            "{name}"
        );
        assert_eq!(
            definition.host_orchestration.native_batch_field, native_batch_field,
            "{name}"
        );
        assert_eq!(
            definition.host_orchestration.compound_preferred, compound_preferred,
            "{name}"
        );
        assert_eq!(
            runtime_tool_host_orchestration_hint(name),
            definition.host_orchestration,
            "{name}"
        );
    }

    assert_eq!(
        runtime_tool_host_orchestration_hint("unknown_tool"),
        ToolHostOrchestrationHint::UNSPECIFIED
    );
}

#[test]
fn every_runtime_tool_has_an_explicit_fail_closed_audit_contract() {
    for definition in tool_definitions() {
        assert_eq!(
            runtime_tool_audit_policy(definition.name),
            Some(definition.audit_policy()),
            "{} audit policy must resolve only through ToolDefinition",
            definition.name
        );
        assert!(
            matches!(
                definition.audit_policy().request,
                ToolAuditRequestPolicy::Typed | ToolAuditRequestPolicy::TypedDropNullValues
            ),
            "{} request audit must use the typed canonical boundary",
            definition.name
        );
        if let ToolAuditResultPolicy::Fields(fields) = definition.audit_policy().result {
            assert!(
                !fields.is_empty(),
                "{} narrowed result audit must declare at least one bounded field",
                definition.name
            );
        }
        match definition.audit_policy().session_input {
            ToolAuditSessionInputPolicy::OmitTopLevel(fields) => assert!(
                !fields.is_empty(),
                "{} Session input omission policy must name at least one field",
                definition.name
            ),
            ToolAuditSessionInputPolicy::Bounded
            | ToolAuditSessionInputPolicy::SearchProjectTexts
            | ToolAuditSessionInputPolicy::SearchAndRead
            | ToolAuditSessionInputPolicy::ObserveJobs => {}
        }
        match definition.audit_policy().context {
            ToolAuditContextPolicy::ResultProjection => assert!(
                matches!(
                    definition.audit_policy().result,
                    ToolAuditResultPolicy::Fields(_)
                ),
                "{} may reuse Session context only from a bounded field result projection",
                definition.name
            ),
            ToolAuditContextPolicy::Fields(fields) => assert!(
                !fields.is_empty(),
                "{} Session context policy must declare at least one bounded field",
                definition.name
            ),
            ToolAuditContextPolicy::Omit
            | ToolAuditContextPolicy::WorkingTreeStatus
            | ToolAuditContextPolicy::TaskOutputs => {}
        }
        if definition.audit_policy().execution.detail == ToolAuditExecutionDetail::Omit {
            assert_eq!(
                definition.audit_policy().execution.shell,
                ToolAuditExecutionShell::Output,
                "{} omitted execution evidence must not declare synthetic shell provenance",
                definition.name
            );
        }
    }

    assert_eq!(runtime_tool_audit_policy("unknown_open_world_tool"), None);
    assert_eq!(runtime_tool_audit_policy("start_coding_task"), None);
}

#[test]
fn stop_job_preserves_one_canonical_effect() {
    let definition = lookup_tool_definition("stop_job").unwrap();
    assert_eq!(
        tool_definitions()
            .filter(|item| item.name == "stop_job")
            .count(),
        1
    );
    assert_eq!(definition.adaptive_runtime_direct_rank(), None);

    assert_eq!(definition.metadata.effect, ToolEffect::Mutate);
    assert_eq!(definition.metadata.risk, ToolRisk::JobRun);
    assert_eq!(definition.metadata.approval, ToolApprovalPolicy::Standard);
    assert_eq!(
        definition.metadata.idempotency,
        ToolIdempotency::DesiredState
    );
    assert_eq!(
        definition.metadata.authority,
        ToolAuthorityPolicy::Require(JOB_RUN)
    );

    assert!(lookup_tool_definition("cancel_job").is_none());
    assert!(lookup_tool_definition("manage_jobs").is_none());
    let schema = input_schema_for_tool("stop_job");
    let properties = schema["properties"].as_object().unwrap();
    assert_eq!(properties.len(), 4);
    for key in ["project", "job_id", "session_id", "confirm"] {
        assert!(properties.contains_key(key));
    }
    for name in [
        "read_files",
        "search_project_texts",
        "get_git_status",
        "edit_project_files",
    ] {
        let schema = input_schema_for_tool(name);
        let properties = schema["properties"].as_object().unwrap();
        for forbidden in [
            "observe_job",
            "job_id",
            "cancel_job",
            "wait_job",
            "job_control",
        ] {
            assert!(
                !properties.contains_key(forbidden),
                "{name} gained {forbidden}"
            );
        }
    }
}

#[test]
fn agent_continuation_setup_descriptions_are_self_guiding_and_individually_reviewable() {
    let description = |name: &str| {
        lookup_tool_definition(name)
            .unwrap_or_else(|| panic!("missing ToolDefinition {name}"))
            .model_spec
            .expect("retained domain description")
            .description
    };
    let create = description("create_agent_identity");
    assert!(create.contains("first setup step"));
    assert!(create.contains("rotate_agent_continuation_endpoint"));
    assert!(create.contains("present_agent_continuation"));
    let rotate = description("rotate_agent_continuation_endpoint");
    assert!(rotate.contains("first-time durable continuation setup"));
    assert!(rotate.contains("present_agent_continuation"));
    assert!(rotate.contains("does not establish a Host binding"));
    let present = description("present_agent_continuation");
    assert!(present.contains(
        "create_agent_identity -> rotate_agent_continuation_endpoint -> present_agent_continuation"
    ));
    assert!(present.contains("normal final assistant response"));
    assert!(present.contains("let the current turn finalize promptly"));
    assert!(present.contains("card/tool result alone does not end the assistant turn"));
    assert!(present.contains("Do not wait for readiness in that presenting turn"));
    let job = description("present_job_terminal_continuation");
    assert!(job.contains("normal final assistant response"));
    assert!(job.contains("card/tool result alone does not end the assistant turn"));
    assert!(job.contains("Uncertain delivery is not permission to resend"));
    assert!(present.contains("production_auto_resume_available"));
    assert!(present.contains("not production auto-resume readiness"));

    assert!(
        lookup_tool_definition("create_agent_identity")
            .unwrap()
            .requires_individual_host_review(),
        "identity creation exposes its own schema and effects for Host review"
    );
    assert_eq!(
        lookup_tool_definition("present_agent_continuation")
            .unwrap()
            .adaptive_runtime_direct_reason(),
        Some(crate::tool_definition::ToolDirectReason::Continuation)
    );
    assert!(lookup_tool_definition("rotate_agent_continuation_endpoint")
        .unwrap()
        .requires_individual_host_review());
}

#[test]
fn individual_host_review_is_bounded_to_the_nine_goal_continuation_operations() {
    let mut actual = crate::tool_definition::tool_definitions()
        .filter(|definition| definition.requires_individual_host_review())
        .map(|definition| definition.name)
        .collect::<Vec<_>>();
    let mut expected = vec![
        "create_agent_identity",
        "rotate_agent_continuation_endpoint",
        "list_agent_identities",
        "prepare_goal_workflow",
        "get_goal",
        "checkpoint_goal",
        "update_goal",
        "bootstrap_agent_conversation",
        "consume_agent_wake",
    ];
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    for name in expected {
        let definition = lookup_tool_definition(name).unwrap();
        assert!(definition.adaptive_runtime_direct_rank().is_some());
        assert_eq!(
            definition.adaptive_runtime_direct_reason(),
            Some(crate::tool_definition::ToolDirectReason::HostReview)
        );
        assert_eq!(
            definition.requires_permission(),
            !definition.is_read_like(),
            "{name}"
        );
    }
}

#[test]
fn retired_endpoint_name_is_absent_from_every_tool_surface() {
    assert!(lookup_tool_definition("attach_agent_endpoint").is_none());
    assert!(!known_tool_names().any(|name| name == "attach_agent_endpoint"));
    assert!(!registered_tool_specs()
        .iter()
        .any(|spec| spec.name == "attach_agent_endpoint"));
    let canonical = lookup_tool_definition("rotate_agent_continuation_endpoint").unwrap();
    assert!(canonical.visibility.is_model_visible());
    assert!(canonical.requires_individual_host_review());
}

#[test]
fn continuation_presentations_are_direct_without_promoting_durable_waits() {
    use crate::tool_definition::ToolDirectReason;
    for (name, visible, category, effect) in [
        (
            "wait_for_agent_events",
            true,
            TOOL_CATEGORY_AGENT_WAIT,
            ToolEffect::Mutate,
        ),
        (
            "present_agent_continuation",
            true,
            TOOL_CATEGORY_COMMUNICATION,
            ToolEffect::Observe,
        ),
        (
            "present_job_terminal_continuation",
            true,
            TOOL_CATEGORY_JOB,
            ToolEffect::Observe,
        ),
    ] {
        let definition = lookup_tool_definition(name).expect("retained continuation definition");
        assert_eq!(definition.visibility.is_model_visible(), visible, "{name}");
        let presentation = name.starts_with("present_");
        assert_eq!(
            definition.adaptive_runtime_direct_reason(),
            presentation.then_some(ToolDirectReason::Continuation),
            "{name}"
        );
        assert_eq!(
            definition.adaptive_runtime_direct_rank().is_some(),
            presentation,
            "{name}"
        );
        assert_eq!(definition.category, category, "{name}");
        assert_eq!(definition.metadata.effect, effect, "{name}");
        assert!(
            definition.model_spec.is_some(),
            "{name} keeps its domain specification"
        );
        assert_eq!(
            registered_tool_specs().iter().any(|spec| spec.name == name),
            visible,
            "{name}"
        );
        assert_eq!(
            definition.metadata.idempotency,
            if presentation {
                ToolIdempotency::PureRead
            } else {
                ToolIdempotency::Keyed
            },
            "{name}"
        );
    }
}

#[test]
fn adaptive_direct_reason_is_independent_of_domain_and_authority() {
    use crate::tool_definition::{ToolAdaptiveDirectPolicy, ToolDirectReason};

    for (name, reason) in [
        ("read_files", ToolDirectReason::CoreWorkflow),
        ("inspect_project_artifact", ToolDirectReason::CoreWorkflow),
        ("import_host_files", ToolDirectReason::HostIntegration),
        ("present_work_result", ToolDirectReason::Presentation),
        ("present_goal_plan", ToolDirectReason::Presentation),
        ("present_agent_continuation", ToolDirectReason::Continuation),
        (
            "present_job_terminal_continuation",
            ToolDirectReason::Continuation,
        ),
    ] {
        let definition = lookup_tool_definition(name).unwrap();
        assert_eq!(
            definition.adaptive_runtime_direct_reason(),
            Some(reason),
            "{name}"
        );
    }
    assert_eq!(
        lookup_tool_definition("inspect_project_artifact")
            .unwrap()
            .category,
        lookup_tool_definition("import_host_files")
            .unwrap()
            .category
    );
    for original in tool_definitions() {
        for reason in [
            ToolDirectReason::CoreWorkflow,
            ToolDirectReason::HostIntegration,
            ToolDirectReason::Presentation,
            ToolDirectReason::Continuation,
            ToolDirectReason::HostReview,
        ] {
            let mut changed = *original;
            // Only change an existing policy; never admit a hidden/gateway tool.
            changed.adaptive_runtime_direct =
                original
                    .adaptive_runtime_direct
                    .map(|policy| ToolAdaptiveDirectPolicy {
                        rank: policy.rank,
                        reason,
                    });
            assert_eq!(changed.category, original.category);
            assert_eq!(changed.visibility, original.visibility);
            assert_eq!(changed.runner_capability, original.runner_capability);
            assert_eq!(changed.policy, original.policy);
            assert_eq!(changed.audit, original.audit);
            assert_eq!(changed.effect_annotations(), original.effect_annotations());
            assert_eq!(changed.metadata.effect, original.metadata.effect);
            assert_eq!(changed.metadata.risk, original.metadata.risk);
            assert_eq!(changed.metadata.authority, original.metadata.authority);
            assert_eq!(changed.metadata.approval, original.metadata.approval);
            assert_eq!(changed.metadata.idempotency, original.metadata.idempotency);
            assert_eq!(
                changed.adaptive_runtime_direct_rank(),
                original.adaptive_runtime_direct_rank()
            );
        }
    }
    let model_specs = serde_json::to_string(&registered_tool_specs()).unwrap();
    for internal_key in [
        "\"adaptive_runtime_direct\"",
        "\"adaptive_runtime_direct_reason\"",
        "\"ToolDirectReason\"",
    ] {
        assert!(!model_specs.contains(internal_key), "{internal_key}");
    }
}

#[test]
fn adaptive_runtime_direct_declarations_are_visible_ranked_and_unique() {
    let mut seen_ranks = std::collections::BTreeMap::new();
    for definition in tool_definitions() {
        if definition.visibility.is_model_hidden() {
            assert_eq!(
                definition.adaptive_runtime_direct, None,
                "{}",
                definition.name
            );
        }
        let Some(policy) = definition.adaptive_runtime_direct else {
            assert_eq!(definition.adaptive_runtime_direct_rank(), None);
            assert_eq!(definition.adaptive_runtime_direct_reason(), None);
            continue;
        };
        assert_eq!(definition.adaptive_runtime_direct_rank(), Some(policy.rank));
        assert_eq!(
            definition.adaptive_runtime_direct_reason(),
            Some(policy.reason)
        );
        assert!(definition.visibility.is_model_visible());
        assert!(seen_ranks.insert(policy.rank, definition.name).is_none());
    }

    let derived = adaptive_runtime_direct_tool_definitions();
    assert!(!derived.is_empty());
    for pair in derived.windows(2) {
        assert!(pair[0].adaptive_runtime_direct_rank() < pair[1].adaptive_runtime_direct_rank());
    }
    assert_eq!(derived.len(), seen_ranks.len());
    let apply_patch = lookup_tool_definition("apply_patch").expect("apply_patch definition");
    assert!(apply_patch.visibility.is_model_visible());
    assert_eq!(
        apply_patch.adaptive_runtime_direct_rank(),
        None,
        "specialized patching stays off adaptive-direct"
    );
    assert!(
        derived
            .iter()
            .any(|definition| definition.name == "edit_project_files"),
        "canonical ordinary edits must remain adaptive-direct"
    );

    for (name, expected_rank) in [
        ("import_host_files", 55),
        ("inspect_project_artifact", 56),
        ("run_shell", 75),
        ("list_jobs", 79),
        ("observe_jobs", 80),
    ] {
        let definition = derived
            .iter()
            .copied()
            .find(|definition| definition.name == name)
            .unwrap_or_else(|| panic!("{name} must be adaptive-direct"));
        assert_eq!(
            definition.adaptive_runtime_direct_rank(),
            Some(expected_rank)
        );
    }

    for name in [
        "read_workspace_changes",
        "read_session_handoff",
        "run_skill_resource",
        "stop_job",
        "transfer_project_artifact",
        "check_workspace_hygiene",
        "finish_coding_task",
        "check_runner_config",
        "reload_runner_config",
        "save_project_artifact",
        "read_project_artifact_chunk",
        "begin_artifact_upload",
        "upload_artifact_chunk",
        "finish_artifact_upload",
        "abort_artifact_upload",
    ] {
        let definition = lookup_tool_definition(name).expect("model-visible long-tail definition");
        assert!(definition.visibility.is_model_visible(), "{name}");
        assert_eq!(
            definition.adaptive_runtime_direct_rank(),
            None,
            "{name} should stay behind adaptive discovery/gateway"
        );
    }

    for (name, expected_rank, expected_authority) in [
        ("read_session_discussion_summary", 15, RUNTIME_READ),
        ("review_changes", 120, PROJECT_READ),
    ] {
        let definition = derived
            .iter()
            .copied()
            .find(|definition| definition.name == name)
            .unwrap_or_else(|| panic!("{name} must be adaptive-direct"));
        assert_eq!(
            definition.adaptive_runtime_direct_rank(),
            Some(expected_rank)
        );
        assert_eq!(definition.metadata.effect, ToolEffect::Observe);
        assert_eq!(definition.metadata.risk, ToolRisk::Read);
        assert_eq!(definition.metadata.approval, ToolApprovalPolicy::None);
        assert_eq!(definition.metadata.idempotency, ToolIdempotency::PureRead);
        assert_eq!(
            definition.metadata.authority,
            ToolAuthorityPolicy::Require(expected_authority)
        );
    }

    let observe_jobs = registered_tool_specs()
        .into_iter()
        .find(|spec| spec.name == "observe_jobs")
        .expect("observe_jobs ToolSpec");
    let list_jobs = registered_tool_specs()
        .into_iter()
        .find(|spec| spec.name == "list_jobs")
        .expect("list_jobs ToolSpec");
    assert!(observe_jobs.description.contains("no list_jobs needed"));
    assert!(observe_jobs.description.contains("after_observation_token"));
    assert!(observe_jobs.description.contains("wait_secs defaults to 0"));
    assert!(list_jobs
        .description
        .contains("Recovery and inventory primitive"));
    assert!(list_jobs
        .description
        .contains("retain its identity/continuation"));
    assert!(list_jobs
        .description
        .contains("use observe_jobs for logs/details/recovery"));
}

#[test]
fn turn_economy_descriptors_stay_converged_and_bounded() {
    let specs = registered_tool_specs();

    for name in ["run_process", "run_shell"] {
        let spec = spec_named(&specs, name);
        for phrase in [
            "literal argv",
            "shell grammar",
            "Pending: retain returned Job/continuation",
            "observe_jobs for Job recovery",
            "Never redispatch pending or outcome_unknown",
            "inspect existing execution",
            "replacement cannot inherit",
        ] {
            assert!(spec.description.contains(phrase), "{name}: {phrase}");
        }
        for strategy in ["independent work", "Promise.", "Host activation budget"] {
            assert!(!spec.description.contains(strategy), "{name}: {strategy}");
        }
    }

    let observe = spec_named(&specs, "observe_jobs");
    for phrase in [
        "job_id or observation_ref",
        "wait_secs defaults to 0",
        "change/meaningful_change need after_observation_token",
        "Never redispatch to observe",
    ] {
        assert!(
            observe.description.contains(phrase),
            "observe_jobs: {phrase}"
        );
    }
    let list = spec_named(&specs, "list_jobs");
    assert!(list
        .description
        .contains("Recovery and inventory primitive"));
    assert!(list
        .description
        .contains("not the normal continuation step"));
    assert!(list
        .description
        .contains("retain its identity/continuation"));
    assert!(list
        .description
        .contains("use observe_jobs for logs/details/recovery"));

    let edits = spec_named(&specs, "edit_project_files");
    for phrase in [
        "read_files",
        "expected_read_revision",
        "Exact edits fail closed on ambiguity",
        "replace_range",
        "from that snapshot",
        "preflight transactionally",
        "dry_run",
        "review_changes when Git review is useful",
        "task-appropriate validation",
        "outcome_unknown",
    ] {
        assert!(
            edits.description.contains(phrase),
            "edit_project_files: {phrase}"
        );
    }

    for name in [
        "run_process",
        "run_shell",
        "observe_jobs",
        "list_jobs",
        "edit_project_files",
    ] {
        let spec = spec_named(&specs, name);
        assert!(
            spec.description.chars().count() <= MODEL_TOOL_DESCRIPTION_MAX_CHARS,
            "{name} canonical description budget"
        );
    }
}

#[test]
fn tool_definitions_drive_metadata_visibility_and_categories() {
    for definition in tool_definitions() {
        let metadata = definition.metadata();
        let facade_metadata = lookup_tool_metadata(definition.name)
            .copied()
            .unwrap_or_else(|| panic!("{} missing metadata facade entry", definition.name));
        assert_eq!(metadata, facade_metadata);
        assert_eq!(metadata.name, definition.name);
        assert_eq!(
            definition.visibility.is_model_hidden(),
            is_model_hidden_tool_name(definition.name)
        );
        assert_eq!(definition.category, runtime_tool_category(definition.name));
        assert_eq!(definition.metadata().authority, metadata.authority);
    }
}

#[test]
fn operator_extension_families_are_definition_owned_and_registry_derived() {
    use ToolOperatorExtensionFamily::{
        MemoryManagement, MemoryRuntime, SkillManagement, SkillRuntime, TraceDiagnostics,
    };

    let cases: &[(ToolOperatorExtensionFamily, &[&str])] = &[
        (SkillRuntime, &["list_skills", "read_skill_file"]),
        (
            SkillManagement,
            &[
                "list_skill_versions",
                "install_skill",
                "activate_skill",
                "remove_skill_revision",
            ],
        ),
        (MemoryRuntime, &["search_memory", "read_memory"]),
        (
            MemoryManagement,
            &[
                "set_memory",
                "delete_memory",
                "list_memory_scopes",
                "purge_memory_scope",
            ],
        ),
        (TraceDiagnostics, &["read_tool_trace"]),
    ];

    for (family, expected_names) in cases {
        for name in *expected_names {
            assert_eq!(runtime_tool_operator_extension_family(name), Some(*family));
            assert_eq!(
                lookup_tool_definition(name)
                    .and_then(|definition| definition.operator_extension_family),
                Some(*family)
            );
        }

        let actual_names = match family {
            SkillRuntime => skill_runtime_tool_specs(),
            SkillManagement => skill_management_tool_specs(),
            MemoryRuntime => memory_runtime_tool_specs(),
            MemoryManagement => memory_management_tool_specs(),
            TraceDiagnostics => operator_diagnostic_tool_specs(),
        }
        .into_iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>();
        assert_eq!(
            actual_names,
            expected_names
                .iter()
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>()
        );
    }

    for definition in
        tool_definitions().filter(|definition| definition.operator_extension_family.is_some())
    {
        assert!(
            definition.visibility.is_model_hidden(),
            "{} operator extension must remain ModelHidden and surface-gated",
            definition.name
        );
    }

    let declared_names = tool_definitions()
        .filter(|definition| definition.operator_extension_family.is_some())
        .map(|definition| definition.name)
        .collect::<BTreeSet<_>>();
    let registry_names = stateless_operator_extension_tool_specs()
        .into_iter()
        .map(|spec| spec.name)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared_names,
        registry_names.iter().map(String::as_str).collect(),
        "registry operator-extension membership must be derived from ToolDefinition families"
    );

    assert_eq!(runtime_tool_operator_extension_family("run_shell"), None);
    assert_eq!(runtime_tool_operator_extension_family("unknown_tool"), None);
}

#[test]
fn run_skill_resource_contract_distinguishes_live_configured_and_managed_fences() {
    let specs = registered_tool_specs();
    let run_spec = spec_named(&specs, "run_skill_resource")
        .description
        .to_ascii_lowercase();
    for phrase in [
        "configured skills are live resources",
        "expected_definition_revision",
        "resource bytes are read at execution",
        "expected_package_revision",
        "immutable package",
        "package-relative helpers",
        "__file__",
        "requested project cwd",
    ] {
        assert!(
            run_spec.contains(phrase),
            "run_skill_resource ToolSpec must describe {phrase:?}: {run_spec}"
        );
    }
    assert!(
        !run_spec.contains("revision-fenced script"),
        "configured resources must not be described as pre-pinned immutable scripts: {run_spec}"
    );

    let extension_specs = stateless_operator_extension_tool_specs();
    let list_spec = spec_named(&extension_specs, "list_skills")
        .description
        .to_ascii_lowercase();
    assert!(list_spec.contains("webcodex does not modify configured skill roots"));
    assert!(list_spec.contains("run_skill_resource"));
    assert!(!list_spec.contains("configured live read-only skills"));

    let definition =
        lookup_tool_definition("run_skill_resource").expect("run_skill_resource definition");
    let model_description = definition
        .model_spec
        .expect("run_skill_resource model spec")
        .description
        .to_ascii_lowercase();
    for phrase in [
        "configured skills are live resources",
        "expected_definition_revision",
        "resource bytes are read at execution",
        "expected_package_revision",
        "immutable package",
        "package-relative helpers",
        "__file__",
        "requested project cwd",
    ] {
        assert!(
            model_description.contains(phrase),
            "run_skill_resource ToolDefinition must describe {phrase:?}: {model_description}"
        );
    }
}
