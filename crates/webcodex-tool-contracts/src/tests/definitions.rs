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
        ("observe_jobs", Transport, Meaningful, NoKind),
        ("list_jobs", Support, Meaningful, NoKind),
        ("get_runtime_status", Support, NonMeaningful, NoKind),
        ("read_tool_manifest", Support, NonMeaningful, NoKind),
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
        "fence_execution_requests",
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

    let hidden = lookup_tool_definition("read_tool_trace").expect("read_tool_trace definition");
    assert!(hidden.visibility.is_model_hidden());
    let hidden_activity = hidden.activity_semantics();
    assert_eq!(hidden_activity.presentation, Support);
    assert_eq!(hidden_activity.interaction, NonMeaningful);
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
fn adaptive_direct_reason_is_independent_of_domain_and_authority() {
    use crate::tool_definition::{ToolAdaptiveDirectPolicy, ToolDirectReason};

    for (name, reason) in [
        ("read_files", ToolDirectReason::CoreWorkflow),
        ("search_project_texts", ToolDirectReason::CoreWorkflow),
        ("edit_project_files", ToolDirectReason::CoreWorkflow),
        ("run_process", ToolDirectReason::CoreWorkflow),
        ("run_shell", ToolDirectReason::CoreWorkflow),
        ("observe_jobs", ToolDirectReason::CoreWorkflow),
        ("list_jobs", ToolDirectReason::CoreWorkflow),
        ("review_changes", ToolDirectReason::CoreWorkflow),
    ] {
        let definition = lookup_tool_definition(name).unwrap();
        assert_eq!(
            definition.adaptive_runtime_direct_reason(),
            Some(reason),
            "{name}"
        );
    }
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
        ("run_shell", 75),
        ("list_jobs", 79),
        ("observe_jobs", 80),
        ("review_changes", 120),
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
        "stop_job",
        "check_workspace_hygiene",
        "check_runner_config",
        "reload_runner_config",
    ] {
        let definition = lookup_tool_definition(name).expect("model-visible long-tail definition");
        assert!(definition.visibility.is_model_visible(), "{name}");
        assert_eq!(
            definition.adaptive_runtime_direct_rank(),
            None,
            "{name} should stay behind adaptive discovery/gateway"
        );
    }

    let review_changes = derived
        .iter()
        .copied()
        .find(|definition| definition.name == "review_changes")
        .expect("review_changes must be adaptive-direct");
    assert_eq!(review_changes.adaptive_runtime_direct_rank(), Some(120));
    assert_eq!(review_changes.metadata.effect, ToolEffect::Observe);
    assert_eq!(review_changes.metadata.risk, ToolRisk::Read);
    assert_eq!(review_changes.metadata.approval, ToolApprovalPolicy::None);
    assert_eq!(
        review_changes.metadata.idempotency,
        ToolIdempotency::PureRead
    );
    assert_eq!(
        review_changes.metadata.authority,
        ToolAuthorityPolicy::Require(PROJECT_READ)
    );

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
    use ToolOperatorExtensionFamily::TraceDiagnostics;

    assert_eq!(
        runtime_tool_operator_extension_family("read_tool_trace"),
        Some(TraceDiagnostics)
    );
    assert_eq!(
        lookup_tool_definition("read_tool_trace")
            .and_then(|definition| definition.operator_extension_family),
        Some(TraceDiagnostics)
    );
    let actual_names = operator_diagnostic_tool_specs()
        .into_iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>();
    assert_eq!(actual_names, vec!["read_tool_trace".to_string()]);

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
