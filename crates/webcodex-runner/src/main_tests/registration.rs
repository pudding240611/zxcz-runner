use super::*;

#[test]
fn current_runner_registration_advertises_v2_and_retained_capabilities() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let body = build_register_request(&cfg, "baseline-instance", 0);
    assert_eq!(
        body.runner_protocol_generation,
        RUNNER_PROTOCOL_GENERATION_V2
    );

    assert!(!body.capabilities.browser_batch);
    assert!(!body.capabilities.browser_semantic_query);
    assert!(!body.capabilities.browser_complex_controls);
    assert!(!body.capabilities.browser_element_action_admission);
    assert!(body
        .policy
        .as_ref()
        .unwrap()
        .mcp_gateway_providers
        .is_none());
    assert!(body.coding_agent_providers.is_none());
    assert!(body.coding_agent_inventory.is_none());
    assert!(body.computer_session_availability.is_none());
    assert!(body.computer_control_epoch.is_none());

    let capabilities = serde_json::to_value(&body.capabilities).unwrap();
    assert_eq!(
        RUNNER_PROTOCOL_GENERATION_V2_BASELINE_CAPABILITY_NAMES.len(),
        15
    );
    let retired = [
        RunnerCapabilityId::StructuredValidationArgv,
        RunnerCapabilityId::StructuredCargoTestCountAssertion,
        RunnerCapabilityId::StructuredGoTestJson,
        RunnerCapabilityId::StructuredGoTestTool,
        RunnerCapabilityId::StructuredGoTestPackages,
        RunnerCapabilityId::LspReadOnlyNavigation,
        RunnerCapabilityId::LspCallHierarchy,
    ];
    let mut cfg_disabled = test_config(tmp.path().join("config/project-registry"));
    cfg_disabled.capabilities = Some(RunnerCapabilities {
        shell: false,
        git: false,
        ..Default::default()
    });
    for variant_body in [
        &body,
        &build_register_request(&cfg_disabled, "disabled-shell-git-instance", 0),
    ] {
        for &id in RunnerCapabilityId::all() {
            if id.is_v2_baseline() {
                assert!(
                    variant_body.capabilities.supports(id),
                    "runner must advertise v2 baseline capability {}",
                    id.as_wire_name()
                );
            }
        }
        assert!(
            !variant_body.capabilities.apply_patch_match_metadata
                || variant_body.capabilities.apply_patch
        );
        assert!(
            !variant_body.capabilities.apply_patch_matching_mode
                || variant_body.capabilities.apply_patch_match_metadata
        );
        assert_eq!(
            variant_body.capabilities.job_state_reconciliation,
            variant_body.job_inventory.is_some()
        );
        for id in retired {
            assert!(
                !id.is_v2_baseline(),
                "retired capability {} must not be v2 baseline",
                id.as_wire_name()
            );
            assert!(
                !variant_body.capabilities.supports(id),
                "retired capability {} must stay false",
                id.as_wire_name()
            );
        }
    }
    assert_eq!(
        capabilities
            .get("apply_text_edit_range")
            .and_then(serde_json::Value::as_bool),
        Some(true),
    );
    assert_eq!(
        capabilities
            .get("apply_text_edit_local_guard_without_sha")
            .and_then(serde_json::Value::as_bool),
        Some(true),
    );
    assert_eq!(
        capabilities
            .get("apply_patch_match_metadata")
            .and_then(serde_json::Value::as_bool),
        Some(true),
    );
    assert_eq!(
        capabilities
            .get("apply_patch_matching_mode")
            .and_then(serde_json::Value::as_bool),
        Some(true),
    );
}

#[test]
fn register_request_announces_retained_capabilities_and_retires_phase3_domains() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path().join("config/project-registry"));
    // A stale or hand-edited config cannot force retired capabilities on.
    cfg.capabilities = Some(RunnerCapabilities {
        computer_observe: true,
        computer_application_discovery: true,
        computer_application_launch: true,
        computer_display_observe: true,
        computer_snapshot_region: true,
        computer_accessibility_observe: true,
        computer_element_state: true,
        computer_control: true,
        computer_scroll_to_element: true,
        computer_key_input: true,
        computer_window_activate: true,
        computer_text_input: true,
        project_lifecycle: false,
        project_path_registration: false,
        ..Default::default()
    });
    let body = build_register_request(&cfg, "inst-1", 0);
    assert_eq!(body.runner_instance_id, "inst-1");
    assert_eq!(
        body.runner_protocol_generation,
        RUNNER_PROTOCOL_GENERATION_V2
    );
    let caps = body.capabilities;
    assert!(caps.shell);
    assert!(caps.file_read);
    assert!(caps.file_write);
    assert!(caps.artifact_export_chunk_read);
    assert!(caps.artifact_export_streaming_metadata);
    assert!(caps.structured_file_delete);
    assert!(caps.apply_text_edit_occurrence);
    assert!(caps.apply_text_edit_line_scope);
    assert!(caps.apply_text_edit_local_guard_without_sha);
    assert!(caps.apply_patch);
    assert!(caps.async_jobs);
    assert!(caps.async_shell_jobs);
    assert!(caps.structured_process_argv);
    assert!(caps.structured_script_payload);
    assert!(caps.structured_script_javascript);
    assert!(caps.structured_script_typescript);
    assert!(caps.internal_posix_script);
    assert!(caps.structured_execution_jobs);
    assert!(caps.project_lifecycle);
    assert!(caps.project_settings_update);
    assert!(caps.project_path_registration);

    // Retired Phase 3 capabilities must all be advertised false.
    assert!(!caps.ssh_shell);
    assert!(!caps.persistent_shell);
    assert!(!caps.ssh_persistent_shell);
    assert!(!caps.structured_validation_argv);
    assert!(!caps.structured_cargo_test_count_assertion);
    assert!(!caps.structured_cargo_test_execution_policy);
    assert!(!caps.structured_cargo_test_lib);
    assert!(!caps.structured_cargo_check_packages);
    assert!(!caps.supports(RunnerCapabilityId::ProjectValidation));
    assert!(!caps.structured_go_test_json);
    assert!(!caps.structured_go_test_tool);
    assert!(!caps.structured_go_test_packages);
    assert!(!caps.lsp_read_only_navigation);
    assert!(!caps.lsp_call_hierarchy);
    assert!(!caps.project_format_v1);
    assert!(!caps.project_format_go_v1);
    assert!(!caps.computer_observe);
    assert!(!caps.computer_application_discovery);
    assert!(!caps.computer_application_launch);
    assert!(!caps.computer_clipboard_read);
    assert!(!caps.computer_clipboard_write);
    assert!(!caps.computer_display_observe);
    assert!(!caps.computer_snapshot_region);
    assert!(!caps.computer_accessibility_observe);
    assert!(!caps.computer_element_state);
    assert!(!caps.computer_control);
    assert!(!caps.computer_scroll_to_element);
    assert!(!caps.computer_key_input);
    assert!(!caps.computer_letter_shortcuts);
    assert!(!caps.computer_selection);
    assert!(!caps.computer_scroll);
    assert!(!caps.computer_minimized_windows);
    assert!(!caps.computer_key_chords);
    assert!(!caps.computer_window_activate);
    assert!(!caps.computer_text_input);
    assert!(!caps.browser_observe);
    assert!(!caps.browser_control);
    assert!(!caps.native_tool_plugins);
    assert!(!caps.detached_process_jobs);
    assert!(!caps.job_process_input);
}

#[test]
fn phase_e2_register_request_reports_effective_job_concurrency_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path().join("config/project-registry"));
    for (configured, expected) in [
        (None, 32),
        (Some(1), 1),
        (Some(4), 4),
        (Some(32), 32),
        (Some(64), 64),
    ] {
        cfg.max_concurrent_jobs = configured;
        let body = build_register_request(&cfg, "inst-limit", 0);
        assert_eq!(
            body.job_concurrency_limit,
            Some(expected),
            "configured={configured:?}"
        );
    }
}

#[test]
fn register_request_carries_sanitized_shell_profiles_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path().join("config/project-registry"));
    let secret_env = "DO_NOT_LEAK_THIS_ENV_VALUE";
    let secret_script = "DO_NOT_LEAK_THIS_INIT_SCRIPT_BODY";
    cfg.shell = shell_with_profiles(
        Some("rust"),
        vec![(
            "rust",
            ShellProfileConfig {
                program: Some("sh".to_string()),
                args: Some(vec!["-c".to_string()]),
                env: profile_env(&[("SECRET_KEY", secret_env)]),
                init_script: Some(secret_script.to_string()),
                ..ShellProfileConfig::default()
            },
        )],
    );
    let body = build_register_request(&cfg, "inst-1", 0);
    let policy = body.policy.expect("agent registers a policy");
    let summary = policy
        .shell_profiles
        .as_ref()
        .expect("sanitized shell profiles summary is present");
    assert_eq!(summary.default_profile.as_deref(), Some("rust"));
    assert_eq!(summary.configured_count, 1);
    assert_eq!(summary.profiles.len(), 1);
    let entry = &summary.profiles[0];
    assert_eq!(entry.name, "rust");
    assert!(entry.has_init_script);
    assert_eq!(entry.env_keys_count, 1);
    assert_eq!(entry.program, "sh");
    assert_eq!(entry.args_count, 1);
    let rendered = serde_json::to_string(summary).unwrap();
    assert!(!rendered.contains(secret_env), "{rendered}");
    assert!(!rendered.contains(secret_script), "{rendered}");
}

#[test]
fn capability_catalog_does_not_enable_configured_off_implementations() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path().join("config/project-registry"));
    cfg.capabilities = Some(RunnerCapabilities {
        shell: false,
        git: false,
        ..Default::default()
    });
    let capabilities = runner_register_capabilities(&cfg);
    assert!(!capabilities.supports(RunnerCapabilityId::Shell));
    assert!(!capabilities.supports(RunnerCapabilityId::Git));
    assert!(capabilities.supports(RunnerCapabilityId::StructuredProcessArgv));
    assert!(!capabilities.supports(RunnerCapabilityId::ProjectValidation));
    assert!(!capabilities.supports(RunnerCapabilityId::BrowserObserve));
    assert!(!capabilities.supports(RunnerCapabilityId::ComputerControl));
    assert!(!capabilities.supports(RunnerCapabilityId::ProjectFormat));
}

#[test]
fn configured_capabilities_cannot_grant_provider_support() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(tmp.path().join("config/project-registry"));
    let mut configured = RunnerCapabilities::default();
    for id in RunnerCapabilityId::all() {
        configured.set(*id, true);
    }
    cfg.capabilities = Some(configured);
    let capabilities = runner_register_capabilities(&cfg);
    assert!(capabilities.supports(RunnerCapabilityId::Shell));
    assert!(capabilities.supports(RunnerCapabilityId::Git));
    assert!(!capabilities.supports(RunnerCapabilityId::CodingAgentRuns));
    let body = build_register_request(&cfg, "no-provider-instance", 0);
    assert!(!body
        .capabilities
        .supports(RunnerCapabilityId::CodingAgentRuns));
}
