use super::*;

#[test]
fn accepted_runner_protocol_requires_exact_generation_two() {
    let accepted = AcceptedRunnerProtocol::try_from_registration(RUNNER_PROTOCOL_GENERATION_V2)
        .expect("generation 2");
    assert_eq!(accepted.generation(), RUNNER_PROTOCOL_GENERATION_V2);
    for raw in [0, 1, 3, u16::MAX] {
        assert_eq!(
            AcceptedRunnerProtocol::try_from_registration(RunnerProtocolGenerationNumber::new(raw))
                .unwrap_err(),
            "agent_protocol_generation is unsupported"
        );
    }
}

fn generation_registration(
    client_id: &str,
    instance_id: &str,
    generation: RunnerProtocolGenerationNumber,
) -> RunnerRegisterRequest {
    let mut registration = runner_registration(client_id, instance_id, Vec::new());
    registration.runner_protocol_generation = generation;
    registration.capabilities = v2_baseline_capabilities();
    registration
}

#[tokio::test]
async fn registration_rejects_non_v2_generation_before_creating_a_record() {
    for (suffix, generation) in [
        ("generation-one", RunnerProtocolGenerationNumber::new(1)),
        ("future", RunnerProtocolGenerationNumber::new(3)),
    ] {
        let registry = RunnerRegistry::default();
        let client_id = format!("non-v2-{suffix}");
        let error = registry
            .register(generation_registration(&client_id, "inst-a", generation))
            .await
            .unwrap_err();
        assert_eq!(error, "agent_protocol_generation is unsupported");
        assert!(registry.get_runner_view(&client_id).await.is_none());
    }
}

#[tokio::test]
async fn registration_rejects_v2_baseline_contradiction_before_creating_a_record() {
    let registry = RunnerRegistry::default();
    let mut registration =
        generation_registration("v2-contradiction", "inst-a", RUNNER_PROTOCOL_GENERATION_V2);
    registration.capabilities.structured_process_argv = false;
    let error = registry.register(registration).await.unwrap_err();
    assert_eq!(
        error,
        "runner generation baseline capability mismatch: structured_process_argv"
    );
    assert!(registry.get_runner_view("v2-contradiction").await.is_none());
}

#[tokio::test]
async fn same_instance_generation_two_reconnects_remain_valid() {
    let registry = RunnerRegistry::default();
    for _ in 0..2 {
        registry
            .register(generation_registration(
                "v2-stable",
                "inst-a",
                RUNNER_PROTOCOL_GENERATION_V2,
            ))
            .await
            .unwrap();
    }
    let view = registry.get_runner_view("v2-stable").await.unwrap();
    assert_eq!(view.runner_instance_id, "inst-a");
    assert_eq!(
        view.runner_protocol_generation,
        RUNNER_PROTOCOL_GENERATION_V2
    );
    assert_eq!(view.transport, TRANSPORT_POLLING);
    assert_eq!(
        view.project_inventory
            .as_ref()
            .map(|status| status.sync_state.as_str()),
        Some("pending")
    );
}

#[tokio::test]
async fn replacement_cannot_bypass_generation_two_admission() {
    let registry = RunnerRegistry::default();
    registry
        .register(generation_registration(
            "replacement-v2",
            "inst-a",
            RUNNER_PROTOCOL_GENERATION_V2,
        ))
        .await
        .unwrap();
    registry
        .set_last_seen_for_test("replacement-v2", now_ts() - RUNNER_ONLINE_WINDOW_SECS - 1)
        .await;

    let error = registry
        .register(generation_registration(
            "replacement-v2",
            "inst-b",
            RunnerProtocolGenerationNumber::new(3),
        ))
        .await
        .unwrap_err();
    assert_eq!(error, "agent_protocol_generation is unsupported");
    assert_eq!(
        registry
            .get_runner_view("replacement-v2")
            .await
            .unwrap()
            .runner_instance_id,
        "inst-a"
    );

    registry
        .register(generation_registration(
            "replacement-v2",
            "inst-b",
            RUNNER_PROTOCOL_GENERATION_V2,
        ))
        .await
        .unwrap();
    assert_eq!(
        registry
            .get_runner_view("replacement-v2")
            .await
            .unwrap()
            .runner_instance_id,
        "inst-b"
    );
}

#[test]
fn registration_wire_requires_generation_capabilities_and_explicit_shell() {
    let capabilities = RunnerCapabilities::default();
    assert!(!capabilities.async_jobs);
    assert!(!capabilities.async_shell_jobs);

    let missing_generation = serde_json::from_str::<RunnerRegisterRequest>(
        r#"{"client_id":"oe","agent_instance_id":"inst-1","capabilities":{"shell":true}}"#,
    )
    .unwrap_err();
    assert!(missing_generation
        .to_string()
        .contains("agent_protocol_generation"));

    let missing_capabilities = serde_json::from_str::<RunnerRegisterRequest>(
        r#"{"client_id":"oe","agent_instance_id":"inst-1","agent_protocol_generation":2}"#,
    )
    .unwrap_err();
    assert!(missing_capabilities.to_string().contains("capabilities"));

    let missing_shell = serde_json::from_str::<RunnerRegisterRequest>(
        r#"{"client_id":"oe","agent_instance_id":"inst-1","agent_protocol_generation":2,"capabilities":{}}"#,
    )
    .unwrap_err();
    assert!(missing_shell.to_string().contains("shell"));

    let request: RunnerRegisterRequest = serde_json::from_str(
        r#"{"client_id":"oe","agent_instance_id":"inst-1","agent_protocol_generation":2,"capabilities":{"shell":true}}"#,
    )
    .unwrap();
    assert_eq!(
        request.runner_protocol_generation,
        RUNNER_PROTOCOL_GENERATION_V2
    );
    assert!(request.capabilities.shell);
    assert!(!request.capabilities.async_jobs);
}

#[tokio::test]
async fn runner_supports_reflects_registered_capabilities() {
    let registry = RunnerRegistry::default();
    let caps = crate::test_support::current_runner_capabilities(RunnerCapabilities {
        shell: true,
        file_read: true,
        async_shell_jobs: true,
        project_path_registration: true,
        managed_worktree: false,
        ..Default::default()
    });
    registry
        .register(runner_registration_request(
            "oe".to_string(),
            "inst".to_string(),
            RUNNER_PROTOCOL_GENERATION_V2,
            caps,
        ))
        .await
        .unwrap();
    assert!(registry
        .runner_supports("oe", RUNNER_CAPABILITY_SHELL)
        .await
        .unwrap());
    assert!(registry
        .runner_supports("oe", RUNNER_CAPABILITY_FILE_READ)
        .await
        .unwrap());
    assert!(registry
        .runner_supports("oe", RUNNER_CAPABILITY_ASYNC_SHELL_JOBS)
        .await
        .unwrap());
    assert!(registry
        .runner_supports("oe", RUNNER_CAPABILITY_PROJECT_PATH_REGISTRATION)
        .await
        .unwrap());
    assert!(!registry
        .runner_supports("oe", RUNNER_CAPABILITY_GIT)
        .await
        .unwrap());
    // Unknown capability name is false, not an error.
    assert!(!registry.runner_supports("oe", "teleport").await.unwrap());
    // Unknown client is a structured error.
    let err = registry
        .runner_supports("ghost", RUNNER_CAPABILITY_SHELL)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        RunnerLookupError::UnknownRunner {
            client_id: "ghost".to_string()
        }
    );
    let err = registry.get_runner_feature_set("ghost").await.unwrap_err();
    assert_eq!(err, "unknown shell client: ghost");
}

#[tokio::test]
async fn runner_supports_recognizes_all_protocol_capability_names() {
    let registry = RunnerRegistry::default();
    registry
        .register(RunnerRegisterRequest {
            job_inventory: Some(crate::runner_protocol::ShellJobInventory {
                active_complete: true,
                jobs: Vec::new(),
            }),
            policy: Some(crate::runner_protocol::RunnerPolicySummary {
                ..Default::default()
            }),
            ..runner_registration_request(
                "all".to_string(),
                "inst".to_string(),
                RUNNER_PROTOCOL_GENERATION_V2,
                all_enabled_capabilities(),
            )
        })
        .await
        .unwrap();

    for capability in RUNNER_CAPABILITY_NAMES {
        assert!(
            registry.runner_supports("all", capability).await.unwrap(),
            "shell client matcher must recognize protocol capability {capability}"
        );
    }
}
