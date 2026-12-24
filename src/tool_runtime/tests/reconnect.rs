//! Cross-process continuity tests: runner disconnect/reconnect, explicit Workflow
//! Session recovery, stale registration semantics, meaningful-activity scoping,
//! and mixed-version diagnostics.

use super::support::*;
use crate::auth::AuthContext;
use crate::client_window::ClientWindow;
use crate::runner_http::RunnerTransport;
use crate::runner_protocol::{
    RunnerBuildInfo, RunnerCapabilities, RunnerHostContext, RunnerProtocolGenerationNumber,
    RunnerRegisterRequest, RUNNER_PROTOCOL_GENERATION_V2,
};
use crate::tool_runtime::dispatch::DispatchContext;
use crate::tool_runtime::observations::ToolCallObservation;
use crate::tool_runtime::{ToolCall, ToolRuntime};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Notify;
use webcodex_runner_registry::JobStartRequest;

fn register_request(
    client_id: &str,
    instance: &str,
    process_started_at: Option<i64>,
    build: Option<RunnerBuildInfo>,
) -> RunnerRegisterRequest {
    RunnerRegisterRequest {
        process_started_at,
        build,
        ..crate::test_support::runner_registration(
            client_id,
            instance,
            RunnerCapabilities {
                shell: true,
                git: true,
                file_read: true,
                file_write: true,
                jobs: true,
                async_jobs: true,
                async_shell_jobs: true,
                ..Default::default()
            },
        )
    }
}

async fn register_with_project(
    runtime: &ToolRuntime,
    client_id: &str,
    instance: &str,
    process_started_at: Option<i64>,
    build: Option<RunnerBuildInfo>,
) {
    runtime
        .runner_registry
        .register(register_request(
            client_id,
            instance,
            process_started_at,
            build,
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client_id,
        instance,
        vec![registered_project("proj", "/tmp/reconnect-proj")],
    )
    .await;
}

async fn layers(runtime: &ToolRuntime) -> Value {
    let status = runtime.runtime_status(None).await;
    assert!(status.success);
    status.output["connection_layers"].clone()
}

fn assert_layer_contract(layer: &Value, context: &str) {
    for field in [
        "status",
        "observed_at",
        "source",
        "age_secs",
        "stale_after_secs",
        "reason_code",
    ] {
        assert!(
            layer.get(field).is_some(),
            "{context} layer missing contract field {field}: {layer}"
        );
    }
}

#[tokio::test]
async fn runner_disconnect_and_reconnect_change_layers_independently() {
    let runtime = test_runtime();
    register_with_project(&runtime, "rc-agent", "inst-a", Some(1_000), None).await;

    // Connected: every runner-derived layer is a real observation.
    let connected = layers(&runtime).await;
    for name in [
        "runner_process",
        "server_transport",
        "server_registration",
        "project_registry",
        "last_successful_tool_call",
    ] {
        assert_layer_contract(&connected[name], name);
    }
    assert_eq!(connected["runner_process"]["status"], "ready");
    assert_eq!(
        connected["runner_process"]["source"],
        "runner_process_report"
    );
    assert_eq!(connected["runner_process"]["process_started_at"], 1_000);
    assert_eq!(connected["server_transport"]["status"], "connected");
    assert_eq!(
        connected["server_transport"]["connection_instance"],
        "inst-a"
    );
    assert_eq!(connected["server_registration"]["status"], "registered");
    assert_eq!(connected["project_registry"]["status"], "registered");

    // Disconnect: layers change independently; stale registration is not ready.
    runtime
        .runner_registry
        .reconcile_disconnect("rc-agent", "inst-a")
        .await;
    let disconnected = layers(&runtime).await;
    assert_eq!(disconnected["runner_process"]["status"], "stale");
    assert_eq!(
        disconnected["runner_process"]["reason_code"],
        "heartbeat_expired"
    );
    assert_eq!(disconnected["server_transport"]["status"], "disconnected");
    assert!(disconnected["server_transport"]["disconnected_at"].is_i64());
    assert_eq!(disconnected["server_registration"]["status"], "stale");
    assert_eq!(
        disconnected["server_registration"]["reason_code"],
        "registration_instance_disconnected"
    );
    assert_eq!(disconnected["project_registry"]["status"], "stale");
    assert_eq!(
        disconnected["project_registry"]["reason_code"],
        "providing_runner_disconnected"
    );

    // Reconnect with a NEW process instance: new connection replaces the old
    // state, the project re-registers, and no server restart was needed.
    register_with_project(&runtime, "rc-agent", "inst-b", Some(2_000), None).await;
    let reconnected = layers(&runtime).await;
    assert_eq!(reconnected["runner_process"]["status"], "ready");
    assert_eq!(reconnected["runner_process"]["process_started_at"], 2_000);
    assert_eq!(
        reconnected["server_transport"]["connection_instance"],
        "inst-b"
    );
    assert_eq!(reconnected["server_transport"]["status"], "connected");
    assert_eq!(reconnected["server_registration"]["status"], "registered");
    assert_eq!(
        reconnected["server_registration"]["runner_instance"],
        "inst-b"
    );
    assert_eq!(reconnected["project_registry"]["status"], "registered");

    // Calls recover: a dispatched shell tool reaches the new instance.
    let project = crate::tool_runtime::runner_project_runtime_id("rc-agent", "proj");
    let run = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            let bootstrap = auth_context(None, true);
            runtime
                .dispatch_with_auth(
                    ToolCall::RunShell {
                        login: false,
                        project,
                        command: "echo back".to_string(),
                        session_id: None,
                        timeout_secs: Some(5),
                        sync_wait_secs: None,
                        cwd: None,
                        purpose: None,
                        shell: None,
                        client_request_id: None,
                        sent_after_seq: None,
                    },
                    Some(&bootstrap),
                )
                .await
        }
    });
    let req = wait_for_runner_request_for_instance(&runtime, "rc-agent", "inst-b").await;
    complete_patch_agent_request_for_instance(
        &runtime,
        "rc-agent",
        "inst-b",
        &req.request_id,
        0,
        "back\n",
        "",
    )
    .await;
    let response = run.await.unwrap();
    assert!(response.success, "{:?}", response.error);
}

#[tokio::test]
async fn stale_heartbeat_without_disconnect_is_not_ready() {
    let runtime = test_runtime();
    register_with_project(&runtime, "stale-agent", "inst-a", None, None).await;
    runtime
        .runner_registry
        .set_last_seen_for_test("stale-agent", chrono::Utc::now().timestamp() - 3600)
        .await;
    let stale = layers(&runtime).await;
    assert_eq!(stale["runner_process"]["status"], "stale");
    assert_eq!(stale["server_registration"]["status"], "stale");
    assert_eq!(stale["project_registry"]["status"], "stale");
    // Stale must never be projected as ready/connected.
    assert_ne!(stale["server_transport"]["status"], "connected");
}

#[tokio::test]
async fn no_runner_layers_are_not_observed_with_reason_codes() {
    let runtime = test_runtime();
    let empty = layers(&runtime).await;
    assert_eq!(empty["runner_process"]["status"], "not_observed");
    assert_eq!(
        empty["runner_process"]["reason_code"],
        "no_runner_registered"
    );
    assert_eq!(empty["server_transport"]["status"], "not_observed");
    assert_eq!(empty["server_registration"]["status"], "not_observed");
    assert_eq!(empty["project_registry"]["status"], "not_configured");
    assert!(
        empty.get("session_binding").is_none(),
        "removed Workflow binding layer must not be projected"
    );
    assert_eq!(empty["last_successful_tool_call"]["status"], "not_observed");
    assert_eq!(
        empty["last_successful_tool_call"]["reason_code"],
        "no_meaningful_tool_calls_recorded"
    );
}

#[tokio::test]
async fn agent_job_lost_on_disconnect_stays_terminal_after_reconnect() {
    let runtime = test_runtime();
    register_with_project(&runtime, "job-agent", "inst-a", None, None).await;

    // Start an async agent job and let the agent pick it up.
    let job = runtime
        .runner_registry
        .start_job(
            JobStartRequest::shell("job-agent".to_string(), "sleep 60".to_string()),
            "reconnect-test".to_string(),
            None,
        )
        .await
        .unwrap();
    let _req = wait_for_runner_request_for_instance(&runtime, "job-agent", "inst-a").await;

    // Transport drops mid-job: job authority is not silently completed.
    runtime
        .runner_registry
        .reconcile_disconnect("job-agent", "inst-a")
        .await;
    let jobs = runtime.runner_registry.list_jobs(None).await;
    let lost = jobs
        .iter()
        .find(|info| info.job_id == job.job_id)
        .expect("job still queryable after disconnect");
    assert_eq!(lost.status, "lost");
    let first_ended_at = lost.ended_at.expect("lost job has terminal timestamp");

    // Reconnect with a new instance: the terminal state must not be
    // resurrected or duplicated.
    register_with_project(&runtime, "job-agent", "inst-b", None, None).await;
    let jobs = runtime.runner_registry.list_jobs(None).await;
    let still_lost = jobs
        .iter()
        .find(|info| info.job_id == job.job_id)
        .expect("job still queryable after reconnect");
    assert_eq!(still_lost.status, "lost");
    assert_eq!(still_lost.ended_at, Some(first_ended_at));
}

#[tokio::test]
async fn runtime_status_keeps_generation_independent_from_transport() {
    let runtime = test_runtime();
    let cases = [
        ("polling-gen2", RunnerTransport::Polling, "polling"),
        ("websocket-gen2", RunnerTransport::WebSocket, "websocket"),
        ("quic-gen2", RunnerTransport::Quic, "quic"),
    ];

    for (client_id, transport, _) in cases.iter().copied() {
        let registration = register_request(client_id, "inst", None, None);
        match transport {
            RunnerTransport::Polling => {
                runtime
                    .runner_registry
                    .register(registration)
                    .await
                    .unwrap();
            }
            RunnerTransport::WebSocket | RunnerTransport::Quic => {
                runtime
                    .runner_registry
                    .register_streaming_session(
                        registration,
                        None,
                        &format!("connection-{client_id}"),
                        transport,
                        Arc::new(Notify::new()),
                    )
                    .await
                    .unwrap();
            }
        }
    }

    let status = runtime.runtime_status(None).await;
    assert!(status.success);
    let runners = status.output["version_compatibility"]["runners"]
        .as_array()
        .unwrap();
    let clients = status.output["runners"]["clients"].as_array().unwrap();
    for (client_id, _, transport) in cases {
        let runner = runners
            .iter()
            .find(|runner| runner["client_id"] == client_id)
            .unwrap_or_else(|| panic!("runner {client_id} missing"));
        assert_eq!(
            runner["runner_protocol_generation"],
            RUNNER_PROTOCOL_GENERATION_V2.get()
        );
        assert_eq!(runner["status"], "compatible");

        let client = clients
            .iter()
            .find(|client| client["client_id"] == client_id)
            .unwrap_or_else(|| panic!("client {client_id} missing"));
        assert_eq!(client["transport"], transport);
        assert_eq!(
            client["runner_protocol_generation"],
            RUNNER_PROTOCOL_GENERATION_V2.get()
        );
        assert_eq!(client["project_inventory"]["sync_state"], "pending");
    }
}

#[tokio::test]
async fn version_compatibility_reports_stable_mismatch_facts() {
    let runtime = test_runtime();
    let server_version = env!("CARGO_PKG_VERSION");

    // Same package version + supported protocol remains compatible even when
    // exact source differs. Source alignment is a separate diagnostic axis.
    let server_build = crate::build_info::runtime_build_info();
    let expected_old_build_alignment = webcodex_core::desktop_runtime_contract::build_alignment(
        Some("0.0.1"),
        None,
        None,
        Some(server_version),
        server_build.git_commit,
        server_build.git_dirty,
    );
    let different_commit = format!(
        "{}-different",
        server_build.git_commit.unwrap_or("server-source")
    );
    runtime
        .runner_registry
        .register(register_request(
            "same-version-different-source",
            "inst-1",
            None,
            Some(RunnerBuildInfo {
                version: Some(server_version.to_string()),
                git_commit: Some(different_commit),
                git_dirty: Some(false),
                built_at: None,
                target: None,
                architecture: None,
            }),
        ))
        .await
        .unwrap();
    // Different package version remains protocol-compatible; build alignment is advisory.
    runtime
        .runner_registry
        .register(register_request(
            "old-build",
            "inst-2",
            None,
            Some(RunnerBuildInfo {
                version: Some("0.0.1".to_string()),
                git_commit: None,
                git_dirty: None,
                built_at: None,
                target: None,
                architecture: None,
            }),
        ))
        .await
        .unwrap();
    // Unsupported protocol generations fail registration and therefore never
    // become a diagnostic-but-operational runtime client.
    let mut unsupported = register_request("future-generation", "inst-3", None, None);
    unsupported.runner_protocol_generation = RunnerProtocolGenerationNumber::new(3);
    let unsupported = runtime
        .runner_registry
        .register(unsupported)
        .await
        .unwrap_err();
    assert_eq!(unsupported, "agent_protocol_generation is unsupported");

    let status = runtime.runtime_status(None).await;
    assert!(status.success);
    let compat = &status.output["version_compatibility"];
    assert_eq!(compat["status"], "compatible");
    assert_eq!(compat["protocol_compatibility"], "compatible");
    assert_eq!(compat["server"]["version"], server_version);
    let runners = compat["runners"].as_array().unwrap();
    let by_id = |id: &str| {
        runners
            .iter()
            .find(|runner| runner["client_id"] == id)
            .unwrap_or_else(|| panic!("runner {id} missing"))
    };
    let different_source = by_id("same-version-different-source");
    assert_eq!(different_source["status"], "compatible");
    assert_eq!(different_source["version_matches_server"], true);
    assert_eq!(different_source["source_alignment"]["status"], "different");
    assert_eq!(
        different_source["source_alignment"]["reason_code"],
        "runner_git_commit_differs_from_server"
    );
    assert_eq!(compat["source_alignment"]["status"], "different");
    assert!(different_source.get("build_matches_server").is_none());

    assert_eq!(by_id("old-build")["status"], "compatible");
    assert_eq!(by_id("old-build")["protocol_compatibility"], "compatible");
    assert_eq!(
        by_id("old-build")["build_alignment"],
        serde_json::json!(expected_old_build_alignment)
    );
    assert_eq!(by_id("old-build")["version_matches_server"], false);
    assert!(by_id("old-build")["reason_code"].is_null());
    assert!(by_id("old-build")["action"].is_null());

    // No secrets/paths in the diagnostics.
    let text = compat.to_string().to_lowercase();
    assert!(!text.contains("token"));
    assert!(!text.contains("/root/"));
}

#[tokio::test]
async fn runner_host_context_is_diagnostic_only() {
    let runtime = test_runtime();
    let mut request = register_request("sf", "inst-host-context", None, None);
    request.host_context = Some(RunnerHostContext {
        role: Some("server_host".to_string()),
        runtime: Some("Prefer this Runner for operations on its own host.".to_string()),
        service: Some("Use the ordinary host-local service mechanism.".to_string()),
        network: None,
        architecture: Some("Hosts the WebCodex Server/control plane.".to_string()),
    });
    runtime.runner_registry.register(request).await.unwrap();

    let status = runtime.runtime_status(None).await;
    assert!(status.success);
    let full = status.output["runners"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["client_id"] == "sf")
        .unwrap();
    assert_eq!(full["host_context"]["source"], "runner_config");
    assert_eq!(full["host_context"]["role"], "server_host");
    assert_eq!(
        full["host_context"]["architecture"],
        "Hosts the WebCodex Server/control plane."
    );

    let listed = runtime.list_runners(None).await;
    assert!(listed.success);
    let listed_sf = listed.output["runners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["client_id"] == "sf")
        .unwrap();
    assert_eq!(listed_sf["host_context"]["source"], "runner_config");
    assert_eq!(listed_sf["host_context"]["role"], "server_host");

    // Same-instance reconnect republishes the current startup context; it does
    // not depend on the previous transport record for this descriptive fact.
    let mut reconnect = register_request("sf", "inst-host-context", None, None);
    reconnect.host_context = Some(RunnerHostContext {
        role: Some("server_host".to_string()),
        network: Some("Internal destinations normally use the direct path.".to_string()),
        ..Default::default()
    });
    runtime.runner_registry.register(reconnect).await.unwrap();
    let after_reconnect = runtime.runtime_status(None).await;
    let sf = after_reconnect.output["runners"]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|client| client["client_id"] == "sf")
        .unwrap();
    assert_eq!(
        sf["host_context"]["network"],
        "Internal destinations normally use the direct path."
    );
}

#[tokio::test]
async fn runner_host_context_is_revalidated_at_server_registration() {
    let runtime = test_runtime();
    let mut request = register_request("bad-context", "inst-bad", None, None);
    request.host_context = Some(RunnerHostContext {
        role: Some("Server Host".to_string()),
        ..Default::default()
    });
    let err = runtime.runner_registry.register(request).await.unwrap_err();
    assert!(err.contains("host_context.role"), "{err}");
    assert!(runtime
        .runner_registry
        .get_runner_view("bad-context")
        .await
        .is_none());
}

#[tokio::test]
async fn runtime_status_serialization_budget() {
    let runtime = test_runtime();
    for count in [0, 1, 8] {
        for index in if count == 8 { 1..8 } else { 0..count } {
            register_with_project(
                &runtime,
                &format!("status-{index}"),
                &format!("instance-{index}"),
                Some(1),
                Some(RunnerBuildInfo {
                    version: Some(
                        if index == 0 {
                            env!("CARGO_PKG_VERSION")
                        } else {
                            "0.0.1"
                        }
                        .into(),
                    ),
                    git_commit: Some(format!("{index:040x}")),
                    git_dirty: Some(false),
                    built_at: Some("1234567890".into()),
                    target: Some("x86_64-unknown-linux-gnu".into()),
                    architecture: Some("x86_64".into()),
                }),
            )
            .await;
        }
        let full = runtime.runtime_status(None).await;
        let sparse = runtime
            .runtime_status_with_options(None, true, false, None)
            .await;
        assert!(full.success && sparse.success);
        let full_bytes = serde_json::to_vec(&full.output).unwrap().len();
        let sparse_bytes = serde_json::to_vec(&sparse.output).unwrap().len();
        eprintln!("STATUS_SIZE runners={count} full={full_bytes} sparse={sparse_bytes}");
        assert!(full_bytes <= 26_000, "full diagnostics grew: {full_bytes}");
        assert!(sparse_bytes <= 900, "sparse fleet grew: {sparse_bytes}");
        assert_eq!(sparse.output["runners"]["count"], count);
        assert_eq!(sparse.output["jobs"]["recovering_count"], 0);
        assert_eq!(sparse.output["jobs"]["lost_after_reconcile_count"], 0);
        assert!(sparse.output["runners"].get("clients").is_none());
        assert_eq!(
            sparse.output["compatibility"]["protocol"],
            full.output["protocol_compatibility"]
        );
        assert_eq!(
            sparse.output["compatibility"]["build_alignment"],
            full.output["build_alignment"]
        );
        if count > 1 {
            assert_eq!(sparse.output["compatibility"]["mixed_builds_present"], true);
        }
        assert!(full.output.get("authority").is_some());
        assert!(full.output.get("session_store").is_none());
        if count > 0 {
            let focused = runtime
                .runtime_status_with_options(None, true, false, Some("status-0".into()))
                .await;
            assert!(focused.success);
            let bytes = serde_json::to_vec(&focused.output).unwrap().len();
            eprintln!("STATUS_SIZE runners={count} focused={bytes}");
            assert!(bytes <= 1_050, "focused grew: {bytes}");
            assert_eq!(focused.output["focus"]["client_id"], "status-0");
            assert_eq!(focused.output["focus"]["runner_protocol_generation"], 2);
            assert!(focused.output["focus"].get("capabilities").is_none());
            assert!(!focused.output.to_string().contains("status-1"));
        }
    }
}
