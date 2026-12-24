use super::*;
use crate::runner_http::RunnerRegistry;
use crate::test_support::{seed_user, test_config, test_db};
use salvo::test::{ResponseExt, TestClient};
use salvo::Service;
use std::time::Duration;

#[path = "runtime_http/tests/model_ergonomics_tests.rs"]
mod model_ergonomics_tests;

/// Build a ToolRuntime without any server-side project configuration.
fn runtime_with_local_project(root: &std::path::Path, project_id: &str) -> ToolRuntime {
    let _ = (root, project_id);
    ToolRuntime::new(
        Arc::new(RunnerRegistry::default()),
        Arc::new(crate::tool_runtime::RuntimeInfo::default()),
    )
}

/// Build a router that mirrors the retained production runtime HTTP wiring.
/// Config, Database, and ToolRuntime are injected so AuthMiddleware and the
/// canonical handlers resolve state exactly as in `main.rs`.
fn build_projects_router(
    config: Arc<crate::Config>,
    db: Arc<crate::Database>,
    runtime: Arc<ToolRuntime>,
) -> Router {
    Router::new()
        .hoop(affix_state::inject(config))
        .hoop(affix_state::inject(db))
        .hoop(affix_state::inject(runtime))
        .push(
            Router::with_path("api")
                .hoop(crate::AuthMiddleware)
                .push(Router::with_path("tools/list").post(tools_list))
                .push(Router::with_path("tools/call").post(tools_call))
                .push(
                    Router::with_path("projects/resolve-or-register")
                        .post(projects_resolve_or_register),
                )
                .push(Router::with_path("runtime/status").post(runtime_status)),
        )
}

fn build_runner_registration_status_router(
    config: Arc<crate::Config>,
    db: Arc<crate::Database>,
    runtime: Arc<ToolRuntime>,
    registry: Arc<RunnerRegistry>,
) -> Router {
    Router::new()
        .hoop(affix_state::inject(config))
        .hoop(affix_state::inject(db))
        .hoop(affix_state::inject(runtime))
        .hoop(affix_state::inject(registry))
        .push(
            Router::with_path("api")
                .hoop(crate::AuthMiddleware)
                .push(
                    Router::with_path("shell/agent/register")
                        .post(crate::runner_http::runner_register),
                )
                .push(Router::with_path("runtime/status").post(runtime_status)),
        )
}

fn effective_status(resp: &Response) -> StatusCode {
    resp.status_code.unwrap_or(StatusCode::OK)
}

async fn register_import_agent_with_capabilities(
    root: &std::path::Path,
    capabilities: Option<crate::runner_protocol::RunnerCapabilities>,
) -> (Arc<ToolRuntime>, Arc<RunnerRegistry>) {
    use crate::runner_protocol::{RunnerProjectSummary, RunnerRegisterRequest};
    let registry = Arc::new(RunnerRegistry::default());
    registry
        .register(crate::test_support::current_runner_registration(
            RunnerRegisterRequest {
                computer_session_availability: None,
                computer_control_epoch: None,
                process_started_at: None,
                build: None,
                job_concurrency_limit: None,
                job_inventory: None,
                coding_agent_providers: None,
                coding_agent_inventory: None,
                client_id: "importer".to_string(),
                runner_instance_id: "inst-import".to_string(),
                runner_protocol_generation: crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
                display_name: None,
                owner: None,
                hostname: None,
                host_context: None,
                capabilities: capabilities.unwrap_or_default(),
                policy: None,
            },
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &registry,
        "importer",
        "inst-import",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: Some(uuid::Uuid::new_v4().to_string()),
            id: "demo".to_string(),
            name: Some("demo".to_string()),
            path: root.to_string_lossy().to_string(),
            allow_patch: true,
            kind: Some("repo".to_string()),
            registration_source: None,
            description: None,
            hooks: Vec::new(),
            disabled: false,
            revision: None,
            root_fingerprint: None,
            lineage: None,
            git_branch: None,
            git_head: None,
            git_dirty: None,
            updated_at: 1,
            shell_profile: None,
        }],
    )
    .await;
    let runtime = Arc::new(ToolRuntime::new_for_tests_with_runner_registry(
        registry.clone(),
    ));
    (runtime, registry)
}

async fn register_import_agent(root: &std::path::Path) -> (Arc<ToolRuntime>, Arc<RunnerRegistry>) {
    register_import_agent_with_capabilities(root, None).await
}

fn spawn_startup_agent_executor(registry: Arc<RunnerRegistry>) -> tokio::task::JoinHandle<()> {
    use crate::runner_protocol::{RunnerPollRequest, RunnerRequest, RunnerResultRequest};
    use std::path::Path;

    fn execute(request: &RunnerRequest) -> (i32, String, String) {
        if request.kind == "file_read" {
            return (1, String::new(), "No such file or directory".to_string());
        }
        let mut command = std::process::Command::new("sh");
        command.arg("-c").arg(&request.command);
        let output = match command
            .current_dir(Path::new(request.cwd.as_deref().unwrap_or(".")))
            .output()
        {
            Ok(output) => output,
            Err(error) => {
                return (
                    -1,
                    String::new(),
                    format!("failed to execute test agent shell: {error}"),
                );
            }
        };
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    }

    tokio::spawn(async move {
        loop {
            if let Some(request) = registry
                .poll(RunnerPollRequest {
                    client_id: "importer".to_string(),
                    runner_instance_id: "inst-import".to_string(),
                })
                .await
                .unwrap()
            {
                let (exit_code, stdout, stderr) = execute(&request);
                registry
                    .complete(RunnerResultRequest {
                        client_id: "importer".to_string(),
                        runner_instance_id: "inst-import".to_string(),
                        request_id: request.request_id,
                        exit_code: Some(exit_code),
                        stdout: Some(stdout),
                        stderr: Some(stderr),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        duration_ms: Some(1),
                        error: None,
                    })
                    .await
                    .unwrap();
            } else {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    })
}

// =========================================================================
// list_projects
// =========================================================================

#[tokio::test]
async fn retained_runtime_endpoints_require_bearer_auth() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = Arc::new(runtime_with_local_project(tmp_proj.path(), "demo"));
    let service = Service::new(build_projects_router(config, db, runtime));

    let endpoints: Vec<(&str, Value)> = vec![
        ("/api/tools/list", json!({})),
        ("/api/tools/call", json!({"tool": "list_tools"})),
        ("/api/runtime/status", json!({})),
        (
            "/api/projects/resolve-or-register",
            json!({"client_id": "oe", "path": "/root/git/my-project"}),
        ),
    ];
    for (path, body) in &endpoints {
        let resp = TestClient::post(format!("http://localhost{path}"))
            .json(body)
            .send(&service)
            .await;
        assert_eq!(
            effective_status(&resp),
            StatusCode::UNAUTHORIZED,
            "{path} should require bearer auth"
        );
    }
}

// =========================================================================
// getRuntimeStatus / /api/runtime/status
// =========================================================================

#[tokio::test]
async fn retired_dedicated_runtime_routes_are_unmounted() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = Arc::new(runtime_with_local_project(tmp_proj.path(), "demo"));
    let service = Service::new(build_projects_router(config, db, runtime));

    for (group, leaf) in [
        ("projects", "get_git_status"),
        ("projects", "list_files"),
        ("projects", "apply_unified_diff"),
        ("projects", "run_shell"),
        ("projects", "run_job"),
        ("projects", "restore_git_paths"),
        ("projects", "discard_untracked"),
        ("jobs", "list"),
        ("jobs", "tail"),
        ("jobs", "stop"),
        ("projects", "list"),
        ("projects", "register"),
        ("projects", "create"),
        ("projects", "unregister"),
        ("runners/config", "check"),
        ("runners/config", "reload"),
    ] {
        let path = format!("/api/{group}/{leaf}");
        let resp = TestClient::post(format!("http://localhost{path}"))
            .bearer_auth("secret")
            .json(&json!({}))
            .send(&service)
            .await;
        assert_eq!(effective_status(&resp), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn http_runtime_status_rejects_wrong_bearer() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = Arc::new(runtime_with_local_project(tmp_proj.path(), "demo"));
    let service = Service::new(build_projects_router(config, db, runtime));

    let resp = TestClient::post("http://localhost/api/runtime/status")
        .bearer_auth("wrong")
        .json(&json!({}))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_runtime_status_correct_bearer_returns_summary() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let (runtime, _registry) = register_import_agent(tmp_proj.path()).await;
    let service = Service::new(build_projects_router(config, db, runtime));

    let mut resp = TestClient::post("http://localhost/api/runtime/status")
        .bearer_auth("secret")
        .json(&json!({}))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["success"], true);
    let out = &body["output"];
    assert_eq!(out["service"], "webcodex");
    assert_eq!(out["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(out["projects"]["mode"], "runner_registered");
    assert!(out["projects"].get("configured").is_none());
    assert!(out["projects"].get("server_static").is_none());
    assert_eq!(out["projects"]["count"], 1);
    assert_eq!(out["projects"]["runner_registered"]["count"], 1);
    assert_eq!(out["projects"]["runner_registered"]["online_count"], 1);
    assert_eq!(out["projects"]["effective"]["count"], 1);
    assert_eq!(out["projects"]["effective"]["status"], "ok");
    assert!(out["runners"]["count"].is_i64());
    assert!(out["jobs"]["active_count"].is_i64());
    assert!(out["jobs"]["running_count"].is_i64());
    assert!(out["jobs"]["queued_count"].is_i64());
    assert_eq!(
        out["runners"]["clients"][0]["job_concurrency"],
        json!({"limit": null, "running": 0, "queued": 0})
    );
    assert!(out["tools"]["count"].is_i64());
    // No secrets in the HTTP response either.
    let serialized = serde_json::to_string(&body).unwrap();
    for forbidden in ["token", "api_key", "secret", "password"] {
        assert!(
            !serialized
                .to_lowercase()
                .contains(&forbidden.to_lowercase()),
            "get_runtime_status HTTP response must not contain '{}'",
            forbidden
        );
    }
}

#[test]
fn http_runtime_status_after_runner_registration_fits_default_worker_stack() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("build production-shaped runtime status regression runtime");

    runtime.block_on(async {
        tokio::spawn(async {
            use crate::runner_protocol::{
                RunnerBuildInfo, RunnerPolicySummary, RunnerProjectSummary, RunnerRegisterRequest,
                ShellJobInventory,
            };

            let config = test_config(Some("secret"));
            let (_tmp, db) = test_db();
            let registry = Arc::new(RunnerRegistry::default());
            let tool_runtime = Arc::new(ToolRuntime::new_for_tests_with_runner_registry(
                registry.clone(),
            ));
            let service = Service::new(build_runner_registration_status_router(
                config,
                db,
                tool_runtime,
                registry.clone(),
            ));
            let policy: RunnerPolicySummary = serde_json::from_value(json!({
                "allow_raw_shell": true,
                "allow_cwd_anywhere": true,
                "allowed_roots": ["/root"],
                "max_timeout_secs": 60,
                "max_output_bytes": 262144,
                "shell_profiles": {
                    "default_profile": null,
                    "configured_count": 0,
                    "prepared_cache_count": 0,
                    "profiles": [],
                    "default_dialect": "sh",
                    "available_dialects": ["sh", "bash"]
                },
                "tool_providers": {
                    "strategy": "native",
                    "claude_code": {
                        "enabled": false,
                        "version": null,
                        "available": false,
                        "process_state": "not_started",
                        "discovered_tool_names": [],
                        "capabilities": {"search_project_text": "unmapped"},
                        "last_error_code": null
                    }
                },
                "mcp_gateway_providers": []
            }))
            .expect("realistic current Runner policy fixture");
            let mut registration =
                crate::test_support::current_runner_registration(RunnerRegisterRequest {
                    computer_session_availability: None,
                    computer_control_epoch: None,
                    process_started_at: Some(1),
                    build: Some(RunnerBuildInfo {
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                        git_commit: Some("0123456789abcdef".to_string()),
                        git_dirty: Some(false),
                        built_at: Some("100".to_string()),
                        target: Some("x86_64-unknown-linux-gnu".to_string()),
                        architecture: Some("x86_64".to_string()),
                    }),
                    job_concurrency_limit: Some(4),
                    job_inventory: Some(ShellJobInventory {
                        active_complete: true,
                        jobs: Vec::new(),
                    }),
                    coding_agent_providers: None,
                    coding_agent_inventory: None,
                    client_id: "status-stack-runner".to_string(),
                    runner_instance_id: "status-stack-instance".to_string(),
                    runner_protocol_generation:
                        crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
                    display_name: Some("Status Stack Runner".to_string()),
                    owner: Some("status-stack".to_string()),
                    hostname: Some("status-stack-host".to_string()),
                    host_context: None,
                    capabilities: Default::default(),
                    policy: Some(policy),
                });
            registration.capabilities.job_state_reconciliation = true;

            let mut register = TestClient::post("http://localhost/api/shell/agent/register")
                .bearer_auth("secret")
                .json(&registration)
                .send(&service)
                .await;
            let register_status = effective_status(&register);
            if register_status != StatusCode::OK {
                let body: Value = register.take_json().await.unwrap_or(Value::Null);
                panic!("realistic Runner registration failed with {register_status}: {body}");
            }
            crate::test_support::apply_project_inventory_snapshot(
                registry.as_ref(),
                "status-stack-runner",
                "status-stack-instance",
                vec![RunnerProjectSummary {
                    deferred_root_path: None,
                    registration_incarnation: Some(uuid::Uuid::new_v4().to_string()),
                    id: "smoke-proj".to_string(),
                    name: Some("Smoke Project".to_string()),
                    path: "/tmp/status-stack-project".to_string(),
                    allow_patch: true,
                    kind: Some("repo".to_string()),
                    registration_source: None,
                    description: None,
                    hooks: Vec::new(),
                    disabled: false,
                    revision: None,
                    root_fingerprint: None,
                    lineage: None,
                    git_branch: Some("main".to_string()),
                    git_head: None,
                    git_dirty: Some(false),
                    updated_at: 1,
                    shell_profile: None,
                }],
            )
            .await;

            let mut status = TestClient::post("http://localhost/api/runtime/status")
                .bearer_auth("secret")
                .json(&json!({}))
                .send(&service)
                .await;
            assert_eq!(effective_status(&status), StatusCode::OK);
            let body: Value = status.take_json().await.unwrap();
            assert_eq!(body["success"], true);
            assert_eq!(body["output"]["runners"]["count"], 1);
            assert_eq!(
                body["output"]["runners"]["clients"][0]["client_id"],
                "status-stack-runner"
            );
            assert_eq!(
                body["output"]["runners"]["clients"][0]["build"]["built_at"],
                "100"
            );
            assert_eq!(
                body["output"]["runners"]["clients"][0]["build"]["target"],
                "x86_64-unknown-linux-gnu"
            );
            assert_eq!(
                body["output"]["runners"]["clients"][0]["build"]["architecture"],
                "x86_64"
            );
        })
        .await
        .expect("runtime status regression task must not abort or panic");
    });
}

#[tokio::test]
async fn http_runtime_status_optional_body_accepts_empty_and_rejects_malformed_json() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let (runtime, _registry) = register_import_agent(tmp_proj.path()).await;
    let service = Service::new(build_projects_router(config, db, runtime));

    let resp = TestClient::post("http://localhost/api/runtime/status")
        .bearer_auth("secret")
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);

    let mut resp = TestClient::post("http://localhost/api/runtime/status")
        .bearer_auth("secret")
        .add_header("content-type", "application/json", true)
        .body("{\"client_id\":")
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["status"], 400);
    assert!(body["error"]
        .as_str()
        .is_some_and(|error| error.contains("Invalid JSON")));
}

// =========================================================================
// Generic /api/tools/call entry point
// =========================================================================

fn phase2_service() -> (tempfile::TempDir, salvo::Service) {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = Arc::new(runtime_with_local_project(tmp_proj.path(), "demo"));
    let service = Service::new(build_projects_router(config, db, runtime));
    (_tmp, service)
}

async fn http_tool_call(service: &Service, body: Value) -> (StatusCode, Value) {
    let mut response = TestClient::post("http://localhost/api/tools/call")
        .bearer_auth("secret")
        .json(&body)
        .send(service)
        .await;
    let status = effective_status(&response);
    let body = response.take_json::<Value>().await.unwrap();
    (status, body)
}

fn full_trace_dir_with_payload(
    root: &std::path::Path,
    phase: &str,
    expected: &Value,
) -> std::path::PathBuf {
    for entry in std::fs::read_dir(root).unwrap().flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = entry.path();
        let Ok(events) = std::fs::read_to_string(path.join("events.jsonl")) else {
            continue;
        };
        for event in events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        {
            if event["event"] != "tool_trace_payload_captured" || event["phase"] != phase {
                continue;
            }
            let Some(relative) = event["payload_path"].as_str() else {
                continue;
            };
            let Ok(compressed) = std::fs::read(path.join(relative)) else {
                continue;
            };
            let Ok(raw) = zstd::stream::decode_all(compressed.as_slice()) else {
                continue;
            };
            if serde_json::from_slice::<Value>(&raw).ok().as_ref() == Some(expected) {
                return path;
            }
        }
    }
    panic!("missing full-trace payload phase {phase} matching this request");
}

#[tokio::test]
async fn http_tools_call_full_trace_captures_raw_effective_and_final_payloads() {
    let trace_root = tempfile::tempdir().unwrap();
    let mut env = crate::test_support::TestEnvGuard::new();
    env.set("WEBCODEX_TOOL_REQUEST_TRACE", "full");
    env.set(
        "WEBCODEX_TOOL_REQUEST_TRACE_DIR",
        trace_root.path().to_string_lossy().as_ref(),
    );
    env.set("WEBCODEX_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES", "8388608");

    let (_tmp, service) = phase2_service();
    let request = json!({
        "tool": "list_tools",
        "params": {}
    });
    let (status, response) = http_tool_call(&service, request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["success"], true);
    crate::tool_request_trace::flush_full_trace_writer();

    let trace_dir = full_trace_dir_with_payload(trace_root.path(), "raw_request_body", &request);
    let events = std::fs::read_to_string(trace_dir.join("events.jsonl")).unwrap();
    let events = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(events
        .iter()
        .any(|event| event["event"] == "api_tool_request_received"));
    assert!(events
        .iter()
        .any(|event| event["event"] == "api_tool_handler_returned"));

    let read_phase = |phase: &str| {
        let relative = events
            .iter()
            .find(|event| {
                event["event"] == "tool_trace_payload_captured" && event["phase"] == phase
            })
            .and_then(|event| event["payload_path"].as_str())
            .unwrap_or_else(|| panic!("missing trace payload phase {phase}"));
        let compressed = std::fs::read(trace_dir.join(relative)).unwrap();
        let raw = zstd::stream::decode_all(compressed.as_slice()).unwrap();
        serde_json::from_slice::<Value>(&raw).unwrap()
    };

    let raw = read_phase("raw_request_body");
    assert_eq!(raw, request);
    let effective = read_phase("effective_arguments");
    assert_eq!(effective, json!({}));
    let final_response = read_phase("final_response");
    assert_eq!(final_response["success"], true);
    assert!(final_response["output"]["tools"].is_array());
}

#[tokio::test]
async fn http_tools_call_full_trace_captures_pre_dispatch_error_response() {
    let trace_root = tempfile::tempdir().unwrap();
    let mut env = crate::test_support::TestEnvGuard::new();
    env.set("WEBCODEX_TOOL_REQUEST_TRACE", "full");
    env.set(
        "WEBCODEX_TOOL_REQUEST_TRACE_DIR",
        trace_root.path().to_string_lossy().as_ref(),
    );
    env.set("WEBCODEX_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES", "8388608");

    let (_tmp, service) = phase2_service();
    let request = json!({"params": {"project": "demo"}});
    let (status, response) = http_tool_call(&service, request.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert_eq!(response["status"], StatusCode::BAD_REQUEST.as_u16());
    assert!(response["error"]
        .as_str()
        .is_some_and(|error| error.contains("tool")));
    crate::tool_request_trace::flush_full_trace_writer();

    let trace_dir = full_trace_dir_with_payload(trace_root.path(), "final_response", &response);
    let events = std::fs::read_to_string(trace_dir.join("events.jsonl")).unwrap();
    let final_payload_path = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|event| {
            event["event"] == "tool_trace_payload_captured" && event["phase"] == "final_response"
        })
        .and_then(|event| event["payload_path"].as_str().map(str::to_string))
        .expect("pre-dispatch final response trace payload");
    let compressed = std::fs::read(trace_dir.join(final_payload_path)).unwrap();
    let raw = zstd::stream::decode_all(compressed.as_slice()).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(), response);
}

#[tokio::test]
async fn tool_manifest_audit_intent_uses_explicit_params() {
    let (tool, params) = extract_tool_call(&json!({
        "tool": "read_tool_manifest",
        "params": {"intent": "audit"},
    }))
    .unwrap();
    let call = ToolCall::from_tool_name(&tool, params).unwrap();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = runtime_with_local_project(tmp_proj.path(), "demo");

    let result = runtime.dispatch(call).await;

    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["intent"], "audit");
    assert_eq!(result.output["filtered"], true);
    assert!(
        result.output["returned_count"].as_u64().unwrap()
            < result.output["total_count"].as_u64().unwrap(),
        "audit intent must not silently degrade to the full manifest: {:?}",
        result.output
    );
}

#[tokio::test]
async fn tool_manifest_exact_name_uses_explicit_params() {
    let (tool, params) = extract_tool_call(&json!({
        "tool": "read_tool_manifest",
        "params": {
            "tool_name": "run_shell",
            "include_recommended_flows": false,
            "include_risk_summary": false
        },
    }))
    .unwrap();
    let call = ToolCall::from_tool_name(&tool, params).unwrap();
    let tmp_proj = tempfile::tempdir().unwrap();
    let runtime = runtime_with_local_project(tmp_proj.path(), "demo");

    let result = runtime.dispatch(call).await;

    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["tool_name"], "run_shell");
    assert_eq!(result.output["contract"]["name"], "run_shell");
    assert_eq!(result.output["contract"]["input_schema"]["type"], "object");
    assert!(result.output["contract"].get("output_schema").is_none());
}

#[tokio::test]
async fn http_tools_call_rejects_flattened_arguments_with_migration_guidance() {
    let (_tmp, service) = phase2_service();
    let mut resp = TestClient::post("http://localhost/api/tools/call")
        .bearer_auth("secret")
        .json(&json!({
            "tool": "get_git_status",
            "project": "agent:importer:demo"
        }))
        .send(&service)
        .await;

    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["status"], 400);
    let error = body["error"].as_str().unwrap_or_default();
    assert!(error.contains("unexpected top-level field"), "{body}");
    assert!(error.contains("'project'"), "{body}");
    assert!(error.contains("'params'"), "{body}");
}

// =========================================================================
// Removed tool identity
// =========================================================================

#[tokio::test]
async fn http_start_coding_task_uses_ordinary_unknown_tool_path() {
    let (_tmp, service) = phase2_service();
    let mut resp = TestClient::post("http://localhost/api/tools/call")
        .bearer_auth("secret")
        .json(&json!({
            "tool": "start_coding_task",
            "params": {"project": "agent:importer:demo"}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);
    let body: Value = resp.take_json().await.unwrap();
    let error = body["error"].as_str().unwrap();
    assert!(
        error.contains("unknown tool 'start_coding_task'"),
        "{error}"
    );
}

#[test]
fn extract_tool_call_rejects_unexpected_top_level_fields_even_with_params() {
    for params in [Value::Null, json!({"project": "right"})] {
        let error = extract_tool_call(&json!({
            "tool": "get_git_status",
            "project": "wrong",
            "params": params,
        }))
        .unwrap_err();

        assert!(error.contains("unexpected top-level field"));
        assert!(error.contains("'project'"));
        assert!(error.contains("'params'"));
        assert!(!error.contains("wrong"));
        assert!(!error.contains("right"));
    }
}

#[test]
fn extract_tool_call_rejects_retired_arguments_envelope() {
    for arguments in [json!(null), json!({"project": "right"})] {
        let error = extract_tool_call(&json!({
            "tool": "get_git_status",
            "arguments": arguments,
        }))
        .unwrap_err();
        assert!(error.contains("arguments"));
        assert!(error.contains("no longer supported"));
        assert!(error.contains("params"));
    }
}

#[test]
fn extract_tool_call_accepts_explicit_write_project_file_params() {
    let (tool, params) = extract_tool_call(&json!({
        "tool": "write_project_file",
        "params": {
            "project": "agent:oe:webcodex",
            "path": "x.tmp",
            "content": "BETA\n",
            "overwrite": true
        },
    }))
    .unwrap();

    assert_eq!(tool, "write_project_file");
    assert_eq!(params["project"], "agent:oe:webcodex");
    assert_eq!(params["path"], "x.tmp");
    assert_eq!(params["content"], "BETA\n");
    assert_eq!(params["overwrite"], true);
}

#[test]
fn extract_tool_call_accepts_explicit_apply_text_edits_params() {
    let (tool, params) = extract_tool_call(&json!({
        "tool": "edit_project_files",
        "params": {
            "project": "agent:special:test",
            "dry_run": true,
            "changes": [{
                "kind": "edit",
                "path": "a.txt",
                "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "edits": [{"kind": "replace_exact", "old_text": "a", "new_text": "b"}]
            }]
        }
    }))
    .unwrap();

    assert_eq!(tool, "edit_project_files");
    assert_eq!(params["project"], "agent:special:test");
    assert_eq!(params["dry_run"], true);
    let changes = params["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["kind"], "edit");
    assert_eq!(changes[0]["path"], "a.txt");
    assert_eq!(changes[0]["edits"][0]["kind"], "replace_exact");
}

#[test]
fn extract_tool_call_no_argument_tool_keeps_null_params() {
    let (tool, params) = extract_tool_call(&json!({"tool": "list_tools"})).unwrap();

    assert_eq!(tool, "list_tools");
    assert!(params.is_null() || params.as_object().is_some_and(|m| m.is_empty()));
}

#[tokio::test]
async fn http_tools_list_returns_names_and_count() {
    let (_tmp, service) = phase2_service();
    let mut resp = TestClient::post("http://localhost/api/tools/list")
        .bearer_auth("secret")
        .json(&json!({}))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["success"], true);
    assert!(
        body["tools"].is_array(),
        "tools array must remain for back-compat"
    );
    assert!(body["names"].is_array(), "names array must be present");
    let names = body["names"].as_array().unwrap();
    assert!(!names.is_empty(), "names must not be empty");
    assert!(names.iter().any(|n| n == "list_tools"));
    assert!(names.iter().any(|n| n == "read_git_log"));
    assert!(names.iter().any(|n| n == "read_workspace_changes"));
    assert!(names.iter().any(|n| n == "review_changes"));
    assert!(names.iter().any(|n| n == "observe_jobs"));
    for retired in [
        "git_diff",
        "git_diff_summary",
        "read_git_diff_hunks",
        "job_status",
        "job_log",
    ] {
        assert!(
            !names.iter().any(|name| name == retired),
            "retired tool {retired} must stay absent from /api/tools/list"
        );
    }
    assert_eq!(body["count"], names.len());
    for tool in body["tools"].as_array().unwrap() {
        assert!(tool["inputSchema"].is_object());
        assert!(tool["outputSchema"].is_object());
    }
    // Optional enrichment fields.
    assert!(body["categories"].is_object(), "categories must be present");
    assert!(
        body["recommended_flows"].is_array(),
        "recommended_flows must be present"
    );
    // names and tools must stay in sync.
    let tools_count = body["tools"].as_array().unwrap().len();
    assert_eq!(tools_count, names.len());
}

#[tokio::test]
async fn http_tools_list_supports_bounded_summary_request() {
    let (_tmp, service) = phase2_service();
    let mut full_resp = TestClient::post("http://localhost/api/tools/list")
        .bearer_auth("secret")
        .json(&json!({}))
        .send(&service)
        .await;
    assert_eq!(effective_status(&full_resp), StatusCode::OK);
    let full_body: Value = full_resp.take_json().await.unwrap();

    let mut resp = TestClient::post("http://localhost/api/tools/list")
        .bearer_auth("secret")
        .json(&json!({
            "category": "git",
            "summary_only": true,
            "limit": 10
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["success"], true);
    assert_eq!(body["category"], "git");
    assert_eq!(body["truncated"], false);
    assert_eq!(body["total_count"], full_body["total_count"]);
    let names = body["names"].as_array().unwrap();
    for tool in [
        "review_changes",
        "read_workspace_changes",
        "read_git_log",
        "read_git_blob",
        "get_git_status",
    ] {
        assert!(names.iter().any(|name| name == tool), "missing {tool}");
    }
    for tool in body["tools"].as_array().unwrap() {
        assert!(tool.get("inputSchema").is_none(), "{tool:?}");
        assert!(tool.get("outputSchema").is_none(), "{tool:?}");
    }
    assert!(
        body.to_string().len() < full_body.to_string().len() / 2,
        "bounded response should be substantially smaller than full list"
    );
}

#[tokio::test]
async fn http_tools_call_rejects_malformed_and_unknown_request_matrix() {
    let (_tmp, service) = phase2_service();
    let cases = vec![
        (
            "unknown tool",
            json!({"tool": "definitely_not_a_tool"}),
            vec!["definitely_not_a_tool"],
            false,
        ),
        (
            "removed run_codex",
            json!({
                "tool": "run_codex",
                "params": {"project": "demo", "prompt": "summarize"}
            }),
            vec!["run_codex"],
            true,
        ),
        (
            "missing required project",
            json!({"tool": "run_shell", "params": {"command": "echo"}}),
            vec!["run_shell", "project"],
            false,
        ),
        (
            "wrong project type",
            json!({"tool": "run_shell", "params": {"project": 123, "command": "echo"}}),
            vec!["run_shell"],
            false,
        ),
        (
            "missing params for argumented tool",
            json!({"tool": "get_git_status"}),
            vec!["get_git_status", "project"],
            false,
        ),
        (
            "null params for argumented tool",
            json!({"tool": "get_git_status", "params": null}),
            vec!["get_git_status", "project"],
            false,
        ),
        (
            "missing outer tool",
            json!({"params": {}}),
            vec!["tool"],
            false,
        ),
    ];

    for (label, request, expected_fragments, verify_no_job) in cases {
        let (status, body) = http_tool_call(&service, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        let error = body["error"].as_str().unwrap_or("");
        for fragment in expected_fragments {
            assert!(
                error.contains(fragment),
                "{label}: error must contain {fragment:?}: {error}"
            );
        }
        if verify_no_job {
            let (status, jobs) =
                http_tool_call(&service, json!({"tool": "list_jobs", "params": {}})).await;
            assert_eq!(status, StatusCode::OK, "{jobs}");
            assert_eq!(jobs["success"], true);
            assert!(jobs["output"]["jobs"].as_array().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn http_tools_call_accepts_omitted_and_null_params_but_rejects_arguments_alias() {
    let (_tmp, service) = phase2_service();
    for request in [
        json!({"tool": "list_tools"}),
        json!({"tool": "list_tools", "params": null}),
    ] {
        let (status, body) = http_tool_call(&service, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "request: {request}");
        assert_eq!(body["success"], true, "request: {request}");
        assert!(body["output"]["tools"].is_array(), "request: {request}");
    }

    let request = json!({"tool": "list_tools", "arguments": null});
    let (status, body) = http_tool_call(&service, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("arguments"));
    assert!(error.contains("no longer supported"));
}

#[tokio::test]
async fn http_tools_call_rejects_arguments_even_when_params_are_present() {
    let (_tmp, service) = phase2_service();
    let (status, body) = http_tool_call(
        &service,
        json!({
            "tool": "read_workspace_changes",
            "params": {"project": "agent:canonical:p"},
            "arguments": {"project": "agent:retired:p"},
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("arguments"), "{error}");
    assert!(error.contains("no longer supported"), "{error}");
    assert!(!error.contains("agent:canonical:p"), "{error}");
    assert!(!error.contains("agent:retired:p"), "{error}");
}

#[tokio::test]
async fn http_tools_call_generic_path_dispatches_representative_project_tools() {
    // One read-side and one write-side tool are sufficient to prove the generic
    // extraction -> ToolCall -> ToolRuntime -> HTTP ToolResult path.
    let (_tmp, service) = phase2_service();
    for (tool, params) in [
        ("get_git_status", json!({"project": "agent:nope:nope"})),
        (
            "write_project_file",
            json!({"project": "agent:nope:nope", "path": "x.txt", "content": "a"}),
        ),
    ] {
        let (status, body) =
            http_tool_call(&service, json!({"tool": tool, "params": params})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{tool}: {body}");
        assert_eq!(body["success"], false, "{tool}: {body}");
        assert!(body["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()));
    }
}

#[tokio::test]
async fn http_tools_list_includes_phase4_edit_tools() {
    let (_tmp, service) = phase2_service();
    let mut resp = TestClient::post("http://localhost/api/tools/list")
        .bearer_auth("secret")
        .json(&json!({}))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    let names = body["names"].as_array().unwrap();
    // `replace_in_file` was removed and `start_session` is ModelHidden; removed
    // Workflow current-session controls must likewise stay absent. Only the
    // visible canonical tools appear here.
    assert!(!names.iter().any(|n| n == "replace_in_file"));
    assert!(!names.iter().any(|n| n == "start_session"));
    for removed in [
        "bind_current_session",
        "current_session",
        "unbind_current_session",
    ] {
        assert!(!names.iter().any(|n| n == removed));
    }
    for hidden in webcodex_tool_contracts::EXACT_MANIFEST_SPECIALIST_TOOL_NAMES {
        assert!(
            !names.iter().any(|n| n == hidden),
            "exact-manifest specialist leaked into ordinary tools/list: {hidden}"
        );
    }
    assert_eq!(body["count"], names.len());
    let tools = body["tools"].as_array().unwrap();
    for name in ["read_files", "run_shell", "edit_project_files"] {
        let tool = tools
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name}"));
        assert!(
            tool["inputSchema"]["properties"]
                .get("session_id")
                .is_some(),
            "tools/list schema missing session_id for {name}"
        );
        assert!(
            !tool["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field == "session_id"),
            "session_id must be optional for {name}"
        );
    }
}
