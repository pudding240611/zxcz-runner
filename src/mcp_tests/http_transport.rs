use super::*;
use base64::{engine::general_purpose, Engine as _};
#[path = "http_transport/client_window.rs"]
mod client_window;
#[path = "http_transport/metadata_trace.rs"]
mod metadata_trace;

async fn legacy_mcp_jsonrpc(service: &Service, token: &str, body: Value) -> (StatusCode, Value) {
    let mut response = TestClient::post("http://localhost/mcp")
        .bearer_auth(token)
        .json(&body)
        .send(service)
        .await;
    let status = effective_status(&response);
    let body = response.take_json::<Value>().await.unwrap();
    (status, body)
}

async fn stateless_2026_jsonrpc(
    service: &Service,
    token: &str,
    protocol_header: Option<&str>,
    method_header: Option<&str>,
    name_header: Option<&str>,
    legacy_session_id: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = TestClient::post("http://localhost/mcp").bearer_auth(token);
    if let Some(protocol_header) = protocol_header {
        request = request.add_header(MCP_PROTOCOL_VERSION_HEADER, protocol_header, true);
    }
    if let Some(method_header) = method_header {
        request = request.add_header(MCP_METHOD_HEADER, method_header, true);
    }
    if let Some(name_header) = name_header {
        request = request.add_header(MCP_NAME_HEADER, name_header, true);
    }
    if let Some(legacy_session_id) = legacy_session_id {
        request = request.add_header(
            crate::client_window::MCP_SESSION_HEADER,
            legacy_session_id,
            true,
        );
    }
    let mut response = request.json(&body).send(service).await;
    assert!(
        response
            .headers()
            .get(crate::client_window::MCP_SESSION_HEADER)
            .is_none(),
        "stateless-2026 must never issue a legacy MCP session id"
    );
    let status = effective_status(&response);
    let body = response.take_json::<Value>().await.unwrap();
    (status, body)
}

async fn stateless_2026_tool_call(
    service: &Service,
    token: &str,
    id: i64,
    name: &str,
    mut arguments: Value,
    legacy_session_id: Option<&str>,
) -> (StatusCode, Value) {
    let invocation_envelope = arguments
        .as_object_mut()
        .and_then(|arguments| arguments.remove("_wc"));
    let (call_name, mut call_params) = if matches!(
        crate::model_surface::adaptive_runtime_gateway_target_route(name),
        crate::model_surface::AdaptiveRuntimeGatewayTargetRoute::Gateway
    ) {
        (
            crate::mcp::tools::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
            adaptive_runtime_gateway_params(name, arguments),
        )
    } else {
        (name, json!({"name": name, "arguments": arguments}))
    };
    if let Some(envelope) = invocation_envelope {
        call_params["arguments"]["_wc"] = envelope;
    }
    stateless_2026_jsonrpc(
        service,
        token,
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/call"),
        Some(call_name),
        legacy_session_id,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": mcp_2026_params(call_params),
        }),
    )
    .await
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

#[test]
fn stateless_full_trace_preserves_raw_invocation_and_records_clean_effective_arguments() {
    std::thread::Builder::new()
        .name("mcp-stateless-full-trace".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build stateless full-trace test runtime")
                .block_on(
                    stateless_full_trace_preserves_raw_invocation_and_records_clean_effective_arguments_body(),
                );
        })
        .expect("spawn stateless full-trace test thread")
        .join()
        .expect("stateless full-trace test thread panicked");
}

async fn stateless_full_trace_preserves_raw_invocation_and_records_clean_effective_arguments_body()
{
    let trace_root = tempfile::tempdir().unwrap();
    let mut env = crate::test_support::TestEnvGuard::new();
    env.set("WEBCODEX_TOOL_REQUEST_TRACE", "full");
    env.set(
        "WEBCODEX_TOOL_REQUEST_TRACE_DIR",
        trace_root.path().to_string_lossy().as_ref(),
    );
    env.set("WEBCODEX_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES", "8388608");

    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let arguments = json!({"project": "agent:missing:demo", "command": "true", "_wc": {"compact_execution": true}});
    let (status, body) =
        stateless_2026_tool_call(&service, "secret", 41, "run_shell", arguments.clone(), None)
            .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    crate::tool_request_trace::flush_full_trace_writer();

    let trace_dir = full_trace_dir_with_payload(trace_root.path(), "raw_arguments", &arguments);
    let events = std::fs::read_to_string(trace_dir.join("events.jsonl")).unwrap();
    let events = events
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();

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

    let raw = read_phase("raw_arguments");
    assert_eq!(raw["_wc"]["compact_execution"], json!(true));
    let effective = read_phase("effective_arguments");
    assert!(effective.get("_wc").is_none());
    assert!(!effective.to_string().contains("__webcodex_"));
}

#[test]
fn stateless_full_trace_correlates_only_hashed_openai_window() {
    std::thread::Builder::new()
        .name("mcp-stateless-window-trace".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build stateless window-trace test runtime")
                .block_on(stateless_full_trace_correlates_only_hashed_openai_window_body());
        })
        .expect("spawn stateless window-trace test thread")
        .join()
        .expect("stateless window-trace test thread panicked");
}

async fn stateless_full_trace_correlates_only_hashed_openai_window_body() {
    use std::collections::BTreeSet;

    let trace_root = tempfile::tempdir().unwrap();
    let mut env = crate::test_support::TestEnvGuard::new();
    env.set("WEBCODEX_TOOL_REQUEST_TRACE", "full");
    env.set(
        "WEBCODEX_TOOL_REQUEST_TRACE_DIR",
        trace_root.path().to_string_lossy().as_ref(),
    );
    env.set("WEBCODEX_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES", "8388608");

    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db.clone(), runtime));
    let raw_window = "openai-window-trace-opaque-secret";

    for id in [51_i64, 52_i64] {
        let mut params = mcp_2026_params(json!({"name": "get_runtime_status", "arguments": {}}));
        params["_meta"]["openai/session"] = json!(raw_window);
        let (status, body) = stateless_2026_jsonrpc(
            &service,
            "secret",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/call"),
            Some("get_runtime_status"),
            None,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": params,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["result"]["isError"], false, "{body}");
    }

    // tools/list is liveness evidence for the same hashed Window, but it is not
    // meaningful coding work and cannot establish a Workflow Session relation.
    let mut list_params = mcp_2026_params(json!({}));
    list_params["_meta"]["openai/session"] = json!(raw_window);
    let (status, listed) = stateless_2026_jsonrpc(
        &service,
        "secret",
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/list"),
        None,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 53,
            "method": "tools/list",
            "params": list_params,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert!(listed["result"]["tools"].is_array(), "{listed}");

    // A later unrelated request in the same Window: trace persistence is
    // asynchronous, so the tools/list row is not guaranteed to be last.
    let mut params = mcp_2026_params(json!({"name": "get_runtime_status", "arguments": {}}));
    params["_meta"]["openai/session"] = json!(raw_window);
    let (status, body) = stateless_2026_jsonrpc(
        &service,
        "secret",
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/call"),
        Some("get_runtime_status"),
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 54,
            "method": "tools/call",
            "params": params,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["isError"], false, "{body}");
    crate::tool_request_trace::flush_full_trace_writer();

    let mut trace_ids = BTreeSet::new();
    let mut window_keys = BTreeSet::new();
    let mut traced_requests = 0_usize;
    for entry in std::fs::read_dir(trace_root.path()).unwrap().flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let trace_dir = entry.path();
        let Ok(events_text) = std::fs::read_to_string(trace_dir.join("events.jsonl")) else {
            continue;
        };
        assert!(
            !events_text.contains(raw_window),
            "raw OpenAI window identity leaked into trace metadata"
        );
        let events = events_text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        if let Some(parsed) = events.iter().find(|event| {
            event["event"] == "mcp_tool_request_parsed"
                && event["tool_name"] == "get_runtime_status"
        }) {
            traced_requests += 1;
            let trace_id = parsed["server_trace_id"]
                .as_str()
                .expect("parsed trace event server_trace_id");
            let window_key = parsed["client_window_key"]
                .as_str()
                .expect("parsed trace event hashed client window");
            assert_eq!(parsed["client_window_source"], "openai-session");
            assert_eq!(window_key.len(), 64);
            assert!(window_key.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_ne!(window_key, raw_window);
            trace_ids.insert(trace_id.to_string());
            window_keys.insert(window_key.to_string());
        }

        for event in &events {
            let Some(relative) = event.get("payload_path").and_then(Value::as_str) else {
                continue;
            };
            let compressed = std::fs::read(trace_dir.join(relative)).unwrap();
            let raw = zstd::stream::decode_all(compressed.as_slice()).unwrap();
            assert!(
                !String::from_utf8_lossy(&raw).contains(raw_window),
                "raw OpenAI window identity leaked into compressed trace payload"
            );
        }
    }

    assert_eq!(traced_requests, 3, "expected one parsed event per request");
    assert_eq!(
        trace_ids.len(),
        3,
        "requests must keep distinct trace identities"
    );
    assert_eq!(
        window_keys.len(),
        1,
        "the same ChatGPT window must produce one stable hashed correlation key"
    );

    let durable_rows = {
        let conn = db.conn_for_tests();
        let mut stmt = conn
            .prepare(
                "SELECT action_name, operation, client_window_key, client_window_source,
                        server_trace_id, summary_json, error_summary, warning_summary,
                        window_meaningful, recorder_gap_session_id
                 FROM action_events
                 WHERE client_window_key IS NOT NULL
                 ORDER BY window_started_at_ms, event_id",
            )
            .unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    };
    assert_eq!(durable_rows.len(), 4);
    let durable_debug = format!("{durable_rows:?}");
    assert!(
        !durable_debug.contains(raw_window),
        "raw OpenAI Window identity leaked into ActionAudit SQLite rows: {durable_debug}"
    );
    let durable_keys = durable_rows
        .iter()
        .map(|row| row.2.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(durable_keys.len(), 1);
    // Persistence is asynchronous, so the last row is not the tools/list row.
    // Match the request by identity and require exactly one match, then keep
    // every invariant the positional assertion used to cover.
    let list_rows = durable_rows
        .iter()
        .filter(|row| row.0 == "toolsList")
        .collect::<Vec<_>>();
    assert_eq!(list_rows.len(), 1, "{durable_rows:?}");
    assert_eq!(list_rows[0].1.as_deref(), Some("mcp_tools_list"));
    assert_eq!(list_rows[0].8, 0);
    assert!(list_rows[0].9.is_none());
    assert!(
        list_rows[0]
            .4
            .as_deref()
            .is_some_and(|trace_id| !trace_ids.contains(trace_id)),
        "the tools/list row must not belong to a tools/call trace: {durable_rows:?}"
    );
}

#[tokio::test]
async fn mcp_tools_call_writes_a_summary_action_audit_row() {
    // Use a canonical Adaptive direct tool so this test isolates ActionAudit behavior.
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db.clone(), runtime));
    let mut resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_runtime_status", "arguments": {"summary_only": true}}
        }))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));
    let body: Value = resp.take_json().await.unwrap();
    let structured = &body["result"]["structuredContent"];
    assert_eq!(structured["success"], true);
    assert!(structured["error"].is_null());
    let expected_tool_result_bytes = serde_json::to_vec(structured).unwrap().len() as u64;

    // End the connection guard structurally inside the block: the awaited
    // requests below must not overlap it.
    let (
        endpoint,
        action,
        operation,
        status,
        summary,
        duration_ms,
        request_observed_at_ms,
        response_handed_at_ms,
        response_streaming,
        window_continuity_eligible,
    ) = {
        let conn = db.conn_for_tests();
        let (
            endpoint,
            action,
            operation,
            status,
            duration_ms,
            request_observed_at_ms,
            response_handed_at_ms,
            response_streaming,
            window_continuity_eligible,
        ): (
            String,
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
        ) = conn
            .query_row(
                "SELECT endpoint, action_name, operation, status, duration_ms,
                        request_observed_at_ms, response_handed_at_ms,
                        response_streaming, window_continuity_eligible
                 FROM action_events",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .unwrap();
        // Summary-level discipline: no tool output is persisted for MCP rows.
        let summary: String = conn
            .query_row("SELECT summary_json FROM action_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        (
            endpoint,
            action,
            operation,
            status,
            summary,
            duration_ms,
            request_observed_at_ms,
            response_handed_at_ms,
            response_streaming,
            window_continuity_eligible,
        )
    };
    assert_eq!(endpoint, "/mcp");
    assert_eq!(action, "toolsCall");
    assert_eq!(operation, "get_runtime_status");
    assert_eq!(status, "success");
    let request_observed_at_ms = request_observed_at_ms.expect("canonical MCP request start");
    let response_handed_at_ms = response_handed_at_ms.expect("canonical MCP response handoff");
    assert!(response_handed_at_ms >= request_observed_at_ms);
    assert!(duration_ms >= 0);
    assert!(
        duration_ms <= response_handed_at_ms - request_observed_at_ms,
        "legacy ActionAudit duration ends at its pre-render audit boundary, not response handoff"
    );
    assert_eq!(response_streaming, Some(0));
    assert_eq!(
        window_continuity_eligible,
        Some(0),
        "observability/discovery tools must not become meaningful continuity endpoints"
    );
    let summary: Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary["transport"], "mcp");
    assert!(
        summary.get("output").is_none(),
        "summary must not embed tool output: {summary}"
    );
    let telemetry = &summary["model_ergonomics"];
    assert_eq!(telemetry["schema_version"], 13);
    assert_eq!(telemetry["tool_name"], "get_runtime_status");
    assert_eq!(telemetry["tool_category"], "runtime");
    assert_eq!(telemetry["success"], true);
    assert_eq!(
        telemetry["serialized_result_bytes"].as_u64().unwrap(),
        expected_tool_result_bytes,
        "MCP telemetry must count the final structuredContent ToolResult, not JSON-RPC/content framing"
    );
    assert!(telemetry["recovery_kind"].is_null());

    // Non-tool methods stay out of the audit.
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));

    // A no-id tools/call is a JSON-RPC notification. The core dispatcher
    // intentionally ignores every notification, so it must not create a
    // successful action row for work that never ran.
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "get_runtime_status", "arguments": {"summary_only": true}}
        }))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::ACCEPTED));

    let count: i64 = {
        let conn = db.conn_for_tests();
        conn.query_row("SELECT COUNT(*) FROM action_events", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(count, 1);
}

#[tokio::test]
async fn observe_jobs_action_audit_remains_window_meaningful_transport() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db.clone(), runtime));

    let mut response = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {
                "name": "observe_jobs",
                "arguments": {"items": [{"job_id": "missing-job-for-activity-test"}]}
            }
        }))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let body: Value = response.take_json().await.unwrap();
    assert!(body.get("result").is_some(), "{body}");

    let (operation, window_meaningful, continuity_eligible): (String, i64, Option<i64>) = db
        .conn_for_tests()
        .query_row(
            "SELECT operation, window_meaningful, window_continuity_eligible FROM action_events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(operation, "observe_jobs");
    assert_eq!(window_meaningful, 1);
    assert_eq!(continuity_eligible, Some(1));
}

#[tokio::test]
async fn mcp_pre_result_invalid_arguments_still_records_generic_attempt() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db.clone(), runtime));
    let mut response = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {"name": "read_files", "arguments": {}}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&response), StatusCode::BAD_REQUEST);
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(body["error"]["code"], -32602);

    let summary: String = db
        .conn_for_tests()
        .query_row(
            "SELECT summary_json FROM action_events WHERE operation = 'read_files'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let summary: Value = serde_json::from_str(&summary).unwrap();
    let telemetry = &summary["model_ergonomics"];
    assert_eq!(telemetry["tool_name"], "read_files");
    assert_eq!(telemetry["success"], false);
    assert_eq!(telemetry["error_kind"], "invalid_arguments");
    assert!(telemetry["serialized_result_bytes"].is_null());
}

fn seed_action_audit_pat(db: &crate::Database, user: &crate::models::UserRecord) -> String {
    let plaintext = crate::auth::generate_api_token();
    let record = crate::models::ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "action-audit-test".to_string(),
        key_prefix: crate::auth::token_prefix(&plaintext),
        created_at: chrono::Utc::now().timestamp(),
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read project:read project:write job:run".to_string(),
        expires_at: None,
        kind: crate::models::TOKEN_KIND_USER.to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&record, &crate::auth::hash_token(&plaintext))
        .unwrap();
    plaintext
}

#[tokio::test]
async fn mcp_pat_tools_call_persists_user_attribution() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let user = seed_user(&db, "alice");
    let token = seed_action_audit_pat(&db, &user);
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db.clone(), runtime));

    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_runtime_status", "arguments": {"summary_only": true}}
        }))
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));

    let attrs: (Option<String>, Option<String>, Option<String>) = db
        .conn_for_tests()
        .query_row(
            "SELECT principal_kind, principal_user_id, oauth_client_id FROM action_events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(attrs.0.as_deref(), Some("user"));
    assert_eq!(attrs.1.as_deref(), Some(user.id.as_str()));
    assert_eq!(attrs.2, None);
}

async fn authority_probe(
    service: &Service,
    host: &str,
    origin: Option<&str>,
    forwarded_host: Option<&str>,
) -> StatusCode {
    let mut request = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header("host", host, true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }));
    if let Some(origin) = origin {
        request = request.add_header("origin", origin, true);
    }
    if let Some(forwarded_host) = forwarded_host {
        request = request
            .add_header("x-forwarded-host", forwarded_host, true)
            .add_header("x-forwarded-proto", "http", true);
    }
    let response = request.send(service).await;
    effective_status(&response)
}

#[tokio::test]
async fn http_mcp_rejects_dns_rebinding_authority_before_jsonrpc_dispatch() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    assert_eq!(
        authority_probe(
            &service,
            "evil.example.com",
            Some("http://evil.example.com"),
            None,
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        authority_probe(
            &service,
            "evil.example.com",
            Some("http://evil.example.com"),
            Some("localhost"),
        )
        .await,
        StatusCode::FORBIDDEN,
        "client-supplied forwarded authority must not bypass Host validation"
    );
}

#[tokio::test]
async fn http_mcp_accepts_loopback_authorities_without_requiring_origin() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    for host in ["localhost", "127.0.0.1", "[::1]"] {
        assert_eq!(
            authority_probe(&service, host, None, None).await,
            StatusCode::OK,
            "loopback Host {host} should remain valid without Origin"
        );
    }
}

#[tokio::test]
async fn http_mcp_accepts_configured_public_authority_and_matching_origin() {
    let mut env = crate::test_support::TestEnvGuard::new();
    env.set("WEBCODEX_PUBLIC_URL", "https://mcp.example.test");
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    assert_eq!(
        authority_probe(
            &service,
            "mcp.example.test",
            Some("https://mcp.example.test"),
            None,
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        authority_probe(
            &service,
            "mcp.example.test:443",
            Some("https://mcp.example.test"),
            None,
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        authority_probe(
            &service,
            "mcp.example.test",
            Some("http://mcp.example.test"),
            None,
        )
        .await,
        StatusCode::FORBIDDEN,
        "configured HTTPS public origin must not accept an HTTP Origin"
    );
}

#[tokio::test]
async fn http_mcp_rejects_malformed_host_and_origin() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    assert_eq!(
        authority_probe(&service, "localhost:notaport", None, None).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        authority_probe(&service, "localhost", Some("not-an-origin"), None).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        authority_probe(&service, "localhost", Some("http://localhost/extra"), None,).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn http_mcp_authority_and_auth_contract_matrix() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let user = seed_user(&db, "mcp-contract-alice");
    let pat = crate::test_support::seed_user_token_with_scopes(&db, &user, "runtime:read");
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });

    // Duplicate Host header -> 400
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&pat)
        .add_header("host", "localhost", true)
        .add_header("host", "127.0.0.1", false)
        .json(&init_payload)
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);

    // Duplicate Origin header -> 400
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&pat)
        .add_header("host", "localhost", true)
        .add_header("origin", "http://localhost", true)
        .add_header("origin", "http://localhost", false)
        .json(&init_payload)
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::BAD_REQUEST);

    // Untrusted Host -> 403
    assert_eq!(
        authority_probe(&service, "evil.example", None, None).await,
        StatusCode::FORBIDDEN
    );

    // Cross-origin Origin -> 403
    assert_eq!(
        authority_probe(&service, "localhost", Some("https://evil.example"), None).await,
        StatusCode::FORBIDDEN
    );

    // Non-application/json POST -> 415
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&pat)
        .add_header("host", "localhost", true)
        .add_header("content-type", "text/plain", true)
        .body("not-json")
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Missing or invalid Bearer token -> 401 (with no OAuth WWW-Authenticate header)
    for token in [None, Some("wc_pat_invalid"), Some("wc_oat_removed")] {
        let mut req = TestClient::post("http://localhost/mcp")
            .add_header("host", "localhost", true)
            .json(&init_payload);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req.send(&service).await;
        assert_eq!(effective_status(&resp), StatusCode::UNAUTHORIZED);
        assert!(
            !resp.headers().contains_key("www-authenticate"),
            "removed OAuth challenge must not appear on 401"
        );
    }

    // Valid loopback Host + Bearer PAT -> 200
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth(&pat)
        .add_header("host", "localhost", true)
        .json(&init_payload)
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);

    // Valid loopback Host + direct shared key (when enabled) -> 200
    env.enable_direct_shared_key();
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("local-shared-key")
        .add_header("host", "127.0.0.1", true)
        .json(&init_payload)
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
}

#[tokio::test]
async fn http_mcp_initialize_success() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let session_id = resp
        .headers
        .get(crate::client_window::MCP_SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .expect("initialize must mint an MCP session id");
    assert!(session_id.starts_with("wc_mcp_"));
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 1);
    assert_eq!(body["result"]["serverInfo"]["name"], "webcodex");
    assert!(body["result"]["protocolVersion"].is_string());
    assert_eq!(
        body["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
}

#[tokio::test]
async fn http_mcp_accepts_chatgpt_2025_11_25_protocol_header() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut response = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_CHATGPT_PROTOCOL_VERSION,
            true,
        )
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 199,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_CHATGPT_PROTOCOL_VERSION
                }
            }
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&response), StatusCode::OK);
    let body: Value = response.take_json().await.unwrap();
    assert!(body["result"]["tools"].is_array());
    assert!(body["result"].get("resultType").is_none());
}

#[tokio::test]
async fn http_mcp_2026_protocol_error_matrix_and_legacy_session_compatibility() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let params = mcp_2026_params(json!({}));

    let cases = vec![
        (
            "missing headers",
            None,
            None,
            json!({"jsonrpc": "2.0", "id": 200, "method": "tools/list", "params": params.clone()}),
            StatusCode::BAD_REQUEST,
            json!(MCP_HEADER_MISMATCH),
            200,
        ),
        (
            "method header mismatch",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("ping"),
            json!({"jsonrpc": "2.0", "id": 202, "method": "tools/list", "params": params.clone()}),
            StatusCode::BAD_REQUEST,
            json!(MCP_HEADER_MISMATCH),
            202,
        ),
        (
            "missing client capabilities",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/list"),
            json!({
                "jsonrpc": "2.0",
                "id": 2021,
                "method": "tools/list",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": MCP_STATELESS_PROTOCOL_VERSION}}
            }),
            StatusCode::BAD_REQUEST,
            json!(-32602),
            2021,
        ),
        (
            "protocol header mismatch",
            Some("2099-01-01"),
            Some("tools/list"),
            json!({"jsonrpc": "2.0", "id": 2022, "method": "tools/list", "params": params.clone()}),
            StatusCode::BAD_REQUEST,
            json!(MCP_HEADER_MISMATCH),
            2022,
        ),
        (
            "malformed client info",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/list"),
            json!({
                "jsonrpc": "2.0",
                "id": 2023,
                "method": "tools/list",
                "params": {"_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_STATELESS_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "missing-version"}
                }}
            }),
            StatusCode::BAD_REQUEST,
            json!(-32602),
            2023,
        ),
        (
            "invalid jsonrpc",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/list"),
            json!({"id": 2024, "method": "tools/list", "params": params.clone()}),
            StatusCode::BAD_REQUEST,
            json!(-32600),
            2024,
        ),
        (
            "unsupported protocol",
            Some("2099-01-01"),
            Some("tools/list"),
            json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/list",
                "params": {"_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2099-01-01",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }}
            }),
            StatusCode::BAD_REQUEST,
            json!(MCP_UNSUPPORTED_PROTOCOL_VERSION),
            203,
        ),
        (
            "unknown method",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("prompts/list"),
            json!({"jsonrpc": "2.0", "id": 206, "method": "prompts/list", "params": params.clone()}),
            StatusCode::NOT_FOUND,
            json!(-32601),
            206,
        ),
    ];

    for (label, protocol, method, request, expected_status, expected_code, expected_id) in cases {
        let (status, body) =
            stateless_2026_jsonrpc(&service, "secret", protocol, method, None, None, request).await;
        assert_eq!(status, expected_status, "{label}: {body}");
        assert_eq!(body["id"], expected_id, "{label}: {body}");
        assert_eq!(body["error"]["code"], expected_code, "{label}: {body}");
        if label == "unsupported protocol" {
            assert_eq!(body["error"]["data"]["requested"], "2099-01-01");
            assert_eq!(
                body["error"]["data"]["supported"],
                json!(MCP_SUPPORTED_PROTOCOL_VERSIONS)
            );
        }
    }

    let (status, body) = stateless_2026_jsonrpc(
        &service,
        "secret",
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/list"),
        None,
        Some("legacy-session-must-be-ignored"),
        json!({"jsonrpc": "2.0", "id": 201, "method": "tools/list", "params": params}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], 201);
    assert_eq!(body["result"]["resultType"], "complete");
    assert_eq!(body["result"]["cacheScope"], "private");
}

#[tokio::test]
async fn http_mcp_2026_invalid_request_metadata_maps_to_invalid_params_before_dispatch() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    for (label, params, id) in [
        ("missing meta", json!({}), 2100),
        (
            "missing protocol version",
            json!({"_meta": {"io.modelcontextprotocol/clientCapabilities": {}}}),
            2101,
        ),
        (
            "non-string protocol version",
            json!({"_meta": {
                "io.modelcontextprotocol/protocolVersion": 7,
                "io.modelcontextprotocol/clientCapabilities": {}
            }}),
            2102,
        ),
    ] {
        let (status, body) = stateless_2026_jsonrpc(
            &service,
            "secret",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/list"),
            None,
            None,
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert_eq!(body["id"], id, "{label}: {body}");
        assert_eq!(body["error"]["code"], -32602, "{label}: {body}");
        assert_ne!(
            body["error"]["code"], MCP_HEADER_MISMATCH,
            "{label}: {body}"
        );
        assert!(
            body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("Invalid params:")),
            "{label}: {body}"
        );
        assert!(body.get("result").is_none(), "{label}: {body}");
    }

    let (status, body) = stateless_2026_jsonrpc(
        &service,
        "secret",
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/list"),
        None,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 2103,
            "method": "tools/list",
            "params": mcp_2026_params(json!({}))
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], 2103);
    assert!(body.get("error").is_none(), "{body}");
    assert!(body.get("result").is_some(), "{body}");
}

#[tokio::test]
async fn http_mcp_2026_tools_call_requires_matching_name_and_accepts_base64_sentinel() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let params = mcp_2026_params(json!({"name": "get_runtime_status", "arguments": {}}));

    for (label, name_header, id) in [
        ("missing name", None, 204),
        ("mismatched name", Some("read_files"), 2041),
    ] {
        let (status, body) = stateless_2026_jsonrpc(
            &service,
            "secret",
            Some(MCP_STATELESS_PROTOCOL_VERSION),
            Some("tools/call"),
            name_header,
            None,
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params.clone()}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert_eq!(body["id"], id);
        assert_eq!(body["error"]["code"], MCP_HEADER_MISMATCH);
    }

    let encoded = general_purpose::STANDARD.encode("get_runtime_status");
    let encoded = format!("=?base64?{encoded}?=");
    let (status, body) = stateless_2026_jsonrpc(
        &service,
        "secret",
        Some(MCP_STATELESS_PROTOCOL_VERSION),
        Some("tools/call"),
        Some(&encoded),
        None,
        json!({"jsonrpc": "2.0", "id": 205, "method": "tools/call", "params": params}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], 205);
    assert_eq!(body["result"]["resultType"], "complete");
}

#[tokio::test]
async fn http_mcp_2026_bundled_ui_apps_are_empty_and_not_found() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    let mut listed = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "resources/list", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2060,
            "method": "resources/list",
            "params": mcp_2026_ui_params(json!({}))
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&listed), StatusCode::OK);
    let list_body: Value = listed.take_json().await.unwrap();
    assert_eq!(list_body["result"]["resources"], json!([]));

    let uri = "ui://webcodex/computer/v12";
    let mut read = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "resources/read", true)
        .add_header(MCP_NAME_HEADER, uri, true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20601,
            "method": "resources/read",
            "params": mcp_2026_ui_params(json!({"uri": uri}))
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&read), StatusCode::BAD_REQUEST);
    let read_body: Value = read.take_json().await.unwrap();
    assert_eq!(read_body["error"]["code"], -32602);
    assert_eq!(read_body["error"]["data"]["uri"], uri);
}

#[tokio::test]
async fn http_mcp_2026_validates_resource_name_header_before_resource_contract() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let params = mcp_2026_params(json!({"uri": "file:///demo.txt"}));

    let mut missing_name = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "resources/read", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2061,
            "method": "resources/read",
            "params": params.clone()
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&missing_name), StatusCode::BAD_REQUEST);
    let missing_body: Value = missing_name.take_json().await.unwrap();
    assert_eq!(missing_body["error"]["code"], MCP_HEADER_MISMATCH);

    let mut unsupported = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "resources/read", true)
        .add_header(MCP_NAME_HEADER, "file:///demo.txt", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2062,
            "method": "resources/read",
            "params": params
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&unsupported), StatusCode::BAD_REQUEST);
    let unsupported_body: Value = unsupported.take_json().await.unwrap();
    assert_eq!(unsupported_body["error"]["code"], -32602);
}

#[tokio::test]
async fn http_mcp_2026_rejects_legacy_lifecycle_and_cross_origin_transport() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    let mut initialize = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "initialize", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 207,
            "method": "initialize",
            "params": mcp_2026_params(json!({}))
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&initialize), StatusCode::NOT_FOUND);
    let initialize_body: Value = initialize.take_json().await.unwrap();
    assert_eq!(initialize_body["error"]["code"], -32601);

    let cross_origin = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .add_header(MCP_METHOD_HEADER, "tools/list", true)
        .add_header("origin", "https://attacker.example", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 208,
            "method": "tools/list",
            "params": mcp_2026_params(json!({}))
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&cross_origin), StatusCode::FORBIDDEN);

    let legacy_cross_origin = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header("origin", "https://attacker.example", true)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2081,
            "method": "tools/list",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(
        effective_status(&legacy_cross_origin),
        StatusCode::FORBIDDEN
    );

    let legacy_cross_origin_get = TestClient::get("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header("origin", "https://attacker.example", true)
        .send(&service)
        .await;
    assert_eq!(
        effective_status(&legacy_cross_origin_get),
        StatusCode::FORBIDDEN
    );

    let modern_get = TestClient::get("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .send(&service)
        .await;
    assert_eq!(
        effective_status(&modern_get),
        StatusCode::METHOD_NOT_ALLOWED
    );

    let modern_delete = TestClient::delete("http://localhost/mcp")
        .bearer_auth("secret")
        .add_header(
            MCP_PROTOCOL_VERSION_HEADER,
            MCP_STATELESS_PROTOCOL_VERSION,
            true,
        )
        .send(&service)
        .await;
    assert_eq!(
        effective_status(&modern_delete),
        StatusCode::METHOD_NOT_ALLOWED
    );
}
#[tokio::test]
async fn http_mcp_tools_call_uses_result_envelope_for_success_and_business_failure() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));

    for (id, name, arguments, expected_is_error) in [
        (
            3,
            "get_runtime_status",
            json!({"summary_only": true}),
            false,
        ),
        (
            31,
            "read_files",
            json!({
                "project": "agent:nope:nope",
                "items": [{"path": "README.md"}]
            }),
            true,
        ),
    ] {
        let (status, body) = legacy_mcp_jsonrpc(
            &service,
            "secret",
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert_eq!(body["id"], id);
        assert_eq!(body["result"]["content"][0]["type"], "text");
        assert!(body["result"]["content"][0]["text"].is_string());
        assert!(body["result"]["structuredContent"].is_object());
        assert!(body["result"]["structuredContent"]["success"].is_boolean());
        assert_eq!(body["result"]["isError"], expected_is_error);
        assert_eq!(
            body["result"]["structuredContent"]["success"],
            !expected_is_error
        );
        assert!(body.get("error").is_none(), "{name}: {body}");
    }
}

#[tokio::test]
async fn http_mcp_protocol_error_matrix_preserves_ids() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let cases = [
        (
            "unknown tool",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}}
            }),
            4,
            -32602,
            Some("no_such_tool"),
        ),
        (
            "unknown method",
            json!({"jsonrpc": "2.0", "id": 5, "method": "no_such_method", "params": {}}),
            5,
            -32601,
            Some("no_such_method"),
        ),
        (
            "invalid jsonrpc",
            json!({"jsonrpc": "1.0", "id": 6, "method": "initialize", "params": {}}),
            6,
            -32600,
            None,
        ),
    ];

    for (label, request, expected_id, expected_code, message_fragment) in cases {
        let (status, body) = legacy_mcp_jsonrpc(&service, "secret", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {body}");
        assert_eq!(body["id"], expected_id, "{label}: {body}");
        assert_eq!(body["error"]["code"], expected_code, "{label}: {body}");
        if let Some(fragment) = message_fragment {
            assert!(
                body["error"]["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(fragment)),
                "{label}: {body}"
            );
        }
    }
}

#[tokio::test]
async fn http_mcp_without_bearer_is_unauthorized() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let resp = TestClient::post("http://localhost/mcp")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "initialize",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_mcp_with_wrong_bearer_is_unauthorized() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("wrong-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "initialize",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_mcp_with_correct_bearer_succeeds() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "ping",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["id"], 9);
    assert!(body["result"].is_object());
}
#[tokio::test]
async fn http_mcp_notification_returns_accepted_with_empty_body() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut resp = TestClient::post("http://localhost/mcp")
        .bearer_auth("secret")
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }))
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::ACCEPTED);
    let text = resp.take_string().await.unwrap();
    assert!(text.is_empty(), "notification response body must be empty");
}

#[tokio::test]
async fn http_mcp_get_discovery_returns_metadata() {
    let config = test_config(Some("secret"));
    let (_tmp, db) = test_db();
    let runtime = Arc::new(test_runtime());
    let service = Service::new(build_test_router(config, db, runtime));
    let mut resp = TestClient::get("http://localhost/mcp")
        .bearer_auth("secret")
        .send(&service)
        .await;
    assert_eq!(effective_status(&resp), StatusCode::OK);
    let body: Value = resp.take_json().await.unwrap();
    assert_eq!(body["name"], "webcodex");
    assert!(body["version"].is_string());
    assert_eq!(body["protocol"], "mcp");
    assert!(body["protocolVersion"].is_string());
    assert_eq!(body["endpoint"], "/mcp");
    let methods = body["methods"].as_array().unwrap();
    let method_names: Vec<String> = methods
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect();
    assert!(method_names.contains(&"initialize".to_string()));
    assert!(method_names.contains(&"tools/list".to_string()));
    assert!(method_names.contains(&"tools/call".to_string()));
    assert!(method_names.contains(&"notifications/initialized".to_string()));
    assert_eq!(body["auth"]["type"], "bearer");
    assert_eq!(body["auth"]["required"], true);
    assert_eq!(
        body["auth"]["header"],
        "Authorization: Bearer <shared_key_or_wc_pat>"
    );
    let auth_json = body["auth"].to_string();
    assert!(
        auth_json.contains("shared_key_or_wc_pat"),
        "MCP auth metadata must advertise shared key or wc_pat bearer use: {auth_json}"
    );
    assert!(
        !auth_json.contains("wc_pat_user_api_token"),
        "MCP auth metadata must not regress to PAT-only placeholder: {auth_json}"
    );
}
