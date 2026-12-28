//! Focused contract and Runner-boundary tests for `read_files`.

use super::super::*;
use super::support::*;
use crate::runner_protocol::{RunnerCapabilities, RunnerPollRequest, RunnerResultRequest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;

async fn scoped_read(
    runtime: &ToolRuntime,
    scope: super::super::read_cache::ReadScope,
    items: Vec<ReadFilesItem>,
) -> ToolResult {
    super::super::read_cache::READ_SCOPE
        .scope(scope, runtime.read_files("demo".into(), items, None))
        .await
}

#[tokio::test]
async fn read_files_snapshot_service_does_not_retain_unrelated_runtime_state() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-service-lifetime";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let resolved = runtime.resolve_project_input("demo").await.unwrap();
    let registry = runtime.runner_registry.clone();
    let runner = registry.get_runner_view(client).await.unwrap();
    let runner_project_id = crate::tool_runtime::runner_local_project_id(&resolved.resolved_id)
        .unwrap()
        .to_string();
    let reader = super::super::files::ProjectFileReader::new(registry.clone());
    let reads = runtime.reads.clone();
    let unrelated_state = std::sync::Arc::downgrade(&runtime.presentation);
    let read = super::super::read_cache::READ_SCOPE.scope(
        super::super::read_cache::ReadScope::new(None, Some("service-session")),
        reads.read_project_snapshot(
            &reader,
            &resolved,
            &runner_project_id,
            &runner.runner_instance_id,
            None,
            "a.rs".into(),
            Some(1),
            Some(2),
            None,
            tokio::time::Instant::now() + Duration::from_secs(30),
        ),
    );
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    let request = next_read_request(&runtime, client).await;
    // The read domain retains its own cache/revisions and the narrow Runner
    // reader, not presentation, Session or validation state from ToolRuntime.
    drop(runtime);
    assert!(unrelated_state.upgrade().is_none());
    registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(canonical_agent_file_read_range("one\ntwo\nthree\n", 1, 2)),
            stderr: Some(String::new()),
            duration_ms: Some(1),
            ..runner_result_request(
                client.to_string(),
                runner.runner_instance_id.clone(),
                request.request_id,
            )
        })
        .await
        .unwrap();
    let result = read.await.unwrap();
    assert_eq!(result.content, "one\ntwo");
}

#[tokio::test]
async fn read_files_snapshot_service_fences_sha_without_read_scope() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-service-unscoped-sha";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let resolved = runtime.resolve_project_input("demo").await.unwrap();
    let runner = runtime
        .runner_registry
        .get_runner_view(client)
        .await
        .unwrap();
    let runner_project_id =
        crate::tool_runtime::runner_local_project_id(&resolved.resolved_id).unwrap();
    let expected_sha = "a".repeat(64);
    let read = runtime.read_project_snapshot(
        &resolved,
        runner_project_id,
        &runner.runner_instance_id,
        None,
        "a.rs".into(),
        Some(1),
        Some(2),
        Some(&expected_sha),
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    let request = next_read_request(&runtime, client).await;
    complete_read(&runtime, client, &request, "one\ntwo\n").await;
    assert_eq!(
        read.await.unwrap_err(),
        super::super::files::FileReadFailure::StaleRevision
    );
}

#[tokio::test]
async fn read_files_session_cache_validates_sha_and_slices_partial_ranges() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-cache-hit";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let content = "one\ntwo\nthree\nfour\nfive\n";
    let first = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(4))],
    );
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let request = next_read_request(&runtime, client).await;
    assert_eq!(request.end_line, Some(4));
    complete_read(&runtime, client, &request, content).await;
    let first = first.await;
    let revision = first.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .unwrap();

    for expected in [None, Some(revision)] {
        let mut requested = item("a.rs", Some(2), Some(2));
        requested.expected_read_revision = expected;
        let hit = scoped_read(&runtime, scope.clone(), vec![requested]);
        tokio::pin!(hit);
        assert!(futures_util::poll!(&mut hit).is_pending());
        let probe = next_read_request(&runtime, client).await;
        assert_eq!((probe.start_line, probe.end_line), (Some(2), Some(2)));
        complete_read(&runtime, client, &probe, content).await;
        let result = hit.await;
        assert_eq!(result.output["items"][0]["output"]["text"], "two\nthree");
        assert_eq!(
            result.output["items"][0]["output"]["read_revision"],
            revision
        );
    }
    // A partially overlapping range must read the requested range, never
    // pretend that the cached prefix covers the missing suffix.
    let miss = scoped_read(&runtime, scope, vec![item("a.rs", Some(4), Some(2))]);
    tokio::pin!(miss);
    assert!(futures_util::poll!(&mut miss).is_pending());
    let request = next_read_request(&runtime, client).await;
    assert_eq!((request.start_line, request.end_line), (Some(4), Some(5)));
    complete_read(&runtime, client, &request, content).await;
    assert_eq!(
        miss.await.output["items"][0]["output"]["text"],
        "four\nfive"
    );
}

#[tokio::test]
async fn read_files_session_cache_external_change_stales_revision_and_refreshes_unfenced_read() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-cache-change";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let old = "one\ntwo\nthree\n";
    let first = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(2))],
    );
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let request = next_read_request(&runtime, client).await;
    complete_read(&runtime, client, &request, old).await;
    let revision = first.await.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .unwrap();
    // Only the unreturned third line changes: validating range bytes alone
    // would incorrectly accept this old full-file revision.
    let changed = "one\ntwo\nCHANGED\n";
    let stale = scoped_read(
        &runtime,
        scope.clone(),
        vec![fenced_item("a.rs", Some(1), Some(2), revision)],
    );
    tokio::pin!(stale);
    assert!(futures_util::poll!(&mut stale).is_pending());
    let probe = next_read_request(&runtime, client).await;
    assert_eq!(probe.end_line, Some(1));
    complete_read(&runtime, client, &probe, changed).await;
    assert_stale_read_item(&stale.await, 0, "a.rs");

    let unfenced = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(2))],
    );
    tokio::pin!(unfenced);
    assert!(futures_util::poll!(&mut unfenced).is_pending());
    let probe = next_read_request(&runtime, client).await;
    assert_eq!(probe.end_line, Some(2));
    complete_read(&runtime, client, &probe, changed).await;
    let result = unfenced.await;
    assert_eq!(result.output["items"][0]["success"], true);
    assert_ne!(
        result.output["items"][0]["output"]["read_revision"],
        revision
    );

    let external = scoped_read(&runtime, scope, vec![item("a.rs", Some(1), Some(2))]);
    tokio::pin!(external);
    assert!(futures_util::poll!(&mut external).is_pending());
    let probe = next_read_request(&runtime, client).await;
    assert_eq!(probe.end_line, Some(1));
    complete_read(&runtime, client, &probe, "new\ncontent\n").await;
    assert!(futures_util::poll!(&mut external).is_pending());
    let fresh = next_read_request(&runtime, client).await;
    assert_eq!(fresh.end_line, Some(2));
    complete_read(&runtime, client, &fresh, "new\ncontent\n").await;
    assert_eq!(
        external.await.output["items"][0]["output"]["text"],
        "new\ncontent"
    );
}

#[tokio::test]
async fn read_files_singleflight_merges_pending_reads_but_not_completed_reads() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-flight";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let auth = auth_context(None, true);
    let call = |start| ToolCall::ReadFiles {
        sub_repo: None,
        project: "demo".into(),
        items: vec![item("a.rs", start, Some(2))],
        session_id: None,
        with_line_numbers: None,
        max_result_bytes: None,
    };
    let first = runtime.dispatch_with_auth(call(None), Some(&auth));
    let second = runtime.dispatch_with_auth(call(Some(1)), Some(&auth));
    tokio::pin!(first, second);
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    let request = next_read_request(&runtime, client).await;
    let instance = runtime
        .runner_registry
        .get_runner_view(client)
        .await
        .unwrap()
        .runner_instance_id;
    assert_no_pending_read(&runtime, client, &instance).await;
    complete_read(&runtime, client, &request, "one\ntwo\n").await;
    let a = first.await;
    let b = second.await;
    assert_eq!(a.output, b.output);
    let third = runtime.dispatch_with_auth(call(None), Some(&auth));
    tokio::pin!(third);
    assert!(futures_util::poll!(&mut third).is_pending());
    let request = next_read_request(&runtime, client).await;
    assert_eq!(request.end_line, Some(2));
    complete_read(&runtime, client, &request, "changed\ntwo\n").await;
    assert_eq!(
        third.await.output["items"][0]["output"]["text"],
        "changed\ntwo"
    );
}

#[tokio::test]
async fn read_files_singleflight_isolates_authority_and_survives_one_cancelled_waiter() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-flight-authority";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let mut first = Box::pin(scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", None, Some(2))],
    ));
    let mut second = Box::pin(scoped_read(
        &runtime,
        scope,
        vec![item("a.rs", None, Some(2))],
    ));
    let other = scoped_read(
        &runtime,
        super::super::read_cache::ReadScope::new(
            Some(&crate::auth::AuthContext::new(
                crate::auth::AuthKind::Bootstrap,
            )),
            Some("session-a"),
        ),
        vec![item("a.rs", None, Some(2))],
    );
    tokio::pin!(other);
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    assert!(futures_util::poll!(&mut other).is_pending());
    let request = next_read_request(&runtime, client).await;
    let other_request = next_read_request(&runtime, client).await;
    assert_ne!(request.request_id, other_request.request_id);
    drop(first);
    complete_read(&runtime, client, &request, "one\ntwo\n").await;
    complete_read(&runtime, client, &other_request, "one\ntwo\n").await;
    assert_eq!(second.await.output["succeeded_count"], 1);
    assert_eq!(other.await.output["succeeded_count"], 1);
}

#[tokio::test]
async fn read_files_singleflight_late_waiter_keeps_its_own_deadline_budget() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-flight-deadline";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let resolved = runtime.resolve_project_input("demo").await.unwrap();
    let runner_instance_id = runtime
        .runner_registry
        .get_runner_view(client)
        .await
        .unwrap()
        .runner_instance_id;
    let runner_project_id = crate::tool_runtime::runner_local_project_id(&resolved.resolved_id)
        .unwrap()
        .to_string();
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let base = tokio::time::Instant::now();
    let first_deadline = base + Duration::from_secs(5);
    let first = super::super::read_cache::READ_SCOPE.scope(
        scope.clone(),
        runtime.read_project_snapshot(
            &resolved,
            &runner_project_id,
            &runner_instance_id,
            None,
            "a.rs".into(),
            Some(1),
            Some(2),
            None,
            first_deadline,
        ),
    );
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let first_request = next_read_request(&runtime, client).await;

    // This caller's deadline extends beyond the first flight's bounded physical
    // lifetime, so joining that flight would shorten its original read budget.
    let second_deadline = base + Duration::from_secs(20);
    let second = super::super::read_cache::READ_SCOPE.scope(
        scope,
        runtime.read_project_snapshot(
            &resolved,
            &runner_project_id,
            &runner_instance_id,
            None,
            "a.rs".into(),
            Some(1),
            Some(2),
            None,
            second_deadline,
        ),
    );
    tokio::pin!(second);
    assert!(futures_util::poll!(&mut second).is_pending());
    let second_request = runtime
        .runner_registry
        .poll(RunnerPollRequest {
            client_id: client.into(),
            runner_instance_id: runner_instance_id.clone(),
        })
        .await
        .unwrap()
        .expect("late waiter must bypass a flight that expires before its caller deadline");
    assert_ne!(first_request.request_id, second_request.request_id);
    assert_no_pending_read(&runtime, client, &runner_instance_id).await;

    complete_read(&runtime, client, &first_request, "one\ntwo\n").await;
    complete_read(&runtime, client, &second_request, "one\ntwo\n").await;
    assert!(first.await.is_ok());
    assert!(second.await.is_ok());
}

#[tokio::test]
async fn read_files_singleflight_last_waiter_drop_cancels_runner_registry_request() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-flight-cancel";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let mut first = Box::pin(scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", None, Some(2))],
    ));
    let mut second = Box::pin(scoped_read(
        &runtime,
        scope,
        vec![item("a.rs", None, Some(2))],
    ));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut second).is_pending());
    let request = next_read_request(&runtime, client).await;

    drop(first);
    tokio::task::yield_now().await;
    drop(second);
    // PendingReadGuard performs async registry cleanup from Drop. Yielding lets
    // that already-spawned cancellation run without relying on wall-clock sleeps.
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }

    let late = runtime
        .runner_registry
        .complete(RunnerResultRequest {
            exit_code: Some(0),
            stdout: Some(canonical_agent_file_read_output("one\ntwo\n", 1)),
            stderr: Some(String::new()),
            duration_ms: Some(1),
            ..runner_result_request(client.into(), "inst".into(), request.request_id)
        })
        .await;
    assert!(
        late.is_err(),
        "dropping the last singleflight waiter left an orphan RunnerRegistry request"
    );
}

#[test]
fn read_files_planner_deduplicates_default_ranges_without_extending_union_cap() {
    use super::super::read_files::coalesce_read_files_items;
    let planned = coalesce_read_files_items(vec![
        item("a.rs", None, None),
        item("a.rs", Some(1), Some(2000)),
        item("a.rs", Some(30), Some(10)),
    ]);
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0].limit, Some(2000));
    let planned = coalesce_read_files_items(vec![
        item("a.rs", Some(1), Some(400)),
        item("a.rs", Some(401), Some(1)),
    ]);
    assert_eq!(planned.len(), 2);
}

fn item(path: &str, start_line: Option<usize>, limit: Option<usize>) -> ReadFilesItem {
    ReadFilesItem {
        path: path.to_string(),
        start_line,
        limit,
        expected_read_revision: None,
    }
}

fn fenced_item(
    path: &str,
    start_line: Option<usize>,
    limit: Option<usize>,
    expected_read_revision: u64,
) -> ReadFilesItem {
    ReadFilesItem {
        path: path.to_string(),
        start_line,
        limit,
        expected_read_revision: Some(expected_read_revision),
    }
}

async fn read_revision_for(
    runtime: &ToolRuntime,
    client_id: &str,
    project: &str,
    path: &str,
    content: &str,
) -> u64 {
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.to_string();
        let path = path.to_string();
        async move {
            runtime
                .read_files(project, vec![item(&path, Some(1), Some(1))], None)
                .await
        }
    });
    let request = next_read_request(runtime, client_id).await;
    assert_eq!(request.path.as_deref(), Some(path));
    complete_read(runtime, client_id, &request, content).await;
    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    result.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .expect("successful read must expose read_revision")
}

async fn assert_no_pending_read(runtime: &ToolRuntime, client_id: &str, runner_instance_id: &str) {
    let pending = runtime
        .runner_registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: runner_instance_id.to_string(),
        })
        .await
        .unwrap();
    assert!(
        pending.is_none(),
        "stale read must fail before Runner dispatch"
    );
}

fn assert_stale_read_item(result: &ToolResult, index: usize, path: &str) {
    assert!(
        result.success,
        "item failure must not fail the batch transport"
    );
    let item = &result.output["items"][index];
    assert_eq!(item["success"], false);
    assert_eq!(item["path"], path);
    assert_eq!(item["output"]["error_kind"], "read_file_failed");
    assert_eq!(item["output"]["reason_code"], "stale_read_revision");
    assert_eq!(item["output"]["path"], path);
    assert_eq!(item["output"]["state_changed"], false);
    for field in [
        "expected_read_revision",
        "actual_read_revision",
        "sha256",
        "text",
        "mismatch_kind",
        "safe_retry",
        "snapshot_stable",
    ] {
        assert!(item["output"].get(field).is_none(), "{item}");
    }
}

async fn replace_runner_project_at_path(
    runtime: &ToolRuntime,
    client_id: &str,
    runner_instance_id: &str,
    project_id: &str,
    root: &std::path::Path,
) {
    runtime
        .runner_registry
        .register(crate::test_support::runner_registration(
            client_id,
            runner_instance_id,
            RunnerCapabilities {
                shell: true,
                git: true,
                file_read: true,
                file_write: true,
                internal_posix_script: true,
                ..Default::default()
            },
        ))
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client_id,
        runner_instance_id,
        vec![named_registered_project(
            client_id,
            project_id,
            project_id,
            &root.to_string_lossy(),
            1,
        )],
    )
    .await;
}

async fn next_read_request(
    runtime: &ToolRuntime,
    client_id: &str,
) -> crate::runner_protocol::RunnerRequest {
    wait_for_patch_agent_request(runtime, client_id).await
}

async fn complete_read(
    runtime: &ToolRuntime,
    client_id: &str,
    request: &crate::runner_protocol::RunnerRequest,
    content: &str,
) {
    complete_agent_ranged_file_read_request(runtime, client_id, request, content).await;
}

#[test]
fn read_files_input_schema_enforces_batch_and_item_bounds() {
    let specs = registered_tool_specs();
    let read_files = spec_named(&specs, "read_files");
    let schema = &read_files.input_schema;
    let validates = |value: &Value| {
        crate::test_support::validate_schema_instance_for_test(value, schema).is_ok()
    };

    assert!(validates(
        &json!({"project": "demo", "items": [{"path": "a.rs"}]})
    ));
    assert!(validates(&json!({
        "project": "demo",
        "items": (0..8).map(|index| json!({"path": format!("{index}.rs")})).collect::<Vec<_>>()
    })));
    assert_eq!(schema["properties"]["items"]["minItems"], 1);
    assert_eq!(schema["properties"]["items"]["maxItems"], 8);
    assert!(!validates(&json!({
        "project": "demo",
        "items": (0..9).map(|index| json!({"path": format!("{index}.rs")})).collect::<Vec<_>>()
    })));
    assert_eq!(
        schema["properties"]["items"]["items"]["properties"]["path"]["minLength"],
        1
    );
    assert_eq!(
        schema["properties"]["max_result_bytes"]["default"],
        64 * 1024
    );
    assert_eq!(schema["properties"]["max_result_bytes"]["minimum"], 0);
    assert!(schema["properties"]["max_result_bytes"]
        .get("maximum")
        .is_none());
    let budget_description = schema["properties"]["max_result_bytes"]["description"]
        .as_str()
        .unwrap();
    assert!(budget_description.contains("runtime-clamped"));
    assert!(budget_description.contains("8..512 KiB"));
    assert!(validates(&json!({
        "project": "demo",
        "items": [{"path": "a.rs"}],
        "max_result_bytes": 128 * 1024
    })));
    for max_result_bytes in [0, 1, 512 * 1024 + 1, 1024 * 1024] {
        assert!(validates(&json!({
            "project": "demo",
            "items": [{"path": "a.rs"}],
            "max_result_bytes": max_result_bytes
        })));
    }
    assert!(!validates(&json!({
        "project": "demo",
        "items": [{"path": "a.rs"}],
        "max_result_bytes": -1
    })));
    assert!(!validates(&json!({
        "project": "demo",
        "items": [{"path": "a.rs"}],
        "max_result_bytes": "65536"
    })));
    for revision in [1_u64, 9_007_199_254_740_991] {
        assert!(validates(&json!({
            "project": "demo",
            "items": [{"path": "a.rs", "expected_read_revision": revision}]
        })));
        let parsed = ToolCall::from_tool_name(
            "read_files",
            json!({
                "project": "demo",
                "items": [{"path": "a.rs", "expected_read_revision": revision}]
            }),
        )
        .expect("valid expected_read_revision must parse");
        assert!(matches!(
            parsed,
            ToolCall::ReadFiles { items, .. }
                if items[0].expected_read_revision == Some(revision)
        ));
    }
    for invalid_revision in [
        json!(0),
        json!(9_007_199_254_740_992_u64),
        json!("1"),
        Value::Null,
    ] {
        let value = json!({
            "project": "demo",
            "items": [{"path": "a.rs", "expected_read_revision": invalid_revision}]
        });
        assert!(!validates(&value));
        assert!(ToolCall::from_tool_name("read_files", value).is_err());
    }
    assert!(!validates(&json!({
        "project": "demo",
        "items": [{"path": "a.rs", "unexpected": true}]
    })));
    assert!(!validates(&json!({
        "project": "demo",
        "items": [{"path": "a.rs"}],
        "unexpected": true
    })));
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["items"]["items"]["additionalProperties"],
        false
    );

    for count in [1, 8] {
        let parsed = ToolCall::from_tool_name(
            "read_files",
            json!({
                "project": "demo",
                "items": (0..count)
                    .map(|index| json!({"path": format!("{index}.rs")}))
                    .collect::<Vec<_>>(),
                "with_line_numbers": true
            }),
        )
        .unwrap();
        assert!(matches!(parsed, ToolCall::ReadFiles { items, .. } if items.len() == count));
    }

    for invalid in [
        json!({"project": "demo", "items": []}),
        json!({
            "project": "demo",
            "items": (0..9).map(|index| json!({"path": format!("{index}.rs")})).collect::<Vec<_>>()
        }),
        json!({"project": "demo", "items": [{"path": " "}]}),
        json!({"project": "demo", "items": [{"path": "a.rs", "unexpected": true}]}),
        json!({"project": "demo", "items": [{"path": "a.rs"}], "unexpected": true}),
    ] {
        assert!(ToolCall::from_tool_name("read_files", invalid).is_err());
    }
}

#[tokio::test]
async fn read_files_returns_ordered_normalized_successes_after_out_of_order_completion() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "batch-success";
    let runtime_project =
        register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let first_content = "one\ntwo\nthree\nfour\n";
    let second_content = "main\n";

    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![
                        item("src/lib.rs", Some(2), Some(2)),
                        item("src/main.rs", None, Some(1)),
                    ],
                    Some(true),
                )
                .await
        }
    });
    let request_a = next_read_request(&runtime, client_id).await;
    let request_b = next_read_request(&runtime, client_id).await;
    assert_eq!(request_a.kind, "file_read");
    assert_eq!(request_b.kind, "file_read");

    for request in [&request_b, &request_a] {
        let content = match request.path.as_deref() {
            Some("src/lib.rs") => first_content,
            Some("src/main.rs") => second_content,
            other => panic!("unexpected read path: {other:?}"),
        };
        complete_read(&runtime, client_id, request, content).await;
    }
    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["project"], runtime_project);
    assert_eq!(result.output["requested_count"], 2);
    assert_eq!(result.output["returned_count"], 2);
    assert_eq!(result.output["succeeded_count"], 2);
    assert_eq!(result.output["failed_count"], 0);
    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items[0]["index"], 0);
    assert_eq!(items[0]["path"], "src/lib.rs");
    assert_eq!(items[0]["output"]["text"], "2 | two\n3 | three");
    assert_eq!(items[0]["output"]["format"], "numbered");
    assert_eq!(items[0]["output"]["start_line"], 2);
    assert_eq!(items[0]["output"]["returned_lines"], 2);
    assert_eq!(items[0]["output"]["end_line"], 3);
    assert_eq!(items[0]["output"]["has_more"], true);
    assert_eq!(items[0]["output"]["next_start_line"], 4);
    assert_eq!(
        items[0]["output"]["sha256"],
        format!("{:x}", Sha256::digest(first_content.as_bytes()))
    );
    assert_eq!(items[1]["index"], 1);
    assert_eq!(items[1]["path"], "src/main.rs");
    assert_eq!(items[1]["output"]["text"], "1 | main");
    assert_eq!(result.output["output_truncated"], false);
    assert!(result.output["next_index"].is_null());

    let mut result = result;
    let projection =
        super::super::result_projection::ModelFacingProjectionPlan::capture(&ToolCall::ReadFiles {
            sub_repo: None,
            project: runtime_project,
            items: vec![
                item("src/lib.rs", Some(2), Some(2)),
                item("src/main.rs", None, Some(1)),
            ],
            session_id: None,
            with_line_numbers: Some(true),
            max_result_bytes: None,
        });
    projection.project(&mut result);
    assert!(result.output.get("suggested_call").is_none());
    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let serialized = serde_json::to_value(&result).unwrap();
    crate::test_support::validate_schema_instance_for_test(&serialized, &schema).unwrap();
}

#[tokio::test]
async fn read_files_coalescing_falls_back_when_merged_range_crosses_byte_ceiling() {
    use webcodex_workspace::file_read_range::{read_range_from, EffectiveRange, ReadFileReason};

    let line = format!("{}\n", "x".repeat(600));
    let content = line.repeat(360);
    assert!(read_range_from(content.as_bytes(), EffectiveRange::new(Some(1), Some(180))).is_ok());
    assert!(read_range_from(
        content.as_bytes(),
        EffectiveRange::new(Some(181), Some(180))
    )
    .is_ok());
    let merged_error =
        read_range_from(content.as_bytes(), EffectiveRange::new(Some(1), Some(360))).unwrap_err();
    assert_eq!(merged_error.reason, ReadFileReason::RangeTooLarge);

    assert_merged_byte_fallback(content).await;
}

#[tokio::test]
async fn read_files_coalescing_falls_back_when_json_escaping_crosses_byte_ceiling() {
    use webcodex_workspace::file_read_normalize::{serialized_fits, success_output};
    use webcodex_workspace::file_read_range::{read_range_from, EffectiveRange};
    let content = format!("{}\n", "\"".repeat(400)).repeat(360);
    let merged =
        read_range_from(content.as_bytes(), EffectiveRange::new(Some(1), Some(360))).unwrap();
    assert!(!serialized_fits(&success_output(&merged, false)));
    for start in [1, 181] {
        let member = read_range_from(
            content.as_bytes(),
            EffectiveRange::new(Some(start), Some(180)),
        )
        .unwrap();
        assert!(serialized_fits(&success_output(&member, true)));
    }
    assert_merged_byte_fallback(content).await;
}

async fn assert_merged_byte_fallback(content: String) {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "coalesced-range-byte-fallback";
    register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;

    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![
                        item("src/lib.rs", Some(1), Some(180)),
                        item("src/lib.rs", Some(181), Some(180)),
                    ],
                    Some(false),
                )
                .await
        }
    });

    let merged = next_read_request(&runtime, client_id).await;
    assert_eq!(merged.start_line, Some(1));
    assert_eq!(merged.end_line, Some(360));
    complete_patch_agent_request(
        &runtime,
        client_id,
        &merged.request_id,
        1,
        "",
        "read_file failed: range_too_large",
    )
    .await;

    let first = next_read_request(&runtime, client_id).await;
    assert_eq!(first.start_line, Some(1));
    assert_eq!(first.end_line, Some(180));
    complete_read(&runtime, client_id, &first, &content).await;

    let second = next_read_request(&runtime, client_id).await;
    assert_eq!(second.start_line, Some(181));
    assert_eq!(second.end_line, Some(360));
    complete_read(&runtime, client_id, &second, &content).await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["succeeded_count"], 2);
    assert_eq!(result.output["failed_count"], 0);
    assert_eq!(result.output["items"][0]["output"]["returned_lines"], 180);
    assert_eq!(result.output["items"][1]["output"]["returned_lines"], 180);
    assert_eq!(
        result.output["items"][0]["output"]["sha256"],
        result.output["items"][1]["output"]["sha256"]
    );
}

#[tokio::test]
async fn read_files_coalesced_numbering_overflow_keeps_members_without_rereading() {
    use webcodex_workspace::file_read_range::{read_range_from, EffectiveRange};
    let content = format!("{}\n", "\"".repeat(356)).repeat(360);
    let range =
        read_range_from(content.as_bytes(), EffectiveRange::new(Some(1), Some(360))).unwrap();
    let plain =
        super::super::files::slice_read_file_range(&range, Some(1), Some(360), false, "a.rs");
    assert!(plain.is_ok());
    let numbered =
        super::super::files::slice_read_file_range(&range, Some(1), Some(360), true, "a.rs");
    assert_eq!(
        numbered.unwrap_err(),
        super::super::files::FileReadFailure::Read(
            webcodex_workspace::file_read_range::ReadFileReason::RangeTooLarge,
        )
    );

    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-plan-numbered";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let resolved = runtime.resolve_project_input("demo").await.unwrap();
    let read = runtime.read_files_coalesced_resolved(
        &resolved,
        vec![
            item("a.rs", Some(1), Some(180)),
            item("a.rs", Some(181), Some(180)),
        ],
        Some(true),
    );
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    let request = next_read_request(&runtime, client).await;
    assert_eq!(request.end_line, Some(360));
    complete_read(&runtime, client, &request, &content).await;
    let output = read.await;
    let result = output.result;
    let items = output.items;
    assert_eq!(result.output["succeeded_count"], 2);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].limit, Some(180));
    assert_eq!(items[1].start_line, Some(181));
}

#[tokio::test]
async fn read_files_session_cache_fails_closed_on_delete_and_runner_replacement() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-cache-replacement";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-a"));
    let first = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(2))],
    );
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let request = next_read_request(&runtime, client).await;
    complete_read(&runtime, client, &request, "a\nb\n").await;
    let revision = first.await.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .unwrap();
    let deleted = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(2))],
    );
    tokio::pin!(deleted);
    assert!(futures_util::poll!(&mut deleted).is_pending());
    let probe = next_read_request(&runtime, client).await;
    assert_eq!(probe.end_line, Some(1));
    complete_patch_agent_request(
        &runtime,
        client,
        &probe.request_id,
        1,
        "",
        "read_file failed: not_found",
    )
    .await;
    assert_eq!(
        deleted.await.output["items"][0]["output"]["reason_code"],
        "not_found"
    );
    // Restore the old content to repopulate the cache before replacement.
    let restored = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(2))],
    );
    tokio::pin!(restored);
    assert!(futures_util::poll!(&mut restored).is_pending());
    let request = next_read_request(&runtime, client).await;
    assert_eq!(request.end_line, Some(2));
    complete_read(&runtime, client, &request, "a\nb\n").await;
    assert_eq!(restored.await.output["succeeded_count"], 1);
    replace_runner_project_at_path(&runtime, client, "replacement", "demo", root.path()).await;
    let stale = scoped_read(
        &runtime,
        scope.clone(),
        vec![fenced_item("a.rs", Some(1), Some(2), revision)],
    )
    .await;
    assert_stale_read_item(&stale, 0, "a.rs");
    assert_no_pending_read(&runtime, client, "replacement").await;
    let replacement = scoped_read(&runtime, scope, vec![item("a.rs", Some(1), Some(2))]);
    tokio::pin!(replacement);
    assert!(futures_util::poll!(&mut replacement).is_pending());
    let request = runtime
        .runner_registry
        .poll(RunnerPollRequest {
            client_id: client.into(),
            runner_instance_id: "replacement".into(),
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.end_line, Some(2));
    complete_patch_agent_request_for_instance(
        &runtime,
        client,
        "replacement",
        &request.request_id,
        0,
        &canonical_agent_file_read_range("new\nrunner\n", 1, 2),
        "",
    )
    .await;
    assert_eq!(
        replacement.await.output["items"][0]["output"]["text"],
        "new\nrunner"
    );
}

#[tokio::test]
async fn read_files_reuses_read_revision_for_same_full_file_snapshot_across_ranges() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-revision-reuse";
    register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let content = "one\ntwo\nthree\nfour\n";

    let first = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![item("src/lib.rs", Some(1), Some(2))],
                    Some(false),
                )
                .await
        }
    });
    let first_request = next_read_request(&runtime, client_id).await;
    complete_read(&runtime, client_id, &first_request, content).await;
    let first = first.await.unwrap();
    assert!(first.success, "{:?}", first.error);
    let first_revision = first.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .expect("first read revision");

    let second = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![item("src/lib.rs", Some(3), Some(2))],
                    Some(false),
                )
                .await
        }
    });
    let second_request = next_read_request(&runtime, client_id).await;
    complete_read(&runtime, client_id, &second_request, content).await;
    let second = second.await.unwrap();
    assert!(second.success, "{:?}", second.error);
    let second_revision = second.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .expect("second read revision");

    assert_eq!(first_revision, second_revision);
    assert_eq!(
        first.output["items"][0]["output"]["sha256"],
        second.output["items"][0]["output"]["sha256"]
    );
}

#[tokio::test]
async fn read_file_dispatch_complete_success_is_sparse_after_session_recording() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-sparse-single";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let session_id = "session-sparse-read".to_string();
    let auth = auth_context(None, true);
    let content = "one\ntwo";

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let session_id = session_id.clone();
        let auth = auth.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![crate::tool_runtime::ReadFilesItem {
                            path: "src/lib.rs".to_string(),
                            start_line: None,
                            limit: None,
                            expected_read_revision: None,
                        }],
                        session_id: Some(session_id),
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    let request = next_read_request(&runtime, client_id).await;
    assert_eq!(request.path.as_deref(), Some("src/lib.rs"));
    complete_read(&runtime, client_id, &request, content).await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    let item = &result.output["items"][0];
    assert_eq!(item["output"]["text"], "one\ntwo");
    assert_eq!(item["path"], "src/lib.rs");
    assert!(item["output"].get("sha256").is_none());
    assert!(item["output"]["read_revision"].as_u64().is_some());
    assert_eq!(item["output"]["total_lines"], 2);
    for omitted in [
        "format",
        "start_line",
        "limit",
        "returned_lines",
        "end_line",
        "has_more",
        "next_start_line",
        "continuation",
    ] {
        assert!(
            item["output"].get(omitted).is_none(),
            "complete full-file read item field {omitted} should be omitted: {item}"
        );
    }
    let sparse_bytes = serde_json::to_vec(&result.output).unwrap().len();
    assert!(
        sparse_bytes <= 600,
        "complete sparse one-item read_files regressed above model-facing budget: {sparse_bytes} bytes"
    );
    eprintln!("read_files_sparse_complete_one_item_bytes={sparse_bytes}");

    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let serialized = serde_json::to_value(&result).unwrap();
    crate::test_support::validate_schema_instance_for_test(&serialized, &schema).unwrap_or_else(
        |error| panic!("sparse one-item read_files success must match schema: {error}"),
    );
}

#[tokio::test]
async fn read_files_explicit_followup_rejects_changed_snapshot() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-source-change";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let auth = auth_context(None, true);
    let first_content = "one\ntwo\nthree";

    let first = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let auth = auth.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![crate::tool_runtime::ReadFilesItem {
                            path: "src/lib.rs".to_string(),
                            start_line: Some(1),
                            limit: Some(1),
                            expected_read_revision: None,
                        }],
                        session_id: None,
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    let request = next_read_request(&runtime, client_id).await;
    complete_read(&runtime, client_id, &request, first_content).await;
    let first = first.await.unwrap();
    let first_item = &first.output["items"][0];
    let first_revision = first_item["output"]["read_revision"]
        .as_u64()
        .expect("first read revision");
    assert!(first.output.get("suggested_call").is_none());
    let next_call = ToolCall::ReadFiles {
        sub_repo: None,
        project: project.clone(),
        items: vec![ReadFilesItem {
            path: "src/lib.rs".into(),
            start_line: Some(2),
            limit: Some(1),
            expected_read_revision: Some(first_revision),
        }],
        session_id: None,
        with_line_numbers: None,
        max_result_bytes: None,
    };

    // Insert a line before the cursor between calls. The range request still
    // reaches the exact Runner, but Runtime must reject its changed full-file
    // snapshot rather than expose shifted continuation content.
    let changed_content = "zero\none\ntwo\nthree";
    let second = tokio::spawn({
        let runtime = runtime.clone();
        let auth = auth.clone();
        async move { runtime.dispatch_with_auth(next_call, Some(&auth)).await }
    });
    let request = next_read_request(&runtime, client_id).await;
    assert_eq!(request.start_line, Some(2));
    complete_read(&runtime, client_id, &request, changed_content).await;
    let second = second.await.unwrap();
    assert!(second.success, "batch transport should remain successful");
    let second_item = &second.output["items"][0];
    assert_eq!(second_item["success"], false);
    assert_eq!(second_item["output"]["error_kind"], "read_file_failed");
    assert_eq!(second_item["output"]["reason_code"], "stale_read_revision");
    assert_eq!(second_item["output"]["path"], "src/lib.rs");
    assert_eq!(second_item["output"]["state_changed"], false);
    for field in ["text", "read_revision", "sha256", "actual_read_revision"] {
        assert!(second_item["output"].get(field).is_none(), "{second_item}");
    }
    assert!(second.output.get("suggested_call").is_none());
}

#[tokio::test]
async fn read_files_rejects_revision_from_previous_runtime_before_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let client_id = "read-restart-revision";
    let runtime_a = ToolRuntime::new_for_tests();
    let project_a =
        register_runner_project_at_path(&runtime_a, client_id, "demo", root.path()).await;
    let revision = read_revision_for(
        &runtime_a,
        client_id,
        &project_a,
        "src/lib.rs",
        "one\ntwo\n",
    )
    .await;

    let runtime_b = ToolRuntime::new_for_tests();
    let project_b =
        register_runner_project_at_path(&runtime_b, client_id, "demo", root.path()).await;
    let result = runtime_b
        .read_files(
            project_b,
            vec![fenced_item("src/lib.rs", Some(2), Some(1), revision)],
            None,
        )
        .await;
    assert_stale_read_item(&result, 0, "src/lib.rs");
    assert_no_pending_read(&runtime_b, client_id, "inst").await;
}

#[tokio::test]
async fn read_files_rejects_revision_for_wrong_path_before_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-wrong-path-revision";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let revision = read_revision_for(&runtime, client_id, &project, "src/a.rs", "one\ntwo\n").await;

    let result = runtime
        .read_files(
            project,
            vec![fenced_item("src/b.rs", Some(2), Some(1), revision)],
            None,
        )
        .await;
    assert_stale_read_item(&result, 0, "src/b.rs");
    assert_no_pending_read(&runtime, client_id, "inst").await;
}

#[tokio::test]
async fn read_files_rejects_revision_for_wrong_project_before_dispatch() {
    let root_a = tempfile::tempdir().unwrap();
    let root_b = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let project_a =
        register_runner_project_at_path(&runtime, "read-project-a", "demo-a", root_a.path()).await;
    let project_b =
        register_runner_project_at_path(&runtime, "read-project-b", "demo-b", root_b.path()).await;
    let revision = read_revision_for(
        &runtime,
        "read-project-a",
        &project_a,
        "src/lib.rs",
        "one\ntwo\n",
    )
    .await;

    let result = runtime
        .read_files(
            project_b,
            vec![fenced_item("src/lib.rs", Some(2), Some(1), revision)],
            None,
        )
        .await;
    assert_stale_read_item(&result, 0, "src/lib.rs");
    assert_no_pending_read(&runtime, "read-project-b", "inst").await;
}

#[tokio::test]
async fn read_files_rejects_revision_after_runner_replacement_before_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-runner-replacement";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let revision =
        read_revision_for(&runtime, client_id, &project, "src/lib.rs", "one\ntwo\n").await;

    runtime
        .runner_registry
        .set_last_seen_for_test(client_id, chrono::Utc::now().timestamp() - 120)
        .await;
    replace_runner_project_at_path(&runtime, client_id, "inst-b", "demo", root.path()).await;

    let result = runtime
        .read_files(
            project,
            vec![fenced_item("src/lib.rs", Some(2), Some(1), revision)],
            None,
        )
        .await;
    assert_stale_read_item(&result, 0, "src/lib.rs");
    assert_no_pending_read(&runtime, client_id, "inst-b").await;
}

#[tokio::test]
async fn read_files_stale_revision_isolated_from_normal_batch_item() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-stale-batch-isolation";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let revision = read_revision_for(&runtime, client_id, &project, "src/a.rs", "one\ntwo\n").await;

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            runtime
                .read_files(
                    project,
                    vec![
                        fenced_item("src/stale.rs", Some(2), Some(1), revision),
                        item("src/good.rs", None, None),
                    ],
                    None,
                )
                .await
        }
    });
    let request = next_read_request(&runtime, client_id).await;
    assert_eq!(request.path.as_deref(), Some("src/good.rs"));
    complete_read(&runtime, client_id, &request, "ok\n").await;
    let result = task.await.unwrap();

    assert_stale_read_item(&result, 0, "src/stale.rs");
    assert_eq!(result.output["items"][1]["success"], true);
    assert_eq!(result.output["items"][1]["output"]["text"], "ok");
    assert_no_pending_read(&runtime, client_id, "inst").await;
}

#[tokio::test]
async fn read_file_dispatch_complete_explicit_range_keeps_full_range_metadata() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-explicit-range-visible";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let auth = auth_context(None, true);
    let content = "one\ntwo";

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let auth = auth.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![crate::tool_runtime::ReadFilesItem {
                            path: "src/lib.rs".to_string(),
                            start_line: Some(1),
                            limit: Some(2),
                            expected_read_revision: None,
                        }],
                        session_id: None,
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    let request = next_read_request(&runtime, client_id).await;
    complete_read(&runtime, client_id, &request, content).await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    let item = &result.output["items"][0];
    assert_eq!(item["output"]["text"], "one\ntwo");
    assert_eq!(item["output"]["format"], "plain");
    assert_eq!(item["path"], "src/lib.rs");
    assert_eq!(item["output"]["start_line"], 1);
    assert_eq!(item["output"]["limit"], 2);
    assert_eq!(item["output"]["total_lines"], 2);
    assert_eq!(item["output"]["returned_lines"], 2);
    assert_eq!(item["output"]["end_line"], 2);
    assert_eq!(item["output"]["has_more"], false);
    assert!(item["output"]["next_start_line"].is_null());
    assert!(item.get("continuation").is_none());

    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let serialized = serde_json::to_value(&result).unwrap();
    crate::test_support::validate_schema_instance_for_test(&serialized, &schema).unwrap_or_else(
        |error| panic!("explicit-range one-item read_files success must match schema: {error}"),
    );
}

#[tokio::test]
async fn read_files_dispatch_complete_batch_is_sparse_and_schema_valid() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-sparse-batch";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let auth = auth_context(None, true);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let auth = auth.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![
                            item("src/lib.rs", None, None),
                            item("src/main.rs", None, None),
                        ],
                        session_id: None,
                        with_line_numbers: Some(true),
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    let requests = [
        next_read_request(&runtime, client_id).await,
        next_read_request(&runtime, client_id).await,
    ];
    for request in &requests {
        let content = match request.path.as_deref() {
            Some("src/lib.rs") => "lib",
            Some("src/main.rs") => "main",
            other => panic!("unexpected batch read path: {other:?}"),
        };
        complete_read(&runtime, client_id, request, content).await;
    }

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    for omitted in [
        "project",
        "requested_count",
        "returned_count",
        "succeeded_count",
        "failed_count",
        "output_truncated",
        "next_index",
    ] {
        assert!(
            result.output.get(omitted).is_none(),
            "complete read_files batch field {omitted} should be omitted: {}",
            result.output
        );
    }
    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for item in items {
        assert!(item.get("success").is_none());
        assert!(item.get("error").is_none());
        assert_eq!(item["output"]["format"], "numbered");
        assert!(item["output"].get("path").is_none());
        assert!(item["output"].get("sha256").is_none());
        assert!(item["output"]["read_revision"].as_u64().is_some());
        assert_eq!(item["output"]["total_lines"], 1);
        for omitted in [
            "start_line",
            "limit",
            "returned_lines",
            "end_line",
            "has_more",
            "next_start_line",
        ] {
            assert!(
                item["output"].get(omitted).is_none(),
                "complete batch item field {omitted} should be omitted: {item}"
            );
        }
    }
    let sparse_bytes = serde_json::to_vec(&result.output).unwrap().len();
    assert!(
        sparse_bytes <= 600,
        "complete two-file sparse batch regressed above model-facing budget: {sparse_bytes} bytes"
    );
    eprintln!("read_files_sparse_complete_bytes={sparse_bytes}");

    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let serialized = serde_json::to_value(&result).unwrap();
    crate::test_support::validate_schema_instance_for_test(&serialized, &schema)
        .unwrap_or_else(|error| panic!("sparse read_files batch must match schema: {error}"));
}

#[tokio::test]
async fn read_files_dispatch_large_default_batch_uses_sparse_fit_before_budget() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-sparse-budget-order";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let auth = auth_context(None, true);
    let paths = (0..8)
        .map(|index| format!("src/{index}.rs"))
        .collect::<Vec<_>>();
    let expected_text = "x".repeat(7_400);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let auth = auth.clone();
        let paths = paths.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: paths.iter().map(|path| item(path, None, None)).collect(),
                        session_id: None,
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    for _ in 0..8 {
        let request = next_read_request(&runtime, client_id).await;
        complete_read(&runtime, client_id, &request, &expected_text).await;
    }

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert!(
        result.output.get("output_truncated").is_none(),
        "{}",
        result.output
    );
    assert!(
        result.output.get("next_index").is_none(),
        "{}",
        result.output
    );
    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items.len(), 8);
    for item in items {
        assert_eq!(item["output"]["text"], expected_text);
        assert!(item["output"].get("start_line").is_none());
        assert!(item["output"].get("next_start_line").is_none());
    }
}

#[tokio::test]
async fn read_files_dispatch_mixed_batch_keeps_outer_and_failure_semantics() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "read-sparse-mixed";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let expected_project = project.clone();
    let auth = auth_context(None, true);

    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let auth = auth.clone();
        async move {
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![item("good.txt", None, Some(1)), item(".env", None, None)],
                        session_id: None,
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    let request = next_read_request(&runtime, client_id).await;
    assert_eq!(request.path.as_deref(), Some("good.txt"));
    complete_read(&runtime, client_id, &request, "ok\nmore").await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["project"], expected_project);
    assert_eq!(result.output["requested_count"], 2);
    assert_eq!(result.output["returned_count"], 2);
    assert_eq!(result.output["succeeded_count"], 1);
    assert_eq!(result.output["failed_count"], 1);
    assert_eq!(result.output["output_truncated"], false);
    assert!(result.output["next_index"].is_null());

    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items[0]["success"], true);
    assert_eq!(items[0]["path"], "good.txt");
    assert_eq!(items[0]["output"]["text"], "ok");
    assert_eq!(items[0]["output"]["has_more"], true);
    assert!(result.output.get("suggested_call").is_none());
    assert_eq!(items[1]["success"], false);
    assert_eq!(items[1]["path"], ".env");
    assert_eq!(items[1]["output"]["error_kind"], "read_file_failed");
    assert_eq!(items[1]["output"]["reason_code"], "sensitive_path");
    assert_eq!(items[1]["output"]["state_changed"], false);
    assert!(items[1]["error"].as_str().is_some());

    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let serialized = serde_json::to_value(&result).unwrap();
    crate::test_support::validate_schema_instance_for_test(&serialized, &schema)
        .unwrap_or_else(|error| panic!("mixed sparse/full read batch must match schema: {error}"));
}

#[tokio::test]
async fn read_files_isolates_mixed_failures_without_leaking_absolute_paths() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "batch-mixed";
    register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;

    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![
                        item("good.txt", None, None),
                        item("missing.txt", None, None),
                        item(".env", None, None),
                        item("invalid.bin", None, None),
                    ],
                    None,
                )
                .await
        }
    });

    for _ in 0..3 {
        let request = next_read_request(&runtime, client_id).await;
        match request.path.as_deref() {
            Some("good.txt") => complete_read(&runtime, client_id, &request, "ok\n").await,
            Some("missing.txt") => {
                complete_patch_agent_request(
                    &runtime,
                    client_id,
                    &request.request_id,
                    -1,
                    "",
                    "read_file failed: not_found",
                )
                .await;
            }
            Some("invalid.bin") => {
                complete_patch_agent_request(
                    &runtime,
                    client_id,
                    &request.request_id,
                    -1,
                    "",
                    "read_file failed: invalid_utf8",
                )
                .await;
            }
            other => panic!("sensitive or unexpected path reached Runner: {other:?}"),
        }
    }

    let result = task.await.unwrap();
    assert!(result.success);
    assert_eq!(result.output["succeeded_count"], 1);
    assert_eq!(result.output["failed_count"], 3);
    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items[0]["success"], true);
    assert_eq!(items[1]["output"]["reason_code"], "not_found");
    assert_eq!(items[2]["output"]["reason_code"], "sensitive_path");
    assert_eq!(items[3]["output"]["reason_code"], "invalid_utf8");
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains(&root.path().to_string_lossy().to_string()));
    assert!(!serialized.contains("os error"));
}

#[tokio::test]
async fn read_files_max_batch_can_enqueue_all_eight_independent_reads() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "batch-concurrency";
    register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    (0..8)
                        .map(|index| item(&format!("{index}.txt"), None, Some(1)))
                        .collect(),
                    None,
                )
                .await
        }
    });

    let mut active = Vec::new();
    for _ in 0..8 {
        active.push(next_read_request(&runtime, client_id).await);
    }
    assert_eq!(active.len(), 8);
    let extra_before_completion = runtime
        .runner_registry
        .poll(RunnerPollRequest {
            client_id: client_id.to_string(),
            runner_instance_id: "inst".to_string(),
        })
        .await
        .unwrap();
    assert!(
        extra_before_completion.is_none(),
        "max-size read batch enqueued work beyond its eight-item bound"
    );

    for request in active.into_iter().rev() {
        complete_read(&runtime, client_id, &request, "value\n").await;
    }
    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["succeeded_count"], 8);
    assert_eq!(result.output["items"].as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn read_files_deadline_preserves_completed_results_and_cancels_unfinished_reads() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests().with_read_files_deadline(Duration::from_millis(75));
    let client_id = "batch-deadline";
    register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .read_files(
                    "demo".to_string(),
                    vec![
                        item("fast.txt", None, None),
                        item("slow-a.txt", None, None),
                        item("slow-b.txt", None, None),
                    ],
                    None,
                )
                .await
        }
    });
    let requests = [
        next_read_request(&runtime, client_id).await,
        next_read_request(&runtime, client_id).await,
        next_read_request(&runtime, client_id).await,
    ];
    let fast = requests
        .iter()
        .find(|request| request.path.as_deref() == Some("fast.txt"))
        .unwrap();
    complete_read(&runtime, client_id, fast, "ready\n").await;

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("batch deadline should finish promptly")
        .unwrap();
    let items = result.output["items"].as_array().unwrap();
    assert_eq!(items[0]["success"], true);
    assert_eq!(items[0]["output"]["text"], "ready");
    assert_eq!(items[1]["output"]["reason_code"], "timeout");
    assert_eq!(items[2]["output"]["reason_code"], "timeout");

    for request in requests
        .iter()
        .filter(|request| request.path.as_deref() != Some("fast.txt"))
    {
        let late = runtime
            .runner_registry
            .complete(RunnerResultRequest {
                exit_code: Some(0),
                stdout: Some(canonical_agent_file_read_output("late\n", 1)),
                stderr: Some(String::new()),
                duration_ms: Some(100),
                ..runner_result_request(
                    client_id.to_string(),
                    "inst".to_string(),
                    request.request_id.clone(),
                )
            })
            .await;
        assert!(late.is_err(), "timed-out Runner request was not cancelled");
    }
}

#[tokio::test]
async fn read_files_records_one_outer_session_event_and_keeps_metadata_outer_only() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client_id = "batch-session";
    let project = register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
    let session_id = "session-batch-read".to_string();
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        async move {
            let auth = auth_context(None, true);
            runtime
                .dispatch_with_auth(
                    ToolCall::ReadFiles {
                        sub_repo: None,
                        project,
                        items: vec![item("a.rs", None, None), item("b.rs", None, None)],
                        session_id: Some(session_id),
                        with_line_numbers: None,
                        max_result_bytes: None,
                    },
                    Some(&auth),
                )
                .await
        }
    });
    for _ in 0..2 {
        let request = next_read_request(&runtime, client_id).await;
        complete_read(&runtime, client_id, &request, "session-private-text\n").await;
    }
    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert!(result.output.get("session_recorded").is_none());
    assert!(result.output.get("session_event_id").is_none());
    assert!(result.output.get("session_id").is_none());
    assert!(result.output.get("permission").is_none());
    for item in result.output["items"].as_array().unwrap() {
        let serialized = serde_json::to_string(item).unwrap();
        assert!(!serialized.contains("session_recorded"));
        assert!(!serialized.contains("session_event_id"));
        assert!(!serialized.contains("permission"));
    }
}

#[tokio::test]
async fn read_files_complete_item_projection_byte_regression() {
    for count in [1, 8] {
        let root = tempfile::tempdir().unwrap();
        let runtime = ToolRuntime::new_for_tests();
        let client_id = "read-item-bytes";
        let project =
            register_runner_project_at_path(&runtime, client_id, "demo", root.path()).await;
        let items = (0..count)
            .map(|index| item(&format!("{index}.rs"), None, None))
            .collect::<Vec<_>>();
        let task = tokio::spawn({
            let runtime = runtime.clone();
            let items = items.clone();
            async move { runtime.read_files("demo".to_string(), items, None).await }
        });
        for _ in 0..count {
            let request = next_read_request(&runtime, client_id).await;
            complete_read(&runtime, client_id, &request, "hello\n").await;
        }
        let mut result = task.await.unwrap();
        assert!(result.success, "{:?}", result.error);
        let before = serde_json::to_vec(&result.output).unwrap().len();
        result_projection::ModelFacingProjectionPlan::capture(&ToolCall::ReadFiles {
            sub_repo: None,
            project,
            items,
            session_id: None,
            with_line_numbers: None,
            max_result_bytes: None,
        })
        .project(&mut result);
        let after = serde_json::to_vec(&result.output).unwrap().len();
        eprintln!("read_{count}_items: {before} -> {after} bytes");
        assert!(after < before);
        let mut previous_wrapper = result.output.clone();
        for (index, item) in previous_wrapper["items"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            assert_eq!(item["index"], index);
            assert_eq!(item["path"], format!("{index}.rs"));
            assert!(item.get("success").is_none());
            assert!(item.get("error").is_none());
            item["success"] = json!(true);
            item["error"] = Value::Null;
        }
        assert_eq!(
            serde_json::to_vec(&previous_wrapper).unwrap().len() - after,
            28 * count
        );
        crate::test_support::validate_schema_instance_for_test(
            &serde_json::to_value(&result).unwrap(),
            &registry::output_schema_for_tool("read_files"),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn read_files_session_cache_reuses_single_line_probe_on_external_change() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();
    let client = "read-cache-probe-reuse";
    register_runner_project_at_path(&runtime, client, "demo", root.path()).await;
    let instance = runtime
        .runner_registry
        .get_runner_view(client)
        .await
        .unwrap()
        .runner_instance_id;
    let scope = super::super::read_cache::ReadScope::new(None, Some("session-probe"));

    // Seed cache with a single-line read.
    let first = scoped_read(
        &runtime,
        scope.clone(),
        vec![item("a.rs", Some(1), Some(1))],
    );
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let req1 = next_read_request(&runtime, client).await;
    complete_read(&runtime, client, &req1, "old-line\nsecond\n").await;
    let first_rev = first.await.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .unwrap();

    // External change: the 1-line validation probe already satisfies (start=1, limit=1),
    // so no second WAN read should be enqueued.
    let refreshed = scoped_read(&runtime, scope, vec![item("a.rs", Some(1), Some(1))]);
    tokio::pin!(refreshed);
    assert!(futures_util::poll!(&mut refreshed).is_pending());
    let probe = next_read_request(&runtime, client).await;
    assert_eq!((probe.start_line, probe.end_line), (Some(1), Some(1)));
    complete_read(&runtime, client, &probe, "new-line\nsecond\n").await;
    let result = refreshed.await;
    assert_no_pending_read(&runtime, client, &instance).await;
    assert_eq!(result.output["items"][0]["output"]["text"], "new-line");
    assert_ne!(
        result.output["items"][0]["output"]["read_revision"],
        first_rev
    );
}

#[tokio::test]
async fn read_files_sub_repo_gates_capability_isolates_cache_revisions_and_preserves_pagination() {
    let root = tempfile::tempdir().unwrap();
    let runtime = ToolRuntime::new_for_tests();

    // 1. Register a capable runner (sub_repo_file_read_v1 = true) and a legacy runner (false).
    let capable_client = "read-sub-repo-capable";
    let legacy_client = "read-sub-repo-legacy";
    let capable_caps = RunnerCapabilities {
        shell: true,
        file_read: true,
        file_write: true,
        internal_posix_script: true,
        sub_repo_file_read_v1: true,
        ..Default::default()
    };
    let legacy_caps = RunnerCapabilities {
        sub_repo_file_read_v1: false,
        ..capable_caps.clone()
    };
    let capable_project = register_runner_project_at_path_with_capabilities(
        &runtime,
        capable_client,
        "demo",
        root.path(),
        capable_caps,
    )
    .await;
    let legacy_project = register_runner_project_at_path_with_capabilities(
        &runtime,
        legacy_client,
        "demo",
        root.path(),
        legacy_caps,
    )
    .await;
    let auth = auth_context(None, true);

    // 2. Legacy runner fails closed before dispatching any Runner request.
    let legacy_res = runtime
        .dispatch_with_auth(
            ToolCall::ReadFiles {
                project: legacy_project,
                sub_repo: Some("pkg-a".to_string()),
                items: vec![item("README.md", Some(1), Some(2))],
                session_id: None,
                with_line_numbers: None,
                max_result_bytes: None,
            },
            Some(&auth),
        )
        .await;
    assert!(!legacy_res.success, "{legacy_res:?}");
    assert_eq!(
        legacy_res.output["error_kind"], "capability_unavailable",
        "{legacy_res:?}"
    );
    assert_no_pending_read(&runtime, legacy_client, "inst").await;

    // 3. Invalid or sensitive sub_repo fails closed at governance preflight with zero Runner dispatch.
    for bad_sub in ["../escape", "/abs", ".env.example", ".ssh"] {
        let bad_res = runtime
            .dispatch_with_auth(
                ToolCall::ReadFiles {
                    project: capable_project.clone(),
                    sub_repo: Some(bad_sub.to_string()),
                    items: vec![item("README.md", Some(1), Some(2))],
                    session_id: None,
                    with_line_numbers: None,
                    max_result_bytes: None,
                },
                Some(&auth),
            )
            .await;
        assert!(!bad_res.success, "bad_sub={bad_sub} res={bad_res:?}");
        assert!(
            bad_res
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("invalid_sub_repo"),
            "bad_sub={bad_sub} err={:?}",
            bad_res.error
        );
        assert_no_pending_read(&runtime, capable_client, "inst").await;
    }

    // 4. Capable runner forwards sub_repo, isolates session cache & read_revision per sub_repo,
    //    and preserves normalized sub_repo in paginated suggested_call.
    let sub_a_fut = runtime.dispatch_with_auth(
        ToolCall::ReadFiles {
            project: capable_project.clone(),
            sub_repo: Some("pkg-a/".to_string()),
            items: vec![item("README.md", Some(1), None)],
            session_id: Some("wc_sess_subrepo_12345678".to_string()),
            with_line_numbers: None,
            max_result_bytes: Some(8192),
        },
        Some(&auth),
    );
    tokio::pin!(sub_a_fut);
    assert!(futures_util::poll!(&mut sub_a_fut).is_pending());
    let req_a = next_read_request(&runtime, capable_client).await;
    assert_eq!(req_a.sub_repo.as_deref(), Some("pkg-a"));
    assert_eq!(req_a.path.as_deref(), Some("README.md"));
    let sub_a_content = (1..=250)
        .map(|line| format!("sub-a-line-{line:03}-{}", "x".repeat(64)))
        .collect::<Vec<_>>()
        .join("\n");
    complete_read(&runtime, capable_client, &req_a, &sub_a_content).await;
    let res_a = sub_a_fut.await;
    assert!(res_a.success, "{res_a:?}");
    assert!(res_a.output["items"][0]["output"]["text"]
        .as_str()
        .unwrap()
        .starts_with("sub-a-line-001-"));
    let rev_a = res_a.output["items"][0]["output"]["read_revision"]
        .as_u64()
        .unwrap();
    let suggested = &res_a.output["suggested_call"];
    assert_eq!(suggested["tool"], "read_files", "{res_a:?}");
    assert_eq!(suggested["arguments"]["sub_repo"], "pkg-a");
    let parsed_next = ToolCall::from_tool_name("read_files", suggested["arguments"].clone())
        .expect("sub_repo suggested_call must parse");
    assert!(matches!(
        parsed_next,
        ToolCall::ReadFiles {
            sub_repo: Some(ref s),
            ..
        } if s == "pkg-a"
    ));

    // Replaying pkg-a's read_revision against umbrella root (sub_repo: None) fails closed as stale_read_revision.
    let replay_root = runtime
        .dispatch_with_auth(
            ToolCall::ReadFiles {
                project: capable_project.clone(),
                sub_repo: None,
                items: vec![ReadFilesItem {
                    path: "README.md".to_string(),
                    start_line: Some(1),
                    limit: Some(1),
                    expected_read_revision: Some(rev_a),
                }],
                session_id: Some("wc_sess_subrepo_12345678".to_string()),
                with_line_numbers: None,
                max_result_bytes: None,
            },
            Some(&auth),
        )
        .await;
    assert!(replay_root.success, "{replay_root:?}");
    assert_eq!(replay_root.output["items"][0]["success"], false);
    assert_eq!(
        replay_root.output["items"][0]["output"]["reason_code"],
        "stale_read_revision"
    );
    assert_no_pending_read(&runtime, capable_client, "inst").await;

    // Reading the same relative path in sibling pkg-b must NOT hit pkg-a's cache and must forward sub_repo="pkg-b".
    let sub_b_fut = runtime.dispatch_with_auth(
        ToolCall::ReadFiles {
            project: capable_project,
            sub_repo: Some("pkg-b".to_string()),
            items: vec![item("README.md", Some(1), Some(1))],
            session_id: Some("wc_sess_subrepo_12345678".to_string()),
            with_line_numbers: None,
            max_result_bytes: None,
        },
        Some(&auth),
    );
    tokio::pin!(sub_b_fut);
    assert!(futures_util::poll!(&mut sub_b_fut).is_pending());
    let req_b = next_read_request(&runtime, capable_client).await;
    assert_eq!(req_b.sub_repo.as_deref(), Some("pkg-b"));
    complete_read(
        &runtime,
        capable_client,
        &req_b,
        "sub-b-line-1\nsub-b-line-2\n",
    )
    .await;
    let res_b = sub_b_fut.await;
    assert!(res_b.success, "{res_b:?}");
    assert_eq!(res_b.output["items"][0]["output"]["text"], "sub-b-line-1");
}
