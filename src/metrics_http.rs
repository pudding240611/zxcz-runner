//! Read-only Prometheus exposition endpoint (`GET /metrics`).
//!
//! Protected by `AuthMiddleware` + `Require(SCOPE_ADMIN)` in `route_metadata`
//! so only bootstrap or admin PAT callers can scrape global cross-runner
//! metrics without leaking runner identifiers across tenants.

use crate::tool_runtime::ToolRuntime;
use salvo::http::header::{HeaderValue, CONTENT_TYPE};
use salvo::prelude::*;
use std::sync::Arc;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[handler]
pub async fn metrics(depot: &mut Depot, res: &mut Response) {
    let Some(runtime) = depot.obtain::<Arc<ToolRuntime>>().ok().cloned() else {
        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        res.render("Tool runtime not configured\n");
        return;
    };
    let connected_runners = runtime.runner_registry.connected_runner_count().await;
    let body = runtime.metrics.render_prometheus(connected_runners);
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    res.render(body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ProjectAuthState, SCOPE_ACCOUNT_MANAGE, SCOPE_ADMIN, SCOPE_RUNTIME_READ};
    use crate::runner_protocol::{RunnerCapabilities, RunnerProjectSummary};
    use crate::test_support::{
        apply_project_inventory_snapshot, runner_registration, seed_user,
        seed_user_token_with_scopes, seed_user_with_role, test_config, test_db, TestEnvGuard,
    };
    use salvo::prelude::{affix_state, Router, StatusCode};
    use salvo::test::{ResponseExt, TestClient};
    use salvo::Service;
    use serde_json::json;

    fn build_metrics_router(
        config: Arc<crate::Config>,
        db: Arc<crate::Database>,
        runtime: Arc<ToolRuntime>,
        project_auth: Arc<ProjectAuthState>,
    ) -> Router {
        Router::new()
            .hoop(affix_state::inject(config))
            .hoop(affix_state::inject(db))
            .hoop(affix_state::inject(runtime.runner_registry.clone()))
            .hoop(affix_state::inject(runtime))
            .hoop(affix_state::inject(project_auth))
            .push(
                Router::new()
                    .hoop(crate::AuthMiddleware)
                    .push(Router::with_path("metrics").get(metrics))
                    .push(Router::with_path("mcp").post(crate::mcp::mcp_post))
                    .push(
                        Router::with_path("api/tools/call").post(crate::runtime_http::tools_call),
                    ),
            )
    }

    fn effective_status(resp: &Response) -> StatusCode {
        resp.status_code.unwrap_or(StatusCode::OK)
    }

    #[tokio::test]
    async fn metrics_endpoint_enforces_admin_only_authorization_across_credential_classes() {
        let mut env = TestEnvGuard::new();
        env.set("WEBCODEX_SHARED_KEY_ENABLED", "true");
        let (_tmp, db) = test_db();
        let runtime = Arc::new(ToolRuntime::new(
            Arc::new(crate::runner_http::RunnerRegistry::default()),
            Arc::new(crate::tool_runtime::RuntimeInfo::default()),
        ));
        let user = seed_user(&db, "ordinary-user");
        let ordinary_pat = seed_user_token_with_scopes(
            &db,
            &user,
            &format!("{SCOPE_RUNTIME_READ} {SCOPE_ACCOUNT_MANAGE}"),
        );
        let admin_user = seed_user_with_role(&db, "ops-admin", "admin");
        let admin_pat = seed_user_token_with_scopes(&db, &admin_user, SCOPE_ADMIN);
        let project_token = format!("webcodex_{}", "a".repeat(64));
        let agent_token = format!("wc_agent_{}", "b".repeat(64));
        let cred_dir = tempfile::tempdir().unwrap();
        let cred_file = cred_dir.path().join("project.cred");
        let agent_file = cred_dir.path().join("agent.cred");
        std::fs::write(&cred_file, &project_token).unwrap();
        std::fs::write(&agent_file, &agent_token).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&agent_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        env.set("WEBCODEX_PROJECT_GRANT_ID", "wc_pgrant_0123456789abcdef");
        env.set("WEBCODEX_PROJECT_CREDENTIAL_FILE", &cred_file);
        env.set("WEBCODEX_PROJECT_AGENT_TOKEN_FILE", &agent_file);
        env.set("WEBCODEX_PROJECT_RUNNER_CLIENT_ID", "seattle-stage");
        let project_auth = Arc::new(ProjectAuthState::from_env().unwrap());

        let service = Service::new(build_metrics_router(
            test_config(Some("bootstrap-secret")),
            db,
            runtime,
            project_auth,
        ));

        // 1. Unauthenticated -> 401
        let unauth = TestClient::get("http://localhost/metrics")
            .send(&service)
            .await;
        assert_eq!(effective_status(&unauth), StatusCode::UNAUTHORIZED);

        // 2. Ordinary PAT (even with runtime:read + account:manage) -> 403
        let pat_res = TestClient::get("http://localhost/metrics")
            .bearer_auth(&ordinary_pat)
            .send(&service)
            .await;
        assert_eq!(effective_status(&pat_res), StatusCode::FORBIDDEN);

        // 3. Shared key -> 403
        let shared_res = TestClient::get("http://localhost/metrics")
            .bearer_auth("shared-key-metrics-test")
            .send(&service)
            .await;
        assert_eq!(effective_status(&shared_res), StatusCode::FORBIDDEN);

        // 4. Project credential -> 403
        let proj_res = TestClient::get("http://localhost/metrics")
            .bearer_auth(project_token)
            .send(&service)
            .await;
        assert_eq!(effective_status(&proj_res), StatusCode::FORBIDDEN);

        // 5. Bootstrap token -> 200
        let mut boot_res = TestClient::get("http://localhost/metrics")
            .bearer_auth("bootstrap-secret")
            .send(&service)
            .await;
        assert_eq!(effective_status(&boot_res), StatusCode::OK);
        assert_eq!(
            boot_res
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(PROMETHEUS_CONTENT_TYPE)
        );
        let body = boot_res.take_string().await.unwrap();
        assert!(body.contains("runner_connected_count 0"), "{body}");

        // 6. Admin PAT (SCOPE_ADMIN) -> 200
        let admin_res = TestClient::get("http://localhost/metrics")
            .bearer_auth(&admin_pat)
            .send(&service)
            .await;
        assert_eq!(effective_status(&admin_res), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_endpoint_bounds_series_under_runner_identity_churn() {
        use crate::tool_runtime::runtime_metrics::{MAX_EXPORTED_SERIES, MAX_METRIC_CLIENT_IDS};
        use std::collections::HashSet;

        let (_tmp, db) = test_db();
        let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
        let runtime = Arc::new(ToolRuntime::new(
            registry.clone(),
            Arc::new(crate::tool_runtime::RuntimeInfo::default()),
        ));
        let service = Service::new(build_metrics_router(
            test_config(Some("bootstrap-secret")),
            db,
            runtime,
            Arc::new(ProjectAuthState::default()),
        ));
        for idx in 0..(MAX_METRIC_CLIENT_IDS * 2) {
            let client = format!("metrics-runner-{idx}");
            let instance = format!("metrics-volatile-instance-{idx}");
            registry
                .register(runner_registration(
                    &client,
                    &instance,
                    RunnerCapabilities::default(),
                ))
                .await
                .unwrap();
            let response = TestClient::post("http://localhost/api/tools/call")
                .bearer_auth("bootstrap-secret")
                .json(&json!({
                    "tool": "get_runtime_status",
                    "params": { "client_id": client },
                }))
                .send(&service)
                .await;
            assert_eq!(effective_status(&response), StatusCode::OK);
        }
        let mut response = TestClient::get("http://localhost/metrics")
            .bearer_auth("bootstrap-secret")
            .send(&service)
            .await;
        assert_eq!(effective_status(&response), StatusCode::OK);
        let body = response.take_string().await.unwrap();
        let series = body
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        assert!(series.clone().count() <= MAX_EXPORTED_SERIES);
        let client_ids: HashSet<_> = series
            .filter_map(|line| line.split_once("client_id=\""))
            .filter_map(|(_, value)| value.split_once('"').map(|(id, _)| id))
            .filter(|id| id.starts_with("metrics-runner-"))
            .collect();
        assert_eq!(client_ids.len(), MAX_METRIC_CLIENT_IDS);
        assert!(body.lines().any(|line| {
            line == format!(
                "tool_outcomes_total{{tool=\"get_runtime_status\",tool_category=\"runtime\",surface=\"api\",outcome_class=\"success\",client_id=\"~other\"}} {MAX_METRIC_CLIENT_IDS}",
            )
        }));
        assert!(!body.contains("metrics-volatile-instance-"));
    }

    #[tokio::test]
    async fn metrics_endpoint_attributes_client_id_and_surface_for_mcp_and_api_tool_calls() {
        let (_tmp, db) = test_db();
        let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
        let reg = runner_registration(
            "seattle-stage",
            "inst-seattle-1",
            RunnerCapabilities {
                shell: true,
                git: true,
                ..Default::default()
            },
        );
        registry.register(reg).await.unwrap();
        apply_project_inventory_snapshot(
            &registry,
            "seattle-stage",
            "inst-seattle-1",
            vec![RunnerProjectSummary {
                id: "demo".to_string(),
                name: Some("Demo".to_string()),
                path: "/srv/demo".to_string(),
                allow_patch: true,
                kind: Some("repo".to_string()),
                registration_source: None,
                description: None,
                hooks: vec![],
                disabled: false,
                revision: None,
                registration_incarnation: None,
                root_fingerprint: None,
                deferred_root_path: None,
                lineage: None,
                git_branch: None,
                git_head: None,
                git_dirty: None,
                updated_at: 1,
                shell_profile: None,
            }],
        )
        .await;

        let mut runtime = ToolRuntime::new(
            registry,
            Arc::new(crate::tool_runtime::RuntimeInfo::default()),
        );
        runtime.structured_execution_sync_wait = std::time::Duration::from_millis(10);
        let runtime = Arc::new(runtime);
        let service = Service::new(build_metrics_router(
            test_config(Some("bootstrap-secret")),
            db,
            runtime,
            Arc::new(ProjectAuthState::default()),
        ));

        // Global list_projects over zxcz-v1 -> attributed to ~none + surface=zxcz-v1.
        let list_res = TestClient::post("http://localhost/mcp")
            .bearer_auth("bootstrap-secret")
            .add_header("x-webcodex-mcp-surface", "zxcz-v1", true)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_projects", "arguments": {}}
            }))
            .send(&service)
            .await;
        assert_eq!(effective_status(&list_res), StatusCode::OK);

        // Runner-bound call via /api/tools/call (get_runtime_status with client_id=seattle-stage).
        let api_res = TestClient::post("http://localhost/api/tools/call")
            .bearer_auth("bootstrap-secret")
            .json(&json!({
                "tool": "get_runtime_status",
                "params": {"client_id": "seattle-stage"}
            }))
            .send(&service)
            .await;
        assert_eq!(effective_status(&api_res), StatusCode::OK);

        // Runner-bound project call over zxcz-v1: resolves agent:seattle-stage:demo
        // and then fails validation (invalid_commit_id) in <5ms, proving client_id
        // attribution survives post-binding failures.
        let mut bound_res = TestClient::post("http://localhost/mcp")
            .bearer_auth("bootstrap-secret")
            .add_header("x-webcodex-mcp-surface", "zxcz-v1", true)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "read_git_blob",
                    "arguments": {
                        "project": "agent:seattle-stage:demo",
                        "commit": "not-a-sha",
                        "path": "README.md"
                    }
                }
            }))
            .send(&service)
            .await;
        assert_eq!(effective_status(&bound_res), StatusCode::OK);
        let bound_body = bound_res.take_string().await.unwrap();

        let mut scrape = TestClient::get("http://localhost/metrics")
            .bearer_auth("bootstrap-secret")
            .send(&service)
            .await;
        assert_eq!(effective_status(&scrape), StatusCode::OK);
        let body = scrape.take_string().await.unwrap();
        assert!(
            body.contains("tool_outcomes_total{tool=\"list_projects\",tool_category=\"project\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"~none\"} 1"),
            "{body}"
        );
        assert!(
            body.contains("tool_outcomes_total{tool=\"get_runtime_status\",tool_category=\"runtime\",surface=\"api\",outcome_class=\"success\",client_id=\"seattle-stage\"} 1"),
            "{body}"
        );
        assert!(
            body.contains("tool_outcomes_total{tool=\"read_git_blob\",tool_category=\"git\",surface=\"zxcz-v1\",outcome_class=\"failure\",client_id=\"seattle-stage\"} 1"),
            "bound_body={bound_body}\nmetrics={body}"
        );
        assert!(
            body.contains("mcp_call_duration_seconds_count{transport=\"mcp\",surface=\"zxcz-v1\",outcome_class=\"failure\",meaningful=\"true\",response_kind=\"nonstreaming\",client_id=\"seattle-stage\"} 1"),
            "{body}"
        );
        assert!(body.contains("runner_connected_count 1"), "{body}");

        // Promote a real queued job on seattle-stage (10ms sync wait) and verify
        // project-filtered list_jobs attributes to seattle-stage without probing.
        let run_res = TestClient::post("http://localhost/mcp")
            .bearer_auth("bootstrap-secret")
            .add_header("x-webcodex-mcp-surface", "zxcz-v1", true)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "run_shell",
                    "arguments": {
                        "project": "agent:seattle-stage:demo",
                        "command": "echo hi",
                        "sync_wait_secs": 1
                    }
                }
            }))
            .send(&service)
            .await;
        assert_eq!(effective_status(&run_res), StatusCode::OK);
        let list_jobs_res = TestClient::post("http://localhost/mcp")
            .bearer_auth("bootstrap-secret")
            .add_header("x-webcodex-mcp-surface", "zxcz-v1", true)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "list_jobs",
                    "arguments": {"project": "agent:seattle-stage:demo"}
                }
            }))
            .send(&service)
            .await;
        assert_eq!(effective_status(&list_jobs_res), StatusCode::OK);
        let mut scrape_after = TestClient::get("http://localhost/metrics")
            .bearer_auth("bootstrap-secret")
            .send(&service)
            .await;
        let body_after = scrape_after.take_string().await.unwrap();
        assert!(
            body_after.contains("tool_outcomes_total{tool=\"list_jobs\",tool_category=\"job\",surface=\"zxcz-v1\",outcome_class=\"success\",client_id=\"seattle-stage\"} 1"),
            "{body_after}"
        );
    }
}
