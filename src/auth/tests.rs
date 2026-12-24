use super::*;

fn bootstrap_ctx() -> AuthContext {
    bootstrap_context()
}

fn user_ctx(username: &str) -> AuthContext {
    AuthContext {
        user_id: Some(format!("user-{}", username)),
        username: Some(username.to_string()),
        api_key_id: Some("key-1".to_string()),
        role: Some("user".to_string()),
        scopes: vec![SCOPE_RUNTIME_READ.to_string()],
        token_kind: Some("user".to_string()),
        ..AuthContext::new(AuthKind::ApiToken)
    }
}

fn agent_ctx(username: &str, client_id: &str, scopes: Vec<String>) -> AuthContext {
    AuthContext {
        user_id: Some(format!("user-{}", username)),
        username: Some(username.to_string()),
        api_key_id: Some("key-agent".to_string()),
        role: Some("user".to_string()),
        scopes,
        token_kind: Some("agent".to_string()),
        allowed_client_id: Some(client_id.to_string()),
        ..AuthContext::new(AuthKind::AgentToken)
    }
}

#[test]
fn agent_token_auth_context_identifies_as_agent_token() {
    let ctx = agent_ctx(
        "alice",
        "alice-laptop",
        vec![
            SCOPE_AGENT_REGISTER.to_string(),
            SCOPE_AGENT_POLL.to_string(),
        ],
    );
    assert!(ctx.is_agent_token());
    assert_ne!(ctx.kind, AuthKind::ApiToken);
    assert!(!ctx.is_bootstrap());
    assert_eq!(ctx.token_kind.as_deref(), Some("agent"));
    assert_eq!(ctx.allowed_client_id.as_deref(), Some("alice-laptop"));
    assert_eq!(ctx.username.as_deref(), Some("alice"));
}

#[test]
fn user_token_auth_context_does_not_get_agent_kind() {
    let ctx = user_ctx("alice");
    assert_eq!(ctx.kind, AuthKind::ApiToken);
    assert!(!ctx.is_agent_token());
    assert_eq!(ctx.token_kind.as_deref(), Some("user"));
    assert!(ctx.allowed_client_id.is_none());
}

#[test]
fn is_runner_transport_path_allows_only_the_seven_exact_paths() {
    // The seven Runner transport endpoints an agent token may call.
    assert!(is_runner_transport_path("/api/shell/agent/register"));
    assert!(is_runner_transport_path("/api/shell/agent/offline"));
    assert!(is_runner_transport_path("/api/shell/agent/poll"));
    assert!(is_runner_transport_path("/api/shell/agent/result"));
    assert!(is_runner_transport_path("/api/shell/agent/job_update"));
    assert!(is_runner_transport_path("/api/agents/ws"));

    // Everything else is rejected — including paths that look similar.
    assert!(!is_runner_transport_path("/api/agent-tokens/create"));
    assert!(!is_runner_transport_path("/api/agent-tokens/register_hash"));
    assert!(!is_runner_transport_path("/api/agent-tokens/list"));
    assert!(!is_runner_transport_path("/api/agent-tokens/revoke"));
    assert!(!is_runner_transport_path("/api/pairing/create"));
    assert!(!is_runner_transport_path("/api/pairing/enroll"));
    assert!(!is_runner_transport_path("/api/runtime/status"));
    assert!(!is_runner_transport_path("/api/tools/list"));
    assert!(!is_runner_transport_path("/api/tools/call"));
    assert!(!is_runner_transport_path("/api/runtime-console/projects"));
    assert!(!is_runner_transport_path("/mcp"));
    assert!(!is_runner_transport_path("/api/audit/sessions"));
    assert!(!is_runner_transport_path("/api/users/list"));
    assert!(!is_runner_transport_path("/api/tokens/list"));
    // Prefix and trailing-slash aliases must not pass (exact match required).
    assert!(!is_runner_transport_path("/api/shell/agent/register/extra"));
    assert!(!is_runner_transport_path("/api/agents/ws/extra"));
    assert!(!is_runner_transport_path("/api/agents/ws/"));
    assert!(!is_runner_transport_path(""));
}

// -----------------------------------------------------------------------
// HTTP-level central gate tests
// -----------------------------------------------------------------------
//
// These build a minimal router that mounts a generic echo handler behind
// the shared AuthMiddleware on a representative set of paths. The handler
// is intentionally trivial — the point is to verify the Phase 3 central
// gate in AuthMiddleware rejects agent tokens before any handler runs, and
// that bootstrap/user tokens still reach the handler.

use crate::test_support::{
    seed_user as gate_seed_user, test_config as gate_test_config, test_db as gate_test_db,
};
use salvo::prelude::{affix_state, Json};
use salvo::test::{ResponseExt, TestClient};
use salvo::Router;
use salvo::Service;
use std::path::PathBuf;
use std::sync::Arc;

/// Create an agent token for `username` bound to `client_id` via the DB
/// layer directly, returning the plaintext token. Used by the gate tests
/// so we exercise the real AuthMiddleware path.
fn gate_mint_agent_token(
    db: &crate::Database,
    user: &crate::models::UserRecord,
    client_id: &str,
) -> String {
    let plaintext = generate_agent_token();
    let prefix = token_prefix(&plaintext);
    let hash = hash_token(&plaintext);
    let now = chrono::Utc::now().timestamp();
    let record = crate::models::ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "agent".to_string(),
        key_prefix: prefix,
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "agent:register agent:poll agent:result agent:job_update".to_string(),
        expires_at: None,
        kind: crate::models::TOKEN_KIND_AGENT.to_string(),
        allowed_client_id: Some(client_id.to_string()),
    };
    db.insert_api_key(&record, &hash).unwrap();
    plaintext
}

/// Create a user token for `username` via the DB layer directly.
fn gate_mint_user_token_with_scopes(
    db: &crate::Database,
    user: &crate::models::UserRecord,
    scopes: &str,
) -> String {
    let plaintext = generate_api_token();
    let prefix = token_prefix(&plaintext);
    let hash = hash_token(&plaintext);
    let now = chrono::Utc::now().timestamp();
    let record = crate::models::ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "user".to_string(),
        key_prefix: prefix,
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: scopes.to_string(),
        expires_at: None,
        kind: crate::models::TOKEN_KIND_USER.to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&record, &hash).unwrap();
    plaintext
}

fn gate_mint_user_token(db: &crate::Database, user: &crate::models::UserRecord) -> String {
    gate_mint_user_token_with_scopes(db, user, "runtime:read project:read project:write job:run")
}

fn gate_mint_account_credential(db: &crate::Database, user: &crate::models::UserRecord) -> String {
    let plaintext = generate_account_credential();
    let prefix = token_prefix(&plaintext);
    let hash = hash_token(&plaintext);
    let now = chrono::Utc::now().timestamp();
    let record = crate::models::AccountCredentialRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        credential_prefix: prefix,
        created_at: now,
        last_used_at: None,
        revoked_at: None,
    };
    db.insert_account_credential(&record, &hash).unwrap();
    plaintext
}

/// Trivial handler that returns 200 OK JSON. Reaching it proves the central
/// gate did not reject the request.
#[salvo::handler]
async fn echo_ok(_req: &mut salvo::Request, _depot: &mut salvo::Depot, res: &mut salvo::Response) {
    res.render(Json(serde_json::json!({"ok": true})));
}

/// Build a router mirroring the production path shapes the central gate
/// must protect, each backed by the same trivial echo handler.
fn gate_router(config: Arc<crate::Config>, db: Arc<crate::Database>) -> Router {
    Router::new()
        .hoop(affix_state::inject(config))
        .hoop(affix_state::inject(db))
        // /mcp at the root (not under /api).
        .push(
            Router::with_path("mcp")
                .hoop(AuthMiddleware)
                .get(echo_ok)
                .post(echo_ok),
        )
        .push(
            Router::with_path("api")
                .hoop(AuthMiddleware)
                .push(Router::with_path("runtime/status").post(echo_ok))
                .push(Router::with_path("tools/list").post(echo_ok))
                .push(Router::with_path("tools/call").post(echo_ok))
                .push(Router::with_path("future/authenticated-route").post(echo_ok))
                .push(Router::with_path("runtime-console/projects").post(echo_ok))
                .push(Router::with_path("audit/sessions").post(echo_ok))
                .push(Router::with_path("audit/session").post(echo_ok))
                .push(Router::with_path("audit/stats").post(echo_ok))
                .push(Router::with_path("users/me").post(echo_ok))
                .push(Router::with_path("users/list").post(echo_ok))
                .push(Router::with_path("tokens/list").post(echo_ok))
                .push(Router::with_path("tokens/register_hash").post(echo_ok))
                .push(Router::with_path("tokens/revoke").post(echo_ok))
                .push(Router::with_path("agent-tokens/register_hash").post(echo_ok))
                .push(Router::with_path("agent-tokens/list").post(echo_ok))
                .push(Router::with_path("shell/agent/register").post(echo_ok))
                .push(Router::with_path("shell/agent/offline").post(echo_ok))
                .push(Router::with_path("shell/agent/poll").post(echo_ok))
                .push(Router::with_path("shell/agent/result").post(echo_ok))
                .push(Router::with_path("shell/agent/job_update").post(echo_ok))
                .push(Router::with_path("agents/ws").get(echo_ok)),
        )
}

fn gate_status(resp: &salvo::Response) -> salvo::http::StatusCode {
    resp.status_code.unwrap_or(salvo::http::StatusCode::OK)
}

async fn gate_send(
    service: &salvo::Service,
    path: &str,
    auth: Option<&str>,
) -> (salvo::http::StatusCode, serde_json::Value) {
    let mut req = TestClient::post(format!("http://localhost{}", path));
    if path == "/api/agents/ws" || path.starts_with("/api/agents/ws?") {
        // This endpoint is GET-mounted in this test router.
        req = TestClient::get(format!("http://localhost{}", path));
    }
    if let Some(token) = auth {
        req = req.bearer_auth(token);
    }
    let mut resp = req.send(service).await;
    let status = gate_status(&resp);
    let body = resp
        .take_json::<serde_json::Value>()
        .await
        .ok()
        .unwrap_or(serde_json::json!({"_raw": "<no json body>"}));
    (status, body)
}

#[tokio::test]
async fn gate_token_class_route_matrix_preserves_authority_boundaries() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let agent_token = gate_mint_agent_token(&db, &user, "alice-laptop");
    let user_token = gate_mint_user_token(&db, &user);
    let service = Service::new(gate_router(config, db));

    for path in ["/api/shell/agent/register", "/api/agents/ws"] {
        let (status, body) = gate_send(&service, path, Some(&agent_token)).await;
        assert_eq!(status, salvo::http::StatusCode::OK, "{path}: {body:?}");
        assert_eq!(body["ok"], true);
    }

    for path in [
        "/api/runtime/status",
        "/api/tools/list",
        "/mcp",
        "/api/agent-tokens/list",
        "/api/tokens/list",
    ] {
        let (status, body) = gate_send(&service, path, Some(&agent_token)).await;
        assert_eq!(
            status,
            salvo::http::StatusCode::FORBIDDEN,
            "agent token should be forbidden on {path}: {body:?}"
        );
        if path == "/api/runtime/status" {
            assert!(body["error"]
                .as_str()
                .unwrap_or("")
                .contains("agent tokens are only allowed"));
        }
    }

    for path in ["/api/runtime/status", "/api/tools/list"] {
        let (status, body) = gate_send(&service, path, Some(&user_token)).await;
        assert_eq!(status, salvo::http::StatusCode::OK, "{path}: {body:?}");
    }

    for path in [
        "/api/runtime/status",
        "/api/tools/list",
        "/api/shell/agent/register",
        "/api/agent-tokens/list",
    ] {
        let (status, body) = gate_send(&service, path, Some("secret")).await;
        assert_eq!(
            status,
            salvo::http::StatusCode::OK,
            "bootstrap should reach {path}: {body:?}"
        );
    }
}

#[test]
fn account_control_path_allowlist_is_exact() {
    assert!(is_account_control_path("/api/users/me"));
    assert!(is_account_control_path("/api/tokens/list"));
    assert!(is_account_control_path("/api/tokens/register_hash"));
    assert!(is_account_control_path("/api/tokens/revoke"));
    assert!(is_account_control_path("/api/agent-tokens/register_hash"));
    assert!(!is_account_control_path("/api/runtime/status"));
    assert!(!is_account_control_path("/api/runtime-console/projects"));
    assert!(!is_account_control_path("/api/tools/list"));
    assert!(!is_account_control_path("/mcp"));
    assert!(!is_account_control_path("/api/users/me/extra"));
    assert!(!is_account_control_path("/api/users/me/"));
}

#[tokio::test]
async fn gate_account_credential_can_call_account_control_endpoints_and_updates_last_used() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let credential = gate_mint_account_credential(&db, &user);
    let credential_hash = hash_token(&credential);
    let before = db
        .get_account_credential_by_hash(&credential_hash)
        .unwrap()
        .unwrap();
    assert!(before.last_used_at.is_none());
    let service = Service::new(gate_router(config, db.clone()));
    for path in [
        "/api/users/me",
        "/api/tokens/list",
        "/api/tokens/register_hash",
        "/api/tokens/revoke",
        "/api/agent-tokens/register_hash",
    ] {
        let (status, body) = gate_send(&service, path, Some(&credential)).await;
        assert_eq!(
            status,
            salvo::http::StatusCode::OK,
            "{} body: {:?}",
            path,
            body
        );
    }
    let after = db
        .get_account_credential_by_hash(&credential_hash)
        .unwrap()
        .unwrap();
    assert!(after.last_used_at.is_some());
}

#[tokio::test]
async fn gate_account_credential_cannot_call_runtime_project_tool_or_mcp_paths() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let credential = gate_mint_account_credential(&db, &user);
    let service = Service::new(gate_router(config, db));
    for path in [
        "/api/runtime/status",
        "/api/runtime-console/projects",
        "/api/tools/list",
        "/api/shell/agent/register",
        "/mcp",
    ] {
        let (status, body) = gate_send(&service, path, Some(&credential)).await;
        assert_eq!(status, salvo::http::StatusCode::FORBIDDEN, "{}", path);
        assert_eq!(
            body["error"],
            "account credentials may only access account control endpoints"
        );
    }
}

#[tokio::test]
async fn gate_disabled_user_account_credential_is_rejected() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let credential = gate_mint_account_credential(&db, &user);
    db.set_user_disabled(&user.id, true, chrono::Utc::now().timestamp())
        .unwrap();
    let service = Service::new(gate_router(config, db));
    let (status, body) = gate_send(&service, "/api/users/me", Some(&credential)).await;
    assert_eq!(status, salvo::http::StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "Unauthorized");
}

#[tokio::test]
async fn gate_websocket_query_token_is_rejected_and_bearer_remains_authoritative() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let service = Service::new(gate_router(config, db));

    for path in [
        "/api/runtime/status?token=secret",
        "/api/agents/ws?token=secret",
    ] {
        let (status, body) = gate_send(&service, path, None).await;
        assert_eq!(
            status,
            salvo::http::StatusCode::UNAUTHORIZED,
            "{path}: {body:?}"
        );
        assert_eq!(body["error"], "Unauthorized");
    }

    // Query text is inert when a valid Bearer credential is present.
    let (status, body) = gate_send(
        &service,
        "/api/agents/ws?token=wrong-query-token",
        Some("secret"),
    )
    .await;
    assert_eq!(status, salvo::http::StatusCode::OK, "body: {body:?}");
    assert_eq!(body["ok"], true);

    let (status, body) = gate_send(
        &service,
        "/api/agents/ws?token=secret",
        Some("wrong-header-token"),
    )
    .await;
    assert_eq!(status, salvo::http::StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "Unauthorized");

    let mut resp = TestClient::get("http://localhost/api/agents/ws?token=secret")
        .add_header("authorization", "Basic ignored", true)
        .send(&service)
        .await;
    assert_eq!(gate_status(&resp), salvo::http::StatusCode::UNAUTHORIZED);
    let body = resp.take_json::<serde_json::Value>().await.unwrap();
    assert_eq!(body["error"], "Unauthorized");

    let (status, body) = gate_send(&service, "/api/runtime/status", Some("secret")).await;
    assert_eq!(status, salvo::http::StatusCode::OK, "body: {body:?}");
    assert_eq!(body["ok"], true);
}

#[tokio::test]
async fn gate_forbidden_response_is_json_not_html() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let agent_token = gate_mint_agent_token(&db, &user, "alice-laptop");
    let service = Service::new(gate_router(config, db));
    let resp = TestClient::post("http://localhost/api/runtime/status")
        .bearer_auth(&agent_token)
        .send(&service)
        .await;
    assert_eq!(gate_status(&resp), salvo::http::StatusCode::FORBIDDEN);
    let ct = resp.headers().get("content-type").unwrap();
    assert!(
        ct.to_str().unwrap().contains("application/json"),
        "forbidden response must be JSON, got: {:?}",
        ct
    );
}

#[tokio::test]
async fn gate_unauthorized_response_is_json_not_html() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let service = Service::new(gate_router(config, db));
    let resp = TestClient::post("http://localhost/api/runtime/status")
        .send(&service)
        .await;
    assert_eq!(gate_status(&resp), salvo::http::StatusCode::UNAUTHORIZED);
    let ct = resp.headers().get("content-type").unwrap();
    assert!(
        ct.to_str().unwrap().contains("application/json"),
        "unauthorized response must be JSON, got: {:?}",
        ct
    );
}

// -----------------------------------------------------------------------
// TokenVerifier trait tests
// -----------------------------------------------------------------------

#[tokio::test]
async fn pat_verifier_rejects_when_bootstrap_token_is_missing() {
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: None, // auth disabled
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    let verifier = PatVerifier;
    let result = verifier.verify(&config, None, "anything").await.unwrap();
    assert!(
        result.is_none(),
        "missing credential must not grant bootstrap"
    );
}

#[tokio::test]
async fn pat_verifier_bootstrap_token() {
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    let verifier = PatVerifier;
    let result = verifier.verify(&config, None, "secret").await.unwrap();
    let ctx = result.expect("should return bootstrap context");
    assert!(ctx.is_bootstrap);
}

#[tokio::test]
async fn pat_verifier_rejects_unknown_token_without_db() {
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    let verifier = PatVerifier;
    let result = verifier
        .verify(&config, None, "wc_pat_bogus")
        .await
        .unwrap();
    assert!(
        result.is_none(),
        "unknown token without DB should return None"
    );
}

// -----------------------------------------------------------------------
// enforce_token_surface tests
// -----------------------------------------------------------------------

#[test]
fn enforce_token_surface_matrix() {
    let mut account = user_ctx("alice");
    account.kind = AuthKind::AccountCredential;
    let mut oauth2 = user_ctx("alice");
    oauth2.kind = AuthKind::OAuth2Token;
    let runner_transport = [
        "/api/shell/agent/register",
        "/api/shell/agent/offline",
        "/api/shell/agent/poll",
        "/api/shell/agent/result",
        "/api/shell/agent/job_update",
        "/api/agents/ws",
    ];
    let runtime_paths = [
        "/api/runtime/status",
        "/api/tools/list",
        "/api/runtime-console/projects",
        "/mcp",
    ];
    let lightweight_account_rejected: Vec<&str> = crate::route_metadata::iter_routes()
        .filter(|spec| spec.surface == crate::route_metadata::RouteSurface::AccountControl)
        .map(|spec| spec.path)
        .collect();
    let mut open_rejected = lightweight_account_rejected.clone();
    open_rejected.extend(
        crate::route_metadata::iter_routes()
            .filter(|spec| spec.surface == crate::route_metadata::RouteSurface::RunnerTransport)
            .map(|spec| spec.path),
    );

    // Rows: (label, ctx, allowed paths, rejected paths, rejection message
    // substring; "" skips the message check). Every rejection must be
    // FORBIDDEN — the surface gate never masquerades as unauthenticated.
    let cases: Vec<(&str, AuthContext, Vec<&str>, Vec<&str>, &str)> = vec![
        (
            "bootstrap",
            bootstrap_ctx(),
            vec![
                "/api/runtime/status",
                "/api/shell/agent/register",
                "/api/users/me",
            ],
            vec![],
            "",
        ),
        (
            "user pat",
            user_ctx("alice"),
            vec![
                "/api/runtime/status",
                "/api/tools/list",
                "/api/runtime-console/projects",
            ],
            runner_transport.to_vec(),
            "",
        ),
        (
            "agent token",
            agent_ctx("alice", "laptop", vec![SCOPE_AGENT_REGISTER.to_string()]),
            runner_transport.to_vec(),
            vec![
                "/api/runtime/status",
                "/api/tools/list",
                "/api/runtime-console/projects",
                "/mcp",
                "/api/users/me",
            ],
            "agent tokens",
        ),
        (
            "shared key",
            shared_key_context("k"),
            runtime_paths
                .iter()
                .chain(runner_transport.iter())
                .copied()
                .collect(),
            lightweight_account_rejected,
            "",
        ),
        (
            "open anonymous",
            open_anonymous_context(),
            runtime_paths.to_vec(),
            open_rejected,
            "",
        ),
        (
            "account credential",
            account,
            vec![
                "/api/users/me",
                "/api/tokens/list",
                "/api/tokens/register_hash",
                "/api/tokens/revoke",
                "/api/agent-tokens/register_hash",
            ],
            vec![
                "/api/runtime/status",
                "/api/runtime-console/projects",
                "/api/tools/list",
                "/mcp",
                "/api/shell/agent/register",
            ],
            "account credentials",
        ),
        (
            "oauth2 token",
            oauth2,
            vec![
                "/api/runtime/status",
                "/api/runtime-console/projects",
                "/api/tools/list",
                "/api/tools/call",
                "/mcp",
            ],
            runner_transport.to_vec(),
            "",
        ),
    ];
    for (label, ctx, allowed, rejected, expected_msg) in &cases {
        for path in allowed {
            assert!(
                enforce_token_surface(ctx, path).is_ok(),
                "{label} should be allowed on {path}"
            );
        }
        for path in rejected {
            let result = enforce_token_surface(ctx, path);
            assert!(result.is_err(), "{label} should be rejected on {path}");
            let (status, msg) = result.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN, "{label} on {path}");
            assert!(
                msg.contains(expected_msg),
                "{label} rejection on {path} should mention '{expected_msg}', got: {msg}"
            );
        }
    }
}

// -----------------------------------------------------------------------
// Shared-key / open-anonymous quick-start auth tests
// -----------------------------------------------------------------------

#[test]
fn shared_key_context_is_non_admin_with_key_hash() {
    let ctx = shared_key_context("abc123");
    assert!(!ctx.is_bootstrap);
    assert!(!ctx.is_admin());
    assert!(ctx.is_shared_key());
    assert!(ctx.is_lightweight());
    assert!(ctx.shared_key_hash.is_some());
    // Same key → same hash (deterministic grouping).
    let ctx2 = shared_key_context("abc123");
    assert_eq!(ctx.shared_key_hash, ctx2.shared_key_hash);
    // Different key → different hash.
    let ctx3 = shared_key_context("xyz789");
    assert_ne!(ctx.shared_key_hash, ctx3.shared_key_hash);
}

#[test]
fn open_anonymous_context_is_non_admin() {
    let ctx = open_anonymous_context();
    assert!(!ctx.is_bootstrap);
    assert!(!ctx.is_admin());
    assert!(ctx.is_open_anonymous());
    assert!(ctx.is_lightweight());
    assert!(ctx.shared_key_hash.is_none());
}

#[test]
fn lightweight_contexts_have_no_admin_scope() {
    let sk = shared_key_context("k");
    assert!(!sk.scopes.iter().any(|s| s == SCOPE_ADMIN));
    let open = open_anonymous_context();
    assert!(!open.scopes.iter().any(|s| s == SCOPE_ADMIN));
    // A direct shared key retains interactive runtime/project access, Computer
    // Use, and the four narrow Runner transport scopes needed by its Runner.
    assert!(sk.scopes.contains(&SCOPE_RUNTIME_READ.to_string()));
    assert!(sk.scopes.contains(&SCOPE_PROJECT_WRITE.to_string()));
    assert!(sk.scopes.contains(&SCOPE_COMPUTER_READ.to_string()));
    assert!(sk.scopes.contains(&SCOPE_COMPUTER_CONTROL.to_string()));
    assert!(
        !sk.scopes.contains(&SCOPE_COMPUTER_LAUNCH.to_string()),
        "direct shared-key quick-start must not implicitly gain application launch authority"
    );
    assert!(
        !sk.scopes.contains(&SCOPE_COMPUTER_DISPLAY_READ.to_string()),
        "direct shared-key quick-start must not implicitly gain full-display authority"
    );
    assert!(
        !sk.scopes
            .contains(&SCOPE_COMPUTER_POINTER_CONTROL.to_string()),
        "direct shared-key quick-start must not implicitly gain pointer authority"
    );
    assert!(!sk
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_READ.to_string()));
    assert!(!sk
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_WRITE.to_string()));
    for scope in AGENT_SCOPES {
        assert!(sk.scopes.contains(&scope.to_string()));
    }
    // Open anonymous and project credentials do not inherit Computer or Agent
    // transport authority from the direct shared-key quick-start profile.
    assert!(!open.scopes.contains(&SCOPE_COMPUTER_READ.to_string()));
    assert!(!open.scopes.contains(&SCOPE_COMPUTER_CONTROL.to_string()));
    assert!(!open.scopes.contains(&SCOPE_COMPUTER_LAUNCH.to_string()));
    assert!(!open
        .scopes
        .contains(&SCOPE_COMPUTER_DISPLAY_READ.to_string()));
    assert!(!open.scopes.contains(&SCOPE_AGENT_REGISTER.to_string()));
    assert!(!open
        .scopes
        .contains(&SCOPE_COMPUTER_POINTER_CONTROL.to_string()));
    assert!(!open
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_READ.to_string()));
    assert!(!open
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_WRITE.to_string()));

    let project = crate::auth::shared_key::project_credential_context("wc_pgrant_1111111111111111");
    assert!(project.is_project_credential());
    assert!(!project.is_lightweight());
    assert!(!project.scopes.contains(&SCOPE_COMPUTER_READ.to_string()));
    assert!(!project.scopes.contains(&SCOPE_COMPUTER_CONTROL.to_string()));
    assert!(!project.scopes.contains(&SCOPE_COMPUTER_LAUNCH.to_string()));
    assert!(!project
        .scopes
        .contains(&SCOPE_COMPUTER_DISPLAY_READ.to_string()));
    assert!(!project.scopes.contains(&SCOPE_AGENT_REGISTER.to_string()));
    assert!(!project
        .scopes
        .contains(&SCOPE_COMPUTER_POINTER_CONTROL.to_string()));
    assert!(!project
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_READ.to_string()));
    assert!(!project
        .scopes
        .contains(&SCOPE_COMPUTER_CLIPBOARD_WRITE.to_string()));
}

#[test]
fn managed_token_prefix_detected() {
    assert!(is_managed_token_prefix("wc_boot_abc"));
    assert!(is_managed_token_prefix("wc_pat_xyz"));
    assert!(is_managed_token_prefix("wc_agent_123"));
    assert!(is_managed_token_prefix("wc_oat_def"));
    assert!(is_managed_token_prefix("wc_ort_refresh"));
    assert!(!is_managed_token_prefix("abc123"));
    assert!(!is_managed_token_prefix("my-shared-key"));
    assert!(!is_managed_token_prefix("wrong-token"));
    assert!(!is_managed_token_prefix(""));
}

#[tokio::test]
async fn shared_key_fallback_gated_by_env_and_prefix() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let config = crate::Config {
        addr: "0.0.0.0:8080".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };

    // Shared-key disabled (default): unknown non-wc token → None (reject).
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("my-key")).await;
    assert!(
        r.is_none(),
        "unknown token should be rejected when shared-key disabled"
    );

    // A remote bind needs an explicit shared-key opt-in.
    env.enable_direct_shared_key();
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("my-key")).await;
    assert!(
        r.is_none(),
        "remote shared-key fallback must require opt-in"
    );
    env.enable_remote_shared_key();
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("my-key")).await;
    assert!(r.is_some(), "non-wc token should be accepted as shared-key");
    let ctx = r.unwrap();
    assert!(ctx.is_shared_key());
    assert!(!ctx.is_admin());

    // Shared-key enabled but any wc_-prefixed invalid managed credential →
    // None (reject), never a shared-key downgrade.
    for token in [
        "wc_pat_invalid",
        "wc_agent_invalid",
        "wc_acct_invalid",
        "wc_oat_invalid",
    ] {
        let r = authenticate_bearer(&Arc::new(config.clone()), None, Some(token)).await;
        assert!(r.is_none(), "{token} must not fall back to shared-key");
    }

    // Empty or whitespace-only bearer values must not become sha256("")
    // shared-key groups.
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("")).await;
    assert!(r.is_none(), "empty token must be rejected");
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("   \t")).await;
    assert!(r.is_none(), "whitespace token must be rejected");
}

#[tokio::test]
async fn http_shared_key_fallback_requires_remote_opt_in() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    env.enable_direct_shared_key();
    let config = Arc::new(crate::Config {
        addr: "0.0.0.0:8080".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    });
    let (_tmp, db) = gate_test_db();
    let service = Service::new(gate_router(config, db));

    let (status, _) = gate_send(&service, "/api/runtime/status", Some("shared-key")).await;
    assert_eq!(status, salvo::http::StatusCode::UNAUTHORIZED);

    env.enable_remote_shared_key();
    let (status, _) = gate_send(&service, "/api/runtime/status", Some("shared-key")).await;
    assert_eq!(status, salvo::http::StatusCode::OK);
}

#[tokio::test]
async fn direct_shared_key_policy_is_local_by_default_and_fails_closed_for_public_url() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let local = crate::Config {
        addr: "127.0.0.1:8080".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    env.enable_direct_shared_key();
    assert!(direct_shared_key_enabled(&local));

    env.set_public_url("https://example.test");
    assert!(!direct_shared_key_enabled(&local));
    assert!(shared_key_requires_remote_opt_in(&local));

    env.enable_remote_shared_key();
    assert!(direct_shared_key_enabled(&local));

    env.disable_remote_shared_key();
    env.set_public_url("not a URL");
    assert!(crate::auth::shared_key::configured_public_url_is_non_loopback());
    assert!(!direct_shared_key_enabled(&local));
}

#[test]
fn direct_shared_key_policy_treats_remote_quic_as_remote_boundary() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let local = crate::Config {
        addr: "127.0.0.1:8080".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    env.enable_direct_shared_key();
    assert!(direct_shared_key_enabled(&local));

    env.set_quic_listener("0.0.0.0:8443");
    assert!(shared_key_requires_remote_opt_in(&local));
    assert!(!direct_shared_key_enabled(&local));

    let quic = crate::config::QuicServerConfig::from_env();
    assert!(!crate::auth::direct_shared_key_enabled_with_quic(
        &local, &quic
    ));

    env.enable_remote_shared_key();
    assert!(direct_shared_key_enabled(&local));
}

#[tokio::test]
async fn shared_key_fallback_and_oauth_bridge_flags_are_independent() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let config = crate::Config {
        addr: "0.0.0.0:8080".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::from_env(),
    };

    env.enable_oauth2_shared_key_bridge();
    assert!(crate::OAuth2Config::from_env().shared_key_bridge_enabled);
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("my-key")).await;
    assert!(
        r.is_none(),
        "OAuth bridge flag must not enable direct Bearer shared-key fallback"
    );

    env.disable_oauth2_shared_key_bridge();
    env.enable_direct_shared_key();
    env.enable_remote_shared_key();
    assert!(!crate::OAuth2Config::from_env().shared_key_bridge_enabled);
    let r = authenticate_bearer(&Arc::new(config.clone()), None, Some("my-key")).await;
    assert!(
        r.is_some_and(|ctx| ctx.is_shared_key()),
        "direct shared-key fallback must not require OAuth bridge"
    );
}

// -----------------------------------------------------------------------
// authenticate() verifier chain tests
// -----------------------------------------------------------------------

// authenticate() verifier chain tests
// Note: bootstrap and basic PAT verification are covered by the
// pat_verifier_* tests above. The tests below exercise the full chain
// with DB-backed verifiers.

#[tokio::test]
async fn authenticate_returns_none_for_unknown_token_with_db() {
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    let (_tmp, db) = gate_test_db();
    let result = authenticate(Arc::new(config.clone()), Some(&db), "wc_pat_bogus")
        .await
        .unwrap();
    assert!(result.is_none(), "unknown token should return None");
}

#[tokio::test]
async fn authenticate_returns_api_token_for_valid_user_pat() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let token = gate_mint_user_token(&db, &user);
    let result = authenticate(config.clone(), Some(&db), &token)
        .await
        .unwrap();
    let ctx = result.expect("should return auth context");
    assert_eq!(ctx.kind, AuthKind::ApiToken);
    assert_eq!(ctx.username.as_deref(), Some("alice"));
    assert!(!ctx.is_bootstrap);
}

#[tokio::test]
async fn authenticate_returns_agent_token_for_valid_agent_token() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let token = gate_mint_agent_token(&db, &user, "alice-laptop");
    let result = authenticate(config.clone(), Some(&db), &token)
        .await
        .unwrap();
    let ctx = result.expect("should return auth context");
    assert_eq!(ctx.kind, AuthKind::AgentToken);
    assert_eq!(ctx.username.as_deref(), Some("alice"));
    assert_eq!(ctx.allowed_client_id.as_deref(), Some("alice-laptop"));
}

#[tokio::test]
async fn authenticate_returns_account_credential_for_valid_credential() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let credential = gate_mint_account_credential(&db, &user);
    let result = authenticate(config.clone(), Some(&db), &credential)
        .await
        .unwrap();
    let ctx = result.expect("should return auth context");
    assert_eq!(ctx.kind, AuthKind::AccountCredential);
    assert_eq!(ctx.username.as_deref(), Some("alice"));
}

#[tokio::test]
async fn authenticate_rejects_disabled_user_pat() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let token = gate_mint_user_token(&db, &user);
    db.set_user_disabled(&user.id, true, chrono::Utc::now().timestamp())
        .unwrap();
    let result = authenticate(config.clone(), Some(&db), &token).await;
    assert!(result.is_err(), "disabled user should return Err");
}

#[tokio::test]
async fn authenticate_rejects_expired_token() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let plaintext = generate_api_token();
    let prefix = token_prefix(&plaintext);
    let hash = hash_token(&plaintext);
    let now = chrono::Utc::now().timestamp();
    let record = crate::models::ApiKeyRecord {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        name: "expired".to_string(),
        key_prefix: prefix,
        created_at: now,
        last_used_at: None,
        revoked_at: None,
        scopes: "runtime:read".to_string(),
        expires_at: Some(now - 3600), // expired 1 hour ago
        kind: crate::models::TOKEN_KIND_USER.to_string(),
        allowed_client_id: None,
    };
    db.insert_api_key(&record, &hash).unwrap();
    let result = authenticate(config.clone(), Some(&db), &plaintext).await;
    assert!(result.is_err(), "expired token should return Err");
}

#[tokio::test]
async fn authenticate_pat_verifier_succeeds_for_user_pat() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let token = gate_mint_user_token(&db, &user);
    let result = authenticate(config.clone(), Some(&db), &token)
        .await
        .unwrap();
    assert!(result.is_some(), "PAT should authenticate via PatVerifier");
    let ctx = result.unwrap();
    assert_eq!(ctx.kind, AuthKind::ApiToken);
}

// -----------------------------------------------------------------------
// authenticate_bearer() integration tests (verifier chain for QUIC path)
// -----------------------------------------------------------------------

#[tokio::test]
async fn tokenless_http_rejects_bootstrap_on_all_listener_addresses() {
    let _env = AuthEnvGuard::auth_required();
    for address in ["127.0.0.1:8080", "[::1]:8080", "0.0.0.0:8080", "[::]:8080"] {
        let (_tmp, db) = gate_test_db();
        let mut config = (*gate_test_config(None)).clone();
        config.addr = address.to_string();
        let service = salvo::Service::new(gate_router(Arc::new(config), db));
        for token in [None, Some("untrusted")] {
            let (status, _) = gate_send(&service, "/api/runtime/status", token).await;
            assert_eq!(status, salvo::http::StatusCode::UNAUTHORIZED, "{address}");
        }
    }
}

#[tokio::test]
async fn authenticate_bearer_bootstrap_and_no_token() {
    let _env = AuthEnvGuard::auth_required();
    // Missing bootstrap credentials must not grant authority.
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: None,
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };
    assert!(
        authenticate_bearer(&Arc::new(config.clone()), None, Some("anything"))
            .await
            .is_none()
    );
    assert!(authenticate_bearer(&Arc::new(config.clone()), None, None)
        .await
        .is_none());

    // Valid bootstrap token → bootstrap.
    let config = crate::Config {
        token: Some("secret".to_string()),
        ..config
    };
    let ctx = authenticate_bearer(&Arc::new(config.clone()), None, Some("secret"))
        .await
        .expect("bootstrap token should return bootstrap");
    assert!(ctx.is_bootstrap);

    // No token → None.
    let result = authenticate_bearer(&Arc::new(config.clone()), None, None).await;
    assert!(result.is_none(), "no token should return None");
}

// The following authenticate_bearer tests cover QUIC-specific rejection
// that is NOT tested by the authenticate() chain tests above.

#[tokio::test]
async fn authenticate_bearer_rejects_account_credential() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let credential = gate_mint_account_credential(&db, &user);
    let result = authenticate_bearer(&config.clone(), Some(&db), Some(&credential)).await;
    assert!(
        result.is_none(),
        "account credentials must be rejected on Runner transport"
    );
}

#[tokio::test]
async fn authenticate_bearer_rejects_oauth2_access_token() {
    let _env = AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let plaintext = generate_oauth_access_token();
    let result = authenticate_bearer(&config, Some(&db), Some(&plaintext)).await;
    assert!(
        result.is_none(),
        "OAuth2 access tokens must be rejected on Runner transport (QUIC)"
    );
}

// Table-driven: authenticate_bearer positive and negative paths
// that exercise the QUIC/agent-transport surface (not HTTP middleware).
#[tokio::test]
async fn authenticate_bearer_accepts_and_rejects_by_token_type() {
    let _env = AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let user_token = gate_mint_user_token(&db, &user);
    let agent_token = gate_mint_agent_token(&db, &user, "quic-client");

    // Disabled user: user PAT should be rejected.
    let disabled = {
        let now = chrono::Utc::now().timestamp();
        let u = crate::models::UserRecord {
            id: uuid::Uuid::new_v4().to_string(),
            username: "disabled-user".to_string(),
            created_at: now,
            disabled: 1,
            display_name: None,
            role: "user".to_string(),
            disabled_at: Some(now),
            updated_at: Some(now),
        };
        db.create_user(&u).unwrap();
        u
    };
    let disabled_token = gate_mint_user_token(&db, &disabled);

    let cases: Vec<(&str, Option<&str>, bool)> = vec![
        ("valid user PAT", Some(&user_token), true),
        ("valid agent token", Some(&agent_token), true),
        ("unknown token", Some("invalid-garbage-token"), false),
        ("disabled user PAT", Some(&disabled_token), false),
    ];

    for (label, token, should_succeed) in &cases {
        let result = authenticate_bearer(&config.clone(), Some(&db), *token).await;
        if *should_succeed {
            assert!(result.is_some(), "{label}: expected Some, got None");
        } else {
            assert!(result.is_none(), "{label}: expected None, got Some");
        }
    }
}

// Regression for the parallel env pollution class: a test that enables
// shared-key or open-anonymous mode under AuthEnvGuard must never leak
// into another test's auth_required window. The toggler thread plays the
// role of "some other test"; every rejection assert below runs inside its
// own auth_required guard. Any future writer that bypasses the shared
// TEST_ENV_LOCK makes this test fail loudly instead of flaking elsewhere.
#[tokio::test]
async fn unknown_token_rejection_survives_concurrent_guarded_mode_toggles() {
    let config = crate::Config {
        addr: "127.0.0.1:0".to_string(),
        data_dir: PathBuf::from("./data"),
        token: Some("canary-secret".to_string()),
        max_text_size: 2 * 1024 * 1024,
        oauth2: crate::OAuth2Config::default(),
    };

    let toggler = std::thread::spawn(|| {
        for _ in 0..40 {
            let env = AuthEnvGuard::new();
            env.enable_direct_shared_key();
            env.enable_open_anonymous();
            assert!(shared_key_enabled(), "toggler must see its own enable");
            assert!(allow_anonymous_enabled(), "toggler must see its own enable");
            // Drop restores the pre-toggle values under the same lock.
        }
    });

    for round in 0..40 {
        let _env = AuthEnvGuard::auth_required();
        assert!(
            !shared_key_enabled(),
            "round {round}: shared-key mode leaked into an auth_required window"
        );
        assert!(
            !allow_anonymous_enabled(),
            "round {round}: open-anonymous mode leaked into an auth_required window"
        );
        let unknown =
            authenticate_bearer(&Arc::new(config.clone()), None, Some("canary-unknown-key")).await;
        assert!(
            unknown.is_none(),
            "round {round}: unknown token was accepted as a shared key"
        );
        let missing = authenticate_bearer(&Arc::new(config.clone()), None, None).await;
        assert!(
            missing.is_none(),
            "round {round}: missing token was accepted anonymously"
        );
    }

    toggler.join().expect("toggler thread must not panic");
}

#[tokio::test]
async fn auth_middleware_rejects_removed_oauth_tokens_without_challenge() {
    let _env = AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let service = salvo::Service::new(gate_router(config, db));

    for token in [
        generate_oauth_access_token(),
        generate_oauth_refresh_token(),
    ] {
        let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
            .bearer_auth(&token)
            .send(&service)
            .await;
        assert_eq!(resp.status_code, Some(StatusCode::UNAUTHORIZED));
        assert!(
            !resp.headers.contains_key("www-authenticate"),
            "removed OAuth2 token rejection must not emit WWW-Authenticate"
        );
    }
}

#[tokio::test]
async fn api_token_obeys_declared_scope_and_unknown_route_policy() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let user_token = gate_mint_user_token(&db, &user);
    let runtime_only_token = gate_mint_user_token_with_scopes(&db, &user, SCOPE_RUNTIME_READ);
    let account_token = gate_mint_user_token_with_scopes(
        &db,
        &user,
        &format!("{SCOPE_RUNTIME_READ} {SCOPE_ACCOUNT_MANAGE}"),
    );
    let service = Service::new(gate_router(config, db));

    for path in ["/api/runtime/status", "/api/tools/list"] {
        let (status, body) = gate_send(&service, path, Some(&user_token)).await;
        assert_eq!(status, StatusCode::OK, "{} body: {:?}", path, body);
    }

    let (status, body) = gate_send(&service, "/api/users/me", Some(&runtime_only_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body:?}");
    assert!(body["error"]
        .as_str()
        .unwrap_or("")
        .contains(SCOPE_ACCOUNT_MANAGE));

    let (status, body) = gate_send(&service, "/api/users/me", Some(&account_token)).await;
    assert_eq!(status, StatusCode::OK, "body: {body:?}");

    let (status, body) = gate_send(
        &service,
        "/api/future/authenticated-route",
        Some(&runtime_only_token),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body:?}");
    assert!(body["error"]
        .as_str()
        .unwrap_or("")
        .contains("no declared scope policy"));
}

#[tokio::test]
async fn api_token_without_account_manage_cannot_read_audit_routes() {
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let runtime_only_token = gate_mint_user_token_with_scopes(&db, &user, SCOPE_RUNTIME_READ);
    let service = Service::new(gate_router(config, db));

    for path in [
        "/api/audit/sessions",
        "/api/audit/session",
        "/api/audit/stats",
    ] {
        let mut resp = TestClient::post(format!("http://localhost{path}"))
            .bearer_auth(&runtime_only_token)
            .send(&service)
            .await;
        assert_eq!(gate_status(&resp), StatusCode::FORBIDDEN, "path: {path}");
        assert!(
            !resp.headers.contains_key("www-authenticate"),
            "PAT scope denial must not use OAuth challenge framing on {path}"
        );
        let body = resp.take_json::<serde_json::Value>().await.unwrap();
        assert_ne!(body["error"], "insufficient_scope", "path: {path}");
        assert!(
            body["error"]
                .as_str()
                .unwrap_or("")
                .contains(SCOPE_ACCOUNT_MANAGE),
            "path: {path}, body: {body:?}"
        );
    }
}

#[tokio::test]
async fn auth_middleware_lightweight_empty_and_open_paths() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let service = salvo::Service::new(gate_router(config.clone(), db.clone()));

    let (status, body) = gate_send(&service, "/api/shell/agent/register", Some("my-key")).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "shared-key disabled must reject Runner transport: {body:?}"
    );

    env.enable_direct_shared_key();
    env.disable_open_anonymous();

    let (status, body) = gate_send(&service, "/api/runtime/status", Some("my-key")).await;
    assert_eq!(status, StatusCode::OK, "body: {:?}", body);
    for path in crate::route_metadata::iter_routes()
        .filter(|spec| spec.surface == crate::route_metadata::RouteSurface::RunnerTransport)
        .map(|spec| spec.path)
    {
        let (status, body) = gate_send(&service, path, Some("my-key")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "direct shared key should reach Runner transport {path}: {body:?}"
        );
    }

    let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
        .add_header("authorization", "Bearer ", true)
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::UNAUTHORIZED));

    let (status, body) = gate_send(&service, "/api/runtime/status", Some("wc_pat_invalid")).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "invalid managed-prefix token must not fall back to shared-key: {:?}",
        body
    );

    let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
        .add_header("authorization", "Bearer    ", true)
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::UNAUTHORIZED));

    let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::UNAUTHORIZED));

    env.enable_open_anonymous();
    let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));
    let resp = salvo::test::TestClient::post("http://localhost/api/shell/agent/register")
        .send(&service)
        .await;
    assert_eq!(
        resp.status_code,
        Some(StatusCode::FORBIDDEN),
        "open-anonymous must not register a Runner"
    );
}

#[tokio::test]
async fn auth_middleware_direct_shared_key_and_oauth_bridge_flags_are_independent() {
    let env = crate::auth::AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let service = salvo::Service::new(gate_router(config, db));

    env.enable_oauth2_shared_key_bridge();
    assert!(crate::OAuth2Config::from_env().shared_key_bridge_enabled);
    let (status, body) = gate_send(&service, "/api/runtime/status", Some("my-key")).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "OAuth bridge flag must not enable direct Bearer shared-key fallback: {:?}",
        body
    );

    env.disable_oauth2_shared_key_bridge();
    env.enable_direct_shared_key();
    assert!(!crate::OAuth2Config::from_env().shared_key_bridge_enabled);
    let (status, body) = gate_send(&service, "/api/runtime/status", Some("my-key")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "direct shared-key fallback should not require OAuth bridge: {:?}",
        body
    );
    let mut resp = TestClient::post("http://localhost/api/future/authenticated-route")
        .bearer_auth("my-key")
        .send(&service)
        .await;
    assert_eq!(gate_status(&resp), StatusCode::FORBIDDEN);
    assert!(
        !resp.headers.contains_key("www-authenticate"),
        "direct shared-key denial must not emit an OAuth insufficient_scope challenge"
    );
    let body = resp.take_json::<serde_json::Value>().await.unwrap();
    assert_ne!(body["error"], "insufficient_scope");
    assert!(body["error"]
        .as_str()
        .unwrap_or("")
        .contains("no declared scope policy"));
}

#[test]
fn require_mcp_request_authority_and_json_contract() {
    let config = gate_test_config(Some("secret"));

    // Duplicate Host header -> 400
    let mut dup_host = salvo::Request::new();
    dup_host
        .headers_mut()
        .append("host", salvo::http::HeaderValue::from_static("localhost"));
    dup_host
        .headers_mut()
        .append("host", salvo::http::HeaderValue::from_static("127.0.0.1"));
    assert_eq!(
        require_mcp_request_authority(&dup_host, &config),
        Err((
            400,
            "invalid_request_authority",
            "ambiguous Host or Origin header",
        ))
    );

    // Duplicate Origin header -> 400
    let mut dup_origin = salvo::Request::new();
    dup_origin
        .headers_mut()
        .insert("host", salvo::http::HeaderValue::from_static("localhost"));
    dup_origin.headers_mut().append(
        "origin",
        salvo::http::HeaderValue::from_static("http://localhost"),
    );
    dup_origin.headers_mut().append(
        "origin",
        salvo::http::HeaderValue::from_static("http://localhost"),
    );
    assert_eq!(
        require_mcp_request_authority(&dup_origin, &config),
        Err((
            400,
            "invalid_request_authority",
            "ambiguous Host or Origin header",
        ))
    );

    // Untrusted Host -> 403
    let mut untrusted_host = salvo::Request::new();
    untrusted_host.headers_mut().insert(
        "host",
        salvo::http::HeaderValue::from_static("evil.example"),
    );
    assert_eq!(
        require_mcp_request_authority(&untrusted_host, &config)
            .unwrap_err()
            .0,
        403
    );

    // Cross-origin Origin -> 403
    let mut cross_origin = salvo::Request::new();
    cross_origin
        .headers_mut()
        .insert("host", salvo::http::HeaderValue::from_static("localhost"));
    cross_origin.headers_mut().insert(
        "origin",
        salvo::http::HeaderValue::from_static("https://evil.example"),
    );
    assert_eq!(
        require_mcp_request_authority(&cross_origin, &config)
            .unwrap_err()
            .0,
        403
    );

    // Non-application/json POST -> 415
    let mut non_json = salvo::Request::new();
    non_json
        .headers_mut()
        .insert("host", salvo::http::HeaderValue::from_static("localhost"));
    non_json.headers_mut().insert(
        "content-type",
        salvo::http::HeaderValue::from_static("text/plain"),
    );
    assert_eq!(
        crate::auth::middleware::require_mcp_json_request(&non_json, &config)
            .unwrap_err()
            .0,
        415
    );

    // Valid loopback Host + application/json -> Ok
    let mut valid = salvo::Request::new();
    valid
        .headers_mut()
        .insert("host", salvo::http::HeaderValue::from_static("127.0.0.1"));
    valid.headers_mut().insert(
        "content-type",
        salvo::http::HeaderValue::from_static("application/json"),
    );
    assert!(crate::auth::middleware::require_mcp_json_request(&valid, &config).is_ok());
}

#[tokio::test]
async fn auth_middleware_no_challenge_when_oauth2_disabled() {
    let _env = crate::auth::AuthEnvGuard::auth_required();
    let config = gate_test_config(Some("test-token"));
    let (_tmp, db) = gate_test_db();
    let service = salvo::Service::new(gate_router(config, db));
    let resp = salvo::test::TestClient::post("http://localhost/api/runtime/status")
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::UNAUTHORIZED));
    // When OAuth2 is disabled, no WWW-Authenticate challenge
    assert!(
        !resp.headers.contains_key("www-authenticate"),
        "should not include WWW-Authenticate when OAuth2 is disabled"
    );
}

/// Structural proof that the verifier chain's database work crosses the
/// blocking boundary. The main test thread holds the store's writer
/// connection while the auth chain runs on a separate thread's single-thread
/// runtime with a heartbeat task: the heartbeat can only fire while the
/// writer lock is still held if the runtime thread stayed free — i.e. the
/// database work ran on the blocking pool. With inline database work (the
/// pre-fix behavior) the runtime thread blocks inside the task poll, the
/// heartbeat never fires, and the bounded wait below fails the test
/// deterministically; unwinding drops the lock, the leaked probe finishes,
/// and the process exits normally instead of hanging.
#[test]
fn authenticate_database_work_runs_on_the_blocking_pool() {
    use std::sync::mpsc;
    use std::time::Duration;
    let config = gate_test_config(Some("secret"));
    let (_tmp, db) = gate_test_db();
    let user = gate_seed_user(&db, "alice");
    let token = gate_mint_user_token(&db, &user);

    let (started, started_rx) = mpsc::channel();
    let (responsive, responsive_rx) = mpsc::channel::<()>();
    let db_worker = db.clone();
    let guard = db.conn_for_tests();
    let worker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("auth probe runtime");
        runtime.block_on(async move {
            started.send(()).expect("probe start signal");
            // Fires only if this runtime thread stays free while the auth
            // chain waits for the writer lock.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = responsive.send(());
            });
            tokio::time::timeout(Duration::from_secs(10), async {
                authenticate(config, Some(&db_worker), &token).await
            })
            .await
            .expect("auth chain must finish once the lock is released")
        })
    });

    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("auth probe must start");
    responsive_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("runtime thread must stay responsive while the writer lock is held; inline database work deadlocks it");
    drop(guard);

    let result = worker.join().expect("auth probe thread must not panic");
    let context = result
        .expect("valid token must authenticate")
        .expect("valid token must yield a context");
    assert_eq!(context.username.as_deref(), Some("alice"));
}
