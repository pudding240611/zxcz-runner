//! HTTP request extraction, token surface gates, and Salvo auth middleware.

use std::sync::Arc;

use crate::{Config, Database};
use salvo::prelude::*;

use super::context::{AuthContext, AuthError};
use super::scopes;
use super::shared_key::{
    allow_anonymous_enabled, direct_shared_key_enabled, is_managed_token_prefix,
    open_anonymous_context, shared_key_context,
};
use super::tokens::authenticate;

// ---------------------------------------------------------------------------
// Token extraction helpers
// ---------------------------------------------------------------------------

pub(crate) fn get_config(depot: &Depot) -> Option<Arc<Config>> {
    depot.obtain::<Arc<Config>>().ok().cloned()
}

pub(crate) fn get_db(depot: &Depot) -> Option<Arc<Database>> {
    depot.obtain::<Arc<Database>>().ok().cloned()
}

pub(crate) fn bearer_token(req: &Request) -> Option<String> {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.to_string())
}

const PROJECT_SHARE_MCP_QUERY_TOKEN_ENV: &str = "ZXCZ_PROJECT_SHARE_MCP_QUERY_TOKEN_ENABLED";

fn allow_project_share_mcp_query_token(path: &str, project_mode: bool, enabled: bool) -> bool {
    project_mode && enabled && path == "/mcp"
}

fn project_share_mcp_query_token(req: &Request, project_mode: bool) -> Option<String> {
    // The query-token convenience is intentionally narrower than generic auth:
    // only an explicitly opted-in project-share Server may accept it, and an
    // Authorization header always remains authoritative when present.
    if req.headers().contains_key("authorization")
        || !allow_project_share_mcp_query_token(
            req.uri().path(),
            project_mode,
            crate::config::env_flag(PROJECT_SHARE_MCP_QUERY_TOKEN_ENV).unwrap_or(false),
        )
    {
        return None;
    }
    req.query::<String>("token")
}

#[cfg(test)]
mod query_token_tests {
    use super::allow_project_share_mcp_query_token;

    #[test]
    fn project_share_query_token_is_exact_opt_in_mcp_only() {
        assert!(allow_project_share_mcp_query_token("/mcp", true, true));
        assert!(!allow_project_share_mcp_query_token("/mcp", false, true));
        assert!(!allow_project_share_mcp_query_token("/mcp", true, false));
        assert!(!allow_project_share_mcp_query_token(
            "/mcp/extra",
            true,
            true
        ));
        assert!(!allow_project_share_mcp_query_token(
            "/api/agents/ws",
            true,
            true
        ));
    }
}

pub(crate) fn scope_forbidden_body(
    _auth: Option<&AuthContext>,
    _required_scope: Option<&str>,
    description: impl Into<String>,
) -> serde_json::Value {
    serde_json::json!({
        "status": StatusCode::FORBIDDEN.as_u16(),
        "error": description.into(),
    })
}

pub(crate) const POLICY_REFUSED_HEADER: &str = "x-zxcz-policy-refused";

pub(crate) fn mark_policy_refused(res: &mut Response) {
    let _ = res.add_header(POLICY_REFUSED_HEADER, "1", true);
}

pub(crate) fn render_scope_forbidden(
    res: &mut Response,
    auth: Option<&AuthContext>,
    required_scope: Option<&str>,
    description: impl Into<String>,
) {
    res.status_code(StatusCode::FORBIDDEN);
    mark_policy_refused(res);
    res.render(Json(scope_forbidden_body(
        auth,
        required_scope,
        description,
    )));
}

/// Gate Hub-only internal control-plane operations (remote checkpoints,
/// managed worktree lifecycle) using a strict positive caller-kind allowlist.
/// Only true control-plane principals (`Bootstrap`, `ApiToken`, or local
/// unauthenticated mode with no `AuthContext`) are permitted; model-facing
/// `ProjectCredential`, `SharedKey`, `OpenAnonymous` (`--open`), Runner
/// `AgentToken`, and `AccountCredential` are explicitly denied.
pub(crate) fn require_hub_control_plane_caller(
    auth: Option<&AuthContext>,
) -> Result<(), &'static str> {
    let Some(auth) = auth else {
        return Ok(());
    };
    match auth.kind {
        super::context::AuthKind::Bootstrap | super::context::AuthKind::ApiToken => Ok(()),
        super::context::AuthKind::SharedKey
        | super::context::AuthKind::OpenAnonymous
        | super::context::AuthKind::ProjectCredential
        | super::context::AuthKind::AgentToken
        | super::context::AuthKind::AccountCredential => {
            Err("hub-only internal operation is only permitted for control-plane callers")
        }
    }
}

#[cfg(test)]
mod hub_control_plane_tests {
    use super::*;
    use crate::auth::context::{AuthContext, AuthKind};

    #[test]
    fn hub_control_plane_allowlist_rejects_shared_key_open_anonymous_and_model_credentials() {
        assert!(require_hub_control_plane_caller(None).is_ok());
        assert!(
            require_hub_control_plane_caller(Some(&AuthContext::new(AuthKind::Bootstrap))).is_ok()
        );
        assert!(
            require_hub_control_plane_caller(Some(&AuthContext::new(AuthKind::ApiToken))).is_ok()
        );

        for denied in [
            AuthKind::SharedKey,
            AuthKind::OpenAnonymous,
            AuthKind::ProjectCredential,
            AuthKind::AgentToken,
            AuthKind::AccountCredential,
        ] {
            assert!(
                require_hub_control_plane_caller(Some(&AuthContext::new(denied))).is_err(),
                "{denied:?} must not be allowed to invoke Hub-only internal RPCs"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Path gating helpers
// ---------------------------------------------------------------------------

/// The exact set of authenticated paths an agent token (kind="agent") may use.
/// Any other authenticated path must reject agent tokens with a 403. This is
/// the central Phase 3 security gate enforced in [`AuthMiddleware`] before the
/// request reaches any handler, so per-handler owner-boundary checks cannot be
/// bypassed by a leaked agent token whose username matches an agent owner.
///
/// The paths are compared exactly (no prefix match) so a path like
/// `/api/agent-tokens/create` is correctly rejected for agent tokens even
/// though it starts with `/api/agent`.
/// True when `path` is one of the exact Runner transport endpoints an agent
/// token may call. Used by [`AuthMiddleware`] to gate agent tokens centrally.
pub(crate) fn is_runner_transport_path(path: &str) -> bool {
    crate::route_metadata::path_has_surface(
        path,
        crate::route_metadata::RouteSurface::RunnerTransport,
    )
}

pub(crate) fn is_account_control_path(path: &str) -> bool {
    crate::route_metadata::path_has_surface(
        path,
        crate::route_metadata::RouteSurface::AccountControl,
    )
}

/// Enforce that the token kind is permitted on the requested HTTP path.
///
/// Agent tokens are only allowed on Runner transport endpoints. Direct
/// shared-key principals may also use those endpoints when shared-key auth
/// produced their context. Account credentials are only allowed on account
/// control endpoints. Other token kinds retain their normal surfaces.
///
/// Returns `Ok(())` when the token is permitted, `Err((status, message))`
/// when it should be rejected.
pub(crate) fn enforce_token_surface(
    ctx: &AuthContext,
    path: &str,
) -> Result<(), (StatusCode, &'static str)> {
    // Lightweight principals and project credentials must never reach
    // account-control management surfaces.
    if (ctx.is_lightweight() || ctx.is_project_credential()) && is_account_control_path(path) {
        return Err((
            StatusCode::FORBIDDEN,
            "shared-key principals are not allowed on account control endpoints",
        ));
    }
    if ctx.is_agent_token() && !is_runner_transport_path(path) {
        return Err((
            StatusCode::FORBIDDEN,
            "agent tokens are only allowed on Runner transport endpoints",
        ));
    }
    if ctx.is_account_credential() && !is_account_control_path(path) {
        return Err((
            StatusCode::FORBIDDEN,
            "account credentials may only access account control endpoints",
        ));
    }
    if is_runner_transport_path(path)
        && !ctx.is_bootstrap()
        && !ctx.is_agent_token()
        && !ctx.is_shared_key()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Runner transport endpoints require bootstrap, a bound Agent Token, or a direct shared key",
        ));
    }
    Ok(())
}

fn project_auth_state(depot: &Depot) -> Option<Arc<super::ProjectAuthState>> {
    depot.obtain::<Arc<super::ProjectAuthState>>().ok().cloned()
}

fn enforce_request_surface(
    ctx: &AuthContext,
    path: &str,
) -> Result<(), (StatusCode, &'static str)> {
    enforce_token_surface(ctx, path)
}

fn reject(res: &mut Response, ctrl: &mut FlowCtrl, status: StatusCode, message: &str) {
    res.status_code(status);
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        mark_policy_refused(res);
    }
    res.render(Json(serde_json::json!({"error": message})));
    ctrl.skip_rest();
}

/// Reject protocol-smuggling request traits before authentication or JSON
/// parsing:
/// - Strip any inbound `X-Zxcz-Policy-Refused` header (server-authored only).
/// - Reject `Upgrade` headers on non-WebSocket HTTP/MCP endpoints.
/// - Reject compressed request bodies (`Content-Encoding` other than `identity`).
fn sanitize_and_validate_http_transport_invariants(
    req: &mut Request,
) -> Result<(), (StatusCode, &'static str)> {
    req.headers_mut().remove(POLICY_REFUSED_HEADER);
    if !is_runner_transport_path(req.uri().path()) && req.headers().contains_key("upgrade") {
        return Err((
            StatusCode::BAD_REQUEST,
            "Upgrade header is not allowed on HTTP/MCP endpoints",
        ));
    }
    if req.headers().get_all("content-encoding").iter().any(|val| {
        val.to_str()
            .map(|s| !s.trim().eq_ignore_ascii_case("identity"))
            .unwrap_or(true)
    }) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "compressed request bodies are not supported",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AuthMiddleware — the Salvo handler
// ---------------------------------------------------------------------------

pub(crate) struct AuthMiddleware;

#[async_trait]
impl Handler for AuthMiddleware {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let Some(config) = get_config(depot) else {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Json(serde_json::json!({"error": "No config"})));
            ctrl.skip_rest();
            return;
        };

        if let Err((status, message)) = sanitize_and_validate_http_transport_invariants(req) {
            reject(res, ctrl, status, message);
            return;
        }

        let db = get_db(depot);
        let project_auth = project_auth_state(depot);
        let project_mode = project_auth
            .as_deref()
            .is_some_and(super::ProjectAuthState::is_configured);
        let project_share_query_token = project_share_mcp_query_token(req, project_mode);
        let project_share_query_token_used = project_share_query_token.is_some();
        let token = project_share_query_token.or_else(|| bearer_token(req));

        // Explicit --open grants a non-admin open-group context.
        let token = match token {
            Some(t) => t,
            None => {
                if !config.is_auth_enabled() {
                    reject(
                        res,
                        ctrl,
                        StatusCode::UNAUTHORIZED,
                        "authentication is required",
                    );
                    return;
                }
                if allow_anonymous_enabled() {
                    // Explicit --open: anonymous callers get a non-admin open
                    // context. Surface restrictions and declared scopes still apply.
                    let ctx = open_anonymous_context();
                    if let Err((status, msg)) = enforce_request_surface(&ctx, req.uri().path()) {
                        reject(res, ctrl, status, msg);
                        return;
                    }
                    if let Err((scope, description)) =
                        scopes::enforce_route_scope(&ctx, req.method().as_str(), req.uri().path())
                    {
                        render_scope_forbidden(res, Some(&ctx), scope, description);
                        ctrl.skip_rest();
                        return;
                    }
                    depot.inject(ctx);
                    ctrl.call_next(req, depot, res).await;
                    return;
                }
                res.status_code(StatusCode::UNAUTHORIZED);
                mark_policy_refused(res);
                res.render(Json(serde_json::json!({"error": "Unauthorized"})));
                ctrl.skip_rest();
                return;
            }
        };

        // A project-scoped Server has exact protected credential verifiers in
        // ordinary auth state. Successful model credentials continue through the
        // same route-scope checks as every other ordinary Runtime principal.
        if let Some(project_auth) = project_auth.as_deref() {
            if let Some(ctx) = project_auth.authenticate_project_credential(&token) {
                if let Err((status, msg)) = enforce_request_surface(&ctx, req.uri().path()) {
                    reject(res, ctrl, status, msg);
                    return;
                }
                if let Err((scope, description)) =
                    scopes::enforce_route_scope(&ctx, req.method().as_str(), req.uri().path())
                {
                    render_scope_forbidden(res, Some(&ctx), scope, description);
                    ctrl.skip_rest();
                    return;
                }
                depot.inject(ctx);
                ctrl.call_next(req, depot, res).await;
                return;
            }
            if project_share_query_token_used {
                // Query auth is a share-only transport convenience for the exact
                // temporary project credential. It must never fall through to an
                // Agent Token, PAT, OAuth token, or shared key.
                reject(
                    res,
                    ctrl,
                    StatusCode::UNAUTHORIZED,
                    "invalid project share query credential",
                );
                return;
            }
            if let Some(ctx) = project_auth.authenticate_project_agent_token(&token) {
                if let Err((status, msg)) = enforce_request_surface(&ctx, req.uri().path()) {
                    reject(res, ctrl, status, msg);
                    return;
                }
                if let Err((scope, description)) =
                    scopes::enforce_route_scope(&ctx, req.method().as_str(), req.uri().path())
                {
                    render_scope_forbidden(res, Some(&ctx), scope, description);
                    ctrl.skip_rest();
                    return;
                }
                depot.inject(ctx);
                ctrl.call_next(req, depot, res).await;
                return;
            }
        }

        // Run the verifier (PatVerifier).
        match authenticate(config.clone(), db.as_ref(), &token).await {
            Ok(Some(ctx)) => {
                // Enforce token-kind surface restrictions (agent tokens,
                // account credentials) before the handler runs.
                if let Err((status, msg)) = enforce_request_surface(&ctx, req.uri().path()) {
                    reject(res, ctrl, status, msg);
                    return;
                }
                if let Err((scope, description)) =
                    scopes::enforce_route_scope(&ctx, req.method().as_str(), req.uri().path())
                {
                    render_scope_forbidden(res, Some(&ctx), scope, description);
                    ctrl.skip_rest();
                    return;
                }
                depot.inject(ctx);
                ctrl.call_next(req, depot, res).await;
            }
            Ok(None) => {
                // Token not recognized by any verifier. When direct
                // shared-key auth is effective for this deployment (local-only
                // default, or explicit remote opt-in) and the token does not
                // look like a zxcz-server managed credential (wc_*), treat it as
                // a lightweight shared key. Managed-prefix tokens that failed
                // verification are always rejected.
                let trimmed = token.trim();
                if config.is_auth_enabled()
                    && direct_shared_key_enabled(&config)
                    && !trimmed.is_empty()
                    && !is_managed_token_prefix(trimmed)
                {
                    let ctx = shared_key_context(trimmed);
                    if let Err((status, msg)) = enforce_request_surface(&ctx, req.uri().path()) {
                        reject(res, ctrl, status, msg);
                        return;
                    }
                    if let Err((scope, description)) =
                        scopes::enforce_route_scope(&ctx, req.method().as_str(), req.uri().path())
                    {
                        render_scope_forbidden(res, Some(&ctx), scope, description);
                        ctrl.skip_rest();
                        return;
                    }
                    depot.inject(ctx);
                    ctrl.call_next(req, depot, res).await;
                    return;
                }
                // Unknown or managed-prefix-invalid token: reject.
                res.status_code(StatusCode::UNAUTHORIZED);
                mark_policy_refused(res);
                res.render(Json(serde_json::json!({"error": "Unauthorized"})));
                ctrl.skip_rest();
            }
            Err(e) => {
                // Token recognized but invalid (disabled user, expired token,
                // etc.). Map to the appropriate HTTP status without leaking
                // internal details.
                let status = match e {
                    AuthError::InvalidToken => StatusCode::UNAUTHORIZED,
                };
                res.status_code(status);
                mark_policy_refused(res);
                res.render(Json(serde_json::json!({"error": "Unauthorized"})));
                ctrl.skip_rest();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

pub(crate) fn json_error(status: StatusCode, msg: impl Into<String>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": status.as_u16(),
        "error": msg.into(),
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpAuthority {
    host: String,
    port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpOrigin {
    scheme: String,
    authority: HttpAuthority,
}

fn parse_http_authority(value: &str) -> Option<HttpAuthority> {
    if value.is_empty() || value.trim() != value {
        return None;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let suffix = &rest[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        (host, port)
    } else {
        if value.matches(':').count() > 1 {
            return None;
        }
        match value.rsplit_once(':') {
            Some((host, port)) => {
                if host.is_empty() || port.is_empty() {
                    return None;
                }
                (host, Some(port.parse::<u16>().ok()?))
            }
            None => (value, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let host = if let Ok(address) = host.parse::<std::net::IpAddr>() {
        address.to_string()
    } else {
        match url::Host::parse(host).ok()? {
            url::Host::Domain(domain) => {
                let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                if domain.is_empty() {
                    return None;
                }
                domain
            }
            url::Host::Ipv4(address) => address.to_string(),
            url::Host::Ipv6(address) => address.to_string(),
        }
    };
    Some(HttpAuthority { host, port })
}

fn parse_http_origin(value: &str) -> Option<HttpOrigin> {
    let parsed = url::Url::parse(value).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    let authority = parse_http_authority(&match parsed.port() {
        Some(port) if host.contains(':') => format!("[{host}]:{port}"),
        Some(port) => format!("{host}:{port}"),
        None if host.contains(':') => format!("[{host}]"),
        None => host.to_string(),
    })?;
    Some(HttpOrigin {
        scheme: parsed.scheme().to_string(),
        authority,
    })
}

fn default_http_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn origin_effective_port(origin: &HttpOrigin) -> Option<u16> {
    origin
        .authority
        .port
        .or_else(|| default_http_port(&origin.scheme))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn is_unspecified_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_unspecified())
}

fn configured_public_origin() -> Option<HttpOrigin> {
    let value = std::env::var("ZXCZ_PUBLIC_URL").ok()?;
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    parse_http_origin(value)
}

fn authority_matches_configured_origin(authority: &HttpAuthority, origin: &HttpOrigin) -> bool {
    if authority.host != origin.authority.host {
        return false;
    }
    match origin.authority.port {
        Some(expected_port) => authority.port == Some(expected_port),
        None => authority
            .port
            .is_none_or(|port| default_http_port(&origin.scheme) == Some(port)),
    }
}

fn request_authority_allowed(
    authority: &HttpAuthority,
    config: &Config,
    public_origin: Option<&HttpOrigin>,
) -> bool {
    if is_loopback_host(&authority.host) {
        return true;
    }
    if public_origin.is_some_and(|origin| authority_matches_configured_origin(authority, origin)) {
        return true;
    }
    parse_http_authority(&config.addr).is_some_and(|bound| {
        !is_unspecified_host(&bound.host)
            && bound.host == authority.host
            && authority
                .port
                .is_none_or(|port| bound.port.is_some_and(|bound_port| bound_port == port))
    })
}

fn origin_matches_request_authority(origin: &HttpOrigin, authority: &HttpAuthority) -> bool {
    if origin.authority.host != authority.host {
        return false;
    }
    match authority.port {
        Some(port) => origin_effective_port(origin) == Some(port),
        None => origin.authority.port.is_none(),
    }
}

/// Split HTTP media-type parameters on unquoted `;` delimiters so quoted
/// parameter values containing `;` (e.g., `param="a;charset=bad"`) are never
/// mis-parsed as separate parameters.
/// Split a `Content-Type` header on `;` outside RFC 9110 quoted strings,
/// returning `None` if a quoted string or escape sequence is unclosed.
fn split_media_type_params(raw: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return None;
    }
    parts.push(&raw[start..]);
    Some(parts)
}

fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn unquote_rfc9110_param_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return None;
            } else {
                out.push(ch);
            }
        }
        if escaped {
            return None;
        }
        Some(out)
    } else if is_rfc9110_token(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Shared canonical RFC 9110 quote-aware `Content-Type` / `charset` validator
/// for both `GET /mcp` (`require_json = false`) and `POST /mcp`
/// (`require_json = true`). Does not rely on Salvo's `req.content_type()`
/// because `mime` rejects valid RFC 9110 quoted-pair escapes (`\"`).
fn validate_content_type_and_charset(
    req: &Request,
    require_json: bool,
) -> Result<(), (u16, &'static str, &'static str)> {
    let ct_count = req.headers().get_all("content-type").iter().count();
    if ct_count > 1 {
        return Err((
            400,
            "ambiguous_content_type",
            "Content-Type header must not be repeated",
        ));
    }
    let Some(raw_header) = req.headers().get("content-type") else {
        return if require_json {
            Err((
                415,
                "unsupported_media_type",
                "Content-Type must be application/json",
            ))
        } else {
            Ok(())
        };
    };
    let raw_ct = raw_header.to_str().map_err(|_| {
        (
            400,
            "invalid_content_type",
            "Content-Type header must contain ASCII text",
        )
    })?;
    let Some(parts) = split_media_type_params(raw_ct) else {
        return Err((
            415,
            "unsupported_media_type",
            "Content-Type must be a valid media type",
        ));
    };
    let essence = parts.first().copied().unwrap_or("").trim();
    let Some((media_type, media_subtype)) = essence.split_once('/') else {
        return Err((
            415,
            "unsupported_media_type",
            "Content-Type must be a valid media type",
        ));
    };
    if !is_rfc9110_token(media_type) || !is_rfc9110_token(media_subtype) {
        return Err((
            415,
            "unsupported_media_type",
            "Content-Type must be a valid media type",
        ));
    }
    if require_json
        && !(media_type.eq_ignore_ascii_case("application")
            && media_subtype.eq_ignore_ascii_case("json"))
    {
        return Err((
            415,
            "unsupported_media_type",
            "Content-Type must be application/json",
        ));
    }
    let mut charset_count = 0usize;
    for param in parts.into_iter().skip(1) {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((k, v)) = param.split_once('=') else {
            return Err((
                415,
                "unsupported_media_type",
                "Content-Type must be a valid media type",
            ));
        };
        let key = k.trim();
        if !is_rfc9110_token(key) {
            return Err((
                415,
                "unsupported_media_type",
                "Content-Type must be a valid media type",
            ));
        }
        let Some(val) = unquote_rfc9110_param_value(v) else {
            return Err((
                415,
                "unsupported_media_type",
                "Content-Type must be a valid media type",
            ));
        };
        if key.eq_ignore_ascii_case("charset") {
            charset_count += 1;
            if !val.eq_ignore_ascii_case("utf-8") {
                return Err((
                    415,
                    "unsupported_charset",
                    "Content-Type charset must be utf-8",
                ));
            }
        }
    }
    if charset_count > 1 {
        return Err((
            415,
            "ambiguous_charset",
            "Content-Type must not specify multiple charset parameters",
        ));
    }
    Ok(())
}

pub(crate) fn require_mcp_request_authority(
    req: &Request,
    config: &Config,
) -> Result<(), (u16, &'static str, &'static str)> {
    validate_content_type_and_charset(req, false)?;
    if req.headers().get_all("host").iter().count() > 1
        || req.headers().get_all("origin").iter().count() > 1
    {
        return Err((
            400,
            "invalid_request_authority",
            "ambiguous Host or Origin header",
        ));
    }
    let host = match req.headers().get("host") {
        Some(value) => value.to_str().ok(),
        None => req.uri().authority().map(|authority| authority.as_str()),
    }
    .and_then(parse_http_authority)
    .ok_or((400, "invalid_request_authority", "invalid Host header"))?;
    let public_origin = configured_public_origin();
    if !request_authority_allowed(&host, config, public_origin.as_ref()) {
        return Err((
            403,
            "untrusted_request_authority",
            "request Host is not an allowed zxcz-server authority",
        ));
    }

    let Some(raw_origin) = req.headers().get("origin") else {
        return Ok(());
    };
    let raw_origin = raw_origin
        .to_str()
        .map_err(|_| (400, "invalid_origin", "invalid Origin header"))?;
    let origin =
        parse_http_origin(raw_origin).ok_or((400, "invalid_origin", "invalid Origin header"))?;
    if !origin_matches_request_authority(&origin, &host) {
        return Err((
            403,
            "cross_origin_denied",
            "cross-origin requests are not allowed",
        ));
    }
    if public_origin
        .as_ref()
        .is_some_and(|public| authority_matches_configured_origin(&host, public))
        && public_origin.as_ref().is_some_and(|public| {
            origin.scheme != public.scheme
                || origin_effective_port(&origin) != origin_effective_port(public)
        })
    {
        return Err((
            403,
            "cross_origin_denied",
            "cross-origin requests are not allowed",
        ));
    }
    Ok(())
}

pub(crate) fn require_mcp_json_request(
    req: &Request,
    config: &Config,
) -> Result<(), (u16, &'static str, &'static str)> {
    if req.headers().contains_key("upgrade") {
        return Err((
            400,
            "upgrade_not_allowed",
            "Upgrade header is not allowed on MCP endpoints",
        ));
    }
    if req.headers().get_all("content-encoding").iter().any(|val| {
        val.to_str()
            .map(|s| !s.trim().eq_ignore_ascii_case("identity"))
            .unwrap_or(true)
    }) {
        return Err((
            415,
            "compressed_body_not_supported",
            "compressed request bodies are not supported",
        ));
    }
    require_mcp_request_authority(req, config)?;
    validate_content_type_and_charset(req, true)?;
    Ok(())
}

#[cfg(test)]
mod content_type_tests {
    use super::*;
    use salvo::http::HeaderValue;

    #[test]
    fn rfc9110_quoted_pair_content_type_is_accepted_and_invalid_charset_rejected() {
        let mut ok_req = Request::new();
        ok_req.headers_mut().insert(
            "content-type",
            HeaderValue::from_static(
                r#"application/json; note="a; \"quoted\" b"; charset="utf-8""#,
            ),
        );
        assert!(validate_content_type_and_charset(&ok_req, true).is_ok());

        let mut bad_charset_req = Request::new();
        bad_charset_req.headers_mut().insert(
            "content-type",
            HeaderValue::from_static(r#"application/json; charset="latin1""#),
        );
        assert_eq!(
            validate_content_type_and_charset(&bad_charset_req, true),
            Err((
                415,
                "unsupported_charset",
                "Content-Type charset must be utf-8"
            ))
        );

        let mut dup_charset_req = Request::new();
        dup_charset_req.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8; charset=utf-8"),
        );
        assert_eq!(
            validate_content_type_and_charset(&dup_charset_req, true),
            Err((
                415,
                "ambiguous_charset",
                "Content-Type must not specify multiple charset parameters"
            ))
        );
    }
}
