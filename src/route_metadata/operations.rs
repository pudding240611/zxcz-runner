use super::RouteAuth::AuthMiddleware;
use super::{
    route, AuditClass::*, RouteAuth, RouteId::*, RouteMethod::*, RouteSpec, RouteSurface::*,
};
use webcodex_core::authority::{OAuthRouteScopePolicy::*, SCOPE_ADMIN};

pub(super) const PUBLIC_WEB_ROUTES: &[RouteSpec] = &[route(
    Healthz,
    Get,
    "/healthz",
    Public,
    PublicWeb,
    Other,
    RouteAuth::Public,
)];

pub(super) const AUDIT_ROUTES: &[RouteSpec] = &[route(
    Metrics,
    Get,
    "/metrics",
    Require(SCOPE_ADMIN),
    Audit,
    Other,
    AuthMiddleware,
)];
