use crate::action_audit_sessions::{
    record_action_event, request_action_session_id, ActionAuditEventInput,
};
use crate::auth::AuthContext;
use crate::get_db;
use salvo::prelude::*;
use serde_json::{json, Value};
use std::time::Instant;

pub(crate) fn validate_uuidv7(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = uuid::Uuid::parse_str(trimmed).ok()?;
    if parsed.get_version_num() == 7 && parsed.get_variant() == uuid::Variant::RFC4122 {
        Some(parsed.hyphenated().to_string())
    } else {
        None
    }
}

fn extract_singleton_uuidv7_header(req: &Request, name: &str) -> Option<String> {
    let mut values = req.headers().get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().and_then(validate_uuidv7)
}

pub struct ActionAudit {
    db: Option<std::sync::Arc<crate::Database>>,
    explicit_session_id: Option<String>,
    action_id: Option<String>,
    parent_action_id: Option<String>,
    principal_kind: Option<String>,
    principal_user_id: Option<String>,
    oauth_client_id: Option<String>,
    endpoint: &'static str,
    action_name: &'static str,
    started_at: i64,
    started_at_ms: i64,
    started_instant: Instant,
    client_window_key: Option<String>,
    client_window_source: Option<String>,
    server_trace_id: Option<String>,
    principal_correlation_kind: Option<String>,
    principal_correlation_id: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ActionAuditRecordTiming {
    ended_at: i64,
    ended_at_ms: i64,
    duration_ms: i64,
}

impl ActionAudit {
    pub fn start(
        req: &Request,
        depot: &Depot,
        endpoint: &'static str,
        action_name: &'static str,
    ) -> Self {
        let auth = depot.obtain::<AuthContext>().ok();
        let (principal_kind, principal_user_id, oauth_client_id) =
            action_principal_attribution(auth);
        let (principal_correlation_kind, principal_correlation_id) =
            crate::tool_runtime::runtime_observation_principal(auth)
                .map(|(kind, id)| (Some(kind), Some(id)))
                .unwrap_or((None, None));
        let now = chrono::Utc::now();
        Self {
            db: get_db(depot),
            explicit_session_id: request_action_session_id(req),
            action_id: extract_singleton_uuidv7_header(req, "x-zxcz-action-id"),
            parent_action_id: extract_singleton_uuidv7_header(req, "x-zxcz-parent-action-id"),
            principal_kind,
            principal_user_id,
            oauth_client_id,
            endpoint,
            action_name,
            started_at: now.timestamp(),
            started_at_ms: now.timestamp_millis(),
            started_instant: Instant::now(),
            client_window_key: None,
            client_window_source: None,
            server_trace_id: None,
            principal_correlation_kind,
            principal_correlation_id,
        }
    }

    /// Attach only the canonical adapter-resolved Window identity and safe trace
    /// correlation. Raw host `_meta["openai/session"]` never reaches this type.
    pub fn with_window(
        mut self,
        window: Option<&crate::client_window::ClientWindow>,
        server_trace_id: Option<&str>,
    ) -> Self {
        if let Some(window) = window {
            self.client_window_key = Some(window.key().to_string());
            self.client_window_source = Some(window.source().to_string());
        }
        self.server_trace_id = server_trace_id.map(str::to_string);
        self
    }

    pub fn record(&self, event: ActionAuditRecord) {
        self.record_inner(event, self.capture_record_timing(), None);
    }

    pub(crate) fn capture_record_timing(&self) -> ActionAuditRecordTiming {
        let ended = chrono::Utc::now();
        ActionAuditRecordTiming {
            ended_at: ended.timestamp(),
            ended_at_ms: ended.timestamp_millis(),
            duration_ms: self
                .started_instant
                .elapsed()
                .as_millis()
                .min(i64::MAX as u128) as i64,
        }
    }

    pub(crate) fn record_with_completion(
        &self,
        event: ActionAuditRecord,
        audit_timing: ActionAuditRecordTiming,
        timing: crate::tool_request_trace::RequestCompletionTiming,
        transition: Option<&'static str>,
        streaming: bool,
        continuity_eligible: bool,
    ) -> bool {
        self.record_inner(
            event,
            audit_timing,
            Some((timing, transition, streaming, continuity_eligible)),
        )
    }

    fn record_inner(
        &self,
        event: ActionAuditRecord,
        audit_timing: ActionAuditRecordTiming,
        completion: Option<(
            crate::tool_request_trace::RequestCompletionTiming,
            Option<&'static str>,
            bool,
            bool,
        )>,
    ) -> bool {
        let started = Instant::now();
        let Some(db) = self.db.as_ref() else {
            crate::tool_request_trace::record_phase_latency_for(
                self.server_trace_id.as_deref(),
                "audit_finalize",
                started,
                "unavailable",
            );
            return false;
        };
        let mut ids = event.ids;
        if self.action_id.is_some() || self.parent_action_id.is_some() {
            if !ids.is_object() {
                ids = json!({});
            }
            if let Some(map) = ids.as_object_mut() {
                if let Some(ref action_id) = self.action_id {
                    map.insert("action_id".to_string(), json!(action_id));
                }
                if let Some(ref parent_action_id) = self.parent_action_id {
                    map.insert("parent_action_id".to_string(), json!(parent_action_id));
                }
            }
        }
        let recorded = zxcz_store::with_connection_trace(
            self.server_trace_id.as_deref(),
            crate::tool_request_trace::record_slow_store_connection,
            || {
                record_action_event(
                    db,
                    ActionAuditEventInput {
                        explicit_session_id: self.explicit_session_id.clone(),
                        session_title: None,
                        endpoint: self.endpoint.to_string(),
                        action_name: self.action_name.to_string(),
                        operation: event.operation,
                        project: event.project,
                        principal_kind: self.principal_kind.clone(),
                        principal_user_id: self.principal_user_id.clone(),
                        oauth_client_id: self.oauth_client_id.clone(),
                        status: event.status,
                        http_status: Some(event.http_status.as_u16() as i64),
                        started_at: self.started_at,
                        ended_at: audit_timing.ended_at,
                        duration_ms: audit_timing.duration_ms,
                        error_summary: event.error_summary,
                        warning_summary: event.warning_summary,
                        changed_files: event.changed_files,
                        ids,
                        summary: event.summary,
                        request_bytes: None,
                        response_bytes: None,
                        client_window_key: self.client_window_key.clone(),
                        client_window_source: self.client_window_source.clone(),
                        server_trace_id: self.server_trace_id.clone(),
                        principal_correlation_kind: self.principal_correlation_kind.clone(),
                        principal_correlation_id: self.principal_correlation_id.clone(),
                        window_started_at_ms: self
                            .client_window_key
                            .as_ref()
                            .map(|_| self.started_at_ms),
                        window_ended_at_ms: self
                            .client_window_key
                            .as_ref()
                            .map(|_| audit_timing.ended_at_ms),
                        request_observed_at_ms: completion
                            .as_ref()
                            .map(|(timing, _, _, _)| timing.request_observed_at_ms),
                        response_handed_at_ms: completion
                            .as_ref()
                            .map(|(timing, _, _, _)| timing.response_handed_at_ms),
                        window_transition_kind: completion
                            .as_ref()
                            .and_then(|(_, transition, _, _)| transition.map(str::to_string)),
                        response_streaming: completion
                            .as_ref()
                            .map(|(_, _, streaming, _)| *streaming),
                        window_continuity_eligible: completion
                            .as_ref()
                            .map(|(_, _, _, eligible)| *eligible && event.window_meaningful),
                        window_meaningful: event.window_meaningful,
                        recorder_gap_session_id: event.recorder_gap_session_id,
                    },
                )
            },
        );
        crate::tool_request_trace::record_phase_latency_for(
            self.server_trace_id.as_deref(),
            "audit_finalize",
            started,
            if recorded { "completed" } else { "failed" },
        );
        recorded
    }
}

fn action_principal_attribution(
    auth: Option<&AuthContext>,
) -> (Option<String>, Option<String>, Option<String>) {
    let Some(auth) = auth else {
        return (None, None, None);
    };
    (
        Some(auth.principal_kind().to_string()),
        auth.user_id.clone(),
        None,
    )
}

pub struct ActionAuditRecord {
    pub operation: Option<String>,
    pub project: Option<String>,
    pub status: String,
    pub http_status: StatusCode,
    pub error_summary: Option<String>,
    pub warning_summary: Option<String>,
    pub changed_files: Vec<String>,
    pub ids: Value,
    pub summary: Value,
    pub window_meaningful: bool,
    pub recorder_gap_session_id: Option<String>,
}

impl ActionAuditRecord {
    pub fn new(operation: impl Into<String>, success: bool, http_status: StatusCode) -> Self {
        Self {
            operation: Some(operation.into()),
            project: None,
            status: action_status(success, http_status),
            http_status,
            error_summary: None,
            warning_summary: None,
            changed_files: Vec::new(),
            ids: json!({}),
            summary: json!({}),
            window_meaningful: false,
            recorder_gap_session_id: None,
        }
    }

    pub fn meaningful(mut self, meaningful: bool) -> Self {
        self.window_meaningful = meaningful;
        self
    }

    pub fn error(mut self, error: Option<String>) -> Self {
        self.error_summary = error;
        self
    }

    pub fn ids(mut self, ids: Value) -> Self {
        self.ids = ids;
        self
    }

    pub fn summary(mut self, summary: Value) -> Self {
        self.summary = summary;
        self
    }
}

pub fn action_status(success: bool, http_status: StatusCode) -> String {
    if success {
        return "success".to_string();
    }
    if http_status == StatusCode::REQUEST_TIMEOUT {
        "timeout".to_string()
    } else {
        "failed".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthContext, AuthKind};

    #[test]
    fn audit_record_timing_preserves_subsecond_monotonic_precision() {
        let now = chrono::Utc::now();
        let audit = ActionAudit {
            db: None,
            explicit_session_id: None,
            action_id: None,
            parent_action_id: None,
            principal_kind: None,
            principal_user_id: None,
            oauth_client_id: None,
            endpoint: "/mcp",
            action_name: "toolsCall",
            started_at: now.timestamp(),
            started_at_ms: now.timestamp_millis(),
            started_instant: Instant::now(),
            client_window_key: None,
            client_window_source: None,
            server_trace_id: None,
            principal_correlation_kind: None,
            principal_correlation_id: None,
        };
        std::thread::sleep(std::time::Duration::from_millis(12));
        let timing = audit.capture_record_timing();
        assert!(
            timing.duration_ms > 0,
            "sub-second audit work must not quantize to zero"
        );
        assert!(
            timing.duration_ms < 1_000,
            "test audit unexpectedly exceeded one second"
        );
    }

    #[test]
    fn agent_allowed_client_id_is_not_oauth_client_attribution() {
        let mut auth = AuthContext::new(AuthKind::AgentToken);
        auth.user_id = Some("user-1".to_string());
        auth.allowed_client_id = Some("runner-1".to_string());

        let (principal_kind, principal_user_id, oauth_client_id) =
            action_principal_attribution(Some(&auth));

        assert_eq!(principal_kind.as_deref(), Some("agent_token"));
        assert_eq!(principal_user_id.as_deref(), Some("user-1"));
        assert_eq!(oauth_client_id, None);
    }

    #[test]
    fn validate_uuidv7_accepts_only_rfc4122_v7() {
        let v7 = "0195a3f2-7c40-7000-8000-000000000001";
        let v4 = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(validate_uuidv7(v7).as_deref(), Some(v7));
        assert_eq!(validate_uuidv7(v4), None);
        assert_eq!(validate_uuidv7("not-a-uuid"), None);
    }

    #[test]
    fn action_audit_persists_uuidv7_action_and_parent_ids_in_sqlite() {
        let tmp = tempfile::tempdir().unwrap();
        let db = std::sync::Arc::new(crate::Database::open(&tmp.path().join("audit.db")).unwrap());
        let mut req = salvo::http::Request::new();
        let action_id = "0195a3f2-7c40-7000-8000-000000000001";
        let parent_id = "0195a3f2-7c40-7000-8000-000000000002";
        req.headers_mut()
            .insert("x-zxcz-action-id", action_id.parse().unwrap());
        req.headers_mut()
            .insert("x-zxcz-parent-action-id", parent_id.parse().unwrap());
        let mut depot = Depot::new();
        depot.inject(db.clone());
        let audit = ActionAudit::start(&req, &depot, "/mcp", "toolsCall");
        audit.record(ActionAuditRecord::new("read_files", true, StatusCode::OK));

        let sessions = db.list_action_sessions(None, 10).unwrap();
        let rows = db.list_action_events(&sessions[0].session_id, 10).unwrap();
        assert_eq!(rows.len(), 1);
        let ids: Value = serde_json::from_str(&rows[0].ids_json).unwrap();
        assert_eq!(ids["action_id"], action_id);
        assert_eq!(ids["parent_action_id"], parent_id);
    }
}

#[cfg(test)]
#[path = "action_audit_tests/finalization.rs"]
mod finalization_tests;
