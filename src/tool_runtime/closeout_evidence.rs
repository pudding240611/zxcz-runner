//! One captured Session evidence view for closeout, handoff and passive results.
//! Validation owns its typed evidence; JSON is produced only for presentation.
use super::closeout_facts::{
    CloseoutFacts, HygieneFacts, JobFacts, Observation, ToolFailureFacts, ValidationFacts,
    ValidationStatus, WorkspaceFacts,
};
use super::session_context::{
    absent_workflow_session_result, session_project_mismatch_result, SessionProjectMismatch,
};
use super::{ToolResult, ToolRuntime};
use crate::auth::AuthContext;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use webcodex_core::validation_source::{ValidationFreshness, ValidationSourceState};
use webcodex_core::workflow_session_contract::is_validation_like_execution_purpose;
use webcodex_tool_contracts::{
    runtime_tool_session_evidence_policy, ToolFailureEvidence, ToolReviewEvidence,
};
use webcodex_workflow_session::{
    canonical_tool_call_finished_events, tool_failure_evidence_from_events,
    ContinuationValidationSnapshot, SessionEvent, SessionSummary, ToolFailureSummary,
    TOOL_EXPECTATION_RESULT_UNEXPECTED_FAILURE,
};

pub(crate) const CLOSEOUT_SESSION_EVENT_LIMIT: usize = 200;
const DEFAULT_PUBLIC_VALIDATION_EVENT_LIMIT: usize = 20;
const MAX_PUBLIC_VALIDATION_EVENT_LIMIT: usize = 100;
const PUBLIC_VALIDATION_SESSION_EVENT_LIMIT: usize = 200;

pub(crate) struct CurrentValidationEvidenceProjection {
    pub(crate) evidence: Value,
    pub(crate) current_validation: Value,
}

pub(crate) fn event_observes_validation_activity(event: &SessionEvent) -> bool {
    event.validation_output_summary.as_ref().is_some_and(|summary| {
        summary
            .get("purpose")
            .and_then(Value::as_str)
            .is_some_and(is_validation_like_execution_purpose)
            || summary.get("validation_passed").is_some()
            || summary.get("source_state").is_some()
    })
}

pub(crate) fn validation_summary_from_events(events: &[SessionEvent], limit: usize) -> Value {
    let mut matching: Vec<&SessionEvent> = canonical_tool_call_finished_events(events)
        .into_iter()
        .filter(|event| event_observes_validation_activity(event))
        .collect();
    let total = matching.len();
    let successes = matching
        .iter()
        .filter(|event| event.status.as_deref() == Some("succeeded"))
        .count();
    let failures = matching
        .iter()
        .filter(|event| event.status.as_deref() == Some("failed"))
        .count();
    let status = if total == 0 {
        "not_run"
    } else if failures == 0 {
        "passed"
    } else if successes == 0 {
        "failed"
    } else {
        "mixed"
    };
    let latest_status = matching
        .last()
        .and_then(|event| event.status.as_deref())
        .map(|s| match s {
            "succeeded" => "passed",
            "failed" => "failed",
            _ => "unknown",
        })
        .unwrap_or("unknown");
    let skip = matching.len().saturating_sub(limit);
    let recent: Vec<Value> = matching
        .drain(skip..)
        .map(|event| {
            json!({
                "event_id": event.event_id,
                "tool_name": event.tool_name,
                "success": event.status.as_deref() == Some("succeeded"),
                "failure_kind": event.failure_kind,
                "duration_ms": event.duration_ms,
                "timestamp": event.timestamp,
            })
        })
        .collect();
    json!({
        "available": total > 0,
        "status": status,
        "reason": if total == 0 { json!("no_validation_tool_invoked") } else { Value::Null },
        "latest_status": latest_status,
        "events_total": total,
        "successes": successes,
        "failures": failures,
        "expected_results": 0,
        "events": recent,
        "resolved_failures": { "count": 0, "items": [] },
        "unresolved_failures": { "count": failures, "items": [] },
        "evidence_gaps": { "count": 0, "items": [] },
        "historical_failures": { "count": failures, "resolved": false, "unresolved": failures > 0 },
        "current_evidence": {
            "status": status,
            "reason": if total == 0 { json!("no_validation_tool_invoked") } else { Value::Null },
            "latest_status": latest_status,
            "events_total": total,
            "successes": successes,
            "failures": failures,
            "expected_results": 0,
            "resolved_failure_count": 0,
            "unresolved_failure_count": failures,
            "evidence_gap_event_count": 0,
            "stale_failure_count": 0,
            "evidence_after_latest_content_change": false,
        },
        "cargo_test_zero_tests_run": false,
    })
}

#[cfg(test)]
pub(crate) fn validation_summary_for_session(summary: &SessionSummary) -> Value {
    validation_summary_from_events(&summary.events, 10)
}

#[cfg(test)]
pub(crate) fn current_validation_evidence_for_session(
    summary: &SessionSummary,
) -> CurrentValidationEvidenceProjection {
    ValidationReport::from_events(summary, &summary.events, 10).current_projection()
}

#[derive(Debug, Clone)]
pub(crate) struct ValidationReport {
    value: Value,
    facts: ValidationFacts,
    non_actionable_ids: HashSet<String>,
}

impl ValidationReport {
    pub(crate) fn from_events(
        _summary: &SessionSummary,
        events: &[SessionEvent],
        limit: usize,
    ) -> Self {
        let value = validation_summary_from_events(events, limit);
        let status = match value.get("status").and_then(Value::as_str) {
            Some("passed") => Some(ValidationStatus::Passed),
            Some("failed") => Some(ValidationStatus::Failed),
            Some("mixed") => Some(ValidationStatus::Mixed),
            Some("stale") => Some(ValidationStatus::Stale),
            Some("unproven") => Some(ValidationStatus::Unproven),
            Some("inconclusive") => Some(ValidationStatus::Inconclusive),
            Some("not_run") => Some(ValidationStatus::NotRun),
            _ => Some(ValidationStatus::Unknown),
        };
        let successes = value.get("successes").and_then(Value::as_u64).unwrap_or(0);
        let failures = value.get("failures").and_then(Value::as_u64).unwrap_or(0);
        Self {
            value,
            facts: ValidationFacts {
                status,
                current_evidence_status: status,
                successes,
                failures,
                resolved_failure_count: 0,
                unresolved_failure_count: failures,
                current_unresolved_failure_count: failures,
                evidence_gap_count: 0,
                historical_failures_resolved: false,
                historical_failures_unresolved: failures > 0,
                cargo_test_zero_tests: false,
                skipped: false,
            },
            non_actionable_ids: HashSet::new(),
        }
    }

    pub(crate) fn skipped() -> Self {
        let value = json!({
            "available": false,
            "status": "not_run",
            "reason": "validation_summary_skipped",
            "latest_status": "unknown",
            "events_total": 0,
            "successes": 0,
            "failures": 0,
            "expected_results": 0,
            "events": [],
            "resolved_failures": { "count": 0, "items": [] },
            "unresolved_failures": { "count": 0, "items": [] },
            "evidence_gaps": { "count": 0, "items": [] },
            "historical_failures": { "count": 0, "resolved": false, "unresolved": false },
            "current_evidence": {
                "status": "not_run",
                "reason": "validation_summary_skipped",
                "latest_status": "unknown",
                "events_total": 0,
                "successes": 0,
                "failures": 0,
                "expected_results": 0,
                "resolved_failure_count": 0,
                "unresolved_failure_count": 0,
                "evidence_gap_event_count": 0,
                "stale_failure_count": 0,
                "evidence_after_latest_content_change": false,
            },
            "cargo_test_zero_tests_run": false,
        });
        Self {
            value,
            facts: ValidationFacts {
                status: Some(ValidationStatus::NotRun),
                current_evidence_status: Some(ValidationStatus::NotRun),
                skipped: true,
                ..Default::default()
            },
            non_actionable_ids: HashSet::new(),
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        self.value.clone()
    }

    pub(crate) fn bounded_value(&self, limit: usize) -> Value {
        let mut bounded = self.value.clone();
        if let Some(events) = bounded.get_mut("events").and_then(Value::as_array_mut) {
            if events.len() > limit {
                let skip = events.len().saturating_sub(limit);
                events.drain(..skip);
            }
        }
        bounded
    }

    pub(crate) fn historical_value(&self) -> Value {
        self.value.clone()
    }

    pub(crate) fn current_projection(&self) -> CurrentValidationEvidenceProjection {
        CurrentValidationEvidenceProjection {
            evidence: self
                .value
                .get("current_evidence")
                .cloned()
                .unwrap_or_else(|| json!({})),
            current_validation: self.value.clone(),
        }
    }

    pub(crate) fn continuation_snapshot(&self, requested: bool) -> ContinuationValidationSnapshot {
        let current = self.value.get("current_evidence").unwrap_or(&Value::Null);
        let status = current
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("not_run")
            .to_string();
        let latest_status = current
            .get("latest_status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let count = |key: &str| {
            current
                .get(key)
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize
        };
        ContinuationValidationSnapshot {
            requested,
            status,
            latest_status,
            resolved_failure_count: count("resolved_failure_count"),
            unresolved_failure_count: count("unresolved_failure_count"),
            evidence_gap_event_count: count("evidence_gap_event_count"),
            events_total: count("events_total"),
            stale_failure_count: count("stale_failure_count"),
            latest_kind: None,
            latest_at: None,
            current_validation: self.value.clone(),
        }
    }

    pub(crate) fn facts(&self) -> ValidationFacts {
        self.facts.clone()
    }

    pub(crate) fn non_actionable_tool_failure_event_ids(&self) -> &HashSet<String> {
        &self.non_actionable_ids
    }
}

pub(crate) struct CloseoutSessionEvidence {
    pub(crate) summary: SessionSummary,
    pub(crate) validation: ValidationReport,
    pub(crate) failures: CloseoutToolFailures,
    pub(crate) review: ReviewEvidence,
    // Existing Session fence only; no new public generation or authority.
    pub(crate) revision: Option<(u64, u64)>,
    validation_requested: bool,
}

impl CloseoutSessionEvidence {
    pub(crate) fn new(
        summary: SessionSummary,
        validation: ValidationReport,
        revision: Option<(u64, u64)>,
    ) -> Self {
        let failures = CloseoutToolFailures::from_summary(&summary, &validation, 10);
        let review = ReviewEvidence::from_events(&summary.events);
        Self {
            summary,
            validation,
            failures,
            review,
            revision,
            validation_requested: true,
        }
    }

    pub(crate) fn validation_value(&self, limit: usize) -> Value {
        if self.validation_requested {
            self.validation.bounded_value(limit)
        } else {
            ValidationReport::skipped().to_value()
        }
    }

    pub(crate) fn facts(
        &self,
        workspace: Observation<WorkspaceFacts>,
        hygiene: Option<Observation<HygieneFacts>>,
        jobs: JobFacts,
    ) -> CloseoutFacts {
        CloseoutFacts {
            workspace,
            hygiene,
            jobs,
            validation: if self.validation_requested {
                self.validation.facts()
            } else {
                ValidationReport::skipped().facts()
            },
            failures: self.failures.facts(),
            review_evidence_total: self.review.total,
        }
    }
}

impl ToolRuntime {
    pub(crate) async fn validation_summary_tool(
        &self,
        project: String,
        session_id: String,
        limit: Option<usize>,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        let resolved = match self
            .authorize_session_target(&session_id, "read_validation_summary", Some(&project), auth)
            .await
        {
            Ok(Some(resolved)) => resolved,
            Ok(None) => match self.resolve_project_metadata_for_auth(&project, auth).await {
                Ok(resolved) => resolved,
                Err(error) => return error.into_tool_result(),
            },
            Err(result) => return result,
        };
        let Some(summary) = self
            .sessions
            .summary(&session_id, Some(PUBLIC_VALIDATION_SESSION_EVENT_LIMIT))
        else {
            return absent_workflow_session_result(&self.sessions, &session_id, auth);
        };
        if summary.project.as_deref() != Some(resolved.resolved_id.as_str()) {
            let mismatch = SessionProjectMismatch {
                session_project: summary.project.unwrap_or_else(|| "<unscoped>".to_string()),
                request_project: resolved.resolved_id,
            };
            return session_project_mismatch_result(
                &session_id,
                "read_validation_summary",
                &mismatch,
            );
        }
        let limit = limit
            .unwrap_or(DEFAULT_PUBLIC_VALIDATION_EVENT_LIMIT)
            .clamp(1, MAX_PUBLIC_VALIDATION_EVENT_LIMIT);
        let validation = self
            .validation_summary_for_session_with_jobs(&summary, limit, auth)
            .await;
        let validation_delta = super::continuation_feedback::validation_delta_value(&validation);
        ToolResult::ok(json!({
            "project": resolved.resolved_id,
            "session_id": session_id,
            "validation": validation,
            "validation_delta": validation_delta,
        }))
    }

    pub(crate) async fn validation_summary_for_session_with_jobs(
        &self,
        summary: &SessionSummary,
        limit: usize,
        auth: Option<&AuthContext>,
    ) -> Value {
        self.validation_report_for_session_with_jobs(summary, limit, auth)
            .await
            .to_value()
    }

    pub(crate) async fn validation_report_for_session_with_jobs(
        &self,
        summary: &SessionSummary,
        limit: usize,
        _auth: Option<&AuthContext>,
    ) -> ValidationReport {
        let refreshed = self
            .sessions
            .summary(
                &summary.session_id,
                Some(PUBLIC_VALIDATION_SESSION_EVENT_LIMIT),
            )
            .unwrap_or_else(|| summary.clone());
        let refreshed = self.refresh_validation_source_summary(&refreshed);
        ValidationReport::from_events(&refreshed, &refreshed.events, limit)
    }

    /// Refresh only the in-memory validation-source projection. This never
    /// materializes Jobs, appends Session events, or rewrites durable execution
    /// facts, so read-only presentation surfaces may safely use it too.
    pub(crate) fn refresh_validation_source_states(&self, events: &mut [SessionEvent]) {
        for event in events {
            let project = event
                .resolved_project
                .as_deref()
                .or(event.project.as_deref());
            if let (Some(project), Some(output)) =
                (project, event.validation_output_summary.as_mut())
            {
                let source = output
                    .get("source_state")
                    .cloned()
                    .and_then(|value| serde_json::from_value::<ValidationSourceState>(value).ok());
                if let Some(source) = source {
                    if source.freshness != ValidationFreshness::Stale {
                        output["source_state"] = json!(self
                            .validation_sources
                            .observe(project, source.start_fence.as_ref()));
                    }
                }
            }
        }
    }

    pub(crate) fn refresh_validation_source_summary(
        &self,
        summary: &SessionSummary,
    ) -> SessionSummary {
        let mut refreshed = summary.clone();
        self.refresh_validation_source_states(&mut refreshed.events);
        refreshed
    }

    pub(crate) async fn collect_closeout_session_evidence(
        &self,
        summary: &SessionSummary,
        validation_requested: bool,
        limit: usize,
        auth: Option<&AuthContext>,
    ) -> CloseoutSessionEvidence {
        let revision = self.sessions.handoff_revision(&summary.session_id);
        let summary = self
            .sessions
            .summary(&summary.session_id, Some(CLOSEOUT_SESSION_EVENT_LIMIT))
            .unwrap_or_else(|| summary.clone());
        self.observe_closeout_session_evidence(summary, revision, validation_requested, limit, auth)
            .await
    }

    pub(crate) async fn observe_closeout_session_evidence(
        &self,
        summary: SessionSummary,
        revision: Option<(u64, u64)>,
        validation_requested: bool,
        limit: usize,
        auth: Option<&AuthContext>,
    ) -> CloseoutSessionEvidence {
        // Job materialization may enrich the validation report and append
        // authoritative terminal evidence. It must not replace the task snapshot
        // already captured before workspace/Job reads. The original revision
        // detects concurrent corrections and requires an exact handoff reread.
        let validation = if validation_requested {
            Some(
                self.validation_report_for_session_with_jobs(&summary, limit, auth)
                    .await,
            )
        } else {
            None
        };
        let summary = self.refresh_validation_source_summary(&summary);
        let validation = validation
            .unwrap_or_else(|| ValidationReport::from_events(&summary, &summary.events, limit));
        let mut evidence = CloseoutSessionEvidence::new(summary, validation, revision);
        evidence.validation_requested = validation_requested;
        evidence
    }

    pub(crate) fn passive_closeout_session_evidence(
        &self,
        summary: &SessionSummary,
        limit: usize,
    ) -> CloseoutSessionEvidence {
        let summary = self.refresh_validation_source_summary(summary);
        let validation = ValidationReport::from_events(&summary, &summary.events, limit);
        // Startup may intentionally supply the pre-instruction attempt. Do not
        // associate that historical snapshot with a newly sampled live fence.
        CloseoutSessionEvidence::new(summary, validation, None)
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CloseoutToolFailures {
    #[serde(flatten)]
    summary: ToolFailureSummary,
    non_actionable_unexpected_count: u64,
    actionable_unexpected_count: u64,
    #[serde(skip)]
    pub(crate) actionable_unexpected_event_ids: HashSet<String>,
}

impl CloseoutToolFailures {
    fn from_summary(summary: &SessionSummary, validation: &ValidationReport, limit: usize) -> Self {
        let raw = tool_failure_evidence_from_events(&summary.events, limit);
        let unexpected_events = canonical_tool_call_finished_events(&summary.events)
            .into_iter()
            .filter(|event| unexpected_failure_event(event))
            .collect::<Vec<_>>();
        let non_actionable_event_ids = unexpected_events
            .iter()
            .copied()
            .filter(|event| {
                validation
                    .non_actionable_tool_failure_event_ids()
                    .contains(&event.event_id)
                    || unexpected_failure_is_proven_non_actionable(event)
            })
            .map(|event| event.event_id.clone())
            .collect::<HashSet<_>>();
        let non_actionable_unexpected_count =
            (non_actionable_event_ids.len() as u64).min(raw.unexpected_count as u64);
        let actionable_unexpected_event_ids = unexpected_events
            .into_iter()
            .filter(|event| !non_actionable_event_ids.contains(&event.event_id))
            .map(|event| event.event_id.clone())
            .collect();
        Self {
            actionable_unexpected_count: (raw.unexpected_count as u64)
                .saturating_sub(non_actionable_unexpected_count),
            non_actionable_unexpected_count,
            actionable_unexpected_event_ids,
            summary: raw,
        }
    }

    pub(crate) fn facts(&self) -> ToolFailureFacts {
        ToolFailureFacts {
            expected_count: self.summary.expected_count as u64,
            unexpected_count: self.summary.unexpected_count as u64,
            actionable_unexpected_count: self.actionable_unexpected_count,
            non_actionable_unexpected_count: self.non_actionable_unexpected_count,
            expectation_mismatch_count: self.summary.expectation_mismatch_count as u64,
            unexpected_success_count: self.summary.unexpected_success_count as u64,
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("closeout failures serialize")
    }

    pub(crate) fn with_display_events(&self, events: &[SessionEvent]) -> Value {
        let mut display = self.clone();
        let recent = tool_failure_evidence_from_events(events, 10);
        display.summary.recent_expected = recent.recent_expected;
        display.summary.recent_unexpected = recent.recent_unexpected;
        display.summary.recent_mismatches = recent.recent_mismatches;
        display.summary.recent_unexpected_successes = recent.recent_unexpected_successes;
        display.to_value()
    }
}

fn unexpected_failure_event(event: &SessionEvent) -> bool {
    event.kind == "tool_call_finished"
        && event.status.as_deref() == Some("failed")
        && event
            .failure_expectation_result
            .as_deref()
            .unwrap_or(TOOL_EXPECTATION_RESULT_UNEXPECTED_FAILURE)
            == TOOL_EXPECTATION_RESULT_UNEXPECTED_FAILURE
}

fn unexpected_failure_is_proven_non_actionable(event: &SessionEvent) -> bool {
    let effect = event.effect_evidence.as_ref();
    let execution_state = effect.and_then(|effect| effect.execution_state.as_deref());
    if event.failure_kind.as_deref() == Some("outcome_unknown")
        || event.error_kind.as_deref() == Some("outcome_unknown")
        || execution_state == Some("outcome_unknown")
    {
        return false;
    }
    // ExecutionPurpose is caller-declared evidence metadata, not effect-safety
    // proof. Once a generic shell/process command has started, a failed result
    // remains actionable regardless of whether its declared purpose was
    // diagnostic, validation, or anything else.
    if effect.and_then(|effect| effect.command_started) == Some(true)
        || matches!(
            execution_state,
            Some("started" | "completed" | "cancelled" | "timed_out")
        )
    {
        return false;
    }
    if effect.and_then(|effect| effect.command_started) == Some(false)
        || execution_state == Some("not_started")
    {
        return true;
    }
    let failure_evidence = runtime_tool_session_evidence_policy(&event.tool_name).failure;
    if effect.and_then(|effect| effect.state_changed) == Some(false)
        && ((!event.shell_like && !event.git_like)
            || failure_evidence == ToolFailureEvidence::ProvenNoStateChangeNonActionable)
    {
        return true;
    }
    event.read_like && !event.write_like && !event.shell_like && !event.git_like
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReviewEvidence {
    pub(crate) available: bool,
    pub(crate) source: &'static str,
    pub(crate) read_only_inspection_count: u64,
    pub(crate) search_count: u64,
    pub(crate) diff_review_count: u64,
    pub(crate) workspace_review_count: u64,
    pub(crate) hygiene_review_count: u64,
    pub(crate) total: u64,
    pub(crate) tools: Vec<String>,
}

impl ReviewEvidence {
    pub(crate) fn from_events(events: &[SessionEvent]) -> Self {
        let mut evidence = Self {
            available: true,
            source: "session_ledger",
            read_only_inspection_count: 0,
            search_count: 0,
            diff_review_count: 0,
            workspace_review_count: 0,
            hygiene_review_count: 0,
            total: 0,
            tools: Vec::new(),
        };
        for event in canonical_tool_call_finished_events(events) {
            if event.status.as_deref() != Some("succeeded") {
                continue;
            }
            match runtime_tool_session_evidence_policy(&event.tool_name).review {
                ToolReviewEvidence::None => continue,
                ToolReviewEvidence::ReadOnlyInspection => evidence.read_only_inspection_count += 1,
                ToolReviewEvidence::Search => evidence.search_count += 1,
                ToolReviewEvidence::DiffReview => evidence.diff_review_count += 1,
                ToolReviewEvidence::WorkspaceReview => {
                    evidence.workspace_review_count += 1;
                    if event.diff_review_like {
                        evidence.diff_review_count += 1;
                    }
                }
                ToolReviewEvidence::HygieneReview => {
                    evidence.workspace_review_count += 1;
                    evidence.hygiene_review_count += 1;
                }
            }
            evidence.total += 1;
            if !evidence.tools.contains(&event.tool_name) {
                evidence.tools.push(event.tool_name.clone());
            }
        }
        evidence
    }
    pub(crate) fn to_value(&self) -> Value {
        json!(self)
    }
}
