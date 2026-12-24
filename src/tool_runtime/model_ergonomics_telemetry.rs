//! Privacy-bounded telemetry projection for model-visible runtime tool calls.
//!
//! This module owns no persistence. The shared tool kernel measures invocation
//! latency and transports finalize the record from the exact model-facing
//! `ToolResult` projection before attaching it to the existing Action Audit row.

pub(crate) mod invocation;
pub(crate) mod job_convergence;
mod native_batch;
#[cfg(test)]
mod normalization_tests;
pub(crate) mod output_transfer;

use super::edit_tool_telemetry::{edit_tool_surface, EditToolSurface};
use super::tool_definition::model_visible_tool_definitions;
use super::{ToolResult, RECOVERY_KIND_VALUES};
use crate::json_measurement::serialized_json_len;
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;
use webcodex_tool_contracts::ToolInputNormalizationCode;

const MAX_STRUCTURED_KIND_BYTES: usize = 64;

#[derive(Debug)]
pub(crate) struct ModelErgonomicsTimer {
    tool_name: &'static str,
    tool_category: &'static str,
    started: Instant,
    pub(crate) invocation: invocation::InvocationFacts,
    pub(crate) instruction_read: Option<invocation::InstructionReadFacts>,
    bulk_exact_requested: bool,
    edit: Option<EditFacts>,
    canonical_execution_state: Option<String>,
    input_normalization_code: Option<ToolInputNormalizationCode>,
    native_batch: Option<native_batch::NativeBatchFacts>,
}

#[derive(Debug, Clone)]
pub(crate) struct ModelErgonomicsCompletion {
    tool_name: &'static str,
    tool_category: &'static str,
    duration_ms: u64,
    pub(crate) invocation: invocation::InvocationFacts,
    pub(crate) instruction_read: Option<invocation::InstructionReadFacts>,
    bulk_exact_requested: bool,
    edit: Option<EditFacts>,
    canonical_execution_state: Option<String>,
    input_normalization_code: Option<ToolInputNormalizationCode>,
    native_batch: Option<native_batch::NativeBatchFacts>,
    pub(crate) job_convergence: Option<job_convergence::JobConvergenceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ModelErgonomicsRecord {
    pub(crate) schema_version: u8,
    pub(crate) invocation: invocation::InvocationFacts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) instruction_read: Option<invocation::InstructionReadFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bootstrap: Option<invocation::BootstrapFacts>,
    pub(crate) tool_name: &'static str,
    pub(crate) tool_category: &'static str,
    pub(crate) success: bool,
    pub(crate) duration_ms: u64,
    pub(crate) serialized_result_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output_transfer: Option<output_transfer::OutputTransferFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) native_batch: Option<native_batch::NativeBatchFacts>,
    pub(crate) error_kind: Option<String>,
    pub(crate) failure_kind: Option<String>,
    pub(crate) recovery_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) input_normalization_code: Option<ToolInputNormalizationCode>,
    pub(crate) execution_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) edit_surface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) edit_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) edit_conflict_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bulk_exact_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bulk_exact_match_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) job_convergence: Option<job_convergence::JobConvergenceRecord>,
}

impl ModelErgonomicsRecord {
    pub(crate) fn outcome_class(&self) -> &'static str {
        if self.execution_state.as_deref() == Some("outcome_unknown")
            || self.error_kind.as_deref() == Some("dispatch_hard_timeout")
        {
            "unknown"
        } else if self.success {
            "success"
        } else {
            "failure"
        }
    }
}

impl ModelErgonomicsTimer {
    #[cfg(test)]
    pub(crate) fn start(tool_name: &str) -> Option<Self> {
        Self::start_with_arguments(tool_name, &Value::Null)
    }

    pub(crate) fn start_with_arguments(tool_name: &str, arguments: &Value) -> Option<Self> {
        let definition =
            model_visible_tool_definitions().find(|definition| definition.name == tool_name)?;
        let bulk_exact_requested = tool_name == "edit_project_files"
            && arguments
                .get("changes")
                .and_then(Value::as_array)
                .is_some_and(|changes| {
                    changes.iter().any(|change| {
                        change
                            .get("edits")
                            .and_then(Value::as_array)
                            .is_some_and(|edits| {
                                edits
                                    .iter()
                                    .any(|edit| edit.get("expected_match_count").is_some())
                            })
                    })
                });
        Some(Self {
            tool_name: definition.name,
            tool_category: definition.category,
            started: Instant::now(),
            invocation: invocation::InvocationFacts::from_arguments(arguments),
            instruction_read: invocation::InstructionReadFacts::from_arguments(
                tool_name, arguments,
            ),
            bulk_exact_requested,
            edit: None,
            canonical_execution_state: None,
            input_normalization_code: None,
            native_batch: None,
        })
    }

    /// Count the requested entries only after canonical admission. This never
    /// observes child invocations or infers how many entries completed.
    pub(crate) fn capture_admitted_call(&mut self, call: &super::ToolCall) {
        self.native_batch = (call.tool_name() == self.tool_name)
            .then(|| native_batch::from_admitted_call(call))
            .flatten();
    }

    /// Preserve bounded canonical facts before the late model projection.
    pub(crate) fn capture_canonical_result(&mut self, result: &ToolResult) {
        self.canonical_execution_state = execution_state(&result.output);
        self.input_normalization_code = input_normalization_code(result.success, &result.output);
        if self.tool_name == "edit_project_files" && result.success {
            self.edit = Some(edit_facts(self.tool_name, result.success, &result.output));
        }
    }

    pub(crate) fn finish(self) -> ModelErgonomicsCompletion {
        let elapsed = self.started.elapsed();
        ModelErgonomicsCompletion {
            tool_name: self.tool_name,
            tool_category: self.tool_category,
            duration_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
            invocation: self.invocation.clone(),
            instruction_read: self.instruction_read.clone(),
            bulk_exact_requested: self.bulk_exact_requested,
            edit: self.edit,
            canonical_execution_state: self.canonical_execution_state,
            input_normalization_code: self.input_normalization_code,
            native_batch: self.native_batch,
            job_convergence: None,
        }
    }

    #[cfg(test)]
    fn finish_after(self, elapsed: Duration) -> ModelErgonomicsCompletion {
        ModelErgonomicsCompletion {
            tool_name: self.tool_name,
            tool_category: self.tool_category,
            duration_ms: elapsed.as_millis().min(u64::MAX as u128) as u64,
            invocation: self.invocation.clone(),
            instruction_read: self.instruction_read.clone(),
            bulk_exact_requested: self.bulk_exact_requested,
            edit: self.edit,
            canonical_execution_state: self.canonical_execution_state,
            input_normalization_code: self.input_normalization_code,
            native_batch: self.native_batch,
            job_convergence: None,
        }
    }
}

impl ModelErgonomicsCompletion {
    /// Finalize telemetry from the exact `ToolResult` value rendered by the API
    /// transport. Serialization failure drops telemetry rather than affecting
    /// the tool outcome.
    pub(crate) fn record_for_tool_result(
        &self,
        result: &ToolResult,
    ) -> Option<ModelErgonomicsRecord> {
        let serialized_result_bytes = serialized_json_len(result).ok()?;
        Some(self.record_from_parts(
            result.success,
            &result.output,
            Some(serialized_result_bytes),
        ))
    }

    /// Finalize telemetry from MCP `structuredContent`, which is the final
    /// model-facing ToolResult projection after MCP-only image/resource framing.
    /// The MCP content blocks and JSON-RPC envelope are intentionally excluded.
    pub(crate) fn record_for_structured_content(
        &self,
        structured_content: &Value,
    ) -> Option<ModelErgonomicsRecord> {
        let success = structured_content.get("success")?.as_bool()?;
        let output = structured_content.get("output")?;
        let serialized_result_bytes = serialized_json_len(structured_content).ok()?;
        // The opt-in Host view moves command diagnostics, not their meaning.
        // Measure the actual returned envelope while classifying original faults.
        let output = if output.get("execution").is_some() {
            output.get("details").unwrap_or(output)
        } else {
            output
        };
        Some(self.record_from_parts(success, output, Some(serialized_result_bytes)))
    }

    /// Record an invocation after a model-visible tool identity exists but no
    /// ToolResult is available. The byte field is intentionally null rather than
    /// measuring a transport-specific error envelope.
    pub(crate) fn record_for_pre_result_failure(
        &self,
        error_kind: &'static str,
    ) -> ModelErgonomicsRecord {
        let mut record = self.record_from_parts(false, &Value::Null, None);
        record.error_kind = Some(error_kind.to_string());
        // The MCP outer hard timeout fires after dispatch and explicitly leaves
        // terminal tool state unknown. A structured/patch edit therefore cannot be
        // projected as a definite rejection merely because no ToolResult was
        // available to classify.
        if error_kind == "dispatch_hard_timeout"
            && record.edit_surface.as_deref() == Some("structured_or_patch")
        {
            record.edit_outcome = Some("uncertain".to_string());
        }
        record
    }

    fn record_from_parts(
        &self,
        success: bool,
        output: &Value,
        serialized_result_bytes: Option<usize>,
    ) -> ModelErgonomicsRecord {
        let (error_kind, failure_kind, recovery_kind) = if success {
            (None, None, None)
        } else {
            (
                structured_kind(output, "error_kind"),
                structured_kind(output, "failure_kind"),
                recovery_kind(output),
            )
        };
        let edit = self
            .edit
            .clone()
            .filter(|_| success)
            .unwrap_or_else(|| edit_facts(self.tool_name, success, output));
        let edit_uncertain = edit.outcome.as_deref() == Some("uncertain");
        ModelErgonomicsRecord {
            schema_version: 13,
            invocation: self.invocation.clone(),
            instruction_read: self.instruction_read.clone(),
            bootstrap: None,
            tool_name: self.tool_name,
            tool_category: self.tool_category,
            success,
            duration_ms: self.duration_ms,
            serialized_result_bytes: serialized_result_bytes
                .map(|bytes| bytes.min(u64::MAX as usize) as u64),
            output_transfer: success
                .then(|| output_transfer::from_model_result(self.tool_name, output))
                .flatten(),
            native_batch: self.native_batch,
            error_kind,
            failure_kind,
            recovery_kind,
            input_normalization_code: if success {
                self.input_normalization_code
                    .or_else(|| input_normalization_code(success, output))
            } else {
                None
            },
            execution_state: self
                .canonical_execution_state
                .clone()
                .or(edit.execution_state),
            edit_surface: edit.surface,
            edit_outcome: edit.outcome,
            edit_conflict_kind: edit.conflict_kind,
            bulk_exact_outcome: self.bulk_exact_requested.then(|| {
                if success {
                    if output.get("dry_run").and_then(Value::as_bool) == Some(true) {
                        "dry_run"
                    } else {
                        "success"
                    }
                } else if edit_uncertain {
                    "uncertain"
                } else {
                    "rejection"
                }
                .to_string()
            }),
            bulk_exact_match_total: if self.bulk_exact_requested {
                if success {
                    Some(
                        output
                            .get("files")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .flat_map(|file| {
                                file.get("edits")
                                    .and_then(Value::as_array)
                                    .into_iter()
                                    .flatten()
                            })
                            .filter_map(|edit| {
                                edit.get("expected_match_count")
                                    .and_then(Value::as_u64)
                                    .and_then(|_| edit.get("match_count").and_then(Value::as_u64))
                            })
                            .sum::<u64>()
                            .min(327_680),
                    )
                } else {
                    output
                        .get("actual_match_count")
                        .and_then(Value::as_u64)
                        .map(|count| count.min(327_680))
                }
            } else {
                None
            },
            job_convergence: self.job_convergence.clone().or_else(|| {
                (self.tool_name == "observe_jobs")
                    .then(job_convergence::JobConvergenceRecord::default)
            }),
        }
    }
}

// Read only the closed canonical code, never hints, arguments or parser text.
fn input_normalization_code(success: bool, output: &Value) -> Option<ToolInputNormalizationCode> {
    if !success {
        return None;
    }
    ToolInputNormalizationCode::from_wire(output.get("input_normalization")?.get("code")?.as_str()?)
}

#[derive(Debug, Clone)]
struct EditFacts {
    execution_state: Option<String>,
    surface: Option<String>,
    outcome: Option<String>,
    conflict_kind: Option<String>,
}

fn edit_facts(tool_name: &str, success: bool, output: &Value) -> EditFacts {
    let surface = edit_tool_surface(tool_name).map(|surface| surface.as_str().to_string());
    let mut facts = EditFacts {
        execution_state: execution_state(output),
        surface,
        outcome: None,
        conflict_kind: None,
    };
    match edit_tool_surface(tool_name) {
        Some(EditToolSurface::StructuredOrPatch)
            if matches!(tool_name, "edit_project_files" | "apply_patch") =>
        {
            facts.conflict_kind = edit_conflict_kind(output);
            facts.outcome = if success {
                match (
                    output.get("dry_run").and_then(Value::as_bool),
                    output.get("changed").and_then(Value::as_bool),
                    output.get("would_change").and_then(Value::as_bool),
                ) {
                    (Some(true), _, Some(true)) => Some("dry_run_would_change".to_string()),
                    (Some(true), _, Some(false)) => Some("dry_run_no_change".to_string()),
                    (Some(false), Some(true), _) => Some("applied".to_string()),
                    (Some(false), Some(false), _) => Some("no_change".to_string()),
                    _ => None,
                }
            } else if output.get("execution_state").and_then(Value::as_str)
                == Some("outcome_unknown")
                || output.get("error_kind").and_then(Value::as_str) == Some("outcome_unknown")
                || output.get("rollback_complete").and_then(Value::as_bool) == Some(false)
                || output.get("changed").and_then(Value::as_bool) == Some(true)
            {
                Some("uncertain".to_string())
            } else if facts.conflict_kind.is_some() {
                Some("conflict".to_string())
            } else {
                Some("rejected".to_string())
            };
        }
        Some(EditToolSurface::StructuredOrPatch) if tool_name == "apply_unified_diff" => {
            let error_kind = output.get("error_kind").and_then(Value::as_str);
            facts.outcome = match (
                output.get("applied").and_then(Value::as_bool),
                output.get("policy_blocked").and_then(Value::as_bool),
                output.get("can_apply").and_then(Value::as_bool),
                error_kind,
            ) {
                (Some(true), _, _, _) => Some("applied".to_string()),
                (_, Some(true), _, _) => Some("policy_blocked".to_string()),
                (_, _, Some(false), Some("not_applicable")) => Some("not_applicable".to_string()),
                (
                    _,
                    _,
                    _,
                    Some("unsupported_diff_format" | "invalid_unified_diff" | "diff_too_large"),
                ) => Some("malformed".to_string()),
                (_, _, _, Some("outcome_unknown")) => Some("uncertain".to_string()),
                (_, _, Some(true), Some("apply_failed" | "apply_not_started")) => {
                    Some("apply_failed".to_string())
                }
                _ if !success => Some("rejected".to_string()),
                _ => None,
            };
        }
        _ => {}
    }
    facts
}

fn edit_conflict_kind(output: &Value) -> Option<String> {
    let value = output.get("error_kind").and_then(Value::as_str)?;
    matches!(
        value,
        "multiple_matches"
            | "match_count_mismatch"
            | "match_not_found"
            | "occurrence_out_of_range"
            | "occurrence_outside_line_scope"
            | "overlapping_edits"
            | "stale_file_revision"
    )
    .then(|| value.to_string())
}

fn structured_kind(output: &Value, field: &str) -> Option<String> {
    let value = output.get(field)?.as_str()?.trim();
    if value.is_empty()
        || value.len() > MAX_STRUCTURED_KIND_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    Some(value.to_string())
}

fn recovery_kind(output: &Value) -> Option<String> {
    let value = output.get("recovery_kind")?.as_str()?;
    RECOVERY_KIND_VALUES
        .contains(&value)
        .then(|| value.to_string())
}

fn execution_state(output: &Value) -> Option<String> {
    let value = output.get("execution_state")?.as_str()?;
    matches!(
        value,
        "not_started"
            | "pending"
            | "running"
            | "started"
            | "outcome_unknown"
            | "completed"
            | "cancelled"
            | "timed_out"
    )
    .then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn completion(tool_name: &str, duration_ms: u64) -> ModelErgonomicsCompletion {
        ModelErgonomicsTimer::start(tool_name)
            .expect("model-visible tool")
            .finish_after(Duration::from_millis(duration_ms))
    }

    #[test]
    fn execution_control_telemetry_keeps_fault_classification_and_measures_actual_view() {
        let completion = completion("run_process", 1);
        let details = json!({"failure_kind":"command_exit_nonzero", "stdout_tail":"PRIVATE"});
        let ordinary = json!({"success":false,"output":details,"error":"failed"});
        let compact = json!({"success":false,"output":{
            "execution":{"state":"completed","outcome":"failed","exit_code":1},
            "details":details
        },"error":"failed"});
        let before = completion.record_for_structured_content(&ordinary).unwrap();
        let after = completion.record_for_structured_content(&compact).unwrap();
        assert_eq!(before.failure_kind, after.failure_kind);
        assert_eq!(after.failure_kind.as_deref(), Some("command_exit_nonzero"));
        assert_eq!(
            after.serialized_result_bytes,
            Some(serde_json::to_vec(&compact).unwrap().len() as u64)
        );
        assert!(!serde_json::to_string(&after).unwrap().contains("PRIVATE"));
    }

    #[test]
    fn bulk_exact_metrics_record_only_bounded_counts_and_outcomes() {
        let args = json!({"changes":[{"path":"private.rs","edits":[{"kind":"replace_exact","old_text":"SECRET_OLD","new_text":"SECRET_NEW","expected_match_count":2}]}]});
        let completion = ModelErgonomicsTimer::start_with_arguments("edit_project_files", &args)
            .unwrap()
            .finish();
        let dry = completion
            .record_for_tool_result(&ToolResult::ok(json!({
                "dry_run":true,"changed":false,"would_change":true,
                "files":[{"edits":[{"expected_match_count":2,"match_count":2}]}]
            })))
            .unwrap();
        assert_eq!(dry.bulk_exact_outcome.as_deref(), Some("dry_run"));
        assert_eq!(dry.bulk_exact_match_total, Some(2));
        let reject = completion.record_for_tool_result(&ToolResult::err_with_output(
            "count mismatch", json!({"error_kind":"match_count_mismatch","actual_match_count":1,"state_changed":false,"execution_state":"not_started"})
        )).unwrap();
        assert_eq!(reject.bulk_exact_outcome.as_deref(), Some("rejection"));
        assert_eq!(reject.bulk_exact_match_total, Some(1));
        assert_eq!(
            reject.edit_conflict_kind.as_deref(),
            Some("match_count_mismatch")
        );
        let serialized = serde_json::to_string(&reject).unwrap();
        assert!(!serialized.contains("SECRET_OLD"));
        assert!(!serialized.contains("private.rs"));
    }

    #[test]
    fn success_record_uses_exact_utf8_tool_result_bytes() {
        let result = ToolResult::ok(json!({"text": "中文", "count": 2}));
        let record = completion("read_tool_manifest", 7)
            .record_for_tool_result(&result)
            .unwrap();
        let expected = serde_json::to_vec(&result).unwrap().len() as u64;
        let chars = serde_json::to_string(&result).unwrap().chars().count() as u64;
        assert_eq!(record.serialized_result_bytes, Some(expected));
        assert!(
            expected > chars,
            "UTF-8 multibyte text must count bytes, not chars"
        );
        assert_eq!(record.duration_ms, 7);
        assert!(record.success);
        assert_eq!(record.tool_name, "read_tool_manifest");
        assert_eq!(record.tool_category, "runtime");
        assert_eq!(record.error_kind, None);
        assert_eq!(record.failure_kind, None);
        assert_eq!(record.recovery_kind, None);
    }

    #[test]
    fn failure_record_consumes_only_structured_recovery_fields() {
        let private = "PRIVATE error prose /tmp/secret.rs token=abc search needle";
        let result = ToolResult::err_with_output(
            private,
            json!({
                "error_kind": "stale_surface",
                "failure_kind": "not_started",
                "recovery_kind": "reobserve",
                "execution_state": "not_started",
                "command": private,
                "path": "/tmp/secret.rs",
                "query": "search needle",
                "message": private
            }),
        );
        let record = completion("run_process", 3)
            .record_for_tool_result(&result)
            .unwrap();
        assert!(!record.success);
        assert_eq!(record.error_kind.as_deref(), Some("stale_surface"));
        assert_eq!(record.failure_kind.as_deref(), Some("not_started"));
        assert_eq!(record.recovery_kind.as_deref(), Some("reobserve"));
        assert_eq!(record.execution_state.as_deref(), Some("not_started"));
        let telemetry = serde_json::to_string(&record).unwrap();
        for forbidden in [private, "/tmp/secret.rs", "search needle", "token=abc"] {
            assert!(
                !telemetry.contains(forbidden),
                "telemetry leaked {forbidden}: {telemetry}"
            );
        }
    }

    #[test]
    fn success_never_invents_failure_or_recovery_metadata() {
        let result = ToolResult::ok(json!({
            "error_kind": "stale_surface",
            "failure_kind": "outcome_unknown",
            "recovery_kind": "retry_same"
        }));
        let record = completion("read_tool_manifest", 0)
            .record_for_tool_result(&result)
            .unwrap();
        assert_eq!(record.error_kind, None);
        assert_eq!(record.failure_kind, None);
        assert_eq!(record.recovery_kind, None);
    }

    #[test]
    fn invalid_structured_kinds_are_not_promoted_to_telemetry() {
        let result = ToolResult::err_with_output(
            "private prose",
            json!({
                "error_kind": "PRIVATE arbitrary text / path",
                "failure_kind": "x".repeat(MAX_STRUCTURED_KIND_BYTES + 1),
                "recovery_kind": "blind_retry",
                "execution_state": "maybe"
            }),
        );
        let record = completion("read_tool_manifest", 0)
            .record_for_tool_result(&result)
            .unwrap();
        assert_eq!(record.error_kind, None);
        assert_eq!(record.failure_kind, None);
        assert_eq!(record.recovery_kind, None);
        assert_eq!(record.execution_state, None);
    }

    #[test]
    fn pre_result_failure_counts_invocation_without_fabricating_tool_result_bytes() {
        let record = completion("read_files", 2).record_for_pre_result_failure("invalid_arguments");
        assert!(!record.success);
        assert_eq!(record.error_kind.as_deref(), Some("invalid_arguments"));
        assert_eq!(record.serialized_result_bytes, None);
        assert_eq!(record.failure_kind, None);
        assert_eq!(record.recovery_kind, None);
        assert_eq!(record.execution_state, None);
    }

    #[test]
    fn structured_or_patch_edit_pre_result_hard_timeout_is_uncertain_not_rejected() {
        for tool in ["edit_project_files"] {
            let record = completion(tool, 0).record_for_pre_result_failure("dispatch_hard_timeout");
            assert!(!record.success);
            assert_eq!(record.error_kind.as_deref(), Some("dispatch_hard_timeout"));
            assert_eq!(record.outcome_class(), "unknown");
            assert_eq!(record.serialized_result_bytes, None);
            assert_eq!(record.edit_surface.as_deref(), Some("structured_or_patch"));
            assert_eq!(record.edit_outcome.as_deref(), Some("uncertain"));
            assert_eq!(record.edit_conflict_kind, None);
        }

        for error_kind in ["invalid_arguments", "insufficient_scope"] {
            let record =
                completion("edit_project_files", 0).record_for_pre_result_failure(error_kind);
            assert!(!record.success);
            assert_eq!(record.error_kind.as_deref(), Some(error_kind));
            assert_eq!(record.outcome_class(), "failure");
            assert_eq!(record.serialized_result_bytes, None);
            assert_eq!(record.edit_surface.as_deref(), Some("structured_or_patch"));
            assert_eq!(record.edit_outcome.as_deref(), Some("rejected"));
            assert_eq!(record.edit_conflict_kind, None);
        }
    }

    #[test]
    fn edit_outcomes_are_bounded_and_authoritative() {
        let text_cases = [
            (
                true,
                json!({"dry_run": false, "changed": true}),
                Some("applied"),
                None,
            ),
            (
                true,
                json!({"dry_run": true, "would_change": true}),
                Some("dry_run_would_change"),
                None,
            ),
            (
                true,
                json!({"dry_run": true, "would_change": false}),
                Some("dry_run_no_change"),
                None,
            ),
            (
                true,
                json!({"dry_run": false, "changed": false}),
                Some("no_change"),
                None,
            ),
            (
                false,
                json!({"error_kind": "multiple_matches"}),
                Some("conflict"),
                Some("multiple_matches"),
            ),
            (
                false,
                json!({"error_kind": "stale_file_revision"}),
                Some("conflict"),
                Some("stale_file_revision"),
            ),
            (
                false,
                json!({"rollback_complete": false, "changed": true, "error_kind": "multiple_matches"}),
                Some("uncertain"),
                Some("multiple_matches"),
            ),
        ];
        for (success, output, outcome, conflict_kind) in text_cases {
            let result = if success {
                ToolResult::ok(output)
            } else {
                ToolResult::err_with_output("private", output)
            };
            let record = completion("edit_project_files", 0)
                .record_for_tool_result(&result)
                .unwrap();
            assert_eq!(record.schema_version, 13);
            assert_eq!(record.edit_surface.as_deref(), Some("structured_or_patch"));
            assert_eq!(record.edit_outcome.as_deref(), outcome);
            assert_eq!(record.edit_conflict_kind.as_deref(), conflict_kind);
        }
    }

    #[test]
    fn edit_telemetry_omits_unknown_labels_and_private_content() {
        let private = "PRIVATE /tmp/secret.rs patch-token old_text new_text";
        let result = ToolResult::err_with_output(
            private,
            json!({
                "changed": false,
                "conflict_recovery": {"conflict_kind": private},
                "path": private,
                "patch": private,
                "error": private
            }),
        );
        let record = completion("edit_project_files", 0)
            .record_for_tool_result(&result)
            .unwrap();
        assert_eq!(record.edit_surface.as_deref(), Some("structured_or_patch"));
        assert_eq!(record.edit_outcome.as_deref(), Some("rejected"));
        assert_eq!(record.edit_conflict_kind, None);
        let serialized = serde_json::to_string(&record).unwrap();
        assert!(!serialized.contains(private));

        for tool in ["read_files", "read_tool_manifest"] {
            let record = completion(tool, 0)
                .record_for_tool_result(&ToolResult::ok(json!({"changed": true})))
                .unwrap();
            assert_eq!(record.edit_surface, None);
            assert_eq!(record.edit_outcome, None);
            assert_eq!(record.edit_conflict_kind, None);
        }
    }

    #[test]
    fn retired_internal_and_exact_specialist_tools_do_not_start_generic_model_usage_telemetry() {
        for tool in [
            "start_coding_task",
            "definitely_internal_helper",
            "apply_unified_diff",
        ] {
            assert!(ModelErgonomicsTimer::start(tool).is_none(), "{tool}");
        }
    }

    #[test]
    fn every_registered_model_visible_tool_has_generic_telemetry_identity() {
        let specs = super::super::registered_tool_specs();
        assert!(!specs.is_empty());
        for spec in specs {
            let timer = ModelErgonomicsTimer::start(&spec.name)
                .unwrap_or_else(|| panic!("{} bypasses generic telemetry identity", spec.name));
            assert_ne!(
                timer.tool_category, "other",
                "{} has no bounded category",
                spec.name
            );
        }
    }
}
