//! Canonical execution bindings and prestart-denial projections.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CanonicalProjectOutput {
    Canonical,
    Requested,
}

/// Select inner adapters that perform Project lookups using the already-resolved
/// canonical project id from outer governance.
pub(super) fn canonical_execution_project_binding(
    call: &mut ToolCall,
) -> Option<(&mut String, CanonicalProjectOutput)> {
    match call {
        ToolCall::ReviewChanges { project, .. }
        | ToolCall::ShowChanges { project, .. }
        | ToolCall::WorkspaceHygieneCheck { project, .. } => {
            Some((project, CanonicalProjectOutput::Requested))
        }
        ToolCall::ApplyPatch { project, .. }
        | ToolCall::DeleteProjectFiles { project, .. }
        | ToolCall::GitRestorePaths { project, .. }
        | ToolCall::DiscardUntracked { project, .. }
        | ToolCall::GitStatus { project, .. }
        | ToolCall::GitLog { project, .. }
        | ToolCall::ReadGitBlob { project, .. }
        | ToolCall::ReadGitRefs { project, .. }
        | ToolCall::ListProjectFiles { project, .. }
        | ToolCall::ProjectOverview { project, .. }
        | ToolCall::WriteProjectFile { project, .. }
        | ToolCall::ApplyTextEdits { project, .. } => {
            Some((project, CanonicalProjectOutput::Canonical))
        }
        _ => None,
    }
}

/// Add the lifecycle tuple to a definite pre-execution structured
/// execution denial without changing generic denial helpers used by unrelated
/// tools.
pub(in crate::tool_runtime) fn decorate_structured_execution_prestart_denial(
    tool_name: &str,
    result: &mut ToolResult,
    fallback_failure_kind: &'static str,
) {
    let structured_execution = matches!(tool_name, "run_process" | "run_shell");
    let structured_mutation = tool_name == "edit_project_files";
    if !structured_execution && !structured_mutation {
        return;
    }
    let mut output = match std::mem::take(&mut result.output) {
        Value::Object(output) => output,
        other => {
            let mut output = serde_json::Map::new();
            output.insert("value".to_string(), other);
            output
        }
    };
    let failure_kind = output
        .get("failure_kind")
        .and_then(Value::as_str)
        .or_else(|| output.get("error_kind").and_then(Value::as_str))
        .or_else(|| output.get("code").and_then(Value::as_str))
        .unwrap_or(fallback_failure_kind)
        .to_string();
    output.insert(
        "execution_state".to_string(),
        Value::String("not_started".to_string()),
    );
    output.insert("failure_kind".to_string(), Value::String(failure_kind));
    output.insert("tool_failure".to_string(), Value::Bool(true));
    if structured_mutation {
        output.insert("state_changed".to_string(), Value::Bool(false));
    } else {
        output.insert("command_started".to_string(), Value::Bool(false));
        output.insert("command_completed".to_string(), Value::Bool(false));
        output.insert("command_ok".to_string(), Value::Bool(false));
        output.insert("exit_code".to_string(), Value::Null);
    }
    result.output = Value::Object(output);
}
