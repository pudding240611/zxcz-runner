//! Typed file-operation routing after Runner policy and target validation.
use super::artifacts::handle_artifact_file_operation_with_store;
use super::config::RunnerPolicy;
use super::files::{handle_basic_file_request, resolve_requested_path};
use super::output::CommandResult;
use super::patches::{
    handle_apply_patch_file_request, handle_apply_text_edits_file_request,
    handle_write_project_file_request, validate_structured_edit_runner_path,
};
#[cfg(test)]
use super::{
    is_artifact_request_kind, is_basic_file_request_kind, is_structured_edit_request_kind,
};
use std::path::Path;
use std::time::Instant;
use webcodex_core::runner_operation::RunnerFileOperation;
#[cfg(test)]
use webcodex_core::{runner_operation::RunnerOperation, runner_protocol::RunnerRequest};

#[cfg(test)]
pub(crate) fn is_file_request_kind(kind: &str) -> bool {
    is_basic_file_request_kind(kind)
        || is_structured_edit_request_kind(kind)
        || is_artifact_request_kind(kind)
}

#[cfg(test)]
pub(crate) fn handle_file_operation(
    policy: &RunnerPolicy,
    operation: &RunnerFileOperation,
) -> CommandResult {
    handle_file_operation_with_artifact_store(policy, operation, None)
}

pub(crate) fn handle_file_operation_with_artifact_store(
    policy: &RunnerPolicy,
    operation: &RunnerFileOperation,
    artifact_store_root: Option<&Path>,
) -> CommandResult {
    let request = operation.payload();
    let path = request.path.as_str();
    let start = Instant::now();
    // Transactional batches resolve and validate every member before writing.
    // Let that boundary issue the authoritative no-effect rejection receipt.
    if matches!(operation, RunnerFileOperation::ApplyTextEdits(_)) {
        return handle_apply_text_edits_file_request(policy, request, start);
    }
    if matches!(operation, RunnerFileOperation::Read(_)) {
        if path.trim().is_empty() {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some("path cannot be empty".to_string()),
            };
        }
        let target = Path::new(request.cwd.as_deref().unwrap_or("")).join(path);
        let (file, canonical_target) =
            match super::files::open_file_read_target_in_project(request, &target) {
                Ok(opened) => opened,
                Err(reason) => {
                    return CommandResult {
                        exit_code: None,
                        stdout: None,
                        stderr: None,
                        duration_ms: Some(start.elapsed().as_millis() as u64),
                        error: Some(format!("read_file failed: {}", reason.as_str())),
                    };
                }
            };
        if let Err(e) = super::shell::cwd_allowed(policy, &canonical_target) {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: Some(e),
            };
        }
        return super::files::handle_opened_file_read_request(policy, request, file, start);
    }
    if matches!(
        operation,
        RunnerFileOperation::WriteProjectFile(_)
            | RunnerFileOperation::ApplyTextEdits(_)
            | RunnerFileOperation::ApplyPatch(_)
    ) {
        if let Err(e) = validate_structured_edit_runner_path(path) {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some(e),
            };
        }
    }
    let resolved = match resolve_requested_path(policy, request.cwd.as_deref(), path) {
        Ok(path) => path,
        Err(e) => {
            return CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(0),
                error: Some(e),
            }
        }
    };
    match operation {
        RunnerFileOperation::WriteProjectFile(_) => {
            handle_write_project_file_request(request, &resolved, start)
        }
        RunnerFileOperation::ApplyTextEdits(_) => {
            handle_apply_text_edits_file_request(policy, request, start)
        }
        RunnerFileOperation::ApplyPatch(_) => {
            handle_apply_patch_file_request(policy, request, start)
        }
        RunnerFileOperation::SaveProjectArtifact(_)
        | RunnerFileOperation::ReadProjectArtifactMetadata(_)
        | RunnerFileOperation::ReadProjectArtifact(_)
        | RunnerFileOperation::ReadProjectArtifactExportChunk(_)
        | RunnerFileOperation::ArtifactUploadBegin(_)
        | RunnerFileOperation::ArtifactUploadChunk(_)
        | RunnerFileOperation::ArtifactUploadFinish(_)
        | RunnerFileOperation::ArtifactUploadAbort(_) => handle_artifact_file_operation_with_store(
            operation,
            &resolved,
            start,
            artifact_store_root,
        ),
        RunnerFileOperation::CheckpointCreate(_) | RunnerFileOperation::CheckpointRestore(_) => {
            CommandResult {
                exit_code: None,
                stdout: None,
                stderr: None,
                duration_ms: Some(start.elapsed().as_millis() as u64),
                error: Some("operation_removed_in_zxcz_runner".to_string()),
            }
        }
        RunnerFileOperation::Read(_)
        | RunnerFileOperation::Write(_)
        | RunnerFileOperation::List(_)
        | RunnerFileOperation::ListPage(_)
        | RunnerFileOperation::ProjectOverview(_)
        | RunnerFileOperation::DeleteProjectFiles(_) => {
            handle_basic_file_request(policy, operation, &resolved, start)
        }
    }
}

#[cfg(test)]
pub(crate) fn handle_file_request(policy: &RunnerPolicy, request: &RunnerRequest) -> CommandResult {
    match request.decode_operation() {
        Ok(RunnerOperation::File(operation)) => handle_file_operation(policy, &operation),
        _ => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(0),
            error: Some("invalid file request".to_string()),
        },
    }
}
