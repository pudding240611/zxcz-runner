//! Typed file-operation routing after Runner policy and target validation.
use super::artifacts::handle_artifact_file_operation_with_store;
use super::config::RunnerPolicy;
use super::file_write_lock::{
    global_file_write_locks, FileWriteLockError, ProjectFileWriteLockTable,
};
use super::files::{handle_basic_file_request, resolve_requested_path};
use super::output::{line_edit_stdout, CommandResult};
use super::patches::{
    handle_apply_patch_file_request, handle_apply_text_edits_file_request,
    handle_write_project_file_request,
};
#[cfg(test)]
use super::{
    is_artifact_request_kind, is_basic_file_request_kind, is_structured_edit_request_kind,
};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zxcz_core::runner_operation::RunnerFileOperation;
#[cfg(test)]
use zxcz_core::{runner_operation::RunnerOperation, runner_protocol::RunnerRequest};

fn payload_is_dry_run(content: Option<&str>) -> bool {
    content
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
        .and_then(|value| value.get("dry_run").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

fn is_mutating_file_operation(operation: &RunnerFileOperation) -> bool {
    match operation {
        RunnerFileOperation::ApplyTextEdits(payload) | RunnerFileOperation::ApplyPatch(payload) => {
            !payload_is_dry_run(payload.content.as_deref())
        }
        RunnerFileOperation::Write(_)
        | RunnerFileOperation::WriteProjectFile(_)
        | RunnerFileOperation::DeleteProjectFiles(_)
        | RunnerFileOperation::SaveProjectArtifact(_)
        | RunnerFileOperation::ArtifactUploadFinish(_) => true,
        _ => false,
    }
}

fn mutation_lock_target_root(operation: &RunnerFileOperation) -> Option<PathBuf> {
    let request = operation.payload();
    if matches!(operation, RunnerFileOperation::Write(_)) {
        let path = Path::new(request.path.as_str());
        if path.is_absolute() {
            return path
                .parent()
                .map(Path::to_path_buf)
                .or_else(|| Some(path.to_path_buf()));
        }
    }
    request
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|cwd| !cwd.is_empty())
        .map(PathBuf::from)
}

fn file_write_lock_failure_result(
    operation: &RunnerFileOperation,
    err: FileWriteLockError,
    start: Instant,
) -> CommandResult {
    let kind = err.error_kind();
    let message = format!("{kind}: {}", err.message());
    match operation {
        RunnerFileOperation::ApplyTextEdits(_) | RunnerFileOperation::ApplyPatch(_) => {
            line_edit_stdout(
                serde_json::json!({
                    "changed": false,
                    "state_changed": false,
                    "execution_state": "not_started",
                    "error_kind": kind,
                    "error": message,
                }),
                start,
            )
        }
        RunnerFileOperation::WriteProjectFile(payload) => line_edit_stdout(
            serde_json::json!({
                "path": payload.path,
                "created": false,
                "overwritten": false,
                "bytes_written": 0,
                "sha256": serde_json::Value::Null,
                "changed": false,
                "state_changed": false,
                "execution_state": "not_started",
                "error_kind": kind,
                "error": message,
            }),
            start,
        ),
        _ => CommandResult {
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: Some(start.elapsed().as_millis() as u64),
            error: Some(message),
        },
    }
}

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
    handle_file_operation_with_locks(
        policy,
        operation,
        artifact_store_root,
        global_file_write_locks(),
    )
}

pub(crate) fn handle_file_operation_with_locks(
    policy: &RunnerPolicy,
    operation: &RunnerFileOperation,
    artifact_store_root: Option<&Path>,
    write_locks: &ProjectFileWriteLockTable,
) -> CommandResult {
    let request = operation.payload();
    let path = request.path.as_str();
    let start = Instant::now();
    // Serialize all mutating file operations across overlapping/nested roots
    // BEFORE any preflight SHA check or ApplyTextEdits early return so
    // concurrent edits cannot read the same old_sha256 and silently overwrite.
    let _write_guard = if is_mutating_file_operation(operation) {
        let Some(raw_root) = mutation_lock_target_root(operation) else {
            return file_write_lock_failure_result(
                operation,
                FileWriteLockError::InvalidRoot,
                start,
            );
        };
        match write_locks.acquire_for_raw_root(&raw_root) {
            Ok(guard) => Some(guard),
            Err(err) => return file_write_lock_failure_result(operation, err, start),
        }
    } else {
        None
    };
    // Transactional batches resolve and validate every member before writing.
    // Let that boundary issue the authoritative no-effect rejection receipt.
    if matches!(operation, RunnerFileOperation::ApplyTextEdits(_)) {
        return handle_apply_text_edits_file_request(policy, request, start);
    }
    if matches!(operation, RunnerFileOperation::ReadUntrackedPreview(_)) {
        return super::files::handle_untracked_preview_request(policy, request, start);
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
        let target = match request.sub_repo.as_deref() {
            Some(sub_repo) => Path::new(request.cwd.as_deref().unwrap_or(""))
                .join(sub_repo)
                .join(path),
            None => Path::new(request.cwd.as_deref().unwrap_or("")).join(path),
        };
        let (file, canonical_target) =
            match super::files::open_file_read_target_in_project(policy, request, &target) {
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
        if let Err(e) = super::patches::validate_structured_edit_runner_path_with_policy(
            path,
            &policy.extra_sensitive_path_globs,
        ) {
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
            handle_write_project_file_request(policy, request, &resolved, start)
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
        | RunnerFileOperation::ReadUntrackedPreview(_)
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

#[cfg(test)]
mod concurrent_write_lock_tests {
    use super::*;
    use crate::zxcz_runner::files::sha256_hex_bytes;
    use std::sync::{Arc, Barrier};
    use std::time::Duration;
    use zxcz_core::runner_operation::RunnerFilePayload;

    fn test_policy(root: &Path) -> RunnerPolicy {
        let mut policy = RunnerPolicy::default();
        policy.allowed_roots = vec![root.to_path_buf()];
        policy.allow_cwd_anywhere = false;
        policy
    }

    fn apply_text_edits_op(
        cwd: &Path,
        rel_path: &str,
        expected_sha: &str,
        new_text: &str,
        dry_run: bool,
    ) -> RunnerFileOperation {
        let payload = serde_json::json!({
            "dry_run": dry_run,
            "changes": [{
                "kind": "edit",
                "path": rel_path,
                "expected_sha256": expected_sha,
                "edits": [{
                    "kind": "replace_exact",
                    "old_text": "line1",
                    "new_text": new_text,
                }]
            }]
        });
        RunnerFileOperation::ApplyTextEdits(RunnerFilePayload {
            cwd: Some(cwd.to_string_lossy().into_owned()),
            sub_repo: None,
            path: rel_path.to_string(),
            content: Some(payload.to_string()),
            max_bytes: None,
            expected_sha256: None,
            expected_prefix: None,
            start_line: None,
            end_line: None,
            create_dirs: false,
        })
    }

    #[test]
    fn concurrent_apply_text_edits_on_same_file_prevents_lost_update() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target.txt");
        std::fs::write(&target, "line1\nline2\n").unwrap();
        let initial_sha = sha256_hex_bytes(b"line1\nline2\n");
        let policy = Arc::new(test_policy(tmp.path()));
        let locks = Arc::new(ProjectFileWriteLockTable::new(16, Duration::from_secs(5)));

        for round in 0..8 {
            std::fs::write(&target, "line1\nline2\n").unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let mut handles = Vec::new();
            for label in ["winner-A", "winner-B"] {
                let b = Arc::clone(&barrier);
                let p = Arc::clone(&policy);
                let l = Arc::clone(&locks);
                let root = tmp.path().to_path_buf();
                let sha = initial_sha.clone();
                handles.push(std::thread::spawn(move || {
                    let op = apply_text_edits_op(&root, "target.txt", &sha, label, false);
                    b.wait();
                    let res = handle_file_operation_with_locks(&p, &op, None, &l);
                    let json: serde_json::Value =
                        serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
                    (label, json)
                }));
            }
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let wins: Vec<_> = results
                .iter()
                .filter(|(_, j)| j.get("error").is_none() && j["changed"] == true)
                .collect();
            let fails: Vec<_> = results
                .iter()
                .filter(|(_, j)| j.get("error").is_some())
                .collect();
            assert_eq!(wins.len(), 1, "round {round}: {results:?}");
            assert_eq!(fails.len(), 1, "round {round}: {results:?}");
            assert_eq!(
                fails[0].1["state_changed"], false,
                "round {round}: {fails:?}"
            );
            let on_disk = std::fs::read_to_string(&target).unwrap();
            assert!(
                on_disk.starts_with(wins[0].0),
                "disk content must match winner {}, got {on_disk:?}",
                wins[0].0
            );
        }
    }

    #[test]
    fn concurrent_edits_across_nested_project_roots_serialize_without_lost_update() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let target = sub.join("nested.txt");
        std::fs::write(&target, "line1\nline2\n").unwrap();
        let initial_sha = sha256_hex_bytes(b"line1\nline2\n");
        let policy = Arc::new(test_policy(tmp.path()));
        let locks = Arc::new(ProjectFileWriteLockTable::new(16, Duration::from_secs(5)));

        let barrier = Arc::new(Barrier::new(2));
        let p1 = Arc::clone(&policy);
        let l1 = Arc::clone(&locks);
        let b1 = Arc::clone(&barrier);
        let root1 = tmp.path().to_path_buf();
        let sha1 = initial_sha.clone();
        let h1 = std::thread::spawn(move || {
            let op = apply_text_edits_op(&root1, "sub/nested.txt", &sha1, "outer-edit", false);
            b1.wait();
            let res = handle_file_operation_with_locks(&p1, &op, None, &l1);
            serde_json::from_str::<serde_json::Value>(res.stdout.as_deref().unwrap()).unwrap()
        });

        let p2 = Arc::clone(&policy);
        let l2 = Arc::clone(&locks);
        let b2 = Arc::clone(&barrier);
        let root2 = sub.clone();
        let sha2 = initial_sha.clone();
        let h2 = std::thread::spawn(move || {
            let op = apply_text_edits_op(&root2, "nested.txt", &sha2, "inner-edit", false);
            b2.wait();
            let res = handle_file_operation_with_locks(&p2, &op, None, &l2);
            serde_json::from_str::<serde_json::Value>(res.stdout.as_deref().unwrap()).unwrap()
        });

        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        let wins = [&r1, &r2]
            .into_iter()
            .filter(|j| j.get("error").is_none() && j["changed"] == true)
            .count();
        let fails = [&r1, &r2]
            .into_iter()
            .filter(|j| j.get("error").is_some())
            .count();
        assert_eq!((wins, fails), (1, 1), "r1={r1} r2={r2}");
    }

    #[test]
    fn dry_run_apply_text_edits_does_not_block_on_held_write_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("dry.txt");
        std::fs::write(&target, "line1\n").unwrap();
        let sha = sha256_hex_bytes(b"line1\n");
        let policy = test_policy(tmp.path());
        let locks = ProjectFileWriteLockTable::new(4, Duration::from_millis(50));

        let _held = locks.acquire_for_raw_root(tmp.path()).unwrap();
        let dry_op = apply_text_edits_op(tmp.path(), "dry.txt", &sha, "line1-dry", true);
        let res = handle_file_operation_with_locks(&policy, &dry_op, None, &locks);
        let json: serde_json::Value = serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert!(json.get("error").is_none(), "{json}");
        assert_eq!(json["dry_run"], true);
        assert_eq!(json["would_change"], true);
        assert_eq!(json["changed"], false);
    }

    #[test]
    fn lock_timeout_emits_structured_no_effect_receipt_for_apply_text_edits() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("busy.txt");
        std::fs::write(&target, "line1\n").unwrap();
        let sha = sha256_hex_bytes(b"line1\n");
        let policy = test_policy(tmp.path());
        let locks = ProjectFileWriteLockTable::new(4, Duration::from_millis(30));

        let _held = locks.acquire_for_raw_root(tmp.path()).unwrap();
        let op = apply_text_edits_op(tmp.path(), "busy.txt", &sha, "line1-new", false);
        let res = handle_file_operation_with_locks(&policy, &op, None, &locks);
        let json: serde_json::Value = serde_json::from_str(res.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(json["error_kind"], "file_write_lock_timeout", "{json}");
        assert_eq!(json["state_changed"], false);
        assert_eq!(json["execution_state"], "not_started");
        assert_eq!(json["changed"], false);
    }
}
