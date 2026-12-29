use super::jobs::{
    mark_next_agent_job_running, register_job_agent_for_auth,
    register_job_agent_for_auth_with_reconciliation, start_agent_runtime_job_in_session,
};
use super::support::*;
use crate::tool_runtime::git::{
    git_blob_read_command, git_log_command_at_head_with_options, git_log_command_with_options,
    parse_git_blob_output, parse_git_log_commits, slice_git_blob_text, validate_git_blob_commit,
    validate_git_blob_path, MAX_GIT_BLOB_BYTES,
};
use crate::tool_runtime::git_committed::{
    committed_single_commit_probe_command, committed_single_commit_stats_command,
    parse_committed_git_scope, parse_single_commit_probe, select_single_commit_diff_base,
    EMPTY_GIT_TREE_SHA1,
};
use crate::tool_runtime::jobs::orthogonal_job_lifecycle_fields;
use crate::tool_runtime::ToolCall;
use serde_json::json;
use std::path::Path;
use std::process::Command;
use zxcz_tool_contracts::tool_call::{ExecutionFenceItem, GitReviewScopeInput};

#[tokio::test]
async fn list_jobs_active_filter_exceeds_legacy_20_limit_and_reports_truncation() {
    let runtime = test_runtime();
    let auth = shared_key_auth_context("phase2b-active-jobs");
    register_job_agent_for_auth(&runtime, "active-runner", "demo", &auth).await;
    let project = "agent:active-runner:demo";

    for _ in 0..25 {
        start_agent_runtime_job_in_session(&runtime, "active-runner", "demo", None, &auth).await;
    }

    let all_active = runtime
        .list_jobs_for_auth_with_filters(
            None,
            Some("active".to_string()),
            Some(project.to_string()),
            None,
            Some(&auth),
        )
        .await;
    assert!(all_active.success, "{:?}", all_active.error);
    assert_eq!(all_active.output["matched_count"], 25);
    assert_eq!(all_active.output["count"], 25);
    assert_eq!(all_active.output["truncated"], false);

    let first_job = &all_active.output["jobs"][0];
    assert_eq!(first_job["terminal"], false);
    assert_eq!(first_job["server_recovery_state"], "none");
    assert!(first_job["lifecycle"].as_str().is_some());

    let bounded_active = runtime
        .list_jobs_for_auth_with_filters(
            Some(5),
            Some("active".to_string()),
            Some(project.to_string()),
            None,
            Some(&auth),
        )
        .await;
    assert!(bounded_active.success, "{:?}", bounded_active.error);
    assert_eq!(bounded_active.output["matched_count"], 25);
    assert_eq!(bounded_active.output["count"], 5);
    assert_eq!(bounded_active.output["truncated"], true);
}

#[test]
fn orthogonal_lifecycle_keeps_recovering_separate_from_runner_lifecycle() {
    assert_eq!(
        orthogonal_job_lifecycle_fields("recovering", None),
        (None, false, "recovering")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("recovering", Some("running")),
        (Some("running"), false, "recovering")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("recovering", Some("stop_requested")),
        (Some("stop_requested"), false, "recovering")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("running", Some("running")),
        (Some("running"), false, "none")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("stop_requested", None),
        (Some("stop_requested"), false, "none")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("completed", Some("completed")),
        (Some("completed"), true, "none")
    );
    assert_eq!(
        orthogonal_job_lifecycle_fields("timed_out", None),
        (Some("timed_out"), true, "none")
    );
}

#[tokio::test]
async fn recovering_job_preserves_underlying_lifecycle_in_list_jobs_and_observe_jobs() {
    let runtime = test_runtime();
    let auth = shared_key_auth_context("phase2b-recovering-lifecycle");
    let client = "recovering-runner";
    let project = format!("agent:{client}:repo");
    register_job_agent_for_auth_with_reconciliation(&runtime, client, "repo", &auth, true).await;

    let job_id = start_agent_runtime_job_in_session(&runtime, client, "repo", None, &auth).await;
    assert_eq!(mark_next_agent_job_running(&runtime, client).await, job_id);

    runtime
        .runner_registry
        .reconcile_disconnect(client, "inst")
        .await;

    let listed = runtime
        .list_jobs_for_auth_with_filters(
            None,
            Some("active".to_string()),
            Some(project.clone()),
            None,
            Some(&auth),
        )
        .await;
    assert!(listed.success, "{:?}", listed.error);
    assert_eq!(listed.output["matched_count"], 1);
    let summary = &listed.output["jobs"][0];
    assert_eq!(summary["job_id"], job_id);
    assert_eq!(summary["status"], "recovering");
    assert_eq!(summary["lifecycle"], "running");
    assert_eq!(summary["terminal"], false);
    assert_eq!(summary["server_recovery_state"], "recovering");

    let observed = runtime
        .observe_jobs_for_auth(
            vec![crate::tool_runtime::ObserveJobsItem {
                job_id: job_id.clone(),
                after_observation_token: None,
                page: false,
                observation_ref: None,
            }],
            20,
            None,
            zxcz_tool_contracts::ObserveJobsWakeOn::default(),
            Some(&auth),
        )
        .await;
    assert!(observed.success, "{:?}", observed.error);
    let item_out = &observed.output["items"][0]["output"];
    assert_eq!(item_out["status"], "recovering");
    assert_eq!(item_out["lifecycle"], "running");
    assert_eq!(item_out["terminal"], false);
    assert_eq!(item_out["server_recovery_state"], "recovering");
}

#[test]
fn read_git_log_supports_parents_and_first_parent_flag() {
    let head = "a".repeat(40);
    let p1 = "b".repeat(40);
    let p2 = "c".repeat(40);

    let default_cmd = git_log_command_with_options(10, 0, false);
    assert!(!default_cmd.contains("--first-parent"), "{default_cmd}");
    assert!(default_cmd.contains("%P"), "{default_cmd}");

    let first_parent_cmd = git_log_command_with_options(10, 0, true);
    assert!(
        first_parent_cmd.contains("--first-parent"),
        "{first_parent_cmd}"
    );
    assert!(first_parent_cmd.contains("%P"), "{first_parent_cmd}");

    let at_head_fp = git_log_command_at_head_with_options(&head, 10, 5, true);
    assert!(at_head_fp.contains("--first-parent"), "{at_head_fp}");

    let stdout = format!(
        "{head}\0aaaaaaa\0{p1} {p2}\0HEAD -> main\0Ada\0ada@example.com\02026-06-30T00:00:00+00:00\0merge\0\
         {p1}\0bbbbbbb\0\0\0Ben\0ben@example.com\02026-06-29T00:00:00+00:00\0root\0"
    );
    let (commits, truncated) = parse_git_log_commits(&stdout, 10).unwrap();
    assert!(!truncated);
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0]["parents"], json!([p1, p2]));
    assert_eq!(commits[0]["subject"], "merge");
    assert_eq!(commits[1]["parents"], json!([]));
    assert_eq!(commits[1]["subject"], "root");
}

#[test]
fn review_changes_commit_scope_validates_root_single_and_merge_parents() {
    let commit = "1".repeat(40);
    let p1 = "2".repeat(40);
    let p2 = "3".repeat(40);
    let other = "4".repeat(40);

    // Root commit (0 parents): diffs against canonical empty tree.
    assert_eq!(
        select_single_commit_diff_base(&[], None, None),
        Ok(EMPTY_GIT_TREE_SHA1.to_string())
    );
    assert_eq!(
        select_single_commit_diff_base(&[], None, Some(&p1)),
        Err("root_commit_has_no_parent")
    );
    assert_eq!(
        select_single_commit_diff_base(&[], Some("exact"), None),
        Err("root_commit_has_no_parent")
    );

    // Single-parent commit.
    assert_eq!(
        select_single_commit_diff_base(&[p1.clone()], None, None),
        Ok(p1.clone())
    );
    assert_eq!(
        select_single_commit_diff_base(&[p1.clone()], None, Some(&p1)),
        Ok(p1.clone())
    );
    assert_eq!(
        select_single_commit_diff_base(&[p1.clone()], None, Some(&other)),
        Err("parent_commit_mismatch")
    );

    // Merge commit (>= 2 parents) fails closed without explicit policy.
    let merge_parents = vec![p1.clone(), p2.clone()];
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, None, None),
        Err("merge_commit_parent_policy_required")
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("first_parent"), None),
        Ok(p1.clone())
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("first_parent"), Some(&p1)),
        Ok(p1.clone())
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("first_parent"), Some(&p2)),
        Err("parent_commit_mismatch")
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("exact"), Some(&p2)),
        Ok(p2.clone())
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("exact"), Some(&other)),
        Err("parent_commit_not_a_parent")
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_parents, Some("exact"), None),
        Err("merge_commit_parent_commit_required")
    );

    // Probe parser covers root and merge commits.
    let root_probe = format!("status=ok\ncommit={commit}\nparents_line={commit}\n");
    assert_eq!(
        parse_single_commit_probe(&root_probe),
        Ok((commit.clone(), vec![]))
    );
    let merge_probe = format!("status=ok\ncommit={commit}\nparents_line={commit} {p1} {p2}\n");
    assert_eq!(
        parse_single_commit_probe(&merge_probe),
        Ok((commit, vec![p1, p2]))
    );

    // Wire parsing of scope kind="commit".
    let parsed = ToolCall::from_tool_name(
        "review_changes",
        json!({
            "project": "demo",
            "scope": {
                "kind": "commit",
                "commit": "HEAD",
                "parent_policy": "first_parent"
            }
        }),
    )
    .expect("commit scope must parse");
    assert!(matches!(
        parsed,
        ToolCall::ReviewChanges {
            scope: GitReviewScopeInput::Commit {
                ref commit,
                ref parent_policy,
                parent_commit: None,
            },
            ..
        } if commit == "HEAD" && parent_policy.as_deref() == Some("first_parent")
    ));
}

#[test]
fn read_git_blob_rejects_unsafe_and_sensitive_paths_and_slices_cleanly() {
    for bad_path in [
        "",
        "/etc/passwd",
        "../secret.txt",
        "a/../b.rs",
        "a/./b.rs",
        "a\\b.rs",
        "foo\0bar",
        "foo\nbar",
    ] {
        assert_eq!(
            validate_git_blob_path(bad_path),
            Err("invalid_path"),
            "expected invalid_path for {bad_path:?}"
        );
    }

    for secret_path in [
        ".env",
        "config/.env.local",
        ".git/config",
        "secrets/api_key.txt",
        "keys/server.pem",
    ] {
        assert_eq!(
            validate_git_blob_path(secret_path),
            Err("sensitive_path"),
            "expected sensitive_path for {secret_path:?}"
        );
    }

    assert_eq!(
        validate_git_blob_path("src/lib.rs"),
        Ok("src/lib.rs".to_string())
    );
    assert_eq!(validate_git_blob_commit("HEAD"), Ok("HEAD".to_string()));
    assert_eq!(
        validate_git_blob_commit(&"A".repeat(40)),
        Ok("a".repeat(40))
    );
    assert_eq!(
        validate_git_blob_commit(&"B".repeat(64)),
        Ok("b".repeat(64))
    );
    for bad_commit in ["main", "HEAD~1", "abc123", &"g".repeat(40)] {
        assert_eq!(
            validate_git_blob_commit(bad_commit),
            Err("invalid_commit_id"),
            "expected invalid_commit_id for {bad_commit:?}"
        );
    }

    let content = "line1\nline2\nline3\nline4\n";
    let (text, start, end, total, truncated) =
        slice_git_blob_text(content, Some(2), Some(3), 65_536).unwrap();
    assert_eq!(text, "line2\nline3\n");
    assert_eq!((start, end, total, truncated), (2, 3, 4, true));

    let (text, start, end, total, truncated) =
        slice_git_blob_text(content, Some(1), None, 10).unwrap();
    assert_eq!(text, "line1\n");
    assert_eq!((start, end, total, truncated), (1, 1, 4, true));

    assert_eq!(
        slice_git_blob_text(content, Some(0), Some(1), 65_536),
        Err("invalid_line_range")
    );
    assert_eq!(
        slice_git_blob_text(content, Some(3), Some(2), 65_536),
        Err("invalid_line_range")
    );

    use base64::Engine;
    let sha = "a".repeat(40);
    let sample_b64 = base64::engine::general_purpose::STANDARD.encode("hello\nworld\n");
    let framed = format!(
        "status=ok\ncommit={sha}\nbyte_length=12\npayload_bytes=12\ntotal_lines=0\npre_sliced=0\nsingle_line_cut=0\nencoding=base64\n@@WEBCODEX_GIT_BLOB_START@@\n{sample_b64}\n@@WEBCODEX_GIT_BLOB_END@@\n"
    );
    let parsed = parse_git_blob_output(&framed).unwrap();
    assert_eq!(parsed.commit, sha);
    assert_eq!(parsed.byte_length, 12);
    assert_eq!(parsed.total_lines, 2);
    assert_eq!(parsed.content, "hello\nworld\n");
    assert_eq!(
        parse_git_blob_output("status=binary_blob\n"),
        Err("binary_blob")
    );
    assert_eq!(
        parse_git_blob_output("status=blob_too_large\n"),
        Err("blob_too_large")
    );
    assert_eq!(
        parse_git_blob_output("status=not_a_blob\n"),
        Err("path_not_a_blob")
    );
    assert_eq!(
        parse_git_blob_output("status=symlink_not_supported\n"),
        Err("symlink_not_supported")
    );
    assert_eq!(
        parse_git_blob_output("status=invalid_utf8\n"),
        Err("invalid_utf8")
    );

    // Verify read_git_blob output schema has zero blocked response keys.
    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_git_blob");
    let props = schema["properties"]["output"]["properties"]
        .as_object()
        .expect("read_git_blob output properties");
    for blocked in [
        "blob",
        "data",
        "_meta",
        "authorization",
        "token",
        "secret",
        "password",
        "env",
    ] {
        assert!(
            !props.contains_key(blocked),
            "read_git_blob output schema must not expose blocked key {blocked}"
        );
    }
}

#[tokio::test]
async fn fence_execution_requests_blocks_late_arriving_run_shell() {
    let runtime = test_runtime();
    let auth = shared_key_auth_context("phase2b-fence-auth");
    register_job_agent_for_auth(&runtime, "fence-runner", "demo", &auth).await;
    let project = "agent:fence-runner:demo";

    let seq_before = runtime.current_execution_admission_seq();
    let fenced = runtime
        .fence_execution_requests(
            project.to_string(),
            vec![ExecutionFenceItem {
                client_request_id: "late-req-1".to_string(),
                sent_after_seq: seq_before,
            }],
            Some(&auth),
        )
        .await;
    assert!(fenced.success, "{:?}", fenced.error);
    assert_eq!(fenced.output["items"][0]["status"], "fenced_not_admitted");
    assert!(
        runtime.current_execution_admission_seq() > seq_before,
        "tombstone fence must advance current_admission_seq"
    );

    let late_shell = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(project, Some(&auth)),
            "echo should-not-run".to_string(),
            Some(10),
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            Some("late-req-1".to_string()),
            Some(seq_before),
            Some(&auth),
        )
        .await;
    assert!(!late_shell.success);
    assert_eq!(
        late_shell.output["failure_kind"],
        "execution_request_fenced"
    );
    assert_eq!(late_shell.output["command_started"], false);
    assert_eq!(late_shell.output["client_request_id"], "late-req-1");
}

#[tokio::test]
async fn runtime_evicted_client_request_window_and_future_seq_fail_closed() {
    let (_dir, db_path) = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admissions.db");
        (dir, path)
    };
    let db = std::sync::Arc::new(zxcz_store::Database::open(&db_path).unwrap());
    let mut runtime = test_runtime();
    runtime.project_reference_db = Some(db.clone());
    let auth = shared_key_auth_context("phase2b-evicted-window");
    register_job_agent_for_auth(&runtime, "evict-runner", "demo", &auth).await;
    let project = "agent:evict-runner:demo";

    // Force an eviction gap (min_retained_seq >= 2) using the persistent store.
    let principal =
        crate::tool_runtime::execution_admissions::execution_admission_principal_partition(Some(
            &auth,
        ))
        .unwrap();
    let conn_seq1 = db
        .admit_execution_request(&principal, project, "old-1", Some(0), "fp-1", 100)
        .unwrap()
        .unwrap();
    db.record_execution_admission_completed_sync(&principal, project, "old-1", 101)
        .unwrap();
    let conn_seq2 = db
        .admit_execution_request(&principal, project, "old-2", Some(conn_seq1), "fp-2", 102)
        .unwrap()
        .unwrap();
    // Advance min_retained_seq to 2 directly to simulate post-4096 eviction without
    // allocating 4097 SQLite rows in a unit test.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "DELETE FROM wc_execution_admissions WHERE client_request_id = 'old-1'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE wc_execution_admission_scopes
             SET min_retained_seq = 2
             WHERE principal_partition = ?1 AND project_id = ?2",
            rusqlite::params![&principal, project],
        )
        .unwrap();
    }

    let evicted_shell = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(project, Some(&auth)),
            "echo must-not-run".to_string(),
            Some(10),
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            Some("old-1".to_string()),
            Some(0),
            Some(&auth),
        )
        .await;
    assert!(!evicted_shell.success);
    assert_eq!(
        evicted_shell.output["failure_kind"],
        "evicted_client_request_window"
    );
    assert_eq!(evicted_shell.output["command_started"], false);
    assert_eq!(evicted_shell.output["min_retained_seq"], 2);
    assert_eq!(evicted_shell.output["sent_after_seq"], 0);

    let future_shell = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(project, Some(&auth)),
            "echo must-not-run".to_string(),
            Some(10),
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            Some("future-1".to_string()),
            Some(conn_seq2 + 50),
            Some(&auth),
        )
        .await;
    assert!(!future_shell.success);
    assert_eq!(
        future_shell.output["failure_kind"],
        "invalid_sent_after_seq"
    );
    assert_eq!(future_shell.output["command_started"], false);

    let orphan_seq = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(project, Some(&auth)),
            "echo must-not-run".to_string(),
            Some(10),
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            Some(conn_seq2),
            Some(&auth),
        )
        .await;
    assert!(!orphan_seq.success);
    assert_eq!(orphan_seq.output["failure_kind"], "invalid_arguments");
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("git must execute");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_posix_script(repo: &Path, script: &str, path_override: Option<&Path>) -> String {
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(script).current_dir(repo);
    if let Some(dir) = path_override {
        cmd.env("PATH", dir);
    }
    let out = cmd.output().expect("sh must execute");
    assert!(
        out.status.success(),
        "script failed: {}\nstderr: {}",
        script,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("script framing must remain valid UTF-8 ASCII")
}

#[cfg(unix)]
fn build_minimal_tool_bin(exclude: &[&str]) -> tempfile::TempDir {
    use std::os::unix::fs::symlink;
    let bin = tempfile::tempdir().unwrap();
    for tool in [
        "sh", "git", "awk", "od", "tr", "mktemp", "rm", "cat", "tail", "wc", "base64", "printf",
    ] {
        if exclude.contains(&tool) {
            continue;
        }
        if let Ok(found) = Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
        {
            if found.status.success() {
                let target = String::from_utf8_lossy(&found.stdout).trim().to_string();
                if !target.is_empty() && Path::new(&target).exists() {
                    let _ = symlink(&target, bin.path().join(tool));
                }
            }
        }
    }
    bin
}

#[test]
fn review_changes_commit_scope_handles_real_root_single_and_merge_commits() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    run_git(repo, &["init", "-b", "main"]);

    // Root commit.
    std::fs::write(repo.join("root.txt"), "one\ntwo\n").unwrap();
    run_git(repo, &["add", "root.txt"]);
    run_git(repo, &["commit", "-m", "root"]);
    let root_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Single-parent commit on main.
    std::fs::write(repo.join("main.txt"), "main-line\n").unwrap();
    run_git(repo, &["add", "main.txt"]);
    run_git(repo, &["commit", "-m", "main-change"]);
    let main_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Side branch commit & merge commit.
    run_git(repo, &["checkout", "-b", "side", &root_sha]);
    std::fs::write(repo.join("side.txt"), "side-1\nside-2\n").unwrap();
    run_git(repo, &["add", "side.txt"]);
    run_git(repo, &["commit", "-m", "side-change"]);
    let side_sha = run_git(repo, &["rev-parse", "HEAD"]);

    run_git(repo, &["checkout", "main"]);
    run_git(repo, &["merge", "--no-ff", "side", "-m", "merge-side"]);
    let merge_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Root commit resolves against EMPTY_GIT_TREE_SHA1.
    let root_probe = parse_single_commit_probe(&run_posix_script(
        repo,
        &committed_single_commit_probe_command(&root_sha),
        None,
    ))
    .unwrap();
    assert_eq!(root_probe, (root_sha.clone(), vec![]));
    let root_base = select_single_commit_diff_base(&root_probe.1, None, None).unwrap();
    assert_eq!(root_base, EMPTY_GIT_TREE_SHA1);
    let root_scope = parse_committed_git_scope(&run_posix_script(
        repo,
        &committed_single_commit_stats_command(&root_base, &root_sha),
        None,
    ))
    .unwrap();
    assert_eq!(root_scope.files_changed, 1);
    assert_eq!(root_scope.insertions, 2);

    // Single-parent commit resolves against root_sha.
    let main_probe = parse_single_commit_probe(&run_posix_script(
        repo,
        &committed_single_commit_probe_command(&main_sha),
        None,
    ))
    .unwrap();
    assert_eq!(main_probe, (main_sha.clone(), vec![root_sha.clone()]));
    let main_base = select_single_commit_diff_base(&main_probe.1, None, None).unwrap();
    assert_eq!(main_base, root_sha);
    let main_scope = parse_committed_git_scope(&run_posix_script(
        repo,
        &committed_single_commit_stats_command(&main_base, &main_sha),
        None,
    ))
    .unwrap();
    assert_eq!(main_scope.files_changed, 1);
    assert_eq!(main_scope.insertions, 1);

    // Merge commit fails closed without policy, succeeds with first_parent and exact.
    let merge_probe = parse_single_commit_probe(&run_posix_script(
        repo,
        &committed_single_commit_probe_command(&merge_sha),
        None,
    ))
    .unwrap();
    assert_eq!(
        merge_probe,
        (merge_sha.clone(), vec![main_sha.clone(), side_sha.clone()])
    );
    assert_eq!(
        select_single_commit_diff_base(&merge_probe.1, None, None),
        Err("merge_commit_parent_policy_required")
    );
    let fp_base =
        select_single_commit_diff_base(&merge_probe.1, Some("first_parent"), None).unwrap();
    assert_eq!(fp_base, main_sha);
    let fp_scope = parse_committed_git_scope(&run_posix_script(
        repo,
        &committed_single_commit_stats_command(&fp_base, &merge_sha),
        None,
    ))
    .unwrap();
    assert_eq!(fp_scope.files_changed, 1);
    assert_eq!(fp_scope.insertions, 2);

    let exact_base =
        select_single_commit_diff_base(&merge_probe.1, Some("exact"), Some(&side_sha)).unwrap();
    assert_eq!(exact_base, side_sha);
    let exact_scope = parse_committed_git_scope(&run_posix_script(
        repo,
        &committed_single_commit_stats_command(&exact_base, &merge_sha),
        None,
    ))
    .unwrap();
    assert_eq!(exact_scope.files_changed, 1);
    assert_eq!(exact_scope.insertions, 1);
}

#[test]
fn single_hop_commit_scope_command_matches_root_single_and_merge_policies() {
    use crate::tool_runtime::git_committed::committed_single_commit_scope_command;

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    run_git(repo, &["init", "-b", "main"]);

    std::fs::write(repo.join("root.txt"), "one\ntwo\n").unwrap();
    run_git(repo, &["add", "root.txt"]);
    run_git(repo, &["commit", "-m", "root"]);
    let root_sha = run_git(repo, &["rev-parse", "HEAD"]);

    std::fs::write(repo.join("main.txt"), "main-line\n").unwrap();
    run_git(repo, &["add", "main.txt"]);
    run_git(repo, &["commit", "-m", "main-change"]);
    let main_sha = run_git(repo, &["rev-parse", "HEAD"]);

    run_git(repo, &["checkout", "-b", "side", &root_sha]);
    std::fs::write(repo.join("side.txt"), "side-1\nside-2\n").unwrap();
    run_git(repo, &["add", "side.txt"]);
    run_git(repo, &["commit", "-m", "side-change"]);
    let side_sha = run_git(repo, &["rev-parse", "HEAD"]);

    run_git(repo, &["checkout", "main"]);
    run_git(repo, &["merge", "--no-ff", "side", "-m", "merge-side"]);
    let merge_sha = run_git(repo, &["rev-parse", "HEAD"]);

    // Root commit: ok with None, rejected with exact policy.
    let root_ok = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&root_sha, None, None),
        None,
    );
    let root_scope = parse_committed_git_scope(&root_ok).unwrap();
    assert_eq!(root_scope.requested_base, EMPTY_GIT_TREE_SHA1);
    assert_eq!(root_scope.requested_head, root_sha);
    assert_eq!(root_scope.files_changed, 1);
    assert_eq!(root_scope.insertions, 2);
    let root_exact = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&root_sha, Some("exact"), None),
        None,
    );
    assert!(
        root_exact.contains("status=root_commit_has_no_parent"),
        "{root_exact}"
    );

    // Ordinary single-parent commit: ok with None, mismatch with wrong parent.
    let single_ok = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&main_sha, None, None),
        None,
    );
    let single_scope = parse_committed_git_scope(&single_ok).unwrap();
    assert_eq!(single_scope.requested_base, root_sha);
    assert_eq!(single_scope.requested_head, main_sha);
    assert_eq!(single_scope.files_changed, 1);
    assert_eq!(single_scope.insertions, 1);
    let single_mismatch = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&main_sha, None, Some(&side_sha)),
        None,
    );
    assert!(
        single_mismatch.contains("status=parent_commit_mismatch"),
        "{single_mismatch}"
    );

    // Merge commit: policy matrix.
    let merge_no_policy = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&merge_sha, None, None),
        None,
    );
    assert!(
        merge_no_policy.contains("status=merge_commit_parent_policy_required"),
        "{merge_no_policy}"
    );
    let merge_fp = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&merge_sha, Some("first_parent"), None),
        None,
    );
    let merge_fp_scope = parse_committed_git_scope(&merge_fp).unwrap();
    assert_eq!(merge_fp_scope.requested_base, main_sha);
    assert_eq!(merge_fp_scope.requested_head, merge_sha);
    assert_eq!(merge_fp_scope.files_changed, 1);
    assert_eq!(merge_fp_scope.insertions, 2);

    let merge_exact_missing = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&merge_sha, Some("exact"), None),
        None,
    );
    assert!(
        merge_exact_missing.contains("status=merge_commit_parent_commit_required"),
        "{merge_exact_missing}"
    );
    let merge_exact_wrong = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&merge_sha, Some("exact"), Some(&root_sha)),
        None,
    );
    assert!(
        merge_exact_wrong.contains("status=parent_commit_not_a_parent"),
        "{merge_exact_wrong}"
    );
    let merge_exact_ok = run_posix_script(
        repo,
        &committed_single_commit_scope_command(&merge_sha, Some("exact"), Some(&side_sha)),
        None,
    );
    let merge_exact_scope = parse_committed_git_scope(&merge_exact_ok).unwrap();
    assert_eq!(merge_exact_scope.requested_base, side_sha);
    assert_eq!(merge_exact_scope.requested_head, merge_sha);
    assert_eq!(merge_exact_scope.files_changed, 1);
    assert_eq!(merge_exact_scope.insertions, 1);

    // Invalid parent_policy must fail closed identically on root and single-parent commits.
    for sha in [&root_sha, &main_sha] {
        let invalid_policy = run_posix_script(
            repo,
            &committed_single_commit_scope_command(sha, Some("bogus"), None),
            None,
        );
        assert!(
            invalid_policy.contains("status=invalid_parent_policy"),
            "sha={sha}: {invalid_policy}"
        );
        assert_eq!(
            parse_committed_git_scope(&invalid_policy),
            Err("invalid_parent_policy")
        );
    }
}

#[cfg(unix)]
#[test]
fn read_git_blob_fails_closed_when_base64_exits_nonzero_after_emitting_output() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    run_git(repo, &["init", "-b", "main"]);
    std::fs::write(repo.join("hello.txt"), "hello world\n").unwrap();
    run_git(repo, &["add", "hello.txt"]);
    run_git(repo, &["commit", "-m", "init"]);
    let head = run_git(repo, &["rev-parse", "HEAD"]);

    let bin_dir = tempfile::tempdir().unwrap();
    let fake_base64 = bin_dir.path().join("base64");
    std::fs::write(
        &fake_base64,
        "#!/bin/sh\nprintf 'aGVsbG8gd29ybGQK'\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_base64, std::fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let command = git_blob_read_command(&head, "hello.txt", None, None, 4096);
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&command)
        .current_dir(repo)
        .env("PATH", path_env)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(
        stdout.contains("status=blob_unavailable"),
        "nonzero base64 exit must fail closed even with complete output: {stdout}"
    );
    assert_eq!(parse_git_blob_output(&stdout), Err("blob_unavailable"));
}

#[cfg(unix)]
#[test]
fn read_git_blob_rejects_symlinks_invalid_utf8_without_iconv_binary_and_oversized_blobs() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    run_git(repo, &["init", "-b", "main"]);

    // Regular UTF-8 file containing literal framing marker text and repeated
    // identical 16-byte runs (verifies `od -v` does not emit `*` compression).
    let repeated_run = "aaaaaaaaaaaaaaaa".repeat(4);
    let marker_text = format!("alpha\n{repeated_run}\n@@WEBCODEX_GIT_BLOB_END@@\nomega\n");
    std::fs::write(repo.join("marker.txt"), &marker_text).unwrap();
    // Committed symlink (mode 120000).
    symlink("marker.txt", repo.join("link.txt")).unwrap();
    // Small invalid UTF-8 file (no NUL).
    std::fs::write(repo.join("bad_utf8.bin"), [0x61, 0xff, 0xfe, 0x80, 0x0a]).unwrap();
    // Small binary file containing NUL.
    std::fs::write(repo.join("nul.bin"), [0x61, 0x00, 0x62]).unwrap();
    // Large valid UTF-8 file (> 180 KiB, <= 512 KiB) exercising pre_sliced path.
    let large_valid = "line-content-0123456789\n".repeat(9_000);
    assert!(large_valid.len() > 180 * 1024 && large_valid.len() < MAX_GIT_BLOB_BYTES);
    std::fs::write(repo.join("large_valid.txt"), &large_valid).unwrap();
    // Large invalid UTF-8 file (> 180 KiB, <= 512 KiB) exercising POSIX awk UTF-8 validator.
    let mut large_bad_utf8 = "a".repeat(200 * 1024).into_bytes();
    large_bad_utf8.push(0xff);
    large_bad_utf8.push(0xfe);
    std::fs::write(repo.join("large_bad_utf8.bin"), &large_bad_utf8).unwrap();
    // Large binary file with NUL byte (> 180 KiB, <= 512 KiB) exercising SIGPIPE-safe awk exit 2.
    let mut large_nul = "a".repeat(200 * 1024).into_bytes();
    large_nul[100] = 0x00;
    std::fs::write(repo.join("large_nul.bin"), &large_nul).unwrap();
    // Oversized blob (> 512 KiB).
    let oversized = vec![b'x'; MAX_GIT_BLOB_BYTES + 1024];
    std::fs::write(repo.join("huge.txt"), &oversized).unwrap();

    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "fixtures"]);

    let no_iconv_bin = build_minimal_tool_bin(&["iconv"]);
    let no_iconv_no_base64_bin = build_minimal_tool_bin(&["iconv", "base64"]);

    // Marker literal inside regular file survives base64 framing intact.
    let marker_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "marker.txt", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    let marker_parsed = parse_git_blob_output(&marker_out).unwrap();
    assert_eq!(marker_parsed.content, marker_text);
    assert_eq!(marker_parsed.total_lines, 4);

    // Hex fallback without iconv or base64 preserves exact bytes.
    let hex_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "marker.txt", None, None, 65_536),
        Some(no_iconv_no_base64_bin.path()),
    );
    let hex_parsed = parse_git_blob_output(&hex_out).unwrap();
    assert_eq!(hex_parsed.content, marker_text);

    // Git symlink (mode 120000) is explicitly rejected.
    let symlink_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "link.txt", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(
        parse_git_blob_output(&symlink_out),
        Err("symlink_not_supported")
    );

    // Invalid UTF-8 rejected deterministically even with iconv absent.
    let bad_utf8_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "bad_utf8.bin", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(parse_git_blob_output(&bad_utf8_out), Err("invalid_utf8"));

    // Binary NUL rejected deterministically.
    let nul_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "nul.bin", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(parse_git_blob_output(&nul_out), Err("binary_blob"));

    // Large valid UTF-8 pre-slices cleanly without iconv.
    let large_valid_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "large_valid.txt", Some(2), Some(4), 65_536),
        Some(no_iconv_bin.path()),
    );
    let large_valid_parsed = parse_git_blob_output(&large_valid_out).unwrap();
    assert!(large_valid_parsed.pre_sliced);
    assert_eq!(large_valid_parsed.total_lines, 9_000);
    assert_eq!(
        large_valid_parsed.content,
        "line-content-0123456789\n".repeat(3)
    );

    // Large invalid UTF-8 rejected via POSIX awk without iconv.
    let large_bad_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "large_bad_utf8.bin", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(parse_git_blob_output(&large_bad_out), Err("invalid_utf8"));

    // Large NUL binary rejected even when awk exits before od finishes (SIGPIPE).
    let large_nul_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "large_nul.bin", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(parse_git_blob_output(&large_nul_out), Err("binary_blob"));

    // Oversized (> 512 KiB) rejected before reading blob bytes.
    let huge_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "huge.txt", None, None, 65_536),
        Some(no_iconv_bin.path()),
    );
    assert_eq!(parse_git_blob_output(&huge_out), Err("blob_too_large"));

    // Broken encoder (base64 exiting 1) on pre-sliced blob must fail closed.
    let broken_b64_bin = build_minimal_tool_bin(&["iconv", "base64"]);
    {
        use std::os::unix::fs::PermissionsExt;
        let stub = broken_b64_bin.path().join("base64");
        std::fs::write(&stub, "#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = std::fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&stub, perms).unwrap();
    }
    let broken_out = run_posix_script(
        repo,
        &git_blob_read_command("HEAD", "large_valid.txt", Some(1), Some(3), 65_536),
        Some(broken_b64_bin.path()),
    );
    assert_eq!(
        parse_git_blob_output(&broken_out),
        Err("blob_unavailable"),
        "encoder failure must never emit a successful empty/partial payload: {broken_out:?}"
    );
}

#[cfg(unix)]
#[test]
fn read_git_blob_enforces_subdirectory_prefix_and_literal_pathspecs() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    run_git(repo, &["init", "-b", "main"]);

    std::fs::write(repo.join("root_secret.txt"), "top-level-only\n").unwrap();
    let sub = repo.join("subproj");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("hello.txt"), "subproj-hello\n").unwrap();
    std::fs::write(sub.join("foo.txt"), "subproj-foo\n").unwrap();
    std::fs::write(sub.join("a\"b.txt"), "quoted-filename-ok\n").unwrap();
    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-m", "subdir fixture"]);

    let sub_ok = run_posix_script(
        &sub,
        &git_blob_read_command("HEAD", "hello.txt", None, None, 65_536),
        None,
    );
    assert_eq!(
        parse_git_blob_output(&sub_ok).unwrap().content,
        "subproj-hello\n"
    );

    // Filenames containing literal double quotes must match verbatim via `ls-tree -z`.
    let quoted_ok = run_posix_script(
        &sub,
        &git_blob_read_command("HEAD", "a\"b.txt", None, None, 65_536),
        None,
    );
    assert_eq!(
        parse_git_blob_output(&quoted_ok).unwrap().content,
        "quoted-filename-ok\n"
    );

    // Must NOT resolve repo-root file when running inside subdirectory project.
    let escape_root = run_posix_script(
        &sub,
        &git_blob_read_command("HEAD", "root_secret.txt", None, None, 65_536),
        None,
    );
    assert_eq!(parse_git_blob_output(&escape_root), Err("path_not_a_blob"));

    // Must NOT expand pathspec wildcards.
    let wildcard = run_posix_script(
        &sub,
        &git_blob_read_command("HEAD", "*.txt", None, None, 65_536),
        None,
    );
    assert_eq!(parse_git_blob_output(&wildcard), Err("path_not_a_blob"));
}

#[tokio::test]
async fn process_shell_recovery_call_preserves_sent_after_seq() {
    let runtime = test_runtime();
    let auth = shared_key_auth_context("phase2b-recovery-seq");
    let client = "recovery-seq-runner";
    let project = format!("agent:{client}:demo");
    let mut registration = crate::test_support::runner_registration(
        client,
        "inst",
        crate::runner_protocol::RunnerCapabilities {
            shell: true,
            explicit_shell_selection: true,
            ..Default::default()
        },
    );
    registration.policy = Some(crate::runner_protocol::RunnerPolicySummary {
        allow_raw_shell: true,
        shell_profiles: Some(crate::runner_protocol::ShellProfilesSummary {
            default_profile: None,
            configured_count: 0,
            prepared_cache_count: 0,
            profiles: vec![],
            default_dialect: None,
            available_dialects: Some(vec!["sh".into(), "bash".into()]),
        }),
        ..Default::default()
    });
    runtime
        .runner_registry
        .register_with_auth(
            registration,
            Some(&crate::test_support::runner_access(&auth)),
        )
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &runtime.runner_registry,
        client,
        "inst",
        vec![crate::runner_protocol::RunnerProjectSummary {
            deferred_root_path: None,
            registration_incarnation: None,
            id: "demo".into(),
            name: None,
            path: "/tmp/recovery-seq".into(),
            allow_patch: true,
            kind: Some("repo".into()),
            registration_source: None,
            description: None,
            hooks: vec![],
            disabled: false,
            revision: None,
            root_fingerprint: None,
            lineage: None,
            git_branch: None,
            git_head: None,
            git_dirty: None,
            updated_at: 1,
            shell_profile: None,
        }],
    )
    .await;
    let resolved = runtime
        .resolve_project_input_for_auth(&project, Some(&auth))
        .await
        .unwrap();

    let call = ToolCall::RunProcess {
        project: project.clone(),
        executable: "sh".to_string(),
        args: vec!["-c".to_string(), "echo hi".to_string()],
        stdin: None,
        session_id: None,
        timeout_secs: Some(30),
        sync_wait_secs: None,
        cwd: None,
        purpose: None,
        client_request_id: Some("r1".to_string()),
        sent_after_seq: Some(42),
    };
    let suggested = runtime
        .process_shell_recovery_call(
            &call,
            &crate::tool_runtime::process::RunProcessExpectation::default(),
            None,
            Some(&resolved),
        )
        .await
        .expect("shell-form run_process must normalize to run_shell");
    assert_eq!(suggested["tool"], "run_shell");
    assert_eq!(suggested["arguments"]["client_request_id"], "r1");
    assert_eq!(suggested["arguments"]["sent_after_seq"], 42);
}

#[tokio::test]
async fn handoff_failure_preserves_underlying_lifecycle_on_recovering_job() {
    let runtime = test_runtime();
    let auth = shared_key_auth_context("phase2b-handoff-recovering");
    let client = "handoff-recovering-runner";
    register_job_agent_for_auth_with_reconciliation(&runtime, client, "repo", &auth, true).await;

    let job_id = start_agent_runtime_job_in_session(&runtime, client, "repo", None, &auth).await;
    assert_eq!(mark_next_agent_job_running(&runtime, client).await, job_id);
    runtime
        .runner_registry
        .reconcile_disconnect(client, "inst")
        .await;

    let access = crate::runner_http::runner_access_from_auth(Some(&auth));
    let failure =
        crate::tool_runtime::structured_execution::StructuredJobHandoffFailure::unresolved(
            &runtime.runner_registry,
            access.as_ref(),
            &job_id,
        )
        .await;
    let budget =
        crate::tool_runtime::structured_execution::StructuredExecutionBudget::resolve_process(
            Some(30),
        )
        .unwrap();
    let mut result = failure.into_tool_result(&format!("agent:{client}:repo"), budget);
    crate::tool_runtime::execution_admissions::annotate_execution_lifecycle_and_admission(
        &mut result,
        Some("handoff-req-1"),
        runtime.current_execution_admission_seq(),
    );
    assert_eq!(result.output["job_status"], "recovering");
    assert_eq!(result.output["lifecycle"], "running");
    assert_eq!(result.output["server_recovery_state"], "recovering");
    assert_eq!(result.output["terminal"], false);
}

#[test]
fn in_memory_admission_capacity_exhausted_does_not_evict_or_advance_watermark() {
    let store = crate::tool_runtime::execution_admissions::InMemoryExecutionAdmissions::default();
    let seq1 = store
        .admit_with_cap("p", "proj", "done-1", Some(0), "fp-1", 10, 4)
        .unwrap();
    store.record_completed_sync("p", "proj", "done-1", 11);
    let seq2 = store
        .admit_with_cap("p", "proj", "unc-1", Some(seq1), "fp-2", 12, 4)
        .unwrap();
    let seq3 = store
        .admit_with_cap("p", "proj", "unc-2", Some(seq2), "fp-3", 13, 4)
        .unwrap();
    assert_eq!((seq1, seq2, seq3), (1, 2, 3));

    // Trying to admit with cap=2 (all 2 slots pinned by admitted_uncertain) must fail
    // WITHOUT deleting evictable 'done-1' or advancing min_retained_seq.
    let err = store
        .admit_with_cap("p", "proj", "unc-3", Some(seq3), "fp-4", 14, 2)
        .expect_err("must reject when unresolved >= max_retained");
    assert_eq!(
        err,
        zxcz_store::AdmitExecutionRejection::CapacityExhausted {
            max_retained: 2,
            current_admission_seq: 3,
        }
    );

    let inspected = store
        .fence_with_cap("p", "proj", &[("done-1".to_string(), 0)], 15, 4)
        .unwrap();
    assert_eq!(inspected.min_retained_seq, 0);
    assert_eq!(inspected.items[0].status, "completed_sync");

    // Trigger real eviction of done-1 (cap=2 with completed rows) then saturate with
    // unresolved rows so stale evicted fence returns evicted_unknown with admission_seq=None.
    let store2 = crate::tool_runtime::execution_admissions::InMemoryExecutionAdmissions::default();
    let s1 = store2
        .admit_with_cap("p", "proj", "evict-me", Some(0), "fp-1", 10, 2)
        .unwrap();
    store2.record_completed_sync("p", "proj", "evict-me", 11);
    let s2 = store2
        .admit_with_cap("p", "proj", "u1", Some(s1), "fp-2", 12, 2)
        .unwrap();
    let s3 = store2
        .admit_with_cap("p", "proj", "u2", Some(s2), "fp-3", 13, 2)
        .unwrap();
    assert_eq!((s1, s2, s3), (1, 2, 3));

    let stale = store2
        .fence_with_cap("p", "proj", &[("evict-me".to_string(), 0)], 20, 2)
        .unwrap();
    assert_eq!(stale.current_admission_seq, 3);
    assert_eq!(stale.min_retained_seq, 2);
    assert_eq!(stale.items[0].status, "evicted_unknown");
    assert_eq!(stale.items[0].admission_seq, None);
    assert_eq!(stale.items[0].job_id, None);

    let err = store2
        .fence_with_cap("p", "proj", &[("cur-new".to_string(), 2)], 21, 2)
        .expect_err("current-window fence must fail when unresolved slots fill cap");
    assert!(
        err.starts_with("execution_admission_capacity_exhausted"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn early_execution_and_fence_failures_always_include_current_admission_seq() {
    use crate::tool_runtime::{RuntimeInfo, ToolRuntime};
    use std::sync::Arc;

    let (_tmp, db) = crate::test_support::test_db();
    let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
    let runtime = ToolRuntime::new(registry, Arc::new(RuntimeInfo::default()))
        .with_project_reference_database(db);
    let client_id = "early-seq-runner";
    let auth = shared_key_auth_context("alice");
    register_job_agent_for_auth(&runtime, client_id, "demo", &auth).await;
    let project = format!("agent:{client_id}:demo");

    // Advance admission sequence so we confirm real sequence propagation (not hardcoded 0).
    let fenced_ok = runtime
        .fence_execution_requests(
            project.clone(),
            vec![ExecutionFenceItem {
                client_request_id: "seed-fence".to_string(),
                sent_after_seq: 0,
            }],
            Some(&auth),
        )
        .await;
    assert!(fenced_ok.success, "{fenced_ok:?}");
    let expected_seq = fenced_ok.output["current_admission_seq"]
        .as_i64()
        .expect("current_admission_seq");
    assert!(expected_seq >= 1);

    // run_shell early failures: login+sh, command length/empty budget (zero timeout), unknown project via dispatch.
    let login_err = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(&project, Some(&auth)),
            "echo hi".to_string(),
            Some(10),
            None,
            None,
            None,
            Some(crate::tool_runtime::ExecutionShell::Sh),
            true,
            None,
            None,
            Some("req-login-err".to_string()),
            Some(expected_seq),
            Some(&auth),
        )
        .await;
    assert!(!login_err.success);
    assert_eq!(login_err.output["current_admission_seq"], expected_seq);
    assert_eq!(login_err.output["client_request_id"], "req-login-err");

    let budget_err = runtime
        .run_shell_with_contract_for_resource(
            runtime.resolve_project_input_for_auth(&project, Some(&auth)),
            "echo hi".to_string(),
            Some(0),
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            Some("req-budget-err".to_string()),
            Some(expected_seq),
            Some(&auth),
        )
        .await;
    assert!(!budget_err.success);
    assert_eq!(budget_err.output["current_admission_seq"], expected_seq);

    let shell_proj_err = runtime
        .dispatch_with_auth(
            ToolCall::RunShell {
                project: "agent:missing:proj".to_string(),
                command: "echo hi".to_string(),
                session_id: None,
                timeout_secs: Some(10),
                sync_wait_secs: None,
                cwd: None,
                purpose: None,
                shell: None,
                login: false,
                client_request_id: Some("req-missing-proj".to_string()),
                sent_after_seq: Some(expected_seq),
            },
            Some(&auth),
        )
        .await;
    assert!(!shell_proj_err.success);
    assert_eq!(shell_proj_err.output["current_admission_seq"], expected_seq);
    assert_eq!(
        shell_proj_err.output["client_request_id"],
        "req-missing-proj"
    );

    // run_process early failures: empty executable, zero timeout, unknown project.
    let target = runtime
        .resolve_project_input_for_auth(&project, Some(&auth))
        .await
        .unwrap();
    let proc_exec_err = runtime
        .run_process_with_contract_for_resource(
            target.clone(),
            String::new(),
            vec![],
            None,
            Some(10),
            None,
            None,
            None,
            None,
            None,
            Some("req-proc-empty".to_string()),
            Some(expected_seq),
            None,
            Some(&auth),
        )
        .await;
    assert!(!proc_exec_err.success);
    assert_eq!(proc_exec_err.output["current_admission_seq"], expected_seq);

    let proc_budget_err = runtime
        .run_process_with_contract_for_resource(
            target,
            "echo".to_string(),
            vec![],
            None,
            Some(0),
            None,
            None,
            None,
            None,
            None,
            Some("req-proc-budget".to_string()),
            Some(expected_seq),
            None,
            Some(&auth),
        )
        .await;
    assert!(!proc_budget_err.success);
    assert_eq!(
        proc_budget_err.output["current_admission_seq"],
        expected_seq
    );

    // fence_execution_requests failures: empty items, >32 items, bad id, negative seq, missing project.
    let fence_cases = [
        (project.clone(), vec![], Some(&auth), "invalid_arguments"),
        (
            project,
            (0..33)
                .map(|i| ExecutionFenceItem {
                    client_request_id: format!("req-{i}"),
                    sent_after_seq: 0,
                })
                .collect(),
            Some(&auth),
            "invalid_arguments",
        ),
        (
            format!("agent:{client_id}:demo"),
            vec![ExecutionFenceItem {
                client_request_id: "bad id with spaces".to_string(),
                sent_after_seq: 0,
            }],
            Some(&auth),
            "invalid_arguments",
        ),
        (
            format!("agent:{client_id}:demo"),
            vec![ExecutionFenceItem {
                client_request_id: "valid-id".to_string(),
                sent_after_seq: -1,
            }],
            Some(&auth),
            "invalid_arguments",
        ),
        (
            format!("agent:{client_id}:demo"),
            vec![ExecutionFenceItem {
                client_request_id: "future-seq-id".to_string(),
                sent_after_seq: expected_seq + 99,
            }],
            Some(&auth),
            "invalid_arguments",
        ),
        (
            "agent:missing:proj".to_string(),
            vec![ExecutionFenceItem {
                client_request_id: "valid-id".to_string(),
                sent_after_seq: 0,
            }],
            Some(&auth),
            "project_not_found",
        ),
    ];
    assert_eq!(
        crate::tool_runtime::execution_admissions::classify_fence_store_error(
            "invalid_sent_after_seq: sent_after_seq 99 exceeds current_admission_seq 1"
        ),
        "invalid_arguments"
    );
    assert_eq!(
        crate::tool_runtime::execution_admissions::classify_fence_store_error(
            "execution_admission_capacity_exhausted: all 4 admission slots are occupied"
        ),
        "execution_admission_capacity_exhausted"
    );
    assert_eq!(
        crate::tool_runtime::execution_admissions::classify_fence_store_error("sqlite busy"),
        "store_unavailable"
    );
    for (idx, (proj, items, case_auth, expected_kind)) in fence_cases.into_iter().enumerate() {
        let res = runtime
            .fence_execution_requests(proj, items, case_auth)
            .await;
        assert!(!res.success, "case {idx} should fail");
        assert_eq!(
            res.output["current_admission_seq"], expected_seq,
            "case {idx}: {res:?}"
        );
        assert!(
            res.output["error_kind"].is_string(),
            "case {idx} must include error_kind: {res:?}"
        );
        if expected_kind != "project_not_found" {
            assert_eq!(
                res.output["error_kind"], expected_kind,
                "case {idx}: {res:?}"
            );
        }
    }
}

#[test]
fn git_log_preserves_control_separators_in_commit_subject() {
    let repo = tempfile::tempdir().unwrap();
    run_git(repo.path(), &["init"]);
    std::fs::write(repo.path().join("a.txt"), "hello\n").unwrap();
    run_git(repo.path(), &["add", "a.txt"]);
    let tricky_subject = "feat: keep\u{1f}unit\u{1e}record separators intact";
    run_git(repo.path(), &["commit", "-m", tricky_subject]);

    let stdout = git_log_stdout(repo.path(), 5, 0);
    let head_commit = run_git(repo.path(), &["rev-parse", "HEAD"]);
    let (commits, truncated) = parse_git_log_commits(
        stdout
            .strip_suffix(&format!("__WEBCODEX_GIT_LOG_HEAD__={head_commit}\0"))
            .expect("snapshot marker must be NUL-terminated"),
        5,
    )
    .expect("control separators in subject must not break NUL framing");
    assert!(!truncated);
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0]["hash"], head_commit);
    assert_eq!(commits[0]["subject"], tricky_subject);
}

#[tokio::test]
async fn concurrent_same_client_request_id_run_shell_returns_duplicate_immediately() {
    use crate::tool_runtime::{RuntimeInfo, ToolRuntime};
    use std::sync::Arc;
    use std::time::Duration;

    let (_tmp, db) = crate::test_support::test_db();
    let registry = Arc::new(crate::runner_http::RunnerRegistry::default());
    let runtime = Arc::new(
        ToolRuntime::new(registry, Arc::new(RuntimeInfo::default()))
            .with_project_reference_database(db)
            .with_structured_execution_sync_wait(Duration::from_secs(5)),
    );
    let client_id = "concurrent-dup-runner";
    let auth = shared_key_auth_context("alice");
    register_job_agent_for_auth(&runtime, client_id, "demo", &auth).await;
    let project = format!("agent:{client_id}:demo");

    let make_call = || ToolCall::RunShell {
        project: project.clone(),
        command: "sleep 30".to_string(),
        session_id: None,
        timeout_secs: Some(30),
        sync_wait_secs: Some(5),
        cwd: None,
        purpose: None,
        shell: None,
        login: false,
        client_request_id: Some("req-concurrent-dup-1".to_string()),
        sent_after_seq: Some(0),
    };

    let rt1 = Arc::clone(&runtime);
    let auth1 = auth.clone();
    let call1 = make_call();
    let first = tokio::spawn(async move { rt1.dispatch_with_auth(call1, Some(&auth1)).await });

    let principal =
        crate::tool_runtime::execution_admissions::execution_admission_principal_partition(Some(
            &auth,
        ))
        .unwrap();
    let mut job_id = None;
    for _ in 0..50 {
        if let Ok(Some(existing)) =
            runtime.lookup_execution_admission_durable(&principal, &project, "req-concurrent-dup-1")
        {
            if existing.job_id.is_some() {
                job_id = existing.job_id;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let expected_job_id = job_id.expect("first call recorded durable job_id");

    // Second concurrent call with the SAME client_request_id must return
    // duplicate_client_request_id + job_id immediately without waiting behind
    // the first call's sync_wait_secs or hitting lock timeout.
    let second = tokio::time::timeout(
        Duration::from_secs(1),
        runtime.dispatch_with_auth(make_call(), Some(&auth)),
    )
    .await
    .expect("second call must not block behind first call's sync_wait");
    assert!(!second.success, "{second:?}");
    assert_eq!(second.output["failure_kind"], "duplicate_client_request_id");
    assert_eq!(second.output["job_id"], expected_job_id);
    assert_eq!(second.output["admission_state"], "job_assigned");

    first.abort();
}

#[tokio::test]
async fn concurrent_duplicate_run_shell_and_fence_never_double_dispatches() {
    use crate::runner_protocol::RunnerPollRequest;
    use std::time::Duration;

    let (_dir, db_path) = {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fence-race.db");
        (dir, path)
    };
    let mut runtime = test_runtime();
    runtime.project_reference_db = Some(std::sync::Arc::new(
        zxcz_store::Database::open(&db_path).unwrap(),
    ));
    runtime.structured_execution_sync_wait = Duration::from_secs(5);
    let runtime = std::sync::Arc::new(runtime);
    let auth = shared_key_auth_context("phase2b-fence-race");
    register_job_agent_for_auth(&runtime, "race-runner", "demo", &auth).await;
    let project = "agent:race-runner:demo".to_string();
    let runner_instance_id = runtime
        .runner_registry
        .get_runner_view("race-runner")
        .await
        .unwrap()
        .runner_instance_id;

    let drain_runner_queue = |rt: &crate::tool_runtime::ToolRuntime, inst: &str| {
        let registry = rt.runner_registry.clone();
        let inst = inst.to_string();
        async move {
            let mut requests = Vec::new();
            while let Some(req) = registry
                .poll(RunnerPollRequest {
                    client_id: "race-runner".to_string(),
                    runner_instance_id: inst.clone(),
                })
                .await
                .unwrap()
            {
                requests.push(req);
            }
            requests
        }
    };

    let run_one = |req_id: &str, sent_after_seq: i64| {
        let (rt, auth, project, req_id) = (
            runtime.clone(),
            auth.clone(),
            project.clone(),
            req_id.to_string(),
        );
        tokio::spawn(async move {
            rt.run_shell_with_contract_for_resource(
                rt.resolve_project_input_for_auth(&project, Some(&auth)),
                "sleep 5".to_string(),
                Some(30),
                Some(5),
                None,
                None,
                None,
                false,
                None,
                None,
                Some(req_id),
                Some(sent_after_seq),
                Some(&auth),
            )
            .await
        })
    };

    let fence_one = |req_id: &str, sent_after_seq: i64| {
        runtime.fence_execution_requests(
            project.clone(),
            vec![ExecutionFenceItem {
                client_request_id: req_id.to_string(),
                sent_after_seq,
            }],
            Some(&auth),
        )
    };

    // Order A (fence wins): fence installs tombstone before concurrent run_shell
    // calls arrive -> actual Runner queue must receive ZERO requests.
    let seq_a = runtime.current_execution_admission_seq();
    let fence_a = fence_one("req-fence-first", seq_a).await;
    assert!(fence_a.success, "{:?}", fence_a.error);
    assert_eq!(fence_a.output["items"][0]["status"], "fenced_not_admitted");
    assert!(fence_a.output["current_admission_seq"].is_i64());

    let (late_1, late_2) = tokio::join!(
        run_one("req-fence-first", seq_a),
        run_one("req-fence-first", seq_a),
    );
    for res in [late_1.unwrap(), late_2.unwrap()] {
        assert!(!res.success);
        assert_eq!(res.output["failure_kind"], "execution_request_fenced");
        assert_eq!(res.output["command_started"], false);
        assert!(res.output["current_admission_seq"].is_i64());
    }
    assert!(
        drain_runner_queue(&runtime, &runner_instance_id)
            .await
            .is_empty(),
        "fenced_not_admitted must enqueue zero requests on the Runner queue"
    );

    // Order B (shell wins, concurrent window): start s1, wait until its durable
    // job_id is recorded while s1 is STILL awaiting sync handoff, then issue a
    // concurrent duplicate run_shell and fence_execution_requests in parallel.
    let seq_b = runtime.current_execution_admission_seq();
    let principal =
        crate::tool_runtime::execution_admissions::execution_admission_principal_partition(Some(
            &auth,
        ))
        .unwrap();
    let s1 = run_one("req-shell-first", seq_b);
    let expected_job_id = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(Some(existing)) =
                runtime.lookup_execution_admission_durable(&principal, &project, "req-shell-first")
            {
                if let Some(job_id) = existing.job_id {
                    return job_id;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("s1 recorded durable job_id while in-flight");
    assert!(!s1.is_finished(), "s1 must still be awaiting sync handoff");

    let (dup_res, fence_b) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            run_one("req-shell-first", seq_b),
            fence_one("req-shell-first", seq_b),
        )
    })
    .await
    .expect("duplicate and fence must not block behind s1 sync wait");
    assert!(!s1.is_finished(), "both must return before s1 sync handoff");
    let dup_res = dup_res.unwrap();
    assert!(!dup_res.success && dup_res.output["job_id"] == expected_job_id);
    assert_eq!(
        dup_res.output["failure_kind"],
        "duplicate_client_request_id"
    );
    assert!(dup_res.output["current_admission_seq"].is_i64());

    assert!(fence_b.success, "{:?}", fence_b.error);
    assert_eq!(fence_b.output["items"][0]["status"], "job_assigned");
    assert_eq!(fence_b.output["items"][0]["job_id"], expected_job_id);

    let queued = drain_runner_queue(&runtime, &runner_instance_id).await;
    assert_eq!(queued.len(), 1, "Runner queue must contain 1 start_job");
    assert_eq!(queued[0].kind, "start_job");
    assert_eq!(queued[0].job_id.as_deref(), Some(expected_job_id.as_str()));
    assert!(
        !s1.is_finished(),
        "s1 must still be in sync wait before abort"
    );

    s1.abort();
    match s1.await {
        Ok(res) => assert!(res.success && res.output["job_id"] == expected_job_id),
        Err(err) => assert!(err.is_cancelled()),
    }
}
