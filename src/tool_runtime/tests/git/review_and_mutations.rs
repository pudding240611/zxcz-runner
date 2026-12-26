#[tokio::test]
async fn review_snapshot_identity_fences_index_only_changes() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("a.txt"), "base\n").unwrap();
    git_test_command_ok(tmp.path(), "git add a.txt && git commit -m base");
    fs::write(tmp.path().join("a.txt"), "worktree\n").unwrap();
    let runtime = test_runtime();
    let project =
        register_structured_git_agent_at_path(&runtime, "review-index-fence", "repo", tmp.path())
            .await;
    let index_before = fs::read(tmp.path().join(".git/index")).unwrap();
    let unstaged = observe_review_source(&runtime, &project).await;
    assert_eq!(
        index_before,
        fs::read(tmp.path().join(".git/index")).unwrap()
    );
    assert_eq!(unstaged, observe_review_source(&runtime, &project).await);
    git_test_command_ok(tmp.path(), "git add a.txt");
    let staged_index = fs::read(tmp.path().join(".git/index")).unwrap();
    let staged = observe_review_source(&runtime, &project).await;
    assert_eq!(staged_index, fs::read(tmp.path().join(".git/index")).unwrap());
    assert_eq!(unstaged["head_commit"], staged["head_commit"]);
    assert_eq!(unstaged["frozen_tree"], staged["frozen_tree"]);
    assert_ne!(
        unstaged, staged,
        "staging must invalidate cached review metadata"
    );

    fs::write(tmp.path().join("a.txt"), "index-one\n").unwrap();
    git_test_command_ok(tmp.path(), "git add a.txt");
    fs::write(tmp.path().join("a.txt"), "worktree\n").unwrap();
    let first = observe_review_source(&runtime, &project).await;
    fs::write(tmp.path().join("a.txt"), "index-two\n").unwrap();
    git_test_command_ok(tmp.path(), "git add a.txt");
    fs::write(tmp.path().join("a.txt"), "worktree\n").unwrap();
    let second = observe_review_source(&runtime, &project).await;
    assert_eq!(first["frozen_tree"], second["frozen_tree"]);
    assert_ne!(
        first, second,
        "equal MM status still needs staged object identity"
    );
}

#[tokio::test]
async fn review_snapshot_status_fingerprint_keeps_large_status_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    for n in 0..1024 {
        fs::write(
            tmp.path().join(format!("{n:04}-{}.txt", "x".repeat(96))),
            "content\n",
        )
        .unwrap();
    }
    let runtime = test_runtime();
    let project =
        register_structured_git_agent_at_path(&runtime, "review-large-status", "repo", tmp.path())
            .await;
    let source = observe_review_source(&runtime, &project).await;
    assert!(
        source["head_commit"].is_null(),
        "unborn HEAD stays supported"
    );
    assert!(source["status_fingerprint"].as_str().is_some());
    assert!(serde_json::to_vec(&source).unwrap().len() < 512);
    assert!(
        !tmp.path().join(".git/index").exists(),
        "observation must not create the real index"
    );
}

#[tokio::test]
async fn review_snapshot_identity_fences_branch_only_changes() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    fs::write(tmp.path().join("a.txt"), "base\n").unwrap();
    git_test_command_ok(tmp.path(), "git add a.txt && git commit -m base");
    let runtime = test_runtime();
    let project =
        register_structured_git_agent_at_path(&runtime, "review-branch-fence", "repo", tmp.path())
            .await;
    let before = observe_review_source(&runtime, &project).await;
    git_test_command_ok(tmp.path(), "git switch -c review-other-branch");
    let after = observe_review_source(&runtime, &project).await;
    assert_eq!(before["head_commit"], after["head_commit"]);
    assert_eq!(before["frozen_tree"], after["frozen_tree"]);
    assert_ne!(
        before, after,
        "branch changes must invalidate cached branch metadata"
    );
}

fn start_review_page(
    runtime: &ToolRuntime,
    project: &str,
    continuation: Option<String>,
) -> tokio::task::JoinHandle<ToolResult> {
    let runtime = runtime.clone();
    let project = project.to_string();
    tokio::spawn(async move {
        runtime
            .review_changes(
                project,
                None,
                webcodex_tool_contracts::tool_call::GitReviewScopeInput::Workspace,
                None,
                None,
                Some(1),
                None,
                None,
                continuation,
                None,
            )
            .await
    })
}

fn review_paging_repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(tmp.path().join(name), "base\n").unwrap();
    }
    git_test_command_ok(
        tmp.path(),
        "git add a.txt b.txt c.txt && git commit -m base",
    );
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(tmp.path().join(name), "changed\n").unwrap();
    }
    tmp
}

#[tokio::test]
async fn review_snapshot_next_call_omits_absent_optional_arguments() {
    let tmp = review_paging_repo();
    let runtime = test_runtime();
    let project =
        register_structured_git_agent_at_path(&runtime, "review-next-call", "repo", tmp.path())
            .await;
    let schema = registered_tool_specs()
        .into_iter()
        .find(|spec| spec.name == "review_changes")
        .unwrap()
        .input_schema;
    let mut continuation = None;
    for page in 0..3 {
        let task = start_review_page(&runtime, &project, continuation);
        let result = collect_review_task(&runtime, "review-next-call", task).await;
        assert!(result.success, "{result:?}");
        if page == 2 {
            assert!(result.output["continuation"].is_null(), "{result:?}");
            break;
        }
        let arguments = &result.output["next_call"]["arguments"];
        for (key, value) in arguments.as_object().unwrap() {
            assert!(
                !value.is_null(),
                "generated next_call violates non-null schema: {key}"
            );
        }
        crate::test_support::validate_schema_instance_for_test(arguments, &schema)
            .unwrap_or_else(|error| panic!("next_call is not directly callable: {error}"));
        ToolCall::from_tool_name("review_changes", arguments.clone()).unwrap();
        continuation = Some(arguments["continuation"].as_str().unwrap().to_string());
    }
}

#[tokio::test]
async fn review_snapshot_continuation_rechecks_source_after_diff() {
    let tmp = review_paging_repo();
    let runtime = test_runtime();
    let client = "review-page-race";
    let project = register_structured_git_agent_at_path(&runtime, client, "repo", tmp.path()).await;
    let first = collect_review_task(
        &runtime,
        client,
        start_review_page(&runtime, &project, None),
    )
    .await;
    assert!(first.success, "{first:?}");
    let continuation = first.output["continuation"].as_str().unwrap().to_string();
    let next = start_review_page(&runtime, &project, Some(continuation));
    let mut diff = wait_for_patch_agent_request(&runtime, client).await;
    let script = &mut diff.script.as_mut().unwrap().script;
    // The immutable page and trailing live identity check now share one Runner
    // request. Inject the branch change between those stages, not after the
    // entire observation has already finished on the Runner.
    let marker = "printf 'WEBCODEX_REVIEW_FINAL_FENCE";
    assert!(script.contains(marker));
    *script = script.replacen(marker,
        "git switch -c review-concurrent-branch >/dev/null 2>&1\nprintf 'WEBCODEX_REVIEW_FINAL_FENCE", 1);
    complete_agent_request_by_running_locally(&runtime, client, diff).await;
    let result = collect_review_task(&runtime, client, next).await;
    assert!(!result.success, "{result:?}");
    assert_eq!(result.output["reason_code"], "snapshot_stale");
    assert!(result.output["diff"].is_null());
}

#[tokio::test]
async fn git_restore_paths_restores_tracked_filename_containing_target() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    commit_file(
        tmp.path(),
        "SMOKE_TARGET.txt",
        "original\n",
        "track smoke target",
    );
    fs::write(tmp.path().join("SMOKE_TARGET.txt"), "modified\n").unwrap();

    let runtime = test_runtime();
    let project = register_structured_git_agent_at_path(
        &runtime,
        "restore-target-substring",
        "repo",
        tmp.path(),
    )
    .await;
    let restore = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .git_restore_paths(project, vec!["SMOKE_TARGET.txt".to_string()])
                .await
        }
    });

    let request = wait_for_patch_agent_request(&runtime, "restore-target-substring").await;
    assert_eq!(request.kind, "run_process");
    assert!(request.command.is_empty());
    let process = request.process.as_ref().expect("typed git restore process");
    assert_eq!(process.executable, "git");
    assert_eq!(
        process.args,
        ["--literal-pathspecs", "restore", "--", "SMOKE_TARGET.txt"].map(str::to_string)
    );
    complete_agent_request_by_running_locally(&runtime, "restore-target-substring", request).await;

    let result = restore.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        fs::read_to_string(tmp.path().join("SMOKE_TARGET.txt"))
            .unwrap()
            .replace("\r\n", "\n"),
        "original\n"
    );
    let (exit_code, stdout, stderr, _) = run_command_sync("git status --porcelain", tmp.path(), 30);
    assert_eq!(exit_code, 0, "git status failed: {stderr}");
    assert!(stdout.is_empty(), "worktree should be clean: {stdout}");
}

#[tokio::test]
async fn git_path_mutations_pass_shell_sensitive_paths_as_literal_argv() {
    let tmp = tempfile::tempdir().unwrap();
    init_git_repo(tmp.path());
    let tracked = [
        "space name.txt",
        "quote'name.txt",
        "amp&semi;.txt",
        "dollar$(literal).txt",
    ];
    for path in tracked {
        commit_file(tmp.path(), path, "original\n", &format!("track {path}"));
        fs::write(tmp.path().join(path), "modified\n").unwrap();
    }

    let runtime = test_runtime();
    let project =
        register_structured_git_agent_at_path(&runtime, "literal-git-paths", "repo", tmp.path())
            .await;
    let restore_paths = tracked.map(str::to_string).to_vec();
    let restore = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let restore_paths = restore_paths.clone();
        async move { runtime.git_restore_paths(project, restore_paths).await }
    });
    let request = wait_for_patch_agent_request(&runtime, "literal-git-paths").await;
    assert_eq!(request.kind, "run_process");
    let process = request.process.as_ref().expect("typed git restore process");
    assert_eq!(process.executable, "git");
    let mut expected = vec![
        "--literal-pathspecs".to_string(),
        "restore".to_string(),
        "--".to_string(),
    ];
    expected.extend(restore_paths.iter().cloned());
    assert_eq!(process.args, expected);
    complete_agent_request_by_running_locally(&runtime, "literal-git-paths", request).await;
    assert!(restore.await.unwrap().success);
    for path in tracked {
        assert_eq!(
            fs::read_to_string(tmp.path().join(path))
                .unwrap()
                .replace("\r\n", "\n"),
            "original\n"
        );
    }

    let untracked = [
        "untracked space.txt",
        "untracked'quote.txt",
        "untracked&semi;.txt",
        "untracked$(literal).txt",
    ];
    for path in untracked {
        fs::write(tmp.path().join(path), "remove me\n").unwrap();
    }
    let discard_paths = untracked.map(str::to_string).to_vec();
    let discard = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let discard_paths = discard_paths.clone();
        async move { runtime.discard_untracked(project, discard_paths).await }
    });
    let request = wait_for_patch_agent_request(&runtime, "literal-git-paths").await;
    assert_eq!(request.kind, "run_process");
    let process = request.process.as_ref().expect("typed git clean process");
    assert_eq!(process.executable, "git");
    let mut expected = vec![
        "--literal-pathspecs".to_string(),
        "clean".to_string(),
        "-f".to_string(),
        "--".to_string(),
    ];
    expected.extend(discard_paths.iter().cloned());
    assert_eq!(process.args, expected);
    complete_agent_request_by_running_locally(&runtime, "literal-git-paths", request).await;
    assert!(discard.await.unwrap().success);
    for path in untracked {
        assert!(
            !tmp.path().join(path).exists(),
            "{path} should be removed literally"
        );
    }
}

#[tokio::test]
async fn git_restore_stays_sync_on_structured_job_capable_runner() {
    let runtime = runtime_with_agent_project("restore-sync-job-capable");
    register_agent(
        &runtime,
        "restore-sync-job-capable",
        None,
        RunnerCapabilities {
            shell: true,
            git: true,
            jobs: true,
            async_jobs: true,
            structured_process_argv: true,
            structured_execution_jobs: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("restore-sync-job-capable");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .git_restore_paths(project, vec!["safe.txt".to_string()])
                .await
        }
    });

    let request = wait_for_patch_agent_request(&runtime, "restore-sync-job-capable").await;
    assert_eq!(request.kind, "run_process");
    assert!(request.job_id.is_none());
    assert!(request.command.is_empty());
    let process = request.process.as_ref().expect("typed git restore process");
    assert_eq!(process.executable, "git");
    assert_eq!(
        process.args,
        ["--literal-pathspecs", "restore", "--", "safe.txt"].map(str::to_string)
    );
    complete_patch_agent_request(
        &runtime,
        "restore-sync-job-capable",
        &request.request_id,
        0,
        "",
        "",
    )
    .await;

    let result = task.await.unwrap();
    assert!(result.success, "{:?}", result.error);
    assert_eq!(result.output["restored_paths"], json!(["safe.txt"]));
    assert!(
        probe_patch_agent_request(&runtime, "restore-sync-job-capable")
            .await
            .is_none()
    );
}

#[tokio::test]
async fn git_restore_replacement_after_dispatch_reports_outcome_unknown_without_retry() {
    let runtime = runtime_with_agent_project("restore-uncertain");
    register_agent(
        &runtime,
        "restore-uncertain",
        None,
        RunnerCapabilities {
            shell: true,
            git: true,
            structured_process_argv: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id("restore-uncertain");
    let task = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .git_restore_paths(project, vec!["safe.txt".to_string()])
                .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, "restore-uncertain").await;
    assert_eq!(request.kind, "run_process");

    runtime
        .runner_registry
        .set_last_seen_for_test("restore-uncertain", chrono::Utc::now().timestamp() - 120)
        .await;
    register_agent_with_instance(
        &runtime,
        "restore-uncertain",
        "inst-b",
        None,
        RunnerCapabilities {
            shell: true,
            git: true,
            structured_process_argv: true,
            ..Default::default()
        },
    )
    .await;

    let result = task.await.unwrap();
    assert!(!result.success);
    assert_eq!(result.output["execution_state"], "outcome_unknown");
    assert_eq!(result.output["failure_kind"], "outcome_unknown");
    let retry = probe_agent_request_for_instance(&runtime, "restore-uncertain", "inst-b").await;
    assert!(
        retry.is_none(),
        "uncertain mutation must not be retried: {retry:?}"
    );
}
