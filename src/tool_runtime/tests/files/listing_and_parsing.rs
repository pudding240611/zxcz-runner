
#[tokio::test]
async fn list_project_files_pages_complete_source_without_gap_or_duplicate() {
    let stdout = "zeta.txt\nsrc/\nREADME.md\nCargo.toml\n.alpha\n";

    let first = run_list_project_files_page("list-files-pages", stdout, 2, 0).await;
    assert!(first.success, "{:?}", first.error);
    assert_eq!(first.output["returned"], 2);
    assert_eq!(first.output["total_entries"], 5);
    assert_eq!(first.output["offset"], 0);
    assert_eq!(first.output["next_offset"], 2);
    assert_eq!(first.output["truncated"], true);

    let second = run_list_project_files_page(
        "list-files-pages",
        stdout,
        2,
        first.output["next_offset"].as_u64().unwrap() as usize,
    )
    .await;
    assert_eq!(second.output["returned"], 2);
    assert_eq!(second.output["next_offset"], 4);

    let final_page = run_list_project_files_page(
        "list-files-pages",
        stdout,
        2,
        second.output["next_offset"].as_u64().unwrap() as usize,
    )
    .await;
    assert_eq!(final_page.output["returned"], 1);
    assert_eq!(final_page.output["next_offset"], Value::Null);
    assert_eq!(final_page.output["truncated"], false);

    let reconstructed = first.output["entries"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second.output["entries"].as_array().unwrap())
        .chain(final_page.output["entries"].as_array().unwrap())
        .map(|entry| entry["path"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        reconstructed,
        vec![".alpha", "Cargo.toml", "README.md", "src", "zeta.txt"]
    );

    let past_end = run_list_project_files_page("list-files-pages", stdout, 2, 99).await;
    assert!(past_end.success);
    assert_eq!(past_end.output["returned"], 0);
    assert_eq!(past_end.output["total_entries"], 5);
    assert_eq!(past_end.output["offset"], 99);
    assert_eq!(past_end.output["next_offset"], Value::Null);
    assert_eq!(past_end.output["truncated"], false);
}

#[tokio::test]
async fn list_project_files_fails_closed_when_runner_retained_source_is_incomplete() {
    let stdout = "[output truncated to last 262144 bytes]\nzeta.txt\nsrc/\n";
    let result = run_list_project_files_page("list-files-retained-tail", stdout, 200, 0).await;
    assert!(!result.success);
    assert_eq!(result.output["error_kind"], "source_incomplete");
    assert_eq!(
        result.output["reason_code"],
        "runner_result_retention_truncated"
    );
    assert!(result.output.get("next_offset").is_none());
    assert!(result.output.get("total_entries").is_none());
}

#[test]
fn parse_file_list_entries_is_sorted_and_unicode_safe() {
    let stdout = "zeta.txt\nsrc/\nREADME [draft].md\r\n.alpha\n目录/\n";
    assert_eq!(
        parse_file_list_entries(stdout),
        vec![
            (".alpha", false),
            ("README [draft].md", false),
            ("src", true),
            ("zeta.txt", false),
            ("目录", true),
        ],
    );
}

#[test]
fn list_project_files_model_budget_preserves_cursor_across_deep_paths() {
    use webcodex_core::directory_page::DirectoryPageRequest;

    const BUDGET: usize = 64 * 1024;
    let segment = ["目录".repeat(40), "界".repeat(75), "子".repeat(75)].join("/");
    let parent = format!("{segment}/{segment}");
    let names: Vec<_> = (0..500).map(|i| format!("file-{i:03}-\"{}.rs", "x".repeat(75))).collect();
    let mut offset = 0;
    let mut largest = 0;
    let mut pages = 0;
    loop {
        let request = DirectoryPageRequest { offset, limit: 500 };
        let result = list_project_files_page_result(
            "agent:list-budget:demo", &parent, &request, names.len(),
            names.iter().skip(offset).map(|name| (name.as_str(), false)),
        );
        assert!(result.success, "{:?}", result.error);
        let encoded = serde_json::to_vec(&result).unwrap().len();
        largest = largest.max(encoded);
        assert!(encoded < BUDGET);
        pages += 1;
        let entries = result.output["entries"].as_array().unwrap();
        assert!(!entries.is_empty());
        for (entry, name) in entries.iter().zip(&names[offset..]) {
            assert_eq!(entry["path"], format!("{parent}/{name}"));
        }
        offset += entries.len();
        assert_eq!(result.output["total_entries"], names.len());
        if offset == names.len() {
            assert_eq!(result.output["next_offset"], Value::Null);
            assert_eq!(result.output["truncated"], false);
            break;
        }
        assert_eq!(result.output["next_offset"], offset);
        assert_eq!(result.output["next_call"]["arguments"]["offset"], offset);
        assert_eq!(result.output["next_call"]["arguments"]["path"], parent);
        assert_eq!(result.output["truncated"], true);
    }
    assert!(pages > 1);
    let unbounded_path_bytes: usize = names.iter().map(|name| name.len() + parent.len() + 1).sum();
    eprintln!("DIRECTORY_MODEL_PAGE entries={} pages={pages} largest_result_bytes={largest} uncapped_path_bytes={unbounded_path_bytes}", names.len());
}

#[test]
fn validate_project_relative_path_rejects_absolute_and_parent_traversal() {
    assert!(validate_project_relative_path(".").is_ok());
    assert!(validate_project_relative_path("src").is_ok());
    assert!(validate_project_relative_path("src/main.rs").is_ok());
    assert!(validate_project_relative_path("/etc").is_err());
    assert!(validate_project_relative_path("../outside").is_err());
    assert!(validate_project_relative_path("src/../../outside").is_err());
    assert!(validate_project_relative_path("src\0main.rs").is_err());
}

#[test]
fn parse_search_matches_is_bounded_and_strips_dot_slash() {
    let stdout = "{\"webcodex_search\":{\"backend\":\"rg\"}}\n./src/main.rs:10:fn main() {}\n./src/lib.rs:3:pub fn x()\n./src/a:1:1\n";
    let options = SearchOptions::normalize(SearchProjectTextsQuery {
        limit: Some(2),
        ..raw_search_request()
    })
    .unwrap();
    let result = search_project_text_output("demo", &options, stdout, Some(0), "");
    let matches = result.output["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(result.output["truncated"], true);
    assert_eq!(matches[0]["path"], "src/main.rs");
    assert_eq!(matches[0]["line"], 10);
    assert_eq!(matches[0]["preview"], "fn main() {}");
    assert_eq!(matches[0]["context_before"], json!([]));
    assert_eq!(matches[0]["context_after"], json!([]));
    assert_eq!(
        matches[0]["read_hint"],
        json!({"path": "src/main.rs", "start_line": 1, "limit": 80})
    );
    assert_eq!(matches[1]["path"], "src/lib.rs");
    assert_eq!(
        matches[1]["read_hint"],
        json!({"path": "src/lib.rs", "start_line": 1, "limit": 80})
    );
}

#[test]
fn search_match_read_hint_is_deterministic_and_centers_later_matches() {
    let stdout =
        "{\"webcodex_search\":{\"backend\":\"rg\"}}\nsrc/lib.rs:42:needle\nsrc/lib.rs:120:later\n";
    let options = SearchOptions::normalize(SearchProjectTextsQuery {
        limit: Some(10),
        ..raw_search_request()
    })
    .unwrap();
    let result = search_project_text_output("demo", &options, stdout, Some(0), "");
    let matches = result.output["matches"].as_array().unwrap();
    assert_eq!(
        matches[0]["read_hint"],
        json!({"path": "src/lib.rs", "start_line": 22, "limit": 80})
    );
    assert_eq!(
        matches[1]["read_hint"],
        json!({"path": "src/lib.rs", "start_line": 100, "limit": 80})
    );
}

#[test]
fn parse_search_matches_skips_lines_without_line_number() {
    // Binary file matches or malformed lines are skipped, not counted.
    let stdout = "{\"webcodex_search\":{\"backend\":\"rg\"}}\nbinary:file\nsrc/main.rs:5:hit\n";
    let options = SearchOptions::normalize(SearchProjectTextsQuery {
        limit: Some(10),
        ..raw_search_request()
    })
    .unwrap();
    let result = search_project_text_output("demo", &options, stdout, Some(0), "");
    let matches = result.output["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["path"], "src/main.rs");
}

#[test]
fn parse_search_matches_drops_claude_worktree_records() {
    let stdout = concat!(
        "{\"webcodex_search\":{\"backend\":\"native\"}}\n",
        ".claude/worktrees/stale/src/lib.rs:1:needle stale\n",
        "src/lib.rs:1:needle active\n",
    );
    let options = SearchOptions::normalize(SearchProjectTextsQuery {
        limit: Some(10),
        ..raw_search_request()
    })
    .unwrap();
    let result = search_project_text_output("demo", &options, stdout, Some(0), "");
    let matches = result.output["matches"].as_array().unwrap();

    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["path"], "src/lib.rs");
    assert_eq!(matches[0]["preview"], "needle active");
}


async fn native_directory_listing_result(stdout: &str, offset: usize, limit: usize) -> ToolResult {
    let client = "native-directory-page";
    let runtime = runtime_with_agent_project(client);
    register_agent(&runtime, client, None, RunnerCapabilities {
        file_read: true, file_list_page: true, ..Default::default()
    }).await;
    let project = agent_test_project_id(client);
    let task = tokio::spawn({ let runtime = runtime.clone(); async move {
        runtime.list_project_files(project, Some("src".into()), Some(limit), Some(offset)).await
    }});
    let request = wait_for_patch_agent_request(&runtime, client).await;
    assert_eq!(request.kind, "file_list_page");
    assert_eq!(request.path.as_deref(), Some("src"));
    assert_eq!(serde_json::from_str::<Value>(request.content.as_deref().unwrap()).unwrap(),
        json!({"offset":offset, "limit":limit}));
    complete_patch_agent_request(&runtime, client, &request.request_id, 0, stdout, "").await;
    task.await.unwrap()
}

#[tokio::test]
async fn list_project_files_native_page_is_not_sliced_twice_and_next_call_is_exact() {
    let page = json!({"offset":200, "total_entries":3000,
        "entries":[{"name":"a\nb.rs", "directory":false},{"name":"nested", "directory":true}],
        "next_offset":202});
    let result = native_directory_listing_result(&page.to_string(), 200, 2).await;
    assert!(result.success, "{result:?}");
    assert_eq!(result.output["entries"], json!([
        {"path":"src/a\nb.rs","kind":"file"},{"path":"src/nested","kind":"dir"}]));
    assert_eq!(result.output["total_entries"], 3000);
    assert_eq!(result.output["returned"], 2);
    let next = &result.output["next_call"];
    assert_eq!(next["arguments"]["offset"], 202);
    assert_eq!(next["arguments"]["path"], "src");
    assert_eq!(next["arguments"]["limit"], 2);
    webcodex_tool_contracts::test_support::validate_generated_tool_call_against_registered_input_schema(next).unwrap();
}

#[tokio::test]
async fn list_project_files_rejects_malformed_native_page_without_legacy_replay() {
    for page in [
        json!({"offset":0,"total_entries":20,"entries":[{"name":"../escape","directory":false}],"next_offset":1}),
        json!({"offset":1,"total_entries":20,"entries":[{"name":"a","directory":false}],"next_offset":2}),
        json!({"offset":0,"total_entries":20,"entries":[],"next_offset":0}),
        json!({"offset":0,"total_entries":20,"entries":[{"name":"a","directory":false}],"next_offset":null}),
    ] {
        let result = native_directory_listing_result(&page.to_string(),0,2).await;
        assert!(!result.success, "{result:?}");
        assert_eq!(result.output["reason_code"], "invalid_directory_page");
        assert!(result.output.get("entries").is_none());
        assert!(result.output.get("next_call").is_none());
    }
}


#[tokio::test]
async fn list_project_files_native_operation_requires_current_runner_capability() {
    let client = "directory-old-runner"; let runtime = runtime_with_agent_project(client);
    register_agent(&runtime, client, None, RunnerCapabilities { file_read:true, ..Default::default() }).await;
    let body: crate::runner_protocol::ShellFileOpRequest = serde_json::from_value(json!({
        "op":"list_page","client_id":client,"path":".","content":"{\"offset\":0,\"limit\":2}",
        "create_dirs":false,"wait_timeout_secs":30
    })).unwrap();
    let error = runtime.runner_registry.enqueue_file_op(body,"fixture".into()).await.unwrap_err();
    assert!(error.contains("capability_unavailable"),"{error}");
    assert!(probe_patch_agent_request(&runtime, client).await.is_none(),"unsupported native operation must not be queued");
}

#[tokio::test]
async fn list_project_files_native_page_respects_wire_and_model_byte_budgets() {
    let client = "native-directory-budget";
    let runtime = runtime_with_agent_project(client);
    register_agent(
        &runtime,
        client,
        None,
        RunnerCapabilities {
            file_read: true,
            file_list_page: true,
            ..Default::default()
        },
    )
    .await;
    let project = agent_test_project_id(client);

    // Deep prefix shrinks wire_request.limit below caller limit=500, and long
    // entry names further shorten the page under the 64 KiB model budget.
    let deep_parent = "d/".repeat(400);
    let deep_parent = deep_parent.trim_end_matches('/').to_string();
    let task = tokio::spawn({
        let runtime = runtime.clone();
        let project = project.clone();
        let deep_parent = deep_parent.clone();
        async move {
            runtime
                .list_project_files(project, Some(deep_parent), Some(500), Some(0))
                .await
        }
    });
    let request = wait_for_patch_agent_request(&runtime, client).await;
    let wire_req: Value = serde_json::from_str(request.content.as_deref().unwrap()).unwrap();
    let wire_limit = wire_req["limit"].as_u64().unwrap() as usize;
    assert!(wire_limit >= 1 && wire_limit < 500, "wire_req={wire_req}");
    let entries: Vec<Value> = (0..wire_limit)
        .map(|i| {
            json!({
                "name": format!("entry-{i:03}-{}.rs", "x".repeat(220)),
                "directory": false,
            })
        })
        .collect();
    let page = json!({
        "offset": 0,
        "total_entries": 1000,
        "entries": entries,
        "next_offset": wire_limit,
    });
    complete_patch_agent_request(&runtime, client, &request.request_id, 0, &page.to_string(), "")
        .await;
    let result = task.await.unwrap();
    assert!(result.success, "{result:?}");
    let returned = result.output["returned"].as_u64().unwrap() as usize;
    assert!(returned >= 1 && returned < wire_limit);
    assert_eq!(result.output["next_offset"], returned);
    assert_eq!(result.output["truncated"], true);
    assert_eq!(result.output["next_call"]["arguments"]["offset"], returned);
    assert_eq!(result.output["next_call"]["arguments"]["limit"], 500);

    // When even the first entry exceeds the 64 KiB model budget, fail closed
    // without emitting a non-progressing next_call.
    let oversized_leaf = format!("{}.rs\n", "x".repeat(64 * 1024));
    let res2 = run_list_project_files_page("list-files-oversized", &oversized_leaf, 10, 0).await;
    assert!(!res2.success, "{res2:?}");
    assert_eq!(res2.output["error_kind"], "source_incomplete");
    assert_eq!(res2.output["reason_code"], "directory_entry_too_large");
    assert_eq!(res2.output["state_changed"], false);
    assert!(res2.output.get("next_call").is_none());
}
