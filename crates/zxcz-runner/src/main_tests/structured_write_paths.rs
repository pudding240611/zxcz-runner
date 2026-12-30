use super::*;

#[test]
fn structured_write_tools_refuse_protected_paths_before_any_write() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path();
    let policy = project_policy(project);
    for path in [
        ".git/hooks/pre-commit",
        ".git/config",
        "nested/.claude/settings.json",
        ".BASHRC",
        ".zshrc",
        ".profile",
    ] {
        let target = project.join(path);
        for existing in [false, true] {
            let hash = sha256_hex_bytes(b"original\n");
            if existing {
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                std::fs::write(&target, "original\n").unwrap();
            }
            let result = handle_file_request(
                &policy,
                &json_file_op_request(
                    project,
                    "file_write_project_file",
                    path,
                    serde_json::json!({"content": "changed\n", "overwrite": existing, "expected_sha256": existing.then_some(&hash)}),
                ),
            );
            assert!(result.error.unwrap().contains("sensitive"), "{path}");
            let change = if existing {
                serde_json::json!({"kind": "edit", "path": path, "expected_sha256": hash,
                    "edits": [{"kind": "replace_exact", "old_text": "original", "new_text": "changed"}]})
            } else {
                serde_json::json!({"kind": "create", "path": path, "content": "changed\n"})
            };
            let patch = if existing {
                format!("*** Update File: {path}\n-original\n+changed\n")
            } else {
                format!("*** Add File: {path}\n+changed\n")
            };
            for (tool, payload) in [
                (
                    "file_apply_text_edits",
                    serde_json::json!({"changes": [
                        {"kind": "create", "path": "first.txt", "content": "first\n"}, change
                    ]}),
                ),
                (
                    "file_apply_patch",
                    serde_json::json!({"patch": format!(
                    "*** Begin Patch\n*** Add File: first.txt\n+first\n{patch}*** End Patch"
                ), "matching_mode": "exact_unique"}),
                ),
            ] {
                let result = line_edit_json(handle_file_request(
                    &policy,
                    &json_file_op_request(project, tool, "routing-placeholder", payload),
                ));
                assert_eq!(result["execution_state"], "not_started", "{tool} {path}");
                assert!(result["error"].as_str().unwrap().contains("sensitive"));
                assert!(!project.join("first.txt").exists());
            }
            if existing {
                assert_eq!(std::fs::read(&target).unwrap(), b"original\n");
            } else {
                assert!(!target.exists(), "{path}");
            }
        }
    }
}

#[test]
fn structured_write_refuses_canonical_settings_alias_under_a_nested_root() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path();
    let settings = project.join(".claude");
    std::fs::create_dir(&settings).unwrap();
    std::os::unix::fs::symlink(&settings, project.join("alias")).unwrap();
    let output = line_edit_json(handle_file_request(
        &project_policy(project),
        &json_file_op_request(
            &project.join("alias"),
            "file_write_project_file",
            "settings.json",
            serde_json::json!({"content": "{}"}),
        ),
    ));
    assert_eq!(output["execution_state"], "not_started");
    assert!(output["error"].as_str().unwrap().contains("sensitive"));
    assert!(!settings.join("settings.json").exists());
}

#[test]
fn structured_edit_batches_refuse_deleting_or_moving_protected_paths() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path();
    let protected = ".claude/settings.json";
    let destination = "nested/.claude/settings.json";
    std::fs::create_dir(project.join(".claude")).unwrap();
    std::fs::write(project.join(protected), "original\n").unwrap();
    std::fs::write(project.join("source.txt"), "original\n").unwrap();
    let hash = sha256_hex_bytes(b"original\n");
    let policy = project_policy(project);
    for (change, patch) in [
        (
            serde_json::json!({"kind": "delete", "path": protected, "expected_sha256": hash}),
            format!("*** Delete File: {protected}\n"),
        ),
        (
            serde_json::json!({"kind": "rename", "path": protected, "to_path": "moved.txt", "expected_sha256": hash}),
            format!("*** Update File: {protected}\n*** Move to: moved.txt\n"),
        ),
        (
            serde_json::json!({"kind": "rename", "path": "source.txt", "to_path": destination, "expected_sha256": hash}),
            format!("*** Update File: source.txt\n*** Move to: {destination}\n"),
        ),
    ] {
        for (tool, payload) in [
            (
                "file_apply_text_edits",
                serde_json::json!({"changes": [change]}),
            ),
            (
                "file_apply_patch",
                serde_json::json!({"patch": format!("*** Begin Patch\n{patch}*** End Patch"), "matching_mode": "exact_unique"}),
            ),
        ] {
            let result = line_edit_json(handle_file_request(
                &policy,
                &json_file_op_request(project, tool, "routing-placeholder", payload),
            ));
            assert_eq!(result["execution_state"], "not_started", "{tool}: {result}");
            assert!(result["error"].as_str().unwrap().contains("sensitive"));
        }
        assert_eq!(
            std::fs::read(project.join(protected)).unwrap(),
            b"original\n"
        );
        assert_eq!(
            std::fs::read(project.join("source.txt")).unwrap(),
            b"original\n"
        );
        assert!(!project.join("moved.txt").exists());
        assert!(!project.join("nested").exists());
    }
}

#[test]
fn file_structured_edits_reject_canonical_boundary_escapes() {
    for (alias, expected_error) in [("external", "escapes project"), ("protected", "sensitive")] {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("project");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("existing.txt"), "original\n").unwrap();
        std::fs::write(project.join(".git/existing.txt"), "original\n").unwrap();
        std::fs::write(project.join("source.txt"), "original\n").unwrap();
        std::os::unix::fs::symlink(&outside, project.join("external")).unwrap();
        std::os::unix::fs::symlink(".git", project.join("protected")).unwrap();
        // Both projects are allowed to the Runner; each request must still stay
        // inside its own project and outside that project's protected paths.
        let policy = project_policy(temp.path());
        let target = format!("{alias}/nested/new.txt");
        let existing = format!("{alias}/existing.txt");
        let hash = sha256_hex_bytes(b"original\n");
        let cases = vec![
            (
                "file_write_project_file",
                target.clone(),
                serde_json::json!({"content": "replacement\n"}),
            ),
            (
                "file_write_project_file",
                existing.clone(),
                serde_json::json!({"content": "replacement\n", "overwrite": true, "expected_sha256": hash}),
            ),
            (
                "file_apply_text_edits",
                "routing-placeholder".to_string(),
                serde_json::json!({"changes": [
                    {"kind": "create", "path": "would-create.txt", "content": "first\n"},
                    {"kind": "create", "path": target, "content": "replacement\n"}
                ]}),
            ),
            (
                "file_apply_text_edits",
                "routing-placeholder".to_string(),
                serde_json::json!({"changes": [{"kind": "edit", "path": existing, "expected_sha256": hash,
                    "edits": [{"kind": "replace_exact", "old_text": "original", "new_text": "replacement"}]}]}),
            ),
            (
                "file_apply_text_edits",
                "routing-placeholder".to_string(),
                serde_json::json!({"changes": [{"kind": "delete", "path": existing, "expected_sha256": hash}]}),
            ),
            (
                "file_apply_text_edits",
                "routing-placeholder".to_string(),
                serde_json::json!({"changes": [{"kind": "rename", "path": "source.txt", "to_path": target, "expected_sha256": hash}]}),
            ),
            (
                "file_apply_patch",
                "routing-placeholder".to_string(),
                serde_json::json!({"patch": format!("*** Begin Patch\n*** Add File: would-create.txt\n+first\n*** Add File: {target}\n+replacement\n*** End Patch"), "matching_mode": "exact_unique"}),
            ),
            (
                "file_apply_patch",
                "routing-placeholder".to_string(),
                serde_json::json!({"patch": format!("*** Begin Patch\n*** Update File: {existing}\n-original\n+replacement\n*** End Patch"), "matching_mode": "exact_unique"}),
            ),
            (
                "file_apply_patch",
                "routing-placeholder".to_string(),
                serde_json::json!({"patch": format!("*** Begin Patch\n*** Delete File: {existing}\n*** End Patch"), "matching_mode": "exact_unique"}),
            ),
            (
                "file_apply_patch",
                "routing-placeholder".to_string(),
                serde_json::json!({"patch": format!("*** Begin Patch\n*** Update File: source.txt\n*** Move to: {target}\n-original\n+replacement\n*** End Patch"), "matching_mode": "exact_unique"}),
            ),
        ];

        for (kind, path, payload) in cases {
            let output = line_edit_json(handle_file_request(
                &policy,
                &json_file_op_request(&project, kind, &path, payload),
            ));
            assert!(
                output["error"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(expected_error),
                "{kind} accepted {alias}: {output}"
            );
            assert_eq!(output["state_changed"], false);
            assert_eq!(
                std::fs::read(outside.join("existing.txt")).unwrap(),
                b"original\n"
            );
            assert_eq!(
                std::fs::read(project.join(".git/existing.txt")).unwrap(),
                b"original\n"
            );
            assert_eq!(
                std::fs::read(project.join("source.txt")).unwrap(),
                b"original\n"
            );
            assert!(!outside.join("nested").exists());
            assert!(!project.join(".git/nested").exists());
            assert!(!project.join("would-create.txt").exists());
        }
    }
}

#[test]
fn file_structured_edits_allow_internal_directory_aliases() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::os::unix::fs::symlink("src", root.path().join("alias")).unwrap();
    let output = line_edit_json(handle_file_request(
        &project_policy(root.path()),
        &json_file_op_request(
            root.path(),
            "file_write_project_file",
            "alias/nested/new.txt",
            serde_json::json!({"content": "created\n"}),
        ),
    ));
    assert_eq!(output["created"], true, "{output}");
    assert_eq!(
        std::fs::read(root.path().join("src/nested/new.txt")).unwrap(),
        b"created\n"
    );
}
