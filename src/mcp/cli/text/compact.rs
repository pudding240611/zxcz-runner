//! Tool-specific text layouts for `zxcz-v1` model-facing content blocks.
//! Consume only fields represented in the text or proven redundant for this
//! shape; unknown and exceptional evidence falls back.
use super::{ordered_json, render_fields};
use serde_json::{json, Value};
use std::fmt::Write;

fn remove(value: &mut Value, keys: &[&str]) {
    if let Some(fields) = value.as_object_mut() {
        for key in keys {
            fields.remove(*key);
        }
    }
}

fn omit_equal(value: &mut Value, key: &str, expected: Value) {
    if value.get(key) == Some(&expected) {
        remove(value, &[key]);
    }
}

fn take(value: &mut Value, key: &str) -> Option<Value> {
    value.as_object_mut()?.remove(key)
}

pub(super) fn one_line(value: &Value) -> String {
    match value.as_str() {
        Some(s) if !s.chars().any(char::is_control) => s.to_owned(),
        _ => ordered_json(value),
    }
}

pub(super) fn files(text: &mut String, mut output: Value) {
    let Some(entries) = output["entries"].as_array() else {
        render_fields(text, &output);
        return;
    };
    if !entries
        .iter()
        .all(|e| e["path"].is_string() && matches!(e["kind"].as_str(), Some("file" | "dir")))
    {
        render_fields(text, &output);
        return;
    }
    let count = entries.len();
    if count == 0 {
        text.push_str("No files.\n");
    }
    for mut entry in take(&mut output, "entries")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .cloned()
    {
        let _ = write!(
            text,
            "{}{}",
            one_line(&entry["path"]),
            if entry["kind"] == "dir" && !entry["path"].as_str().unwrap().ends_with('/') {
                "/"
            } else {
                ""
            }
        );
        if let Some(count) = entry.get("file_count").and_then(Value::as_u64) {
            let _ = write!(text, " ({count} files)");
            remove(&mut entry, &["file_count"]);
        }
        text.push('\n');
        remove(&mut entry, &["path", "kind"]);
        render_fields(text, &entry);
    }
    remove(&mut output, &["project", "path", "source"]);
    for key in ["returned", "total_entries", "total_files"] {
        omit_equal(&mut output, key, json!(count));
    }
    for key in ["truncated", "list_truncated"] {
        omit_equal(&mut output, key, json!(false));
    }
    for key in ["depth", "limit", "next_offset"] {
        omit_equal(&mut output, key, Value::Null);
    }
    omit_equal(&mut output, "offset", json!(0));
    omit_equal(&mut output, "depth_auto", json!(false));
    render_fields(text, &output);
}

pub(super) fn deduplicate_job_recovery(output: &mut Value) {
    // These are two labels for one exact recovery only when the entire call,
    // including follow_up_kind, agrees. Keep distinct targets/cursors/semantics.
    if let Some(call) = output
        .get("suggested_call")
        .filter(|call| call["tool"].is_string() && call["arguments"].is_object())
    {
        let repeated = output["items"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item.get("continuation") == Some(call)
                    || item["output"].get("continuation") == Some(call)
            })
        });
        if repeated {
            remove(output, &["suggested_call"]);
        }
    }
}

pub(super) fn inventory(text: &mut String, mut output: Value, collection: &str) {
    let Some(items) = output.get(collection).and_then(Value::as_array) else {
        render_fields(text, &output);
        return;
    };
    let count = items.len();
    if count == 0 {
        let _ = writeln!(text, "No {collection}.");
    }
    for mut item in take(&mut output, collection)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .cloned()
    {
        let keys: &[&str] = if collection == "jobs" {
            &["job_id", "status", "command_summary", "exit_code"]
        } else {
            &["project_ref", "id", "name", "path", "agent_status"]
        };
        let mut row = Vec::new();
        for key in keys {
            if let Some(value) = take(&mut item, key).filter(|v| !v.is_null()) {
                row.push(one_line(&value));
            }
        }
        let _ = writeln!(text, "{}", row.join(" | "));
        for key in [
            "project",
            "session_id",
            "started_at",
            "ended_at",
            "exit_code",
            "activity",
            "command_execution_state",
            "validation",
            "build_artifacts",
            "state_changed",
            "failure_kind",
            "recovery_state",
            "recovery_reason",
            "recovery_reason_code",
            "last_update_seq",
        ] {
            omit_equal(&mut item, key, Value::Null);
        }
        if collection == "jobs" {
            remove(
                &mut item,
                &["created_at", "started_at", "ended_at", "duration_ms"],
            );
            omit_equal(&mut item, "command_execution_state", json!("completed"));
        } else {
            remove(
                &mut item,
                &["agent_project_id", "client_id", "executor", "last_seen"],
            );
            for key in ["enabled", "connected"] {
                omit_equal(&mut item, key, json!(true));
            }
            omit_equal(&mut item, "disabled", json!(false));
            omit_equal(&mut item, "active_jobs", json!(0));
            omit_equal(&mut item, "description", json!(""));
            omit_equal(&mut item, "description", Value::Null);
            if item.get("resolved_shell_profile") == Some(&Value::Null)
                && item["shell_profile_status"] == "not_configured"
            {
                remove(
                    &mut item,
                    &["resolved_shell_profile", "shell_profile_status"],
                );
            }
        }
        render_fields(text, &item);
    }
    // Paginated Project discovery states both the page and total counts.
    if collection != "projects" || output.get("next_offset").is_none() {
        for key in ["count", "matched_count"] {
            omit_equal(&mut output, key, json!(count));
        }
    }
    omit_equal(&mut output, "truncated", json!(false));
    omit_equal(&mut output, "recommended_for_smoke", json!([]));
    render_fields(text, &output);
}
