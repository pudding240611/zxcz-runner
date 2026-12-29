//! Render the `zxcz-v1` model-facing text content block while preserving the
//! pre-sparsification canonical payload in `structuredContent`.
mod compact;
mod log_page;
mod native;

use serde_json::{json, Value};
use std::fmt::Write;

pub(in crate::mcp) fn project_response_for_zxcz_v1(
    tool: Option<&str>,
    body: &mut Value,
    canonical_result: Option<crate::tool_runtime::ToolResult>,
) {
    let Some(tool) = tool else { return };
    let Some(result) = body.get_mut("result").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(structured) = result.get("structuredContent") else {
        return;
    };
    let Some(success) = structured.get("success").and_then(Value::as_bool) else {
        return;
    };
    let mut output = structured["output"].clone();
    log_page::skip_displayed_prefix(tool, &mut output);
    let raw_error = structured["error"].as_str().unwrap_or("Tool failed");
    let display_error = if matches!(tool, "run_shell" | "run_process") {
        strip_redundant_log_pointer(raw_error)
    } else {
        raw_error.to_string()
    };
    let (mut text, rendered_native_output) =
        if let Some(rendered) = native::render(tool, success, &display_error, &output) {
            (rendered, Some(output))
        } else {
            let mut text = String::new();
            if !success {
                let _ = writeln!(text, "ERROR: {display_error}");
            }
            match tool {
                "read_tool_manifest" if success => render_manifest(&mut text, output),
                "list_project_files" if success => compact::files(&mut text, output),
                "list_jobs" if success => compact::inventory(&mut text, output, "jobs"),
                "list_projects" if success => compact::inventory(&mut text, output, "projects"),
                "search_project_texts" => render_search_batch(&mut text, output),
                _ => render_fields(&mut text, &output),
            }
            (text, None)
        };
    if text.is_empty() {
        text.push_str("OK\n");
    }
    // A compact, lossless fallback bounds formatting overhead without inventing
    // a new truncation cursor or hiding recovery/effect facts.
    let canonical_bytes = crate::json_measurement::serialized_json_len(structured).unwrap_or(0);
    let fell_back_to_json = text.len() > canonical_bytes.saturating_add(1024);
    if fell_back_to_json {
        text = ordered_json(structured);
    }
    if let Some(mut canonical) = canonical_result {
        let rendered_output = (!fell_back_to_json)
            .then_some(rendered_native_output.as_ref())
            .flatten();
        compact_zxcz_v1_execution_structured_output(tool, &mut canonical, rendered_output);
        let mut sc = serde_json::Map::new();
        sc.insert("success".into(), json!(canonical.success));
        sc.insert("output".into(), canonical.output);
        if let Some(error) = canonical.error {
            sc.insert("error".into(), json!(error));
        } else if !matches!(tool, "run_shell" | "run_process") {
            sc.insert("error".into(), Value::Null);
        }
        result.insert("structuredContent".into(), Value::Object(sc));
    }
    result.insert("isError".into(), json!(!success));
    let content = result.entry("content").or_insert_with(|| json!([]));
    if let Some(blocks) = content.as_array_mut() {
        blocks.retain(|block| block["type"] != "text");
        blocks.insert(0, json!({"type":"text", "text":text}));
    }
}

/// Strip stale `Logs: see output.*` pointers produced by `project_execution_failure_logs`
/// when `content[0].text` itself renders `stdout:` / `stderr:` directly below `ERROR:`.
fn strip_redundant_log_pointer(error: &str) -> String {
    let mut cleaned = error.to_string();
    for needle in [
        "Output tails before timeout:\nLogs: see output.stdout_tail and output.stderr_tail.\n",
        "Output tails before timeout:\nLogs: see output.details.stdout_tail and output.details.stderr_tail.\n",
        "Logs: see output.stdout_tail and output.stderr_tail.\n",
        "Logs: see output.details.stdout_tail and output.details.stderr_tail.\n",
    ] {
        if let Some(start) = cleaned.find(needle) {
            cleaned.replace_range(start..start + needle.len(), "");
        }
    }
    cleaned.trim_end().to_string()
}

/// Inline stdio ceiling for `zxcz-v1` `structuredContent.output.{stdout_tail,stderr_tail}`.
/// Small outputs stay inline for convenience; larger logs are omitted from
/// `structuredContent` ONLY when `content[0].text` rendered the exact verbatim
/// log (no line omission by `bound_execution_lines`), preventing both 2x wire
/// duplication and silent loss of >200-line synchronous command output.
const ZXCZ_V1_INLINE_STDIO_MAX_BYTES: usize = 1024;

/// Compact `zxcz-v1` `structuredContent.output` for high-frequency command
/// execution tools (`run_shell`, `run_process`) while preserving 100% of
/// orthogonal lifecycle/authority fields required by `zxcz-code`
/// (`RemoteJobBridge.ts` & `RemotePolicy.ts`):
/// - `current_admission_seq`, `server_recovery_state`, `terminal`, `lifecycle`,
///   `execution_state`, `exit_code` (when present)
/// - `command_started` when `execution_state == "not_started"`
/// - `promoted_to_job` / `job_id` / `job_status` / `observation_token` /
///   `continuation` when async-promoted or non-empty
/// - `stdout_truncated` / `stderr_truncated` / `truncated` when `true`
/// - `failure_kind` / `error_kind` / `error_code` / `tool_failure: true` /
///   `admission_state` / `recovery*` / `effective_timeout_secs` (on timeout)
/// - `cwd` when non-default (`!= "."`), `input_normalization`, `validation`
fn compact_zxcz_v1_execution_structured_output(
    tool: &str,
    canonical: &mut crate::tool_runtime::ToolResult,
    rendered_output: Option<&Value>,
) {
    if !matches!(tool, "run_shell" | "run_process") {
        return;
    }
    let Some(output) = canonical.output.as_object_mut() else {
        return;
    };

    let is_not_started =
        output.get("execution_state").and_then(Value::as_str) == Some("not_started");
    let is_timeout = output.get("failure_kind").and_then(Value::as_str) == Some("timeout")
        || output.get("execution_state").and_then(Value::as_str) == Some("timed_out")
        || output
            .get("command_execution_state")
            .and_then(Value::as_str)
            == Some("timed_out")
        || matches!(
            output.get("lifecycle").and_then(Value::as_str),
            Some("timeout" | "timed_out")
        );

    // Strip any embedded stdout_tail/stderr_tail log block repeated inside
    // `canonical.error` on command failures (including timeout heading) so large
    // logs are never duplicated in `structuredContent.error`.
    if !canonical.success && rendered_output.is_some() {
        let log_source = output
            .get("details")
            .and_then(Value::as_object)
            .unwrap_or(output);
        let stdout = log_source
            .get("stdout_tail")
            .and_then(Value::as_str)
            .unwrap_or("");
        let stderr = log_source
            .get("stderr_tail")
            .and_then(Value::as_str)
            .unwrap_or("");
        if let Some(error) = canonical.error.as_mut() {
            let repeated = format!("stdout_tail:\n{stdout}\nstderr_tail:\n{stderr}\n");
            let with_heading = format!("Output tails before timeout:\n{repeated}");
            let removed = if let Some(start) = error.find(&with_heading) {
                error.replace_range(start..start + with_heading.len(), "");
                true
            } else if let Some(start) = error.find(&repeated) {
                error.replace_range(start..start + repeated.len(), "");
                true
            } else {
                false
            };
            if removed {
                *error = error
                    .replace("inspect stderr/stdout above", "inspect the output logs")
                    .trim_end()
                    .to_string();
            }
        }
    }

    // Always strip redundant constant configuration / echo / telemetry keys
    // that neither models nor zxcz-code RemoteJobBridge/RemotePolicy consume.
    for key in [
        "sync_wait_secs",
        "async_handoff_available",
        "executor",
        "execution_source",
        "purpose",
        "command_summary",
        "process_summary",
        "shell",
        "stdout_lines",
        "stderr_lines",
        "duration_ms",
        "command_completed",
        "command_ok",
    ] {
        output.remove(key);
    }
    if !is_timeout {
        output.remove("effective_timeout_secs");
    }
    if !is_not_started {
        output.remove("command_started");
    }
    if output.get("cwd").and_then(Value::as_str) == Some(".") {
        output.remove("cwd");
    }

    // Omit default-false booleans that add zero information when false.
    for key in [
        "promoted_to_job",
        "stdout_truncated",
        "stderr_truncated",
        "truncated",
        "tool_failure",
    ] {
        if output.get(key) == Some(&Value::Bool(false)) {
            output.remove(key);
        }
    }

    // Omit empty stdio tails, and avoid double-serializing large logs (> 1 KiB)
    // ONLY when `content[0].text` already rendered the exact verbatim tail (so
    // >200-line sync logs omitted by `bound_execution_lines` are never lost).
    let rendered_details = rendered_output.map(|v| v.get("details").unwrap_or(v));
    for key in ["stdout_tail", "stderr_tail"] {
        let should_remove = match output.get(key).and_then(Value::as_str) {
            Some("") => true,
            Some(s) if s.len() > ZXCZ_V1_INLINE_STDIO_MAX_BYTES => rendered_details
                .and_then(|rendered| rendered.get(key))
                .and_then(Value::as_str)
                .is_some_and(|rendered_s| rendered_s == s),
            _ => false,
        };
        if should_remove {
            output.remove(key);
        }
    }

    // Drop all remaining null fields (`job_id: null`, `job_status: null`,
    // `failure_kind: null`, `exit_code: null`, etc.).
    output.retain(|_, value| !value.is_null());
}

fn render_manifest(text: &mut String, mut output: Value) {
    let Some(fields) = output.as_object_mut() else {
        render_fields(text, &output);
        return;
    };
    let schema = fields.remove("input_schema");
    if let Some(name) = fields.remove("name") {
        let _ = writeln!(text, "{}", name.as_str().unwrap_or("?"));
    }
    if let Some(tools) = fields.remove("tools") {
        if let Some(tools) = tools.as_array() {
            for tool in tools {
                let (Some(name), Some(route)) =
                    (tool["name"].as_str(), tool["route"]["mode"].as_str())
                else {
                    render_fields(text, tool);
                    continue;
                };
                let via = tool["route"]["via"]
                    .as_str()
                    .map(|via| format!(" via {via}"))
                    .unwrap_or_default();
                let description = tool["description"].as_str().unwrap_or("");
                let _ = writeln!(text, "{name} [{route}{via}] {description}");
                let mut remaining = tool.as_object().unwrap().clone();
                for key in ["name", "description"] {
                    remaining.remove(key);
                }
                if let Some(route) = remaining.get_mut("route").and_then(Value::as_object_mut) {
                    route.remove("mode");
                    route.remove("via");
                    if route.is_empty() {
                        remaining.remove("route");
                    }
                }
                if !remaining.is_empty() {
                    let _ = writeln!(text, "  {}", ordered_json(&Value::Object(remaining)));
                }
            }
            if tools.is_empty() {
                let _ = writeln!(text, "No matching tools.");
            }
        } else {
            fields.insert("tools".into(), tools);
        }
    }
    if let Some(route) = fields.remove("route") {
        let _ = writeln!(text, "route: {}", ordered_json(&route));
    }
    if let Some(flows) = fields
        .get_mut("recommended_flows")
        .and_then(Value::as_array_mut)
    {
        for flow in std::mem::take(flows) {
            let _ = writeln!(text, "flow: {}", ordered_json(&flow));
        }
        fields.remove("recommended_flows");
    }
    render_fields(text, &output);
    if let Some(schema) = schema {
        let _ = writeln!(text, "input_schema: {}", ordered_json(&schema));
    }
}

fn ordinary_read_failure(item: &Value) -> bool {
    let read = &item["output"];
    item["success"] == false
        && item["path"].is_string()
        && read["path"] == item["path"]
        && read["error_kind"] == "read_file_failed"
        && read["state_changed"] == false
        && read["reason_code"]
            .as_str()
            .is_some_and(|reason| item["error"] == format!("read_file failed: {reason}"))
        && read.as_object().is_some_and(|fields| fields.len() == 4)
        && item.as_object().is_some_and(|fields| {
            fields.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "index" | "path" | "success" | "output" | "error"
                )
            })
        })
}

fn render_search_batch(text: &mut String, mut output: Value) {
    if let Some(items) = output.get_mut("items").and_then(Value::as_array_mut) {
        for mut item in std::mem::take(items) {
            let _ = writeln!(text, "==> query {}", ordered_json(&item["index"]));
            if let Some(fields) = item.as_object_mut() {
                if let Some(search) = fields.remove("output") {
                    render_search(text, search);
                }
                fields.remove("index");
                if fields.get("success") == Some(&Value::Bool(true)) {
                    fields.remove("success");
                }
                if fields.get("error") == Some(&Value::Null) {
                    fields.remove("error");
                }
            }
            render_fields(text, &item);
        }
        output.as_object_mut().unwrap().remove("items");
        render_fields(text, &output);
    } else {
        render_search(text, output);
    }
}

fn render_search_context(text: &mut String, path: &str, matched: &mut Value, key: &str) {
    let Some(lines) = matched[key].as_array().filter(|lines| {
        lines.iter().all(|line| {
            line.as_object().is_some_and(|fields| fields.len() == 2)
                && line["line"].as_u64().is_some_and(|number| number > 0)
                && line["text"].is_string()
        })
    }) else {
        return;
    };
    for line in lines {
        let _ = writeln!(
            text,
            "{path}-{}-{}",
            line["line"],
            line["text"].as_str().unwrap()
        );
    }
    matched.as_object_mut().unwrap().remove(key);
}

fn render_search(text: &mut String, mut output: Value) {
    if output["files"].as_array().is_some_and(|files| {
        files
            .iter()
            .all(|file| file.is_string() || file["path"].is_string())
    }) {
        let files = output.as_object_mut().unwrap().remove("files").unwrap();
        for file in files.as_array().unwrap() {
            if file.is_string() {
                let _ = writeln!(text, "{}", compact::one_line(file));
            } else {
                let mut fields = file.as_object().unwrap().clone();
                let path = fields.remove("path").unwrap();
                let _ = write!(text, "{}", compact::one_line(&path));
                fields.sort_keys();
                for (key, value) in fields {
                    let _ = write!(text, " {key}: {}", scalar(&value));
                }
                text.push('\n');
            }
        }
    }
    if let Some(matches) = output.get_mut("matches").and_then(Value::as_array_mut) {
        let grouped = matches.iter().any(|matched| {
            ["context_before", "context_after"].iter().any(|key| {
                matched[*key]
                    .as_array()
                    .is_some_and(|lines| !lines.is_empty())
            })
        });
        for (index, mut matched) in std::mem::take(matches).into_iter().enumerate() {
            if grouped && index > 0 {
                text.push_str("--\n");
            }
            let valid = matched["path"].is_string()
                && matched["line"].as_u64().is_some_and(|line| line > 0)
                && matched.get("preview").is_none_or(Value::is_string);
            if !valid {
                render_fields(text, &matched);
                continue;
            }
            let path = compact::one_line(&matched["path"]);
            render_search_context(text, &path, &mut matched, "context_before");
            if let Some(preview) = matched.get("preview").and_then(Value::as_str) {
                let _ = writeln!(text, "{path}:{}:{preview}", matched["line"]);
            } else {
                let _ = writeln!(text, "{path}:{}", matched["line"]);
            }
            render_search_context(text, &path, &mut matched, "context_after");
            if let Some(fields) = matched.as_object_mut() {
                for key in ["path", "line", "preview", "read_hint"] {
                    fields.remove(key);
                }
            }
            render_fields(text, &matched);
        }
        output.as_object_mut().unwrap().remove("matches");
    }
    render_fields(text, &output);
}

fn render_fields(text: &mut String, value: &Value) {
    render_value(text, value, 0);
}

fn render_value(text: &mut String, value: &Value, depth: usize) {
    let indent = "  ".repeat(depth.min(4));
    match value {
        Value::Object(fields) => {
            if fields.get("tool").is_some_and(Value::is_string)
                && fields.get("arguments").is_some_and(Value::is_object)
            {
                let _ = writeln!(text, "{indent}{}", ordered_json(value));
                return;
            }
            let mut entries: Vec<_> = fields.iter().collect();
            entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            for (key, value) in entries {
                if matches!(value, Value::Object(_) | Value::Array(_)) {
                    let _ = writeln!(text, "{indent}{key}:");
                    render_value(text, value, depth + 1);
                } else {
                    let _ = writeln!(text, "{indent}{key}: {}", scalar(value));
                }
            }
        }
        Value::Array(values) => {
            if values.is_empty() {
                let _ = writeln!(text, "{indent}[]");
            }
            for (index, value) in values.iter().enumerate() {
                let _ = writeln!(text, "{indent}[{index}]");
                render_value(text, value, depth + 1);
            }
        }
        _ => {
            let _ = writeln!(text, "{indent}{}", scalar(value));
        }
    }
}

fn scalar(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| ordered_json(value))
}

fn ordered_json(value: &Value) -> String {
    let mut ordered = value.clone();
    ordered.sort_all_objects();
    ordered.to_string()
}
