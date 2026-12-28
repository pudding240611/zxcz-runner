use crate::tool_runtime::{bounded_tail, ToolResult, COMMAND_STDIO_TAIL_CHARS};
use serde_json::{json, Value};

fn execution_failure_output(success: bool, output: &Value) -> Option<&Value> {
    let output = if output.get("execution").is_some() {
        &output["details"]
    } else {
        output
    };
    (!success
        && output["tool_failure"] == false
        && matches!(
            output["failure_kind"].as_str(),
            Some("command_exit_nonzero" | "timeout")
        ))
    .then_some(output)
}

/// Keep command logs in the structured output only. Match the complete known
/// tail block, not arbitrary error prose, so tool faults and recovery guidance
/// retain their original meaning. HTTP/API and retained runtime results are untouched.
fn project_execution_failure_logs(result: &mut ToolResult) {
    let compact = result.output.get("execution").is_some();
    let Some(output) = execution_failure_output(result.success, &result.output) else {
        return;
    };
    let (Some(stdout), Some(stderr), Some(error)) = (
        output["stdout_tail"].as_str(),
        output["stderr_tail"].as_str(),
        result.error.as_mut(),
    ) else {
        return;
    };
    let repeated = format!("stdout_tail:\n{stdout}\nstderr_tail:\n{stderr}\n");
    if let Some(start) = error.find(&repeated) {
        error.replace_range(
            start..start + repeated.len(),
            if compact {
                "Logs: see output.details.stdout_tail and output.details.stderr_tail.\n"
            } else {
                "Logs: see output.stdout_tail and output.stderr_tail.\n"
            },
        );
        // The canonical nonzero template points at the removed log block.
        *error = error.replace("inspect stderr/stdout above", "inspect the output logs");
    }
}

/// Add bounded diagnostics to text for error results without changing
/// structured facts or recovery prose.
fn append_execution_failure_logs(text: &mut String, result: &ToolResult) {
    let Some(output) = execution_failure_output(result.success, &result.output) else {
        return;
    };
    for (name, truncated_name) in [
        ("stdout_tail", "stdout_truncated"),
        ("stderr_tail", "stderr_truncated"),
    ] {
        let Some(log) = output[name].as_str() else {
            continue;
        };
        let (tail, truncated) = bounded_tail(log, COMMAND_STDIO_TAIL_CHARS);
        let truncated = truncated || output[truncated_name] == true;
        if tail.is_empty() && !truncated {
            continue;
        }
        text.push_str("\n\n");
        text.push_str(name);
        if truncated {
            text.push_str(" [truncated]");
        }
        text.push_str(":\n");
        text.push_str(&tail);
    }
}

pub(super) fn mcp_runtime_tool_result(mut result: ToolResult) -> Value {
    project_execution_failure_logs(&mut result);
    let mut concise = if result.success {
        "Tool completed successfully.".to_string()
    } else {
        result
            .error
            .clone()
            .unwrap_or_else(|| "Tool failed.".to_string())
    };
    let success = result.success;
    let is_error = !success;
    if is_error {
        append_execution_failure_logs(&mut concise, &result);
    }
    let structured = json!({
        "success": success,
        "output": result.output,
        "error": result.error,
    });
    json!({
        "content": [{ "type": "text", "text": concise }],
        "structuredContent": structured,
        "isError": is_error
    })
}

pub(super) fn rpc_result(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
}

pub(super) fn rpc_error(id: Option<Value>, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

pub(super) fn rpc_error_with_data(
    id: Option<Value>,
    code: i64,
    message: impl Into<String>,
    data: Value,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message.into(),
            "data": data,
        }
    })
}
