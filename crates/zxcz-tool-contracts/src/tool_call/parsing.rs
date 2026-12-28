/// Only explicitly documented, lossless model-input spellings belong here.
/// Business ToolCall variants and Runner payloads retain `args` alone.
fn canonicalize_process_argv_alias(name: &str, arguments: &mut Value) -> Result<bool, String> {
    if name != "run_process" {
        return Ok(false);
    }
    let Some(object) = arguments.as_object_mut() else {
        return Ok(false);
    };
    let Some(alias) = object.remove("argv") else {
        return Ok(false);
    };
    if let Some(canonical) = object.get("args") {
        if canonical != &alias {
            return Err("ambiguous input alias: args and argv differ".to_string());
        }
    } else {
        object.insert("args".to_string(), alias);
    }
    Ok(true)
}

fn validate_run_shell_login(name: &str, arguments: &Value) -> Result<(), String> {
    if name == "run_shell"
        && arguments.get("login").and_then(Value::as_bool) == Some(true)
        && arguments.get("shell").and_then(Value::as_str) != Some("bash")
    {
        return Err("run_shell login=true requires shell=bash".to_string());
    }
    Ok(())
}

impl ToolCall {
    pub fn from_tool_name(name: &str, arguments: Value) -> Result<Self, String> {
        Self::from_tool_name_with_normalization(name, arguments).map(|(call, _)| call)
    }

    /// Returns a stable code only when an explicit ergonomic input alias was
    /// normalized to avoid a mechanical retry. This is not API compatibility.
    pub fn from_tool_name_with_normalization(
        name: &str,
        arguments: Value,
    ) -> Result<(Self, Option<crate::ToolInputNormalizationCode>), String> {
        validate_model_facing_assertion_name(name, &arguments)?;
        validate_model_facing_result_expectation(name, &arguments)?;
        if name == "create_project"
            && arguments
                .as_object()
                .is_some_and(|object| object.contains_key("managed_temporary_project"))
        {
            return Err(
                "invalid arguments for tool 'create_project': field 'managed_temporary_project' is no longer supported; use ordinary explicit project creation"
                    .to_string(),
            );
        }
        if name == "create_project"
            && arguments
                .as_object()
                .is_some_and(|object| object.contains_key("allow_existing_empty"))
        {
            return Err(
                "invalid arguments for tool 'create_project': field 'allow_existing_empty' is no longer supported; use 'adopt_existing_empty' to explicitly adopt an existing empty directory"
                    .to_string(),
            );
        }
        // Reject unknown tool names up front with a helpful message that lists
        // every accepted tool and points the caller at canonical discovery. This
        // avoids leaking a raw serde "unknown variant" error and gives model/API
        // callers an actionable discovery hint.
        let _definition = lookup_tool_definition(name).ok_or_else(|| {
            format!(
                "unknown tool '{}'. Available tools: {}. Call read_tool_manifest with \
                 an exact tool_name (or use its category/intent views) to discover \
                 accepted model-visible tool names.",
                name,
                model_visible_tool_names_csv()
            )
        })?;
        if name == "apply_patch"
            && arguments
                .as_object()
                .is_some_and(|object| object.contains_key("strict_matching"))
        {
            return Err(
                "invalid arguments for tool 'apply_patch': field 'strict_matching' is no longer supported; use matching_mode='exact_unique' for former strict_matching=true, matching_mode='first_match' for former strict_matching=false, or omit matching_mode for the current unique default"
                    .to_string(),
            );
        }
        let mut arguments = strip_tool_call_expectation_metadata(arguments);
        validate_run_shell_login(name, &arguments)?;
        let normalization = canonicalize_process_argv_alias(name, &mut arguments)?
            .then_some(crate::ToolInputNormalizationCode::ArgvToArgs);
        if name == "read_tool_manifest" {
            if let Some(object) = arguments.as_object_mut() {
                if !object.contains_key("include_recommended_flows") {
                    let exact_lookup =
                        object.contains_key("tool_name") || object.contains_key("query");
                    object.insert(
                        "include_recommended_flows".to_string(),
                        Value::Bool(!exact_lookup),
                    );
                }
            }
        }
        if name == "write_project_file"
            && arguments
                .as_object()
                .is_some_and(|object| object.contains_key("expected_content_prefix"))
        {
            return Err(
                "invalid arguments for tool 'write_project_file': field 'expected_content_prefix' is no longer supported; use expected_read_revision"
                    .to_string(),
            );
        }
        // Tag before content avoids adjacent-tag buffering, which otherwise
        // discards the nested deserializer's error path. No JSON round-trip.
        let mut wrapped = vec![(TOOL_CALL_TOOL_FIELD, Value::String(name.to_string()))];
        // Every ToolCall has object params. Optional-only variants (such as
        // list_jobs) accept null as {}; required-field validation still applies.
        let params = if arguments.is_null() {
            Value::Object(serde_json::Map::new())
        } else {
            arguments
        };
        wrapped.push((TOOL_CALL_PARAMS_FIELD, params));
        let input = wrapped
            .iter()
            .find(|(key, _)| *key == TOOL_CALL_PARAMS_FIELD)
            .map(|(_, value)| value)
            .unwrap_or(&Value::Null);
        let call: Self = serde_path_to_error::deserialize(serde::de::value::MapDeserializer::new(
            wrapped.iter().map(|(key, value)| (*key, value)),
        ))
        .map_err(|error| safe_argument_error(name, input, error))?;
        Ok((call, normalization))
    }

    /// Raw command text for shell-like calls. Consumed only by the workspace
    /// activity recorder, which truncates it to a bounded preview and honors
    /// the operator's preview config switch — it is never logged verbatim.
    pub fn command_text(&self) -> Option<&str> {
        match self {
            Self::RunShell { command, .. } => Some(command),
            _ => None,
        }
    }

    pub fn tool_name(&self) -> &'static str {
        match self {
            Self::ListTools { .. } => "list_tools",
            Self::RunProcess { .. } => "run_process",
            Self::RunShell { .. } => "run_shell",
            Self::ApplyPatch { .. } => "apply_patch",
            Self::DeleteProjectFiles { .. } => "delete_project_files",
            Self::GitRestorePaths { .. } => "restore_git_paths",
            Self::DiscardUntracked { .. } => "discard_untracked",
            Self::GitStatus { .. } => "get_git_status",
            Self::ReviewChanges { .. } => "review_changes",
            Self::GitLog { .. } => "read_git_log",
            Self::ReadGitBlob { .. } => "read_git_blob",
            Self::ReadGitRefs { .. } => "read_git_refs",
            Self::ReadFiles { .. } => "read_files",
            Self::StopJob { .. } => "stop_job",
            Self::ObserveJobs { .. } => "observe_jobs",
            Self::ListProjectFiles { .. } => "list_project_files",
            Self::ProjectOverview { .. } => "read_project_overview",
            Self::SearchProjectTexts { .. } => "search_project_texts",
            Self::ShowChanges { .. } => "read_workspace_changes",
            Self::WorkspaceHygieneCheck { .. } => "check_workspace_hygiene",
            Self::ListJobs { .. } => "list_jobs",
            Self::FenceExecutionRequests { .. } => "fence_execution_requests",
            Self::WriteProjectFile { .. } => "write_project_file",
            Self::ApplyTextEdits { .. } => "edit_project_files",
            Self::ResolveWorkspace { .. } => "resolve_workspace",
            Self::UnregisterProjects { .. } => "unregister_projects",
            Self::ListProjects { .. } => "list_projects",
            Self::RegisterProject { .. } => "register_project",
            Self::UnregisterProject { .. } => "unregister_project",
            Self::CreateProject { .. } => "create_project",
            Self::ListRunners { .. } => "list_runners",
            Self::RunnerConfigCheck { .. } => "check_runner_config",
            Self::RunnerConfigReload { .. } => "reload_runner_config",
            Self::RuntimeStatus { .. } => "get_runtime_status",
            Self::ReadToolTrace { .. } => "read_tool_trace",
            Self::ToolManifest { .. } => "read_tool_manifest",
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match self {
            Self::RunProcess { session_id, .. }
            | Self::RunShell { session_id, .. }
            | Self::ApplyPatch { session_id, .. }
            | Self::DeleteProjectFiles { session_id, .. }
            | Self::GitRestorePaths { session_id, .. }
            | Self::DiscardUntracked { session_id, .. }
            | Self::GitStatus { session_id, .. }
            | Self::ReviewChanges { session_id, .. }
            | Self::GitLog { session_id, .. }
            | Self::ReadGitRefs { session_id, .. }
            | Self::ReadFiles { session_id, .. }
            | Self::StopJob { session_id, .. }
            | Self::ListProjectFiles { session_id, .. }
            | Self::ProjectOverview { session_id, .. }
            | Self::SearchProjectTexts { session_id, .. }
            | Self::ShowChanges { session_id, .. }
            | Self::WriteProjectFile { session_id, .. }
            | Self::ApplyTextEdits { session_id, .. }
            | Self::WorkspaceHygieneCheck { session_id, .. } => session_id.as_deref(),
            _ => None,
        }
    }

    pub fn project(&self) -> Option<&str> {
        match self {
            Self::RunProcess { project, .. }
            | Self::RunShell { project, .. }
            | Self::ApplyPatch { project, .. }
            | Self::DeleteProjectFiles { project, .. }
            | Self::GitRestorePaths { project, .. }
            | Self::DiscardUntracked { project, .. }
            | Self::GitStatus { project, .. }
            | Self::ReviewChanges { project, .. }
            | Self::GitLog { project, .. }
            | Self::ReadGitBlob { project, .. }
            | Self::ReadGitRefs { project, .. }
            | Self::FenceExecutionRequests { project, .. }
            | Self::ReadFiles { project, .. }
            | Self::StopJob { project, .. }
            | Self::ListProjectFiles { project, .. }
            | Self::ProjectOverview { project, .. }
            | Self::SearchProjectTexts { project, .. }
            | Self::ShowChanges { project, .. }
            | Self::WriteProjectFile { project, .. }
            | Self::ApplyTextEdits { project, .. }
            | Self::WorkspaceHygieneCheck { project, .. } => Some(project.as_str()),
            _ => None,
        }
    }
}

// serde errors may contain caller-supplied values and dynamic object keys.
// Emit only public schema names and indexes, never the original error text.
fn safe_argument_error(
    name: &str,
    input: &Value,
    error: serde_path_to_error::Error<serde_json::Error>,
) -> String {
    fn collect_names(value: &Value, names: &mut HashSet<String>) {
        match value {
            Value::Object(object) => {
                if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                    names.extend(properties.keys().cloned());
                }
                for child in object.values() {
                    collect_names(child, names);
                }
            }
            Value::Array(values) => {
                for child in values {
                    collect_names(child, names);
                }
            }
            _ => {}
        }
    }
    let mut names = HashSet::new();
    let schema = crate::input_schema_for_tool(name);
    collect_names(&schema, &mut names);
    let mut path = String::new();
    let mut at_path = input;
    let truncated = error.path().iter().count() > 12;
    for (index, segment) in error.path().iter().take(12).enumerate() {
        use serde_path_to_error::Segment;
        match segment {
            Segment::Map { key } if index == 0 && key == TOOL_CALL_PARAMS_FIELD => {}
            Segment::Map { key } => {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(if names.contains(key) { key } else { "[field]" });
                at_path = &at_path[key];
            }
            Segment::Seq { index } => {
                path.push_str(&format!("[{index}]"));
                at_path = &at_path[*index];
            }
            Segment::Enum { .. } => {}
            Segment::Unknown => {}
        }
    }
    if truncated {
        path.push_str(".…");
    }
    let message = error.inner().to_string();
    let missing = message
        .strip_prefix("missing field `")
        .and_then(|s| s.strip_suffix('`'));
    let reason = if let Some(field) = missing.filter(|field| names.contains(*field)) {
        if !truncated
            && at_path
                .as_object()
                .is_some_and(|object| !object.contains_key(field))
        {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(field);
            "missing required field".to_string()
        } else {
            // Internally tagged serde enums can buffer nested content and lose
            // deeper segments. Do not falsely label an existing parent field.
            format!("nested object is missing required field {field}")
        }
    } else if message.starts_with("unknown field `") {
        "unknown field (see input schema)".to_string()
    } else {
        "invalid value or type (see input schema)".to_string()
    };
    if path.is_empty() {
        path.push_str("arguments");
    }
    let expected = if path == "[field]" && message.starts_with("unknown field `") {
        let fields = schema["properties"]
            .as_object()
            .map(|properties| {
                properties
                    .keys()
                    .take(16)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        format!("; accepted top-level fields include {fields}")
    } else {
        schema["properties"][&path]["enum"]
            .as_array()
            .map(|values| {
                // These choices come from the static schema, never from the input or
                // serde's value-bearing diagnostic.
                format!(
                    "; expected {}",
                    values
                        .iter()
                        .map(Value::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .unwrap_or_default()
    };
    format!("invalid arguments for tool '{name}': {path}: {reason}{expected}")
}
