//! `zxcz-v1` MCP discovery and response projection. All calls enter the
//! canonical kernel; this adapter neither grants capabilities nor retries work.
use crate::auth::AuthContext;
use crate::model_surface::SuggestedToolCallRoute;
use crate::tool_runtime::tool_definition::is_model_visible_tool_name;
use serde_json::{json, Value};

mod text;
pub(super) use text::project_response_for_zxcz_v1;

// Core coding direct tools exposed on `zxcz-v1`.
pub(super) const DIRECT_TOOLS: &[&str] = &[
    "read_files",
    "search_project_texts",
    "edit_project_files",
    "run_shell",
    "observe_jobs",
    "stop_job",
];

// Additional direct tools exposed on the `zxcz-v1` structured protocol surface
// so `zxcz-code` calls them directly without `call_runtime_tool` wrapping.
pub(super) const ZXCZ_V1_EXTRA_DIRECT_TOOLS: &[&str] = &[
    "list_project_files",
    "read_project_overview",
    "get_git_status",
    "write_project_file",
    "apply_patch",
    "run_process",
    "list_jobs",
    "fence_execution_requests",
    "review_changes",
    "read_workspace_changes",
    "read_git_log",
    "read_git_blob",
    "read_git_refs",
];

pub(super) const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 600;

pub(super) const ZXCZ_V1_INSTRUCTIONS: &str = "Workspace tools execute inside the project's isolated sandbox. Read project AGENTS.md/CLAUDE.md before editing. Prefer dedicated batch tools (read_files, search_project_texts, edit_project_files) with project-relative paths; do not bypass them via shell. run_shell/run_process wait up to 50s (sync_wait_secs shortens) before returning a running Job; timeout_secs (run_shell default 600s) kills the process tree. Pending/uncertain work keeps one Job: observe_jobs, list_jobs, stop_job, fence_execution_requests. Never replay uncertain effects. Edits use expected_read_revision or a unique exact match; whole-file writes need a revision. Git inspection: review_changes, read_workspace_changes, read_git_log, read_git_blob. Client owns planning; no Workflow Session.";

pub(super) fn initialize_instructions(default_project: Option<&str>) -> Value {
    json!(match default_project {
        Some(_) => format!(
            "{ZXCZ_V1_INSTRUCTIONS}\nA default Project is pre-bound (omit project to use it; explicit wins)."
        ),
        None => format!("{ZXCZ_V1_INSTRUCTIONS}\nNo default Project; call list_projects to pick one."),
    })
}

pub(super) fn is_direct(name: &str) -> bool {
    (DIRECT_TOOLS.contains(&name)
        || ZXCZ_V1_EXTRA_DIRECT_TOOLS.contains(&name)
        || name == "list_projects")
        && is_model_visible_tool_name(name)
}

pub(super) fn is_app_tool(name: &str) -> bool {
    zxcz_tool_contracts::lookup_tool_definition(name)
        .is_some_and(|definition| definition.presents_app())
}

/// Execution-only admission is shared by discovery, direct/gateway dispatch and
/// recovery routes. Categories belong to the canonical registry; no new authority.
pub(super) fn admits(name: &str) -> bool {
    use zxcz_tool_contracts::tool_definition::*;
    let Some(definition) = zxcz_tool_contracts::lookup_tool_definition(name) else {
        return false;
    };
    if definition.presents_app() || definition.policy.requires_explicit_business_session {
        return false;
    }
    match definition.category {
        TOOL_CATEGORY_RUNTIME => matches!(
            name,
            "read_tool_manifest" | "get_runtime_status" | "list_runners" | "read_tool_trace"
        ),
        _ => !matches!(name, "work_on_project" | "wait_for_job_terminal"),
    }
}

/// An unfiltered catalog starts with coding tools. Exact and deliberately
/// filtered discovery can still reach the full admitted execution surface.
pub(super) fn coding_catalog_entry(name: &str) -> bool {
    use zxcz_tool_contracts::tool_definition::*;
    zxcz_tool_contracts::lookup_tool_definition(name).is_some_and(|d| {
        matches!(
            d.category,
            TOOL_CATEGORY_FILE
                | TOOL_CATEGORY_EDIT
                | TOOL_CATEGORY_EXECUTION
                | TOOL_CATEGORY_JOB
                | TOOL_CATEGORY_GIT
        ) || name == "list_projects"
    })
}

pub(super) fn suggested_route(name: &str) -> SuggestedToolCallRoute {
    if !admits(name) || crate::model_surface::tool_requires_individual_host_review(name) {
        SuggestedToolCallRoute::Unavailable
    } else if is_direct(name) {
        SuggestedToolCallRoute::Direct
    } else {
        match super::tools::mcp_suggested_tool_call_route(name) {
            SuggestedToolCallRoute::Direct => SuggestedToolCallRoute::Gateway(
                crate::model_surface::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
            ),
            route => route,
        }
    }
}

/// The default target removes only the redundant Project picker from direct
/// discovery. Preserve unavailable routes and the gateway's existing authority.
pub(super) fn default_project_route(
    name: &str,
    route: SuggestedToolCallRoute,
    default_project: bool,
) -> SuggestedToolCallRoute {
    if default_project && name == "list_projects" && route == SuggestedToolCallRoute::Direct {
        SuggestedToolCallRoute::Gateway(crate::model_surface::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME)
    } else {
        route
    }
}

fn filtered_direct_descriptors(
    auth: Option<&AuthContext>,
    default_project: bool,
    exposure: super::tool_exposure::ToolExposure,
) -> Vec<zxcz_tool_contracts::registry::ToolDescriptor> {
    let specs = zxcz_tool_contracts::registry::registered_tool_descriptors()
        .into_iter()
        .filter(|spec| exposure.is_direct(&spec.name))
        .filter(|spec| !default_project || spec.name != "list_projects")
        .collect();
    super::tools::filter_descriptors_for_oauth(specs, auth)
}

pub(super) fn supported_tool_names(
    auth: Option<&AuthContext>,
    default_project: bool,
    exposure: super::tool_exposure::ToolExposure,
) -> Vec<String> {
    let mut names = filtered_direct_descriptors(auth, default_project, exposure)
        .into_iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>();
    names.sort();
    names
}

pub(super) fn tools_list_with_exposure(
    auth: Option<&AuthContext>,
    default_project: bool,
    exposure: super::tool_exposure::ToolExposure,
) -> Value {
    let mut tools: Vec<Value> = filtered_direct_descriptors(auth, default_project, exposure)
        .into_iter()
        .map(|spec| super::tools::mcp_tool_descriptor_json(spec, true))
        .collect();
    for tool in &mut tools {
        super::discovery::compact_tool(tool);
        let name = tool["name"].as_str().unwrap().to_owned();
        project_zxcz_schema(&name, &mut tool["inputSchema"]);
        project_direct_schema(&name, &mut tool["inputSchema"]);
        if let Some(description) = direct_list_description(&name) {
            tool["description"] = json!(description);
        }
        if default_project {
            project_default_schema(&name, &mut tool["inputSchema"]);
            if let Some(prop) = tool
                .pointer_mut("/inputSchema/properties/project")
                .and_then(Value::as_object_mut)
            {
                prop.remove("description");
            }
        }
        if let Some(annotations) = tool.get_mut("annotations").and_then(Value::as_object_mut) {
            annotations.remove("idempotentHint");
            annotations.remove("openWorldHint");
        }
        tool.as_object_mut().unwrap().remove("outputSchema");
    }
    json!({"tools": tools})
}

/// Compact selection descriptions for `zxcz-v1` `tools/list`. Exact discovery
/// (`read_tool_manifest`) keeps the fuller `manifest_description` contract.
fn direct_list_description(name: &str) -> Option<&'static str> {
    match name {
        "run_shell" => Some("Run sandbox shell (prefer dedicated file/search/edit tools). Wait 50s (sync_wait_secs shortens); 600s timeout kills tree. Pending/uncertain: observe_jobs/stop_job; never replay uncertain effects."),
        "run_process" => Some("Run literal executable+args in sandbox (no shell). Pending/uncertain: observe_jobs/stop_job; never replay uncertain effects."),
        "stop_job" => Some("Cancel owned Job by job_id; confirm completion with observe_jobs."),
        "observe_jobs" => Some("Read/wait for owned Jobs (never rerun). wake_on default terminal; reuse after_observation_token; page=true reads forward."),
        "list_jobs" => Some("Inventory visible Jobs for recovery (use observe_jobs for known job_id). No logs."),
        "fence_execution_requests" => Some("Inspect and tombstone-fence 1..32 execution client_request_id entries for one Project. Never dispatches."),
        "read_files" => Some("Batch-read bounded UTF-8 file ranges (prefer over shell); project-relative paths. Returns read_revision; follow continuations."),
        "edit_project_files" => Some("Transactional batch edits (1/file, prefer over shell); project-relative paths. Kinds: edit(edits), create(content), write(content+rev), delete(rev), rename(to_path+rev). Unique exact edit may omit revision; stale fails closed; unknown effects: inspect first."),
        "write_project_file" => Some("Create or replace one project-relative file; replacing existing requires expected_read_revision."),
        "apply_patch" => Some("Transactional Codex patch apply; project-relative paths. Default matching_mode=unique; never weaken guard."),
        "search_project_texts" => Some("Batch-search project text (1..8 queries, prefer over shell); regex default, literal for exact. Follow continuations; partial results do not prove absence."),
        "list_project_files" => Some("List one Project directory (sorted project-relative paths). Follow next_call; use read_files/search_project_texts for known targets."),
        "read_project_overview" => Some("Bounded metadata-only Project overview (types, manifests, roots, children). Read-only."),
        "get_git_status" => Some("Read Project Git dirty/staged/untracked status without diffs; use review_changes for patches."),
        "review_changes" => Some("Fenced Git diff snapshot (workspace=HEAD-to-worktree, committed=base_commit..head_commit, commit=single). Follow next_call unchanged."),
        "read_workspace_changes" => Some("Structured Git workspace summary (branch, HEAD, changed files/stats); include_diff adds bounded hunks."),
        "read_git_log" => Some("Bounded Git commit history pinned to head_commit across pages via suggested_call."),
        "read_git_blob" => Some("Read bounded UTF-8 file from an exact Git commit (HEAD or SHA); project-relative path."),
        "read_git_refs" => Some("List bounded local/remote Git refs (optional prefix/query)."),
        "read_tool_manifest" => Some("Discover admitted tools by query/category/intent, or exact contract with tool_name. Grants no authority."),
        "list_projects" => Some("List authorized Projects (use project_ref or full id). Follow next_offset."),
        "call_runtime_tool" => Some("Call an admitted tool with its read_tool_manifest contract. Never replay uncertain effects."),
        _ => None,
    }
}

/// Full `zxcz-v1` descriptions retained for exact discovery (`read_tool_manifest`).
fn manifest_description(name: &str) -> Option<&'static str> {
    match name {
        "run_shell" => Some("Run a shell command in the project sandbox. Default wait 50s; sync_wait_secs shortens it. timeout_secs (default 600s, policy-capped) kills the process tree on expiry; effects may be incomplete. Pending/uncertain: observe_jobs reads the same Job, stop_job cancels. Never replay uncertain effects. Permissions and Host approval apply."),
        "stop_job" => Some("Request cancellation of an owned Job; Host approval and Project authority apply. Acceptance is not completion: observe_jobs checks the same Job. No logs."),
        "observe_jobs" => Some("Read/wait for owned Jobs; never rerun commands to observe. wait_secs waits for wake_on (default terminal); change/meaningful_change need a token. Reuse opaque tokens unchanged for latest incremental logs; page=true recovers forward. Follow continuations on the same Job. Terminal is not success or permission to replay uncertain effects."),
        "read_files" => Some("Read bounded UTF-8 ranges within the Project, with read_revision for edits. Follow returned revision-fenced pages for omitted content; stale revisions require a fresh read. Partial failures remain per file."),
        "edit_project_files" => Some("Transactional file changes within the Project; one change per file. Default edit uses exact old_text/new_text. Unique matches may omit revision; write/delete/rename and advanced positional/bulk edits require expected_read_revision from read_files. Supplied revisions always fence stale content. Ambiguity writes nothing; stale: reread. Unknown effects: inspect before writing."),
        "search_project_texts" => Some("Search text within the Project; regex by default, literal for exact text. Returns bounded matches/context, filenames or counts. Protected paths stay excluded. Follow returned continuations; partial/failed searches do not prove absence."),
        "read_tool_manifest" => Some("Discover admitted tools by query, category or intent, or request one exact tool_name for its full contract. Discovery does not grant authority."),
        "list_projects" => Some("List authorized Projects and their project_ref or full id. Follow next_offset when truncated."),
        "call_runtime_tool" => Some("Invoke an admitted runtime tool with its full read_tool_manifest contract. Grants no authority and never replays uncertain effects."),
        _ => None,
    }
}

pub(super) const MANIFEST_DEFAULT_LIMIT: usize = 20;

/// `zxcz-v1` contract differences, shared by direct selection and full manifests.
/// These schemas are presentation copies, never input validators.
fn project_zxcz_schema(name: &str, schema: &mut Value) {
    if name == "observe_jobs" {
        let canonical = zxcz_tool_contracts::input_schema_for_tool(name);
        for key in ["wake_on", "summary_only"] {
            schema["properties"][key] = canonical["properties"][key].clone();
        }
    }
    if let Some(properties) = schema["properties"].as_object_mut() {
        for key in ["session_id", "session_event_limit"] {
            properties.remove(key);
        }
        if name == "run_shell" {
            for key in ["purpose", "assertion_name", "result_expectation"] {
                properties.remove(key);
            }
        }
        if name == "stop_job" {
            properties.remove("confirm");
        }
        if let Some(project) = properties.get_mut("project") {
            project["description"] = json!("Exact Project ref or full id.");
        }
    }
    if name == "run_shell" {
        schema["properties"]["timeout_secs"]["default"] = json!(DEFAULT_COMMAND_TIMEOUT_SECS);
        schema["properties"]["timeout_secs"]["description"] = json!(
            "Process lifetime in seconds; default 600, policy-capped, then kills the process tree."
        );
        schema["properties"]["sync_wait_secs"]["description"] =
            json!("Shorten the initial wait (default 50s); execution continues as the same Job.");
        schema["properties"]["cwd"]["description"] =
            json!("Relative or in-Project absolute directory; default Project root.");
    }
    if matches!(name, "read_files" | "search_project_texts") {
        schema["properties"]["max_result_bytes"]["default"] = json!(45000);
        schema["properties"]["max_result_bytes"]["description"] =
            json!("Result byte budget; default 45000.");
    }
    if name == "read_tool_manifest" {
        schema["properties"]["include_recommended_flows"]["default"] = json!(false);
        schema["properties"]["include_recommended_flows"]["const"] = json!(false);
        schema["properties"]["include_recommended_flows"]["description"] =
            json!("Workflow recipes are unavailable on the execution-only surface.");
        schema["properties"]["limit"]["default"] = json!(MANIFEST_DEFAULT_LIMIT);
        schema["properties"]["limit"]["description"] =
            json!("Catalog limit: default 20, clamped to 1..100.");
    }
}

fn retain_properties(schema: &mut Value, keys: &[&str]) {
    schema["properties"]
        .as_object_mut()
        .unwrap()
        .retain(|key, _| keys.contains(&key.as_str()));
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|key| key.as_str().is_some_and(|key| keys.contains(&key)));
    }
}

/// Compact `tools/list` JSON Schema presentation without altering the JSON
/// Schema validation acceptance set: every property, enum, type, `required`,
/// `oneOf`/`allOf` constraint, `additionalProperties: false`, and numeric/
/// length/item/pattern bound is preserved verbatim. Only provably validation-
/// equivalent nullable scalar `anyOf: [{"type": T, ...}, {"type": "null"}]`
/// nodes (with no outer constraints and no `enum`/`const`/combinator on the
/// non-null branch) are folded into `{"type": [T, "null"], ...}`.
pub(in crate::mcp) fn compact_direct_schema_node(node: &mut Value) {
    let Some(object) = node.as_object_mut() else {
        return;
    };
    // Pure non-validating zero-value defaults (`default: false`, `default: []`)
    // carry zero validation semantics in JSON Schema; omit them in tools/list
    // while retaining explicit non-obvious defaults (e.g. 600, 45000, "unique").
    if matches!(object.get("default"), Some(Value::Bool(false)))
        || object
            .get("default")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    {
        object.remove("default");
    }
    if let Some(any_of) = object.get("anyOf").and_then(Value::as_array) {
        let outer_only_annotations = object
            .keys()
            .all(|k| matches!(k.as_str(), "anyOf" | "description" | "default"));
        if outer_only_annotations && any_of.len() == 2 {
            let null_idx = any_of.iter().position(|branch| {
                branch
                    .as_object()
                    .is_some_and(|m| m.len() == 1 && m.get("type") == Some(&json!("null")))
            });
            if let Some(null_idx) = null_idx {
                let other = &any_of[1 - null_idx];
                if let Some(other_obj) = other.as_object() {
                    let scalar_ty = other_obj
                        .get("type")
                        .and_then(Value::as_str)
                        .filter(|t| matches!(*t, "string" | "integer" | "number" | "boolean"));
                    // Only type-scoped validation keywords (ignored for `null`
                    // by JSON Schema) plus annotations may appear on the
                    // non-null branch; `enum`/`const`/combinators keep `anyOf`.
                    let safe_keywords = other_obj.keys().all(|k| {
                        matches!(
                            k.as_str(),
                            "type"
                                | "minLength"
                                | "maxLength"
                                | "pattern"
                                | "minimum"
                                | "maximum"
                                | "exclusiveMinimum"
                                | "exclusiveMaximum"
                                | "multipleOf"
                                | "description"
                                | "default"
                        )
                    });
                    if let (Some(ty), true) = (scalar_ty, safe_keywords) {
                        let mut folded = other_obj.clone();
                        folded.insert("type".to_string(), json!([ty, "null"]));
                        if let Some(desc) = object.get("description").cloned() {
                            folded.entry("description".to_string()).or_insert(desc);
                        }
                        if let Some(default) = object.get("default").cloned() {
                            folded.entry("default".to_string()).or_insert(default);
                        }
                        *node = Value::Object(folded);
                        return;
                    }
                }
            }
        }
    }
    if let Some(props) = object.get_mut("properties").and_then(Value::as_object_mut) {
        for prop in props.values_mut() {
            compact_direct_schema_node(prop);
        }
    }
    if let Some(items) = object.get_mut("items") {
        compact_direct_schema_node(items);
    }
    for keyword in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = object.get_mut(keyword).and_then(Value::as_array_mut) {
            for branch in branches {
                compact_direct_schema_node(branch);
            }
        }
    }
    for keyword in ["if", "then", "else", "not"] {
        if let Some(sub) = object.get_mut(keyword) {
            compact_direct_schema_node(sub);
        }
    }
}

/// Small selection subset. Full exact discovery and canonical parsing keep the
/// advanced fields; reducing tools/list must never become argument rejection.
fn project_direct_schema(name: &str, schema: &mut Value) {
    super::discovery::strip_schema_descriptions(schema);
    if name == "run_shell" {
        schema["properties"]["cwd"]["description"] = json!("Relative cwd; default root.");
        schema["properties"]["login"]["description"] = json!("bash only.");
    }
    if name == "observe_jobs" {
        schema["properties"]["wait_secs"]["description"] = json!("Shared wait deadline.");
    }
    match name {
        "edit_project_files" => {
            schema["properties"]
                .as_object_mut()
                .unwrap()
                .remove("dry_run");
            let change = &mut schema["properties"]["changes"]["items"];
            change["allOf"].as_array_mut().unwrap().retain(|condition| {
                condition.pointer("/if/not/required") != Some(&json!(["expected_read_revision"]))
            });
            let edit = &mut change["properties"]["edits"]["items"];
            retain_properties(edit, &["old_text", "new_text"]);
            edit.as_object_mut().unwrap().remove("allOf");
            edit["required"] = json!(["old_text", "new_text"]);
        }
        "observe_jobs" => {
            schema["properties"]
                .as_object_mut()
                .unwrap()
                .remove("summary_only");
            let item = &mut schema["properties"]["items"]["items"];
            *item = item["oneOf"][0].clone();
            item["properties"]
                .as_object_mut()
                .unwrap()
                .remove("observation_ref");
            item["properties"]["after_observation_token"]["description"] =
                json!("Opaque cursor token.");
            item["properties"]["page"]["description"] = json!("Read forward from token.");
        }
        "search_project_texts" => {
            let query = &mut schema["properties"]["queries"]["items"];
            retain_properties(
                query,
                &[
                    "pattern",
                    "pattern_mode",
                    "path",
                    "limit",
                    "context_before",
                    "context_after",
                    "include_globs",
                    "result_mode",
                ],
            );
        }
        "read_tool_manifest" => retain_properties(
            schema,
            &["tool_name", "query", "category", "intent", "limit"],
        ),
        _ => {}
    }
    compact_direct_schema_node(schema);
}

pub(super) fn project_can_default(tool: &str) -> bool {
    if !is_model_visible_tool_name(tool)
        && !zxcz_tool_contracts::EXACT_MANIFEST_SPECIALIST_TOOL_NAMES.contains(&tool)
    {
        return false;
    }
    zxcz_tool_contracts::input_schema_for_tool(tool)["required"]
        .as_array()
        .is_some_and(|required| required.iter().any(|key| key == "project"))
}

pub(super) fn unavailable_argument<'a>(name: &str, arguments: &'a Value) -> Option<&'static str> {
    [
        "session_id",
        "purpose",
        "assertion_name",
        "result_expectation",
    ]
    .into_iter()
    .find(|key| arguments.get(*key).is_some() && (*key == "session_id" || name == "run_shell"))
}

pub(super) fn apply_default_project(tool: &str, arguments: &mut Value, project: Option<&str>) {
    let Some(project) = project.filter(|_| project_can_default(tool)) else {
        return;
    };
    if arguments.is_null() {
        *arguments = json!({});
    }
    let Some(arguments) = arguments.as_object_mut() else {
        return;
    };
    arguments.entry("project").or_insert_with(|| json!(project));
}

pub(super) fn project_default_schema(tool: &str, schema: &mut Value) {
    if !project_can_default(tool) {
        return;
    }
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|key| key != "project");
    }
    if let Some(property) = schema.pointer_mut("/properties/project") {
        property["description"] = json!("Omit for default.");
    }
}

pub(super) fn project_manifest(
    result: &mut crate::tool_runtime::ToolResult,
    default_project: bool,
) {
    if !result.success {
        if result.output["code"] == "tool_unavailable_on_surface" {
            result.error = Some(format!(
                "tool '{}' is unavailable on the zxcz-v1 surface",
                result.output["tool_name"].as_str().unwrap_or("?")
            ));
        }
        return;
    }
    fn entry(value: &mut Value, default_project: bool) {
        let Some(name) = value["name"].as_str().map(str::to_string) else {
            return;
        };
        if let Some(schema) = value.get_mut("input_schema") {
            project_zxcz_schema(&name, schema);
            if default_project {
                project_default_schema(&name, schema);
            }
        }
        if default_project && name == "list_projects" {
            let route = SuggestedToolCallRoute::Gateway(
                crate::model_surface::ADAPTIVE_RUNTIME_GATEWAY_TOOL_NAME,
            );
            value["route"] = if value["route"].get("primary").is_some() {
                crate::model_surface::manifest_invocation_route(&name, route)
            } else {
                json!({"mode":"gateway", "via":"call_runtime_tool"})
            };
            if value.get("availability").is_some() {
                value["availability"] = json!("gateway");
                value["gateway_tool"] = json!("call_runtime_tool");
            }
        }
        if let Some(description) = manifest_description(&name) {
            value["description"] = json!(description);
        }
        if let Some(properties) = value
            .pointer_mut("/input_schema/properties")
            .and_then(Value::as_object_mut)
        {
            properties.remove("_wc");
        }
    }
    if let Some(output) = result.output.as_object_mut() {
        output.remove("recommended_flows");
    }
    entry(&mut result.output, default_project);
    if let Some(contract) = result
        .output
        .get_mut("contract")
        .filter(|value| value.is_object())
    {
        entry(contract, default_project);
    }
    if let Some(tools) = result.output.get_mut("tools").and_then(Value::as_array_mut) {
        for tool in tools {
            entry(tool, default_project);
        }
    }
}

/// Test the executable parameters of compact follow-ups independently of their
/// display spelling and the Runtime's non-argument follow-up classification.
#[cfg(test)]
pub(crate) fn parse_call_line_for_test(line: &str) -> Option<Value> {
    let line = line.trim();
    if let Ok(value) = serde_json::from_str::<Value>(line) {
        return (value["tool"].is_string() && value["arguments"].is_object())
            .then(|| json!({"tool":value["tool"], "arguments":value["arguments"]}));
    }
    let rest = line.strip_prefix("next: ")?;
    let (tool, mut rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let mut arguments = serde_json::Map::new();
    while !rest.trim().is_empty() {
        let (key, payload) = rest.trim_start().split_once('=')?;
        if key.chars().any(char::is_whitespace) {
            return None;
        }
        let mut stream = serde_json::Deserializer::from_str(payload).into_iter::<Value>();
        let value = stream.next()?.ok()?;
        let used = stream.byte_offset();
        arguments.insert(key.to_string(), value);
        rest = &payload[used..];
    }
    Some(json!({"tool":tool, "arguments":arguments}))
}
