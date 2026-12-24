#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WebcodexResourceKind {
    Project,
    File,
    Goal,
    Artifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchResultMode {
    Matches,
    FilesWithMatches,
    Count,
}

impl SearchResultMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Matches => "matches",
            Self::FilesWithMatches => "files_with_matches",
            Self::Count => "count",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SearchPatternMode {
    Regex,
    Literal,
}

impl SearchPatternMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regex => "regex",
            Self::Literal => "literal",
        }
    }
}

/// App-only keyset history read in the current authenticated Host Window.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkResultCollaborationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub before_message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 100))]
    pub limit: Option<usize>,
}

/// App-only inspection of a pinned Work Result file snapshot.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkResultFilesRequest {
    #[serde(default)]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub path: Option<String>,
    /// Omit for inventory or diff; content/PDF reads require an advertised path and snapshot.
    #[serde(default)]
    pub view: Option<WorkResultFileView>,
    /// Byte position in the immutable final blob, independent of inventory offset.
    #[serde(default)]
    pub byte_offset: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkResultFileView {
    Content,
    /// PDF bytes: at most 128 KiB per page and 20 MiB per file.
    Pdf,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadFilesItem {
    /// Non-empty Project-relative file path or absolute path inside its root.
    #[schemars(length(min = 1))]
    #[serde(deserialize_with = "deserialize_non_empty_read_path")]
    pub path: String,
    /// Optional 1-based line offset; normalized by the canonical file-read range rules.
    #[serde(default)]
    pub start_line: Option<usize>,
    /// Optional maximum line count; normalized by the canonical file-read range rules.
    #[serde(default)]
    pub limit: Option<usize>,
    #[schemars(range(min = 1, max = 9007199254740991u64))]
    /// Optional full-file snapshot fence for this exact Project/path. Normal callers should not invent
    /// or manually transfer this value: Runtime places it in parser-ready read_files suggested_call
    /// items when a partial range must continue. If supplied, Runtime rejects the item when that
    /// snapshot is no longer current.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_read_revision",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_read_revision: Option<u64>,
}

/// Canonical search context ceiling shared by Runtime normalization and output schemas.
pub const MAX_SEARCH_CONTEXT_LINES: usize = 80;

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchProjectTextsQuery {
    /// Search pattern. Interpreted as a regular expression by default. For identifiers, source
    /// snippets, paths, and other exact text, prefer pattern_mode=literal; use regex when regex syntax
    /// is intentional.
    #[schemars(length(min = 1))]
    pub pattern: String,
    #[schemars(extend("default" = "regex"))]
    /// Pattern interpretation: regex (default, backward compatible) or literal for exact text. Prefer
    /// literal unless regex syntax is intentional.
    #[serde(default)]
    pub pattern_mode: Option<SearchPatternMode>,
    /// Optional Project-relative or in-Project absolute directory (default: root).
    #[serde(default)]
    pub path: Option<String>,
    /// Maximum records to return: matches in matches mode, files in files_with_matches/count modes.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Optional number of context lines before each match (clamped to 80).
    #[serde(default)]
    pub context_before: Option<usize>,
    /// Optional number of context lines after each match (clamped to 80).
    #[serde(default)]
    pub context_after: Option<usize>,
    /// Optional ripgrep include globs. At most 32 entries of 1..256 bytes; negated and protected-path
    /// globs are rejected.
    #[schemars(length(max = 32))]
    #[schemars(inner(length(min = 1, max = 256)))]
    #[serde(default)]
    pub include_globs: Option<Vec<String>>,
    /// Optional additive ripgrep exclude globs. Built-in secret/build excludes always remain active.
    #[schemars(length(max = 32))]
    #[schemars(inner(length(min = 1, max = 256)))]
    #[serde(default)]
    pub exclude_globs: Option<Vec<String>>,
    #[schemars(extend("default" = "matches"))]
    /// Result shape: matches (default), files_with_matches, or count.
    #[serde(default)]
    pub result_mode: Option<SearchResultMode>,
    #[schemars(extend("default" = 30))]
    /// Per-query execution ceiling in seconds. Server clamps the value to 1..120 (default 30).
    /// A search_project_texts batch also shares one Server-owned absolute latency deadline, so the
    /// effective query timeout is the smaller of this ceiling and the remaining batch budget. Queued
    /// queries, bounded retries, and diagnostics do not reserve or reset that outer deadline.
    #[serde(default)]
    pub timeout_secs: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObserveJobsItem {
    /// Existing opaque runtime Job id. Required unless `observation_ref` is supplied.
    /// The empty string is used only as the serde default for an unresolved ref selector and
    /// never reaches canonical Job observation.
    #[schemars(length(min = 1))]
    #[serde(
        default,
        deserialize_with = "deserialize_non_empty_job_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub job_id: String,
    /// Optional opaque Job-bound lifecycle/log-delta token from the latest observation. Return it
    /// unchanged without interpreting its cursor state. It is not execution identity or retry
    /// authority; a stale Server epoch is immediately actionable and conservatively resets the bounded
    /// log projection.
    #[schemars(length(max = 62))]
    #[serde(default, deserialize_with = "deserialize_optional_observation_token")]
    pub after_observation_token: Option<String>,
    /// Read forward from the token instead of the latest log tail. Use only for retained-log pagination.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub page: bool,
    /// Compact server-issued continuation selector for one exact prior Job observation state.
    /// Mutually exclusive with a non-empty `job_id`; when supplied, callers must not also supply
    /// `after_observation_token`. Unknown or expired refs fail closed at observation time.
    #[schemars(length(min = 3, max = 22))]
    #[serde(
        default,
        deserialize_with = "deserialize_optional_observation_ref",
        skip_serializing_if = "Option::is_none"
    )]
    pub observation_ref: Option<String>,
}

impl ObserveJobsItem {
    pub fn resolved(job_id: String, after_observation_token: Option<String>) -> Self {
        Self {
            job_id,
            after_observation_token,
            observation_ref: None,
            page: false,
        }
    }
}

/// Which observable changes may end a bounded batch Job wait early.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObserveJobsWakeOn {
    Change,
    MeaningfulChange,
    #[default]
    Terminal,
    AllTerminal,
}

fn deserialize_non_empty_read_path<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let path = String::deserialize(deserializer)?;
    if path.trim().is_empty() {
        return Err(serde::de::Error::custom("path must not be empty"));
    }
    Ok(path)
}

fn deserialize_optional_read_revision<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::read_revision::deserialize(deserializer).map(Some)
}

fn deserialize_non_empty_job_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let job_id = String::deserialize(deserializer)?;
    if job_id.trim().is_empty() {
        return Err(serde::de::Error::custom("job_id must not be empty"));
    }
    Ok(job_id)
}

fn deserialize_optional_observation_ref<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(value) = value.as_deref() {
        if !ObservationRefRegistry::is_ref_syntax(value) {
            return Err(serde::de::Error::custom(
                "observation_ref must use compact ~j<decimal> syntax",
            ));
        }
    }
    Ok(value)
}

fn deserialize_optional_observation_token<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let token = Option::<String>::deserialize(deserializer)?;
    if token
        .as_ref()
        .is_some_and(|token| token.len() > MAX_JOB_OBSERVATION_TOKEN_LEN)
    {
        return Err(serde::de::Error::custom(format!(
            "after_observation_token must not exceed {MAX_JOB_OBSERVATION_TOKEN_LEN} bytes"
        )));
    }
    Ok(token)
}

fn deserialize_read_files_items<'de, D>(deserializer: D) -> Result<Vec<ReadFilesItem>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<ReadFilesItem>::deserialize(deserializer)?;
    if !(1..=8).contains(&items.len()) {
        return Err(serde::de::Error::custom(
            "items must contain between 1 and 8 entries",
        ));
    }
    Ok(items)
}

fn deserialize_observe_jobs_items<'de, D>(deserializer: D) -> Result<Vec<ObserveJobsItem>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<ObserveJobsItem>::deserialize(deserializer)?;
    if !(1..=8).contains(&items.len()) {
        return Err(serde::de::Error::custom(
            "items must contain between 1 and 8 entries",
        ));
    }
    let mut selectors = HashSet::with_capacity(items.len());
    for item in &items {
        if item.page && item.after_observation_token.is_none() && item.observation_ref.is_none() {
            return Err(serde::de::Error::custom("page requires after_observation_token or observation_ref"));
        }
        let has_job_id = !item.job_id.is_empty();
        match (has_job_id, item.observation_ref.as_deref()) {
            (false, None) => {
                return Err(serde::de::Error::custom(
                    "each observe_jobs item must supply either job_id or observation_ref",
                ));
            }
            (true, Some(_)) => {
                return Err(serde::de::Error::custom(
                    "observation_ref and job_id are mutually exclusive in the same item",
                ));
            }
            (false, Some(_)) if item.after_observation_token.is_some() => {
                return Err(serde::de::Error::custom(
                    "after_observation_token must be absent when observation_ref is supplied",
                ));
            }
            _ => {}
        }
        let selector = item
            .observation_ref
            .as_deref()
            .unwrap_or(item.job_id.as_str());
        if !selectors.insert(selector) {
            return Err(serde::de::Error::custom(format!(
                "duplicate selector in observe_jobs items: {selector}"
            )));
        }
    }
    Ok(items)
}

fn observe_jobs_items_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "maxItems": 8,
        "items": {
            "oneOf": [
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "page": {"type":"boolean", "default":false, "description":"Read forward from the token for log recovery; default reads the latest incremental tail."},
                        "job_id": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Existing opaque runtime Job id."
                        },
                        "after_observation_token": {
                            "anyOf": [
                                {"type": "string", "maxLength": MAX_JOB_OBSERVATION_TOKEN_LEN},
                                {"type": "null"}
                            ],
                            "description": "Optional opaque Job-bound lifecycle/log-delta token from the latest observation. Return it unchanged without interpreting its cursor state. It is not execution identity or retry authority; a stale Server epoch resets the bounded log projection."
                        },
                        "observation_ref": {"type": "null"}
                    },
                    "required": ["job_id"],
                    "allOf": [{"anyOf":[
                        {"properties":{"page":{"const":false}}},
                        {"required":["after_observation_token"],"properties":{"after_observation_token":{"type":"string"}}}
                    ]}]
                },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "page": {"type":"boolean", "default":false, "description":"Read forward from the saved log cursor instead of the latest tail."},
                        "after_observation_token": {"type": "null"},
                        "observation_ref": {
                            "type": "string",
                            "pattern": "^~j[0-9]+$",
                            "minLength": 3,
                            "maxLength": MAX_OBSERVATION_REF_LEN,
                            "description": "Compact server-issued continuation selector for one exact prior Job observation state. Unknown or expired refs fail closed."
                        }
                    },
                    "required": ["observation_ref"]
                }
            ]
        }
    })
}

fn deserialize_observe_jobs_tail_lines<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let tail_lines = usize::deserialize(deserializer)?;
    if tail_lines == 0 {
        return Err(serde::de::Error::custom("tail_lines must be at least 1"));
    }
    Ok(tail_lines)
}

fn deserialize_observe_jobs_wait_secs<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let wait_secs = Option::<u64>::deserialize(deserializer)?;
    if wait_secs == Some(0) {
        return Err(serde::de::Error::custom("wait_secs must be at least 1"));
    }
    Ok(wait_secs)
}

fn default_observe_jobs_tail_lines() -> usize {
    DEFAULT_OBSERVE_JOBS_TAIL_LINES
}

fn deserialize_search_project_texts_queries<'de, D>(
    deserializer: D,
) -> Result<Vec<SearchProjectTextsQuery>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let queries = Vec::<SearchProjectTextsQuery>::deserialize(deserializer)?;
    if !(1..=8).contains(&queries.len()) {
        return Err(serde::de::Error::custom(
            "queries must contain between 1 and 8 entries",
        ));
    }
    Ok(queries)
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenAiHostFileRef {
    pub download_url: String,
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
}

/// Adapter-derived provenance for host file references. This is deliberately
/// skipped by serde on ToolCall: caller/model JSON can never grant any trust
/// path, and the host mechanisms cannot impersonate one another.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, JsonSchema)]
pub enum HostFileImportProvenance {
    #[default]
    Untrusted,

    /// Authenticated MCP OAuth client that may import only from OpenAI file hosts.
    AuthenticatedMcpOpenAiHostFile,
    /// Loopback Desktop/Secure-Tunnel trust. Public HTTPS remains allowed, while
    /// OpenAI file hosts may additionally resolve through the RFC 2544 fake-IP pool.
    LoopbackTrustedMcpHostFile,
    /// Explicitly allowlisted MCP client that may import from arbitrary public HTTPS.
    TrustedMcpHostFile,
}

impl HostFileImportProvenance {
    pub fn is_trusted(self) -> bool {
        !matches!(self, Self::Untrusted)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GoalStepInputCall {
    /// Stable step id; retained ids preserve status and completed ids cannot be removed or renamed.
    #[schemars(regex(pattern = "^[A-Za-z0-9_-]{1,32}$"))]
    pub id: String,
    /// Bounded plan milestone, not a Task instruction or execution selector.
    #[schemars(length(min = 1, max = 120))]
    pub title: String,
}

fn goal_conditions_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array", "maxItems": 8,
        "items": {"type": "string", "minLength": 1, "maxLength": 512}
    })
}

fn goal_step_ids_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array", "maxItems": 32, "uniqueItems": true,
        "items": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,32}$"}
    })
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentWaitEventSelectorCall {
    /// Durable Agent Wait v1 supports only authoritative AgentTask terminal facts.
    pub kind: String,
    /// Exact independently authorized AgentTask source. This reference grants no Task, Project, Goal,
    /// Session, or execution authority.
    #[schemars(regex(pattern = "^wc_agent_task_[A-Za-z0-9_-]{16}$"))]
    pub task_id: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentWaitModeCall {
    /// Trigger when any registered exact source Task becomes terminal.
    #[default]
    Any,
    /// Trigger only after every registered exact source Task is terminal.
    All,
}

impl AgentWaitModeCall {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::All => "all",
        }
    }
}

fn agent_wait_mode_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["any", "all"],
        "default": "any"
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectArtifactAction {
    Metadata,
    Inspect,
    Image,
    Export,
}

impl ProjectArtifactAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Inspect => "inspect",
            Self::Image => "image",
            Self::Export => "export",
        }
    }
}

fn nullable_stdin_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "anyOf": [
            {"type": "string", "maxLength": 65536},
            {"type": "null"}
        ]
    })
}

pub fn is_valid_execution_client_request_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
        })
}

fn deserialize_client_request_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if !is_valid_execution_client_request_id(&value) {
        return Err(serde::de::Error::custom(
            "client_request_id must contain 1..=128 ASCII [A-Za-z0-9._:-] characters",
        ));
    }
    Ok(value)
}

fn deserialize_optional_client_request_id<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(ref id) = value {
        if !is_valid_execution_client_request_id(id) {
            return Err(serde::de::Error::custom(
                "client_request_id must contain 1..=128 ASCII [A-Za-z0-9._:-] characters",
            ));
        }
    }
    Ok(value)
}

fn deserialize_non_negative_seq<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = i64::deserialize(deserializer)?;
    if value < 0 {
        return Err(serde::de::Error::custom("sent_after_seq must be >= 0"));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFenceItem {
    /// Stable caller-generated execution admission key (1..=128 ASCII [A-Za-z0-9._:-]).
    #[schemars(length(min = 1, max = 128))]
    #[schemars(regex(pattern = "^[A-Za-z0-9._:-]{1,128}$"))]
    #[serde(deserialize_with = "deserialize_client_request_id")]
    pub client_request_id: String,
    /// Server current_admission_seq observed before the original execution request was sent.
    #[schemars(range(min = 0))]
    #[serde(deserialize_with = "deserialize_non_negative_seq")]
    pub sent_after_seq: i64,
}

fn deserialize_execution_fence_items<'de, D>(
    deserializer: D,
) -> Result<Vec<ExecutionFenceItem>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<ExecutionFenceItem>::deserialize(deserializer)?;
    if !(1..=32).contains(&items.len()) {
        return Err(serde::de::Error::custom(
            "items must contain between 1 and 32 entries",
        ));
    }
    Ok(items)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitCommitParentPolicy {
    FirstParent,
    Exact,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GitReviewScopeInput {
    /// Net HEAD-to-worktree changes, including staged/untracked contents; not an index-only patch.
    Workspace,
    /// Review one exact committed range, resolved once to a single merge-base.
    Committed {
        #[schemars(length(min = 40, max = 40))]
        #[schemars(regex(pattern = "^[0-9A-Fa-f]{40}$"))]
        base_commit: String,
        #[schemars(length(min = 40, max = 40))]
        #[schemars(regex(pattern = "^[0-9A-Fa-f]{40}$"))]
        head_commit: String,
    },
    /// Review one exact single commit against its parent (or the empty Git tree for root commits).
    Commit {
        /// Exact 40-hex commit SHA or "HEAD".
        #[schemars(length(min = 4, max = 64))]
        #[schemars(regex(pattern = "^(HEAD|[0-9A-Fa-f]{40})$"))]
        commit: String,
        /// Required for merge commits: "first_parent" or "exact".
        #[schemars(with = "Option<GitCommitParentPolicy>")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_policy: Option<String>,
        /// Optional exact 40-hex parent commit SHA (required when parent_policy is "exact").
        #[schemars(length(min = 40, max = 40))]
        #[schemars(regex(pattern = "^[0-9A-Fa-f]{40}$"))]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_commit: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectUnregisterInput {
    /// Exact canonical Project id, not a fuzzy name or alias.
    #[schemars(length(min = 1, max = 512))]
    pub project: String,
    /// Exact sha256 registration revision from list_projects full output.
    #[schemars(length(min = 71, max = 71))]
    #[schemars(regex(pattern = "^sha256:[0-9A-Fa-f]{64}$"))]
    pub expected_revision: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunnerStatusFilter {
    Any,
    Online,
    Offline,
    Stale,
}
