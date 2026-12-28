#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(
    tag = "tool",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ToolCall {
    /// List registered tool runtime tools.
    ListTools {
        /// Optional read_tool_manifest category filter such as edit, file, git, or runtime.
        #[serde(default)]
        category: Option<String>,
        /// Optional loose feature filter such as read, edit, git, or execution.
        #[serde(default)]
        features: Option<String>,
        /// When true, omit full input/output schemas and return compact tool summaries.
        #[serde(default)]
        summary_only: bool,
        /// Maximum returned tools for focused discovery; capped at 256.
        #[serde(default)]
        limit: Option<usize>,
    },

    /// Execute native argv using bounded synchronous handoff.
    RunProcess {
        /// Configured project id.
        project: String,
        /// Executable name or path, resolved through the Runner execution environment. Native executables
        /// use literal argv.
        #[schemars(length(min = 1, max = 1024))]
        executable: String,
        /// Ordered argv values passed literally to the child process. Defaults to an empty array. Runtime
        /// validation allows at most 16,000 UTF-8 bytes across executable and argv boundaries.
        #[schemars(length(max = 256))]
        #[schemars(inner(length(max = 8192)))]
        #[serde(default)]
        args: Vec<String>,
        /// Optional bounded UTF-8 stdin payload passed through a pipe; null and omission both mean no stdin
        /// payload.
        #[schemars(schema_with = "nullable_stdin_schema")]
        #[serde(default)]
        stdin: Option<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Total process execution lifetime in seconds (minimum 1, default 60). Values above 604800
        /// (7 days) are accepted and clamped to 604800. Short work may return synchronously; longer work keeps
        /// the same execution and returns job_id when durable structured execution is available.
        #[schemars(extend("default" = 60))]
        #[schemars(range(min = 1))]
        #[serde(default)]
        timeout_secs: Option<u64>,
        /// Legacy caller override for same-execution Job handoff grace. The field remains accepted for
        /// compatibility but is hidden from model discovery; Server transport policy and timeout_secs bound
        /// the effective wait. It never extends command lifetime or reruns work.
        #[schemars(skip)]
        #[serde(default)]
        sync_wait_secs: Option<u64>,
        /// Project-relative working directory. Omit, empty string, or '.' for the project root.
        #[schemars(length(max = 1024))]
        #[serde(default)]
        cwd: Option<String>,
        /// Optional caller-declared evidence intent. Set it only when the execution has a real
        /// validation/test/build/format/release/diagnostic/operation classification; it never changes the
        /// command, authorization, or execution authority.
        #[serde(default)]
        purpose: Option<ExecutionPurpose>,
        /// Optional caller-generated unique execution admission key (1..=128 ASCII [A-Za-z0-9._:-]).
        /// Used for single-admission mutual exclusion and atomic tombstone fencing; never replays side effects.
        #[schemars(length(min = 1, max = 128))]
        #[schemars(regex(pattern = "^[A-Za-z0-9._:-]{1,128}$"))]
        #[serde(default, deserialize_with = "deserialize_optional_client_request_id")]
        client_request_id: Option<String>,
        /// Pre-dispatch `current_admission_seq` watermark observed before sending a request with
        /// `client_request_id`. Required to be `>= min_retained_seq` and `<= current_admission_seq`
        /// when `client_request_id` is set; defaults to 0 prior to any admission eviction.
        #[schemars(range(min = 0))]
        #[serde(default)]
        sent_after_seq: Option<i64>,
    },

    /// Execute a shell command in a project directory (sync, short-lived).
    RunShell {
        /// Configured project id.
        project: String,
        /// Shell command to run. At most 65536 UTF-8 bytes; use stdin/files for large data.
        #[schemars(length(max = 65536))]
        command: String,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        #[schemars(extend("default" = 60))]
        /// Total lifetime seconds (default 60, min 1); values above the shared structured-execution
        /// ceiling of 3600 seconds are accepted and clamped to 3600.
        #[schemars(range(min = 1))]
        #[serde(default)]
        timeout_secs: Option<u64>,
        /// Seconds to wait before returning the same background Job. Omit for the connection default
        /// (CLI: up to 50s). Smaller values return earlier; Server limits and timeout_secs still apply.
        /// This never changes command lifetime or re-executes it.
        #[schemars(range(min = 1))]
        #[serde(default)]
        sync_wait_secs: Option<u64>,
        /// Project-relative working directory. Omit, empty string, or '.' for the project root.
        #[serde(default)]
        cwd: Option<String>,
        /// Optional caller-declared evidence intent. Set it only when the execution has a real
        /// validation/test/build/format/release/diagnostic/operation classification; it never changes the
        /// command, authorization, or execution authority.
        #[serde(default)]
        purpose: Option<ExecutionPurpose>,
        /// Optional explicit command language: sh or bash. When omitted, a Runner-backed run_shell uses
        /// that Runner's configured shell. The response always records the actual selection.
        #[serde(default)]
        shell: Option<ExecutionShell>,
        /// Bash login mode. `true` requires `shell="bash"` and executes exactly
        /// `bash -lc <command>` using the Runner-resolved Bash program.
        #[serde(default)]
        login: bool,
        /// Optional caller-generated unique execution admission key (1..=128 ASCII [A-Za-z0-9._:-]).
        /// Used for single-admission mutual exclusion and atomic tombstone fencing; never replays side effects.
        #[schemars(length(min = 1, max = 128))]
        #[schemars(regex(pattern = "^[A-Za-z0-9._:-]{1,128}$"))]
        #[serde(default, deserialize_with = "deserialize_optional_client_request_id")]
        client_request_id: Option<String>,
        /// Pre-dispatch `current_admission_seq` watermark observed before sending a request with
        /// `client_request_id`. Required to be `>= min_retained_seq` and `<= current_admission_seq`
        /// when `client_request_id` is set; defaults to 0 prior to any admission eviction.
        #[schemars(range(min = 0))]
        #[serde(default)]
        sent_after_seq: Option<i64>,
    },

    /// Apply one bounded Codex *** Begin Patch payload transactionally through the owning Runner.
    ApplyPatch {
        /// Runner-registered project id.
        project: String,
        /// Codex apply_patch DSL using *** Begin Patch with Add File, Update File, Delete File, optional
        /// Move to, @@ context, and optional *** End of File markers.
        #[schemars(length(min = 1, max = 262144))]
        patch: String,
        #[schemars(extend("default" = false))]
        /// If true, fully parse and preflight the patch without writing any file.
        #[serde(default)]
        dry_run: Option<bool>,
        #[schemars(extend("default" = "unique"))]
        /// Positioning policy. unique (default) tries Exact, TrimEnd, Trim, then Normalized and requires
        /// exactly one final mutation target at the selected tier; a repeated @@ anchor is allowed when
        /// old_lines still resolves to one target, while anchored pure additions require a unique anchor.
        /// exact_unique additionally requires Exact and unique at every textual positioning decision and is
        /// intended for an explicit stale-context/concurrency fence after reading exact current source.
        /// first_match is only for explicitly requested permissive compatibility and deterministically
        /// selects the first eligible candidate in the highest-priority tier.
        #[serde(default)]
        matching_mode: Option<ApplyPatchMatchingMode>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Delete project-relative files only (not directories).
    DeleteProjectFiles {
        /// Runner-registered project id.
        project: String,
        /// Project-relative file paths to delete.
        paths: Vec<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Restore tracked paths with `git restore -- <paths>`.
    #[serde(rename = "restore_git_paths")]
    GitRestorePaths {
        /// Runner-registered project id.
        project: String,
        /// Project-relative tracked paths to restore.
        paths: Vec<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Discard selected untracked files with `git clean -f -- <paths>`.
    DiscardUntracked {
        /// Runner-registered project id.
        project: String,
        /// Project-relative untracked paths to remove.
        paths: Vec<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Run `git status` on a project (or optional relative `sub_repo` under a multi-repo root).
    #[serde(rename = "get_git_status")]
    GitStatus {
        /// Configured project id.
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Return bounded structured recent git commit history.
    #[serde(rename = "read_git_log")]
    GitLog {
        /// Runner-registered project id.
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Optional exact 40-hex commit snapshot fence. Omit on the first page so Runtime resolves the
        /// current HEAD; parser-ready suggested_call carries the observed commit on later pages.
        #[schemars(length(min = 40, max = 40))]
        #[schemars(regex(pattern = "^[0-9A-Fa-f]{40}$"))]
        #[serde(default)]
        head_commit: Option<String>,
        /// Maximum commits to return (default 20, clamped to 1..100).
        #[serde(default)]
        limit: Option<usize>,
        /// Number of recent commits to skip (default 0, clamped to 0..10000).
        #[serde(default)]
        skip: Option<usize>,
        /// When true, follow only the first parent commit upon seeing a merge commit (`git log --first-parent`).
        #[serde(default)]
        first_parent: Option<bool>,
        /// Optional sub-repository continuation token emitted by `suggested_call` to bind
        /// paginated `read_git_log` follow-ups to the originating project, sub-repository,
        /// `head_commit`, and `first_parent` scope.
        #[schemars(length(min = 1, max = 128))]
        #[serde(default)]
        continuation: Option<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Read one bounded UTF-8 file from an exact Git commit snapshot.
    ReadGitBlob {
        /// Runner-registered project id.
        #[schemars(length(min = 1, max = 512))]
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Exact 40/64-hex commit SHA or "HEAD".
        #[schemars(length(min = 4, max = 64))]
        #[schemars(regex(pattern = "^(HEAD|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$"))]
        commit: String,
        /// Project-relative file path within the commit tree.
        #[schemars(length(min = 1, max = 512))]
        path: String,
        /// Optional 1-based inclusive starting line number.
        #[schemars(range(min = 1))]
        #[serde(default)]
        start_line: Option<usize>,
        /// Optional 1-based inclusive ending line number.
        #[schemars(range(min = 1))]
        #[serde(default)]
        end_line: Option<usize>,
        /// Optional maximum returned text bytes (clamped to 1..=184320, default 65536).
        #[schemars(range(min = 1))]
        #[serde(default)]
        max_result_bytes: Option<usize>,
    },

    /// Return bounded structured local or remote Git refs for a project or sub-repository.
    ReadGitRefs {
        /// Runner-registered project id.
        #[schemars(length(min = 1, max = 512))]
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Closed ref namespace selector: "local" (`refs/heads`) or "remote" (`refs/remotes`).
        ref_kind: GitRefKind,
        /// Optional bounded ref prefix filter (e.g. `origin/` or `release/`).
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        prefix: Option<String>,
        /// Optional bounded case-insensitive substring filter applied server-side.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        query: Option<String>,
        /// Maximum refs to return (default 100, clamped to 1..=500).
        #[schemars(range(min = 1))]
        #[serde(default)]
        limit: Option<usize>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Primary bounded Git review workflow over one closed workspace or committed scope.
    ReviewChanges {
        /// Runner-registered project id.
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Closed review scope. Continuation calls must repeat this exact scope.
        scope: GitReviewScopeInput,
        /// Optional explicit session correlation id. Snapshot reuse is fenced to this identity.
        #[serde(default)]
        session_id: Option<String>,
        /// Patch paths only; workspace identity/metadata remain repository-wide.
        #[serde(default)]
        paths: Option<Vec<String>>,
        /// Maximum hunks on each bounded diff page.
        #[serde(default)]
        max_hunks: Option<usize>,
        /// Maximum lines per returned hunk.
        #[serde(default)]
        max_hunk_lines: Option<usize>,
        /// Raw producer page budget, clamped by the bounded diff engine.
        #[schemars(range(min = 0))]
        #[serde(default)]
        max_page_bytes: Option<usize>,
        /// Opaque token from next_call; repeat its scope and page inputs.
        #[schemars(length(max = 384))]
        #[serde(default)]
        continuation: Option<String>,
    },

    /// Read up to eight UTF-8 files or file ranges under one bounded call.
    ReadFiles {
        /// Configured project id.
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sub_repo: Option<String>,
        /// One to eight project-relative UTF-8 file ranges, returned in request order.
        #[schemars(length(min = 1, max = 8))]
        #[serde(deserialize_with = "deserialize_read_files_items")]
        items: Vec<ReadFilesItem>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// When true, every successful item returns numbered text instead of plain text.
        #[serde(default)]
        with_line_numbers: Option<bool>,
        #[schemars(extend("default" = 65536))]
        /// Optional primary model-facing batch projection budget in bytes. Defaults to 64 KiB. Any
        /// recognized nonnegative integer is accepted and runtime-clamped to the fixed 8..512 KiB
        /// inspection bounds; raise the effective budget only for explicit broad/deep reads. If the current
        /// budget cannot return any part of the first remaining item, the result supplies a bounded
        /// increase_result_budget suggested call; otherwise batch continuation reuses the current effective
        /// budget.
        #[schemars(range(min = 0))]
        #[serde(default)]
        max_result_bytes: Option<usize>,
    },

    /// Stop a bounded runtime Job. Calling this tool expresses cancellation intent.
    StopJob {
        /// Configured project id that must match the job project.
        project: String,
        /// Existing runtime Job id to stop.
        job_id: String,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Must be true to stop or no-op an already-finished job; false returns confirmation_required.
        /// The execution-only CLI adapter treats an explicit stop_job call as this intent.
        #[serde(default)]
        confirm: bool,
    },

    /// Observe up to eight existing Jobs using one shared bounded wait. Each
    /// item reuses the canonical single-Job observation-token and projection
    /// path; item failures are isolated and no Job is launched or modified.
    ObserveJobs {
        /// Existing Jobs to observe in input order. Each item supplies either a raw job_id
        /// (optionally with after_observation_token) or one compact observation_ref from a prior
        /// successful response. Selectors are mutually exclusive and duplicate resolved Jobs are rejected.
        #[schemars(schema_with = "observe_jobs_items_schema")]
        #[serde(deserialize_with = "deserialize_observe_jobs_items")]
        items: Vec<ObserveJobsItem>,
        #[serde(
            default = "default_observe_jobs_tail_lines",
            deserialize_with = "deserialize_observe_jobs_tail_lines"
        )]
        #[schemars(extend("default" = 40))]
        /// Global per-stream bound. Values above 200 are accepted and clamped to 200. First observations
        /// return a current tail; token follow-ups return the latest incremental tail. Explicit page=true
        /// reads forward from the token for log recovery; use 200 lines per page.
        #[schemars(range(min = 1))]
        tail_lines: usize,
        /// Optional one shared bounded wait (a maximum), never a minimum sleep or multiplied by item count.
        /// Omitted wait_secs returns an immediate observation. Terminal waits need no token; change
        /// waits without a token return an immediate baseline. Values above 100 seconds are clamped to 100.
        /// wake_on selects early wake behavior; updates never
        /// extend the deadline. Runtime accepts explicit waits up to 100 seconds; MCP transport may clamp
        /// that wait further using the effective Server-side Host timing profile. Use terminal waits
        /// when further useful progress depends on terminal outcome; otherwise defer observation while
        /// independent work continues.
        #[schemars(range(min = 1))]
        #[serde(default, deserialize_with = "deserialize_observe_jobs_wait_secs")]
        wait_secs: Option<u64>,
        #[schemars(extend("default" = "terminal"))]
        /// Bounded-wait wake policy. terminal (default) waits for any selected Job to finish. change returns on any observable change.
        /// meaningful_change suppresses sequence-only heartbeat revisions but still wakes for log,
        /// lifecycle, progress, activity and recovery changes. terminal waits for any Job to be terminal;
        /// use it for one Job or when any terminal result unblocks progress. all_terminal waits for every
        /// Job in a predetermined set needed before progress. Terminal policies coalesce non-terminal
        /// updates and all policies return immediately on any item error or at the shared deadline.
        /// Deadline returns timeout even when changed=true; deltas remain relative to the caller's
        /// original tokens. No token is required for terminal/all_terminal; change policies need a baseline. No wait_secs means immediate observation.
        #[serde(default)]
        wake_on: ObserveJobsWakeOn,
        /// Opt-in projection for proven successful structured validation Jobs. Removes routine
        /// passed-test/progress lines only; preserves diagnostics, lifecycle, counts and log boundaries.
        /// A returned suggested_call expands retained logs from the original cursor, not the advanced
        /// observation token. Failures, unknown results and ordinary commands keep their full projection.
        #[serde(default)]
        #[schemars(extend("default" = false))]
        summary_only: bool,
    },

    /// List files in a Runner-registered project directory (bounded, read-only).
    /// Returns project-relative paths plus a file/dir kind. Routed to the
    /// owning registered Runner via the `file_list` op; the server never reads
    /// the Runner project path directly.
    ListProjectFiles {
        /// Runner-registered project id.
        project: String,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Optional project-relative directory to list (default: project root).
        #[serde(default)]
        path: Option<String>,
        #[schemars(extend("default" = 200))]
        /// Maximum number of entries to return; runtime clamps to 1..500 (default 200).
        #[serde(default)]
        limit: Option<usize>,
        #[schemars(extend("default" = 0))]
        /// Zero-based entry offset for deterministic paging; use next_offset from the previous page.
        #[schemars(range(min = 0))]
        #[serde(default)]
        offset: Option<usize>,
    },

    /// Return a deterministic, bounded, metadata-only overview of an
    /// Runner-registered project. The owning Runner scans directory entries;
    /// file contents are never read and no LLM is used.
    #[serde(rename = "read_project_overview")]
    ProjectOverview {
        /// Full Runner runtime project id (legacy agent:<client_id>:<project_id> identity).
        project: String,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Optional project-relative directory scope (default: project root).
        #[serde(default)]
        path: Option<String>,
        #[schemars(extend("default" = 2))]
        /// Bounded scan depth; defaults to 2 and is clamped by the runtime to 1..4.
        #[serde(default)]
        max_depth: Option<usize>,
        #[schemars(extend("default" = 200))]
        /// Bounded scanned-entry limit; defaults to 200 and is clamped by the runtime to 20..500.
        #[serde(default)]
        limit: Option<usize>,
    },

    /// Run up to eight independent bounded project-text searches under one
    /// project authorization.
    SearchProjectTexts {
        /// Runner-registered project id.
        project: String,
        /// One to eight independent bounded text-search queries, returned in request order.
        #[schemars(length(min = 1, max = 8))]
        #[serde(deserialize_with = "deserialize_search_project_texts_queries")]
        queries: Vec<SearchProjectTextsQuery>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        #[schemars(extend("default" = 65536))]
        /// Optional primary model-facing batch projection budget in bytes. Defaults to 64 KiB. Any
        /// recognized nonnegative integer is accepted and runtime-clamped to the fixed 8..512 KiB
        /// inspection bounds. Whole-query batch follow-up is returned as one parser-ready suggested_call
        /// when that complete suffix call fits the bounded model result; otherwise no raw cursor or
        /// oversized fake call is exposed. If the first remaining query cannot fit, Runtime may raise this
        /// budget, while hard-cap zero progress requires narrowing that query's limit/context/path.
        #[schemars(range(min = 0))]
        #[serde(default)]
        max_result_bytes: Option<usize>,
    },

    /// Read-only model-facing git worktree summary for a project. Reports
    /// branch/head, parsed status counts/files, diff stat, warnings, suggested
    /// next actions, and optional bounded diff hunks. Routed to the owning
    /// agent.
    #[serde(rename = "read_workspace_changes")]
    ShowChanges {
        /// Runner-registered project id.
        project: String,
        /// Optional relative sub-repository path inside a multi-repo project root.
        #[schemars(length(min = 1, max = 256))]
        #[serde(default)]
        sub_repo: Option<String>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Include bounded diff hunks (default false).
        #[serde(default)]
        include_diff: Option<bool>,
        /// Maximum hunks to return when include_diff=true (clamped).
        #[serde(default)]
        max_hunks: Option<usize>,
        /// Maximum lines per hunk when include_diff=true (clamped).
        #[serde(default)]
        max_hunk_lines: Option<usize>,
        /// Optional recent session-event diagnostic projection (clamped). Omit or use 0 for the compact
        /// default, which keeps review signals and changed paths without event history.
        #[serde(default)]
        session_event_limit: Option<usize>,
    },

    /// List bounded runtime Job summaries for caller-visible Runner work.
    /// Never returns stdout/stderr bodies — only metadata (job_id, kind,
    /// status, project, timestamps, exit_code).
    ListJobs {
        /// Maximum number of job summaries to return after all filters. Defaults to 100 when
        /// status="active", otherwise 50. Values above 256 are accepted and clamped to 256.
        #[schemars(range(min = 1))]
        #[serde(default)]
        limit: Option<usize>,
        /// Optional status filter: exact Job status (e.g. running, completed, failed) or "active"
        /// to match all non-terminal and recovering Jobs.
        #[serde(default)]
        status: Option<String>,
        /// Optional exact full runtime Project id; filters only already caller-visible Jobs.
        #[schemars(length(min = 1, max = 512))]
        #[serde(default)]
        project: Option<String>,
        /// Optional exact session correlation id; filters only already caller-visible Jobs.
        #[schemars(length(min = 1, max = 128))]
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Atomically inspect and tombstone-fence 1..=32 execution client_request_id entries for one Project.
    FenceExecutionRequests {
        /// Runner-registered project id.
        #[schemars(length(min = 1, max = 512))]
        project: String,
        /// 1..=32 execution request keys with their pre-dispatch sent_after_seq watermark.
        #[schemars(length(min = 1, max = 32))]
        #[serde(deserialize_with = "deserialize_execution_fence_items")]
        items: Vec<ExecutionFenceItem>,
    },

    /// Write a UTF-8 file in a project via the owning Runner. Creates new files
    /// and, with `overwrite=true` plus the current `expected_read_revision`,
    /// replaces existing ones without a stale read clobbering concurrent work.
    /// The server never reads the Runner filesystem directly; the write runs as
    /// a native agent file operation.
    WriteProjectFile {
        /// Runner-registered project id.
        project: String,
        /// Project-relative file path.
        path: String,
        /// UTF-8 file content (no NUL).
        content: String,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
        /// Allow intentional replacement of an existing file (default false); true requires
        /// expected_read_revision.
        #[serde(default)]
        overwrite: Option<bool>,
        /// Current read_revision returned by read_files for this exact Project/path snapshot. Required with
        /// overwrite=true; omit for new-file creation. ToolRuntime resolves it to the Runner wire SHA
        /// guard.
        #[schemars(range(min = 1, max = 9007199254740991u64))]
        #[serde(default)]
        expected_read_revision: Option<u64>,
    },

    /// Apply a bounded transactional batch of edit/create/delete/rename file
    /// changes via the owning Runner. Whole-file and positional changes carry
    /// a model-facing read revision from read_files. Every change is preflighted before the first mutation. `dry_run` computes the full plan without writing. Model/API
    /// exposure is derived from the canonical ToolDefinition surface.
    #[serde(rename = "edit_project_files")]
    ApplyTextEdits {
        /// Runner-registered project id.
        project: String,
        /// Transactional list of 1..16 file changes. For multiple independent edits to the same file, use ONE
        /// change with multiple entries in edits. Never repeat a source or destination path in changes.
        /// All edits in one file change resolve against the same original source snapshot.
        #[schemars(length(min = 1, max = 16))]
        changes: Vec<ApplyFileChangeInput>,
        /// If true, compute the plan without writing.
        #[serde(default)]
        dry_run: Option<bool>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Read-only workspace hygiene inspection. Detects pollution risks before
    /// deployment smoke, model handoff, or real development: dirty worktree,
    /// untracked temporary/smoke/anchor files, cache directories, secret-like
    /// path names, and large untracked files. Never cleans, deletes, restores,
    /// or modifies the project. Never reads file contents, env values, tokens,
    /// or stdout/stderr bodies. Suspicious secret files are identified by
    /// path/name only. Model/API exposure is derived from the canonical
    /// ToolDefinition surface.
    #[serde(rename = "check_workspace_hygiene")]
    WorkspaceHygieneCheck {
        /// Runtime project id.
        project: String,
        /// Maximum findings to return. Defaults to 50; values above 200 are accepted and clamped to 200.
        #[schemars(range(min = 1))]
        #[serde(default)]
        max_findings: Option<usize>,
        /// Also report tracked suspicious path names (default false). When false, only untracked entries
        /// and the dirty-worktree summary are reported. Never reads file contents.
        #[serde(default)]
        include_tracked: Option<bool>,
        /// Optional explicit session correlation id.
        #[serde(default)]
        session_id: Option<String>,
    },

    /// Locate an already registered workspace without creating a registration.
    /// Exactly one selector is required: an exact registered path or a non-empty literal query.
    ResolveWorkspace {
        /// Exact caller-visible Runner; never fall through to another machine.
        #[schemars(length(min = 1, max = 128))]
        client_id: String,
        /// Exact registered absolute path; no filesystem or symlink guessing. Exclusive with query.
        #[serde(default)]
        #[schemars(length(min = 1, max = 4096))]
        path: Option<String>,
        /// Literal case-insensitive substring over id, name, path and description.
        #[serde(default)]
        #[schemars(length(min = 1, max = 200))]
        query: Option<String>,
        /// Candidate bound, default 20, clamped to 1..100. Never resolves ambiguous matches by rank.
        #[serde(default)]
        limit: Option<usize>,
    },

    /// Preview or unregister explicit Project registrations; files are never deleted.
    UnregisterProjects {
        #[schemars(length(min = 1, max = 16))]
        items: Vec<ProjectUnregisterInput>,
        /// Default true: inspect exact revisions without dispatch. Not a lease or success guarantee.
        #[serde(default = "default_true")]
        dry_run: bool,
        /// Required true for execution; every item rechecks ownership, CAS and active Jobs.
        #[serde(default)]
        confirm: bool,
    },

    ListProjects {
        /// Exact Runner client_id. Filters only caller-visible Projects on that Runner.
        #[schemars(length(min = 1, max = 128))]
        #[serde(default)]
        client_id: Option<String>,
        /// Exact full runtime Project id (agent:<client_id>:<project_id>).
        #[schemars(length(min = 1, max = 512))]
        #[serde(default)]
        project: Option<String>,
        /// Bounded deterministic case-insensitive text filter over already-visible Project metadata.
        #[schemars(length(min = 1, max = 200))]
        #[serde(default)]
        query: Option<String>,
        /// Page size, default 30, clamped to 100 after authorization and filters.
        #[schemars(range(min = 1))]
        #[serde(default)]
        limit: Option<usize>,
        /// Live offset, default 0, in stable Runtime Project ID order. Registry or authorization changes may repeat/omit rows; restart at zero and deduplicate IDs.
        #[serde(default)]
        offset: usize,
        /// Include cached Runner-inventory Git branch/HEAD/dirty, not a fresh filesystem read.
        #[serde(default)]
        include_git_summary: bool,
        /// Compact workspace selection including exact paths, without revisions or detailed policy.
        #[serde(default)]
        summary_only: bool,
    },

    /// Register an existing directory as a WebCodex project on a selected
    /// agent. The Runner validates the path against its own policy, writes a
    /// project registration record `<project_registry_dir>/<id>.toml` atomically, and refreshes its local
    /// Project list. The Server refreshes its cached Project summaries for
    /// that Runner so `list_projects` sees the new Project immediately. This is
    /// a mutating Runner-side operation constrained by Runner policy; the Server
    /// never writes Project config files on the Runner host directly.
    RegisterProject {
        /// Registered Runner client_id.
        client_id: String,
        /// Project id (ASCII letters, digits, '-', '_'; no slash).
        id: String,
        /// Human-readable project name, bounded to 120 UTF-8 bytes server-side.
        name: String,
        /// Existing absolute directory path on the Runner. Git is not required.
        path: String,
        /// Optional project description, bounded to 500 UTF-8 bytes server-side.
        #[serde(default)]
        description: Option<String>,
        /// Allow patch operations on this project (default true).
        #[serde(default = "default_true")]
        allow_patch: bool,
        /// Overwrite an existing project config file (default false).
        #[serde(default)]
        overwrite: bool,
    },

    /// Unregister one exact Runner project registration using a revision
    /// observed from `list_projects`. This removes only WebCodex registration
    /// state; it never deletes the project directory, Git worktree, or branch.
    /// The target deliberately bypasses generic project pre-resolution so a
    /// terminal `already_unregistered` Runner outcome remains representable.
    UnregisterProject {
        /// Exact full runtime project id returned by list_projects (agent:<client_id>:<project_id>).
        project: String,
        /// Exact sha256 revision returned by the same list_projects observation; stale revisions fail
        /// closed.
        expected_revision: String,
    },

    /// Create a new directory on the selected Runner, or explicitly adopt an
    /// already-existing empty directory, and register it as a WebCodex project.
    /// The Runner validates the path against its own policy, creates or adopts
    /// the directory (and may add requested template files / git init), writes
    /// a project registration record `<project_registry_dir>/<id>.toml` atomically, and refreshes its local
    /// Project list. The Server refreshes its cached Project summaries so
    /// `list_projects` sees the new Project immediately. This is a mutating
    /// Runner-side operation constrained by Runner policy; the Server never
    /// creates directories or writes Project config files on the Runner host
    /// directly.
    CreateProject {
        /// Registered Runner client_id.
        client_id: String,
        /// Project id (ASCII letters, digits, '-', '_'; no slash).
        id: String,
        /// Human-readable project name, bounded to 120 UTF-8 bytes server-side.
        name: String,
        /// Absolute directory path to create and register on the Runner. If it already exists, it must be
        /// empty and adopt_existing_empty must be true.
        path: String,
        /// Optional project registration description, bounded to 500 UTF-8 bytes server-side. The 'empty'
        /// template never creates project files from this metadata; the 'basic' template also includes it
        /// in generated README.md content.
        #[serde(default)]
        description: Option<String>,
        /// Allow patch operations on this project (default true).
        #[serde(default = "default_true")]
        allow_patch: bool,
        /// Template: 'empty' (default; generates no project files) or 'basic' (generates README.md and
        /// .gitignore). git_init is a separate explicit side effect.
        #[serde(default)]
        template: Option<String>,
        /// Initialize git in the new directory (default false).
        #[serde(default)]
        git_init: bool,
        /// Adopt an already-existing empty target directory instead of requiring create_project to create
        /// it (default false). Non-empty directories are always rejected.
        #[serde(default)]
        adopt_existing_empty: bool,
        /// Overwrite an existing project config file (default false).
        #[serde(default)]
        overwrite: bool,
    },

    /// List connected Runners.
    ListRunners {
        /// Exact single Runner client_id. Mutually exclusive with client_ids.
        #[schemars(length(min = 1, max = 128))]
        #[serde(default)]
        client_id: Option<String>,
        /// Bounded exact Runner client_ids. Mutually exclusive with client_id; duplicates are rejected.
        #[schemars(length(min = 1, max = 8))]
        #[schemars(inner(length(min = 1, max = 128)))]
        #[schemars(extend("uniqueItems" = true))]
        #[serde(default)]
        client_ids: Option<Vec<String>>,
        /// Explicitly include up to 100 enabled Projects per Runner, independently of summary_only.
        /// Omitted/false keeps counts only. Use projects_offset and each projects_next_offset to continue.
        #[serde(default)]
        include_projects: Option<bool>,
        /// Zero-based Project-id offset for include_projects=true, default 0. Prefer an exact client_id
        /// when paging one Runner's Projects. Each page reauthorizes fresh inventory.
        #[serde(default)]
        projects_offset: usize,
        /// Literal case-insensitive substring over Runner id, display name and hostname.
        #[serde(default)]
        #[schemars(length(max = 200))]
        query: Option<String>,
        /// Online=connected; offline=not connected (includes stale); stale=heartbeat-expired inventory.
        #[serde(default)]
        status: Option<RunnerStatusFilter>,
        /// Matching Runner page size, default 30, clamped to 1..100 after authorization and filtering.
        #[serde(default)]
        limit: Option<usize>,
        /// Zero-based offset in client_id order. Each call reauthorizes a fresh inventory; registration
        /// or visibility changes can repeat/skip entries. Restart at zero to reconcile.
        #[serde(default)]
        offset: usize,
        /// Default true: compact identity, health, Project/Job counts and provider choices.
        /// Set false for capabilities, build, synchronization status and diagnostic metadata.
        #[serde(default = "default_true")]
        summary_only: bool,
    },

    /// Validate the candidate at one exact Runner process's startup-bound config
    /// path without mutating active configuration or instantiating providers.
    #[serde(rename = "check_runner_config")]
    RunnerConfigCheck {
        /// Exact caller-visible Runner client_id whose startup-bound runner.toml candidate is checked. No
        /// filesystem path is accepted.
        #[schemars(length(min = 1, max = 128))]
        client_id: String,
    },

    /// Activate the disk candidate on one exact Runner process with an optimistic
    /// active-generation fence. The Runner never accepts a filesystem path here.
    #[serde(rename = "reload_runner_config")]
    RunnerConfigReload {
        /// Exact caller-visible Runner client_id whose startup-bound runner.toml candidate is activated. No
        /// filesystem path is accepted.
        #[schemars(length(min = 1, max = 128))]
        client_id: String,
        /// Optimistic active-config generation fence previously observed from check_runner_config,
        /// get_runtime_status, or list_runners. A mismatch is rejected before candidate validation or mutation.
        #[schemars(range(min = 1))]
        expected_generation: u64,
    },

    /// Return a structured runtime health/observability summary.
    ///
    /// This is a read-only observability tool: it never exposes tokens,
    /// secrets, full env, or stdout/stderr. It returns service metadata,
    /// Project config status, Runner summaries, and Job counts.
    #[serde(rename = "get_runtime_status")]
    RuntimeStatus {
        /// True selects sparse health, Project/Job counts and protocol/build/source alignment without
        /// inventories. Canonical/API default is false (full diagnostics); MCP defaults omission to true.
        #[serde(default)]
        compact: bool,
        /// Alias for compact=true. Returns the same compact runtime observability shape. Defaults to false.
        #[serde(default)]
        summary_only: bool,
        /// Exact caller-visible Runner client_id. Focused source alignment evaluates only this Runner; omit
        /// for fleet-wide status.
        #[schemars(length(min = 1, max = 128))]
        #[serde(default)]
        client_id: Option<String>,
    },

    /// Admin-only diagnostic query or exact retained metadata/full trace read.
    /// Omit trace_ref to query calls by time/Project/tool/Window; supply it to
    /// read an event page, or add payload_index for one retained full payload.
    ReadToolTrace {
        #[serde(default)]
        trace_ref: Option<String>,
        #[serde(default)]
        query: Option<crate::tool_inputs::ToolTraceQuery>,
        #[serde(default)]
        offset: Option<usize>,
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        payload_index: Option<usize>,
    },

    /// Schema-free discovery by query/category/intent; exact tool_name returns one input contract.
    /// Discovery does not register Host tools or change invocation authority.
    #[serde(rename = "read_tool_manifest")]
    ToolManifest {
        #[schemars(length(min = 1, max = 128))]
        /// Optional exact model-visible runtime tool name for one-tool contract discovery.
        #[serde(default)]
        tool_name: Option<String>,
        /// Natural-language task or exact tool name; ranks admitted tools only.
        #[serde(default)]
        #[schemars(length(max = 200))]
        query: Option<String>,
        /// 1..100 results; query default 20.
        #[serde(default)]
        limit: Option<usize>,
        /// Canonical category; distinct from cross-category task intent.
        #[serde(default)]
        category: Option<String>,
        /// Task view: maintenance, coding, audit, exploration, release or discovery.
        #[serde(default)]
        intent: Option<String>,
        /// Omitted: false for exact tool_name/query, true for category/intent/broad discovery.
        #[serde(default = "default_true")]
        include_recommended_flows: bool,
        /// Include aggregate risks in broad output (default true); focused output keeps per-tool risks. No authority change.
        #[serde(default = "default_true")]
        include_risk_summary: bool,
    },
}
