# zxcz-runner (`zxcz-v1`) Runtime & Fork Contract

This document is the canonical contract for the slimmed `zxcz-runner` fork serving
[zxcz Code](https://github.com/pudding240611/zxcz-code) A+ remote workspaces.

## 1. Workspace & binary overview

The slimmed workspace consists of **14 Cargo packages** (root `zxcz-server` + 13
crates under `crates/`) producing **3 binaries**:

| Binary | Owning package | Role |
| --- | --- | --- |
| `zxcz` | `crates/zxcz-cli` | Operator CLI (`server`, `runner`, `ops smoke-preflight`, config & token utilities) |
| `zxcz-server` | `zxcz-server` (`src/bin/zxcz-server.rs`) | `zxcz-v1` MCP Gateway, Runtime HTTP API, Runner registry |
| `zxcz-runner` | `crates/zxcz-runner` | Account-free remote workspace agent (files, patches, Git, shell/process execution, process-tree ownership) |

Workspace crates (13): `zxcz-admin`, `zxcz-build-info`, `zxcz-cli`,
`zxcz-core`, `zxcz-environment`, `zxcz-process`, `zxcz-runner`,
`zxcz-runner-config`, `zxcz-runner-registry`, `zxcz-store`,
`zxcz-tool-contracts`, `zxcz-tool-runtime-contracts`,
`zxcz-workspace`.

All planning, multi-agent orchestration, workflow sessions, goals, memory,
skills, desktop/computer control, browser automation, LSP, OAuth2 server, and
native plugin subsystems have been retired from this execution plane. The runtime
retains **34 canonical tools** (`read_files`, `list_project_files`,
`read_project_overview`, `search_project_texts`, `get_git_status`,
`edit_project_files`, `write_project_file`, `apply_patch`, `run_shell`,
`run_process`, `observe_jobs`, `stop_job`, `list_jobs`,
`fence_execution_requests`, `review_changes`, `read_workspace_changes`,
`read_git_log`, `read_git_blob`, `list_projects`, `register_project`,
`unregister_project`, `unregister_projects`, `create_project`,
`resolve_workspace`, `list_runners`, `get_runtime_status`,
`read_tool_manifest`, `check_runner_config`, `reload_runner_config`,
`check_workspace_hygiene`, `delete_project_files`, `restore_git_paths`,
`discard_untracked`, plus hidden diagnostic `read_tool_trace`).

## 2. `zxcz-v1` wire contract

### 2.1 Transport headers and capability handshake

- `X-Zxcz-MCP-Surface: zxcz-v1` (omitted defaults to `zxcz-v1`; `adaptive` and
  `cli` are rejected) selects the sole supported structured `zxcz-v1` MCP
  surface on `/mcp`. Legacy `X-WebCodex-MCP-*` headers are retired and ignored.
- `X-Zxcz-MCP-Project: <project-id>` optionally supplies a default project
  target for omitted required `project` arguments (explicit tool arguments
  always win; this header is a target preference, never authorization).
- `X-Zxcz-MCP-Profile` / `X-Zxcz-MCP-Budget-Secs` configure the `direct` host
  profile and request budget.
- `initialize` (and `server/discover`) on `zxcz-v1` returns capability metadata under
  `result.capabilities.experimental.zxcz`:
  ```json
  {
    "surface": "zxcz-v1",
    "protocol_version": "1.1",
    "current_admission_seq": 0,
    "metadata_source": "server",
    "os": "linux",
    "arch": "aarch64",
    "max_output_bytes": 262144,
    "supported_tools": ["apply_patch", "..."],
    "git_snapshot": true,
    "multi_repo": true
  }
  ```
  When `X-WebCodex-MCP-Project` names an authorized, online Runner project whose
  identity can be verified without probing, `metadata_source` becomes `"runner"`
  and `os`, `arch`, `max_output_bytes`, `git_snapshot`, and `multi_repo` reflect
  that target Runner's build, policy, and advertised `git_snapshot_v1` capability;
  otherwise the handshake fails closed to server metadata.
  `cli` and `adaptive` surfaces do not emit `capabilities.experimental.zxcz`.
- **Single-RTT compound Git snapshot & multi-repo discovery**: when the target
  Runner advertises `git_snapshot_v1`, `get_git_status` executes a read-only
  `project_git_snapshot` operation that returns pure porcelain `stdout` (stripped
  of the `## ` header for `v0.6.0` compatibility) alongside structured `branch`,
  `head`, `upstream`, `ahead`, `behind`, `clean`, `counts`, `truncated`,
  `total_bytes`, and `returned_bytes` in one round trip. When the root is not a
  Git worktree and `sub_repo` is omitted, the Runner performs a bounded depth-1
  scan (`<= 1024` entries, `<= 32` repos, 15s deadline, symlinks excluded) and
  returns `sub_repos` / `sub_repos_truncated`. Both `get_git_status` and
  `read_workspace_changes` accept an optional validated relative `sub_repo`
  target. Large outputs across `run_shell`, `run_process`, `get_git_status`, and
  `read_workspace_changes` emit additive `truncated` and exact `total_bytes`
  (omitted when unknown, e.g. legacy Runners or prefix-limited drains).
- `GET /metrics` exposes bounded Prometheus text exposition (`v0.0.4`) for
  `tool_runtime_duration_seconds`, `tool_outcomes_total`, `tool_result_bytes`,
  `mcp_call_duration_seconds` (with `client_id` and `surface` labels), and
  `runner_connected_count`. Access requires `SCOPE_ADMIN` (bootstrap or admin
  PAT). Routine WebSocket/QUIC `ping`/`pong` and successful per-envelope stream
  metrics log at `DEBUG` by default while disconnects, backpressure, and errors
  remain at `INFO`/`WARN`.

### 2.2 Pre-sparsification `structuredContent`

Unlike `cli` (which strips `structuredContent` after rendering text), `zxcz-v1`
keeps both the rendered text content and the **pre-sparsification** canonical
payload in `result.structuredContent`:

```json
{
  "success": true,
  "output": { "...": "canonical pre-sparsification runtime output" },
  "error": null
}
```

Clients consume `structuredContent` directly instead of parsing text output or
relying on sparsified model fields.

### 2.3 Direct tools on `tools/list` and gateway compatibility

`zxcz-v1` directly exposes **19 tools** on `tools/list` when no default
project is set (**18** when `X-WebCodex-MCP-Project` is set, omitting
`list_projects`). Each descriptor preserves its `project` property in
`inputSchema` and omits `_wc`, `outputSchema`, and `_meta`:

- **6 base coding direct tools** (shared with `cli`): `read_files`,
  `search_project_texts`, `edit_project_files`, `run_shell`, `observe_jobs`,
  `stop_job`.
- **12 `zxcz-v1` extra direct tools**: `list_project_files`,
  `read_project_overview`, `get_git_status`, `write_project_file`,
  `apply_patch`, `run_process`, `list_jobs`, `fence_execution_requests`,
  `review_changes`, `read_workspace_changes`, `read_git_log`, `read_git_blob`.
- **`list_projects`**: exposed directly when `X-WebCodex-MCP-Project` is **not**
  set.
- `read_tool_manifest` and `call_runtime_tool` are omitted from `zxcz-v1`
  `tools/list`.
- **Transition compatibility**: `call_runtime_tool` remains callable during
  rollout, and `X-WebCodex-MCP-Surface: cli` keeps `read_tool_manifest` +
  `call_runtime_tool` unchanged so existing `zxcz-code` releases can migrate
  cleanly to `zxcz-v1`.

### 2.4 Orthogonal execution & job state

Execution and job inspection responses (`run_shell`, `run_process`,
`observe_jobs`, `list_jobs`, `stop_job`) separate execution lifecycle from
server recovery bookkeeping using three orthogonal fields:

- `lifecycle`: canonical Runner job lifecycle state (`queued`, `running`,
  `completed`, `failed`, `cancelled`, `timed_out`, `lost`, etc.).
- `terminal`: boolean indicating whether the job has reached a terminal
  execution state.
- `server_recovery_state`: `"none"` during normal operation or `"recovering"`
  while the server is reconciling a reconnecting Runner after restart or
  transport drop.

### 2.5 Execution admissions & tombstone fencing

Replay safety for `run_shell` and `run_process` is backed by persistent
`wc_execution_admissions`, `wc_execution_admission_meta`, and per-scope
`wc_execution_admission_scopes` tables:

- Callers supply `client_request_id` and `sent_after_seq` to bind an execution
  attempt to the server's monotonic admission sequence.
- Admission states are closed: `admitted_uncertain`, `job_assigned`,
  `completed_sync`, `rejected_pre_dispatch`, and `fenced_cancelled`.
- Retention and `min_retained_seq` watermarks are tracked per
  `(principal_partition, project_id)` scope (512-row guaranteed floor per active
  scope, 24-hour TTL preference above floor, 4,096 per-scope cap, 32,768 global
  ceiling with LRU fallback) so high-volume projects do not evict quiet
  projects into spurious `evicted_unknown` write-lock deadlocks.
- `fence_execution_requests` atomically fences stale or abandoned requests
  against the requesting scope's `min_retained_seq`. Fencing an absent
  `client_request_id` inserts a `fenced_cancelled` tombstone row and advances
  `current_admission_seq` so late-arriving requests fail closed without
  executing.
- Every `run_shell`, `run_process`, and `fence_execution_requests` response—
  including early input/auth/budget failures—includes `current_admission_seq` so
  clients always observe the authoritative fence watermark.

### 2.6 Startup hardening & isolated container bridge

- Both `zxcz-runner` and `zxcz-server` invoke `zxcz_process::pre_main_hardening()`
  at process startup to scrub `LD_*` / `DYLD_*` dynamic-linker injection
  variables, set `RLIMIT_CORE = 0`, set Linux `PR_SET_DUMPABLE = 0`, and enable
  macOS `PT_DENY_ATTACH` on non-debug builds.
- For containerized deployments that require host-gateway isolation beyond
  plain Docker `--internal` networks, see
  [`deploy/docker/compose.isolated-bridge.yaml`](../deploy/docker/compose.isolated-bridge.yaml)
  and [Deployment](DEPLOYMENT.md#host-gateway-isolation-docker-isolated-bridge).

### 2.7 Git commit validation

Committed Git inspection (`review_changes`, `read_git_log`, `read_git_blob`,
and single-commit / range probes in `src/tool_runtime/git_committed.rs`)
currently validates exact commit selectors as **40-character hexadecimal SHA-1**
object IDs (or literal `"HEAD"` where selectors are accepted). Invalid or
abbreviated selectors fail closed with `invalid_commit_id`.

## 3. SQLite migration (`PRAGMA user_version = 1002`), backup & rollback

### 3.1 Automatic pre-migration online backup

On `Database::open` (`crates/zxcz-store/src/schema.rs`):

1. Existing retained core tables are validated **before** enabling WAL or
   performing any write; corrupted or incompatible core schemas fail closed
   without touching the file.
2. If the database already contains user tables and `PRAGMA user_version < 1002`,
   the server creates a consistent SQLite online backup at:
   ```text
   <db_path>.pre-zxcz-<unix_ts>.bak
   ```
   (with `-<n>` collision suffix if needed) before running any schema DDL.
3. The migration creates `wc_execution_admission_meta`,
   `wc_execution_admission_scopes`, and `wc_execution_admissions`, drops retired
   pre-slim triggers/views, backfills per-scope watermarks from existing
   admissions, and stamps `PRAGMA user_version = 1002` (so older `1001` binaries
   fail closed instead of ignoring per-scope eviction watermarks).

### 3.2 Rollback procedure

If an upgrade fails startup or smoke verification and you need to roll back to
an older pre-`zxcz-v1` server binary:

1. Stop `webcodex-server` completely so no writer holds the SQLite file.
2. Verify the pre-migration backup file `<db_path>.pre-zxcz-<unix_ts>.bak`
   exists and passes `sqlite3 <backup> 'PRAGMA integrity_check;'`.
3. Move the migrated `<db_path>` (along with any `<db_path>-wal` and
   `<db_path>-shm` sidecar files) aside to a recovery directory.
4. Copy or move `<db_path>.pre-zxcz-<unix_ts>.bak` back into place at
   `<db_path>` with the original ownership and file permissions.
5. Restore the previous binaries (`webcodex`, `webcodex-server`,
   `webcodex-runner`) and start the services, then confirm `/healthz` and
   project visibility.

See also [WebCodex compatibility policy](compatibility-policy.md).

## 4. Builds, releases, and upgrades

A push to `personal/zxcz-adapt` runs the server, tool contract, CLI, and Runner
Rust tests and uploads smoke-tested native archives to Actions. A push to
`build/runtime` runs the same checks and publishes a GitHub prerelease tagged
`v<version>` after the tests and all selected builds pass.

Both branches select native builders using
[`.github/fork-runtime-platform`](../.github/fork-runtime-platform). The default
is `linux-x64`. The other values are `linux-arm64`, `darwin-arm64`, and `all`.
A push to `build/runtime` must include `linux-x64`. The
[workflow](../.github/workflows/fork-runtime.yml) also accepts `platform`
(`linux-x64`, `linux-arm64`, `linux`, `darwin-arm64`, `all`), `version`,
`publish`, and `run_tests` on manual dispatch. Leaving `version` blank yields
`<Cargo workspace version>-stage.<run number>`. Prerelease versions containing
`-` build with the fast `dogfood` profile; formal versions build with `release`.
`linux-x64` builds on `ubuntu-22.04` (glibc 2.35 for Debian 12 compatibility)
and `linux-arm64` builds on `ubuntu-24.04-arm`. Manual runs upload Actions
artifacts by default; set `publish` explicitly to create a release. Set
`run_tests=false` only for fast mid-loop stage iterations after local checks
pass; keep `run_tests=true` on initial and final acceptance packages. GitHub
requires the workflow file on the fork's default branch for manual dispatch.

Each `zxcz-<version>-<platform>.tar.gz` contains `zxcz`,
`zxcz-server`, and `zxcz-runner` at its root. The job extracts and runs
`--version` on all three before uploading. The release includes a single
`SHA256SUMS` for all selected archives. Check the binaries on the destination
host before replacing an installed copy.
Configuration uses `ZXCZ_*` environment variables and `~/.zxcz-server` /
`~/.zxcz-runner` default directories exclusively (no legacy `WEBCODEX_*` or
`~/.webcodex-server` fallback).

### Upgrade steps

1. Download `SHA256SUMS` and the archive for each destination architecture, and
   verify the exact SHA-256 digest and source commit.
2. Extract to a staging directory on each host, run `--version` on all three
   binaries, and keep the previous binaries available for rollback.
3. Wait for active jobs to finish. Stop `webcodex-server`, switch to the staged
   binaries, start the server, and confirm `/healthz` and that the pre-zxcz
   backup completed cleanly on first open.
4. Stop `webcodex-runner` on each remote host, switch to the matching Runner
   binary from the same release, and restart with existing config/enrollment.
5. Confirm Runner reconnection, project visibility, `zxcz-v1` `initialize`
   capability reporting (`surface: "zxcz-v1"`), and a read + shell +
   `observe_jobs` smoke check.

## 5. Next-Iteration Optimization Backlog

Wave 2 already landed progressive `1ms..50ms` Runner subprocess exit polling
(`execution.rs`, `shell_worker.rs`, `preparation.rs`), single-hop single-commit
scope resolution plus concurrent `tokio::join!` `review_changes` execution,
lazy `read_git_blob` temp-file allocation with fail-closed encoder exit checks,
the exact 19-tool `zxcz-v1` `tools/list` surface (18 with default project), and
top-level `registration_incarnation` generation on `webcodex project register`.

Remaining follow-up work deferred past `v0.5.1-stage.5`:

- **Single-hop framed `review_changes(workspace)` observation**: evaluate
  collapsing the initial workspace metadata + diff-page exchange without
  contending with `policy.max_output_bytes` or entangling `WCDH1` byte-offset
  framing.
- **64-character SHA-256 Git repository object ID support**: extend
  [`src/tool_runtime/git_committed.rs`](../src/tool_runtime/git_committed.rs)
  (`normalize_exact_commit_id` and empty-tree constant selection) to support
  repositories initialized with `--object-format=sha256` alongside 40-char
  SHA-1 repos without relaxing strict hex-length validation.
- **Phase 6 CLI surface retirement**: once all production `zxcz-code`
  deployments run exclusively on `X-WebCodex-MCP-Surface: zxcz-v1`, retire
  `call_runtime_tool` and legacy text-only formatting branches in
  `src/mcp/cli/text.rs`.
- **Multi-runner SQLite writer contention profiling**: measure
  `webcodex_store::connection` lock hold times under concurrent
  `wc_execution_admissions` + Action Audit + Job receipt workloads before
  considering any connection-split optimization.
