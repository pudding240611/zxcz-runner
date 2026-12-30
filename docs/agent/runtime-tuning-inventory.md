# Runtime tuning inventory — #984 Phase 1

> **Historical baseline vs. current `zxcz-runner` implementation:** The Phase 1
> tables below were originally audited against upstream `main@6f8ed6d8`
> (2026-10-09) as an ownership and semantics audit (not a proposal to change
> production defaults). In the current `zxcz-runner` fork:
> - `ZXCZ_MCP_HOST_PROFILE` only supports `direct` (`host_code_mode` and its
>   historical 5s defaults / 55s budget are retired).
> - `initial_job_handoff_secs` was removed in the 2026-10-26 addendum below.
> - Desktop/Tauri and Code Mode orchestration are not part of this repository.

The Phase 1 inventory and Phase 2 addendum retain their historical source facts.
For the current decision about the unused handoff hint, see the
[2026-10-26 maintenance addendum](#2026-10-26-maintenance-addendum-remove-the-unused-handoff-hint).

## Host MCP request timings: authoritative consumers

| Value / source | Effective defaults and bounds | Runtime consumer | Apply / observation | Classification |
| --- | --- | --- | --- | --- |
| `ZXCZ_MCP_HOST_PROFILE`, `src/mcp_host.rs` | `direct` only (`host_code_mode` is deprecated/removed: env falls back to `direct`; request header `host_code_mode` is rejected) | Chooses Host timing derivation and omitted model guidance | Server deployment/environment; selected effective profile in `get_runtime_status.effective_config.mcp_host` | Existing operator setting |
| `ZXCZ_MCP_HOST_BUDGET_SECS` | direct 60s; positive integer; effective safe wait `max(1, budget - 5s)` (legacy `host_code_mode` 55s profile removed) | Request-local Host budget, return guard and readiness ceiling; **not** Job execution timeout | Deployment, request-local bounded selection; effective Server status and request-policy trace | Advanced candidate; current invalid env falls back to default |
| `initial_job_handoff_secs` | direct `min(10, safe_wait)` (retired `host_code_mode` used `min(5, safe_wait)`) | **Removed** (see 2026-10-26 addendum); had no independent runtime consumer | Removed legacy diagnostic field | Retired |
| `max_sync_wait_secs` | direct `min(60, safe_wait)` (retired `host_code_mode` used `min(5, safe_wait)`); optional startup override `ZXCZ_MCP_HOST_SYNC_WAIT_MAX_SECS` (integer 1–60, parsed in `src/mcp_host.rs`) | `mcp_timing::return_timing_policy` → `return_timing::normalize_structured_handoff` → durable Job handoff, intersected with internal orchestration caps | Derived per MCP request; deployment override applied at Server startup and bounded by request-local Host budget minus return guard | Existing operator startup override (`ZXCZ_MCP_HOST_SYNC_WAIT_MAX_SECS`) |
| `continuation_wait_secs` | direct `min(100, safe_wait)` (retired `host_code_mode` used `min(5, safe_wait)`); optional startup override `ZXCZ_MCP_HOST_CONTINUATION_WAIT_MAX_SECS` (integer 1–100, parsed in `src/mcp_host.rs`) | `mcp_timing::normalize_observation_call_timing` for `observe_jobs`/`job_tail`; `normalize_result_timing` for generated `observe_jobs` continuation | Derived per MCP request; deployment override applied at Server startup and bounded by request-local Host budget minus return guard | Existing operator startup override (`ZXCZ_MCP_HOST_CONTINUATION_WAIT_MAX_SECS`) |
| Host return guard `HOST_RETURN_GUARD_SECS` | fixed 5s | Reserve budget for returning the MCP response | Code-owned, not a user control | **Internal invariant** |
| `wait_for_job_readiness` explicit wait | Tool-specific wait capped by `max(1, host_budget - 5)` | Separate branch of `normalize_observation_call_timing`, **not** generic continuation cap | Request-local, bounded by remaining Host wait allowance | **Keep separate** from ordinary Job polling |
| Canonical `sync_wait_secs` | default 10s, protocol ceiling 60s, intersected with execution timeout | `structured_execution::StructuredExecutionBudget` and `return_timing` | Per call, cannot increase Server-owned caps | Existing request preference, **not** Host execution-lifetime control |
| Job observation protocol limit | fixed 100s | `MAX_JOB_OBSERVATION_WAIT_SECS` in Core and tools | Protocol bounded | **Internal invariant** |

> **Current runtime note:** `zxcz-runner` only supports the `direct` profile; `host_code_mode` (and its historical 5s derived defaults and 55s Host budget) have been retired. In the historical Phase 1 snapshot, those three derived Host Code Mode values all happened to be 5s, but their **consumers and authority were different**; request-local narrowing must not be represented as an increase to deployment authority, and API transport bypasses these MCP-only normalizers.

## Broader bounded inventory (Phase 1 discovery)

The following records identify representative knobs across the required runtime areas; they do not authorize a new global settings surface. Defaults here are sourced from the checked-in code. Values not independently established here are deliberately *not inferred*.

| Control | Owner / actual source | Default / bounds found | Apply / visibility | Classification / Phase 1 decision |
| --- | --- | --- | --- | --- |
| Runner Job capacity | Runner `runner.toml`, `zxcz_runner/config.rs` | default 4; 1–64 | Runner registration/capacity, Desktop Runner Job capacity panel; explicit save/apply | Existing **normal** operator tuning; do not duplicate |
| Runner polling interval | Runner `poll_interval_ms`, runner-config | default 1000ms; positive, at most 30000ms when polling may be used | Runner config, reload semantics owned by Runner | Existing transport tuning; do not couple to MCP Host budget |
| Runner WebSocket connect timeout | Runner `websocket_connect_timeout_secs` | default 5s; must be positive | Runner config; connection attempts | Existing transport tuning |
| Runner QUIC connect timeout | Runner `quic_connect_timeout_secs` | default 10s | Runner transport config | Existing transport tuning |
| Runner QUIC keepalive | Runner `quic_keepalive_interval_secs` | default 20s | Runner transport config | Transport setting; do not elevate to Desktop without demand |
| Runner command max timeout | Runner-config `max_timeout_secs` | default 3600s | Runner policy, bounded execution | Existing Runner setting, **not** MCP handoff wait |
| Runner max output | Runner-config `max_output_bytes` | default 256KiB | Runner response limit | Safety/resource bound; not automatically a performance knob |
| Coding Agent ACP run capacity | Runner `config.rs` | default 1; range 1–8 | Runner coding-agent configuration | Existing concurrency control; independent of Job capacity |
| ACP permission timeout | Runner `config.rs` | default 5s, range 1–60s | Permission/approval handshake | Authorization-related cap: **keep distinct**, not a generic speed knob |
| Persistent shell count | Runner `config.rs` | default 8, minimum 1 (full bound requires its validator) | Runner shell manager | Candidate only after capacity/resource audit |
| Effective config diagnostics | Server `src/tool_runtime/runtime_info.rs` + Tool Contracts schema | safe allowlisted effective fields | `get_runtime_status` | Read-only observability; never credential values |

### Historical Phase 1 decisions (superseded where noted)

1. *(Superseded by 2026-10-26 addendum below: `initial_job_handoff_secs` has been removed.)* Originally preserved the JSON key `initial_job_handoff_secs` as a legacy derived hint.
2. Test the *actual* timing consumers independently: structured handoff, ordinary observation and generated continuations, readiness joins.
3. *(Historical Phase 1 decision; `host_code_mode` and its 5s defaults / 55s budget are now retired — current runtime only supports `direct` with 60s default budget.)* Keep Runner internal caps and protocol maxima unchanged.
4. Phase 2 exposed *two* separately bounded Server-owned startup overrides: `ZXCZ_MCP_HOST_SYNC_WAIT_MAX_SECS` (structured synchronous handoff ceiling) and `ZXCZ_MCP_HOST_CONTINUATION_WAIT_MAX_SECS` (ordinary continuation wait). Host budget stays a separate existing authority. Request-local headers can only narrow deployment bounds, not raise them.
5. Require before/after end-to-end timing, handoff rate, readiness/observe turns, Host duration and final Job outcomes before proposing different defaults. Successful HTTP/MCP return is not evidence of final Job success.

## Verification pointers (current repository)

- `src/mcp_host.rs`, `src/mcp/request_policy.rs`: config/defaults and request-local policy
- `src/tool_runtime/mcp_timing.rs`, `src/tool_runtime/return_timing.rs`, `src/tool_runtime/structured_execution.rs`: actual consumers
- `src/tool_runtime/runtime_info.rs`, `crates/zxcz-tool-contracts/src/registry/output_schemas/discovery.rs`: deployment diagnostics wire contract
- `crates/zxcz-runner/src/zxcz_runner/config.rs`, `crates/zxcz-runner-config/src/lib.rs`: Runner policy and defaults

This is a **first-stage representative inventory**, not certification that every internal constant has been audited or that advanced tuning is ready to expose. Re-audit against the then-current main before Phase 2.

## Phase 2 addendum — independently bounded Server waits (historical archive)

> **Historical archive note:** This addendum records the upstream WebCodex Phase 2 tuning design as historical context only. In `zxcz-runner`, `host_code_mode` and request-local `X-Zxcz-MCP-Profile` switching have been removed (`direct` is the only profile), and these notes describe the archived Phase 2 snapshot rather than active profile-switching capabilities.

This section superseded the **not separately configurable** classification of the two timing candidates in the Phase 1 historical table above. It was not a reinterpretation of its `main@6f8ed6d8` source snapshot.

- `ZXCZ_MCP_HOST_SYNC_WAIT_MAX_SECS` (optional integer, 1–60) controlled the deployment ceiling for MCP structured-execution synchronous handoff.
- `ZXCZ_MCP_HOST_CONTINUATION_WAIT_MAX_SECS` (optional integer, 1–100) controlled ordinary MCP Job observation and generated `observe_jobs` continuation waiting.
- Both were parsed once on Server startup, required restart, rejected invalid input without echoing values, and were limited by the request's effective Host budget minus the existing return guard.
- In that historical design, those explicit deployment caps were retained internally through request-local profile changes, so changing `X-Zxcz-MCP-Profile` could not escape them, and the request-local Host budget could only narrow the deployment budget.
- When omitted, profile defaults and prior request-local profile switching behavior remained unchanged. `wait_for_job_readiness`, API transport, Runner configuration, Job execution lifetime and internal Code Mode child controls were unchanged.
- At that point in history, the legacy `initial_job_handoff_secs` projection remained present and did not become a control (subsequently removed in the 2026-10-26 addendum below). Effective values appeared in the allowlisted `get_runtime_status` deployment configuration, without disclosing environment names/contents or internal cap metadata.

These were recorded as controlled tuning **capabilities**, not evidence that an 8-second policy performed better.

## 2026-10-26 maintenance addendum: remove the unused handoff hint

This supersedes Phase 1 decision 1, the legacy-hint part of decision 2, and the
Phase 2 bullet retaining `initial_job_handoff_secs`. The earlier source date,
historical defaults, and recorded decisions above are preserved as audit context.

The field had no execution consumer and no identified active external consumer
requiring compatibility. It is removed from the Host policy, Runtime status and
request-policy serialization, output schema, and Runtime UI together. This is an
intentional diagnostic-schema change: clients refresh MCP discovery and cached
schemas. No alias, replacement setting, migration field, or compatibility-only
test is introduced.

The two real timing consumers remain independently authoritative:

- `max_sync_wait_secs` bounds MCP structured-execution synchronous handoff.
- `continuation_wait_secs` bounds ordinary Job observation and generated
  `observe_jobs` continuations.

Their profile defaults, explicit deployment overrides, protocol maxima, Host
budget and return guard are unchanged. Readiness joins retain their separate
Host-budget bound; API transport, Runner configuration, Job execution lifetime,
recovery and internal Code Mode child controls are unchanged. Regression tests
exercise different handoff/continuation caps against their actual consumers and
verify readiness remains independent.

## 2026-10-27 addendum: Runner Job default capacity

The current default for omitted `max_concurrent_jobs` is 32 (valid range 1–64).
Explicit settings, including 4, remain unchanged; upgrades do not rewrite them.
This supersedes historical Job-default facts without changing the audit baseline.
Polling ordinary-request dispatch remains independently bounded at 4; WebSocket
and QUIC dispatch share the same JobManager execution pool for Job-backed work.
ACP run admission and persistent-shell population retain their own bounds.

Job capacity also supports the existing generation-fenced config reload transaction.
Growth schedules the original queue; shrink leaves active Jobs running. Server and
Desktop observations use applied metadata, never an unactivated on-disk candidate.
