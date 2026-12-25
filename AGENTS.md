# AGENTS.md — zxcz-runner (WebCodex Fork) Repository Rules

Standalone A+ remote workspace Runner & `zxcz-v1` MCP Gateway companion to `pudding240611/zxcz-code` (derived from `yyjeqhc/webcodex`). Use targeted local checks (`cargo check/test -p <crate> <filter>`) and respect host `build.jobs` / `CARGO_BUILD_JOBS`; leave full workspace suites and release packaging to `.github/workflows/fork-runtime.yml`. Deeper `AGENTS.md` files govern their directories; see [`CONTRIBUTING.md`](CONTRIBUTING.md). Preserve credential, process-tree, transport, durability, authority, replay-safety, and boundedness contracts.

## 1. Product and authority invariants

- **Slim A+ execution plane**: `zxcz-runner` is a zero-AI-account remote execution plane (`webcodex`, `webcodex-server`, `webcodex-runner`; 14 workspace packages, 34 retained canonical runtime tools). Planning, multi-agent orchestration, workflow sessions, goals, memory, skills, and model providers belong in `zxcz-code`, never in this repository.
- Protect real authority boundaries: credentials, public entry points, destructive actions, execution targets, process ownership, history, and published artifacts. Model new credential audiences, scopes, identities, leases, and replaceable targets explicitly; stale requests must not retarget or gain authority.
- Never print, commit, or expose credentials, authorization headers, private keys, tokens, secret files, or sensitive command output.
- Structured execution lifecycle state owns retry safety. Preserve orthogonal `lifecycle`, `terminal`, and `server_recovery_state` fields and durable `wc_execution_admissions` / `fence_execution_requests` tombstone fencing (`current_admission_seq` on every execution and fence response). Semantic ambiguity, authority changes, stale fences, replay uncertainty, and uncertain effects fail closed; presentation or model ergonomics never override execution authority.
- Keep one canonical machine representation per fact or follow-up. Static/internal taxonomies and forensic bookkeeping belong in runtime types, tests, telemetry, or exceptional diagnostics rather than duplicate model-facing fields. Model-facing compatibility requires a named concrete consumer (`zxcz-v1` and transition `cli` + `call_runtime_tool`); historical aliases are not retained merely because an older implementation emitted them.
- HTTP/MCP requests are stateless unless the exact adapter contract supplies a stable `ClientWindow`. Never infer workflow state, model-context retention, or authority from transport/audit IDs, credentials, Projects, or prior requests. Action Audit (`action_sessions` / `action_events`) is forensic observability, never execution or replay authority.
- Keep core execution and Job semantics protocol-, UI-, transport-, and OS-neutral. Surface adaptation (`zxcz-v1` pre-sparsification `structuredContent`, `cli` text projection) belongs in explicit MCP adapters.
- Boundedness is a correctness property for model surfaces, logs, persistence, scans, queues, and retained state. Do not turn ergonomic limits into authority bypasses or silently widen resource contracts.

Fork contract & product direction: [`docs/zxcz-code-fork.md`](docs/zxcz-code-fork.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## 2. WebCodex implementation conventions

- Before nontrivial edits, locate the owning layer, trace relevant callers/data flow, and find reusable code. Read applicable design guidance; scale exploration to the task. Follow authoritative paths and naming, completing cross-layer enums, registries, schemas, adapters, persistence/recovery and projections end to end.
- Share typed facts, request contracts and lifecycle logic where semantics agree; keep transport authorization and presentation in adapters. Do not reparse model-facing JSON for internal queries or couple distinct domains merely for similar syntax.
- Minimize concepts and maintenance points in a coherent root-cause fix. Include necessary local refactoring and superseded-path cleanup; keep unrelated redesign separate.
- Existing implementation, comments, tests and compatibility code are evidence, not permanent requirements. Retire obsolete adapters/configuration/tests together when their concrete consumer is gone; preserve wire, authority, durability and release boundaries.
- Retain supported published installation/data formats and named external protocol consumers (`zxcz-code`); unreleased main history alone does not justify compatibility. Check the actual stable tag before pruning, and separate migration-only code from current installer/recovery duties. See [`docs/compatibility-policy.md`](docs/compatibility-policy.md).
- Model-facing directness is exposure/ergonomics, not authority. Generic dispatch (`call_runtime_tool`) may serve an admitted tool only through the same canonical schema, authorization, permission, capability, and effect checks; hidden or unadmitted tools remain unavailable.
- ToolSpec descriptions must be self-contained about selection, authority, effects, retries, continuation, uncertainty, and recovery. Use the available description budget when semantics require it; arbitrary brevity must not erase safety or recovery meaning.
- Prefer one unambiguous model-visible next action. If removing a result field leaves the same business interpretation and exact next action, omit the duplicate by default. See [`docs/agent/tool-contract-guidelines.md`](docs/agent/tool-contract-guidelines.md).
- New execution/provider integrations must preserve process-tree ownership, credential isolation, cancellation, timeout, durable Job identity, and recovery semantics rather than bypassing ToolRuntime contracts.
- Before filing a GitHub issue, follow **Reporting issues** in [`CONTRIBUTING.md`](CONTRIBUTING.md): distinguish directly reproduced facts from source-based inference or user reports, include discoverable evidence, and never invent missing environment details or a root cause.

## 3. Rust, tests, and validation

- Use `dogfood` for fast optimized dev/stage builds; reserve `release` for formal publications.
- Docs-only changes use `python3 scripts/check_markdown_links.py`, not Cargo builds. Keep English/Chinese peers aligned under [`docs/MAINTENANCE.md`](docs/MAINTENANCE.md).
- Rust changes use the smallest focused tests first; full workspace runs, `--all-targets`, ignored tests, and E2E are for release/CI or cross-cutting boundaries.
- Run `cargo fmt` as finalization after source stabilizes; CI enforces final formatting.
- Put tests in the existing domain test tree. Keep inline private-helper tests small; process/network/integration fixtures belong in dedicated modules.
- Process fixtures must mirror production I/O ownership: absent stdin is EOF; explicit stdin is those bytes then EOF; drain/capture stdout and stderr without pipe deadlocks; never accidentally inherit the invoking terminal. Prefer child-local configuration/environment over process-global mutation.
- For console-only or flaky failures, reproduce with one controlled boundary changed and add a deterministic regression that also fails headlessly. Retries, larger timeouts, and lower concurrency are diagnostic/resource controls, not substitutes for the demonstrated fix.
- Distinguish current failures, pre-existing failures, expected negative cases, and failures resolved by retry. Never weaken authentication, authorization, validation, schemas, sandboxing, ownership checks, or tests merely to make validation green.
- Public or persisted contract changes need focused compatibility/privacy/boundedness coverage. Recovery tests should prove identity/effect semantics, not only happy-path output.
- Review behavior and structure: cite code and impact for duplication, misplaced responsibilities or incomplete migrations introduced or worsened by the change. Separate required fixes from optional cleanup; passing tests do not prove architectural fit, and style alone is not a finding. Review-only work does not authorize edits.

Testing guidance: [`docs/TESTING.md`](docs/TESTING.md).

## 4. Git, deployment, and release authority

- Push, publish, tag, release, deploy, restart services, or otherwise mutate external systems only when the user explicitly authorizes that action and target.
- Honor existing explicit authorization for the same action and target; do not ask again at each step. Runtime authority mode does not itself authorize repository publication or deployment.
- Do not force-push, move published tags, overwrite releases, or rewrite published history without explicit authorization naming that operation and target. Failed pre-publication tag recovery is allowed only through the documented guarded reclaim path.
- A named development/dogfood deployment is not a release. Deploy the reviewed source commit, preserve rollback, record build identity without hiding dirty state, and run focused smoke; this does not authorize version bumps, tags, or publication.
- Release/publication must obey immutable artifact and signing/provenance contracts. Follow [`docs/agent/release-process.md`](docs/agent/release-process.md) and [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).

## 5. Domain sources of truth

Route detailed decisions to the owning document instead of restating those contracts here:

- `zxcz-v1` wire contract, migration (`user_version = 1001`), builds, and rollback: [`docs/zxcz-code-fork.md`](docs/zxcz-code-fork.md)
- Public runtime/API surfaces: [`docs/agent/runtime-api-guidelines.md`](docs/agent/runtime-api-guidelines.md)
- Model-facing tool contracts and friction policy: [`docs/agent/tool-contract-guidelines.md`](docs/agent/tool-contract-guidelines.md)
- Authority boundaries: [`docs/agent/permission-model.md`](docs/agent/permission-model.md)
- Architecture decisions: [`docs/agent/architecture-decisions.md`](docs/agent/architecture-decisions.md)
- Release/recovery/deployment: [`docs/agent/release-process.md`](docs/agent/release-process.md) and [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md)
