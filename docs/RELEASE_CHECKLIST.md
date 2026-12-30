# Release Readiness Checklist

This checklist is for final release readiness before tagging, publishing artifacts, updating client schemas, or deploying a new zxcz-runner server/Runner/runtime build.

It governs release/publish rollouts and deployment of published releases. An explicitly requested development/dogfood deployment of a reviewed commit is governed by [`AGENTS.md`](../AGENTS.md) and [Runner Release Process Notes](agent/release-process.md): it does not require the version/tag/publication/artifact steps below, but it still uses the focused post-deployment smoke in section 10 where applicable.

Do not create tags, push commits, publish npm packages, create GitHub Releases, rewrite history, deploy, or touch secrets while running this checklist unless the operator explicitly requests that action.

## 1. Source Validation

Choose the exact release source before release prep. The preferred path is to cut `release/v<VERSION>` from the reviewed `main` commit selected for the release; a hotfix may cut that branch from the previous immutable release tag instead. Put version bumps, release-facing metadata, and release-only fixes on that branch (normally through a PR targeting the release branch). Once the release branch exists, `main` may continue accepting unrelated development PRs. `main` remains a supported source ref for simple releases, but it no longer has to stay frozen while a release is validated or published. Final pre-tag validation is a reviewed GitHub Actions workflow, not a sequence of hand-run release-host commands:

```bash
python3 scripts/release_operator.py readiness-start \
  --source-ref <SOURCE_REF> \
  --source-sha <SOURCE_COMMIT> \
  --state-file <STATE_FILE>

python3 scripts/release_operator.py readiness-status \
  --state-file <STATE_FILE> \
  --wait-secs 3600
```

`readiness-start` first requires the selected GitHub `<SOURCE_REF>` (`main` or exactly `release/v<VERSION>`) to equal `<SOURCE_COMMIT>` and requires exactly one successful `push` CI run for that exact branch/source pair. For a `release/v*` source it also requires exactly one successful `push` run of `.github/workflows/release-readiness.yml` for the same branch/SHA; that push run is the precomputed release-source evidence. The operator records both immutable run ids and attempts in the mode-0600 local state before dispatch. The later readiness dispatch re-fetches both exact attempts with read-only Actions authority and fails closed on workflow/event/ref/SHA/repository/result mismatch. A `main` source has no precomputed evidence requirement and retains the slower in-dispatch evidence fallback. Readiness never tags, publishes, deploys, uploads release candidates, rebuilds the six native release archives, or produces formal release candidates.

If dispatch delivery becomes uncertain or the run is not resolved before the short start timeout, **do not create a second state file and do not redispatch**. Continue with `readiness-status` on the original state; its unique request id recovers the exact workflow run when present. Only terminal `success` (operator exit 0) satisfies the pre-tag gate. A nonterminal/unresolved status is not release approval.

PR CI (`pr-gate`) validates formatting, markdown links, production warnings, and targeted workspace tests on Linux. Native release packaging for `linux-x64`, `linux-arm64`, and `darwin-arm64` is owned by `.github/workflows/fork-runtime.yml`, triggered by pushing to `build/runtime` or via `workflow_dispatch`.

For focused diagnosis outside the final workflow, the underlying commands remain available, but a local pass does not replace the exact-source readiness run.

## 2. Focused Runtime Tests

During implementation/review, run focused lanes when touching runtime metadata, schemas, MCP, session, handoff, validation, or coding-task behavior. Exact-source CI owns the full Linux package suites plus deterministic metadata/schema/MCP and release-tooling evidence; a release-branch push owns the additional scarce-native/E2E/eval/disposable-image evidence. The final release-readiness dispatch binds those successful exact-source attempts instead of repeating them. Re-run an individual lane only to diagnose a failure or when a review explicitly requires separate evidence.

## 3. Product Documentation Check

Confirm the user-facing docs tell one story:

- README states the product position in the first screen and clearly separates full daily use from temporary `share`.
- Full Setup has one recommended regular Server + Runner path for ordinary daily use; Quick Trial stays focused on temporary single-project `share`.
- Concepts explains server, Runner, Runner-registered projects, runtime project ids, ToolRuntime, MCP, session, handoff, validation, review/hygiene, and `run_shell` as a bounded shell primitive for real shell semantics or short related command chains.
- Architecture starts with client/server/Runner/codebase, security-boundary, and runtime-module diagrams before Rust module notes.
- MCP both say they call the same zxcz-runner ToolRuntime.
- Security explains what the model can and cannot do, project access, Runner trust boundary, shell/job risk, token handling, session/audit evidence, and revocation.
- The release PR / GitHub Release notes read like external release notes and include highlights, compatibility or breaking changes, known limitations, upgrade notes, and validation. Do not restore per-version release-note files as a second documentation source.
- Roadmap stays short and does not promise a full IDE replacement, autonomous ops, arbitrary computer use, or universal client compatibility.

Run `python3 scripts/check_markdown_links.py` (also included in `release_check.sh`) and require zero missing repository-local links. Product narrative and allowed legacy-term matches remain review judgments in the release-prep PR; the readiness workflow automates only deterministic checks.

## 4. Legacy Surface Guard

Scan docs and scripts for stale onboarding guidance:

```bash
rg "run_codex|Codex delegation|retained runner|future explicit opt-in|ZXCZ_ENABLE_LEGACY_CODEX_RUN|PROJECTS_CONFIG|server_static|/api/codex|api/codex|projects.toml" README.md README.zh-CN.md docs deploy scripts SECURITY.md
```

Allowed matches are negative statements, release-note breaking changes, guard tests, and deployment comments that explicitly say the legacy path is removed or not required.

Do not allow docs that ask users to configure server-side project onboarding, imply legacy routes exist, imply `run_codex` exists, or describe retained runner / future opt-in behavior as the current plan.

## 5. E2E Smoke

`.github/workflows/fork-runtime.yml` is the single native release-candidate producer for `zxcz-runner` (`linux-x64`, `linux-arm64`, `darwin-arm64`).

The underlying smoke commands remain:

```bash
bash scripts/e2e_zero_config_ws.sh
E2E_TRANSPORT=polling bash scripts/e2e_zero_config_ws.sh
```

These commands remain useful for diagnosis, but do not rerun them manually after a successful readiness workflow merely to duplicate evidence. They must never target a production repository; any write checks stay within disposable probe files or a temporary project.

## 6. Eval Harness

The exact-source release-readiness workflow runs `EVAL_MODE=compare bash scripts/eval_coding_loop.sh`. Run it separately only for focused diagnosis. The eval harness measures scripted zxcz-runner tool-call mechanics; it is not a full model-behavior evaluation.

## 7. Security And Leakage Checks

Confirm:

- No secrets, `.env`, credentials, token files, generated deployment env files, or Authorization headers were touched or printed.
- `finish_coding_task` and `read_session_handoff` compact outputs do not expose raw stdout/stderr bodies, command text, tails, excerpts, env values, tokens, or secrets.
- `run_shell` is documented as a bounded shell primitive, while structured validators remain the default validation source.
- Model-facing runtime docs keep admin, account, pairing, token-management, and Runner-token management outside MCP.

## 8. Packaging And Artifact Checks

Binary release packaging for `zxcz-runner` is owned by `.github/workflows/fork-runtime.yml`.
It does not publish npm packages, Desktop DMGs/installers, GHCR container images,
or standalone Release bootstrap scripts; Docker deployments build from source using
`deploy/docker/bootstrap.sh --build-from-source` in the repository checkout.

- **Triggers**: `.github/workflows/fork-runtime.yml` runs on:
  - `push` to the `build/runtime` branch (platform selection read from `.github/fork-runtime-platform`; must include `linux-x64`), or
  - `workflow_dispatch` with inputs `platform` (`linux-x64`, `linux-arm64`, `linux`, `darwin-arm64`, or `all`), `version` (SemVer such as `0.5.2` or `0.5.2-stage.1`, or blank for `<Cargo.toml version>-stage.<run_number>`), `publish` (`true`/`false`), and `run_tests` (`true`/`false`).
  - It is **not** triggered by pushing a Git tag.
- **Native matrix**: up to three native targets:
  - `linux-x64` (`ubuntu-22.04`, `x86_64-unknown-linux-gnu`)
  - `linux-arm64` (`ubuntu-24.04-arm`, `aarch64-unknown-linux-gnu`)
  - `darwin-arm64` (`macos-15`, `aarch64-apple-darwin`)
- **Build profile & provenance**:
  - Versions containing `-` (prerelease/stage) build with `--profile dogfood` and publish as GitHub prereleases (`--prerelease --latest=false`).
  - Stable SemVer versions (no `-`) build with `--profile release` and publish as latest GitHub Releases (`--latest=true`).
  - Every `zxcz`, `zxcz-server`, and `zxcz-runner` binary is stamped with `VERSION`, `ZXCZ_GIT_COMMIT` (`github.sha`), `ZXCZ_GIT_DIRTY=false`, and `ZXCZ_BUILT_AT` (commit timestamp) and smoke-tested via `--version` before upload.
- **Published assets**:
  - One archive per selected platform: `zxcz-<VERSION>-<PLATFORM>.tar.gz` containing exactly `zxcz`, `zxcz-server`, and `zxcz-runner`.
  - One consolidated `SHA256SUMS` file covering all published archives, verified against GitHub Release asset `sha256:` digests before publishing the draft release.

## 9. Release Sequence

1. Verify the target commit on `main` (or the selected release branch) passes PR CI (`pr-gate`) and local targeted checks.
2. Choose `<VERSION>` (SemVer `X.Y.Z` for stable, or `X.Y.Z-stage.N` for prerelease/stage) and treat its tag `v<VERSION>` and published release assets as immutable once published.
3. Trigger `.github/workflows/fork-runtime.yml` either by:
   - pushing the reviewed commit to `build/runtime` (with `.github/fork-runtime-platform` set appropriately), or
   - dispatching `workflow_dispatch` with the desired `platform`, `version`, `run_tests: true`, and `publish: true`.
4. Confirm the `test` job (`zxcz-server`, `zxcz-tool-contracts`, `zxcz-cli`, `zxcz-runner`), all selected `build` matrix jobs, and the `publish` job succeed.
5. Verify the published GitHub Release `v<VERSION>` contains the expected `zxcz-<VERSION>-<PLATFORM>.tar.gz` archives and `SHA256SUMS` matching the exact commit SHA.

## 10. Post-Deployment Acceptance Smoke

After deploying a new server, Runner, or runtime build:

1. Refresh the MCP schema if runtime tool schemas changed.
2. Run compact `get_runtime_status`.
3. Run focused tool discovery.
4. Run `list_projects` and pick a Runner-registered project marked appropriate for smoke when available.
5. Run a read-only coding task: `work_on_project`, `read_files` or `search_project_texts`, `read_workspace_changes(include_diff=false)`, `check_workspace_hygiene`, and `finish_coding_task(summary_only=true)`.
6. Run one small reversible edit task on a safe project and review the diff before accepting it.

Do not run production mutations as acceptance smoke.
