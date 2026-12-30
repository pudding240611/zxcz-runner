# Agent Release Process Notes

Detailed release readiness lives in
[`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md).

The optional Linux Runtime package flavor, explicit release selection, v2
installer manifest and retained legacy view are described in
[Runtime installation](../runtime-installation.md).

**Default agent policy** is defined in [`AGENTS.md`](../../AGENTS.md): external
changes, including deploys, require an explicit task and named destination. A
reviewed development build deployed only to named dogfood targets is distinct
from a release/publish rollout. This file expands that distinction; it does not
relax the default authorization rule.

---

## 1. Development dogfood deployments are not releases

An ordinary coding or review task never authorizes deployment or service
restart. When the user explicitly requests deployment of a reviewed development
commit to named dogfood targets, the operator may build/install/restart that
exact development build without starting the release process.

For iterative self-hosted deployment builds, prefer `cargo build --profile dogfood`
(and the resulting `target/dogfood/` binaries). This profile inherits release
runtime semantics while disabling LTO and enabling incremental compilation for
faster rebuilds. Formal release and publication artifacts continue to use the
`release` profile.

For that development deployment:

1. Change only the explicitly named targets. Do not create staging resources,
   deployment channels, or additional rollout state.
2. Record the requested source commit and verify the installed build with the
   existing build identity (`git_commit`, `git_dirty`, `built_at`). Do not invent
   a second build identity and do not mask or rewrite `git_dirty=true`.
3. Preserve the prior working build or another concrete rollback path before
   replacing or restarting the target.
4. Run focused post-deployment smoke appropriate to the changed Server, Runner,
   CLI or MCP surface.
5. Report the exact targets changed, build identity observed, smoke result, and
   rollback path.

A development dogfood deployment does **not** by itself authorize or require a
version bump, Git tag, GitHub Release, npm publication, release metadata, or
published release artifacts. If the task also requests release or publication,
the release contract below applies unchanged.

---

## 2. When release or publication operations are allowed

Only when **all** of the following hold:

1. The user **explicitly** requests a release, tag, push, GitHub Release, npm
   publish, or deployment of a published release.
2. The request names the **version**, **package**, **repository**, and
   **release target**.
3. The worktree is clean before the release starts, except for release files
   intentionally created during that task.
4. The agent verifies that the remote tag, GitHub Release, and npm package
   version do **not** already exist, unless an explicitly approved failed
   pre-publication tag has first been reclaimed through `release_operator.py
   reclaim-tag` under the bounded exception below.
5. No force-push, published-tag movement, published-commit amend, or release
   replacement. Reclaiming an eligible failed pre-publication tag is a distinct
   recovery operation, not permission to rewrite a published release identity.
6. Relevant release gates run; stop on the first failed gate.
7. Secrets, tokens, npm/GitHub tokens, `.env` contents, and credential files
   are never printed.
8. Any post-tag manifest/checksum commit is reported explicitly and must not
   move the release tag.
9. If the task conflicts with safety rules, stop and report before irreversible
   changes.

Who confirms: the **human requester** of the named release task. Agents do not
self-authorize releases.

What to record in the final report: version/target, gates run, tag/publish
results (if any), and any deferred checks.

---

### Failed pre-publication tag reclaim

A version tag may be reclaimed only when the human requester explicitly names that
version and authorizes the destructive recovery, and all of these facts hold at the
time of deletion:

- the checkout is clean, its Cargo/npm/Desktop/Tauri versions are the requested version, and its
  `HEAD` equals the selected remote release source ref (`main` or exactly `release/v<VERSION>`);
- the remote tag is an annotated commit tag;
- no GitHub Release exists for the tag and the npm version is absent;
- every matching authoritative `release-build` run is terminal and none concluded
  successfully.

Use `python3 scripts/release_operator.py reclaim-tag --version <VERSION> --source-ref
<SOURCE_REF> --confirm v<VERSION> --root <EXACT_SOURCE_WORKTREE>` rather than a naked `git push --delete`.
The operator fences the repository/source/version, scans bounded release-build
history, deletes the remote tag, reconciles the remote ref, and removes the matching
local tag. Its normal GitHub Release check is authenticated so draft releases are
visible. `--allow-public-release-check` is an explicit degraded mode for a public
repository only after the human operator separately confirms that no draft Release
exists; it is never an automatic fallback.

A successful authoritative release-build, any GitHub Release (including draft), or
an existing npm version closes this exception permanently for that version. Failed
historical workflow runs remain as audit evidence after a reclaim and are not
deleted or rewritten.

### Failed pre-publication build source-fix recovery

A failed authoritative `release-build` may expose a release-only build, packaging,
installer, provenance, or workflow-contract defect that pre-tag readiness does not
exercise. After that happens, the same version may take a bounded recovery path
without repeating readiness **only** when all of these conditions hold:

- at least one earlier readiness run for this release version/source line completed
  successfully before the failed authoritative build;
- the failed build is terminal and the diagnosed fix is confined to release/CI,
  packaging, installer, provenance, tests, or documentation surfaces rather than a
  product/runtime behavior change;
- the repaired exact `release/v<VERSION>` source passes its ordinary exact-source
  push CI and focused regression validation for the failed build contract;
- no GitHub Release exists for the tag, the npm version is absent, and no
  authoritative `release-build` for the version has succeeded;
- the human requester explicitly authorizes reclaiming and recreating the version
  tag at the repaired exact source.

In this recovery path, cancel or ignore any automatically started release-source
readiness evidence run. Use the guarded `reclaim-tag` operation, create a new
annotated tag only after the explicit tag authorization, then use a fresh durable
`build-start` / `build-status` state for the repaired tag. Do not resume a high-level
plan whose readiness/build state is bound to the superseded source, and do not
reuse artifacts from any earlier build attempt. A product/runtime source change
falls back to the normal readiness path.

## 3. Operator checklist pointer

Before tagging or publishing, follow sections in
[`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md).

In `zxcz-runner`, binary release packaging and publication are owned exclusively by
`.github/workflows/fork-runtime.yml`:

- **Triggers**: `push` to the `build/runtime` branch (reading platform selection from `.github/fork-runtime-platform`, which must include `linux-x64`) or `workflow_dispatch` with inputs `platform` (`linux-x64`, `linux-arm64`, `linux`, `darwin-arm64`, `all`), `version` (SemVer or blank for `<Cargo.toml version>-stage.<run_number>`), `publish` (`true`/`false`), and `run_tests` (`true`/`false`). Tag pushes do **not** trigger this workflow.
- **Matrix & artifacts**: native builds for `linux-x64` (`ubuntu-22.04`), `linux-arm64` (`ubuntu-24.04-arm`), and `darwin-arm64` (`macos-15`). Each target packages `zxcz`, `zxcz-server`, and `zxcz-runner` into `zxcz-<VERSION>-<PLATFORM>.tar.gz` and verifies `--version` provenance (`VERSION`, `ZXCZ_GIT_COMMIT`, `ZXCZ_GIT_DIRTY=false`, `ZXCZ_BUILT_AT`) before uploading.
- **Publication**: when triggered from `build/runtime` push or `workflow_dispatch` with `publish=true`, the `publish` job verifies all per-platform `SHA256SUMS`, creates or reconciles the `v<VERSION>` tag and draft GitHub Release, uploads the archives plus consolidated `SHA256SUMS`, verifies every GitHub asset `sha256:` digest, and publishes the Release (prerelease for versions containing `-`, latest release for stable SemVer).
- **Non-published surfaces**: this workflow does not publish npm packages, Desktop DMGs/installers, GHCR container images, or standalone Release bootstrap scripts; Docker deployments build from source via `deploy/docker/bootstrap.sh --build-from-source` in the repository checkout.

---

## 4. Non-goals for ordinary tasks

Ordinary development prompts do **not** authorize:

- `git tag` / annotated tags  
- `git push` / force-push  
- `npm publish`  
- GitHub Release creation  
- development or production deploy/restart

An explicit development deployment request authorizes only the named dogfood
targets and operations described in section 1; it does not imply release or
publication. An explicit release prompt may override only the default no-tag /
no-push / no-GitHub-Release / no-npm-publish defaults when the explicit delivery
rules in `AGENTS.md` are satisfied. It does **not** override no-force-push,
published-tag immutability, no-secrets, no-history-rewrite, or validation gates;
the only tag-reuse exception is the guarded failed pre-publication reclaim defined
above.
