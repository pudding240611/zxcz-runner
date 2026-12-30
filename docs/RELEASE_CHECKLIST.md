# Release Checklist (`zxcz-runner`)

This checklist governs runtime releases for `pudding240611/zxcz-runner`. The
sole release and packaging workflow is
[`.github/workflows/fork-runtime.yml`](../.github/workflows/fork-runtime.yml).

## 1. Pre-release readiness

- [ ] Target commit is on `main` (or the explicitly authorized release branch) with a clean working tree (`ZXCZ_GIT_DIRTY=false`).
- [ ] `Cargo.toml` workspace version (`[workspace.package].version`) matches the intended SemVer release (`X.Y.Z`) for formal releases.
- [ ] All PR gate checks (`cargo fmt --check`, `check_markdown_links.py`, `check_production_warnings.py`, focused crate tests) are green on the release commit.
- [ ] Wire/protocol compatibility with `pudding240611/zxcz-code` (`zxcz-v1` MCP gateway, SQLite `user_version = 1002`, CLI flags, systemd units) is verified.
- [ ] No credentials, internal hostnames, private paths, or tokens appear in tracked files or release notes.

## 2. Triggering `.github/workflows/fork-runtime.yml`

Choose one of the two supported trigger paths:

1. **Formal or targeted release (`workflow_dispatch`)**
   - `platform`: `linux-x64`, `linux-arm64`, `linux`, `darwin-arm64`, or `all` (use `all` for formal releases).
   - `version`: explicit SemVer such as `0.5.2` (stable) or `0.5.2-stage.1` (prerelease). Leaving it blank auto-generates `<Cargo.toml version>-stage.<run_number>`.
   - `publish`: `true` to publish a GitHub Release (marked prerelease automatically when `version` contains `-`), or `false` to build workflow artifacts only.
   - `run_tests`: `true` (required for formal releases; `false` is reserved for fast stage iterations).
2. **Stage branch push (`push` to `build/runtime`)**
   - Reads `.github/fork-runtime-platform`, which must be `linux-x64` or `all` (pushes with any other value fail fast).
   - Always runs the `test` job and auto-generates `<Cargo.toml version>-stage.<run_number>`.

## 3. Automated verification & artifacts

Confirm the workflow completes all jobs cleanly:

- [ ] `select`: validates SemVer and resolves the platform matrix (`linux-x64`, `linux-arm64`, `darwin-arm64`).
- [ ] `test`: passes `cargo test --locked -p zxcz-server -p zxcz-tool-contracts --lib` and `cargo test --locked -p zxcz-cli -p zxcz-runner`.
- [ ] `build`: produces native runtime archives (`zxcz`, `zxcz-server`, `zxcz-runner`) for each selected platform with embedded `ZXCZ_GIT_COMMIT` and `ZXCZ_BUILT_AT`.
- [ ] `publish` (when enabled): publishes the release archives and `SHA256SUMS` to `pudding240611/zxcz-runner` Releases.

## 4. Post-publish verification

- [ ] Download the published archive(s) and verify `sha256sum -c SHA256SUMS`.
- [ ] Verify binary identity (`zxcz --version`, `zxcz-server --version`, `zxcz-runner --version`) matches the published version and commit SHA.
- [ ] Run a smoke check on a staging host (`zxcz server status`, `/healthz`, Runner connection) before announcing or promoting the release.
- [ ] Never move, delete, or overwrite an already-published stable tag or release asset without explicit authorization.
