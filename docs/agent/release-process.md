# Release Process (`zxcz-runner`)

This document is the authoritative release and deployment guide for
`pudding240611/zxcz-runner`, referenced from [`AGENTS.md`](../../AGENTS.md) §4–5.

## 1. Authority and immutability

- Publishing a release, pushing `build/runtime`, creating tags, or deploying to
  any host requires explicit user authorization naming the operation and target.
- Published stable tags and GitHub Release assets are immutable. Never
  force-push `main`, move a published tag, or overwrite published release
  archives without explicit authorization.
- A staging or dogfood deployment is **not** a formal release: it does not
  authorize bumping `Cargo.toml` versions, tagging, or publishing a stable
  release.

## 2. Canonical CI workflow

All official runtime packaging and GitHub Release publication runs through
[`.github/workflows/fork-runtime.yml`](../../.github/workflows/fork-runtime.yml):

| Trigger | Platform selection | Version | Tests |
| --- | --- | --- | --- |
| `push` to `build/runtime` | Reads `.github/fork-runtime-platform`; only `linux-x64` or `all` is accepted (other values fail in `select`). | Automatic `<Cargo.toml version>-stage.<run_number>` | Always runs `test` job |
| `workflow_dispatch` | `platform` input: `linux-x64`, `linux-arm64`, `linux`, `darwin-arm64`, or `all` | Explicit SemVer (`X.Y.Z` or `X.Y.Z-stage.N`) or blank for automatic stage version | Controlled by `run_tests` (`true` by default; must be `true` for formal releases) |

### Supported release targets

- `linux-x64` (`x86_64-unknown-linux-gnu` on `ubuntu-22.04`)
- `linux-arm64` (`aarch64-unknown-linux-gnu` on `ubuntu-24.04-arm`)
- `darwin-arm64` (`aarch64-apple-darwin` on `macos-15`)

Each archive packages the three runtime binaries (`zxcz`, `zxcz-server`,
`zxcz-runner`) built with `ZXCZ_GIT_COMMIT`, `ZXCZ_BUILT_AT`, and
`ZXCZ_GIT_DIRTY=false`. When `publish: true` is selected, the workflow attaches
the platform archives and `SHA256SUMS` to the GitHub Release (automatically
marked as a prerelease if `version` contains `-`).

## 3. Standard release flow

1. Verify `main` is green and follow [`docs/RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md).
2. For a formal release, bump `[workspace.package].version` in `Cargo.toml` via
   a reviewed PR into `main`.
3. Dispatch `.github/workflows/fork-runtime.yml` on `main` with:
   - `platform: all`
   - `version: <X.Y.Z>`
   - `publish: true`
   - `run_tests: true`
4. Verify the workflow run, checksums (`SHA256SUMS`), binary `--version` output,
   and staging smoke checks.

## 4. Recovery and rollback

- **Failed pre-publication run**:
  - If the workflow failed **before** pushing the Git tag, fix the underlying
    issue on a branch, merge to `main`, and re-run `workflow_dispatch` (or push
    an updated commit to `build/runtime` for stage builds).
  - If the Git tag was **already pushed**, `.github/workflows/fork-runtime.yml`
    validates that an existing tag points to the exact commit SHA being built
    and refuses to republish a different SHA under the same tag. Either bump to
    a new version (`X.Y.(Z+1)` or next `-stage.N`) or explicitly reclaim the
    unpublished tag only after verifying no release assets were published.
- **Post-publish regression**: do not mutate or delete the published tag/assets;
  ship a forward patch release (`X.Y.(Z+1)`) and roll deployed hosts back to
  the previous known-good release archive. When rolling back across a SQLite
  schema `user_version` boundary (for example from `1002` back to a `1001`
  binary), you **must** also restore the pre-migration SQLite database backup
  because older binaries refuse newer schema versions.
