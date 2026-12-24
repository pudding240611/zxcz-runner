# WebCodex runtime for zxcz Code

zxcz Code uses the authenticated `POST /api/tools/call` API, binding each
workspace to a WebCodex project ID of the form `agent:<runner-id>:<project-id>`.
Use `list_projects` to find the ID. zxcz Code reads through `read_files`, searches
through `search_project_texts`, applies revision-guarded edits through
`edit_project_files`, and reviews Git changes through `review_changes`. It starts
checks with `project_validate` and uses `list_jobs`, `observe_jobs`, and `stop_job`
to manage them.

The fork adds `validation.action` to `list_jobs` rows for checks started with
`project_validate`. The value comes from the original request, so the zxcz Code
jobs view can show `format_check` and `lint` even when the Runner uses a different
internal validation kind.

## Builds and releases

A push to `personal/zxcz-adapt` runs the server, tool contract, CLI, and Runner
Rust tests and uploads smoke-tested native archives to Actions. A push to
`build/runtime` runs the same checks and publishes a GitHub prerelease tagged
`v<version>` after the tests and all selected builds pass.

Both branches select native builders using
[`.github/fork-runtime-platform`](../.github/fork-runtime-platform). The default
is `linux-x64`. The other values are `linux-arm64`, `darwin-arm64`, and `all`.
A push to `build/runtime` must include `linux-x64`. The
[workflow](../.github/workflows/fork-runtime.yml) also accepts a platform and
version on manual dispatch. Leaving the version blank yields
`<Cargo workspace version>-fork.<run number>`. Manual runs upload Actions
artifacts by default. Set `publish` explicitly to create a prerelease. GitHub
requires the workflow file on the fork's default branch for manual dispatch.

Each `webcodex-<version>-<platform>.tar.gz` contains the CLI, Server, and Runner
at its root. The job extracts and runs `--version` on all three before uploading.
The release includes a single `SHA256SUMS` for all selected archives. Linux
archives use the Ubuntu 24.04 build environment. Check the binaries on the
destination host before replacing an installed copy.

## Upgrade the Server and Runner

1. Download the release checksum file and the archive for each destination
   architecture. Compare the SHA-256 digest for the exact filename with its row in
   `SHA256SUMS`. Confirm the release tag points to the reviewed fork commit.
2. Extract to a new staging directory on each destination. Run `--version` on
   all three binaries there and confirm the expected fork version and commit.
   Keep the current binaries available for rollback, and take a consistent
   backup of the Server state before the maintenance window.
3. Wait for active checks to finish. On the Server host, stop the supervised
   WebCodex Server and switch `webcodex-bin` to the staged binaries using the
   existing deployment layout. Start the Server and check `/healthz`. On
   `<remote-runner-host>`, stop the supervised Runner, switch to the Runner binary
   from the same release, and start it with its existing configuration and
   enrollment. Keep the deployed state directories and credentials in place.
4. Confirm the Runner reconnects and its project is visible. In a Full access
   turn in a bound zxcz Code thread, read a known file and run a small check.
   Confirm you can observe the check and that any job shows its action in the
   project jobs view. If startup or the smoke check fails, stop the affected
   processes and restore the previous binaries. If the upgrade migrated state,
   follow the supported rollback procedure before restarting an older binary.
   [WebCodex compatibility policy](compatibility-policy.md)
