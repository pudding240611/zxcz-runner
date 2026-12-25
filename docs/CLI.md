# WebCodex CLI

The `webcodex` command is the unified operator and developer interface for Unix
(Linux and macOS). It covers project setup, Server and Runner lifecycle, device
enrollment, token management, and read-only operator checks.

Remote operations (users, tokens, pairing, operator checks) go through the
Server HTTP API, and the CLI is a convenient client for them. Local operations
(project setup and service management) run directly on the host machine and are
not available through the Server API.

The CLI produces three binaries when built from source:

- `webcodex` — the unified command documented here.
- `webcodex-server` — the Server process (started and supervised with
  `webcodex server ...`).
- `webcodex-runner` — the Runner process that executes project work (started
  and supervised with `webcodex runner ...`).

`webcodex --help` lists the top-level namespaces. This fork targets Unix
(Linux and macOS) deployments paired with `zxcz-code`; legacy tunnel, OAuth 2.1,
public ingress, and Windows subcommands have been removed.

## Command map

### Environment configuration

For a new Unix machine: `webcodex environment configure --create --runner --scope user`,
then `webcodex environment status`. Local user/Runner credentials are created
internally; no pairing input is needed. Linux user services depend on linger for
post-logout persistence; macOS LaunchAgents require a signed-in owner. Scope
changes do not adopt existing services.

| Command | Purpose |
| --- | --- |
| `webcodex environment configure [--scope user\|system]` | Choose create/join and local Runner/viewer. New environments default to the owner's user service; existing environments keep their saved manager. System scope explicitly requests machine-service authorization. |
| `configure --create --project PATH` / `configure --create --no-project` | Create or resume local Server + Runner / Server-only setup. |
| `configure --join URL --project PATH --code-stdin` | Join with a project; read one Runner pairing code from stdin, then save credentials, register the project, install services, and verify readiness. |
| `configure --join URL --no-project --token-file PATH` | Join as a viewer with a protected user API credential; creates no local Runner identity or service. Omit the file option for hidden terminal input. |
| `resume` | Reconcile saved progress and complete missing steps without silently rebinding the environment. |
| `invite` | Create a short-lived Runner invitation on the environment's local Server; the displayed code is sensitive. |
| `add-project PATH` | Reuse the existing Runner identity; a viewer must complete Runner enrollment first. |
| `status --json` / `doctor --json` | Inspect saved configuration, Server reachability, Runner/project readiness, and structured diagnostics. |
| `start COMPONENT` / `stop COMPONENT` / `restart COMPONENT` | Explicitly manage an environment-owned `server` or `runner`. |
| `repair-user-credential [--token-file PATH]` | Verify and replace the saved user credential without pairing or changing service state. |

Use `webcodex environment --help` for the complete namespace, including
installer upgrade/recovery commands. For installations older than v0.4.6, first
use the v0.4.6 bridge described in the [compatibility policy](compatibility-policy.md).
Public environment commands support `--json` and `--environment-dir PATH`. Do
not put tokens, pairing codes, or service passwords in command arguments. When
pairing redemption is uncertain, read the recovery diagnostic before explicitly
supplying a replacement through `resume --new-pairing-code --code-stdin`; do not
replay the old code automatically.

Legacy standalone Tunnel services are retired; remove any installed
`webcodex-tunnel-<profile>` services and `tunnel.json` before running an
environment upgrade.

### Local unified updates (Linux terminal)

`webcodex environment update` inspects, checks, downloads, applies, resumes, and
rolls back local official unified packages on Linux (it never updates remote
Runner installations).

| Command | Effects |
| --- | --- |
| `environment update status` | Inspect the local installation, cached candidate and recorded transaction. |
| `environment update check` | Discover the latest official stable release without downloading or installing. |
| `environment update download --version VERSION` | Download and validate that stable version into the private cache. |
| `environment update apply --version VERSION --yes` | Revalidate the cached candidate and Environment, prepare owned services, and dispatch the installer helper. |
| `environment update resume --operation-id ID --yes` | Retry the existing completion mechanism only when Core proves the recorded operation can safely continue. |
| `environment update rollback --operation-id ID --yes` | Restore only when Core proves replacement has not begun, or release maintenance for an already restored operation. |

All commands accept `--environment-dir PATH` and `--json`. Linux application,
continuation, and restoration require a terminal TTY, explicit `--yes`, and
normal system sudo authorization.

### Enrollment

| Command | Purpose | Notes |
| --- | --- | --- |
| `webcodex login <server-url> --code <wc_pair_...> [--project PATH]` | Log this device into a Server with a one-time code | Normal managed enrollment entry. `--project` selects the actual project, `--allowed-root` names a parent from which more projects may be added later, and `--print-mcp-config` prints MCP connection values. |
| `webcodex project register --config PATH <PROJECT>` | Add another project to an existing Runner | Persists that Runner's project configuration without requiring the Server to be online; follow the command output if an already-running Runner needs a reload. |
| `webcodex pairing create` | Server/admin side: create a short-lived pairing code | Needs server bootstrap/admin auth. |
| `webcodex logout <server-url> [--user USER|--all]` | Remove this device's credentials for a Server | With one saved user, the user is selected automatically; with multiple users, specify `--user USER` or `--all`. |

Local `login --project` and `project register` grant the exact canonical
directory of an existing project to the saved Runner `allowed_roots` when
needed; they do not grant its parent directory. Symlinks that require new
authority must be selected by their canonical target path. Root login warns that
project commands run as root; on Linux its system-service installation command
includes `--allow-root-runner`.

### Runner lifecycle

The Runner executable is `webcodex-runner`. Its canonical CLI lifecycle
namespace is `runner`.

| Command | Purpose |
| --- | --- |
| `webcodex runner init` | Generate a `runner.toml` config manually |
| `webcodex runner install` | Install, enable, and start the Runner service |
| `webcodex runner run` | Run `webcodex-runner` in the foreground. Omitting `--profile` and `--config` leaves config resolution to `webcodex-runner`. |
| `webcodex runner start` | Start a hosted background Runner or installed profile service |
| `webcodex runner stop` | Stop it |
| `webcodex runner restart` | Restart it |
| `webcodex runner status` | Check Runner lifecycle, config, and connectivity |
| `webcodex runner logs` | Read Runner logs (bounded) |
| `webcodex runner uninstall` | Remove the service unit (requires `--confirm`) |

Service commands accept `--scope user|system`. Non-root users default to user
scope; root defaults to system scope.

### Server

| Command | Purpose |
| --- | --- |
| `webcodex server init` | Initialize/update the Server env file and selected data directory (creates the bootstrap token) |
| `webcodex server install` | Install the Linux systemd `webcodex.socket` + `webcodex.service` pair; default WorkingDirectory follows selected env `WEBCODEX_DATA` |
| `webcodex server run [--env-file PATH]` | Run `webcodex-server` in the foreground (direct bind); `--env-file` passes the exact path via `WEBCODEX_ENV_FILE` |
| `webcodex server start` / `stop` | Start or stop socket activation and the Server process coherently |
| `webcodex server restart` | Restart only the Server process; keep the managed listener socket active |
| `webcodex server status` | Check authoritative socket/service state, HTTP reachability, and build revisions |
| `webcodex server logs` | Read the Server service journal |
| `webcodex server uninstall` | Stop, disable, and remove the managed socket/service pair |

## Controller (CLI management tool)

`webcodex controller` is a CLI management tool for Linux/Unix, with command-line
operations and a read-only TUI overview using the Server and Runner process
contracts. The Server may be locally managed or remotely observed; the Runner
remains local and Controller-managed.

    webcodex controller init
    webcodex controller doctor
    webcodex controller install

The default configuration is `~/.config/webcodex/controller.toml`. A running
Controller exposes a local Unix Socket at `$XDG_RUNTIME_DIR/webcodex/controller.sock`,
falling back to a per-user `/tmp` runtime directory when `XDG_RUNTIME_DIR` is
unavailable.

Common operations:

    webcodex controller start
    webcodex controller status
    webcodex controller restart
    webcodex controller restart server
    webcodex controller restart runner
    webcodex controller logs --lines 100
    webcodex controller logs -f
    webcodex controller stop
    webcodex controller uninstall --confirm

Read-only terminal overview:

    webcodex controller tui
    webcodex controller tui --config /path/to/controller.toml --service-file /path/to/controller.service --user-token-file /path/to/user-token

The overview shows Controller source and runtime state, systemd service state, Server/Runner state, PID and restart count, project IDs and paths, inventory synchronization and truncation, and live logs below. Status refreshes every 2 seconds and projects every 10 seconds; unavailable queries show their errors and retained data is marked stale. Project queries use the existing credential selection and online Runner checks. The TUI requires interactive stdin/stdout and an 80×24 or larger terminal. Entering or exiting it does not change Controller, service, or project state.

Tab switches project/log focus; arrows and PageUp/PageDown scroll; Space pauses/resumes automatic log scrolling; `r` refreshes status and projects; `q` or Ctrl+C exits. Logs start with 100 recent lines and retain at most 500 lines and 1 MiB; cache eviction, disconnection, and output limits are reported. Disconnections retry every 2 seconds; an older running Controller without log-follow support reports that an update is required and stops retrying. Exiting cleans up the TUI's query/log observation processes and restores the terminal.

Project management:

    webcodex controller project list
    webcodex controller project register /path/to/project
    webcodex controller project remove <project-id-or-path>

The `[server]` section supports `mode = "local"` and `mode = "remote"`. Local mode requires `env_file` and the Controller starts/supervises `webcodex-server`. Remote mode requires `url`; the Controller only probes that Server and does not start a local Server. In both modes the Runner uses the local `runner.toml`, whose `server_url` must match the Controller Server target. The Controller refuses duplicate ownership of existing local `webcodex.service`, `webcodex.socket`, or `webcodex-runner.service` instances.

Legacy `[tunnel]` and `server.mode = "wsl2_nat"` have been retired. Existing v1 `controller.toml` files that keep a disabled `[tunnel]` block (`enabled = false`) are still accepted without re-serializing `[tunnel]`; enabled `[tunnel]`, `mode = "wsl2_nat"`, or leftover `server.interface` / `server.scheme` / `server.port` fields fail validation with explicit migration guidance.

In both modes, the Controller daemon uses a user API credential to observe the configured Runner immediately after startup and every 10 seconds thereafter. Each query has a 3-second timeout and a 1 MiB response limit. The Runner is `starting` before its first observation, `ready` when the Server confirms it online, `running_offline` when explicitly reported non-online while its process survives, and `running_unverified` when credentials, access, visibility or the query fail. Failures immediately revoke previous online evidence; observations also expire after 30 seconds. Observation never blocks IPC or triggers a restart. Stopping or replacing the Runner clears old observations.

TUI, `status` and online `doctor` share the daemon's state. Runner snapshots include optional `observed_at` and `observation_error`; text and TUI views also show the observation time and error category. `doctor` distinguishes configuration checks from runtime status; an unavailable daemon leaves Runner online status unknown. Project commands still perform their own online checks and never use the display cache as execution authority.

`controller install` installs a user service at `~/.config/systemd/user/webcodex-controller.service` by default and manages it through `systemctl --user`. `status` prefers the live Controller Unix Socket and also reports service state; if the socket is unavailable it still reports the installed service. `logs` prefers the Controller's bounded in-memory component logs and falls back to the user journal. Add `-f` or `--follow` to print the recent tail and keep reading new logs until Ctrl+C; `--lines N` controls the initial tail. If an in-memory follower disconnects or falls behind, it reports an error; rerun the command to read the latest logs. `stop` automatically handles a foreground Controller or installed service. A component-less `restart` prefers an installed service and otherwise restarts the foreground runtime; `restart server|runner` always uses Controller IPC. `uninstall --confirm` removes only the Controller unit and preserves `controller.toml` and `controller.env`.

All `controller project` commands require `runner.enabled=true` and the configured Runner to be online and visible through the Server; the Controller daemon itself need not be running. Offline, inaccessible, or unsupported targets fail explicitly; there is no local registry fallback or automatic Runner start.

Credential precedence for project commands and TUI is: CLI `--user-token-file PATH` → `runner.user_token_file` in `controller.toml` → default connection discovery. Discovery matches the original Server URL and Runner ID, preferring the connection containing the configured Runner file. Only zero matches permit a fallback to `webcodex-user-token` beside the Runner configuration path in use; this is not a recursive scan and requires no `server.toml`. Ambiguous connections, an unusable selected connection credential or an invalid explicit file fail without further fallback. Runner transport credentials are not substitutes. The daemon uses the same rules without a CLI credential override; supplying a credential only to TUI does not configure the daemon. Each observation rereads the credential file to support rotation at the same path; changing Controller configuration requires a Controller restart.

When a Runner has more than 100 projects, remove by the full project ID returned by the Server (for example `agent:runner-a:demo`); this uses an exact Server-side inventory filter. Short IDs and paths require an untruncated inventory to reject ambiguous targets safely.

`project list` calls `list_projects` for the configured Runner and reports inventory synchronization and truncation (up to 100 results). `project register PATH` uses the existing online resolve-or-register API within the Runner's current allowed roots; it does not extend `[policy].allowed_roots`. `project remove ID-OR-PATH` resolves a unique project in a complete inventory and calls `unregister_project` with its revision. It unregisters the project without deleting workspace files, shrinking allowed roots, or stopping the Runner. Changes take effect online without a Runner restart. Revision conflicts fail; lost mutation responses are reported as uncertain and are never automatically retried or repaired by deleting local files. With `--json`, successful API output is written to stdout and command failures are JSON on stderr with a nonzero exit status.

`webcodex server install --service-file /path/name.service` derives the sibling
`/path/name.socket`. Use the same `--service-file` on `start`, `stop`, `restart`,
`status`, `logs`, and `uninstall` to manage or inspect that custom pair; omitting
it targets the default `webcodex.service` / `webcodex.socket` pair.

For Runner config terminology, `project_registry_dir` is the directory of Project registry TOML files, not a workspace root. `[policy].allowed_roots` bounds which filesystem paths may be registered; a Project record names the actual workspace.

### Operations (read-only operator checks)

| Command | Purpose |
| --- | --- |
| `webcodex ops status` | Summarize runtime, tools, Jobs, Runners, and Projects |
| `webcodex ops runners` | Compact Runner fleet status |
| `webcodex ops runner --client-id <id>` | Exact read-only Runner registration/build status |
| `webcodex ops projects` | Project inventory and smoke suitability |
| `webcodex ops smoke-preflight --project <id>` | Preflight one project for a deploy smoke |

`ops` commands are read-only. They accept `--server-url`, `--token-file`,
`--env-file`, `--token`, `--json`, and `--strict`. Prefer `--token-file` for
operator use; `--token` can leak into shell history or process lists. `--strict`
makes a FAIL report exit with status 2.

### Credentials and accounts

Admin user/token operations are Server-API-backed. `auth status` reads local
device connection state, while the `create-local` commands generate credentials
locally and register only their hashes with the Server.

| Command | Purpose | Notes |
| --- | --- | --- |
| `webcodex auth status` | Show which servers this device is logged in to | Read-only; supports `--dir` and `--json`. |
| `webcodex users create` | Create a user; `--issue-credential` returns a one-time account credential | Server/admin side; uses `--server-url`. |
| `webcodex users list` | List users | |
| `webcodex tokens create-local` | Locally generate a `wc_pat_*` personal API token and register its hash | Uses `--server-url`, `--username`, and an account credential. |
| `webcodex tokens create` | Admin: create a PAT server-side | Uses `--server-url`. |
| `webcodex tokens generate` | Offline token material generation | Does **not** register with any Server. |
| `webcodex tokens list` / `revoke` / `register-hash` | List or revoke PATs; register an externally computed hash | Admin side; uses `--server-url`. |
| `webcodex runner-tokens create-local` | Locally generate a `wc_agent_*` Runner token and register its hash | Uses `--server-url` and binds to `--client-id`. |
| `webcodex runner-tokens create` / `list` / `revoke` / `register-hash` | Admin variants | |

All Server-targeting credential commands use the canonical `--server-url` spelling.
Local `tokens create-local` / `runner-tokens create-local` use `--username` plus an
account credential; admin token management uses the same plural namespaces.

### Advanced and compatibility commands

| Command | Purpose | Notes |
| --- | --- | --- |
| `webcodex pairing create` | Server/admin side: create a short-lived pairing code | Needs server bootstrap/admin auth. |
| `webcodex tokens generate` | Offline token material generation | Pair with `tokens register-hash` when registering externally. |
| `webcodex tokens register-hash` | Admin: register an externally computed PAT hash | Uses `--server-url`. |
| `webcodex runner-tokens register-hash` | Admin: register an externally computed Runner token hash | Uses `--server-url`. |

## Credentials

WebCodex separates bootstrap administration, account onboarding, runtime API
access, and Runner connectivity. Do not reuse one credential across surfaces.
The full model is in [AUTH_MODEL.md](AUTH_MODEL.md).

| Credential | Prefix | Created by | Used for | Do not use for |
| --- | --- | --- | --- | --- |
| Server bootstrap token | (env `WEBCODEX_TOKEN`) | `webcodex server init` | server/admin setup, user creation, pairing | MCP, Runner, daily use |
| Account credential | `wc_acct_...` | `webcodex users create --issue-credential` | local token creation | MCP, Runner |
| Personal API token (PAT) | `wc_pat_...` | `webcodex tokens create-local` | MCP, REST API | Runner connectivity |
| Runner token | `wc_agent_...` | `webcodex runner-tokens create-local` | `webcodex-runner` transport only | MCP, REST |

### Practical credential rules

- Normal managed setup: `webcodex login` creates the local user/API and Runner credentials; use the paths and MCP values it reports.
- Keep `WEBCODEX_TOKEN` on the Server. It is not an MCP or Runner credential.
- `wc_agent_*` is a Runner transport token only; `wc_pat_*` is the normal managed user API token.
- Prefer `--token-file` and never paste whole configuration files into chat.

## Common examples

Full everyday use: first start a regular Server (see [Deployment](DEPLOYMENT.md)), then enroll the project machine and start its Runner:

```bash
webcodex login https://your-server.example --code <wc_pair_...> \
  --allowed-root "$HOME/git" \
  --project "$HOME/git/my-repo" \
  --print-mcp-config
webcodex runner run --config <login-reported-runner-config>
```

Managed enrollment:

```bash
webcodex login https://your-server.example --code <wc_pair_...> \
  --allowed-root "$HOME/git"
webcodex runner install --scope user --config <login-reported-runner-config>
webcodex runner status --scope user --config <login-reported-runner-config>
webcodex ops status --server-url https://your-server.example \
  --token-file <login-reported-webcodex-user-token> --strict
```

## Proxy and network

CLI requests follow the standard proxy environment by default
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`). Use
`--proxy http://HOST:PORT` to override for one invocation, or
`--no-system-proxy` to ignore proxy environment and connect directly. These
flags affect only the CLI's own HTTP requests.
