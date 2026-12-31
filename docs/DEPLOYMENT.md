# Deployment

[English](DEPLOYMENT.md) | [简体中文](DEPLOYMENT.zh-CN.md)

This guide is for **production and advanced self-hosting**: long-lived Servers, multiple machines/users, system services, reverse proxies, Docker, and operator-managed networking. For fork build and deployment specifics, see [zxcz-code-fork.md](zxcz-code-fork.md).

## Unified installation status

For Linux Runtime package layout and update details, see [Runtime installation](runtime-installation.md).

The runtime archive, Docker, and platform-specific procedures below are retained as advanced compatibility and operational guidance. They do not redefine the unified installer workflow.

## Components

- `zxcz` — the unified CLI for project workflows, Server/Runner lifecycle,
  enrollment, and operations.
- `zxcz-server` — the Server process exposing REST, MCP, and Runner endpoints.
- `zxcz-runner` — the long-lived worker on the machine that owns the
  repositories.

Execution configuration belongs to the Runner that performs the work. The
retired Server `CODEX_*` settings do not select a coding-agent executable,
approval mode, timeout, or argument allowlist. Configure coding-agent providers
in the Runner's `[acp]` / `[[acp.agents]]` settings instead; see the
[ACP coding-agent guide](agent/acp-coding-agent-run.md). The Server needs its
writable data directory, not a separate legacy `uploads` directory.

## Build and install

Prebuilt runtime archives are published by `.github/workflows/fork-runtime.yml` for **Linux x64**, **Linux arm64**, and **macOS arm64**:

```bash
# Download the platform archive from https://github.com/pudding240611/zxcz-runner/releases/latest
```

The native Linux x64 artifact targets glibc 2.17 or newer. Other platforms (such as Windows or macOS x64) are built from source using Cargo:

```bash
cargo build --release --workspace --bins
export PATH="$PWD/target/release:$PATH"
```

This produces `zxcz`, `zxcz-server`, and `zxcz-runner`.

## Windows foreground Server and Runner

On Windows, build `zxcz.exe`, `zxcz-server.exe`, and `zxcz-runner.exe` from source with `cargo build --release --workspace --bins` and add `target\release` to `PATH`. Windows can run both the Server and Runner directly without Linux, WSL, or a Windows Service. Keep the foreground terminals open while the processes are in use.

On the Windows Server machine, initialize an explicit env file and start the Server from PowerShell:

```powershell
$envFile = Join-Path $HOME ".config\zxcz\zxcz.env"
$dataDir = Join-Path $HOME ".local\share\zxcz"
zxcz server init --listen 127.0.0.1:8080 --data-dir $dataDir --env-file $envFile
zxcz server run --env-file $envFile
```

Pass the same `--env-file` explicitly when starting the foreground Server; do not rely on a managed-service default. For a local same-machine enrollment on a fresh database, open another PowerShell window, create the user first, and issue a Runner transport token (and a user PAT with `zxcz tokens create` when needed):

```powershell
$adminTokenFile = Join-Path $HOME ".config\zxcz\admin-token"   # contains ZXCZ_TOKEN from $envFile
$runnerTokenFile = Join-Path $HOME ".config\zxcz\runner-token" # save the issued runner token here
$runnerConfig = Join-Path $HOME ".zxcz-runner\runner.toml"

zxcz users create --server-url http://127.0.0.1:8080 --token-file $adminTokenFile --username alice
zxcz runner-tokens create --server-url http://127.0.0.1:8080 --token-file $adminTokenFile --username alice --client-id workstation --name workstation
```

Then, on the Windows machine that owns the repositories, initialize `runner.toml` with that Runner token, register a project, and run the Runner in the foreground:

```powershell
zxcz runner init --server-url http://127.0.0.1:8080 --client-id workstation --owner alice --token-file $runnerTokenFile --allowed-root C:\src --output $runnerConfig
zxcz project register --config $runnerConfig C:\src\my-repo
zxcz runner run --config $runnerConfig
```

When Server and Runner are on different machines, replace the loopback URL with the Server's reachable HTTPS URL and configure the Server listener/public URL plus a trusted reverse proxy or network route as described below. An OpenAI Secure MCP Tunnel carries ChatGPT-to-MCP traffic and is not a Runner enrollment URL. Do not copy the Server bootstrap token or env file to the Runner machine. The legacy `zxcz server install/start/stop/restart/logs/uninstall` and `zxcz runner install` commands remain unsupported on Windows; Ctrl-C or Ctrl-Break ends the foreground runtime.

For loopback-only Server deployments behind an external tunnel or reverse proxy, configure the Server bind address on loopback and keep Runner transport authenticated separately.

## Connect a repository to an existing shared-key Server

The hosted shared-key path needs no local Server, database, reverse proxy, or
systemd unit, but it does require a shared key accepted by that Server (normally
supplied by its operator or recovered from an existing protected profile):

```bash
cd /path/to/your/repository
zxcz connect https://your-server.example --key-file /private/path/shared-key
```

`connect` uses the current directory as the project, writes an owner-only
profile, starts a detached Runner, and waits until the Server sees both the
Runner and the project. Use the printed `/mcp` URL and credential in your MCP
client. After a machine reboot, rerun the same `connect` or use
`zxcz runner start --profile <profile>`.

This is not first enrollment for a freshly self-hosted Server. For that case,
keep the bootstrap administrator token on the Server and follow the
`zxcz tokens create` / `zxcz runner-tokens create` + `zxcz runner init` flow
below. For automation of a shared-key deployment, prefer
`--key-file <path>` over `--key`. Do not pass both.

## First production deployment

A first-time operator does not need OAuth, QUIC, or account credentials. The
minimum production path:

1. Use a Linux x64 host with systemd, `sudo`, and a public HTTPS domain or
   trusted tunnel.
2. Install the `zxcz` / `zxcz-server` / `zxcz-runner` binaries from `pudding240611/zxcz-runner` Releases, run `zxcz server init`, and install the
   `zxcz-server` service.
3. Configure the reverse proxy and set `ZXCZ_PUBLIC_URL` to the exact
   public HTTPS origin.
4. Issue credentials on the server (`zxcz tokens create` /
   `zxcz runner-tokens create`) and run `zxcz runner init` on the machine that
   owns the repositories.
5. Install the `zxcz-runner` service on that repository machine.
6. Run `zxcz ops status --strict`; only then add the MCP connector.

### Server setup

Initialize the Server env file (creates the bootstrap `ZXCZ_TOKEN` and the
listen/data settings):

```bash
sudo zxcz server init \
  --listen 127.0.0.1:8080 \
  --data-dir /var/lib/zxcz \
  --env-file /etc/zxcz/zxcz.env \
  --public-url https://your-domain.example
```

`server init` creates the selected data directory and the server-side bootstrap/admin token. It does not create user API tokens or Runner tokens. Its next-step guidance preserves the exact env/data paths supplied above.

Install and start the managed systemd socket/service pair:

```bash
sudo zxcz server install \
  --env-file /etc/zxcz/zxcz.env \
  --working-directory /var/lib/zxcz \
  --bin /usr/local/bin/zxcz-server
zxcz server status --env-file /etc/zxcz/zxcz.env
```

When `--working-directory` is omitted, `server install` uses `ZXCZ_DATA` from the selected env file before falling back to the platform default. Install preflight rejects a missing/non-executable binary, missing working directory, unreadable env file, or unknown explicit User/Group before mutating systemd. `server status` likewise derives its default local HTTP probe from that env file's `ZXCZ_ADDR`; an explicit `--url` still wins.

The managed Linux layout is intentionally split: `zxcz-runner-server.socket` owns the
fixed `ZXCZ_ADDR` listener, while `zxcz-runner-server.service` owns only the Server
process. For ordinary binary replacement after this socket-activated layout is
established, stage the replacement and run:

```bash
sudo systemctl restart zxcz-runner-server.service
```

Do **not** restart `zxcz-runner-server.socket` during the normal Server replacement path.
The socket remains bound while the old Server drains and the new process later
inherits the same listener, eliminating the listener/`ECONNREFUSED` ownership
gap under normal bounded-backlog conditions. On SIGTERM (managed restart/stop)
or Ctrl-C/SIGINT (foreground), zxcz-runner first makes a process-local drain fence
authoritative, then asks Salvo to stop accepting connections and gracefully close
existing HTTP connections. A request admitted before that fence may run for up to
315 seconds and flush its response; a request that still reaches the old process
after the fence receives a retriable HTTP 503 without entering its handler. The
315-second bound is derived from the 300-second ordinary HTTP hard timeout plus a
15-second response/teardown margin. The generated systemd service uses
`TimeoutStopSec=330s`, leaving another 15-second margin so systemd does not
SIGKILL the process before the application-owned bound.

This is an availability-preserving graceful restart, not overlapping generations.
During a long drain, new TCP connections can remain queued in the systemd socket
backlog until the old process exits and the new Server inherits the listener, so
restart latency may approach the finite-request bound. Existing WebSocket,
HTTP keep-alive, and streaming connections may still disconnect/reconnect; there
is no WebSocket continuity or literal zero-interruption guarantee.

Use `--overwrite` on `server install` only when replacing an existing managed
pair. Migrating an already-active legacy direct-bind `zxcz-runner-server.service` is a
one-time migration boundary: the installer fails closed rather than competing
for the live address. Stop the legacy Server first, then rerun the install with
`--overwrite`. When upgrading from legacy `zxcz-runner-server.service`, `zxcz-runner-server.socket`,
`zxcz-server.service`, or `zxcz-server.socket` units (in either system
or user scope, including installed-but-stopped/disabled unit files), uninstall
the old server unit (`zxcz server uninstall --confirm`) or stop, disable, and
remove the conflicting unit files and reload systemd before rerunning
`zxcz server install`:

```bash
# System scope (remove any existing legacy unit files)
sudo systemctl disable --now zxcz-runner-server.service zxcz-runner-server.socket zxcz-server.service zxcz-server.socket
sudo rm -f /etc/systemd/system/zxcz-runner-server.service /etc/systemd/system/zxcz-runner-server.socket /etc/systemd/system/zxcz-server.service /etc/systemd/system/zxcz-server.socket
sudo systemctl daemon-reload

# User scope (if switching from a user-scope install; adjust path if XDG_CONFIG_HOME is set)
systemctl --user disable --now zxcz-runner-server.service zxcz-runner-server.socket zxcz-runner-server.service zxcz-runner-server.socket zxcz-server.service zxcz-server.socket
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/"{zxcz-runner-server,zxcz,zxcz-server}.{service,socket}
systemctl --user daemon-reload
```

This boundary does not provide a gap-free first migration.

### Optional project validation requirements

Set `ZXCZ_PROJECT_QUALITY_POLICY_FILE` to an absolute path to an
operator-controlled JSON file on the Server, outside agent-writable worktrees.
The Server loads it at startup; changing it requires a restart. Without this
setting, closeout behavior is unchanged. Invalid configuration fails startup
(the file is bounded to 64 KiB and 128 project entries).

Using an authorized operator runtime connection, call
`list_runners(client_id="<runner-id>", include_projects=true, summary_only=false)`.
Select the exact enabled Project in the connected Runner's complete inventory
(`runners[].projects[]`); follow `projects_next_offset` with the same client ID
if needed. Construct the canonical Project ID as `agent:<client_id>:<project.id>`
and copy that row's `root_fingerprint` verbatim to `expected_root_fingerprint`.
If the inventory is incomplete or the fingerprint is absent, wait for a current
Runner inventory before configuring the requirement; do not infer it from a path.

Example (replace the canonical Project ID and root fingerprint with those of
the registered Project):

```json
{
  "projects": [
    {
      "project": "agent:runner:demo",
      "expected_root_fingerprint": "wc_projroot_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "adapter": "rust",
      "required": {"check": true, "test": {"min_tests": 10}}
    }
  ]
}
```

Select an explicit adapter (`rust`, `go`, `python`, or `node`) supported by the
project recipe. Require `check`, `test` with a positive minimum count, or both.
Managed closeout requires successful typed `project_validate` execution in the
current attempt with the configured adapter, root cwd, default package scope,
and no test filter. Missing, failed, stale, unavailable, unknown-fence, or
insufficient-count evidence blocks completion, even if the caller omits its
validation summary. An uncrossed observed mutation fence satisfies the
execution requirement but does **not** prove source freshness; freshness remains
unproven. A mismatched or unavailable registered root identity blocks closeout.

Required execution evidence is read from the bounded retained Session history at
the same closeout revision, independently of the 200-event public summary.
An older attempt instruction can be identified through the existing durable
ledger even after it leaves the recent-event cache. The exact call and terminal
result must be retained in the recent window; rerunning the required validation
can provide new evidence in the same attempt. Genuinely lost attempt identity or
incomplete execution evidence still blocks completion.

This is not automatic test execution, an OS sandbox, a commit/deploy gate, or a
policy for local CLI execution or explicit session abandonment. It uses existing
Runner validation contracts; no Runner-side configuration is required.

### MCP Host timing profile

MCP call waiting is a Server-side Host adaptation and is configured independently of Runner execution timeouts. Ordinary MCP Hosts use the default `direct` profile, so no setting is normally required:

```text
ZXCZ_MCP_HOST_PROFILE=direct
```

For a Host that provides native Code Mode/orchestration with an approximately 55-second wall-clock budget for the whole composition, select:

```text
ZXCZ_MCP_HOST_PROFILE=direct
# Optional: defaults to 55 seconds.
ZXCZ_MCP_HOST_BUDGET_SECS=55
```

To independently experiment with bounded **Server-owned** waiting ceilings without changing existing defaults, optionally set:

```text
# Optional; absence retains current profile-derived timing.
ZXCZ_MCP_HOST_SYNC_WAIT_MAX_SECS=8
ZXCZ_MCP_HOST_CONTINUATION_WAIT_MAX_SECS=5
```

The first value bounds the synchronous wait before an already-started structured Job returns for continuation (integer 1–60 seconds). The second bounds ordinary `observe_jobs` / `job_tail` waits and generated continuations (integer 1–100 seconds). Invalid or out-of-range values fail Server startup with a variable-name-only error. Both are also limited by the selected request's Host budget minus the 5-second return guard. The configured bounds remain authoritative when an MCP client changes profiles or narrows its budget through request headers. `wait_for_job_readiness` still uses its distinct Host-budget policy. These settings require a Server restart, never change actual Job execution timeouts, and are not model-facing tool arguments.

Example values above are **experimental overrides**, not recommended defaults. Review both Host request duration and final Job outcomes before changing a deployment policy. `get_runtime_status.effective_config.mcp_host` shows the nonsecret deployment-effective values, not request-local narrowed values.

`ZXCZ_MCP_HOST_BUDGET_SECS` describes the Host-side MCP call/composition budget, not command runtime. Tool `timeout_secs` remains the execution lifetime and may be much larger. zxcz-runner never infers the profile from `clientInfo`, User-Agent, or a Host product name.

`direct` is the sole canonical A+ MCP Host profile (`runtime_status.effective_config.mcp_host` reports the non-secret **deployment default**). Clients can pass `X-Zxcz-MCP-Profile: direct` and reduce their waiting budget with `X-Zxcz-MCP-Budget-Secs`; configure these headers on each client connection, not as model arguments. See [request-local client policy](MCP.md#request-local-client-policy). No header means the deployment default; client brand is never auto-detected.

### Tool invocation tracing

Tool-request tracing is an **operator diagnostic** and is disabled by default. Use metadata mode for lightweight lifecycle diagnostics; use `full` only when you explicitly need request/response payload capture:

```text
ZXCZ_TOOL_REQUEST_TRACE=full
ZXCZ_TOOL_REQUEST_TRACE_DIR=/var/lib/zxcz/tool-request-traces
ZXCZ_TOOL_REQUEST_TRACE_RETENTION_HOURS=168
ZXCZ_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES=2147483648
```

`full` tracing can contain source text, patches, command/script input and output, user messages, and secrets that were themselves present inside captured tool payloads. Protect the trace directory like other sensitive diagnostic data and keep retention/budget bounded. Trace capture is diagnostic only; trace-write failure does not change tool execution.

Slow Store connection waits/holds (100 ms or more) are reported at INFO with bounded diagnostic labels. Metadata traces distinguish response handoff from Handler completion after audit persistence. Trace capture is best effort: the diagnostic view marks known gaps, and a completion event alone does not prove a complete trace.

The exact trace file layout, correlation ids, model-facing forensic reader, queueing, compression, and payload-validation rules are implementation/maintainer details and are intentionally omitted here.

### Public HTTPS

Hosted MCP clients require a public HTTPS URL. Set
`ZXCZ_PUBLIC_URL` in the Server env file and put a reverse proxy in front
of `127.0.0.1:8080`. Nginx is supported; a named Cloudflare Tunnel is also a
valid front door. The same hostname must carry ordinary HTTPS requests and
`/api/agents/ws` (Cloudflare supports WebSocket upgrades). zxcz-runner also uses
this configured origin as the MCP App `ui.domain` for Computer and Result
resources; it never substitutes a zxcz-runner-operated domain for self-hosted
servers. When no public URL is configured the optional field is omitted.
zxcz does not automate reverse proxy or tunnel setup.

### Enroll a repository machine

First, on a fresh database, create the user and then issue a user PAT and a
Runner transport token on the Server/admin side:

```bash
zxcz users create \
  --server-url https://your-domain.example \
  --token-file /private/path/admin-token \
  --username alice
zxcz tokens create \
  --server-url https://your-domain.example \
  --token-file /private/path/admin-token \
  --username alice \
  --name workstation-pat
zxcz runner-tokens create \
  --server-url https://your-domain.example \
  --token-file /private/path/admin-token \
  --username alice \
  --client-id workstation \
  --name workstation-runner
```

On the machine that owns the repositories, as the ordinary user who will run
project commands (do not use `sudo`):

```bash
zxcz runner init \
  --server-url https://your-domain.example \
  --client-id workstation \
  --owner alice \
  --token-file /private/path/runner-token \
  --allowed-root "$HOME/git" \
  --output ~/.config/zxcz-runner/runner.toml
zxcz project register --config ~/.config/zxcz-runner/runner.toml "$HOME/git/my-repo"
zxcz runner install --scope user \
  --config ~/.config/zxcz-runner/runner.toml
zxcz runner status --scope user \
  --config ~/.config/zxcz-runner/runner.toml
zxcz ops status --server-url https://your-domain.example \
  --token-file /private/path/zxcz-user-token --strict
```

`zxcz runner init` writes `runner.toml` with the Server URL, Runner token, and
`allowed_roots`. `--allowed-root` grants registration authority only;
`zxcz project register` names the actual existing workspace to register. Do not
copy `ZXCZ_TOKEN` or the Server env file to Runner machines. (`zxcz pairing` and
`zxcz login --code` were removed along with `/api/pairing/*`.)

## Runner service scopes

`zxcz runner install` supports user or system scope. Non-root users default
to user scope; root defaults to system scope.

**User scope** uses `systemctl --user`, writes the unit under
`$XDG_CONFIG_HOME/systemd/user`, stores config under `$XDG_CONFIG_HOME/zxcz-runner`,
and needs no `sudo`:

```bash
zxcz runner install --scope user --profile workstation
zxcz runner status --scope user --profile workstation
zxcz runner logs --scope user --profile workstation --lines 100
```

An enabled user unit follows that account's user manager. For unattended boot
persistence, an administrator may explicitly run
`sudo loginctl enable-linger <runner-user>`; zxcz-runner never changes lingering
automatically.

**System scope** uses `/etc/systemd/system` and requires a named non-root
`--user`:

```bash
sudo zxcz runner install \
  --scope system \
  --profile workstation \
  --user <runner-user> \
  --working-directory /home/<runner-user> \
  --config /etc/zxcz-runner/clients/workstation/runner.toml
sudo zxcz runner status --scope system --profile workstation
```

A root Runner is refused unless `--allow-root-runner` is explicit (discouraged).
Use the same `--scope` for every lifecycle command. Example files live in
`deploy/` (`zxcz.env.example`, `zxcz-runner-server.service.example`,
`zxcz-runner.toml.example`, `zxcz-runner.service.example`,
`nginx.zxcz.example.conf`).

## Docker (server-only)

The repository includes a server-only Dockerfile and Compose deployment that
runs `zxcz-server` plus the admin CLI; it intentionally excludes the
Runner, project repositories, and toolchains. `.github/workflows/fork-runtime.yml`
publishes prebuilt binary archives (`linux-arm64`, `linux-x64`, `darwin-arm64`,
and `SHA256SUMS`) on `pudding240611/zxcz-runner` Releases; it does not publish
pre-built GHCR images or standalone Release bootstrap scripts.

For Docker deployments, clone the repository and build from source with
`deploy/docker/bootstrap.sh`:

```bash
git clone https://github.com/pudding240611/zxcz-runner.git
cd zxcz-runner
./deploy/docker/bootstrap.sh https://zxcz.example.com --build-from-source
```

Bootstrap is recoverable rather than all-or-nothing. It validates the strict
HTTPS origin, Compose/source assets, host port, and Docker/Compose availability
before creating an administrator secret. It then advances the private
`.zxcz-bootstrap.receipt` through `AssetsPrepared`, `SecretCommitted`,
`ContainerStarted`, and `ServerHealthy`. The receipt contains
hashes and state, not the administrator token. `.env` is written through a 0600
temporary file, synced, and atomically renamed. Success is printed only after
the Compose healthcheck and `/healthz` readiness verification succeed.

If an install is interrupted or a startup/health check fails, keep `.env` and use
`./deploy/docker/bootstrap.sh` in that same directory:

```bash
./deploy/docker/bootstrap.sh status
./deploy/docker/bootstrap.sh resume
# Remove runtime effects while preserving the committed administrator token
# and named data volume:
./deploy/docker/bootstrap.sh rollback
```

`resume` reuses a committed administrator token; it never regenerates one merely
because `docker compose up` or the health check failed. `rollback` deliberately
returns a post-secret installation to `SecretCommitted` instead of deleting
`.env`, because the Server may already have initialized durable data with that
token. An unmanaged or pre-transaction `.env` without a matching receipt is
never overwritten or deleted automatically.

For later source rebuilds in the repository checkout, use the explicit build
override:

```bash
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

The default binding is `127.0.0.1:8080`. Put an HTTPS reverse proxy in front;
once bootstrap reaches `ServerHealthy`, create the user on a fresh database and
issue user and Runner tokens via the container CLI (or host `zxcz`), then enroll
the machines that hold your repositories with `zxcz runner init`:

```bash
docker compose exec zxcz-server zxcz users create --server-url http://127.0.0.1:8080 --username alice
docker compose exec zxcz-server zxcz tokens create --server-url http://127.0.0.1:8080 --username alice --name workstation-pat
docker compose exec zxcz-server zxcz runner-tokens create --server-url http://127.0.0.1:8080 --username alice --client-id workstation --name workstation-runner
```

### Host-gateway isolation (Docker isolated bridge)

Docker's `--internal` (`internal: true`) network flag blocks internet and LAN
routing, but by default Docker still assigns an IP address to the host bridge
interface. A compromised container on a plain `--internal` network can still
probe host services listening on `0.0.0.0` or the bridge gateway IP.

To strip host gateway addresses from the bridge (Docker Engine 28+), layer the
isolated-bridge overlay template
[`deploy/docker/compose.isolated-bridge.yaml`](../deploy/docker/compose.isolated-bridge.yaml):

```bash
docker compose -f compose.yaml -f deploy/docker/compose.isolated-bridge.yaml up -d
```

The overlay configures an `internal: true` bridge network (`zxcz_isolated`) with:

- `com.docker.network.bridge.gateway_mode_ipv4: "isolated"`
- `com.docker.network.bridge.gateway_mode_ipv6: "isolated"`
- `com.docker.network.bridge.inhibit_ipv4: "true"`
- `enable_ipv6: false` by default (if dual-stack IPv6 is explicitly enabled on
  the bridge, keep `gateway_mode_ipv6: "isolated"` so the host holds no IPv6
  bridge gateway address)

Because an isolated internal bridge removes host-to-container port publishing
(`ports: !reset []`) and direct internet routing:

- **Ingress**: attach your containerized reverse proxy or tunnel to
  `zxcz_isolated` and forward HTTPS traffic to `http://zxcz:8080`.
- **Fixed egress**: for isolated container workloads (including containerized
  Runner deployments) that need controlled outbound connectivity, attach a
  dedicated egress proxy container to both `zxcz_isolated` and an external
  egress network, and route outbound traffic exclusively through that fixed
  egress proxy.
- **Docker Engine <= 27 fallback**: Docker Engine 27 rejects
  `gateway_mode_ipv* = isolated`. Prefer upgrading to Docker Engine 28+; on
  Engine <= 27, omit the two `gateway_mode_*` options while keeping
  `inhibit_ipv4: "true"` and `enable_ipv6: false` to prevent IPv4 host-gateway
  reachability.

## Runner configuration

Client enrollment generates the Runner config. Important settings in
`runner.toml`:

| Setting | Notes |
| --- | --- |
| `server_url` | Public zxcz-runner URL. |
| `token` | Runner credential. Do not commit or print it. |
| `client_id` | Stable id used in `agent:<client_id>:<project_id>`. |
| `owner` | Owner principal for this Runner. |
| `transport` | Prefer `auto` with `[quic]` configured. |
| `project_registry_dir` | Directory of project registry files. |
| `[policy]` | Local execution boundary (`allowed_roots`, etc.). |
| `[skills].roots` | **Available since v0.4.2.** Optional absolute Runner-local live Skill roots. zxcz-runner does not modify them; supported scripts may execute via `run_skill_resource`; content is not copied into the managed Skill Store. |
| `[instructions].files` | Optional absolute Runner-local instruction files applied to every Project on this Runner. No implicit default path; the list is hot-reloadable and file contents are live. |
| `[shell]` | Optional shell profile definitions and bounded persistent-shell limits. |
| `[ssh.resources.<name>]` | Optional named SSH target for Session-bound `run_shell` / `run_job`. |

Policy defaults: missing or empty `allowed_roots` defaults to `$HOME`; an
explicit `allowed_roots` overrides it. Use explicit roots to narrow a Runner,
for example to one workspace tree:

```toml
[policy]
allow_raw_shell = true
allow_cwd_anywhere = false
allowed_roots = ["/srv/projects"]
max_timeout_secs = 3600
max_output_bytes = 262144
```

After editing the already-running Runner's startup-bound `runner.toml`, use
`check_runner_config(client_id=...)`, then pass its `current_generation` to
`reload_runner_config(client_id=..., expected_generation=...)`, then inspect
`get_runtime_status(client_id=...)`. Check never activates the candidate; reload never
writes the file. Invalid candidates preserve the active snapshot/generation, and
`restart_required_fields` names startup-only changes that are not claimed live
until restart. Unix service reload/SIGHUP remains a compatibility trigger for the
same reload primitive, but is not required for first-class config control. Identity,
server/auth, project source, capabilities, and transport changes
remain restart-only where reported.

`[instructions].files` is explicitly hot-reloadable: after check/reload, new
Project bootstraps use the new list without Runner restart. Changing the contents
of an already-configured instruction file needs no config reload at all; the next
bootstrap re-reads it. These configured instruction paths do not widen
`[policy].allowed_roots` or ordinary Project filesystem authority, and native
absolute paths are not exposed in startup projection. The current manual
`runner.toml` configuration is Runner-level and applies to every Project on that
Runner; Desktop selection/upload UI is future work.

`[plugins]` is live-reloadable: generic Runner config reload and `plugin_tool reload`
share the same Plugin candidate admission/atomic-commit primitive. Plugin provider
tools remain Runner-local capabilities behind `plugin_tool`; they are never promoted
into outer MCP `tools/list` and do not require a Runner restart for discovery.

For a foreground test, run `zxcz-runner --profile workstation`. Advanced
manual config generation uses `zxcz runner init`.

## OAuth2

OAuth2 remains disabled by default when a Server has no public origin. `zxcz server init --public-url https://your-domain.example` writes the public URL and enables OAuth with that exact issuer. Direct shared-key auth and the shared-key OAuth bridge remain disabled across that public boundary unless you explicitly add `--allow-remote-shared-key`.

For a hand-managed env file that intentionally enables remote shared-key auth and the shared-key OAuth bridge, configure:

```text
ZXCZ_PUBLIC_URL=https://your-domain.example
ZXCZ_OAUTH2_ENABLED=true
ZXCZ_OAUTH2_ISSUER=https://your-domain.example
ZXCZ_SHARED_KEY_ENABLED=true
ZXCZ_SHARED_KEY_REMOTE_ENABLED=true
ZXCZ_OAUTH2_SHARED_KEY_BRIDGE=true
```

The same remote opt-in is required when direct shared-key auth is configured and an enabled QUIC Runner listener binds a non-loopback address; the default QUIC listen address is `0.0.0.0:8443`.

For ordinary repository machines, no managed login is required. Connect with the MCP client's exact callback:

```bash
cd /path/to/your/repository
zxcz connect https://your-domain.example --auth oauth \
  --oauth-redirect-uri https://client.example/callback --project .
```

To let this ordinary shared-key OAuth client offer the fixed optional Computer consent set, explicitly opt in:

```bash
zxcz connect https://your-domain.example --auth oauth \
  --oauth-redirect-uri https://client.example/callback \
  --oauth-computer-permissions --project .
```

The Runner continues using its hosted credential while the MCP client receives a separate OAuth credential. `--oauth-computer-permissions` and `--oauth-local-mcp` are explicit opt-ins for optional capabilities; ordinary reconnect never silently adds them. A real OAuth permission change requires the client to authorize again. ChatGPT never receives the Runner/shared-key credential, and OAuth tokens are not valid on Runner transport.

Shared-key OAuth delegation for Browser Use requires explicit `--oauth-browser-permissions` on `connect --auth oauth`. It adds only `browser:read`, `browser:control`, and `browser:launch`. The baseline excludes Browser scopes. Browser authority is independent of `--oauth-computer-permissions` and its consent checkboxes. Existing clients never expand automatically; narrow historical profiles gain only the explicitly selected class. Scope ceiling changes revoke old grants and require reauthorization. Reusing a Browser-enabled profile requires the flag again.

The OAuth authority migration adds `admin_authority INTEGER NOT NULL DEFAULT 0 CHECK(admin_authority IN (0, 1))` to authorization-code, access-token and refresh-token tables. It is additive and idempotent; existing rows remain false with no backfill from user roles or current PATs. `users.role` remains legacy metadata, not runtime/admin authority. Narrow PATs no longer gain admin operations from an admin user role and require `account:manage` for OAuth client management.

Existing ChatGPT/Newzxcz-runner OAuth connections do not automatically gain admin authority. Reauthorize once with an admin PAT for a managed-user client owned by that same user. The new grant preserves internal admin authority through exchange and refresh, independently of later PAT revocation/expiry/scope changes. OAuth revocation and disabled-user checks remain effective. Public scopes never include `admin`; shared-key/project-share OAuth remain non-admin. See [Authentication](AUTH_MODEL.md#oauth2).

If a managed-user OAuth identity is specifically required, use the advanced `zxcz login` flow followed by `zxcz connect ... --auth managed-oauth --oauth-redirect-uri ...`; `--user` applies only there.

Create an OAuth client (the `client_secret` is returned only once; only its
hash is stored):

```bash
curl -fsS -X POST https://your-domain.example/api/oauth/clients/create \
  -H "Authorization: Bearer $ZXCZ_PAT" \
  -H "Content-Type: application/json" \
  -d '{"name":"ChatGPT MCP","redirect_uris":["https://chatgpt.com/connector/oauth/<callback-id>"],"allowed_scopes":["runtime:read","project:read","project:write","job:run"]}'
```

`allowed_scopes` limits what an OAuth client may request. Existing clients are not silently widened when zxcz-runner adds new permissions. To change an existing client, submit the complete desired non-empty allow-list to `POST /api/oauth/clients/update_scopes`. A real change invalidates the client's old OAuth grants and requires reauthorization; submitting the same canonical list is a no-op. See [Authentication](AUTH_MODEL.md#oauth2) for the security model.

ChatGPT MCP host-file import uses two trust tiers. An active manually provisioned OAuth client may import only from OpenAI attachment hosts: `files.oaiusercontent.com` and its subdomains, plus the narrowly matched Sediment Azure Blob accounts `oaisdmntpr<region>.blob.core.windows.net`; those URLs still require HTTPS, public DNS resolution with address pinning, port 443, no userinfo, no redirects, and the normal bounded download/write policy. Configure an exact server-generated OAuth client id in `ZXCZ_OAUTH2_TRUSTED_MCP_FILE_CLIENT_IDS` only when that client must also import from arbitrary public HTTPS hosts under the same SSRF controls. Reprovisioning changes the client id but does not break ordinary OpenAI-host attachment import; update the setting to restore the broader Tier 1 trust. Client display names and redirect URIs never grant Tier 1 trust.

A separate local-only exception exists for an operator-controlled Server that is
bound to loopback and reached through OpenAI Secure Tunnel. Set
`ZXCZ_MCP_TRUST_LOOPBACK_API_TOKEN_FILE_IMPORT=true` to trust ChatGPT
host-file rewrites only when that request is authenticated by an allowed local
credential: a normal user API token, or the configured Server bootstrap credential
used by the regular Desktop Tunnel. That Tunnel derives the credential from the local
`ZXCZ_TOKEN` configuration and injects it privately; do not copy or expose it.
The flag is ignored for non-loopback binds and all other credential classes; leave it
unset on network-accessible Servers.

Only this explicitly trusted loopback provenance may accept a resolved IPv4 address
in the RFC 2544 benchmark / TUN fake-IP pool (`198.18.0.0/15`), and only when the
HTTPS hostname matches the existing OpenAI attachment-host allowlist. All other
private or sensitive destinations remain blocked; OAuth and remote trusted clients
continue to require public DNS answers. Address pinning, TLS hostname verification,
no-proxy/no-redirect download, file-size limits, and Project write permissions
remain in force. This does not make fake IPs reachable without a correctly
configured local TUN.

List and revoke clients with `POST /api/oauth/clients/list` and
`POST /api/oauth/clients/revoke`. OAuth uses the authorization-code flow;
OIDC and the device-code flow are not
implemented. Keep `offline_access` enabled when a host offers it — it is a
protocol-level refresh-token scope and grants no extra zxcz-runner permission.

### Dynamic client registration

To let Gemini or another OAuth client register itself, configure the regular managed Server with `ZXCZ_OAUTH2_ENABLED=true`, set `ZXCZ_PUBLIC_URL` to the public HTTPS origin, and set `ZXCZ_OAUTH2_DCR_OWNER_USER_ID` to the existing user's immutable `id` from `zxcz users list`. Apply the settings when starting the Server. The authorization server metadata at `/.well-known/oauth-authorization-server` then publishes `registration_endpoint`. The default leaves registration disabled.

`POST /oauth/register` accepts RFC 7591 JSON with a nonempty `redirect_uris` array. Each registration gets a fresh client ID and exact callbacks. Confidential clients use `client_secret_basic` (default) or `client_secret_post`. Public clients request `none`. All three require an authorization code and S256 PKCE. Clients that need rotation must include `refresh_token` in `grant_types` alongside `authorization_code`. The registration scope defaults to the regular local-user profile and may request a subset. The designated user signs in to delegate scopes. Dynamic registrations never inherit internal admin authority. Removing the DCR setting or changing the owner or issuer blocks use of the old registration under the new configuration. Revoke a client permanently with `/api/oauth/clients/revoke`.

Some OAuth hosts request all permissions advertised in authorization-server discovery, even when their dynamically registered client has a narrower scope ceiling. For dynamic clients only, zxcz-runner narrows known requested scopes to the registered allow-list and returns the actually granted scopes in the token response; unknown scopes and requests with no permitted zxcz-runner permission are rejected. This does not widen the client or user authority. Manually provisioned clients retain strict scope matching.

The register request limit is 16 KiB. The Server retains up to 128 dynamic clients. At capacity it can reclaim a registration at least 24 hours old, or a revoked registration, once its grants have been cleaned up. Otherwise it returns HTTP 429. Desktop-managed Cloudflare has a separate, default-off profile switch. Temporary Project Share uses its own provisioning flow. [Desktop Cloudflare setup](MCP.md#desktop-cloudflare-setup) [Gemini setup](MCP.md#gemini-web-app)

## MCP integration

Connect a maintained MCP client to `/mcp` with a user API token or OAuth.
MCP and generic Runtime HTTP share the same ToolRuntime authority path. v0.5
has no Action adapter, OpenAPI import document or compatibility feature.

See [MCP](MCP.md) and [AI Onboarding](AI_ONBOARDING.md).

If ChatGPT reports a conversation-level developer-MCP `FORBIDDEN` error, do not
treat it as proof that the deployed Server or Runner is down. Verify the
deployment through the operator checks below and use the Host-layer decision tree
in [Troubleshooting](TROUBLESHOOTING.md) before rotating credentials, re-registering
projects, or restarting a healthy Runner.

## Operations

### Authority mode

`ZXCZ_AUTHORITY_MODE` controls whether consequential runtime tools
auto-execute or require human approval:

| Value | Behavior |
| --- | --- |
| unset / empty | `trusted_agent` (default for self-hosted single-operator deployments). |
| `trusted_agent` | Project work, shell, jobs, git, and validation auto-execute after hard safety checks, with no approval interruptions. Push/tag/publish/release/deploy still require an explicit user task action. |
| `restricted` | Consequential runtime tools are denied by permission policy. There is no separate Connector command-approval queue. |

Hard safety boundaries (project roots, read-only sessions, path policy,
credential redaction, job cancel semantics) are never relaxed by
`trusted_agent`. v0.5 accepts only the canonical values above. Remove the retired
`ZXCZ_PERMISSION_MODE` variable entirely (not even an empty assignment); its
presence fails closed rather than silently selecting the trusted default.
`dev_auto_approve` and `require_approval` are no longer mode aliases.

### Operator checks

```bash
zxcz ops status --server-url "$SERVER_URL" --token-file "$USER_TOKEN_FILE" --strict
zxcz ops runners --server-url "$SERVER_URL" --token-file "$USER_TOKEN_FILE"
zxcz ops projects --server-url "$SERVER_URL" --token-file "$USER_TOKEN_FILE"
zxcz ops smoke-preflight --server-url "$SERVER_URL" \
  --token-file "$USER_TOKEN_FILE" --project agent:workstation:my-repo
```

`ops` commands are read-only and never print token or env values. `--strict`
makes a FAIL report exit with status 2. `WARN` means worth reviewing but not a
deploy blocker.

### Smoke checks

Recommended production smoke sequence:

1. `zxcz ops status ... --strict` passes.
2. `POST /api/runtime/status` returns `service=zxcz` and the expected
   public URL.
3. `list_runners` shows at least one online Runner.
4. `list_projects` shows `agent:<client_id>:<project_id>` ids.
5. Read-only project tools work on a known project.
6. Write/replace/validate tests are limited to disposable smoke projects.

### Runtime console

The Server serves the Runtime Console at `/runtime`. It projects ordinary runtime,
Project, Runner, Job, Workflow Session, collaboration, and recent activity state
through the same authorization path used by ToolRuntime. Project-scoped credentials
see only their ProjectGrant-visible Runner/Project set; knowing another Project or
Runner id does not widen visibility. The old Connector Project Review Console at
`/console` and its task/result/approval APIs are removed. Credentials are never
returned by the Runtime Console API.

### Runtime job API trust model

`observe_jobs`, `list_jobs`, and `read_job_tail` are intended for trusted
single-operator deployments. They are not a tenant boundary between mutually
untrusted users. Do not expose one runtime to multiple untrusted users without
adding job-owner isolation; use separate server/runtime instances instead.

## Troubleshooting

See [Troubleshooting](TROUBLESHOOTING.md) for the operational checklist and
common fixes, including existing systemd services, `HTTP reachable: no`,
missing client CLI on `PATH`, server-side pairing vs client-side enrollment,
and `client online: no`.
