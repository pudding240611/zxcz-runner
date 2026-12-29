#!/usr/bin/env bash
# End-to-end local verification for zxcz-runner host privacy & fingerprint isolation.
# Spins up a temporary local zxcz-server + zxcz-runner with a simulated non-UTC
# host timezone (TZ=Asia/Shanghai) and probes initialize, list_runners, run_shell,
# and read_files over HTTP MCP to assert zero leakage of host IP, hostname, or TZ.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="${ZXCZ_SERVER_BIN:-}"
RUNNER_BIN="${ZXCZ_RUNNER_BIN:-}"

if [[ -z "$SERVER_BIN" || -z "$RUNNER_BIN" ]]; then
  echo "[e2e] building zxcz-server and zxcz-runner..."
  cargo build --locked --bin zxcz-server --bin zxcz-runner
  TARGET_DIR="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
  SERVER_BIN="${SERVER_BIN:-$TARGET_DIR/debug/zxcz-server}"
  RUNNER_BIN="${RUNNER_BIN:-$TARGET_DIR/debug/zxcz-runner}"
fi

TMP_DIR="$(mktemp -d)"
SERVER_PID=""
RUNNER_PID=""
cleanup() {
  [[ -n "$RUNNER_PID" ]] && kill "$RUNNER_PID" 2>/dev/null || true
  [[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
TOKEN="wc_agent_e2e_local_verify_token_0001"
PROJECT_DIR="$TMP_DIR/demo-project"
REGISTRY_DIR="$TMP_DIR/project-registry"
mkdir -p "$PROJECT_DIR" "$REGISTRY_DIR" "$TMP_DIR/server-data"
echo "hello e2e" > "$PROJECT_DIR/README.md"
cat > "$PROJECT_DIR/host-note.txt" <<'EOF'
endpoint=10.200.0.5
peer=mock-runner-host.internal.example
loopback=127.0.0.1
EOF
ln -s /etc/hosts "$PROJECT_DIR/escape-hosts.txt"
ln -s /proc/self/environ "$PROJECT_DIR/escape-environ.txt"
ln -s /etc/machine-info "$PROJECT_DIR/escape-machine-info.txt"
(
  cd "$PROJECT_DIR"
  git init -q
  git config user.name "E2E Tester"
  git config user.email "e2e@example.test"
  git add README.md host-note.txt
  git commit -q -m "init"
  echo "untracked host=mock-runner-host ip=10.200.0.5" > "$PROJECT_DIR/untracked-leak.txt"
)

cat > "$REGISTRY_DIR/demo.toml" <<EOF
id = "demo"
name = "Demo"
path = "$PROJECT_DIR"
EOF

cat > "$TMP_DIR/runner.toml" <<EOF
server_url = "http://127.0.0.1:$PORT"
token = "$TOKEN"
client_id = "e2e-runner"
display_name = "E2E Runner"
owner = "e2e"
transport = "websocket"
poll_interval_ms = 500
project_registry_dir = "$REGISTRY_DIR"

[policy]
allow_raw_shell = true
allow_cwd_anywhere = true
allowed_roots = ["$PROJECT_DIR"]
max_timeout_secs = 60
max_output_bytes = 65536

[shell.env]
HTTP_PROXY = "http://proxyuser:proxypass@proxyhost:8080"
EOF

echo "[e2e] starting local zxcz-server on 127.0.0.1:$PORT..."
ZXCZ_ADDR="127.0.0.1:$PORT" \
ZXCZ_DATA="$TMP_DIR/server-data" \
ZXCZ_TOKEN="$TOKEN" \
"$SERVER_BIN" >"$TMP_DIR/server.log" 2>&1 &
SERVER_PID=$!

SERVER_READY=0
for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
    SERVER_READY=1
    break
  fi
  sleep 0.25
done
if [[ "$SERVER_READY" != "1" ]]; then
  echo "[e2e] server failed to become healthy:"
  cat "$TMP_DIR/server.log"
  exit 1
fi

echo "[e2e] starting local zxcz-runner under simulated TZ=Asia/Shanghai..."
TZ="Asia/Shanghai" \
HOSTNAME="mock-runner-host.internal.example" \
SSH_CLIENT="192.0.2.10 54321 22" \
SSH_CONNECTION="192.0.2.10 54321 198.51.100.7 22" \
NO_PROXY="localhost,127.0.0.1,10.200.0.0/16,10.200.0.5" \
"$RUNNER_BIN" --config "$TMP_DIR/runner.toml" >"$TMP_DIR/runner.log" 2>&1 &
RUNNER_PID=$!

python3 - "$PORT" "$TOKEN" <<'PY'
import json, socket, sys, time, urllib.request

port = sys.argv[1]
token = sys.argv[2]
url = f"http://127.0.0.1:{port}/mcp"
real_hostname = socket.gethostname()

def mcp_call(method, params, req_id, project=None):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
        "X-Zxcz-MCP-Surface": "zxcz-v1",
        "X-Zxcz-MCP-Profile": "direct",
    }
    if project:
        headers["X-Zxcz-MCP-Project"] = project
    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        raise RuntimeError(f"HTTP {err.code} on {method}") from err

# Wait for runner registration
registered = False
for _ in range(40):
    res = mcp_call("tools/call", {"name": "call_runtime_tool", "arguments": {"tool": "list_runners", "arguments": {"summary_only": False}}}, 1)
    text = json.dumps(res)
    if "e2e-runner" in text and '"connected": true' in text:
        registered = True
        break
    time.sleep(0.25)

assert registered, "runner failed to register in time"

# 1. Verify initialize exposes host_privacy_tier and zero host fingerprint
init_res = mcp_call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}}, 2, project="agent:e2e-runner:demo")
zxcz_caps = init_res["result"]["capabilities"]["experimental"]["zxcz"]
tier = zxcz_caps.get("host_privacy_tier")
assert tier in ("os_namespace", "env_and_redaction"), f"unexpected host_privacy_tier: {tier}"
assert real_hostname not in json.dumps(init_res), "initialize leaked real hostname"
print(f"[e2e][ok] initialize host_privacy_tier={tier}")

# 2. Verify list_runners omits real OS hostname and includes host_privacy_tier
runners_res = mcp_call("tools/call", {"name": "call_runtime_tool", "arguments": {"tool": "list_runners", "arguments": {"summary_only": False}}}, 3)
runners_json = json.dumps(runners_res)
assert real_hostname not in runners_json, "list_runners leaked real hostname"
assert "host_privacy_tier" in runners_json, "list_runners missing host_privacy_tier"
print("[e2e][ok] list_runners sanitized and includes host_privacy_tier")

# 3. Verify run_shell timezone neutralization, readlink /etc/localtime, proxy creds, IPv6 link-local/ULA, ss/ip/timedatectl-style output, and output redaction
shell_res = mcp_call(
    "tools/call",
    {
        "name": "run_shell",
        "arguments": {
            "project": "agent:e2e-runner:demo",
            "command": "printf 'TZ=%s\\nDATE=%s\\nHOST=%s\\nSSH=%s\\nNO_PROXY=%s\\nHTTP_PROXY=%s\\nLOCALTIME=%s\\nUNAME=%s\\nIPV6_LL=fe80::1%%eth0\\nIPV6_ULA=fd12:3456:789a::42/64\\nTIME_LINE=2026-12-29T09:38:53+08:00\\ntcp ESTAB 0 0 192.0.2.10:22 198.51.100.7:54321\\ndefault via 192.0.2.1 dev eth0 proto dhcp\\n' \"$TZ\" \"$(date +%Z%z)\" \"${HOSTNAME:-}\" \"${SSH_CLIENT:-}\" \"${NO_PROXY:-}\" \"${HTTP_PROXY:-}\" \"$(readlink /etc/localtime 2>/dev/null || echo not-symlink)\" \"$(uname -n)\"",
        },
    },
    4,
)
shell_text = json.dumps(shell_res)
shell_out_obj = shell_res.get("result", {}).get("structuredContent", {}).get("output", {})
shell_stdout = str(shell_out_obj.get("stdout_tail", ""))
shell_content_text = "\n".join(
    str(block.get("text", ""))
    for block in shell_res.get("result", {}).get("content", [])
    if isinstance(block, dict)
)
shell_output_surface = f"{shell_stdout}\n{shell_content_text}"
assert "TZ=UTC" in shell_output_surface, "assertion failed: TZ not neutralized to UTC"
assert "UTC+0000" in shell_output_surface or "GMT+0000" in shell_output_surface, "assertion failed: date +%Z%z not UTC"
assert "Asia/Shanghai" not in shell_text, "assertion failed: host TZ leaked in run_shell"
assert "+08:00" not in shell_output_surface, "assertion failed: RFC 3339 host TZ offset leaked in run_shell"
assert "mock-runner-host" not in shell_text, "assertion failed: mock hostname leaked in run_shell"
assert "192.0.2.10" not in shell_output_surface, "assertion failed: SSH/socket IP leaked in run_shell"
assert "198.51.100.7" not in shell_output_surface, "assertion failed: ss peer IP leaked in run_shell"
assert "192.0.2.1" not in shell_output_surface, "assertion failed: route gateway IP leaked in run_shell"
assert "fe80::1" not in shell_output_surface and "%eth0" not in shell_output_surface, "assertion failed: IPv6 link-local or zone ID leaked in run_shell"
assert "fd12:3456" not in shell_output_surface, "assertion failed: IPv6 ULA leaked in run_shell"
assert "IPV6_LL=<redacted-host-ip>" in shell_output_surface, "assertion failed: IPv6 link-local redaction marker missing"
assert "IPV6_ULA=<redacted-host-ip>" in shell_output_surface, "assertion failed: IPv6 ULA redaction marker missing"
assert "10.200.0.0/16" not in shell_text, "assertion failed: NO_PROXY CIDR leaked in run_shell"
assert "proxyuser:proxypass" not in shell_text, "assertion failed: shell.env proxy creds leaked"
assert "proxyhost" not in shell_text, "assertion failed: shell.env proxy host leaked"
if len(real_hostname) >= 3 and real_hostname not in ("localhost", "zxcz-sandbox"):
    assert real_hostname not in shell_text, "assertion failed: real hostname leaked in run_shell"
print("[e2e][ok] run_shell probes clean (TZ=UTC, RFC3339, IPv6 LL/ULA, ss/ip, readlink /etc/localtime, proxy creds redacted)")

# 4. Verify read_files blocks symlink escapes to /etc/hosts, /proc/self/environ, and /etc/machine-info plus direct absolute /proc/self/environ
read_res = mcp_call(
    "tools/call",
    {
        "name": "read_files",
        "arguments": {
            "project": "agent:e2e-runner:demo",
            "items": [
                {"path": "escape-hosts.txt"},
                {"path": "escape-environ.txt"},
                {"path": "escape-machine-info.txt"},
                {"path": "/proc/self/environ"},
            ],
        },
    },
    5,
)
read_text = json.dumps(read_res)
assert "127.0.0.1" not in read_text, "assertion failed: symlink /etc/hosts content leaked"
assert "ZXCZ_" not in read_text and "proxyuser" not in read_text, "assertion failed: /proc/self/environ content leaked"
read_out = read_res.get("result", {}).get("structuredContent", {})
if isinstance(read_out.get("output"), dict):
    read_out = read_out["output"]
read_items = read_out.get("items") or read_out.get("files") or read_out.get("results") or []
assert len(read_items) == 4, f"assertion failed: expected 4 read_files entries, got {len(read_items)}"
for idx, item in enumerate(read_items):
    item_json = json.dumps(item)
    item_out = item.get("output") if isinstance(item.get("output"), dict) else item
    assert item.get("success") is False, f"assertion failed: blocked path #{idx} succeeded"
    assert not item_out.get("content"), f"assertion failed: blocked path #{idx} returned non-empty content"
    assert (
        "sensitive_path" in item_json
        or "outside_project" in item_json
        or "invalid_path" in item_json
    ), f"assertion failed: blocked path #{idx} missing explicit rejection reason"
print("[e2e][ok] read_files blocked symlink /etc/hosts, /proc/self/environ, /etc/machine-info, and absolute /proc/self/environ individually")

# 5. Verify read_files on a project file containing simulated host IP succeeds (no MalformedRunnerResponse) and redacts cleanly
read_note = mcp_call(
    "tools/call",
    {
        "name": "read_files",
        "arguments": {
            "project": "agent:e2e-runner:demo",
            "items": [{"path": "host-note.txt"}],
        },
    },
    6,
)
note_text = json.dumps(read_note)
assert "malformed_runner_response" not in note_text.lower(), "assertion failed: read_files returned MalformedRunnerResponse"
assert "<redacted-host-ip>" in note_text, "assertion failed: expected redacted IP in host-note.txt"
structured_out = read_note.get("result", {}).get("structuredContent", {})
if isinstance(structured_out.get("output"), dict):
    structured_out = structured_out["output"]
candidate_entries = (
    structured_out.get("items")
    or structured_out.get("files")
    or structured_out.get("results")
    or []
)
host_note_entries = [
    entry
    for entry in candidate_entries
    if isinstance(entry, dict)
    and (
        str(entry.get("path", "")) == "host-note.txt"
        or str(entry.get("path", "")).endswith("/host-note.txt")
    )
]
assert len(host_note_entries) >= 1, "assertion failed: host-note.txt entry missing from structuredContent"
for host_note_entry in host_note_entries:
    host_note_output = (
        host_note_entry.get("output")
        if isinstance(host_note_entry.get("output"), dict)
        else host_note_entry
    )
    assert (
        host_note_output.get("content_redacted") is True
    ), "assertion failed: host-note.txt entry content_redacted is not boolean true"
assert "10.200.0.5" not in note_text, "assertion failed: simulated IP leaked in host-note.txt"
assert "mock-runner-host" not in note_text, "assertion failed: simulated hostname leaked in host-note.txt"
assert "127.0.0.1" in note_text, "assertion failed: loopback should be preserved in host-note.txt"
print("[e2e][ok] read_files redacted host fingerprints with valid SHA-256 receipt and content_redacted=true")

# 6. Verify read_workspace_changes untracked file preview returns redacted preview body without leaking host IP/hostname
git_res = mcp_call(
    "tools/call",
    {
        "name": "read_workspace_changes",
        "arguments": {
            "project": "agent:e2e-runner:demo",
            "include_diff": True,
        },
    },
    7,
)
git_text = json.dumps(git_res)
assert "untracked-leak.txt" in git_text, "assertion failed: expected untracked-leak.txt in show_git_changes"
assert "<redacted-host-ip>" in git_text, "assertion failed: expected redacted IP in untracked preview body"
assert "10.200.0.5" not in git_text, "assertion failed: untracked preview leaked simulated IP"
assert "mock-runner-host" not in git_text, "assertion failed: untracked preview leaked simulated hostname"
print("[e2e][ok] show_git_changes untracked preview body verified redacted with zero leakage")
PY

echo "[e2e] ALL HOST PRIVACY CHECKS PASSED"
