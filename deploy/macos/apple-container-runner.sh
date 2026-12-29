#!/usr/bin/env bash
# Tier 1 macOS strong isolation launcher for zxcz-runner using `apple/container`.
#
# Runs a Linux `zxcz-runner` container image inside an Apple Virtualization
# Linux microVM with:
#   - read-only root filesystem (`--read-only`)
#   - ephemeral writable `/tmp` tmpfs
#   - virtiofs mount for ONLY the explicitly authorized workspace directory
#   - private `0700` staging directory containing ONLY the single runner config
#     file mounted read-only (never exposing sibling host config files)
#   - zero Swift/Virtualization dependencies inside the Rust codebase
#
# Prerequisites (macOS 15+ on Apple Silicon):
#   brew install --cask container   # or install from https://github.com/apple/container
#   container system start
#
# Building a local Linux arm64 `zxcz-runner` image (see deploy/macos/README.md):
#   cargo build --release --target aarch64-unknown-linux-gnu -p zxcz-runner
#   BUILD_CTX=$(mktemp -d)
#   cp target/aarch64-unknown-linux-gnu/release/zxcz-runner "$BUILD_CTX/zxcz-runner"
#   cat >"$BUILD_CTX/Dockerfile" <<'EOF'
#   FROM debian:bookworm-slim
#   RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
#   COPY zxcz-runner /usr/local/bin/zxcz-runner
#   ENTRYPOINT ["/usr/local/bin/zxcz-runner"]
#   EOF
#   container build -t zxcz-runner:local -f "$BUILD_CTX/Dockerfile" "$BUILD_CTX"
#   rm -rf "$BUILD_CTX"
#
# Usage:
#   ./deploy/macos/apple-container-runner.sh \
#     --image zxcz-runner:local \
#     --workspace /path/to/authorized/workspace \
#     --config /path/to/zxcz-runner.toml \
#     [--cpus 4] [--memory 4G] [--name zxcz-runner] [--dry-run]

set -euo pipefail

IMAGE="${ZXCZ_RUNNER_IMAGE:-}"
WORKSPACE=""
CONFIG_PATH=""
CONTAINER_NAME="zxcz-runner"
CPUS="4"
MEMORY="4G"
DRY_RUN=0

usage() {
  sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

validate_no_unsafe_mount_chars() {
  local label="$1"
  local value="$2"
  case "$value" in
    *,*|*$'\n'*|*$'\r'*)
      echo "error: ${label} must not contain commas or newlines" >&2
      exit 1
      ;;
  esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --workspace)
      WORKSPACE="${2:-}"
      shift 2
      ;;
    --config)
      CONFIG_PATH="${2:-}"
      shift 2
      ;;
    --image)
      IMAGE="${2:-}"
      shift 2
      ;;
    --name)
      CONTAINER_NAME="${2:-}"
      shift 2
      ;;
    --cpus)
      CPUS="${2:-}"
      shift 2
      ;;
    --memory)
      MEMORY="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage 2
      ;;
  esac
done

if [ -z "$IMAGE" ]; then
  echo "error: --image (or ZXCZ_RUNNER_IMAGE) is required; see --help or deploy/macos/README.md for local build instructions" >&2
  usage 2
fi

if [ -z "$WORKSPACE" ] || [ -z "$CONFIG_PATH" ]; then
  echo "error: --workspace and --config are required" >&2
  usage 2
fi

# Validate raw user arguments BEFORE command substitution so trailing newlines
# cannot be silently stripped prior to validation.
validate_no_unsafe_mount_chars "--workspace" "$WORKSPACE"
validate_no_unsafe_mount_chars "--config" "$CONFIG_PATH"
validate_no_unsafe_mount_chars "--name" "$CONTAINER_NAME"
validate_no_unsafe_mount_chars "--image" "$IMAGE"

if [ ! -d "$WORKSPACE" ]; then
  echo "error: workspace directory does not exist: $WORKSPACE" >&2
  exit 1
fi
if [ ! -f "$CONFIG_PATH" ]; then
  echo "error: runner config file does not exist: $CONFIG_PATH" >&2
  exit 1
fi

# Use lossless sentinel capture (`printf x` inside `$(...)`) so command
# substitution never strips trailing newline characters from symlink targets.
WORKSPACE_REAL=$(cd -P -- "$WORKSPACE" && pwd -P && printf x)
WORKSPACE_REAL="${WORKSPACE_REAL%x}"
WORKSPACE_REAL="${WORKSPACE_REAL%$'\n'}"

if [ "$WORKSPACE_REAL" = "/" ]; then
  echo "error: refusing to mount filesystem root '/' as workspace" >&2
  exit 1
fi

CONFIG_DIR_RAW=$(dirname -- "$CONFIG_PATH" && printf x)
CONFIG_DIR_RAW="${CONFIG_DIR_RAW%x}"
CONFIG_DIR_RAW="${CONFIG_DIR_RAW%$'\n'}"
validate_no_unsafe_mount_chars "config parent dir" "$CONFIG_DIR_RAW"

CONFIG_DIR_REAL=$(cd -P -- "$CONFIG_DIR_RAW" && pwd -P && printf x)
CONFIG_DIR_REAL="${CONFIG_DIR_REAL%x}"
CONFIG_DIR_REAL="${CONFIG_DIR_REAL%$'\n'}"
validate_no_unsafe_mount_chars "resolved config parent dir" "$CONFIG_DIR_REAL"

CONFIG_BASE=$(basename -- "$CONFIG_PATH" && printf x)
CONFIG_BASE="${CONFIG_BASE%x}"
CONFIG_BASE="${CONFIG_BASE%$'\n'}"
validate_no_unsafe_mount_chars "config basename" "$CONFIG_BASE"

CONFIG_REAL="${CONFIG_DIR_REAL}/${CONFIG_BASE}"

# Resolve any symlink chain on the config file itself (portable across macOS
# BSD and Linux GNU without requiring `readlink -f`), validating EVERY hop
# losslessly so a symlink target or parent directory with trailing newlines or
# commas is immediately rejected.
CONFIG_LINK="$CONFIG_REAL"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
  if [ ! -L "$CONFIG_LINK" ]; then
    break
  fi
  # Use `readlink -n` (supported on both macOS BSD and Linux GNU) so readlink
  # never appends a trailing newline; stripping only the sentinel `x` preserves
  # any real trailing newline in the symlink target 100% losslessly.
  LINK_RAW_X=$(readlink -n -- "$CONFIG_LINK" && printf 'x')
  LINK_TARGET="${LINK_RAW_X%x}"
  validate_no_unsafe_mount_chars "config symlink target" "$LINK_TARGET"
  case "$LINK_TARGET" in
    /*) CONFIG_LINK="$LINK_TARGET" ;;
    *)
      LINK_PARENT=$(dirname -- "$CONFIG_LINK" && printf x)
      LINK_PARENT="${LINK_PARENT%x}"
      LINK_PARENT="${LINK_PARENT%$'\n'}"
      validate_no_unsafe_mount_chars "config symlink parent" "$LINK_PARENT"
      CONFIG_LINK="${LINK_PARENT}/${LINK_TARGET}"
      ;;
  esac
done
if [ -L "$CONFIG_LINK" ]; then
  echo "error: runner config symlink depth exceeded" >&2
  exit 1
fi
CONFIG_FINAL_PARENT=$(dirname -- "$CONFIG_LINK" && printf x)
CONFIG_FINAL_PARENT="${CONFIG_FINAL_PARENT%x}"
CONFIG_FINAL_PARENT="${CONFIG_FINAL_PARENT%$'\n'}"
validate_no_unsafe_mount_chars "resolved config parent" "$CONFIG_FINAL_PARENT"

CONFIG_FINAL_DIR=$(cd -P -- "$CONFIG_FINAL_PARENT" && pwd -P && printf x)
CONFIG_FINAL_DIR="${CONFIG_FINAL_DIR%x}"
CONFIG_FINAL_DIR="${CONFIG_FINAL_DIR%$'\n'}"
validate_no_unsafe_mount_chars "resolved config dir" "$CONFIG_FINAL_DIR"

CONFIG_FINAL_BASE=$(basename -- "$CONFIG_LINK" && printf x)
CONFIG_FINAL_BASE="${CONFIG_FINAL_BASE%x}"
CONFIG_FINAL_BASE="${CONFIG_FINAL_BASE%$'\n'}"
validate_no_unsafe_mount_chars "resolved config basename" "$CONFIG_FINAL_BASE"

CONFIG_FINAL_REAL="${CONFIG_FINAL_DIR}/${CONFIG_FINAL_BASE}"

# Re-validate canonicalized paths after symlink resolution.
validate_no_unsafe_mount_chars "resolved workspace" "$WORKSPACE_REAL"
validate_no_unsafe_mount_chars "resolved config" "$CONFIG_REAL"
validate_no_unsafe_mount_chars "resolved config target" "$CONFIG_FINAL_REAL"

for cfg_check in "$CONFIG_REAL" "$CONFIG_FINAL_REAL"; do
  case "$cfg_check" in
    "$WORKSPACE_REAL"|"$WORKSPACE_REAL"/*)
      echo "error: runner config file lies inside authorized workspace; refusing to expose runner credentials" >&2
      exit 1
      ;;
  esac
done

if [ "$DRY_RUN" -eq 0 ]; then
  if ! command -v container >/dev/null 2>&1; then
    echo "error: 'container' CLI (apple/container) not found in PATH" >&2
    exit 1
  fi
fi

# Stage ONLY the single target config file inside a private 0700 directory
# rooted strictly under system `/tmp` (never honoring an untrusted `TMPDIR`
# that might point inside the authorized workspace), and verify no overlap
# with the workspace before copying runner credentials.
STAGE_CONFIG_DIR=$(mktemp -d /tmp/zxcz-runner-cfg.XXXXXX)
chmod 0700 "$STAGE_CONFIG_DIR"
cleanup_stage() {
  rm -rf -- "$STAGE_CONFIG_DIR"
}
trap cleanup_stage EXIT HUP INT TERM

STAGE_CONFIG_DIR_REAL=$(cd -P -- "$STAGE_CONFIG_DIR" && pwd -P && printf x)
STAGE_CONFIG_DIR_REAL="${STAGE_CONFIG_DIR_REAL%x}"
STAGE_CONFIG_DIR_REAL="${STAGE_CONFIG_DIR_REAL%$'\n'}"
validate_no_unsafe_mount_chars "staged config dir" "$STAGE_CONFIG_DIR_REAL"

case "$STAGE_CONFIG_DIR_REAL" in
  "$WORKSPACE_REAL"|"$WORKSPACE_REAL"/*)
    echo "error: staged config directory overlaps authorized workspace; refusing to expose runner config" >&2
    exit 1
    ;;
esac

cp -- "$CONFIG_FINAL_REAL" "${STAGE_CONFIG_DIR_REAL}/runner.toml"
chmod 0600 "${STAGE_CONFIG_DIR_REAL}/runner.toml"

CMD=(
  container run
  --rm
  --name "$CONTAINER_NAME"
  --cpus "$CPUS"
  --memory "$MEMORY"
  --read-only
  --tmpfs /tmp:rw,noexec,nosuid,size=512m
  -e ZXCZ_RUNNER_REQUIRE_OS_ISOLATION=1
  --mount "type=virtiofs,source=${WORKSPACE_REAL},target=/workspace"
  --mount "type=virtiofs,source=${STAGE_CONFIG_DIR_REAL},target=/run/zxcz-runner/config,readonly"
  "$IMAGE"
  --config /run/zxcz-runner/config/runner.toml
)

if [ "$DRY_RUN" -eq 1 ]; then
  printf '%q ' "${CMD[@]}"
  printf '\n'
  exit 0
fi

"${CMD[@]}"
