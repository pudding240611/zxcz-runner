#!/usr/bin/env bash
# Tier 1 macOS strong isolation launcher for zxcz-runner using `apple/container`.
#
# Runs the Linux `zxcz-runner` container image inside an Apple Virtualization
# Linux microVM with:
#   - read-only root filesystem (`--read-only`)
#   - ephemeral writable `/tmp` tmpfs
#   - virtiofs mounts restricted strictly to the explicitly authorized workspace
#     directory and read-only runner config file
#   - zero Swift/Virtualization dependencies inside the Rust codebase
#
# Prerequisites (macOS 15+ on Apple Silicon):
#   brew install --cask container   # or install from https://github.com/apple/container
#   container system start
#
# Usage:
#   ./deploy/macos/apple-container-runner.sh \
#     --workspace /path/to/authorized/workspace \
#     --config /path/to/zxcz-runner.toml \
#     [--image ghcr.io/pudding240611/zxcz-runner:latest] \
#     [--cpus 4] [--memory 4G] [--name zxcz-runner] [--dry-run]

set -euo pipefail

IMAGE="${ZXCZ_RUNNER_IMAGE:-ghcr.io/pudding240611/zxcz-runner:latest}"
WORKSPACE=""
CONFIG_PATH=""
CONTAINER_NAME="zxcz-runner"
CPUS="4"
MEMORY="4G"
DRY_RUN=0

usage() {
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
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

if [ -z "$WORKSPACE" ] || [ -z "$CONFIG_PATH" ]; then
  echo "error: --workspace and --config are required" >&2
  usage 2
fi

if [ ! -d "$WORKSPACE" ]; then
  echo "error: workspace directory does not exist: $WORKSPACE" >&2
  exit 1
fi
if [ ! -f "$CONFIG_PATH" ]; then
  echo "error: runner config file does not exist: $CONFIG_PATH" >&2
  exit 1
fi

WORKSPACE_REAL=$(cd -- "$WORKSPACE" && pwd -P)
CONFIG_DIR_REAL=$(cd -- "$(dirname -- "$CONFIG_PATH")" && pwd -P)
CONFIG_BASE=$(basename -- "$CONFIG_PATH")

# Apple `container --mount` splits fields on commas and accepts only directory
# sources for virtiofs mounts. Fail closed if any mount component contains a
# comma or newline so mount options can never be injected or re-targeted.
for field_val in "$WORKSPACE_REAL" "$CONFIG_DIR_REAL" "$CONFIG_BASE" "$CONTAINER_NAME"; do
  case "$field_val" in
    *,*|*$'\n'*|*$'\r'*)
      echo "error: mount path or container name must not contain commas or newlines: $field_val" >&2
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

CMD=(
  container run
  --rm
  --name "$CONTAINER_NAME"
  --cpus "$CPUS"
  --memory "$MEMORY"
  --read-only
  --tmpfs /tmp:rw,noexec,nosuid,size=512m
  --mount "type=virtiofs,source=${WORKSPACE_REAL},target=/workspace"
  --mount "type=virtiofs,source=${CONFIG_DIR_REAL},target=/etc/zxcz-runner,readonly"
  "$IMAGE"
  zxcz-runner --config "/etc/zxcz-runner/${CONFIG_BASE}"
)

if [ "$DRY_RUN" -eq 1 ]; then
  printf '%q ' "${CMD[@]}"
  printf '\n'
  exit 0
fi

exec "${CMD[@]}"
