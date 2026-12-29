# macOS Two-Tier Isolation for `zxcz-runner`

`zxcz-runner` supports two isolation tiers on macOS without embedding Swift or
Apple Virtualization framework bindings in Rust:

## Tier 1 (Default Strong Isolation): `apple/container` Linux MicroVM

For all general Linux/web/backend/cross-platform workloads on Apple Silicon
(macOS 15+), run a Linux `zxcz-runner` container image inside an isolated Linux
microVM using [`apple/container`](https://github.com/apple/container).

### 1. Build a local Linux arm64 `zxcz-runner` image

Because there is no public anonymous GHCR image for `zxcz-runner`, build a
minimal local image whose entrypoint is `/usr/local/bin/zxcz-runner`:

```bash
# Cross-compile or build inside a Linux arm64 container:
cargo build --release --target aarch64-unknown-linux-gnu -p zxcz-runner

container build -t zxcz-runner:local -f - . <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY target/aarch64-unknown-linux-gnu/release/zxcz-runner /usr/local/bin/zxcz-runner
ENTRYPOINT ["/usr/local/bin/zxcz-runner"]
EOF
```

### 2. Launch with `deploy/macos/apple-container-runner.sh`

```bash
chmod +x deploy/macos/apple-container-runner.sh
./deploy/macos/apple-container-runner.sh \
  --image zxcz-runner:local \
  --workspace /Users/you/authorized-workspace \
  --config /Users/you/.config/zxcz-runner/runner.toml
```

Properties:
- `--read-only` root filesystem with bounded `/tmp` tmpfs
- virtiofs mounts strictly limited to the authorized workspace (`/workspace`)
  and a private `0700` temporary staging directory holding ONLY the single
  target `runner.toml` (sibling host config files are never mounted)
- Rejects commas and newlines in both raw arguments and resolved paths before
  constructing `--mount` arguments
- Runs the Linux `zxcz-runner` inside a dedicated microVM where Linux kernel
  isolation primitives (namespaces, Landlock, seccomp-bpf) are available
- Host `~/.ssh`, `~/.aws`, Keychain, and sibling directories are never mounted

## Tier 2 (Native Darwin / Xcode Workloads): Seatbelt (`sandbox-exec`)

When native macOS/Xcode toolchains are required, `crates/zxcz-process` provides
`MacOsSeatbeltConfig`, `build_sandbox_exec_command`, and
`ManagedChild::spawn_with_macos_seatbelt` (`crates/zxcz-process/src/macos_sandbox.rs`,
`crates/zxcz-process/src/unix.rs`) to wrap spawned children via `/usr/bin/sandbox-exec` with:
- Parameterized `-D` SBPL bindings (no raw path interpolation into SBPL source)
- Ancestor directory `file-read-metadata` traversal grants (`collect_parent_dirs`)
- Writes restricted strictly to authorized writable roots (project root +
  confined temp dirs under `/tmp`, `/private/tmp`, `/var/folders`,
  `/private/var/folders`, or the project root itself — broad `TMPDIR` values
  such as `/` or `$HOME` are rejected)
- Explicit `file-read*` denies for `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`,
  `~/.config/gcloud`, and `~/.docker` (covering both logical and resolved paths)
