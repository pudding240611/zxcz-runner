# macOS Two-Tier Isolation for `zxcz-runner`

`zxcz-runner` supports two isolation tiers on macOS without embedding Swift or
Apple Virtualization framework bindings in Rust:

## Tier 1 (Default Strong Isolation): `apple/container` Linux MicroVM

For all general Linux/web/backend/cross-platform workloads on Apple Silicon
(macOS 15+), run the Linux `zxcz-runner` binary inside an isolated Linux microVM
using [`apple/container`](https://github.com/apple/container):

```bash
chmod +x deploy/macos/apple-container-runner.sh
./deploy/macos/apple-container-runner.sh \
  --workspace /Users/you/authorized-workspace \
  --config /Users/you/.config/zxcz-runner/runner.toml
```

Properties:
- `--read-only` root filesystem with bounded `/tmp` tmpfs
- virtiofs directory mounts strictly limited to the authorized workspace
  (`/workspace`) and read-only runner config directory (`/etc/zxcz-runner`)
- Runs the Linux `zxcz-runner` inside a dedicated microVM where Linux kernel
  isolation primitives (namespaces, Landlock, seccomp-bpf) are available
- Host `~/.ssh`, `~/.aws`, Keychain, and sibling directories are never mounted

## Tier 2 (Native Darwin / Xcode Workloads): Seatbelt (`sandbox-exec`)

When native macOS/Xcode toolchains are required, `crates/zxcz-process` provides
the `MacOsSeatbeltConfig` / `build_sandbox_exec_command` primitive
(`crates/zxcz-process/src/macos_sandbox.rs`) to wrap spawned children via
`/usr/bin/sandbox-exec` with:
- Parameterized `-D` SBPL bindings (no raw path interpolation into SBPL source)
- Ancestor directory `file-read-metadata` traversal grants (`collect_parent_dirs`)
- Writes restricted strictly to authorized writable roots (project root + temp dirs)
- Explicit `file-read*` denies for `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`,
  `~/.config/gcloud`, and `~/.docker` (covering both logical and resolved paths)
