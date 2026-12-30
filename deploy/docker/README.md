# Runner container seccomp

Use this profile for a dedicated Linux Runner container on x86-64 or ARM64
with a Runner build that installs Stage 2. Run the Runner as a non-root user.
Resolve the profile path relative to the Compose project directory. The example
assumes the Compose file is in this directory.

```yaml
security_opt: ["no-new-privileges:true", "seccomp=./seccomp-zxcz-runner.json"]
cap_drop: [ALL]
```

Stage 1 accepts exactly `unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNS)`
for Runner setup and allows the mount and hostname operations used during
setup. Stage 2 is installed after setup and before the Runner executes a
command. It also applies when namespace isolation is unavailable or disabled.
In both filters `clone3` returns `ENOSYS` so libc can use filtered `clone`.

The host kernel, AppArmor policy and container runtime must permit unprivileged
user namespaces and the associated mounts. Docker's default AppArmor profile
denies `mount` independently of seccomp. On those hosts, namespace setup needs
a dedicated AppArmor profile that permits its mounts. Check Runner startup
diagnostics for the effective isolation tier. Workloads that create their own
namespaces or mount filesystems will receive a permission error from Stage 2.

## Profile provenance

[seccomp-zxcz-runner.json](seccomp-zxcz-runner.json) adapts the [Moby default
profile at commit 8c7b0d2](https://github.com/moby/profiles/blob/8c7b0d245fcc96dcb12ded02e1c2a976933cda90/seccomp/default.json)
under the [Apache License 2.0](../../LICENSE). This adaptation limits the
architecture map to the native x86-64 and ARM64 ABIs, removes capability-gated
and tracing allowances, and adds the four namespace setup calls above.
The in-process filter uses the namespace restrictions described by
[Anthropic Sandbox Runtime](https://github.com/anthropics/sandbox-runtime/blob/47408b1994099a3c42dbb849e95d225dbfabaf2b/vendor/seccomp-src/seccomp-unix-block.c).
