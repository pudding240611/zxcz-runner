//! Runner-local host privacy: child environment neutralization, startup-only
//! host fingerprint collection, and deterministic output redaction.
//!
//! All collected host fingerprints remain strictly in-memory inside the Runner
//! process and are never serialized or reported to the Server or control plane.

use crate::zxcz_runner::config::ShellConfig;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use zxcz_core::runner_protocol::{
    HostPrivacyTier, RunnerHostContext, RunnerJobUpdateRequest, RunnerResultPayload,
    JOB_SNAPSHOT_STREAM_MAX_BYTES,
};
use zxcz_process::{
    probe_linux_namespace_isolation, LinuxNamespaceConfig, LinuxNamespaceUnavailableReason,
    SpawnOptions,
};
use zxcz_runner_config::{HostPrivacyConfig, HostPrivacyOsIsolation, DEFAULT_MAX_OUTPUT_BYTES};

pub(crate) const REDACTED_HOST_IP: &str = "<redacted-host-ip>";
pub(crate) const REDACTED_HOST: &str = "<redacted-host>";
pub(crate) const REDACTED_HOST_TZ: &str = "<redacted-host-tz>";
pub(crate) const REDACTED_HOST_CREDENTIAL: &str = "[REDACTED_CREDENTIAL]";

#[derive(Default)]
struct JobStreamPrivacyState {
    live_retained_jobs: BTreeSet<String>,
    published_next_lines: HashMap<(String, bool), usize>,
}

static JOB_STREAM_PRIVACY_STATE: OnceLock<RwLock<JobStreamPrivacyState>> = OnceLock::new();

fn job_stream_privacy_state() -> &'static RwLock<JobStreamPrivacyState> {
    JOB_STREAM_PRIVACY_STATE.get_or_init(|| RwLock::new(JobStreamPrivacyState::default()))
}

/// Register a job as live/retained in `JobManager` so its published stream
/// cursors are tracked for the exact lifetime of the job record.
pub(crate) fn register_live_retained_job(job_id: &str) {
    if let Ok(mut guard) = job_stream_privacy_state().write() {
        guard.live_retained_jobs.insert(job_id.to_string());
    }
}

/// Atomically remove a job from the live whitelist and drop its published
/// cursor state when `JobManager` prunes or drops the job, preventing late
/// in-flight HTTP responses from recreating stale cursor entries.
pub(crate) fn forget_job_privacy_state(job_id: &str) {
    if let Ok(mut guard) = job_stream_privacy_state().write() {
        guard.live_retained_jobs.remove(job_id);
        guard
            .published_next_lines
            .remove(&(job_id.to_string(), false));
        guard
            .published_next_lines
            .remove(&(job_id.to_string(), true));
    }
}

/// Commit the `next_line` cursors of a job update after it has actually been
/// accepted by the transport (HTTP 200 success or WS/QUIC channel enqueue).
pub(crate) fn commit_published_job_update(update: &RunnerJobUpdateRequest) {
    if let Some(snapshot) = update.log_snapshot.as_ref() {
        record_published_next_line(&update.job_id, false, snapshot.stdout.next_line);
        record_published_next_line(&update.job_id, true, snapshot.stderr.next_line);
    }
}

/// Commit the `next_line` cursors of a registration `ShellJobInventory` after
/// the server acknowledges registration.
pub(crate) fn commit_published_job_inventory(
    inventory: &zxcz_core::runner_protocol::ShellJobInventory,
) {
    for job in &inventory.jobs {
        record_published_next_line(&job.job_id, false, job.stdout.next_line);
        record_published_next_line(&job.job_id, true, job.stderr.next_line);
    }
}

fn record_published_next_line(job_id: &str, is_stderr: bool, next_line: usize) {
    if let Ok(mut guard) = job_stream_privacy_state().write() {
        if !guard.live_retained_jobs.contains(job_id) {
            return;
        }
        let key = (job_id.to_string(), is_stderr);
        let entry = guard.published_next_lines.entry(key).or_insert(0);
        if next_line > *entry {
            *entry = next_line;
        }
    }
}

fn get_published_next_line(job_id: &str, is_stderr: bool) -> usize {
    job_stream_privacy_state()
        .read()
        .map(|g| {
            g.published_next_lines
                .get(&(job_id.to_string(), is_stderr))
                .copied()
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Exact host-identifying environment variable names stripped from child
/// processes when `host_privacy.strip_host_env = true`.
///
/// Proxy variables (`NO_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) and
/// `SSH_AUTH_SOCK` are intentionally preserved in the child environment so
/// build toolchains retain network/private-dependency connectivity; any
/// internal IPs/CIDRs/domains/credentials in proxy variables are collected and
/// redacted from all model-visible outputs instead.
const HOST_IDENTITY_ENV_KEYS: &[&str] = &[
    "HOSTNAME",
    "HOST",
    "HOSTTYPE",
    "MACHTYPE",
    "USER",
    "LOGNAME",
    "LNAME",
    "USERNAME",
    "MAIL",
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "SESSION_MANAGER",
    "DBUS_SESSION_BUS_ADDRESS",
    "KONSOLE_DBUS_SESSION",
    "TMUX",
    "STY",
];

/// Environment variable prefixes stripped when `host_privacy.strip_host_env = true`.
const HOST_IDENTITY_ENV_PREFIXES: &[&str] = &[
    "XDG_SESSION_",
    "XDG_SEAT",
    "XDG_VTNR",
    "XDG_CURRENT_DESKTOP",
    "XDG_DESKTOP_",
    "SSH_AGENT_",
];

const PROXY_ENV_KEYS: &[&str] = &[
    "NO_PROXY",
    "no_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

const IGNORED_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost4.localdomain4",
    "localhost6",
    "localhost6.localdomain6",
    "ip6-localhost",
    "ip6-loopback",
    "zxcz-sandbox",
];

const NEUTRAL_TIMEZONES: &[&str] = &[
    "utc",
    "gmt",
    "etc/utc",
    "etc/gmt",
    "z",
    "utc0",
    "gmt0",
    "universal",
    "posix/utc",
];

/// JSON object keys whose values are protocol metadata or project-relative
/// paths / entry names that must never be mutated by generic output redaction.
const PROTECTED_JSON_VALUE_KEYS: &[&str] = &[
    "format",
    "status",
    "kind",
    "id",
    "project_id",
    "job_id",
    "request_id",
    "client_id",
    "runner_instance_id",
    "sha256",
    "path",
    "relative_path",
    "file",
    "name",
    "dir",
    "directory",
    "cursor",
    "next_cursor",
    "sub_repo",
    "content_base64",
    "deleted_paths",
    "execution_state",
    "error_kind",
    "error_code",
];

/// True when `key` is a host-identifying environment variable that should be
/// stripped from child processes under `host_privacy.strip_host_env`.
pub(crate) fn is_host_identity_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    HOST_IDENTITY_ENV_KEYS.contains(&upper.as_str())
        || HOST_IDENTITY_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Apply `[host_privacy]` environment neutralization to a `std::process::Command`.
pub(crate) fn apply_host_privacy_env_to_command(cmd: &mut Command, privacy: &HostPrivacyConfig) {
    if privacy.strip_host_env {
        for key in HOST_IDENTITY_ENV_KEYS {
            cmd.env_remove(key);
        }
        for (key, _) in std::env::vars_os() {
            if let Ok(key_str) = key.into_string() {
                if is_host_identity_env_key(&key_str) {
                    cmd.env_remove(&key_str);
                }
            }
        }
    }
    if privacy.neutralize_timezone {
        cmd.env_remove("LC_TIME");
        cmd.env("TZ", "UTC");
        cmd.env("LC_ALL", "C.UTF-8");
        cmd.env("LANG", "C.UTF-8");
    }
}

/// Apply `[host_privacy]` environment neutralization to an explicit env snapshot map.
pub(crate) fn apply_host_privacy_env_to_map(
    env: &mut HashMap<String, String>,
    privacy: &HostPrivacyConfig,
) {
    if privacy.strip_host_env {
        env.retain(|key, _| !is_host_identity_env_key(key));
    }
    if privacy.neutralize_timezone {
        env.remove("LC_TIME");
        env.insert("TZ".to_string(), "UTC".to_string());
        env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
        env.insert("LANG".to_string(), "C.UTF-8".to_string());
    }
}

/// In-memory host fingerprints collected once at Runner startup.
#[derive(Debug, Clone, Default)]
pub(crate) struct HostFingerprints {
    pub(crate) proxy_credentials: Vec<String>,
    pub(crate) hostnames: Vec<String>,
    pub(crate) host_usernames: Vec<String>,
    pub(crate) cidrs: Vec<String>,
    pub(crate) ipv4s: Vec<String>,
    pub(crate) ipv6s: Vec<String>,
    pub(crate) ipv6_addrs: Vec<Ipv6Addr>,
    pub(crate) tz_names: Vec<String>,
    pub(crate) tz_combos: Vec<String>,
    pub(crate) tz_abbr: Option<String>,
    pub(crate) tz_offset_compact: Option<String>,
    pub(crate) tz_offset_colon: Option<String>,
}

/// Extra proxy fingerprints extracted from `[shell.env]` and `[shell.profiles.*.env]`.
#[derive(Debug, Clone, Default)]
struct ExtraProxyFingerprints {
    proxy_credentials: Vec<String>,
    hostnames: Vec<String>,
    cidrs: Vec<String>,
    ipv4s: Vec<String>,
    ipv6s: Vec<String>,
    ipv6_addrs: Vec<Ipv6Addr>,
}

/// Deterministic in-memory redactor built from startup host fingerprints.
#[derive(Debug, Clone)]
pub(crate) struct HostFingerprintRedactor {
    fingerprints: HostFingerprints,
}

static GLOBAL_HOST_REDACTOR: OnceLock<HostFingerprintRedactor> = OnceLock::new();
static ACTIVE_LINUX_NAMESPACE: OnceLock<Option<Arc<LinuxNamespaceConfig>>> = OnceLock::new();
#[cfg(target_os = "linux")]
static ACTIVE_SANDBOX_DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
static RUNTIME_REDACT_ENABLED: AtomicBool = AtomicBool::new(true);
static ACTIVE_HOST_PRIVACY: OnceLock<RwLock<HostPrivacyConfig>> = OnceLock::new();
static EXTRA_PROXY_FINGERPRINTS: OnceLock<RwLock<ExtraProxyFingerprints>> = OnceLock::new();

fn active_host_privacy_lock() -> &'static RwLock<HostPrivacyConfig> {
    ACTIVE_HOST_PRIVACY.get_or_init(|| RwLock::new(HostPrivacyConfig::default()))
}

fn extra_proxy_lock() -> &'static RwLock<ExtraProxyFingerprints> {
    EXTRA_PROXY_FINGERPRINTS.get_or_init(|| RwLock::new(ExtraProxyFingerprints::default()))
}

/// Update the active process-wide `[host_privacy]` snapshot and merge any proxy
/// endpoints/credentials configured in `[shell.env]` and `[shell.profiles.*.env]`.
pub(crate) fn sync_active_host_privacy(privacy: &HostPrivacyConfig, shell: &ShellConfig) {
    RUNTIME_REDACT_ENABLED.store(privacy.redact_host_fingerprints, Ordering::Release);
    if let Ok(mut guard) = active_host_privacy_lock().write() {
        *guard = privacy.clone();
    }
    register_config_proxy_fingerprints(shell);
}

pub(crate) fn active_host_privacy_config() -> HostPrivacyConfig {
    active_host_privacy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub(crate) fn runtime_redaction_enabled() -> bool {
    RUNTIME_REDACT_ENABLED.load(Ordering::Acquire)
}

/// Compute the capture overlap window beyond `policy.max_output_bytes` needed
/// to guarantee that even the longest collected host fingerprint or proxy
/// credential straddling the raw pipe truncation boundary is matched in full
/// before final presentation trimming.
pub(crate) fn redaction_capture_overlap_bytes() -> usize {
    let mut max_fp_len = 0usize;
    let fp = &global_host_redactor().fingerprints;
    for list in [
        &fp.proxy_credentials,
        &fp.hostnames,
        &fp.cidrs,
        &fp.ipv4s,
        &fp.ipv6s,
        &fp.tz_names,
        &fp.tz_combos,
    ] {
        for item in list {
            max_fp_len = max_fp_len.max(item.len());
        }
    }
    if let Ok(extra) = extra_proxy_lock().read() {
        for list in [
            &extra.proxy_credentials,
            &extra.hostnames,
            &extra.cidrs,
            &extra.ipv4s,
            &extra.ipv6s,
        ] {
            for item in list {
                max_fp_len = max_fp_len.max(item.len());
            }
        }
    }
    512usize.max(max_fp_len.saturating_add(16))
}

/// Collect proxy URL credentials, internal IPs/CIDRs, and proxy hostnames from
/// `[shell.env]` and `[shell.profiles.*.env]` into the in-memory redactor.
///
/// Additive across hot reloads: previously collected proxy fingerprints remain
/// retained for the lifetime of the Runner process so in-flight child processes
/// and retained job logs from earlier config generations never lose redaction.
pub(crate) fn register_config_proxy_fingerprints(shell: &ShellConfig) {
    let mut proxy_credentials = BTreeSet::new();
    let mut hostnames = BTreeSet::new();
    let mut cidrs = BTreeSet::new();
    let mut ipv4s = BTreeSet::new();
    let mut ipv6s = BTreeSet::new();

    if let Ok(existing) = extra_proxy_lock().read() {
        proxy_credentials.extend(existing.proxy_credentials.iter().cloned());
        hostnames.extend(existing.hostnames.iter().cloned());
        cidrs.extend(existing.cidrs.iter().cloned());
        ipv4s.extend(existing.ipv4s.iter().cloned());
        ipv6s.extend(existing.ipv6s.iter().cloned());
    }

    for (key, val) in &shell.env {
        if PROXY_ENV_KEYS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(key.as_str()))
        {
            extract_proxy_fingerprints(
                val,
                &mut proxy_credentials,
                &mut hostnames,
                &mut cidrs,
                &mut ipv4s,
                &mut ipv6s,
            );
        }
    }
    for profile in shell.profiles.values() {
        for (key, val) in &profile.env {
            if PROXY_ENV_KEYS
                .iter()
                .any(|p| p.eq_ignore_ascii_case(key.as_str()))
            {
                extract_proxy_fingerprints(
                    val,
                    &mut proxy_credentials,
                    &mut hostnames,
                    &mut cidrs,
                    &mut ipv4s,
                    &mut ipv6s,
                );
            }
        }
    }

    let sort_desc = |set: BTreeSet<String>| {
        let mut list: Vec<String> = set.into_iter().collect();
        list.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        list
    };
    let ipv6_addrs = ipv6s
        .iter()
        .filter_map(|s| s.parse::<Ipv6Addr>().ok())
        .collect();
    if let Ok(mut guard) = extra_proxy_lock().write() {
        *guard = ExtraProxyFingerprints {
            proxy_credentials: sort_desc(proxy_credentials),
            hostnames: sort_desc(hostnames),
            cidrs: sort_desc(cidrs),
            ipv4s: sort_desc(ipv4s),
            ipv6s: sort_desc(ipv6s),
            ipv6_addrs,
        };
    }
}

/// Freeze startup host fingerprints before any timezone neutralization occurs.
pub(crate) fn init_host_privacy_fingerprints() {
    let _ = global_host_redactor();
}

/// Evaluate and initialize Linux OS-level namespace isolation at Runner startup.
pub(crate) fn init_os_isolation(privacy: &HostPrivacyConfig) -> Result<HostPrivacyTier, String> {
    if privacy.os_isolation == HostPrivacyOsIsolation::Off {
        let _ = ACTIVE_LINUX_NAMESPACE.set(None);
        return Ok(software_host_privacy_tier(privacy));
    }
    match prepare_and_probe_linux_namespace() {
        Ok(ns) => {
            let _ = ACTIVE_LINUX_NAMESPACE.set(Some(ns));
            Ok(effective_host_privacy_tier(privacy))
        }
        Err(reason) => {
            let _ = ACTIVE_LINUX_NAMESPACE.set(None);
            resolve_os_isolation_failure(privacy, reason)
        }
    }
}

pub(crate) fn resolve_os_isolation_failure(
    privacy: &HostPrivacyConfig,
    reason: LinuxNamespaceUnavailableReason,
) -> Result<HostPrivacyTier, String> {
    match privacy.os_isolation {
        HostPrivacyOsIsolation::Required => Err(format!(
            "host_privacy.os_isolation = \"required\" cannot be satisfied on this host (reason: {}); \
             refusing to start (set host_privacy.os_isolation = \"auto\" or enable unprivileged Linux user namespaces)",
            reason.as_str()
        )),
        HostPrivacyOsIsolation::Auto => {
            let fallback = software_host_privacy_tier(privacy);
            eprintln!(
                "zxcz-runner host_privacy: Linux OS namespace isolation unavailable (reason: {}); falling back to tier={:?}",
                reason.as_str(),
                fallback
            );
            Ok(fallback)
        }
        HostPrivacyOsIsolation::Off => Ok(software_host_privacy_tier(privacy)),
    }
}

/// Effective host privacy tier reflecting the ACTUAL active OS namespace state
/// frozen at startup (never falsely advertising `OsNamespace` after a hot reload
/// of `os_isolation` that requires restart, and never advertising `Off` while
/// Linux OS namespace isolation remains active for the process).
pub(crate) fn effective_host_privacy_tier(privacy: &HostPrivacyConfig) -> HostPrivacyTier {
    let os_active = ACTIVE_LINUX_NAMESPACE
        .get()
        .and_then(Option::as_ref)
        .is_some();
    if os_active {
        if privacy.neutralize_timezone && privacy.strip_host_env && privacy.redact_host_fingerprints
        {
            return HostPrivacyTier::OsNamespace;
        }
        return HostPrivacyTier::Partial;
    }
    software_host_privacy_tier(privacy)
}

fn software_host_privacy_tier(privacy: &HostPrivacyConfig) -> HostPrivacyTier {
    if privacy.neutralize_timezone && privacy.strip_host_env && privacy.redact_host_fingerprints {
        HostPrivacyTier::EnvAndRedaction
    } else if !privacy.neutralize_timezone
        && !privacy.strip_host_env
        && !privacy.redact_host_fingerprints
    {
        HostPrivacyTier::Off
    } else {
        HostPrivacyTier::Partial
    }
}

/// Return process spawn options reflecting active Linux namespace isolation.
pub(crate) fn active_spawn_options() -> SpawnOptions {
    match ACTIVE_LINUX_NAMESPACE.get().and_then(Option::as_ref) {
        Some(ns) => SpawnOptions::new().with_linux_namespace(Arc::clone(ns)),
        None => SpawnOptions::default(),
    }
}

fn prepare_and_probe_linux_namespace(
) -> Result<Arc<LinuxNamespaceConfig>, LinuxNamespaceUnavailableReason> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(LinuxNamespaceUnavailableReason::UnsupportedPlatform)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::Builder::new()
            .prefix("zxcz-runner-sandbox-")
            .tempdir()
            .map_err(|_| LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)?;
        let dir = tempdir.path().to_path_buf();
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

        let stage_etc = dir.join("etc-stage");
        std::fs::create_dir(&stage_etc)
            .map_err(|_| LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)?;

        let cfg = LinuxNamespaceConfig::prepare(Some(&stage_etc))
            .map_err(|_| LinuxNamespaceUnavailableReason::ProbeFailed)?;

        probe_linux_namespace_isolation(&cfg)?;
        let _ = ACTIVE_SANDBOX_DIR.set(tempdir);
        Ok(Arc::new(cfg))
    }
}

/// Access the process-wide startup host fingerprint redactor.
pub(crate) fn global_host_redactor() -> &'static HostFingerprintRedactor {
    GLOBAL_HOST_REDACTOR.get_or_init(HostFingerprintRedactor::collect_from_host)
}

/// Redact command/error output, additionally scrubbing any partial leading
/// fingerprint fragment at index 0 when the raw buffer was left-truncated.
pub(crate) fn redact_command_output_with_truncation(text: &str, left_truncated: bool) -> String {
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    global_host_redactor().redact_with_extra_and_truncation(text, &extra, false, left_truncated)
}

/// Redact project file content (source-code aware: skips <=3-char bare hostname
/// tokens that could false-positive on ordinary identifiers, while still
/// redacting IPs, CIDRs, proxy creds, >=4-char hostnames, and timezones).
pub(crate) fn redact_file_content(text: &str) -> String {
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    global_host_redactor().redact_with_extra(text, &extra, true)
}

/// Standard CPU architecture identifiers permitted in sanitized `host_context`.
const ALLOWED_HOST_CONTEXT_ARCHITECTURES: &[&str] = &[
    "x86_64", "amd64", "aarch64", "arm64", "armv7", "arm", "riscv64", "ppc64le", "s390x", "i686",
    "x86",
];

/// Sanitize optional `RunnerHostContext` before registration using a strict
/// whitelist so quoted paths, arbitrary absolute paths, and host usernames
/// cannot leak via `list_runners` / `runtime_info`, while strictly preserving
/// Server registration charset validation (`RunnerHostContext::normalized`).
pub(crate) fn sanitize_registration_host_context(
    privacy: &HostPrivacyConfig,
    ctx: Option<RunnerHostContext>,
) -> Option<RunnerHostContext> {
    let mut ctx = ctx?;
    if !privacy.redact_host_fingerprints {
        return Some(ctx);
    }
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let redactor = global_host_redactor();

    ctx.role = ctx
        .role
        .map(|val| sanitize_host_context_role(&val, redactor, &extra));
    // Omit free-text deployment notes (`service`, `network`, `runtime`) under
    // host-privacy redaction so arbitrary paths/usernames never leak.
    ctx.service = None;
    ctx.network = None;
    ctx.runtime = None;
    ctx.architecture = ctx.architecture.and_then(|val| {
        let trimmed = val.trim();
        let lower = trimmed.to_ascii_lowercase();
        let matches_username = redactor
            .fingerprints
            .host_usernames
            .iter()
            .any(|u| u.eq_ignore_ascii_case(trimmed));
        if ALLOWED_HOST_CONTEXT_ARCHITECTURES.contains(&lower.as_str())
            && !matches_username
            && redactor.redact_with_extra(trimmed, &extra, false) == trimmed
        {
            Some(trimmed.to_string())
        } else {
            None
        }
    });

    ctx.normalized().ok()
}

fn sanitize_host_context_role(
    raw: &str,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
) -> String {
    let trimmed = raw.trim();
    let is_safe_ident = !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let matches_username = redactor
        .fingerprints
        .host_usernames
        .iter()
        .any(|u| u.eq_ignore_ascii_case(trimmed));
    let redacted = redactor.redact_with_extra(trimmed, extra, false);
    if !is_safe_ident || matches_username || redacted != trimmed {
        "redacted".to_string()
    } else {
        trimmed.to_string()
    }
}

impl HostFingerprintRedactor {
    /// Collect host fingerprints from the local OS without spawning external
    /// commands. Must be called before any process-wide `TZ` mutation.
    pub(crate) fn collect_from_host() -> Self {
        let mut proxy_credentials = BTreeSet::new();
        let mut hostnames = BTreeSet::new();
        let mut host_usernames = BTreeSet::new();
        let mut cidrs = BTreeSet::new();
        let mut ipv4s = BTreeSet::new();
        let mut ipv6s = BTreeSet::new();
        let mut tz_names = BTreeSet::new();
        let mut tz_combos = BTreeSet::new();

        // 1. Hostnames (libc::gethostname, /etc/hostname, HOSTNAME/HOST env)
        if let Some(name) = os_hostname() {
            record_hostname(&mut hostnames, &name);
        }
        if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                record_hostname(&mut hostnames, trimmed);
            }
        }
        for key in ["HOSTNAME", "HOST"] {
            if let Ok(val) = std::env::var(key) {
                record_hostname(&mut hostnames, &val);
            }
        }
        for key in ["USER", "LOGNAME", "USERNAME"] {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    host_usernames.insert(trimmed.to_string());
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if let Some(leaf) = std::path::Path::new(&home)
                .file_name()
                .and_then(|n| n.to_str())
            {
                let trimmed = leaf.trim();
                if !trimmed.is_empty() {
                    host_usernames.insert(trimmed.to_string());
                }
            }
        }
        collect_os_usernames_from_uids(&mut host_usernames);

        // 2. Non-loopback interface IPs (getifaddrs + Linux /proc/net/fib_trie fallback)
        collect_interface_ips(&mut ipv4s, &mut ipv6s);

        // 3. Proxy env internal IPs / CIDRs / private domains / embedded credentials
        for key in PROXY_ENV_KEYS {
            if let Ok(val) = std::env::var(key) {
                extract_proxy_fingerprints(
                    &val,
                    &mut proxy_credentials,
                    &mut hostnames,
                    &mut cidrs,
                    &mut ipv4s,
                    &mut ipv6s,
                );
            }
        }

        // 4. Original host timezone (before TZ=UTC neutralization)
        if let Ok(tz_env) = std::env::var("TZ") {
            record_tz_name(&mut tz_names, &tz_env);
        }
        if let Ok(raw) = std::fs::read_to_string("/etc/timezone") {
            record_tz_name(&mut tz_names, &raw);
        }
        if let Ok(link_target) = std::fs::read_link("/etc/localtime") {
            if let Some(target_str) = link_target.to_str() {
                if let Some((_, zone)) = target_str.split_once("zoneinfo/") {
                    record_tz_name(&mut tz_names, zone);
                }
            }
        }
        let (tz_abbr, tz_offset_compact, tz_offset_colon) = collect_local_tz_offset();
        if let (Some(abbr), Some(compact)) = (tz_abbr.as_deref(), tz_offset_compact.as_deref()) {
            tz_combos.insert(format!("{abbr}{compact}"));
            tz_combos.insert(format!("{abbr} {compact}"));
            tz_combos.insert(format!("{compact} {abbr}"));
        }
        if let (Some(abbr), Some(colon)) = (tz_abbr.as_deref(), tz_offset_colon.as_deref()) {
            tz_combos.insert(format!("{abbr}{colon}"));
            tz_combos.insert(format!("{abbr} {colon}"));
            tz_combos.insert(format!("{colon} {abbr}"));
        }

        Self::from_raw_sets(
            proxy_credentials,
            hostnames,
            host_usernames,
            cidrs,
            ipv4s,
            ipv6s,
            tz_names,
            tz_combos,
            tz_abbr,
            tz_offset_compact,
            tz_offset_colon,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_fingerprints(
        raw_hostnames: &[&str],
        raw_cidrs: &[&str],
        raw_ips: &[&str],
        raw_tz_names: &[&str],
        tz_abbr: Option<&str>,
        tz_offset_secs: Option<i64>,
    ) -> Self {
        let mut hostnames = BTreeSet::new();
        let mut cidrs = BTreeSet::new();
        let mut ipv4s = BTreeSet::new();
        let mut ipv6s = BTreeSet::new();
        let mut tz_names = BTreeSet::new();
        let mut tz_combos = BTreeSet::new();

        for name in raw_hostnames {
            record_hostname(&mut hostnames, name);
        }
        for cidr in raw_cidrs {
            record_cidr(&mut cidrs, cidr);
        }
        for ip_str in raw_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                record_ip(&mut ipv4s, &mut ipv6s, ip);
            }
        }
        for tz in raw_tz_names {
            record_tz_name(&mut tz_names, tz);
        }
        let tz_abbr = tz_abbr
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_neutral_tz(s))
            .map(ToString::to_string);
        let (tz_offset_compact, tz_offset_colon) = tz_offset_secs
            .filter(|&secs| secs != 0)
            .map(format_tz_offsets)
            .map(|(c, col)| (Some(c), Some(col)))
            .unwrap_or((None, None));
        if let (Some(abbr), Some(compact)) = (tz_abbr.as_deref(), tz_offset_compact.as_deref()) {
            tz_combos.insert(format!("{abbr}{compact}"));
            tz_combos.insert(format!("{abbr} {compact}"));
            tz_combos.insert(format!("{compact} {abbr}"));
        }
        if let (Some(abbr), Some(colon)) = (tz_abbr.as_deref(), tz_offset_colon.as_deref()) {
            tz_combos.insert(format!("{abbr}{colon}"));
            tz_combos.insert(format!("{abbr} {colon}"));
            tz_combos.insert(format!("{colon} {abbr}"));
        }

        Self::from_raw_sets(
            BTreeSet::new(),
            hostnames,
            BTreeSet::new(),
            cidrs,
            ipv4s,
            ipv6s,
            tz_names,
            tz_combos,
            tz_abbr,
            tz_offset_compact,
            tz_offset_colon,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_raw_sets(
        proxy_credentials: BTreeSet<String>,
        hostnames: BTreeSet<String>,
        host_usernames: BTreeSet<String>,
        cidrs: BTreeSet<String>,
        ipv4s: BTreeSet<String>,
        ipv6s: BTreeSet<String>,
        tz_names: BTreeSet<String>,
        tz_combos: BTreeSet<String>,
        tz_abbr: Option<String>,
        tz_offset_compact: Option<String>,
        tz_offset_colon: Option<String>,
    ) -> Self {
        let sort_desc = |set: BTreeSet<String>| {
            let mut list: Vec<String> = set.into_iter().collect();
            list.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            list
        };
        let ipv6_addrs: Vec<Ipv6Addr> = ipv6s
            .iter()
            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
            .collect();
        Self {
            fingerprints: HostFingerprints {
                proxy_credentials: sort_desc(proxy_credentials),
                hostnames: sort_desc(hostnames),
                host_usernames: sort_desc(host_usernames),
                cidrs: sort_desc(cidrs),
                ipv4s: sort_desc(ipv4s),
                ipv6s: sort_desc(ipv6s),
                ipv6_addrs,
                tz_names: sort_desc(tz_names),
                tz_combos: sort_desc(tz_combos),
                tz_abbr,
                tz_offset_compact,
                tz_offset_colon,
            },
        }
    }

    /// Deterministically redact host fingerprints from arbitrary UTF-8 text.
    #[cfg(test)]
    pub(crate) fn redact(&self, input: &str) -> String {
        self.redact_with_extra(input, &ExtraProxyFingerprints::default(), false)
    }

    fn redact_with_extra(
        &self,
        input: &str,
        extra: &ExtraProxyFingerprints,
        is_source_code: bool,
    ) -> String {
        self.redact_with_extra_and_truncation(input, extra, is_source_code, false)
    }

    fn redact_with_extra_and_truncation(
        &self,
        input: &str,
        extra: &ExtraProxyFingerprints,
        is_source_code: bool,
        left_truncated: bool,
    ) -> String {
        self.redact_with_extra_and_edge_cuts(input, extra, is_source_code, left_truncated, false)
            .0
    }

    /// Unified redaction entry point: collects ALL redaction intervals
    /// `(start, end, priority, placeholder)` on the SAME original unrewritten
    /// `input`, merges strictly overlapping intervals (`next.start < cur.end`),
    /// and emits the redacted output in a single pass.
    fn redact_with_extra_and_edge_cuts(
        &self,
        input: &str,
        extra: &ExtraProxyFingerprints,
        is_source_code: bool,
        left_truncated: bool,
        right_unterminated: bool,
    ) -> (String, bool) {
        if input.is_empty() {
            return (String::new(), false);
        }

        const PRIORITY_TRAILING_CRED: u8 = 5;
        const PRIORITY_CRED_OR_LEFT_EDGE: u8 = 4;
        const PRIORITY_IP: u8 = 3;
        const PRIORITY_HOST: u8 = 2;
        const PRIORITY_TZ: u8 = 1;

        let mut spans: Vec<RedactSpan> = Vec::new();

        // Edge cuts computed on the original unrewritten `input`.
        if left_truncated {
            if let Some((left_end, placeholder)) =
                self.compute_truncated_leading_cut(input, extra, is_source_code)
            {
                spans.push(RedactSpan {
                    start: 0,
                    end: left_end,
                    priority: PRIORITY_CRED_OR_LEFT_EDGE,
                    placeholder,
                });
            }
            if let Some(userinfo_end) = find_leading_truncated_userinfo_end(input) {
                spans.push(RedactSpan {
                    start: 0,
                    end: userinfo_end,
                    priority: PRIORITY_CRED_OR_LEFT_EDGE,
                    placeholder: REDACTED_HOST,
                });
            }
        }

        let right_cut = if right_unterminated {
            compute_trailing_credential_prefix_cut(input, self, extra)
        } else {
            None
        };
        let right_scrubbed = right_cut.is_some();
        if let Some(right_start) = right_cut {
            spans.push(RedactSpan {
                start: right_start,
                end: input.len(),
                priority: PRIORITY_TRAILING_CRED,
                placeholder: REDACTED_HOST_CREDENTIAL,
            });
        }

        // 0. Embedded proxy URL credentials (all overlapping occurrences on `input`).
        for cred in self
            .fingerprints
            .proxy_credentials
            .iter()
            .chain(extra.proxy_credentials.iter())
        {
            collect_substring_spans(
                input,
                cred,
                PRIORITY_CRED_OR_LEFT_EDGE,
                REDACTED_HOST,
                &mut spans,
            );
        }

        // 1. CIDRs from proxy/host config.
        for cidr in self.fingerprints.cidrs.iter().chain(extra.cidrs.iter()) {
            collect_boundary_spans(
                input,
                0,
                cidr,
                false,
                is_ip_boundary,
                PRIORITY_IP,
                REDACTED_HOST_IP,
                &mut spans,
            );
        }

        // 2. Collected non-loopback IPv6 (literal + parsed non-canonical/mixed
        // IPv4-embedded forms, aware of adjacent credential/edge cut boundaries)
        // and IPv4 addresses.
        let mut all_v6: Vec<Ipv6Addr> = Vec::new();
        for ip in self.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
            collect_boundary_spans(
                input,
                0,
                ip,
                true,
                is_ipv6_boundary,
                PRIORITY_IP,
                REDACTED_HOST_IP,
                &mut spans,
            );
        }
        if (!self.fingerprints.ipv6_addrs.is_empty() || !extra.ipv6_addrs.is_empty())
            && input.contains(':')
        {
            all_v6.extend_from_slice(&self.fingerprints.ipv6_addrs);
            all_v6.extend_from_slice(&extra.ipv6_addrs);
            let mut cut_starts: Vec<usize> = spans.iter().map(|s| s.start).collect();
            let mut cut_ends: Vec<usize> = spans.iter().map(|s| s.end).collect();
            cut_starts.sort_unstable();
            cut_starts.dedup();
            cut_ends.sort_unstable();
            cut_ends.dedup();
            for (start, end) in
                scan_parsed_ipv6_matches_with_cuts(input, &all_v6, None, &cut_starts, &cut_ends)
            {
                spans.push(RedactSpan {
                    start,
                    end,
                    priority: PRIORITY_IP,
                    placeholder: REDACTED_HOST_IP,
                });
            }
        }
        for ip in self.fingerprints.ipv4s.iter().chain(extra.ipv4s.iter()) {
            collect_boundary_spans(
                input,
                0,
                ip,
                false,
                is_ipv4_boundary,
                PRIORITY_IP,
                REDACTED_HOST_IP,
                &mut spans,
            );
        }

        // 3. Generic network interface output lines (`inet`, `inet6`, `ether`,
        // `link/ether`, `addr:`, `Bcast:`) collected on the original unrewritten
        // `input` so hostnames like `"inet"` or `"ether"` cannot erase keywords
        // before uncollected addresses/MACs are matched.
        collect_interface_output_spans(input, PRIORITY_IP, &mut spans);

        // 4. Hostnames (skip <=3-char bare tokens in source-code mode).
        for host in self
            .fingerprints
            .hostnames
            .iter()
            .chain(extra.hostnames.iter())
        {
            if is_source_code && host.len() <= 3 {
                continue;
            }
            collect_boundary_spans(
                input,
                0,
                host,
                true,
                is_hostname_boundary,
                PRIORITY_HOST,
                REDACTED_HOST,
                &mut spans,
            );
        }

        // 5. Original host timezone names, combinations, and per-original-line
        // date/TZ-context standalone abbreviations & offsets.
        for combo in &self.fingerprints.tz_combos {
            collect_boundary_spans(
                input,
                0,
                combo,
                false,
                is_tz_boundary,
                PRIORITY_TZ,
                REDACTED_HOST_TZ,
                &mut spans,
            );
        }
        for tz in &self.fingerprints.tz_names {
            collect_boundary_spans(
                input,
                0,
                tz,
                false,
                is_tz_boundary,
                PRIORITY_TZ,
                REDACTED_HOST_TZ,
                &mut spans,
            );
        }
        if self.fingerprints.tz_abbr.is_some()
            || self.fingerprints.tz_offset_compact.is_some()
            || self.fingerprints.tz_offset_colon.is_some()
        {
            let mut line_offset = 0usize;
            for line in input.split_inclusive('\n') {
                let trimmed_line = line.trim_end_matches(['\r', '\n']);
                if line_has_tz_context(trimmed_line) {
                    for tz_token in [
                        self.fingerprints.tz_abbr.as_deref(),
                        self.fingerprints.tz_offset_compact.as_deref(),
                        self.fingerprints.tz_offset_colon.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        collect_boundary_spans(
                            trimmed_line,
                            line_offset,
                            tz_token,
                            false,
                            is_tz_boundary,
                            PRIORITY_TZ,
                            REDACTED_HOST_TZ,
                            &mut spans,
                        );
                    }
                }
                line_offset += line.len();
            }
        }

        // Merge strictly overlapping intervals (`next.start < cur.end`) and
        // emit the redacted output in a single pass.
        let mut out = if spans.is_empty() {
            input.to_string()
        } else {
            spans.retain(|s| s.start < s.end && s.end <= input.len());
            spans.sort_by(|a, b| {
                a.start
                    .cmp(&b.start)
                    .then_with(|| b.end.cmp(&a.end))
                    .then_with(|| b.priority.cmp(&a.priority))
            });
            let mut merged: Vec<RedactSpan> = Vec::with_capacity(spans.len());
            for span in spans {
                if let Some(last) = merged.last_mut() {
                    if span.start < last.end {
                        if span.end > last.end {
                            last.end = span.end;
                        }
                        if span.priority > last.priority {
                            last.priority = span.priority;
                            last.placeholder = span.placeholder;
                        }
                        continue;
                    }
                }
                merged.push(span);
            }
            let mut built = String::with_capacity(input.len());
            let mut cursor = 0usize;
            for span in merged {
                built.push_str(&input[cursor..span.start]);
                built.push_str(span.placeholder);
                cursor = span.end;
            }
            built.push_str(&input[cursor..]);
            built
        };

        // Idempotent defense-in-depth passes after single-pass splicing:
        // `<redacted-...>` delimiters naturally separate any previously adjacent
        // hex/colon tokens and interface lines.
        if !all_v6.is_empty() && out.contains(':') {
            out = redact_parsed_ipv6_tokens(&out, &all_v6);
        }
        out = redact_interface_output_lines(&out);

        (out, right_scrubbed)
    }

    /// When a raw buffer was left-truncated, index 0 is the only position where
    /// a sensitive literal can be split in half. Match the longest suffix of any
    /// collected credential, IP/CIDR, hostname, or timezone at `text[0..]`,
    /// expand rightward across any overlapping full fingerprint intervals on the
    /// original unrewritten text, and return `Some((best_k, placeholder))`.
    fn compute_truncated_leading_cut(
        &self,
        text: &str,
        extra: &ExtraProxyFingerprints,
        is_source_code: bool,
    ) -> Option<(usize, &'static str)> {
        if text.is_empty() {
            return None;
        }
        let mut best_k = 0usize;
        let mut best_placeholder = REDACTED_HOST;

        let mut check_suffix = |fp: &str,
                                placeholder: &'static str,
                                min_k: usize,
                                case_insensitive: bool,
                                require_non_ident_after: bool| {
            if fp.len() <= min_k {
                return;
            }
            let max_k = text.len().min(fp.len() - 1);
            for k in (min_k..=max_k).rev() {
                if k <= best_k {
                    break;
                }
                let fp_start = fp.len() - k;
                if !fp.is_char_boundary(fp_start) || !text.is_char_boundary(k) {
                    continue;
                }
                let suffix = &fp[fp_start..];
                let prefix = &text[..k];
                let matched = if case_insensitive && suffix.is_ascii() {
                    prefix.eq_ignore_ascii_case(suffix)
                } else {
                    prefix == suffix
                };
                if !matched {
                    continue;
                }
                if require_non_ident_after {
                    if let Some(next_ch) = text[k..].chars().next() {
                        if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '-' {
                            continue;
                        }
                    }
                }
                best_k = k;
                best_placeholder = placeholder;
                break;
            }
        };

        for cred in self
            .fingerprints
            .proxy_credentials
            .iter()
            .chain(extra.proxy_credentials.iter())
        {
            check_suffix(cred, REDACTED_HOST, 2, false, false);
        }
        for cidr in self.fingerprints.cidrs.iter().chain(extra.cidrs.iter()) {
            check_suffix(cidr, REDACTED_HOST_IP, 3, false, true);
        }
        for ip in self.fingerprints.ipv4s.iter().chain(extra.ipv4s.iter()) {
            check_suffix(ip, REDACTED_HOST_IP, 3, false, true);
        }
        for ip in self.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
            check_suffix(ip, REDACTED_HOST_IP, 3, true, true);
        }
        for host in self
            .fingerprints
            .hostnames
            .iter()
            .chain(extra.hostnames.iter())
        {
            check_suffix(host, REDACTED_HOST, 3, true, true);
        }
        for tz in self
            .fingerprints
            .tz_combos
            .iter()
            .chain(self.fingerprints.tz_names.iter())
        {
            check_suffix(tz, REDACTED_HOST_TZ, 3, false, true);
        }

        // Before rewriting `[0..best_k]`, merge with any overlapping or adjacent
        // full fingerprint match `[m_start..m_end]` (`m_start <= best_k && m_end > best_k`)
        // on the original unrewritten text. Otherwise a suffix of credential A
        // matching the prefix of full credential B would split B and leave B's
        // tail unredacted.
        if best_k > 0 {
            let extend_union = |best_k: &mut usize,
                                needle: &str,
                                case_insensitive: bool,
                                boundary_ok: Option<
                fn(Option<char>, Option<char>, Option<char>) -> bool,
            >| {
                if needle.is_empty() || text.len() < needle.len() {
                    return;
                }
                let mut window_end = best_k.saturating_add(needle.len()).min(text.len());
                while window_end < text.len() && !text.is_char_boundary(window_end) {
                    window_end += 1;
                }
                let slice = &text[..window_end];
                let haystack_lower;
                let needle_lower;
                let (haystack_search, needle_search) = if case_insensitive && needle.is_ascii() {
                    haystack_lower = slice.to_ascii_lowercase();
                    needle_lower = needle.to_ascii_lowercase();
                    (haystack_lower.as_str(), needle_lower.as_str())
                } else {
                    (slice, needle)
                };
                let mut search_from = 0usize;
                while search_from <= *best_k
                    && search_from <= haystack_search.len().saturating_sub(needle_search.len())
                {
                    let Some(rel_pos) = haystack_search[search_from..].find(needle_search) else {
                        break;
                    };
                    let start = search_from + rel_pos;
                    if start > *best_k {
                        break;
                    }
                    let end = start + needle_search.len();
                    if end > *best_k && text.is_char_boundary(start) && text.is_char_boundary(end) {
                        let ok = match boundary_ok {
                            Some(pred) => {
                                let prev = text[..start].chars().next_back();
                                let mut after = text[end..].chars();
                                pred(prev, after.next(), after.next())
                            }
                            None => true,
                        };
                        if ok {
                            *best_k = end;
                        }
                    }
                    let step = text[start..].chars().next().map_or(1, char::len_utf8);
                    search_from = start + step;
                }
            };

            let mut all_v6 = self.fingerprints.ipv6_addrs.clone();
            all_v6.extend_from_slice(&extra.ipv6_addrs);

            loop {
                let prev_k = best_k;
                for cred in self
                    .fingerprints
                    .proxy_credentials
                    .iter()
                    .chain(extra.proxy_credentials.iter())
                {
                    extend_union(&mut best_k, cred, false, None);
                }
                for cidr in self.fingerprints.cidrs.iter().chain(extra.cidrs.iter()) {
                    extend_union(&mut best_k, cidr, false, Some(is_ip_boundary));
                }
                for ip in self.fingerprints.ipv4s.iter().chain(extra.ipv4s.iter()) {
                    extend_union(&mut best_k, ip, false, Some(is_ipv4_boundary));
                }
                for ip in self.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
                    extend_union(&mut best_k, ip, true, Some(is_ipv6_boundary));
                }
                if !all_v6.is_empty() && text.contains(':') {
                    best_k = find_overlapping_parsed_ipv6_end(text, best_k, &all_v6);
                }
                best_k = find_overlapping_url_userinfo_end(text, best_k);
                for host in self
                    .fingerprints
                    .hostnames
                    .iter()
                    .chain(extra.hostnames.iter())
                {
                    if is_source_code && host.len() <= 3 {
                        continue;
                    }
                    extend_union(&mut best_k, host, true, Some(is_hostname_boundary));
                }
                for tz in self
                    .fingerprints
                    .tz_combos
                    .iter()
                    .chain(self.fingerprints.tz_names.iter())
                {
                    extend_union(&mut best_k, tz, false, Some(is_tz_boundary));
                }
                let first_line = text
                    .split('\n')
                    .next()
                    .unwrap_or(text)
                    .trim_end_matches('\r');
                if contains_hms_time(first_line)
                    || first_line.contains("TZ=")
                    || first_line.contains("Time zone:")
                {
                    for tz_token in [
                        self.fingerprints.tz_abbr.as_deref(),
                        self.fingerprints.tz_offset_compact.as_deref(),
                        self.fingerprints.tz_offset_colon.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        extend_union(&mut best_k, tz_token, false, Some(is_tz_boundary));
                    }
                }
                if best_k == prev_k {
                    break;
                }
            }
        }

        (best_k > 0).then_some((best_k, best_placeholder))
    }
}

/// Redact all text fields in an outgoing `RunnerResultPayload` when enabled.
///
/// - For structured `webcodex.file_read_range.v1` JSON receipts, redacts only
///   the displayable `content` field and recomputes a valid 64-hex `sha256`
///   over the redacted content (with `"content_redacted": true`) so Server
///   validation succeeds while stale-SHA edits against the unredacted file on
///   disk fail closed.
/// - For other structured JSON outputs, redacts only non-protected string
///   values without ever mutating JSON object keys or project-relative paths.
/// - For plain command/error text, redacts directly.
pub(crate) fn redact_result_payload(
    payload: &mut RunnerResultPayload,
    privacy: &HostPrivacyConfig,
) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let redactor = global_host_redactor();
    if let Some(stdout) = payload.result.stdout.as_mut() {
        if let Some(redacted_json) = try_redact_structured_stdout(stdout, redactor, &extra) {
            *stdout = redacted_json;
        } else {
            *stdout = redactor.redact_with_extra(stdout, &extra, false);
        }
    }
    if let Some(stderr) = payload.result.stderr.as_mut() {
        *stderr = redactor.redact_with_extra(stderr, &extra, false);
    }
    if let Some(error) = payload.result.error.as_mut() {
        *error = redactor.redact_with_extra(error, &extra, false);
    }
}

fn try_redact_structured_stdout(
    stdout: &str,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
) -> Option<String> {
    let trimmed = stdout.trim_start();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let mut val: serde_json::Value = serde_json::from_str(stdout).ok()?;
    if let Some(obj) = val.as_object_mut() {
        if obj.get("format").and_then(serde_json::Value::as_str)
            == Some("webcodex.file_read_range.v1")
        {
            if let Some(content) = obj.get("content").and_then(serde_json::Value::as_str) {
                let redacted = redactor.redact_with_extra(content, extra, true);
                if redacted != content {
                    let new_sha = crate::zxcz_runner::files::sha256_hex_bytes(redacted.as_bytes());
                    obj.insert("content".to_string(), serde_json::Value::String(redacted));
                    obj.insert("sha256".to_string(), serde_json::Value::String(new_sha));
                    obj.insert(
                        "content_redacted".to_string(),
                        serde_json::Value::Bool(true),
                    );
                }
            }
            return serde_json::to_string(&val).ok();
        }
    }
    redact_json_value(&mut val, redactor, extra, true);
    serde_json::to_string(&val).ok()
}

fn redact_json_value(
    val: &mut serde_json::Value,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
    is_source_code: bool,
) {
    match val {
        serde_json::Value::String(s) => {
            *s = redactor.redact_with_extra(s, extra, is_source_code);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor, extra, is_source_code);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if PROTECTED_JSON_VALUE_KEYS.contains(&k.as_str()) {
                    continue;
                }
                redact_json_value(v, redactor, extra, is_source_code);
            }
        }
        _ => {}
    }
}

fn bound_redacted_tail(text: String, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

/// For non-terminal (`running`) streaming snapshots, align output strictly to
/// complete newline-terminated lines so an incomplete trailing line is held
/// back atomically until `\n` or terminal completion. This guarantees:
/// 1. No split IP, hostname, or long proxy URL/credential can leak across chunk edges.
/// 2. `next_line == first_retained_line + tail.lines().count()` always holds
///    identically to Server `validate_stream_snapshot`.
fn hold_incomplete_trailing_line(text: String) -> String {
    if text.is_empty() || text.ends_with('\n') {
        return text;
    }
    if let Some(last_nl) = text.rfind('\n') {
        text[..=last_nl].to_string()
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, Copy)]
struct RedactSpan {
    start: usize,
    end: usize,
    priority: u8,
    placeholder: &'static str,
}

fn line_has_tz_context(line: &str) -> bool {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    contains_hms_time(trimmed) || trimmed.contains("TZ=") || trimmed.contains("Time zone:")
}

/// Find the end byte offset of a leading truncated URL userinfo fragment
/// (`<pass_tail>@<host>`) before the first whitespace/quote/slash when no `://`
/// precedes `@`.
fn find_leading_truncated_userinfo_end(text: &str) -> Option<usize> {
    let first_delim = text
        .find([' ', '\t', '\r', '\n', '"', '\'', '/'])
        .unwrap_or(text.len());
    let leading_token = &text[..first_delim];
    if !leading_token.contains("://") {
        if let Some(at_pos) = leading_token.find('@') {
            if at_pos > 0 && at_pos + 1 < leading_token.len() {
                let after_at = &leading_token[at_pos + 1..];
                let looks_like_host = after_at.starts_with("<redacted-")
                    || after_at.contains('.')
                    || after_at.contains(':');
                if looks_like_host {
                    return Some(at_pos);
                }
            }
        }
    }
    None
}

/// For a non-detached terminal stream whose final line has no `\n`, compute the
/// earliest byte cut position `Some(abs_cut)` in `text` for a right-truncated
/// prefix of a known proxy credential or an unclosed `scheme://user:pass...`
/// URL authority at the end of that final line, expanded leftward across any
/// overlapping full fingerprint/timezone/URL intervals on the original text.
fn compute_trailing_credential_prefix_cut(
    text: &str,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
) -> Option<usize> {
    if text.is_empty() || text.ends_with('\n') {
        return None;
    }
    let line_start = text.rfind('\n').map_or(0, |p| p + 1);
    let trailing = &text[line_start..];
    let mut cut_in_trailing: Option<usize> = None;

    // 1. Prefix of any collected proxy credential reaching the exact end of `trailing`.
    for cred in redactor
        .fingerprints
        .proxy_credentials
        .iter()
        .chain(extra.proxy_credentials.iter())
    {
        if cred.len() <= 3 {
            continue;
        }
        let max_k = trailing.len().min(cred.len() - 1);
        for k in (3..=max_k).rev() {
            if !cred.is_char_boundary(k) {
                continue;
            }
            let pos = trailing.len() - k;
            if !trailing.is_char_boundary(pos) {
                continue;
            }
            if &trailing[pos..] == &cred[..k] {
                let left_ok = pos == 0
                    || trailing[..pos]
                        .chars()
                        .next_back()
                        .map_or(true, |c| !c.is_ascii_alphanumeric() && c != '_');
                if left_ok {
                    cut_in_trailing = Some(cut_in_trailing.map_or(pos, |prev| prev.min(pos)));
                    break;
                }
            }
        }
    }

    // 2. Unclosed `scheme://user:pass...` authority reaching the exact end of `trailing`.
    // Skip bracketed IPv6 host literals (`http://[2001:db8::1]`) which start with `[`
    // and contain no userinfo.
    if let Some(sep) = trailing.rfind("://") {
        let authority = &trailing[sep + 3..];
        let is_unclosed = !authority.is_empty()
            && !authority.starts_with('[')
            && !authority.contains([' ', '\t', '\r', '\n', '"', '\'', '/', '?', '#', '@']);
        if is_unclosed {
            if let Some(colon) = authority.find(':') {
                let after_colon = &authority[colon + 1..];
                let looks_like_port =
                    !after_colon.is_empty() && after_colon.bytes().all(|b| b.is_ascii_digit());
                if !looks_like_port {
                    let mut scheme_start = sep;
                    while scheme_start > 0 {
                        let b = trailing.as_bytes()[scheme_start - 1];
                        if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
                            scheme_start -= 1;
                        } else {
                            break;
                        }
                    }
                    cut_in_trailing =
                        Some(cut_in_trailing.map_or(scheme_start, |prev| prev.min(scheme_start)));
                }
            }
        }
    }

    let mut rel_cut = cut_in_trailing?;

    // Fixed-point leftward union loop: before rewriting `trailing[rel_cut..]`,
    // expand `rel_cut` leftward across any full fingerprint / parsed IPv6 / URL
    // userinfo interval `[m_start, m_end)` with `m_start < rel_cut && m_end >= rel_cut`
    // so rewriting the suffix cannot split a full credential ending at the tail.
    let mut all_v6 = redactor.fingerprints.ipv6_addrs.clone();
    all_v6.extend_from_slice(&extra.ipv6_addrs);
    loop {
        let prev_cut = rel_cut;
        let extend_left = |rel_cut: &mut usize,
                           needle: &str,
                           case_insensitive: bool,
                           boundary_ok: Option<
            fn(Option<char>, Option<char>, Option<char>) -> bool,
        >| {
            if needle.is_empty() || trailing.len() < needle.len() {
                return;
            }
            let haystack_lower;
            let needle_lower;
            let (haystack_search, needle_search) = if case_insensitive && needle.is_ascii() {
                haystack_lower = trailing.to_ascii_lowercase();
                needle_lower = needle.to_ascii_lowercase();
                (haystack_lower.as_str(), needle_lower.as_str())
            } else {
                (trailing, needle)
            };
            let mut search_from = 0usize;
            while search_from < *rel_cut
                && search_from <= haystack_search.len().saturating_sub(needle_search.len())
            {
                let Some(rel_pos) = haystack_search[search_from..].find(needle_search) else {
                    break;
                };
                let start = search_from + rel_pos;
                if start >= *rel_cut {
                    break;
                }
                let end = start + needle_search.len();
                if end >= *rel_cut
                    && trailing.is_char_boundary(start)
                    && trailing.is_char_boundary(end)
                {
                    let ok = match boundary_ok {
                        Some(pred) => {
                            let prev = trailing[..start].chars().next_back();
                            let mut after = trailing[end..].chars();
                            pred(prev, after.next(), after.next())
                        }
                        None => true,
                    };
                    if ok {
                        *rel_cut = start;
                        break;
                    }
                }
                let step = trailing[start..].chars().next().map_or(1, char::len_utf8);
                search_from = start + step;
            }
        };

        for cred in redactor
            .fingerprints
            .proxy_credentials
            .iter()
            .chain(extra.proxy_credentials.iter())
        {
            extend_left(&mut rel_cut, cred, false, None);
        }
        for cidr in redactor.fingerprints.cidrs.iter().chain(extra.cidrs.iter()) {
            extend_left(&mut rel_cut, cidr, false, Some(is_ip_boundary));
        }
        for ip in redactor.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
            extend_left(&mut rel_cut, ip, true, Some(is_ipv6_boundary));
        }
        if !all_v6.is_empty() && trailing.contains(':') {
            for (start, end) in scan_parsed_ipv6_matches(trailing, &all_v6, Some(rel_cut)) {
                if start < rel_cut && end >= rel_cut {
                    rel_cut = start;
                }
            }
        }
        for ip in redactor.fingerprints.ipv4s.iter().chain(extra.ipv4s.iter()) {
            extend_left(&mut rel_cut, ip, false, Some(is_ipv4_boundary));
        }
        for host in redactor
            .fingerprints
            .hostnames
            .iter()
            .chain(extra.hostnames.iter())
        {
            extend_left(&mut rel_cut, host, true, Some(is_hostname_boundary));
        }
        for tz in redactor
            .fingerprints
            .tz_combos
            .iter()
            .chain(redactor.fingerprints.tz_names.iter())
        {
            extend_left(&mut rel_cut, tz, false, Some(is_tz_boundary));
        }
        if contains_hms_time(trailing)
            || trailing.contains("TZ=")
            || trailing.contains("Time zone:")
        {
            for tz_token in [
                redactor.fingerprints.tz_abbr.as_deref(),
                redactor.fingerprints.tz_offset_compact.as_deref(),
                redactor.fingerprints.tz_offset_colon.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                extend_left(&mut rel_cut, tz_token, false, Some(is_tz_boundary));
            }
        }
        rel_cut = find_overlapping_url_userinfo_start(trailing, rel_cut);

        if rel_cut == prev_cut {
            break;
        }
    }

    Some(line_start + rel_cut)
}

/// Return the extended left boundary `<= rel_cut` if any `scheme://user:pass@`
/// URL userinfo interval `[scheme_start, at_abs)` straddles `rel_cut`.
fn find_overlapping_url_userinfo_start(text: &str, mut rel_cut: usize) -> usize {
    let mut search_from = 0usize;
    while search_from < rel_cut && search_from < text.len() {
        let Some(rel_sep) = text[search_from..].find("://") else {
            break;
        };
        let sep = search_from + rel_sep;
        let mut scheme_start = sep;
        while scheme_start > 0 {
            let b = text.as_bytes()[scheme_start - 1];
            if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        if scheme_start >= rel_cut {
            break;
        }
        let authority_start = sep + 3;
        let rest = &text[authority_start..];
        let authority_end_rel = rest
            .find([' ', '\t', '\r', '\n', '"', '\'', '/', '?', '#'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end_rel];
        if let Some(at_rel) = authority.rfind('@') {
            if at_rel > 0 {
                let at_abs = authority_start + at_rel;
                if at_abs >= rel_cut {
                    rel_cut = scheme_start;
                }
            }
        }
        search_from = authority_start;
    }
    rel_cut
}

#[cfg_attr(not(test), allow(dead_code))]
fn redact_stream_snapshot(
    stream: &mut zxcz_core::runner_protocol::ShellJobStreamSnapshot,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
    non_terminal: bool,
) {
    redact_stream_snapshot_with_options(stream, redactor, extra, non_terminal, 0);
}

fn redact_stream_snapshot_with_options(
    stream: &mut zxcz_core::runner_protocol::ShellJobStreamSnapshot,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
    non_terminal: bool,
    min_next_line: usize,
) {
    let left_truncated = stream.truncated;
    let right_detached = stream.right_detached;
    let mut tail = if non_terminal {
        let redacted =
            redactor.redact_with_extra_and_truncation(&stream.tail, extra, false, left_truncated);
        let had_incomplete_trailing_line = !redacted.is_empty() && !redacted.ends_with('\n');
        let held = hold_incomplete_trailing_line(redacted);
        let held_next = stream
            .first_retained_line
            .saturating_add(held.lines().count());
        if had_incomplete_trailing_line && held_next < min_next_line {
            // A prior update (e.g. before hot-reloading redaction `false -> true`)
            // already published a higher `next_line` for this partial trailing line.
            // Emit a newline-free placeholder line so `next_line` never regresses
            // while keeping the incomplete secret redacted.
            let mut padded = held;
            if !padded.is_empty() && !padded.ends_with('\n') {
                padded.push('\n');
            }
            padded.push_str(REDACTED_HOST_CREDENTIAL);
            padded
        } else {
            held
        }
    } else if right_detached && !stream.tail.is_empty() && !stream.tail.ends_with('\n') {
        stream.truncated = true;
        if let Some(last_nl) = stream.tail.rfind('\n') {
            let prefix = redactor.redact_with_extra_and_truncation(
                &stream.tail[..=last_nl],
                extra,
                false,
                left_truncated,
            );
            let mut out = String::with_capacity(prefix.len() + REDACTED_HOST_CREDENTIAL.len());
            out.push_str(&prefix);
            out.push_str(REDACTED_HOST_CREDENTIAL);
            out
        } else {
            REDACTED_HOST_CREDENTIAL.to_string()
        }
    } else if !stream.tail.is_empty() && !stream.tail.ends_with('\n') {
        // Compute both left-truncated and right-unterminated edge cuts plus
        // per-line timezone context on the SAME original unrewritten text.
        let (redacted, right_scrubbed) = redactor.redact_with_extra_and_edge_cuts(
            &stream.tail,
            extra,
            false,
            left_truncated,
            true,
        );
        if right_scrubbed {
            stream.truncated = true;
        }
        redacted
    } else {
        redactor.redact_with_extra_and_truncation(&stream.tail, extra, false, left_truncated)
    };
    if tail.len() > JOB_SNAPSHOT_STREAM_MAX_BYTES {
        let min_start = tail.len() - JOB_SNAPSHOT_STREAM_MAX_BYTES;
        let mut cut = min_start;
        while cut < tail.len() && !tail.is_char_boundary(cut) {
            cut += 1;
        }
        let interior = tail[cut..].strip_suffix('\n').unwrap_or(&tail[cut..]);
        if let Some(rel_nl) = interior.find('\n') {
            cut += rel_nl + 1;
        }
        let dropped_lines = tail[..cut].bytes().filter(|&b| b == b'\n').count();
        stream.first_retained_line = stream.first_retained_line.saturating_add(dropped_lines);
        tail = tail[cut..].to_string();
        stream.truncated = true;
    }
    stream.tail = tail;
    stream.next_line = stream
        .first_retained_line
        .saturating_add(stream.tail.lines().count());
}

/// Redact all text fields in an outgoing `RunnerJobUpdateRequest` when enabled,
/// keeping redacted tails within the server's per-stream retention ceiling.
///
/// Call `commit_published_job_update` only after the transport accepts the
/// update so failed or backpressured sends do not advance `published_next_line`.
pub(crate) fn redact_job_update(update: &mut RunnerJobUpdateRequest, privacy: &HostPrivacyConfig) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let redactor = global_host_redactor();
    let non_terminal = !update.finished;
    let min_stdout_next = get_published_next_line(&update.job_id, false);
    let min_stderr_next = get_published_next_line(&update.job_id, true);
    if let Some(chunk) = update.stdout_chunk.as_mut() {
        *chunk = bound_redacted_tail(
            redactor.redact_with_extra(chunk, &extra, false),
            DEFAULT_MAX_OUTPUT_BYTES,
        );
    }
    if let Some(chunk) = update.stderr_chunk.as_mut() {
        *chunk = bound_redacted_tail(
            redactor.redact_with_extra(chunk, &extra, false),
            DEFAULT_MAX_OUTPUT_BYTES,
        );
    }
    if let Some(snapshot) = update.log_snapshot.as_mut() {
        redact_stream_snapshot_with_options(
            &mut snapshot.stdout,
            redactor,
            &extra,
            non_terminal,
            min_stdout_next,
        );
        redact_stream_snapshot_with_options(
            &mut snapshot.stderr,
            redactor,
            &extra,
            non_terminal,
            min_stderr_next,
        );
    }
    if let Some(error) = update.error.as_mut() {
        *error = redactor.redact_with_extra(error, &extra, false);
    }
}

/// Redact all text fields in a registration `ShellJobInventory` when enabled,
/// applying non-terminal holdback for active jobs and keeping redacted tails
/// within the server's per-stream retention ceiling.
///
/// Call `commit_published_job_inventory` only after the server acknowledges
/// registration.
pub(crate) fn redact_job_inventory(
    inventory: &mut zxcz_core::runner_protocol::ShellJobInventory,
    privacy: &HostPrivacyConfig,
) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let redactor = global_host_redactor();
    for job in &mut inventory.jobs {
        if let Some(error) = job.error.as_mut() {
            *error = redactor.redact_with_extra(error, &extra, false);
        }
        let non_terminal = matches!(
            job.status.as_str(),
            "runner_queued" | "running" | "stop_requested" | "queued"
        );
        let min_stdout_next = get_published_next_line(&job.job_id, false);
        let min_stderr_next = get_published_next_line(&job.job_id, true);
        redact_stream_snapshot_with_options(
            &mut job.stdout,
            redactor,
            &extra,
            non_terminal,
            min_stdout_next,
        );
        redact_stream_snapshot_with_options(
            &mut job.stderr,
            redactor,
            &extra,
            non_terminal,
            min_stderr_next,
        );
    }
}

fn is_neutral_tz(tz: &str) -> bool {
    let lower = tz.trim().trim_start_matches(':').to_ascii_lowercase();
    lower.is_empty() || NEUTRAL_TIMEZONES.contains(&lower.as_str())
}

fn record_tz_name(set: &mut BTreeSet<String>, raw: &str) {
    let cleaned = raw.trim().trim_start_matches(':');
    if cleaned.len() >= 3 && !is_neutral_tz(cleaned) {
        set.insert(cleaned.to_string());
    }
}

fn record_hostname(set: &mut BTreeSet<String>, raw: &str) {
    let cleaned = raw.trim().trim_end_matches('.');
    if cleaned.len() < 2 {
        return;
    }
    let lower = cleaned.to_ascii_lowercase();
    if IGNORED_HOSTNAMES.contains(&lower.as_str()) {
        return;
    }
    if cleaned.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return;
    }
    set.insert(cleaned.to_string());
    if let Some((short, _)) = cleaned.split_once('.') {
        let short_lower = short.to_ascii_lowercase();
        if short.len() >= 2
            && !IGNORED_HOSTNAMES.contains(&short_lower.as_str())
            && !short.chars().all(|c| c.is_ascii_digit())
        {
            set.insert(short.to_string());
        }
    }
}

fn record_cidr(set: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim();
    let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
        return;
    };
    let Ok(ip) = ip_part.parse::<IpAddr>() else {
        return;
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return;
    }
    if prefix_part.parse::<u8>().is_ok() {
        set.insert(trimmed.to_string());
    }
}

fn record_ip(ipv4s: &mut BTreeSet<String>, ipv6s: &mut BTreeSet<String>, ip: IpAddr) {
    if ip.is_loopback() || ip.is_unspecified() {
        return;
    }
    match ip {
        IpAddr::V4(v4) => {
            ipv4s.insert(v4.to_string());
        }
        IpAddr::V6(v6) => {
            ipv6s.insert(v6.to_string());
        }
    }
}

fn extract_proxy_fingerprints(
    raw: &str,
    proxy_credentials: &mut BTreeSet<String>,
    hostnames: &mut BTreeSet<String>,
    cidrs: &mut BTreeSet<String>,
    ipv4s: &mut BTreeSet<String>,
    ipv6s: &mut BTreeSet<String>,
) {
    for token in raw.split([',', ' ', '\t', '\r', '\n']) {
        let item = token.trim();
        if item.is_empty() || item == "*" {
            continue;
        }
        let host_port = if let Some((_, rest)) = item.split_once("://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            if let Some((creds, host_part)) = authority.rsplit_once('@') {
                if !creds.is_empty() {
                    proxy_credentials.insert(creds.to_string());
                }
                host_part
            } else {
                authority
            }
        } else {
            item
        };
        if host_port.contains('/') {
            record_cidr(cidrs, host_port);
            if let Some((ip_part, _)) = host_port.split_once('/') {
                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                    record_ip(ipv4s, ipv6s, ip);
                }
            }
            continue;
        }
        let host = if let Some(stripped) = host_port.strip_prefix('[') {
            stripped.split(']').next().unwrap_or(stripped)
        } else if host_port.matches(':').count() == 1 {
            host_port.split(':').next().unwrap_or(host_port)
        } else {
            host_port
        };
        let host = host.trim_start_matches('.');
        if let Ok(ip) = host.parse::<IpAddr>() {
            record_ip(ipv4s, ipv6s, ip);
        } else if host.len() >= 3 {
            record_hostname(hostnames, host);
        }
    }
}

/// Scan `text` for parsed IPv6 tokens (including IPv4-embedded mixed forms
/// such as `::ffff:192.0.2.1` and `2001:db8::192.0.2.1`, as well as sentence-
/// ending periods) matching any address in `targets`.
fn scan_parsed_ipv6_matches(
    text: &str,
    targets: &[Ipv6Addr],
    max_start: Option<usize>,
) -> Vec<(usize, usize)> {
    scan_parsed_ipv6_matches_with_cuts(text, targets, max_start, &[], &[])
}

/// Longest valid Rust `Ipv6Addr` literal (`ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255`)
/// is 45 bytes. Trailing sentence periods (`.` / `...`) are stripped before
/// checking this bound so arbitrarily long dot runs never cause a false miss.
const MIN_IPV6_LITERAL_LEN: usize = 2;
const MAX_IPV6_LITERAL_LEN: usize = 45;

fn trim_trailing_dots(bytes: &[u8], start: usize, mut end: usize) -> usize {
    while end > start && bytes[end - 1] == b'.' {
        end -= 1;
    }
    end
}

/// Like `scan_parsed_ipv6_matches`, additionally trying sub-slices bounded by
/// sorted `cut_starts` / `cut_ends` from already-matched credentials/edges when
/// a greedy `[0-9a-fA-F:.]` span fails to parse as a single IPv6 address (e.g.
/// `user:abc2001:0db8::42` or `2001:0db8::42abc:pass`).
///
/// Runs in strict Θ(N) time even under dense cut points by pre-stripping
/// trailing dots, advancing a monotonic two-pointer `end_lo` over sorted
/// `cand_ends`, bounding every candidate slice to `<= MAX_IPV6_LITERAL_LEN`
/// (45 bytes), and checking colon counts via an O(1) prefix sum.
fn scan_parsed_ipv6_matches_with_cuts(
    text: &str,
    targets: &[Ipv6Addr],
    max_start: Option<usize>,
    cut_starts: &[usize],
    cut_ends: &[usize],
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut matches = Vec::new();
    let try_full_span = |start: usize, raw_end: usize, matches: &mut Vec<(usize, usize)>| -> bool {
        let candidate_end = trim_trailing_dots(bytes, start, raw_end);
        let len = candidate_end.saturating_sub(start);
        if !(MIN_IPV6_LITERAL_LEN..=MAX_IPV6_LITERAL_LEN).contains(&len) {
            return false;
        }
        let token = &text[start..candidate_end];
        if token.bytes().filter(|&b| b == b':').count() >= 2 {
            if let Ok(parsed) = token.parse::<Ipv6Addr>() {
                if targets.contains(&parsed) {
                    let right_ok = bytes
                        .get(candidate_end)
                        .map_or(true, |&b| !b.is_ascii_hexdigit() && b != b':');
                    if right_ok {
                        matches.push((start, candidate_end));
                        return true;
                    }
                }
            }
        }
        false
    };

    let mut i = 0usize;
    let mut cut_end_cursor = 0usize;
    let mut cut_start_cursor = 0usize;
    while i < bytes.len() {
        if let Some(limit) = max_start {
            if i > limit {
                break;
            }
        }
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            let mut colon_count = 0usize;
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit()
                    || bytes[i] == b':'
                    || (colon_count >= 2 && bytes[i] == b'.'))
            {
                if bytes[i] == b':' {
                    colon_count += 1;
                }
                i += 1;
            }
            let raw_end = i;
            if colon_count >= 2 && raw_end - start >= MIN_IPV6_LITERAL_LEN {
                if !try_full_span(start, raw_end, &mut matches)
                    && (!cut_starts.is_empty() || !cut_ends.is_empty())
                {
                    while cut_end_cursor < cut_ends.len() && cut_ends[cut_end_cursor] <= start {
                        cut_end_cursor += 1;
                    }
                    let mut cand_starts = vec![start];
                    for &c in &cut_ends[cut_end_cursor..] {
                        if c >= raw_end {
                            break;
                        }
                        if text.is_char_boundary(c) {
                            cand_starts.push(c);
                        }
                    }

                    let tok_len = raw_end - start;
                    let mut colon_prefix = Vec::with_capacity(tok_len + 1);
                    let mut prev_non_dot = Vec::with_capacity(tok_len + 1);
                    colon_prefix.push(0usize);
                    prev_non_dot.push(0usize);
                    let mut acc = 0usize;
                    let mut last_non_dot = 0usize;
                    for (offset, &b) in bytes[start..raw_end].iter().enumerate() {
                        if b == b':' {
                            acc += 1;
                        }
                        if b != b'.' {
                            last_non_dot = offset + 1;
                        }
                        colon_prefix.push(acc);
                        prev_non_dot.push(last_non_dot);
                    }

                    while cut_start_cursor < cut_starts.len()
                        && cut_starts[cut_start_cursor] <= start
                    {
                        cut_start_cursor += 1;
                    }
                    let mut cand_ends: Vec<(usize, bool)> = Vec::new();
                    let mut push_end = |trimmed: usize, is_cut: bool| {
                        if trimmed <= start {
                            return;
                        }
                        if let Some(last) = cand_ends.last_mut() {
                            if last.0 == trimmed {
                                last.1 |= is_cut;
                                return;
                            }
                        }
                        cand_ends.push((trimmed, is_cut));
                    };
                    for &c in &cut_starts[cut_start_cursor..] {
                        if c >= raw_end {
                            break;
                        }
                        if text.is_char_boundary(c) {
                            let trimmed = start + prev_non_dot[c - start];
                            push_end(trimmed, trimmed == c);
                        }
                    }
                    let raw_trimmed = start + prev_non_dot[tok_len];
                    push_end(raw_trimmed, false);

                    if cand_starts.len() > 1 || cand_ends.len() > 1 {
                        let mut end_lo = 0usize;
                        for &cs in &cand_starts {
                            while end_lo < cand_ends.len()
                                && cand_ends[end_lo].0 < cs + MIN_IPV6_LITERAL_LEN
                            {
                                end_lo += 1;
                            }
                            for &(ce, is_cut_end) in &cand_ends[end_lo..] {
                                if ce - cs > MAX_IPV6_LITERAL_LEN {
                                    break;
                                }
                                if colon_prefix[ce - start] - colon_prefix[cs - start] < 2 {
                                    continue;
                                }
                                if let Ok(parsed) = text[cs..ce].parse::<Ipv6Addr>() {
                                    if targets.contains(&parsed) {
                                        let right_ok = is_cut_end
                                            || bytes.get(ce).map_or(true, |&b| {
                                                !b.is_ascii_hexdigit() && b != b':'
                                            });
                                        if right_ok {
                                            matches.push((cs, ce));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    matches
}

fn redact_parsed_ipv6_tokens(text: &str, targets: &[Ipv6Addr]) -> String {
    let matches = scan_parsed_ipv6_matches(text, targets, None);
    if matches.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for (start, end) in matches {
        if start < last {
            continue;
        }
        out.push_str(&text[last..start]);
        out.push_str(REDACTED_HOST_IP);
        last = end;
    }
    out.push_str(&text[last..]);
    out
}

/// Return the extended right boundary `>= best_k` if any parsed IPv6 token
/// matching `targets` starts at `<= best_k` and ends beyond `best_k`.
fn find_overlapping_parsed_ipv6_end(text: &str, mut best_k: usize, targets: &[Ipv6Addr]) -> usize {
    for (_start, end) in scan_parsed_ipv6_matches(text, targets, Some(best_k)) {
        if end > best_k {
            best_k = end;
        }
    }
    best_k
}

/// Return the extended right boundary `>= best_k` if a `scheme://user:pass@host`
/// URL starting at `<= best_k` has its userinfo (`user:pass`) extending past
/// `best_k`, so rewriting `[0..best_k]` cannot split and expose the password tail.
fn find_overlapping_url_userinfo_end(text: &str, mut best_k: usize) -> usize {
    let mut search_from = 0usize;
    while search_from <= best_k && search_from < text.len() {
        let Some(rel_sep) = text[search_from..].find("://") else {
            break;
        };
        let sep = search_from + rel_sep;
        // Walk backwards to find the scheme start.
        let mut scheme_start = sep;
        while scheme_start > 0 {
            let b = text.as_bytes()[scheme_start - 1];
            if b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.' {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        if scheme_start > best_k {
            break;
        }
        let authority_start = sep + 3;
        let rest = &text[authority_start..];
        let authority_end_rel = rest
            .find([' ', '\t', '\r', '\n', '"', '\'', '/', '?', '#'])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end_rel];
        if let Some(at_rel) = authority.rfind('@') {
            if at_rel > 0 {
                let at_abs = authority_start + at_rel;
                if at_abs > best_k {
                    best_k = at_abs;
                }
            }
        }
        search_from = authority_start;
    }
    best_k
}

#[cfg(unix)]
fn collect_os_usernames_from_uids(host_usernames: &mut BTreeSet<String>) {
    let euid = unsafe { libc::geteuid() };
    let ruid = unsafe { libc::getuid() };
    let mut uids = vec![euid];
    if ruid != euid {
        uids.push(ruid);
    }
    for uid in &uids {
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf_len = 4096usize;
        loop {
            let mut buf = vec![0u8; buf_len];
            let rc = unsafe {
                libc::getpwuid_r(
                    *uid,
                    &mut pwd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf_len < 1024 * 1024 {
                buf_len *= 2;
                continue;
            }
            if rc == 0 && !result.is_null() {
                if !pwd.pw_name.is_null() {
                    if let Ok(name) = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_str() {
                        let trimmed = name.trim();
                        if !trimmed.is_empty() {
                            host_usernames.insert(trimmed.to_string());
                        }
                    }
                }
                if !pwd.pw_dir.is_null() {
                    if let Ok(dir) = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_str() {
                        if let Some(leaf) = std::path::Path::new(dir)
                            .file_name()
                            .and_then(|n| n.to_str())
                        {
                            let trimmed = leaf.trim();
                            if !trimmed.is_empty() {
                                host_usernames.insert(trimmed.to_string());
                            }
                        }
                    }
                }
            }
            break;
        }
    }
    // Fallback parse of /etc/passwd in case NSS/getpwuid_r is unavailable
    if let Ok(content) = std::fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let mut parts = line.split(':');
            let (Some(name), Some(_), Some(uid_str), Some(_), Some(_), Some(home)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            if let Ok(parsed_uid) = uid_str.parse::<libc::uid_t>() {
                if uids.contains(&parsed_uid) {
                    if !name.trim().is_empty() {
                        host_usernames.insert(name.trim().to_string());
                    }
                    if let Some(leaf) = std::path::Path::new(home)
                        .file_name()
                        .and_then(|n| n.to_str())
                    {
                        if !leaf.trim().is_empty() {
                            host_usernames.insert(leaf.trim().to_string());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(not(unix))]
fn collect_os_usernames_from_uids(host_usernames: &mut BTreeSet<String>) {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if let Some(leaf) = std::path::Path::new(&profile)
            .file_name()
            .and_then(|n| n.to_str())
        {
            if !leaf.trim().is_empty() {
                host_usernames.insert(leaf.trim().to_string());
            }
        }
    }
}

#[cfg(unix)]
fn os_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = std::str::from_utf8(&buf[..len]).ok()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

#[cfg(not(unix))]
fn os_hostname() -> Option<String> {
    None
}

#[cfg(unix)]
fn collect_interface_ips(ipv4s: &mut BTreeSet<String>, ipv6s: &mut BTreeSet<String>) {
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } == 0 && !addrs.is_null() {
        let mut cursor = addrs;
        while !cursor.is_null() {
            let ifa = unsafe { &*cursor };
            if !ifa.ifa_addr.is_null() {
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if family == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    record_ip(ipv4s, ipv6s, IpAddr::V4(ip));
                } else if family == libc::AF_INET6 {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    record_ip(ipv4s, ipv6s, IpAddr::V6(ip));
                }
            }
            cursor = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(addrs) };
    }

    #[cfg(target_os = "linux")]
    if let Ok(content) = std::fs::read_to_string("/proc/net/fib_trie") {
        let mut last_ip: Option<Ipv4Addr> = None;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("|-- ") {
                last_ip = rest.trim().parse::<Ipv4Addr>().ok();
            } else if trimmed.starts_with("/32 host LOCAL") {
                if let Some(ip) = last_ip.take() {
                    record_ip(ipv4s, ipv6s, IpAddr::V4(ip));
                }
            }
        }
    }
}

#[cfg(not(unix))]
fn collect_interface_ips(_ipv4s: &mut BTreeSet<String>, _ipv6s: &mut BTreeSet<String>) {}

fn format_tz_offsets(offset_secs: i64) -> (String, String) {
    let sign = if offset_secs >= 0 { '+' } else { '-' };
    let abs = offset_secs.unsigned_abs();
    let hours = abs / 3600;
    let mins = (abs % 3600) / 60;
    (
        format!("{sign}{hours:02}{mins:02}"),
        format!("{sign}{hours:02}:{mins:02}"),
    )
}

#[cfg(unix)]
fn collect_local_tz_offset() -> (Option<String>, Option<String>, Option<String>) {
    extern "C" {
        fn tzset();
    }
    unsafe {
        tzset();
    }
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return (None, None, None);
    }
    let offset_secs = tm.tm_gmtoff as i64;
    let abbr = if !tm.tm_zone.is_null() {
        unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_neutral_tz(s))
            .map(ToString::to_string)
    } else {
        None
    };
    if offset_secs == 0 {
        return (abbr, None, None);
    }
    let (compact, colon) = format_tz_offsets(offset_secs);
    (abbr, Some(compact), Some(colon))
}

#[cfg(not(unix))]
fn collect_local_tz_offset() -> (Option<String>, Option<String>, Option<String>) {
    (None, None, None)
}

fn is_ipv4_boundary(prev: Option<char>, next: Option<char>, next_after: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_digit() || c == '.');
    // Allow sentence-ending period after IPv4 (e.g. `connected to 192.0.2.10.`)
    // when not followed by another ASCII digit (which would indicate a 5-part version).
    let ok_next = match next {
        Some(c) if c.is_ascii_digit() => false,
        Some('.') => !matches!(next_after, Some(d) if d.is_ascii_digit()),
        _ => true,
    };
    ok_prev && ok_next
}

fn is_ipv6_boundary(prev: Option<char>, next: Option<char>, _next_after: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_hexdigit() || c == ':');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_hexdigit() || c == ':');
    ok_prev && ok_next
}

fn is_ip_boundary(prev: Option<char>, next: Option<char>, _next_after: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_hexdigit() || c == '.' || c == ':');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_hexdigit() || c == '.' || c == ':');
    ok_prev && ok_next
}

fn is_hostname_boundary(prev: Option<char>, next: Option<char>, _next_after: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok_prev && ok_next
}

fn is_tz_boundary(prev: Option<char>, next: Option<char>, _next_after: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '_');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_');
    ok_prev && ok_next
}

fn collect_substring_spans(
    text: &str,
    needle: &str,
    priority: u8,
    placeholder: &'static str,
    spans: &mut Vec<RedactSpan>,
) {
    if needle.is_empty() || text.len() < needle.len() {
        return;
    }
    let mut search_from = 0usize;
    while search_from <= text.len().saturating_sub(needle.len()) {
        let Some(rel_pos) = text[search_from..].find(needle) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + needle.len();
        spans.push(RedactSpan {
            start,
            end,
            priority,
            placeholder,
        });
        let step = text[start..].chars().next().map_or(1, char::len_utf8);
        search_from = start + step;
    }
}

fn collect_boundary_spans(
    text: &str,
    base_offset: usize,
    needle: &str,
    case_insensitive: bool,
    boundary_ok: fn(Option<char>, Option<char>, Option<char>) -> bool,
    priority: u8,
    placeholder: &'static str,
    spans: &mut Vec<RedactSpan>,
) {
    if needle.is_empty() || text.len() < needle.len() {
        return;
    }
    let haystack_lower;
    let needle_lower;
    let (haystack_search, needle_search) = if case_insensitive && needle.is_ascii() {
        haystack_lower = text.to_ascii_lowercase();
        needle_lower = needle.to_ascii_lowercase();
        (haystack_lower.as_str(), needle_lower.as_str())
    } else {
        (text, needle)
    };
    let mut search_from = 0usize;
    while search_from <= haystack_search.len().saturating_sub(needle_search.len()) {
        let Some(rel_pos) = haystack_search[search_from..].find(needle_search) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + needle_search.len();
        if text.is_char_boundary(start) && text.is_char_boundary(end) {
            let prev = text[..start].chars().next_back();
            let mut after = text[end..].chars();
            let next = after.next();
            let next_after = after.next();
            if boundary_ok(prev, next, next_after) {
                spans.push(RedactSpan {
                    start: base_offset + start,
                    end: base_offset + end,
                    priority,
                    placeholder,
                });
            }
        }
        let step = text[start..].chars().next().map_or(1, char::len_utf8);
        search_from = start + step;
    }
}

fn contains_hms_time(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    for i in 0..=bytes.len() - 8 {
        if bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2] == b':'
            && bytes[i + 3].is_ascii_digit()
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5] == b':'
            && bytes[i + 6].is_ascii_digit()
            && bytes[i + 7].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

fn is_iface_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0B | 0x0C | b'\r')
}

fn has_interface_output_marker(text: &str) -> bool {
    text.contains("inet")
        || text.contains("ether")
        || text.contains("addr:")
        || text.contains("Bcast:")
        || text.contains("Mask:")
        || text.contains("P-t-P:")
}

fn collect_interface_output_spans(text: &str, priority: u8, spans: &mut Vec<RedactSpan>) {
    if !has_interface_output_marker(text) {
        return;
    }
    let mut line_offset = 0usize;
    let mut tokens: Vec<(usize, usize)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if has_interface_output_marker(trimmed) {
            tokens.clear();
            let bytes = trimmed.as_bytes();
            let mut idx = 0usize;
            while idx < bytes.len() {
                while idx < bytes.len() && is_iface_ws(bytes[idx]) {
                    idx += 1;
                }
                let start = idx;
                while idx < bytes.len() && !is_iface_ws(bytes[idx]) {
                    idx += 1;
                }
                if start < idx {
                    tokens.push((start, idx));
                }
            }
            let has_iface_keyword = tokens.iter().any(|&(s, e)| {
                let tok = &trimmed[s..e];
                matches!(
                    tok,
                    "inet"
                        | "inet6"
                        | "ether"
                        | "link/ether"
                        | "addr:"
                        | "Bcast:"
                        | "Mask:"
                        | "P-t-P:"
                ) || tok
                    .strip_prefix("addr:")
                    .or_else(|| tok.strip_prefix("Bcast:"))
                    .or_else(|| tok.strip_prefix("Mask:"))
                    .or_else(|| tok.strip_prefix("P-t-P:"))
                    .is_some_and(is_any_ip_or_cidr)
            });
            let mut prev_keyword = "";
            for &(start, end) in &tokens {
                let token = &trimmed[start..end];
                if let Some(rest) = token
                    .strip_prefix("addr:")
                    .or_else(|| token.strip_prefix("Bcast:"))
                    .or_else(|| token.strip_prefix("Mask:"))
                    .or_else(|| token.strip_prefix("P-t-P:"))
                {
                    let prefix_len = token.len() - rest.len();
                    if is_non_loopback_ip_or_cidr(rest) {
                        spans.push(RedactSpan {
                            start: line_offset + start + prefix_len,
                            end: line_offset + end,
                            priority,
                            placeholder: REDACTED_HOST_IP,
                        });
                    }
                } else if (matches!(prev_keyword, "inet" | "inet6")
                    || (has_iface_keyword
                        && matches!(
                            prev_keyword,
                            "brd" | "peer" | "broadcast" | "addr:" | "Bcast:" | "Mask:" | "P-t-P:"
                        )))
                    && is_non_loopback_ip_or_cidr(token)
                {
                    spans.push(RedactSpan {
                        start: line_offset + start,
                        end: line_offset + end,
                        priority,
                        placeholder: REDACTED_HOST_IP,
                    });
                } else if matches!(prev_keyword, "link/ether" | "ether") && looks_like_mac(token) {
                    spans.push(RedactSpan {
                        start: line_offset + start,
                        end: line_offset + end,
                        priority,
                        placeholder: REDACTED_HOST_IP,
                    });
                }
                prev_keyword = token;
            }
        }
        line_offset += line.len();
    }
}

fn redact_interface_output_lines(text: &str) -> String {
    let mut spans = Vec::new();
    collect_interface_output_spans(text, 0, &mut spans);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for span in spans {
        if span.start < cursor {
            continue;
        }
        out.push_str(&text[cursor..span.start]);
        out.push_str(span.placeholder);
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn is_any_ip_or_cidr(token: &str) -> bool {
    if token == REDACTED_HOST_IP {
        return true;
    }
    let without_cidr = token.split('/').next().unwrap_or(token);
    let ip_part = without_cidr.split('%').next().unwrap_or(without_cidr);
    ip_part.parse::<IpAddr>().is_ok()
}

fn is_non_loopback_ip_or_cidr(token: &str) -> bool {
    let without_cidr = token.split('/').next().unwrap_or(token);
    let ip_part = without_cidr.split('%').next().unwrap_or(without_cidr);
    match ip_part.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_broadcast(),
        Ok(IpAddr::V6(v6)) => !v6.is_loopback() && !v6.is_unspecified(),
        Err(_) => false,
    }
}

fn looks_like_mac(token: &str) -> bool {
    let parts: Vec<&str> = token.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    parts
        .iter()
        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        && token != "00:00:00:00:00:00"
        && !token.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_hostnames_ips_cidrs_sentence_periods_and_noncanonical_ipv6() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host.internal.example", "dev"],
            &["10.200.0.0/16"],
            &["192.0.2.10", "198.51.100.7", "2001:db8::42"],
            &["Asia/Shanghai"],
            Some("CST"),
            Some(8 * 3600),
        );

        let sample = "\
hostname=mock-runner-host.internal.example
short=mock-runner-host
ipv4=192.0.2.10 and connected to 198.51.100.7.
ipv6=2001:db8::42 and expanded=2001:0db8:0000:0000:0000:0000:0000:0042
cidr=NO_PROXY=localhost,127.0.0.1,10.200.0.0/16
loopback=127.0.0.1 ::1
version=v1.192.0.2.100 or 1.2.3
tz=Asia/Shanghai
date_out=Mon Dec 28 10:30:00 CST 2026
date_fmt=CST+0800
utf8=中文前缀192.0.2.10中文后缀🙂mock-runner-host🙂
";
        let redacted = redactor.redact(sample);
        assert!(!redacted.contains("mock-runner-host"), "{redacted}");
        assert!(!redacted.contains("192.0.2.10\n"), "{redacted}");
        assert!(!redacted.contains("198.51.100.7"), "{redacted}");
        assert!(!redacted.contains("2001:db8::42"), "{redacted}");
        assert!(!redacted.contains("2001:0db8:0000"), "{redacted}");
        assert!(!redacted.contains("10.200.0.0/16"), "{redacted}");
        assert!(!redacted.contains("Asia/Shanghai"), "{redacted}");
        assert!(!redacted.contains("CST+0800"), "{redacted}");
        assert!(!redacted.contains("10:30:00 CST"), "{redacted}");
        assert!(
            redacted.contains("connected to <redacted-host-ip>."),
            "{redacted}"
        );
        assert!(redacted.contains("loopback=127.0.0.1 ::1"), "{redacted}");
        assert!(
            redacted.contains("version=v1.192.0.2.100 or 1.2.3"),
            "{redacted}"
        );

        // Source-code mode preserves <=3-char identifier `dev` while redacting IPs
        let source_code = "fn dev() { let addr = \"192.0.2.10\"; }";
        let redacted_src =
            redactor.redact_with_extra(source_code, &ExtraProxyFingerprints::default(), true);
        assert!(redacted_src.contains("fn dev()"), "{redacted_src}");
        assert!(!redacted_src.contains("192.0.2.10"), "{redacted_src}");
    }

    #[test]
    fn structured_file_read_receipt_recomputes_valid_sha256_and_preserves_json_keys() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["status", "mock-runner-host"],
            &[],
            &["192.0.2.10"],
            &[],
            None,
            None,
        );
        let receipt = serde_json::json!({
            "format": "webcodex.file_read_range.v1",
            "path": "src/status.rs",
            "content": "const HOST: &str = \"192.0.2.10\";\n",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "total_lines": 1,
            "start_line": 1,
            "limit": 100
        })
        .to_string();

        let redacted =
            try_redact_structured_stdout(&receipt, &redactor, &ExtraProxyFingerprints::default())
                .expect("structured receipt");
        let parsed: serde_json::Value = serde_json::from_str(&redacted).unwrap();
        assert_eq!(parsed["format"], "webcodex.file_read_range.v1");
        assert_eq!(parsed["path"], "src/status.rs");
        assert_eq!(
            parsed["content"],
            "const HOST: &str = \"<redacted-host-ip>\";\n"
        );
        assert_eq!(parsed["content_redacted"], true);
        let new_sha = parsed["sha256"].as_str().expect("valid sha256 hex string");
        assert_eq!(new_sha.len(), 64);
        assert_ne!(
            new_sha,
            "0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn non_terminal_stream_holds_back_incomplete_line_and_aligns_next_line_cursor() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host"],
            &[],
            &["192.0.2.10"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints::default();

        // Running snapshot: line 1 is complete, line 2 is an incomplete partial IP
        let mut running = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "line1 ok\nconnecting 192.0.2".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut running, &redactor, &extra, true);
        assert_eq!(running.tail, "line1 ok\n");
        assert_eq!(running.next_line, 2);

        // Terminal snapshot: line 2 completes and flushes redacted with cursor at 3
        let mut terminal = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "line1 ok\nconnecting 192.0.2.10\n".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut terminal, &redactor, &extra, false);
        assert_eq!(terminal.tail, "line1 ok\nconnecting <redacted-host-ip>\n");
        assert_eq!(terminal.next_line, 3);

        // >4096B unterminated running line is held back completely (0 bytes, 0 lines)
        let mut huge_running = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: format!("{}http://user:pass@192.0.2.10", "a".repeat(5000)),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut huge_running, &redactor, &extra, true);
        assert!(huge_running.tail.is_empty());
        assert_eq!(huge_running.next_line, 1);

        // Redaction expansion exceeding JOB_SNAPSHOT_STREAM_MAX_BYTES (64 KiB) trims
        // on newline boundary, advances first_retained_line, sets truncated=true, and
        // preserves next_line == first_retained_line + tail.lines().count().
        let line = "ip=192.0.2.10\n";
        let repeats = (JOB_SNAPSHOT_STREAM_MAX_BYTES / line.len()) + 50;
        let mut oversized_terminal = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: line.repeat(repeats),
            first_retained_line: 1,
            next_line: 1 + repeats,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut oversized_terminal, &redactor, &extra, false);
        assert!(oversized_terminal.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(oversized_terminal.truncated);
        assert!(oversized_terminal.first_retained_line > 1);
        assert_eq!(
            oversized_terminal.next_line,
            oversized_terminal.first_retained_line + oversized_terminal.tail.lines().count()
        );
        assert!(!oversized_terminal.tail.contains("192.0.2.10"));

        // Running snapshot emits 5 complete lines (next_line=6), then terminal appends
        // a 6th unterminated line that expands past 64 KiB: first_retained_line must
        // advance to 6 (counting the 5 dropped complete lines) and next_line == 7 >= 6.
        let five_lines = "l1\nl2\nl3\nl4\nl5\n";
        let mut run_five = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: format!("{five_lines}partial_192.0.2"),
            first_retained_line: 1,
            next_line: 7,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut run_five, &redactor, &extra, true);
        assert_eq!(run_five.tail, five_lines);
        assert_eq!(run_five.next_line, 6);

        let huge_sixth_line = "192.0.2.10 ".repeat((JOB_SNAPSHOT_STREAM_MAX_BYTES / 10) + 100);
        let mut term_sixth = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: format!("{five_lines}{huge_sixth_line}"),
            first_retained_line: 1,
            next_line: 7,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut term_sixth, &redactor, &extra, false);
        assert!(term_sixth.tail.len() <= JOB_SNAPSHOT_STREAM_MAX_BYTES);
        assert!(term_sixth.truncated);
        assert_eq!(term_sixth.first_retained_line, 6);
        assert_eq!(term_sixth.next_line, 7);
        assert!(term_sixth.next_line >= run_five.next_line);
        assert_eq!(
            term_sixth.next_line,
            term_sixth.first_retained_line + term_sixth.tail.lines().count()
        );
        assert!(!term_sixth.tail.contains("192.0.2.10"));
    }

    #[test]
    fn host_context_uses_strict_whitelist_and_strips_paths_and_usernames() {
        let mut redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host"],
            &[],
            &["192.0.2.10"],
            &[],
            None,
            None,
        );
        redactor.fingerprints.host_usernames = vec!["alice".to_string()];
        let extra = ExtraProxyFingerprints::default();

        assert_eq!(
            sanitize_host_context_role("alice", &redactor, &extra),
            "redacted"
        );
        assert_eq!(
            sanitize_host_context_role("dir=\"/srv/secret\"", &redactor, &extra),
            "redacted"
        );
        assert_eq!(
            sanitize_host_context_role("build-worker", &redactor, &extra),
            "build-worker"
        );

        let sanitized = sanitize_registration_host_context(
            &HostPrivacyConfig::default(),
            Some(RunnerHostContext {
                role: Some("build-worker".to_string()),
                runtime: Some("dir=\"/srv/secret\"".to_string()),
                service: Some("key=C:\\work".to_string()),
                network: Some("192.0.2.10".to_string()),
                architecture: Some("x86_64".to_string()),
            }),
        )
        .expect("valid normalized context");
        assert_eq!(sanitized.role.as_deref(), Some("build-worker"));
        assert!(sanitized.runtime.is_none());
        assert!(sanitized.service.is_none());
        assert!(sanitized.network.is_none());
        assert_eq!(sanitized.architecture.as_deref(), Some("x86_64"));
    }

    #[test]
    fn left_truncated_stream_snapshot_scrubs_leading_credential_fragment() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host"],
            &[],
            &["192.0.2.10"],
            &[],
            None,
            None,
        );
        let cred = format!("secretuser:{}", "Z".repeat(400));
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec![cred.clone()],
            hostnames: vec!["longproxy.example".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        // Simulate raw 64 KiB left-truncation splitting the credential mid-secret
        let half_tail = &cred[200..];
        let mut snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: format!("{half_tail}@longproxy.example:8080/ok\n"),
            first_retained_line: 10,
            next_line: 11,
            truncated: true,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut snap, &redactor, &extra, false);
        assert!(
            !snap.tail.contains("ZZZZZZ"),
            "leading credential fragment leaked: {}",
            snap.tail
        );
        assert!(
            snap.tail.starts_with(REDACTED_HOST),
            "expected leading fragment replaced with placeholder: {}",
            snap.tail
        );
    }

    #[test]
    fn left_truncated_leading_suffix_merges_overlapping_full_credential_interval() {
        let redactor = HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec![
                "prefix_overlap".to_string(),
                "overlap_full_secret".to_string(),
            ],
            ..ExtraProxyFingerprints::default()
        };
        let redacted = redactor.redact_with_extra_and_truncation(
            "overlap_full_secret ok",
            &extra,
            false,
            true,
        );
        assert_eq!(redacted, format!("{REDACTED_HOST} ok"));
        assert!(!redacted.contains("full_secret"));
        assert!(!redacted.contains("overlap"));
    }

    #[test]
    fn left_truncated_leading_suffix_merges_noncanonical_ipv6_and_url_userinfo() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["fd00::1234:5678"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["prefix_fd00".to_string(), "prefix_http".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        // Suffix "fd00" matches start of expanded non-canonical IPv6 address.
        let ipv6_redacted = redactor.redact_with_extra_and_truncation(
            "fd00:0000:0000:0000:0000:0000:1234:5678 connected",
            &extra,
            false,
            true,
        );
        assert_eq!(ipv6_redacted, format!("{REDACTED_HOST} connected"));
        assert!(!ipv6_redacted.contains("1234:5678"));
        assert!(!ipv6_redacted.contains("0000"));

        // Suffix "http" matches start of URL with embedded userinfo.
        let url_redacted = redactor.redact_with_extra_and_truncation(
            "http://svcuser:topsecretpass@proxy.example:8080/ok",
            &extra,
            false,
            true,
        );
        assert!(
            !url_redacted.contains("topsecretpass"),
            "URL password tail leaked: {url_redacted}"
        );
        assert!(
            !url_redacted.contains("svcuser"),
            "URL username leaked: {url_redacted}"
        );
    }

    #[test]
    fn mixed_ipv4_embedded_ipv6_redacts_in_regular_and_left_truncated_outputs() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["2001:db8::192.0.2.1", "::ffff:192.0.2.9"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["prefix_2001".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        // Regular output with mixed IPv6 and trailing sentence period.
        let regular = redactor.redact_with_extra(
            "peer=2001:db8::192.0.2.1. mapped=::ffff:192.0.2.9 ok",
            &extra,
            false,
        );
        assert!(
            !regular.contains("192.0.2.1") && !regular.contains("192.0.2.9"),
            "mixed IPv6 leaked in regular output: {regular}"
        );
        assert!(regular.contains(&format!("peer={REDACTED_HOST_IP}.")));
        assert!(regular.contains(&format!("mapped={REDACTED_HOST_IP} ok")));

        // Left-truncated output where suffix "2001" overlaps mixed IPv6 "2001:db8::192.0.2.1".
        let left_trunc = redactor.redact_with_extra_and_truncation(
            "2001:db8::192.0.2.1 connected",
            &extra,
            false,
            true,
        );
        assert_eq!(left_trunc, format!("{REDACTED_HOST} connected"));
        assert!(!left_trunc.contains("192.0.2.1"));
        assert!(!left_trunc.contains("db8"));
    }

    #[test]
    fn mixed_ipv6_redacts_whole_before_standalone_ipv4_and_terminal_scrubs_trailing_cred_prefix() {
        // Simultaneous standalone IPv4 + mixed IPv4-embedded IPv6 + overlapping CIDRs.
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &["192.0.2.0/24", "::ffff:192.0.2.0/120"],
            &["192.0.2.1", "::ffff:192.0.2.1"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["u900:super_secret_token".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        let out = redactor.redact_with_extra(
            "v6=::ffff:192.0.2.1 v4=192.0.2.1 cidr6=::ffff:192.0.2.0/120 cidr4=192.0.2.0/24",
            &extra,
            false,
        );
        assert_eq!(
            out,
            format!(
                "v6={REDACTED_HOST_IP} v4={REDACTED_HOST_IP} cidr6={REDACTED_HOST_IP} cidr4={REDACTED_HOST_IP}"
            )
        );
        assert!(!out.contains("::ffff:"));

        // Non-detached terminal stream with truncated credential prefix on final line.
        let mut cred_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "done\nhttp://u900:super_sec".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(&mut cred_snap, &redactor, &extra, false, 0);
        assert_eq!(cred_snap.tail, format!("done\n{REDACTED_HOST_CREDENTIAL}"));
        assert!(cred_snap.truncated);
        assert_eq!(cred_snap.next_line, 3);

        // Ordinary non-newline output is preserved verbatim.
        let mut plain_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "hello world".to_string(),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(&mut plain_snap, &redactor, &extra, false, 0);
        assert_eq!(plain_snap.tail, "hello world");
        assert!(!plain_snap.truncated);
        assert_eq!(plain_snap.next_line, 2);

        // Overlapping short + long credentials: short `user:pass` must NOT split
        // trailing prefix `user:pass_ext` of `user:pass_extended`.
        let overlap_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["user:pass".to_string(), "user:pass_extended".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let mut overlap_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "ok\nuser:pass_ext".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(&mut overlap_snap, &redactor, &overlap_extra, false, 0);
        assert_eq!(overlap_snap.tail, format!("ok\n{REDACTED_HOST_CREDENTIAL}"));
        assert!(!overlap_snap.tail.contains("_ext"));
        assert!(overlap_snap.truncated);
        assert_eq!(overlap_snap.next_line, 3);

        // Leftward union: full credential `alpha-user:pass` ending at tail while
        // `user:pass_beta` also exists must pull the cut left to cover `alpha-`.
        let leftward_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["alpha-user:pass".to_string(), "user:pass_beta".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let mut leftward_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "ok alpha-user:pass".to_string(),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(
            &mut leftward_snap,
            &redactor,
            &leftward_extra,
            false,
            0,
        );
        assert_eq!(leftward_snap.tail, format!("ok {REDACTED_HOST_CREDENTIAL}"));
        assert!(!leftward_snap.tail.contains("alpha-"));
        assert!(leftward_snap.truncated);
        assert_eq!(leftward_snap.next_line, 2);

        // Left-intact (`truncated=false`) + `right_detached=true` must NOT falsely
        // trigger left-truncation suffix scrubbing on line 1.
        let mut right_only_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "pass ok\npartial_secret".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: None,
            right_detached: true,
        };
        redact_stream_snapshot_with_options(
            &mut right_only_snap,
            &redactor,
            &overlap_extra,
            false,
            0,
        );
        assert_eq!(
            right_only_snap.tail,
            format!("pass ok\n{REDACTED_HOST_CREDENTIAL}")
        );
        assert!(right_only_snap.truncated);
        assert_eq!(right_only_snap.next_line, 3);

        // Bracketed IPv6 URL without userinfo (`http://[2001:db8::5]`) is NOT
        // misclassified as an unclosed `user:pass` authority.
        let mut ipv6_url_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "http://[2001:db8::5]".to_string(),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(
            &mut ipv6_url_snap,
            &redactor,
            &overlap_extra,
            false,
            0,
        );
        assert_eq!(ipv6_url_snap.tail, "http://[2001:db8::5]");
        assert!(!ipv6_url_snap.truncated);

        // Date/TZ-context standalone timezone offset (`+05:30`) overlapping a
        // trailing credential prefix (`30-end` of `30-end:fixture`) must pull
        // the leftward union cut to cover `+05:30` completely.
        let tz_redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &[],
            &[],
            Some("IST"),
            Some(5 * 3600 + 30 * 60),
        );
        let tz_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["30-end:fixture".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let mut tz_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "TZ=+05:30-end".to_string(),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(&mut tz_snap, &tz_redactor, &tz_extra, false, 0);
        assert_eq!(tz_snap.tail, format!("TZ={REDACTED_HOST_CREDENTIAL}"));
        assert!(!tz_snap.tail.contains("+05:"));
        assert!(tz_snap.truncated);

        // Single-line double-edge truncation: left suffix `tag:+05` overlaps
        // `+05:30` while right prefix `TZ=fixture` would otherwise erase `TZ=`
        // if applied first. Computing both cuts + TZ context on the original
        // unrewritten text must redact both `+05:30` and `TZ=fixture`.
        let double_edge_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["fixture:tag:+05".to_string(), "TZ=fixture:pass".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let mut double_edge_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "tag:+05:30 TZ=fixture".to_string(),
            first_retained_line: 5,
            next_line: 6,
            truncated: true,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot_with_options(
            &mut double_edge_snap,
            &tz_redactor,
            &double_edge_extra,
            false,
            0,
        );
        assert!(
            !double_edge_snap.tail.contains("+05") && !double_edge_snap.tail.contains(":30"),
            "double-edge timezone offset leaked: {}",
            double_edge_snap.tail
        );
        assert!(
            !double_edge_snap.tail.contains("TZ=fixture"),
            "double-edge right credential leaked: {}",
            double_edge_snap.tail
        );

        // Full credential containing `TZ=` redacted in step 0 must preserve
        // original line timezone context so standalone `+05:30` on the same
        // line is still redacted.
        let full_cred_tz = tz_redactor.redact_with_extra(
            "TZ=fixture:pass offset=+05:30",
            &double_edge_extra,
            false,
        );
        assert_eq!(
            full_cred_tz,
            format!("{REDACTED_HOST} offset={REDACTED_HOST_TZ}")
        );

        // Full credential partially overlapping a standalone timezone offset:
        // `"TZ=fixture:+05"` (`[0..14)`) overlaps `"+05:30"` (`[11..17)`);
        // interval union on original input merges them into `[0..17)` with
        // zero `:30` or `+05` leakage.
        let overlap_tz_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["TZ=fixture:+05".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let overlap_tz_out =
            tz_redactor.redact_with_extra("TZ=fixture:+05:30", &overlap_tz_extra, false);
        assert_eq!(overlap_tz_out, REDACTED_HOST);
        assert!(!overlap_tz_out.contains(":30") && !overlap_tz_out.contains("+05"));

        // Multiline credential spanning `\n` must not shift line indices or
        // lose original line 2's `TZ=` context for `IST` and `+05:30`.
        let multiline_cred_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["fixture:part\nTZ=demo".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let multiline_out = tz_redactor.redact_with_extra(
            "fixture:part\nTZ=demo abbr=IST offset=+05:30",
            &multiline_cred_extra,
            false,
        );
        assert_eq!(
            multiline_out,
            format!("{REDACTED_HOST} abbr={REDACTED_HOST_TZ} offset={REDACTED_HOST_TZ}")
        );
        assert!(!multiline_out.contains("IST") && !multiline_out.contains("+05:30"));

        // Hostname matching interface keywords (`inet`, `ether`) must not prevent
        // uncollected interface addresses/prefixes or MACs from being redacted.
        let iface_redactor = HostFingerprintRedactor::from_fingerprints(
            &["inet", "ether"],
            &[],
            &[],
            &[],
            None,
            None,
        );
        let iface_out = iface_redactor.redact_with_extra(
            "inet 192.0.2.10/24\nether aa:bb:cc:dd:ee:ff",
            &ExtraProxyFingerprints::default(),
            false,
        );
        assert_eq!(
            iface_out,
            format!("{REDACTED_HOST} {REDACTED_HOST_IP}\n{REDACTED_HOST} {REDACTED_HOST_IP}")
        );
        assert!(!iface_out.contains("192.0.2.10") && !iface_out.contains("/24"));
        assert!(!iface_out.contains("aa:bb:cc:dd:ee:ff"));

        // Non-canonical and IPv4-embedded IPv6 directly adjacent to credentials
        // (left, right, and sandwiched) must all be redacted without residual fragments.
        let adj_redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["2001:db8::42", "::ffff:192.0.2.10"],
            &[],
            None,
            None,
        );
        let adj_extra = ExtraProxyFingerprints {
            proxy_credentials: vec![
                "user:abc".to_string(),
                "abc:pass".to_string(),
                "def:pass".to_string(),
            ],
            ..ExtraProxyFingerprints::default()
        };
        assert_eq!(
            adj_redactor.redact_with_extra("user:abc2001:0db8::42", &adj_extra, false),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}")
        );
        assert_eq!(
            adj_redactor.redact_with_extra("2001:0db8::42abc:pass", &adj_extra, false),
            format!("{REDACTED_HOST_IP}{REDACTED_HOST}")
        );
        assert_eq!(
            adj_redactor.redact_with_extra("user:abc2001:0db8::42def:pass", &adj_extra, false),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}{REDACTED_HOST}")
        );
        assert_eq!(
            adj_redactor.redact_with_extra("user:abc::ffff:192.0.2.10", &adj_extra, false),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}")
        );

        // Tab-delimited interface output and standalone `addr:` / `Bcast:` lines.
        let tab_iface_out = iface_redactor.redact_with_extra(
            "inet\t192.0.2.10/24\nether\taa:bb:cc:dd:ee:ff\naddr:192.0.2.10 Bcast:192.0.2.255",
            &ExtraProxyFingerprints::default(),
            false,
        );
        assert_eq!(
            tab_iface_out,
            format!(
                "{REDACTED_HOST}\t{REDACTED_HOST_IP}\n{REDACTED_HOST}\t{REDACTED_HOST_IP}\naddr:{REDACTED_HOST_IP} Bcast:{REDACTED_HOST_IP}"
            )
        );

        // Short 2-3 char compressed IPv6 (`::a`, `a::`) adjacent to credentials.
        let short_v6_redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["::a", "a::", "2001:db8::42"],
            &[],
            None,
            None,
        );
        assert_eq!(
            short_v6_redactor.redact_with_extra("user:abc::A", &adj_extra, false),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}")
        );
        assert_eq!(
            short_v6_redactor.redact_with_extra("::Adef:pass", &adj_extra, false),
            format!("{REDACTED_HOST_IP}{REDACTED_HOST}")
        );
        assert_eq!(
            short_v6_redactor.redact_with_extra("user:abca::def:pass", &adj_extra, false),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}{REDACTED_HOST}")
        );

        // Linear-time stress test: 32 KiB dense hex/colon string with thousands
        // of adjacent cut points plus embedded `::A` and `2001:0db8::42`.
        let dense_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["a:b".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let dense_prefix = "a:b".repeat(5_400); // ~16.2 KiB
        let dense_input = format!("{dense_prefix}::A{dense_prefix}2001:0db8::42");
        let started = std::time::Instant::now();
        let dense_out = short_v6_redactor.redact_with_extra(&dense_input, &dense_extra, false);
        let elapsed = started.elapsed();
        assert!(
            !dense_out.contains("::A") && !dense_out.contains("2001:0db8::42"),
            "dense cut IPv6 leaked"
        );
        assert!(
            dense_out.contains(REDACTED_HOST_IP),
            "expected IPv6 placeholder in dense output"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "dense cut IPv6 scan took too long: {elapsed:?}"
        );

        // Long 44-byte non-canonical IPv6 followed by `...` ellipsis (47 bytes
        // total before dot stripping) both standalone and adjacent to credentials.
        let ellipsis_v6_redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["2001:db8::198.51.100.100"],
            &[],
            None,
            None,
        );
        assert_eq!(
            ellipsis_v6_redactor.redact_with_extra(
                "2001:0db8:0000:0000:0000:0000:198.51.100.100...",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            format!("{REDACTED_HOST_IP}...")
        );
        assert_eq!(
            ellipsis_v6_redactor.redact_with_extra(
                "user:abc2001:0db8:0000:0000:0000:0000:198.51.100.100...",
                &adj_extra,
                false,
            ),
            format!("{REDACTED_HOST}{REDACTED_HOST_IP}...")
        );

        // Vertical tab (`\x0B`) interface separator + exact token matching so
        // ordinary English `"cabinet peer 192.0.2.10"` is NOT falsely redacted.
        let empty_redactor =
            HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        assert_eq!(
            empty_redactor.redact_with_extra(
                "inet\x0B192.0.2.10/24\nether\x0Baa:bb:cc:dd:ee:ff",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            format!("inet\x0B{REDACTED_HOST_IP}\nether\x0B{REDACTED_HOST_IP}")
        );
        assert_eq!(
            empty_redactor.redact_with_extra(
                "cabinet peer 192.0.2.10",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            "cabinet peer 192.0.2.10"
        );
        assert_eq!(
            empty_redactor.redact_with_extra(
                "    inet 192.0.2.10 peer 192.0.2.11/32 brd 192.0.2.255 scope global eth0",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            format!(
                "    inet {REDACTED_HOST_IP} peer {REDACTED_HOST_IP} brd {REDACTED_HOST_IP} scope global eth0"
            )
        );
        assert_eq!(
            empty_redactor.redact_with_extra(
                "addr:192.0.2.10 peer 192.0.2.11\naddr:192.0.2.10 P-t-P:192.0.2.11 Mask:255.255.255.0",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            format!(
                "addr:{REDACTED_HOST_IP} peer {REDACTED_HOST_IP}\naddr:{REDACTED_HOST_IP} P-t-P:{REDACTED_HOST_IP} Mask:{REDACTED_HOST_IP}"
            )
        );
        // Loopback/unspecified `addr:` / `Mask:` still establishes interface-line
        // context so peer addresses on the same line are redacted while loopback stays intact.
        assert_eq!(
            empty_redactor.redact_with_extra(
                "addr:127.0.0.1 peer 192.0.2.11\naddr:::1 peer 2001:db8::2\nMask:0.0.0.0 peer 192.0.2.12",
                &ExtraProxyFingerprints::default(),
                false,
            ),
            format!(
                "addr:127.0.0.1 peer {REDACTED_HOST_IP}\naddr:::1 peer {REDACTED_HOST_IP}\nMask:0.0.0.0 peer {REDACTED_HOST_IP}"
            )
        );

        // Multi-token dense-cut Θ(N) test: thousands of whitespace-separated
        // failing hex/colon tokens with embedded credential cuts + trailing IPv6s.
        let multi_tok_input = format!("{} user:abc::A 2001:0db8::42", "a:b:c:d:e:f ".repeat(2_700));
        let multi_extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["a:b".to_string(), "user:abc".to_string()],
            ..ExtraProxyFingerprints::default()
        };
        let multi_started = std::time::Instant::now();
        let multi_out = short_v6_redactor.redact_with_extra(&multi_tok_input, &multi_extra, false);
        assert!(
            !multi_out.contains("::A") && !multi_out.contains("2001:0db8::42"),
            "multi-token dense-cut IPv6 leaked"
        );
        assert!(
            multi_started.elapsed() < std::time::Duration::from_secs(2),
            "multi-token dense-cut scan took too long"
        );
    }

    #[test]
    fn drain_output_chunks_terminal_pre_trim_evicts_stale_tail_and_scrubs_split_credential() {
        use crate::zxcz_runner::execution_io::{drain_and_join_reader_threads_until, OutputChunk};
        use crate::zxcz_runner::job_manager::append_runner_stream_with_pre_trim;
        use std::sync::mpsc;

        let redactor = HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        let cred = format!("u900:{}", "Q".repeat(895));
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec![cred.clone()],
            ..ExtraProxyFingerprints::default()
        };

        // Pre-existing retained tail from earlier running polls.
        let mut stream = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: "earlier-line-1\nearlier-line-2\n".to_string(),
            first_retained_line: 1,
            next_line: 3,
            truncated: false,
            total_bytes: Some(30),
            ..Default::default()
        };

        // Terminal drain receives >64 KiB: prefix lines + split 900B credential at the 64 KiB
        // cut boundary + repeated full 900B credentials that shrink dramatically after redaction.
        let (tx, rx) = mpsc::sync_channel::<OutputChunk>(64);
        let pad_lines = "old-log-line\n".repeat(100); // 1_300 bytes
        let repeated_creds = format!("{cred}\n").repeat(73); // 65_773 bytes -> 64 KiB cut splits cred #1 at offset 251
        let combined = format!("{pad_lines}{repeated_creds}terminal-done\n");
        let producer = std::thread::spawn(move || {
            for chunk in combined.as_bytes().chunks(8 * 1024) {
                tx.send(OutputChunk::Stdout(
                    String::from_utf8(chunk.to_vec()).unwrap(),
                ))
                .unwrap();
            }
        });

        let mut out = String::new();
        let mut err = String::new();
        let (detached, total_stats) = drain_and_join_reader_threads_until(
            vec![producer],
            &rx,
            &mut out,
            &mut err,
            std::time::Instant::now() + std::time::Duration::from_secs(2),
        );
        assert_eq!(detached, 0);
        assert!(
            total_stats.stdout.pre_truncated,
            "expected terminal drain to pre-trim >64 KiB stdout"
        );
        assert!(out.len() <= zxcz_core::runner_protocol::JOB_SNAPSHOT_STREAM_MAX_BYTES);

        append_runner_stream_with_pre_trim(
            &mut stream,
            Some(&out),
            total_stats.stdout.pre_truncated,
            total_stats.stdout.dropped_newlines,
            total_stats.stdout.dropped_bytes,
        );
        assert!(
            stream.truncated,
            "pre-trimmed terminal drain must force stream.truncated = true"
        );
        assert!(
            !stream.tail.contains("earlier-line-1"),
            "stale pre-existing tail must be evicted to prevent internal truncation seams"
        );
        assert!(
            stream.first_retained_line > 3,
            "first_retained_line must advance past evicted and dropped lines"
        );

        redact_stream_snapshot(&mut stream, &redactor, &extra, false);
        assert!(
            !stream.tail.contains("QQQQQQ"),
            "no credential fragment may survive terminal redaction: {}",
            &stream.tail[..stream.tail.len().min(200)]
        );
        assert!(stream.tail.ends_with("terminal-done\n"));
        assert_eq!(
            stream.next_line,
            stream.first_retained_line + stream.tail.lines().count()
        );
    }

    #[test]
    fn host_identity_env_filter_strips_host_vars_and_keeps_toolchain_and_ssh_agent() {
        for stripped in [
            "HOSTNAME",
            "HOST",
            "USER",
            "LOGNAME",
            "SSH_CLIENT",
            "SSH_CONNECTION",
            "SSH_TTY",
            "DISPLAY",
            "XDG_SESSION_ID",
            "XDG_SESSION_TYPE",
        ] {
            assert!(
                is_host_identity_env_key(stripped),
                "expected stripped: {stripped}"
            );
        }
        for kept in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "ANDROID_HOME",
            "JAVA_HOME",
            "GRADLE_USER_HOME",
            "NO_PROXY",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "SSH_AUTH_SOCK",
        ] {
            assert!(!is_host_identity_env_key(kept), "expected kept: {kept}");
        }
    }
}
