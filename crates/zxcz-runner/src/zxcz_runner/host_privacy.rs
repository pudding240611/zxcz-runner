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
    probe_linux_namespace_isolation_detailed, LinuxNamespaceConfig, LinuxNamespaceProbeError,
    LinuxNamespaceUnavailableReason, SpawnOptions,
};
use zxcz_runner_config::{HostPrivacyConfig, HostPrivacyOsIsolation, DEFAULT_MAX_OUTPUT_BYTES};

pub(crate) const REDACTED_HOST_IP: &str = "<redacted-host-ip>";
pub(crate) const REDACTED_HOST: &str = "<redacted-host>";
pub(crate) const REDACTED_HOST_TZ: &str = "<redacted-host-tz>";
pub(crate) const REDACTED_HOST_CREDENTIAL: &str = "[REDACTED_CREDENTIAL]";
pub(crate) const REDACTED_EXTRA: &str = "[redacted]";
pub(crate) const NETWORK_PROBE_COMMAND_BLOCKED_ERROR: &str =
    "network_probe_command_blocked: command blocked by sandbox network and host probe policy";
pub(crate) const STREAMING_REDACTION_ROLLING_TAIL_BYTES: usize = 4096;
pub(crate) const NEUTRAL_GIT_CONFIG_PARAMETERS: &str =
    "'log.date=iso-strict-local' 'blame.date=iso-strict-local'";
const MIN_EXTRA_REDACT_PATTERN_CHARS: usize = 4;
const MAX_STREAM_HOLDBACK_ENTRIES: usize = 2048;

#[derive(Default)]
struct JobStreamPrivacyState {
    live_retained_jobs: BTreeSet<String>,
    published_next_lines: HashMap<(String, bool), usize>,
    stream_holdbacks: HashMap<(String, bool), String>,
    stream_holdback_order: std::collections::VecDeque<(String, bool)>,
}

static JOB_STREAM_PRIVACY_STATE: OnceLock<RwLock<JobStreamPrivacyState>> = OnceLock::new();
static ACTIVE_LINUX_CGROUP_RO_ISOLATED: OnceLock<bool> = OnceLock::new();

fn job_stream_privacy_state() -> &'static RwLock<JobStreamPrivacyState> {
    JOB_STREAM_PRIVACY_STATE.get_or_init(|| RwLock::new(JobStreamPrivacyState::default()))
}

fn remove_stream_holdback_locked(
    guard: &mut JobStreamPrivacyState,
    key: &(String, bool),
) -> Option<String> {
    let removed = guard.stream_holdbacks.remove(key);
    if removed.is_some() {
        guard.stream_holdback_order.retain(|k| k != key);
    }
    removed
}

fn store_stream_holdback_locked(
    guard: &mut JobStreamPrivacyState,
    key: (String, bool),
    value: String,
) {
    if value.is_empty() {
        remove_stream_holdback_locked(guard, &key);
        return;
    }
    let is_new = !guard.stream_holdbacks.contains_key(&key);
    if is_new {
        while guard.stream_holdbacks.len() >= MAX_STREAM_HOLDBACK_ENTRIES {
            let Some(evict) = guard.stream_holdback_order.pop_front() else {
                break;
            };
            guard.stream_holdbacks.remove(&evict);
        }
        guard.stream_holdback_order.push_back(key.clone());
    }
    guard.stream_holdbacks.insert(key, value);
}

#[cfg(test)]
fn stream_holdback_len_for_test(job_id: &str, is_stderr: bool) -> Option<usize> {
    job_stream_privacy_state().read().ok().and_then(|g| {
        g.stream_holdbacks
            .get(&(job_id.to_string(), is_stderr))
            .map(String::len)
    })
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
        let stdout_key = (job_id.to_string(), false);
        let stderr_key = (job_id.to_string(), true);
        guard.published_next_lines.remove(&stdout_key);
        guard.published_next_lines.remove(&stderr_key);
        remove_stream_holdback_locked(&mut guard, &stdout_key);
        remove_stream_holdback_locked(&mut guard, &stderr_key);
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
    "SUDO_USER",
    "SUDO_UID",
    "SUDO_GID",
    "SUDO_COMMAND",
    "REMOTEHOST",
    "MAIL",
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DESKTOP_SESSION",
    "GDMSESSION",
    "GNOME_DESKTOP_SESSION_ID",
    "KDE_FULL_SESSION",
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

/// Return the validated neutral timezone configured in `[host_privacy]`
/// (falling back safely to `"UTC"` if an unvalidated in-memory struct is empty
/// or malformed).
pub(crate) fn effective_neutral_timezone(privacy: &HostPrivacyConfig) -> &str {
    zxcz_runner_config::effective_host_privacy_timezone(&privacy.timezone)
}

fn is_locale_env_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("LANGUAGE")
        || key
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("LC_"))
}

/// Apply `[host_privacy]` environment neutralization to a `std::process::Command`.
pub(crate) fn apply_host_privacy_env_to_command(cmd: &mut Command, privacy: &HostPrivacyConfig) {
    if privacy.strip_host_env {
        for key in HOST_IDENTITY_ENV_KEYS {
            cmd.env_remove(key);
        }
    }
    if privacy.strip_host_env || privacy.neutralize_timezone {
        for (key, _) in std::env::vars_os() {
            if key.to_str().is_some_and(|name| {
                (privacy.strip_host_env && is_host_identity_env_key(name))
                    || (privacy.neutralize_timezone && is_locale_env_key(name))
            }) {
                cmd.env_remove(key);
            }
        }
    }
    if privacy.neutralize_timezone {
        let configured_locale_keys: Vec<_> = cmd
            .get_envs()
            .filter(|(key, value)| value.is_some() && key.to_str().is_some_and(is_locale_env_key))
            .map(|(key, _)| key.to_owned())
            .collect();
        for key in configured_locale_keys {
            cmd.env_remove(key);
        }
        cmd.env("TZ", effective_neutral_timezone(privacy));
        cmd.env("LC_ALL", "C.UTF-8");
        cmd.env("LANG", "C.UTF-8");
        cmd.env("GIT_CONFIG_PARAMETERS", NEUTRAL_GIT_CONFIG_PARAMETERS);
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
        env.retain(|key, _| !is_locale_env_key(key));
        env.insert(
            "TZ".to_string(),
            effective_neutral_timezone(privacy).to_string(),
        );
        env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
        env.insert("LANG".to_string(), "C.UTF-8".to_string());
        env.insert(
            "GIT_CONFIG_PARAMETERS".to_string(),
            NEUTRAL_GIT_CONFIG_PARAMETERS.to_string(),
        );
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

/// Extra proxy fingerprints extracted from `[shell.env]` and `[shell.profiles.*.env]`,
/// plus operator-configured `host_privacy.redact_extra_patterns`.
#[derive(Debug, Clone, Default)]
struct ExtraProxyFingerprints {
    proxy_credentials: Vec<String>,
    hostnames: Vec<String>,
    cidrs: Vec<String>,
    ipv4s: Vec<String>,
    ipv6s: Vec<String>,
    ipv6_addrs: Vec<Ipv6Addr>,
    extra_patterns: Vec<String>,
    neutral_timezone: Option<String>,
}

fn normalize_extra_redact_patterns(raw: &[String]) -> Vec<String> {
    let mut seen_lower = BTreeSet::new();
    let mut patterns = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.chars().count() < MIN_EXTRA_REDACT_PATTERN_CHARS {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if seen_lower.insert(lower) {
            patterns.push(trimmed.to_string());
        }
    }
    patterns.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    patterns
}

fn effective_extra_for_privacy(privacy: &HostPrivacyConfig) -> ExtraProxyFingerprints {
    let mut extra = extra_proxy_lock()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    if !privacy.redact_extra_patterns.is_empty() {
        let mut combined = extra.extra_patterns;
        combined.extend(privacy.redact_extra_patterns.iter().cloned());
        extra.extra_patterns = normalize_extra_redact_patterns(&combined);
    }
    if privacy.neutralize_timezone {
        extra.neutral_timezone = Some(effective_neutral_timezone(privacy).to_string());
    }
    extra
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
    let normalized_extra = normalize_extra_redact_patterns(&privacy.redact_extra_patterns);
    RUNTIME_REDACT_ENABLED.store(
        privacy.redact_host_fingerprints || !normalized_extra.is_empty(),
        Ordering::Release,
    );
    if let Ok(mut guard) = active_host_privacy_lock().write() {
        *guard = privacy.clone();
    }
    register_config_proxy_fingerprints(shell);
    if let Ok(mut guard) = extra_proxy_lock().write() {
        guard.extra_patterns = normalized_extra;
        guard.neutral_timezone = privacy
            .neutralize_timezone
            .then(|| effective_neutral_timezone(privacy).to_string());
    }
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
            &extra.extra_patterns,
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
        let extra_patterns = std::mem::take(&mut guard.extra_patterns);
        let neutral_timezone = guard.neutral_timezone.take();
        *guard = ExtraProxyFingerprints {
            proxy_credentials: sort_desc(proxy_credentials),
            hostnames: sort_desc(hostnames),
            cidrs: sort_desc(cidrs),
            ipv4s: sort_desc(ipv4s),
            ipv6s: sort_desc(ipv6s),
            ipv6_addrs,
            extra_patterns,
            neutral_timezone,
        };
    }
}

/// Freeze startup host fingerprints before any timezone neutralization occurs.
pub(crate) fn init_host_privacy_fingerprints() {
    let _ = global_host_redactor();
}

fn env_requires_os_isolation() -> bool {
    matches!(
        std::env::var("ZXCZ_RUNNER_REQUIRE_OS_ISOLATION")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

/// Evaluate and initialize Linux OS-level namespace isolation at Runner startup.
pub(crate) fn init_os_isolation(privacy: &HostPrivacyConfig) -> Result<HostPrivacyTier, String> {
    #[cfg(target_os = "linux")]
    zxcz_process::linux_namespace::probe_linux_stage2_seccomp().map_err(|error| {
        format!(
            "{} ({})",
            error.remediation_hint(),
            error.diagnostic_summary()
        )
    })?;

    let mut effective_privacy = privacy.clone();
    if env_requires_os_isolation() {
        effective_privacy.os_isolation = HostPrivacyOsIsolation::Required;
    }
    if effective_privacy.os_isolation == HostPrivacyOsIsolation::Off {
        let _ = ACTIVE_LINUX_NAMESPACE.set(None);
        return Ok(software_host_privacy_tier(&effective_privacy));
    }
    let ns_timezone = if effective_privacy.neutralize_timezone {
        effective_neutral_timezone(&effective_privacy)
    } else {
        zxcz_runner_config::DEFAULT_HOST_PRIVACY_TIMEZONE
    };
    match prepare_and_probe_linux_namespace(ns_timezone) {
        Ok(ns) => {
            let _ = ACTIVE_LINUX_NAMESPACE.set(Some(ns));
            let tier = effective_host_privacy_tier(&effective_privacy);
            eprintln!(
                "zxcz-runner host_privacy: Linux OS namespace isolation active (tier={tier:?}, scope=linux_user_uts_mount_shared_net_pid)"
            );
            Ok(tier)
        }
        Err(error) => {
            let _ = ACTIVE_LINUX_NAMESPACE.set(None);
            resolve_os_isolation_probe_error(&effective_privacy, error)
        }
    }
}

#[cfg(test)]
pub(crate) fn resolve_os_isolation_failure(
    privacy: &HostPrivacyConfig,
    reason: LinuxNamespaceUnavailableReason,
) -> Result<HostPrivacyTier, String> {
    resolve_os_isolation_probe_error(
        privacy,
        LinuxNamespaceProbeError::new(reason, "probe", None, None),
    )
}

pub(crate) fn resolve_os_isolation_probe_error(
    privacy: &HostPrivacyConfig,
    error: LinuxNamespaceProbeError,
) -> Result<HostPrivacyTier, String> {
    let summary = error.diagnostic_summary();
    let hint = error.remediation_hint();
    match privacy.os_isolation {
        HostPrivacyOsIsolation::Required => Err(format!(
            "host_privacy.os_isolation = \"required\" cannot be satisfied on this host ({summary}); \
             {hint}; refusing to start (set host_privacy.os_isolation = \"auto\" or enable unprivileged Linux user namespaces)"
        )),
        HostPrivacyOsIsolation::Auto => {
            let fallback = software_host_privacy_tier(privacy);
            eprintln!(
                "zxcz-runner host_privacy: Linux OS namespace isolation unavailable ({summary}); \
                 {hint}; falling back to tier={fallback:?}"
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

/// Require Stage 2 even for internal helpers that do not opt into namespace
/// isolation or a job cgroup.
pub(crate) fn stage2_spawn_options() -> SpawnOptions {
    let options = SpawnOptions::new();
    #[cfg(target_os = "linux")]
    let options = options.with_required_linux_seccomp();
    options
}

/// Return process spawn options reflecting active Linux namespace isolation
/// and optional rootless cgroups v2 hard caps.
///
/// When Linux user/mount namespaces are active, attaches cgroups v2 caps only
/// if the startup probe confirmed read-only `/sys/fs/cgroup` isolation works
/// inside the child mount namespace. When `unshare` is unavailable (e.g.,
/// restricted containers), still attaches cgroups v2 caps directly because
/// cgroups v2 attachment is decoupled from `unshare` and strict Landlock
/// allowlisting prevents access to `/sys/fs/cgroup`.
pub(crate) fn active_spawn_options() -> SpawnOptions {
    let options = stage2_spawn_options();
    match ACTIVE_LINUX_NAMESPACE.get().and_then(Option::as_ref) {
        Some(ns) => {
            let options = options.with_linux_namespace(Arc::clone(ns));
            if ACTIVE_LINUX_CGROUP_RO_ISOLATED
                .get()
                .copied()
                .unwrap_or(false)
            {
                options.with_linux_cgroup_limits(zxcz_process::LinuxCgroupLimits::default())
            } else {
                options
            }
        }
        None => {
            #[cfg(target_os = "linux")]
            {
                options.with_linux_cgroup_limits(zxcz_process::LinuxCgroupLimits::default())
            }
            #[cfg(not(target_os = "linux"))]
            {
                options
            }
        }
    }
}

/// Return process spawn options for a Linux job with active namespace masking
/// plus default `BestEffort` Landlock filesystem confinement scoped to the
/// authorized `writable_roots` and system `/tmp`.
///
/// Degrades smoothly ONLY when the kernel/container lacks Landlock ABI support
/// (`!landlock.is_active()`). Any real preparation error (such as failing to
/// open an authorized writable root) is propagated fail-closed so the job is
/// never started unprotected.
pub(crate) fn active_job_spawn_options(
    writable_roots: &[std::path::PathBuf],
) -> std::io::Result<SpawnOptions> {
    let options = active_spawn_options();
    #[cfg(target_os = "linux")]
    {
        let mut roots: Vec<std::path::PathBuf> = writable_roots
            .iter()
            .filter(|p| p.is_absolute() && p.exists())
            .cloned()
            .collect();
        let tmp = std::path::PathBuf::from("/tmp");
        if tmp.exists() && !roots.iter().any(|p| p == &tmp) {
            roots.push(tmp);
        }
        let env_tmp = std::env::temp_dir();
        if env_tmp.is_absolute() && env_tmp.exists() && !roots.iter().any(|p| p == &env_tmp) {
            roots.push(env_tmp);
        }
        if !roots.is_empty() {
            let root_refs: Vec<&std::path::Path> =
                roots.iter().map(std::path::PathBuf::as_path).collect();
            #[cfg(test)]
            let extra_ro: Vec<std::path::PathBuf> = {
                let test_exec_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/test-executables");
                std::fs::canonicalize(&test_exec_dir).into_iter().collect()
            };
            #[cfg(not(test))]
            let extra_ro: Vec<std::path::PathBuf> = Vec::new();
            let extra_ro_refs: Vec<&std::path::Path> =
                extra_ro.iter().map(std::path::PathBuf::as_path).collect();
            let landlock = zxcz_process::PreparedLandlockSandbox::prepare_with_read_only_roots(
                &root_refs,
                &extra_ro_refs,
                zxcz_process::SandboxEnforcementMode::BestEffort,
            )?;
            if landlock.is_active() {
                return Ok(options.with_linux_landlock(Arc::new(landlock)));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = writable_roots;
    Ok(options)
}

fn prepare_and_probe_linux_namespace(
    timezone: &str,
) -> Result<Arc<LinuxNamespaceConfig>, LinuxNamespaceProbeError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = timezone;
        Err(LinuxNamespaceProbeError::new(
            LinuxNamespaceUnavailableReason::UnsupportedPlatform,
            "platform",
            None,
            None,
        ))
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;

        let tempdir = tempfile::Builder::new()
            .prefix("zxcz-runner-sandbox-")
            .tempdir()
            .map_err(|err| {
                LinuxNamespaceProbeError::new(
                    LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
                    "stage_tempdir",
                    err.raw_os_error(),
                    None,
                )
            })?;
        let dir = tempdir.path().to_path_buf();
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

        let stage_etc = dir.join("etc-stage");
        std::fs::create_dir(&stage_etc).map_err(|err| {
            LinuxNamespaceProbeError::new(
                LinuxNamespaceUnavailableReason::MountNamespaceUnavailable,
                "stage_etc_dir",
                err.raw_os_error(),
                None,
            )
        })?;

        let cfg = LinuxNamespaceConfig::prepare_with_timezone(Some(&stage_etc), timezone).map_err(
            |_| {
                LinuxNamespaceProbeError::new(
                    LinuxNamespaceUnavailableReason::ProbeFailed,
                    "prepare_config",
                    None,
                    None,
                )
            },
        )?;

        probe_linux_namespace_isolation_detailed(&cfg)?;
        let cgroup_ro_isolated = zxcz_process::probe_linux_namespace_cgroup_ro_isolated(&cfg);
        let _ = ACTIVE_LINUX_CGROUP_RO_ISOLATED.set(cgroup_ro_isolated);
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

/// Redact both capture boundaries on the original text before folding or
/// persisting a shell log. Replacements can otherwise obscure an overlapping
/// credential that reaches an unterminated right edge.
pub(crate) fn redact_shell_capture(
    text: &str,
    left_truncated: bool,
    persisting_log: bool,
) -> String {
    let extra = effective_extra_for_privacy(&active_host_privacy_config());
    global_host_redactor()
        .redact_with_extra_and_edge_cuts(text, &extra, false, left_truncated, true, persisting_log)
        .0
}

fn collect_command_log_auth_spans(text: &str, priority: u8, spans: &mut Vec<RedactSpan>) {
    for (separator, _) in text.match_indices("://") {
        let authority_start = separator + 3;
        if let Some(end) = url_userinfo_end(text, authority_start) {
            spans.push(RedactSpan {
                start: authority_start,
                end,
                priority,
                placeholder: REDACTED_HOST_CREDENTIAL,
            });
        }
    }

    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let end = offset + line.trim_end_matches(['\r', '\n']).len();
        let lower = line.to_ascii_lowercase();
        if let Some(start) = lower.find("authorization:") {
            spans.push(RedactSpan {
                start: offset + start + "authorization:".len(),
                end,
                priority,
                placeholder: REDACTED_HOST_CREDENTIAL,
            });
        } else if !line.ends_with('\n') {
            // An unfinished URL authority can be ambiguous, including a
            // numeric password that looks like a port.
            const AUTH_MARKERS: &[&str] = &[
                "http://",
                "https://",
                "socks5h://",
                "socks5://",
                "socks4://",
                "socks://",
                "ws://",
                "wss://",
                "ftp://",
                "bearer ",
                "basic ",
                "proxy=",
            ];
            if let Some(cut) = AUTH_MARKERS
                .iter()
                .filter_map(|marker| lower.find(marker))
                .min()
            {
                spans.push(RedactSpan {
                    start: offset + cut,
                    end,
                    priority,
                    placeholder: REDACTED_HOST_CREDENTIAL,
                });
            }
        }
        offset += line.len();
    }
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
    let extra = effective_extra_for_privacy(privacy);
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
                    if let Some(stripped) = zone
                        .strip_prefix("posix/")
                        .or_else(|| zone.strip_prefix("right/"))
                    {
                        record_tz_name(&mut tz_names, stripped);
                    }
                }
            }
        }
        let (tz_abbr, tz_offset_compact, tz_offset_colon) = collect_local_tz_offset();
        if let (Some(abbr), Some(compact)) = (tz_abbr.as_deref(), tz_offset_compact.as_deref()) {
            tz_combos.insert(format!("{abbr}{compact}"));
            tz_combos.insert(format!("{abbr} {compact}"));
            tz_combos.insert(format!("{abbr}, {compact}"));
            tz_combos.insert(format!("{compact} {abbr}"));
        }
        if let (Some(abbr), Some(colon)) = (tz_abbr.as_deref(), tz_offset_colon.as_deref()) {
            tz_combos.insert(format!("{abbr}{colon}"));
            tz_combos.insert(format!("{abbr} {colon}"));
            tz_combos.insert(format!("{abbr}, {colon}"));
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
            tz_combos.insert(format!("{abbr}, {compact}"));
            tz_combos.insert(format!("{compact} {abbr}"));
        }
        if let (Some(abbr), Some(colon)) = (tz_abbr.as_deref(), tz_offset_colon.as_deref()) {
            tz_combos.insert(format!("{abbr}{colon}"));
            tz_combos.insert(format!("{abbr} {colon}"));
            tz_combos.insert(format!("{abbr}, {colon}"));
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
        self.redact_with_extra_and_edge_cuts(
            input,
            extra,
            is_source_code,
            left_truncated,
            false,
            false,
        )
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
        persisting_log: bool,
    ) -> (String, bool) {
        if input.is_empty() {
            return (String::new(), false);
        }
        let (merged, all_v6, right_scrubbed) = self.collect_merged_redaction_spans(
            input,
            extra,
            is_source_code,
            left_truncated,
            right_unterminated,
            persisting_log,
        );
        let redact_private_ipv6 = !is_source_code;
        let mut out = if merged.is_empty() {
            input.to_string()
        } else {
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
        if (redact_private_ipv6 || !all_v6.is_empty()) && out.contains(':') {
            out = redact_parsed_ipv6_tokens(&out, &all_v6, redact_private_ipv6);
        }
        out = redact_interface_output_lines(&out, !is_source_code);

        (out, right_scrubbed)
    }

    /// Collect and linearly merge all redaction spans on `input`, returning
    /// `(merged_spans, all_collected_ipv6, right_scrubbed)`.
    fn collect_merged_redaction_spans(
        &self,
        input: &str,
        extra: &ExtraProxyFingerprints,
        is_source_code: bool,
        left_truncated: bool,
        right_unterminated: bool,
        persisting_log: bool,
    ) -> (Vec<RedactSpan>, Vec<Ipv6Addr>, bool) {
        if input.is_empty() {
            return (Vec::new(), Vec::new(), false);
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
        if persisting_log {
            collect_command_log_auth_spans(input, PRIORITY_CRED_OR_LEFT_EDGE, &mut spans);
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
            if let Some((_, password)) = cred.split_once(':').filter(|_| persisting_log) {
                if password.len() >= 6 {
                    collect_substring_spans(
                        input,
                        password,
                        PRIORITY_CRED_OR_LEFT_EDGE,
                        REDACTED_HOST_CREDENTIAL,
                        &mut spans,
                    );
                } else {
                    collect_boundary_spans(
                        input,
                        0,
                        password,
                        false,
                        |prev, next, _| {
                            [prev, next]
                                .into_iter()
                                .flatten()
                                .all(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
                        },
                        PRIORITY_CRED_OR_LEFT_EDGE,
                        REDACTED_HOST_CREDENTIAL,
                        &mut spans,
                    );
                }
            }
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
        // IPv4-embedded forms, aware of adjacent credential/edge cut boundaries),
        // uncollected link-local/ULA IPv6 (`fe80::/10`, `fc00::/7`) in command
        // output, and collected IPv4 addresses.
        let redact_private_ipv6 = !is_source_code;
        let mut all_v6: Vec<Ipv6Addr> = Vec::new();
        for ip in self.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
            let before_len = spans.len();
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
            if let Ok(_parsed) = ip.parse::<Ipv6Addr>() {
                for span in &mut spans[before_len..] {
                    span.end = consume_ipv6_zone_and_cidr_suffix(input.as_bytes(), span.end, false);
                }
            }
        }
        if (redact_private_ipv6
            || !self.fingerprints.ipv6_addrs.is_empty()
            || !extra.ipv6_addrs.is_empty())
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
            for (start, end) in scan_parsed_ipv6_matches_with_cuts(
                input,
                &all_v6,
                redact_private_ipv6,
                None,
                &cut_starts,
                &cut_ends,
            ) {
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
        // `link/ether`, `addr:`, `Bcast:`, `Mask:`, `P-t-P:`) always run on the
        // original unrewritten `input`; command-table parsers (`ip route`,
        // `ip neigh`, `ss`/`netstat`, `permaddr`) run in command-output mode
        // (`!is_source_code`).
        collect_interface_output_spans(input, PRIORITY_IP, !is_source_code, &mut spans);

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

        // 4b. Operator-configured extra redaction patterns (case-insensitive,
        // >= 4 chars, replaced with `[redacted]`).
        for pattern in &extra.extra_patterns {
            collect_case_insensitive_substring_spans(
                input,
                pattern,
                PRIORITY_IP,
                REDACTED_EXTRA,
                &mut spans,
            );
        }

        // 5. Original host timezone names, combinations, and per-original-line
        // date/TZ-context standalone abbreviations & offsets. If an operator
        // configured a non-UTC neutral timezone (e.g. `America/Phoenix`) that
        // matches the host's localtime zone, preserve that configured neutral
        // timezone while still redacting any OTHER host timezone names (such as
        // a stale `/etc/timezone`).
        let configured_neutral_tz = extra.neutral_timezone.as_deref();
        let host_tz_matches_configured_neutral = configured_neutral_tz.is_some_and(|configured| {
            self.fingerprints
                .tz_names
                .iter()
                .any(|host_tz| host_tz.eq_ignore_ascii_case(configured))
        });
        if !host_tz_matches_configured_neutral {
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
        }
        for tz in &self.fingerprints.tz_names {
            if configured_neutral_tz.is_some_and(|cfg| tz.eq_ignore_ascii_case(cfg)) {
                continue;
            }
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
        if !is_source_code {
            collect_timedatectl_tz_spans(input, PRIORITY_TZ, &mut spans);
        }
        if !host_tz_matches_configured_neutral
            && (self.fingerprints.tz_abbr.is_some()
                || self.fingerprints.tz_offset_compact.is_some()
                || self.fingerprints.tz_offset_colon.is_some())
        {
            let mut record_offset = 0usize;
            for line in input.split_inclusive('\n') {
                for record in line.split_inclusive('\0') {
                    let trimmed_record = record.trim_end_matches(['\r', '\n', '\0']);
                    if line_has_tz_context(trimmed_record) {
                        if let Some(abbr) = self.fingerprints.tz_abbr.as_deref() {
                            collect_boundary_spans(
                                trimmed_record,
                                record_offset,
                                abbr,
                                false,
                                is_tz_boundary,
                                PRIORITY_TZ,
                                REDACTED_HOST_TZ,
                                &mut spans,
                            );
                        }
                        for tz_offset in [
                            self.fingerprints.tz_offset_compact.as_deref(),
                            self.fingerprints.tz_offset_colon.as_deref(),
                        ]
                        .into_iter()
                        .flatten()
                        {
                            collect_boundary_spans(
                                trimmed_record,
                                record_offset,
                                tz_offset,
                                false,
                                is_tz_offset_boundary,
                                PRIORITY_TZ,
                                REDACTED_HOST_TZ,
                                &mut spans,
                            );
                        }
                    }
                    record_offset += record.len();
                }
            }
        }

        // Merge strictly overlapping intervals (`next.start < cur.end`) in a
        // single linear pass (O(M log M) total after sort, never quadratic),
        // then extend edge-anchored spans across any straddling URL userinfo
        // (`scheme://user:pass@`) in one linear pass.
        if spans.is_empty() {
            return (Vec::new(), all_v6, right_scrubbed);
        }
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
        if left_truncated {
            if let Some(first) = merged.first() {
                if first.start == 0 {
                    let extended_end = find_overlapping_url_userinfo_end(input, first.end);
                    if extended_end > first.end {
                        let mut lead = merged[0];
                        lead.end = extended_end;
                        let mut compacted = Vec::with_capacity(merged.len());
                        let mut idx = 1usize;
                        while idx < merged.len() && merged[idx].start < lead.end {
                            if merged[idx].end > lead.end {
                                lead.end = merged[idx].end;
                            }
                            if merged[idx].priority > lead.priority {
                                lead.priority = merged[idx].priority;
                                lead.placeholder = merged[idx].placeholder;
                            }
                            idx += 1;
                        }
                        compacted.push(lead);
                        compacted.extend_from_slice(&merged[idx..]);
                        merged = compacted;
                    }
                }
            }
        }
        if right_unterminated {
            if let Some(last) = merged.last() {
                if last.end == input.len() {
                    let line_start = input.rfind('\n').map_or(0, |p| p + 1);
                    if last.start >= line_start {
                        let trailing = &input[line_start..];
                        let rel_start =
                            find_overlapping_url_userinfo_start(trailing, last.start - line_start);
                        let extended_start = line_start + rel_start;
                        if extended_start < last.start {
                            let mut tail_span = merged.pop().expect("non-empty merged");
                            tail_span.start = extended_start;
                            while let Some(prev) = merged.last() {
                                if prev.end > tail_span.start {
                                    let prev = merged.pop().expect("checked last");
                                    if prev.start < tail_span.start {
                                        tail_span.start = prev.start;
                                    }
                                    if prev.priority > tail_span.priority {
                                        tail_span.priority = prev.priority;
                                        tail_span.placeholder = prev.placeholder;
                                    }
                                } else {
                                    break;
                                }
                            }
                            merged.push(tail_span);
                        }
                    }
                }
            }
        }
        (merged, all_v6, right_scrubbed)
    }

    /// When a raw buffer was left-truncated, index 0 (or immediately after any
    /// leading `\u{FFFD}` replacement run produced by lossy decoding of an
    /// orphaned UTF-8 continuation sequence at the byte cut seam) is the only
    /// position where a sensitive literal can be split in half. Match the
    /// longest suffix of any collected credential, IP/CIDR, expanded IPv6,
    /// hostname, or timezone, expand rightward across any overlapping full
    /// fingerprint intervals on the original unrewritten text, and return
    /// `Some((best_k, placeholder))`.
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

        // Probe both index 0 and immediately after any leading `\u{FFFD}` run
        // (up to 3 replacement chars from a split UTF-8 multibyte scalar at the
        // raw byte truncation boundary).
        let mut probe_offsets = [0usize; 2];
        let mut probe_count = 1usize;
        let mut fffd_end = 0usize;
        let mut fffd_chars = 0usize;
        for ch in text.chars() {
            if ch == '\u{FFFD}' && fffd_chars < 3 {
                fffd_end += ch.len_utf8();
                fffd_chars += 1;
            } else {
                break;
            }
        }
        if fffd_end > 0 && fffd_end < text.len() {
            probe_offsets[1] = fffd_end;
            probe_count = 2;
        }

        let mut check_suffix = |fp: &str,
                                placeholder: &'static str,
                                min_k: usize,
                                case_insensitive: bool,
                                require_non_ident_after: bool,
                                extend_ipv6_tail: bool| {
            if fp.len() <= min_k {
                return;
            }
            for &offset in &probe_offsets[..probe_count] {
                let slice = &text[offset..];
                if slice.is_empty() {
                    continue;
                }
                let max_k = slice.len().min(fp.len() - 1);
                for k in (min_k..=max_k).rev() {
                    let mut abs_end = offset + k;
                    if !extend_ipv6_tail && abs_end <= best_k {
                        break;
                    }
                    let fp_start = fp.len() - k;
                    if !fp.is_char_boundary(fp_start) || !slice.is_char_boundary(k) {
                        continue;
                    }
                    let suffix = &fp[fp_start..];
                    let prefix = &slice[..k];
                    let matched = if case_insensitive && suffix.is_ascii() {
                        prefix.eq_ignore_ascii_case(suffix)
                    } else {
                        prefix == suffix
                    };
                    if !matched {
                        continue;
                    }
                    if require_non_ident_after {
                        if let Some(next_ch) = slice[k..].chars().next() {
                            if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '-' {
                                continue;
                            }
                        }
                    }
                    if extend_ipv6_tail {
                        abs_end = consume_leading_ipv6_tail_suffix(text.as_bytes(), abs_end);
                    }
                    if abs_end > best_k {
                        best_k = abs_end;
                        best_placeholder = placeholder;
                    }
                    break;
                }
            }
        };

        for cred in self
            .fingerprints
            .proxy_credentials
            .iter()
            .chain(extra.proxy_credentials.iter())
        {
            check_suffix(cred, REDACTED_HOST, 2, false, false, false);
        }
        for cidr in self.fingerprints.cidrs.iter().chain(extra.cidrs.iter()) {
            check_suffix(cidr, REDACTED_HOST_IP, 3, false, true, false);
        }
        for ip in self.fingerprints.ipv4s.iter().chain(extra.ipv4s.iter()) {
            check_suffix(ip, REDACTED_HOST_IP, 3, false, true, false);
        }
        for ip in self.fingerprints.ipv6s.iter().chain(extra.ipv6s.iter()) {
            check_suffix(ip, REDACTED_HOST_IP, 3, true, true, true);
        }
        let mut all_collected_v6 = self.fingerprints.ipv6_addrs.clone();
        all_collected_v6.extend_from_slice(&extra.ipv6_addrs);
        for v6 in &all_collected_v6 {
            let segs = v6.segments();
            let padded = format!(
                "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
                segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
            );
            let unpadded = format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
            );
            check_suffix(&padded, REDACTED_HOST_IP, 5, true, true, true);
            check_suffix(&unpadded, REDACTED_HOST_IP, 5, true, true, true);
        }
        for host in self
            .fingerprints
            .hostnames
            .iter()
            .chain(extra.hostnames.iter())
        {
            check_suffix(host, REDACTED_HOST, 3, true, true, false);
        }
        for pattern in &extra.extra_patterns {
            check_suffix(pattern, REDACTED_EXTRA, 3, true, false, false);
        }
        let configured_neutral_tz = extra.neutral_timezone.as_deref();
        let host_tz_matches_configured_neutral = configured_neutral_tz.is_some_and(|configured| {
            self.fingerprints
                .tz_names
                .iter()
                .any(|host_tz| host_tz.eq_ignore_ascii_case(configured))
        });
        if !host_tz_matches_configured_neutral {
            for tz in &self.fingerprints.tz_combos {
                check_suffix(tz, REDACTED_HOST_TZ, 3, false, true, false);
            }
        }
        for tz in &self.fingerprints.tz_names {
            if configured_neutral_tz.is_some_and(|cfg| tz.eq_ignore_ascii_case(cfg)) {
                continue;
            }
            check_suffix(tz, REDACTED_HOST_TZ, 3, false, true, false);
        }
        drop(check_suffix);
        if !all_collected_v6.is_empty() {
            for &offset in &probe_offsets[..probe_count] {
                if let Some(rel_end) =
                    match_leading_mixed_ipv6_suffix(&text[offset..], &all_collected_v6).or_else(
                        || match_leading_ipv6_low32_ipv4(&text[offset..], &all_collected_v6),
                    )
                {
                    let abs_end = offset + rel_end;
                    if abs_end > best_k {
                        best_k = abs_end;
                        best_placeholder = REDACTED_HOST_IP;
                    }
                }
            }
        }

        // Overlapping full fingerprint/IP/timezone intervals are merged linearly
        // in `redact_with_extra_and_edge_cuts`; only extend across a straddling
        // `scheme://user:pass@` URL userinfo here in O(N).
        let _ = is_source_code;
        if best_k > 0 {
            best_k = find_overlapping_url_userinfo_end(text, best_k);
        }

        (best_k > 0).then_some((best_k, best_placeholder))
    }
}

/// Redact all text fields in an outgoing `RunnerResultPayload` when enabled.
///
/// - For structured `zxcz.file_read_range.v1` JSON receipts, redacts only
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
    let extra = effective_extra_for_privacy(privacy);
    if !privacy.redact_host_fingerprints && extra.extra_patterns.is_empty() {
        return;
    }
    let empty_redactor;
    let redactor = if privacy.redact_host_fingerprints {
        global_host_redactor()
    } else {
        empty_redactor = HostFingerprintRedactor {
            fingerprints: HostFingerprints::default(),
        };
        &empty_redactor
    };
    let effective_extra = if privacy.redact_host_fingerprints {
        extra
    } else {
        ExtraProxyFingerprints {
            extra_patterns: extra.extra_patterns,
            neutral_timezone: extra.neutral_timezone,
            ..ExtraProxyFingerprints::default()
        }
    };
    if let Some(stdout) = payload.result.stdout.as_mut() {
        if let Some(redacted_json) =
            try_redact_structured_stdout(stdout, redactor, &effective_extra)
        {
            *stdout = redacted_json;
        } else {
            *stdout = redactor.redact_with_extra(stdout, &effective_extra, false);
        }
    }
    if let Some(stderr) = payload.result.stderr.as_mut() {
        *stderr = redactor.redact_with_extra(stderr, &effective_extra, false);
    }
    if let Some(error) = payload.result.error.as_mut() {
        *error = redactor.redact_with_extra(error, &effective_extra, false);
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
        if obj
            .get("format")
            .and_then(serde_json::Value::as_str)
            .is_some_and(zxcz_core::legacy_compat::is_supported_file_read_range_format)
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
    contains_hms_time(trimmed)
        || trimmed.contains("TZ=")
        || trimmed.contains("Time zone:")
        || trimmed.contains("Timezone=")
        || trimmed.contains("Local time:")
}

/// Find the end byte offset of a leading truncated URL userinfo fragment
/// (`<pass_tail>@<host>`) before the first whitespace/quote/slash/NUL when no `://`
/// precedes `@`, also tolerating leading `\u{FFFD}` bytes from a split UTF-8
/// scalar at a left-truncation seam.
fn find_leading_truncated_userinfo_end(text: &str) -> Option<usize> {
    let first_delim = text
        .find([' ', '\t', '\r', '\n', '\0', '"', '\'', '/'])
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

    // If raw byte truncation split a multibyte UTF-8 scalar at the right edge,
    // lossy UTF-8 decoding emits up to 3 trailing `\u{FFFD}` chars. Probe both
    // the full `trailing` slice and the prefix immediately before any trailing
    // `\u{FFFD}` run so known credential prefixes cannot escape right-edge
    // scrubbing and the trailing `\u{FFFD}` bytes are redacted together.
    let mut trimmed_end = trailing.len();
    let mut fffd_count = 0usize;
    while trimmed_end > 0 && fffd_count < 3 {
        if let Some(ch) = trailing[..trimmed_end].chars().next_back() {
            if ch == '\u{FFFD}' {
                trimmed_end -= ch.len_utf8();
                fffd_count += 1;
                continue;
            }
        }
        break;
    }
    let mut probe_ends = [trailing.len(), 0usize];
    let mut probe_count = 1usize;
    if trimmed_end < trailing.len() && trimmed_end > 0 {
        probe_ends[1] = trimmed_end;
        probe_count = 2;
    }

    // 1. Prefix of any collected proxy credential reaching the end of `trailing`
    //    (or immediately before trailing UTF-8 truncation `\u{FFFD}` bytes).
    for cred in redactor
        .fingerprints
        .proxy_credentials
        .iter()
        .chain(extra.proxy_credentials.iter())
    {
        // The configured fingerprint contains URL userinfo. A tool may
        // print only the password portion, so recognize its standalone right
        // edge as well. Short fragments use the same identifier boundary as
        // userinfo. Also match a complete password shorter than three bytes.
        let password = cred.split_once(':').map(|(_, password)| password);
        for (token, min_len, max_len) in
            std::iter::once((cred.as_str(), 3, cred.len().saturating_sub(1))).chain(
                password
                    .filter(|password| !password.is_empty())
                    .map(|password| (password, 3.min(password.len()), password.len())),
            )
        {
            for &probe_end in &probe_ends[..probe_count] {
                let probe = &trailing[..probe_end];
                let max_k = probe.len().min(max_len);
                for k in (min_len..=max_k).rev() {
                    if !token.is_char_boundary(k) {
                        continue;
                    }
                    let pos = probe.len() - k;
                    if !probe.is_char_boundary(pos) {
                        continue;
                    }
                    if probe[pos..] == token[..k] {
                        let at_utf8_seam = probe_end < trailing.len();
                        let left_ok = at_utf8_seam
                            || k >= 6
                            || pos == 0
                            || probe[..pos]
                                .chars()
                                .next_back()
                                .map_or(true, |c| !c.is_ascii_alphanumeric() && c != '_');
                        if left_ok {
                            cut_in_trailing =
                                Some(cut_in_trailing.map_or(pos, |prev| prev.min(pos)));
                            break;
                        }
                    }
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
            && !authority.contains([' ', '\t', '\r', '\n', '\0', '"', '\'', '/', '?', '#', '@']);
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

    let rel_cut = find_overlapping_url_userinfo_start(trailing, cut_in_trailing?);
    Some(line_start + rel_cut)
}

fn url_userinfo_end(text: &str, authority_start: usize) -> Option<usize> {
    let rest = &text[authority_start..];
    let authority_end = rest
        .find([' ', '\t', '\r', '\n', '\0', '"', '\'', '/', '?', '#'])
        .unwrap_or(rest.len());
    rest[..authority_end]
        .rfind('@')
        .filter(|&at| at > 0)
        .map(|at| authority_start + at)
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
        if url_userinfo_end(text, authority_start).is_some_and(|end| end >= rel_cut) {
            rel_cut = scheme_start;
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
            false,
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

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Process one streaming chunk through a bounded rolling holdback buffer
/// (inspired by `pipelab-org/pipelock` `sse_holdback.go` and `agentgateway`
/// `streaming_guardrails.rs`, Apache-2.0):
/// - Appends `incoming` to the raw held tail `pending`.
/// - On `finished == true` (EOF / terminal update), runs full redaction on the
///   entire accumulated buffer, drains `pending`, and emits the complete tail.
/// - On `finished == false`, retains at least `rolling_tail` bytes (strictly
///   aligned on UTF-8 char boundaries), runs full span collection on the
///   spliced buffer so cross-chunk IPs/hostnames/credentials/`extra_patterns`
///   and line-context rules never split, advances `cut` past any straddling
///   span, emits ONLY the redacted safe prefix, and keeps only raw unredacted
///   suffix bytes in `pending` (preventing placeholder re-redaction).
fn redact_streaming_chunk_step(
    pending: &mut String,
    incoming: Option<&str>,
    finished: bool,
    rolling_tail: usize,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
) -> Option<String> {
    if let Some(chunk) = incoming {
        pending.push_str(chunk);
    }
    if pending.is_empty() {
        return None;
    }
    if finished {
        let full = std::mem::take(pending);
        let redacted = bound_redacted_tail(
            redactor.redact_with_extra(&full, extra, false),
            DEFAULT_MAX_OUTPUT_BYTES,
        );
        return (!redacted.is_empty()).then_some(redacted);
    }
    if pending.len() <= rolling_tail {
        return None;
    }

    let raw_target = floor_char_boundary(pending, pending.len().saturating_sub(rolling_tail));
    let max_held = rolling_tail.saturating_mul(2).max(rolling_tail);
    let mut cut = raw_target;
    if let Some(nl_pos) = pending[..raw_target].rfind('\n') {
        let candidate = nl_pos + 1;
        if pending.len().saturating_sub(candidate) <= max_held {
            cut = candidate;
        }
    }

    let (merged, all_v6, _) =
        redactor.collect_merged_redaction_spans(pending, extra, false, false, false, false);
    for span in &merged {
        if span.start < cut && cut < span.end {
            cut = span.end;
            break;
        }
    }
    cut = floor_char_boundary(pending, cut);
    if cut == 0 {
        return None;
    }

    let mut built = String::with_capacity(cut);
    let mut cursor = 0usize;
    for span in &merged {
        if span.end <= cut {
            built.push_str(&pending[cursor..span.start]);
            built.push_str(span.placeholder);
            cursor = span.end;
        } else {
            break;
        }
    }
    built.push_str(&pending[cursor..cut]);
    if built.contains(':') {
        built = redact_parsed_ipv6_tokens(&built, &all_v6, true);
    }
    built = redact_interface_output_lines(&built, true);

    pending.drain(..cut);
    let shrink_trigger = max_held.saturating_mul(4).max(4096);
    if pending.capacity() > shrink_trigger {
        pending.shrink_to(max_held);
    }
    let bounded = bound_redacted_tail(built, DEFAULT_MAX_OUTPUT_BYTES);
    (!bounded.is_empty()).then_some(bounded)
}

fn redact_job_update_stream_chunk(
    job_id: &str,
    is_stderr: bool,
    slot: &mut Option<String>,
    finished: bool,
    rolling_tail: usize,
    redactor: &HostFingerprintRedactor,
    extra: &ExtraProxyFingerprints,
) {
    let incoming = slot.take();
    if incoming.is_none() && !finished {
        return;
    }
    let key = (job_id.to_string(), is_stderr);
    let emitted = if let Ok(mut guard) = job_stream_privacy_state().write() {
        let mut pending = remove_stream_holdback_locked(&mut guard, &key).unwrap_or_default();
        let emitted = redact_streaming_chunk_step(
            &mut pending,
            incoming.as_deref(),
            finished,
            rolling_tail,
            redactor,
            extra,
        );
        if !finished && !pending.is_empty() {
            store_stream_holdback_locked(&mut guard, key, pending);
        }
        emitted
    } else {
        let mut pending = String::new();
        redact_streaming_chunk_step(
            &mut pending,
            incoming.as_deref(),
            finished,
            rolling_tail,
            redactor,
            extra,
        )
    };
    *slot = emitted;
}

fn flush_holdback_when_redaction_disabled(
    job_id: &str,
    is_stderr: bool,
    slot: &mut Option<String>,
) {
    let key = (job_id.to_string(), is_stderr);
    let pending = if let Ok(mut guard) = job_stream_privacy_state().write() {
        remove_stream_holdback_locked(&mut guard, &key)
    } else {
        None
    };
    if let Some(mut prefix) = pending {
        if let Some(incoming) = slot.take() {
            prefix.push_str(&incoming);
        }
        *slot =
            (!prefix.is_empty()).then_some(bound_redacted_tail(prefix, DEFAULT_MAX_OUTPUT_BYTES));
    }
}

/// Redact all text fields in an outgoing `RunnerJobUpdateRequest` when enabled,
/// maintaining a per-`(job_id, is_stderr)` 4096-byte rolling holdback buffer on
/// streaming `stdout_chunk`/`stderr_chunk` fields so secrets split across chunk
/// boundaries are never leaked, flushing completely and releasing buffer state
/// on terminal updates (`update.finished`), and keeping redacted tails within
/// the server's per-stream retention ceiling.
///
/// Call `commit_published_job_update` only after the transport accepts the
/// update so failed or backpressured sends do not advance `published_next_line`.
pub(crate) fn redact_job_update(update: &mut RunnerJobUpdateRequest, privacy: &HostPrivacyConfig) {
    let extra = effective_extra_for_privacy(privacy);
    if !privacy.redact_host_fingerprints && extra.extra_patterns.is_empty() {
        flush_holdback_when_redaction_disabled(&update.job_id, false, &mut update.stdout_chunk);
        flush_holdback_when_redaction_disabled(&update.job_id, true, &mut update.stderr_chunk);
        return;
    }
    let empty_redactor;
    let redactor = if privacy.redact_host_fingerprints {
        global_host_redactor()
    } else {
        empty_redactor = HostFingerprintRedactor {
            fingerprints: HostFingerprints::default(),
        };
        &empty_redactor
    };
    let effective_extra = if privacy.redact_host_fingerprints {
        extra
    } else {
        ExtraProxyFingerprints {
            extra_patterns: extra.extra_patterns,
            neutral_timezone: extra.neutral_timezone,
            ..ExtraProxyFingerprints::default()
        }
    };
    redact_job_update_with_redactor(
        update,
        redactor,
        &effective_extra,
        STREAMING_REDACTION_ROLLING_TAIL_BYTES,
    );
}

fn redact_job_update_with_redactor(
    update: &mut RunnerJobUpdateRequest,
    redactor: &HostFingerprintRedactor,
    effective_extra: &ExtraProxyFingerprints,
    rolling_tail: usize,
) {
    let non_terminal = !update.finished;
    let min_stdout_next = get_published_next_line(&update.job_id, false);
    let min_stderr_next = get_published_next_line(&update.job_id, true);
    redact_job_update_stream_chunk(
        &update.job_id,
        false,
        &mut update.stdout_chunk,
        update.finished,
        rolling_tail,
        redactor,
        effective_extra,
    );
    redact_job_update_stream_chunk(
        &update.job_id,
        true,
        &mut update.stderr_chunk,
        update.finished,
        rolling_tail,
        redactor,
        effective_extra,
    );
    if let Some(snapshot) = update.log_snapshot.as_mut() {
        redact_stream_snapshot_with_options(
            &mut snapshot.stdout,
            redactor,
            effective_extra,
            non_terminal,
            min_stdout_next,
        );
        redact_stream_snapshot_with_options(
            &mut snapshot.stderr,
            redactor,
            effective_extra,
            non_terminal,
            min_stderr_next,
        );
    }
    if let Some(error) = update.error.as_mut() {
        *error = redactor.redact_with_extra(error, effective_extra, false);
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
    let extra = effective_extra_for_privacy(privacy);
    if !privacy.redact_host_fingerprints && extra.extra_patterns.is_empty() {
        return;
    }
    let empty_redactor;
    let redactor = if privacy.redact_host_fingerprints {
        global_host_redactor()
    } else {
        empty_redactor = HostFingerprintRedactor {
            fingerprints: HostFingerprints::default(),
        };
        &empty_redactor
    };
    let effective_extra = if privacy.redact_host_fingerprints {
        extra
    } else {
        ExtraProxyFingerprints {
            extra_patterns: extra.extra_patterns,
            neutral_timezone: extra.neutral_timezone,
            ..ExtraProxyFingerprints::default()
        }
    };
    for job in &mut inventory.jobs {
        if let Some(error) = job.error.as_mut() {
            *error = redactor.redact_with_extra(error, &effective_extra, false);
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
            &effective_extra,
            non_terminal,
            min_stdout_next,
        );
        redact_stream_snapshot_with_options(
            &mut job.stderr,
            redactor,
            &effective_extra,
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
        let host_no_zone = host.split('%').next().unwrap_or(host);
        if let Ok(ip) = host_no_zone.parse::<IpAddr>() {
            record_ip(ipv4s, ipv6s, ip);
        } else if host.len() >= 3 {
            record_hostname(hostnames, host);
        }
    }
}

fn is_zone_unreserved_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~')
}

fn is_pct_encoded_at(bytes: &[u8], idx: usize) -> bool {
    idx + 2 < bytes.len()
        && bytes[idx] == b'%'
        && bytes[idx + 1].is_ascii_hexdigit()
        && bytes[idx + 2].is_ascii_hexdigit()
}

/// Consume an optional IPv6 zone identifier at `end`:
/// - RFC 6874 URI form: `%25` followed by unreserved zone chars and/or `%HH`
///   percent-encoded octets (e.g. `%25eth0`, `%25eth0%2E10`, `%25br%2D0`).
/// - Plain text form: `%` followed by `[A-Za-z0-9._-~]+` (e.g. `%eth0`).
fn consume_ipv6_zone_suffix(bytes: &[u8], end: usize) -> usize {
    if bytes.get(end) != Some(&b'%') {
        return end;
    }
    if end + 2 < bytes.len() && bytes[end + 1] == b'2' && bytes[end + 2] == b'5' {
        let mut z = end + 3;
        let zone_start = z;
        while z < bytes.len() {
            if is_zone_unreserved_byte(bytes[z]) {
                z += 1;
            } else if is_pct_encoded_at(bytes, z) {
                z += 3;
            } else {
                break;
            }
        }
        if z > zone_start {
            return z;
        }
    }
    let mut z = end + 1;
    while z < bytes.len() && is_zone_unreserved_byte(bytes[z]) {
        z += 1;
    }
    if z > end + 1 {
        z
    } else {
        end
    }
}

/// Extend a left-truncated IPv6 tail across an optional zone ID (`%eth0`,
/// `%25enp0s3%2E10`) and optional CIDR prefix (`/64`, `/128`).
fn consume_leading_ipv6_tail_suffix(bytes: &[u8], mut end: usize) -> usize {
    end = consume_ipv6_zone_suffix(bytes, end);
    if bytes.get(end) == Some(&b'/') {
        let mut p = end + 1;
        while p < bytes.len() && p - (end + 1) < 3 && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > end + 1 {
            let prefix_ok = std::str::from_utf8(&bytes[end + 1..p])
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|prefix| prefix <= 128);
            let after_ok = bytes.get(p).map_or(true, |&b| {
                !b.is_ascii_alphanumeric() && b != b'.' && b != b':' && b != b'/'
            });
            if prefix_ok && after_ok {
                end = p;
            }
        }
    }
    end
}

fn parse_ipv6_tail_groups(part_str: &str, allow_dotted_ipv4_tail: bool) -> Option<Vec<u16>> {
    if part_str.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = part_str.split(':').collect();
    let mut groups = Vec::with_capacity(parts.len() + 1);
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        if allow_dotted_ipv4_tail && idx + 1 == parts.len() && part.contains('.') {
            let v4: std::net::Ipv4Addr = part.parse().ok()?;
            let octets = v4.octets();
            groups.push(u16::from_be_bytes([octets[0], octets[1]]));
            groups.push(u16::from_be_bytes([octets[2], octets[3]]));
        } else {
            if part.len() > 4 {
                return None;
            }
            groups.push(u16::from_str_radix(part, 16).ok()?);
        }
    }
    Some(groups)
}

/// Match a leading mixed-zero-padding, compressed, or dotted-IPv4-embedded IPv6
/// tail fragment (e.g. `00:1234:5678%eth0/64`, `0:ffff:192.0.2.9`, `::192.0.2.1`,
/// or `db8::192.0.2.1`) against the trailing segments of any collected `Ipv6Addr`.
fn match_leading_mixed_ipv6_suffix(slice: &str, addrs: &[Ipv6Addr]) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut end = 0usize;
    let mut colons = 0usize;
    while end < bytes.len()
        && (bytes[end].is_ascii_hexdigit()
            || bytes[end] == b':'
            || (colons >= 1 && bytes[end] == b'.'))
    {
        if bytes[end] == b':' {
            colons += 1;
        }
        end += 1;
    }
    let end = trim_trailing_dots(bytes, 0, end);
    if colons == 0 || end < 3 || end > MAX_IPV6_LITERAL_LEN {
        return None;
    }
    if let Some(next_ch) = slice[end..].chars().next() {
        if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '-' {
            return None;
        }
    }
    let token = &slice[..end];
    if let Some(dc_pos) = token.find("::") {
        let left_str = token[..dc_pos]
            .strip_prefix(':')
            .unwrap_or(&token[..dc_pos]);
        let right_str = &token[dc_pos + 2..];
        if right_str.contains("::") {
            return None;
        }
        let left_groups = parse_ipv6_tail_groups(left_str, false)?;
        let right_groups = parse_ipv6_tail_groups(right_str, true)?;
        let total = left_groups.len() + right_groups.len();
        if total == 0 || total >= 8 {
            return None;
        }
        let has_nonzero =
            left_groups.iter().any(|&g| g != 0) || right_groups.iter().any(|&g| g != 0);
        if !has_nonzero {
            return None;
        }
        let right_start = 8 - right_groups.len();
        for addr in addrs {
            let segs = addr.segments();
            if segs[right_start..] != right_groups[..] {
                continue;
            }
            if left_groups.is_empty() {
                if right_start > 0 && segs[right_start - 1] == 0 {
                    return Some(consume_leading_ipv6_tail_suffix(bytes, end));
                }
            } else {
                let max_zero_len = right_start.saturating_sub(left_groups.len());
                for zero_len in 1..=max_zero_len {
                    let zero_start = right_start - zero_len;
                    let left_start = zero_start - left_groups.len();
                    if left_start > 0
                        && segs[zero_start..right_start].iter().all(|&g| g == 0)
                        && segs[left_start..zero_start] == left_groups[..]
                    {
                        return Some(consume_leading_ipv6_tail_suffix(bytes, end));
                    }
                }
            }
        }
        return None;
    }

    let rest = token.strip_prefix(':').unwrap_or(token);
    let groups = parse_ipv6_tail_groups(rest, true)?;
    if groups.len() < 2 || groups.len() >= 8 {
        return None;
    }
    // Require at least one non-zero group so plain `00:00` timestamps never match.
    if !groups.iter().any(|&g| g != 0) {
        return None;
    }
    for addr in addrs {
        let segs = addr.segments();
        let seg_start = 8 - groups.len();
        if segs[seg_start..] == groups[..] {
            return Some(consume_leading_ipv6_tail_suffix(bytes, end));
        }
    }
    None
}

/// Match a leading dotted-IPv4 literal (`a.b.c.d`, optionally followed by an
/// IPv6 zone/CIDR suffix) when it equals the low 32 bits of a collected
/// `Ipv6Addr` — covering left truncation landing right after the last `:` of
/// an IPv4-in-IPv6 literal (e.g. `2001:db8::192.0.2.1` -> `192.0.2.1`).
fn match_leading_ipv6_low32_ipv4(slice: &str, addrs: &[Ipv6Addr]) -> Option<usize> {
    let bytes = slice.as_bytes();
    let mut end = 0usize;
    let mut dots = 0usize;
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        if bytes[end] == b'.' {
            dots += 1;
        }
        end += 1;
    }
    let end = trim_trailing_dots(bytes, 0, end);
    if dots < 3 || !(7..=15).contains(&end) {
        return None;
    }
    if let Some(next_ch) = slice[end..].chars().next() {
        if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '-' {
            return None;
        }
    }
    let v4: std::net::Ipv4Addr = slice[..end].parse().ok()?;
    let octets = v4.octets();
    let hi = u16::from_be_bytes([octets[0], octets[1]]);
    let lo = u16::from_be_bytes([octets[2], octets[3]]);
    if addrs.iter().any(|addr| {
        let segs = addr.segments();
        segs[6] == hi && segs[7] == lo
    }) {
        return Some(consume_leading_ipv6_tail_suffix(bytes, end));
    }
    None
}

/// True when `start` begins inside a field/key identifier whose trailing
/// characters happened to be hex digits (e.g. `id:fe80::1`, `host_a:fd00::1`,
/// `host-a:fe80::1`, `node-f:fe80::1`, `peer-id:fd12::1`), while returning
/// `false` for standalone IPv6 literals or bare leading dashes (`-2001:fe80::1`).
fn preceded_by_field_key_prefix(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return false;
    }
    let prev = bytes[start - 1];
    if prev.is_ascii_alphabetic() || prev == b'_' {
        return true;
    }
    if prev == b'-' {
        let mut idx = start - 1;
        while idx > 0 {
            let b = bytes[idx - 1];
            if b.is_ascii_alphanumeric() || b == b'_' {
                return true;
            }
            if b == b'-' {
                idx -= 1;
            } else {
                break;
            }
        }
    }
    false
}

/// True when an IPv6 address belongs to link-local (`fe80::/10`) or ULA
/// (`fc00::/7`, covering `fc00::/8` and `fd00::/8`).
fn is_link_local_or_ula_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
}

/// Extend an IPv6 span end across an optional zone ID (`%eth0`, `%enp0s3`,
/// `%25eth0%2E10`) and, when `consume_cidr` is true, an optional `/prefix`
/// CIDR length (`0..=128`) so private IPv6 prefixes like `fe80::/64` or
/// `fd00::/8` leave neither interface names nor prefix stubs behind.
fn consume_ipv6_zone_and_cidr_suffix(bytes: &[u8], mut end: usize, consume_cidr: bool) -> usize {
    end = consume_ipv6_zone_suffix(bytes, end);
    if consume_cidr && bytes.get(end) == Some(&b'/') {
        let mut p = end + 1;
        while p < bytes.len() && p - (end + 1) < 3 && bytes[p].is_ascii_digit() {
            p += 1;
        }
        if p > end + 1 {
            let prefix_ok = std::str::from_utf8(&bytes[end + 1..p])
                .ok()
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|prefix| prefix <= 128);
            let after_ok = bytes.get(p).map_or(true, |&b| {
                !b.is_ascii_alphanumeric() && b != b'.' && b != b':' && b != b'/'
            });
            if prefix_ok && after_ok {
                end = p;
            }
        }
    }
    end
}

/// Scan `text` for parsed IPv6 tokens (including IPv4-embedded mixed forms
/// such as `::ffff:192.0.2.1` and `2001:db8::192.0.2.1`, sentence-ending
/// periods, link-local zone IDs `%eth0`/`%25eth0`, and when
/// `redact_private_ipv6` is true, any link-local `fe80::/10` or ULA `fc00::/7`
/// address/CIDR).
fn scan_parsed_ipv6_matches(
    text: &str,
    targets: &[Ipv6Addr],
    redact_private_ipv6: bool,
    max_start: Option<usize>,
) -> Vec<(usize, usize)> {
    scan_parsed_ipv6_matches_with_cuts(text, targets, redact_private_ipv6, max_start, &[], &[])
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
    redact_private_ipv6: bool,
    max_start: Option<usize>,
    cut_starts: &[usize],
    cut_ends: &[usize],
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut matches = Vec::new();
    let matches_policy = |parsed: Ipv6Addr| -> (bool, bool) {
        let in_targets = targets.contains(&parsed);
        let is_private = redact_private_ipv6 && is_link_local_or_ula_ipv6(parsed);
        (in_targets || is_private, is_private)
    };
    let try_full_span = |start: usize, raw_end: usize, matches: &mut Vec<(usize, usize)>| -> bool {
        let candidate_end = trim_trailing_dots(bytes, start, raw_end);
        let len = candidate_end.saturating_sub(start);
        if !(MIN_IPV6_LITERAL_LEN..=MAX_IPV6_LITERAL_LEN).contains(&len) {
            return false;
        }
        let token = &text[start..candidate_end];
        if token.bytes().filter(|&b| b == b':').count() >= 2 {
            if let Ok(parsed) = token.parse::<Ipv6Addr>() {
                let (matched, is_private) = matches_policy(parsed);
                if matched {
                    let right_ok = bytes
                        .get(candidate_end)
                        .map_or(true, |&b| !b.is_ascii_hexdigit() && b != b':');
                    if right_ok {
                        let extended_end =
                            consume_ipv6_zone_and_cidr_suffix(bytes, candidate_end, is_private);
                        matches.push((start, extended_end));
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
                let mut matched_direct = try_full_span(start, raw_end, &mut matches);
                // Retry immediately after a leading field-separator colon (e.g.
                // `addr:fe80::1`, `key:fd00::1`, `addr:::ffff:192.0.2.1`), or
                // after the first colon when `start` begins inside a key
                // identifier whose trailing characters happened to be hex
                // digits (e.g. `id:fe80::1`, `bind:fd00::1`, `ip6:fe80::1`).
                if !matched_direct && bytes[start] == b':' && start + 1 < raw_end {
                    matched_direct = try_full_span(start + 1, raw_end, &mut matches);
                }
                if !matched_direct && preceded_by_field_key_prefix(bytes, start) {
                    if let Some(rel_colon) = bytes[start..raw_end].iter().position(|&b| b == b':') {
                        let after_colon = start + rel_colon + 1;
                        if after_colon < raw_end {
                            matched_direct = try_full_span(after_colon, raw_end, &mut matches);
                        }
                    }
                }
                if !matched_direct && (!cut_starts.is_empty() || !cut_ends.is_empty()) {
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
                                    let (matched, is_private) = matches_policy(parsed);
                                    if matched {
                                        let right_ok = is_cut_end
                                            || bytes.get(ce).map_or(true, |&b| {
                                                !b.is_ascii_hexdigit() && b != b':'
                                            });
                                        if right_ok {
                                            let extended_end = if is_cut_end {
                                                ce
                                            } else {
                                                consume_ipv6_zone_and_cidr_suffix(
                                                    bytes, ce, is_private,
                                                )
                                            };
                                            matches.push((cs, extended_end));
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

fn redact_parsed_ipv6_tokens(
    text: &str,
    targets: &[Ipv6Addr],
    redact_private_ipv6: bool,
) -> String {
    let matches = scan_parsed_ipv6_matches(text, targets, redact_private_ipv6, None);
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
        if let Some(end) = url_userinfo_end(text, authority_start) {
            best_k = best_k.max(end);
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

#[cfg(any(target_os = "linux", test))]
fn parse_proc_if_inet6_line(line: &str) -> Option<Ipv6Addr> {
    let hex = line.split_whitespace().next()?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut octets = [0u8; 16];
    for (i, slot) in octets.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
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
                    // On BSD/macOS kernels, link-local IPv6 addresses from
                    // getifaddrs embed the interface scope ID in segments[1].
                    let mut segs = ip.segments();
                    if (segs[0] & 0xffc0) == 0xfe80 && segs[1] != 0 {
                        segs[1] = 0;
                        record_ip(ipv4s, ipv6s, IpAddr::V6(Ipv6Addr::from(segs)));
                    }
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

    #[cfg(target_os = "linux")]
    if let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") {
        for line in content.lines() {
            if let Some(ip) = parse_proc_if_inet6_line(line) {
                record_ip(ipv4s, ipv6s, IpAddr::V6(ip));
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

/// Boundary check for signed UTC offsets (`+0800`, `+08:00`, `-0700`, `-07:00`)
/// on lines already known to carry timestamp/timezone context: permits an ASCII
/// digit immediately before `+`/`-` so ISO-8601 / RFC 3339 timestamps such as
/// `2026-12-28T18:38:53-07:00` or `2026-12-28T18:38:53.123+0800` are redacted.
fn is_tz_offset_boundary(
    prev: Option<char>,
    next: Option<char>,
    _next_after: Option<char>,
) -> bool {
    let ok_prev = !matches!(
        prev,
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '+' || c == '-'
    );
    let ok_next = !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_');
    ok_prev && ok_next
}

fn collect_case_insensitive_substring_spans(
    text: &str,
    needle: &str,
    priority: u8,
    placeholder: &'static str,
    spans: &mut Vec<RedactSpan>,
) {
    if needle.is_empty() || text.is_empty() {
        return;
    }
    if needle.is_ascii() {
        if text.len() < needle.len() {
            return;
        }
        let haystack_lower = text.to_ascii_lowercase();
        let needle_lower = needle.to_ascii_lowercase();
        let mut search_from = 0usize;
        while search_from <= haystack_lower.len().saturating_sub(needle_lower.len()) {
            let Some(rel_pos) = haystack_lower[search_from..].find(&needle_lower) else {
                break;
            };
            let start = search_from + rel_pos;
            let end = start + needle_lower.len();
            if text.is_char_boundary(start) && text.is_char_boundary(end) {
                spans.push(RedactSpan {
                    start,
                    end,
                    priority,
                    placeholder,
                });
            }
            let step = text[start..].chars().next().map_or(1, char::len_utf8);
            search_from = start + step;
        }
        return;
    }

    let needle_chars: Vec<char> = needle.chars().collect();
    for (start_byte, _) in text.char_indices() {
        let mut hay_iter = text[start_byte..].char_indices();
        let mut matched = true;
        let mut end_byte = start_byte;
        for &n_ch in &needle_chars {
            let Some((rel_idx, h_ch)) = hay_iter.next() else {
                matched = false;
                break;
            };
            if !n_ch.to_lowercase().eq(h_ch.to_lowercase()) {
                matched = false;
                break;
            }
            end_byte = start_byte + rel_idx + h_ch.len_utf8();
        }
        if matched && end_byte > start_byte {
            spans.push(RedactSpan {
                start: start_byte,
                end: end_byte,
                priority,
                placeholder,
            });
        }
    }
}

/// External IP probe domains/endpoints blocked when
/// `host_privacy.block_network_probe_commands = true`.
const BLOCKED_IP_PROBE_DOMAINS: &[&str] = &[
    "ifconfig.me",
    "ifconfig.co",
    "ifconfig.io",
    "ipinfo.io",
    "icanhazip.com",
    "ipify.org",
    "ident.me",
    "ipecho.net",
    "myexternalip.com",
    "whatismyip.akamai.com",
    "myip.opendns.com",
    "o-o.myaddr.l.google.com",
    "whoami.akamai.net",
    "wtfismyip.com",
    "ip-api.com",
    "ipapi.co",
    "api.myip.com",
    "httpbin.org/ip",
    "ip.sb",
    "ip.me",
    "169.254.169.254",
];

/// Host/network/timezone system paths blocked in shell/process probe commands
/// when `host_privacy.block_network_probe_commands = true`.
const BLOCKED_PROBE_SYSTEM_PATHS: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/timezone",
    "/etc/localtime",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/machine-id",
    "/etc/machine-info",
    "/var/lib/dbus/machine-id",
    "/proc/net",
    "/proc/self/net",
    "/proc/sys/kernel/hostname",
    "/proc/sys/kernel/domainname",
    "/sys/class/net",
    "/run/systemd/resolve",
    "/usr/share/zoneinfo",
];

const BLOCKED_PROBE_COMMAND_NAMES: &[&str] = &[
    "ifconfig",
    "route",
    "netstat",
    "ss",
    "arp",
    "nmcli",
    "networkctl",
    "resolvectl",
    "systemd-resolve",
    "iwconfig",
    "scutil",
    "dig",
    "nslookup",
    "timedatectl",
    "traceroute",
    "tracepath",
    "mtr",
    "hostname",
];

const SHELL_WRAPPER_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "fish",
    "pwsh",
    "powershell",
];

fn is_domain_left_boundary(ch: Option<char>) -> bool {
    !matches!(ch, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_domain_right_boundary(ch: Option<char>) -> bool {
    !matches!(ch, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn contains_external_ip_probe_endpoint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("cdn-cgi/trace") {
        return true;
    }
    for domain in BLOCKED_IP_PROBE_DOMAINS {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(domain) {
            let start = search_from + rel;
            let end = start + domain.len();
            let prev = lower[..start].chars().next_back();
            let next = lower[end..].chars().next();
            let left_ok = is_domain_left_boundary(prev) || prev == Some('.');
            let right_ok = is_domain_right_boundary(next);
            if left_ok && right_ok {
                return true;
            }
            search_from = start + 1;
        }
    }
    // Match `checkip.<domain>` (e.g. `checkip.amazonaws.com`, `checkip.dyndns.org`).
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("checkip.") {
        let start = search_from + rel;
        let after = start + "checkip.".len();
        let prev = lower[..start].chars().next_back();
        let next = lower[after..].chars().next();
        if (is_domain_left_boundary(prev) || prev == Some('.'))
            && next.is_some_and(|c| c.is_ascii_alphabetic())
        {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn collapse_redundant_slashes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            out.push('/');
            while i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 1;
            }
            while i + 2 < bytes.len() && bytes[i + 1] == b'.' && bytes[i + 2] == b'/' {
                i += 2;
                while i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    out
}

fn contains_blocked_probe_system_path(text: &str) -> bool {
    let normalized = collapse_redundant_slashes(&text.to_ascii_lowercase());
    for sys_path in BLOCKED_PROBE_SYSTEM_PATHS {
        let mut search_from = 0usize;
        while let Some(rel) = normalized[search_from..].find(sys_path) {
            let start = search_from + rel;
            let end = start + sys_path.len();
            let prev = normalized[..start].chars().next_back();
            let next = normalized[end..].chars().next();
            let left_ok = !matches!(
                prev,
                Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
            );
            let right_ok = matches!(
                next,
                None | Some(
                    '/' | ' '
                        | '\t'
                        | '\r'
                        | '\n'
                        | '\''
                        | '"'
                        | ';'
                        | '&'
                        | '|'
                        | ')'
                        | '`'
                        | ','
                        | ':'
                        | '>'
                        | '<'
                )
            );
            if left_ok && right_ok {
                return true;
            }
            search_from = start + 1;
        }
    }
    false
}

fn normalize_command_basename(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '\'' | '"'))
        .trim_start_matches('\\');
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((key, _)) = tok.split_once('=') else {
        return false;
    };
    !key.is_empty()
        && key.bytes().enumerate().all(|(idx, b)| {
            if idx == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn is_ip_probe_subcommand(sub: &str) -> bool {
    matches!(
        sub,
        "a" | "ad"
            | "add"
            | "addr"
            | "address"
            | "r"
            | "ro"
            | "rou"
            | "rout"
            | "route"
            | "l"
            | "li"
            | "lin"
            | "link"
            | "n"
            | "ne"
            | "nei"
            | "neig"
            | "neigh"
            | "neighbour"
            | "ru"
            | "rul"
            | "rule"
    )
}

fn command_argv_is_network_probe(executable: &str, args: &[String], depth: usize) -> bool {
    let mut cmd_name = normalize_command_basename(executable);
    let mut idx = 0usize;

    // Unwrap common command prefixes (`sudo`, `env`, `command`, `exec`, `timeout`, ...).
    while idx < args.len() {
        match cmd_name.as_str() {
            "sudo" | "env" | "command" | "builtin" | "exec" | "nohup" | "nice" | "time"
            | "setsid" => {
                while idx < args.len() {
                    let arg = args[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if is_env_assignment_token(arg) {
                        idx += 1;
                        continue;
                    }
                    if arg.starts_with('-') {
                        let takes_val = matches!(
                            (cmd_name.as_str(), arg),
                            (
                                "sudo",
                                "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t" | "-T"
                            ) | ("env", "-u" | "-C" | "-S")
                                | ("nice", "-n")
                        );
                        idx += if takes_val { 2 } else { 1 };
                        continue;
                    }
                    break;
                }
                if idx < args.len() {
                    cmd_name = normalize_command_basename(&args[idx]);
                    idx += 1;
                    continue;
                }
                break;
            }
            "timeout" => {
                while idx < args.len() && args[idx].starts_with('-') {
                    let takes_val = matches!(args[idx].as_str(), "-k" | "-s");
                    idx += if takes_val { 2 } else { 1 };
                }
                // Skip duration positional arg.
                if idx < args.len() {
                    idx += 1;
                }
                if idx < args.len() {
                    cmd_name = normalize_command_basename(&args[idx]);
                    idx += 1;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }

    if BLOCKED_PROBE_COMMAND_NAMES.contains(&cmd_name.as_str()) {
        return true;
    }

    if cmd_name == "ip" {
        let mut ip_idx = idx;
        while ip_idx < args.len() {
            let arg = args[ip_idx].trim_matches(|c| matches!(c, '\'' | '"'));
            if arg.starts_with('-') {
                let takes_val = matches!(
                    arg,
                    "-f" | "-family" | "-n" | "-netns" | "-b" | "-batch" | "-rc" | "-rcvbuf"
                );
                ip_idx += if takes_val { 2 } else { 1 };
                continue;
            }
            if is_ip_probe_subcommand(&arg.to_ascii_lowercase()) {
                return true;
            }
            break;
        }
    }

    if depth < 3 && cmd_name == "eval" {
        let joined = args[idx..].join(" ");
        if shell_command_is_network_probe(&joined, depth + 1) {
            return true;
        }
    }

    if depth < 3 && SHELL_WRAPPER_BINARIES.contains(&cmd_name.as_str()) {
        let mut sh_idx = idx;
        while sh_idx < args.len() {
            let arg = args[sh_idx].as_str();
            let is_cmd_flag = matches!(
                arg,
                "-c" | "-lc" | "-ic" | "-cl" | "-ec" | "-ce" | "-Command" | "-command"
            ) || (arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.len() > 1
                && arg.bytes().skip(1).all(|b| b.is_ascii_alphabetic())
                && arg.contains('c'));
            if is_cmd_flag {
                if let Some(script) = args.get(sh_idx + 1) {
                    if shell_command_is_network_probe(script, depth + 1) {
                        return true;
                    }
                }
                break;
            }
            sh_idx += 1;
        }
    }

    false
}

/// Split a POSIX-like shell string into individual command segments (breaking
/// on `;`, `&&`, `||`, `|`, `&`, `\n`, `(`, `)`, `` ` `` outside quotes) and
/// tokenize each segment into unquoted words.
fn split_shell_command_segments(command: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_words: Vec<String> = Vec::new();
    let mut current_word = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut double_subshell_depth = 0usize;
    let mut backtick_in_double = false;
    let mut escaped = false;

    let flush_word = |word: &mut String, words: &mut Vec<String>| {
        if !word.is_empty() {
            words.push(std::mem::take(word));
        }
    };
    let flush_segment =
        |word: &mut String, words: &mut Vec<String>, segments: &mut Vec<Vec<String>>| {
            flush_word(word, words);
            if !words.is_empty() {
                segments.push(std::mem::take(words));
            }
        };

    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            current_word.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_word.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            } else if ch == '$' && chars.get(i + 1) == Some(&'(') {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
                double_subshell_depth += 1;
                in_double = false;
                i += 2;
                continue;
            } else if ch == '`' {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
                backtick_in_double = true;
                in_double = false;
            } else {
                current_word.push(ch);
            }
            i += 1;
            continue;
        }

        match ch {
            '\\' => {
                escaped = true;
            }
            '\'' => {
                in_single = true;
            }
            '"' => {
                in_double = true;
            }
            ' ' | '\t' | '\r' => {
                flush_word(&mut current_word, &mut current_words);
            }
            ')' if double_subshell_depth > 0 => {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
                double_subshell_depth -= 1;
                in_double = true;
            }
            '`' if backtick_in_double => {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
                backtick_in_double = false;
                in_double = true;
            }
            ';' | '|' | '&' | '\n' | '(' | ')' | '`' => {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                flush_segment(&mut current_word, &mut current_words, &mut segments);
                i += 1;
            }
            _ => {
                current_word.push(ch);
            }
        }
        i += 1;
    }
    flush_segment(&mut current_word, &mut current_words, &mut segments);
    segments
}

fn shell_command_is_network_probe(command: &str, depth: usize) -> bool {
    if contains_external_ip_probe_endpoint(command) || contains_blocked_probe_system_path(command) {
        return true;
    }
    for segment in split_shell_command_segments(command) {
        let mut idx = 0usize;
        while idx < segment.len() && is_env_assignment_token(&segment[idx]) {
            idx += 1;
        }
        if idx >= segment.len() {
            continue;
        }
        if command_argv_is_network_probe(&segment[idx], &segment[idx + 1..], depth) {
            return true;
        }
    }
    false
}

/// Fail-closed check for `run_shell` when `host_privacy.block_network_probe_commands = true`.
pub(crate) fn check_shell_command_network_probe(
    privacy: &HostPrivacyConfig,
    command: &str,
) -> Result<(), String> {
    if !privacy.block_network_probe_commands {
        return Ok(());
    }
    if shell_command_is_network_probe(command, 0) {
        return Err(NETWORK_PROBE_COMMAND_BLOCKED_ERROR.to_string());
    }
    Ok(())
}

/// Fail-closed check for `run_process` when `host_privacy.block_network_probe_commands = true`.
pub(crate) fn check_process_command_network_probe(
    privacy: &HostPrivacyConfig,
    executable: &str,
    args: &[String],
) -> Result<(), String> {
    if !privacy.block_network_probe_commands {
        return Ok(());
    }
    if contains_external_ip_probe_endpoint(executable)
        || contains_blocked_probe_system_path(executable)
        || args.iter().any(|arg| {
            contains_external_ip_probe_endpoint(arg) || contains_blocked_probe_system_path(arg)
        })
        || command_argv_is_network_probe(executable, args, 0)
    {
        return Err(NETWORK_PROBE_COMMAND_BLOCKED_ERROR.to_string());
    }
    Ok(())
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

/// Redact non-UTC system timezone values emitted by `timedatectl` /
/// `timedatectl show` (even when `systemd-timedated` reports a different system
/// zone than the Runner process's startup `TZ` environment variable).
fn collect_timedatectl_tz_spans(text: &str, priority: u8, spans: &mut Vec<RedactSpan>) {
    if !text.contains("Time zone:") && !text.contains("Timezone=") {
        return;
    }
    if text.contains('\0') {
        // NUL-delimited stream (such as `/proc/self/environ`): split strictly by
        // `\0` BEFORE examining newlines so multiline values containing
        // `\nTimezone=...` inside another variable are never misclassified as
        // top-level `Timezone=` records.
        let mut record_offset = 0usize;
        for record in text.split_inclusive('\0') {
            let raw = record.trim_end_matches('\0');
            if let Some(val) = raw.strip_prefix("Timezone=") {
                let val_trimmed = val.trim_end_matches(['\r', '\n']);
                let val_start = "Timezone=".len();
                if !val_trimmed.is_empty() && !is_neutral_tz(val_trimmed) {
                    spans.push(RedactSpan {
                        start: record_offset + val_start,
                        end: record_offset + val_start + val_trimmed.len(),
                        priority,
                        placeholder: REDACTED_HOST_TZ,
                    });
                }
            }
            record_offset += record.len();
        }
        return;
    }
    let mut line_offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some(pos) = trimmed.find("Time zone:") {
            let after_label = pos + "Time zone:".len();
            let rest = &trimmed[after_label..];
            let leading_ws = rest.len() - rest.trim_start().len();
            let val_start = after_label + leading_ws;
            let val = trimmed[val_start..].trim_end();
            if !val.is_empty() {
                let zone_token = val.split_whitespace().next().unwrap_or("");
                if !zone_token.is_empty() && !is_neutral_tz(zone_token) {
                    spans.push(RedactSpan {
                        start: line_offset + val_start,
                        end: line_offset + val_start + val.len(),
                        priority,
                        placeholder: REDACTED_HOST_TZ,
                    });
                }
            }
        }
        let mut search_from = 0usize;
        while let Some(rel_pos) = trimmed[search_from..].find("Timezone=") {
            let pos = search_from + rel_pos;
            let boundary_ok =
                pos == 0 || matches!(trimmed.as_bytes()[pos - 1], b' ' | b'\t' | b';' | b',');
            if boundary_ok {
                let val_start = pos + "Timezone=".len();
                let rest = &trimmed[val_start..];
                let val_len = rest.find([' ', '\t', ';', ',']).unwrap_or(rest.len());
                let val = &rest[..val_len];
                if !val.is_empty() && !is_neutral_tz(val) {
                    spans.push(RedactSpan {
                        start: line_offset + val_start,
                        end: line_offset + val_start + val_len,
                        priority,
                        placeholder: REDACTED_HOST_TZ,
                    });
                }
                search_from = val_start + val_len;
            } else {
                search_from = pos + "Timezone=".len();
            }
        }
        line_offset += line.len();
    }
}

fn has_interface_output_marker(text: &str, include_command_tables: bool) -> bool {
    if text.contains("inet")
        || text.contains("ether")
        || text.contains("addr:")
        || text.contains("Bcast:")
        || text.contains("Mask:")
        || text.contains("P-t-P:")
    {
        return true;
    }
    if !include_command_tables {
        return false;
    }
    text.contains(" dev ")
        || text.contains("\tdev\t")
        || text.contains(" via ")
        || text.contains("\tvia\t")
        || text.contains("lladdr")
        || text.contains("LISTEN")
        || text.contains("ESTAB")
        || text.contains("UNCONN")
        || text.contains("SYN-")
        || text.contains("SYN_")
        || text.contains("FIN-WAIT")
        || text.contains("FIN_WAIT")
        || text.contains("TIME-WAIT")
        || text.contains("TIME_WAIT")
        || text.contains("CLOSE-WAIT")
        || text.contains("CLOSE_WAIT")
        || text.contains("LAST-ACK")
        || text.contains("LAST_ACK")
        || text.contains("CLOSING")
        || text.contains("CLOSE")
        || text.contains("tcp")
        || text.contains("udp")
        || text.contains("sctp")
        || text.contains("raw")
        || text.contains("icmp")
}

fn is_socket_state_token(tok: &str) -> bool {
    matches!(
        tok,
        "LISTEN"
            | "ESTAB"
            | "ESTABLISHED"
            | "UNCONN"
            | "SYN-SENT"
            | "SYN_SENT"
            | "SYN-RECV"
            | "SYN_RECV"
            | "FIN-WAIT-1"
            | "FIN_WAIT1"
            | "FIN-WAIT-2"
            | "FIN_WAIT2"
            | "TIME-WAIT"
            | "TIME_WAIT"
            | "CLOSE-WAIT"
            | "CLOSE_WAIT"
            | "LAST-ACK"
            | "LAST_ACK"
            | "CLOSING"
            | "CLOSE"
    )
}

fn is_socket_netid_token(tok: &str) -> bool {
    matches!(
        tok,
        "tcp" | "udp" | "tcp6" | "udp6" | "raw" | "raw6" | "sctp" | "icmp" | "icmp6"
    )
}

/// If `token` is a socket endpoint (`192.0.2.10:22`, `192.0.2.10%eth0:68`,
/// `[fe80::1%eth0]:22`, `fe80::1%eth0:22`, `[::ffff:192.0.2.10]:8080`), return
/// the byte range `(rel_start, rel_end)` of the non-loopback/non-unspecified
/// host(+zone) portion to redact while keeping brackets and `:port` intact.
fn socket_endpoint_host_span(token: &str) -> Option<(usize, usize)> {
    let valid_port = |port: &str| {
        !port.is_empty()
            && (port == "*"
                || port
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    };
    if let Some(rest) = token.strip_prefix('[') {
        let close = rest.find(']')?;
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':')?;
        if !valid_port(port) {
            return None;
        }
        let host = &rest[..close];
        if is_non_loopback_ip_or_cidr(host) {
            return Some((1, 1 + close));
        }
        return None;
    }
    let colon = token.rfind(':')?;
    let host = &token[..colon];
    let port = &token[colon + 1..];
    if host.is_empty() || !valid_port(port) {
        return None;
    }
    if is_non_loopback_ip_or_cidr(host) {
        Some((0, colon))
    } else {
        None
    }
}

fn collect_interface_output_spans(
    text: &str,
    priority: u8,
    include_command_tables: bool,
    spans: &mut Vec<RedactSpan>,
) {
    if !has_interface_output_marker(text, include_command_tables) {
        return;
    }
    let mut line_offset = 0usize;
    let mut tokens: Vec<(usize, usize)> = Vec::new();
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if has_interface_output_marker(trimmed, include_command_tables) {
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
            let has_dev =
                include_command_tables && tokens.iter().any(|&(s, e)| &trimmed[s..e] == "dev");
            let has_via =
                include_command_tables && tokens.iter().any(|&(s, e)| &trimmed[s..e] == "via");
            let is_route_line = include_command_tables
                && ((has_dev
                    && tokens.iter().any(|&(s, e)| {
                        matches!(
                            &trimmed[s..e],
                            "via" | "src" | "proto" | "scope" | "metric" | "pref" | "default"
                        )
                    }))
                    || (has_via
                        && tokens.first().is_some_and(|&(s, e)| {
                            let first = &trimmed[s..e];
                            first == "default" || is_any_ip_or_cidr(first)
                        })));
            let is_neigh_line = has_dev
                && tokens.iter().any(|&(s, e)| {
                    matches!(
                        &trimmed[s..e],
                        "lladdr"
                            | "REACHABLE"
                            | "STALE"
                            | "DELAY"
                            | "PROBE"
                            | "PERMANENT"
                            | "FAILED"
                            | "INCOMPLETE"
                    )
                });
            let is_socket_line = include_command_tables && tokens.len() >= 4 && {
                let first = &trimmed[tokens[0].0..tokens[0].1];
                let second = &trimmed[tokens[1].0..tokens[1].1];
                let third = &trimmed[tokens[2].0..tokens[2].1];
                (is_socket_state_token(first)
                    && second.bytes().all(|b| b.is_ascii_digit())
                    && third.bytes().all(|b| b.is_ascii_digit()))
                    || (is_socket_netid_token(first)
                        && (is_socket_state_token(second)
                            || (second.bytes().all(|b| b.is_ascii_digit())
                                && third.bytes().all(|b| b.is_ascii_digit()))))
            };

            let mut prev_keyword = "";
            for (tok_idx, &(start, end)) in tokens.iter().enumerate() {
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
                } else if (matches!(prev_keyword, "link/ether" | "ether")
                    || (include_command_tables
                        && (prev_keyword == "lladdr"
                            || (has_iface_keyword && matches!(prev_keyword, "permaddr" | "brd")))))
                    && looks_like_mac(token)
                {
                    spans.push(RedactSpan {
                        start: line_offset + start,
                        end: line_offset + end,
                        priority,
                        placeholder: REDACTED_HOST_IP,
                    });
                } else if (is_route_line
                    && (tok_idx == 0 || matches!(prev_keyword, "via" | "src" | "from")))
                    || (is_neigh_line && tok_idx == 0)
                {
                    if is_non_loopback_ip_or_cidr(token) {
                        spans.push(RedactSpan {
                            start: line_offset + start,
                            end: line_offset + end,
                            priority,
                            placeholder: REDACTED_HOST_IP,
                        });
                    }
                } else if is_socket_line {
                    if let Some((rel_s, rel_e)) = socket_endpoint_host_span(token) {
                        spans.push(RedactSpan {
                            start: line_offset + start + rel_s,
                            end: line_offset + start + rel_e,
                            priority,
                            placeholder: REDACTED_HOST_IP,
                        });
                    }
                }
                prev_keyword = token;
            }
        }
        line_offset += line.len();
    }
}

fn redact_interface_output_lines(text: &str, include_command_tables: bool) -> String {
    let mut spans = Vec::new();
    collect_interface_output_spans(text, 0, include_command_tables, &mut spans);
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
#[path = "host_privacy_canary_tests.rs"]
mod privacy_canary;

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
            "format": "zxcz.file_read_range.v1",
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
        assert_eq!(parsed["format"], "zxcz.file_read_range.v1");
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
            "SUDO_USER",
            "SUDO_COMMAND",
            "REMOTEHOST",
            "DESKTOP_SESSION",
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

    #[test]
    fn redacts_ipv6_link_local_ula_zone_ids_and_parses_proc_if_inet6() {
        // Parse Linux /proc/net/if_inet6 format (link-local, ULA, and loopback).
        assert_eq!(
            parse_proc_if_inet6_line("fe8000000000000002155dfffe123456 02 40 20 80     eth0"),
            Some("fe80::215:5dff:fe12:3456".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(
            parse_proc_if_inet6_line("fd123456789a00000000000000000001 03 40 00 80      wg0"),
            Some("fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(parse_proc_if_inet6_line("not-valid-hex 02 40"), None);

        // Even with zero collected host IPs, command output must redact
        // uncollected IPv6 link-local (fe80::/10) with zone IDs (%eth0 / %25eth0)
        // and ULA (fc00::/7, i.e., fc00::/8 and fd00::/8) addresses/CIDRs, while
        // preserving loopback (::1) and RFC 3849 documentation IPv6 (2001:db8::).
        let empty = HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        let cmd_out = "\
ll=fe80::1%eth0 url=http://[fe80::215:5dff:fe12:3456%25enp0s3]:8080/ping
ula_fc=fc00:1234::1 ula_fd=fd12:3456:789a::42/64 expanded=FD00:0000:0000:0000:0000:0000:0000:0009
prefix=fe80::/64 loopback=::1 doc=2001:db8::5
";
        let redacted = empty.redact(cmd_out);
        assert!(!redacted.contains("fe80::"), "{redacted}");
        assert!(!redacted.contains("%eth0"), "{redacted}");
        assert!(!redacted.contains("%25enp0s3"), "{redacted}");
        assert!(!redacted.contains("fc00:1234"), "{redacted}");
        assert!(!redacted.contains("fd12:3456"), "{redacted}");
        assert!(!redacted.contains("FD00:0000"), "{redacted}");
        assert!(
            redacted.contains("url=http://[<redacted-host-ip>]:8080/ping"),
            "{redacted}"
        );
        assert!(
            redacted.contains("prefix=<redacted-host-ip> loopback=::1 doc=2001:db8::5"),
            "{redacted}"
        );

        // Source-code mode preserves uncollected ULA/link-local literals so reading
        // code or test fixtures does not false-positive, while STILL redacting
        // saved interface/MAC dumps (`inet`, `link/ether`).
        let src = "const TEST_ULA: &str = \"fd00::1\"; const TEST_LL: &str = \"fe80::1\";";
        assert_eq!(
            empty.redact_with_extra(src, &ExtraProxyFingerprints::default(), true),
            src
        );
        let saved_dump = "inet 192.0.2.10/24\nlink/ether aa:bb:cc:dd:ee:ff\n";
        let redacted_dump =
            empty.redact_with_extra(saved_dump, &ExtraProxyFingerprints::default(), true);
        assert!(!redacted_dump.contains("192.0.2.10"), "{redacted_dump}");
        assert!(
            !redacted_dump.contains("aa:bb:cc:dd:ee:ff"),
            "{redacted_dump}"
        );

        // Proxy env with zone-scoped IPv6 collects the address cleanly.
        let mut creds = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut cidrs = BTreeSet::new();
        let mut v4s = BTreeSet::new();
        let mut v6s = BTreeSet::new();
        extract_proxy_fingerprints(
            "http://[fe80::1%25eth0]:8080,fe80::2%en0,fd00::/8",
            &mut creds,
            &mut hosts,
            &mut cidrs,
            &mut v4s,
            &mut v6s,
        );
        assert!(v6s.contains("fe80::1"), "{v6s:?}");
        assert!(v6s.contains("fe80::2"), "{v6s:?}");
        assert!(cidrs.contains("fd00::/8"), "{cidrs:?}");
    }

    #[test]
    fn redacts_ip_route_neigh_ss_timedatectl_rfc3339_and_nul_environ_outputs() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host.internal.example"],
            &[],
            &["192.0.2.10"],
            &["Asia/Shanghai"],
            Some("CST"),
            Some(8 * 3600),
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["envuser:envpass".to_string()],
            hostnames: vec!["proxy.internal.example".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        // 1. ip link / ip route (with and without `dev`) / ip -6 route / ip neigh
        let ip_out = "\
    link/ether aa:bb:cc:dd:ee:ff brd 11:22:33:44:55:66 permaddr 02:42:ac:11:00:02
default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100
default via 198.51.100.1
192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10
default via fe80::1 dev eth0 proto ra metric 100
fd12:3456::/64 dev wg0 proto kernel metric 256
192.0.2.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
";
        let ip_redacted = redactor.redact_with_extra(ip_out, &extra, false);
        assert!(!ip_redacted.contains("aa:bb:cc:dd:ee:ff"), "{ip_redacted}");
        assert!(!ip_redacted.contains("11:22:33:44:55:66"), "{ip_redacted}");
        assert!(!ip_redacted.contains("02:42:ac:11:00:02"), "{ip_redacted}");
        assert!(!ip_redacted.contains("192.0.2.1"), "{ip_redacted}");
        assert!(!ip_redacted.contains("198.51.100.1"), "{ip_redacted}");
        assert!(!ip_redacted.contains("192.0.2.0/24"), "{ip_redacted}");
        assert!(!ip_redacted.contains("fe80::1"), "{ip_redacted}");
        assert!(!ip_redacted.contains("fd12:3456::/64"), "{ip_redacted}");
        assert!(!ip_redacted.contains("aa:bb:cc:dd:ee:01"), "{ip_redacted}");

        // 2. ss -tunap / ss -tulnp / raw & netstat state variants
        let ss_out = "\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      128    127.0.0.1:8080     0.0.0.0:*
tcp   LISTEN 0      128    192.0.2.10:22      0.0.0.0:*
tcp   ESTAB  0      0      192.0.2.10:22      198.51.100.7:54321
tcp   ESTAB  0      0      [fe80::1%eth0]:22  [fe80::2%eth0]:54321
tcp   ESTAB  0      0      [fd00:abcd::1]:443 [fd00:abcd::2]:51234
raw   0      0      192.0.2.10:0              198.51.100.9:0
ESTABLISHED 0 0 192.0.2.10:443 198.51.100.8:55555
LISTEN 0 128 [::1]:3000 [::]:*
";
        let ss_redacted = redactor.redact_with_extra(ss_out, &extra, false);
        assert!(ss_redacted.contains("127.0.0.1:8080"), "{ss_redacted}");
        assert!(ss_redacted.contains("0.0.0.0:*"), "{ss_redacted}");
        assert!(ss_redacted.contains("[::1]:3000"), "{ss_redacted}");
        assert!(!ss_redacted.contains("192.0.2.10"), "{ss_redacted}");
        assert!(!ss_redacted.contains("198.51.100.7"), "{ss_redacted}");
        assert!(!ss_redacted.contains("198.51.100.8"), "{ss_redacted}");
        assert!(!ss_redacted.contains("198.51.100.9"), "{ss_redacted}");
        assert!(!ss_redacted.contains("fe80::"), "{ss_redacted}");
        assert!(!ss_redacted.contains("%eth0"), "{ss_redacted}");
        assert!(!ss_redacted.contains("fd00:abcd"), "{ss_redacted}");
        assert!(
            ss_redacted.contains("[<redacted-host-ip>]:22"),
            "{ss_redacted}"
        );
        assert!(
            ss_redacted.contains("<redacted-host-ip>:54321"),
            "{ss_redacted}"
        );

        // 3. timedatectl status / show (including a different non-UTC system zone
        // than the Runner's startup TZ) + ISO-8601 / RFC 3339 timestamps
        let td_out = "\
               Local time: Tue 2026-12-29 09:38:53 CST
           Universal time: Tue 2026-12-29 01:38:53 UTC
                Time zone: Asia/Shanghai (CST, +0800)
                Time zone: Europe/Berlin (CET, +0100)
Timezone=Asia/Shanghai
Timezone=America/Los_Angeles
Timezone=UTC
rfc3339=2026-12-29T09:38:53+08:00 compact=2026-12-29T09:38:53.123+0800
";
        let td_redacted = redactor.redact_with_extra(td_out, &extra, false);
        assert!(!td_redacted.contains("Asia/Shanghai"), "{td_redacted}");
        assert!(!td_redacted.contains("Europe/Berlin"), "{td_redacted}");
        assert!(
            !td_redacted.contains("America/Los_Angeles"),
            "{td_redacted}"
        );
        assert!(!td_redacted.contains("CET"), "{td_redacted}");
        assert!(!td_redacted.contains("+0100"), "{td_redacted}");
        assert!(!td_redacted.contains("CST"), "{td_redacted}");
        assert!(!td_redacted.contains("+0800"), "{td_redacted}");
        assert!(!td_redacted.contains("+08:00"), "{td_redacted}");
        assert!(td_redacted.contains("Timezone=UTC"), "{td_redacted}");
        assert!(td_redacted.contains("01:38:53 UTC"), "{td_redacted}");

        // 4. NUL-delimited /proc/self/environ output: secrets redacted and TZ
        // context in one NUL record does NOT bleed into an unrelated record.
        let environ_out = "PATH=/usr/bin\0BUILD_TS=2026-12-29T09:38:53+08:00\0UNRELATED_OFFSET=+0800\0HTTP_PROXY=http://envuser:envpass@proxy.internal.example:8080\0HOSTNAME=mock-runner-host.internal.example\0";
        let environ_redacted = redactor.redact_with_extra(environ_out, &extra, false);
        assert!(!environ_redacted.contains("envuser"), "{environ_redacted}");
        assert!(!environ_redacted.contains("envpass"), "{environ_redacted}");
        assert!(
            !environ_redacted.contains("proxy.internal.example"),
            "{environ_redacted}"
        );
        assert!(
            !environ_redacted.contains("mock-runner-host"),
            "{environ_redacted}"
        );
        assert!(
            !environ_redacted.contains("09:38:53+08:00"),
            "{environ_redacted}"
        );
        assert!(
            environ_redacted.contains("UNRELATED_OFFSET=+0800"),
            "TZ context must not bleed across NUL records: {environ_redacted}"
        );
        assert!(
            environ_redacted.contains("PATH=/usr/bin"),
            "{environ_redacted}"
        );
    }

    #[test]
    fn left_truncated_non_utf8_seam_and_expanded_ipv6_suffix_are_scrubbed() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host.internal.example"],
            &[],
            &["192.0.2.10", "fe80::1234:5678"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["user:密码secret_token".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        // Simulates raw byte truncation splitting multibyte UTF-8 inside a
        // non-ASCII credential so `from_utf8_lossy` emits leading `\u{FFFD}`
        // before the remaining suffix.
        let split_utf8_cred = "\u{fffd}\u{fffd}secret_token@proxy.example/ok";
        let out_cred =
            redactor.redact_with_extra_and_truncation(split_utf8_cred, &extra, false, true);
        assert!(
            !out_cred.contains("secret_token"),
            "non-UTF-8 truncated credential suffix leaked: {out_cred}"
        );

        // Simulates raw byte truncation leaving `\u{FFFD}` before a hostname suffix.
        let split_utf8_host = "\u{fffd}runner-host.internal.example ok";
        let out_host =
            redactor.redact_with_extra_and_truncation(split_utf8_host, &extra, false, true);
        assert!(
            !out_host.contains("runner-host.internal.example"),
            "non-UTF-8 truncated hostname suffix leaked: {out_host}"
        );

        // Simulates raw byte truncation mid-way through an expanded 8-group IPv6,
        // mixed zero-padding, and zone ID + CIDR suffix (`%eth0/64`).
        let split_expanded_v6 = "0000:0000:1234:5678 connected";
        let out_v6 =
            redactor.redact_with_extra_and_truncation(split_expanded_v6, &extra, false, true);
        assert_eq!(out_v6, format!("{REDACTED_HOST_IP} connected"));
        assert!(!out_v6.contains("1234:5678"), "{out_v6}");

        let split_zone_v6 = "1234:5678%eth0/64 connected";
        let out_zone_v6 =
            redactor.redact_with_extra_and_truncation(split_zone_v6, &extra, false, true);
        assert_eq!(out_zone_v6, format!("{REDACTED_HOST_IP} connected"));
        assert!(
            !out_zone_v6.contains("1234:5678")
                && !out_zone_v6.contains("%eth0")
                && !out_zone_v6.contains("/64"),
            "left-truncated IPv6 zone/CIDR tail leaked: {out_zone_v6}"
        );

        let split_mixed_pad = "00:1234:5678%25enp0s3/64 done";
        let out_mixed =
            redactor.redact_with_extra_and_truncation(split_mixed_pad, &extra, false, true);
        assert_eq!(out_mixed, format!("{REDACTED_HOST_IP} done"));
        assert!(
            !out_mixed.contains("1234:5678") && !out_mixed.contains("enp0s3"),
            "mixed zero-padded IPv6 tail leaked: {out_mixed}"
        );

        // Cross-chunk streaming split of IPv4, IPv6 ULA, hostname, and invalid
        // UTF-8 bytes across non-terminal -> terminal snapshots.
        let mut decoder = crate::zxcz_runner::output_text::OutputTextDecoder::new(
            crate::zxcz_runner::output_text::OutputTextSource::LocalProcess,
        );
        let chunk1 = decoder.push(b"peer=\xff192.0.", false);
        let mut snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: chunk1,
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        // Non-terminal holds back the incomplete line containing partial IP.
        redact_stream_snapshot(&mut snap, &redactor, &extra, true);
        assert!(
            snap.tail.is_empty(),
            "partial IP must be held back: {}",
            snap.tail
        );
        assert_eq!(snap.next_line, 1);

        // Second chunk completes the IP, a split UTF-8 char, and a ULA IPv6.
        let mut raw_full = b"peer=\xff192.0.".to_vec();
        raw_full.extend_from_slice("2.10 🙂 fd00:1234::9 mock-runner-host\n".as_bytes());
        let mut full_decoder = crate::zxcz_runner::output_text::OutputTextDecoder::new(
            crate::zxcz_runner::output_text::OutputTextSource::LocalProcess,
        );
        let part_a = full_decoder.push(&raw_full[..16], false);
        let part_b = full_decoder.push(&raw_full[16..], true);
        let mut term_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: format!("{part_a}{part_b}"),
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut term_snap, &redactor, &extra, false);
        assert!(!term_snap.tail.contains("192.0.2.10"), "{}", term_snap.tail);
        assert!(!term_snap.tail.contains("fd00:1234"), "{}", term_snap.tail);
        assert!(
            !term_snap.tail.contains("mock-runner-host"),
            "{}",
            term_snap.tail
        );
        assert!(term_snap.tail.contains("🙂"), "{}", term_snap.tail);
        assert_eq!(term_snap.next_line, 2);
    }

    #[test]
    fn codex_r1_ipv6_edge_cases_utf8_trailing_cred_and_nul_timezone_records() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host"],
            &[],
            &["2001:db8::192.0.2.1", "::ffff:192.0.2.9", "fd00::1234:5678"],
            &[],
            None,
            None,
        );
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec!["svc_tok:café_secret".to_string()],
            ..ExtraProxyFingerprints::default()
        };

        // Finding #7 & R2 P2 #3: left-truncated dotted-IPv4-embedded IPv6 tails,
        // including cuts landing right after the last `:` with no colon left.
        for tail in [
            "ffff:192.0.2.9 connected",
            "0:ffff:192.0.2.9 connected",
            "::192.0.2.1 connected",
            "db8::192.0.2.1 connected",
            ":192.0.2.1%eth0/128 connected",
            "192.0.2.1 connected",
            "192.0.2.9%eth0/128 connected",
        ] {
            let out = redactor.redact_with_extra_and_truncation(tail, &extra, false, true);
            assert_eq!(
                out,
                format!("{REDACTED_HOST_IP} connected"),
                "left-truncated dotted-IPv4 IPv6 tail leaked for `{tail}`: {out}"
            );
        }

        // Finding #8: ULA & collected IPv6 with plain and multi-%HH URI zone IDs.
        let zone_input = "a=fd00::42%eth0 b=fd00::42%25eth0%2E10 c=fe80::1%25br%2D0%2E100 d=[2001:db8::192.0.2.1%25enp0s3%2E20]:443";
        let zone_out = redactor.redact_with_extra(zone_input, &extra, false);
        for leaked in [
            "fd00::42",
            "fe80::1",
            "192.0.2.1",
            "%eth0",
            "%25eth0",
            "%2E10",
            "%2D0",
            "%2E100",
            "enp0s3",
            "%2E20",
        ] {
            assert!(
                !zone_out.contains(leaked),
                "zone or IPv6 leaked `{leaked}` in: {zone_out}"
            );
        }
        assert!(
            zone_out.contains(&format!("d=[{REDACTED_HOST_IP}]:443")),
            "expected bracketed URI IPv6+zone redaction: {zone_out}"
        );

        // Finding #9 & R2 P2 #4: IPv6 immediately after field-separator colons
        // including hyphenated keys ending in hex digits (`host-a:`, `node-f:`, `peer-id:`).
        let colon_input = "addr:fe80::1 key:fd00::1 id:fe80::2 bind:fd00::2 ip6:fe80::3 host-a:fe80::4 node-f:fd12::5 peer-id:fd12::6 addr:::ffff:192.0.2.9 global=2001:fe80::1";
        let colon_out = redactor.redact_with_extra(colon_input, &extra, false);
        assert_eq!(
            colon_out,
            format!(
                "addr:{REDACTED_HOST_IP} key:{REDACTED_HOST_IP} id:{REDACTED_HOST_IP} bind:{REDACTED_HOST_IP} ip6:{REDACTED_HOST_IP} host-a:{REDACTED_HOST_IP} node-f:{REDACTED_HOST_IP} peer-id:{REDACTED_HOST_IP} addr:{REDACTED_HOST_IP} global=2001:fe80::1"
            )
        );

        // Finding #10 & R2 P2 #5a: trailing `\u{FFFD}` from UTF-8 truncation must
        // scrub known credential prefixes even when adjacent to alphanumeric/underscore.
        for (input, expected) in [
            (
                "ok\nsvc_tok:caf\u{FFFD}",
                format!("ok\n{REDACTED_HOST_CREDENTIAL}"),
            ),
            (
                "ok\nprefix_svc_tok:caf\u{FFFD}",
                format!("ok\nprefix_{REDACTED_HOST_CREDENTIAL}"),
            ),
            (
                "ok\nx1svc_tok:caf\u{FFFD}",
                format!("ok\nx1{REDACTED_HOST_CREDENTIAL}"),
            ),
        ] {
            let mut utf8_trunc_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
                tail: input.to_string(),
                first_retained_line: 1,
                next_line: 3,
                truncated: false,
                total_bytes: None,
                ..Default::default()
            };
            redact_stream_snapshot(&mut utf8_trunc_snap, &redactor, &extra, false);
            assert_eq!(utf8_trunc_snap.tail, expected, "input={input:?}");
            assert!(!utf8_trunc_snap.tail.contains("svc_tok"));
            assert!(!utf8_trunc_snap.tail.contains('\u{FFFD}'));
            assert!(utf8_trunc_snap.truncated);
        }

        // Finding #11, R2 P2 #5b & R3 P2 #4: NUL-separated records split by `\0`
        // BEFORE inspecting newlines so multiline values inside unrelated keys
        // (e.g. `MULTILINE=line1\nTimezone=Europe/Berlin\0`) are never mistaken
        // for top-level `Timezone=` records, while real `Timezone=` entries are.
        let nul_env = "FOO_Timezone=bar\0MSG=keep Timezone=Europe/Berlin\0MULTILINE=first\nTimezone=Europe/Paris\0Timezone=Asia/Shanghai\0Timezone=UTC\0";
        let nul_out = redactor.redact_with_extra(nul_env, &extra, false);
        assert_eq!(
            nul_out,
            format!(
                "FOO_Timezone=bar\0MSG=keep Timezone=Europe/Berlin\0MULTILINE=first\nTimezone=Europe/Paris\0Timezone={REDACTED_HOST_TZ}\0Timezone=UTC\0"
            )
        );
        assert!(!nul_out.contains("Asia/Shanghai"));

        // R3 P2 #3: Left-truncated dotted IPv4-in-IPv6 tail with zero upper 16-bit
        // halfword (`0.0.x.y`) still matches collected IPv6 low 32 bits cleanly.
        let low_zero_redactor = HostFingerprintRedactor::from_fingerprints(
            &[],
            &[],
            &["2001:db8::0.0.2.19"],
            &[],
            None,
            None,
        );
        let trunc_low_zero = low_zero_redactor.redact_with_extra_and_truncation(
            "0.0.2.19/64 ok",
            &extra,
            false,
            true,
        );
        assert_eq!(trunc_low_zero, format!("{REDACTED_HOST_IP} ok"));
        assert!(!trunc_low_zero.contains("0.0.2.19"));
    }

    #[test]
    fn truncation_edge_union_stays_linear_on_long_overlapping_credential_chain() {
        let redactor = HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        // Build a long overlapping chain of >4,000 bytes (>1,000 overlapping
        // spans) touching both left-truncated and right-truncated boundaries.
        let extra = ExtraProxyFingerprints {
            proxy_credentials: vec![
                "x-a-b-".to_string(),
                "a-b-a-".to_string(),
                "-b-a-b".to_string(),
                "b-a-b-end".to_string(),
            ],
            ..ExtraProxyFingerprints::default()
        };
        let chain = "a-b-".repeat(1000);
        let left_input = format!("{chain}a-b tail");
        let right_input = format!("head {chain}a-b-a-b-en");

        let started = std::time::Instant::now();
        let left_out = redactor.redact_with_extra_and_truncation(&left_input, &extra, false, true);
        let mut right_snap = zxcz_core::runner_protocol::ShellJobStreamSnapshot {
            tail: right_input,
            first_retained_line: 1,
            next_line: 2,
            truncated: false,
            total_bytes: None,
            ..Default::default()
        };
        redact_stream_snapshot(&mut right_snap, &redactor, &extra, false);
        let elapsed = started.elapsed();

        assert_eq!(left_out, format!("{REDACTED_HOST} tail"));
        assert_eq!(right_snap.tail, format!("head {REDACTED_HOST_CREDENTIAL}"));
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "overlapping edge union took unexpectedly long ({elapsed:?}), possible quadratic regression"
        );
    }

    pub(super) fn make_stream_update(
        job_id: &str,
        stdout_chunk: Option<String>,
        stderr_chunk: Option<String>,
        finished: bool,
    ) -> RunnerJobUpdateRequest {
        RunnerJobUpdateRequest {
            client_id: "test-client".to_string(),
            runner_instance_id: "test-inst".to_string(),
            job_id: job_id.to_string(),
            request_id: Some("req-stream".to_string()),
            update_seq: None,
            status: if finished { "completed" } else { "running" }.to_string(),
            stdout_chunk,
            stderr_chunk,
            log_snapshot: None,
            exit_code: finished.then_some(0),
            duration_ms: None,
            error: None,
            command_execution_state: None,
            validation_progress: None,
            test_count_evidence: None,
            format_mutation: None,
            build_artifacts: None,
            activity: None,
            finished,
        }
    }

    #[test]
    fn streaming_holdback_redacts_one_and_three_byte_split_secrets_and_flushes_eof_cleanly() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["prod-node-01.corp.internal"],
            &["10.42.0.0/16"],
            &["198.51.100.77"],
            &["Asia/Shanghai"],
            Some("CST"),
            Some(8 * 3600),
        );
        let extra = ExtraProxyFingerprints {
            extra_patterns: normalize_extra_redact_patterns(
                &["super_secret_token_999".to_string()],
            ),
            ..ExtraProxyFingerprints::default()
        };

        let sample =
            "host=prod-node-01.corp.internal ip=198.51.100.77 tok=super_secret_token_999\n";

        // Split by 1-byte and 3-byte chunks; verify zero intermediate leak and
        // 100% redaction + complete flush on EOF (with None incoming chunk).
        for chunk_bytes in [1usize, 3usize] {
            let job_id = format!("job-stream-split-{chunk_bytes}");
            let mut emitted_stdout = String::new();
            let mut emitted_stderr = String::new();

            let mut idx = 0usize;
            while idx < sample.len() {
                let mut end = (idx + chunk_bytes).min(sample.len());
                while end < sample.len() && !sample.is_char_boundary(end) {
                    end += 1;
                }
                let piece = sample[idx..end].to_string();
                let mut upd = make_stream_update(&job_id, Some(piece.clone()), Some(piece), false);
                redact_job_update_with_redactor(
                    &mut upd,
                    &redactor,
                    &extra,
                    STREAMING_REDACTION_ROLLING_TAIL_BYTES,
                );
                if let Some(out) = upd.stdout_chunk {
                    emitted_stdout.push_str(&out);
                }
                if let Some(err) = upd.stderr_chunk {
                    emitted_stderr.push_str(&err);
                }
                idx = end;
            }
            assert!(
                emitted_stdout.is_empty() && emitted_stderr.is_empty(),
                "short stream (<4096B) must stay held back before EOF (chunk_bytes={chunk_bytes})"
            );
            assert_eq!(
                stream_holdback_len_for_test(&job_id, false),
                Some(sample.len())
            );
            assert_eq!(
                stream_holdback_len_for_test(&job_id, true),
                Some(sample.len())
            );

            // Terminal EOF update with None incoming chunks flushes both streams
            // and frees holdback state completely (no memory leak).
            let mut eof = make_stream_update(&job_id, None, None, true);
            redact_job_update_with_redactor(
                &mut eof,
                &redactor,
                &extra,
                STREAMING_REDACTION_ROLLING_TAIL_BYTES,
            );
            if let Some(out) = eof.stdout_chunk {
                emitted_stdout.push_str(&out);
            }
            if let Some(err) = eof.stderr_chunk {
                emitted_stderr.push_str(&err);
            }

            let expected =
                format!("host={REDACTED_HOST} ip={REDACTED_HOST_IP} tok={REDACTED_EXTRA}\n");
            assert_eq!(emitted_stdout, expected, "chunk_bytes={chunk_bytes}");
            assert_eq!(emitted_stderr, expected, "chunk_bytes={chunk_bytes}");
            assert_eq!(
                stream_holdback_len_for_test(&job_id, false),
                None,
                "stdout holdback state must be released on terminal update"
            );
            assert_eq!(
                stream_holdback_len_for_test(&job_id, true),
                None,
                "stderr holdback state must be released on terminal update"
            );
        }
    }

    #[test]
    fn streaming_holdback_preserves_multibyte_utf8_and_redacts_secrets_straddling_rolling_tail() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["internal-gw.example.corp"],
            &[],
            &["203.0.113.42"],
            &[],
            None,
            None,
        );
        // Include `"host"` and `"redacted"` in extra_patterns to verify raw-tail
        // buffering NEVER re-redacts `<redacted-host-ip>` placeholders.
        let extra = ExtraProxyFingerprints {
            extra_patterns: normalize_extra_redact_patterns(&[
                "secret_key_xyz".to_string(),
                "host".to_string(),
                "redacted".to_string(),
            ]),
            ..ExtraProxyFingerprints::default()
        };

        let job_id = "job-stream-utf8-rolling-tail";
        // Construct > 8 KiB stream with 3-byte CJK and 4-byte emoji chars right
        // around the 4096-byte rolling boundary, plus secrets straddling both
        // chunk seams and the rolling tail cut boundary.
        let cjk_prefix = "中".repeat(1400); // 4200 bytes
        let emoji_mid = "🚀".repeat(1050); // 4200 bytes
        let full_stream = format!(
            "{cjk_prefix}203.0.113.42{emoji_mid}internal-gw.example.corp secret_key_xyz 结束🎉"
        );

        let mut emitted = String::new();
        let mut cursor = 0usize;
        let step_chars = 7;
        while cursor < full_stream.len() {
            let next = full_stream[cursor..]
                .char_indices()
                .nth(step_chars)
                .map_or(full_stream.len(), |(rel, _)| cursor + rel);
            let piece = full_stream[cursor..next].to_string();
            let mut upd = make_stream_update(job_id, Some(piece), None, false);
            redact_job_update_with_redactor(
                &mut upd,
                &redactor,
                &extra,
                STREAMING_REDACTION_ROLLING_TAIL_BYTES,
            );
            if let Some(out) = upd.stdout_chunk {
                assert!(
                    !out.contains("203.0.113.42")
                        && !out.contains("internal-gw.example.corp")
                        && !out.contains("secret_key_xyz")
                        && !out.contains('\u{FFFD}'),
                    "intermediate chunk leaked secret or corrupted UTF-8"
                );
                emitted.push_str(&out);
            }
            cursor = next;
        }
        // Mid-stream bytes beyond 4096B should already have started emitting.
        assert!(
            !emitted.is_empty(),
            "long stream (>4096B) should progressively emit safe prefix before EOF"
        );

        let mut eof = make_stream_update(job_id, None, None, true);
        redact_job_update_with_redactor(
            &mut eof,
            &redactor,
            &extra,
            STREAMING_REDACTION_ROLLING_TAIL_BYTES,
        );
        if let Some(out) = eof.stdout_chunk {
            emitted.push_str(&out);
        }

        assert_eq!(
            emitted,
            format!(
                "{cjk_prefix}{REDACTED_HOST_IP}{emoji_mid}{REDACTED_HOST} {REDACTED_EXTRA} 结束🎉"
            )
        );
        assert_eq!(stream_holdback_len_for_test(job_id, false), None);
    }

    #[test]
    fn privacy_canary_git_log_show_and_blame_use_neutral_dates() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("git-date-env");
        std::fs::create_dir_all(&repo).unwrap();

        let run_git = |args: &[&str], privacy: Option<&HostPrivacyConfig>| -> String {
            let mut cmd = Command::new("git");
            cmd.arg("-C")
                .arg(&repo)
                .args(args)
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", tmp.path().join("gitconfig"))
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@canary.invalid")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@canary.invalid")
                .env("GIT_AUTHOR_DATE", "2026-06-01T12:00:00+0800")
                .env("GIT_COMMITTER_DATE", "2026-06-01T12:00:00+0800")
                .env("TZ", "Asia/Shanghai")
                .stdin(std::process::Stdio::null());
            if let Some(p) = privacy {
                apply_host_privacy_env_to_command(&mut cmd, p);
            }
            let out = cmd.output().expect("spawn git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        run_git(&["init", "--template=", "-b", "main"], None);
        std::fs::write(repo.join("sample.txt"), "hello world\n").unwrap();
        run_git(&["add", "sample.txt"], None);
        run_git(&["commit", "-m", "tz test"], None);

        let utc_privacy = HostPrivacyConfig {
            neutralize_timezone: true,
            timezone: "UTC".to_string(),
            ..HostPrivacyConfig::default()
        };

        // Map variant also injects GIT_CONFIG_PARAMETERS.
        let mut env_map = HashMap::new();
        apply_host_privacy_env_to_map(&mut env_map, &utc_privacy);
        assert_eq!(
            env_map.get("GIT_CONFIG_PARAMETERS").map(String::as_str),
            Some(NEUTRAL_GIT_CONFIG_PARAMETERS)
        );

        for args in [
            &["log", "-n", "1"][..],
            &["show", "--stat", "HEAD"][..],
            &["blame", "sample.txt"][..],
        ] {
            let output = run_git(args, Some(&utc_privacy));
            assert!(
                !output.contains("+0800") && !output.contains("+08:00"),
                "git {:?} leaked +0800 offset under host privacy env:\n{output}",
                args
            );
            assert!(
                output.contains("2026-06-01T04:00:00+00:00")
                    || output.contains("2026-06-01T04:00:00Z"),
                "git {:?} expected neutral UTC timestamp, got:\n{output}",
                args
            );
        }
    }
}
