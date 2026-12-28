//! Runner-local host privacy: child environment neutralization, startup-only
//! host fingerprint collection, and deterministic output redaction.
//!
//! All collected host fingerprints remain strictly in-memory inside the Runner
//! process and are never serialized or reported to the Server or control plane.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use zxcz_core::runner_protocol::{HostPrivacyTier, RunnerJobUpdateRequest, RunnerResultPayload};
use zxcz_process::{
    probe_linux_namespace_isolation, LinuxNamespaceConfig, LinuxNamespaceUnavailableReason,
    SpawnOptions, SANDBOX_HOSTNAME,
};
use zxcz_runner_config::{HostPrivacyConfig, HostPrivacyOsIsolation, DEFAULT_MAX_OUTPUT_BYTES};

pub(crate) const REDACTED_HOST_IP: &str = "<redacted-host-ip>";
pub(crate) const REDACTED_HOST: &str = "<redacted-host>";
pub(crate) const REDACTED_HOST_TZ: &str = "<redacted-host-tz>";

/// Exact host-identifying environment variable names stripped from child
/// processes when `host_privacy.strip_host_env = true`.
///
/// Proxy variables (`NO_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are
/// intentionally preserved in the child environment so build toolchains retain
/// network connectivity; any internal IPs/CIDRs/domains in those variables are
/// collected at startup and redacted from all model-visible outputs instead.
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
    "SSH_AUTH_SOCK",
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

/// Synchronize the active `redact_host_fingerprints` flag for channels (such as
/// async job updates) that do not receive a `HotRunnerConfig` reference directly.
pub(crate) fn set_runtime_redaction_enabled(enabled: bool) {
    RUNTIME_REDACT_ENABLED.store(enabled, Ordering::Release);
}

pub(crate) fn runtime_redaction_enabled() -> bool {
    RUNTIME_REDACT_ENABLED.load(Ordering::Acquire)
}

/// Freeze startup host fingerprints before any timezone neutralization occurs.
pub(crate) fn init_host_privacy_fingerprints() {
    let _ = global_host_redactor();
}

/// Evaluate and initialize Linux OS-level namespace isolation at Runner startup.
///
/// - `os_isolation = "off"`: skips namespace probing and returns the active
///   software tier (`env_and_redaction`, `partial`, or `off`).
/// - `os_isolation = "auto"`: probes unprivileged user+uts+mount namespaces;
///   activates them on success (`os_namespace`) or logs a non-sensitive fallback
///   diagnostic and returns `env_and_redaction` (or `partial`/`off`).
/// - `os_isolation = "required"`: fails closed with a clear diagnostic error
///   when OS namespace isolation cannot be activated.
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

pub(crate) fn effective_host_privacy_tier(privacy: &HostPrivacyConfig) -> HostPrivacyTier {
    let os_active = privacy.os_isolation != HostPrivacyOsIsolation::Off
        && ACTIVE_LINUX_NAMESPACE
            .get()
            .and_then(Option::as_ref)
            .is_some();
    if os_active
        && privacy.neutralize_timezone
        && privacy.strip_host_env
        && privacy.redact_host_fingerprints
    {
        return HostPrivacyTier::OsNamespace;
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
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // Atomically create a private unpredictable 0700 directory and pin it
        // for the lifetime of the Runner process so no symlink pre-seeding or
        // TOCTOU race between probe and spawn is possible.
        let tempdir = tempfile::Builder::new()
            .prefix("zxcz-runner-sandbox-")
            .tempdir()
            .map_err(|_| LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)?;
        let dir = tempdir.path().to_path_buf();
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

        let tz_mask = dir.join("timezone");
        let hosts_mask = dir.join("hosts");
        let hostname_mask = dir.join("hostname");

        for (path, content) in [
            (&tz_mask, "UTC\n".to_string()),
            (
                &hosts_mask,
                "127.0.0.1 localhost\n::1 localhost\n".to_string(),
            ),
            (&hostname_mask, format!("{SANDBOX_HOSTNAME}\n")),
        ] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o444)
                .open(path)
                .map_err(|_| LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)?;
            file.write_all(content.as_bytes())
                .map_err(|_| LinuxNamespaceUnavailableReason::MountNamespaceUnavailable)?;
        }

        let cfg =
            LinuxNamespaceConfig::prepare(Some(&tz_mask), Some(&hosts_mask), Some(&hostname_mask))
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

impl HostFingerprintRedactor {
    /// Collect host fingerprints from the local OS without spawning external
    /// commands. Must be called before any process-wide `TZ` mutation.
    pub(crate) fn collect_from_host() -> Self {
        let mut proxy_credentials = BTreeSet::new();
        let mut hostnames = BTreeSet::new();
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
    /// Safe for multi-byte UTF-8 and preserves valid JSON string syntax.
    pub(crate) fn redact(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut out = input.to_string();

        // 0. Embedded proxy URL credentials (user:pass@...)
        for cred in &self.fingerprints.proxy_credentials {
            if !cred.is_empty() {
                out = out.replace(cred, REDACTED_HOST);
            }
        }

        // 1. CIDRs from proxy/host config
        for cidr in &self.fingerprints.cidrs {
            out = replace_with_boundaries(&out, cidr, REDACTED_HOST_IP, false, is_ip_boundary);
        }

        // 2. Collected non-loopback IPv4 & IPv6 addresses (canonical + parsed non-canonical IPv6)
        for ip in &self.fingerprints.ipv4s {
            out = replace_with_boundaries(&out, ip, REDACTED_HOST_IP, false, is_ipv4_boundary);
        }
        for ip in &self.fingerprints.ipv6s {
            out = replace_with_boundaries(&out, ip, REDACTED_HOST_IP, true, is_ipv6_boundary);
        }
        if !self.fingerprints.ipv6_addrs.is_empty() && out.contains(':') {
            out = redact_parsed_ipv6_tokens(&out, &self.fingerprints.ipv6_addrs);
        }

        // 3. Generic network interface output fallback (ip addr / ifconfig lines)
        out = redact_interface_output_lines(&out);

        // 4. Hostnames (case-insensitive, word/host boundary)
        for host in &self.fingerprints.hostnames {
            out = replace_with_boundaries(&out, host, REDACTED_HOST, true, is_hostname_boundary);
        }

        // 5. Original host timezone names and combinations
        for combo in &self.fingerprints.tz_combos {
            out = replace_with_boundaries(&out, combo, REDACTED_HOST_TZ, false, is_tz_boundary);
        }
        for tz in &self.fingerprints.tz_names {
            out = replace_with_boundaries(&out, tz, REDACTED_HOST_TZ, false, is_tz_boundary);
        }
        if self.fingerprints.tz_abbr.is_some()
            || self.fingerprints.tz_offset_compact.is_some()
            || self.fingerprints.tz_offset_colon.is_some()
        {
            out = self.redact_date_style_timezone_tokens(&out);
        }

        out
    }

    fn redact_date_style_timezone_tokens(&self, text: &str) -> String {
        // Only redact standalone short timezone abbreviations or numeric offsets
        // in explicit timezone contexts (e.g. `TZ=...` or `HH:MM:SS CST 2026`).
        let mut result = String::with_capacity(text.len());
        for (idx, line) in text.split_inclusive('\n').enumerate() {
            let _ = idx;
            let trimmed_line = line.trim_end_matches(['\r', '\n']);
            let line_ending = &line[trimmed_line.len()..];
            let has_time_pattern = contains_hms_time(trimmed_line);
            let has_tz_prefix = trimmed_line.contains("TZ=") || trimmed_line.contains("Time zone:");
            if !has_time_pattern && !has_tz_prefix {
                result.push_str(line);
                continue;
            }
            let mut updated = trimmed_line.to_string();
            if let Some(abbr) = self.fingerprints.tz_abbr.as_deref() {
                updated = replace_with_boundaries(
                    &updated,
                    abbr,
                    REDACTED_HOST_TZ,
                    false,
                    is_tz_boundary,
                );
            }
            if let Some(compact) = self.fingerprints.tz_offset_compact.as_deref() {
                updated = replace_with_boundaries(
                    &updated,
                    compact,
                    REDACTED_HOST_TZ,
                    false,
                    is_tz_boundary,
                );
            }
            if let Some(colon) = self.fingerprints.tz_offset_colon.as_deref() {
                updated = replace_with_boundaries(
                    &updated,
                    colon,
                    REDACTED_HOST_TZ,
                    false,
                    is_tz_boundary,
                );
            }
            result.push_str(&updated);
            result.push_str(line_ending);
        }
        result
    }
}

/// Redact all text fields in an outgoing `RunnerResultPayload` when enabled.
///
/// For structured file-read JSON receipts (`{"content": ..., "sha256": ...}`),
/// redacts only the displayable `content` field and clears `sha256` to `null`
/// when redaction mutates `content`, preventing stale-SHA edit mismatches.
pub(crate) fn redact_result_payload(
    payload: &mut RunnerResultPayload,
    privacy: &HostPrivacyConfig,
) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let redactor = global_host_redactor();
    if let Some(stdout) = payload.result.stdout.as_mut() {
        if let Some(redacted_json) = try_redact_file_read_receipt(stdout, redactor) {
            *stdout = redacted_json;
        } else {
            *stdout = redactor.redact(stdout);
        }
    }
    if let Some(stderr) = payload.result.stderr.as_mut() {
        *stderr = redactor.redact(stderr);
    }
    if let Some(error) = payload.result.error.as_mut() {
        *error = redactor.redact(error);
    }
}

fn try_redact_file_read_receipt(
    stdout: &str,
    redactor: &HostFingerprintRedactor,
) -> Option<String> {
    if !stdout.starts_with('{') || !stdout.contains("\"sha256\"") || !stdout.contains("\"content\"")
    {
        return None;
    }
    let mut val: serde_json::Value = serde_json::from_str(stdout).ok()?;
    let obj = val.as_object_mut()?;
    if !obj.contains_key("sha256") {
        return None;
    }
    let content = obj.get("content")?.as_str()?;
    let redacted = redactor.redact(content);
    if redacted != content {
        obj.insert("content".to_string(), serde_json::Value::String(redacted));
        obj.insert("sha256".to_string(), serde_json::Value::Null);
    }
    serde_json::to_string(&val).ok()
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

/// Redact all text fields in an outgoing `RunnerJobUpdateRequest` when enabled,
/// keeping redacted tails within the server's per-stream retention ceiling.
pub(crate) fn redact_job_update(update: &mut RunnerJobUpdateRequest, privacy: &HostPrivacyConfig) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let redactor = global_host_redactor();
    if let Some(chunk) = update.stdout_chunk.as_mut() {
        *chunk = bound_redacted_tail(redactor.redact(chunk), DEFAULT_MAX_OUTPUT_BYTES);
    }
    if let Some(chunk) = update.stderr_chunk.as_mut() {
        *chunk = bound_redacted_tail(redactor.redact(chunk), DEFAULT_MAX_OUTPUT_BYTES);
    }
    if let Some(snapshot) = update.log_snapshot.as_mut() {
        snapshot.stdout.tail = bound_redacted_tail(
            redactor.redact(&snapshot.stdout.tail),
            DEFAULT_MAX_OUTPUT_BYTES,
        );
        snapshot.stderr.tail = bound_redacted_tail(
            redactor.redact(&snapshot.stderr.tail),
            DEFAULT_MAX_OUTPUT_BYTES,
        );
    }
    if let Some(error) = update.error.as_mut() {
        *error = redactor.redact(error);
    }
}

/// Redact all text fields in a registration `ShellJobInventory` when enabled,
/// keeping redacted tails within the server's per-stream retention ceiling.
pub(crate) fn redact_job_inventory(
    inventory: &mut zxcz_core::runner_protocol::ShellJobInventory,
    privacy: &HostPrivacyConfig,
) {
    if !privacy.redact_host_fingerprints {
        return;
    }
    let redactor = global_host_redactor();
    for job in &mut inventory.jobs {
        if let Some(error) = job.error.as_mut() {
            *error = redactor.redact(error);
        }
        job.stdout.tail =
            bound_redacted_tail(redactor.redact(&job.stdout.tail), DEFAULT_MAX_OUTPUT_BYTES);
        job.stderr.tail =
            bound_redacted_tail(redactor.redact(&job.stderr.tail), DEFAULT_MAX_OUTPUT_BYTES);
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
    if cleaned.len() < 3 {
        return;
    }
    let lower = cleaned.to_ascii_lowercase();
    if IGNORED_HOSTNAMES.contains(&lower.as_str()) {
        return;
    }
    // Avoid adding pure numeric tokens as hostnames
    if cleaned.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return;
    }
    set.insert(cleaned.to_string());
    if let Some((short, _)) = cleaned.split_once('.') {
        let short_lower = short.to_ascii_lowercase();
        if short.len() >= 3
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
    for token in raw.split([',', ' ', '\t']) {
        let item = token.trim();
        if item.is_empty() || item == "*" {
            continue;
        }
        // Handle URL form like http://user:pass@10.200.0.5:8080/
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
            // Record both multi-label and single-label proxy hostnames (e.g. `proxy:8080`).
            record_hostname(hostnames, host);
        }
    }
}

/// Match non-canonical textual representations of collected IPv6 addresses
/// (e.g. expanded zero groups like `2001:0db8:0000:0000::42`) by parsing
/// candidate colon-hex spans into `Ipv6Addr`.
fn redact_parsed_ipv6_tokens(text: &str, targets: &[Ipv6Addr]) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() || bytes[i] == b':' {
            let start = i;
            let mut colon_count = 0usize;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
                if bytes[i] == b':' {
                    colon_count += 1;
                }
                i += 1;
            }
            if colon_count >= 2 && i - start >= 4 {
                let token = &text[start..i];
                if let Ok(parsed) = token.parse::<Ipv6Addr>() {
                    if targets.contains(&parsed) {
                        out.push_str(&text[last..start]);
                        out.push_str(REDACTED_HOST_IP);
                        last = i;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    if last == 0 {
        return text.to_string();
    }
    out.push_str(&text[last..]);
    out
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

    // Linux fallback / supplement via /proc/net/fib_trie (no external commands)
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

fn is_ipv4_boundary(prev: Option<char>, next: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_digit() || c == '.');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_digit() || c == '.');
    ok_prev && ok_next
}

fn is_ipv6_boundary(prev: Option<char>, next: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_hexdigit() || c == ':');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_hexdigit() || c == ':');
    ok_prev && ok_next
}

fn is_ip_boundary(prev: Option<char>, next: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_hexdigit() || c == '.' || c == ':');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_hexdigit() || c == '.' || c == ':');
    ok_prev && ok_next
}

fn is_hostname_boundary(prev: Option<char>, next: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok_prev && ok_next
}

fn is_tz_boundary(prev: Option<char>, next: Option<char>) -> bool {
    let ok_prev = !matches!(prev, Some(c) if c.is_ascii_alphanumeric() || c == '_');
    let ok_next = !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '_');
    ok_prev && ok_next
}

fn replace_with_boundaries(
    text: &str,
    needle: &str,
    replacement: &str,
    case_insensitive: bool,
    boundary_ok: fn(Option<char>, Option<char>) -> bool,
) -> String {
    if needle.is_empty() || text.len() < needle.len() {
        return text.to_string();
    }
    let haystack_lower;
    let needle_lower;
    let (haystack_search, needle_search) = if case_insensitive {
        // ASCII-only lowercasing preserves byte indices identically to `text`.
        if needle.is_ascii() {
            haystack_lower = text.to_ascii_lowercase();
            needle_lower = needle.to_ascii_lowercase();
            (haystack_lower.as_str(), needle_lower.as_str())
        } else {
            (text, needle)
        }
    } else {
        (text, needle)
    };

    let mut out = String::with_capacity(text.len());
    let mut last_copied = 0usize;
    let mut search_from = 0usize;

    while search_from <= haystack_search.len().saturating_sub(needle_search.len()) {
        let Some(rel_pos) = haystack_search[search_from..].find(needle_search) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + needle_search.len();
        if text.is_char_boundary(start) && text.is_char_boundary(end) {
            let prev = text[..start].chars().next_back();
            let next = text[end..].chars().next();
            if boundary_ok(prev, next) {
                out.push_str(&text[last_copied..start]);
                out.push_str(replacement);
                last_copied = end;
                search_from = end;
                continue;
            }
        }
        // Advance by one UTF-8 char from `start`
        let step = text[start..].chars().next().map_or(1, char::len_utf8);
        search_from = start + step;
    }

    if last_copied == 0 {
        return text.to_string();
    }
    out.push_str(&text[last_copied..]);
    out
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

/// Fallback redactor for `ip addr` / `ifconfig` style interface output lines.
/// Redacts non-loopback IPv4/IPv6 addresses (and CIDR suffixes) and MAC
/// addresses appearing after interface keywords (`inet`, `inet6`, `brd`, `peer`,
/// `link/ether`, `ether`, `addr:`, `Bcast:`), while preserving loopback
/// (`127.0.0.1`, `::1`) and unspecified (`0.0.0.0`, `::`).
fn redact_interface_output_lines(text: &str) -> String {
    if !text.contains("inet")
        && !text.contains("link/ether")
        && !text.contains("ether ")
        && !text.contains("Bcast:")
    {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let ending = &line[trimmed.len()..];
        let is_iface_line = trimmed.contains("inet ")
            || trimmed.contains("inet6 ")
            || trimmed.contains("link/ether ")
            || trimmed.contains("ether ")
            || trimmed.contains("addr:")
            || trimmed.contains("Bcast:");
        if !is_iface_line {
            out.push_str(line);
            continue;
        }
        out.push_str(&redact_single_interface_line(trimmed));
        out.push_str(ending);
    }
    out
}

fn redact_single_interface_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut idx = 0usize;
    let mut prev_keyword = "";

    while idx < line.len() {
        // Copy whitespace verbatim
        if let Some(ch) = line[idx..].chars().next() {
            if ch.is_ascii_whitespace() {
                out.push(ch);
                idx += ch.len_utf8();
                continue;
            }
        }
        // Extract next non-whitespace token
        let start = idx;
        while idx < line.len() {
            let ch = line[idx..].chars().next().unwrap();
            if ch.is_ascii_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        let token = &line[start..idx];

        let mut replaced = false;
        if let Some(rest) = token
            .strip_prefix("addr:")
            .or_else(|| token.strip_prefix("Bcast:"))
        {
            let prefix = &token[..token.len() - rest.len()];
            if is_non_loopback_ip_or_cidr(rest) {
                out.push_str(prefix);
                out.push_str(REDACTED_HOST_IP);
                replaced = true;
            }
        } else if matches!(prev_keyword, "inet" | "inet6" | "brd" | "peer") {
            if is_non_loopback_ip_or_cidr(token) {
                out.push_str(REDACTED_HOST_IP);
                replaced = true;
            }
        } else if matches!(prev_keyword, "link/ether" | "ether") && looks_like_mac(token) {
            out.push_str(REDACTED_HOST_IP);
            replaced = true;
        }

        if !replaced {
            out.push_str(token);
        }
        prev_keyword = token;
    }
    out
}

fn is_non_loopback_ip_or_cidr(token: &str) -> bool {
    // Strip trailing scope (e.g. fe80::1%eth0) or CIDR (/24)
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
    fn redacts_hostnames_ips_cidrs_and_preserves_loopback_and_versions() {
        let redactor = HostFingerprintRedactor::from_fingerprints(
            &["mock-runner-host.internal.example"],
            &["10.200.0.0/16"],
            &["192.0.2.10", "198.51.100.7", "2001:db8::42"],
            &["Asia/Shanghai"],
            Some("CST"),
            Some(8 * 3600),
        );

        let sample = "\
hostname=mock-runner-host.internal.example
short=mock-runner-host
ipv4=192.0.2.10 and 198.51.100.7
ipv6=2001:db8::42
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
        assert!(!redacted.contains("10.200.0.0/16"), "{redacted}");
        assert!(!redacted.contains("Asia/Shanghai"), "{redacted}");
        assert!(!redacted.contains("CST+0800"), "{redacted}");
        assert!(!redacted.contains("10:30:00 CST"), "{redacted}");

        // Must preserve loopback, unrelated versions, and valid UTF-8
        assert!(redacted.contains("loopback=127.0.0.1 ::1"), "{redacted}");
        assert!(
            redacted.contains("localhost,127.0.0.1,<redacted-host-ip>"),
            "{redacted}"
        );
        assert!(
            redacted.contains("version=v1.192.0.2.100 or 1.2.3"),
            "{redacted}"
        );
        assert!(
            redacted.contains("utf8=中文前缀<redacted-host-ip>中文后缀🙂<redacted-host>🙂"),
            "{redacted}"
        );
    }

    #[test]
    fn redacts_ip_addr_and_ifconfig_interface_output_preserving_loopback() {
        let redactor = HostFingerprintRedactor::from_fingerprints(&[], &[], &[], &[], None, None);
        let ip_addr_out = "\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536
    inet 127.0.0.1/8 scope host lo
    inet6 ::1/128 scope host
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff
    inet 192.0.2.55/24 brd 192.0.2.255 scope global eth0
    inet6 2001:db8::99/64 scope global
";
        let redacted = redactor.redact(ip_addr_out);
        assert!(redacted.contains("inet 127.0.0.1/8"), "{redacted}");
        assert!(redacted.contains("inet6 ::1/128"), "{redacted}");
        assert!(!redacted.contains("192.0.2.55"), "{redacted}");
        assert!(!redacted.contains("192.0.2.255"), "{redacted}");
        assert!(!redacted.contains("2001:db8::99"), "{redacted}");
        assert!(!redacted.contains("aa:bb:cc:dd:ee:ff"), "{redacted}");
        assert!(
            redacted.contains("inet <redacted-host-ip> brd <redacted-host-ip>"),
            "{redacted}"
        );
    }

    #[test]
    fn host_identity_env_filter_strips_host_vars_and_keeps_toolchain_vars() {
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
        ] {
            assert!(!is_host_identity_env_key(kept), "expected kept: {kept}");
        }
    }
}
