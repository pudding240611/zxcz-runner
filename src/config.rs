use serde::Serialize;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_ADDR: &str = "127.0.0.1:8080";

fn addr_is_loopback(addr: &str) -> bool {
    addr.parse::<SocketAddr>()
        .map(|address| address.ip().is_loopback())
        .unwrap_or_else(|_| {
            addr.strip_prefix("localhost:")
                .and_then(|port| port.parse::<u16>().ok())
                .is_some()
        })
}

fn env_var_with_legacy(primary: &str, legacy: &str) -> Result<Option<String>, String> {
    if let Some(raw) = std::env::var_os(primary) {
        let value = raw
            .into_string()
            .map_err(|_| format!("{primary} is not valid UTF-8"))?;
        if value.trim().is_empty() {
            return Err(format!(
                "{primary} is set but empty; unset it or provide a non-empty value"
            ));
        }
        return Ok(Some(value));
    }
    if let Some(raw) = std::env::var_os(legacy) {
        let value = raw
            .into_string()
            .map_err(|_| format!("{legacy} is not valid UTF-8"))?;
        if value.trim().is_empty() {
            return Err(format!(
                "{legacy} is set but empty; unset it or provide a non-empty value"
            ));
        }
        tracing::warn!(
            legacy_var = legacy,
            canonical_var = primary,
            "using deprecated environment variable; migrate to canonical ZXCZ_* variable"
        );
        return Ok(Some(value));
    }
    Ok(None)
}

/// Read the bootstrap credential without letting an undecodable or blank value
/// silently disable authentication.
fn env_token() -> Result<Option<String>, String> {
    let (var_name, raw) = if let Some(raw) = std::env::var_os("ZXCZ_TOKEN") {
        ("ZXCZ_TOKEN", raw)
    } else if let Some(raw) = std::env::var_os(zxcz_core::legacy_compat::LEGACY_ENV_TOKEN) {
        tracing::warn!(
            legacy_var = zxcz_core::legacy_compat::LEGACY_ENV_TOKEN,
            canonical_var = "ZXCZ_TOKEN",
            "using deprecated environment variable; migrate to ZXCZ_TOKEN"
        );
        (zxcz_core::legacy_compat::LEGACY_ENV_TOKEN, raw)
    } else {
        return Ok(None);
    };
    let value = raw.into_string().map_err(|_| {
        format!(
            "{var_name} is not valid UTF-8; refusing to start without a usable bootstrap credential"
        )
    })?;
    if value.trim().is_empty() {
        return Err(format!(
            "{var_name} is set but empty; refusing to start without a usable bootstrap credential"
        ));
    }
    Ok(Some(value))
}

#[derive(Clone)]
pub struct Config {
    pub addr: String,
    pub data_dir: PathBuf,
    pub token: Option<String>,
    pub max_text_size: usize,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("addr", &self.addr)
            .field("data_dir", &self.data_dir)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("max_text_size", &self.max_text_size)
            .finish()
    }
}

/// Server-side QUIC Runner transport configuration. Sourced from
/// `ZXCZ_QUIC_*` env vars, mirroring the project's env-var config pattern.
/// Kept as a standalone struct (not embedded in [`Config`]) so existing
/// `Config { ... }` test literals and constructors are untouched. The listener
/// is **off by default**; operators must explicitly set
/// `ZXCZ_QUIC_ENABLED=true` and provide a cert/key.
///
/// This is a custom zxcz-runner QUIC stream transport, NOT HTTP/3. Nginx is
/// not involved; the server listens on UDP directly. The cert/key paths are
/// NOT hardcoded to production Let's Encrypt paths — they are read from env so
/// dev/staging/prod can differ. Paths are validated at listener startup so a
/// missing cert produces a clear runtime error.
#[derive(Debug, Clone)]
pub struct QuicServerConfig {
    pub enabled: bool,
    pub listen: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub alpn: String,
}

/// Non-sensitive server-side QUIC listener status exposed through
/// `get_runtime_status`. This intentionally carries only operator-safe fields:
/// listen address, ALPN, started flag, and a short sanitized error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuicRuntimeStatus {
    pub enabled: bool,
    pub listen: String,
    pub alpn: String,
    pub listener_started: bool,
    pub last_error: Option<String>,
}

impl QuicServerConfig {
    /// Parse from `ZXCZ_QUIC_*` env vars. Disabled by default.
    pub fn from_env() -> Self {
        Self {
            enabled: env_flag("ZXCZ_QUIC_ENABLED").unwrap_or(false),
            listen: std::env::var("ZXCZ_QUIC_LISTEN")
                .unwrap_or_else(|_| "0.0.0.0:8443".to_string()),
            cert: std::env::var("ZXCZ_QUIC_CERT")
                .map(PathBuf::from)
                .unwrap_or_default(),
            key: std::env::var("ZXCZ_QUIC_KEY")
                .map(PathBuf::from)
                .unwrap_or_default(),
            alpn: std::env::var("ZXCZ_QUIC_ALPN")
                .unwrap_or_else(|_| crate::runner_protocol::RUNNER_QUIC_ALPN_V1.to_string()),
        }
    }

    /// Validate that the required cert/key paths are present and readable when
    /// the listener is enabled. Returns a clear error naming the missing field;
    /// never reads or returns file *contents* (in particular, never the key).
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.cert.as_os_str().is_empty() {
            return Err("ZXCZ_QUIC_CERT is not set; QUIC listener requires a cert path".into());
        }
        if self.key.as_os_str().is_empty() {
            return Err("ZXCZ_QUIC_KEY is not set; QUIC listener requires a key path".into());
        }
        if !self.cert.exists() {
            return Err(format!(
                "ZXCZ_QUIC_CERT path does not exist: {}",
                self.cert.display()
            ));
        }
        if !self.key.exists() {
            return Err(format!(
                "ZXCZ_QUIC_KEY path does not exist: {}",
                self.key.display()
            ));
        }
        if self.alpn.trim().is_empty() {
            return Err("ZXCZ_QUIC_ALPN cannot be empty".into());
        }
        Ok(())
    }

    pub fn runtime_status(&self) -> QuicRuntimeStatus {
        QuicRuntimeStatus {
            enabled: self.enabled,
            listen: self.listen.clone(),
            alpn: self.alpn.clone(),
            listener_started: false,
            last_error: None,
        }
    }
}

impl QuicRuntimeStatus {
    pub fn mark_started(&mut self) {
        self.listener_started = true;
        self.last_error = None;
    }

    pub fn mark_error(&mut self, error: impl AsRef<str>) {
        self.listener_started = false;
        self.last_error = Some(sanitize_quic_runtime_error(error.as_ref()));
    }
}

pub fn sanitize_quic_runtime_error(error: &str) -> String {
    let compact = error
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string();
    let lower = compact.to_ascii_lowercase();

    if lower.contains("zxcz_quic_cert is not set") {
        return "ZXCZ_QUIC_CERT is not set; QUIC listener requires a cert path".to_string();
    }
    if lower.contains("zxcz_quic_key is not set") {
        return "ZXCZ_QUIC_KEY is not set; QUIC listener requires a key path".to_string();
    }
    if lower.contains("zxcz_quic_cert") && lower.contains("does not exist") {
        return "ZXCZ_QUIC_CERT path does not exist".to_string();
    }
    if lower.contains("zxcz_quic_key") && lower.contains("does not exist") {
        return "ZXCZ_QUIC_KEY path does not exist".to_string();
    }
    if lower.contains("quic cert") {
        if lower.contains("no certificates") {
            return "QUIC cert contains no certificates".to_string();
        }
        if lower.contains("parse") {
            return "failed to parse QUIC cert".to_string();
        }
        if lower.contains("open") {
            return "failed to open QUIC cert".to_string();
        }
    }
    if lower.contains("quic key") || lower.contains("private key") {
        if lower.contains("no private key") {
            return "QUIC key contains no private key".to_string();
        }
        if lower.contains("parse") {
            return "failed to parse QUIC key".to_string();
        }
        if lower.contains("open") {
            return "failed to open QUIC key".to_string();
        }
    }

    compact.chars().take(240).collect()
}

impl Default for QuicServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:8443".to_string(),
            cert: PathBuf::new(),
            key: PathBuf::new(),
            alpn: crate::runner_protocol::RUNNER_QUIC_ALPN_V1.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EnvFileLoad {
    pub(crate) path: PathBuf,
    pub(crate) loaded_count: usize,
}

pub(crate) use zxcz_core::server_environment::parse_env_file_line;

use zxcz_core::server_environment::RETIRED_TUNNEL_ENV_KEYS;

pub(crate) fn scrub_retired_tunnel_env() {
    for key in RETIRED_TUNNEL_ENV_KEYS {
        std::env::remove_var(key);
    }
}

pub(crate) fn load_env_file(path: &Path) -> Result<EnvFileLoad, String> {
    scrub_retired_tunnel_env();
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read env file {}: {}", path.display(), e))?;
    let mut values = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let Some(parsed) = parse_env_file_line(line) else {
            continue;
        };
        let (key, value) = parsed.map_err(|e| {
            format!(
                "failed to parse env file {} line {}: {}",
                path.display(),
                idx + 1,
                e
            )
        })?;
        values.push((key, value));
    }
    let mut loaded_count = 0;
    for (key, value) in values {
        if RETIRED_TUNNEL_ENV_KEYS.contains(&key.as_str()) {
            continue;
        }
        #[cfg(unix)]
        if zxcz_process::is_dangerous_loader_env_key(&key) {
            tracing::warn!(
                env_key = %key,
                "skipping dangerous dynamic-linker environment variable from env file"
            );
            continue;
        }
        if std::env::var_os(&key).is_none() {
            std::env::set_var(&key, value);
            loaded_count += 1;
        }
    }
    Ok(EnvFileLoad {
        path: path.to_path_buf(),
        loaded_count,
    })
}

pub(crate) fn env_flag(key: &str) -> Option<bool> {
    let value = std::env::var(key).ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(crate) fn default_server_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".zxcz-server");
    }
    PathBuf::from("./data")
}

/// Operator-selected tool-request trace detail.
///
/// Compatibility is deliberate: the historical boolean `true` remains the
/// metadata-only mode. Raw arguments/results are persisted only when the
/// operator explicitly selects `full`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolRequestTraceMode {
    Off,
    Metadata,
    Full,
}

impl ToolRequestTraceMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Metadata => "metadata",
            Self::Full => "full",
        }
    }
}

pub(crate) fn tool_request_trace_mode() -> ToolRequestTraceMode {
    #[cfg(test)]
    if !crate::test_support::tool_request_trace_env_visible_for_current_thread() {
        return ToolRequestTraceMode::Off;
    }
    let Ok(value) = std::env::var("ZXCZ_TOOL_REQUEST_TRACE") else {
        return ToolRequestTraceMode::Off;
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "metadata" => ToolRequestTraceMode::Metadata,
        "full" => ToolRequestTraceMode::Full,
        "0" | "false" | "no" | "off" => ToolRequestTraceMode::Off,
        _ => ToolRequestTraceMode::Off,
    }
}

pub(crate) fn tool_request_trace_enabled() -> bool {
    tool_request_trace_mode() != ToolRequestTraceMode::Off
}

pub(crate) fn tool_request_trace_dir() -> PathBuf {
    if let Ok(path) = std::env::var("ZXCZ_TOOL_REQUEST_TRACE_DIR") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    env_var_with_legacy("ZXCZ_DATA", zxcz_core::legacy_compat::LEGACY_ENV_DATA)
        .ok()
        .flatten()
        .map(PathBuf::from)
        .unwrap_or_else(default_server_data_dir)
        .join("tool-request-traces")
}

pub(crate) fn tool_request_trace_retention_hours() -> u64 {
    std::env::var("ZXCZ_TOOL_REQUEST_TRACE_RETENTION_HOURS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(168)
}

pub(crate) fn tool_request_trace_max_total_bytes() -> u64 {
    std::env::var("ZXCZ_TOOL_REQUEST_TRACE_MAX_TOTAL_BYTES")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(2 * 1024 * 1024 * 1024)
}

/// Optional operator override for MCP `tools/list` compact schema projection.
pub(crate) fn mcp_compact_schemas_override() -> Option<bool> {
    env_flag("ZXCZ_MCP_COMPACT_SCHEMAS")
}

pub(crate) fn load_startup_env_files() -> Result<Vec<EnvFileLoad>, String> {
    scrub_retired_tunnel_env();
    if let Some(path) = env_var_with_legacy(
        "ZXCZ_ENV_FILE",
        zxcz_core::legacy_compat::LEGACY_ENV_ENV_FILE,
    )? {
        return Ok(vec![load_env_file(Path::new(&path))?]);
    }
    let mut candidates = vec![PathBuf::from("./zxcz.env")];
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(home).join(".zxcz-server/zxcz.env"));
    }
    candidates.extend([
        PathBuf::from("/opt/zxcz/zxcz.env"),
        PathBuf::from("/etc/zxcz/zxcz.env"),
    ]);
    let mut loaded = Vec::new();
    for path in candidates {
        if path.exists() {
            loaded.push(load_env_file(&path)?);
        }
    }
    Ok(loaded)
}

impl Config {
    /// Build the runtime configuration, refusing any configuration that would
    /// expose the Server without authentication.
    pub fn from_env() -> Result<Self, String> {
        let config = Self {
            addr: env_var_with_legacy("ZXCZ_ADDR", zxcz_core::legacy_compat::LEGACY_ENV_ADDR)?
                .unwrap_or_else(|| DEFAULT_ADDR.to_string()),
            data_dir: env_var_with_legacy("ZXCZ_DATA", zxcz_core::legacy_compat::LEGACY_ENV_DATA)?
                .map(PathBuf::from)
                .unwrap_or_else(default_server_data_dir),
            token: env_token()?,
            max_text_size: 2 * 1024 * 1024,
        };
        if !config.is_auth_enabled() {
            return Err(
                "ZXCZ_TOKEN is unset; configure a bootstrap credential before starting the Server"
                    .to_string(),
            );
        }
        Ok(config)
    }

    pub(crate) fn is_loopback_bound(&self) -> bool {
        addr_is_loopback(&self.addr)
    }

    pub fn db_path(&self) -> std::io::Result<PathBuf> {
        resolve_db_path_in_dir(&self.data_dir)
    }

    pub fn runtime_state_dir(&self) -> PathBuf {
        if self.data_dir.is_absolute() {
            return self.data_dir.clone();
        }
        runtime_state_dir()
    }

    pub fn is_auth_enabled(&self) -> bool {
        self.token.is_some()
    }

    pub fn validate_token(&self, token: &str) -> bool {
        self.token
            .as_ref()
            .map(|t| constant_time_eq(t.as_bytes(), token.as_bytes()))
            .unwrap_or(false)
    }
}

fn probe_db_file(path: &Path) -> std::io::Result<Option<u64>> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(Some(meta.len())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub fn resolve_db_path_in_dir(data_dir: &Path) -> std::io::Result<PathBuf> {
    let canonical = data_dir.join("zxcz.db");
    let legacy = data_dir.join(zxcz_core::legacy_compat::LEGACY_DB_FILENAME);
    let canonical_len = probe_db_file(&canonical)?;
    let legacy_len = probe_db_file(&legacy)?;

    match (canonical_len, legacy_len) {
        (Some(0), Some(l_len)) if l_len > 0 => {
            tracing::warn!(
                canonical_path = %canonical.display(),
                legacy_path = %legacy.display(),
                "ignoring empty zxcz.db because non-empty legacy database exists; remove empty zxcz.db or migrate legacy database during maintenance"
            );
            Ok(legacy)
        }
        (Some(c_len), Some(l_len)) if c_len > 0 && l_len > 0 => {
            tracing::warn!(
                canonical_path = %canonical.display(),
                legacy_path = %legacy.display(),
                "both zxcz.db and legacy database are non-empty; selecting zxcz.db as the active database"
            );
            Ok(canonical)
        }
        (Some(_), _) => Ok(canonical),
        (None, Some(_)) => {
            tracing::warn!(
                legacy_path = %legacy.display(),
                canonical_path = %canonical.display(),
                "using legacy SQLite database path; rename to zxcz.db during maintenance"
            );
            Ok(legacy)
        }
        (None, None) => Ok(canonical),
    }
}

pub(crate) fn runtime_state_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(path).join("zxcz");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/state/zxcz");
    }
    std::env::temp_dir().join("zxcz")
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        diff |= (av ^ bv) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_server_config_defaults_to_disabled() {
        let cfg = QuicServerConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.listen, "0.0.0.0:8443");
        assert_eq!(cfg.alpn, "zxcz-runner/1");
        // A disabled config is always valid (no cert/key required).
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn quic_server_config_enabled_requires_cert_and_key_paths() {
        // Missing cert path.
        let cfg = QuicServerConfig {
            enabled: true,
            listen: "0.0.0.0:8443".to_string(),
            cert: PathBuf::new(),
            key: PathBuf::from("/tmp/key.pem"),
            alpn: "zxcz-runner/1".to_string(),
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("ZXCZ_QUIC_CERT"), "err was: {err}");

        // Missing key path.
        let cfg = QuicServerConfig {
            enabled: true,
            listen: "0.0.0.0:8443".to_string(),
            cert: PathBuf::from("/tmp/cert.pem"),
            key: PathBuf::new(),
            alpn: "zxcz-runner/1".to_string(),
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("ZXCZ_QUIC_KEY"), "err was: {err}");
    }

    #[test]
    fn quic_server_config_enabled_rejects_nonexistent_paths() {
        let cfg = QuicServerConfig {
            enabled: true,
            listen: "0.0.0.0:8443".to_string(),
            cert: PathBuf::from("/definitely/does/not/exist/cert.pem"),
            key: PathBuf::from("/definitely/does/not/exist/key.pem"),
            alpn: "zxcz-runner/1".to_string(),
        };
        let err = cfg.validate().unwrap_err();
        // Names the missing path without dumping file contents.
        assert!(err.contains("does not exist"), "err was: {err}");
        assert!(!err.contains("BEGIN PRIVATE KEY"));
        assert!(!err.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn quic_runtime_error_sanitizer_removes_cert_and_key_paths() {
        let cert = sanitize_quic_runtime_error(
            "ZXCZ_QUIC_CERT path does not exist: /etc/letsencrypt/live/example/fullchain.pem",
        );
        assert_eq!(cert, "ZXCZ_QUIC_CERT path does not exist");
        assert!(!cert.contains("/etc/letsencrypt"));

        let key = sanitize_quic_runtime_error(
            "failed to parse QUIC key /etc/letsencrypt/live/example/privkey.pem: bad pem",
        );
        assert_eq!(key, "failed to parse QUIC key");
        assert!(!key.contains("privkey.pem"));
    }

    #[test]
    fn quic_server_config_from_env_disabled_by_default() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.remove("ZXCZ_QUIC_ENABLED");
        env.remove("ZXCZ_QUIC_LISTEN");
        env.remove("ZXCZ_QUIC_CERT");
        env.remove("ZXCZ_QUIC_KEY");
        env.remove("ZXCZ_QUIC_ALPN");
        let cfg = QuicServerConfig::from_env();
        assert!(!cfg.enabled);
        assert_eq!(cfg.listen, "0.0.0.0:8443");
        assert_eq!(cfg.alpn, "zxcz-runner/1");
    }

    #[test]
    fn constant_time_eq_matches_byte_equality() {
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret123", b"secret1234"));
        assert!(!constant_time_eq(b"secret123", b""));
    }

    #[test]
    fn bootstrap_configuration_rejects_invalid_tokens_and_remote_binds() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.remove("ZXCZ_ADDR");
        env.remove("ZXCZ_TOKEN");
        assert!(Config::from_env().is_err());
        for addr in ["0.0.0.0:8080", "[::]:8080", "192.0.2.1:8080"] {
            env.set("ZXCZ_ADDR", addr);
            assert!(Config::from_env().is_err(), "{addr}");
        }
        for addr in ["127.0.0.1:8080", "[::1]:8080", "localhost:8080"] {
            env.set("ZXCZ_ADDR", addr);
            assert!(Config::from_env().is_err(), "{addr}");
        }
        for token in ["", " \t\n"] {
            env.set("ZXCZ_TOKEN", token);
            assert!(Config::from_env().is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            env.set("ZXCZ_TOKEN", std::ffi::OsStr::from_bytes(b"\xff"));
            assert!(Config::from_env().is_err());
        }
        env.set("ZXCZ_TOKEN", "  valid token  ");
        env.set("ZXCZ_ADDR", "0.0.0.0:8080");
        let config = Config::from_env().unwrap();
        env.remove("ZXCZ_ADDR");
        assert_eq!(Config::from_env().unwrap().addr, "127.0.0.1:8080");
        assert!(config.validate_token("  valid token  "));
        assert!(!config.validate_token("valid token"));
    }

    #[test]
    fn loopback_binding_detection_is_strict() {
        let mut config = (*crate::test_support::test_config(None)).clone();
        for addr in ["127.0.0.1:8090", "[::1]:8090", "localhost:8090"] {
            config.addr = addr.to_string();
            assert!(config.is_loopback_bound(), "{addr} must be loopback");
        }
        for addr in [
            "0.0.0.0:8090",
            "[::]:8090",
            "192.168.1.10:8090",
            "localhost",
        ] {
            config.addr = addr.to_string();
            assert!(!config.is_loopback_bound(), "{addr} must not be loopback");
        }
    }

    #[test]
    fn config_debug_redacts_bootstrap_token() {
        let config = Config {
            addr: "127.0.0.1:8080".to_string(),
            data_dir: PathBuf::from("./data"),
            token: Some("super-secret-bootstrap-token".to_string()),
            max_text_size: 2 * 1024 * 1024,
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("super-secret-bootstrap-token"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("127.0.0.1:8080"));
    }

    #[test]
    fn load_startup_env_files_explicit_path_loads_webcodex_env() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let new_file = dir.path().join("webcodex.env");
        std::fs::write(&new_file, "ZXCZ_TOKEN=new\n").unwrap();
        env.set("ZXCZ_ENV_FILE", &new_file);
        env.remove("ZXCZ_TOKEN");

        let loads = load_startup_env_files().unwrap();
        assert_eq!(loads.len(), 1);
        assert_eq!(loads[0].path, new_file);
        assert_eq!(std::env::var("ZXCZ_TOKEN").unwrap(), "new");

        env.remove("ZXCZ_ENV_FILE");
    }

    #[test]
    fn invalid_env_file_does_not_partially_change_process_environment() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webcodex.env");
        std::fs::write(&file, "ZXCZ_TOKEN=secret\nINVALID KEY=value\n").unwrap();
        env.remove("ZXCZ_TOKEN");
        assert!(load_env_file(&file).is_err());
        assert!(std::env::var_os("ZXCZ_TOKEN").is_none());
    }

    #[test]
    fn load_env_file_skips_retired_tunnel_credentials() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webcodex.env");
        std::fs::write(
            &file,
            "WEBCODEX_PORT=19090\nCONTROL_PLANE_TUNNEL_ID=legacy_tunnel\nCONTROL_PLANE_API_KEY=legacy_secret\n",
        )
        .unwrap();
        env.remove("WEBCODEX_PORT");
        env.set("CONTROL_PLANE_TUNNEL_ID", "inherited_tunnel");
        env.set("CONTROL_PLANE_API_KEY", "inherited_secret");
        let loaded = load_env_file(&file).unwrap();
        assert_eq!(loaded.loaded_count, 1);
        assert_eq!(std::env::var("WEBCODEX_PORT").unwrap(), "19090");
        assert!(std::env::var_os("CONTROL_PLANE_TUNNEL_ID").is_none());
        assert!(std::env::var_os("CONTROL_PLANE_API_KEY").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn load_env_file_skips_dangerous_dynamic_linker_variables() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("zxcz.env");
        std::fs::write(
            &file,
            "ZXCZ_TEST_SAFE_VAR=ok\nLD_PRELOAD=/tmp/evil.so\nLD_LIBRARY_PATH=/tmp/evil\nLD_AUDIT=/tmp/audit.so\nDYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n",
        )
        .unwrap();
        env.remove("ZXCZ_TEST_SAFE_VAR");
        env.remove("LD_PRELOAD");
        env.remove("LD_LIBRARY_PATH");
        env.remove("LD_AUDIT");
        env.remove("DYLD_INSERT_LIBRARIES");

        let loaded = load_env_file(&file).unwrap();
        assert_eq!(loaded.loaded_count, 1);
        assert_eq!(std::env::var("ZXCZ_TEST_SAFE_VAR").unwrap(), "ok");
        assert!(std::env::var_os("LD_PRELOAD").is_none());
        assert!(std::env::var_os("LD_LIBRARY_PATH").is_none());
        assert!(std::env::var_os("LD_AUDIT").is_none());
        assert!(std::env::var_os("DYLD_INSERT_LIBRARIES").is_none());
    }

    #[test]
    fn load_startup_env_files_scrubs_inherited_retired_tunnel_credentials() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webcodex.env");
        std::fs::write(&file, "WEBCODEX_PORT=19091\n").unwrap();

        env.set("ZXCZ_ENV_FILE", &file);
        env.remove("WEBCODEX_PORT");
        env.set("CONTROL_PLANE_TUNNEL_ID", "inherited_tunnel");
        env.set("CONTROL_PLANE_API_KEY", "inherited_secret");
        let loaded = load_startup_env_files().unwrap();
        assert_eq!(loaded[0].loaded_count, 1);
        assert!(std::env::var_os("CONTROL_PLANE_TUNNEL_ID").is_none());
        assert!(std::env::var_os("CONTROL_PLANE_API_KEY").is_none());

        env.remove("ZXCZ_ENV_FILE");
        env.remove("ZXCZ_ENV_FILE");
        env.remove("WEBCODEX_PORT");
        let empty_home = tempfile::tempdir().unwrap();
        env.set("HOME", empty_home.path());
        env.set("CONTROL_PLANE_TUNNEL_ID", "inherited_tunnel_no_file");
        env.set("CONTROL_PLANE_API_KEY", "inherited_secret_no_file");
        let _ = load_startup_env_files().unwrap();
        assert!(std::env::var_os("CONTROL_PLANE_TUNNEL_ID").is_none());
        assert!(std::env::var_os("CONTROL_PLANE_API_KEY").is_none());
    }

    #[test]
    fn config_from_env_prefers_zxcz_vars_with_legacy_webcodex_fallback() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let home = tempfile::tempdir().unwrap();
        env.set("HOME", home.path());
        for key in [
            "ZXCZ_ADDR",
            "ZXCZ_DATA",
            "ZXCZ_TOKEN",
            "WEBCODEX_ADDR",
            "WEBCODEX_DATA",
            "WEBCODEX_TOKEN",
        ] {
            env.remove(key);
        }

        // Neither set fails closed.
        assert!(Config::from_env().is_err());

        // Legacy WEBCODEX_* vars work as read-only compatibility fallback.
        env.set("WEBCODEX_ADDR", "127.0.0.1:9101");
        env.set("WEBCODEX_DATA", home.path().join("legacy-data"));
        env.set("WEBCODEX_TOKEN", "legacy-token");
        let legacy_cfg = Config::from_env().unwrap();
        assert_eq!(legacy_cfg.addr, "127.0.0.1:9101");
        assert_eq!(legacy_cfg.data_dir, home.path().join("legacy-data"));
        assert!(legacy_cfg.validate_token("legacy-token"));

        // Canonical ZXCZ_* vars take precedence when both are set.
        env.set("ZXCZ_ADDR", "127.0.0.1:9202");
        env.set("ZXCZ_DATA", home.path().join("zxcz-explicit"));
        env.set("ZXCZ_TOKEN", "zxcz-token");
        let explicit_cfg = Config::from_env().unwrap();
        assert_eq!(explicit_cfg.addr, "127.0.0.1:9202");
        assert_eq!(explicit_cfg.data_dir, home.path().join("zxcz-explicit"));
        assert!(explicit_cfg.validate_token("zxcz-token"));
        assert!(!explicit_cfg.validate_token("legacy-token"));

        // Removing addr/data falls back to default ~/.zxcz-server when legacy addr/data are unset.
        for key in ["ZXCZ_ADDR", "ZXCZ_DATA", "WEBCODEX_ADDR", "WEBCODEX_DATA"] {
            env.remove(key);
        }
        let default_cfg = Config::from_env().unwrap();
        assert_eq!(default_cfg.addr, "127.0.0.1:8080");
        assert_eq!(default_cfg.data_dir, home.path().join(".zxcz-server"));

        // Blank ZXCZ_* or WEBCODEX_* values are explicitly rejected instead of silently
        // shadowing legacy vars or falling back to current working directory.
        env.set("WEBCODEX_DATA", home.path().join("legacy-data"));
        env.set("ZXCZ_DATA", "");
        assert!(Config::from_env().unwrap_err().contains("ZXCZ_DATA"));
        env.set("ZXCZ_DATA", "   ");
        assert!(Config::from_env().unwrap_err().contains("ZXCZ_DATA"));
        env.remove("ZXCZ_DATA");
        env.set("WEBCODEX_DATA", "  ");
        assert!(Config::from_env().unwrap_err().contains("WEBCODEX_DATA"));
        env.remove("WEBCODEX_DATA");

        env.set("ZXCZ_ADDR", " ");
        assert!(Config::from_env().unwrap_err().contains("ZXCZ_ADDR"));
        env.remove("ZXCZ_ADDR");
    }

    #[test]
    fn load_startup_env_files_reads_zxcz_env_only() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let home = tempfile::tempdir().unwrap();
        env.set("HOME", home.path());
        env.remove("ZXCZ_ENV_FILE");
        env.remove("ZXCZ_TOKEN");

        let zxcz_dir = home.path().join(".zxcz-server");
        std::fs::create_dir_all(&zxcz_dir).unwrap();
        let zxcz_env = zxcz_dir.join("zxcz.env");
        std::fs::write(&zxcz_env, "ZXCZ_TOKEN=from-zxcz-home\n").unwrap();

        let loads = load_startup_env_files().unwrap();
        assert!(loads.iter().any(|l| l.path == zxcz_env));
        assert_eq!(std::env::var("ZXCZ_TOKEN").unwrap(), "from-zxcz-home");

        env.remove("ZXCZ_TOKEN");
        let explicit_env = home.path().join("custom-zxcz.env");
        std::fs::write(&explicit_env, "ZXCZ_TOKEN=from-explicit-env-file\n").unwrap();
        env.set("ZXCZ_ENV_FILE", &explicit_env);
        let loads = load_startup_env_files().unwrap();
        assert_eq!(loads.len(), 1);
        assert_eq!(loads[0].path, explicit_env);
        assert_eq!(
            std::env::var("ZXCZ_TOKEN").unwrap(),
            "from-explicit-env-file"
        );
    }

    #[test]
    fn prepare_server_process_environment_scrubs_on_repeated_call() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let local_slot = std::sync::OnceLock::new();
        crate::prepare_server_process_environment_with_slot(&local_slot, || Ok(Vec::new()))
            .unwrap();
        env.set("CONTROL_PLANE_TUNNEL_ID", "reintroduced_tunnel");
        env.set("CONTROL_PLANE_API_KEY", "reintroduced_secret");
        crate::prepare_server_process_environment_with_slot(&local_slot, || {
            panic!("init must not run twice on an initialized OnceLock")
        })
        .unwrap();
        assert!(std::env::var_os("CONTROL_PLANE_TUNNEL_ID").is_none());
        assert!(std::env::var_os("CONTROL_PLANE_API_KEY").is_none());
    }

    #[test]
    fn startup_env_precedence_is_default_then_file_then_process_environment() {
        let mut env = crate::test_support::TestEnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let env_file = dir.path().join("webcodex.env");
        std::fs::write(&env_file, "ZXCZ_MCP_COMPACT_SCHEMAS=true\n").unwrap();
        env.set("ZXCZ_ENV_FILE", &env_file);
        env.remove("ZXCZ_MCP_COMPACT_SCHEMAS");

        assert_eq!(mcp_compact_schemas_override(), None);
        let from_file = load_startup_env_files().unwrap();
        assert_eq!(from_file[0].loaded_count, 1);
        assert_eq!(mcp_compact_schemas_override(), Some(true));

        env.set("ZXCZ_MCP_COMPACT_SCHEMAS", "false");
        let with_process_override = load_startup_env_files().unwrap();
        assert_eq!(with_process_override[0].loaded_count, 0);
        assert_eq!(mcp_compact_schemas_override(), Some(false));

        env.remove("ZXCZ_ENV_FILE");
        env.remove("ZXCZ_MCP_COMPACT_SCHEMAS");
    }
    #[test]
    fn mcp_compact_schemas_override_distinguishes_unset_true_and_false() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.remove("ZXCZ_MCP_COMPACT_SCHEMAS");
        assert_eq!(mcp_compact_schemas_override(), None);
        env.set("ZXCZ_MCP_COMPACT_SCHEMAS", "true");
        assert_eq!(mcp_compact_schemas_override(), Some(true));
        env.set("ZXCZ_MCP_COMPACT_SCHEMAS", "1");
        assert_eq!(mcp_compact_schemas_override(), Some(true));
        env.set("ZXCZ_MCP_COMPACT_SCHEMAS", "false");
        assert_eq!(mcp_compact_schemas_override(), Some(false));
        env.set("ZXCZ_MCP_COMPACT_SCHEMAS", "maybe");
        // Invalid values are treated as unset by env_flag and defer to the
        // canonical Adaptive Runtime default.
        assert_eq!(mcp_compact_schemas_override(), None);
        env.remove("ZXCZ_MCP_COMPACT_SCHEMAS");
    }

    #[test]
    fn tool_request_trace_defaults_off() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.remove("ZXCZ_TOOL_REQUEST_TRACE");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Off);
        assert!(!tool_request_trace_enabled());
    }

    #[test]
    fn tool_request_trace_modes_preserve_true_as_metadata() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "true");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Metadata);
        assert!(tool_request_trace_enabled());
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "metadata");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Metadata);
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "full");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Full);
        assert!(tool_request_trace_enabled());
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "false");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Off);
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "maybe");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Off);
        env.remove("ZXCZ_TOOL_REQUEST_TRACE");
    }

    #[test]
    fn tool_request_trace_test_env_is_visible_only_to_opted_in_threads() {
        let mut env = crate::test_support::TestEnvGuard::new();
        env.set("ZXCZ_TOOL_REQUEST_TRACE", "full");
        assert_eq!(tool_request_trace_mode(), ToolRequestTraceMode::Full);

        let unrelated = std::thread::spawn(tool_request_trace_mode).join().unwrap();
        assert_eq!(unrelated, ToolRequestTraceMode::Off);

        let explicit_reader = std::thread::spawn(|| {
            let _reader = crate::test_support::TestToolRequestTraceEnvReaderGuard::new();
            tool_request_trace_mode()
        })
        .join()
        .unwrap();
        assert_eq!(explicit_reader, ToolRequestTraceMode::Full);
    }

    #[test]
    fn db_path_preserves_real_sqlite_data_across_upgrade_and_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = crate::test_support::TestEnvGuard::new();
        env.set("ZXCZ_ADDR", "127.0.0.1:0");
        env.set("ZXCZ_TOKEN", "test-token");
        let mut cfg = Config::from_env().unwrap();
        cfg.data_dir = dir.path().to_path_buf();

        // Fresh directory defaults to zxcz.db.
        assert_eq!(cfg.db_path().unwrap(), dir.path().join("zxcz.db"));

        // Existing legacy database with real SQLite table data is preserved on in-place upgrade.
        let legacy = dir.path().join("webcodex.db");
        {
            let conn = rusqlite::Connection::open(&legacy).unwrap();
            conn.execute_batch(
                "CREATE TABLE upgrade_probe (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO upgrade_probe (id, val) VALUES (1, 'legacy-state');",
            )
            .unwrap();
        }
        assert_eq!(cfg.db_path().unwrap(), legacy);

        // An accidentally created 0-byte zxcz.db must NOT shadow a non-empty webcodex.db.
        let canonical = dir.path().join("zxcz.db");
        std::fs::write(&canonical, b"").unwrap();
        let resolved = cfg.db_path().unwrap();
        assert_eq!(resolved, legacy);
        {
            let conn = rusqlite::Connection::open(&resolved).unwrap();
            let val: String = conn
                .query_row("SELECT val FROM upgrade_probe WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(val, "legacy-state");
        }

        // Once zxcz.db is non-empty, it takes precedence over legacy webcodex.db.
        {
            let conn = rusqlite::Connection::open(&canonical).unwrap();
            conn.execute_batch(
                "CREATE TABLE upgrade_probe (id INTEGER PRIMARY KEY, val TEXT);
                 INSERT INTO upgrade_probe (id, val) VALUES (1, 'canonical-state');",
            )
            .unwrap();
        }
        let resolved = cfg.db_path().unwrap();
        assert_eq!(resolved, canonical);
        {
            let conn = rusqlite::Connection::open(&resolved).unwrap();
            let val: String = conn
                .query_row("SELECT val FROM upgrade_probe WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(val, "canonical-state");
        }

        // True relative data_dir resolves identically (non-absolute PathBuf).
        let rel_path = PathBuf::from("relative-nonexistent-zxcz-data");
        assert!(!rel_path.is_absolute());
        assert_eq!(
            resolve_db_path_in_dir(&rel_path).unwrap(),
            rel_path.join("zxcz.db")
        );

        // Permission error on data_dir must surface as Err rather than silently falling back.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = tempfile::tempdir().unwrap();
            std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let probe = resolve_db_path_in_dir(locked.path());
            // Restore permissions before tempdir cleanup.
            std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            // Root ignores DAC permissions; only assert error for non-root test runs.
            if std::env::var("USER").as_deref() != Ok("root") {
                assert!(probe.is_err(), "expected permission error on 0000 dir");
            }
        }
    }
}
