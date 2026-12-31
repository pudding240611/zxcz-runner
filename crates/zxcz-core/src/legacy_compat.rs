//! Centralized read-only legacy compatibility vocabulary for zero-downtime
//! in-place upgrades from pre-debrand installations.
//!
//! All new writes, defaults, service units, headers, and wire formats use the
//! canonical `zxcz` names. The constants and helpers in this module exist
//! strictly so existing production deployments can upgrade in place without
//! losing credentials, databases, active service management, or rolling-upgrade
//! transport negotiation.

/// Legacy QUIC ALPN accepted alongside [`crate::runner_protocol::RUNNER_QUIC_ALPN_V1`]
/// when the default ALPN is active, allowing zero-downtime rolling upgrades
/// between Server and Runner.
pub const LEGACY_RUNNER_QUIC_ALPN_V1: &str = "webcodex-runner/1";

/// Legacy environment variable names accepted as read-only fallbacks when the
/// canonical `ZXCZ_*` variable is unset.
pub const LEGACY_ENV_TOKEN: &str = "WEBCODEX_TOKEN";
pub const LEGACY_ENV_ADDR: &str = "WEBCODEX_ADDR";
pub const LEGACY_ENV_DATA: &str = "WEBCODEX_DATA";
pub const LEGACY_ENV_ENV_FILE: &str = "WEBCODEX_ENV_FILE";
pub const LEGACY_ENV_RUNNER_CONFIG: &str = "WEBCODEX_RUNNER_CONFIG";
pub const LEGACY_DESKTOP_DATA_DIR_ENV: &str = "WEBCODEX_DESKTOP_DATA_DIR";

/// Retired legacy permission mode env var that must continue to fail closed.
pub const LEGACY_PERMISSION_MODE_ENV: &str = "WEBCODEX_PERMISSION_MODE";
pub const LEGACY_PERMISSION_MODE_REJECTED_SOURCE: &str =
    "rejected_legacy_env:WEBCODEX_PERMISSION_MODE";

/// Legacy credential env vars stripped from untrusted child processes.
pub const LEGACY_DESKTOP_MCP_ENV_PREFIX: &str = "WEBCODEX_DESKTOP_MCP_";
pub const LEGACY_ENV_PAT: &str = "WEBCODEX_PAT";
pub const LEGACY_ENV_AGENT_TOKEN: &str = "WEBCODEX_AGENT_TOKEN";
pub const LEGACY_ENV_USER_TOKEN: &str = "WEBCODEX_USER_TOKEN";
pub const LEGACY_ENV_ACCOUNT_CREDENTIAL: &str = "WEBCODEX_ACCOUNT_CREDENTIAL";
pub const LEGACY_CREDENTIAL_ENV_VARS: &[&str] = &[
    LEGACY_ENV_TOKEN,
    LEGACY_ENV_PAT,
    LEGACY_ENV_AGENT_TOKEN,
    LEGACY_ENV_USER_TOKEN,
    LEGACY_ENV_ACCOUNT_CREDENTIAL,
];

/// Legacy sensitive path components and prefixes retained in denylists so
/// upgraded hosts remain protected against reading or leaking legacy state.
pub const LEGACY_SENSITIVE_DIR_SERVER: &str = ".webcodex-server";
pub const LEGACY_SENSITIVE_DIR_ROOT: &str = ".webcodex";
pub const LEGACY_SENSITIVE_COMPONENTS: &[&str] =
    &[LEGACY_SENSITIVE_DIR_SERVER, LEGACY_SENSITIVE_DIR_ROOT];
pub const LEGACY_SENSITIVE_PREFIXES: &[&str] = &[LEGACY_ENV_FILENAME];
pub const LEGACY_SEARCH_EXCLUDE_ROOT: &str = "!webcodex.env";
pub const LEGACY_SEARCH_EXCLUDE_DEEP: &str = "!**/webcodex.env";
pub const LEGACY_SEARCH_EXCLUDE_ROOT_GLOB: &str = "!webcodex.env*";
pub const LEGACY_SEARCH_EXCLUDE_DEEP_GLOB: &str = "!**/webcodex.env*";
pub const LEGACY_SEARCH_EXCLUDE_GLOBS: &[&str] = &[
    LEGACY_SEARCH_EXCLUDE_ROOT,
    LEGACY_SEARCH_EXCLUDE_DEEP,
    LEGACY_SEARCH_EXCLUDE_ROOT_GLOB,
    LEGACY_SEARCH_EXCLUDE_DEEP_GLOB,
];
pub const LEGACY_SEARCH_EXCLUDE_FILE: &str = "webcodex.env";
pub const LEGACY_SEARCH_EXCLUDE_FILE_GLOB: &str = "webcodex.env*";
pub const LEGACY_GREP_EXCLUDE_ENV_ARG: &str = "--exclude=webcodex.env";

/// Legacy filenames recognized during in-place upgrade or read-only fallback.
pub const LEGACY_DB_FILENAME: &str = "webcodex.db";
pub const LEGACY_ENV_FILENAME: &str = "webcodex.env";
pub const LEGACY_USER_TOKEN_FILENAME: &str = "webcodex-user-token";
pub const LEGACY_TRACE_OWNER_MARKER: &str = ".webcodex-tool-trace";

/// Legacy systemd socket activation descriptor name accepted alongside `"zxcz-http"`.
pub const LEGACY_HTTP_FD_NAME: &str = "webcodex-http";
/// Legacy project credential prefix accepted alongside `"zxcz_"`.
pub const LEGACY_PROJECT_CREDENTIAL_PREFIX: &str = "webcodex_";
/// Retired legacy workbench tool name filtered out of canonical tool surfaces.
pub const LEGACY_WORKBENCH_TOOL_NAME: &str = "open_webcodex_workbench";

/// Legacy HTTP headers and cookies accepted as read-only fallbacks.
pub const LEGACY_CLIENT_WINDOW_HEADER: &str = "x-webcodex-client-window";
pub const LEGACY_WINDOW_COOKIE: &str = "webcodex_window";
pub const LEGACY_SESSION_ID_HEADER: &str = "x-webcodex-session-id";
pub const LEGACY_CONSOLE_ASSETS_HEADER: &str = "x-webcodex-console-assets";

/// Legacy internal wire/protocol markers accepted on the reader side during
/// rolling upgrades.
pub const LEGACY_SERVICE_NAME: &str = "webcodex";
pub const LEGACY_FILE_READ_RANGE_FORMAT: &str = "webcodex.file_read_range.v1";
pub const LEGACY_EXTERNAL_PROVIDER_ERROR_FORMAT: &str = "webcodex.external_provider_error.v1";
pub const LEGACY_SEARCH_MARKER_KEY: &str = "webcodex_search";

/// Transitional wire markers emitted by `zxcz-runner` so a newly upgraded
/// Runner remains compatible with both pre-0.8.3 Servers and new Servers
/// (which dual-read canonical `zxcz.*` and legacy `webcodex.*` envelopes).
pub const WIRE_FILE_READ_RANGE_FORMAT: &str = LEGACY_FILE_READ_RANGE_FORMAT;
pub const WIRE_SEARCH_MARKER_KEY: &str = LEGACY_SEARCH_MARKER_KEY;

/// Legacy package names and system runtime paths recognized as valid in-place
/// upgrade origins (new installations target canonical `zxcz` paths).
pub const LEGACY_LINUX_PACKAGE_FULL: &str = "webcodex";
pub const LEGACY_LINUX_PACKAGE_RUNTIME: &str = "webcodex-runtime";
pub const LEGACY_LINUX_RUNTIME_DIR: &str = "/usr/lib/webcodex/webcodex-runtime";
pub const LEGACY_LINUX_CLI_BIN: &str = "/usr/lib/webcodex/webcodex-runtime/webcodex";
pub const LEGACY_LINUX_DESKTOP_BIN: &str = "/usr/lib/webcodex/webcodex-desktop";
pub const LEGACY_RUNTIME_BINARIES: [&str; 3] = ["webcodex", "webcodex-server", "webcodex-runner"];
pub const LEGACY_DESKTOP_BINARY: &str = "webcodex-desktop";
pub const LEGACY_MACOS_APP_BIN_DIR: &str = "/Applications/WebCodex Desktop.app/Contents/MacOS";
pub const LEGACY_MACOS_RUNTIME_DIR: &str = "/Library/Application Support/WebCodex/runtime";
pub const LEGACY_MACOS_DESKTOP_APP: &str = "/Applications/WebCodex Desktop.app";
pub const LEGACY_MACOS_INSTALLER_RECEIPT: &str =
    "/var/db/receipts/dev.webcodex.unified-installer.plist";
pub const LEGACY_MACOS_LABEL_PREFIX: &str = "org.webcodex.";
pub const LEGACY_MANAGED_BRAND_PREFIX: &str = "WebCodex";
pub const LEGACY_COMPUTER_HELPER_ID_PREFIX: &str = "WebCodexComputer-";
pub const LEGACY_COMPUTER_HELPER_MARKER_PREFIX: &str = "webcodex-computer-helper:v1:";
pub const LEGACY_OFFICIAL_REPOSITORY: &str = "yyjeqhc/webcodex";
pub const LEGACY_WINDOWS_DESKTOP_EXE: &str = "WebCodex.exe";
pub const LEGACY_WINDOWS_MANAGED_FILES: [(&str, &str); 4] = [
    ("WebCodex.exe", "webcodex-desktop"),
    ("webcodex-runtime/webcodex.exe", "webcodex"),
    ("webcodex-runtime/webcodex-server.exe", "webcodex-server"),
    ("webcodex-runtime/webcodex-runner.exe", "webcodex-runner"),
];

/// Legacy systemd unit names and paths detected during in-place service
/// status, conflict checking, and uninstall/migration.
pub const LEGACY_SERVER_UNITS: &[&str] = &["webcodex-server.service", "webcodex.service"];
pub const LEGACY_SERVER_SOCKETS: &[&str] = &["webcodex-server.socket", "webcodex.socket"];
pub const LEGACY_SERVER_ALL_UNITS: &[&str] = &[
    "webcodex.service",
    "webcodex.socket",
    "webcodex-server.service",
    "webcodex-server.socket",
];
pub const LEGACY_SYSTEM_SERVER_UNIT_PATHS: &[&str] = &[
    "/etc/systemd/system/webcodex-server.service",
    "/etc/systemd/system/webcodex.service",
];
pub const LEGACY_RUNNER_SERVICE_UNIT: &str = "webcodex-runner.service";
pub const LEGACY_RUNNER_SERVER_UNIT: &str = "webcodex-runner-server.service";
pub const LEGACY_RUNNER_UNIT_PREFIX: &str = "webcodex-runner-";
pub const LEGACY_CONTROLLER_SERVICE_UNIT: &str = "webcodex-controller.service";
pub const LEGACY_CONFIG_DIR_REL: &str = ".config/webcodex";
pub const LEGACY_TUNNEL_SERVICE_PREFIX: &str = "webcodex-tunnel-";

/// Build the ordered TLS ALPN protocol list for QUIC endpoints.
///
/// When `configured` is the canonical default [`crate::runner_protocol::RUNNER_QUIC_ALPN_V1`],
/// the legacy ALPN is appended as a fallback so rolling upgrades succeed in
/// both directions. Explicit custom ALPN overrides remain strict.
pub fn quic_alpn_protocols(configured: &str) -> Vec<Vec<u8>> {
    if configured == crate::runner_protocol::RUNNER_QUIC_ALPN_V1 {
        vec![
            configured.as_bytes().to_vec(),
            LEGACY_RUNNER_QUIC_ALPN_V1.as_bytes().to_vec(),
        ]
    } else {
        vec![configured.as_bytes().to_vec()]
    }
}

/// True when `format` matches either the canonical `zxcz.file_read_range.v1`
/// or the legacy `webcodex.file_read_range.v1` receipt envelope.
pub fn is_supported_file_read_range_format(format: &str) -> bool {
    format == "zxcz.file_read_range.v1" || format == LEGACY_FILE_READ_RANGE_FORMAT
}

/// True when `format` matches either the canonical or legacy external search
/// provider error envelope.
pub fn is_supported_external_provider_error_format(format: &str) -> bool {
    format == "zxcz.external_provider_error.v1" || format == LEGACY_EXTERNAL_PROVIDER_ERROR_FORMAT
}

/// True when `service` matches either the canonical `"zxcz"` or legacy
/// `"webcodex"` runtime overview service identifier.
pub fn is_supported_service_name(service: &str) -> bool {
    service == "zxcz" || service == LEGACY_SERVICE_NAME
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner_protocol::RUNNER_QUIC_ALPN_V1;

    #[test]
    fn default_quic_alpn_offers_canonical_then_legacy_fallback() {
        let protos = quic_alpn_protocols(RUNNER_QUIC_ALPN_V1);
        assert_eq!(
            protos,
            vec![b"zxcz-runner/1".to_vec(), b"webcodex-runner/1".to_vec()]
        );
    }

    #[test]
    fn custom_quic_alpn_stays_strict_without_legacy_fallback() {
        let protos = quic_alpn_protocols("custom-alpn/2");
        assert_eq!(protos, vec![b"custom-alpn/2".to_vec()]);
    }

    #[test]
    fn legacy_format_and_service_helpers_accept_canonical_and_legacy() {
        assert!(is_supported_file_read_range_format(
            "zxcz.file_read_range.v1"
        ));
        assert!(is_supported_file_read_range_format(
            LEGACY_FILE_READ_RANGE_FORMAT
        ));
        assert!(!is_supported_file_read_range_format("other.v1"));

        assert!(is_supported_external_provider_error_format(
            "zxcz.external_provider_error.v1"
        ));
        assert!(is_supported_external_provider_error_format(
            LEGACY_EXTERNAL_PROVIDER_ERROR_FORMAT
        ));
        assert!(!is_supported_external_provider_error_format("other.v1"));

        assert!(is_supported_service_name("zxcz"));
        assert!(is_supported_service_name(LEGACY_SERVICE_NAME));
        assert!(!is_supported_service_name("other"));
    }
}
