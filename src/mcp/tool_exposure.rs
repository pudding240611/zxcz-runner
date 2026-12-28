//! MCP-only discovery policy for `zxcz-v1`. Canonical scopes, ownership,
//! effects and Host review still apply.
use crate::auth::AuthContext;
use crate::model_surface::SuggestedToolCallRoute;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const CONFIG_ENV: &str = "WEBCODEX_MCP_TOOL_EXPOSURE";
const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_CLIENTS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ToolExposure {
    pub goals: bool,
    pub agent_continuation: bool,
    pub job_continuation: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ToolExposureConfig {
    pub adaptive: ToolExposure,
    pub cli: ToolExposure,
    oauth_clients: Vec<ClientExposure>,
}

impl std::fmt::Debug for ToolExposureConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolExposureConfig")
            .field("adaptive", &self.adaptive)
            .field("cli", &self.cli)
            .field("oauth_client_overrides", &self.oauth_clients.len())
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientExposure {
    client_id: String,
    adaptive: Option<ToolExposure>,
    cli: Option<ToolExposure>,
}

impl ToolExposureConfig {
    pub(crate) fn from_env() -> Result<Self, String> {
        match std::env::var(CONFIG_ENV) {
            Ok(raw) => Self::parse(&raw),
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => Err(format!("{CONFIG_ENV} must be UTF-8")),
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let invalid = || {
            format!("{CONFIG_ENV} must be a closed JSON configuration (at most 16 KiB, 64 unique OAuth clients with bounded client_id); see docs/MCP.md")
        };
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(invalid());
        }
        let shape: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
        let surface_objects = |value: &Value| {
            ["adaptive", "cli"]
                .iter()
                .all(|key| value.get(key).is_none_or(Value::is_object))
        };
        if !shape.is_object()
            || !surface_objects(&shape)
            || shape.get("oauth_clients").is_some_and(|clients| {
                clients.as_array().is_none_or(|clients| {
                    clients
                        .iter()
                        .any(|client| !client.is_object() || !surface_objects(client))
                })
            })
        {
            return Err(invalid());
        }
        let config: Self = serde_json::from_str(raw).map_err(|_| invalid())?;
        let mut clients = std::collections::HashSet::new();
        if config.oauth_clients.len() > MAX_CLIENTS
            || config.oauth_clients.iter().any(|client| {
                client.client_id.is_empty()
                    || client.client_id.len() > 256
                    || client
                        .client_id
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control())
                    || (client.adaptive.is_none() && client.cli.is_none())
                    || !clients.insert(&client.client_id)
            })
        {
            return Err(invalid());
        }
        Ok(config)
    }

    pub(super) fn resolve(&self, _auth: Option<&AuthContext>) -> ToolExposure {
        self.cli
    }

    pub(crate) fn status(&self) -> Value {
        json!({"adaptive": self.adaptive, "cli": self.cli, "oauth_client_overrides": self.oauth_clients.len()})
    }
}

impl ToolExposure {
    pub(super) fn allows(self, _name: &str) -> bool {
        true
    }

    pub(super) fn route(self, name: &str) -> SuggestedToolCallRoute {
        if !self.allows(name) || !super::cli::admits(name) {
            return SuggestedToolCallRoute::Unavailable;
        }
        if super::cli::is_app_tool(name) {
            SuggestedToolCallRoute::Unavailable
        } else if crate::model_surface::tool_requires_individual_host_review(name) {
            SuggestedToolCallRoute::Direct
        } else {
            super::cli::suggested_route(name)
        }
    }

    pub(super) fn is_direct(self, name: &str) -> bool {
        self.allows(name)
            && super::cli::admits(name)
            && (super::cli::is_direct(name)
                || crate::model_surface::tool_requires_individual_host_review(name))
    }

    pub(super) fn project_manifest(self, result: &mut crate::tool_runtime::ToolResult) {
        if !result.success {
            return;
        }
        let entry = |value: &mut Value| {
            let Some(name) = value["name"]
                .as_str()
                .or_else(|| value["tool_name"].as_str())
                .map(str::to_owned)
            else {
                return;
            };
            let route = self.route(&name);
            if value.get("availability").is_some() {
                let (availability, gateway) = match route {
                    SuggestedToolCallRoute::Direct => ("direct", None),
                    SuggestedToolCallRoute::Gateway(via) => ("gateway", Some(via)),
                    SuggestedToolCallRoute::Unavailable => ("unavailable", None),
                };
                value["availability"] = json!(availability);
                value["gateway_tool"] = json!(gateway);
            }
            value["route"] = if value["route"].get("primary").is_some() {
                crate::model_surface::manifest_invocation_route(&name, route)
            } else {
                match route {
                    SuggestedToolCallRoute::Direct => json!({"mode":"direct"}),
                    SuggestedToolCallRoute::Gateway(via) => json!({"mode":"gateway", "via":via}),
                    SuggestedToolCallRoute::Unavailable => json!({"mode":"unavailable"}),
                }
            };
        };
        entry(&mut result.output);
        if let Some(contract) = result
            .output
            .get_mut("contract")
            .filter(|value| value.is_object())
        {
            entry(contract);
        }
        if let Some(tools) = result.output.get_mut("tools").and_then(Value::as_array_mut) {
            for tool in tools {
                entry(tool);
            }
        }
    }
}
