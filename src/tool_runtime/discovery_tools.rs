//! Runtime dispatch adapters for discovery and observability tool calls.

use super::kernel::ToolProtocolCapabilities;
use super::runtime_info::ListRunnersOptions;
use super::tool_inputs::ListToolsOptions;
use super::{ToolCall, ToolResult, ToolRuntime};
use crate::auth::AuthContext;

impl ToolRuntime {
    pub(crate) async fn dispatch_discovery_tool(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
        protocol_capabilities: ToolProtocolCapabilities,
        discovery_tools: Option<&std::collections::BTreeSet<String>>,
        correlation: &mut super::ToolCallCorrelation,
    ) -> ToolResult {
        match call {
            ToolCall::ListTools {
                category,
                features,
                summary_only,
                limit,
            } => ToolResult::ok(self.list_tools_payload(ListToolsOptions {
                category,
                features,
                summary_only,
                limit,
            })),
            ToolCall::ListRunners {
                client_id,
                client_ids,
                include_projects,
                projects_offset,
                summary_only,
                query,
                status,
                limit,
                offset,
            } => {
                let target_client_id = client_id.clone();
                let result = self
                    .list_runners_with_options(
                        auth,
                        ListRunnersOptions {
                            client_id,
                            client_ids,
                            include_projects,
                            projects_offset,
                            summary_only,
                            query,
                            status,
                            limit,
                            offset,
                        },
                    )
                    .await;
                if result.success && target_client_id.is_some() {
                    let matched_single = result
                        .output
                        .get("runners")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|runners| {
                            runners.len() == 1
                                && runners[0]
                                    .get("client_id")
                                    .and_then(serde_json::Value::as_str)
                                    == target_client_id.as_deref()
                        });
                    if matched_single {
                        correlation.metric_client_id = target_client_id;
                    }
                }
                result
            }
            ToolCall::RuntimeStatus {
                compact,
                summary_only,
                client_id,
            } => {
                let result = self
                    .runtime_status_with_options(auth, compact, summary_only, client_id.clone())
                    .await;
                // The adapter decides which authenticated observations can be recorded.
                if result.success {
                    correlation.status_runner = client_id.clone();
                    if client_id.is_some() {
                        correlation.metric_client_id = client_id;
                    }
                }
                result
            }
            call @ ToolCall::ReadToolTrace { .. } => {
                self.read_tool_trace_diagnostic(call, auth).await
            }
            ToolCall::ToolManifest {
                query,
                limit,
                tool_name,
                category,
                intent,
                include_recommended_flows,
                include_risk_summary,
            } => {
                self.tool_manifest(
                    discovery_tools,
                    auth,
                    tool_name,
                    category,
                    intent,
                    include_recommended_flows,
                    include_risk_summary,
                    query,
                    limit,
                    protocol_capabilities,
                )
                .await
            }
            _ => unreachable!("non-discovery tool routed to discovery dispatcher"),
        }
    }
}
