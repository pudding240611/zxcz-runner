//! Admission ordering through the canonical entrypoint.
use crate::auth::{AuthContext, AuthKind};
use crate::tool_runtime::kernel::{
    ToolCallContext, ToolCallErrorStatus, ToolCallRequest, ToolTransport,
};
use crate::tool_runtime::ToolRuntime;
use serde_json::json;

#[tokio::test]
async fn scope_denial_wins_before_business_argument_validation() {
    for transport in [ToolTransport::Mcp, ToolTransport::Api] {
        let runtime = ToolRuntime::new_for_tests();
        let auth = AuthContext {
            user_id: Some("recorder-owner".into()),
            scopes: vec!["runtime:read".into()],
            ..AuthContext::new(AuthKind::ApiToken)
        };
        let outcome = runtime
            .call_tool_with_context(
                ToolCallRequest {
                    tool_name: "read_files".into(),
                    // Deliberately invalid too: scope denial must win on both paths.
                    arguments: json!({}),
                },
                ToolCallContext {
                    transport,
                    auth: Some(&auth),
                    window: None,
                },
            )
            .await;
        assert!(matches!(
            outcome.error_status,
            Some(ToolCallErrorStatus::InsufficientScope { .. })
        ));
        assert!(outcome.result.is_none());
    }
}
