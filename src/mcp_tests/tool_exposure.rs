use super::*;
use crate::mcp::request_policy::McpSurface;
use crate::mcp::tool_exposure::{ToolExposure, ToolExposureConfig};

#[test]
fn config_is_closed_bounded_private_and_matches_runtime_status_schema() {
    for invalid in [
        "",
        "[]",
        r#"{"adaptive":{"goals":"true"}}"#,
        r#"{"private-input":true}"#,
        r#"{"adaptive":{"goals":true,"goals":false}}"#,
        r#"{"oauth_clients":[{"client_id":"a"}]}"#,
        r#"{"oauth_clients":[{"client_id":"a","adaptive":{}},{"client_id":"a","cli":{}}]}"#,
        r#"{"oauth_clients":[{"client_id":" a","adaptive":{}}]}"#,
    ] {
        let err = ToolExposureConfig::parse(invalid).unwrap_err();
        assert!(!err.contains("private-input"));
    }
    assert!(ToolExposureConfig::parse(&" ".repeat(16 * 1024 + 1)).is_err());
    let many = json!({"oauth_clients": (0..65).map(|n| json!({"client_id":format!("c{n}"),"adaptive":{}})).collect::<Vec<_>>()});
    assert!(ToolExposureConfig::parse(&many.to_string()).is_err());
    let long = json!({"oauth_clients":[{"client_id":"x".repeat(257),"cli":{}}]});
    assert!(ToolExposureConfig::parse(&long.to_string()).is_err());
    let config = ToolExposureConfig::parse(
        r#"{
        "adaptive":{"goals":true},
        "cli":{"job_continuation":true}
    }"#,
    )
    .unwrap();
    assert_eq!(
        config.resolve(McpSurface::Adaptive, None),
        ToolExposure {
            goals: true,
            ..Default::default()
        }
    );
    assert!(config.resolve(McpSurface::Cli, None).job_continuation);
    assert!(config.resolve(McpSurface::ZxczV1, None).job_continuation);
    let schema = crate::tool_runtime::registry::output_schema_for_tool("get_runtime_status");
    let schema = &schema["properties"]["output"]["properties"]["effective_config"]["properties"]
        ["mcp_tool_exposure"];
    crate::test_support::validate_schema_instance_for_test(&config.status(), schema).unwrap();
    let mut private = config.status();
    private["oauth_clients"] = json!(["leak"]);
    assert!(crate::test_support::validate_schema_instance_for_test(&private, schema).is_err());
}
