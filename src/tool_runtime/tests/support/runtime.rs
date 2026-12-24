use crate::projects::ProjectConfig;
use crate::runner_http::RunnerRegistry;
use crate::tool_runtime::{RuntimeInfo, ToolRuntime, ToolSpec};
use std::path::Path;
use std::sync::Arc;

pub(in crate::tool_runtime::tests) const SAMPLE_PROJECT: &str = "agent:oe:private-drop";

pub(in crate::tool_runtime::tests) fn test_runtime() -> ToolRuntime {
    ToolRuntime::new_for_tests()
}

pub(in crate::tool_runtime::tests) fn registered_tool_names() -> Vec<String> {
    crate::tool_runtime::registered_tool_specs()
        .into_iter()
        .map(|spec| spec.name)
        .collect()
}

pub(in crate::tool_runtime::tests) use webcodex_tool_contracts::test_support::{
    sample_tool_args, sample_tool_args_for_spec,
};

/// Helper: fetch a ToolSpec by name from the runtime.
pub(in crate::tool_runtime::tests) fn spec_named<'a>(
    specs: &'a [ToolSpec],
    name: &str,
) -> &'a ToolSpec {
    specs
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("tool '{}' missing from specs", name))
}

/// Helper: the `required` field of a tool's input schema, as Strings.
pub(in crate::tool_runtime::tests) fn required_fields(spec: &ToolSpec) -> Vec<String> {
    spec.input_schema["required"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

pub(in crate::tool_runtime::tests) fn local_project_config(path: &str) -> ProjectConfig {
    ProjectConfig {
        path: path.to_string(),
        client_id: "local-unit-test".to_string(),
        allow_patch: true,
    }
}

pub(in crate::tool_runtime::tests) fn runtime_with_project(
    root: &Path,
    project_id: &str,
) -> ToolRuntime {
    let _ = (root, project_id);
    ToolRuntime::new(
        Arc::new(RunnerRegistry::default()),
        Arc::new(RuntimeInfo::default()),
    )
}

pub(in crate::tool_runtime::tests) fn runtime_with_info(info: RuntimeInfo) -> ToolRuntime {
    ToolRuntime::new(Arc::new(RunnerRegistry::default()), Arc::new(info))
}
