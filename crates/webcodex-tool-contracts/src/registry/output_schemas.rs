use serde_json::Value;
use std::{borrow::Cow, collections::HashMap, sync::OnceLock};

// The finite canonical name set owns lazy slots; request-supplied unknown names
// never allocate retained entries. This stores only pure schema data, not routes
// or authorization. Each selected schema is materialized on its first use.
static OUTPUT_SCHEMAS: OnceLock<HashMap<&'static str, OnceLock<Value>>> = OnceLock::new();

/// Borrow a canonical immutable contract without cloning its JSON tree. Unknown
/// names preserve the existing uncached fallback and cannot grow the cache.
pub fn shared_output_schema_for_tool(name: &str) -> Cow<'static, Value> {
    let slots = OUTPUT_SCHEMAS.get_or_init(|| {
        crate::tool_definition::tool_definitions()
            .map(|definition| (definition.name, OnceLock::new()))
            .collect()
    });
    match slots.get(name) {
        Some(slot) => Cow::Borrowed(slot.get_or_init(|| build_output_schema_for_tool(name))),
        None => Cow::Owned(build_output_schema_for_tool(name)),
    }
}

mod agent_tasks;
mod agent_waits;
mod artifacts;
mod coding_tasks;
mod common;
mod communication;
mod discovery;
mod edits;
mod files;
mod git;
mod goals;
mod hygiene;
mod jobs;
mod memory;
mod projects;
mod resource_references;
mod runner_config;
mod sessions;
mod skills;

use common::default_output_schema;
pub use common::{
    continuation_semantics_schema, suggested_tool_call_schema, suggested_tool_call_schema_target,
};

fn base_output_schema_for_tool(name: &str) -> Value {
    if let Some(schema) = resource_references::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = agent_tasks::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = agent_waits::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = goals::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = communication::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = jobs::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = discovery::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = projects::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = runner_config::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = coding_tasks::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = artifacts::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = git::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = edits::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = sessions::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = memory::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = skills::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = hygiene::output_schema_for_tool(name) {
        return schema;
    }
    if let Some(schema) = files::output_schema_for_tool(name) {
        return schema;
    }

    default_output_schema()
}

pub fn output_schema_for_tool(name: &str) -> Value {
    shared_output_schema_for_tool(name).into_owned()
}

fn build_output_schema_for_tool(name: &str) -> Value {
    let mut schema = base_output_schema_for_tool(name);
    if crate::runtime_tool_supports_passive_job_attention(name) {
        common::add_passive_job_attention_to_envelope(&mut schema);
    }
    schema
}

#[cfg(any(test, feature = "root-test-support"))]
pub fn coding_workflow_diagnostic_output_schema_for_test() -> Value {
    coding_tasks::coding_workflow_diagnostic_output_schema()
}

#[cfg(test)]
mod cache_tests;
