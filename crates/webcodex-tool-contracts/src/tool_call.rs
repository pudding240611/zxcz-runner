//! Runtime tool call wire/data model and behavioral helpers.
//!
//! This module owns the model-visible tool call enum, parsing by runtime tool
//! name, and the project/session accessors used by dispatch guards and audit
//! logging.

use super::tool_inputs::{default_true, ApplyFileChangeInput, ExecutionPurpose, ExecutionShell};
use crate::{lookup_tool_definition, model_visible_tool_names_csv};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use webcodex_core::apply_patch_shared::ApplyPatchMatchingMode;
use webcodex_core::job_observation::{
    ObservationRefRegistry, MAX_JOB_OBSERVATION_TOKEN_LEN, MAX_OBSERVATION_REF_LEN,
};
use webcodex_core::runtime_contract::DEFAULT_OBSERVE_JOBS_TAIL_LINES;
use webcodex_core::workflow_session_contract::{
    strip_tool_call_expectation_metadata, validate_model_facing_assertion_name,
    validate_model_facing_result_expectation,
};

pub const TOOL_CALL_TOOL_FIELD: &str = "tool";
pub const TOOL_CALL_PARAMS_FIELD: &str = "params";
pub const TOOL_CALL_WRAPPER_FIELDS: &[&str] = &[TOOL_CALL_TOOL_FIELD, TOOL_CALL_PARAMS_FIELD];

include!("tool_call/input_types.rs");
include!("tool_call/canonical_enum.rs");
include!("tool_call/parsing.rs");
