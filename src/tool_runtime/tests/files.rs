//! Files tests for tool_runtime.

use super::super::files::*;
use super::super::helpers::*;
use super::super::*;
use super::support::*;
use crate::runner_protocol::{RunnerCapabilities, RunnerRequest, RunnerResultRequest};
use crate::tool_runtime::tool_audit::ToolCallAuditProjection;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

include!("files/mutations_and_audit.rs");
include!("files/listing_and_parsing.rs");
include!("files/search.rs");
include!("files/artifacts_and_reads.rs");
