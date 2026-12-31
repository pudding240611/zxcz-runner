//! Transport-neutral Tool Runtime result contracts and audit-safe projections.
//!
//! Canonical request/catalog/schema/policy ownership remains in `zxcz-tool-contracts`;
//! execution, authorization, Runner dispatch, Store, and HTTP/MCP adapters remain in the root
//! `zxcz-server` crate.

pub mod tool_audit;
pub mod tool_result;

pub use tool_audit::ToolCallAuditProjection;
pub use tool_result::*;

#[cfg(test)]
mod tool_audit_integration_tests;
