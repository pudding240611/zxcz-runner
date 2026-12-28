//! Transport-neutral Tool Runtime result contracts and audit-safe projections.
//!
//! Canonical request/catalog/schema/policy ownership remains in `webcodex-tool-contracts`;
//! execution, authorization, Runner dispatch, Store, and HTTP/MCP adapters remain in the root
//! `webcodex` crate.

pub mod tool_audit;
pub mod tool_result;

pub use tool_audit::ToolCallAuditProjection;
pub use tool_result::*;

#[cfg(test)]
mod tool_audit_integration_tests;
