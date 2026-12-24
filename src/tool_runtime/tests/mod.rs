//! Domain-organized test modules for tool_runtime.

mod support;

mod apply_text_edits;
#[cfg(unix)]
mod cli_runtime_projection;
mod diagnostics;
mod dispatch;
mod edit_tool_telemetry;
pub(super) mod files;
mod git;
mod hygiene;
mod job_query;
mod jobs;
mod kernel_pipeline;
mod metadata;
mod observe_jobs;
mod permission_gate;
mod phase2b_contracts;
mod process;
mod project_references;
mod read_files;
mod reconnect;
mod runner_discovery;
mod runner_fixtures;
mod safe_recovery;
mod schema;
mod search_project_texts;
mod sync_timeout;
mod targeted_inventory;
mod trusted_smoke;
mod write_project_file;
