//! Runtime dispatch adapters for job tool calls.

use super::{ToolCall, ToolCallCorrelation, ToolResult, ToolRuntime};
use crate::auth::AuthContext;

impl ToolRuntime {
    pub(crate) async fn dispatch_job_tool(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
        correlation: &mut ToolCallCorrelation,
    ) -> ToolResult {
        match call {
            ToolCall::StopJob {
                project,
                job_id,
                session_id,
                confirm,
            } => {
                self.stop_job_model_facing(project, job_id, session_id, confirm, auth)
                    .await
            }
            ToolCall::ObserveJobs {
                items,
                tail_lines,
                wait_secs,
                wake_on,
                summary_only,
            } => {
                let summary_items = summary_only.then(|| items.clone());
                let mut result = self
                    .observe_jobs_for_auth(items, tail_lines, wait_secs, wake_on, auth)
                    .await;
                if let Some(items) = summary_items {
                    super::observe_jobs::summarize_observe_jobs_result(
                        &mut result,
                        &items,
                        tail_lines,
                    );
                }
                self.capture_job_audit_trace(correlation, "observe_jobs", &result, auth);
                result
            }
            ToolCall::ListJobs {
                limit,
                status,
                project,
                session_id,
            } => {
                self.list_jobs_for_auth_with_filters(limit, status, project, session_id, auth)
                    .await
            }
            _ => unreachable!("non-job tool routed to job dispatcher"),
        }
    }
}
