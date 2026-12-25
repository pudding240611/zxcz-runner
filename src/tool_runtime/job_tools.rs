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
                let target_job_id = job_id.clone();
                let result = self
                    .stop_job_model_facing(project, job_id, session_id, confirm, auth)
                    .await;
                if correlation.metric_client_id.is_none() && result.success {
                    let access = crate::runner_http::runner_access_from_auth(auth);
                    if let Some(job) = self
                        .runner_registry
                        .try_job_observability_views_for_auth(
                            access.as_ref(),
                            &[target_job_id.as_str()],
                        )
                        .into_iter()
                        .flatten()
                        .next()
                    {
                        correlation.metric_client_id = Some(job.client_id);
                    }
                }
                result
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
                if correlation.metric_client_id.is_none() && result.success {
                    if let Some(trace) = correlation.job_audit.as_ref() {
                        if trace.requested_jobs > 0
                            && trace.metadata_unavailable_count == 0
                            && trace.jobs.len() == trace.requested_jobs
                        {
                            let mut distinct = std::collections::BTreeSet::new();
                            for item in &trace.jobs {
                                if let Some(cid) = item.client_id.as_deref() {
                                    distinct.insert(cid);
                                }
                            }
                            if distinct.len() == 1
                                && trace.jobs.iter().all(|j| j.client_id.is_some())
                            {
                                correlation.metric_client_id =
                                    distinct.into_iter().next().map(str::to_string);
                            } else if distinct.len() > 1 {
                                correlation.metric_client_id = Some(
                                    super::runtime_metrics::METRIC_CLIENT_ID_MULTIPLE.to_string(),
                                );
                            }
                        }
                    }
                }
                result
            }
            ToolCall::ListJobs {
                limit,
                status,
                project,
                session_id,
            } => {
                self.list_jobs_for_auth_with_filters_with_correlation(
                    limit,
                    status,
                    project,
                    session_id,
                    auth,
                    correlation,
                )
                .await
            }
            _ => unreachable!("non-job tool routed to job dispatcher"),
        }
    }
}
