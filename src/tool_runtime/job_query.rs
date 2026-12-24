//! Typed Job inventory and status shared by projections and validation evidence.
//!
//! Select and bound records before presentation. This is the existing inventory
//! query (the Registry refreshes matching public Jobs), not the passive snapshot
//! reader used by Work Result/attention. Callers still own endpoint scope checks;
//! Registry visibility is applied before filters, ordering and limits.
use crate::auth::AuthContext;
use webcodex_core::runner_protocol::ShellJobInfo;

use super::{ToolResult, ToolRuntime};

/// Internal records deliberately do not implement Serialize: adapters must use
/// their own bounded allowlist, never expose command previews/private metadata.
pub(crate) struct JobInventoryPage {
    pub(crate) jobs: Vec<ShellJobInfo>,
    pub(crate) matched_count: usize,
}

impl JobInventoryPage {
    pub(crate) fn truncated(&self) -> bool {
        self.matched_count > self.jobs.len()
    }
}

fn normalize_filter<'a>(
    value: Option<&'a str>,
    max_chars: usize,
    error_kind: &str,
    message: &str,
) -> Result<Option<&'a str>, ToolResult> {
    value
        .map(|value| {
            let value = value.trim();
            if value.is_empty() || value.chars().count() > max_chars {
                Err(super::jobs::invalid_job_observation_result(
                    error_kind,
                    message.to_string(),
                ))
            } else {
                Ok(value)
            }
        })
        .transpose()
}

/// Not serializable: callers project their own allowlist instead of exposing
/// private Job metadata.
#[cfg(test)]
pub(super) struct JobStatusObservation {
    pub(super) job: ShellJobInfo,
}

#[cfg(test)]
impl ToolRuntime {
    /// Refresh the same caller-visible Job.
    pub(super) async fn query_job_status_for_auth(
        &self,
        job_id: &str,
        auth: Option<&AuthContext>,
    ) -> Result<JobStatusObservation, String> {
        let job = self
            .runner_registry
            .get_job_for_auth(
                crate::runner_http::runner_access_from_auth(auth).as_ref(),
                job_id,
            )
            .await?;
        Ok(JobStatusObservation { job })
    }
}

impl ToolRuntime {
    pub(crate) async fn query_job_inventory_for_auth(
        &self,
        limit: Option<usize>,
        status: Option<&str>,
        project: Option<&str>,
        session_id: Option<&str>,
        client_id: Option<&str>,
        auth: Option<&AuthContext>,
    ) -> Result<JobInventoryPage, ToolResult> {
        let status = status.map(str::trim).filter(|value| !value.is_empty());
        let default_limit = if status == Some("active") { 100 } else { 50 };
        let max = limit.unwrap_or(default_limit).clamp(1, 256);
        let project = normalize_filter(
            project,
            512,
            "invalid_project_filter",
            "invalid_project_filter: project must contain 1..=512 characters",
        )?;
        let session_id = normalize_filter(
            session_id,
            128,
            "invalid_session_filter",
            "invalid_session_filter: session_id must contain 1..=128 characters",
        )?;
        let mut jobs = self
            .runner_registry
            .list_jobs_for_auth_filtered(
                crate::runner_http::runner_access_from_auth(auth).as_ref(),
                client_id,
                project,
                session_id,
            )
            .await;
        jobs.retain(|job| match status {
            None => true,
            Some("active") => webcodex_runner_registry::job_status_is_active(&job.status),
            Some(exact) => exact == job.status,
        });
        jobs.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        let matched_count = jobs.len();
        jobs.truncate(max);
        Ok(JobInventoryPage {
            jobs,
            matched_count,
        })
    }
}
