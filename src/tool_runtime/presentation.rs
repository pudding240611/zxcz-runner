//! Runtime-local presentation retention, not execution or durable authority.
//!
//! ToolRuntime owns one Arc of this service; its clones share retention while
//! independent runtimes/restarts start empty. Callers still authorize the exact
//! Project and verify source freshness.

use super::git_review_snapshot::{GitReviewSnapshot, GitReviewSnapshotRegistry};
use std::sync::Mutex;

#[derive(Default)]
pub(super) struct PresentationRuntime {
    review_snapshots: Mutex<GitReviewSnapshotRegistry>,
}

impl PresentationRuntime {
    pub(super) fn insert_review_snapshot(&self, snapshot: GitReviewSnapshot) -> GitReviewSnapshot {
        self.review_snapshots
            .lock()
            .expect("Git review snapshot registry mutex poisoned")
            .insert_or_get(snapshot)
    }

    pub(super) fn review_snapshot(
        &self,
        snapshot_id: &str,
        caller_fingerprint: &str,
        project: &str,
        sub_repo: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<GitReviewSnapshot> {
        self.review_snapshots
            .lock()
            .expect("Git review snapshot registry mutex poisoned")
            .get(
                snapshot_id,
                caller_fingerprint,
                project,
                sub_repo,
                session_id,
            )
    }

    #[cfg(test)]
    pub(super) fn latest_workspace_review_snapshot(
        &self,
        caller_fingerprint: &str,
        project: &str,
        session_id: Option<&str>,
    ) -> Option<GitReviewSnapshot> {
        self.review_snapshots
            .lock()
            .expect("Git review snapshot registry mutex poisoned")
            .latest_workspace(caller_fingerprint, project, session_id)
    }
}
