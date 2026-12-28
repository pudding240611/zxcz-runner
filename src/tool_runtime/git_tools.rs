//! Runtime dispatch adapters for git-oriented tool calls.

use super::{ToolCall, ToolResult, ToolRuntime};
use crate::auth::AuthContext;

impl ToolRuntime {
    pub(crate) async fn dispatch_git_tool(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
        project_resolution: Option<Result<super::ResolvedProject, super::ProjectResolverError>>,
    ) -> ToolResult {
        match call {
            ToolCall::GitRestorePaths {
                project,
                paths,
                session_id: _,
            } => self.git_restore_paths(project, paths).await,
            ToolCall::DiscardUntracked {
                project,
                paths,
                session_id: _,
            } => self.discard_untracked(project, paths).await,
            ToolCall::GitStatus {
                project,
                sub_repo,
                session_id: _,
            } => self.git_status(project, sub_repo).await,
            ToolCall::GitLog {
                project,
                sub_repo,
                head_commit,
                limit,
                skip,
                first_parent,
                continuation,
                session_id,
            } => {
                self.git_log(
                    project,
                    sub_repo,
                    head_commit,
                    limit,
                    skip,
                    first_parent,
                    continuation,
                    session_id,
                )
                .await
            }
            ToolCall::ReadGitBlob {
                project,
                sub_repo,
                commit,
                path,
                start_line,
                end_line,
                max_result_bytes,
            } => {
                self.read_git_blob(
                    project,
                    sub_repo,
                    commit,
                    path,
                    start_line,
                    end_line,
                    max_result_bytes,
                )
                .await
            }
            ToolCall::ReadGitRefs {
                project,
                sub_repo,
                ref_kind,
                prefix,
                query,
                limit,
                session_id,
            } => {
                self.read_git_refs(
                    project,
                    sub_repo,
                    ref_kind,
                    prefix,
                    query,
                    limit,
                    session_id,
                    project_resolution,
                )
                .await
            }
            ToolCall::ReviewChanges {
                project,
                sub_repo,
                scope,
                session_id,
                paths,
                max_hunks,
                max_hunk_lines,
                max_page_bytes,
                continuation,
            } => {
                self.review_changes(
                    project,
                    sub_repo,
                    scope,
                    session_id,
                    paths,
                    max_hunks,
                    max_hunk_lines,
                    max_page_bytes,
                    continuation,
                    auth,
                )
                .await
            }
            ToolCall::ShowChanges {
                project,
                sub_repo,
                session_id,
                include_diff,
                max_hunks,
                max_hunk_lines,
                session_event_limit,
            } => {
                self.show_changes(
                    project,
                    sub_repo,
                    session_id,
                    include_diff,
                    max_hunks,
                    max_hunk_lines,
                    session_event_limit,
                )
                .await
            }
            _ => unreachable!("non-git tool routed to git dispatcher"),
        }
    }
}
