//! Runtime dispatch adapters for file and text-edit tool calls.

use super::project_resolution::{ProjectResolverError, ResolvedProject};
use super::{ToolCall, ToolResult, ToolRuntime};

impl ToolRuntime {
    pub(crate) async fn dispatch_file_tool(
        &self,
        call: ToolCall,
        project_resolution: Option<Result<ResolvedProject, ProjectResolverError>>,
    ) -> ToolResult {
        match call {
            ToolCall::DeleteProjectFiles {
                project,
                paths,
                session_id: _,
            } => self.delete_project_files(project, paths).await,
            ToolCall::ReadFiles {
                project,
                sub_repo,
                items,
                session_id: _,
                with_line_numbers,
                max_result_bytes: _,
            } => match project_resolution {
                Some(Ok(resolved)) => {
                    self.read_files_resolved_with_sub_repo(
                        &resolved,
                        sub_repo,
                        items,
                        with_line_numbers,
                    )
                    .await
                }
                Some(Err(error)) => error.into_tool_result(),
                None => {
                    self.read_files_with_sub_repo(project, sub_repo, items, with_line_numbers)
                        .await
                }
            },
            ToolCall::ListProjectFiles {
                project,
                session_id: _,
                path,
                limit,
                offset,
            } => self.list_project_files(project, path, limit, offset).await,
            ToolCall::ProjectOverview {
                project,
                session_id: _,
                path,
                max_depth,
                limit,
            } => self.project_overview(project, path, max_depth, limit).await,
            ToolCall::SearchProjectTexts {
                project,
                queries,
                session_id: _,
                max_result_bytes: _,
            } => match project_resolution {
                Some(Ok(resolved)) => self.search_project_texts_resolved(&resolved, queries).await,
                Some(Err(error)) => error.into_tool_result(),
                None => self.search_project_texts(project, queries).await,
            },
            ToolCall::WriteProjectFile {
                project,
                path,
                content,
                session_id: _,
                overwrite,
                expected_read_revision,
            } => {
                self.write_project_file(project, path, content, overwrite, expected_read_revision)
                    .await
            }
            ToolCall::ApplyTextEdits {
                project,
                changes,
                dry_run,
                session_id: _,
            } => self.apply_text_edits(project, changes, dry_run).await,
            _ => unreachable!("non-file tool routed to file dispatcher"),
        }
    }
}
