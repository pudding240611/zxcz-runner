use serde_json::json;

use super::super::helpers::validate_limited_cleanup_paths;
use super::super::tool_result::ToolResult;
use super::super::ToolRuntime;

impl ToolRuntime {
    pub(crate) async fn git_restore_paths(
        &self,
        project: String,
        paths: Vec<String>,
    ) -> ToolResult {
        let paths = match validate_limited_cleanup_paths(&paths, true) {
            Ok(paths) => paths,
            Err(e) => return ToolResult::err(e),
        };
        let mut args = vec![
            "--literal-pathspecs".to_string(),
            "restore".to_string(),
            "--".to_string(),
        ];
        args.extend(paths.iter().cloned());
        let result = self
            .run_internal_process_sync(project, "git".to_string(), args, 30)
            .await;
        if result.success {
            ToolResult::ok(json!({
                "restored_paths": paths,
                "command_result": result.output,
            }))
        } else {
            result
        }
    }

    pub(crate) async fn discard_untracked(
        &self,
        project: String,
        paths: Vec<String>,
    ) -> ToolResult {
        let paths = match validate_limited_cleanup_paths(&paths, true) {
            Ok(paths) => paths,
            Err(e) => return ToolResult::err(e),
        };
        let mut args = vec![
            "--literal-pathspecs".to_string(),
            "clean".to_string(),
            "-f".to_string(),
            "--".to_string(),
        ];
        args.extend(paths.iter().cloned());
        let result = self
            .run_internal_process_sync(project, "git".to_string(), args, 30)
            .await;
        if result.success {
            ToolResult::ok(json!({
                "discarded_untracked_paths": paths,
                "command_result": result.output,
            }))
        } else {
            result
        }
    }
}
