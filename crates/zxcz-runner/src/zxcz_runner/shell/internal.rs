//! Runner-owned POSIX/search script execution.

use super::*;

impl ShellExecutionContext<'_> {
    pub(crate) fn run_internal_search_script(&self, script: &str) -> ShellCommandResult {
        self.run_internal_posix_script_impl(script, true)
    }
    pub(crate) fn run_internal_posix_script(&self, script: &str) -> ShellCommandResult {
        self.run_internal_posix_script_impl(script, false)
    }
    pub(super) fn run_internal_posix_script_impl(
        &self,
        script: &str,
        _search_compat: bool,
    ) -> ShellCommandResult {
        let payload = ShellScriptPayload {
            language: ShellScriptLanguage::Sh,
            script: script.to_string(),
            args: Vec::new(),
        };
        self.run_script(&payload, None, None)
    }
}
