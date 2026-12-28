//! Runner-owned structured process construction, without lifecycle ownership.
use std::path::Path;
use std::process::Command;

/// Build a command without changing the process owner, stdio or lifecycle.
pub(crate) fn structured_process_command(
    program: &std::ffi::OsStr,
    args: &[String],
    _cwd: Option<&Path>,
) -> Result<Command, String> {
    let mut command = Command::new(program);
    command.args(args);
    Ok(command)
}
