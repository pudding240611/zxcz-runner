use super::*;

fn write_init_script(dir: &Path, name: &str, value: &str) -> PathBuf {
    let init = dir.join("init.sh");
    std::fs::write(&init, format!("export {name}={value}\n")).unwrap();
    init
}

#[test]
fn shell_config_default_preserves_sh_c_behavior() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &ShellConfig::default(),
        Some(&cwd),
        &shell_echo("default-ok"),
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.as_deref(), Some("default-ok"));
}

#[test]
fn shell_config_default_shell_is_platform_native() {
    let shell = ShellConfig::default();
    assert_eq!(shell.program, "sh");
    assert_eq!(shell.args, vec!["-c".to_string()]);
}

#[cfg(unix)]
#[test]
fn shell_config_path_prepend_discovers_fake_executable() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = crate::tests::executable_tempdir();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir(&bin_dir).unwrap();
    let exe = bin_dir.join("webcodex-fake-tool");
    std::fs::write(&exe, "#!/bin/sh\nprintf fake-tool-ok\n").unwrap();
    let mut perms = std::fs::metadata(&exe).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&exe, perms).unwrap();
    let shell = ShellConfig {
        path_prepend: vec![bin_dir],
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        "webcodex-fake-tool",
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.as_deref(), Some("fake-tool-ok"));
}

#[test]
fn shell_config_dialect_field_parses_and_validates() {
    use crate::webcodex_runner::config::ShellDialect;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("runner.toml");
    std::fs::write(
        &path,
        r#"
server_url = "http://127.0.0.1:8000"
token = "test-token"
client_id = "agent-1"
project_registry_dir = "project-registry"

[policy]
allow_cwd_anywhere = true
allowed_roots = ["."]

[shell]
dialect = "powershell"

[shell.profiles.custom]
dialect = "posix"
program = "sh"
args = ["-c"]
"#,
    )
    .unwrap();
    let cfg = load_config(&path).unwrap();
    assert_eq!(cfg.shell.dialect, Some(ShellDialect::PowerShell));
    assert_eq!(
        cfg.shell.profiles.get("custom").unwrap().dialect,
        Some(ShellDialect::Posix)
    );

    // Unknown dialect values are rejected explicitly at parse time.
    std::fs::write(
        &path,
        r#"
server_url = "http://127.0.0.1:8000"
token = "test-token"
client_id = "agent-1"
project_registry_dir = "project-registry"

[policy]
allow_cwd_anywhere = true
allowed_roots = ["."]

[shell]
dialect = "cmd"
"#,
    )
    .unwrap();
    let err = load_config(&path).unwrap_err();
    assert!(err.contains("powershell"), "{err}");
    assert!(err.contains("cmd"), "{err}");
}

#[test]
fn shell_config_default_environment_is_inherited() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let cwd = tmp.path().to_string_lossy().to_string();
    IsolatedEnv::new()
        .set("WEBCODEX_INHERITED_TEST", "inherited-ok")
        .run("inherited", || {
            let result = run_shell(
                &cfg.policy,
                &ShellConfig::default(),
                Some(&cwd),
                &shell_env_var("WEBCODEX_INHERITED_TEST"),
                None,
                10,
                None,
            );
            assert_eq!(result.exit_code, Some(0), "{result:?}");
            assert_eq!(result.stdout.as_deref(), Some("inherited-ok"));
        });
}
#[test]
fn shell_config_env_values_are_available() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let shell = ShellConfig {
        env: HashMap::from([("WEBCODEX_TEST_VALUE".to_string(), "env-ok".to_string())]),
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        &shell_env_var("WEBCODEX_TEST_VALUE"),
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.as_deref(), Some("env-ok"));
}

#[test]
fn shell_config_init_script_is_sourced() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let init = write_init_script(tmp.path(), "WEBCODEX_INIT_TEST", "init-ok");
    let shell = ShellConfig {
        init_script: Some(init),
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        &shell_env_var("WEBCODEX_INIT_TEST"),
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.as_deref(), Some("init-ok"));
}

#[test]
fn shell_config_init_script_awkward_path_is_sourced() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    // Space, single quote, and non-ASCII characters in the init script path.
    let init_dir = tmp.path().join("init dir '脚本");
    std::fs::create_dir_all(&init_dir).unwrap();
    let init = write_init_script(&init_dir, "WEBCODEX_INIT_TEST", "init-ok");
    let shell = ShellConfig {
        init_script: Some(init),
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        &shell_env_var("WEBCODEX_INIT_TEST"),
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0), "{result:?}");
    assert_eq!(result.stdout.as_deref(), Some("init-ok"));
}

#[test]
fn shell_job_init_script_failure_blocks_command_and_reports_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let (init_content, expected_exit) = ("false\n", Some(1));
    let init = tmp.path().join("fail.sh");
    std::fs::write(&init, init_content).unwrap();
    let shell = ShellConfig {
        init_script: Some(init),
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let marker = tmp.path().join("command-ran.txt");
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        &shell_write_file(&marker),
        None,
        10,
        None,
    );
    assert!(
        !marker.exists(),
        "command ran despite init script failure: {result:?}"
    );
    assert_eq!(result.exit_code, expected_exit, "{result:?}");
    assert!(result.error.is_none(), "{result:?}");
}

#[test]
fn shell_config_bash_like_args_are_respected_when_available() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let cfg = test_config(tmp.path().join("config/project-registry"));
    let shell = ShellConfig {
        program: "/bin/bash".to_string(),
        args: vec!["-lc".to_string()],
        ..ShellConfig::default()
    };
    let cwd = tmp.path().to_string_lossy().to_string();
    let result = run_shell(
        &cfg.policy,
        &shell,
        Some(&cwd),
        "[[ 1 -eq 1 ]] && printf bash-ok",
        None,
        10,
        None,
    );
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout.as_deref(), Some("bash-ok"));
}
