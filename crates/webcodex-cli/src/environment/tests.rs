use super::*;

pub(super) fn test_tempdir() -> std::io::Result<tempfile::TempDir> {
    // macOS exposes TMPDIR through /var -> /private/var. Keep fixtures under
    // the real temp root so production no-symlink checks remain meaningful.
    #[cfg(target_os = "macos")]
    return tempfile::Builder::new().tempdir_in(std::env::temp_dir().canonicalize()?);
    #[cfg(not(target_os = "macos"))]
    tempfile::tempdir()
}

#[test]
fn service_scope_is_only_a_new_setup_choice_not_a_control_retarget() {
    let selected = input(&["configure", "--create", "--runner", "--scope", "user"]).unwrap();
    assert_eq!(selected.scope, Some(service::ServiceScope::User));
    assert_eq!(
        input(&["configure", "--create", "--runner", "--scope", "system"])
            .unwrap()
            .scope,
        Some(service::ServiceScope::System)
    );
    for args in [
        vec!["configure", "--scope", "auto"],
        vec!["resume", "--scope", "user"],
        vec!["start", "server", "--scope", "user"],
        vec!["configure", "--scope", "user", "--scope", "system"],
    ] {
        assert!(input(&args).is_err());
    }
    assert!(!selected.code_stdin && selected.token_file.is_none());
}

fn input(args: &[&str]) -> Result<Input, String> {
    parse(
        &args
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    )
}

#[tokio::test]
async fn update_command_dispatches_to_the_terminal_adapter() {
    let args = ["update", "--help"].map(str::to_owned);
    let output = run(&args).await.unwrap();
    assert!(output.starts_with("webcodex environment update <COMMAND>"));
}

#[test]
fn business_choices_and_resume_are_unambiguous() {
    let create = input(&["configure", "--create", "--no-project"]).unwrap();
    assert!(create.create && create.no_project);
    let viewer = input(&[
        "configure",
        "--join",
        "https://server.example",
        "--no-project",
        "--token-file",
        "credential",
    ])
    .unwrap();
    assert!(viewer.no_project && viewer.token_file.is_some() && !viewer.code_stdin);
    let runner = input(&[
        "configure",
        "--join",
        "https://server.example",
        "--project",
        "project",
        "--code-stdin",
    ])
    .unwrap();
    assert!(runner.project.is_some() && runner.code_stdin && runner.token_file.is_none());
    let resumed = input(&["resume", "--code-stdin", "--new-pairing-code"]).unwrap();
    assert!(resumed.new_code && resumed.code_stdin);
    for args in [
        vec!["configure", "--create", "--join", "https://server.example"],
        vec!["configure", "--project", "a", "--no-project"],
        vec!["configure", "--join", "a", "--join", "b"],
        vec!["configure", "--token-file", "secret", "--code-stdin"],
        vec!["configure", "--development-build"],
    ] {
        assert!(input(&args).is_err());
    }
}

#[test]
fn projectless_runner_is_explicit_and_does_not_change_legacy_viewer_defaults() {
    let local = input(&["configure", "--create", "--runner"]).unwrap();
    assert!(local.runner && local.project.is_none());
    let remote = input(&[
        "configure",
        "--join",
        "https://server.example",
        "--runner",
        "--code-stdin",
    ])
    .unwrap();
    assert!(remote.runner && remote.project.is_none() && remote.code_stdin);
    let named = input(&[
        "configure",
        "--create",
        "--runner",
        "--runner-name",
        "My laptop",
    ])
    .unwrap();
    assert_eq!(named.runner_name.as_deref(), Some("My laptop"));
    let named_project = input(&[
        "configure",
        "--join",
        "https://server.example",
        "--project",
        "project",
        "--runner-name",
        "Build runner",
    ])
    .unwrap();
    assert_eq!(named_project.runner_name.as_deref(), Some("Build runner"));
    assert!(input(&["configure", "--create", "--runner-name", "orphan"]).is_err());
    assert!(input(&["status", "--runner-name", "orphan"]).is_err());
    assert!(
        !input(&["configure", "--create", "--no-project"])
            .unwrap()
            .runner
    );
    for command in ["status", "resume", "doctor", "start"] {
        assert!(input(&[command, "--runner"]).is_err());
    }
}

#[tokio::test]
async fn json_argument_errors_are_structured_and_do_not_echo_inputs() {
    let args = vec!["configure", "--api-key=private-fixture-value", "--json"]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let error = run(&args).await.unwrap_err();
    let value: serde_json::Value = serde_json::from_str(&error).unwrap();
    assert_eq!(value["ok"], false);
    assert!(!error.contains("private-fixture-value"));
}

#[test]
fn upgrade_inputs_support_development_build_flag() {
    let upgrade = input(&[
        "upgrade-preflight",
        "--candidate-dir",
        "candidate",
        "--development-build",
    ])
    .unwrap();
    assert!(upgrade.development_build);
}

#[test]
fn explicit_runtime_directory_never_persists_the_temporary_invoking_cli() {
    let root = std::env::temp_dir().canonicalize().unwrap();
    let binaries = discover_binaries(Some(&root)).unwrap();
    for (path, name) in [
        (&binaries.cli, "webcodex"),
        (&binaries.server, "webcodex-server"),
        (&binaries.runner, "webcodex-runner"),
    ] {
        assert_eq!(
            *path,
            root.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn installer_finalization_cannot_override_authorized_store() {
    let arguments = [
        "installer-finish",
        "--environment-dir",
        "/different-user/environment",
        "--json",
    ]
    .map(str::to_owned);
    let error = run(&arguments).await.unwrap_err();
    assert!(error.contains("fixed by the owner authorization"));
    assert!(!error.contains("/different-user"));
    let child = [
        "__installer-child",
        "4",
        "finish",
        "/different-user/environment",
    ]
    .map(str::to_owned);
    assert_eq!(
        run(&child).await.unwrap_err(),
        "Invalid internal installer request"
    );
}

#[tokio::test]
async fn same_package_verification_rejects_an_invalid_installer_target_before_candidate_access() {
    let temp = test_tempdir().unwrap();
    let candidate = temp.path().join("absent-candidate");
    let runtime = temp.path().join("absent-runtime");
    let args = vec![
        "installer-verify-same".to_owned(),
        "--candidate-dir".into(),
        candidate.display().to_string(),
        "--expected-runtime-dir".into(),
        runtime.display().to_string(),
        "--installer-target".into(),
        "invalid-target".into(),
    ];
    assert_eq!(
        run(&args).await.unwrap_err(),
        "Invalid installer package target"
    );
    assert!(!candidate.exists());
    assert!(!runtime.exists());
}

#[tokio::test]
async fn path_commands_are_read_only_and_manifest_is_explicitly_metadata_only() {
    let temp = test_tempdir().unwrap();
    let directory = temp.path().join("absent-environment");
    for command in ["paths", "backup-manifest"] {
        let args = vec![
            command.to_string(),
            "--environment-dir".into(),
            directory.display().to_string(),
            "--json".into(),
        ];
        let result = run(&args).await.unwrap();
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        if command == "paths" {
            assert_eq!(json["roots"][0]["status"], "missing");
        } else {
            assert_eq!(json["kind"], "manifest_only");
            assert_eq!(json["cannot_restore"], true);
        }
        assert!(!directory.exists());
    }
    let args = vec![
        "paths".into(),
        "--environment-dir".into(),
        directory.display().to_string(),
        "--token-file".into(),
        "private-unreadable-input".into(),
    ];
    assert!(run(&args).await.is_err());
    assert!(!directory.exists());
}

#[test]
fn runtime_runner_join_uses_existing_setup_without_any_server_steps() {
    let options = input(&[
        "configure",
        "--join",
        "https://main.example/",
        "--runner",
        "--no-project",
        "--code-stdin",
    ])
    .unwrap();
    let request = configure_request(
        &options,
        service::ServiceScope::User,
        None,
        LocalAccount {
            name: "owner".into(),
            identity: "1000".into(),
            home: "/home/owner".into(),
        },
        RuntimeBinaries {
            cli: "/usr/lib/webcodex/webcodex-runtime/webcodex".into(),
            server: "/usr/lib/webcodex/webcodex-runtime/webcodex-server".into(),
            runner: "/usr/lib/webcodex/webcodex-runtime/webcodex-runner".into(),
        },
    )
    .unwrap();
    assert_eq!(request.mode, EnvironmentMode::Join);
    assert_eq!(request.server_url, "https://main.example");
    assert!(request.local_runner());
    assert!(!request.local_server());
    assert!(request.project.is_none());
    assert!(request.steps().contains(&SetupStep::RunnerEnrollment));
    assert!(request.steps().contains(&SetupStep::RunnerServiceStart));
    for excluded in [
        SetupStep::ServerConfiguration,
        SetupStep::ServerServiceInstall,
        SetupStep::ServerServiceStart,
        SetupStep::ProjectRegistration,
    ] {
        assert!(!request.steps().contains(&excluded));
    }
    let encoded = serde_json::to_string(&request).unwrap();
    assert!(!encoded.contains("pairing_code"));
    assert!(!encoded.contains("api_key"));
}

#[test]
fn runner_join_does_not_accept_literal_pairing_or_tunnel_credentials() {
    for args in [
        vec![
            "configure",
            "--join",
            "https://main.example",
            "--runner",
            "--pairing-code",
            "private-canary",
        ],
        vec![
            "configure",
            "--join",
            "https://main.example",
            "--runner",
            "--api-key",
            "private-canary",
        ],
        vec![
            "configure",
            "--join",
            "https://main.example",
            "--runner",
            "--tunnel-id",
            "private-canary",
        ],
    ] {
        assert!(input(&args).is_err());
    }
}

#[tokio::test]
async fn invalid_package_target_is_rejected_before_authorization_and_does_not_echo_it() {
    let directory = test_tempdir().unwrap();
    let root = directory.path().join("absent");
    let args = vec![
        "installer-authorize".into(),
        "--candidate-dir".into(),
        root.to_string_lossy().into_owned(),
        "--upgrade-receipt".into(),
        root.join("receipt.json").to_string_lossy().into_owned(),
        "--installer-target".into(),
        "secret-canary".into(),
        "--json".into(),
    ];
    let output = run(&args).await.unwrap_err();
    assert!(!output.contains("secret-canary"));
    assert!(!root.exists());
}

// Run the public adapter in an isolated child so cache/config overrides never
// mutate process-global state or inherit the invoking terminal.
fn public_environment_fixture(test_name: &str) -> Option<PathBuf> {
    const FIXTURE_ROOT: &str = "WEBCODEX_PUBLIC_ENVIRONMENT_TEST_ROOT";
    if let Some(root) = std::env::var_os(FIXTURE_ROOT) {
        return Some(root.into());
    }
    let directory = test_tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", test_name, "--nocapture"])
        .stdin(std::process::Stdio::null())
        .env(FIXTURE_ROOT, directory.path())
        .env(
            "WEBCODEX_DESKTOP_DATA_DIR",
            directory.path().join("absent-update-cache"),
        );
    for (name, leaf) in [
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_CACHE_HOME", "cache"),
    ] {
        child.env(name, directory.path().join(leaf));
    }
    let output = child.output().unwrap();
    assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
    assert!(
        output.status.success(),
        "isolated public entry fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    None
}

#[tokio::test]
async fn public_environment_entry_help_has_newlines_and_delegates_update_help() {
    let Some(root) = public_environment_fixture(
        "environment::tests::public_environment_entry_help_has_newlines_and_delegates_update_help",
    ) else {
        return;
    };
    let help = run(&["--help".into()]).await.unwrap();
    assert!(help.starts_with("webcodex environment <COMMAND>\n\n"));
    assert!(!help.contains("\\n"));
    let update_help = run(&["update".into(), "--help".into()]).await.unwrap();
    assert!(update_help.starts_with("webcodex environment update <COMMAND>\n\n"));
    assert!(update_help.contains("apply --version VERSION --yes"));
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
}

#[tokio::test]
async fn public_environment_entry_update_status_is_bounded_and_read_only_when_absent() {
    let Some(root) = public_environment_fixture(
        "environment::tests::public_environment_entry_update_status_is_bounded_and_read_only_when_absent",
    ) else {
        return;
    };
    let environment = root.join("absent-environment");
    let output = run(&[
        "update".into(),
        "status".into(),
        "--json".into(),
        "--environment-dir".into(),
        environment.to_string_lossy().into_owned(),
    ])
    .await
    .unwrap();
    let value: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["ok"], true);
    assert!(value["environment_id"].is_null());
    assert_eq!(value["headless_apply_supported"], false);
    assert!(output.len() <= unified_update::MAX_UPDATE_VIEW_BYTES);
    assert!(!output.contains(root.to_str().unwrap()));
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
}

#[tokio::test]
async fn public_environment_entry_update_effects_reject_non_tty_before_store_access() {
    let Some(root) = public_environment_fixture(
        "environment::tests::public_environment_entry_update_effects_reject_non_tty_before_store_access",
    ) else {
        return;
    };
    for (command, option, target) in [
        ("apply", "--version", "1.2.3"),
        (
            "resume",
            "--operation-id",
            "11111111-1111-4111-8111-111111111111",
        ),
        (
            "rollback",
            "--operation-id",
            "11111111-1111-4111-8111-111111111111",
        ),
    ] {
        let output = run(&[
            "update".into(),
            command.into(),
            option.into(),
            target.into(),
            "--yes".into(),
            "--json".into(),
            "--environment-dir".into(),
            root.join("absent-environment")
                .to_string_lossy()
                .into_owned(),
        ])
        .await
        .unwrap_err();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["ok"], false);
        assert_eq!(
            value["error_kind"],
            if cfg!(target_os = "linux") {
                "interactive_terminal_required"
            } else {
                "headless_platform_not_supported"
            }
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }
}

#[test]
fn runner_name_uses_shared_limits_and_requires_an_explicit_runner_setup() {
    let name = "机".repeat(200);
    assert_eq!(
        input(&["configure", "--create", "--runner", "--runner-name", &name])
            .unwrap()
            .runner_name,
        Some(name.clone())
    );
    assert!(input(&[
        "configure",
        "--join",
        "https://main.example",
        "--project",
        "project",
        "--runner-name",
        "Work machine"
    ])
    .is_ok());
    for args in [
        vec![
            "configure",
            "--create",
            "--no-project",
            "--runner-name",
            "Work machine",
        ],
        vec!["resume", "--runner-name", "Work machine"],
        vec!["status", "--runner-name", "Work machine"],
        vec!["configure", "--runner", "--runner-name"],
        vec![
            "configure",
            "--runner",
            "--runner-name",
            "a",
            "--runner-name",
            "b",
        ],
        vec![
            "configure",
            "--runner",
            "--runner-name",
            "private-name\0value",
        ],
    ] {
        let error = input(&args).err().expect("must reject invalid name input");
        assert!(!error.contains("private-name"));
    }
    assert!(input(&[
        "configure",
        "--runner",
        "--runner-name",
        &format!("{name}机")
    ])
    .is_err());
}

#[test]
fn named_projectless_join_forwards_label_without_creating_a_server_or_changing_identity() {
    let options = input(&[
        "configure",
        "--join",
        "https://main.example/",
        "--runner",
        "--no-project",
        "--runner-name",
        "SSH worker",
        "--code-stdin",
    ])
    .unwrap();
    let request = configure_request(
        &options,
        service::ServiceScope::User,
        None,
        LocalAccount {
            name: "owner".into(),
            identity: "1000".into(),
            home: "/home/owner".into(),
        },
        RuntimeBinaries {
            cli: "/runtime/webcodex".into(),
            server: "/runtime/webcodex-server".into(),
            runner: "/runtime/webcodex-runner".into(),
        },
    )
    .unwrap();
    assert_eq!(request.runner_display_name.as_deref(), Some("SSH worker"));
    assert!(request.local_runner());
    assert!(!request.local_server());
    assert!(request.project.is_none());
    assert!(!request.steps().contains(&SetupStep::ServerConfiguration));
    assert!(!request.steps().contains(&SetupStep::ProjectRegistration));
    let unnamed = configure_request(
        &Input {
            runner_name: None,
            ..options
        },
        request.service_scope,
        None,
        request.account,
        request.binaries,
    )
    .unwrap();
    assert!(unnamed.runner_display_name.is_none());
    assert_eq!(unnamed.mode, EnvironmentMode::Join);
}

fn parsed_command(args: &[&str]) -> Result<commands::Command, String> {
    commands::parse(
        &args
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn parsed_service_commands_target_server_and_runner() {
    use commands::{Command, ControlCommand, ServiceTarget};

    for (name, expected) in [
        ("start", ServiceOperation::Start),
        ("stop", ServiceOperation::Stop),
        ("restart", ServiceOperation::Restart),
        ("repair-credential", ServiceOperation::UpdateCredential),
        ("uninstall-service", ServiceOperation::Uninstall),
    ] {
        let Command::Control(ControlCommand::Service(command)) =
            parsed_command(&[name, "runner"]).unwrap()
        else {
            panic!("expected service command");
        };
        assert_eq!(command.operation, expected);
        assert!(matches!(command.target, ServiceTarget::Runner));
        assert!(command.environment.directory.is_none());
        assert!(!command.environment.json);
        assert!(parsed_command(&[name, "tunnel"]).is_err());
    }
}

#[tokio::test]
async fn invalid_control_arguments_are_rejected_before_environment_creation() {
    let temp = test_tempdir().unwrap();
    let directory = temp.path().join("must-stay-absent");
    let private_fixture = "unreadable-private-fixture";
    let cases = [
        (
            vec!["start", "server", "--token-file", private_fixture],
            "Service control accepts only a component, --environment-dir and --json",
        ),
        (vec!["stop"], "Specify server or runner"),
    ];
    for (case, expected) in cases {
        let mut args: Vec<String> = case.into_iter().map(str::to_owned).collect();
        args.extend([
            "--environment-dir".into(),
            directory.display().to_string(),
            "--json".into(),
        ]);
        let error = run(&args).await.unwrap_err();
        let structured: serde_json::Value = serde_json::from_str(&error).unwrap();
        assert_eq!(structured["ok"], false);
        assert_eq!(structured["error"], expected);
        assert!(!error.contains(private_fixture));
        assert!(!directory.exists());
    }
}

#[tokio::test]
async fn typed_inventory_commands_preserve_text_and_manifest_output_without_a_store() {
    let temp = test_tempdir().unwrap();
    let directory = temp.path().join("absent-environment");
    let paths = run(&[
        "paths".into(),
        "--environment-dir".into(),
        directory.display().to_string(),
    ])
    .await
    .unwrap();
    assert!(paths.starts_with(
        "WebCodex locations (configured metadata; running-effective locations are unconfirmed)"
    ));
    let manifest = run(&[
        "backup-manifest".into(),
        "--environment-dir".into(),
        directory.display().to_string(),
    ])
    .await
    .unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(manifest["kind"], "manifest_only");
    assert_eq!(manifest["cannot_restore"], true);
    assert!(!directory.exists());
    assert!(parsed_command(&["paths", "unexpected-operand"]).is_err());
    assert!(parsed_command(&["backup-manifest", "--no-project"]).is_err());
}
