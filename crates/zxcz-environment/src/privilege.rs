//! A narrow, explicit OS elevation boundary. Requests contain service metadata,
//! never credentials. Desktop and CLI use the same privileged operation path.
use crate::native::service_error;
use crate::service::{
    Component, ServiceAccount, ServiceCredential, ServiceManager, ServiceSpec, ServiceStatus,
};
use crate::storage::atomic_private_write;
use crate::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRequest {
    spec: ServiceSpec,
    operation: ServiceOperation,
    requester: LocalAccount,
    project: Option<std::path::PathBuf>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRequest {
    kind: String,
    operation_id: String,
    requester: LocalAccount,
}

pub(crate) async fn restore_upgrade_programs(
    store: &EnvironmentStore,
    record: &EnvironmentRecord,
    operation_id: &str,
) -> SetupResultValue<()> {
    #[cfg(unix)]
    if crate::installer_unix::child_channel_active() {
        return crate::installer_unix::child_restore(operation_id);
    }
    if elevated()? {
        return crate::upgrade::restore_programs_from_journal(
            store.root(),
            operation_id,
            &record.request.account.identity,
        );
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let request_path = store.root().join(format!(".service-request-{nonce}.json"));
    let response_path = store.root().join(format!(".service-result-{nonce}.json"));
    let request = RestoreRequest {
        kind: "restore_upgrade_programs".into(),
        operation_id: operation_id.into(),
        requester: record.request.account.clone(),
    };
    atomic_private_write(
        &request_path,
        &serde_json::to_vec(&request).map_err(|_| SetupDiagnostic::io())?,
    )?;
    atomic_private_write(&response_path, b"null")?;
    let launch = elevate(&record.request.binaries.cli, &request_path, &response_path).await;
    let bytes = crate::storage::read_private(&response_path)?;
    let result: Option<Result<(), SetupDiagnostic>> =
        serde_json::from_slice(&bytes).map_err(|_| SetupDiagnostic::io())?;
    match result {
        Some(result) => {
            let _ = std::fs::remove_file(&request_path);
            let _ = std::fs::remove_file(&response_path);
            result
        }
        None => Err(launch.err().unwrap_or_else(|| {
            SetupDiagnostic::new(
                "upgrade_restore_outcome_unknown",
                "The privileged restore did not report a result",
                "Inspect the retained backup and installed program hashes before retrying rollback",
            )
        })),
    }
}

pub(crate) async fn service_operation(
    store: &EnvironmentStore,
    record: &EnvironmentRecord,
    component: Component,
    operation: ServiceOperation,
    credential: Option<&ServiceCredential>,
) -> SetupResultValue<ServiceStatus> {
    let spec = service_spec(store, record, component)?;
    service_operation_spec(store, record, spec, operation, credential).await
}

pub(crate) async fn service_operation_spec(
    store: &EnvironmentStore,
    record: &EnvironmentRecord,
    spec: ServiceSpec,
    operation: ServiceOperation,
    credential: Option<&ServiceCredential>,
) -> SetupResultValue<ServiceStatus> {
    if spec.scope == service::ServiceScope::User {
        // No sudo/UAC, password exchange, or installer-broker retargeting for
        // an owner user-manager operation. Native backend checks the real owner.
        if credential.is_some() {
            return Err(SetupDiagnostic::new(
                "user_service_credential",
                "User services do not accept an account password",
                "Run as the saved environment owner",
            ));
        }
        return apply(&spec, operation, None, record.request.project.as_deref());
    }
    #[cfg(unix)]
    if crate::installer_unix::child_channel_active() {
        if credential.is_some() {
            return Err(SetupDiagnostic::new(
                "installer_broker_denied",
                "An installer child cannot send credentials",
                "Retain the prepared upgrade and inspect its original services",
            ));
        }
        return crate::installer_unix::child_service(spec, operation);
    }
    if elevated()? {
        return apply(
            &spec,
            operation,
            credential,
            record.request.project.as_deref(),
        );
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let request_path = store.root().join(format!(".service-request-{nonce}.json"));
    let response_path = store.root().join(format!(".service-result-{nonce}.json"));
    let request = ServiceRequest {
        spec,
        operation,
        requester: record.request.account.clone(),
        project: record.request.project.clone(),
    };
    atomic_private_write(
        &request_path,
        &serde_json::to_vec(&request).map_err(|_| SetupDiagnostic::io())?,
    )?;
    // The elevated child writes through this existing private file without
    // changing its owner, following a link, or selecting another destination.
    atomic_private_write(&response_path, b"null")?;
    let launch = elevate(&record.request.binaries.cli, &request_path, &response_path).await;
    let bytes = crate::storage::read_private(&response_path)?;
    let result: Option<Result<ServiceStatus, SetupDiagnostic>> =
        serde_json::from_slice(&bytes).map_err(|_| SetupDiagnostic::io())?;
    match result {
        Some(result) => {
            let _ = std::fs::remove_file(&request_path);
            let _ = std::fs::remove_file(&response_path);
            result
        }
        None => Err(launch.err().unwrap_or_else(|| {
            SetupDiagnostic::new(
                "service_outcome_unknown",
                "The privileged operation did not report a result",
                "Inspect the service before resuming setup; do not start a second instance",
            )
        })),
    }
}

fn apply(
    spec: &ServiceSpec,
    operation: ServiceOperation,
    credential: Option<&ServiceCredential>,
    project: Option<&Path>,
) -> SetupResultValue<ServiceStatus> {
    let _ = project;

    match operation {
        ServiceOperation::PrepareRunner => Err(SetupDiagnostic::new(
            "unsupported_operation",
            "Account provisioning is a Windows SCM operation",
            "Install the platform service through setup",
        )),
        ServiceOperation::Install => {
            let status = ServiceManager::install(spec, credential).map_err(service_error)?;
            #[cfg(target_os = "macos")]
            if spec.component == Component::Runner && spec.scope.is_system() {
                let dir = spec
                    .args
                    .last()
                    .map(Path::new)
                    .ok_or_else(SetupDiagnostic::io)?;
                crate::session_service::install_session_helper(spec, dir).map_err(service_error)?;
            }
            Ok(status)
        }
        ServiceOperation::Start => ServiceManager::start(spec).map_err(service_error),
        ServiceOperation::Stop => ServiceManager::stop(spec).map_err(service_error),
        ServiceOperation::Restart => ServiceManager::restart(spec).map_err(service_error),
        ServiceOperation::Uninstall => {
            let status = ServiceManager::inspect_for_control(spec).map_err(service_error)?;
            #[cfg(target_os = "linux")]
            if status.ownership == service::Ownership::Absent {
                return Err(SetupDiagnostic::new(
                    "service_stop_required",
                    "Confirm the owned service is stopped before uninstalling",
                    "Stop this component explicitly, then retry",
                ));
            }
            #[cfg(not(target_os = "linux"))]
            if status.running != Some(false) || status.ownership != service::Ownership::Owned {
                return Err(SetupDiagnostic::new(
                    "service_stop_required",
                    "Confirm the owned service is stopped before uninstalling",
                    "Stop this component explicitly, then retry",
                ));
            }
            #[cfg(target_os = "macos")]
            if spec.component == Component::Runner && spec.scope.is_system() {
                let dir = spec
                    .args
                    .last()
                    .map(Path::new)
                    .ok_or_else(SetupDiagnostic::io)?;
                crate::session_service::remove_session_helper(spec, dir).map_err(service_error)?;
            }
            ServiceManager::uninstall(spec).map_err(service_error)
        }
        ServiceOperation::UpdateCredential => {
            let credential = credential.ok_or_else(|| {
                SetupDiagnostic::new(
                    "service_credential_required",
                    "A service account credential is required",
                    "Update the service credential through the native credential prompt",
                )
            })?;
            ServiceManager::update_credential(spec, credential).map_err(service_error)
        }
    }
}

/// Internal CLI entrypoint. This never opens a network connection or starts an
/// arbitrary command from a frontend; it accepts only a validated service spec.
pub fn run_privileged_service_request(
    request_path: &Path,
    response_path: &Path,
) -> SetupResultValue<()> {
    if !elevated()? {
        return Err(elevation_required());
    }
    if request_path.parent() != response_path.parent() {
        return Err(SetupDiagnostic::io());
    }
    let mut request_file = open_exchange(request_path, false)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut request_file)
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| SetupDiagnostic::io())?;
    if bytes.len() > 65536 {
        return Err(SetupDiagnostic::io());
    }
    let payload: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| SetupDiagnostic::io())?;
    let kind = payload.get("kind").and_then(serde_json::Value::as_str);
    let restore: Option<RestoreRequest> = if kind == Some("restore_upgrade_programs") {
        Some(serde_json::from_slice(&bytes).map_err(|_| SetupDiagnostic::io())?)
    } else {
        None
    };
    let service: Option<ServiceRequest> = if restore.is_none() && kind.is_none() {
        Some(serde_json::from_slice(&bytes).map_err(|_| SetupDiagnostic::io())?)
    } else {
        None
    };
    let requester = if let Some(request) = &restore {
        &request.requester
    } else {
        &service.as_ref().ok_or_else(SetupDiagnostic::io)?.requester
    };
    verify_request_owner(&request_file, requester)?;
    if let Some(request) = &service {
        verify_requester(&request_file, request)?;
    }
    let mut response = open_exchange(response_path, true)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if response
            .metadata()
            .map_err(|_| SetupDiagnostic::io())?
            .uid()
            != request_file
                .metadata()
                .map_err(|_| SetupDiagnostic::io())?
                .uid()
        {
            return Err(SetupDiagnostic::io());
        }
    }
    let bytes = if let Some(request) = restore {
        let result = if request.kind == "restore_upgrade_programs" {
            crate::upgrade::restore_programs_from_journal(
                request_path.parent().ok_or_else(SetupDiagnostic::io)?,
                &request.operation_id,
                &request.requester.identity,
            )
        } else {
            Err(SetupDiagnostic::io())
        };
        serde_json::to_vec(&result).map_err(|_| SetupDiagnostic::io())?
    } else {
        let request = service.ok_or_else(SetupDiagnostic::io)?;
        let result = apply(
            &request.spec,
            request.operation,
            None,
            request.project.as_deref(),
        );
        serde_json::to_vec(&result).map_err(|_| SetupDiagnostic::io())?
    };
    response
        .set_len(0)
        .and_then(|_| response.write_all(&bytes))
        .and_then(|_| response.sync_all())
        .map_err(|_| SetupDiagnostic::io())?;
    Ok(())
}

fn open_exchange(path: &Path, write: bool) -> SetupResultValue<std::fs::File> {
    if !path.is_absolute() {
        return Err(SetupDiagnostic::io());
    }
    for ancestor in path.ancestors() {
        let metadata = std::fs::symlink_metadata(ancestor).map_err(|_| SetupDiagnostic::io())?;
        if metadata.is_symlink() {
            return Err(SetupDiagnostic::io());
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| SetupDiagnostic::io())?;
    let metadata = file.metadata().map_err(|_| SetupDiagnostic::io())?;
    if !metadata.is_file() {
        return Err(SetupDiagnostic::io());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(SetupDiagnostic::io());
        }
    }
    Ok(file)
}

fn verify_requester(file: &std::fs::File, request: &ServiceRequest) -> SetupResultValue<()> {
    verify_request_owner(file, &request.requester)?;
    if let ServiceAccount::SystemUser {
        expected_identity, ..
    } = &request.spec.account
    {
        if expected_identity != &request.requester.identity {
            return Err(SetupDiagnostic::new(
                "service_owner_conflict",
                "A service request cannot change the project user's identity",
                "Configure services as the actual project user",
            ));
        }
    }
    let name = request
        .spec
        .program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let is_canonical = matches!(
        name,
        "zxcz" | "zxcz.exe" | "zxcz-server" | "zxcz-server.exe" | "zxcz-runner" | "zxcz-runner.exe"
    );
    let is_allowed_legacy = zxcz_core::legacy_compat::LEGACY_RUNTIME_BINARIES.contains(&name)
        && (request.operation != ServiceOperation::Install
            || matches!(
                request.spec.program.parent(),
                Some(p)
                    if p == Path::new(zxcz_core::legacy_compat::LEGACY_LINUX_RUNTIME_DIR)
                        || p == Path::new(zxcz_core::legacy_compat::LEGACY_MACOS_RUNTIME_DIR)
            ));
    if !is_canonical && !is_allowed_legacy {
        return Err(SetupDiagnostic::new(
            "service_program",
            "The service must use an installed zxcz runtime",
            "Select a verified zxcz installation",
        ));
    }
    Ok(())
}

fn verify_request_owner(file: &std::fs::File, requester: &LocalAccount) -> SetupResultValue<()> {
    #[cfg(not(unix))]
    let _ = (file, requester);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = file
            .metadata()
            .map_err(|_| SetupDiagnostic::io())?
            .uid()
            .to_string();
        if uid != requester.identity {
            return Err(SetupDiagnostic::io());
        }
    }
    Ok(())
}

fn elevation_required() -> SetupDiagnostic {
    SetupDiagnostic::new(
        "elevation_required",
        "Installing or controlling system services requires OS authorization",
        "Run setup interactively and approve the operating system's administrator prompt",
    )
}

fn elevated() -> SetupResultValue<bool> {
    #[cfg(all(test, target_os = "linux"))]
    if crate::service::has_test_system_unit_dir_override() {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        Ok(unsafe { libc::geteuid() } == 0)
    }
    #[cfg(not(unix))]
    {
        Err(elevation_required())
    }
}

async fn elevate(cli: &Path, request: &Path, response: &Path) -> SetupResultValue<()> {
    #[cfg(target_os = "linux")]
    {
        use std::io::IsTerminal;
        let interactive = std::io::stdin().is_terminal();
        let program = if interactive {
            "/usr/bin/sudo"
        } else {
            "/usr/bin/pkexec"
        };
        if !Path::new(program).is_file() {
            return Err(elevation_required());
        }
        let mut command = tokio::process::Command::new(program);
        command
            .arg(cli)
            .args(["environment", "__service-operation"])
            .arg(request)
            .arg(response);
        command.stdin(if interactive {
            std::process::Stdio::inherit()
        } else {
            std::process::Stdio::null()
        });
        command
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit());
        let status = command.status().await.map_err(|_| elevation_required())?;
        if status.success() {
            Ok(())
        } else {
            Err(elevation_required())
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script = "on run argv\nset cmd to quoted form of item 1 of argv & \" environment __service-operation \" & quoted form of item 2 of argv & \" \" & quoted form of item 3 of argv\ndo shell script cmd with administrator privileges\nend run";
        let status = tokio::process::Command::new("/usr/bin/osascript")
            .args(["-e", script, "--"])
            .arg(cli)
            .arg(request)
            .arg(response)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .await
            .map_err(|_| elevation_required())?;
        if status.success() {
            Ok(())
        } else {
            Err(elevation_required())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (cli, request, response);
        Err(elevation_required())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::ServiceScope;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn test_requester() -> LocalAccount {
        #[cfg(unix)]
        let identity = unsafe { libc::geteuid() }.to_string();
        #[cfg(not(unix))]
        let identity = "1000".to_string();
        LocalAccount {
            name: "dev".into(),
            identity,
            home: PathBuf::from("/home/dev"),
        }
    }

    fn test_spec(program: &str, requester: &LocalAccount) -> ServiceSpec {
        ServiceSpec {
            scope: ServiceScope::System,
            id: "zxcz-runner".into(),
            component: Component::Runner,
            program: PathBuf::from(program),
            args: vec!["--config".into(), "/etc/zxcz-runner/runner.toml".into()],
            working_directory: PathBuf::from("/var/lib/zxcz"),
            account: ServiceAccount::SystemUser {
                name: requester.name.clone(),
                group: None,
                home: Some(requester.home.clone()),
                expected_identity: requester.identity.clone(),
            },
            config_identity: "runner:alpha".into(),
            env_file: None,
            environment: BTreeMap::new(),
            linux_socket: None,
            exact_brand: false,
        }
    }

    #[test]
    fn verify_requester_accepts_zxcz_binaries_and_rejects_legacy_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("request.json");
        std::fs::write(&path, b"{}").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let requester = test_requester();

        for allowed in [
            "zxcz",
            "zxcz.exe",
            "zxcz-server",
            "zxcz-server.exe",
            "zxcz-runner",
            "zxcz-runner.exe",
        ] {
            let req = ServiceRequest {
                spec: test_spec(&format!("/opt/zxcz/{allowed}"), &requester),
                operation: ServiceOperation::Install,
                requester: requester.clone(),
                project: None,
            };
            verify_requester(&file, &req).unwrap_or_else(|e| {
                panic!("expected {allowed} to be allowed, got: {e:?}");
            });
        }

        for rejected in [
            zxcz_core::legacy_compat::LEGACY_SERVICE_NAME,
            "legacy-server",
            "legacy-runner",
            "sh",
        ] {
            let req = ServiceRequest {
                spec: test_spec(&format!("/opt/zxcz/{rejected}"), &requester),
                operation: ServiceOperation::Install,
                requester: requester.clone(),
                project: None,
            };
            let err = verify_requester(&file, &req).unwrap_err();
            assert_eq!(err.code, "service_program", "expected {rejected} rejected");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn apply_uninstall_removes_stopped_orphaned_legacy_socket_and_rejects_transitional_states() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let unit_dir = dir.path().join("systemd-user");
        std::fs::create_dir_all(&unit_dir).unwrap();
        let fake_bin = dir.path().join("bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        let state_file = dir.path().join("active-state");
        let legacy_socket_name = zxcz_core::legacy_compat::LEGACY_SERVER_SOCKETS[1];
        let legacy_service_id = zxcz_core::legacy_compat::LEGACY_SERVICE_NAME;
        let system_socket_path = unit_dir.join(legacy_socket_name);
        let systemctl = fake_bin.join("systemctl");
        std::fs::write(
            &systemctl,
            format!(
                "#!/bin/sh\n\
                 case \"$*\" in\n\
                   *show*{legacy_socket_name}*)\n\
                     state=$(cat '{}')\n\
                     echo \"LoadState=loaded\"\n\
                     echo \"ActiveState=$state\"\n\
                     echo \"UnitFileState=disabled\"\n\
                     echo \"FragmentPath={}\"\n\
                     exit 0\n\
                     ;;\n\
                   *show*)\n\
                     echo \"LoadState=not-found\"\n\
                     echo \"ActiveState=inactive\"\n\
                     echo \"UnitFileState=\"\n\
                     echo \"FragmentPath=\"\n\
                     exit 0\n\
                     ;;\n\
                   *) exit 0 ;;\n\
                 esac\n",
                state_file.display(),
                system_socket_path.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();

        let requester = crate::current_account().expect("current account");
        let mut spec = test_spec("/usr/lib/zxcz/zxcz-runtime/zxcz-server", &requester);
        spec.id = "zxcz".into();
        spec.component = Component::Server;
        spec.scope = ServiceScope::System;
        spec.linux_socket = Some(crate::service::LinuxSocketSpec {
            listen: "127.0.0.1:18080".into(),
        });

        let identity_hex: String = spec
            .config_identity
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let socket_body = format!(
            "# {} managed v1 component=server identity={identity_hex}\n\
             [Unit]\n\
             Description={} HTTP Socket\n\n\
             [Socket]\n\
             ListenStream=127.0.0.1:18080\n\
             Service={legacy_service_id}.service\n\
             FileDescriptorName={}\n\n\
             [Install]\n\
             WantedBy=sockets.target\n",
            zxcz_core::legacy_compat::LEGACY_MANAGED_BRAND_PREFIX,
            zxcz_core::legacy_compat::LEGACY_MANAGED_BRAND_PREFIX,
            zxcz_core::legacy_compat::LEGACY_HTTP_FD_NAME,
        );

        let _guard = crate::service::set_test_systemd_overrides(
            Some(systemctl.clone()),
            Some(unit_dir.clone()),
        );
        std::fs::write(&system_socket_path, &socket_body).unwrap();

        for busy_state in ["active", "activating", "deactivating", "reloading"] {
            std::fs::write(&state_file, busy_state).unwrap();
            let err = ServiceManager::uninstall(&spec)
                .map_err(service_error)
                .expect_err(&format!("expected {busy_state} to fail with busy"));
            assert_eq!(err.code, "service_busy", "state={busy_state}");
            assert!(
                system_socket_path.exists(),
                "orphan socket must remain when state={busy_state}"
            );
        }

        for stopped_state in ["inactive", "failed"] {
            std::fs::write(&system_socket_path, &socket_body).unwrap();
            std::fs::write(&state_file, stopped_state).unwrap();
            ServiceManager::uninstall(&spec)
                .map_err(service_error)
                .unwrap_or_else(|e| panic!("expected {stopped_state} uninstall to succeed: {e:?}"));
            assert!(
                !system_socket_path.exists(),
                "orphan socket must be removed when state={stopped_state}"
            );
        }
    }
}
