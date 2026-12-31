//! Login-session Computer helper autostart, separate from the launchd
//! Runner service. The helper receives only a protected rendezvous directory.
#[cfg(target_os = "macos")]
use crate::process::CommandOutputExt;
use crate::service::{
    Component, Ownership, ServiceAccount, ServiceError, ServiceErrorCode, ServiceSpec,
    ServiceStatus,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct HelperPlan {
    id: String,
    marker: String,
    label_prefix: &'static str,
    program: PathBuf,
    session_dir: PathBuf,
    account_identity: String,
    #[cfg(target_os = "macos")]
    home: Option<PathBuf>,
}

fn plan(spec: &ServiceSpec, session_dir: &Path) -> Result<HelperPlan, ServiceError> {
    if spec.component != Component::Runner
        || !spec.program.is_absolute()
        || !session_dir.is_absolute()
    {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer helper requires an absolute Runner program and session directory",
        ));
    }
    let ServiceAccount::SystemUser {
        name,
        expected_identity,
        #[cfg(target_os = "macos")]
        home,
        ..
    } = &spec.account
    else {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer helper requires a real user account",
        ));
    };
    if name.is_empty() || expected_identity.is_empty() || spec.config_identity.is_empty() {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer helper account or owner identity is missing",
        ));
    }
    let expected_args = vec!["--config".to_string()];
    if spec.args.len() != expected_args.len() + 3
        || spec.args[..expected_args.len()] != expected_args
        || spec.args[expected_args.len()].is_empty()
        || spec.args[expected_args.len() + 1] != "--computer-session-dir"
        || Path::new(&spec.args[expected_args.len() + 2]) != session_dir
    {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Runner service and Computer helper must share one exact session directory",
        ));
    }
    let metadata = std::fs::symlink_metadata(session_dir).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::MissingPrerequisite,
            "Computer session directory must be created before helper install",
        )
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer session directory is not a real directory",
        ));
    }
    let is_legacy = crate::service::is_legacy_service_spec(spec);
    let effective_id = if is_legacy {
        #[cfg(unix)]
        {
            crate::service::legacy_service_id(&spec.id)
        }
        #[cfg(not(unix))]
        {
            spec.id.clone()
        }
    } else {
        spec.id.clone()
    };
    let digest = Sha256::digest(format!("{effective_id}:{}", spec.config_identity).as_bytes());
    let suffix = format!("{:x}", digest);
    let (id, marker, label_prefix) = if is_legacy {
        (
            format!(
                "{}{}",
                zxcz_core::legacy_compat::LEGACY_COMPUTER_HELPER_ID_PREFIX,
                &suffix[..16]
            ),
            format!(
                "{}{}",
                zxcz_core::legacy_compat::LEGACY_COMPUTER_HELPER_MARKER_PREFIX,
                &suffix[..32]
            ),
            zxcz_core::legacy_compat::LEGACY_MACOS_LABEL_PREFIX,
        )
    } else {
        (
            format!("zxczComputer-{}", &suffix[..16]),
            format!("zxcz-computer-helper:v1:{}", &suffix[..32]),
            "org.zxcz.",
        )
    };
    Ok(HelperPlan {
        id,
        marker,
        label_prefix,
        program: spec.program.clone(),
        session_dir: session_dir.to_path_buf(),
        account_identity: expected_identity.clone(),
        #[cfg(target_os = "macos")]
        home: home.clone(),
    })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn helper_plist_rel_path(plan: &HelperPlan) -> PathBuf {
    PathBuf::from("Library/LaunchAgents").join(format!("{}{}.plist", plan.label_prefix, plan.id))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn render_helper_plist(plan: &HelperPlan) -> Result<String, ServiceError> {
    let program = plan.program.to_str().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer helper program path is not UTF-8",
        )
    })?;
    let dir = plan.session_dir.to_str().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::InvalidSpec,
            "Computer session path is not UTF-8",
        )
    })?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>{}{}</string><key>ProgramArguments</key><array><string>{}</string><string>--computer-session-helper</string><string>--session-state-dir</string><string>{}</string></array><key>LimitLoadToSessionType</key><string>Aqua</string><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardErrorPath</key><string>/dev/null</string><key>StandardOutPath</key><string>/dev/null</string><!-- {} --></dict></plist>\n",
        plan.label_prefix,
        xml_escape(&plan.id),
        xml_escape(program),
        xml_escape(dir),
        xml_escape(&plan.marker)
    ))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn status(plan: &HelperPlan, ownership: Ownership) -> ServiceStatus {
    ServiceStatus {
        id: plan.id.clone(),
        ownership,
        installed: ownership != Ownership::Absent,
        enabled: match ownership {
            Ownership::Absent => Some(false),
            Ownership::Owned => Some(true),
            _ => None,
        },
        running: None,
        detail: None,
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn preflight_session_helper(
    spec: &ServiceSpec,
    session_dir: &Path,
) -> Result<ServiceStatus, ServiceError> {
    let plan = plan(spec, session_dir)?;
    platform::preflight(&plan)
}
pub fn inspect_session_helper(
    spec: &ServiceSpec,
    session_dir: &Path,
) -> Result<ServiceStatus, ServiceError> {
    let plan = plan(spec, session_dir)?;
    platform::inspect(&plan)
}
pub fn install_session_helper(
    spec: &ServiceSpec,
    session_dir: &Path,
) -> Result<ServiceStatus, ServiceError> {
    let plan = plan(spec, session_dir)?;
    platform::install(&plan)
}
pub fn remove_session_helper(
    spec: &ServiceSpec,
    session_dir: &Path,
) -> Result<ServiceStatus, ServiceError> {
    let plan = plan(spec, session_dir)?;
    platform::remove(&plan)
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::process::Command;

    fn uid(plan: &HelperPlan) -> Result<u32, ServiceError> {
        plan.account_identity.parse::<u32>().map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer helper expected UID is invalid",
            )
        })
    }
    fn ensure_owner(path: &Path, expected: u32) -> Result<(), ServiceError> {
        let current = fs::symlink_metadata(path).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::OutcomeUnknown,
                "Computer LaunchAgent path disappeared",
            )
        })?;
        if current.uid() == expected {
            return Ok(());
        }
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer LaunchAgent path contains NUL",
            )
        })?;
        if unsafe { libc::chown(c_path.as_ptr(), expected, u32::MAX) } != 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::PermissionDenied,
                "Cannot assign Computer LaunchAgent to selected user",
            ));
        }
        Ok(())
    }
    fn plist_path(plan: &HelperPlan) -> Result<PathBuf, ServiceError> {
        let home = plan.home.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer helper account home is missing",
            )
        })?;
        if !home.is_absolute() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer helper account home must be absolute",
            ));
        }
        let meta = fs::symlink_metadata(home).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::MissingPrerequisite,
                "Computer helper account home is absent",
            )
        })?;
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid(plan)? {
            return Err(ServiceError::new(
                ServiceErrorCode::PermissionDenied,
                "Computer helper account home owner changed",
            ));
        }
        Ok(home
            .join("Library/LaunchAgents")
            .join(format!("{}{}.plist", plan.label_prefix, plan.id)))
    }
    fn validate_dir(plan: &HelperPlan) -> Result<(), ServiceError> {
        let meta = fs::symlink_metadata(&plan.session_dir).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::MissingPrerequisite,
                "Computer session directory disappeared",
            )
        })?;
        if meta.uid() != uid(plan)? || meta.mode() & 0o077 != 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::PermissionDenied,
                "Computer session directory must be owner-only",
            ));
        }
        Ok(())
    }
    fn render_plist(plan: &HelperPlan) -> Result<String, ServiceError> {
        let program = plan.program.to_str().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer helper program path is not UTF-8",
            )
        })?;
        let dir = plan.session_dir.to_str().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::InvalidSpec,
                "Computer session path is not UTF-8",
            )
        })?;
        Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>{}{}</string><key>ProgramArguments</key><array><string>{}</string><string>--computer-session-helper</string><string>--session-state-dir</string><string>{}</string></array><key>LimitLoadToSessionType</key><string>Aqua</string><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardErrorPath</key><string>/dev/null</string><key>StandardOutPath</key><string>/dev/null</string><!-- {} --></dict></plist>\n", plan.label_prefix, xml(&plan.id), xml(program), xml(dir), xml(&plan.marker)))
    }
    pub(super) fn inspect(plan: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        validate_dir(plan)?;
        let path = plist_path(plan)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(status(plan, Ownership::Absent))
            }
            Err(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::OwnershipUnknown,
                    "Computer LaunchAgent cannot be inspected",
                ))
            }
        };
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.uid() != uid(plan)?
            || meta.mode() & 0o077 != 0
        {
            return Ok(status(plan, Ownership::Foreign));
        }
        let current = fs::read_to_string(&path).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::OwnershipUnknown,
                "Computer LaunchAgent cannot be read",
            )
        })?;
        Ok(status(
            plan,
            if current == render_plist(plan)? {
                Ownership::Owned
            } else {
                Ownership::Foreign
            },
        ))
    }
    pub(super) fn preflight(plan: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        let current = inspect(plan)?;
        if current.ownership == Ownership::Foreign {
            return Err(ServiceError::new(
                ServiceErrorCode::ForeignService,
                "Computer LaunchAgent belongs to another owner",
            ));
        }
        Ok(current)
    }
    pub(super) fn install(plan: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        let current = preflight(plan)?;
        if current.ownership == Ownership::Owned {
            return Ok(start_current_login(plan, current));
        }
        let path = plist_path(plan)?;
        let parent = path.parent().unwrap();
        let library = parent.parent().unwrap();
        let meta = fs::symlink_metadata(library).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::MissingPrerequisite,
                "Account Library directory is absent",
            )
        })?;
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid(plan)? {
            return Err(ServiceError::new(
                ServiceErrorCode::PermissionDenied,
                "Account Library directory owner changed",
            ));
        }
        if !parent.exists() {
            fs::create_dir(parent).map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::OperationFailed,
                    "Cannot create Computer LaunchAgents directory",
                )
            })?;
            ensure_owner(parent, uid(plan)?)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::OperationFailed,
                    "Cannot secure Computer LaunchAgents directory",
                )
            })?;
        }
        let parent_meta = fs::symlink_metadata(parent).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::OwnershipUnknown,
                "Computer LaunchAgents directory disappeared",
            )
        })?;
        if !parent_meta.is_dir()
            || parent_meta.file_type().is_symlink()
            || parent_meta.uid() != uid(plan)?
            || parent_meta.mode() & 0o077 != 0
        {
            return Err(ServiceError::new(
                ServiceErrorCode::PermissionDenied,
                "Computer LaunchAgents directory is not owner-only",
            ));
        }
        let temp = parent.join(format!(
            ".{}.{}.tmp",
            plan.id,
            uuid::Uuid::new_v4().simple()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::OperationFailed,
                    "Cannot stage Computer LaunchAgent",
                )
            })?;
        if file
            .write_all(render_plist(plan)?.as_bytes())
            .and_then(|()| file.sync_all())
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(ServiceError::new(
                ServiceErrorCode::OperationFailed,
                "Cannot write Computer LaunchAgent",
            ));
        }
        drop(file);
        if let Err(error) = ensure_owner(&temp, uid(plan)?) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        let result = fs::hard_link(&temp, &path);
        let _ = fs::remove_file(&temp);
        match result {
            Ok(()) => inspect(plan).map(|installed| start_current_login(plan, installed)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(ServiceError::new(
                    ServiceErrorCode::ForeignService,
                    "Computer LaunchAgent appeared during install",
                ))
            }
            Err(_) => Err(ServiceError::new(
                ServiceErrorCode::OutcomeUnknown,
                "Computer LaunchAgent install failed; inspect before retrying",
            )),
        }
    }
    fn start_current_login(plan: &HelperPlan, mut installed: ServiceStatus) -> ServiceStatus {
        let Ok(path) = plist_path(plan) else {
            return installed;
        };
        let Ok(uid) = uid(plan) else {
            return installed;
        };
        let target = format!("gui/{uid}/{}{}", plan.label_prefix, plan.id);
        let loaded = Command::new("/bin/launchctl")
            .args(["print", &target])
            .bounded_output()
            .is_ok_and(|output| output.status.success());
        if !loaded {
            let started = Command::new("/bin/launchctl")
                .args(["bootstrap", &format!("gui/{uid}"), &path.to_string_lossy()])
                .bounded_output()
                .is_ok_and(|output| output.status.success());
            if !started {
                installed.detail = Some("Current-session LaunchAgent start was not confirmed; the selected user's login agent remains installed".into());
            } else {
                installed.detail = Some("LaunchAgent start requested in the selected user's GUI domain; Runner must verify the exact unlocked session".into());
            }
        } else {
            installed.detail = Some("LaunchAgent is loaded for the selected user; Runner must verify the exact unlocked session".into());
        }
        installed
    }
    pub(super) fn remove(plan: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        let current = preflight(plan)?;
        if current.ownership == Ownership::Absent {
            return Ok(current);
        }
        let uid = uid(plan)?;
        let label = format!("gui/{}/{}{}", uid, plan.label_prefix, plan.id);
        let loaded = Command::new("/bin/launchctl")
            .args(["print", &label])
            .bounded_output()
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::OutcomeUnknown,
                    "Cannot inspect loaded Computer LaunchAgent",
                )
            })?;
        if loaded.status.success() {
            let removed = Command::new("/bin/launchctl")
                .args(["bootout", &label])
                .bounded_output()
                .map_err(|_| {
                    ServiceError::new(
                        ServiceErrorCode::OutcomeUnknown,
                        "Cannot unload Computer LaunchAgent",
                    )
                })?;
            if !removed.status.success() {
                return Err(ServiceError::new(
                    ServiceErrorCode::OutcomeUnknown,
                    "Cannot unload Computer LaunchAgent",
                ));
            }
        }
        fs::remove_file(plist_path(plan)?).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::OutcomeUnknown,
                "Cannot remove Computer LaunchAgent",
            )
        })?;
        inspect(plan)
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::*;
    fn unsupported() -> ServiceError {
        ServiceError::new(
            ServiceErrorCode::Unsupported,
            "Computer session helper autostart requires macOS",
        )
    }
    pub(super) fn preflight(_: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        Err(unsupported())
    }
    pub(super) fn inspect(_: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        Err(unsupported())
    }
    pub(super) fn install(_: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        Err(unsupported())
    }
    pub(super) fn remove(_: &HelperPlan) -> Result<ServiceStatus, ServiceError> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn spec(dir: &Path) -> ServiceSpec {
        let program = dir.join("zxcz-runner");
        let config = dir.join("runner.toml").to_string_lossy().into_owned();
        ServiceSpec {
            scope: crate::service::ServiceScope::System,
            id: "zxczRunner-test".into(),
            component: Component::Runner,
            program,
            args: vec![
                "--config".into(),
                config,
                "--computer-session-dir".into(),
                dir.to_string_lossy().into_owned(),
            ],
            working_directory: dir.to_path_buf(),
            account: ServiceAccount::SystemUser {
                name: "owner".into(),
                group: None,
                expected_identity: "501".into(),
                home: Some(dir.to_path_buf()),
            },
            config_identity: "environment-id".into(),
            env_file: None,
            environment: Default::default(),
            linux_socket: None,
            exact_brand: false,
        }
    }
    #[test]
    fn plan_uses_only_runner_binary_and_shared_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = spec(dir.path());
        let helper = plan(&spec, dir.path()).unwrap();
        assert_eq!(helper.program, spec.program);
        assert_eq!(helper.session_dir, dir.path());
        assert!(!helper.marker.contains("token"));
        spec.args.push("--token".into());
        assert!(plan(&spec, dir.path()).is_err());
    }
    #[test]
    fn different_owner_cannot_share_helper_name() {
        let dir = tempfile::tempdir().unwrap();
        let a = plan(&spec(dir.path()), dir.path()).unwrap();
        let mut other = spec(dir.path());
        other.config_identity = "foreign".into();
        let b = plan(&other, dir.path()).unwrap();
        assert_ne!(a.id, b.id);
        assert_ne!(a.marker, b.marker);
    }

    #[test]
    fn legacy_session_helper_matches_pre_debrand_runner_id_plist() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_runner = dir
            .path()
            .join(zxcz_core::legacy_compat::LEGACY_RUNTIME_BINARIES[2]);
        let pre_debrand_id = format!(
            "{}1000",
            zxcz_core::legacy_compat::LEGACY_RUNNER_UNIT_PREFIX
        );
        let expected_digest = format!(
            "{:x}",
            Sha256::digest(format!("{pre_debrand_id}:environment-id").as_bytes())
        );
        let expected_id = format!(
            "{}{}",
            zxcz_core::legacy_compat::LEGACY_COMPUTER_HELPER_ID_PREFIX,
            &expected_digest[..16]
        );
        let expected_marker = format!(
            "{}{}",
            zxcz_core::legacy_compat::LEGACY_COMPUTER_HELPER_MARKER_PREFIX,
            &expected_digest[..32]
        );
        let expected_rel = PathBuf::from("Library/LaunchAgents").join(format!(
            "{}{}.plist",
            zxcz_core::legacy_compat::LEGACY_MACOS_LABEL_PREFIX,
            expected_id
        ));

        let mut from_legacy_id = spec(dir.path());
        from_legacy_id.id = pre_debrand_id;
        from_legacy_id.program = legacy_runner.clone();

        let mut from_canonical_id = spec(dir.path());
        from_canonical_id.id = "zxcz-runner-1000".into();
        from_canonical_id.program = legacy_runner;

        let plan_legacy = plan(&from_legacy_id, dir.path()).unwrap();
        let plan_canonical = plan(&from_canonical_id, dir.path()).unwrap();

        assert_eq!(plan_legacy.id, expected_id);
        assert_eq!(plan_canonical.id, expected_id);
        assert_eq!(plan_legacy.marker, expected_marker);
        assert_eq!(plan_canonical.marker, expected_marker);
        assert_eq!(helper_plist_rel_path(&plan_legacy), expected_rel);
        assert_eq!(helper_plist_rel_path(&plan_canonical), expected_rel);
        let xml_legacy = render_helper_plist(&plan_legacy).unwrap();
        let xml_canonical = render_helper_plist(&plan_canonical).unwrap();
        assert_eq!(xml_legacy, xml_canonical);
        assert!(xml_legacy.contains(&expected_marker));
        assert!(xml_legacy.contains(zxcz_core::legacy_compat::LEGACY_RUNTIME_BINARIES[2]));
    }
}
