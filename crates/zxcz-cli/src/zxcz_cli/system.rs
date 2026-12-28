use super::env::read_env_file_value;
use std::path::{Path, PathBuf};

pub(crate) fn write_text_file(
    path: &Path,
    content: &str,
    overwrite: bool,
    secret: bool,
) -> Result<(), String> {
    if path.exists() && !overwrite {
        return Err(format!(
            "{} already exists; pass --overwrite to replace it",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {}", parent.display(), e))?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if overwrite {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        if secret {
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
        use std::io::Write;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
        if secret {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to set permissions on {}: {}", path.display(), e))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = secret;
        if overwrite {
            std::fs::write(path, content)
                .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
        } else {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
            use std::io::Write;
            file.write_all(content.as_bytes())
                .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
        }
    }
    Ok(())
}

pub(crate) fn write_server_secret_text_file(
    path: &Path,
    content: &str,
    overwrite: bool,
) -> Result<(), String> {
    write_text_file(path, content, overwrite, true)
}

pub(crate) fn discover_internal_binary(name: &str) -> Option<PathBuf> {
    discover_sibling_binary(name).or_else(|| discover_named_binary_absolute(name))
}

fn discover_sibling_binary(name: &str) -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let directory = current.parent()?;
    let candidate = directory.join(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

pub(crate) fn discover_named_binary_absolute(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
pub(crate) fn system_user_home(user: &str) -> Option<PathBuf> {
    use std::ffi::{CStr, CString, OsString};
    use std::os::unix::ffi::OsStringExt;

    let user = CString::new(user).ok()?;
    let initial_size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let size = if initial_size > 0 {
        usize::try_from(initial_size).ok()?.clamp(1024, 1024 * 1024)
    } else {
        16 * 1024
    };
    let mut buffer = vec![0_u8; size];
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwnam_r(
            user.as_ptr(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return None;
    }
    let record = unsafe { record.assume_init() };
    if record.pw_dir.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(record.pw_dir) }.to_bytes().to_vec();
    let path = PathBuf::from(OsString::from_vec(bytes));
    path.is_absolute().then_some(path)
}

#[cfg(unix)]
pub(crate) fn system_user_is_root(user: &str) -> bool {
    use std::ffi::CString;

    if user == "root" || user.parse::<u32>().is_ok_and(|uid| uid == 0) {
        return true;
    }
    let Ok(user) = CString::new(user) else {
        return false;
    };
    let initial_size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let size = if initial_size > 0 {
        usize::try_from(initial_size)
            .unwrap_or(16 * 1024)
            .clamp(1024, 1024 * 1024)
    } else {
        16 * 1024
    };
    let mut buffer = vec![0_u8; size];
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let status = unsafe {
        libc::getpwnam_r(
            user.as_ptr(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    status == 0 && !result.is_null() && unsafe { record.assume_init().pw_uid == 0 }
}

#[cfg(unix)]
pub(crate) fn system_user_exists(user: &str) -> bool {
    use std::ffi::CString;

    let initial_size = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let size = if initial_size > 0 {
        usize::try_from(initial_size)
            .unwrap_or(16 * 1024)
            .clamp(1024, 1024 * 1024)
    } else {
        16 * 1024
    };
    let mut buffer = vec![0_u8; size];
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    if let Ok(uid) = user.parse::<libc::uid_t>() {
        return unsafe {
            libc::getpwuid_r(
                uid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ) == 0
                && !result.is_null()
        };
    }
    let Ok(user) = CString::new(user) else {
        return false;
    };
    unsafe {
        libc::getpwnam_r(
            user.as_ptr(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        ) == 0
            && !result.is_null()
    }
}

#[cfg(unix)]
pub(crate) fn system_group_exists(group: &str) -> bool {
    use std::ffi::CString;

    let initial_size = unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) };
    let size = if initial_size > 0 {
        usize::try_from(initial_size)
            .unwrap_or(16 * 1024)
            .clamp(1024, 1024 * 1024)
    } else {
        16 * 1024
    };
    let mut buffer = vec![0_u8; size];
    let mut record = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result = std::ptr::null_mut();
    if let Ok(gid) = group.parse::<libc::gid_t>() {
        return unsafe {
            libc::getgrgid_r(
                gid,
                record.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ) == 0
                && !result.is_null()
        };
    }
    let Ok(group) = CString::new(group) else {
        return false;
    };
    unsafe {
        libc::getgrnam_r(
            group.as_ptr(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        ) == 0
            && !result.is_null()
    }
}

#[cfg(not(unix))]
pub(crate) fn system_user_home(_user: &str) -> Option<PathBuf> {
    None
}

#[cfg(not(unix))]
pub(crate) fn system_user_exists(_user: &str) -> bool {
    true
}

#[cfg(not(unix))]
pub(crate) fn system_group_exists(_group: &str) -> bool {
    true
}

#[cfg(not(unix))]
pub(crate) fn system_user_is_root(user: &str) -> bool {
    user == "root" || user.parse::<u32>().is_ok_and(|uid| uid == 0)
}

pub(crate) fn read_optional_token(
    path: &Option<PathBuf>,
    label: &str,
) -> Result<Option<String>, String> {
    let Some(path) = path else {
        return Ok(None);
    };
    let token = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {} {}: {}", label, path.display(), e))?
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(format!("{} {} is empty", label, path.display()));
    }
    Ok(Some(token))
}

pub(crate) fn validate_user_api_token(token: &str) -> Result<(), String> {
    if token.trim().starts_with("wc_agent_") {
        return Err(
            "This is a Runner transport token and cannot be used for project/runtime APIs. Use the generated webcodex-user-token instead."
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn resolve_user_api_token(
    token: &Option<String>,
    token_file: &Option<PathBuf>,
    env_file: &Option<PathBuf>,
) -> Result<Option<String>, String> {
    if let Some(token) = token {
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err("--token cannot be empty".to_string());
        }
        validate_user_api_token(&token)?;
        return Ok(Some(token));
    }
    if let Some(token) = read_optional_token(token_file, "--token-file")? {
        validate_user_api_token(&token)?;
        return Ok(Some(token));
    }
    if let Some(path) = env_file {
        for key in ["ZXCZ_TOKEN", "ZXCZ_PAT"] {
            if let Some(token) = read_env_file_value(path, key)? {
                let token = token.trim().to_string();
                if !token.is_empty() {
                    validate_user_api_token(&token)?;
                    return Ok(Some(token));
                }
            }
        }
    }
    for key in ["ZXCZ_TOKEN", "ZXCZ_PAT"] {
        if let Ok(token) = std::env::var(key) {
            let token = token.trim().to_string();
            if !token.is_empty() {
                validate_user_api_token(&token)?;
                return Ok(Some(token));
            }
        }
    }
    Ok(None)
}

pub(crate) fn read_optional_user_api_token(
    path: &Option<PathBuf>,
    label: &str,
) -> Result<Option<String>, String> {
    let token = read_optional_token(path, label)?;
    if let Some(token) = token.as_deref() {
        validate_user_api_token(token)?;
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_api_token_validation_rejects_runner_transport_tokens_without_echoing_them() {
        let token = "wc_agent_do_not_echo_0123456789";
        let error = validate_user_api_token(token).unwrap_err();
        assert!(error.contains("Runner transport token"));
        assert!(error.contains("webcodex-user-token"));
        assert!(!error.contains(token));
    }

    #[test]
    fn user_api_token_validation_accepts_user_tokens() {
        validate_user_api_token("wc_pat_user_api_token_0123456789").unwrap();
        validate_user_api_token("shared-key-without-managed-prefix").unwrap();
    }

    #[test]
    fn user_api_token_resolution_preserves_explicit_and_file_precedence() {
        use super::super::test_support::{env_test_guard, EnvGuard};

        let _guard = env_test_guard();
        let _env = EnvGuard::new()
            .set("ZXCZ_TOKEN", "process-token")
            .set("ZXCZ_PAT", "process-pat");
        let temp = tempfile::tempdir().unwrap();
        let token_file = temp.path().join("user-token");
        let env_file = temp.path().join("webcodex.env");
        std::fs::write(&token_file, "file-token\n").unwrap();
        std::fs::write(&env_file, "ZXCZ_TOKEN=env-token\nZXCZ_PAT=env-pat\n").unwrap();

        let explicit = Some("explicit-token".to_string());
        let selected = resolve_user_api_token(
            &explicit,
            &Some(token_file.clone()),
            &Some(env_file.clone()),
        )
        .unwrap();
        assert!(selected.as_deref() == Some("explicit-token"));

        let selected = resolve_user_api_token(&None, &Some(token_file), &Some(env_file)).unwrap();
        assert!(selected.as_deref() == Some("file-token"));
    }

    #[test]
    fn user_api_token_resolution_uses_pat_only_as_env_fallback() {
        use super::super::test_support::{env_test_guard, EnvGuard};

        let _guard = env_test_guard();
        let _env = EnvGuard::new()
            .set("ZXCZ_TOKEN", "process-token")
            .set("ZXCZ_PAT", "process-pat");
        let temp = tempfile::tempdir().unwrap();
        let env_file = temp.path().join("webcodex.env");

        std::fs::write(&env_file, "ZXCZ_TOKEN=env-token\nZXCZ_PAT=env-pat\n").unwrap();
        let selected = resolve_user_api_token(&None, &None, &Some(env_file.clone())).unwrap();
        assert!(selected.as_deref() == Some("env-token"));

        std::fs::write(&env_file, "ZXCZ_PAT=env-pat\n").unwrap();
        let selected = resolve_user_api_token(&None, &None, &Some(env_file)).unwrap();
        assert!(selected.as_deref() == Some("env-pat"));

        let selected = resolve_user_api_token(&None, &None, &None).unwrap();
        assert!(selected.as_deref() == Some("process-token"));
        std::env::remove_var("ZXCZ_TOKEN");
        let selected = resolve_user_api_token(&None, &None, &None).unwrap();
        assert!(selected.as_deref() == Some("process-pat"));
    }

    #[test]
    fn user_api_token_resolution_rejects_runner_token_from_pat_without_echoing_it() {
        use super::super::test_support::{env_test_guard, EnvGuard};

        let _guard = env_test_guard();
        let _env = EnvGuard::new().remove("ZXCZ_TOKEN").remove("ZXCZ_PAT");
        let temp = tempfile::tempdir().unwrap();
        let env_file = temp.path().join("webcodex.env");
        let secret = "wc_agent_pat_alias_must_not_echo_0123456789";
        std::fs::write(&env_file, format!("ZXCZ_PAT={secret}\n")).unwrap();

        let error = resolve_user_api_token(&None, &None, &Some(env_file)).unwrap_err();
        assert!(error.contains("Runner transport token"));
        assert!(!error.contains(secret));
    }

    #[test]
    fn discover_internal_binary_finds_zxcz_server_and_runner_in_path() {
        let _guard = crate::zxcz_cli::test_support::env_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let server = tmp.path().join("zxcz-server");
        let runner = tmp.path().join("zxcz-runner");
        std::fs::write(&server, "#!/bin/sh\n").unwrap();
        std::fs::write(&runner, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let prev_path = std::env::var_os("PATH");
        std::env::set_var("PATH", tmp.path());
        let found_server = discover_named_binary_absolute("zxcz-server");
        let found_runner = discover_named_binary_absolute("zxcz-runner");
        match prev_path {
            Some(v) => std::env::set_var("PATH", v),
            None => std::env::remove_var("PATH"),
        }
        assert_eq!(found_server, Some(server));
        assert_eq!(found_runner, Some(runner));
    }

    #[test]
    fn root_system_identities_include_numeric_zero() {
        assert!(system_user_is_root("root"));
        assert!(system_user_is_root("0"));
        assert!(system_user_is_root("000"));
    }
}
