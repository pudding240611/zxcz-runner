use super::*;

#[test]
fn desktop_mcp_sources_are_not_ambient_job_environment_but_remain_explicitly_mappable() {
    for key in [
        "WEBCODEX_DESKTOP_MCP_PROVIDER_0",
        "WebCodex_Desktop_Mcp_Provider_1",
    ] {
        assert!(!should_inherit_env_key(key));
        // The MCP gateway resolves explicit source names directly from its
        // parent environment; these are not transport/account credentials.
        assert!(!is_sensitive_env_key(key));
    }
    assert!(should_inherit_env_key("PATH"));
    assert!(should_inherit_env_key("HOME"));
    assert!(!should_inherit_env_key("WEBCODEX_TOKEN"));
    assert!(is_sensitive_env_key("WEBCODEX_TOKEN"));

    for key in ["CONTROL_PLANE_API_KEY", "CONTROL_PLANE_TUNNEL_ID"] {
        assert!(!should_inherit_env_key(key));
        assert!(is_sensitive_env_key(key));
    }

    let mut shell = ShellConfig::default();
    shell.env.insert(
        "CONTROL_PLANE_API_KEY".to_string(),
        "shell-secret-fixture".to_string(),
    );
    shell.env.insert(
        "CONTROL_PLANE_TUNNEL_ID".to_string(),
        "shell-tunnel-fixture".to_string(),
    );
    let mut profile = ShellProfileConfig::default();
    profile.env.insert(
        "CONTROL_PLANE_API_KEY".to_string(),
        "profile-secret-fixture".to_string(),
    );
    profile.env.insert(
        "CONTROL_PLANE_TUNNEL_ID".to_string(),
        "profile-tunnel-fixture".to_string(),
    );
    for mode in [
        ShellEnvironmentMode::Inherit,
        ShellEnvironmentMode::Isolated,
    ] {
        shell.environment_mode = mode;
        let snapshot = base_shell_env(&shell, &profile).unwrap();
        assert!(!snapshot.contains_key("CONTROL_PLANE_API_KEY"));
        assert!(!snapshot.contains_key("CONTROL_PLANE_TUNNEL_ID"));

        let mut cmd = Command::new("sh");
        apply_shell_environment(&mut cmd, &shell).unwrap();
        let envs: std::collections::HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v.map(|val| val.to_os_string()))))
            .collect();
        match mode {
            ShellEnvironmentMode::Inherit => {
                assert_eq!(envs.get("CONTROL_PLANE_API_KEY"), Some(&None));
                assert_eq!(envs.get("CONTROL_PLANE_TUNNEL_ID"), Some(&None));
            }
            ShellEnvironmentMode::Isolated => {
                assert!(!envs.contains_key("CONTROL_PLANE_API_KEY"));
                assert!(!envs.contains_key("CONTROL_PLANE_TUNNEL_ID"));
            }
        }
    }
}
