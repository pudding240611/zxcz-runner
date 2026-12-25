use super::*;

#[tokio::test]
async fn bash_login_requires_additive_capability_before_enqueue() {
    use webcodex_core::workflow_session_contract::ExecutionShell;
    let registry = RunnerRegistry::default();
    let registration = |login: bool| {
        runner_registration_request(
            "bash-login-cap".to_string(),
            "inst".to_string(),
            crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
            {
                let mut capabilities = v2_baseline_capabilities();
                capabilities.shell = true;
                capabilities.explicit_shell_selection = true;
                capabilities.bash_login_shell = login;
                capabilities
            },
        )
    };
    let request = ShellRunRequest {
        client_id: "bash-login-cap".to_string(),
        cwd: None,
        command: "printf ok".to_string(),
        login: true,
        stdin: None,
        timeout_secs: 10,
        wait_timeout_secs: 1,
    };
    registry.register(registration(false)).await.unwrap();
    let error = registry
        .enqueue_run_typed(
            request.clone(),
            "test".to_string(),
            Some(ExecutionShell::Bash),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("bash_login_shell"), "{error}");
    assert!(registry
        .poll(RunnerPollRequest {
            client_id: "bash-login-cap".to_string(),
            runner_instance_id: "inst".to_string()
        })
        .await
        .unwrap()
        .is_none());
    registry.register(registration(true)).await.unwrap();
    let (_id, _rx) = registry
        .enqueue_run_typed(
            request.clone(),
            "test".to_string(),
            Some(ExecutionShell::Bash),
        )
        .await
        .unwrap();
    let wire = registry
        .poll(RunnerPollRequest {
            client_id: "bash-login-cap".to_string(),
            runner_instance_id: "inst".to_string(),
        })
        .await
        .unwrap()
        .unwrap();
    assert!(wire.login);
    assert_eq!(wire.shell, Some(ExecutionShell::Bash));
    let error = registry
        .enqueue_run_typed(request, "test".to_string(), Some(ExecutionShell::Sh))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("requires local shell=bash"), "{error}");
}

#[tokio::test]
async fn registry_rejects_unknown_client_run() {
    let registry = RunnerRegistry::default();
    let err = registry
        .enqueue_run(
            ShellRunRequest {
                login: false,
                client_id: "missing".to_string(),
                cwd: None,
                command: "pwd".to_string(),
                stdin: None,
                timeout_secs: 10,
                wait_timeout_secs: 1,
            },
            "test".to_string(),
        )
        .await
        .unwrap_err();
    assert!(err.contains("unknown shell client"));
}
