use super::*;
use crate::jobs::PendingRequestEnqueueError;

fn process_payload() -> ShellProcessArgv {
    ShellProcessArgv {
        executable: "echo".into(),
        args: vec!["test".into()],
    }
}

async fn rejected_job_start(
    registry: &RunnerRegistry,
    client_id: &str,
    execution: Option<JobStartExecution>,
    access: Option<&RunnerAccess>,
) -> ExecutionAdmissionError {
    let execution =
        execution.unwrap_or_else(|| JobStartRequest::shell(client_id, "echo test").execution);
    registry
        .start_job(
            JobStartRequest {
                timeout_secs: 30,
                ..JobStartRequest::new(client_id, execution)
            },
            "test".into(),
            access,
        )
        .await
        .expect_err("request must be rejected before admission")
}

#[tokio::test]
async fn unknown_runner_execution_admission_is_identifier_independent() {
    let registry = RunnerRegistry::default();
    for client_id in [
        "demo",
        "offline-demo",
        "permission-denied-demo",
        "capability_unavailable-demo",
        "interpreter_unavailable-demo",
    ] {
        let mut errors = vec![
            registry
                .enqueue_process_typed(
                    client_id.into(),
                    None,
                    process_payload(),
                    None,
                    30,
                    30,
                    "test".into(),
                )
                .await
                .err()
                .expect("unknown process Runner"),
            registry
                .enqueue_run_typed(
                    ShellRunRequest {
                        client_id: client_id.into(),
                        cwd: None,
                        command: "echo test".into(),
                        login: false,
                        stdin: None,
                        timeout_secs: 30,
                        wait_timeout_secs: 30,
                    },
                    "test".into(),
                    None,
                )
                .await
                .err()
                .expect("unknown shell Runner"),
        ];
        for execution in [
            None,
            Some(JobStartExecution::Process {
                process: process_payload(),
                stdin: None,
                correlation: JobValidationCorrelation::default(),
            }),
        ] {
            errors.push(rejected_job_start(&registry, client_id, execution, None).await);
        }
        for error in errors {
            assert_eq!(error.failure_kind(), "agent_offline", "{error:?}");
            assert_eq!(
                error.to_string(),
                format!("unknown shell client: {client_id}")
            );
        }
    }
    let inner = registry.inner.read().await;
    assert!(inner.pending_by_id.is_empty());
    assert!(inner.jobs_by_id.is_empty());
}

#[tokio::test]
async fn execution_admission_keeps_inaccessible_runner_indistinguishable_from_unknown() {
    let registry = RunnerRegistry::default();
    let client_id = "permission-denied-offline-demo";
    let access = auth_context(Some("bob"), false);
    let unknown = rejected_job_start(&registry, client_id, None, Some(&access)).await;
    let mut registration = runner_registration(client_id, "instance", Vec::new());
    registration.owner = Some("alice".into());
    registry.register(registration).await.unwrap();
    let pending_before = registry.inner.read().await.pending_by_id.len();
    let hidden = rejected_job_start(&registry, client_id, None, Some(&access)).await;
    assert_eq!(hidden, unknown);
    assert_eq!(hidden.failure_kind(), "agent_offline");
    let inner = registry.inner.read().await;
    assert_eq!(inner.pending_by_id.len(), pending_before);
    assert!(inner.jobs_by_id.is_empty());
}

#[test]
fn execution_admission_classification_ignores_display_text() {
    for message in [
        "ordinary diagnostic",
        "offline permission denied interpreter_unavailable capability_unavailable timeout",
        "arbitrary replacement wording",
    ] {
        for (error, expected) in [
            (
                ExecutionAdmissionError::invalid_request(message),
                "invalid_arguments",
            ),
            (
                ExecutionAdmissionError::capability_unavailable(message),
                "capability_unavailable",
            ),
            (
                ExecutionAdmissionError::permission_denied(message),
                "permission_denied",
            ),
            (
                ExecutionAdmissionError::target_changed(message),
                "runtime_error",
            ),
            (
                ExecutionAdmissionError::unavailable(message),
                "runtime_error",
            ),
            (
                PendingRequestEnqueueError::InvalidOperation {
                    message: message.into(),
                }
                .into(),
                "invalid_arguments",
            ),
        ] {
            assert_eq!(error.failure_kind(), expected);
        }
    }
    for (error, expected) in [
        (
            PendingRequestEnqueueError::RunnerOffline {
                client_id: "permission-denied".into(),
            },
            "agent_offline",
        ),
        (
            PendingRequestEnqueueError::QueueFull {
                client_id: "offline".into(),
                limit: 3,
            },
            "runtime_error",
        ),
        (PendingRequestEnqueueError::Maintenance, "runtime_error"),
    ] {
        assert_eq!(
            ExecutionAdmissionError::from(error).failure_kind(),
            expected
        );
    }
}

#[tokio::test]
async fn job_start_plan_preserves_shape_specific_stdin_and_correlation() {
    let mut registration = runner_registration("plan-fields", "instance", Vec::new());
    for feature in [
        RunnerFeature::AsyncJobs,
        RunnerFeature::StructuredExecutionJobs,
    ] {
        registration.capabilities.set(feature, true);
    }
    for (execution, expected_source, expected_assertion, expected_stdin, correlated) in [
        (
            JobStartRequest::shell("plan-fields", "echo test").execution,
            None,
            None,
            false,
            false,
        ),
        (
            JobStartExecution::Process {
                process: process_payload(),
                stdin: Some("input".into()),
                correlation: JobValidationCorrelation {
                    validation_identity: Some("validation-id".into()),
                    validation_tool: Some("tool".into()),
                    assertion_name: Some("assertion".into()),
                },
            },
            Some("run_process"),
            Some("assertion"),
            true,
            true,
        ),
    ] {
        // Each shape owns its fixture lifecycle; active Jobs from a previous
        // case must not consume this case's default Runner concurrency slots.
        let registry = RunnerRegistry::default();
        registry.register(registration.clone()).await.unwrap();
        crate::test_support::apply_project_inventory_snapshot(
            &registry,
            "plan-fields",
            "instance",
            vec![project_summary("demo", "/tmp/demo")],
        )
        .await;
        let job = registry
            .start_job(
                JobStartRequest {
                    timeout_secs: 30,
                    context: JobStartContext {
                        project_id: Some("agent:plan-fields:demo".into()),
                        ..Default::default()
                    },
                    ..JobStartRequest::new("plan-fields", execution)
                },
                "test".into(),
                None,
            )
            .await
            .unwrap();
        let request = registry
            .poll(RunnerPollRequest {
                client_id: "plan-fields".into(),
                runner_instance_id: "instance".into(),
            })
            .await
            .unwrap()
            .unwrap_or_else(|| {
                panic!(
                    "expected queued start for {expected_source:?}, kind={}",
                    job.kind
                )
            });
        assert_eq!(request.job_id.as_deref(), Some(job.job_id.as_str()));
        assert_eq!(request.stdin.is_some(), expected_stdin);
        let context = request.job_context.unwrap();
        match (expected_source, context.structured_execution) {
            (None, None) => {}
            (Some(source), Some(metadata)) => {
                assert_eq!(metadata.execution_source, source);
                assert_eq!(metadata.stdin_present, expected_stdin);
                assert_eq!(metadata.arg_count, 1);
                assert_eq!(
                    metadata.validation_identity.as_deref(),
                    correlated.then_some("validation-id")
                );
                assert_eq!(
                    metadata.validation_tool.as_deref(),
                    correlated.then_some("tool")
                );
                assert_eq!(metadata.assertion_name.as_deref(), expected_assertion);
            }
            other => panic!("incorrect execution metadata: {other:?}"),
        }
        assert_eq!(registry.inner.read().await.jobs_by_id.len(), 1);
    }
}

#[test]
fn async_jobs_unavailable_error_is_typed() {
    let missing_async = ExecutionAdmissionError::async_jobs_unavailable("shell-runner");
    assert!(missing_async.is_async_jobs_unavailable());
    assert_eq!(missing_async.failure_kind(), "capability_unavailable");
    assert!(
        !ExecutionAdmissionError::capability_unavailable(missing_async.to_string())
            .is_async_jobs_unavailable()
    );
}
