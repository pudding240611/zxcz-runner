use crate::registry::RunnerTransport;
use std::fmt::Debug;
use std::time::Duration;
use webcodex_core::runner_operation::RunnerOperation;
use webcodex_core::runner_protocol::{RunnerJobUpdateRequest, RunnerRequest, RunnerResultPayload};

/// Why a synchronous request's local pending record was cancelled. These
/// bounded reasons do not attest a Host Stop or cancellation of native effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerRequestCancellationReason {
    WaiterClosed,
    ExplicitCancel,
}

impl RunnerRequestCancellationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WaiterClosed => "waiter_closed",
            Self::ExplicitCancel => "explicit_cancel",
        }
    }
}

/// Fail-open telemetry callbacks invoked only from authoritative registry
/// lifecycle points. Implementations must not re-enter the registry. Callback
/// results never participate in admission, lease, ownership, replay, or
/// dispatch decisions.
pub trait RunnerRegistryTelemetry: Debug + Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn request_enqueued(
        &self,
        request: &RunnerRequest,
        operation: &RunnerOperation,
        request_id: &str,
        client_id: &str,
        job_id: Option<&str>,
        runner_instance_id: Option<&str>,
        runner_transport: Option<&str>,
        runner_version: Option<&str>,
        runner_git_commit: Option<&str>,
    );

    /// A queued request was authoritatively dequeued for one Runner transport.
    /// `queue_wait` is measured entirely on the Server monotonic clock.
    fn runner_request_dequeued(
        &self,
        _request_id: &str,
        _transport: RunnerTransport,
        _queue_wait: Duration,
    ) {
    }

    /// The exact synchronous request's local pending record was cancelled.
    /// `dispatched` is Registry dispatch selection, not wire delivery or native
    /// completion. A dispatched cancellation leaves effects uncertain; durable
    /// Job ownership is unaffected. Called before correlation finalization.
    fn runner_request_cancelled(
        &self,
        _request_id: &str,
        _dispatched: bool,
        _reason: RunnerRequestCancellationReason,
    ) {
    }

    fn runner_result_accepted(&self, request_id: &str, payload: &RunnerResultPayload);

    /// The matching ordinary Result was accepted. `round_trip` is Server
    /// enqueue -> Server result acceptance on one monotonic clock; it includes
    /// queueing, Runner execution, transport and serialization, and is not
    /// one-way network latency.
    fn runner_request_round_trip(
        &self,
        _request_id: &str,
        _transport: RunnerTransport,
        _round_trip: Duration,
    ) {
    }

    fn runner_result_finalized(&self, request_id: &str);

    fn runner_job_update_accepted(
        &self,
        request_id: Option<&str>,
        job_id: &str,
        payload: &RunnerJobUpdateRequest,
    );

    fn runner_job_finalized(&self, request_id: Option<&str>, job_id: &str);
}

#[derive(Debug, Default)]
pub struct NoopRunnerRegistryTelemetry;

impl RunnerRegistryTelemetry for NoopRunnerRegistryTelemetry {
    fn request_enqueued(
        &self,
        _request: &RunnerRequest,
        _operation: &RunnerOperation,
        _request_id: &str,
        _client_id: &str,
        _job_id: Option<&str>,
        _agent_instance_id: Option<&str>,
        _runner_transport: Option<&str>,
        _runner_version: Option<&str>,
        _runner_git_commit: Option<&str>,
    ) {
    }

    fn runner_result_accepted(&self, _request_id: &str, _payload: &RunnerResultPayload) {}

    fn runner_result_finalized(&self, _request_id: &str) {}

    fn runner_job_update_accepted(
        &self,
        _request_id: Option<&str>,
        _job_id: &str,
        _payload: &RunnerJobUpdateRequest,
    ) {
    }

    fn runner_job_finalized(&self, _request_id: Option<&str>, _job_id: &str) {}
}
