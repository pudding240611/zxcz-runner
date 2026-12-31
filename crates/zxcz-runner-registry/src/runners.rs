use super::access_control::{assert_runner_access, runner_visible_to_access};
use super::jobs::{begin_job_recovery, mark_job_lost, offline_last_seen};
use super::project_inventory::{
    expire_staging, pending_inventory_state, preserve_authoritative_pending,
};
use super::reconciliation::{
    preflight_inventory_locked, reconcile_inventory_locked, terminate_instance_jobs_locked,
    validate_job_inventory_without_project_membership,
};
use super::requests::{resolve_disconnected_sync_requests_locked, retire_job_request_locked};
use super::state::{
    JobLifecycleState, JobRecoveryReason, NotifierEntry, RunnerRecord, RunnerRegistryInner,
    RunnerSemanticView,
};
use super::validation::{
    normalize_tool_providers, trim_string, validate_id, validate_optional_field,
    validate_runner_instance_id,
};
use super::{
    now_ts, AcceptedRunnerProtocol, RunnerFeature, RunnerFeatureSet, RunnerRegistry,
    RunnerTransport, MAX_RETIRED_INSTANCES_PER_RUNNER, RUNNER_ONLINE_WINDOW_SECS,
};
use crate::RunnerAccessGroup;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

/// Read-only Runner metadata projected for `zxcz-v1` capability handshakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerHandshakeProjectMetadata {
    pub runner_instance_id: String,
    pub build: Option<zxcz_core::runner_protocol::RunnerBuildInfo>,
    pub max_output_bytes: Option<usize>,
    pub host_privacy_tier: Option<zxcz_core::runner_protocol::HostPrivacyTier>,
    pub git_snapshot_v1: bool,
    pub internal_posix_script: bool,
    pub sub_repo_file_read_v1: bool,
    pub git_read_native_v1: bool,
    pub managed_worktree: bool,
    pub managed_worktree_remove: bool,
    pub remote_checkpoints_v1: bool,
}
use tokio::sync::{watch, Notify};
use zxcz_core::runner_protocol::{
    RunnerFileAccessPolicy, RunnerRegisterRequest, RunnerView, RUNNER_JOB_CONCURRENCY_MAX,
    RUNNER_JOB_CONCURRENCY_MIN,
};

fn reject_same_instance_feature_downgrade(
    existing: Option<&RunnerRecord>,
    runner_instance_id: &str,
    incoming: &RunnerFeatureSet,
    feature: RunnerFeature,
) -> Result<(), String> {
    if existing.is_some_and(|existing| {
        existing.runner_instance_id == runner_instance_id
            && existing.runner_features.supports(feature)
            && !incoming.supports(feature)
    }) {
        return Err(format!(
            "same runner instance cannot downgrade {} capability",
            feature.as_wire_name()
        ));
    }
    Ok(())
}

struct StreamingSessionRegistration {
    connection_id: String,
    transport: RunnerTransport,
    notify: Arc<Notify>,
    cancel: watch::Sender<bool>,
}

impl RunnerRegistry {
    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn register(&self, body: RunnerRegisterRequest) -> Result<RunnerView, String> {
        self.register_with_auth(body, None).await
    }

    pub async fn register_with_auth(
        &self,
        body: RunnerRegisterRequest,
        auth: Option<&crate::RunnerAccess>,
    ) -> Result<RunnerView, String> {
        self.register_session(body, auth, None).await
    }

    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn register_streaming_session(
        &self,
        body: RunnerRegisterRequest,
        auth: Option<&crate::RunnerAccess>,
        connection_id: &str,
        transport: RunnerTransport,
        notify: Arc<Notify>,
    ) -> Result<RunnerView, String> {
        let (cancel, _cancelled) = watch::channel(false);
        self.register_streaming_session_with_cancel_sender(
            body,
            auth,
            connection_id,
            transport,
            notify,
            cancel,
        )
        .await
    }

    /// Production streaming registration returns the receiver for the concrete
    /// connection cancellation lease. The receiver is created before
    /// validation but becomes authoritative only if `register_session` commits;
    /// a failed replacement cannot signal the currently active session.
    pub async fn register_streaming_session_with_cancel(
        &self,
        body: RunnerRegisterRequest,
        auth: Option<&crate::RunnerAccess>,
        connection_id: &str,
        transport: RunnerTransport,
        notify: Arc<Notify>,
    ) -> Result<(RunnerView, watch::Receiver<bool>), String> {
        let (cancel, cancelled) = watch::channel(false);
        let view = self
            .register_streaming_session_with_cancel_sender(
                body,
                auth,
                connection_id,
                transport,
                notify,
                cancel,
            )
            .await?;
        Ok((view, cancelled))
    }

    async fn register_streaming_session_with_cancel_sender(
        &self,
        body: RunnerRegisterRequest,
        auth: Option<&crate::RunnerAccess>,
        connection_id: &str,
        transport: RunnerTransport,
        notify: Arc<Notify>,
        cancel: watch::Sender<bool>,
    ) -> Result<RunnerView, String> {
        validate_id(connection_id, "connection_id")?;
        if transport == RunnerTransport::Polling {
            return Err("streaming Runner transport is unsupported".to_string());
        }
        self.register_session(
            body,
            auth,
            Some(StreamingSessionRegistration {
                connection_id: connection_id.to_string(),
                transport,
                notify,
                cancel,
            }),
        )
        .await
    }

    async fn register_session(
        &self,
        body: RunnerRegisterRequest,
        auth: Option<&crate::RunnerAccess>,
        streaming: Option<StreamingSessionRegistration>,
    ) -> Result<RunnerView, String> {
        validate_id(&body.client_id, "client_id")?;
        validate_runner_instance_id(&body.runner_instance_id)?;
        validate_optional_field(&body.display_name, "display_name")?;
        validate_optional_field(&body.owner, "owner")?;
        validate_optional_field(&body.hostname, "hostname")?;
        if body.job_concurrency_limit.is_some_and(|limit| {
            !(RUNNER_JOB_CONCURRENCY_MIN..=RUNNER_JOB_CONCURRENCY_MAX).contains(&limit)
        }) {
            return Err(format!(
                "job_concurrency_limit must be between {RUNNER_JOB_CONCURRENCY_MIN} and {RUNNER_JOB_CONCURRENCY_MAX}"
            ));
        }

        let client_id = body.client_id.trim().to_string();
        let runner_instance_id = body.runner_instance_id.trim().to_string();
        let accepted_protocol =
            AcceptedRunnerProtocol::try_from_registration(body.runner_protocol_generation)?;
        let runner_features = RunnerFeatureSet::try_from_registration(&body.capabilities)?;
        if runner_features.supports(RunnerFeature::ApplyPatchMatchMetadata)
            && !runner_features.supports(RunnerFeature::ApplyPatch)
        {
            return Err(
                "apply_patch_match_metadata capability requires apply_patch capability".to_string(),
            );
        }
        if runner_features.supports(RunnerFeature::ApplyPatchMatchingMode)
            && !runner_features.supports(RunnerFeature::ApplyPatchMatchMetadata)
        {
            return Err(
                "apply_patch_matching_mode capability requires apply_patch_match_metadata capability"
                    .to_string(),
            );
        }
        let job_inventory = body.job_inventory.clone();
        let host_context = body
            .host_context
            .clone()
            .map(zxcz_core::runner_protocol::RunnerHostContext::normalized)
            .transpose()?;
        let mut policy = body.policy;
        if let Some(policy) = policy.as_mut() {
            policy.tool_providers = normalize_tool_providers(policy.tool_providers.take());
        }
        let now = now_ts();
        // Registration establishes liveness only. Project routing becomes authoritative
        // exclusively through the bounded paged inventory protocol.
        let projects = Vec::new();
        let project_inventory = pending_inventory_state(0);
        let job_capacity_generation = policy
            .as_ref()
            .and_then(|p| p.tool_providers.as_ref())
            .map(|p| p.config_reload.generation)
            .unwrap_or(0);
        let record = RunnerRecord {
            client_id: client_id.clone(),
            runner_instance_id: runner_instance_id.clone(),
            registration_observation_epoch: uuid::Uuid::new_v4().to_string(),
            display_name: trim_string(body.display_name),
            owner: trim_string(body.owner),
            hostname: trim_string(body.hostname),
            host_context,
            runner_features: runner_features.clone(),
            projects,
            project_inventory,
            last_seen: now,
            transport: streaming
                .as_ref()
                .map(|session| session.transport)
                .unwrap_or(RunnerTransport::Polling),
            accepted_protocol,
            policy,
            auth_group: auth.and_then(|access| access.group.clone()),
            registered_at: now,
            connected_at: now,
            connection_id: streaming
                .as_ref()
                .map(|session| session.connection_id.clone()),
            disconnected_at: None,
            process_started_at: body.process_started_at,
            build: body.build,
            job_concurrency_limit: body.job_concurrency_limit,
            job_capacity_generation,
            projected_structured_terminal_suppressions: VecDeque::new(),
        };
        match (
            runner_features.supports(RunnerFeature::JobStateReconciliation),
            job_inventory.as_ref(),
        ) {
            (true, Some(inventory)) => {
                // Registration inventory is always paged. Validate the bounded Job snapshot
                // and same-runner namespace now; exact project membership is established by
                // the authoritative project inventory before any project becomes routable.
                validate_job_inventory_without_project_membership(&client_id, inventory)?;
            }
            (true, None) => {
                return Err(
                    "job_state_reconciliation capability requires job_inventory".to_string()
                );
            }
            (false, Some(_)) => {
                return Err(
                    "job_inventory requires job_state_reconciliation capability".to_string()
                );
            }
            (false, None) => {}
        }
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);

        if inner
            .runners
            .get(&client_id)
            .is_some_and(|existing| existing.auth_group != record.auth_group)
        {
            return Err("runner identity is unavailable".to_string());
        }
        if let Some(RunnerAccessGroup::SharedKey(group)) = record.auth_group.as_ref() {
            let is_new_runner = !inner.runners.contains_key(&client_id);
            if is_new_runner {
                let group_count = inner
                    .runners
                    .values()
                    .filter(|runner| {
                        matches!(
                            runner.auth_group.as_ref(),
                            Some(RunnerAccessGroup::SharedKey(existing_group))
                                if existing_group == group
                        )
                    })
                    .count();
                if group_count >= self.shared_key_limits.per_group {
                    return Err(format!(
                        "shared-key runner group limit reached (maximum {} runners)",
                        self.shared_key_limits.per_group
                    ));
                }
                let global_count = inner
                    .runners
                    .values()
                    .filter(|runner| {
                        matches!(runner.auth_group, Some(RunnerAccessGroup::SharedKey(_)))
                    })
                    .count();
                if global_count >= self.shared_key_limits.global {
                    return Err(format!(
                        "shared-key runner global limit reached (maximum {} runners)",
                        self.shared_key_limits.global
                    ));
                }
            }
        }
        if inner
            .retired_instances
            .get(&client_id)
            .is_some_and(|retired| retired.iter().any(|id| id == &runner_instance_id))
        {
            return Err(format!(
                "runner {} instance was replaced and cannot reclaim the lease",
                client_id
            ));
        }
        if let Some(existing) = inner.runners.get(&client_id) {
            if existing.runner_instance_id == runner_instance_id
                && (record.job_capacity_generation < existing.job_capacity_generation
                    || (record.job_capacity_generation == existing.job_capacity_generation
                        && record.job_concurrency_limit != existing.job_concurrency_limit))
            {
                return Err("stale or conflicting Runner capacity generation".into());
            }
        }
        reject_same_instance_feature_downgrade(
            inner.runners.get(&client_id),
            &runner_instance_id,
            &runner_features,
            RunnerFeature::JobStateReconciliation,
        )?;
        // A successful different-instance registration is an explicit lease
        // takeover. `last_seen` remains a passive liveness grace for temporary
        // network gaps; it must not turn a deliberate process restart into a
        // 60-second registration lock. The replacement path below retires the
        // old instance before the new lease becomes authoritative.
        let replaced_instance = inner
            .runners
            .get(&client_id)
            .map(|existing| existing.runner_instance_id != runner_instance_id)
            .unwrap_or(false);
        let replaced_instance_id = replaced_instance.then(|| {
            inner
                .runners
                .get(&client_id)
                .expect("replacement requires existing runner")
                .runner_instance_id
                .clone()
        });
        if let Some(inventory) = job_inventory.as_ref() {
            preflight_inventory_locked(&inner, &client_id, &runner_instance_id, inventory)?;
        }
        // All fallible validation/preflight is complete. Capture the previous
        // streaming session's cancellation sender now, but do not signal it
        // until the new authoritative record/notifier/connection lease is fully
        // committed and the registry mutex has been released.
        let replaced_streaming_cancel = inner
            .notifiers
            .get(&client_id)
            .map(|entry| entry.cancel.clone());
        if replaced_instance {
            let replaced_instance_id = replaced_instance_id
                .as_deref()
                .expect("replacement id captured");
            terminate_instance_jobs_locked(&mut inner, &client_id, replaced_instance_id, now);
            // A different `agent_instance_id` is a new Runner process; pending
            // synchronous requests were admitted for the process that existed
            // when they were queued, so they must not be inherited by or
            // dispatched to the replacement. Fail and drain them here, under
            // the same lock and before the new lease is installed, preserving
            // `request_dispatched` truth. Job-backed requests are governed by
            // `terminate_instance_jobs_locked` above and are never drained as
            // synchronous requests.
            resolve_disconnected_sync_requests_locked(
                &mut inner,
                &client_id,
                "runner instance was replaced before the request completed; the request was not handed to the replacement instance",
            );
            let retired = inner
                .retired_instances
                .entry(client_id.clone())
                .or_default();
            if !retired.iter().any(|id| id == replaced_instance_id) {
                retired.push_back(replaced_instance_id.to_string());
                while retired.len() > MAX_RETIRED_INSTANCES_PER_RUNNER {
                    retired.pop_front();
                }
            }
        }

        // Same-instance re-register is a transport reconnect: keep the
        // original registration time; `connected_at` reflects the new
        // connection. A new instance starts a fresh lifecycle.
        let mut record = record;
        if let Some(existing) = inner.runners.get(&client_id) {
            if existing.runner_instance_id == runner_instance_id {
                record.registered_at = existing.registered_at;
                record.projected_structured_terminal_suppressions =
                    existing.projected_structured_terminal_suppressions.clone();
                record.prune_projected_structured_terminal_suppressions(now);
            }
            // Identity/liveness registration is independent from inventory, but
            // routing authority is not transferable across Runner processes. A
            // same-instance transport reconnect may keep its last complete
            // authoritative project projection while a fresh paged snapshot is
            // pending/degraded. A different `agent_instance_id` must use the
            // projection built from its own registration (empty for V2 paged
            // registration) until that instance completes an atomic snapshot.
            if existing.runner_instance_id == runner_instance_id {
                record.projects = existing.projects.clone();
                record.project_inventory = preserve_authoritative_pending(
                    &existing.project_inventory,
                    record.projects.len(),
                );
            }
        }

        // Every successful registration replaces the concrete transport
        // lease, including a same-instance reconnect. Streaming transport,
        // connection lease, and notifier are committed under this same lock so
        // the registry never exposes a half-registered long-lived session.
        inner.notifiers.remove(&client_id);
        inner.runners.insert(client_id.clone(), record);
        if let Some(streaming) = streaming {
            inner.notifiers.insert(
                client_id.clone(),
                NotifierEntry {
                    notify: streaming.notify,
                    cancel: streaming.cancel,
                    runner_instance_id: runner_instance_id.clone(),
                    connection_id: Some(streaming.connection_id),
                },
            );
        }
        if let Some(inventory) = job_inventory.as_ref() {
            let auth_group = inner
                .runners
                .get(&client_id)
                .and_then(|runner| runner.auth_group.clone());
            let reconciliation = reconcile_inventory_locked(
                &mut inner,
                &client_id,
                &runner_instance_id,
                auth_group,
                self.observation_epoch.clone(),
                self.inner.capture_candidates(),
                self.inner.capture_terminal_event_candidates(),
                inventory,
                now,
            );
            let process_started_at = inner
                .runners
                .get(&client_id)
                .and_then(|runner| runner.process_started_at);
            tracing::info!(
                target: "zxcz_server::job_reconciliation",
                client_id = %client_id,
                runner_instance_id = %runner_instance_id,
                process_started_at = ?process_started_at,
                inventory_active = reconciliation.inventory_active,
                inventory_terminal = reconciliation.inventory_terminal,
                reconstructed = reconciliation.reconstructed,
                updated = reconciliation.updated,
                missing = reconciliation.missing,
                suppressed_terminal = reconciliation.suppressed_terminal,
                "runner job inventory reconciled"
            );
        }
        let view = Self::runner_view_locked(&inner, &client_id).expect("runner just inserted");
        drop(inner);
        if let Some(cancel) = replaced_streaming_cancel {
            let _ = cancel.send(true);
        }
        Ok(view)
    }

    /// Test-only hook for observability projections that need to model a
    /// transport without opening a real streaming connection. Production
    /// streaming registration commits its transport atomically.
    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn set_transport(
        &self,
        client_id: &str,
        transport: RunnerTransport,
    ) -> Result<(), String> {
        self.set_transport_checked(client_id, None, None, transport)
            .await
    }

    #[cfg(any(test, feature = "root-test-support"))]
    async fn set_transport_checked(
        &self,
        client_id: &str,
        runner_instance_id: Option<&str>,
        connection_id: Option<&str>,
        transport: RunnerTransport,
    ) -> Result<(), String> {
        let mut inner = self.inner.lock().await;
        let Some(runner) = inner.runners.get_mut(client_id) else {
            return Err(format!("unknown shell client: {}", client_id));
        };
        if runner_instance_id.is_some_and(|id| runner.runner_instance_id != id)
            || connection_id.is_some_and(|id| runner.connection_id.as_deref() != Some(id))
        {
            return Err(format!(
                "runner {} transport connection is no longer active",
                client_id
            ));
        }
        runner.transport = transport;
        Ok(())
    }

    /// Refresh `last_seen` for a registered Runner to "now" without performing
    /// any business operation. Used by keepalive traffic to keep active
    /// long-lived transports inside the online window. Polling Runners have no
    /// server-internal connection lease and use this path directly; long-lived
    /// transports use [`Self::touch_runner_for_connection`] instead so a stale
    /// same-instance connection cannot revive the new lease.
    #[cfg(test)]
    pub async fn touch_runner(
        &self,
        client_id: &str,
        runner_instance_id: &str,
    ) -> Result<(), String> {
        validate_runner_instance_id(runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        let Some(runner) = inner.runners.get_mut(client_id) else {
            return Err(format!("unknown shell client: {}", client_id));
        };
        if runner.runner_instance_id != runner_instance_id {
            return Err(format!(
                "runner {} is no longer the active instance (stale or replaced)",
                client_id
            ));
        }
        runner.last_seen = now_ts();
        Ok(())
    }

    /// Connection-scoped keepalive refresh for long-lived transports
    /// (WebSocket/QUIC Ping/Pong). Validates `client_id`,
    /// `agent_instance_id`, and the current `connection_id` under the same
    /// registry mutex that owns `last_seen`. A delayed Ping/Pong from a stale
    /// same-instance connection (replaced by a reconnect) returns a stable
    /// error and must not refresh the new connection's `last_seen` or revive
    /// an already-disconnected runner. Polling keepalive keeps using
    /// [`RunnerRegistry::touch_runner`].
    pub async fn touch_runner_for_connection(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: &str,
    ) -> Result<(), String> {
        validate_runner_instance_id(runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        let Some(runner) = inner.runners.get_mut(client_id) else {
            return Err(format!("unknown shell client: {}", client_id));
        };
        if runner.runner_instance_id != runner_instance_id {
            return Err(format!(
                "runner {} is no longer the active instance (stale or replaced)",
                client_id
            ));
        }
        if runner.connection_id.as_deref() != Some(connection_id) {
            return Err(format!(
                "runner {} transport connection is no longer active",
                client_id
            ));
        }
        runner.last_seen = now_ts();
        Ok(())
    }

    /// Atomically apply changed-only runtime metadata to the exact active Runner.
    pub async fn update_runtime_metadata(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        expected_connection_id: Option<&str>,
        file_access: Option<RunnerFileAccessPolicy>,
        tool_providers: Option<zxcz_core::runner_protocol::ToolProvidersStatus>,
    ) -> Result<(), String> {
        self.update_runtime_metadata_with_privacy(
            client_id,
            runner_instance_id,
            expected_connection_id,
            file_access,
            None,
            tool_providers,
        )
        .await
    }

    pub async fn update_runtime_metadata_with_privacy(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        expected_connection_id: Option<&str>,
        file_access: Option<RunnerFileAccessPolicy>,
        host_privacy_tier: Option<zxcz_core::runner_protocol::HostPrivacyTier>,
        tool_providers: Option<zxcz_core::runner_protocol::ToolProvidersStatus>,
    ) -> Result<(), String> {
        let tool_providers = normalize_tool_providers(tool_providers);
        if file_access.is_some() && tool_providers.is_none() {
            return Err("Runner file access update requires a config generation".into());
        }
        let Some(status) = tool_providers else {
            return Ok(());
        };
        validate_runner_instance_id(runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        let Some(runner) = inner.runners.get_mut(client_id) else {
            return Err(format!("unknown shell client: {}", client_id));
        };
        if runner.runner_instance_id != runner_instance_id {
            return Err(format!(
                "runner {} is no longer the active instance (stale or replaced)",
                client_id
            ));
        }
        if runner.disconnected_at.is_some()
            || runner.connection_id.as_deref() != expected_connection_id
            || (expected_connection_id.is_none() && runner.transport != RunnerTransport::Polling)
        {
            return Err(format!(
                "runner {} transport connection is no longer active",
                client_id
            ));
        }
        if let Some(policy) = runner.policy.as_mut() {
            let generation = status.config_reload.generation;
            if let Some(active) = policy.tool_providers.as_ref() {
                if generation < active.config_reload.generation
                    || (generation == active.config_reload.generation
                        && file_access
                            .as_ref()
                            .is_some_and(|access| access != &policy.file_access))
                {
                    return Err("stale or conflicting Runner policy generation".into());
                }
            }
            if let Some(access) = file_access {
                policy.file_access = access;
            }
            if let Some(tier) = host_privacy_tier {
                policy.host_privacy_tier = Some(tier);
            }
            policy.tool_providers = Some(status);
        }
        runner.last_seen = now_ts();
        Ok(())
    }

    /// Capacity is observational metadata, accepted only for the active instance
    /// and stream lease. A delayed same-instance poll cannot regress generation.
    pub async fn update_job_capacity(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: Option<&str>,
        capacity: Option<zxcz_core::runner_protocol::RunnerJobCapacity>,
    ) -> Result<(), String> {
        let Some(capacity) = capacity else {
            return Ok(());
        };
        if capacity.generation == 0
            || !(RUNNER_JOB_CONCURRENCY_MIN..=RUNNER_JOB_CONCURRENCY_MAX).contains(&capacity.limit)
        {
            return Err("invalid Runner capacity".into());
        }
        let mut inner = self.inner.lock().await;
        let runner = inner.runners.get_mut(client_id).ok_or("unknown Runner")?;
        if runner.runner_instance_id != runner_instance_id
            || runner.disconnected_at.is_some()
            || match connection_id {
                Some(id) => runner.connection_id.as_deref() != Some(id),
                None => runner.transport != RunnerTransport::Polling,
            }
        {
            return Err("stale Runner capacity lease".into());
        }
        if capacity.generation < runner.job_capacity_generation
            || (capacity.generation == runner.job_capacity_generation
                && runner
                    .job_concurrency_limit
                    .is_some_and(|limit| limit != capacity.limit))
        {
            return Err("stale or conflicting Runner capacity generation".into());
        }
        runner.job_concurrency_limit = Some(capacity.limit);
        runner.job_capacity_generation = capacity.generation;
        Ok(())
    }

    /// Apply sanitized provider metadata to the active Runner record. Optional
    /// metadata is best-effort: malformed/unknown state is ignored by the
    /// normalizer and never changes transport or tool completion semantics.
    /// Polling-transport `RuntimeMetadata` uses this path.
    pub async fn update_tool_providers(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        status: Option<zxcz_core::runner_protocol::ToolProvidersStatus>,
    ) -> Result<(), String> {
        self.update_runtime_metadata(client_id, runner_instance_id, None, None, status)
            .await
    }

    /// Connection-scoped `RuntimeMetadata` for long-lived transports. A stale
    /// same-instance connection must not overwrite the current connection's
    /// provider metadata or refresh its liveness: when the connection no
    /// longer holds the lease the update is rejected with a stable error.
    pub async fn update_tool_providers_for_connection(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: &str,
        status: Option<zxcz_core::runner_protocol::ToolProvidersStatus>,
    ) -> Result<(), String> {
        self.update_runtime_metadata(
            client_id,
            runner_instance_id,
            Some(connection_id),
            None,
            status,
        )
        .await
    }

    /// Test-only hook to force a runner's `last_seen` so liveness/stale
    /// behavior can be exercised without sleeping for the full online window.
    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn set_last_seen_for_test(&self, client_id: &str, ts: i64) {
        let mut inner = self.inner.lock().await;
        if let Some(runner) = inner.runners.get_mut(client_id) {
            runner.last_seen = ts;
        }
    }

    pub(super) fn prune_expired_shared_key_runners_locked(
        &self,
        inner: &mut RunnerRegistryInner,
        now: i64,
    ) {
        let expired = inner
            .runners
            .iter()
            .filter_map(|(client_id, runner)| {
                if !matches!(runner.auth_group, Some(RunnerAccessGroup::SharedKey(_))) {
                    return None;
                }
                let transport_connected = inner.notifiers.contains_key(client_id);
                let recently_seen =
                    now.saturating_sub(runner.last_seen) <= RUNNER_ONLINE_WINDOW_SECS;
                if transport_connected || recently_seen {
                    return None;
                }
                let offline_since = runner.disconnected_at.unwrap_or(runner.last_seen);
                (now.saturating_sub(offline_since) > self.shared_key_limits.offline_ttl_secs)
                    .then(|| client_id.clone())
            })
            .collect::<Vec<_>>();
        if expired.is_empty() {
            return;
        }

        let expired_set = expired.iter().cloned().collect::<HashSet<_>>();
        let request_ids = inner
            .pending_by_id
            .iter()
            .filter(|(_, pending)| expired_set.contains(&pending.request.client_id))
            .map(|(request_id, _)| request_id.clone())
            .collect::<HashSet<_>>();
        let job_ids = inner
            .jobs_by_id
            .iter()
            .filter(|(_, job)| expired_set.contains(&job.client_id))
            .map(|(job_id, _)| job_id.clone())
            .collect::<HashSet<_>>();

        for client_id in &expired {
            resolve_disconnected_sync_requests_locked(
                inner,
                client_id,
                "runner went offline: shared-key runner registration expired",
            );
        }
        for job_id in &job_ids {
            if let Some(job) = inner.jobs_by_id.get_mut(job_id) {
                mark_job_lost(
                    job,
                    now,
                    JobRecoveryReason::SharedKeyRunnerExpired,
                    "shared-key runner registration expired after being offline",
                );
            }
        }
        for request_id in &request_ids {
            inner.pending_by_id.remove(request_id);
        }
        inner.request_to_job.retain(|request_id, job_id| {
            !request_ids.contains(request_id) && !job_ids.contains(job_id)
        });
        for client_id in &expired {
            inner.runners.remove(client_id);
            inner.queues_by_runner.remove(client_id);
            inner.notifiers.remove(client_id);
            inner.retired_instances.remove(client_id);
            let project_prefix = format!("agent:{client_id}:");
            inner
                .unregistering_projects
                .retain(|project_id, _| !project_id.starts_with(&project_prefix));
        }
        self.cleanup_intents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|job_id, _| !job_ids.contains(job_id));
    }

    pub(super) async fn prune_expired_shared_key_runners(&self) {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
    }

    /// Test-only hook for instance-lease notifier regressions that intentionally
    /// exercise notifier replacement independently. Production streaming
    /// registration installs its notifier atomically with the runner record.
    #[cfg(test)]
    pub async fn register_notifier(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        notify: Arc<Notify>,
    ) -> Result<(), String> {
        self.register_notifier_checked(client_id, runner_instance_id, None, notify)
            .await
    }

    #[cfg(test)]
    async fn register_notifier_checked(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: Option<&str>,
        notify: Arc<Notify>,
    ) -> Result<(), String> {
        validate_runner_instance_id(runner_instance_id)?;
        let mut inner = self.inner.lock().await;
        let Some(runner) = inner.runners.get(client_id) else {
            return Err(format!("unknown shell client: {}", client_id));
        };
        if runner.runner_instance_id != runner_instance_id {
            return Err(format!(
                "runner {} is no longer the active instance (stale or replaced)",
                client_id
            ));
        }
        if connection_id.is_some_and(|id| runner.connection_id.as_deref() != Some(id)) {
            return Err(format!(
                "runner {} transport connection is no longer active",
                client_id
            ));
        }
        let (cancel, _cancelled) = watch::channel(false);
        inner.notifiers.insert(
            client_id.to_string(),
            NotifierEntry {
                notify,
                cancel,
                runner_instance_id: runner_instance_id.to_string(),
                connection_id: connection_id.map(str::to_string),
            },
        );
        Ok(())
    }

    /// Reconcile state after a Runner transport disconnects or sends a
    /// graceful offline notice.
    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn reconcile_disconnect(&self, client_id: &str, runner_instance_id: &str) {
        let _ = self
            .reconcile_disconnect_checked(client_id, runner_instance_id, None, None)
            .await;
    }

    /// Apply a graceful polling shutdown only when this exact process still
    /// owns the active polling lease. A delayed notice from a replaced process,
    /// or from an old polling request after the same instance moved to a
    /// streaming connection, is an idempotent no-op.
    pub async fn reconcile_polling_disconnect(
        &self,
        client_id: &str,
        runner_instance_id: &str,
    ) -> Result<bool, String> {
        validate_id(client_id, "client_id")?;
        validate_runner_instance_id(runner_instance_id)?;
        Ok(self
            .reconcile_disconnect_checked(
                client_id,
                runner_instance_id,
                None,
                Some(RunnerTransport::Polling),
            )
            .await)
    }

    pub async fn reconcile_disconnect_for_connection(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: &str,
    ) {
        let _ = self
            .reconcile_disconnect_checked(client_id, runner_instance_id, Some(connection_id), None)
            .await;
    }

    async fn reconcile_disconnect_checked(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: Option<&str>,
        expected_transport: Option<RunnerTransport>,
    ) -> bool {
        let mut inner = self.inner.lock().await;
        let is_active = inner
            .runners
            .get(client_id)
            .map(|runner| {
                runner.runner_instance_id == runner_instance_id
                    && connection_id
                        .map(|id| runner.connection_id.as_deref() == Some(id))
                        .unwrap_or(true)
                    && expected_transport
                        .map(|transport| runner.transport == transport)
                        .unwrap_or(true)
            })
            .unwrap_or(false);
        if !is_active {
            return false;
        }
        if inner
            .notifiers
            .get(client_id)
            .map(|entry| {
                entry.runner_instance_id == runner_instance_id
                    && connection_id
                        .map(|id| entry.connection_id.as_deref() == Some(id))
                        .unwrap_or(true)
            })
            .unwrap_or(false)
        {
            inner.notifiers.remove(client_id);
        }
        let now = now_ts();
        let recoverable = inner.runners.get(client_id).is_some_and(|runner| {
            runner
                .runner_features
                .supports(RunnerFeature::JobStateReconciliation)
        });
        if let Some(runner) = inner.runners.get_mut(client_id) {
            runner.last_seen = offline_last_seen(now);
            runner.disconnected_at = Some(now);
        }
        let affected_job_ids: Vec<String> = inner
            .jobs_by_id
            .iter()
            .filter_map(|(job_id, job)| {
                if job.client_id != client_id {
                    return None;
                }
                if job.lifecycle.is_terminal()
                    || !(job.lifecycle == JobLifecycleState::Queued
                        || job.lifecycle.is_runner_active())
                {
                    return None;
                }
                Some(job_id.clone())
            })
            .collect();
        for job_id in affected_job_ids {
            let request_id = inner
                .jobs_by_id
                .get(&job_id)
                .and_then(|j| j.request_id.clone());
            if let Some(job) = inner.jobs_by_id.get_mut(&job_id) {
                if recoverable && job.lifecycle != JobLifecycleState::Queued {
                    begin_job_recovery(job, now, JobRecoveryReason::RunnerTransportDisconnected);
                } else {
                    let (reason, message) = if job.lifecycle == JobLifecycleState::Queued {
                        (
                            JobRecoveryReason::RunnerRequestNotDispatched,
                            "Runner transport disconnected before the queued request was dispatched",
                        )
                    } else {
                        (
                            JobRecoveryReason::RunnerDisconnectedWithoutReconciliation,
                            "Runner transport disconnected without reconciliation support",
                        )
                    };
                    mark_job_lost(job, now, reason, message);
                }
            }
            if let Some(request_id) = request_id {
                retire_job_request_locked(&mut inner, client_id, &request_id);
            }
        }
        // Drop any additional job-backed control request (for example an
        // undispatched stop request). Reconciliation restores executor truth;
        // it never replays a stale server queue after reconnect.
        let extra_job_requests = inner
            .pending_by_id
            .iter()
            .filter(|(_, pending)| {
                pending.request.client_id == client_id && pending.job_id.is_some()
            })
            .map(|(request_id, _)| request_id.clone())
            .collect::<Vec<_>>();
        for request_id in extra_job_requests {
            retire_job_request_locked(&mut inner, client_id, &request_id);
        }
        // Synchronous tool requests (run_shell/read_file/write/lsp/project ops)
        // carry a live oneshot waiter but no job_id, so the job loop above skips
        // them. Fail them fast here; otherwise the calling tool blocks until its
        // own wait timeout (tens of seconds) after the Runner has already gone,
        // which surfaces as an unresponsive MCP `tools/call`.
        resolve_disconnected_sync_requests_locked(
            &mut inner,
            client_id,
            "runner went offline: transport disconnected before returning a result",
        );
        true
    }

    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn list_runners(&self) -> Vec<RunnerView> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        for runner in inner.runners.values_mut() {
            expire_staging(runner, now);
        }
        let mut ids = inner.runners.keys().cloned().collect::<Vec<_>>();
        ids.sort();
        ids.into_iter()
            .filter_map(|id| Self::runner_view_locked(&inner, &id))
            .collect()
    }

    pub async fn list_runners_for_auth(
        &self,
        auth: Option<&crate::RunnerAccess>,
    ) -> Vec<RunnerView> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        for runner in inner.runners.values_mut() {
            expire_staging(runner, now);
        }
        let mut ids = inner.runners.keys().cloned().collect::<Vec<_>>();
        ids.sort();
        ids.into_iter()
            .filter(|id| {
                inner
                    .runners
                    .get(id)
                    .map(|runner| runner_visible_to_access(auth, runner))
                    .unwrap_or(false)
            })
            .filter_map(|id| Self::runner_view_locked(&inner, &id))
            .collect()
    }

    pub async fn has_connected_shared_key_group(&self, shared_key_hash: &str) -> bool {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        inner.runners.values().any(|runner| {
            matches!(
                runner.auth_group.as_ref(),
                Some(RunnerAccessGroup::SharedKey(group)) if group == shared_key_hash
            ) && now.saturating_sub(runner.last_seen) <= RUNNER_ONLINE_WINDOW_SECS
        })
    }

    /// Return canonical feature snapshots for currently-online Runners in one
    /// exact shared-key authorization group. Callers must evaluate each set as
    /// a whole; combining features across different Runners would overstate
    /// executable authority.
    pub async fn connected_shared_key_group_feature_sets(
        &self,
        shared_key_hash: &str,
    ) -> Vec<RunnerFeatureSet> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        inner
            .runners
            .values()
            .filter(|runner| {
                matches!(
                    runner.auth_group.as_ref(),
                    Some(RunnerAccessGroup::SharedKey(group)) if group == shared_key_hash
                ) && now.saturating_sub(runner.last_seen) <= RUNNER_ONLINE_WINDOW_SECS
            })
            .map(|runner| runner.runner_features.clone())
            .collect()
    }

    pub async fn list_runner_semantic_views_for_auth(
        &self,
        auth: Option<&crate::RunnerAccess>,
    ) -> Vec<RunnerSemanticView> {
        self.list_project_semantic_views_for_auth(auth, None, None)
            .await
    }

    /// Filter exact selection before cloning Project inventories. Selection is
    /// applied under the same canonical authorization snapshot, never cached.
    pub async fn list_project_semantic_views_for_auth(
        &self,
        auth: Option<&crate::RunnerAccess>,
        client_id: Option<&str>,
        project: Option<&str>,
    ) -> Vec<RunnerSemanticView> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        let mut ids = inner
            .runners
            .keys()
            .filter(|id| client_id.is_none_or(|expected| id.as_str() == expected))
            .cloned()
            .collect::<Vec<_>>();
        ids.sort();
        let mut selected = Vec::new();
        for id in ids {
            let runner = inner
                .runners
                .get_mut(&id)
                .expect("selected registered Runner");
            if !runner_visible_to_access(auth, runner) {
                continue;
            }
            expire_staging(runner, now);
            let projects = runner
                .projects
                .iter()
                .filter(|entry| {
                    project.is_none_or(|expected| expected == format!("agent:{id}:{}", entry.id))
                })
                .cloned()
                .collect::<Vec<_>>();
            if project.is_some() && projects.is_empty() {
                continue;
            }
            let runner_features = runner.runner_features.clone();
            let mut view = Self::runner_view_with_projects_locked(&inner, &id, false)
                .expect("selected registered Runner");
            view.projects = projects;
            selected.push(RunnerSemanticView {
                view,
                observed_at: std::time::Instant::now(),
                runner_features,
            });
        }
        selected
    }

    /// Exact Project visibility from the registered Runner snapshot. This is
    /// deliberately read-only: diagnostic observations must not reconcile Jobs
    /// or prune Runner records as a side effect of checking visibility.
    pub async fn exact_project_visible_for_auth_snapshot(
        &self,
        auth: Option<&crate::RunnerAccess>,
        project: &str,
    ) -> bool {
        let now = now_ts();
        let inner = self.inner.read().await;
        inner.runners.values().any(|runner| {
            if !self.runner_visible_for_snapshot(auth, &inner, runner, now) {
                return false;
            }
            runner
                .projects
                .iter()
                .any(|entry| project == format!("agent:{}:{}", runner.client_id, entry.id))
        })
    }

    /// Return a complete canonical Runner/Project observation only when both
    /// caller-supplied cardinality bounds hold. `None` means the observation is
    /// incomplete and must never support a negative authority conclusion.
    pub async fn list_bounded_runner_semantic_views_for_auth(
        &self,
        auth: Option<&crate::RunnerAccess>,
        max_runners: usize,
        max_projects: usize,
    ) -> Option<Vec<RunnerSemanticView>> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        for runner in inner.runners.values_mut() {
            expire_staging(runner, now);
        }
        Self::bounded_runner_semantic_views_for_auth_locked(&inner, auth, max_runners, max_projects)
    }

    /// Hold one bounded authoritative Runner/Project registry observation stable
    /// while a synchronous Control operation decides against it. `None` is an
    /// incomplete observation; callers must fail closed. Callers must not await
    /// inside `f`.
    pub async fn with_bounded_runner_semantic_views_for_auth_locked<R>(
        &self,
        auth: Option<&crate::RunnerAccess>,
        max_runners: usize,
        max_projects: usize,
        f: impl FnOnce(Option<Vec<RunnerSemanticView>>) -> R,
    ) -> R {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        for runner in inner.runners.values_mut() {
            expire_staging(runner, now);
        }
        let views = Self::bounded_runner_semantic_views_for_auth_locked(
            &inner,
            auth,
            max_runners,
            max_projects,
        );
        let result = f(views);
        drop(inner);
        result
    }

    pub async fn get_runner_view(&self, client_id: &str) -> Option<RunnerView> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        if let Some(runner) = inner.runners.get_mut(client_id) {
            expire_staging(runner, now);
        }
        Self::runner_view_locked(&inner, client_id)
    }

    #[cfg(any(test, feature = "root-test-support"))]
    pub async fn get_runner_view_for_connection(
        &self,
        client_id: &str,
        runner_instance_id: &str,
        connection_id: &str,
    ) -> Option<RunnerView> {
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now_ts());
        let runner = inner.runners.get(client_id)?;
        if runner.runner_instance_id != runner_instance_id
            || runner.connection_id.as_deref() != Some(connection_id)
        {
            return None;
        }
        Self::runner_view_locked(&inner, client_id)
    }

    pub async fn connected_runner_count(&self) -> usize {
        let now = now_ts();
        let inner = self.inner.read().await;
        inner
            .runners
            .values()
            .filter(|runner| {
                self.runner_visible_for_snapshot(None, &inner, runner, now)
                    && now.saturating_sub(runner.last_seen) <= RUNNER_ONLINE_WINDOW_SECS
            })
            .count()
    }

    /// Targeted, read-only lookup for MCP handshake capability metadata.
    /// Performs no Runner I/O, takes only a read lock, never clones the full
    /// project inventory, and fails closed (`None`) whenever the Runner is
    /// unauthorized, offline, the project is disabled/missing, or a pinned
    /// root fingerprint cannot be verified locally without probing.
    pub async fn get_handshake_project_metadata_for_auth(
        &self,
        client_id: &str,
        project_id: &str,
        expected_root_fingerprint: Option<&str>,
        auth: Option<&crate::RunnerAccess>,
    ) -> Option<RunnerHandshakeProjectMetadata> {
        let now = now_ts();
        let inner = self.inner.read().await;
        let runner = inner.runners.get(client_id)?;
        if !self.runner_visible_for_snapshot(auth, &inner, runner, now) {
            return None;
        }
        if now.saturating_sub(runner.last_seen) > RUNNER_ONLINE_WINDOW_SECS {
            return None;
        }
        let project = runner
            .projects
            .iter()
            .find(|row| row.id == project_id && !row.disabled)?;
        if project.deferred_root_path.is_some() && project.root_fingerprint.is_none() {
            return None;
        }
        if let Some(expected_root) = expected_root_fingerprint {
            if project.root_fingerprint.as_deref() != Some(expected_root) {
                return None;
            }
        }
        Some(RunnerHandshakeProjectMetadata {
            runner_instance_id: runner.runner_instance_id.clone(),
            build: runner.build.clone(),
            max_output_bytes: runner.policy.as_ref().map(|policy| policy.max_output_bytes),
            host_privacy_tier: runner
                .policy
                .as_ref()
                .and_then(|policy| policy.host_privacy_tier),
            git_snapshot_v1: runner
                .runner_features
                .supports(RunnerFeature::GitSnapshotV1),
            internal_posix_script: runner
                .runner_features
                .supports(RunnerFeature::InternalPosixScript),
            sub_repo_file_read_v1: runner
                .runner_features
                .supports(RunnerFeature::SubRepoFileReadV1),
            git_read_native_v1: runner
                .runner_features
                .supports(RunnerFeature::GitReadNativeV1),
            managed_worktree: runner
                .runner_features
                .supports(RunnerFeature::ManagedWorktree),
            managed_worktree_remove: runner
                .runner_features
                .supports(RunnerFeature::ManagedWorktreeRemove),
            remote_checkpoints_v1: runner
                .runner_features
                .supports(RunnerFeature::RemoteCheckpointsV1),
        })
    }

    pub async fn get_runner_view_for_auth(
        &self,
        client_id: &str,
        auth: Option<&crate::RunnerAccess>,
    ) -> Option<RunnerView> {
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now_ts());
        let runner = inner.runners.get(client_id)?;
        if !runner_visible_to_access(auth, runner) {
            return None;
        }
        Self::runner_view_locked(&inner, client_id)
    }

    pub async fn get_runner_semantic_view(&self, client_id: &str) -> Option<RunnerSemanticView> {
        let now = now_ts();
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now);
        if let Some(runner) = inner.runners.get_mut(client_id) {
            expire_staging(runner, now);
        }
        Self::runner_semantic_view_locked(&inner, client_id)
    }

    pub async fn get_runner_semantic_view_for_auth(
        &self,
        client_id: &str,
        auth: Option<&crate::RunnerAccess>,
    ) -> Option<RunnerSemanticView> {
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now_ts());
        let runner = inner.runners.get(client_id)?;
        if !runner_visible_to_access(auth, runner) {
            return None;
        }
        Self::runner_semantic_view_locked(&inner, client_id)
    }

    pub async fn get_runner_semantic_view_checked_for_auth(
        &self,
        client_id: &str,
        auth: Option<&crate::RunnerAccess>,
    ) -> Result<RunnerSemanticView, String> {
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now_ts());
        let runner = inner
            .runners
            .get(client_id)
            .ok_or_else(|| format!("unknown shell client: {client_id}"))?;
        assert_runner_access(auth, runner)?;
        Self::runner_semantic_view_locked(&inner, client_id)
            .ok_or_else(|| format!("unknown shell client: {client_id}"))
    }

    pub async fn assert_runner_access(
        &self,
        auth: Option<&crate::RunnerAccess>,
        client_id: &str,
    ) -> Result<(), String> {
        let mut inner = self.inner.lock().await;
        self.prune_expired_shared_key_runners_locked(&mut inner, now_ts());
        let runner = inner
            .runners
            .get(client_id)
            .ok_or_else(|| format!("unknown shell client: {}", client_id))?;
        assert_runner_access(auth, runner)
    }

    fn bounded_runner_semantic_views_for_auth_locked(
        inner: &RunnerRegistryInner,
        auth: Option<&crate::RunnerAccess>,
        max_runners: usize,
        max_projects: usize,
    ) -> Option<Vec<RunnerSemanticView>> {
        // Check the backing registry before allocating/sorting identifiers. This
        // is conservative for non-admin callers, but lifecycle tools are
        // administrator-only and a conservative incomplete result is fail-closed.
        if inner.runners.len() > max_runners {
            return None;
        }
        let mut ids = Vec::with_capacity(inner.runners.len());
        let mut project_count = 0usize;
        for (id, runner) in &inner.runners {
            if !runner_visible_to_access(auth, runner) {
                continue;
            }
            project_count = project_count.checked_add(runner.projects.len())?;
            if project_count > max_projects {
                return None;
            }
            ids.push(id.clone());
        }
        ids.sort();
        ids.into_iter()
            .map(|id| Self::runner_semantic_view_locked(inner, &id))
            .collect()
    }

    fn runner_semantic_view_locked(
        inner: &RunnerRegistryInner,
        client_id: &str,
    ) -> Option<RunnerSemanticView> {
        let runner_features = inner.runners.get(client_id)?.runner_features.clone();
        let view = Self::runner_view_locked(inner, client_id)?;
        Some(RunnerSemanticView {
            view,
            observed_at: std::time::Instant::now(),
            runner_features,
        })
    }

    fn runner_view_locked(inner: &RunnerRegistryInner, client_id: &str) -> Option<RunnerView> {
        Self::runner_view_with_projects_locked(inner, client_id, true)
    }

    pub(crate) fn runner_view_with_projects_locked(
        inner: &RunnerRegistryInner,
        client_id: &str,
        include_projects: bool,
    ) -> Option<RunnerView> {
        let runner = inner.runners.get(client_id)?;
        let pending_requests = inner
            .queues_by_runner
            .get(client_id)
            .map(VecDeque::len)
            .unwrap_or(0);
        let age = now_ts().saturating_sub(runner.last_seen);
        let connected = age <= RUNNER_ONLINE_WINDOW_SECS;
        Some(RunnerView {
            client_id: runner.client_id.clone(),
            runner_instance_id: runner.runner_instance_id.clone(),
            display_name: runner.display_name.clone(),
            owner: runner.owner.clone(),
            hostname: runner.hostname.clone(),
            host_context: runner.host_context.clone(),
            status: if connected { "online" } else { "stale" }.to_string(),
            connected,
            last_seen: runner.last_seen,
            capabilities: runner.runner_features.wire_capabilities().clone(),
            computer_session_availability: None,
            coding_agent_providers: None,
            pending_requests,
            projects: if include_projects {
                runner.projects.clone()
            } else {
                Vec::new()
            },
            project_inventory: Some(runner.project_inventory.status.clone()),
            runner_protocol_generation: runner.accepted_protocol.generation(),
            transport: runner.transport.as_str().to_string(),
            policy: runner.policy.clone(),
            registered_at: runner.registered_at,
            connected_at: runner.connected_at,
            disconnected_at: runner.disconnected_at,
            process_started_at: runner.process_started_at,
            build: runner.build.clone(),
            job_concurrency_limit: runner.job_concurrency_limit,
        })
    }
}
