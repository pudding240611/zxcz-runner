//! Read-only native observations for one saved environment. No credential
//! issuance, pairing, service creation or inferred adoption occurs during status.
use crate::service::{Component, Ownership, ServiceManager, ServiceScope, ServiceStatus};
use crate::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentObservation {
    pub component: String,
    pub profile: Option<String>,
    pub service: Option<ServiceStatus>,
    pub diagnostic: Option<SetupDiagnostic>,
    pub local_mcp_ready: Option<bool>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalEnvironmentStatus {
    pub scope: ServiceScope,
    pub lifecycle: String,
    /// None means unavailable/not applicable, not disabled. Never changed here.
    pub linger_enabled: Option<bool>,
    pub components: Vec<ComponentObservation>,
    pub profiles_truncated: bool,
    /// Saved file state only; the separate authenticated field proves API use.
    pub user_credential_file: String,
    /// None for joined remote Servers: their external exposure is not probed.
    pub local_connection_ready: Option<bool>,
    pub client_connection: String,
}

struct ServiceProbe {
    spec: SetupResultValue<crate::service::ServiceSpec>,
    with_pid: bool,
}

pub(crate) type ServiceProbeResult = SetupResultValue<(ServiceStatus, Option<u32>)>;

fn inspect_probes(probes: &[ServiceProbe]) -> Vec<ServiceProbeResult> {
    inspect_probes_with(probes, |requests| {
        ServiceManager::inspect_many(requests)
            .into_iter()
            .map(|result| result.map_err(crate::native::service_error))
            .collect()
    })
}

/// Collect one native snapshot, coalescing identical saved owners.
/// Results retain input order and each probe's failure.
fn inspect_probes_with(
    probes: &[ServiceProbe],
    observe: impl FnOnce(&[(&crate::service::ServiceSpec, bool)]) -> Vec<ServiceProbeResult>,
) -> Vec<ServiceProbeResult> {
    let mut unique: Vec<(crate::service::ServiceSpec, bool)> = Vec::new();
    let indices: Vec<_> = probes
        .iter()
        .map(|probe| {
            let spec = probe.spec.as_ref().map_err(Clone::clone)?;
            let index = if let Some(index) = unique.iter().position(|(owner, _)| owner == spec) {
                unique[index].1 |= probe.with_pid;
                index
            } else {
                unique.push((spec.clone(), probe.with_pid));
                unique.len() - 1
            };
            Ok(index)
        })
        .collect();
    let requests: Vec<_> = unique
        .iter()
        .map(|(spec, with_pid)| (spec, *with_pid))
        .collect();
    let observed = if requests.is_empty() {
        Vec::new()
    } else {
        observe(&requests)
    };
    indices
        .into_iter()
        .zip(probes)
        .map(|(index, probe)| {
            let index = index?;
            observed
                .get(index)
                .cloned()
                .unwrap_or_else(|| {
                    Err(SetupDiagnostic::new(
                        "local_observation_unavailable",
                        "Native service status could not be observed",
                        "Inspect the service owner before retrying",
                    ))
                })
                .map(|(status, pid)| (status, probe.with_pid.then_some(pid).flatten()))
        })
        .collect()
}

pub(crate) fn collect(
    store: &EnvironmentStore,
    record: &EnvironmentRecord,
    api_ready: bool,
    runner_online: Option<bool>,
) -> LocalEnvironmentStatus {
    collect_with(store, record, api_ready, runner_online, inspect_probes)
}

fn collect_with(
    store: &EnvironmentStore,
    record: &EnvironmentRecord,
    api_ready: bool,
    runner_online: Option<bool>,
    inspect: impl FnOnce(&[ServiceProbe]) -> Vec<ServiceProbeResult>,
) -> LocalEnvironmentStatus {
    let mut result = LocalEnvironmentStatus {
        scope: record.request.service_scope,
        lifecycle: record.request.service_scope.lifecycle().into(),
        linger_enabled: linger(record),
        components: Vec::new(),
        profiles_truncated: false,
        user_credential_file: match crate::read_secret(&store.root().join("zxcz-user-token")) {
            Ok(value) if !value.expose().is_empty() => "configured",
            _ if !store.root().join("zxcz-user-token").exists() => "missing",
            _ => "unreadable_or_empty",
        }
        .into(),
        local_connection_ready: None,
        client_connection: "not_observed".into(),
    };

    let mut probes = Vec::new();
    let server_index = record.request.local_server().then(|| {
        let index = probes.len();
        probes.push(ServiceProbe {
            spec: service_spec(store, record, Component::Server),
            with_pid: false,
        });
        index
    });
    let runner_index = record.request.local_runner().then(|| {
        let index = probes.len();
        probes.push(ServiceProbe {
            spec: service_spec(store, record, Component::Runner),
            with_pid: false,
        });
        index
    });

    let observed = inspect(&probes);
    if let Some(index) = server_index {
        result.components.push(observation(
            Component::Server.as_str(),
            None,
            observed[index].clone().map(|(status, _)| status),
        ));
    }
    if let Some(index) = runner_index {
        result.components.push(observation(
            Component::Runner.as_str(),
            None,
            observed[index].clone().map(|(status, _)| status),
        ));
    }

    result.local_connection_ready = record.request.local_server().then(|| {
        connection_ready(
            &result.components,
            api_ready,
            record.request.local_runner(),
            runner_online,
        )
    });
    result
}

fn observation(
    component: &str,
    profile: Option<String>,
    result: SetupResultValue<ServiceStatus>,
) -> ComponentObservation {
    let (service, diagnostic) = match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    ComponentObservation {
        component: component.into(),
        profile,
        service,
        diagnostic,
        local_mcp_ready: None,
    }
}

fn running_owned(state: &ServiceStatus) -> bool {
    state.ownership == Ownership::Owned && state.running == Some(true)
}

fn connection_ready(
    components: &[ComponentObservation],
    api_ready: bool,
    wants_runner: bool,
    runner_online: Option<bool>,
) -> bool {
    let has_running = |name| {
        components
            .iter()
            .any(|row| row.component == name && row.service.as_ref().is_some_and(running_owned))
    };
    api_ready
        && has_running("server")
        && (!wants_runner || runner_online == Some(true) && has_running("runner"))
        && components
            .iter()
            .all(|row| row.service.as_ref().is_some_and(running_owned))
}

fn linger(record: &EnvironmentRecord) -> Option<bool> {
    #[cfg(target_os = "linux")]
    if record.request.service_scope == ServiceScope::User {
        use crate::process::CommandOutputExt;
        let output = std::process::Command::new("/usr/bin/loginctl")
            .args([
                "show-user",
                &record.request.account.identity,
                "--property=Linger",
                "--value",
            ])
            .output_with_limits(std::time::Duration::from_secs(5), 256)
            .ok()?;
        if output.status.success() {
            return match std::str::from_utf8(&output.stdout).ok()?.trim() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            };
        }
    }
    let _ = record;
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe_spec(identity: &str) -> crate::service::ServiceSpec {
        crate::service::ServiceSpec {
            scope: ServiceScope::User,
            id: "observation-fixture".into(),
            component: Component::Server,
            program: std::env::temp_dir().join("observation-fixture"),
            args: vec!["--config".into(), "fixture.toml".into()],
            working_directory: std::env::temp_dir(),
            account: crate::service::ServiceAccount::SystemUser {
                name: "fixture".into(),
                group: None,
                expected_identity: "fixture-identity".into(),
                home: None,
            },
            config_identity: identity.into(),
            env_file: None,
            environment: Default::default(),
            linux_socket: None,
            exact_brand: false,
        }
    }

    #[test]
    fn one_snapshot_coalesces_identical_owners_but_keeps_pid_intent_and_failures() {
        let owner = probe_spec("first");
        let other = probe_spec("second");
        let plans = vec![
            ServiceProbe {
                spec: Ok(owner.clone()),
                with_pid: false,
            },
            ServiceProbe {
                spec: Err(SetupDiagnostic::new(
                    "invalid_plan",
                    "Invalid fixture",
                    "Inspect",
                )),
                with_pid: true,
            },
            ServiceProbe {
                spec: Ok(other),
                with_pid: true,
            },
            ServiceProbe {
                spec: Ok(owner),
                with_pid: true,
            },
        ];
        let observed = inspect_probes_with(&plans, |requests| {
            // Same task name with a different saved identity is never merged.
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].0.config_identity, "first");
            assert_eq!(requests[1].0.config_identity, "second");
            assert!(requests[0].1 && requests[1].1);
            vec![
                Ok((
                    ServiceStatus {
                        id: "observation-fixture".into(),
                        ownership: Ownership::Owned,
                        installed: true,
                        enabled: Some(true),
                        running: Some(true),
                        detail: None,
                    },
                    Some(42),
                )),
                Err(SetupDiagnostic::new(
                    "owner_unknown",
                    "Unknown fixture",
                    "Inspect",
                )),
            ]
        });
        assert_eq!(observed.len(), 4);
        assert_eq!(observed[0].as_ref().unwrap().1, None);
        assert_eq!(observed[1].as_ref().unwrap_err().code, "invalid_plan");
        assert_eq!(observed[2].as_ref().unwrap_err().code, "owner_unknown");
        assert_eq!(observed[3].as_ref().unwrap().1, Some(42));
    }

    #[test]
    fn missing_batch_results_never_become_successful_observations() {
        let observed = inspect_probes_with(
            &[ServiceProbe {
                spec: Ok(probe_spec("missing")),
                with_pid: true,
            }],
            |_| Vec::new(),
        );
        assert_eq!(
            observed[0].as_ref().unwrap_err().code,
            "local_observation_unavailable"
        );
    }

    #[test]
    fn bounded_service_probes_preserve_order_and_fail_closed() {
        let codes = [
            "probe_first",
            "probe_second",
            "probe_third",
            "probe_fourth",
            "probe_fifth",
        ];
        let plans: Vec<_> = codes
            .iter()
            .map(|code| ServiceProbe {
                spec: Err(SetupDiagnostic::new(
                    code,
                    "Synthetic service failure",
                    "Inspect owner",
                )),
                with_pid: true,
            })
            .collect();
        let results = inspect_probes(&plans);
        assert_eq!(results.len(), codes.len());
        for (actual, code) in results.into_iter().zip(codes) {
            assert_eq!(actual.err().expect("probe must fail").code, code);
        }
    }

    #[test]
    fn readiness_requires_owned_services_and_runtime_authentication() {
        let service = ServiceStatus {
            id: "fixture".into(),
            ownership: Ownership::Owned,
            installed: true,
            enabled: Some(true),
            running: Some(true),
            detail: None,
        };
        let server = observation("server", None, Ok(service.clone()));
        let runner = observation("runner", None, Ok(service));
        let mut rows = vec![server, runner];
        assert!(!connection_ready(&rows[1..], true, false, None));
        assert!(connection_ready(&rows, true, true, Some(true)));
        assert!(!connection_ready(&rows, false, true, Some(true)));
        assert!(!connection_ready(&rows, true, true, None));
        rows[0].service.as_mut().unwrap().ownership = Ownership::Foreign;
        assert!(!connection_ready(&rows, true, true, Some(true)));
        assert!(!connection_ready(&[], true, false, None));
    }
}
