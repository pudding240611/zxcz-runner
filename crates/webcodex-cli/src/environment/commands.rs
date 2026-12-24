//! Parsed commands with only the options needed by their execution path.
//!
//! Setup and installer authorization retain their current adapter while command
//! families migrate. No raw Input reaches these handlers.
use super::*;
use std::collections::BTreeSet;

pub(super) enum Command {
    Inventory(InventoryCommand),
    Control(ControlCommand),
    Other(Box<Input>),
}

pub(super) struct InventoryCommand {
    pub(super) directory: Option<PathBuf>,
    pub(super) output: InventoryOutput,
}

pub(super) enum InventoryOutput {
    Paths { json: bool },
    BackupManifest,
}

pub(super) struct EnvironmentOptions {
    pub(super) directory: Option<PathBuf>,
    pub(super) json: bool,
}

pub(super) enum ServiceTarget {
    Server,
    Runner,
}

pub(super) struct ServiceCommand {
    pub(super) environment: EnvironmentOptions,
    pub(super) target: ServiceTarget,
    pub(super) operation: ServiceOperation,
}

pub(super) enum ControlCommand {
    Service(ServiceCommand),
}

// Reuse the options recorded by the lexical parser; do not rescan argv or
// infer supplied options from defaults. Other command families keep their
// existing validation until their own typed adapter is migrated.
pub(super) fn validate_options(input: &Input, options: &BTreeSet<&str>) -> Result<(), String> {
    let (allowed, error): (&[&str], &str) = match input.command.as_str() {
        "paths" | "backup-manifest" => (
            &["--environment-dir", "--json"],
            "paths and backup-manifest accept only --environment-dir and --json",
        ),
        "start" | "stop" | "restart" | "repair-credential" | "uninstall-service" => (
            &["--environment-dir", "--json"],
            "Service control accepts only a component, --environment-dir and --json",
        ),
        _ => return Ok(()),
    };
    if options.iter().any(|option| !allowed.contains(option))
        || matches!(input.command.as_str(), "paths" | "backup-manifest") && input.operand.is_some()
    {
        return Err(error.into());
    }
    Ok(())
}

pub(super) fn parse(args: &[String]) -> Result<Command, String> {
    let input = super::parse(args)?;
    Ok(match input.command.as_str() {
        "paths" | "backup-manifest" => Command::Inventory(InventoryCommand {
            directory: input.directory,
            output: if input.command == "paths" {
                InventoryOutput::Paths { json: input.json }
            } else {
                InventoryOutput::BackupManifest
            },
        }),
        "start" | "stop" | "restart" | "repair-credential" | "uninstall-service" => {
            let target = match input.operand.as_deref() {
                Some("server") => ServiceTarget::Server,
                Some("runner") => ServiceTarget::Runner,
                _ => return Err("Specify server or runner".into()),
            };
            let operation = match input.command.as_str() {
                "start" => ServiceOperation::Start,
                "stop" => ServiceOperation::Stop,
                "repair-credential" => ServiceOperation::UpdateCredential,
                "uninstall-service" => ServiceOperation::Uninstall,
                _ => ServiceOperation::Restart,
            };
            Command::Control(ControlCommand::Service(ServiceCommand {
                environment: EnvironmentOptions {
                    directory: input.directory,
                    json: input.json,
                },
                target,
                operation,
            }))
        }
        _ => Command::Other(Box::new(input)),
    })
}

impl InventoryCommand {
    pub(super) fn run(self) -> Result<String, String> {
        let root = match self.directory.as_deref() {
            Some(path) => absolute(path)?,
            None => default_environment_dir().map_err(|e| e.to_string())?,
        };
        let mut inventory = inspect_environment_paths(&root, None);
        let mut build = webcodex_build_info::machine_build_info("webcodex");
        build.version = env!("CARGO_PKG_VERSION").into();
        inventory.builds.push(BuildObservation {
            source: BuildSource::EntryPoint,
            build: safe_build(&build),
        });
        recompute_revision(&mut inventory);
        if matches!(self.output, InventoryOutput::BackupManifest) {
            return serde_json::to_string_pretty(&build_backup_manifest(&inventory))
                .map_err(|_| "Could not serialize backup manifest".into());
        }
        if matches!(self.output, InventoryOutput::Paths { json: true }) {
            return serde_json::to_string_pretty(&inventory)
                .map_err(|_| "Could not serialize path inventory".into());
        }
        let mut lines = vec![
            "WebCodex locations (configured metadata; running-effective locations are unconfirmed)"
                .to_string(),
        ];
        for entry in inventory.roots.iter().chain(&inventory.entries) {
            let status = serde_json::to_value(entry.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "unconfirmed".into());
            let location = entry
                .configured_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "no local path".into());
            lines.push(format!("{}: {} ({})", entry.id, location, status));
        }
        for issue in &inventory.issues {
            lines.push(format!("Issue: {}", issue.code));
        }
        Ok(lines.join("\n"))
    }
}

impl EnvironmentOptions {
    fn open(&self) -> Result<EnvironmentStore, String> {
        let root = match self.directory.as_deref() {
            Some(path) => absolute(path)?,
            None => absolute(&default_environment_dir().map_err(|error| error.to_string())?)?,
        };
        EnvironmentStore::open(root).map_err(|error| error.to_string())
    }
}

impl ServiceCommand {
    async fn run(self) -> Result<String, String> {
        let store = self.environment.open()?;
        let backend = NativeEnvironment::new().map_err(|error| error.to_string())?;
        let operation = self.operation;
        let status = match self.target {
            ServiceTarget::Server => {
                backend
                    .control_service(&store, service::Component::Server, operation)
                    .await
            }
            ServiceTarget::Runner => {
                backend
                    .control_service(&store, service::Component::Runner, operation)
                    .await
            }
        }
        .map_err(|e| e.to_string())?;
        if self.environment.json {
            serde_json::to_string_pretty(&status)
                .map_err(|_| "Could not encode service status".into())
        } else {
            Ok(format!("{}: running={:?}", status.id, status.running))
        }
    }
}

impl ControlCommand {
    pub(super) async fn run(self) -> Result<String, String> {
        match self {
            Self::Service(command) => command.run().await,
        }
    }
}
