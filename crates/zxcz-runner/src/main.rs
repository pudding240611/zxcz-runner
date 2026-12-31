//! Runner process entry: argument parsing, startup and exit only.
mod zxcz_runner;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
use zxcz_build_info as build_info;
use zxcz_runner::config::{
    client_profile_runner_config, default_config_path, load_config, load_config_with_server_url,
    validate_client_profile,
};
use zxcz_runner::transport::{registration::process_started_at, run_runner};

#[derive(Debug, Clone, PartialEq, Eq)]
enum RunnerCliAction {
    Run {
        config_path: PathBuf,
        server_url: Option<String>,
        once: bool,
        stop_on_stdin_eof: bool,
    },
    CheckConfig {
        config_path: PathBuf,
    },
    Exit {
        code: i32,
        stdout: String,
        stderr: String,
    },
}

fn usage() -> &'static str {
    "Usage: zxcz-runner [--config PATH] [--server-url URL] [--once] [--stop-on-stdin-eof]\n\n\
     Options:\n\
       -h, --help                 Print help and exit\n\
       -V, --version              Print version and exit\n\
       -c, --config PATH          Runner config path for normal runtime\n\
       --server-url URL          Server origin; overrides runner.toml server_url for this process\n\
       --check-config            Validate configuration without starting a Runner\n\
       --profile NAME             Client config profile for default config path\n\
       --once                     Complete one successful poll, then exit (polling transport)\n\
       --stop-on-stdin-eof        Stop when the invoking parent closes stdin\n\n\
     With --profile, the default config path is derived under\n\
     /etc/zxcz-runner/clients/<profile> for root or\n\
     ~/.zxcz-runner/clients/<profile> for non-root users. Explicit\n\
     --config overrides the profile-derived default.\n\n\
     Environment:\n\
       ZXCZ_RUNNER_CONFIG         default config path override\n\
     Example runner.toml:\n\
       server_url = \"https://zxcz.example.com\"\n\
       token = \"...\"\n\
       client_id = \"example-runner\"\n\
       display_name = \"Example Runner\"\n\
       owner = \"example-user\"\n\
       project_registry_dir = \"/root/.config/zxcz-runner/project-registry\"\n\
       poll_interval_ms = 1000\n\
\n\
       [policy]\n\
       allow_raw_shell = true\n\
       allow_cwd_anywhere = true\n\
       max_timeout_secs = 3600\n\
       max_output_bytes = 262144\n"
}

fn parse_args() -> Result<RunnerCliAction, String> {
    parse_runner_args(std::env::args().skip(1))
}

fn parse_runner_args<I, S>(args: I) -> Result<RunnerCliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_string())
        .collect();
    if args.len() == 1 {
        match args[0].as_str() {
            "--build-info-json" => {
                return Ok(RunnerCliAction::Exit {
                    code: 0,
                    stdout: build_info::build_info_json("zxcz-runner"),
                    stderr: String::new(),
                });
            }
            "--help" | "-h" => {
                return Ok(RunnerCliAction::Exit {
                    code: 0,
                    stdout: usage().to_string(),
                    stderr: String::new(),
                });
            }
            "--version" | "-V" => {
                return Ok(RunnerCliAction::Exit {
                    code: 0,
                    stdout: build_info::version_output("zxcz-runner"),
                    stderr: String::new(),
                });
            }
            _ => {}
        }
    }
    let mut config_path: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut server_url = None;
    let mut check_config = false;
    let mut once = false;
    let mut stop_on_stdin_eof = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                return Ok(RunnerCliAction::Exit {
                    code: 0,
                    stdout: usage().to_string(),
                    stderr: String::new(),
                });
            }
            "--version" | "-V" => {
                return Ok(RunnerCliAction::Exit {
                    code: 0,
                    stdout: build_info::version_output("zxcz-runner"),
                    stderr: String::new(),
                });
            }
            "--server-url" => {
                if server_url.is_some() {
                    return Err("--server-url must be specified only once".into());
                }
                server_url = Some(args.next().ok_or("--server-url requires a URL")?);
            }
            "--check-config" => check_config = true,
            "--once" => once = true,
            "--stop-on-stdin-eof" => stop_on_stdin_eof = true,
            "--config" | "-c" => {
                let Some(path) = args.next() else {
                    return Err("--config requires a path".to_string());
                };
                config_path = Some(PathBuf::from(path));
            }
            "--profile" => {
                let Some(value) = args.next() else {
                    return Err("--profile requires a value".to_string());
                };
                profile = Some(value);
            }
            _ => return Err(format!("unknown argument: {}\n{}", arg, usage())),
        }
    }
    let profile = profile
        .as_deref()
        .map(validate_client_profile)
        .transpose()?;
    let config_path = if let Some(config_path) = config_path {
        config_path
    } else if let Some(profile) = profile {
        client_profile_runner_config(&profile)?
    } else {
        let runner_config_env = if let Some(raw) = std::env::var_os("ZXCZ_RUNNER_CONFIG") {
            let value = raw
                .into_string()
                .map_err(|_| "ZXCZ_RUNNER_CONFIG is not valid UTF-8".to_string())?;
            if value.trim().is_empty() {
                return Err(
                    "ZXCZ_RUNNER_CONFIG is set but empty; unset it or provide a config path"
                        .to_string(),
                );
            }
            Some(value)
        } else if let Some(raw) =
            std::env::var_os(zxcz_core::legacy_compat::LEGACY_ENV_RUNNER_CONFIG)
        {
            let legacy_key = zxcz_core::legacy_compat::LEGACY_ENV_RUNNER_CONFIG;
            let value = raw
                .into_string()
                .map_err(|_| format!("{legacy_key} is not valid UTF-8"))?;
            if value.trim().is_empty() {
                return Err(format!(
                    "{legacy_key} is set but empty; unset it or provide a config path"
                ));
            }
            eprintln!("warning: {legacy_key} is deprecated; migrate to ZXCZ_RUNNER_CONFIG");
            Some(value)
        } else {
            None
        };
        runner_config_env
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(default_config_path)?
    };
    if check_config {
        if once || stop_on_stdin_eof || server_url.is_some() {
            return Err("--check-config cannot be combined with runtime-only options".into());
        }
        return Ok(RunnerCliAction::CheckConfig { config_path });
    }
    Ok(RunnerCliAction::Run {
        config_path,
        server_url,
        once,
        stop_on_stdin_eof,
    })
}

fn main() {
    #[cfg(unix)]
    zxcz_process::pre_main_hardening();
    // Freeze startup host fingerprints before any timezone neutralization
    // occurs so the in-memory redactor captures the real original host TZ/IPs.
    zxcz_runner::host_privacy::init_host_privacy_fingerprints();
    // Pin the process start timestamp before any transport work so register
    // payloads report real process identity even after reconnect loops.
    let _ = process_started_at();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let action = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(2);
        }
    };
    let (config_path, server_url, once, stop_on_stdin_eof) = match action {
        RunnerCliAction::Run {
            config_path,
            server_url,
            once,
            stop_on_stdin_eof,
        } => (config_path, server_url, once, stop_on_stdin_eof),
        RunnerCliAction::CheckConfig { config_path } => {
            // Use exactly the native loader, before logs, providers or network
            // startup. Parse errors can quote secret TOML values: do not echo them.
            if load_config(&config_path).is_err() {
                eprintln!("Runner configuration invalid or unreadable. Check the current configuration contract; use project_registry_dir, not projects_dir. No Runner was started.");
                std::process::exit(2);
            }
            println!("zxcz-runner configuration valid");
            return;
        }
        RunnerCliAction::Exit {
            code,
            stdout,
            stderr,
        } => {
            if !stdout.is_empty() {
                print!("{}", stdout);
            }
            if !stderr.is_empty() {
                eprint!("{}", stderr);
            }
            std::process::exit(code);
        }
    };
    #[cfg(target_os = "macos")]
    let mut service_log = match zxcz_environment::service::ServiceLogGuard::from_managed_env(
        zxcz_environment::service::Component::Runner,
    ) {
        Ok(log) => log,
        Err(error) => {
            eprintln!("Runner service lifecycle log unavailable: {error}");
            std::process::exit(2);
        }
    };
    let cfg = match load_config_with_server_url(&config_path, server_url.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            #[cfg(target_os = "macos")]
            drop(service_log);
            eprintln!("{}", e);
            std::process::exit(2);
        }
    };
    if let Err(e) = zxcz_runner::host_privacy::init_os_isolation(&cfg.host_privacy) {
        #[cfg(target_os = "macos")]
        drop(service_log);
        eprintln!("{}", e);
        std::process::exit(2);
    }
    if cfg.token.trim().is_empty() {
        eprintln!(
            "zxcz-runner warning: agent token is empty; connecting without Authorization; the server must be started with --open"
        );
    }
    if let Err(e) = run_runner(cfg, config_path, once, stop_on_stdin_eof) {
        #[cfg(target_os = "macos")]
        drop(service_log);
        eprintln!("zxcz-runner failed: {}", e);
        std::process::exit(zxcz_runner::transport::failure_exit_code(&e));
    }
    #[cfg(target_os = "macos")]
    if let Some(log) = service_log.as_mut() {
        let _ = log.stopped();
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
