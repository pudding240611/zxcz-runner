//! Shutdown, reload, service-stop, and parent-liveness listeners.

use super::*;

pub(super) async fn async_sleep_or_shutdown(delay: Duration, runtime: &RunnerRuntimeState) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => false,
        _ = runtime.wait_for_shutdown() => true,
    }
}

pub(super) async fn future_or_shutdown<F>(
    future: F,
    runtime: &RunnerRuntimeState,
) -> Option<F::Output>
where
    F: std::future::Future,
{
    tokio::select! {
        result = future => Some(result),
        _ = runtime.wait_for_shutdown() => None,
    }
}

pub(super) fn install_shutdown_listener(
    runtime: RunnerRuntimeState,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("webcodex-runner-shutdown".to_string())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                tokio::select! {
                    _ = shutdown_signal() => runtime.request_shutdown_signal(),
                    _ = runtime.wait_for_shutdown() => {}
                }
            });
        })
        .map_err(|_| "failed to start process shutdown signal listener".to_string())
}

pub(super) fn install_parent_liveness_listener(runtime: RunnerRuntimeState) -> Result<(), String> {
    use std::io::Read;

    let listener = std::thread::Builder::new()
        .name("webcodex-runner-parent-lease".to_string())
        .spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buffer = [0_u8; 64];
            loop {
                match stdin.read(&mut buffer) {
                    Ok(0) | Err(_) => {
                        runtime.request_shutdown_signal();
                        return;
                    }
                    Ok(_) => {}
                }
            }
        })
        .map_err(|_| "failed to start parent-liveness listener".to_string())?;
    drop(listener);
    Ok(())
}

#[cfg(unix)]
pub(super) async fn shutdown_signal() {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(signal) = sigterm.as_mut() {
                let _ = signal.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(unix))]
pub(super) async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(unix)]
pub(crate) fn install_reload_listener(
    runtime: Arc<ReloadableRunnerConfig>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let signal_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "failed to initialize config reload signal listener".to_string())?;
    let mut sighup = {
        let _guard = signal_runtime.enter();
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|_| "failed to install config reload signal listener".to_string())?
    };
    std::thread::Builder::new()
        .name("webcodex-runner-reload".to_string())
        .spawn(move || {
            signal_runtime.block_on(async move {
                while !runtime.is_stopping() {
                    match tokio::time::timeout(Duration::from_millis(100), sighup.recv()).await {
                        Ok(Some(_)) => {
                            runtime.reload();
                        }
                        Ok(None) => break,
                        Err(_) => {}
                    }
                }
            });
        })
        .map_err(|_| "failed to start config reload signal listener".to_string())
}
