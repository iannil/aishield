use crate::alerts::AlertQueue;
use crate::protocol::{AlertAction, DaemonRequest, DaemonResponse};
use aishield_core::llm::{LlmConfig, LocalModelJudge, OpenAiCompatProvider};
use aishield_core::{Decision, ScannerPipeline, Storage};
use aishield_platform::{
    ipc_connect, read_frame_bounded, write_frame, IpcEndpoint, IpcServer, IpcStream,
};
use anyhow::{bail, Context, Result};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_WAKE_TIMEOUT: Duration = Duration::from_millis(100);
const ACCEPT_ERROR_RETRY_DELAY: Duration = Duration::from_millis(20);

/// Configuration used to start a local `aishield-daemon` instance.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub endpoint: IpcEndpoint,
    pub db_path: PathBuf,
    pub quarantine_dir: PathBuf,
    pub watch_dirs: Vec<PathBuf>,
    pub judge_config: Option<LlmConfig>,
}

/// Handle to a running `aishield-daemon` IPC server.
pub struct DaemonHandle {
    endpoint: IpcEndpoint,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl DaemonHandle {
    /// Returns the local IPC endpoint the daemon is listening on.
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Signals the daemon accept loop to stop.
    pub fn shutdown(&self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            wake_accept_loop(&self.endpoint);
        }
    }

    /// Signals shutdown and waits for the daemon accept loop and workers to exit.
    pub fn join(mut self) -> Result<()> {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon accept thread panicked"))?;
        }
        Ok(())
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

struct DaemonState {
    endpoint: IpcEndpoint,
    pipeline: ScannerPipeline,
    storage: Mutex<Storage>,
    alerts: AlertQueue,
    quarantine_dir: PathBuf,
    model_configured: bool,
    shutdown: Arc<AtomicBool>,
}

fn wake_accept_loop(endpoint: &IpcEndpoint) {
    let _ = ipc_connect(endpoint, SHUTDOWN_WAKE_TIMEOUT);
}

fn configure_stream_timeouts(stream: &IpcStream, timeout: Duration) -> std::io::Result<()> {
    if timeout.is_zero() {
        return Ok(());
    }
    if let Err(err) = stream.set_read_timeout(Some(timeout)) {
        if err.kind() != ErrorKind::Unsupported {
            return Err(err);
        }
    }
    if let Err(err) = stream.set_write_timeout(Some(timeout)) {
        if err.kind() != ErrorKind::Unsupported {
            return Err(err);
        }
    }
    Ok(())
}

fn is_transient_accept_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io_err| {
            matches!(
                io_err.kind(),
                ErrorKind::WouldBlock
                    | ErrorKind::Interrupted
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
            )
        })
    })
}

fn requires_alert(decision: Decision) -> bool {
    matches!(
        decision,
        Decision::AskUser | Decision::Block | Decision::Quarantine
    )
}

fn build_pipeline(judge_config: Option<LlmConfig>) -> Result<(ScannerPipeline, bool)> {
    match judge_config {
        Some(cfg) => {
            let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
            let provider = OpenAiCompatProvider::new(cfg)?;
            let judge = LocalModelJudge::new(Box::new(provider), timeout);
            Ok((ScannerPipeline::default_mvp(Some(judge)), true))
        }
        None => Ok((ScannerPipeline::default_mvp(None), false)),
    }
}

/// Starts the local IPC daemon server in a background thread and returns its handle.
pub fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle> {
    let storage = Storage::open(&config.db_path)
        .with_context(|| format!("failed to open daemon storage at {}", config.db_path.display()))?;
    let (pipeline, model_configured) = build_pipeline(config.judge_config)?;

    let server = IpcServer::bind(&config.endpoint).with_context(|| {
        format!(
            "failed to bind daemon IPC endpoint {}",
            config.endpoint
        )
    })?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let state = Arc::new(DaemonState {
        endpoint: config.endpoint.clone(),
        pipeline,
        storage: Mutex::new(storage),
        alerts: AlertQueue::new(),
        quarantine_dir: config.quarantine_dir,
        model_configured,
        shutdown: Arc::clone(&shutdown),
    });

    let accept_state = Arc::clone(&state);
    let accept_thread = std::thread::Builder::new()
        .name("aishield-daemon-accept".to_string())
        .spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !accept_state.shutdown.load(Ordering::Acquire) {
                match server.accept() {
                    Ok(stream) => {
                        if accept_state.shutdown.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        workers.retain(|h| !h.is_finished());
                        let worker_state = Arc::clone(&accept_state);
                        if let Ok(handle) = std::thread::Builder::new()
                            .name("aishield-daemon-client".to_string())
                            .spawn(move || handle_client(stream, worker_state))
                        {
                            workers.push(handle);
                        }
                    }
                    Err(err) if is_transient_accept_error(&err) => {
                        std::thread::sleep(ACCEPT_ERROR_RETRY_DELAY);
                    }
                    Err(_) => {
                        break;
                    }
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        })
        .context("failed to spawn daemon accept thread")?;

    Ok(DaemonHandle {
        endpoint: config.endpoint,
        shutdown,
        accept_thread: Some(accept_thread),
    })
}

/// Connects to a running daemon at `endpoint`, sends one request, and waits for its response.
pub fn send_request(
    endpoint: &IpcEndpoint,
    req: &DaemonRequest,
    timeout: Duration,
) -> Result<DaemonResponse> {
    let mut stream = ipc_connect(endpoint, timeout)
        .with_context(|| format!("failed to connect to daemon at {endpoint}"))?;
    configure_stream_timeouts(&stream, timeout)
        .context("failed configuring client IPC stream timeouts")?;

    let payload = serde_json::to_string(req).context("failed to serialize daemon request")?;
    write_frame(&mut stream, &payload).context("failed to send daemon request")?;

    let line = read_frame_bounded(&mut stream)
        .context("failed to read daemon response")?
        .context("daemon closed IPC connection without responding")?;
    let response: DaemonResponse =
        serde_json::from_str(&line).context("failed to deserialize daemon response")?;
    Ok(response)
}

fn handle_client(mut stream: IpcStream, state: Arc<DaemonState>) {
    if configure_stream_timeouts(&stream, DEFAULT_IO_TIMEOUT).is_err() {
        return;
    }

    let (response, should_wake_shutdown) = match read_frame_bounded(&mut stream) {
        Ok(None) => return,
        Ok(Some(line)) => match serde_json::from_str::<DaemonRequest>(&line) {
            Ok(req) => {
                let is_shutdown = matches!(req, DaemonRequest::Shutdown);
                (dispatch_request(req, &state), is_shutdown)
            }
            Err(err) => (
                DaemonResponse::Error {
                    message: format!("invalid request: {err}"),
                },
                false,
            ),
        },
        Err(err) => (
            DaemonResponse::Error {
                message: format!("invalid IPC frame: {err}"),
            },
            false,
        ),
    };

    if let Ok(json) = serde_json::to_string(&response) {
        let _ = write_frame(&mut stream, &json);
    }
    drop(stream);

    if should_wake_shutdown {
        wake_accept_loop(&state.endpoint);
    }
}

fn dispatch_request(req: DaemonRequest, state: &DaemonState) -> DaemonResponse {
    match req {
        DaemonRequest::Ping => DaemonResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_string(),
            model_configured: state.model_configured,
        },
        DaemonRequest::ScanPath { path, deep, source } => {
            let result = {
                let Ok(storage) = state.storage.lock() else {
                    return DaemonResponse::Error {
                        message: "daemon storage mutex poisoned".to_string(),
                    };
                };
                state.pipeline.scan_path(&path, Some(&storage), &source, deep)
            };
            match result {
                Ok(report) => {
                    if requires_alert(report.decision) {
                        state.alerts.push(source, report.clone());
                    }
                    DaemonResponse::ScanResult(report)
                }
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::EvaluateToolCall {
            agent,
            tool_name,
            args_json,
            cwd,
        } => {
            let source = "hook_tool_call";
            let result = {
                let Ok(storage) = state.storage.lock() else {
                    return DaemonResponse::Error {
                        message: "daemon storage mutex poisoned".to_string(),
                    };
                };
                state.pipeline.scan_tool_call(
                    &agent,
                    &tool_name,
                    &args_json,
                    cwd.as_deref(),
                    Some(&storage),
                    source,
                )
            };
            match result {
                Ok(report) => {
                    if requires_alert(report.decision) {
                        state.alerts.push(source, report.clone());
                    }
                    DaemonResponse::ScanResult(report)
                }
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::EvaluateCommand { raw, cwd } => {
            let source = "hook_command";
            let result = {
                let Ok(storage) = state.storage.lock() else {
                    return DaemonResponse::Error {
                        message: "daemon storage mutex poisoned".to_string(),
                    };
                };
                state
                    .pipeline
                    .scan_command(&raw, cwd.as_deref(), Some(&storage), source)
            };
            match result {
                Ok(report) => {
                    if requires_alert(report.decision) {
                        state.alerts.push(source, report.clone());
                    }
                    DaemonResponse::ScanResult(report)
                }
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::PendingAlerts => DaemonResponse::Alerts(state.alerts.list_pending()),
        DaemonRequest::ResolveAlert { alert_id, action } => {
            match resolve_alert(state, alert_id, action) {
                Ok(()) => DaemonResponse::Resolved { alert_id, action },
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        DaemonRequest::Shutdown => {
            state.shutdown.store(true, Ordering::SeqCst);
            DaemonResponse::Ack
        }
    }
}

fn resolve_alert(state: &DaemonState, alert_id: u64, action: AlertAction) -> Result<()> {
    let Some(alert) = state.alerts.take(alert_id) else {
        bail!("pending alert {alert_id} not found");
    };

    match action {
        AlertAction::AllowOnce => Ok(()),
        AlertAction::TrustCurrentHash => {
            if let Some(sha) = &alert.report.sha256 {
                let storage = state
                    .storage
                    .lock()
                    .map_err(|_| anyhow::anyhow!("daemon storage mutex poisoned"))?;
                storage.trust_set(
                    Path::new(&alert.report.target),
                    sha,
                    "allow",
                    "resolved via daemon",
                )?;
            }
            Ok(())
        }
        AlertAction::Quarantine => {
            let target_path = Path::new(&alert.report.target);
            let is_regular_file = alert.report.sha256.is_some()
                && std::fs::symlink_metadata(target_path)
                    .map(|m| !m.file_type().is_symlink() && m.is_file())
                    .unwrap_or(false);
            if is_regular_file {
                let reason_json = serde_json::to_string(&serde_json::json!({
                    "alert_id": alert.id,
                    "source": alert.source,
                    "findings": alert.report.findings,
                }))?;
                let storage = state
                    .storage
                    .lock()
                    .map_err(|_| anyhow::anyhow!("daemon storage mutex poisoned"))?;
                storage.quarantine_file(target_path, &state.quarantine_dir, &reason_json)?;
            }
            Ok(())
        }
        AlertAction::Block => {
            if let Some(sha) = &alert.report.sha256 {
                let storage = state
                    .storage
                    .lock()
                    .map_err(|_| anyhow::anyhow!("daemon storage mutex poisoned"))?;
                storage.trust_set(
                    Path::new(&alert.report.target),
                    sha,
                    "block",
                    "blocked via daemon",
                )?;
            }
            Ok(())
        }
    }
}
