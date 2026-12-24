use crate::alerts::AlertQueue;
use crate::managed_llm::{ManagedLlmConfig, ManagedLlmStatus, ManagedLlmSupervisor};
use crate::protocol::{AlertAction, DaemonRequest, DaemonResponse};
use crate::watcher::{start_watcher, WatcherHandle, DEFAULT_DEBOUNCE};
use aishield_core::llm::{LlmConfig, LocalModelJudge, OpenAiCompatProvider};
use aishield_core::{Decision, ScanReport, ScannerPipeline, Storage};
use aishield_platform::{
    ipc_connect, read_frame_bounded, write_frame, IpcEndpoint, IpcServer, IpcStream,
    MAX_IPC_FRAME_BYTES,
};
use anyhow::{bail, Context, Result};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_WAKE_TIMEOUT: Duration = Duration::from_millis(100);
const ACCEPT_ERROR_RETRY_DELAY: Duration = Duration::from_millis(20);
const MAX_ACTIVE_WORKERS: usize = 32;
const MAX_SCAN_SOURCE_CHARS: usize = 128;
const MAX_AUDIT_LIST_LIMIT: usize = 500;
const MIN_REAP_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_REAP_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Configuration used to start a local `aishield-daemon` instance.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub endpoint: IpcEndpoint,
    pub db_path: PathBuf,
    pub quarantine_dir: PathBuf,
    pub watch_dirs: Vec<PathBuf>,
    pub judge_config: Option<LlmConfig>,
    pub managed_llm: Option<ManagedLlmConfig>,
}

/// Handle to a running `aishield-daemon` IPC server.
pub struct DaemonHandle {
    endpoint: IpcEndpoint,
    shutdown: Arc<AtomicBool>,
    accept_exited: Arc<AtomicBool>,
    accept_error: Arc<Mutex<Option<String>>>,
    watcher: Option<WatcherHandle>,
    accept_thread: Option<JoinHandle<()>>,
    reaper_stop: Option<SyncSender<()>>,
    reaper_thread: Option<JoinHandle<()>>,
    managed_llm: Option<Arc<ManagedLlmSupervisor>>,
}

impl DaemonHandle {
    /// Returns the local IPC endpoint the daemon is listening on.
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Signals the daemon accept loop, filesystem watcher, and managed model to stop.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(watcher) = &self.watcher {
            watcher.stop();
        }
        if let Some(tx) = &self.reaper_stop {
            let _ = tx.try_send(());
        }
        if !self.accept_exited.load(Ordering::SeqCst) {
            wake_accept_loop(&self.endpoint);
        }
        if let Some(managed) = &self.managed_llm {
            let _ = managed.stop();
        }
    }

    /// Signals shutdown and waits for the watcher, daemon accept loop, and workers to exit.
    pub fn join(mut self) -> Result<()> {
        self.shutdown();
        if let Some(watcher) = self.watcher.take() {
            watcher.join()?;
        }
        if let Some(handle) = self.accept_thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon accept thread panicked"))?;
        }
        if let Some(handle) = self.reaper_thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon managed-llm reaper thread panicked"))?;
        }
        if let Some(managed) = &self.managed_llm {
            let _ = managed.stop();
        }
        Ok(())
    }

    /// Waits for the daemon accept loop to exit (e.g., after `DaemonRequest::Shutdown`),
    /// then stops and joins the filesystem watcher before returning.
    pub fn wait(mut self) -> Result<()> {
        if let Some(handle) = self.accept_thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon accept thread panicked"))?;
        }
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(tx) = &self.reaper_stop {
            let _ = tx.try_send(());
        }
        if let Some(watcher) = self.watcher.take() {
            watcher.stop();
            watcher.join()?;
        }
        if let Some(handle) = self.reaper_thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon managed-llm reaper thread panicked"))?;
        }
        if let Some(managed) = &self.managed_llm {
            let _ = managed.stop();
        }
        if let Some(err) = self
            .accept_error
            .lock()
            .map_err(|_| anyhow::anyhow!("daemon accept_error mutex poisoned"))?
            .take()
        {
            bail!("daemon accept loop failed: {err}");
        }
        Ok(())
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.reaper_thread.take() {
            let _ = handle.join();
        }
        if let Some(managed) = &self.managed_llm {
            let _ = managed.stop();
        }
    }
}

struct DaemonState {
    endpoint: IpcEndpoint,
    db_path: PathBuf,
    pipeline: ScannerPipeline,
    storage: Mutex<Storage>,
    alerts: AlertQueue,
    quarantine_dir: PathBuf,
    model_configured: bool,
    managed_llm: Option<Arc<ManagedLlmSupervisor>>,
    shutdown: Arc<AtomicBool>,
    accept_exited: Arc<AtomicBool>,
    accept_error: Arc<Mutex<Option<String>>>,
    active_workers: Arc<AtomicUsize>,
}

/// RAII guard that ensures `accept_exited` is marked `true` when the accept loop returns.
struct AcceptExitGuard {
    accept_exited: Arc<AtomicBool>,
}

impl Drop for AcceptExitGuard {
    fn drop(&mut self) {
        self.accept_exited.store(true, Ordering::SeqCst);
    }
}

/// RAII guard tracking an active IPC worker thread slot against `MAX_ACTIVE_WORKERS`.
struct WorkerSlotGuard {
    active_workers: Arc<AtomicUsize>,
}

impl WorkerSlotGuard {
    fn try_acquire(active_workers: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = active_workers.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match active_workers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active_workers: Arc::clone(active_workers),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for WorkerSlotGuard {
    fn drop(&mut self) {
        self.active_workers.fetch_sub(1, Ordering::AcqRel);
    }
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
    let managed_idle_timeout = config.managed_llm.as_ref().map(|c| c.idle_timeout);
    let managed_llm = config
        .managed_llm
        .map(|cfg| Arc::new(ManagedLlmSupervisor::new(cfg)));

    let server = IpcServer::bind(&config.endpoint).with_context(|| {
        format!(
            "failed to bind daemon IPC endpoint {}",
            config.endpoint
        )
    })?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let accept_exited = Arc::new(AtomicBool::new(false));
    let accept_error = Arc::new(Mutex::new(None));
    let active_workers = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(DaemonState {
        endpoint: config.endpoint.clone(),
        db_path: config.db_path,
        pipeline,
        storage: Mutex::new(storage),
        alerts: AlertQueue::new(),
        quarantine_dir: config.quarantine_dir,
        model_configured,
        managed_llm: managed_llm.clone(),
        shutdown: Arc::clone(&shutdown),
        accept_exited: Arc::clone(&accept_exited),
        accept_error: Arc::clone(&accept_error),
        active_workers,
    });

    let watcher = if config.watch_dirs.is_empty() {
        None
    } else {
        let watch_state = Arc::clone(&state);
        Some(
            start_watcher(config.watch_dirs, DEFAULT_DEBOUNCE, move |path| {
                if watch_state.shutdown.load(Ordering::SeqCst) {
                    return;
                }
                if path == watch_state.db_path || path.starts_with(&watch_state.quarantine_dir) {
                    return;
                }
                // Open a short-lived Storage handle so `state.storage` is never held across scan/LLM.
                let Ok(store) = Storage::open(&watch_state.db_path) else {
                    return;
                };
                if let Ok(report) = watch_state
                    .pipeline
                    .scan_path(&path, Some(&store), "watch", false)
                {
                    if requires_alert(report.decision) {
                        watch_state.alerts.push("watch", report);
                    }
                }
            })
            .context("failed to start daemon filesystem watcher")?,
        )
    };

    let (reaper_stop, reaper_thread) = if let Some(managed) = managed_llm.clone() {
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        let reaper_shutdown = Arc::clone(&shutdown);
        let poll_interval = managed_idle_timeout
            .unwrap_or(MAX_REAP_POLL_INTERVAL)
            .clamp(MIN_REAP_POLL_INTERVAL, MAX_REAP_POLL_INTERVAL);
        let handle = std::thread::Builder::new()
            .name("aishield-daemon-managed-reaper".to_string())
            .spawn(move || {
                while !reaper_shutdown.load(Ordering::SeqCst) {
                    match rx.recv_timeout(poll_interval) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {
                            if reaper_shutdown.load(Ordering::SeqCst) {
                                break;
                            }
                            let _ = managed.reap_if_idle(Instant::now());
                        }
                    }
                }
            })
            .context("failed to spawn daemon managed-llm reaper thread")?;
        (Some(tx), Some(handle))
    } else {
        (None, None)
    };

    let accept_state = Arc::clone(&state);
    let accept_thread = std::thread::Builder::new()
        .name("aishield-daemon-accept".to_string())
        .spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            let exit_guard = AcceptExitGuard {
                accept_exited: Arc::clone(&accept_state.accept_exited),
            };
            while !accept_state.shutdown.load(Ordering::SeqCst) {
                match server.accept() {
                    Ok(mut stream) => {
                        if accept_state.shutdown.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        workers.retain(|h| !h.is_finished());
                        let Some(slot_guard) = WorkerSlotGuard::try_acquire(
                            &accept_state.active_workers,
                            MAX_ACTIVE_WORKERS,
                        ) else {
                            let _ = configure_stream_timeouts(&stream, SHUTDOWN_WAKE_TIMEOUT);
                            if let Ok(json) = serde_json::to_string(&DaemonResponse::Error {
                                message: "daemon busy: max concurrent connections reached"
                                    .to_string(),
                            }) {
                                let _ = write_frame(&mut stream, &json);
                            }
                            drop(stream);
                            continue;
                        };
                        let worker_state = Arc::clone(&accept_state);
                        if let Ok(handle) = std::thread::Builder::new()
                            .name("aishield-daemon-client".to_string())
                            .spawn(move || {
                                let _slot_guard = slot_guard;
                                handle_client(stream, worker_state);
                            })
                        {
                            workers.push(handle);
                        }
                    }
                    Err(err) if is_transient_accept_error(&err) => {
                        std::thread::sleep(ACCEPT_ERROR_RETRY_DELAY);
                    }
                    Err(err) => {
                        if !accept_state.shutdown.load(Ordering::SeqCst) {
                            let msg = format!("{err:#}");
                            eprintln!("aishield daemon accept error: {msg}");
                            if let Ok(mut guard) = accept_state.accept_error.lock() {
                                *guard = Some(msg);
                            }
                        }
                        break;
                    }
                }
            }
            drop(exit_guard);
            for worker in workers {
                let _ = worker.join();
            }
        })
        .context("failed to spawn daemon accept thread")?;

    Ok(DaemonHandle {
        endpoint: config.endpoint,
        shutdown,
        accept_exited,
        accept_error,
        watcher,
        accept_thread: Some(accept_thread),
        reaper_stop,
        reaper_thread,
        managed_llm,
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

    let json = serialize_response_bounded(response).unwrap_or_else(|err| {
        serde_json::to_string(&DaemonResponse::Error {
            message: format!("failed to serialize daemon response: {err}"),
        })
        .unwrap_or_else(|_| r#"{"op":"error","message":"internal serialization error"}"#.to_string())
    });
    let _ = write_frame(&mut stream, &json);
    drop(stream);

    if should_wake_shutdown && !state.accept_exited.load(Ordering::SeqCst) {
        wake_accept_loop(&state.endpoint);
    }
}

fn serialize_list_bounded<T: Clone>(
    items: Vec<T>,
    keep_suffix: bool,
    wrap: fn(Vec<T>) -> DaemonResponse,
    extract: fn(DaemonResponse) -> Vec<T>,
) -> Result<String> {
    let full = wrap(items);
    let json = serde_json::to_string(&full)?;
    if json.len() <= MAX_IPC_FRAME_BYTES {
        return Ok(json);
    }

    let items = extract(full);
    if keep_suffix {
        // Drop oldest items from the front (retaining the newest suffix) until it fits.
        let mut lo = 1usize;
        let mut hi = items.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let candidate = wrap(items[mid..].to_vec());
            if serde_json::to_string(&candidate)?.len() <= MAX_IPC_FRAME_BYTES {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        serde_json::to_string(&wrap(items[lo..].to_vec())).map_err(Into::into)
    } else {
        // Storage queries return newest-first (ORDER BY id DESC): keep the newest prefix.
        let mut lo = 0usize;
        let mut hi = items.len().saturating_sub(1);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let candidate = wrap(items[..mid].to_vec());
            if serde_json::to_string(&candidate)?.len() <= MAX_IPC_FRAME_BYTES {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        serde_json::to_string(&wrap(items[..lo].to_vec())).map_err(Into::into)
    }
}

fn serialize_response_bounded(response: DaemonResponse) -> Result<String> {
    match response {
        DaemonResponse::Alerts(alerts) => serialize_list_bounded(
            alerts,
            true,
            DaemonResponse::Alerts,
            |resp| match resp {
                DaemonResponse::Alerts(v) => v,
                _ => unreachable!(),
            },
        ),
        DaemonResponse::QuarantineItems(items) => serialize_list_bounded(
            items,
            false,
            DaemonResponse::QuarantineItems,
            |resp| match resp {
                DaemonResponse::QuarantineItems(v) => v,
                _ => unreachable!(),
            },
        ),
        DaemonResponse::TrustEntries(entries) => serialize_list_bounded(
            entries,
            false,
            DaemonResponse::TrustEntries,
            |resp| match resp {
                DaemonResponse::TrustEntries(v) => v,
                _ => unreachable!(),
            },
        ),
        DaemonResponse::AuditRecords(records) => serialize_list_bounded(
            records,
            false,
            DaemonResponse::AuditRecords,
            |resp| match resp {
                DaemonResponse::AuditRecords(v) => v,
                _ => unreachable!(),
            },
        ),
        other => {
            let json = serde_json::to_string(&other)?;
            if json.len() <= MAX_IPC_FRAME_BYTES {
                return Ok(json);
            }
            let err_resp = DaemonResponse::Error {
                message: format!(
                    "daemon response exceeds maximum IPC frame size of {MAX_IPC_FRAME_BYTES} bytes"
                ),
            };
            serde_json::to_string(&err_resp).map_err(Into::into)
        }
    }
}

fn finish_runtime_scan(
    state: &DaemonState,
    source: &str,
    result: Result<ScanReport>,
) -> DaemonResponse {
    let report = match result {
        Ok(report) => report,
        Err(err) => {
            return DaemonResponse::Error {
                message: err.to_string(),
            };
        }
    };

    {
        let Ok(storage) = state.storage.lock() else {
            return DaemonResponse::Error {
                message: "daemon storage mutex poisoned".to_string(),
            };
        };
        if let Err(err) = storage.audit_record(source, &report) {
            return DaemonResponse::Error {
                message: err.to_string(),
            };
        }
    }

    if requires_alert(report.decision) {
        state.alerts.push(source, report.clone());
    }
    DaemonResponse::ScanResult(report)
}

fn with_storage_response<F>(state: &DaemonState, op: F) -> DaemonResponse
where
    F: FnOnce(&Storage) -> Result<DaemonResponse>,
{
    let Ok(storage) = state.storage.lock() else {
        return DaemonResponse::Error {
            message: "daemon storage mutex poisoned".to_string(),
        };
    };
    match op(&storage) {
        Ok(resp) => resp,
        Err(err) => DaemonResponse::Error {
            message: err.to_string(),
        },
    }
}

fn dispatch_request(req: DaemonRequest, state: &DaemonState) -> DaemonResponse {
    match req {
        DaemonRequest::Ping => DaemonResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_string(),
            model_configured: state.model_configured,
        },
        DaemonRequest::ScanPath { path, deep, source } => {
            if source.chars().count() > MAX_SCAN_SOURCE_CHARS {
                return DaemonResponse::Error {
                    message: format!(
                        "scan source exceeds maximum length of {MAX_SCAN_SOURCE_CHARS} characters"
                    ),
                };
            }
            let storage = match Storage::open(&state.db_path) {
                Ok(s) => s,
                Err(err) => {
                    return DaemonResponse::Error {
                        message: err.to_string(),
                    };
                }
            };
            match state.pipeline.scan_path(&path, Some(&storage), &source, deep) {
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
            let result = state.pipeline.scan_tool_call(
                &agent,
                &tool_name,
                &args_json,
                cwd.as_deref(),
                None,
                source,
            );
            finish_runtime_scan(state, source, result)
        }
        DaemonRequest::EvaluateCommand { raw, cwd } => {
            let source = "hook_command";
            let result = state
                .pipeline
                .scan_command(&raw, cwd.as_deref(), None, source);
            finish_runtime_scan(state, source, result)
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
        DaemonRequest::ListQuarantine => with_storage_response(state, |storage| {
            Ok(DaemonResponse::QuarantineItems(storage.quarantine_list()?))
        }),
        DaemonRequest::RestoreQuarantine { id } => with_storage_response(state, |storage| {
            let path = storage.quarantine_restore(id)?;
            Ok(DaemonResponse::Restored {
                id,
                path: path.to_string_lossy().into_owned(),
            })
        }),
        DaemonRequest::ListTrust => with_storage_response(state, |storage| {
            Ok(DaemonResponse::TrustEntries(storage.trust_list()?))
        }),
        DaemonRequest::RevokeTrust { id } => with_storage_response(state, |storage| {
            if storage.trust_revoke(id)? {
                Ok(DaemonResponse::Ack)
            } else {
                Ok(DaemonResponse::Error {
                    message: format!("trust entry {id} not found"),
                })
            }
        }),
        DaemonRequest::ListAudit { limit } => {
            let bounded_limit = limit.clamp(1, MAX_AUDIT_LIST_LIMIT);
            with_storage_response(state, |storage| {
                Ok(DaemonResponse::AuditRecords(
                    storage.audit_recent(bounded_limit)?,
                ))
            })
        }
        DaemonRequest::ManagedModelStatus => match &state.managed_llm {
            Some(managed) => {
                let _ = managed.reap_if_idle(Instant::now());
                DaemonResponse::ManagedModel(managed.status())
            }
            None => DaemonResponse::ManagedModel(ManagedLlmStatus::unconfigured()),
        },
        DaemonRequest::StartManagedModel => match &state.managed_llm {
            Some(managed) => match managed.ensure_started() {
                Ok(status) => DaemonResponse::ManagedModel(status),
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            },
            None => DaemonResponse::Error {
                message: "managed local model is not configured".to_string(),
            },
        },
        DaemonRequest::StopManagedModel => match &state.managed_llm {
            Some(managed) => match managed.stop() {
                Ok(status) => DaemonResponse::ManagedModel(status),
                Err(err) => DaemonResponse::Error {
                    message: err.to_string(),
                },
            },
            None => DaemonResponse::Error {
                message: "managed local model is not configured".to_string(),
            },
        },
        DaemonRequest::ProbeLocalModels { llm_url } => {
            let provider = match OpenAiCompatProvider::new(LlmConfig {
                base_url: llm_url.clone(),
                model: String::new(),
                timeout_secs: 5,
                allow_non_loopback: false,
            }) {
                Ok(p) => p,
                Err(err) => {
                    return DaemonResponse::Error {
                        message: err.to_string(),
                    };
                }
            };
            match provider.probe_models() {
                Ok(models) => DaemonResponse::LocalModels {
                    endpoint: llm_url,
                    models,
                },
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
    let Some(alert) = state.alerts.peek(alert_id) else {
        bail!("pending alert {alert_id} not found");
    };

    match action {
        AlertAction::AllowOnce => {}
        AlertAction::TrustCurrentHash => {
            let Some(sha) = alert.report.sha256.as_deref() else {
                bail!("cannot trust alert {alert_id}: report has no SHA-256 hash");
            };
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
        AlertAction::Quarantine => {
            let Some(expected_sha) = alert.report.sha256.as_deref() else {
                bail!("cannot quarantine alert {alert_id}: report has no SHA-256 hash");
            };
            let target_path = Path::new(&alert.report.target);
            let reason_json = serde_json::to_string(&serde_json::json!({
                "alert_id": alert.id,
                "source": alert.source,
                "findings": alert.report.findings,
            }))?;
            let storage = state
                .storage
                .lock()
                .map_err(|_| anyhow::anyhow!("daemon storage mutex poisoned"))?;
            storage.quarantine_file_with_expected_sha(
                target_path,
                &state.quarantine_dir,
                &reason_json,
                Some(expected_sha),
            )?;
        }
        AlertAction::Block => {
            let Some(sha) = alert.report.sha256.as_deref() else {
                bail!("cannot block alert {alert_id}: report has no SHA-256 hash");
            };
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
    }

    if state.alerts.remove(alert_id).is_none() {
        bail!("pending alert {alert_id} not found");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::PendingAlert;
    use aishield_core::{ModelStatus, Severity};

    fn dummy_alert(id: u64, target_len: usize) -> PendingAlert {
        PendingAlert {
            id,
            created_at: "2026-12-24T00:00:00Z".to_string(),
            source: "test".to_string(),
            report: ScanReport {
                target: "x".repeat(target_len),
                sha256: Some("abc".to_string()),
                trusted_cache_hit: false,
                layer0_severity: Severity::High,
                final_severity: Severity::High,
                decision: Decision::AskUser,
                model_status: ModelStatus::Skipped,
                model_judgment: None,
                findings: Vec::new(),
            },
        }
    }

    #[test]
    fn serialize_response_bounded_trims_oldest_alerts_and_errors_on_oversized_non_alert() {
        // 3 alerts of ~400 KB each (~1.2 MB total > 1 MiB); keeping the newest 2 fits.
        let alerts = vec![
            dummy_alert(1, 400 * 1024),
            dummy_alert(2, 400 * 1024),
            dummy_alert(3, 400 * 1024),
        ];
        let json = serialize_response_bounded(DaemonResponse::Alerts(alerts)).unwrap();
        assert!(json.len() <= MAX_IPC_FRAME_BYTES);
        let decoded: DaemonResponse = serde_json::from_str(&json).unwrap();
        match decoded {
            DaemonResponse::Alerts(kept) => {
                let ids: Vec<u64> = kept.iter().map(|a| a.id).collect();
                assert_eq!(ids, vec![2, 3]);
            }
            other => panic!("expected Alerts, got {other:?}"),
        }

        // Oversized non-alert response converts to DaemonResponse::Error instead of failing write_frame.
        let oversized_scan = DaemonResponse::ScanResult(dummy_alert(1, MAX_IPC_FRAME_BYTES + 100).report);
        let err_json = serialize_response_bounded(oversized_scan).unwrap();
        assert!(err_json.len() <= MAX_IPC_FRAME_BYTES);
        let err_decoded: DaemonResponse = serde_json::from_str(&err_json).unwrap();
        assert!(matches!(err_decoded, DaemonResponse::Error { .. }));
    }

    #[test]
    fn serialize_response_bounded_trims_storage_lists_keeping_newest_prefix() {
        use aishield_core::storage::{AuditRecord, QuarantineItem, TrustEntry};

        let pad = "p".repeat(400 * 1024);

        // Storage queries are newest-first (ORDER BY id DESC: [3, 2, 1]).
        let quarantine = vec![3, 2, 1]
            .into_iter()
            .map(|id| QuarantineItem {
                id,
                original_path: pad.clone(),
                vault_path: "/vault/x".to_string(),
                sha256: "abc".to_string(),
                reason_json: "{}".to_string(),
                quarantined_at: "2026-12-24T00:00:00Z".to_string(),
                restored_at: None,
            })
            .collect();
        let q_json =
            serialize_response_bounded(DaemonResponse::QuarantineItems(quarantine)).unwrap();
        assert!(q_json.len() <= MAX_IPC_FRAME_BYTES);
        match serde_json::from_str::<DaemonResponse>(&q_json).unwrap() {
            DaemonResponse::QuarantineItems(kept) => {
                let ids: Vec<i64> = kept.iter().map(|i| i.id).collect();
                assert_eq!(ids, vec![3, 2]);
            }
            other => panic!("expected QuarantineItems, got {other:?}"),
        }

        let trust = vec![3, 2, 1]
            .into_iter()
            .map(|id| TrustEntry {
                id,
                canonical_path: pad.clone(),
                sha256: "abc".to_string(),
                decision: "allow".to_string(),
                note: "ok".to_string(),
                created_at: "2026-12-24T00:00:00Z".to_string(),
            })
            .collect();
        let t_json = serialize_response_bounded(DaemonResponse::TrustEntries(trust)).unwrap();
        assert!(t_json.len() <= MAX_IPC_FRAME_BYTES);
        match serde_json::from_str::<DaemonResponse>(&t_json).unwrap() {
            DaemonResponse::TrustEntries(kept) => {
                let ids: Vec<i64> = kept.iter().map(|i| i.id).collect();
                assert_eq!(ids, vec![3, 2]);
            }
            other => panic!("expected TrustEntries, got {other:?}"),
        }

        let audit = vec![3, 2, 1]
            .into_iter()
            .map(|id| AuditRecord {
                id,
                timestamp: "2026-12-24T00:00:00Z".to_string(),
                source: "test".to_string(),
                target_path: pad.clone(),
                sha256: Some("abc".to_string()),
                layer0_severity: "low".to_string(),
                final_severity: "low".to_string(),
                model_status: "skipped".to_string(),
                decision: "allow".to_string(),
                findings_json: "[]".to_string(),
            })
            .collect();
        let a_json = serialize_response_bounded(DaemonResponse::AuditRecords(audit)).unwrap();
        assert!(a_json.len() <= MAX_IPC_FRAME_BYTES);
        match serde_json::from_str::<DaemonResponse>(&a_json).unwrap() {
            DaemonResponse::AuditRecords(kept) => {
                let ids: Vec<i64> = kept.iter().map(|i| i.id).collect();
                assert_eq!(ids, vec![3, 2]);
            }
            other => panic!("expected AuditRecords, got {other:?}"),
        }
    }
}
