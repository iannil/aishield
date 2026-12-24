use aishield_core::llm::manifest::{
    validate_sha256_hex, verify_file_sha256, MAX_ARTIFACT_BYTES,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 5 * 60;
/// Default idle timeout before the managed `llama-server` process is stopped (5 minutes).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS);
const LARGE_ARTIFACT_STATUS_CACHE_THRESHOLD: u64 = 16 * 1024 * 1024;
const POST_SPAWN_LIVENESS_WINDOW: Duration = Duration::from_millis(400);
const POST_SPAWN_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[cfg(unix)]
const ALLOWED_CHILD_ENV_VARS: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"];
#[cfg(windows)]
const ALLOWED_CHILD_ENV_VARS: &[&str] = &[
    "PATH",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
];

/// Configuration for the daemon-supervised local `llama-server` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedLlmConfig {
    pub server_bin: PathBuf,
    pub model_path: PathBuf,
    pub expected_server_sha256: String,
    pub expected_model_sha256: String,
    /// Loopback TCP port (`127.0.0.1`). `0` allocates an ephemeral free loopback port on start.
    pub port: u16,
    pub idle_timeout: Duration,
}

impl ManagedLlmConfig {
    /// Creates a config with `port = 0` (ephemeral loopback) and `DEFAULT_IDLE_TIMEOUT`.
    pub fn new(
        server_bin: PathBuf,
        model_path: PathBuf,
        expected_server_sha256: impl Into<String>,
        expected_model_sha256: impl Into<String>,
    ) -> Self {
        Self {
            server_bin,
            model_path,
            expected_server_sha256: expected_server_sha256.into(),
            expected_model_sha256: expected_model_sha256.into(),
            port: 0,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// Lifecycle state of the managed local `llama-server` process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLlmState {
    Unconfigured,
    Stopped,
    Running,
    Error,
}

/// Snapshot of managed `llama-server` readiness, endpoint, and idle configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedLlmStatus {
    pub state: ManagedLlmState,
    pub endpoint: Option<String>,
    pub pid: Option<u32>,
    pub server_ready: bool,
    pub model_ready: bool,
    pub idle_timeout_secs: u64,
}

impl ManagedLlmStatus {
    /// Status returned when no managed local LLM configuration is active.
    pub fn unconfigured() -> Self {
        Self {
            state: ManagedLlmState::Unconfigured,
            endpoint: None,
            pid: None,
            server_ready: false,
            model_ready: false,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT.as_secs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev_ino: (u64, u64),
    expected_sha256: String,
}

struct RunningProcess {
    child: Child,
    endpoint: String,
    last_activity: Instant,
}

struct SupervisorInner {
    config: ManagedLlmConfig,
    process: Option<RunningProcess>,
    last_error: Option<String>,
    server_cache: Option<VerifiedFingerprint>,
    model_cache: Option<VerifiedFingerprint>,
}

/// Supervises an optional local `llama-server` child process bound strictly to `127.0.0.1`.
///
/// Verifies both `server_bin` and `model_path` as regular non-symlink files matching their
/// pinned SHA-256 digests immediately before every spawn, supports lazy start on demand,
/// and terminates + reaps the child after idle timeout, explicit `stop()`, or `Drop`.
pub struct ManagedLlmSupervisor {
    inner: Mutex<SupervisorInner>,
}

impl ManagedLlmSupervisor {
    /// Creates a new supervisor in the `Stopped` state without spawning any child process.
    pub fn new(config: ManagedLlmConfig) -> Self {
        Self {
            inner: Mutex::new(SupervisorInner {
                config,
                process: None,
                last_error: None,
                server_cache: None,
                model_cache: None,
            }),
        }
    }

    /// Verifies both `server_bin` and `model_path` exist as regular non-symlink files and match
    /// their pinned SHA-256 digests without starting the process.
    pub fn verify_artifacts(&self) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("managed LLM supervisor mutex poisoned"))?;
        let res = verify_configured_artifacts(&inner.config);
        match res {
            Ok((srv_fp, mdl_fp)) => {
                inner.server_cache = srv_fp;
                inner.model_cache = mdl_fp;
                inner.last_error = None;
                Ok(())
            }
            Err(err) => {
                inner.server_cache = None;
                inner.model_cache = None;
                inner.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Ensures the managed `llama-server` process is running, verifying both pinned SHA-256
    /// digests before spawning if not already active.
    pub fn ensure_started(&self) -> Result<ManagedLlmStatus> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("managed LLM supervisor mutex poisoned"))?;

        poll_running_child(&mut inner);
        if let Some(proc) = inner.process.as_mut() {
            proc.last_activity = Instant::now();
            inner.last_error = None;
            return Ok(build_status_locked(&mut inner));
        }

        let (srv_fp, mdl_fp) = match verify_configured_artifacts(&inner.config) {
            Ok(fps) => fps,
            Err(err) => {
                inner.server_cache = None;
                inner.model_cache = None;
                inner.last_error = Some(err.to_string());
                return Err(err);
            }
        };
        inner.server_cache = srv_fp;
        inner.model_cache = mdl_fp;

        let port = match resolve_loopback_port(inner.config.port) {
            Ok(p) => p,
            Err(err) => {
                inner.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        let mut cmd = build_llama_command(&inner.config, port);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let wrapped = anyhow::Error::new(err).context(format!(
                    "failed to spawn managed llama-server at {}",
                    inner.config.server_bin.display()
                ));
                inner.last_error = Some(wrapped.to_string());
                return Err(wrapped);
            }
        };

        let liveness_deadline = Instant::now() + POST_SPAWN_LIVENESS_WINDOW;
        loop {
            std::thread::sleep(POST_SPAWN_POLL_INTERVAL);
            match child.try_wait() {
                Ok(None) => {
                    if Instant::now() >= liveness_deadline {
                        break;
                    }
                }
                Ok(Some(exit_status)) => {
                    inner.process = None;
                    inner.last_error = None;
                    bail!(
                        "managed llama-server exited immediately after spawn with status {exit_status}"
                    );
                }
                Err(err) => {
                    let _ = terminate_and_reap(&mut child);
                    inner.process = None;
                    let wrapped = anyhow::Error::new(err)
                        .context("failed checking post-spawn managed llama-server liveness");
                    inner.last_error = Some(wrapped.to_string());
                    return Err(wrapped);
                }
            }
        }

        let endpoint = format!("http://127.0.0.1:{port}/v1");
        inner.process = Some(RunningProcess {
            child,
            endpoint,
            last_activity: Instant::now(),
        });
        inner.last_error = None;

        Ok(build_status_locked(&mut inner))
    }

    /// Alias for [`Self::ensure_started`].
    pub fn start(&self) -> Result<ManagedLlmStatus> {
        self.ensure_started()
    }

    /// Resets the idle timer if the managed `llama-server` process is running.
    pub fn touch_activity(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(proc) = inner.process.as_mut() {
                proc.last_activity = Instant::now();
            }
        }
    }

    /// Stops and reaps the child process if it has been idle for at least `idle_timeout`.
    /// Returns `Ok(true)` if an idle running child was terminated and reaped.
    pub fn reap_if_idle(&self, now: Instant) -> Result<bool> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("managed LLM supervisor mutex poisoned"))?;

        poll_running_child(&mut inner);
        let Some(proc) = inner.process.as_ref() else {
            return Ok(false);
        };

        if now.saturating_duration_since(proc.last_activity) < inner.config.idle_timeout {
            return Ok(false);
        }

        if let Some(proc) = inner.process.as_mut() {
            terminate_and_reap(&mut proc.child)?;
        }
        inner.process = None;
        inner.last_error = None;
        Ok(true)
    }

    /// Stops and reaps the managed child process if running and returns the updated status.
    pub fn stop(&self) -> Result<ManagedLlmStatus> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("managed LLM supervisor mutex poisoned"))?;

        if let Some(proc) = inner.process.as_mut() {
            terminate_and_reap(&mut proc.child)?;
        }
        inner.process = None;
        inner.last_error = None;
        Ok(build_status_locked(&mut inner))
    }

    /// Returns the current lifecycle status and readiness flags.
    pub fn status(&self) -> ManagedLlmStatus {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        poll_running_child(&mut inner);
        build_status_locked(&mut inner)
    }

    /// Returns the most recent spawn or verification error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_error
            .clone()
    }
}

impl Drop for ManagedLlmSupervisor {
    fn drop(&mut self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(mut proc) = inner.process.take() {
            let _ = terminate_and_reap(&mut proc.child);
        }
    }
}

fn build_llama_command(config: &ManagedLlmConfig, port: u16) -> Command {
    let mut cmd = Command::new(&config.server_bin);
    cmd.env_clear();
    for key in ALLOWED_CHILD_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--model")
        .arg(&config.model_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn resolve_loopback_port(configured_port: u16) -> Result<u16> {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], configured_port)))
        .with_context(|| {
            if configured_port == 0 {
                "failed to bind ephemeral 127.0.0.1:0 port for managed llama-server".to_string()
            } else {
                format!(
                    "managed llama-server loopback port 127.0.0.1:{configured_port} is unavailable"
                )
            }
        })?;
    let port = listener
        .local_addr()
        .context("failed to read bound loopback port")?
        .port();
    drop(listener);
    if port == 0 {
        bail!("loopback port allocator returned 0");
    }
    Ok(port)
}

#[cfg(unix)]
fn verify_unix_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat artifact permissions {}", path.display()))?;
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        bail!(
            "refusing group/world-writable artifact (mode {:o}): {}",
            mode & 0o7777,
            path.display()
        );
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("stat artifact parent directory {}", parent.display()))?;
    if dir_meta.file_type().is_symlink() {
        bail!("refusing symlink parent directory: {}", parent.display());
    }
    let dir_mode = dir_meta.permissions().mode();
    if (dir_mode & 0o022 != 0) && (dir_mode & 0o1000 == 0) {
        bail!(
            "refusing group/world-writable parent directory without sticky bit (mode {:o}): {}",
            dir_mode & 0o7777,
            parent.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_unix_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn verify_configured_artifacts(
    config: &ManagedLlmConfig,
) -> Result<(Option<VerifiedFingerprint>, Option<VerifiedFingerprint>)> {
    verify_file_sha256(
        &config.server_bin,
        &config.expected_server_sha256,
        MAX_ARTIFACT_BYTES,
    )
    .with_context(|| {
        format!(
            "managed server binary verification failed: {}",
            config.server_bin.display()
        )
    })?;
    verify_unix_permissions(&config.server_bin)?;

    verify_file_sha256(
        &config.model_path,
        &config.expected_model_sha256,
        MAX_ARTIFACT_BYTES,
    )
    .with_context(|| {
        format!(
            "managed model weights verification failed: {}",
            config.model_path.display()
        )
    })?;
    verify_unix_permissions(&config.model_path)?;

    let srv_fp = fingerprint_if_large(&config.server_bin, &config.expected_server_sha256);
    let mdl_fp = fingerprint_if_large(&config.model_path, &config.expected_model_sha256);
    Ok((srv_fp, mdl_fp))
}

fn read_fingerprint(path: &Path, expected_sha256: &str) -> Option<VerifiedFingerprint> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    Some(VerifiedFingerprint {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        dev_ino,
        expected_sha256: expected_sha256.to_ascii_lowercase(),
    })
}

fn fingerprint_if_large(path: &Path, expected_sha256: &str) -> Option<VerifiedFingerprint> {
    let fp = read_fingerprint(path, expected_sha256)?;
    if fp.len > LARGE_ARTIFACT_STATUS_CACHE_THRESHOLD {
        Some(fp)
    } else {
        None
    }
}

fn check_artifact_ready(
    path: &Path,
    expected_sha256: &str,
    cache: &mut Option<VerifiedFingerprint>,
) -> bool {
    if validate_sha256_hex(expected_sha256).is_err() || verify_unix_permissions(path).is_err() {
        *cache = None;
        return false;
    }
    let Some(current_fp) = read_fingerprint(path, expected_sha256) else {
        *cache = None;
        return false;
    };
    if current_fp.len > LARGE_ARTIFACT_STATUS_CACHE_THRESHOLD {
        if cache.as_ref() == Some(&current_fp) {
            return true;
        }
        let ok = verify_file_sha256(path, expected_sha256, MAX_ARTIFACT_BYTES).is_ok();
        *cache = if ok { Some(current_fp) } else { None };
        return ok;
    }
    *cache = None;
    verify_file_sha256(path, expected_sha256, MAX_ARTIFACT_BYTES).is_ok()
}

fn poll_running_child(inner: &mut SupervisorInner) {
    let Some(proc) = inner.process.as_mut() else {
        return;
    };
    match proc.child.try_wait() {
        Ok(None) => {}
        Ok(Some(status)) => {
            inner.process = None;
            if !status.success() {
                inner.last_error = Some(format!("managed llama-server exited with status {status}"));
            }
        }
        Err(err) => {
            inner.process = None;
            inner.last_error = Some(format!("failed polling managed llama-server: {err}"));
        }
    }
}

fn terminate_and_reap(child: &mut Child) -> Result<()> {
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(err) => return Err(err).context("failed checking managed llama-server child state"),
    }
    if let Err(err) = child.kill() {
        if err.kind() != ErrorKind::InvalidInput {
            return Err(err).context("failed killing managed llama-server child");
        }
    }
    child
        .wait()
        .context("failed reaping managed llama-server child")?;
    Ok(())
}

fn build_status_locked(inner: &mut SupervisorInner) -> ManagedLlmStatus {
    let server_ready = check_artifact_ready(
        &inner.config.server_bin,
        &inner.config.expected_server_sha256,
        &mut inner.server_cache,
    );
    let model_ready = check_artifact_ready(
        &inner.config.model_path,
        &inner.config.expected_model_sha256,
        &mut inner.model_cache,
    );

    let (state, endpoint, pid) = if let Some(proc) = inner.process.as_ref() {
        (
            ManagedLlmState::Running,
            Some(proc.endpoint.clone()),
            Some(proc.child.id()),
        )
    } else if inner.last_error.is_some() {
        (ManagedLlmState::Error, None, None)
    } else {
        (ManagedLlmState::Stopped, None, None)
    };

    ManagedLlmStatus {
        state,
        endpoint,
        pid,
        server_ready,
        model_ready,
        idle_timeout_secs: inner.config.idle_timeout.as_secs(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aishield_core::hash::sha256_bytes;

    fn write_test_file(path: &Path, contents: &[u8], executable: bool) -> String {
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o600 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = executable;
        sha256_bytes(contents)
    }

    #[test]
    fn build_llama_command_clears_env_and_forwards_only_allowlist() {
        let cfg = ManagedLlmConfig::new(
            PathBuf::from("/opt/llama/llama-server"),
            PathBuf::from("/opt/llama/model.gguf"),
            sha256_bytes(b"bin"),
            sha256_bytes(b"model"),
        );
        let cmd = build_llama_command(&cfg, 18080);

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "--host",
                "127.0.0.1",
                "--port",
                "18080",
                "--model",
                "/opt/llama/model.gguf",
            ]
        );

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        if std::env::var_os("PATH").is_some() {
            assert!(envs.iter().any(|(k, v)| k == "PATH" && v.is_some()));
        }
        for (key_str, val) in envs {
            assert!(val.is_some());
            assert!(
                ALLOWED_CHILD_ENV_VARS.contains(&key_str.as_str()),
                "unexpected env var forwarded to child: {key_str}"
            );
            assert!(!matches!(
                key_str.as_str(),
                "LD_PRELOAD"
                    | "LD_LIBRARY_PATH"
                    | "DYLD_INSERT_LIBRARIES"
                    | "DYLD_FRAMEWORK_PATH"
            ));
        }
    }

    #[test]
    fn refuses_spawn_when_server_or_model_missing_or_tampered() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("llama-server");
        let model_path = dir.path().join("model.gguf");

        let wrong_sha = sha256_bytes(b"expected-other-content");
        let model_sha = write_test_file(&model_path, b"gguf-bytes", false);

        // Missing server binary
        let sup_missing = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path.clone(),
            model_path: model_path.clone(),
            expected_server_sha256: wrong_sha.clone(),
            expected_model_sha256: model_sha.clone(),
            port: 18081,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        assert!(sup_missing.ensure_started().is_err());
        let st_missing = sup_missing.status();
        assert_eq!(st_missing.state, ManagedLlmState::Error);
        assert!(!st_missing.server_ready);
        assert!(st_missing.model_ready);
        assert!(st_missing.pid.is_none());

        // Present but tampered server binary SHA-256
        let real_bin_sha = write_test_file(&bin_path, b"#!/bin/sh\nexit 0\n", true);
        assert_ne!(real_bin_sha, wrong_sha);
        assert!(sup_missing.ensure_started().is_err());
        let st_tampered = sup_missing.status();
        assert_eq!(st_tampered.state, ManagedLlmState::Error);
        assert!(!st_tampered.server_ready);
        assert!(st_tampered.pid.is_none());

        // Tampered model SHA-256 while server SHA-256 matches
        let sup_bad_model = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path,
            model_path,
            expected_server_sha256: real_bin_sha,
            expected_model_sha256: wrong_sha,
            port: 18081,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        assert!(sup_bad_model.ensure_started().is_err());
        let st_bad_model = sup_bad_model.status();
        assert_eq!(st_bad_model.state, ManagedLlmState::Error);
        assert!(st_bad_model.server_ready);
        assert!(!st_bad_model.model_ready);
        assert!(st_bad_model.pid.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_server_binary_and_model() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_bin = dir.path().join("real-server");
        let real_model = dir.path().join("real-model.gguf");
        let bin_sha = write_test_file(&real_bin, b"#!/bin/sh\nexit 0\n", true);
        let model_sha = write_test_file(&real_model, b"weights", false);

        let link_bin = dir.path().join("link-server");
        symlink(&real_bin, &link_bin).unwrap();

        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: link_bin,
            model_path: real_model,
            expected_server_sha256: bin_sha,
            expected_model_sha256: model_sha,
            port: 18082,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        let err = sup.ensure_started().unwrap_err();
        assert!(err.to_string().contains("symlink") || format!("{err:#}").contains("symlink"));
        assert_eq!(sup.status().state, ManagedLlmState::Error);
    }

    #[cfg(unix)]
    #[test]
    fn spawns_with_strict_loopback_args_and_reaps_on_idle_or_stop() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("mock-llama-server");
        let model_path = dir.path().join("model.gguf");
        let args_log = dir.path().join("spawned-args.txt");

        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nexec sleep 30\n",
            args_log.display()
        );
        let bin_sha = write_test_file(&bin_path, script.as_bytes(), true);
        let model_sha = write_test_file(&model_path, b"dummy-gguf", false);

        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path,
            model_path: model_path.clone(),
            expected_server_sha256: bin_sha,
            expected_model_sha256: model_sha,
            port: 18089,
            idle_timeout: Duration::from_secs(10),
        });

        let initial = sup.status();
        assert_eq!(initial.state, ManagedLlmState::Stopped);
        assert!(initial.server_ready);
        assert!(initial.model_ready);
        assert_eq!(initial.idle_timeout_secs, 10);
        assert!(initial.pid.is_none());
        assert!(initial.endpoint.is_none());

        let started = sup.ensure_started().unwrap();
        assert_eq!(started.state, ManagedLlmState::Running);
        assert_eq!(started.endpoint.as_deref(), Some("http://127.0.0.1:18089/v1"));
        assert!(started.pid.is_some());

        // Give the shell script a moment to record its CLI arguments before reaping.
        for _ in 0..40 {
            if args_log.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let recorded = fs::read_to_string(&args_log).unwrap();
        assert_eq!(
            recorded.trim(),
            format!("--host 127.0.0.1 --port 18089 --model {}", model_path.display())
        );

        // Not idle yet
        sup.touch_activity();
        assert!(!sup.reap_if_idle(Instant::now() + Duration::from_secs(2)).unwrap());
        assert_eq!(sup.status().state, ManagedLlmState::Running);

        // Past idle timeout -> killed & reaped cleanly
        assert!(sup.reap_if_idle(Instant::now() + Duration::from_secs(20)).unwrap());
        let after_reap = sup.status();
        assert_eq!(after_reap.state, ManagedLlmState::Stopped);
        assert!(after_reap.pid.is_none());
        assert!(after_reap.endpoint.is_none());

        // Re-start and explicitly stop()
        let restarted = sup.start().unwrap();
        assert_eq!(restarted.state, ManagedLlmState::Running);
        let after_stop = sup.stop().unwrap();
        assert_eq!(after_stop.state, ManagedLlmState::Stopped);
        assert!(after_stop.pid.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn drop_kills_and_reaps_running_child() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("mock-llama-drop");
        let model_path = dir.path().join("model.gguf");
        let bin_sha = write_test_file(&bin_path, b"#!/bin/sh\nexec sleep 30\n", true);
        let model_sha = write_test_file(&model_path, b"dummy-gguf", false);

        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path,
            model_path,
            expected_server_sha256: bin_sha,
            expected_model_sha256: model_sha,
            port: 18090,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        let started = sup.ensure_started().unwrap();
        let pid = started.pid.unwrap();
        drop(sup);

        // Wait briefly and verify process no longer exists (kill -0 returns non-zero).
        let alive = std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(!alive, "child process {pid} should be reaped on Drop");
    }

    #[test]
    fn unconfigured_status_and_idle_reap_when_stopped() {
        let unconf = ManagedLlmStatus::unconfigured();
        assert_eq!(unconf.state, ManagedLlmState::Unconfigured);
        assert!(!unconf.server_ready);
        assert!(!unconf.model_ready);
        assert_eq!(unconf.idle_timeout_secs, DEFAULT_IDLE_TIMEOUT.as_secs());

        let dir = tempfile::tempdir().unwrap();
        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig::new(
            dir.path().join("missing-bin"),
            dir.path().join("missing-model"),
            sha256_bytes(b"a"),
            sha256_bytes(b"b"),
        ));
        assert!(!sup.reap_if_idle(Instant::now() + Duration::from_secs(600)).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_or_world_writable_files_and_unsticky_writable_parent() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("restricted");
        fs::create_dir_all(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

        let bin_path = sub.join("llama-server");
        let model_path = sub.join("model.gguf");
        let bin_sha = write_test_file(&bin_path, b"#!/bin/sh\nexec sleep 30\n", true);
        let model_sha = write_test_file(&model_path, b"weights", false);

        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path.clone(),
            model_path: model_path.clone(),
            expected_server_sha256: bin_sha,
            expected_model_sha256: model_sha,
            port: 18091,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        assert!(sup.verify_artifacts().is_ok());
        assert!(sup.status().server_ready);

        // World-writable server binary rejected
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(sup.ensure_started().is_err());
        assert!(!sup.status().server_ready);
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

        // Group-writable model rejected
        fs::set_permissions(&model_path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(sup.ensure_started().is_err());
        assert!(!sup.status().model_ready);
        fs::set_permissions(&model_path, fs::Permissions::from_mode(0o600)).unwrap();

        // World-writable parent dir without sticky bit rejected
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(sup.ensure_started().is_err());
        assert!(!sup.status().server_ready);

        // Sticky bit on writable parent dir is allowed
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(sup.verify_artifacts().is_ok());
        assert!(sup.status().server_ready);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_started_reaps_immediately_exiting_child_and_returns_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("exit-immediately");
        let model_path = dir.path().join("model.gguf");
        let bin_sha = write_test_file(&bin_path, b"#!/bin/sh\nexit 1\n", true);
        let model_sha = write_test_file(&model_path, b"weights", false);

        let sup = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path,
            model_path,
            expected_server_sha256: bin_sha,
            expected_model_sha256: model_sha,
            port: 18092,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        let err = sup.ensure_started().unwrap_err();
        assert!(err.to_string().contains("exited immediately"));
        let st = sup.status();
        assert_eq!(st.state, ManagedLlmState::Stopped);
        assert!(st.pid.is_none());
        assert!(st.endpoint.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_started_refuses_prebound_port_and_supports_ephemeral_port() {
        let dir = tempfile::tempdir().unwrap();
        let bin_path = dir.path().join("mock-server-port");
        let model_path = dir.path().join("model.gguf");
        let bin_sha = write_test_file(&bin_path, b"#!/bin/sh\nexec sleep 30\n", true);
        let model_sha = write_test_file(&model_path, b"weights", false);

        // Pre-bind an ephemeral port and verify ManagedLlmSupervisor refuses to start on it.
        let occupied = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let busy_port = occupied.local_addr().unwrap().port();
        let sup_busy = ManagedLlmSupervisor::new(ManagedLlmConfig {
            server_bin: bin_path.clone(),
            model_path: model_path.clone(),
            expected_server_sha256: bin_sha.clone(),
            expected_model_sha256: model_sha.clone(),
            port: busy_port,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        });
        assert!(sup_busy.ensure_started().is_err());
        assert_eq!(sup_busy.status().state, ManagedLlmState::Error);
        drop(occupied);

        // port = 0 allocates a free loopback port.
        let sup_ephemeral = ManagedLlmSupervisor::new(ManagedLlmConfig::new(
            bin_path,
            model_path,
            bin_sha,
            model_sha,
        ));
        let st = sup_ephemeral.ensure_started().unwrap();
        assert_eq!(st.state, ManagedLlmState::Running);
        let endpoint = st.endpoint.unwrap();
        assert!(endpoint.starts_with("http://127.0.0.1:"));
        assert!(!endpoint.contains(":0/"));
        sup_ephemeral.stop().unwrap();
    }
}
