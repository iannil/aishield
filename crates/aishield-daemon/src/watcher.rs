use aishield_core::checkers::agent_config::is_agent_instruction_file;
use anyhow::{Context, Result};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Default debounce window used to coalesce burst writes to the same file.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(750);

const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(50);

const SCRIPT_EXTENSIONS: &[&str] = &["mjs", "js", "cjs", "ts", "py", "sh", "ps1", "bat"];

/// Returns `true` if `path` is an agent instruction file, `package.json`, or a monitored script
/// outside `.git`, `quarantine`, and daemon runtime state files (`aishield.db`, `aishield.sock`).
pub fn is_watch_relevant_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            if os == ".git" || os == "quarantine" {
                return false;
            }
            if let Some(s) = os.to_str() {
                if is_daemon_runtime_name(s) {
                    return false;
                }
            }
        }
    }

    let lossy = path.to_string_lossy();
    if lossy.contains("/quarantine/")
        || lossy.contains("\\quarantine\\")
        || lossy.contains("\\.git\\")
        || lossy.ends_with("\\aishield.db")
        || lossy.ends_with("\\aishield.sock")
    {
        return false;
    }

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if is_daemon_runtime_name(name) {
            return false;
        }
        if is_agent_instruction_file(path) || name.eq_ignore_ascii_case("package.json") {
            return true;
        }
    } else if is_agent_instruction_file(path) {
        return true;
    }

    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower_ext = ext.to_ascii_lowercase();
    SCRIPT_EXTENSIONS.contains(&lower_ext.as_str())
}

fn is_daemon_runtime_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "aishield.db" || lower.starts_with("aishield.db-") || lower == "aishield.sock"
}

/// Collapses repeated filesystem events targeting the same path within a debounce window.
#[derive(Debug, Clone)]
pub struct Debouncer {
    window: Duration,
    pending: HashMap<PathBuf, Instant>,
}

impl Debouncer {
    /// Creates a new debouncer retaining events for at least `window`.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: HashMap::new(),
        }
    }

    /// Returns the configured debounce window.
    pub fn window(&self) -> Duration {
        self.window
    }

    /// Records an event for `path` at `now`, resetting its quiet window.
    pub fn record(&mut self, path: PathBuf, now: Instant) {
        self.pending.insert(path, now);
    }

    /// Removes and returns all paths whose quiet window has elapsed by `now`.
    pub fn drain_ready(&mut self, now: Instant) -> Vec<PathBuf> {
        let mut ready = Vec::new();
        self.pending.retain(|path, last_seen| {
            if now.saturating_duration_since(*last_seen) >= self.window {
                ready.push(path.clone());
                false
            } else {
                true
            }
        });
        ready.sort();
        ready
    }
}

/// Handle controlling the lifecycle of a running filesystem watcher thread.
pub struct WatcherHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WatcherHandle {
    /// Signals the watcher background loop to exit.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Signals the watcher to stop and waits for the background thread to finish.
    pub fn join(mut self) -> Result<()> {
        self.stop();
        if let Some(handle) = self.thread.take() {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("daemon watcher thread panicked"))?;
        }
        Ok(())
    }
}

impl Drop for WatcherHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Starts a recursive debounced filesystem watcher over `dirs`, invoking `on_path` for each
/// relevant non-symlink regular file once quiet for `debounce`.
pub fn start_watcher(
    dirs: Vec<PathBuf>,
    debounce: Duration,
    on_path: impl Fn(PathBuf) + Send + 'static,
) -> Result<WatcherHandle> {
    let (tx, rx) = std::sync::mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .context("failed to initialize filesystem watcher")?;

    for dir in dirs {
        match std::fs::metadata(&dir) {
            Ok(meta) if meta.is_dir() => {
                if let Err(err) = watcher.watch(&dir, RecursiveMode::Recursive) {
                    eprintln!(
                        "aishield-daemon watcher: failed to watch {}: {err}",
                        dir.display()
                    );
                }
            }
            Ok(_) => {
                eprintln!(
                    "aishield-daemon watcher: skipping non-directory watch root {}",
                    dir.display()
                );
            }
            Err(_) => {
                eprintln!(
                    "aishield-daemon watcher: skipping non-existent watch root {}",
                    dir.display()
                );
            }
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);

    let thread = std::thread::Builder::new()
        .name("aishield-daemon-watcher".to_string())
        .spawn(move || {
            // Keep `_watcher` alive until the drain loop exits.
            let _watcher = watcher;
            let mut debouncer = Debouncer::new(debounce);

            while !thread_stop.load(Ordering::SeqCst) {
                match rx.recv_timeout(SHUTDOWN_POLL_INTERVAL) {
                    Ok(event_res) => {
                        let now = Instant::now();
                        record_event(event_res, &mut debouncer, now);
                        for extra in rx.try_iter() {
                            record_event(extra, &mut debouncer, now);
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }

                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }

                for path in debouncer.drain_ready(Instant::now()) {
                    if thread_stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if is_regular_non_symlink(&path) {
                        on_path(path);
                    }
                }
            }
        })
        .context("failed to spawn daemon watcher thread")?;

    Ok(WatcherHandle {
        stop,
        thread: Some(thread),
    })
}

fn record_event(
    event_res: notify::Result<notify::Event>,
    debouncer: &mut Debouncer,
    now: Instant,
) {
    let Ok(event) = event_res else {
        return;
    };
    if !matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any
    ) {
        return;
    }
    for path in event.paths {
        if is_watch_relevant_path(&path) {
            debouncer.record(path, now);
        }
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_file(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn is_watch_relevant_path_filters_git_and_binaries_and_keeps_configs_scripts() {
        assert!(!is_watch_relevant_path(Path::new("/repo/.git/hooks/pre-commit.sh")));
        assert!(!is_watch_relevant_path(Path::new("/repo/.git/AGENTS.md")));
        assert!(!is_watch_relevant_path(Path::new("/home/user/.aishield/aishield.db")));
        assert!(!is_watch_relevant_path(Path::new("/home/user/.aishield/aishield.db-wal")));
        assert!(!is_watch_relevant_path(Path::new("/home/user/.aishield/aishield.sock")));
        assert!(!is_watch_relevant_path(Path::new("/home/user/.aishield/quarantine/evil.sh")));
        assert!(!is_watch_relevant_path(Path::new(r"C:\aishield\quarantine\evil.ps1")));
        assert!(!is_watch_relevant_path(Path::new("/repo/bin/aishield")));
        assert!(!is_watch_relevant_path(Path::new("/repo/assets/logo.png")));
        assert!(!is_watch_relevant_path(Path::new("/repo/target/debug/app.exe")));
        assert!(!is_watch_relevant_path(Path::new("/repo/README.md")));

        assert!(is_watch_relevant_path(Path::new("/repo/AGENTS.md")));
        assert!(is_watch_relevant_path(Path::new("/repo/CLAUDE.md")));
        assert!(is_watch_relevant_path(Path::new("/repo/skills/foo/SKILL.md")));
        assert!(is_watch_relevant_path(Path::new("/repo/.cursorrules")));
        assert!(is_watch_relevant_path(Path::new("/repo/.windsurfrules")));
        assert!(is_watch_relevant_path(Path::new("/repo/mcp.json")));
        assert!(is_watch_relevant_path(Path::new("/repo/.github/copilot-instructions.md")));
        assert!(is_watch_relevant_path(Path::new("/repo/package.json")));

        for ext in ["mjs", "js", "cjs", "ts", "py", "sh", "ps1", "bat"] {
            let p = PathBuf::from(format!("/repo/scripts/helper.{ext}"));
            assert!(is_watch_relevant_path(&p), "expected {ext} to be relevant");
        }
    }

    #[test]
    fn debouncer_collapses_burst_writes_within_window() {
        let mut debouncer = Debouncer::new(DEFAULT_DEBOUNCE);
        let t0 = Instant::now();
        let target = PathBuf::from("/tmp/project/AGENTS.md");
        let other = PathBuf::from("/tmp/project/install.sh");

        debouncer.record(target.clone(), t0);
        debouncer.record(target.clone(), t0 + Duration::from_millis(200));
        debouncer.record(target.clone(), t0 + Duration::from_millis(450));
        debouncer.record(other.clone(), t0 + Duration::from_millis(100));

        // Neither path has reached 750ms since its latest event.
        assert!(debouncer
            .drain_ready(t0 + Duration::from_millis(800))
            .is_empty());

        // At t0 + 850ms, `other` (recorded at +100ms) is ready, while `target` (at +450ms) is not.
        let ready_first = debouncer.drain_ready(t0 + Duration::from_millis(850));
        assert_eq!(ready_first, vec![other]);

        // At t0 + 1200ms, `target` (450 + 750 = 1200) drains exactly once.
        let ready_second = debouncer.drain_ready(t0 + Duration::from_millis(1200));
        assert_eq!(ready_second, vec![target]);

        assert!(debouncer
            .drain_ready(t0 + Duration::from_millis(5000))
            .is_empty());
    }

    #[test]
    fn watcher_triggers_callback_on_new_agents_md() {
        let dir = tempfile::tempdir().unwrap();
        let nonexistent = dir.path().join("does-not-exist");
        let (tx, rx) = std::sync::mpsc::channel::<PathBuf>();

        let handle = start_watcher(
            vec![nonexistent, dir.path().to_path_buf()],
            Duration::from_millis(100),
            move |path| {
                let _ = tx.send(path);
            },
        )
        .unwrap();

        // Give the OS watcher backend a brief moment to settle, then create AGENTS.md.
        std::thread::sleep(Duration::from_millis(100));
        let agents_path = dir.path().join("AGENTS.md");
        std::fs::write(&agents_path, "# Agent instructions\n").unwrap();

        let observed = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher should deliver callback for new AGENTS.md");
        assert_eq!(observed.file_name(), Some(OsStr::new("AGENTS.md")));
        assert_eq!(
            std::fs::canonicalize(&observed).unwrap(),
            std::fs::canonicalize(&agents_path).unwrap()
        );

        handle.join().unwrap();
    }
}
