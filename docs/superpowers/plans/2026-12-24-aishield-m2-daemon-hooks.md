# aishield M2 (Daemon + Native IPC + File Watch + Hooks) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver M2 of `aishield` — a lightweight cross-platform `aishield-daemon` speaking newline-delimited JSON over OS-native user-only IPC (Unix Domain Socket `0o600` / Windows Named Pipe owner-only DACL, zero TCP ports), debounced `notify` file watching across AI agent skill/config directories, idempotent install/uninstall & runtime execution for Claude Code `PreToolUse` and Git `post-checkout`/`post-merge` hooks, automatic in-process Layer 0 fallback when the daemon is offline, and an alert queue ready for the M3 Tauri 2 GUI.

**Architecture:** Extends `aishield-platform` with `ipc.rs` (OS-native local endpoint path, listener, and client with strict owner-only ACLs and no TCP port), extends `aishield-core` with `scan_tool_call` / `scan_command` and hook config/protocol adapters (`hooks::{claude_code, git}`), adds a new `crates/aishield-daemon` library+module crate (protocol, pending alerts queue, IPC server, debounced `notify` watcher), and exposes `aishield daemon {start, status, stop}` and `aishield hook {install, uninstall, run}` from `aishield-cli`.

**Tech Stack:** Rust 1.97+ (edition 2021), existing M1 workspace dependencies plus `notify = "6"` (cross-platform filesystem watcher) and `windows-sys = { version = "0.59", features = ["Win32_Foundation", "Win32_Security", "Win32_Security_Authorization", "Win32_Storage_FileSystem", "Win32_System_Pipes"] }` (Windows-only target dependency for owner-only Named Pipe DACL).

**Spec:** `docs/superpowers/specs/2026-12-24-aishield-design.md` (§2, §5, §7, §8.2 M2)

## Global Constraints

- Zero listening TCP ports — IPC strictly uses Unix Domain Socket (`0o700` parent dir, `0o600` socket) on macOS/Linux and Named Pipe with owner-only DACL (`D:(A;;GA;;;OW)`) + `PIPE_REJECT_REMOTE_CLIENTS` on Windows.
- Zero cloud telemetry, zero default outbound network calls; local model endpoints remain loopback-only by default.
- Never execute any scanned file, script, or hook payload.
- IPC frame size cap: 1 MiB (`1024 * 1024` bytes) on both server and client reads to prevent OOM.
- Hook execution must never silently allow or permanently brick the user's editor when `aishield-daemon` is stopped: `aishield hook run` automatically falls back in-process to `ScannerPipeline::default_mvp(None)` (Layer 0 deterministic rules).
- Hook `install`/`uninstall` must be idempotent and preserve all pre-existing user hooks/settings.
- Cross-platform from day one (`macOS`, `Windows`, `Linux`).
- Zero GUI dependencies in `aishield-platform`, `aishield-core`, `aishield-daemon`, and `aishield-cli`.

---

### Task 1: Core Runtime Scan APIs & M1 Carryover Hardening

**Files:**
- Modify: `crates/aishield-core/src/scanner.rs`
- Modify: `crates/aishield-core/src/checkers/agent_config.rs`
- Modify: `crates/aishield-core/src/checkers/runtime_cmd.rs`

**Interfaces:**
- Produces:
  - `ScannerPipeline::scan_tool_call(&self, agent: &str, tool_name: &str, args_json: &str, cwd: Option<&Path>, storage: Option<&Storage>, source: &str) -> Result<ScanReport>`
  - `ScannerPipeline::scan_command(&self, raw: &str, cwd: Option<&Path>, storage: Option<&Storage>, source: &str) -> Result<ScanReport>`

- [ ] **Step 1: Add `scan_tool_call` and `scan_command` to `ScannerPipeline` (`scanner.rs`)**
  - Reuse `self.registry.run_all(&target, &self.ctx)?` and `merge_verdict(&findings, ModelStatus::Skipped, None)` (fast deterministic path for live hooks; optionally invokes `judge` only if explicitly requested later).
  - Record audit event when `storage` is `Some(store)`.
- [ ] **Step 2: Harden `AC006` UTF-8 BOM handling (`agent_config.rs`)**
  - Strip a single leading `\u{FEFF}` at byte offset 0 of the file before line-by-line matching so Windows UTF-8 BOM-prefixed `.cursorrules`/`AGENTS.md` files do not false-positive, while keeping mid-file `\u{FEFF}` flagged as `AC006`.
- [ ] **Step 3: Extend `RC001` self-protection (`runtime_cmd.rs`)**
  - Match `aishield\.sock` alongside `aishield\.db` and `aishield[\\/]quarantine` (`aishield\\+quarantine`).
- [ ] **Step 4: Add unit tests**
  - `scan_tool_call_blocks_sensitive_path_and_records_audit`
  - `scan_command_allows_safe_command`
  - `leading_utf8_bom_does_not_trigger_ac006_but_embedded_feff_does`
  - `blocks_tampering_with_aishield_sock`
- [ ] **Step 5: Verify & Commit**
  - Run: `cargo test -p aishield-core --offline -- --skip maps_real_loopback_ureq_timeout_to_timeout_status`
  - Commit: `feat(core): add scan_tool_call/scan_command, BOM handling, and socket self-protection`

---

### Task 2: OS-Native Local IPC (`aishield-platform::ipc`)

**Files:**
- Modify: `crates/aishield-platform/Cargo.toml` (add Windows-only `windows-sys` dep)
- Create: `crates/aishield-platform/src/ipc.rs`
- Modify: `crates/aishield-platform/src/paths.rs` (`AppPaths` gets `socket_path` / helper `default_ipc_endpoint`)
- Modify: `crates/aishield-platform/src/lib.rs`

**Interfaces:**
- Produces:
  - `aishield_platform::ipc::IpcEndpoint` (`UnixSocket(PathBuf)` on Unix, `NamedPipe(String)` on Windows)
  - `aishield_platform::ipc::default_ipc_endpoint() -> anyhow::Result<IpcEndpoint>`
  - `aishield_platform::ipc::IpcServer::bind(endpoint: &IpcEndpoint) -> anyhow::Result<IpcServer>`
  - `aishield_platform::ipc::IpcServer::accept(&self) -> anyhow::Result<IpcStream>`
  - `aishield_platform::ipc::IpcServer::endpoint(&self) -> &IpcEndpoint`
  - `aishield_platform::ipc::IpcStream` (implements `std::io::Read + std::io::Write`)
  - `aishield_platform::ipc::connect(endpoint: &IpcEndpoint, timeout: Duration) -> anyhow::Result<IpcStream>`
  - `aishield_platform::ipc::MAX_IPC_FRAME_BYTES: usize = 1024 * 1024`
  - `aishield_platform::ipc::read_frame_bounded<R: Read>(reader: &mut R) -> anyhow::Result<Option<String>>`
  - `aishield_platform::ipc::write_frame<W: Write>(writer: &mut W, json_line: &str) -> anyhow::Result<()>`

- [ ] **Step 1: Implement Unix IPC (`#[cfg(unix)]`)**
  - Create parent directory with mode `0o700` and set permissions `0o700` if already exists (reject if symlink).
  - If socket file exists: attempt quick connect — if another daemon is actively listening, bail (`daemon already running`); otherwise unlink stale socket file.
  - Bind `UnixListener` and immediately `set_permissions(0o600)`.
  - On `Drop` of `IpcServer`, unlink socket file only if owned by this listener.
  - Wait on `connect` / `IpcStream` timeouts (`set_read_timeout` / `set_write_timeout`).
- [ ] **Step 2: Implement Windows Named Pipe IPC (`#[cfg(windows)]`)**
  - Derive deterministic per-user pipe name `\\.\pipe\aishield-<hash-of-user-home-or-sid>`.
  - Use `ConvertStringSecurityDescriptorToSecurityDescriptorW` with `"D:(A;;GA;;;OW)"` (owner-only full access) and `PIPE_REJECT_REMOTE_CLIENTS`.
  - Wrap `HANDLE` in safe RAII `PipeHandle` closing handle on `Drop`, implementing `Read + Write` (respecting `timeout` on client connect via `WaitNamedPipeW`).
- [ ] **Step 3: Implement bounded newline-delimited framing**
  - `read_frame_bounded`: reads byte-by-byte / buffered via `take(MAX_IPC_FRAME_BYTES as u64 + 1)`, strips trailing `\n`/`\r`, returns `Ok(None)` on clean EOF, bails if exceeding `MAX_IPC_FRAME_BYTES`.
  - `write_frame`: validates payload does not exceed `MAX_IPC_FRAME_BYTES` and contains no embedded `\n`, writes line + `\n` and flushes.
- [ ] **Step 4: Unit tests**
  - Unix socket roundtrip (bind in `tempdir`, verify mode `0o600`, client send/recv JSON frame, drop cleans socket).
  - `read_frame_bounded` rejects oversized frame (`> 1 MiB`), handles EOF cleanly.
  - `write_frame` rejects embedded newline and oversized frame.
  - Second `IpcServer::bind` on active socket fails instead of unlinking live daemon.
- [ ] **Step 5: Verify & Commit**
  - Run: `cargo test -p aishield-platform --offline`
  - Commit: `feat(platform): add user-only OS-native IPC (Unix socket / Windows named pipe)`

---

### Task 3: `aishield-daemon` Protocol, Alert Queue & IPC Server

**Files:**
- Modify: `Cargo.toml` (add `crates/aishield-daemon` member and `notify = "6"` workspace dependency)
- Create: `crates/aishield-daemon/Cargo.toml`
- Create: `crates/aishield-daemon/src/lib.rs`
- Create: `crates/aishield-daemon/src/protocol.rs`
- Create: `crates/aishield-daemon/src/alerts.rs`
- Create: `crates/aishield-daemon/src/server.rs`

**Interfaces:**
- Produces:
  - `DaemonRequest::{Ping, ScanPath { path, deep, source }, EvaluateToolCall { agent, tool_name, args_json, cwd }, EvaluateCommand { raw, cwd }, PendingAlerts, ResolveAlert { alert_id, action }, Shutdown}`
  - `DaemonResponse::{Pong { version, model_configured }, ScanResult(ScanReport), Alerts(Vec<PendingAlert>), Resolved { alert_id, action }, Ack, Error { message }}`
  - `PendingAlert { id: u64, created_at: String, source: String, report: ScanReport }`
  - `AlertAction::{AllowOnce, TrustCurrentHash, Quarantine, Block}`
  - `AlertQueue` (`push`, `list_pending`, `take`)
  - `DaemonHandle` (`endpoint`, `shutdown`, `join`)
  - `DaemonConfig { endpoint: IpcEndpoint, db_path: PathBuf, quarantine_dir: PathBuf, watch_dirs: Vec<PathBuf>, judge_config: Option<LlmConfig> }`
  - `start_daemon(config: DaemonConfig) -> anyhow::Result<DaemonHandle>`
  - `send_request(endpoint: &IpcEndpoint, req: &DaemonRequest, timeout: Duration) -> anyhow::Result<DaemonResponse>`

- [ ] **Step 1: Define protocol types (`protocol.rs`)**
  - `#[derive(Debug, Clone, Serialize, Deserialize)]` with `#[serde(tag = "op", rename_all = "snake_case")]`.
  - Reject unknown fields with `#[serde(deny_unknown_fields)]` on `DaemonRequest`.
- [ ] **Step 2: Implement thread-safe `AlertQueue` (`alerts.rs`)**
  - Bounded FIFO cap (e.g. `MAX_PENDING_ALERTS = 200`, evicting oldest) behind `Mutex`, returning monotonic `id`.
- [ ] **Step 3: Implement multi-threaded IPC server (`server.rs`)**
  - Holds `Arc<ScannerPipeline>`, `Arc<Mutex<Storage>>`, `Arc<AlertQueue>`, `Arc<AtomicBool>` shutdown flag.
  - Handles each client connection with bounded read/write timeout (`5s`), parses `DaemonRequest`, executes handler, writes `DaemonResponse`.
  - Automatically enqueues `PendingAlert` whenever `ScanPath` / `EvaluateToolCall` / `EvaluateCommand` produces `Decision::AskUser | Block | Quarantine`.
  - `ResolveAlert` performs `TrustCurrentHash` (calling `storage.trust_set`), `Quarantine` (calling `storage.quarantine_file` for file targets), `AllowOnce`, or `Block`.
  - Clean shutdown wakes the accept loop (connects briefly or polls non-blocking) so `join()` never hangs!
- [ ] **Step 4: Integration tests**
  - `ping_returns_pong_with_version`
  - `evaluate_tool_call_flags_and_enqueues_alert`
  - `scan_path_flags_fake_skill_and_resolve_alert_trusts_hash`
  - `malformed_request_returns_error_without_crashing_daemon`
  - `shutdown_exits_cleanly`
- [ ] **Step 5: Verify & Commit**
  - Run: `cargo test -p aishield-daemon --offline`
  - Commit: `feat(daemon): add IPC protocol, alert queue, and daemon server`

---

### Task 4: Debounced Filesystem Watcher (`aishield-daemon::watcher`)

**Files:**
- Create: `crates/aishield-daemon/src/watcher.rs`
- Modify: `crates/aishield-daemon/src/lib.rs`
- Modify: `crates/aishield-daemon/src/server.rs` (spawn watcher threads when `watch_dirs` non-empty)

**Interfaces:**
- Produces:
  - `is_watch_relevant_path(path: &Path) -> bool`
  - `Debouncer { window: Duration }` (`record(path, now)`, `drain_ready(now) -> Vec<PathBuf>`)
  - `WatcherHandle` (`stop`, `join`)
  - `start_watcher(dirs: Vec<PathBuf>, debounce: Duration, on_path: impl Fn(PathBuf) + Send + 'static) -> anyhow::Result<WatcherHandle>`

- [ ] **Step 1: Implement path filter & debouncer**
  - Skip any path with component `.git` or inside `quarantine_dir` / `aishield.db`.
  - Match agent instruction files (`is_agent_instruction_file`), `package.json`, and script extensions (`.mjs`, `.js`, `.cjs`, `.ts`, `.py`, `.sh`, `.ps1`, `.bat`).
  - `Debouncer` collapses repeated writes/renames to the same canonical path inside a 750ms window (`DEFAULT_DEBOUNCE = Duration::from_millis(750)`).
- [ ] **Step 2: Implement `notify` watcher wrapper**
  - Uses `notify::recommended_watcher`, silently skips non-existent watch roots (recording a log warning), ignores symlink files when scanning.
  - Background drain loop checks `stop: Arc<AtomicBool>` every 50ms so shutdown is instantaneous.
- [ ] **Step 3: Unit tests**
  - `is_watch_relevant_path_filters_git_and_binaries_and_keeps_configs_scripts`
  - `debouncer_collapses_burst_writes_within_window`
  - `watcher_triggers_callback_on_new_agents_md` (using `tempfile::tempdir()`)
- [ ] **Step 4: Verify & Commit**
  - Run: `cargo test -p aishield-daemon --offline`
  - Commit: `feat(daemon): add debounced notify watcher for agent directories`

---

### Task 5: Hook Adapters & Protocol (`aishield-core::hooks`)

**Files:**
- Create: `crates/aishield-core/src/hooks/mod.rs`
- Create: `crates/aishield-core/src/hooks/claude_code.rs`
- Create: `crates/aishield-core/src/hooks/git.rs`
- Modify: `crates/aishield-core/src/lib.rs`

**Interfaces:**
- Produces:
  - `claude_code::ClaudePreToolUseInput { pub tool_name: String, pub tool_input: serde_json::Value, pub cwd: Option<String> }`
  - `claude_code::ClaudePreToolUseOutput` (`to_json_value` emitting `hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" | "ask" | "deny", permissionDecisionReason: String }`)
  - `claude_code::decision_to_hook_output(report: &ScanReport) -> ClaudePreToolUseOutput`
  - `claude_code::install_hook(settings_path: &Path, aishield_bin: &Path) -> anyhow::Result<()>`
  - `claude_code::uninstall_hook(settings_path: &Path) -> anyhow::Result<bool>`
  - `git::install_git_hooks(repo_path: &Path, aishield_bin: &Path) -> anyhow::Result<Vec<PathBuf>>`
  - `git::uninstall_git_hooks(repo_path: &Path) -> anyhow::Result<usize>`

- [ ] **Step 1: Implement `claude_code.rs`**
  - Marker command string: `<aishield_bin> hook run claude-code` (detect existing entry by substring `hook run claude-code`).
  - `install_hook`: creates parent dir, parses existing JSON (or `{}` if missing), preserves every unrelated key and pre-existing `hooks.PreToolUse` entry, appends our matcher entry (`"matcher": "Bash|Write|Edit|MultiEdit"` or empty catch-all? Use `"matcher": "Bash"`? Better: `"matcher": "Bash|PowerShell|Write|Edit"` so we catch shell & config-file writes!) only if not already present (idempotent!).
  - `uninstall_hook`: removes only entries referencing `hook run claude-code`, leaves all other entries and keys intact.
  - `decision_to_hook_output`: `Allow => "allow"`, `AskUser => "ask"`, `Block | Quarantine => "deny"`, with concise human-readable reason citing matched rule IDs and `model_status`.
- [ ] **Step 2: Implement `git.rs`**
  - Installs marked block (`# BEGIN aishield-hook` … `# END aishield-hook`) into `.git/hooks/post-checkout` and `.git/hooks/post-merge` (refusing symlink hook paths!).
  - Preserves existing user script content; sets `0o755` on Unix.
  - Shell-quotes `aishield_bin` safely for POSIX paths (single-quote escaping `'...'`).
  - `uninstall_git_hooks`: removes only the marked block; deletes the file only if nothing meaningful remains besides shebang/whitespace.
- [ ] **Step 3: Unit tests**
  - `claude_install_is_idempotent_and_preserves_existing_hooks`
  - `claude_uninstall_removes_only_aishield_entry`
  - `decision_to_hook_output_maps_allow_ask_deny`
  - `git_install_and_uninstall_preserve_existing_hook_script`
- [ ] **Step 4: Verify & Commit**
  - Run: `cargo test -p aishield-core hooks --offline`
  - Commit: `feat(core): add idempotent Claude Code and Git hook adapters`

---

### Task 6: Wire `daemon` & `hook` Commands into `aishield-cli` + End-to-End Tests

**Files:**
- Modify: `crates/aishield-cli/Cargo.toml` (add `aishield-daemon` dep)
- Modify: `crates/aishield-cli/src/main.rs`

**Interfaces:**
- Consumes: `aishield_daemon::*`, `aishield_platform::ipc::*`, `aishield_core::hooks::*`, `ScannerPipeline::scan_tool_call`
- Produces CLI subcommands:
  - `aishield daemon start [--llm-url <url>] [--model <name>] [--allow-non-loopback] [--watch <dir>...]`
  - `aishield daemon status`
  - `aishield daemon stop`
  - `aishield hook install claude-code [--settings <path>]`
  - `aishield hook uninstall claude-code [--settings <path>]`
  - `aishield hook install git [repo_path]`
  - `aishield hook uninstall git [repo_path]`
  - `aishield hook run claude-code` (reads stdin JSON, tries daemon IPC with 2s timeout, **falls back in-process to Layer 0 `ScannerPipeline::default_mvp(None)` if daemon unreachable**, prints Claude Code `PreToolUse` JSON to stdout, flushes stdout!)

- [ ] **Step 1: Add `Daemon` and `Hook` subcommands in `main.rs`**
  - Keep `execute_command` testable by accepting `paths_override` and optional `endpoint_override`.
  - In `hook run claude-code`, check `send_request` first; on any connect error, execute `ScannerPipeline::default_mvp(None).scan_tool_call(...)` in-process and include `"(daemon offline; Layer 0 fallback)"` in `permissionDecisionReason`.
  - Handle malformed stdin JSON conservatively (emit `"ask"` JSON instead of crashing silently or returning `"allow"`).
- [ ] **Step 2: Integration tests in `main.rs`**
  - `hook_run_claude_code_falls_back_in_process_when_daemon_offline` (dangerous `curl | sh` → `"ask"`, safe `cargo test` → `"allow"`).
  - `hook_run_claude_code_uses_live_daemon_when_running` (starts daemon on tempdir socket, verifies `PendingAlerts` receives the alert!).
  - `hook_install_and_uninstall_git_and_claude_code` (in tempdir).
  - `daemon_status_and_stop_roundtrip` (in tempdir).
- [ ] **Step 3: Full Workspace Verification & Commit**
  - Run: `cargo test --workspace --offline -- --skip maps_real_loopback_ureq_timeout_to_timeout_status`
  - Run: `cargo test -p aishield-core llm::judge::tests::maps_real_loopback_ureq_timeout_to_timeout_status --offline -- --exact`
  - Run: `cargo clippy --workspace --all-targets --offline -- -D warnings`
  - Run: `cargo build --workspace --bins --offline`
  - Commit: `feat(cli): add daemon and hook subcommands with offline Layer 0 fallback`
