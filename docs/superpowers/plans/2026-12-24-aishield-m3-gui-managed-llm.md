# aishield M3 (GUI + Managed Local LLM + M2 Hardening + OSS Docs) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver M3 of `aishield` — high-value M2 carryover hardening, extended daemon IPC APIs for GUI management (quarantine/trust/audit/managed-model), SHA-256-verified managed `llama-server` + lazy idle-shutdown lifecycle, a clean cross-platform Tauri 2 desktop app (`apps/aishield-gui`: system tray, risk alert popup, quarantine manager, trust vault, audit log, local model wizard), and open-source `README.md` with synthetic benchmark summary.

**Architecture:** Extends `aishield-core` (hooks hardening + pinned-SHA256 artifact manifest schema & safe streaming verifier + `QuarantineVault` expected-hash check), extends `aishield-platform` (exact Windows `TokenUser` SID DACL), extends `aishield-daemon` (GUI management IPC ops + lazy `ManagedLlmSupervisor` spawning `llama-server` strictly on `127.0.0.1` with idle shutdown), adds `aishield-cli` commands (`model status/install`), adds `apps/aishield-gui` (Tauri 2 Rust host talking **exclusively** to `aishield-daemon` over OS-native IPC + minimal zero-bloat Vite/TypeScript UI), and adds `README.md`.

**Tech Stack:** Rust 1.97+ (edition 2021), existing M1/M2 workspace dependencies, Node 24 / TypeScript / Vite (frontend), Tauri 2 (desktop shell + tray plugin), GitHub Actions CI.

**Spec:** `docs/superpowers/specs/2026-12-24-aishield-design.md` (§2, §4.2, §5.3, §6, §7, §8.2 M3)

## Global Constraints

- **Zero listening TCP ports for daemon IPC** — GUI talks to `aishield-daemon` strictly through `aishield_platform::ipc`.
- **Managed `llama-server` binds strictly to `127.0.0.1`** (never `0.0.0.0` or LAN interfaces), lazy-starts on demand, and auto-stops after idle timeout (`DEFAULT_IDLE_TIMEOUT = 5 minutes`) and on daemon shutdown.
- **Zero default downloads / zero telemetry** — downloading any artifact requires explicit user action, HTTPS-only URL, hard size cap, streaming SHA-256 verification against a pinned 64-hex digest, temp-file deletion on mismatch, and symlink refusal.
- **Never execute any unverified binary or scanned script**.
- Cross-platform from day one (`macOS`, `Windows`, `Linux`).
- Keep root Cargo workspace headless (zero GUI deps in `aishield-platform`, `aishield-core`, `aishield-daemon`, `aishield-cli`). `apps/aishield-gui/src-tauri` is its own standalone Tauri 2 crate depending on `aishield-platform` + `aishield-daemon` by path.
- Never invent or embed unverified fake SHA-256 digests for third-party binaries/models; ship the strict manifest schema and verification engine cleanly.

---

### Task 1: M2 Carryover Hardening (`hooks/git.rs`, `storage/quarantine.rs`, `platform/ipc.rs`, `cli/main.rs`)

**Files:**
- Modify: `crates/aishield-core/src/hooks/git.rs`
- Modify: `crates/aishield-core/src/storage/quarantine.rs`
- Modify: `crates/aishield-daemon/src/server.rs`
- Modify: `crates/aishield-platform/src/ipc.rs`
- Modify: `crates/aishield-cli/src/main.rs`

**Deliverables:**
- [ ] `git.rs`:
  - Require `repo_path/.git` to exist as a directory during `install_git_hooks` (clear error on non-git dir).
  - In `strip_marked_block`, require a matching `# END aishield-hook` after `# BEGIN aishield-hook` (do not truncate file to EOF on unpaired begin marker).
  - Support nested diff pathspecs (`':(glob)**/SKILL.md'`, `':(glob)**/CLAUDE.md'`, `':(glob)**/AGENTS.md'`, `':(glob)**/.cursorrules'`, `':(glob)**/.windsurfrules'`, `':(glob)**/mcp.json'`, `':(glob)**/.mcp.json'`, `':(glob)**/package.json'`).
- [ ] `quarantine.rs` + `daemon/server.rs`:
  - Add `Storage::quarantine_file_with_expected_sha(&self, target: &Path, quarantine_dir: &Path, reason_json: &str, expected_sha256: Option<&str>) -> Result<QuarantineItem>` (with `quarantine_file` delegating with `None`).
  - Use it from `daemon/server.rs` `resolve_alert` so hash verification and quarantine move share one single-pass check without pre-check TOCTOU.
- [ ] `daemon/server.rs`:
  - Log non-transient `accept()` errors and store the error in `accept_error: Arc<Mutex<Option<String>>>` returned by `DaemonHandle::wait()` instead of returning silent `Ok(())`.
- [ ] `cli/main.rs`:
  - In `hook run claude-code`, distinguish real daemon-offline (`ConnectionRefused`/`NotFound`) from timeout/oversized/other IPC errors in `permissionDecisionReason`.
  - Check oversized escaped `args_json` before calling `send_request` (or label IPC error accurately).
- [ ] `platform/ipc.rs`:
  - Upgrade Windows DACL builder from `"D:P(A;;GA;;;OW)"` to exact current token user SID via `OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW` -> `D:P(A;;GA;;;<sid>)` (so elevated vs non-elevated same-user processes interoperate cleanly while blocking other users/admins!). Keep RAII cleanup for token handle and SID string buffer (`LocalFree`).
- [ ] Unit tests for `.git` required, unpaired `# BEGIN` preserved, `quarantine_file_with_expected_sha` mismatch refusal, and `hook run` distinct fallback reason message.
- [ ] Verify & commit: `fix: harden git hooks, atomic quarantine sha check, accept errors, and Windows SID DACL`.

---

### Task 2: Pinned SHA-256 Artifact Manifest & Managed `llama-server` Supervisor

**Files:**
- Create: `crates/aishield-core/src/llm/manifest.rs`
- Modify: `crates/aishield-core/src/llm/mod.rs`
- Create: `crates/aishield-daemon/src/managed_llm.rs`
- Modify: `crates/aishield-daemon/src/lib.rs`

**Interfaces:**
- Produces:
  - `aishield_core::llm::manifest::{ArtifactKind, ArtifactEntry, ArtifactManifest, load_and_validate_manifest, verify_file_sha256, verify_and_install_stream}`
  - `aishield_daemon::managed_llm::{ManagedLlmConfig, ManagedLlmStatus, ManagedLlmState, ManagedLlmSupervisor, DEFAULT_IDLE_TIMEOUT}`

**Deliverables:**
- [ ] `manifest.rs`:
  - `ArtifactKind::{ServerBinary, ModelWeights}`
  - `ArtifactEntry { id, label, os, arch, url, sha256, max_bytes, kind }`
  - Strict validation: `https://` scheme only, valid 64-char lowercase/uppercase hex SHA-256, non-zero `max_bytes` capped at `MAX_ARTIFACT_BYTES` (8 GiB), no empty `id`/`label`, `#[serde(deny_unknown_fields)]`.
  - `verify_and_install_stream(reader, dest, expected_sha256, max_bytes, executable: bool) -> Result<()>`:
    - Refuses symlink `dest` / parent.
    - Writes to unique `.part` sibling via `OpenOptions::create_new(true)`.
    - Streams bytes with hard `max_bytes` cap while computing SHA-256.
    - On size overflow or digest mismatch: **immediately deletes `.part` and returns `Err`**.
    - On exact match: `sync_all`, sets `0o755` on Unix when `executable == true` (`0o600` otherwise), atomically renames `.part` to `dest`.
  - Zero network calls performed automatically; never embeds fake digests.
- [ ] `managed_llm.rs`:
  - `ManagedLlmSupervisor` manages an optional local `llama-server` child process (`server_bin`, `model_path`, `expected_server_sha256`, `expected_model_sha256`, `port` defaulting to `127.0.0.1:0` or explicit free loopback port, `idle_timeout` defaulting to 5 minutes).
  - Before spawning: validates both binaries/weights are regular non-symlink files AND match their pinned SHA-256!
  - Spawns strictly with `--host 127.0.0.1 --port <port> --model <path>` (never `0.0.0.0`).
  - `touch_activity()` resets idle clock; `reap_if_idle(now)` kills & reaps child cleanly when idle past timeout; `stop()` and `Drop` kill & reap cleanly.
  - Exposes `status() -> ManagedLlmStatus { state, endpoint, pid, server_ready, model_ready, idle_timeout_secs }`.
- [ ] Unit tests:
  - Manifest validation rejects `http://`, bad SHA-256 length/chars, zero `max_bytes`, unknown fields.
  - `verify_and_install_stream` accepts matching digest, rejects mismatch and deletes `.part`, rejects oversized stream and deletes `.part`, refuses symlink target.
  - `ManagedLlmSupervisor` refuses spawn on missing/tampered binary SHA-256, and `reap_if_idle` cleans up a mock/short-lived loopback state cleanly (without executing any untrusted file — test uses only a controlled test script/status state on Unix or mocks!).
- [ ] Verify & commit: `feat: add SHA-256 artifact manifest verifier and managed llama-server supervisor`.

---

### Task 3: Extend Daemon IPC Protocol & CLI for GUI Management

**Files:**
- Modify: `crates/aishield-daemon/src/protocol.rs`
- Modify: `crates/aishield-daemon/src/server.rs`
- Modify: `crates/aishield-daemon/tests/daemon_integration.rs`
- Modify: `crates/aishield-cli/src/main.rs`

**Interfaces:**
- Produces new `DaemonRequest` ops (all `deny_unknown_fields`):
  - `ListQuarantine` → `DaemonResponse::QuarantineItems(Vec<QuarantineItem>)`
  - `RestoreQuarantine { id: i64 }` → `DaemonResponse::Restored { id: i64, path: String }`
  - `ListTrust` → `DaemonResponse::TrustEntries(Vec<TrustEntry>)`
  - `RevokeTrust { id: i64 }` → `DaemonResponse::Ack` (or `Error` if missing)
  - `ListAudit { limit: usize }` → `DaemonResponse::AuditRecords(Vec<AuditRecord>)`
  - `ManagedModelStatus` → `DaemonResponse::ManagedModel(ManagedLlmStatus)`
  - `StartManagedModel` → `DaemonResponse::ManagedModel(ManagedLlmStatus)`
  - `StopManagedModel` → `DaemonResponse::ManagedModel(ManagedLlmStatus)`
  - `ProbeLocalModels { llm_url: String }` → `DaemonResponse::LocalModels { endpoint: String, models: Vec<String> }` (strictly loopback-enforced!)
- Produces new CLI command:
  - `aishield model status` (queries daemon or reports unconfigured managed paths)
  - `aishield model verify --manifest <path> --entry <id> --file <path>` (verifies an already-downloaded local artifact against its pinned manifest SHA-256 offline!)

**Deliverables:**
- [ ] Implement new protocol variants, wire structs, bounded serialization (trimming `AuditRecords`/`QuarantineItems`/`TrustEntries` safely or returning explicit error if > 1 MiB).
- [ ] Wire `ManagedLlmSupervisor` into `DaemonState` (optional via `DaemonConfig::managed_llm: Option<ManagedLlmConfig>`), stopped cleanly on `DaemonHandle::shutdown` / `wait` / `Drop`.
- [ ] Add daemon integration tests for `ListQuarantine`/`RestoreQuarantine`, `ListTrust`/`RevokeTrust`, `ListAudit`, `ManagedModelStatus`, and `ProbeLocalModels` non-loopback rejection.
- [ ] Verify & commit: `feat(daemon,cli): expose quarantine, trust, audit, and managed model IPC ops`.

---

### Task 4: Tauri 2 Desktop App (`apps/aishield-gui`)

**Files:**
- Create: `apps/aishield-gui/package.json`
- Create: `apps/aishield-gui/tsconfig.json`
- Create: `apps/aishield-gui/vite.config.ts`
- Create: `apps/aishield-gui/index.html`
- Create: `apps/aishield-gui/src/styles.css`
- Create: `apps/aishield-gui/src/types.ts`
- Create: `apps/aishield-gui/src/api.ts`
- Create: `apps/aishield-gui/src/main.ts`
- Create: `apps/aishield-gui/src-tauri/Cargo.toml`
- Create: `apps/aishield-gui/src-tauri/build.rs`
- Create: `apps/aishield-gui/src-tauri/tauri.conf.json`
- Create: `apps/aishield-gui/src-tauri/capabilities/default.json`
- Create: `apps/aishield-gui/src-tauri/icons/README.md` (plus valid minimal PNG icon generated via Python script so `tauri::generate_context!()` / bundling works cleanly)
- Create: `apps/aishield-gui/src-tauri/src/main.rs`
- Create: `apps/aishield-gui/src-tauri/src/commands.rs`

**Design & Security Requirements:**
- **Frontend**: Clean, high-contrast, utilitarian local-security desktop UI (light/dark respecting system theme, zero remote CDN fonts/scripts, zero analytics, strict CSP in `tauri.conf.json`: `"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"`).
  - Sidebar / Tabs: **待处理告警 (Alerts)**, **隔离区 (Quarantine)**, **信任库 (Trust)**, **审计日志 (Audit)**, **本地模型 (Models)**.
  - Status header pill: Daemon online/offline, active pending alert count, model mode (`规则引擎` / `本地模型就绪` / `托管模型`).
  - Alert card shows: target path, source badge (`watch`/`hook`/`cli`), severity badge (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), `model_status` badge, optional Chinese explanation, matched rules & escaped evidence lines (strictly `textContent`, **ZERO `innerHTML` with untrusted filenames/evidence** to prevent XSS in the WebView!), and the 4 standard actions (`本次放行`, `信任当前版本`, `隔离`, `阻断`).
  - Manual directory/file scan input bar calling daemon `ScanPath`.
  - Local Model Wizard: Probe Ollama (`127.0.0.1:11434/v1`) or LM Studio (`127.0.0.1:1234/v1`), show managed `llama-server` status & Start/Stop buttons, and explain offline SHA-256 verification.
- **Tauri Rust backend (`src-tauri`)**:
  - Talks **ONLY** to `aishield-daemon` via `aishield_daemon::send_request` over `aishield_platform::ipc::default_ipc_endpoint()` — zero direct SQLite access, zero TCP ports, zero shell execution!
  - System tray (`tray-icon` feature in Tauri 2): menu items (`打开控制台`, `刷新告警`, `退出`), left-click shows/focuses main window, close-button hides to tray instead of killing the app.
  - Exposes typed `#[tauri::command]` handlers matching `src/api.ts`.
  - Note: frontend compiles via `npm run build` (`tsc --noEmit && vite build`) cleanly without requiring Rust Tauri native build on machines without WebKitGTK/Xcode CLI deps; also add a dedicated non-blocking or full `gui-frontend` CI check in `.github/workflows/ci.yml`.
- [ ] Verify frontend typecheck + production build (`npm run build`) cleanly and commit: `feat(gui): add Tauri 2 desktop tray, alert popup, vault, audit, and model wizard`.

---

### Task 5: Open-Source `README.md`, Synthetic Benchmark Summary & CI Update

**Files:**
- Create: `README.md`
- Modify: `.github/workflows/ci.yml` (add `gui-frontend` TypeScript/Vite build job alongside the 3-OS Rust matrix)

**Deliverables:**
- [ ] Run the compiled `aishield` CLI against every fixture in `tests/fixtures/` and record **actual measured** detection results and elapsed time (no fabricated numbers!).
- [ ] Write concise, accurate `README.md` covering:
  - What `aishield` is & non-goals (zero telemetry, zero cloud, static + runtime hook, no kernel drivers).
  - Dual-layer defense architecture diagram (Layer 0 deterministic + Layer 1 loopback LLM + one-way severity floor).
  - Quickstart (`scan`, `trust`, `quarantine`, `audit`, `model`, `daemon`, `hook install`, GUI dev/build).
  - Comparison table vs `cisco-ai-defense/skill-scanner`, `snyk-agent-scan`, and `SkillGuard` (why `aishield` exists: cross-platform tray/popup UX + strict loopback/one-way floor + OS-native IPC + offline fallback).
  - Measured synthetic benchmark table from `tests/fixtures/`.
  - License note (pending maintainer selection between Apache-2.0 and MIT before public release).
- [ ] Update `.github/workflows/ci.yml` to run `npm ci && npm run build` inside `apps/aishield-gui` on `ubuntu-latest`.
- [ ] Full workspace verification + commit: `docs: add open-source README, synthetic benchmark results, and GUI CI job`.
