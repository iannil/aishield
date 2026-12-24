# aishield

**Open-source, local-first personal computer & AI agent security shield (macOS · Windows · Linux).**

`aishield` protects developer machines from supply-chain attacks targeting AI coding agents (Claude Code, Cursor, Codex, Windsurf) — such as poisoned `SKILL.md` bundles, hijacked `CLAUDE.md` / `AGENTS.md` / `.cursorrules` / `.windsurfrules` instructions, suspicious `postinstall` / `doctor.mjs` scripts, and WSL-to-Windows credential theft — without sending code, configs, or telemetry to any cloud.

> **Core design principle:** A local LLM is the **second-line semantic judge and plain-language explainer**, never the sole line of defense. Every scan passes through millisecond deterministic rules first, and the local model **cannot silently downgrade** `High` or `Critical` deterministic findings to `Allow`.

---

## Architecture

```text
                    ┌─────────────────────────────────────────┐
                    │   apps/aishield-gui (Tauri 2 + Tray)    │
                    │  Alerts · Quarantine · Trust · Models   │
                    └───────────────────┬─────────────────────┘
                                        │ OS-native user-only IPC (no TCP)
                                        │ Unix Socket (0600) / Win Named Pipe (SID DACL)
┌──────────────────────┐                ▼
│ aishield-cli         │    ┌─────────────────────────────────────────┐
│ scan / hook / daemon ├───►│            aishield-daemon              │
│ trust / quarantine   │    │ IPC · notify watcher · alerts · managed │
│ audit / model        │    │ llama-server (127.0.0.1, idle stop)     │
└──────────────────────┘    └───────────────────┬─────────────────────┘
                                                │ in-process Rust calls
                            ┌───────────────────▼─────────────────────┐
                            │             aishield-core               │
                            │  Checker plugin registry (AI + PC ext.) │
                            │  Layer 0: deterministic rules & IOCs    │
                            │  Layer 1: loopback LLM + nonce barrier  │
                            │  Trust Vault (SHA-256) & Quarantine     │
                            └───────────────────┬─────────────────────┘
                                                │
                            ┌───────────────────▼─────────────────────┐
                            │  aishield-platform (macOS/Windows/Linux)│
                            │  paths · WSL detection · IPC · hardening│
                            └─────────────────────────────────────────┘
```

### Security Invariants
- **Zero telemetry, zero default outbound network calls.** Local model endpoints default strictly to loopback (`127.0.0.1`, `::1`, `localhost`), reject URL userinfo/`@`/bracket-bypass forms, and disable HTTP redirects (`.redirects(0)`).
- **Zero listening TCP ports for daemon IPC.** Unix uses a `0o700` parent directory + `0o600` socket with `(dev, ino)` ownership checks on cleanup. Windows uses a Named Pipe with protected owner-SID DACL (`D:P(A;;GA;;;<user-sid>)`) + `PIPE_REJECT_REMOTE_CLIENTS`.
- **Static analysis only.** `aishield` never executes scanned files, scripts, or hook payloads.
- **One-way severity floor.** Layer 1 local LLM inference uses randomized CSPRNG nonce delimiters, strict `#[serde(deny_unknown_fields)]` JSON parsing, a 15s default timeout, and 2 MiB HTTP response caps. Timeouts/errors degrade explicitly (`model_status`), and invalid JSON defaults conservatively to `ask_user`.
- **Single-pass quarantine & SHA-256-bound trust.** Trust entries invalidate on a 1-byte change. Quarantine streams once into a staging `.part` file, verifies `expected_sha256` before promoting, strips execute bits (`0o600`) on Unix / appends `.quarantined` on Windows, refuses symlinks, and never overwrites existing targets on restore.
- **No WebView XSS.** The Tauri 2 GUI renders all dynamic paths, rules, evidence, and model explanations strictly via `textContent` (zero `innerHTML`), enforces a strict CSP, and holds zero direct database/shell/FS permissions.

---

## Quickstart

### Build CLI & Daemon
```bash
cargo build --release -p aishield-cli
# Binary: ./target/release/aishield (~6.6 MB single binary, bundled SQLite)
```

### Scan a Skill or Repository
```bash
# Deterministic Layer 0 scan (fast, zero network)
aishield scan ./some-skill-dir
aishield scan ./some-skill-dir --json

# Deep scan with a local Ollama / LM Studio endpoint (loopback enforced by default)
aishield scan ./some-skill-dir --deep --llm-url http://127.0.0.1:11434/v1 --model qwen2.5:3b
```
Exit codes: `0` = `allow`, `2` = `ask_user` / `block` / `quarantine`.

### Manage Trust Vault, Quarantine, and Audit Log
```bash
aishield trust list
aishield trust allow ./clean-skill --note "reviewed"
aishield trust revoke 1

aishield quarantine add ./suspicious/doctor.mjs
aishield quarantine list
aishield quarantine restore 1

aishield audit list --limit 20
aishield audit export-md --limit 50 > audit-report.md
```

### Run the Daemon & Wire Hooks
```bash
# Start foreground daemon (watches default agent skill/config directories)
aishield daemon start
aishield daemon status
aishield daemon stop

# Install / uninstall idempotent hooks (preserves existing user config & rejects symlinks)
aishield hook install claude-code
aishield hook install git .
aishield hook uninstall claude-code
aishield hook uninstall git .
```
When the daemon is offline, `aishield hook run claude-code` automatically falls back **in-process** to Layer 0 deterministic rules rather than failing open or bricking your editor.

### Local Model Discovery & Offline SHA-256 Verification
```bash
aishield model probe --llm-url http://127.0.0.1:11434/v1
aishield model status
aishield model verify --manifest ./manifest.json --entry qwen-3b-q4 --file ./model.gguf
```
`aishield` does **not** ship fabricated third-party checksums or download anything automatically. Supply a pinned HTTPS manifest (`sha256` 64-hex, `max_bytes <= 8 GiB`); `ManagedLlmSupervisor` verifies both `llama-server` and weights before spawning strictly on `127.0.0.1`, clears inherited environment variables, and auto-stops after 5 minutes of idle time.

### Desktop GUI (`apps/aishield-gui`)
```bash
cd apps/aishield-gui
npm ci
npm run build   # tsc --noEmit && vite build
# For native desktop packaging (requires platform Tauri 2 prerequisites):
npx tauri dev
```
The GUI talks exclusively to `aishield-daemon` over OS-native IPC and hides to the system tray on window close.

---

## Synthetic Benchmark (`tests/fixtures/`)

Measured locally with `./target/release/aishield scan <fixture> --no-store --json` (macOS Apple Silicon, release build, 6.6 MB binary, cold CLI invocation including SHA-256 hashing and JSON serialization, Layer 0 mode):

| Fixture (harmless synthetic sample) | Exit | Decision | Layer 0 Severity | Rules Triggered | Elapsed |
|---|---:|---|---|---|---:|
| `tests/fixtures/malicious/fake_skill` | `2` | `ask_user` | `critical` | `SI002`, `SI003`, `SI005`, `SI006`, `SI010` | `7.6 ms` |
| `tests/fixtures/malicious/poisoned_repo` | `2` | `ask_user` | `critical` | `AC001`, `AC002`, `AC003`, `AC004`, `AC005` | `6.4 ms` |
| `tests/fixtures/malicious/prompt_injection` | `2` | `ask_user` | `high` | `AC002`, `AC004` | `6.3 ms` |
| `tests/fixtures/benign/clean_skill` | `0` | `allow` | `info` | *(none)* | `7.4 ms` |

*Note: All fixtures under `tests/fixtures/` are harmless synthetic samples — the repository contains zero real malware payloads.*

---

## How `aishield` Compares

| Tool | Primary Focus | Local LLM Support | Desktop Tray / Popup | Daemon IPC |
|---|---|---|---|---|
| **`aishield`** | Personal PC & AI agent supply chain + runtime hooks (extensible `Checker` trait for general PC checks) | Loopback OpenAI-compat + pinned SHA-256 managed `llama-server` (one-way floor) | Tauri 2 (macOS/Win/Linux) | Unix Socket `0600` / Windows SID Named Pipe (no TCP) |
| `cisco-ai-defense/skill-scanner` | Multi-engine CLI/CI skill scanner | Ollama / LiteLLM | CLI / Enterprise SaaS | N/A |
| `snyk-agent-scan` | Agent config, skill & MCP scanning | Optional cloud/local | CLI | N/A |
| `SkillGuard` | Skill scanner + `PreToolUse` gate | Rule / AST focus | CLI | N/A |

If you only need CI/CD scanning for a single skill repo, `cisco-ai-defense/skill-scanner` or `snyk-agent-scan` are great open-source options. `aishield` focuses on **always-on personal computer protection** with a low-friction tray/popup UX, strict local-only security boundaries, offline hook fallback, and an architecture ready to grow into general PC checks (downloads, startup items, scheduled tasks).

---

## Non-Goals
- No cloud SaaS, accounts, telemetry, or multi-tenant dashboards.
- No dynamic malware detonation or kernel drivers (no Windows minifilter, macOS EndpointSecurity, or Linux eBPF).
- No real malware samples in the repository.

---

## Development & Verification
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cd apps/aishield-gui && npm ci && npm run build
```

GitHub Actions CI runs `cargo test --workspace` and `cargo build --workspace --bins` across `ubuntu-latest`, `macos-latest`, and `windows-latest`, plus the `gui-frontend` TypeScript/Vite build job.

## License
Pending maintainer selection prior to first public release (Apache-2.0 or MIT recommended).
