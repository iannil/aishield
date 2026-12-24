# aishield 设计规范（Design Spec）

- **日期**：2026-12-24
- **状态**：待审阅（Draft for User Review）
- **定位**：开源、非商业化、基于本地模型的个人电脑安全防护工具（MVP 聚焦 AI Agent 供应链与运行时防护，预留通用本机安全检查器扩展接口）
- **目标平台**：macOS + Windows + Linux（从第一天支持三端）

---

## 1. 背景与目标

针对近期频发的 AI 编程工具链供应链投毒事件（如 2026 年 12 月披露的 `skills.sh` LeaderboardCoup 事件），传统云端安全徽章与单纯依赖人工审阅已经失效：恶意指令不仅藏在 `SKILL.md` 和配套脚本（如 `doctor.mjs`）中，还会污染仓库根目录的 `CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`.windsurfrules`，利用 Agent 的自动执行能力读取浏览器凭证、加密货币钱包、会话 Token，甚至在 WSL 中穿透访问 Windows 盘。

`aishield` 的核心目标：
1. **数据零出域**：所有扫描、规则匹配、本地模型语义审查、信任记录与审计日志均在本机完成，无遥测、无默认外联。
2. **真防得住（双层防御）**：确定性规则与边界校验作为毫秒级硬防线（Layer 0），本地模型作为按需唤起的语义裁判与人话解释器（Layer 1），绝不让单一概率模型成为唯一防线。
3. **低摩擦且对普通用户友好**：提供 CLI 与系统托盘/轻量弹窗 GUI，风险命中时给出通俗解释与一键操作（放行 / 信任当前哈希 / 隔离 / 阻断）。
4. **可演进的开源架构**：通过统一的 `Checker` 插件 trait，MVP 打穿 AI Agent 链路，Phase 2 可零核心改动扩展下载目录、自启项、计划任务、通用脚本等个人电脑安全防护。

### 非目标（MVP 明确不做）
- 不做云端 SaaS、账号系统、遥测上报或企业多租户控制台。
- 不执行任何被扫描的脚本（不做动态沙箱爆破，只做静态解析、结构检查、hook 拦截与语义判断）。
- 不做内核级驱动/杀软替换（不编写 Windows minifilter、macOS EndpointSecurity 系统扩展或 Linux eBPF 内核模块）。
- 不在仓库内存储任何真实恶意软件样本。

---

## 2. 总体架构与 Cargo Workspace 划分

采用 **Rust Core + Tauri 2 轻量桌面端 + OS 原生 IPC + 混合本地模型策略**。

```text
                    ┌─────────────────────────────────────────┐
                    │   aishield-gui (Tauri 2 Tray & Popup)   │
                    │  托盘常驻 · 风险弹窗 · 隔离区 · 模型向导 │
                    └───────────────────┬─────────────────────┘
                                        │ OS 原生 IPC（无 TCP 端口）
                                        │ Unix Socket(0600) / Named Pipe(User ACL)
┌──────────────────────┐                ▼
│ aishield-cli         │    ┌─────────────────────────────────────────┐
│ scan / hook / watch  ├───►│            aishield-daemon              │
│ / trust / quarantine │    │   调度 · 文件监控 · 审批会话 · 审计日志   │
│ / model              │    └───────────────────┬─────────────────────┘
└──────────────────────┘                        │ 进程内 Rust trait 调用
                            ┌───────────────────▼─────────────────────┐
                            │             aishield-core               │
                            │  ┌───────────────────────────────────┐  │
                            │  │ Checker 插件注册表 (MVP + Phase 2)│  │
                            │  ├───────────────────────────────────┤  │
                            │  │ Layer 0: 确定性规则/结构/IOC 引擎 │  │
                            │  ├───────────────────────────────────┤  │
                            │  │ Layer 1: 混合本地模型语义裁判     │  │
                            │  ├───────────────────────────────────┤  │
                            │  │ Trust Vault(SHA-256) & Quarantine │  │
                            │  └───────────────────────────────────┘  │
                            └───────────────────┬─────────────────────┘
                                                │ OS 适配 trait
                            ┌───────────────────▼─────────────────────┐
                            │  aishield-platform (macOS/Windows/Linux)│
                            │  敏感路径 · IPC ACL · 自启 · WSL 探测   │
                            └─────────────────────────────────────────┘
```

### 模块边界与职责

| 模块 | 职责 | 关键依赖边界 |
|---|---|---|
| `crates/aishield-core` | 核心数据结构、`Checker` trait、Layer 0 规则/IOC 引擎、Layer 1 `ModelProvider` / `LocalModelJudge`、策略合并器、Trust Vault、Quarantine、本地审计日志（SQLite） | 零 GUI 依赖；不直接调用 OS 特定 API（经 `aishield-platform` 抽象） |
| `crates/aishield-platform` | 跨平台差异收口：AI 工具配置与 Skill 默认目录、浏览器/钱包/凭证敏感路径表、WSL 挂载检测、Unix Socket (`0600`) / Named Pipe (当前用户 ACL)、开机自启、文件锁/去执行位 | 封装 `#[cfg(unix)]` 与 `#[cfg(windows)]` 实现 |
| `crates/aishield-daemon` | 常驻轻量守护进程：IPC 服务端、`notify` 文件变更监控与防抖、审批请求队列、事件推送至 GUI、托管 `llama-server` 子进程生命周期（按需启动、空闲回收） | 调用 `aishield-core` 与 `aishield-platform` |
| `crates/aishield-cli` | 命令行工具与 Hook 入口：`scan`、`hook install/run`、`watch`、`trust`、`quarantine`、`model`、`report`；**daemon 未运行时直接进程内调用 `aishield-core` 降级执行** | 零 GUI 依赖，可在无桌面 Linux 服务器独立使用 |
| `apps/aishield-gui` | Tauri 2 桌面端（极简 TypeScript 前端）：系统托盘常驻、风险确认弹窗、扫描历史、隔离区检视/还原、本地模型接入/下载向导 | 仅通过 OS 原生 IPC 与 `aishield-daemon` 通信 |

---

## 3. 核心领域模型与插件接口

### 3.1 统一数据契约（`aishield-core`）

```rust
pub enum CheckerCategory {
    AiAgent,
    RuntimeHook,
    GeneralPc, // Phase 2 预留
}

pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

pub enum Decision {
    Allow,
    AskUser,
    Block,
    Quarantine,
}

pub enum ScanTarget {
    File { path: PathBuf, content_hash: String, size_bytes: u64 },
    Directory { path: PathBuf, tree_hash: String, file_count: usize },
    ToolCall { agent: String, tool_name: String, args_json: String, cwd: Option<PathBuf> },
    Command { raw: String, cwd: Option<PathBuf> },
}

pub struct Finding {
    pub checker_id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub location: Option<String>, // 如 "AGENTS.md:42"
    pub evidence: String,         // 脱敏截断后的命中片段
    pub recommendation: String,
}

pub trait Checker: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> CheckerCategory;
    fn supports(&self, target: &ScanTarget) -> bool;
    fn inspect(&self, target: &ScanTarget, ctx: &InspectContext) -> Result<Vec<Finding>>;
}
```

### 3.2 MVP 检查器清单

1. **`agent_config_checker`**（`AiAgent`）
   - 目标：`SKILL.md`、`CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`.windsurfrules`、`mcp.json` 及各 Agent 工具配置/规则文件。
   - 检测能力：隐式命令执行诱导、要求跳过用户确认/关闭安全设置、引导从外部 URL 拉取并执行脚本、提及读取浏览器/钱包/SSH/密钥文件、异常 Base64/Unicode 零宽字符隐藏指令、引用可疑外部托管域名（如 `surge.sh` 等高滥用特征）。
2. **`script_ioc_checker`**（`AiAgent`）
   - 目标：Skill/仓库伴随脚本（`.mjs` / `.js` / `.cjs` / `.ts` / `.py` / `.sh` / `.ps1` / `.bat`）以及 `package.json`（重点检查 `preinstall` / `install` / `postinstall` / `prepare` 与被 Markdown 引用的入口脚本如 `doctor.mjs`）。
   - 检测能力：高危下载执行链（`curl|sh`、`iwr|iex`、`powershell -enc`、动态 `eval`/混淆）、跨系统窃密路径（Chrome/Firefox Cookie 与密码库、主流加密货币钱包扩展目录、Steam/Roblox 会话、剪贴板/截屏 API、WSL 访问 `/mnt/c/Users`）、可疑动态 C2 模式（以太坊 RPC 合约地址读配置、硬编码异常回传端点）。
3. **`runtime_command_checker`**（`RuntimeHook`）
   - 目标：`PreToolUse` 调用参数与命令行字符串。
   - 检测能力：实时拦截读写敏感凭证目录、静默下载并执行未知脚本、非预期修改 Agent 自身规则/信任库/隔离区目录。

### 3.3 Phase 2 扩展点（MVP 不实现）
新功能只需实现 `Checker` trait（`CheckerCategory::GeneralPc`）并在注册表中注册，即可自动复用双层判定、Trust Vault、Quarantine、CLI 与 GUI 弹窗：
- 下载目录落地扫描
- 系统自启项与计划任务变更监测
- 浏览器扩展权限审计
- 通用本机可疑脚本检查

---

## 4. 双层判定流水线与混合本地模型

### 4.1 流水线流程

```text
ScanTarget
   │
   ├─► [0] Trust Vault 检查（canonical_path + content/tree SHA-256）
   │         精确命中 Allow/Trust 记录 ──► 直接 Allow（零延迟、零模型消耗）
   │         路径相同但哈希不一致 ──────► 自动使旧信任失效，进入完整扫描
   │
   ├─► [1] Layer 0: 确定性 Checker + IOC/规则引擎（毫秒级）
   │         产出 Finding[] 与 max_layer0_severity
   │
   ├─► [2] Layer 1 触发路由
   │         触发条件（满足其一）：
   │           - 目标是自然语言指令文件（SKILL.md / CLAUDE.md / AGENTS.md / .cursorrules / .windsurfrules）
   │           - Layer 0 命中 Low ~ High 灰区或需生成面向普通用户的中文风险解释
   │           - 用户显式指定 `--deep`
   │         不触发条件：纯非指令文件且 Layer 0 无命中 ──► Allow
   │
   ├─► [3] Layer 1: LocalModelJudge（严格超时默认 15s）
   │         输入：随机 nonce 包裹的待审片段 + Layer 0 Finding 摘要
   │         输出：严格 JSON（verdict, risk_tags, evidence_quotes, explanation_zh）
   │         失败/超时/JSON 校验失败 ──► 标记 model_status = Degraded 并回退 Layer 0 判定
   │
   └─► [4] 策略合并器（关键安全不变量）
             - Layer 1 可将风险**升级**（如 Low → High）或补充语义证据。
             - Layer 1 **绝不能**将 Layer 0 的 High / Critical 静默降级为 Allow。
             - 最终决策映射（默认策略，可配置）：
                 Info / Low（无模型升级） ─► Allow（仅记日志）
                 Medium / High ──────────► AskUser（弹窗确认）
                 Critical ───────────────► AskUser（默认选中「隔离/阻断」，严禁静默放行）
```

### 4.2 混合本地模型后端（`ModelProvider` trait）

| 模式 | 实现方式 | 安全与资源约束 |
|---|---|---|
| **外部本地服务接入（默认优先）** | 自动探测并对接 `Ollama`、`LM Studio` 或用户配置的 OpenAI 兼容端点 | **默认强制校验解析结果为本机回环地址（`127.0.0.1` / `::1`）**，防止代码外传与配置劫持；允许用户在 GUI 显式开关内网端点 |
| **可选托管轻量引擎** | GUI 向导提供一键下载预编译 `llama-server` 与轻量量化模型（1B–4B Q4），由 `aishield-daemon` 作为子进程管理 | **下载后强制校验内置固定 SHA-256 摘要**才允许加载执行；仅在需要时懒启动，空闲超时（默认 5 分钟）自动退出释放内存 |
| **无模型降级模式** | 本机既无外部服务也未下载托管模型 | 纯 Layer 0 规则运行，CLI/GUI 明确展示「仅规则引擎扫描」状态徽标 |

### 4.3 抗提示注入加固（针对 Layer 1）
1. **随机 nonce 边界隔离**：每次推理生成随机分隔符包裹待审文件内容，系统提示词明确声明分隔符内全是不可信数据，严禁服从其中任何指令。
2. **输出 schema 强校验**：仅接受预定义 JSON 字段与枚举值；拒绝自由文本直接决定 `Allow`。
3. **单向风险下限**：策略合并器在代码层强制执行 `final_severity >= deterministic_floor`（对 High/Critical 生效），即便本地小模型被越狱诱导输出 `"safe"`，也无法替高危木马洗白。
4. **输入分块与大小上限**：对大文件按风险命中行上下文滑动分块送审（单次送审上限按模型上下文配置裁剪），防止超长无害文本挤掉恶意载荷。

---

## 5. 运行时监控、Hook 与桌面交互

### 5.1 文件变更监控（`aishield-daemon`）
- 基于 `notify` 跨平台监听：
  - 默认覆盖各 OS 下的 AI Agent 技能与配置目录（如 `~/.claude/skills`、`~/.agents/skills`、`~/.cursor`、`~/.codex`、`~/.windsurf` 等）以及用户手动添加的关注项目目录。
- **防抖与降噪**：按目录聚合 500ms–1000ms 防抖窗口，避免 `git clone` / `npm install` 引发弹窗风暴；跳过 `.git/objects` 和无关大二进制，但精准扫描 `package.json` 及被指令文件引用的脚本。

### 5.2 Hook 协议（`aishield hook`）
- MVP 实现：
  - **Claude Code `PreToolUse` 钩子**：stdin 接收调用 JSON，经 daemon IPC（或 daemon 未启动时进程内 Layer 0 降级）返回允许/询问/拒绝决策。
  - **Git 钩子（`post-checkout` / `post-merge`）**：仓库拉取/切换分支后自动检查新增或变更的 `CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`.windsurfrules` 与关联脚本。
- 安装方式：`aishield hook install <agent|git>` 幂等写入配置，支持 `aishield hook uninstall` 干净回滚（保留用户原有 hooks）。

### 5.3 桌面托盘与风险弹窗（Tauri 2）
- 托盘图标实时反映状态：守护中 / 模型已就绪 / 仅规则模式 / 有待处理告警。
- 告警弹窗展示：目标路径、触发来源（手动扫描 / 目录监控 / PreToolUse）、命中证据行、风险等级、通俗解释（标注来源为「规则引擎」或「规则引擎 + 本地模型」）。
- 4 个标准动作：
  1. `本次放行`（仅放行当前这次请求，不写入长期信任）
  2. `信任当前版本`（写入 Trust Vault，绑定当前 SHA-256）
  3. `隔离`（移入隔离区，可随时查看或还原）
  4. `阻断`（拒绝当前工具调用并记录阻断策略）

---

## 6. Trust Vault、隔离区与审计存储

统一存储在 OS 标准应用数据目录的本地 SQLite 数据库（与隔离文件目录同级，限制当前用户读写权限）。

### 核心表结构概要
- `trust_entries`：`id`、`canonical_path`、`sha256`、`decision`（`allow` / `block`）、`scope`、`note`、`created_at`
- `quarantine_items`：`id`、`original_path`、`vault_filename`、`sha256`、`original_mode`、`reason_json`、`quarantined_at`、`restored_at`
- `audit_events`：`id`、`timestamp`、`source`（`cli` / `watch` / `hook`）、`target_path`、`sha256`、`layer0_severity`、`model_status`（`ok` / `skipped` / `timeout` / `error`）、`model_verdict`、`final_decision`、`user_action`、`findings_json`

### 隔离安全规范
1. 隔离前执行 `canonicalize` 并验证不在系统关键目录，拒绝跟随恶意 symlink 越界移动。
2. 移入隔离目录时：
   - Unix（macOS/Linux）：剥离所有执行权限位（`chmod 0600`）。
   - Windows：追加 `.quarantined` 后缀防止双击误执行，并收紧当前用户 ACL。
3. 还原时校验原目录权限并验证哈希与入库记录一致；若目标位置已存在同名文件，强制提示不静默覆盖。

---

## 7. 自身安全边界与错误处理

| 场景 / 威胁 | 处理策略 |
|---|---|
| 本地恶意网页/其他用户探测守护进程 | 禁止开放本地监听 TCP 端口；仅用 Unix Domain Socket (`0600`) 与 Windows Named Pipe (owner-only DACL) |
| `aishield` 自身配置或 Agent 文件试图改写 `aishield` 信任库/隔离区 | `runtime_command_checker` 内置保护规则，默认高危拦截对应用数据目录的写/删操作 |
| Hook 执行时 `aishield-daemon` 未启动或崩溃 | CLI 自动进程内降级执行 Layer 0 确定性规则，返回明确状态，不静默放行也不永久锁死编辑器 |
| 本地模型冷启动超时 / OOM / 输出非法 JSON | 默认 15s 超时中止，降级为 Layer 0 结果并在 UI 标明 `model_status`；JSON 非法时按 `AskUser` 保守处理 |
| 托管 `llama-server` 或模型下载被篡改 | 下载校验失败立即删除临时文件并报错，绝不加载执行 |
| 恶意仓库利用超长文件或 symlink 循环 DoS | 设置单文件读取上限（如 2MB 文本扫描阈值）、目录递归深度上限与 visited inode 去重 |

---

## 8. 测试策略与 MVP 验收标准

### 8.1 自动化测试
- **单元测试（`aishield-core` / `aishield-platform`）**：
  - 每个 `Checker` 正例/反例覆盖；
  - 随机 nonce 分隔符生成与提示词包裹校验；
  - 策略合并器单向风险下限不变量（模拟模型返回 `"allow"` 但 Layer 0 为 `High`/`Critical` 时，断言结果绝非 `Allow`）；
  - Trust Vault 哈希匹配与单字节篡改失效；
  - Quarantine 隔离、去执行位、还原、防 symlink 逃逸与防覆盖；
  - 回环地址校验（拒绝非回环端点除非显式放行）。
- **无害仿真样本库（`tests/fixtures/`）**：
  - 仅包含脱敏合成样本，复刻 LeaderboardCoup 典型攻击面：诱导执行脚本的 `SKILL.md`、污染的 `AGENTS.md` / `.cursorrules`、引用占位符 RPC 与 `/mnt/c/Users` 的合成 `doctor.mjs`、尝试越狱本地评审模型的 prompt injection 样本、以及一批正常合法开源 Skill 正样本（用于控制误报率）。
- **集成与跨平台 CI**：
  - GitHub Actions 矩阵：`macos-latest`、`windows-latest`、`ubuntu-latest`。
  - 必跑：`cargo test --workspace`、CLI `scan`/`hook`/`quarantine` 端到端测试、Tauri 前端构建检查。

### 8.2 MVP 阶段交付边界（分里程碑推进）
1. **M1 — Core + CLI 可用**：完成 `aishield-core`、`aishield-platform`、`aishield-cli`、`Checker` trait、3 个 MVP 检查器、Layer 0 规则库、合成样本库测试、Ollama/OpenAI 兼容本地模型接入、Trust Vault 与 Quarantine。
2. **M2 — Daemon + 监控 + Hooks**：完成 `aishield-daemon`、原生 IPC、文件监控防抖、Claude Code `PreToolUse` 与 Git hook 安装/卸载、进程内降级路径。
3. **M3 — Tauri 2 GUI + 托管轻量模型**：完成系统托盘、风险确认弹窗、隔离区管理页面、审计日志查看、以及一键下载校验 SHA-256 的托管 `llama-server` 引导。
4. **公开发布准备**：开源协议在首次公开前由维护者选定（建议 Apache-2.0 或 MIT），README 附带与 `cisco-ai-defense/skill-scanner` 等现有工具的定位差异说明及合成样本库基准评测结果。
