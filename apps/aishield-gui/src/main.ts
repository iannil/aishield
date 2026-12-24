import {
  listAudit,
  listPendingAlerts,
  listQuarantine,
  listTrust,
  managedModelStatus,
  onRefreshAlerts,
  pingDaemon,
  probeLocalModels,
  resolveAlert,
  restoreQuarantine,
  revokeTrust,
  scanPath,
  startManagedModel,
  stopManagedModel,
} from './api';
import type {
  AlertAction,
  AuditRecord,
  LocalModelsResult,
  ManagedLlmState,
  ManagedLlmStatus,
  ModelStatus,
  PendingAlert,
  QuarantineItem,
  ScanReport,
  Severity,
  TrustEntry,
} from './types';

type TabId = 'alerts' | 'quarantine' | 'trust' | 'audit' | 'models';

interface AppState {
  activeTab: TabId;
  daemonOnline: boolean;
  daemonVersion: string | null;
  modelConfigured: boolean;
  daemonError: string | null;
  alerts: PendingAlert[];
  quarantine: QuarantineItem[];
  trust: TrustEntry[];
  audit: AuditRecord[];
  managedStatus: ManagedLlmStatus | null;
  probeUrl: string;
  probeResult: LocalModelsResult | null;
  probeError: string | null;
  scanPathInput: string;
  scanDeep: boolean;
  scanResult: ScanReport | null;
  scanError: string | null;
  scanning: boolean;
  refreshing: boolean;
  busyKey: string | null;
  toast: { kind: 'ok' | 'err'; text: string } | null;
}

const state: AppState = {
  activeTab: 'alerts',
  daemonOnline: false,
  daemonVersion: null,
  modelConfigured: false,
  daemonError: null,
  alerts: [],
  quarantine: [],
  trust: [],
  audit: [],
  managedStatus: null,
  probeUrl: 'http://127.0.0.1:11434/v1',
  probeResult: null,
  probeError: null,
  scanPathInput: '',
  scanDeep: false,
  scanResult: null,
  scanError: null,
  scanning: false,
  refreshing: false,
  busyKey: null,
  toast: null,
};

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function createShieldSvg(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('class', 'brand-logo');
  svg.setAttribute('aria-hidden', 'true');

  const shield = document.createElementNS(ns, 'path');
  shield.setAttribute(
    'd',
    'M12 2.5L4.5 5.6V11.4C4.5 16.3 7.7 20.6 12 21.8C16.3 20.6 19.5 16.3 19.5 11.4V5.6L12 2.5Z',
  );
  shield.setAttribute('stroke', 'currentColor');
  shield.setAttribute('stroke-width', '1.8');
  shield.setAttribute('stroke-linejoin', 'round');

  const check = document.createElementNS(ns, 'path');
  check.setAttribute('d', 'M8.8 12.2L11 14.4L15.4 9.8');
  check.setAttribute('stroke', 'currentColor');
  check.setAttribute('stroke-width', '1.8');
  check.setAttribute('stroke-linecap', 'round');
  check.setAttribute('stroke-linejoin', 'round');

  svg.append(shield, check);
  return svg;
}

function shortHash(hash: string | null | undefined): string {
  if (!hash) return '-';
  return hash.length > 12 ? hash.slice(0, 12) : hash;
}

function severityClass(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'critical':
      return 'sev-critical';
    case 'high':
      return 'sev-high';
    case 'medium':
      return 'sev-medium';
    case 'low':
      return 'sev-low';
    default:
      return 'sev-info';
  }
}

function severityLabel(sev: Severity | string): string {
  return sev.toUpperCase();
}

function modelStatusLabel(status: ModelStatus | string): string {
  switch (status) {
    case 'ok':
      return '规则引擎 + 本地模型';
    case 'skipped':
      return '规则引擎';
    case 'timeout':
      return '模型超时';
    case 'error':
      return '模型错误';
    case 'degraded':
      return '模型降级';
    default:
      return status;
  }
}

function decisionLabel(decision: string): string {
  switch (decision) {
    case 'allow':
      return '放行 (allow)';
    case 'ask_user':
      return '待确认 (ask_user)';
    case 'block':
      return '阻断 (block)';
    case 'quarantine':
      return '隔离 (quarantine)';
    default:
      return decision;
  }
}

function managedStateLabel(s: ManagedLlmState): string {
  switch (s) {
    case 'running':
      return '运行中 (running)';
    case 'stopped':
      return '已停止 (stopped)';
    case 'unconfigured':
      return '未配置 (unconfigured)';
    case 'error':
      return '异常 (error)';
  }
}

function errorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

function setToast(kind: 'ok' | 'err', text: string): void {
  state.toast = { kind, text };
}

let isComposing = false;
let pendingBackgroundRender = false;
let lastPolledSignature = '';

function computePolledSignature(): string {
  return JSON.stringify({
    daemonOnline: state.daemonOnline,
    daemonVersion: state.daemonVersion,
    modelConfigured: state.modelConfigured,
    daemonError: state.daemonError,
    alerts: state.alerts,
    quarantine: state.quarantine,
    trust: state.trust,
    audit: state.audit,
    managedStatus: state.managedStatus,
  });
}

function isInputFocused(): boolean {
  const active = document.activeElement;
  return (
    active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement
  );
}

async function refreshAll(background = false): Promise<void> {
  if (state.refreshing) return;
  state.refreshing = true;
  if (!background) {
    render();
  }

  try {
    const pong = await pingDaemon();
    state.daemonOnline = true;
    state.daemonVersion = pong.version;
    state.modelConfigured = pong.model_configured;
    state.daemonError = null;

    const [alertsRes, quarantineRes, trustRes, auditRes, modelRes] =
      await Promise.allSettled([
        listPendingAlerts(),
        listQuarantine(),
        listTrust(),
        listAudit(100),
        managedModelStatus(),
      ]);

    if (alertsRes.status === 'fulfilled') state.alerts = alertsRes.value;
    if (quarantineRes.status === 'fulfilled') {
      state.quarantine = quarantineRes.value;
    }
    if (trustRes.status === 'fulfilled') state.trust = trustRes.value;
    if (auditRes.status === 'fulfilled') state.audit = auditRes.value;
    if (modelRes.status === 'fulfilled') state.managedStatus = modelRes.value;
  } catch (err) {
    state.daemonOnline = false;
    state.daemonVersion = null;
    state.modelConfigured = false;
    state.managedStatus = null;
    state.alerts = [];
    state.daemonError = errorMessage(err);
  } finally {
    state.refreshing = false;
    const nextSig = computePolledSignature();
    if (background) {
      if (nextSig !== lastPolledSignature) {
        if (isComposing || isInputFocused()) {
          pendingBackgroundRender = true;
        } else {
          lastPolledSignature = nextSig;
          pendingBackgroundRender = false;
          render();
        }
      }
    } else {
      lastPolledSignature = nextSig;
      pendingBackgroundRender = false;
      render();
    }
  }
}

async function handleScan(): Promise<void> {
  const target = state.scanPathInput.trim();
  if (!target) {
    state.scanError = '请输入需要扫描的文件或目录路径';
    state.scanResult = null;
    render();
    return;
  }
  state.scanning = true;
  state.scanError = null;
  render();

  try {
    state.scanResult = await scanPath(target, state.scanDeep);
    setToast('ok', `扫描完成: ${state.scanResult.target}`);
    await refreshAll();
  } catch (err) {
    state.scanError = errorMessage(err);
    state.scanResult = null;
  } finally {
    state.scanning = false;
    render();
  }
}

async function handleResolveAlert(
  alertId: number,
  action: AlertAction,
): Promise<void> {
  const key = `alert:${alertId}`;
  state.busyKey = key;
  render();
  try {
    await resolveAlert(alertId, action);
    setToast('ok', `告警 #${alertId} 已处理 (${action})`);
    await refreshAll();
  } catch (err) {
    setToast('err', `处理告警 #${alertId} 失败: ${errorMessage(err)}`);
  } finally {
    state.busyKey = null;
    render();
  }
}

async function handleRestoreQuarantine(id: number): Promise<void> {
  state.busyKey = `restore:${id}`;
  render();
  try {
    const res = await restoreQuarantine(id);
    setToast('ok', `已还原至 ${res.path}`);
    await refreshAll();
  } catch (err) {
    setToast('err', `还原失败: ${errorMessage(err)}`);
  } finally {
    state.busyKey = null;
    render();
  }
}

async function handleRevokeTrust(id: number): Promise<void> {
  state.busyKey = `trust:${id}`;
  render();
  try {
    await revokeTrust(id);
    setToast('ok', `已撤销信任条目 #${id}`);
    await refreshAll();
  } catch (err) {
    setToast('err', `撤销失败: ${errorMessage(err)}`);
  } finally {
    state.busyKey = null;
    render();
  }
}

async function handleProbeModels(): Promise<void> {
  const url = state.probeUrl.trim();
  if (!url) {
    state.probeError = '请输入本地 OpenAI 兼容模型端点 URL';
    state.probeResult = null;
    render();
    return;
  }
  state.busyKey = 'probe';
  state.probeError = null;
  render();
  try {
    state.probeResult = await probeLocalModels(url);
    setToast(
      'ok',
      `探测成功，发现 ${state.probeResult.models.length} 个模型`,
    );
  } catch (err) {
    state.probeError = errorMessage(err);
    state.probeResult = null;
  } finally {
    state.busyKey = null;
    render();
  }
}

async function handleManagedAction(action: 'start' | 'stop'): Promise<void> {
  state.busyKey = `managed:${action}`;
  render();
  try {
    state.managedStatus =
      action === 'start'
        ? await startManagedModel()
        : await stopManagedModel();
    setToast(
      'ok',
      action === 'start' ? '托管模型已启动' : '托管模型已停止',
    );
    await refreshAll();
  } catch (err) {
    setToast(
      'err',
      `${action === 'start' ? '启动' : '停止'}托管模型失败: ${errorMessage(err)}`,
    );
  } finally {
    state.busyKey = null;
    render();
  }
}

function renderTopbar(): HTMLElement {
  const header = el('header', 'topbar');

  const topRow = el('div', 'topbar-row');
  const brandGroup = el('div', 'brand-group');
  brandGroup.append(
    createShieldSvg(),
    el('span', 'brand-title', 'aishield'),
    el('span', 'brand-sub', '本地 AI 安全与隐私守护台'),
  );

  const pills = el('div', 'status-pills');
  const daemonPill = el(
    'span',
    `pill ${state.daemonOnline ? 'pill-online' : 'pill-offline'}`,
  );
  daemonPill.append(
    el('span', 'dot'),
    document.createTextNode(
      state.daemonOnline
        ? `守护中${state.daemonVersion ? ` v${state.daemonVersion}` : ''}`
        : '守护进程未启动',
    ),
  );

  let modeText = '规则引擎';
  if (state.managedStatus?.state === 'running') {
    modeText = '托管模型';
  } else if (state.modelConfigured) {
    modeText = '本地模型就绪';
  }
  const modePill = el('span', 'pill pill-model', modeText);

  const alertPill = el(
    'span',
    `pill ${state.alerts.length > 0 ? 'pill-alert' : ''}`,
    `待处理告警 ${state.alerts.length}`,
  );

  const refreshBtn = el(
    'button',
    'btn btn-sm',
    state.refreshing ? '刷新中...' : '刷新',
  );
  refreshBtn.type = 'button';
  refreshBtn.disabled = state.refreshing;
  refreshBtn.addEventListener('click', () => {
    void refreshAll();
  });

  pills.append(daemonPill, modePill, alertPill, refreshBtn);
  topRow.append(brandGroup, pills);

  const scanForm = el('form', 'scan-bar');
  const scanInput = el('input', 'input');
  scanInput.type = 'text';
  scanInput.dataset.field = 'scan-path';
  scanInput.placeholder = '输入文件或目录路径快速扫描 (例如 ~/.claude/skills/example)';
  scanInput.value = state.scanPathInput;
  scanInput.addEventListener('input', () => {
    state.scanPathInput = scanInput.value;
  });

  const deepLabel = el('label', 'checkbox-label');
  const deepCheck = el('input');
  deepCheck.type = 'checkbox';
  deepCheck.checked = state.scanDeep;
  deepCheck.addEventListener('change', () => {
    state.scanDeep = deepCheck.checked;
  });
  deepLabel.append(deepCheck, document.createTextNode('深度模型分析'));

  const scanBtn = el(
    'button',
    'btn btn-primary',
    state.scanning ? '扫描中...' : '扫描',
  );
  scanBtn.type = 'submit';
  scanBtn.disabled = state.scanning;

  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    void handleScan();
  });

  scanForm.append(scanInput, deepLabel, scanBtn);
  header.append(topRow, scanForm);
  return header;
}

function renderSidebar(): HTMLElement {
  const nav = el('nav', 'sidebar');
  const tabs: Array<{ id: TabId; label: string; count?: number }> = [
    { id: 'alerts', label: '待处理告警', count: state.alerts.length },
    { id: 'quarantine', label: '隔离区', count: state.quarantine.length },
    { id: 'trust', label: '信任库', count: state.trust.length },
    { id: 'audit', label: '审计日志', count: state.audit.length },
    { id: 'models', label: '本地模型' },
  ];

  for (const tab of tabs) {
    const btn = el(
      'button',
      `nav-btn ${state.activeTab === tab.id ? 'active' : ''}`,
    );
    btn.type = 'button';
    btn.append(el('span', undefined, tab.label));
    if (tab.count !== undefined) {
      btn.append(el('span', 'nav-count', String(tab.count)));
    }
    btn.addEventListener('click', () => {
      state.activeTab = tab.id;
      render();
    });
    nav.append(btn);
  }
  return nav;
}

function renderFindingList(report: ScanReport): HTMLElement {
  const list = el('div', 'findings-list');
  for (const finding of report.findings) {
    const item = el('div', 'finding-item');

    const head = el('div', 'finding-head');
    head.append(
      el(
        'span',
        `badge ${severityClass(finding.severity)}`,
        severityLabel(finding.severity),
      ),
      el('span', 'badge mono', finding.rule_id),
      el('span', 'finding-title', finding.title),
    );
    item.append(head);

    if (finding.location) {
      item.append(el('div', 'meta-row mono', `位置: ${finding.location}`));
    }
    if (finding.evidence) {
      item.append(el('pre', 'evidence-pre', finding.evidence));
    }
    if (finding.recommendation) {
      item.append(el('div', 'meta-row', `建议: ${finding.recommendation}`));
    }
    list.append(item);
  }
  return list;
}

function renderScanResultCard(): HTMLElement | null {
  if (state.scanError) {
    const banner = el('div', 'banner banner-err');
    banner.append(el('span', undefined, `扫描失败: ${state.scanError}`));
    const close = el('button', 'btn btn-sm', '关闭');
    close.type = 'button';
    close.addEventListener('click', () => {
      state.scanError = null;
      render();
    });
    banner.append(close);
    return banner;
  }

  if (!state.scanResult) return null;
  const r = state.scanResult;
  const card = el('div', 'card');

  const head = el('div', 'card-header');
  head.append(el('div', 'target-path', `扫描结果: ${r.target}`));
  const badges = el('div', 'badges');
  badges.append(
    el(
      'span',
      `badge ${severityClass(r.final_severity)}`,
      severityLabel(r.final_severity),
    ),
    el('span', 'badge badge-zh', decisionLabel(r.decision)),
    el('span', 'badge badge-zh', modelStatusLabel(r.model_status)),
  );
  const close = el('button', 'btn btn-sm', '收起');
  close.type = 'button';
  close.addEventListener('click', () => {
    state.scanResult = null;
    render();
  });
  badges.append(close);
  head.append(badges);
  card.append(head);

  const meta = el('div', 'meta-row');
  meta.append(
    el('span', 'mono', `SHA-256: ${shortHash(r.sha256)}`),
    el('span', undefined, `命中规则数: ${r.findings.length}`),
    el(
      'span',
      undefined,
      `信任缓存: ${r.trusted_cache_hit ? '命中' : '未命中'}`,
    ),
  );
  card.append(meta);

  if (r.model_judgment) {
    const box = el('div', 'explanation-box');
    box.append(
      el('div', 'explanation-label', '本地模型研判说明'),
      el('div', undefined, r.model_judgment.explanation_zh),
    );
    card.append(box);
  }
  if (r.findings.length > 0) {
    card.append(renderFindingList(r));
  }
  return card;
}

function renderAlertsTab(container: HTMLElement): void {
  const header = el('div', 'section-header');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'section-title', '待处理告警'),
    el(
      'p',
      'section-desc',
      '来自文件系统监听、Agent Hook 或本地扫描的高风险拦截请求，所有路径与证据均以纯文本安全渲染。',
    ),
  );
  header.append(titleWrap);
  container.append(header);

  if (state.alerts.length === 0) {
    container.append(
      el(
        'div',
        'empty-state',
        state.daemonOnline
          ? '当前没有待处理告警。守护进程正持续监控本地配置与技能变更。'
          : '守护进程未连接，请先启动 aishield daemon 后点击“刷新”。',
      ),
    );
    return;
  }

  for (const alert of state.alerts) {
    const r = alert.report;
    const card = el('div', 'card');

    const head = el('div', 'card-header');
    head.append(el('div', 'target-path', r.target));
    const badges = el('div', 'badges');
    badges.append(
      el('span', 'badge', alert.source),
      el(
        'span',
        `badge ${severityClass(r.final_severity)}`,
        severityLabel(r.final_severity),
      ),
      el('span', 'badge badge-zh', modelStatusLabel(r.model_status)),
    );
    head.append(badges);
    card.append(head);

    const meta = el('div', 'meta-row');
    meta.append(
      el('span', 'mono', `告警 #${alert.id}`),
      el('span', 'mono', `时间: ${alert.created_at}`),
      el('span', 'mono', `SHA-256: ${shortHash(r.sha256)}`),
      el('span', undefined, `策略判定: ${decisionLabel(r.decision)}`),
    );
    card.append(meta);

    if (r.model_judgment) {
      const box = el('div', 'explanation-box');
      box.append(
        el(
          'div',
          'explanation-label',
          `本地模型研判 (${severityLabel(r.model_judgment.verdict)})`,
        ),
        el('div', undefined, r.model_judgment.explanation_zh),
      );
      if (r.model_judgment.risk_tags.length > 0) {
        const tags = el('div', 'badges');
        for (const tag of r.model_judgment.risk_tags) {
          tags.append(el('span', 'badge badge-zh', tag));
        }
        box.append(tags);
      }
      if (r.model_judgment.evidence_quotes.length > 0) {
        for (const quote of r.model_judgment.evidence_quotes) {
          box.append(el('pre', 'evidence-pre', quote));
        }
      }
      card.append(box);
    }

    if (r.findings.length > 0) {
      card.append(renderFindingList(r));
    }

    const actions = el('div', 'actions-row');
    const busy = state.busyKey === `alert:${alert.id}`;
    const buttons: Array<{
      label: string;
      action: AlertAction;
      cls: string;
    }> = [
      { label: '本次放行', action: 'allow_once', cls: 'btn' },
      { label: '信任当前版本', action: 'trust_current_hash', cls: 'btn btn-ok' },
      { label: '隔离', action: 'quarantine', cls: 'btn btn-warn' },
      { label: '阻断', action: 'block', cls: 'btn btn-danger' },
    ];
    for (const def of buttons) {
      const btn = el('button', def.cls, def.label);
      btn.type = 'button';
      btn.disabled = busy;
      btn.addEventListener('click', () => {
        void handleResolveAlert(alert.id, def.action);
      });
      actions.append(btn);
    }
    card.append(actions);
    container.append(card);
  }
}

function renderQuarantineTab(container: HTMLElement): void {
  const header = el('div', 'section-header');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'section-title', '隔离区'),
    el(
      'p',
      'section-desc',
      '已剥离执行权限并移入本地保险库的可疑文件，还原前会校验原始 SHA-256 且拒绝覆盖同名文件。',
    ),
  );
  header.append(titleWrap);
  container.append(header);

  if (state.quarantine.length === 0) {
    container.append(el('div', 'empty-state', '隔离区当前为空。'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  const table = el('table', 'data-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of ['ID', '原始路径', 'SHA-256', '隔离时间', '状态', '操作']) {
    headRow.append(el('th', undefined, h));
  }
  thead.append(headRow);

  const tbody = el('tbody');
  for (const item of state.quarantine) {
    const tr = el('tr');
    tr.append(el('td', 'mono', String(item.id)));

    const pathCell = el('td', 'path-cell', item.original_path);
    pathCell.title = `保险库路径: ${item.vault_path}`;
    tr.append(pathCell);

    const hashCell = el('td', 'mono', shortHash(item.sha256));
    hashCell.title = item.sha256;
    tr.append(hashCell);

    tr.append(el('td', 'mono', item.quarantined_at));

    const statusTd = el('td');
    statusTd.append(
      el(
        'span',
        `badge badge-zh ${item.restored_at ? 'sev-info' : 'sev-high'}`,
        item.restored_at ? `已还原 (${item.restored_at})` : '已隔离',
      ),
    );
    tr.append(statusTd);

    const opTd = el('td');
    const restoreBtn = el(
      'button',
      'btn btn-sm',
      item.restored_at ? '已还原' : '还原',
    );
    restoreBtn.type = 'button';
    restoreBtn.disabled =
      item.restored_at !== null || state.busyKey === `restore:${item.id}`;
    restoreBtn.addEventListener('click', () => {
      void handleRestoreQuarantine(item.id);
    });
    opTd.append(restoreBtn);
    tr.append(opTd);

    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  container.append(wrap);
}

function renderTrustTab(container: HTMLElement): void {
  const header = el('div', 'section-header');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'section-title', '信任库'),
    el(
      'p',
      'section-desc',
      '按规范路径 + 文件 SHA-256 哈希精确绑定的策略缓存，文件内容一旦变更将自动失效。',
    ),
  );
  header.append(titleWrap);
  container.append(header);

  if (state.trust.length === 0) {
    container.append(el('div', 'empty-state', '暂无已绑定哈希的信任记录。'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  const table = el('table', 'data-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of ['ID', '规范路径', 'SHA-256', '策略', '备注', '创建时间', '操作']) {
    headRow.append(el('th', undefined, h));
  }
  thead.append(headRow);

  const tbody = el('tbody');
  for (const entry of state.trust) {
    const tr = el('tr');
    tr.append(el('td', 'mono', String(entry.id)));
    tr.append(el('td', 'path-cell', entry.canonical_path));

    const hashCell = el('td', 'mono', shortHash(entry.sha256));
    hashCell.title = entry.sha256;
    tr.append(hashCell);

    const decTd = el('td');
    decTd.append(
      el(
        'span',
        `badge badge-zh ${entry.decision === 'allow' ? 'sev-low' : 'sev-high'}`,
        decisionLabel(entry.decision),
      ),
    );
    tr.append(decTd);

    tr.append(el('td', undefined, entry.note || '-'));
    tr.append(el('td', 'mono', entry.created_at));

    const opTd = el('td');
    const revokeBtn = el('button', 'btn btn-sm btn-danger', '撤销');
    revokeBtn.type = 'button';
    revokeBtn.disabled = state.busyKey === `trust:${entry.id}`;
    revokeBtn.addEventListener('click', () => {
      void handleRevokeTrust(entry.id);
    });
    opTd.append(revokeBtn);
    tr.append(opTd);

    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  container.append(wrap);
}

function renderAuditTab(container: HTMLElement): void {
  const header = el('div', 'section-header');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'section-title', '审计日志'),
    el('p', 'section-desc', '最近 100 条本地扫描与 Hook 拦截审计记录。'),
  );
  header.append(titleWrap);
  container.append(header);

  if (state.audit.length === 0) {
    container.append(el('div', 'empty-state', '暂无审计记录。'));
    return;
  }

  const wrap = el('div', 'table-wrap');
  const table = el('table', 'data-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of ['时间', '来源', '风险等级', '决策', '模型状态', '目标路径', 'SHA-256']) {
    headRow.append(el('th', undefined, h));
  }
  thead.append(headRow);

  const tbody = el('tbody');
  for (const rec of state.audit) {
    const tr = el('tr');
    tr.append(el('td', 'mono', rec.timestamp));
    tr.append(el('td', 'mono', rec.source));

    const sevTd = el('td');
    sevTd.append(
      el(
        'span',
        `badge ${severityClass(rec.final_severity)}`,
        severityLabel(rec.final_severity),
      ),
    );
    tr.append(sevTd);

    const decTd = el('td');
    decTd.append(el('span', 'badge badge-zh', decisionLabel(rec.decision)));
    tr.append(decTd);

    const modelTd = el('td');
    modelTd.append(
      el('span', 'badge badge-zh', modelStatusLabel(rec.model_status)),
    );
    tr.append(modelTd);

    tr.append(el('td', 'path-cell', rec.target_path));

    const hashTd = el('td', 'mono', shortHash(rec.sha256));
    if (rec.sha256) hashTd.title = rec.sha256;
    tr.append(hashTd);

    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  container.append(wrap);
}

function renderModelsTab(container: HTMLElement): void {
  const header = el('div', 'section-header');
  const titleWrap = el('div');
  titleWrap.append(
    el('h2', 'section-title', '本地模型向导与托管状态'),
    el(
      'p',
      'section-desc',
      '探测仅限回环地址 (127.0.0.1 / localhost) 的本地推理服务，或启停由守护进程监管的 llama-server。',
    ),
  );
  header.append(titleWrap);
  container.append(header);

  // 1. Loopback Probe Card
  const probeCard = el('div', 'card');
  probeCard.append(el('h3', 'section-title', '1. 本地 OpenAI 兼容端点探测'));

  const presets = el('div', 'preset-row');
  const ollamaBtn = el('button', 'btn btn-sm', 'Ollama (11434)');
  ollamaBtn.type = 'button';
  ollamaBtn.addEventListener('click', () => {
    state.probeUrl = 'http://127.0.0.1:11434/v1';
    render();
  });
  const lmStudioBtn = el('button', 'btn btn-sm', 'LM Studio (1234)');
  lmStudioBtn.type = 'button';
  lmStudioBtn.addEventListener('click', () => {
    state.probeUrl = 'http://127.0.0.1:1234/v1';
    render();
  });
  presets.append(
    el('span', 'meta-row', '常用端点:'),
    ollamaBtn,
    lmStudioBtn,
  );
  probeCard.append(presets);

  const probeForm = el('form', 'scan-bar');
  const urlInput = el('input', 'input');
  urlInput.type = 'text';
  urlInput.dataset.field = 'probe-url';
  urlInput.value = state.probeUrl;
  urlInput.placeholder = 'http://127.0.0.1:11434/v1';
  urlInput.addEventListener('input', () => {
    state.probeUrl = urlInput.value;
  });

  const probeBtn = el(
    'button',
    'btn btn-primary',
    state.busyKey === 'probe' ? '探测中...' : '探测模型',
  );
  probeBtn.type = 'submit';
  probeBtn.disabled = state.busyKey === 'probe';
  probeForm.addEventListener('submit', (e) => {
    e.preventDefault();
    void handleProbeModels();
  });
  probeForm.append(urlInput, probeBtn);
  probeCard.append(probeForm);

  if (state.probeError) {
    probeCard.append(
      el('div', 'banner banner-err', `探测失败: ${state.probeError}`),
    );
  }
  if (state.probeResult) {
    const resBox = el('div', 'explanation-box');
    resBox.append(
      el('div', 'explanation-label', `可用端点: ${state.probeResult.endpoint}`),
    );
    if (state.probeResult.models.length === 0) {
      resBox.append(el('div', undefined, '端点可达，但未返回任何已加载模型。'));
    } else {
      const badges = el('div', 'badges');
      for (const m of state.probeResult.models) {
        badges.append(el('span', 'badge mono badge-zh', m));
      }
      resBox.append(badges);
    }
    probeCard.append(resBox);
  }
  container.append(probeCard);

  // 2. Managed llama-server card
  const managedCard = el('div', 'card');
  const managedHead = el('div', 'card-header');
  managedHead.append(el('h3', 'section-title', '2. 托管 llama-server 状态'));
  const mStatus = state.managedStatus;
  if (mStatus) {
    managedHead.append(
      el(
        'span',
        `badge badge-zh ${
          mStatus.state === 'running'
            ? 'sev-low'
            : mStatus.state === 'error'
              ? 'sev-critical'
              : 'sev-info'
        }`,
        managedStateLabel(mStatus.state),
      ),
    );
  }
  managedCard.append(managedHead);

  const grid = el('div', 'kv-grid');
  const cells: Array<[string, string]> = [
    ['状态 (state)', mStatus ? managedStateLabel(mStatus.state) : '未知'],
    ['监听端点 (endpoint)', mStatus?.endpoint ?? '-'],
    ['进程 PID', mStatus?.pid !== null && mStatus?.pid !== undefined ? String(mStatus.pid) : '-'],
    ['服务就绪 (server_ready)', mStatus ? (mStatus.server_ready ? '是' : '否') : '-'],
    ['模型就绪 (model_ready)', mStatus ? (mStatus.model_ready ? '是' : '否') : '-'],
    [
      '空闲超时 (idle_timeout_secs)',
      mStatus ? `${mStatus.idle_timeout_secs}s` : '-',
    ],
  ];
  for (const [label, val] of cells) {
    const cell = el('div', 'kv-cell');
    cell.append(el('div', 'kv-label', label), el('div', 'kv-val', val));
    grid.append(cell);
  }
  managedCard.append(grid);

  const mActions = el('div', 'actions-row');
  const startBtn = el('button', 'btn btn-primary', '启动托管模型');
  startBtn.type = 'button';
  startBtn.disabled =
    !state.daemonOnline ||
    mStatus?.state === 'unconfigured' ||
    state.busyKey !== null;
  startBtn.addEventListener('click', () => {
    void handleManagedAction('start');
  });

  const stopBtn = el('button', 'btn btn-danger', '停止托管模型');
  stopBtn.type = 'button';
  stopBtn.disabled =
    !state.daemonOnline ||
    mStatus?.state === 'unconfigured' ||
    state.busyKey !== null;
  stopBtn.addEventListener('click', () => {
    void handleManagedAction('stop');
  });

  mActions.append(startBtn, stopBtn);
  managedCard.append(mActions);
  container.append(managedCard);

  // 3. Offline SHA-256 verification card
  const verifyCard = el('div', 'card');
  verifyCard.append(
    el('h3', 'section-title', '3. 离线 SHA-256 完整性校验指南'),
    el(
      'p',
      'section-desc',
      '托管模型与 llama-server 二进制在每次启动前都会由守护进程强制校验固定 SHA-256 摘要，并拒绝符号链接与超出大小上限的文件。手工下载模型或运行时后，请在终端执行离线校验：',
    ),
    el(
      'pre',
      'evidence-pre',
      'aishield model verify --manifest ./manifest.json --entry qwen2.5-3b-q4 --file ./qwen2.5-3b.gguf',
    ),
  );
  container.append(verifyCard);
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;

  const activeEl = document.activeElement;
  let activeField: string | null = null;
  let selStart: number | null = null;
  let selEnd: number | null = null;
  if (activeEl instanceof HTMLInputElement && activeEl.dataset.field) {
    activeField = activeEl.dataset.field;
    selStart = activeEl.selectionStart;
    selEnd = activeEl.selectionEnd;
  }

  const prevContent = root.querySelector<HTMLElement>('.content');
  const prevContentScrollTop = prevContent?.scrollTop ?? 0;
  const prevTableWrap = root.querySelector<HTMLElement>('.table-wrap');
  const prevTableScrollTop = prevTableWrap?.scrollTop ?? 0;
  const prevTableScrollLeft = prevTableWrap?.scrollLeft ?? 0;

  root.replaceChildren();

  const shell = el('div', 'shell');
  shell.append(renderTopbar());

  const workspace = el('div', 'workspace');
  workspace.append(renderSidebar());

  const content = el('main', 'content');

  if (state.toast) {
    const toastBanner = el(
      'div',
      `banner ${state.toast.kind === 'ok' ? 'banner-ok' : 'banner-err'}`,
    );
    toastBanner.append(el('span', undefined, state.toast.text));
    const dismiss = el('button', 'btn btn-sm', '关闭');
    dismiss.type = 'button';
    dismiss.addEventListener('click', () => {
      state.toast = null;
      render();
    });
    toastBanner.append(dismiss);
    content.append(toastBanner);
  }

  if (!state.daemonOnline && state.daemonError) {
    const offlineBanner = el('div', 'banner banner-err');
    offlineBanner.append(
      el(
        'span',
        undefined,
        `守护进程离线: ${state.daemonError}（请先运行 aishield daemon start）`,
      ),
    );
    content.append(offlineBanner);
  }

  const scanCard = renderScanResultCard();
  if (scanCard) {
    content.append(scanCard);
  }

  switch (state.activeTab) {
    case 'alerts':
      renderAlertsTab(content);
      break;
    case 'quarantine':
      renderQuarantineTab(content);
      break;
    case 'trust':
      renderTrustTab(content);
      break;
    case 'audit':
      renderAuditTab(content);
      break;
    case 'models':
      renderModelsTab(content);
      break;
  }

  workspace.append(content);
  shell.append(workspace);
  root.append(shell);

  if (prevContentScrollTop > 0) {
    content.scrollTop = prevContentScrollTop;
  }
  const nextTableWrap = root.querySelector<HTMLElement>('.table-wrap');
  if (nextTableWrap) {
    if (prevTableScrollTop > 0) nextTableWrap.scrollTop = prevTableScrollTop;
    if (prevTableScrollLeft > 0) nextTableWrap.scrollLeft = prevTableScrollLeft;
  }

  if (activeField) {
    const restored = root.querySelector<HTMLInputElement>(
      `input[data-field="${activeField}"]`,
    );
    if (restored) {
      restored.focus();
      if (selStart !== null && selEnd !== null) {
        restored.setSelectionRange(selStart, selEnd);
      }
    }
  }
}

function flushPendingBackgroundRender(): void {
  if (pendingBackgroundRender && !isComposing && !isInputFocused()) {
    lastPolledSignature = computePolledSignature();
    pendingBackgroundRender = false;
    render();
  }
}

function bootstrap(): void {
  lastPolledSignature = computePolledSignature();
  render();
  void refreshAll();
  void onRefreshAlerts(() => {
    void refreshAll();
  });
  document.addEventListener('compositionstart', () => {
    isComposing = true;
  });
  document.addEventListener('compositionend', () => {
    isComposing = false;
    flushPendingBackgroundRender();
  });
  document.addEventListener('focusout', () => {
    window.setTimeout(() => {
      flushPendingBackgroundRender();
    }, 0);
  });
  window.setInterval(() => {
    if (!document.hidden) {
      void refreshAll(true);
    }
  }, 15000);
}

bootstrap();
