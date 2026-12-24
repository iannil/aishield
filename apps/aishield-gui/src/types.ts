export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type Decision = 'allow' | 'ask_user' | 'block' | 'quarantine';

export type ModelStatus = 'ok' | 'skipped' | 'timeout' | 'error' | 'degraded';

export type AlertAction =
  | 'allow_once'
  | 'trust_current_hash'
  | 'quarantine'
  | 'block';

export interface Finding {
  checker_id: string;
  rule_id: string;
  severity: Severity;
  category: string;
  title: string;
  location: string | null;
  evidence: string;
  recommendation: string;
}

export interface ModelJudgment {
  verdict: Severity;
  risk_tags: string[];
  evidence_quotes: string[];
  explanation_zh: string;
}

export interface ScanReport {
  target: string;
  sha256: string | null;
  trusted_cache_hit: boolean;
  layer0_severity: Severity;
  final_severity: Severity;
  decision: Decision;
  model_status: ModelStatus;
  model_judgment: ModelJudgment | null;
  findings: Finding[];
}

export interface PendingAlert {
  id: number;
  created_at: string;
  source: string;
  report: ScanReport;
}

export interface QuarantineItem {
  id: number;
  original_path: string;
  vault_path: string;
  sha256: string;
  reason_json: string;
  quarantined_at: string;
  restored_at: string | null;
}

export interface TrustEntry {
  id: number;
  canonical_path: string;
  sha256: string;
  decision: string;
  note: string;
  created_at: string;
}

export interface AuditRecord {
  id: number;
  timestamp: string;
  source: string;
  target_path: string;
  sha256: string | null;
  layer0_severity: string;
  final_severity: string;
  model_status: string;
  decision: string;
  findings_json: string;
}

export type ManagedLlmState = 'unconfigured' | 'stopped' | 'running' | 'error';

export interface ManagedLlmStatus {
  state: ManagedLlmState;
  endpoint: string | null;
  pid: number | null;
  server_ready: boolean;
  model_ready: boolean;
  idle_timeout_secs: number;
}

export interface DaemonPong {
  version: string;
  model_configured: boolean;
}

export interface ResolveAlertResult {
  alert_id: number;
  action: AlertAction;
}

export interface RestoreResult {
  id: number;
  path: string;
}

export interface LocalModelsResult {
  endpoint: string;
  models: string[];
}
