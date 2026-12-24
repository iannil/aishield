import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AlertAction,
  AuditRecord,
  DaemonPong,
  LocalModelsResult,
  ManagedLlmStatus,
  PendingAlert,
  QuarantineItem,
  ResolveAlertResult,
  RestoreResult,
  ScanReport,
  TrustEntry,
} from './types';

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

async function callCommand<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error('当前未运行在 Tauri 桌面容器内，无法连接本地守护进程 IPC');
  }
  return invoke<T>(command, args);
}

export function pingDaemon(): Promise<DaemonPong> {
  return callCommand<DaemonPong>('ping_daemon');
}

export function scanPath(path: string, deep: boolean): Promise<ScanReport> {
  return callCommand<ScanReport>('scan_path', { path, deep });
}

export function listPendingAlerts(): Promise<PendingAlert[]> {
  return callCommand<PendingAlert[]>('list_pending_alerts');
}

export function resolveAlert(
  alertId: number,
  action: AlertAction,
): Promise<ResolveAlertResult> {
  return callCommand<ResolveAlertResult>('resolve_alert', { alertId, action });
}

export function listQuarantine(): Promise<QuarantineItem[]> {
  return callCommand<QuarantineItem[]>('list_quarantine');
}

export function restoreQuarantine(id: number): Promise<RestoreResult> {
  return callCommand<RestoreResult>('restore_quarantine', { id });
}

export function listTrust(): Promise<TrustEntry[]> {
  return callCommand<TrustEntry[]>('list_trust');
}

export function revokeTrust(id: number): Promise<boolean> {
  return callCommand<boolean>('revoke_trust', { id });
}

export function listAudit(limit = 100): Promise<AuditRecord[]> {
  return callCommand<AuditRecord[]>('list_audit', { limit });
}

export function managedModelStatus(): Promise<ManagedLlmStatus> {
  return callCommand<ManagedLlmStatus>('managed_model_status');
}

export function startManagedModel(): Promise<ManagedLlmStatus> {
  return callCommand<ManagedLlmStatus>('start_managed_model');
}

export function stopManagedModel(): Promise<ManagedLlmStatus> {
  return callCommand<ManagedLlmStatus>('stop_managed_model');
}

export function probeLocalModels(llmUrl: string): Promise<LocalModelsResult> {
  return callCommand<LocalModelsResult>('probe_local_models', { llmUrl });
}

export async function onRefreshAlerts(
  callback: () => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen('aishield://refresh-alerts', () => {
    callback();
  });
}
