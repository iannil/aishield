use aishield_core::storage::{AuditRecord, QuarantineItem, TrustEntry};
use aishield_core::ScanReport;
use aishield_daemon::{
    send_request, AlertAction, DaemonRequest, DaemonResponse, ManagedLlmStatus, PendingAlert,
};
use aishield_platform::default_ipc_endpoint;
use serde::Serialize;
use std::path::PathBuf;
use std::time::Duration;

const FAST_IPC_TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_IPC_TIMEOUT: Duration = Duration::from_secs(10);
const DEEP_SCAN_IPC_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_IPC_TIMEOUT: Duration = Duration::from_secs(10);
const MANAGED_START_IPC_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_AUDIT_LIMIT: usize = 100;
const MAX_AUDIT_LIMIT: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct DaemonPong {
    pub version: String,
    pub model_configured: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveAlertResult {
    pub alert_id: u64,
    pub action: AlertAction,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreResult {
    pub id: i64,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalModelsResult {
    pub endpoint: String,
    pub models: Vec<String>,
}

async fn daemon_call<T, F>(req: DaemonRequest, timeout: Duration, map: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(DaemonResponse) -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(move || {
        let endpoint =
            default_ipc_endpoint().map_err(|err| format!("获取守护进程 IPC 端点失败: {err}"))?;
        let response = send_request(&endpoint, &req, timeout)
            .map_err(|err| format!("无法连接守护进程: {err}"))?;
        match response {
            DaemonResponse::Error { message } => Err(message),
            other => map(other),
        }
    })
    .await
    .map_err(|err| format!("后台任务执行失败: {err}"))?
}

#[tauri::command]
pub async fn ping_daemon() -> Result<DaemonPong, String> {
    daemon_call(DaemonRequest::Ping, FAST_IPC_TIMEOUT, |resp| match resp {
        DaemonResponse::Pong {
            version,
            model_configured,
        } => Ok(DaemonPong {
            version,
            model_configured,
        }),
        other => Err(format!("守护进程返回了非预期响应: {other:?}")),
    })
    .await
}

#[tauri::command]
pub async fn scan_path(path: String, deep: bool) -> Result<ScanReport, String> {
    let trimmed = path.trim().to_string();
    if trimmed.is_empty() {
        return Err("扫描路径不能为空".to_string());
    }
    let timeout = if deep {
        DEEP_SCAN_IPC_TIMEOUT
    } else {
        SCAN_IPC_TIMEOUT
    };
    daemon_call(
        DaemonRequest::ScanPath {
            path: PathBuf::from(trimmed),
            deep,
            source: "gui".to_string(),
        },
        timeout,
        |resp| match resp {
            DaemonResponse::ScanResult(report) => Ok(report),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn list_pending_alerts() -> Result<Vec<PendingAlert>, String> {
    daemon_call(DaemonRequest::PendingAlerts, FAST_IPC_TIMEOUT, |resp| match resp {
        DaemonResponse::Alerts(alerts) => Ok(alerts),
        other => Err(format!("守护进程返回了非预期响应: {other:?}")),
    })
    .await
}

#[tauri::command]
pub async fn resolve_alert(
    alert_id: u64,
    action: AlertAction,
) -> Result<ResolveAlertResult, String> {
    daemon_call(
        DaemonRequest::ResolveAlert { alert_id, action },
        FAST_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::Resolved { alert_id, action } => {
                Ok(ResolveAlertResult { alert_id, action })
            }
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn list_quarantine() -> Result<Vec<QuarantineItem>, String> {
    daemon_call(DaemonRequest::ListQuarantine, FAST_IPC_TIMEOUT, |resp| match resp {
        DaemonResponse::QuarantineItems(items) => Ok(items),
        other => Err(format!("守护进程返回了非预期响应: {other:?}")),
    })
    .await
}

#[tauri::command]
pub async fn restore_quarantine(id: i64) -> Result<RestoreResult, String> {
    daemon_call(
        DaemonRequest::RestoreQuarantine { id },
        FAST_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::Restored { id, path } => Ok(RestoreResult { id, path }),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn list_trust() -> Result<Vec<TrustEntry>, String> {
    daemon_call(DaemonRequest::ListTrust, FAST_IPC_TIMEOUT, |resp| match resp {
        DaemonResponse::TrustEntries(entries) => Ok(entries),
        other => Err(format!("守护进程返回了非预期响应: {other:?}")),
    })
    .await
}

#[tauri::command]
pub async fn revoke_trust(id: i64) -> Result<bool, String> {
    daemon_call(DaemonRequest::RevokeTrust { id }, FAST_IPC_TIMEOUT, |resp| match resp {
        DaemonResponse::Ack => Ok(true),
        other => Err(format!("守护进程返回了非预期响应: {other:?}")),
    })
    .await
}

#[tauri::command]
pub async fn list_audit(limit: Option<usize>) -> Result<Vec<AuditRecord>, String> {
    let clamped = limit.unwrap_or(DEFAULT_AUDIT_LIMIT).clamp(1, MAX_AUDIT_LIMIT);
    daemon_call(
        DaemonRequest::ListAudit { limit: clamped },
        FAST_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::AuditRecords(records) => Ok(records),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn managed_model_status() -> Result<ManagedLlmStatus, String> {
    daemon_call(
        DaemonRequest::ManagedModelStatus,
        FAST_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::ManagedModel(status) => Ok(status),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn start_managed_model() -> Result<ManagedLlmStatus, String> {
    daemon_call(
        DaemonRequest::StartManagedModel,
        MANAGED_START_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::ManagedModel(status) => Ok(status),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn stop_managed_model() -> Result<ManagedLlmStatus, String> {
    daemon_call(
        DaemonRequest::StopManagedModel,
        FAST_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::ManagedModel(status) => Ok(status),
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}

#[tauri::command]
pub async fn probe_local_models(llm_url: String) -> Result<LocalModelsResult, String> {
    let trimmed = llm_url.trim().to_string();
    if trimmed.is_empty() {
        return Err("模型端点 URL 不能为空".to_string());
    }
    daemon_call(
        DaemonRequest::ProbeLocalModels { llm_url: trimmed },
        PROBE_IPC_TIMEOUT,
        |resp| match resp {
            DaemonResponse::LocalModels { endpoint, models } => {
                Ok(LocalModelsResult { endpoint, models })
            }
            other => Err(format!("守护进程返回了非预期响应: {other:?}")),
        },
    )
    .await
}
