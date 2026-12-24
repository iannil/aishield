use crate::managed_llm::ManagedLlmStatus;
use aishield_core::storage::{AuditRecord, QuarantineItem, TrustEntry};
use aishield_core::ScanReport;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::PathBuf;

fn default_scan_source() -> String {
    "ipc".to_string()
}

/// Resolution actions an operator or UI can apply to a pending daemon alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    AllowOnce,
    TrustCurrentHash,
    Quarantine,
    Block,
}

/// Alert queued by the daemon whenever a scan or hook evaluation requires attention.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAlert {
    pub id: u64,
    pub created_at: String,
    pub source: String,
    pub report: ScanReport,
}

/// Requests accepted by the `aishield-daemon` local IPC server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    Ping,
    ScanPath {
        path: PathBuf,
        deep: bool,
        source: String,
    },
    EvaluateToolCall {
        agent: String,
        tool_name: String,
        args_json: String,
        cwd: Option<PathBuf>,
    },
    EvaluateCommand {
        raw: String,
        cwd: Option<PathBuf>,
    },
    PendingAlerts,
    ResolveAlert {
        alert_id: u64,
        action: AlertAction,
    },
    ListQuarantine,
    RestoreQuarantine {
        id: i64,
    },
    ListTrust,
    RevokeTrust {
        id: i64,
    },
    ListAudit {
        limit: usize,
    },
    ManagedModelStatus,
    StartManagedModel,
    StopManagedModel,
    ProbeLocalModels {
        llm_url: String,
    },
    Shutdown,
}

// Use empty struct variants on the wire for unit-style variants (`Ping`, `PendingAlerts`,
// `ListQuarantine`, `ListTrust`, `ManagedModelStatus`, `StartManagedModel`, `StopManagedModel`,
// and `Shutdown`) so `#[serde(deny_unknown_fields)]` rejects unexpected keys on those variants
// too (serde ignores extra map entries on internally-tagged unit variants).
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum DaemonRequestWire {
    Ping {},
    ScanPath {
        path: PathBuf,
        #[serde(default)]
        deep: bool,
        #[serde(default = "default_scan_source")]
        source: String,
    },
    EvaluateToolCall {
        agent: String,
        tool_name: String,
        args_json: String,
        #[serde(default)]
        cwd: Option<PathBuf>,
    },
    EvaluateCommand {
        raw: String,
        #[serde(default)]
        cwd: Option<PathBuf>,
    },
    PendingAlerts {},
    ResolveAlert {
        alert_id: u64,
        action: AlertAction,
    },
    ListQuarantine {},
    RestoreQuarantine {
        id: i64,
    },
    ListTrust {},
    RevokeTrust {
        id: i64,
    },
    ListAudit {
        limit: usize,
    },
    ManagedModelStatus {},
    StartManagedModel {},
    StopManagedModel {},
    ProbeLocalModels {
        llm_url: String,
    },
    Shutdown {},
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DaemonRequestWireRef<'a> {
    Ping {},
    ScanPath {
        path: &'a PathBuf,
        deep: bool,
        source: &'a str,
    },
    EvaluateToolCall {
        agent: &'a str,
        tool_name: &'a str,
        args_json: &'a str,
        cwd: &'a Option<PathBuf>,
    },
    EvaluateCommand {
        raw: &'a str,
        cwd: &'a Option<PathBuf>,
    },
    PendingAlerts {},
    ResolveAlert {
        alert_id: u64,
        action: AlertAction,
    },
    ListQuarantine {},
    RestoreQuarantine {
        id: i64,
    },
    ListTrust {},
    RevokeTrust {
        id: i64,
    },
    ListAudit {
        limit: usize,
    },
    ManagedModelStatus {},
    StartManagedModel {},
    StopManagedModel {},
    ProbeLocalModels {
        llm_url: &'a str,
    },
    Shutdown {},
}

impl Serialize for DaemonRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            DaemonRequest::Ping => DaemonRequestWireRef::Ping {},
            DaemonRequest::ScanPath { path, deep, source } => DaemonRequestWireRef::ScanPath {
                path,
                deep: *deep,
                source,
            },
            DaemonRequest::EvaluateToolCall {
                agent,
                tool_name,
                args_json,
                cwd,
            } => DaemonRequestWireRef::EvaluateToolCall {
                agent,
                tool_name,
                args_json,
                cwd,
            },
            DaemonRequest::EvaluateCommand { raw, cwd } => {
                DaemonRequestWireRef::EvaluateCommand { raw, cwd }
            }
            DaemonRequest::PendingAlerts => DaemonRequestWireRef::PendingAlerts {},
            DaemonRequest::ResolveAlert { alert_id, action } => DaemonRequestWireRef::ResolveAlert {
                alert_id: *alert_id,
                action: *action,
            },
            DaemonRequest::ListQuarantine => DaemonRequestWireRef::ListQuarantine {},
            DaemonRequest::RestoreQuarantine { id } => {
                DaemonRequestWireRef::RestoreQuarantine { id: *id }
            }
            DaemonRequest::ListTrust => DaemonRequestWireRef::ListTrust {},
            DaemonRequest::RevokeTrust { id } => DaemonRequestWireRef::RevokeTrust { id: *id },
            DaemonRequest::ListAudit { limit } => {
                DaemonRequestWireRef::ListAudit { limit: *limit }
            }
            DaemonRequest::ManagedModelStatus => DaemonRequestWireRef::ManagedModelStatus {},
            DaemonRequest::StartManagedModel => DaemonRequestWireRef::StartManagedModel {},
            DaemonRequest::StopManagedModel => DaemonRequestWireRef::StopManagedModel {},
            DaemonRequest::ProbeLocalModels { llm_url } => {
                DaemonRequestWireRef::ProbeLocalModels { llm_url }
            }
            DaemonRequest::Shutdown => DaemonRequestWireRef::Shutdown {},
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DaemonRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = DaemonRequestWire::deserialize(deserializer)?;
        Ok(match wire {
            DaemonRequestWire::Ping {} => DaemonRequest::Ping,
            DaemonRequestWire::ScanPath { path, deep, source } => {
                DaemonRequest::ScanPath { path, deep, source }
            }
            DaemonRequestWire::EvaluateToolCall {
                agent,
                tool_name,
                args_json,
                cwd,
            } => DaemonRequest::EvaluateToolCall {
                agent,
                tool_name,
                args_json,
                cwd,
            },
            DaemonRequestWire::EvaluateCommand { raw, cwd } => {
                DaemonRequest::EvaluateCommand { raw, cwd }
            }
            DaemonRequestWire::PendingAlerts {} => DaemonRequest::PendingAlerts,
            DaemonRequestWire::ResolveAlert { alert_id, action } => {
                DaemonRequest::ResolveAlert { alert_id, action }
            }
            DaemonRequestWire::ListQuarantine {} => DaemonRequest::ListQuarantine,
            DaemonRequestWire::RestoreQuarantine { id } => {
                DaemonRequest::RestoreQuarantine { id }
            }
            DaemonRequestWire::ListTrust {} => DaemonRequest::ListTrust,
            DaemonRequestWire::RevokeTrust { id } => DaemonRequest::RevokeTrust { id },
            DaemonRequestWire::ListAudit { limit } => DaemonRequest::ListAudit { limit },
            DaemonRequestWire::ManagedModelStatus {} => DaemonRequest::ManagedModelStatus,
            DaemonRequestWire::StartManagedModel {} => DaemonRequest::StartManagedModel,
            DaemonRequestWire::StopManagedModel {} => DaemonRequest::StopManagedModel,
            DaemonRequestWire::ProbeLocalModels { llm_url } => {
                DaemonRequest::ProbeLocalModels { llm_url }
            }
            DaemonRequestWire::Shutdown {} => DaemonRequest::Shutdown,
        })
    }
}

/// Responses returned by the `aishield-daemon` local IPC server.
#[derive(Debug, Clone)]
pub enum DaemonResponse {
    Pong {
        version: String,
        model_configured: bool,
    },
    ScanResult(ScanReport),
    Alerts(Vec<PendingAlert>),
    Resolved {
        alert_id: u64,
        action: AlertAction,
    },
    QuarantineItems(Vec<QuarantineItem>),
    Restored {
        id: i64,
        path: String,
    },
    TrustEntries(Vec<TrustEntry>),
    AuditRecords(Vec<AuditRecord>),
    ManagedModel(ManagedLlmStatus),
    LocalModels {
        endpoint: String,
        models: Vec<String>,
    },
    Ack,
    Error {
        message: String,
    },
}

// Internally tagged enums in serde cannot serialize tuple variants wrapping sequences (`Vec`),
// so we project sequence-wrapping tuple variants (`Alerts`, `QuarantineItems`, `TrustEntries`,
// `AuditRecords`) through struct variants on the wire while keeping ergonomic public shapes.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DaemonResponseWire {
    Pong {
        version: String,
        model_configured: bool,
    },
    ScanResult(ScanReport),
    Alerts {
        alerts: Vec<PendingAlert>,
    },
    Resolved {
        alert_id: u64,
        action: AlertAction,
    },
    QuarantineItems {
        items: Vec<QuarantineItem>,
    },
    Restored {
        id: i64,
        path: String,
    },
    TrustEntries {
        entries: Vec<TrustEntry>,
    },
    AuditRecords {
        records: Vec<AuditRecord>,
    },
    ManagedModel(ManagedLlmStatus),
    LocalModels {
        endpoint: String,
        models: Vec<String>,
    },
    Ack,
    Error {
        message: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DaemonResponseWireRef<'a> {
    Pong {
        version: &'a str,
        model_configured: bool,
    },
    ScanResult(&'a ScanReport),
    Alerts {
        alerts: &'a [PendingAlert],
    },
    Resolved {
        alert_id: u64,
        action: AlertAction,
    },
    QuarantineItems {
        items: &'a [QuarantineItem],
    },
    Restored {
        id: i64,
        path: &'a str,
    },
    TrustEntries {
        entries: &'a [TrustEntry],
    },
    AuditRecords {
        records: &'a [AuditRecord],
    },
    ManagedModel(&'a ManagedLlmStatus),
    LocalModels {
        endpoint: &'a str,
        models: &'a [String],
    },
    Ack,
    Error {
        message: &'a str,
    },
}

impl Serialize for DaemonResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            DaemonResponse::Pong {
                version,
                model_configured,
            } => DaemonResponseWireRef::Pong {
                version,
                model_configured: *model_configured,
            },
            DaemonResponse::ScanResult(report) => DaemonResponseWireRef::ScanResult(report),
            DaemonResponse::Alerts(alerts) => DaemonResponseWireRef::Alerts { alerts },
            DaemonResponse::Resolved { alert_id, action } => DaemonResponseWireRef::Resolved {
                alert_id: *alert_id,
                action: *action,
            },
            DaemonResponse::QuarantineItems(items) => {
                DaemonResponseWireRef::QuarantineItems { items }
            }
            DaemonResponse::Restored { id, path } => DaemonResponseWireRef::Restored {
                id: *id,
                path,
            },
            DaemonResponse::TrustEntries(entries) => {
                DaemonResponseWireRef::TrustEntries { entries }
            }
            DaemonResponse::AuditRecords(records) => {
                DaemonResponseWireRef::AuditRecords { records }
            }
            DaemonResponse::ManagedModel(status) => DaemonResponseWireRef::ManagedModel(status),
            DaemonResponse::LocalModels { endpoint, models } => {
                DaemonResponseWireRef::LocalModels { endpoint, models }
            }
            DaemonResponse::Ack => DaemonResponseWireRef::Ack,
            DaemonResponse::Error { message } => DaemonResponseWireRef::Error { message },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DaemonResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = DaemonResponseWire::deserialize(deserializer)?;
        Ok(match wire {
            DaemonResponseWire::Pong {
                version,
                model_configured,
            } => DaemonResponse::Pong {
                version,
                model_configured,
            },
            DaemonResponseWire::ScanResult(report) => DaemonResponse::ScanResult(report),
            DaemonResponseWire::Alerts { alerts } => DaemonResponse::Alerts(alerts),
            DaemonResponseWire::Resolved { alert_id, action } => {
                DaemonResponse::Resolved { alert_id, action }
            }
            DaemonResponseWire::QuarantineItems { items } => DaemonResponse::QuarantineItems(items),
            DaemonResponseWire::Restored { id, path } => DaemonResponse::Restored { id, path },
            DaemonResponseWire::TrustEntries { entries } => DaemonResponse::TrustEntries(entries),
            DaemonResponseWire::AuditRecords { records } => DaemonResponse::AuditRecords(records),
            DaemonResponseWire::ManagedModel(status) => DaemonResponse::ManagedModel(status),
            DaemonResponseWire::LocalModels { endpoint, models } => {
                DaemonResponse::LocalModels { endpoint, models }
            }
            DaemonResponseWire::Ack => DaemonResponse::Ack,
            DaemonResponseWire::Error { message } => DaemonResponse::Error { message },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::managed_llm::ManagedLlmState;
    use aishield_core::{Decision, ModelStatus, Severity};

    #[test]
    fn request_rejects_unknown_fields() {
        let bad_payloads = [
            r#"{"op":"ping","extra":true}"#,
            r#"{"op":"scan_path","path":"/tmp/x","bogus":123}"#,
            r#"{"op":"pending_alerts","extra":1}"#,
            r#"{"op":"list_quarantine","extra":1}"#,
            r#"{"op":"restore_quarantine","id":1,"extra":1}"#,
            r#"{"op":"list_trust","extra":1}"#,
            r#"{"op":"revoke_trust","id":1,"extra":1}"#,
            r#"{"op":"list_audit","limit":10,"extra":1}"#,
            r#"{"op":"managed_model_status","extra":1}"#,
            r#"{"op":"start_managed_model","extra":1}"#,
            r#"{"op":"stop_managed_model","extra":1}"#,
            r#"{"op":"probe_local_models","llm_url":"http://127.0.0.1:11434/v1","extra":1}"#,
            r#"{"op":"shutdown","extra":1}"#,
        ];

        for payload in bad_payloads {
            let err = serde_json::from_str::<DaemonRequest>(payload)
                .expect_err(&format!("expected unknown field error for {payload}"));
            assert!(
                err.to_string().contains("unknown field"),
                "unexpected error for {payload}: {err}"
            );
        }
    }

    #[test]
    fn request_round_trips_all_variants() {
        let requests = vec![
            DaemonRequest::Ping,
            DaemonRequest::ScanPath {
                path: PathBuf::from("/tmp/SKILL.md"),
                deep: true,
                source: "gui".to_string(),
            },
            DaemonRequest::EvaluateToolCall {
                agent: "claude-code".to_string(),
                tool_name: "Bash".to_string(),
                args_json: r#"{"command":"ls"}"#.to_string(),
                cwd: Some(PathBuf::from("/tmp")),
            },
            DaemonRequest::EvaluateCommand {
                raw: "cargo test".to_string(),
                cwd: None,
            },
            DaemonRequest::PendingAlerts,
            DaemonRequest::ResolveAlert {
                alert_id: 7,
                action: AlertAction::Quarantine,
            },
            DaemonRequest::ListQuarantine,
            DaemonRequest::RestoreQuarantine { id: 3 },
            DaemonRequest::ListTrust,
            DaemonRequest::RevokeTrust { id: 4 },
            DaemonRequest::ListAudit { limit: 50 },
            DaemonRequest::ManagedModelStatus,
            DaemonRequest::StartManagedModel,
            DaemonRequest::StopManagedModel,
            DaemonRequest::ProbeLocalModels {
                llm_url: "http://127.0.0.1:11434/v1".to_string(),
            },
            DaemonRequest::Shutdown,
        ];

        for req in requests {
            let json = serde_json::to_string(&req).unwrap();
            let decoded: DaemonRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(req, decoded);
        }
    }

    #[test]
    fn response_round_trips_all_variants() {
        let sample_report = ScanReport {
            target: "/tmp/SKILL.md".to_string(),
            sha256: Some("abc".to_string()),
            trusted_cache_hit: false,
            layer0_severity: Severity::High,
            final_severity: Severity::High,
            decision: Decision::AskUser,
            model_status: ModelStatus::Skipped,
            model_judgment: None,
            findings: Vec::new(),
        };
        let alert = PendingAlert {
            id: 1,
            created_at: "2026-12-24T00:00:00Z".to_string(),
            source: "hook".to_string(),
            report: sample_report.clone(),
        };
        let quarantine_item = QuarantineItem {
            id: 10,
            original_path: "/tmp/bad.sh".to_string(),
            vault_path: "/var/vault/bad.sh".to_string(),
            sha256: "deadbeef".to_string(),
            reason_json: r#"{"source":"daemon"}"#.to_string(),
            quarantined_at: "2026-12-24T00:00:00Z".to_string(),
            restored_at: None,
        };
        let trust_entry = TrustEntry {
            id: 20,
            canonical_path: "/tmp/good.sh".to_string(),
            sha256: "cafebabe".to_string(),
            decision: "allow".to_string(),
            note: "reviewed".to_string(),
            created_at: "2026-12-24T00:00:00Z".to_string(),
        };
        let audit_record = AuditRecord {
            id: 30,
            timestamp: "2026-12-24T00:00:00Z".to_string(),
            source: "cli".to_string(),
            target_path: "/tmp/good.sh".to_string(),
            sha256: Some("cafebabe".to_string()),
            layer0_severity: "low".to_string(),
            final_severity: "low".to_string(),
            model_status: "skipped".to_string(),
            decision: "allow".to_string(),
            findings_json: "[]".to_string(),
        };
        let managed_status = ManagedLlmStatus {
            state: ManagedLlmState::Running,
            endpoint: Some("http://127.0.0.1:18080/v1".to_string()),
            pid: Some(4242),
            server_ready: true,
            model_ready: true,
            idle_timeout_secs: 300,
        };

        let responses = vec![
            DaemonResponse::Pong {
                version: "0.1.0".to_string(),
                model_configured: false,
            },
            DaemonResponse::ScanResult(sample_report),
            DaemonResponse::Alerts(vec![alert]),
            DaemonResponse::Resolved {
                alert_id: 1,
                action: AlertAction::TrustCurrentHash,
            },
            DaemonResponse::QuarantineItems(vec![quarantine_item]),
            DaemonResponse::Restored {
                id: 10,
                path: "/tmp/bad.sh".to_string(),
            },
            DaemonResponse::TrustEntries(vec![trust_entry]),
            DaemonResponse::AuditRecords(vec![audit_record]),
            DaemonResponse::ManagedModel(managed_status),
            DaemonResponse::LocalModels {
                endpoint: "http://127.0.0.1:11434/v1".to_string(),
                models: vec!["qwen2.5:3b".to_string()],
            },
            DaemonResponse::Ack,
            DaemonResponse::Error {
                message: "boom".to_string(),
            },
        ];

        for resp in responses {
            let json = serde_json::to_string(&resp).unwrap();
            let decoded: DaemonResponse = serde_json::from_str(&json).unwrap();
            match (&resp, &decoded) {
                (
                    DaemonResponse::Pong {
                        version: v1,
                        model_configured: m1,
                    },
                    DaemonResponse::Pong {
                        version: v2,
                        model_configured: m2,
                    },
                ) => {
                    assert_eq!(v1, v2);
                    assert_eq!(m1, m2);
                }
                (DaemonResponse::ScanResult(r1), DaemonResponse::ScanResult(r2)) => {
                    assert_eq!(r1.target, r2.target);
                    assert_eq!(r1.decision, r2.decision);
                }
                (DaemonResponse::Alerts(a1), DaemonResponse::Alerts(a2)) => {
                    assert_eq!(a1.len(), a2.len());
                    assert_eq!(a1[0].id, a2[0].id);
                }
                (
                    DaemonResponse::Resolved {
                        alert_id: id1,
                        action: act1,
                    },
                    DaemonResponse::Resolved {
                        alert_id: id2,
                        action: act2,
                    },
                ) => {
                    assert_eq!(id1, id2);
                    assert_eq!(act1, act2);
                }
                (DaemonResponse::QuarantineItems(q1), DaemonResponse::QuarantineItems(q2)) => {
                    assert_eq!(q1.len(), q2.len());
                    assert_eq!(q1[0].id, q2[0].id);
                    assert_eq!(q1[0].original_path, q2[0].original_path);
                }
                (
                    DaemonResponse::Restored { id: id1, path: p1 },
                    DaemonResponse::Restored { id: id2, path: p2 },
                ) => {
                    assert_eq!(id1, id2);
                    assert_eq!(p1, p2);
                }
                (DaemonResponse::TrustEntries(t1), DaemonResponse::TrustEntries(t2)) => {
                    assert_eq!(t1.len(), t2.len());
                    assert_eq!(t1[0].id, t2[0].id);
                    assert_eq!(t1[0].canonical_path, t2[0].canonical_path);
                }
                (DaemonResponse::AuditRecords(a1), DaemonResponse::AuditRecords(a2)) => {
                    assert_eq!(a1.len(), a2.len());
                    assert_eq!(a1[0].id, a2[0].id);
                    assert_eq!(a1[0].target_path, a2[0].target_path);
                }
                (DaemonResponse::ManagedModel(m1), DaemonResponse::ManagedModel(m2)) => {
                    assert_eq!(m1, m2);
                }
                (
                    DaemonResponse::LocalModels {
                        endpoint: e1,
                        models: m1,
                    },
                    DaemonResponse::LocalModels {
                        endpoint: e2,
                        models: m2,
                    },
                ) => {
                    assert_eq!(e1, e2);
                    assert_eq!(m1, m2);
                }
                (DaemonResponse::Ack, DaemonResponse::Ack) => {}
                (
                    DaemonResponse::Error { message: m1 },
                    DaemonResponse::Error { message: m2 },
                ) => {
                    assert_eq!(m1, m2);
                }
                _ => panic!("mismatched round-trip variant"),
            }
        }
    }
}
