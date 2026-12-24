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
    Shutdown,
}

// Use empty struct variants on the wire for `Ping`, `PendingAlerts`, and `Shutdown` so
// `#[serde(deny_unknown_fields)]` rejects unexpected keys on those variants too (serde
// ignores extra map entries on internally-tagged unit variants).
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
    Ack,
    Error {
        message: String,
    },
}

// Internally tagged enums in serde cannot serialize tuple variants wrapping sequences (`Vec`),
// so we project `Alerts(Vec<PendingAlert>)` through a struct variant on the wire while keeping
// the ergonomic `DaemonResponse::Alerts(Vec<PendingAlert>)` public enum shape.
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
            DaemonResponseWire::Ack => DaemonResponse::Ack,
            DaemonResponseWire::Error { message } => DaemonResponse::Error { message },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aishield_core::{Decision, ModelStatus, Severity};

    #[test]
    fn request_rejects_unknown_fields() {
        let err = serde_json::from_str::<DaemonRequest>(r#"{"op":"ping","extra":true}"#).unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        let err2 = serde_json::from_str::<DaemonRequest>(
            r#"{"op":"scan_path","path":"/tmp/x","bogus":123}"#,
        )
        .unwrap_err();
        assert!(err2.to_string().contains("unknown field"));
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
