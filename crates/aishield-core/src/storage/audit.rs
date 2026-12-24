use crate::model::ScanReport;
use crate::storage::db::Storage;
use anyhow::Result;
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub timestamp: String,
    pub source: String,
    pub target_path: String,
    pub sha256: Option<String>,
    pub layer0_severity: String,
    pub final_severity: String,
    pub model_status: String,
    pub decision: String,
    pub findings_json: String,
}

fn escape_markdown_cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
        .replace('|', "\\|")
        .replace('`', "\\`")
}

impl Storage {
    pub fn audit_record(&self, source: &str, report: &ScanReport) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let findings_json = serde_json::to_string(&report.findings)?;
        let model_status = serde_json::to_string(&report.model_status)?;
        let decision = serde_json::to_string(&report.decision)?;
        self.conn.execute(
            "INSERT INTO audit_events
                (timestamp, source, target_path, sha256, layer0_severity, final_severity, model_status, decision, findings_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                now,
                source,
                report.target,
                report.sha256,
                report.layer0_severity.to_string(),
                report.final_severity.to_string(),
                model_status.trim_matches('"'),
                decision.trim_matches('"'),
                findings_json,
            ],
        )?;
        Ok(())
    }

    pub fn audit_recent(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, source, target_path, sha256, layer0_severity, final_severity, model_status, decision, findings_json
             FROM audit_events ORDER BY id DESC LIMIT ?1",
        )?;
        let clamped_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![clamped_limit], |row| {
            Ok(AuditRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                source: row.get(2)?,
                target_path: row.get(3)?,
                sha256: row.get(4)?,
                layer0_severity: row.get(5)?,
                final_severity: row.get(6)?,
                model_status: row.get(7)?,
                decision: row.get(8)?,
                findings_json: row.get(9)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn audit_export_markdown(&self, limit: usize) -> Result<String> {
        let records = self.audit_recent(limit)?;
        let mut out = String::from("# aishield Audit Log\n\n| Time | Source | Severity | Decision | Model | Target |\n|---|---|---|---|---|---|\n");
        for r in records {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                r.timestamp,
                escape_markdown_cell(&r.source),
                r.final_severity,
                r.decision,
                r.model_status,
                escape_markdown_cell(&r.target_path),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Decision, ModelStatus, Severity};

    #[test]
    fn audit_records_recent_and_exports_markdown() {
        let store = Storage::open_in_memory().unwrap();
        let report = ScanReport {
            target: "/tmp/SKILL.md".into(),
            sha256: Some("deadbeef".into()),
            trusted_cache_hit: false,
            layer0_severity: Severity::High,
            final_severity: Severity::High,
            decision: Decision::AskUser,
            model_status: ModelStatus::Skipped,
            model_judgment: None,
            findings: vec![],
        };

        store.audit_record("cli_scan", &report).unwrap();
        let recent = store.audit_recent(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].source, "cli_scan");
        assert_eq!(recent[0].final_severity, "high");
        assert_eq!(recent[0].decision, "ask_user");
        assert_eq!(recent[0].model_status, "skipped");

        let md = store.audit_export_markdown(10).unwrap();
        assert!(md.contains("# aishield Audit Log"));
        assert!(md.contains("`/tmp/SKILL.md`"));
    }

    #[test]
    fn audit_export_markdown_escapes_table_and_newline_injection() {
        let store = Storage::open_in_memory().unwrap();
        let report = ScanReport {
            target: "/tmp/evil|name`here\ninjected".into(),
            sha256: None,
            trusted_cache_hit: false,
            layer0_severity: Severity::Medium,
            final_severity: Severity::Medium,
            decision: Decision::AskUser,
            model_status: ModelStatus::Skipped,
            model_judgment: None,
            findings: vec![],
        };

        store.audit_record("src|1`x\ny", &report).unwrap();
        let md = store.audit_export_markdown(10).unwrap();
        let data_rows: Vec<&str> = md.lines().skip(4).collect();
        assert_eq!(data_rows.len(), 1);
        assert!(data_rows[0].contains("src\\|1\\`x y"));
        assert!(data_rows[0].contains("`/tmp/evil\\|name\\`here injected`"));
    }

    #[test]
    fn audit_recent_clamps_large_limit_without_wrapping_negative() {
        let store = Storage::open_in_memory().unwrap();
        for name in ["/tmp/one.md", "/tmp/two.md"] {
            let report = ScanReport {
                target: name.into(),
                sha256: Some("deadbeef".into()),
                trusted_cache_hit: false,
                layer0_severity: Severity::Low,
                final_severity: Severity::Low,
                decision: Decision::Allow,
                model_status: ModelStatus::Skipped,
                model_judgment: None,
                findings: vec![],
            };
            store.audit_record("test", &report).unwrap();
        }

        assert_eq!(store.audit_recent(0).unwrap().len(), 0);
        let one = store.audit_recent(1).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].target_path, "/tmp/two.md");

        let max = store.audit_recent(usize::MAX).unwrap();
        assert_eq!(max.len(), 2);
    }
}
