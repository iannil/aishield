use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

use super::{metadata_rejecting_symlink, path_as_utf8, posix_single_quote};
use crate::model::{Decision, ModelStatus, ScanReport};

const HOOK_COMMAND_MARKER: &str = "hook run claude-code";
const PRE_TOOL_USE_MATCHER: &str = "Bash|PowerShell|Write|Edit";

/// Parsed stdin payload sent by Claude Code for `PreToolUse` hooks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaudePreToolUseInput {
    pub tool_name: String,
    pub tool_input: Value,
    #[serde(default)]
    pub cwd: Option<String>,
}

/// Output structure emitted by `aishield hook run claude-code` to stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudePreToolUseOutput {
    pub permission_decision: String,
    pub permission_decision_reason: String,
}

impl ClaudePreToolUseOutput {
    /// Serializes this decision into Claude Code's `hookSpecificOutput` JSON envelope.
    pub fn to_json_value(&self) -> Value {
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": self.permission_decision,
                "permissionDecisionReason": self.permission_decision_reason,
            }
        })
    }
}

/// Constructs an `"ask"` hook output for fallback or malformed input handling.
pub fn ask_output(reason: impl Into<String>) -> ClaudePreToolUseOutput {
    ClaudePreToolUseOutput {
        permission_decision: "ask".to_string(),
        permission_decision_reason: reason.into(),
    }
}

/// Maps an AIShield [`ScanReport`] decision into a Claude Code `PreToolUse` decision.
pub fn decision_to_hook_output(report: &ScanReport) -> ClaudePreToolUseOutput {
    let permission_decision = match report.decision {
        Decision::Allow => "allow",
        Decision::AskUser => "ask",
        Decision::Block | Decision::Quarantine => "deny",
    };

    let mut seen = HashSet::new();
    let mut rule_ids = Vec::new();
    for finding in &report.findings {
        if seen.insert(finding.rule_id.as_str()) {
            rule_ids.push(finding.rule_id.as_str());
        }
    }

    let model_status = model_status_label(report.model_status);
    let reason = if rule_ids.is_empty() {
        format!(
            "aishield: {permission_decision} — no matched rules (severity: {}, model_status: {model_status})",
            report.final_severity
        )
    } else {
        format!(
            "aishield: {permission_decision} — matched rules [{}] (severity: {}, model_status: {model_status})",
            rule_ids.join(", "),
            report.final_severity
        )
    };

    ClaudePreToolUseOutput {
        permission_decision: permission_decision.to_string(),
        permission_decision_reason: reason,
    }
}

/// Installs the AIShield `PreToolUse` hook into Claude Code's `settings.json` idempotently.
///
/// Refuses symlinked `settings_path` targets and preserves all unrelated settings and existing hooks.
pub fn install_hook(settings_path: &Path, aishield_bin: &Path) -> Result<()> {
    if let Some(meta) = metadata_rejecting_symlink(settings_path, "Claude settings")? {
        if !meta.is_file() {
            bail!("Claude settings path is not a regular file: {}", settings_path.display());
        }
    }

    if let Some(parent) = settings_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Some(meta) = metadata_rejecting_symlink(parent, "Claude settings directory")? {
                if !meta.is_dir() {
                    bail!("Claude settings parent is not a directory: {}", parent.display());
                }
            }
            fs::create_dir_all(parent).with_context(|| {
                format!("create settings parent dir {}", parent.display())
            })?;
        }
    }

    let mut root = read_settings_object(settings_path)?;
    let root_obj = root
        .as_object_mut()
        .context("Claude settings root must be a JSON object")?;

    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .context("settings.hooks must be a JSON object")?;

    let pre_tool_val = hooks_obj
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()));
    let pre_tool_arr = pre_tool_val
        .as_array_mut()
        .context("settings.hooks.PreToolUse must be a JSON array")?;

    if pre_tool_arr.iter().any(entry_has_aishield_hook) {
        return Ok(());
    }

    let bin_str = path_as_utf8(aishield_bin, "aishield binary")?;
    let command = format!("{} {HOOK_COMMAND_MARKER}", posix_single_quote(bin_str));

    pre_tool_arr.push(serde_json::json!({
        "matcher": PRE_TOOL_USE_MATCHER,
        "hooks": [
            {
                "type": "command",
                "command": command,
            }
        ]
    }));

    write_settings_object(settings_path, &root)
}

/// Removes AIShield's `PreToolUse` hook entry from Claude Code's `settings.json`.
///
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if nothing needed removal.
/// Refuses symlinked `settings_path` targets and preserves all other hooks and keys.
pub fn uninstall_hook(settings_path: &Path) -> Result<bool> {
    let Some(meta) = metadata_rejecting_symlink(settings_path, "Claude settings")? else {
        return Ok(false);
    };
    if !meta.is_file() {
        bail!("Claude settings path is not a regular file: {}", settings_path.display());
    }

    let mut root = read_settings_object(settings_path)?;
    let Some(root_obj) = root.as_object_mut() else {
        bail!("Claude settings root must be a JSON object");
    };
    let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    let Some(pre_tool_arr) = hooks_obj.get_mut("PreToolUse").and_then(Value::as_array_mut) else {
        return Ok(false);
    };

    let mut removed = false;
    let mut retained = Vec::with_capacity(pre_tool_arr.len());

    for mut entry in pre_tool_arr.drain(..) {
        if strip_aishield_from_entry(&mut entry) {
            removed = true;
            if entry_should_keep(&entry) {
                retained.push(entry);
            }
        } else {
            retained.push(entry);
        }
    }

    *pre_tool_arr = retained;
    if !removed {
        return Ok(false);
    }

    write_settings_object(settings_path, &root)?;
    Ok(true)
}

fn read_settings_object(settings_path: &Path) -> Result<Value> {
    if !settings_path.exists() {
        return Ok(Value::Object(Map::new()));
    }
    let raw = fs::read_to_string(settings_path)
        .with_context(|| format!("read Claude settings {}", settings_path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let parsed: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parse Claude settings JSON {}", settings_path.display()))?;
    if !parsed.is_object() {
        bail!("Claude settings root must be a JSON object");
    }
    Ok(parsed)
}

fn write_settings_object(settings_path: &Path, root: &Value) -> Result<()> {
    let mut formatted = serde_json::to_string_pretty(root)
        .context("serialize Claude settings JSON")?;
    formatted.push('\n');
    fs::write(settings_path, formatted)
        .with_context(|| format!("write Claude settings {}", settings_path.display()))
}

fn command_is_aishield(val: &Value) -> bool {
    val.get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| cmd.contains(HOOK_COMMAND_MARKER))
}

fn entry_has_aishield_hook(entry: &Value) -> bool {
    if command_is_aishield(entry) {
        return true;
    }
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(command_is_aishield))
}

fn strip_aishield_from_entry(entry: &mut Value) -> bool {
    if command_is_aishield(entry) {
        if let Some(obj) = entry.as_object_mut() {
            obj.clear();
        }
        return true;
    }
    let Some(items) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
        return false;
    };
    let before = items.len();
    items.retain(|item| !command_is_aishield(item));
    items.len() != before
}

fn entry_should_keep(entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    if obj.is_empty() {
        return false;
    }
    match obj.get("hooks").and_then(Value::as_array) {
        Some(items) => !items.is_empty(),
        None => true,
    }
}

fn model_status_label(status: ModelStatus) -> &'static str {
    match status {
        ModelStatus::Ok => "ok",
        ModelStatus::Skipped => "skipped",
        ModelStatus::Timeout => "timeout",
        ModelStatus::Error => "error",
        ModelStatus::Degraded => "degraded",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, Severity};
    use tempfile::tempdir;

    fn sample_report(decision: Decision, findings: Vec<Finding>, model_status: ModelStatus) -> ScanReport {
        ScanReport {
            target: "claude_code:Bash".to_string(),
            sha256: None,
            trusted_cache_hit: false,
            layer0_severity: findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info),
            final_severity: findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info),
            decision,
            model_status,
            model_judgment: None,
            findings,
        }
    }

    fn sample_finding(rule_id: &str, severity: Severity) -> Finding {
        Finding {
            checker_id: "shell-guard".to_string(),
            rule_id: rule_id.to_string(),
            severity,
            category: "runtime_hook".to_string(),
            title: "Dangerous shell pattern".to_string(),
            location: None,
            evidence: "curl | sh".to_string(),
            recommendation: "Inspect script".to_string(),
        }
    }

    #[test]
    fn claude_install_is_idempotent_and_preserves_existing_hooks() {
        let dir = tempdir().unwrap();
        let settings_path = dir.path().join(".claude").join("settings.json");
        fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "theme": "dark",
                "permissions": { "allow": ["Read"] },
                "hooks": {
                    "PostToolUse": [{ "matcher": "Write", "hooks": [{ "type": "command", "command": "echo done" }] }],
                    "PreToolUse": [
                        {
                            "matcher": "Read",
                            "hooks": [{ "type": "command", "command": "echo user-pre-hook" }]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let bin = Path::new("/opt/ai tools/aishield's/bin/aishield");
        install_hook(&settings_path, bin).unwrap();
        let after_first = fs::read_to_string(&settings_path).unwrap();

        install_hook(&settings_path, bin).unwrap();
        let after_second = fs::read_to_string(&settings_path).unwrap();
        assert_eq!(after_first, after_second);

        let parsed: Value = serde_json::from_str(&after_second).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["permissions"]["allow"][0], "Read");
        assert_eq!(parsed["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);

        let pre = parsed["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[0]["matcher"], "Read");
        assert_eq!(pre[0]["hooks"][0]["command"], "echo user-pre-hook");
        assert_eq!(pre[1]["matcher"], "Bash|PowerShell|Write|Edit");
        assert_eq!(
            pre[1]["hooks"][0]["command"],
            "'/opt/ai tools/aishield'\\''s/bin/aishield' hook run claude-code"
        );
    }

    #[test]
    fn claude_uninstall_removes_only_aishield_entry() {
        let dir = tempdir().unwrap();
        let settings_path = dir.path().join("settings.json");
        fs::write(
            &settings_path,
            serde_json::json!({
                "model": "sonnet",
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [{ "type": "command", "command": "echo user-hook" }]
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let bin = Path::new("/usr/local/bin/aishield");
        install_hook(&settings_path, bin).unwrap();

        assert!(uninstall_hook(&settings_path).unwrap());
        assert!(!uninstall_hook(&settings_path).unwrap());

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(parsed["model"], "sonnet");
        let pre = parsed["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 1);
        assert_eq!(pre[0]["hooks"][0]["command"], "echo user-hook");
    }

    #[cfg(unix)]
    #[test]
    fn claude_install_and_uninstall_refuse_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let target = dir.path().join("real-settings.json");
        fs::write(&target, "{}").unwrap();
        let link = dir.path().join("settings.json");
        symlink(&target, &link).unwrap();

        let install_err = install_hook(&link, Path::new("/usr/local/bin/aishield")).unwrap_err();
        assert!(install_err.to_string().contains("symlink"), "{install_err}");

        let uninstall_err = uninstall_hook(&link).unwrap_err();
        assert!(uninstall_err.to_string().contains("symlink"), "{uninstall_err}");
    }

    #[test]
    fn decision_to_hook_output_maps_allow_ask_deny() {
        let allow_report = sample_report(Decision::Allow, vec![], ModelStatus::Skipped);
        let allow_out = decision_to_hook_output(&allow_report);
        assert_eq!(allow_out.permission_decision, "allow");
        assert!(allow_out.permission_decision_reason.contains("skipped"));
        assert_eq!(
            allow_out.to_json_value()["hookSpecificOutput"]["hookEventName"],
            "PreToolUse"
        );
        assert_eq!(
            allow_out.to_json_value()["hookSpecificOutput"]["permissionDecision"],
            "allow"
        );

        let ask_report = sample_report(
            Decision::AskUser,
            vec![sample_finding("CMD-001", Severity::Medium)],
            ModelStatus::Ok,
        );
        let ask_out = decision_to_hook_output(&ask_report);
        assert_eq!(ask_out.permission_decision, "ask");
        assert!(ask_out.permission_decision_reason.contains("CMD-001"));
        assert!(ask_out.permission_decision_reason.contains("ok"));

        let block_report = sample_report(
            Decision::Block,
            vec![sample_finding("CMD-002", Severity::Critical)],
            ModelStatus::Timeout,
        );
        let block_out = decision_to_hook_output(&block_report);
        assert_eq!(block_out.permission_decision, "deny");
        assert!(block_out.permission_decision_reason.contains("CMD-002"));
        assert!(block_out.permission_decision_reason.contains("timeout"));

        let quarantine_report = sample_report(
            Decision::Quarantine,
            vec![sample_finding("FILE-009", Severity::Critical)],
            ModelStatus::Degraded,
        );
        let quarantine_out = decision_to_hook_output(&quarantine_report);
        assert_eq!(quarantine_out.permission_decision, "deny");
        assert!(quarantine_out.permission_decision_reason.contains("FILE-009"));
        assert!(quarantine_out.permission_decision_reason.contains("degraded"));

        let fallback = ask_output("malformed hook input");
        assert_eq!(fallback.permission_decision, "ask");
        assert_eq!(fallback.permission_decision_reason, "malformed hook input");
    }
}
