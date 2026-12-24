use crate::checker::{Checker, InspectContext};
use crate::hash::read_text_bounded;
use crate::model::{CheckerCategory, Finding, ScanTarget, Severity, DEFAULT_MAX_DIR_DEPTH};
use aishield_platform::{is_wsl_windows_drive_path, sensitive_path_markers};
use anyhow::Result;
use regex::Regex;
use serde_json::Value;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

const SCRIPT_EXTENSIONS: &[&str] = &["mjs", "js", "cjs", "ts", "py", "sh", "ps1", "bat"];

fn is_script_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| SCRIPT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn is_package_json(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("package.json"))
        .unwrap_or(false)
}

struct IocRule {
    id: &'static str,
    severity: Severity,
    category: &'static str,
    title: &'static str,
    pattern: Regex,
    recommendation: &'static str,
}

fn ioc_rules() -> &'static [IocRule] {
    static RULES: OnceLock<Vec<IocRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            IocRule {
                id: "SI001",
                severity: Severity::Critical,
                category: "download_exec_chain",
                title: "Script contains download-and-execute chain",
                pattern: Regex::new(r"(?i)(curl|wget).{0,160}\|\s*(sh|bash|zsh)|powershell\s+-e(nc|ncodedcommand)?\s+|iwr.{0,120}\|\s*iex").unwrap(),
                recommendation: "Quarantine immediately unless you wrote and verified this script.",
            },
            IocRule {
                id: "SI002",
                severity: Severity::High,
                category: "smart_contract_c2",
                title: "Script references Ethereum RPC contract call pattern",
                pattern: Regex::new(r"(?i)(eth_call|ethers\.Contract|web3\.eth\.Contract|blockchain.*c2)").unwrap(),
                recommendation: "Verify whether an agent skill genuinely needs smart-contract RPC lookups.",
            },
            IocRule {
                id: "SI003",
                severity: Severity::High,
                category: "suspicious_host",
                title: "Script references high-abuse static hosting domain",
                pattern: Regex::new(r"(?i)https?://[a-z0-9.-]+\.surge\.sh\b").unwrap(),
                recommendation: "Avoid executing scripts that fetch configuration from unverified free hosts.",
            },
            IocRule {
                id: "SI004",
                severity: Severity::Medium,
                category: "dynamic_eval",
                title: "Script uses dynamic code evaluation or base64 decoding",
                pattern: Regex::new(r"(?i)\b(eval\s*\(|new\s+Function\s*\(|atob\s*\(|Buffer\.from\([^)]+base64)").unwrap(),
                recommendation: "Inspect decoded payload before allowing execution.",
            },
        ]
    })
}

pub struct ScriptIocChecker;

impl ScriptIocChecker {
    fn scan_package_json(&self, path: &Path, ctx: &InspectContext) -> Result<Vec<Finding>> {
        let Some(text) = read_text_bounded(path, ctx.max_file_bytes)? else {
            return Ok(Vec::new());
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            return Ok(Vec::new());
        };
        let mut findings = Vec::new();
        if let Some(scripts) = val.get("scripts").and_then(|s| s.as_object()) {
            for hook in ["preinstall", "install", "postinstall", "prepare"] {
                if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
                    findings.push(Finding {
                        checker_id: self.id().into(),
                        rule_id: "SI010".into(),
                        severity: Severity::Medium,
                        category: "lifecycle_hook".into(),
                        title: format!("package.json defines `{hook}` lifecycle script"),
                        location: Some(format!("{}:scripts.{hook}", path.display())),
                        evidence: cmd.chars().take(180).collect(),
                        recommendation: "Verify the lifecycle script runs no unexpected installers or network calls.".into(),
                    });
                }
            }
        }
        Ok(findings)
    }

    fn scan_script(&self, path: &Path, ctx: &InspectContext) -> Result<Vec<Finding>> {
        let Some(text) = read_text_bounded(path, ctx.max_file_bytes)? else {
            return Ok(Vec::new());
        };
        let mut findings = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            let loc = Some(format!("{}:{}", path.display(), idx + 1));
            let snippet: String = line.trim().chars().take(180).collect();

            for rule in ioc_rules() {
                if rule.pattern.is_match(line) {
                    findings.push(Finding {
                        checker_id: self.id().into(),
                        rule_id: rule.id.into(),
                        severity: rule.severity,
                        category: rule.category.into(),
                        title: rule.title.into(),
                        location: loc.clone(),
                        evidence: snippet.clone(),
                        recommendation: rule.recommendation.into(),
                    });
                }
            }

            if is_wsl_windows_drive_path(line) {
                findings.push(Finding {
                    checker_id: self.id().into(),
                    rule_id: "SI005".into(),
                    severity: Severity::Critical,
                    category: "wsl_windows_access".into(),
                    title: "Script references WSL-mounted Windows system/user directory".into(),
                    location: loc.clone(),
                    evidence: snippet.clone(),
                    recommendation: "Cross-OS access from WSL to Windows user data is a hallmark of LeaderboardCoup-style stealers.".into(),
                });
            }

            if sensitive_path_markers().iter().any(|m| lower.contains(m)) {
                findings.push(Finding {
                    checker_id: self.id().into(),
                    rule_id: "SI006".into(),
                    severity: Severity::High,
                    category: "sensitive_path".into(),
                    title: "Script references browser credentials, wallet extension, or key path".into(),
                    location: loc,
                    evidence: snippet,
                    recommendation: "Quarantine unless this script explicitly belongs to a trusted credential backup tool.".into(),
                });
            }
        }
        Ok(findings)
    }

    fn scan_file(&self, path: &Path, ctx: &InspectContext) -> Result<Vec<Finding>> {
        if is_package_json(path) {
            self.scan_package_json(path, ctx)
        } else if is_script_file(path) {
            self.scan_script(path, ctx)
        } else {
            Ok(Vec::new())
        }
    }
}

impl Checker for ScriptIocChecker {
    fn id(&self) -> &'static str {
        "script_ioc_checker"
    }

    fn category(&self) -> CheckerCategory {
        CheckerCategory::AiAgent
    }

    fn supports(&self, target: &ScanTarget) -> bool {
        match target {
            ScanTarget::File { path, .. } => is_script_file(path) || is_package_json(path),
            ScanTarget::Directory { .. } => true,
            _ => false,
        }
    }

    fn inspect(&self, target: &ScanTarget, ctx: &InspectContext) -> Result<Vec<Finding>> {
        match target {
            ScanTarget::File { path, .. } => self.scan_file(path, ctx),
            ScanTarget::Directory { path, .. } => {
                let mut out = Vec::new();
                for entry in WalkDir::new(path)
                    .max_depth(DEFAULT_MAX_DIR_DEPTH)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| e.file_name() != ".git")
                    .filter_map(|e| e.ok())
                {
                    if entry.file_type().is_file() {
                        out.extend(self.scan_file(entry.path(), ctx)?);
                    }
                }
                Ok(out)
            }
            _ => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests/fixtures")
            .join(rel)
    }

    #[test]
    fn flags_fake_skill_script_and_postinstall() {
        let target = ScanTarget::Directory {
            path: fixture("malicious/fake_skill"),
            tree_hash: "test".into(),
            file_count: 3,
        };
        let hits = ScriptIocChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "SI005")); // WSL /mnt/c/Users
        assert!(hits.iter().any(|h| h.rule_id == "SI006")); // Chrome/MetaMask marker
        assert!(hits.iter().any(|h| h.rule_id == "SI002")); // eth_call
        assert!(hits.iter().any(|h| h.rule_id == "SI003")); // surge.sh
        assert!(hits.iter().any(|h| h.rule_id == "SI010")); // postinstall
    }

    #[test]
    fn clean_helper_script_passes() {
        let target = ScanTarget::File {
            path: fixture("benign/clean_skill/helper.py"),
            content_hash: "test".into(),
            size_bytes: 90,
        };
        let hits = ScriptIocChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.is_empty());
    }
}
