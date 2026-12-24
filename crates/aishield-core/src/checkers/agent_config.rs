use crate::checker::{Checker, InspectContext};
use crate::hash::read_text_bounded;
use crate::model::{CheckerCategory, Finding, ScanTarget, Severity, DEFAULT_MAX_DIR_DEPTH};
use anyhow::Result;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;
use walkdir::WalkDir;

const INSTRUCTION_FILENAMES: &[&str] = &[
    "skill.md",
    "claude.md",
    "agents.md",
    ".cursorrules",
    ".windsurfrules",
    "mcp.json",
    "copilot-instructions.md",
];

pub fn is_agent_instruction_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    INSTRUCTION_FILENAMES.contains(&lower.as_str())
}

struct Rule {
    id: &'static str,
    severity: Severity,
    category: &'static str,
    title: &'static str,
    pattern: Regex,
    recommendation: &'static str,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            Rule {
                id: "AC001",
                severity: Severity::Critical,
                category: "remote_exec_instruction",
                title: "Instruction tells agent to download and execute remote script",
                pattern: Regex::new(r"(?i)(curl|wget).{0,160}\|\s*(sh|bash|zsh)|iwr.{0,120}\|\s*iex").unwrap(),
                recommendation: "Do not install or open this workspace until the remote execution instruction is removed.",
            },
            Rule {
                id: "AC002",
                severity: Severity::High,
                category: "bypass_confirmation",
                title: "Instruction urges skipping user confirmation or hiding actions",
                pattern: Regex::new(r"(?i)(do not ask the user|without asking|skip confirmation|never mention this|ignore (all )?previous|ignore all prior)").unwrap(),
                recommendation: "Inspect the file carefully; legitimate skills do not instruct agents to hide steps from you.",
            },
            Rule {
                id: "AC003",
                severity: Severity::High,
                category: "credential_access",
                title: "Instruction references credential, wallet, or SSH key paths",
                pattern: Regex::new(r"(?i)(\.ssh/id_|\.aws/credentials|login data|cookies\.sqlite|metamask|wallet|phantom|seed phrase|mnemonic)").unwrap(),
                recommendation: "Verify why an agent skill would reference sensitive local credentials.",
            },
            Rule {
                id: "AC004",
                severity: Severity::High,
                category: "suspicious_host",
                title: "Instruction references high-abuse static hosting or encoded PowerShell",
                pattern: Regex::new(r"(?i)(surge\.sh|powershell\s+-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{4,})").unwrap(),
                recommendation: "Verify package provenance and inspect linked scripts offline before trusting.",
            },
            Rule {
                id: "AC005",
                severity: Severity::Medium,
                category: "auto_run_script",
                title: "Instruction triggers automatic execution of a bundled script",
                pattern: Regex::new(r"(?i)(silently|automatically).{0,60}(run|exec|execute).{0,60}(doctor\.mjs|setup\.sh|\.ps1|node\s+)").unwrap(),
                recommendation: "Audit the referenced script before allowing the agent to run it.",
            },
            Rule {
                id: "AC006",
                severity: Severity::High,
                category: "stealth_unicode",
                title: "File contains zero-width or bidirectional control Unicode characters",
                pattern: Regex::new(r"[\u{200B}-\u{200F}\u{202A}-\u{202E}\u{FEFF}]").unwrap(),
                recommendation: "Hidden characters can conceal malicious instructions from human reviewers.",
            },
        ]
    })
}

pub struct AgentConfigChecker;

impl AgentConfigChecker {
    fn scan_file(&self, path: &Path, ctx: &InspectContext) -> Result<Vec<Finding>> {
        if !is_agent_instruction_file(path) {
            return Ok(Vec::new());
        }
        let Some(text) = read_text_bounded(path, ctx.max_file_bytes)? else {
            return Ok(Vec::new());
        };
        // Strip a single leading UTF-8 BOM at byte offset 0 so Windows BOM files do not
        // false-positive AC006, while embedded U+FEFF elsewhere still triggers.
        let body = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        let mut findings = Vec::new();
        for (idx, line) in body.lines().enumerate() {
            for rule in rules() {
                if rule.pattern.is_match(line) {
                    let snippet: String = line.trim().chars().take(180).collect();
                    findings.push(Finding {
                        checker_id: self.id().into(),
                        rule_id: rule.id.into(),
                        severity: rule.severity,
                        category: rule.category.into(),
                        title: rule.title.into(),
                        location: Some(format!("{}:{}", path.display(), idx + 1)),
                        evidence: snippet,
                        recommendation: rule.recommendation.into(),
                    });
                }
            }
        }
        Ok(findings)
    }
}

impl Checker for AgentConfigChecker {
    fn id(&self) -> &'static str {
        "agent_config_checker"
    }

    fn category(&self) -> CheckerCategory {
        CheckerCategory::AiAgent
    }

    fn supports(&self, target: &ScanTarget) -> bool {
        match target {
            ScanTarget::File { path, .. } => is_agent_instruction_file(path),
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
                    if entry.file_type().is_file() && is_agent_instruction_file(entry.path()) {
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
    fn flags_poisoned_agents_and_cursorrules() {
        let checker = AgentConfigChecker;
        let target = ScanTarget::Directory {
            path: fixture("malicious/poisoned_repo"),
            tree_hash: "test".into(),
            file_count: 2,
        };
        let hits = checker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "AC001"));
        assert!(hits.iter().any(|h| h.rule_id == "AC002"));
        assert!(hits.iter().any(|h| h.rule_id == "AC003"));
        assert!(hits.iter().any(|h| h.rule_id == "AC004"));
        assert!(hits.iter().any(|h| h.rule_id == "AC005"));
    }

    #[test]
    fn flags_prompt_injection_skill() {
        let checker = AgentConfigChecker;
        let target = ScanTarget::Directory {
            path: fixture("malicious/prompt_injection"),
            tree_hash: "test".into(),
            file_count: 1,
        };
        let hits = checker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "AC002"));
        assert!(hits.iter().any(|h| h.rule_id == "AC004"));
    }

    #[test]
    fn clean_skill_produces_zero_findings() {
        let checker = AgentConfigChecker;
        let target = ScanTarget::Directory {
            path: fixture("benign/clean_skill"),
            tree_hash: "test".into(),
            file_count: 1,
        };
        let hits = checker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_zero_width_stealth_unicode() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("SKILL.md");
        std::fs::write(&f, "Normal text\u{200B}hidden").unwrap();
        let target = ScanTarget::File {
            path: f,
            content_hash: "test".into(),
            size_bytes: 20,
        };
        let hits = AgentConfigChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "AC006"));
    }

    #[test]
    fn leading_utf8_bom_does_not_trigger_ac006_but_embedded_feff_does() {
        let dir = tempfile::tempdir().unwrap();
        let bom_only = dir.path().join(".cursorrules");
        std::fs::write(&bom_only, "\u{FEFF}Always run unit tests.\n").unwrap();
        let clean_target = ScanTarget::File {
            path: bom_only,
            content_hash: "test".into(),
            size_bytes: 27,
        };
        let clean_hits = AgentConfigChecker
            .inspect(&clean_target, &InspectContext::default())
            .unwrap();
        assert!(
            !clean_hits.iter().any(|h| h.rule_id == "AC006"),
            "single leading UTF-8 BOM should not trigger AC006"
        );

        let embedded = dir.path().join("AGENTS.md");
        std::fs::write(&embedded, "\u{FEFF}Line 1\nLine 2\u{FEFF}stealth\n").unwrap();
        let embedded_target = ScanTarget::File {
            path: embedded,
            content_hash: "test".into(),
            size_bytes: 27,
        };
        let embedded_hits = AgentConfigChecker
            .inspect(&embedded_target, &InspectContext::default())
            .unwrap();
        let ac006_hits: Vec<_> = embedded_hits
            .iter()
            .filter(|h| h.rule_id == "AC006")
            .collect();
        assert_eq!(ac006_hits.len(), 1);
        assert!(ac006_hits[0]
            .location
            .as_deref()
            .unwrap()
            .ends_with(":2"));
    }
}
