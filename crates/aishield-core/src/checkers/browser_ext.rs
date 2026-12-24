use crate::checker::{Checker, InspectContext};
use crate::hash::read_text_bounded;
use crate::model::{CheckerCategory, Finding, ScanTarget, Severity, DEFAULT_MAX_DIR_DEPTH};
use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;

const BROAD_HOST_PATTERNS: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*"];
const SENSITIVE_CAPABILITY_PERMS: &[&str] = &[
    "cookies",
    "webRequest",
    "webRequestBlocking",
    "clipboardRead",
    "nativeMessaging",
    "debugger",
];
const HIGH_RISK_STANDALONE_PERMS: &[&str] = &[
    "nativeMessaging",
    "debugger",
    "proxy",
    "management",
    "cookies",
    "clipboardRead",
];
const WILDCARD_CONNECTABLE_PATTERNS: &[&str] = &["<all_urls>", "*://*/*"];

fn is_manifest_json(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("manifest.json"))
}

fn collect_string_array<'a>(val: &'a Value, key: &str, out: &mut BTreeSet<&'a str>) {
    if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.insert(s);
            }
        }
    }
}

pub struct BrowserExtChecker;

impl BrowserExtChecker {
    fn scan_file(&self, path: &Path, ctx: &InspectContext) -> Result<Vec<Finding>> {
        if !is_manifest_json(path) {
            return Ok(Vec::new());
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(Vec::new()),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Ok(Vec::new());
        }

        let Ok(Some(text)) = read_text_bounded(path, ctx.max_file_bytes) else {
            return Ok(Vec::new());
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            return Ok(Vec::new());
        };

        let Some(mv) = val.get("manifest_version").and_then(|v| v.as_u64()) else {
            return Ok(Vec::new());
        };
        if mv != 2 && mv != 3 {
            return Ok(Vec::new());
        }

        let mut declared = BTreeSet::new();
        collect_string_array(&val, "permissions", &mut declared);
        collect_string_array(&val, "optional_permissions", &mut declared);
        collect_string_array(&val, "host_permissions", &mut declared);
        collect_string_array(&val, "optional_host_permissions", &mut declared);

        let broad_hosts: Vec<&str> = BROAD_HOST_PATTERNS
            .iter()
            .copied()
            .filter(|p| declared.contains(p))
            .collect();
        let sensitive_perms: Vec<&str> = SENSITIVE_CAPABILITY_PERMS
            .iter()
            .copied()
            .filter(|p| declared.contains(p))
            .collect();
        let high_risk_perms: Vec<&str> = HIGH_RISK_STANDALONE_PERMS
            .iter()
            .copied()
            .filter(|p| declared.contains(p))
            .collect();

        let mut findings = Vec::new();
        let loc = Some(path.display().to_string());

        // BE001: Over-broad host access combined with sensitive credential/exfil permissions
        if !broad_hosts.is_empty() && !sensitive_perms.is_empty() {
            findings.push(Finding {
                checker_id: self.id().into(),
                rule_id: "BE001".into(),
                severity: Severity::Critical,
                category: "broad_host_and_sensitive_perm".into(),
                title: "Browser extension requests wildcard host access with sensitive permissions".into(),
                location: loc.clone(),
                evidence: format!(
                    "hosts=[{}], permissions=[{}]",
                    broad_hosts.join(", "),
                    sensitive_perms.join(", ")
                ),
                recommendation: "Remove or disable extensions combining all-site access with credential, clipboard, or native host capabilities.".into(),
            });
        }

        // BE002: High-risk standalone permissions (grouped into at most one finding per manifest)
        if !high_risk_perms.is_empty() {
            findings.push(Finding {
                checker_id: self.id().into(),
                rule_id: "BE002".into(),
                severity: Severity::High,
                category: "high_risk_ext_permission".into(),
                title: "Browser extension declares high-risk privileged permissions".into(),
                location: loc.clone(),
                evidence: high_risk_perms.join(", "),
                recommendation: "Review whether this extension genuinely requires native messaging, cookie, proxy, or debugger access.".into(),
            });
        }

        // BE003: Wildcard externally_connectable.matches or MV2 CSP with 'unsafe-eval'
        let mut be003_reasons = Vec::new();
        if let Some(matches) = val
            .get("externally_connectable")
            .and_then(|ec| ec.get("matches"))
            .and_then(|m| m.as_array())
        {
            let wildcards: Vec<&str> = matches
                .iter()
                .filter_map(|v| v.as_str())
                .filter(|s| WILDCARD_CONNECTABLE_PATTERNS.contains(s))
                .collect();
            if !wildcards.is_empty() {
                be003_reasons.push(format!(
                    "externally_connectable.matches=[{}]",
                    wildcards.join(", ")
                ));
            }
        }
        if mv == 2 {
            if let Some(csp) = val.get("content_security_policy").and_then(|v| v.as_str()) {
                if csp.contains("'unsafe-eval'") {
                    be003_reasons.push("MV2 content_security_policy contains 'unsafe-eval'".into());
                }
            }
        }

        if !be003_reasons.is_empty() {
            findings.push(Finding {
                checker_id: self.id().into(),
                rule_id: "BE003".into(),
                severity: Severity::Medium,
                category: "ext_weak_isolation".into(),
                title: "Browser extension weakens origin or script execution isolation".into(),
                location: loc,
                evidence: be003_reasons.join("; "),
                recommendation: "Restrict externally_connectable origins and avoid 'unsafe-eval' in extension CSP.".into(),
            });
        }

        Ok(findings)
    }
}

impl Checker for BrowserExtChecker {
    fn id(&self) -> &'static str {
        "browser_ext_checker"
    }

    fn category(&self) -> CheckerCategory {
        CheckerCategory::GeneralPc
    }

    fn supports(&self, target: &ScanTarget) -> bool {
        match target {
            ScanTarget::File { path, .. } => is_manifest_json(path),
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
                    if entry.file_type().is_file() && is_manifest_json(entry.path()) {
                        if let Ok(hits) = self.scan_file(entry.path(), ctx) {
                            out.extend(hits);
                        }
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
    use std::fs;
    use std::path::PathBuf;

    fn fixture(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests/fixtures")
            .join(rel)
    }

    #[test]
    fn flags_synthetic_mv3_browser_ext_fixture() {
        let target = ScanTarget::Directory {
            path: fixture("general_pc/browser_ext"),
            tree_hash: "test".into(),
            file_count: 1,
        };
        let hits = BrowserExtChecker
            .inspect(&target, &InspectContext::default())
            .unwrap();
        assert!(hits.iter().any(|h| h.rule_id == "BE001"));
        assert_eq!(hits.iter().filter(|h| h.rule_id == "BE002").count(), 1);
    }

    #[test]
    fn flags_mv2_unsafe_eval_and_wildcard_externally_connectable_be003() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("manifest.json");
        fs::write(
            &manifest,
            r#"{
                "manifest_version": 2,
                "name": "MV2 Demo",
                "version": "1.0",
                "content_security_policy": "script-src 'self' 'unsafe-eval'; object-src 'self'",
                "externally_connectable": { "matches": ["*://*/*"] }
            }"#,
        )
        .unwrap();

        let hits = BrowserExtChecker
            .inspect(
                &ScanTarget::File {
                    path: manifest,
                    content_hash: "test".into(),
                    size_bytes: 200,
                },
                &InspectContext::default(),
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "BE003");
    }

    #[test]
    fn ignores_non_extension_manifest_and_malformed_json() {
        let dir = tempfile::tempdir().unwrap();
        let non_ext = dir.path().join("sub1").join("manifest.json");
        fs::create_dir_all(non_ext.parent().unwrap()).unwrap();
        fs::write(
            &non_ext,
            r#"{"name":"My Web App","start_url":"/","permissions":["cookies"],"host_permissions":["<all_urls>"]}"#,
        )
        .unwrap();

        let malformed = dir.path().join("sub2").join("manifest.json");
        fs::create_dir_all(malformed.parent().unwrap()).unwrap();
        fs::write(&malformed, "{not valid json").unwrap();

        let hits = BrowserExtChecker
            .inspect(
                &ScanTarget::Directory {
                    path: dir.path().to_path_buf(),
                    tree_hash: "test".into(),
                    file_count: 2,
                },
                &InspectContext::default(),
            )
            .unwrap();
        assert!(hits.is_empty());
    }
}
