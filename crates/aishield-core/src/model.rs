use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MB
pub const DEFAULT_MAX_DIR_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckerCategory {
    AiAgent,
    RuntimeHook,
    GeneralPc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "info"),
            Severity::Low => write!(f, "low"),
            Severity::Medium => write!(f, "medium"),
            Severity::High => write!(f, "high"),
            Severity::Critical => write!(f, "critical"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    AskUser,
    Block,
    Quarantine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelStatus {
    Ok,
    Skipped,
    Timeout,
    Error,
    Degraded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ScanTarget {
    File {
        path: PathBuf,
        content_hash: String,
        size_bytes: u64,
    },
    Directory {
        path: PathBuf,
        tree_hash: String,
        file_count: usize,
    },
    ToolCall {
        agent: String,
        tool_name: String,
        args_json: String,
        cwd: Option<PathBuf>,
    },
    Command {
        raw: String,
        cwd: Option<PathBuf>,
    },
}

impl ScanTarget {
    pub fn display_path(&self) -> String {
        match self {
            ScanTarget::File { path, .. } => path.display().to_string(),
            ScanTarget::Directory { path, .. } => path.display().to_string(),
            ScanTarget::ToolCall {
                agent, tool_name, ..
            } => format!("{agent}:{tool_name}"),
            ScanTarget::Command { raw, .. } => raw.chars().take(120).collect(),
        }
    }

    pub fn hash(&self) -> Option<&str> {
        match self {
            ScanTarget::File { content_hash, .. } => Some(content_hash),
            ScanTarget::Directory { tree_hash, .. } => Some(tree_hash),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub checker_id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub location: Option<String>,
    pub evidence: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelJudgment {
    pub verdict: Severity,
    pub risk_tags: Vec<String>,
    pub evidence_quotes: Vec<String>,
    pub explanation_zh: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target: String,
    pub sha256: Option<String>,
    pub trusted_cache_hit: bool,
    pub layer0_severity: Severity,
    pub final_severity: Severity,
    pub decision: Decision,
    pub model_status: ModelStatus,
    pub model_judgment: Option<ModelJudgment>,
    pub findings: Vec<Finding>,
}
