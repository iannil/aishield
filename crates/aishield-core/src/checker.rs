use crate::model::{CheckerCategory, Finding, ScanTarget, DEFAULT_MAX_FILE_BYTES};
use anyhow::Result;

#[derive(Debug, Clone)]
pub struct InspectContext {
    pub max_file_bytes: u64,
}

impl Default for InspectContext {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

pub trait Checker: Send + Sync {
    fn id(&self) -> &'static str;
    fn category(&self) -> CheckerCategory;
    fn supports(&self, target: &ScanTarget) -> bool;
    fn inspect(&self, target: &ScanTarget, ctx: &InspectContext) -> Result<Vec<Finding>>;
}

#[derive(Default)]
pub struct CheckerRegistry {
    checkers: Vec<Box<dyn Checker>>,
}

impl CheckerRegistry {
    pub fn new() -> Self {
        Self {
            checkers: Vec::new(),
        }
    }

    pub fn register<C: Checker + 'static>(&mut self, checker: C) {
        self.checkers.push(Box::new(checker));
    }

    pub fn len(&self) -> usize {
        self.checkers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checkers.is_empty()
    }

    pub fn run_all(&self, target: &ScanTarget, ctx: &InspectContext) -> Result<Vec<Finding>> {
        let mut all = Vec::new();
        for checker in &self.checkers {
            if checker.supports(target) {
                all.extend(checker.inspect(target, ctx)?);
            }
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    struct DummyChecker;
    impl Checker for DummyChecker {
        fn id(&self) -> &'static str {
            "dummy"
        }
        fn category(&self) -> CheckerCategory {
            CheckerCategory::GeneralPc
        }
        fn supports(&self, target: &ScanTarget) -> bool {
            matches!(target, ScanTarget::Command { .. })
        }
        fn inspect(&self, _target: &ScanTarget, _ctx: &InspectContext) -> Result<Vec<Finding>> {
            Ok(vec![Finding {
                checker_id: "dummy".into(),
                rule_id: "D1".into(),
                severity: Severity::Low,
                category: "test".into(),
                title: "dummy hit".into(),
                location: None,
                evidence: "echo hi".into(),
                recommendation: "review".into(),
            }])
        }
    }

    #[test]
    fn registry_runs_only_supporting_checkers() {
        let mut reg = CheckerRegistry::new();
        reg.register(DummyChecker);
        let cmd = ScanTarget::Command {
            raw: "echo hi".into(),
            cwd: None,
        };
        let hits = reg.run_all(&cmd, &InspectContext::default()).unwrap();
        assert_eq!(hits.len(), 1);
    }
}
