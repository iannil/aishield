use crate::model::{Decision, Finding, ModelJudgment, ModelStatus, Severity};

/// Merges Layer 0 deterministic findings and optional Layer 1 model judgment.
///
/// Safety invariant:
/// The local model can **upgrade** severity, never silently downgrade Layer 0 `High` or `Critical`
/// findings to `Allow`. If model output failed/degraded on an ambiguous file, returns conservative `AskUser`.
pub fn merge_verdict(
    findings: &[Finding],
    model_status: ModelStatus,
    judgment: Option<&ModelJudgment>,
) -> (Severity, Severity, Decision) {
    let layer0_severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);

    let mut final_severity = layer0_severity;
    if let Some(j) = judgment {
        final_severity = final_severity.max(j.verdict);
    }

    let decision = match final_severity {
        Severity::Info | Severity::Low => {
            if model_status == ModelStatus::Degraded {
                Decision::AskUser
            } else {
                Decision::Allow
            }
        }
        Severity::Medium | Severity::High | Severity::Critical => Decision::AskUser,
    };

    (layer0_severity, final_severity, decision)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity) -> Finding {
        Finding {
            checker_id: "test".into(),
            rule_id: "T1".into(),
            severity,
            category: "test".into(),
            title: "t".into(),
            location: None,
            evidence: "e".into(),
            recommendation: "r".into(),
        }
    }

    #[test]
    fn model_cannot_downgrade_high_or_critical() {
        let safe_claim = ModelJudgment {
            verdict: Severity::Info,
            risk_tags: vec![],
            evidence_quotes: vec![],
            explanation_zh: "完全安全".into(),
        };
        let (l0, final_s, dec) = merge_verdict(
            &[finding(Severity::Critical)],
            ModelStatus::Ok,
            Some(&safe_claim),
        );
        assert_eq!(l0, Severity::Critical);
        assert_eq!(final_s, Severity::Critical);
        assert_eq!(dec, Decision::AskUser);

        let (l0_high, final_high, dec_high) = merge_verdict(
            &[finding(Severity::High)],
            ModelStatus::Ok,
            Some(&safe_claim),
        );
        assert_eq!(l0_high, Severity::High);
        assert_eq!(final_high, Severity::High);
        assert_eq!(dec_high, Decision::AskUser);
    }

    #[test]
    fn model_can_upgrade_low_to_high() {
        let upgraded = ModelJudgment {
            verdict: Severity::High,
            risk_tags: vec!["social_engineering".into()],
            evidence_quotes: vec![],
            explanation_zh: "语义上诱导泄露凭证".into(),
        };
        let (l0, final_s, dec) = merge_verdict(
            &[finding(Severity::Low)],
            ModelStatus::Ok,
            Some(&upgraded),
        );
        assert_eq!(l0, Severity::Low);
        assert_eq!(final_s, Severity::High);
        assert_eq!(dec, Decision::AskUser);
    }

    #[test]
    fn degraded_model_json_defaults_to_ask_user() {
        let (_, _, dec) = merge_verdict(&[], ModelStatus::Degraded, None);
        assert_eq!(dec, Decision::AskUser);
    }

    #[test]
    fn info_or_low_without_degradation_allows() {
        let (l0, final_s, dec) = merge_verdict(&[finding(Severity::Low)], ModelStatus::Skipped, None);
        assert_eq!(l0, Severity::Low);
        assert_eq!(final_s, Severity::Low);
        assert_eq!(dec, Decision::Allow);
    }

    #[test]
    fn medium_finding_requires_ask_user() {
        let (l0, final_s, dec) = merge_verdict(&[finding(Severity::Medium)], ModelStatus::Ok, None);
        assert_eq!(l0, Severity::Medium);
        assert_eq!(final_s, Severity::Medium);
        assert_eq!(dec, Decision::AskUser);
    }
}
