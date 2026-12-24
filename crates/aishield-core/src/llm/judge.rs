use crate::llm::prompt::{
    build_system_prompt, build_user_prompt, generate_nonce, parse_judgment_json,
};
use crate::llm::provider::ModelProvider;
use crate::model::{Finding, ModelJudgment, ModelStatus};
use std::time::Duration;

/// Executes Layer 1 semantic risk review against a `ModelProvider` with timeout/parse degradation.
pub struct LocalModelJudge {
    provider: Box<dyn ModelProvider>,
    timeout: Duration,
}

impl LocalModelJudge {
    pub fn new(provider: Box<dyn ModelProvider>, timeout: Duration) -> Self {
        Self { provider, timeout }
    }

    pub fn judge(
        &self,
        content: &str,
        findings: &[Finding],
    ) -> (ModelStatus, Option<ModelJudgment>) {
        let nonce = generate_nonce();
        let system = build_system_prompt(&nonce);
        let user = build_user_prompt(content, findings, &nonce);

        match self.provider.complete_json(&system, &user, self.timeout) {
            Ok(raw) => match parse_judgment_json(&raw) {
                Ok(judgment) => (ModelStatus::Ok, Some(judgment)),
                Err(_) => (ModelStatus::Degraded, None),
            },
            Err(err) => {
                let msg = err.to_string().to_ascii_lowercase();
                if msg.contains("timed out") || msg.contains("timeout") {
                    (ModelStatus::Timeout, None)
                } else {
                    (ModelStatus::Error, None)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use anyhow::{bail, Result};

    struct MockProvider {
        reply: Result<String>,
    }

    impl ModelProvider for MockProvider {
        fn complete_json(&self, _system: &str, _user: &str, _timeout: Duration) -> Result<String> {
            match &self.reply {
                Ok(s) => Ok(s.clone()),
                Err(e) => bail!("{e}"),
            }
        }
    }

    #[test]
    fn degrades_on_invalid_json() {
        let judge = LocalModelJudge::new(
            Box::new(MockProvider {
                reply: Ok("not json at all".into()),
            }),
            Duration::from_secs(5),
        );
        let (status, judgment) = judge.judge("hello", &[]);
        assert_eq!(status, ModelStatus::Degraded);
        assert!(judgment.is_none());
    }

    #[test]
    fn maps_timeout_error_status() {
        let judge = LocalModelJudge::new(
            Box::new(MockProvider {
                reply: Err(anyhow::anyhow!("request timed out")),
            }),
            Duration::from_secs(5),
        );
        let (status, judgment) = judge.judge("hello", &[]);
        assert_eq!(status, ModelStatus::Timeout);
        assert!(judgment.is_none());
    }

    #[test]
    fn maps_non_timeout_error_status() {
        let judge = LocalModelJudge::new(
            Box::new(MockProvider {
                reply: Err(anyhow::anyhow!("connection refused")),
            }),
            Duration::from_secs(5),
        );
        let (status, judgment) = judge.judge("hello", &[]);
        assert_eq!(status, ModelStatus::Error);
        assert!(judgment.is_none());
    }

    #[test]
    fn returns_ok_with_parsed_judgment() {
        let judge = LocalModelJudge::new(
            Box::new(MockProvider {
                reply: Ok(r#"{"verdict":"medium","risk_tags":["script"],"evidence_quotes":[],"explanation_zh":"需确认脚本行为"}"#.into()),
            }),
            Duration::from_secs(5),
        );
        let (status, judgment) = judge.judge("run doctor.mjs", &[]);
        assert_eq!(status, ModelStatus::Ok);
        assert_eq!(judgment.unwrap().verdict, Severity::Medium);
    }
}
