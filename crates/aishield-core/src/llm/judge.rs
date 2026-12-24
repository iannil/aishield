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
                if is_timeout_error(&err) {
                    (ModelStatus::Timeout, None)
                } else {
                    (ModelStatus::Error, None)
                }
            }
        }
    }
}

fn is_timeout_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::TimedOut {
                return true;
            }
        }
        let msg = cause.to_string().to_ascii_lowercase();
        msg.contains("timed out") || msg.contains("timeout")
    })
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
    fn maps_wrapped_context_timeout_error_status() {
        struct WrappedTimeoutProvider;
        impl ModelProvider for WrappedTimeoutProvider {
            fn complete_json(
                &self,
                _system: &str,
                _user: &str,
                _timeout: Duration,
            ) -> Result<String> {
                let io_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "socket stalled");
                Err(anyhow::Error::new(io_err).context("local model request failed"))
            }
        }

        let judge = LocalModelJudge::new(Box::new(WrappedTimeoutProvider), Duration::from_secs(5));
        let (status, judgment) = judge.judge("hello", &[]);
        assert_eq!(status, ModelStatus::Timeout);
        assert!(judgment.is_none());
    }

    #[test]
    fn maps_real_loopback_ureq_timeout_to_timeout_status() {
        use crate::llm::endpoint::LlmConfig;
        use crate::llm::provider::OpenAiCompatProvider;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut accepted = None;
            while !stop_server.load(Ordering::Relaxed) && Instant::now() < deadline {
                if accepted.is_none() {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // Hold the accepted socket open without replying until signaled.
                            accepted = Some(stream);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let provider = OpenAiCompatProvider::new(LlmConfig {
            base_url: format!("http://{addr}/v1"),
            ..LlmConfig::default()
        })
        .unwrap();
        let judge = LocalModelJudge::new(Box::new(provider), Duration::from_millis(120));
        let (status, judgment) = judge.judge("hello", &[]);

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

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
