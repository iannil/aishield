use crate::llm::endpoint::{validate_endpoint, LlmConfig};
use anyhow::{anyhow, Context, Result};
use serde_json::json;
use std::time::Duration;

/// Abstraction over a local OpenAI-compatible JSON completion backend.
pub trait ModelProvider: Send + Sync {
    fn complete_json(&self, system: &str, user: &str, timeout: Duration) -> Result<String>;
}

/// OpenAI-compatible HTTP client targeting a validated local model server (e.g. Ollama or LM Studio).
pub struct OpenAiCompatProvider {
    config: LlmConfig,
}

impl OpenAiCompatProvider {
    /// Creates a provider after enforcing the endpoint loopback policy.
    pub fn new(config: LlmConfig) -> Result<Self> {
        validate_endpoint(&config.base_url, config.allow_non_loopback)?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &LlmConfig {
        &self.config
    }

    /// Queries `{base_url}/models` and returns discovered model identifiers.
    pub fn probe_models(&self) -> Result<Vec<String>> {
        let url = format!("{}/models", self.config.base_url.trim_end_matches('/'));
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build();
        let resp: serde_json::Value = agent.get(&url).call()?.into_json()?;
        let ids = resp
            .get("data")
            .and_then(|d| d.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("id").and_then(|id| id.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        Ok(ids)
    }
}

impl ModelProvider for OpenAiCompatProvider {
    fn complete_json(&self, system: &str, user: &str, timeout: Duration) -> Result<String> {
        let url = format!(
            "{}/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(3).min(timeout))
            .timeout_read(timeout)
            .timeout_write(Duration::from_secs(5).min(timeout))
            .timeout(timeout)
            .build();
        let body = json!({
            "model": self.config.model,
            "temperature": 0.0,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ]
        });
        let resp: serde_json::Value = agent
            .post(&url)
            .send_json(body)
            .context("local model request failed")?
            .into_json()
            .context("local model returned non-JSON HTTP response")?;

        resp.pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| anyhow!("missing choices[0].message.content in model response"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_constructor_enforces_loopback_policy() {
        let bad = LlmConfig {
            base_url: "http://remote.example.com:11434/v1".into(),
            ..LlmConfig::default()
        };
        assert!(OpenAiCompatProvider::new(bad).is_err());

        let good = LlmConfig::default();
        let provider = OpenAiCompatProvider::new(good).unwrap();
        assert_eq!(provider.config().model, "qwen2.5:3b");
    }
}
