use anyhow::{bail, Result};
use std::net::IpAddr;

pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434/v1";
pub const DEFAULT_LMSTUDIO_URL: &str = "http://127.0.0.1:1234/v1";
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    pub timeout_secs: u64,
    pub allow_non_loopback: bool,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_OLLAMA_URL.to_string(),
            model: "qwen2.5:3b".to_string(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            allow_non_loopback: false,
        }
    }
}

/// Validates that `base_url` is a loopback HTTP endpoint unless `allow_non_loopback` is explicitly true.
pub fn validate_endpoint(base_url: &str, allow_non_loopback: bool) -> Result<()> {
    let trimmed = base_url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        if !allow_non_loopback {
            bail!("https remote endpoint rejected by loopback-only policy");
        }
        return Ok(());
    } else {
        bail!("invalid endpoint URL scheme: expected http://");
    };

    let host_port = rest.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or("")
    };

    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    if !is_loopback && !allow_non_loopback {
        bail!("refusing non-loopback model endpoint host '{host}' (set allow_non_loopback explicitly to override)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_loopback_endpoints() {
        assert!(validate_endpoint("http://127.0.0.1:11434/v1", false).is_ok());
        assert!(validate_endpoint("http://localhost:1234/v1", false).is_ok());
        assert!(validate_endpoint("http://[::1]:8080/v1", false).is_ok());
    }

    #[test]
    fn rejects_external_host_by_default() {
        assert!(validate_endpoint("http://evil.example.com/v1", false).is_err());
        assert!(validate_endpoint("http://192.168.1.50:11434/v1", false).is_err());
        assert!(validate_endpoint("http://192.168.1.50:11434/v1", true).is_ok());
    }

    #[test]
    fn rejects_https_and_invalid_schemes_by_default() {
        assert!(validate_endpoint("https://api.example.com/v1", false).is_err());
        assert!(validate_endpoint("https://127.0.0.1:11434/v1", false).is_err());
        assert!(validate_endpoint("https://api.example.com/v1", true).is_ok());
        assert!(validate_endpoint("ftp://127.0.0.1:11434/v1", false).is_err());
        assert!(validate_endpoint("http://0.0.0.0:11434/v1", false).is_err());
        assert!(validate_endpoint("http://evil.com@127.0.0.1:11434/v1", false).is_err());
    }
}
