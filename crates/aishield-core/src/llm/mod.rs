pub mod endpoint;
pub mod judge;
pub mod prompt;
pub mod provider;

pub use endpoint::{
    validate_endpoint, LlmConfig, DEFAULT_LMSTUDIO_URL, DEFAULT_OLLAMA_URL, DEFAULT_TIMEOUT_SECS,
};
pub use judge::LocalModelJudge;
pub use provider::{ModelProvider, OpenAiCompatProvider};
