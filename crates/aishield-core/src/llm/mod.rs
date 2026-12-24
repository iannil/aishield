pub mod endpoint;
pub mod judge;
pub mod manifest;
pub mod prompt;
pub mod provider;

pub use endpoint::{
    validate_endpoint, LlmConfig, DEFAULT_LMSTUDIO_URL, DEFAULT_OLLAMA_URL, DEFAULT_TIMEOUT_SECS,
};
pub use judge::LocalModelJudge;
pub use manifest::{
    load_and_validate_manifest, parse_and_validate_manifest, verify_and_install_stream,
    verify_file_sha256, ArtifactEntry, ArtifactKind, ArtifactManifest, MAX_ARTIFACT_BYTES,
};
pub use provider::{ModelProvider, OpenAiCompatProvider};
