use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RemediationError>;

#[derive(Debug, Error)]
pub enum RemediationError {
    #[error("unsupported AI coding agent '{0}' (expected: universal, codex, cursor, claude-code, antigravity)")]
    UnsupportedAgent(String),

    #[error("failed to write remediation output to {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
