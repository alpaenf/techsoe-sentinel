use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, VerificationError>;

#[derive(Debug, Error)]
pub enum VerificationError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid regression test command: {0}")]
    InvalidTestCommand(String),
}
