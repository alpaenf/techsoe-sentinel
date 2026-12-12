use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, SentinelError>;

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("configuration file not found at {0}")]
    ConfigNotFound(PathBuf),

    #[error("configuration file already exists at {0} (use --force to overwrite)")]
    ConfigAlreadyExists(PathBuf),

    #[error("failed to parse configuration file {path}: {source}")]
    ConfigParse {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },

    #[error("invalid configuration: {0}")]
    ConfigValidation(String),

    #[error("invalid project path {0}: path does not exist or is not accessible")]
    InvalidProjectPath(PathBuf),

    #[error("invalid exclude pattern '{pattern}': {message}")]
    InvalidExcludePattern { pattern: String, message: String },

    #[error("unsupported language: {0}")]
    UnsupportedLanguage(String),

    #[error("invalid severity: {0}")]
    InvalidSeverity(String),

    #[error("invalid confidence: {0}")]
    InvalidConfidence(String),

    #[error("invalid rule category: {0}")]
    InvalidCategory(String),

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
