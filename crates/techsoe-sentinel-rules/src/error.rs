use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RuleError>;

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("rules path not found: {0}")]
    PathNotFound(PathBuf),

    #[error("failed to read rule file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse YAML rule {path}: {source}")]
    YamlParse {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },

    #[error("rule validation failed for '{rule_id}' ({path}): {reason}")]
    Validation {
        rule_id: String,
        path: PathBuf,
        reason: String,
    },

    #[error("duplicate security rule ID '{rule_id}' found in {first} and {second}")]
    DuplicateRuleId {
        rule_id: String,
        first: PathBuf,
        second: PathBuf,
    },
}
