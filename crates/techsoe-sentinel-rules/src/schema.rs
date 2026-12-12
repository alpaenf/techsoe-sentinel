use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use techsoe_sentinel_core::{Confidence, Language, RuleCategory, Severity, StandardsReference};

/// Prefix required for all TechSoe Sentinel security rule IDs (PRD Section 10).
pub const RULE_ID_PREFIX: &str = "TSS-";

/// Supported detection engines referenced by YAML security rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionEngine {
    Semgrep,
    Gitleaks,
    Trivy,
    Zap,
    Builtin,
    Manual,
}

impl DetectionEngine {
    pub fn as_str(&self) -> &'static str {
        match self {
            DetectionEngine::Semgrep => "semgrep",
            DetectionEngine::Gitleaks => "gitleaks",
            DetectionEngine::Trivy => "trivy",
            DetectionEngine::Zap => "zap",
            DetectionEngine::Builtin => "builtin",
            DetectionEngine::Manual => "manual",
        }
    }
}

impl fmt::Display for DetectionEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detection logic definition for a security rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionSpec {
    pub engine: DetectionEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default = "default_true")]
    pub automated: bool,
}

impl DetectionSpec {
    /// Returns true if concrete detection logic is configured.
    pub fn has_detection_logic(&self) -> bool {
        self.rule_file
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
            || self
                .pattern
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
    }
}

/// Remediation guidance attached to a security rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationSpec {
    pub strategy: String,
    pub instruction: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

/// Verification requirements for fixes addressing a security rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSpec {
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default = "default_true")]
    pub regression_test: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checklist: Vec<String>,
}

/// Standardized TechSoe Sentinel YAML Security Rule (PRD Section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityRule {
    pub id: String,
    pub title: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub languages: Vec<Language>,
    pub standards: StandardsReference,
    pub description: String,
    pub detection: DetectionSpec,
    pub remediation: RemediationSpec,
    pub verification: VerificationSpec,
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}
