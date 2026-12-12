use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::SentinelError;

/// Five-level severity classification (PRD Section 7).
/// Ordered from lowest (`Informational`) to highest (`Critical`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Severity::Critical),
            "high" => Ok(Severity::High),
            "medium" => Ok(Severity::Medium),
            "low" => Ok(Severity::Low),
            "informational" | "info" => Ok(Severity::Informational),
            other => Err(SentinelError::InvalidSeverity(other.to_string())),
        }
    }
}

/// Scanner detection confidence level, stored separately from `Severity` (PRD Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Confidence {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Confidence::High),
            "medium" => Ok(Confidence::Medium),
            "low" => Ok(Confidence::Low),
            other => Err(SentinelError::InvalidConfidence(other.to_string())),
        }
    }
}

/// Supported programming languages (MVP + planned expansion, PRD Section 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Php,
    JavaScript,
    TypeScript,
    Python,
    Java,
    Go,
    #[serde(rename = "csharp")]
    CSharp,
    Rust,
    Ruby,
    Kotlin,
    Swift,
}

impl Language {
    pub fn as_str(&self) -> &'static str {
        match self {
            Language::Php => "php",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Python => "python",
            Language::Java => "java",
            Language::Go => "go",
            Language::CSharp => "csharp",
            Language::Rust => "rust",
            Language::Ruby => "ruby",
            Language::Kotlin => "kotlin",
            Language::Swift => "swift",
        }
    }

    /// Returns `true` for the four initial MVP languages (PHP, JavaScript, TypeScript, Python).
    pub fn is_mvp_supported(&self) -> bool {
        matches!(
            self,
            Language::Php | Language::JavaScript | Language::TypeScript | Language::Python
        )
    }

    /// Infers a language from a file path's extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "php" | "phtml" | "php5" | "php8" => Some(Language::Php),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
            "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
            "py" | "pyw" => Some(Language::Python),
            "java" => Some(Language::Java),
            "go" => Some(Language::Go),
            "cs" => Some(Language::CSharp),
            "rs" => Some(Language::Rust),
            "rb" => Some(Language::Ruby),
            "kt" | "kts" => Some(Language::Kotlin),
            "swift" => Some(Language::Swift),
            _ => None,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Language {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "php" => Ok(Language::Php),
            "javascript" | "js" => Ok(Language::JavaScript),
            "typescript" | "ts" => Ok(Language::TypeScript),
            "python" | "py" => Ok(Language::Python),
            "java" => Ok(Language::Java),
            "go" | "golang" => Ok(Language::Go),
            "csharp" | "c#" | "cs" => Ok(Language::CSharp),
            "rust" | "rs" => Ok(Language::Rust),
            "ruby" | "rb" => Ok(Language::Ruby),
            "kotlin" | "kt" => Ok(Language::Kotlin),
            "swift" => Ok(Language::Swift),
            other => Err(SentinelError::UnsupportedLanguage(other.to_string())),
        }
    }
}

/// All 15 security rule categories defined in PRD Section 6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleCategory {
    AuthenticationSecurity,
    AuthorizationSecurity,
    DatabaseSecurity,
    ApiSecurity,
    InputValidation,
    OutputEncoding,
    Cryptography,
    SessionManagement,
    SecretManagement,
    DependencySecurity,
    FileUploadSecurity,
    InfrastructureSecurity,
    ErrorHandling,
    LoggingSecurity,
    ConfigurationSecurity,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleCategory::AuthenticationSecurity => "authentication-security",
            RuleCategory::AuthorizationSecurity => "authorization-security",
            RuleCategory::DatabaseSecurity => "database-security",
            RuleCategory::ApiSecurity => "api-security",
            RuleCategory::InputValidation => "input-validation",
            RuleCategory::OutputEncoding => "output-encoding",
            RuleCategory::Cryptography => "cryptography",
            RuleCategory::SessionManagement => "session-management",
            RuleCategory::SecretManagement => "secret-management",
            RuleCategory::DependencySecurity => "dependency-security",
            RuleCategory::FileUploadSecurity => "file-upload-security",
            RuleCategory::InfrastructureSecurity => "infrastructure-security",
            RuleCategory::ErrorHandling => "error-handling",
            RuleCategory::LoggingSecurity => "logging-security",
            RuleCategory::ConfigurationSecurity => "configuration-security",
        }
    }
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuleCategory {
    type Err = SentinelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "authentication-security" | "authentication" => {
                Ok(RuleCategory::AuthenticationSecurity)
            }
            "authorization-security" | "authorization" => Ok(RuleCategory::AuthorizationSecurity),
            "database-security" | "database" => Ok(RuleCategory::DatabaseSecurity),
            "api-security" | "api" => Ok(RuleCategory::ApiSecurity),
            "input-validation" => Ok(RuleCategory::InputValidation),
            "output-encoding" => Ok(RuleCategory::OutputEncoding),
            "cryptography" => Ok(RuleCategory::Cryptography),
            "session-management" => Ok(RuleCategory::SessionManagement),
            "secret-management" | "secrets" => Ok(RuleCategory::SecretManagement),
            "dependency-security" | "dependencies" => Ok(RuleCategory::DependencySecurity),
            "file-upload-security" | "file-upload" => Ok(RuleCategory::FileUploadSecurity),
            "infrastructure-security" | "infrastructure" => {
                Ok(RuleCategory::InfrastructureSecurity)
            }
            "error-handling" => Ok(RuleCategory::ErrorHandling),
            "logging-security" | "logging" => Ok(RuleCategory::LoggingSecurity),
            "configuration-security" | "configuration" => Ok(RuleCategory::ConfigurationSecurity),
            other => Err(SentinelError::InvalidCategory(other.to_string())),
        }
    }
}

/// Versioned international security standards references (PRD Section 5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardsReference {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_asvs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owasp_top10: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nist_ssdf: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub additional: BTreeMap<String, String>,
}

impl StandardsReference {
    pub fn has_any_reference(&self) -> bool {
        self.owasp_asvs
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
            || self
                .owasp_top10
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            || self.cwe.as_deref().is_some_and(|v| !v.trim().is_empty())
            || self
                .nist_ssdf
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            || !self.additional.is_empty()
    }
}

/// Explicit scanner execution outcome so scanner failure never yields a false PASS (PRD Section 14.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScannerExecutionStatus {
    Success,
    Failed,
    Unavailable,
    Skipped,
}

/// Verification outcome for remediated findings (PRD Section 6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    Verified,
    PartiallyVerified,
    NotResolved,
    VerificationFailed,
}

/// AI remediation operating modes (PRD Section 6.3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemediationMode {
    #[default]
    Suggest,
    Assisted,
    Autonomous,
}

/// Exact file and line location of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLocation {
    pub path: PathBuf,
    pub start_line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_column: Option<u32>,
}

/// Normalized internal vulnerability finding produced by any scanner adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub scanner: String,
    pub location: FileLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub standards: StandardsReference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_status: Option<VerificationStatus>,
    pub detected_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_is_ascending_risk() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Informational);
    }

    #[test]
    fn language_extension_detection_covers_mvp_languages() {
        assert_eq!(
            Language::from_path(Path::new("index.php")),
            Some(Language::Php)
        );
        assert_eq!(
            Language::from_path(Path::new("app.mjs")),
            Some(Language::JavaScript)
        );
        assert_eq!(
            Language::from_path(Path::new("server.tsx")),
            Some(Language::TypeScript)
        );
        assert_eq!(
            Language::from_path(Path::new("worker.py")),
            Some(Language::Python)
        );
        assert_eq!(Language::from_path(Path::new("README.md")), None);
        assert!(Language::Php.is_mvp_supported());
        assert!(!Language::Go.is_mvp_supported());
    }

    #[test]
    fn severity_and_confidence_parse_case_insensitively() {
        assert_eq!("CRITICAL".parse::<Severity>().unwrap(), Severity::Critical);
        assert_eq!("info".parse::<Severity>().unwrap(), Severity::Informational);
        assert_eq!("HIGH".parse::<Confidence>().unwrap(), Confidence::High);
        assert!("invalid".parse::<Severity>().is_err());
    }

    #[test]
    fn standards_reference_detects_presence() {
        let empty = StandardsReference::default();
        assert!(!empty.has_any_reference());

        let with_cwe = StandardsReference {
            cwe: Some("CWE-89".to_string()),
            ..Default::default()
        };
        assert!(with_cwe.has_any_reference());
    }
}
