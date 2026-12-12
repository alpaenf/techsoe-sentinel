use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, SentinelError};
use crate::model::{Language, RemediationMode, Severity};

pub const DEFAULT_CONFIG_FILENAME: &str = "techsoe-sentinel.yaml";
pub const CONFIG_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentinelConfig {
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub scanners: ScannersConfig,
    #[serde(default)]
    pub remediation: RemediationConfig,
    #[serde(default)]
    pub reporting: ReportingConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub name: String,
    #[serde(default)]
    pub languages: Vec<Language>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default = "default_excludes")]
    pub exclude: Vec<String>,
    #[serde(default = "default_max_file_size_kb")]
    pub max_file_size_kb: u64,
    #[serde(default = "default_true")]
    pub respect_gitignore: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on_severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_rules_paths")]
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub disabled: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannersConfig {
    #[serde(default = "ScannerToggle::enabled")]
    pub semgrep: ScannerToggle,
    #[serde(default = "ScannerToggle::enabled")]
    pub gitleaks: ScannerToggle,
    #[serde(default = "ScannerToggle::disabled")]
    pub trivy: ScannerToggle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerToggle {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationConfig {
    #[serde(default)]
    pub mode: RemediationMode,
    #[serde(default = "default_agent")]
    pub default_agent: String,
    /// Explicitly disabled by default to preserve privacy (PRD Section 14.4).
    #[serde(default)]
    pub allow_external_ai: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingConfig {
    #[serde(default = "default_report_format")]
    pub default_format: String,
    #[serde(default = "default_output_dir")]
    pub output_dir: PathBuf,
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            version: default_version(),
            project: ProjectConfig::default(),
            scan: ScanConfig::default(),
            rules: RulesConfig::default(),
            scanners: ScannersConfig::default(),
            remediation: RemediationConfig::default(),
            reporting: ReportingConfig::default(),
        }
    }
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            name: "unnamed-project".to_string(),
            languages: Vec::new(),
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            exclude: default_excludes(),
            max_file_size_kb: default_max_file_size_kb(),
            respect_gitignore: true,
            fail_on_severity: Some(Severity::High),
        }
    }
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            paths: default_rules_paths(),
            disabled: Vec::new(),
        }
    }
}

impl Default for ScannersConfig {
    fn default() -> Self {
        Self {
            semgrep: ScannerToggle::enabled(),
            gitleaks: ScannerToggle::enabled(),
            trivy: ScannerToggle::disabled(),
        }
    }
}

impl ScannerToggle {
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            binary_path: None,
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            binary_path: None,
        }
    }
}

impl Default for RemediationConfig {
    fn default() -> Self {
        Self {
            mode: RemediationMode::Suggest,
            default_agent: default_agent(),
            allow_external_ai: false,
        }
    }
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            default_format: default_report_format(),
            output_dir: default_output_dir(),
            redact_secrets: true,
        }
    }
}

impl SentinelConfig {
    /// Creates a default configuration tailored to a discovered project.
    pub fn for_project(name: impl Into<String>, languages: Vec<Language>) -> Self {
        let mut cfg = Self::default();
        let name = name.into();
        if !name.trim().is_empty() {
            cfg.project.name = name;
        }
        cfg.project.languages = languages;
        cfg
    }

    /// Loads and validates a YAML configuration file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(SentinelError::ConfigNotFound(path.to_path_buf()));
        }

        let content = fs::read_to_string(path).map_err(|source| SentinelError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        let config: SentinelConfig =
            serde_yaml_ng::from_str(&content).map_err(|source| SentinelError::ConfigParse {
                path: path.to_path_buf(),
                source,
            })?;

        config.validate()?;
        Ok(config)
    }

    /// Loads `techsoe-sentinel.yaml` from `project_root` if present, otherwise returns defaults.
    pub fn load_or_default(project_root: &Path) -> Result<(Self, Option<PathBuf>)> {
        let candidate = project_root.join(DEFAULT_CONFIG_FILENAME);
        if candidate.exists() {
            let cfg = Self::load(&candidate)?;
            Ok((cfg, Some(candidate)))
        } else {
            let project_name = project_root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unnamed-project");
            Ok((Self::for_project(project_name, Vec::new()), None))
        }
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.version.trim().is_empty() {
            return Err(SentinelError::ConfigValidation(
                "version cannot be empty".to_string(),
            ));
        }
        if self.project.name.trim().is_empty() {
            return Err(SentinelError::ConfigValidation(
                "project.name cannot be empty".to_string(),
            ));
        }
        if self.scan.max_file_size_kb == 0 {
            return Err(SentinelError::ConfigValidation(
                "scan.max_file_size_kb must be greater than 0".to_string(),
            ));
        }
        match self.reporting.default_format.as_str() {
            "terminal" | "json" | "sarif" => {}
            other => {
                return Err(SentinelError::ConfigValidation(format!(
                    "unsupported reporting.default_format '{other}' (expected terminal, json, or sarif)"
                )));
            }
        }
        Ok(())
    }

    /// Serializes and writes the configuration to disk.
    pub fn save(&self, path: &Path, overwrite: bool) -> Result<()> {
        self.validate()?;

        if path.exists() && !overwrite {
            return Err(SentinelError::ConfigAlreadyExists(path.to_path_buf()));
        }

        let yaml = serde_yaml_ng::to_string(self).map_err(|source| SentinelError::ConfigParse {
            path: path.to_path_buf(),
            source,
        })?;

        let header = "# TechSoe Sentinel Configuration\n# https://techsoe.com\n\n";
        fs::write(path, format!("{header}{yaml}")).map_err(|source| SentinelError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        Ok(())
    }
}

fn default_version() -> String {
    CONFIG_SCHEMA_VERSION.to_string()
}

fn default_max_file_size_kb() -> u64 {
    2048
}

fn default_true() -> bool {
    true
}

fn default_agent() -> String {
    "universal".to_string()
}

fn default_report_format() -> String {
    "terminal".to_string()
}

fn default_output_dir() -> PathBuf {
    PathBuf::from(".techsoe-sentinel/reports")
}

fn default_rules_paths() -> Vec<PathBuf> {
    vec![PathBuf::from("rules")]
}

pub fn default_excludes() -> Vec<String> {
    vec![
        ".git/**".to_string(),
        "node_modules/**".to_string(),
        "vendor/**".to_string(),
        "target/**".to_string(),
        "dist/**".to_string(),
        "build/**".to_string(),
        "__pycache__/**".to_string(),
        ".venv/**".to_string(),
        "venv/**".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_config_is_private_and_valid() {
        let cfg = SentinelConfig::default();
        assert!(!cfg.remediation.allow_external_ai);
        assert!(cfg.reporting.redact_secrets);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join(DEFAULT_CONFIG_FILENAME);

        let original = SentinelConfig::for_project(
            "demo-app",
            vec![Language::Php, Language::TypeScript],
        );
        original.save(&config_path, false).unwrap();

        // Refuses overwrite without --force
        assert!(matches!(
            original.save(&config_path, false),
            Err(SentinelError::ConfigAlreadyExists(_))
        ));

        // Allows overwrite with --force
        original.save(&config_path, true).unwrap();

        let loaded = SentinelConfig::load(&config_path).unwrap();
        assert_eq!(loaded, original);
    }

    #[test]
    fn validation_rejects_invalid_format_and_zero_size() {
        let mut cfg = SentinelConfig::default();
        cfg.scan.max_file_size_kb = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = SentinelConfig::default();
        cfg.reporting.default_format = "xml".to_string();
        assert!(cfg.validate().is_err());
    }
}
