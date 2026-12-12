use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use chrono::Utc;
use serde::Deserialize;
use techsoe_sentinel_core::{
    Confidence, FileLocation, Finding, RuleCategory, ScannerExecutionStatus, SentinelConfig,
    Severity, StandardsReference,
};
use tempfile::NamedTempFile;

use crate::adapter::{ScannerAdapter, ScannerContext, ScannerOutput};
use crate::error::{Result, ScannerError};
use crate::normalize::{
    compute_fingerprint, normalize_relative_path, redact_line_with_secret, redact_secret,
};

const DEFAULT_SECRET_RULE_ID: &str = "TSS-SEC-001";

/// Scanner adapter integrating Gitleaks for Secret Detection.
#[derive(Debug, Default)]
pub struct GitleaksAdapter;

impl GitleaksAdapter {
    pub fn new() -> Self {
        Self
    }

    fn resolve_binary(config: &SentinelConfig) -> PathBuf {
        config
            .scanners
            .gitleaks
            .binary_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("gitleaks"))
    }

    fn probe_version(binary: &Path) -> Option<String> {
        let output = Command::new(binary).arg("version").output().ok()?;
        if !output.status.success() {
            return None;
        }
        let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if version.is_empty() {
            Some("unknown".to_string())
        } else {
            Some(version)
        }
    }
}

impl ScannerAdapter for GitleaksAdapter {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn is_enabled(&self, config: &SentinelConfig) -> bool {
        config.scanners.gitleaks.enabled
    }

    fn scan(&self, ctx: &ScannerContext<'_>) -> ScannerOutput {
        let started = Instant::now();
        let binary = Self::resolve_binary(ctx.config);

        let Some(version) = Self::probe_version(&binary) else {
            return ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: None,
                status: ScannerExecutionStatus::Unavailable,
                findings: Vec::new(),
                duration_ms: started.elapsed().as_millis() as u64,
                message: Some(format!(
                    "Gitleaks executable '{}' not found in PATH. Install Gitleaks (https://github.com/gitleaks/gitleaks) or configure scanners.gitleaks.binary_path.",
                    binary.display()
                )),
            };
        };

        let report_file = match NamedTempFile::new() {
            Ok(f) => f,
            Err(err) => {
                return ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Failed,
                    findings: Vec::new(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("failed to create temporary report file: {err}")),
                };
            }
        };

        let mut cmd = Command::new(&binary);
        cmd.arg("detect")
            .arg("--no-git")
            .arg("--source")
            .arg(ctx.target_path)
            .arg("--report-format")
            .arg("json")
            .arg("--report-path")
            .arg(report_file.path())
            .arg("--exit-code")
            .arg("0");

        let gitleaks_cfg = ctx.integrations_dir.join("gitleaks").join("gitleaks.toml");
        if gitleaks_cfg.exists() {
            cmd.arg("--config").arg(&gitleaks_cfg);
        }

        let output = match cmd.output() {
            Ok(out) => out,
            Err(err) => {
                return ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Failed,
                    findings: Vec::new(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("failed to invoke gitleaks: {err}")),
                };
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: Some(version),
                status: ScannerExecutionStatus::Failed,
                findings: Vec::new(),
                duration_ms: started.elapsed().as_millis() as u64,
                message: Some(format!("gitleaks failed: {}", stderr.trim())),
            };
        }

        let raw_json = match fs::read_to_string(report_file.path()) {
            Ok(content) => content,
            Err(err) => {
                return ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Failed,
                    findings: Vec::new(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("failed to read gitleaks JSON report: {err}")),
                };
            }
        };

        match parse_gitleaks_json(
            &raw_json,
            ctx.target_path,
            ctx.config.reporting.redact_secrets,
        ) {
            Ok(mut findings) => {
                if let Some(required_lang) = ctx.language_filter {
                    findings.retain(|f| {
                        techsoe_sentinel_core::Language::from_path(&f.location.path)
                            == Some(required_lang)
                    });
                }

                ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Success,
                    findings,
                    duration_ms: started.elapsed().as_millis() as u64,
                    message: None,
                }
            }
            Err(err) => ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: Some(version),
                status: ScannerExecutionStatus::Failed,
                findings: Vec::new(),
                duration_ms: started.elapsed().as_millis() as u64,
                message: Some(err.to_string()),
            },
        }
    }
}

/// Parses Gitleaks JSON findings into normalized TechSoe Sentinel `Finding` records,
/// redacting secret values when `redact_secrets` is enabled (PRD Section 14.4).
pub fn parse_gitleaks_json(
    raw_json: &str,
    target_root: &Path,
    redact_secrets: bool,
) -> Result<Vec<Finding>> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let raw_items: Vec<GitleaksItem> =
        serde_json::from_str(trimmed).map_err(|err| ScannerError::ParseOutput {
            scanner: "gitleaks".to_string(),
            message: err.to_string(),
        })?;

    let now = Utc::now();
    let mut findings = Vec::with_capacity(raw_items.len());

    for item in raw_items {
        let relative_path = normalize_relative_path(Path::new(&item.file), target_root);
        let rule_id = DEFAULT_SECRET_RULE_ID.to_string();
        let id = compute_fingerprint(&rule_id, &relative_path, item.start_line, "gitleaks");

        let evidence = if redact_secrets {
            let line_source = item
                .match_text
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&item.secret);
            if line_source == item.secret {
                Some(redact_secret(&item.secret))
            } else {
                Some(redact_line_with_secret(line_source, &item.secret))
            }
        } else {
            item.match_text
                .filter(|s| !s.trim().is_empty())
                .or(Some(item.secret.clone()))
        };

        let title = if item.description.trim().is_empty() {
            format!("Hardcoded Secret Detected ({})", item.rule_id)
        } else {
            format!("Hardcoded Secret: {}", item.description.trim())
        };

        findings.push(Finding {
            id,
            rule_id,
            title,
            description: format!(
                "Gitleaks rule '{}' detected a hardcoded credential or sensitive secret.",
                item.rule_id
            ),
            category: RuleCategory::SecretManagement,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "gitleaks".to_string(),
            location: FileLocation {
                path: relative_path,
                start_line: item.start_line,
                end_line: item.end_line.or(Some(item.start_line)),
                start_column: item.start_column,
                end_column: item.end_column,
            },
            evidence,
            standards: StandardsReference {
                owasp_asvs: Some("5.0.0".to_string()),
                owasp_top10: Some("2021-A07".to_string()),
                cwe: Some("CWE-798".to_string()),
                nist_ssdf: Some("PS.1".to_string()),
                ..Default::default()
            },
            remediation_guidance: Some(
                "Remove hardcoded secret from source code, move it to environment variables or a secret manager, and rotate the exposed credential.".to_string(),
            ),
            verification_status: None,
            detected_at: now,
        });
    }

    Ok(findings)
}

#[derive(Debug, Deserialize)]
struct GitleaksItem {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(rename = "Description", default)]
    description: String,
    #[serde(rename = "File")]
    file: String,
    #[serde(rename = "StartLine")]
    start_line: u32,
    #[serde(rename = "EndLine", default)]
    end_line: Option<u32>,
    #[serde(rename = "StartColumn", default)]
    start_column: Option<u32>,
    #[serde(rename = "EndColumn", default)]
    end_column: Option<u32>,
    #[serde(rename = "Match", default)]
    match_text: Option<String>,
    #[serde(rename = "Secret", default)]
    secret: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use techsoe_sentinel_core::{Language, ProjectDiscoveryReport};
    use techsoe_sentinel_rules::RuleEngine;

    const SAMPLE_GITLEAKS_JSON: &str = r#"[
      {
        "Description": "AWS Access Key ID",
        "StartLine": 3,
        "EndLine": 3,
        "StartColumn": 15,
        "EndColumn": 35,
        "Match": "AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"",
        "Secret": "AKIAIOSFODNN7EXAMPLE",
        "File": "config/settings.py",
        "RuleID": "aws-access-token"
      }
    ]"#;

    #[test]
    fn parses_gitleaks_json_and_redacts_secret_value() {
        let findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, Path::new("."), true).unwrap();
        assert_eq!(findings.len(), 1);

        let f = &findings[0];
        assert_eq!(f.rule_id, "TSS-SEC-001");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.category, RuleCategory::SecretManagement);
        assert_eq!(f.standards.cwe.as_deref(), Some("CWE-798"));
        assert_eq!(f.location.path, PathBuf::from("config/settings.py"));

        let evidence = f.evidence.as_deref().unwrap();
        assert!(!evidence.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(evidence.contains("AKIA****LE"));
    }

    #[test]
    fn handles_empty_or_null_gitleaks_output() {
        assert!(parse_gitleaks_json("", Path::new("."), true)
            .unwrap()
            .is_empty());
        assert!(parse_gitleaks_json("null", Path::new("."), true)
            .unwrap()
            .is_empty());
        assert!(parse_gitleaks_json("[]", Path::new("."), true)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn missing_gitleaks_binary_returns_unavailable_status() {
        let mut config = SentinelConfig::default();
        config.scanners.gitleaks.binary_path =
            Some(PathBuf::from("nonexistent-gitleaks-binary-xyz"));

        let discovery = ProjectDiscoveryReport {
            root: PathBuf::from("."),
            total_files_discovered: 1,
            skipped_files: 0,
            language_counts: BTreeMap::new(),
            detected_languages: vec![Language::Python],
            files: Vec::new(),
        };
        let rules = RuleEngine::default();
        let ctx = ScannerContext {
            target_path: Path::new("."),
            config: &config,
            discovery: &discovery,
            rule_engine: &rules,
            integrations_dir: Path::new("integrations"),
            language_filter: None,
        };

        let adapter = GitleaksAdapter::new();
        let output = adapter.scan(&ctx);
        assert_eq!(output.status, ScannerExecutionStatus::Unavailable);
        assert!(output.findings.is_empty());
    }
}
