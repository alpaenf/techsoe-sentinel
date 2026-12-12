use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use chrono::Utc;
use serde::Deserialize;
use techsoe_sentinel_core::{
    Confidence, FileLocation, Finding, RuleCategory, ScannerExecutionStatus, SentinelConfig,
    Severity, StandardsReference,
};

use crate::adapter::{ScannerAdapter, ScannerContext, ScannerOutput};
use crate::error::{Result, ScannerError};
use crate::normalize::{compute_fingerprint, extract_tss_rule_id, normalize_relative_path};

/// Scanner adapter integrating Semgrep for Static Application Security Testing (SAST).
#[derive(Debug, Default)]
pub struct SemgrepAdapter;

impl SemgrepAdapter {
    pub fn new() -> Self {
        Self
    }

    fn resolve_binary(config: &SentinelConfig) -> PathBuf {
        config
            .scanners
            .semgrep
            .binary_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("semgrep"))
    }

    fn probe_version(binary: &Path) -> Option<String> {
        let output = Command::new(binary).arg("--version").output().ok()?;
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

impl ScannerAdapter for SemgrepAdapter {
    fn name(&self) -> &'static str {
        "semgrep"
    }

    fn is_enabled(&self, config: &SentinelConfig) -> bool {
        config.scanners.semgrep.enabled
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
                    "Semgrep executable '{}' not found in PATH. Install Semgrep (https://semgrep.dev/docs/getting-started/) or configure scanners.semgrep.binary_path.",
                    binary.display()
                )),
            };
        };

        let semgrep_rules_dir = ctx.integrations_dir.join("semgrep");
        if !semgrep_rules_dir.exists() {
            return ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: Some(version),
                status: ScannerExecutionStatus::Failed,
                findings: Vec::new(),
                duration_ms: started.elapsed().as_millis() as u64,
                message: Some(format!(
                    "Semgrep rules directory not found at {}",
                    semgrep_rules_dir.display()
                )),
            };
        }

        let mut cmd = Command::new(&binary);
        cmd.arg("scan")
            .arg("--json")
            .arg("--metrics=off")
            .arg("--config")
            .arg(&semgrep_rules_dir);

        if !ctx.config.scan.respect_gitignore {
            cmd.arg("--no-git-ignore");
        }

        for pattern in &ctx.config.scan.exclude {
            cmd.arg("--exclude").arg(pattern);
        }

        cmd.arg(ctx.target_path);

        let output = match cmd.output() {
            Ok(out) => out,
            Err(err) => {
                return ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Failed,
                    findings: Vec::new(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    message: Some(format!("failed to invoke semgrep: {err}")),
                };
            }
        };

        let exit_code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);

        // Semgrep exit codes: 0 = ok, 1 = findings (with --error), >= 2 = fatal error
        if exit_code >= 2 || (stdout.trim().is_empty() && !output.status.success()) {
            return ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: Some(version),
                status: ScannerExecutionStatus::Failed,
                findings: Vec::new(),
                duration_ms: started.elapsed().as_millis() as u64,
                message: Some(format!(
                    "semgrep exited with code {exit_code}: {}",
                    stderr.trim()
                )),
            };
        }

        match parse_semgrep_json(&stdout, ctx.target_path) {
            Ok((mut findings, errors)) => {
                if let Some(required_lang) = ctx.language_filter {
                    findings.retain(|f| {
                        techsoe_sentinel_core::Language::from_path(&f.location.path)
                            == Some(required_lang)
                    });
                }

                let message = if errors.is_empty() {
                    None
                } else {
                    Some(format!(
                        "semgrep reported {} non-fatal warning(s): {}",
                        errors.len(),
                        errors.join("; ")
                    ))
                };

                ScannerOutput {
                    scanner_name: self.name().to_string(),
                    scanner_version: Some(version),
                    status: ScannerExecutionStatus::Success,
                    findings,
                    duration_ms: started.elapsed().as_millis() as u64,
                    message,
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

/// Parses raw Semgrep JSON output into normalized TechSoe Sentinel `Finding` records.
pub fn parse_semgrep_json(raw_json: &str, target_root: &Path) -> Result<(Vec<Finding>, Vec<String>)> {
    let report: SemgrepRawReport =
        serde_json::from_str(raw_json).map_err(|err| ScannerError::ParseOutput {
            scanner: "semgrep".to_string(),
            message: err.to_string(),
        })?;

    let now = Utc::now();
    let mut findings = Vec::with_capacity(report.results.len());

    for item in report.results {
        let meta = &item.extra.metadata;

        let rule_id = meta
            .tss_id
            .clone()
            .or_else(|| extract_tss_rule_id(&item.check_id))
            .unwrap_or_else(|| item.check_id.clone());

        let severity = map_semgrep_severity(
            meta.severity.as_deref().unwrap_or(&item.extra.severity),
        );
        let confidence = map_semgrep_confidence(meta.confidence.as_deref());
        let category = meta
            .category
            .as_deref()
            .and_then(|c| c.parse::<RuleCategory>().ok())
            .unwrap_or(RuleCategory::InputValidation);

        let relative_path = normalize_relative_path(Path::new(&item.path), target_root);
        let id = compute_fingerprint(&rule_id, &relative_path, item.start.line, "semgrep");

        let evidence = item
            .extra
            .lines
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "requires login")
            .map(ToString::to_string);

        let standards = StandardsReference {
            owasp_asvs: meta.owasp_asvs.clone(),
            owasp_top10: first_string_value(&meta.owasp),
            cwe: first_string_value(&meta.cwe),
            nist_ssdf: meta.nist_ssdf.clone(),
            additional: BTreeMap::new(),
        };

        findings.push(Finding {
            id,
            rule_id: rule_id.clone(),
            title: meta.title.clone().unwrap_or(rule_id),
            description: item.extra.message.trim().to_string(),
            category,
            severity,
            confidence,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: relative_path,
                start_line: item.start.line,
                end_line: Some(item.end.line),
                start_column: Some(item.start.col),
                end_column: Some(item.end.col),
            },
            evidence,
            standards,
            remediation_guidance: meta.remediation.clone(),
            verification_status: None,
            detected_at: now,
        });
    }

    let errors = report
        .errors
        .into_iter()
        .filter_map(|e| e.message)
        .collect();

    Ok((findings, errors))
}

fn map_semgrep_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "ERROR" | "HIGH" => Severity::High,
        "WARNING" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        "INFO" | "INFORMATIONAL" => Severity::Informational,
        _ => Severity::Medium,
    }
}

fn map_semgrep_confidence(raw: Option<&str>) -> Confidence {
    match raw.unwrap_or("MEDIUM").trim().to_ascii_uppercase().as_str() {
        "HIGH" => Confidence::High,
        "LOW" => Confidence::Low,
        _ => Confidence::Medium,
    }
}

fn first_string_value(val: &Option<serde_json::Value>) -> Option<String> {
    match val {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .find_map(|item| item.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(ToString::to_string),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
struct SemgrepRawReport {
    #[serde(default)]
    results: Vec<SemgrepResult>,
    #[serde(default)]
    errors: Vec<SemgrepErrorItem>,
}

#[derive(Debug, Deserialize)]
struct SemgrepResult {
    check_id: String,
    path: String,
    start: SemgrepPosition,
    end: SemgrepPosition,
    extra: SemgrepExtra,
}

#[derive(Debug, Deserialize)]
struct SemgrepPosition {
    line: u32,
    #[serde(default)]
    col: u32,
}

#[derive(Debug, Deserialize)]
struct SemgrepExtra {
    message: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    lines: Option<String>,
    #[serde(default)]
    metadata: SemgrepMetadata,
}

#[derive(Debug, Default, Deserialize)]
struct SemgrepMetadata {
    #[serde(default)]
    tss_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    confidence: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    cwe: Option<serde_json::Value>,
    #[serde(default)]
    owasp: Option<serde_json::Value>,
    #[serde(default)]
    owasp_asvs: Option<String>,
    #[serde(default)]
    nist_ssdf: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SemgrepErrorItem {
    #[serde(default)]
    message: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use techsoe_sentinel_core::{Language, ProjectDiscoveryReport};
    use techsoe_sentinel_rules::RuleEngine;

    const SAMPLE_SEMGREP_JSON: &str = r#"{
      "version": "1.90.0",
      "results": [
        {
          "check_id": "integrations.semgrep.tss-db-001-php-sql-injection",
          "path": "app/login.php",
          "start": { "line": 14, "col": 5 },
          "end": { "line": 14, "col": 60 },
          "extra": {
            "message": "Potential SQL injection via concatenated user input.",
            "severity": "ERROR",
            "lines": "$pdo->query(\"SELECT * FROM users WHERE name = '\" . $_GET['u'] . \"'\");",
            "metadata": {
              "tss_id": "TSS-DB-001",
              "severity": "critical",
              "confidence": "HIGH",
              "category": "database-security",
              "cwe": ["CWE-89"],
              "owasp": ["2021-A03"],
              "owasp_asvs": "5.0.0"
            }
          }
        }
      ],
      "errors": []
    }"#;

    #[test]
    fn parses_semgrep_json_into_normalized_findings() {
        let (findings, errors) =
            parse_semgrep_json(SAMPLE_SEMGREP_JSON, Path::new(".")).unwrap();
        assert!(errors.is_empty());
        assert_eq!(findings.len(), 1);

        let f = &findings[0];
        assert_eq!(f.rule_id, "TSS-DB-001");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.category, RuleCategory::DatabaseSecurity);
        assert_eq!(f.location.path, PathBuf::from("app/login.php"));
        assert_eq!(f.location.start_line, 14);
        assert_eq!(f.standards.cwe.as_deref(), Some("CWE-89"));
        assert!(f.evidence.as_deref().unwrap().contains("$pdo->query"));
    }

    #[test]
    fn missing_semgrep_binary_returns_unavailable_status() {
        let mut config = SentinelConfig::default();
        config.scanners.semgrep.binary_path =
            Some(PathBuf::from("nonexistent-semgrep-binary-xyz"));

        let discovery = ProjectDiscoveryReport {
            root: PathBuf::from("."),
            total_files_discovered: 1,
            skipped_files: 0,
            language_counts: BTreeMap::new(),
            detected_languages: vec![Language::Php],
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

        let adapter = SemgrepAdapter::new();
        let output = adapter.scan(&ctx);
        assert_eq!(output.status, ScannerExecutionStatus::Unavailable);
        assert!(output.findings.is_empty());
        assert!(output.message.is_some());
    }
}
