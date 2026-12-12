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
use crate::normalize::{compute_fingerprint, normalize_relative_path};

const DEFAULT_DEPENDENCY_RULE_ID: &str = "TSS-DEP-001";

/// Scanner adapter integrating Trivy for Software Composition Analysis (SCA / Dependency Scanning).
#[derive(Debug, Default)]
pub struct TrivyAdapter;

impl TrivyAdapter {
    pub fn new() -> Self {
        Self
    }

    fn resolve_binary(config: &SentinelConfig) -> PathBuf {
        config
            .scanners
            .trivy
            .binary_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("trivy"))
    }

    fn probe_version(binary: &Path) -> Option<String> {
        let output = Command::new(binary).arg("--version").output().ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let first_line = stdout.lines().next().unwrap_or("unknown").trim();
        Some(first_line.to_string())
    }
}

impl ScannerAdapter for TrivyAdapter {
    fn name(&self) -> &'static str {
        "trivy"
    }

    fn is_enabled(&self, config: &SentinelConfig) -> bool {
        config.scanners.trivy.enabled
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
                    "Trivy executable '{}' not found in PATH. Install Trivy (https://trivy.dev/) or configure scanners.trivy.binary_path.",
                    binary.display()
                )),
            };
        };

        let mut cmd = Command::new(&binary);
        cmd.arg("fs")
            .arg("--scanners")
            .arg("vuln")
            .arg("--format")
            .arg("json")
            .arg("--quiet");

        let trivy_cfg = ctx.integrations_dir.join("trivy").join("trivy.yaml");
        if trivy_cfg.exists() {
            cmd.arg("--config").arg(&trivy_cfg);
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
                    message: Some(format!("failed to invoke trivy: {err}")),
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
                message: Some(format!("trivy failed: {}", stderr.trim())),
            };
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        match parse_trivy_json(&stdout, ctx.target_path) {
            Ok(findings) => ScannerOutput {
                scanner_name: self.name().to_string(),
                scanner_version: Some(version),
                status: ScannerExecutionStatus::Success,
                findings,
                duration_ms: started.elapsed().as_millis() as u64,
                message: None,
            },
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

/// Parses Trivy `fs --format json` output into normalized TechSoe Sentinel `Finding` records.
pub fn parse_trivy_json(raw_json: &str, target_root: &Path) -> Result<Vec<Finding>> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let report: TrivyRawReport =
        serde_json::from_str(trimmed).map_err(|err| ScannerError::ParseOutput {
            scanner: "trivy".to_string(),
            message: err.to_string(),
        })?;

    let now = Utc::now();
    let mut findings = Vec::new();

    for result in report.results {
        let rel_path = normalize_relative_path(Path::new(&result.target), target_root);
        let Some(vulns) = result.vulnerabilities else {
            continue;
        };

        for (idx, vuln) in vulns.into_iter().enumerate() {
            let severity = map_trivy_severity(&vuln.severity);
            let rule_id = DEFAULT_DEPENDENCY_RULE_ID.to_string();
            let line_hint = (idx as u32) + 1;

            let fingerprint_key = format!(
                "{}:{}@{}",
                vuln.vulnerability_id, vuln.pkg_name, vuln.installed_version
            );
            let id = compute_fingerprint(&fingerprint_key, &rel_path, line_hint, "trivy");

            let fix_hint = match vuln.fixed_version.as_deref() {
                Some(fixed) if !fixed.trim().is_empty() => format!(
                    "Upgrade dependency '{}' from {} to {} (or later) to resolve {}.",
                    vuln.pkg_name, vuln.installed_version, fixed, vuln.vulnerability_id
                ),
                _ => format!(
                    "Review '{}' ({}) for {} — no fixed version reported yet; consider mitigations or an alternative maintained package.",
                    vuln.pkg_name, vuln.installed_version, vuln.vulnerability_id
                ),
            };

            let title = match vuln.title.as_deref() {
                Some(t) if !t.trim().is_empty() => {
                    format!(
                        "{} in {} ({})",
                        vuln.vulnerability_id,
                        vuln.pkg_name,
                        t.trim()
                    )
                }
                _ => format!(
                    "Vulnerable Dependency: {}@{} ({})",
                    vuln.pkg_name, vuln.installed_version, vuln.vulnerability_id
                ),
            };

            let description = vuln
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Known vulnerability reported in third-party dependency.")
                .to_string();

            let mut additional = BTreeMap::new();
            additional.insert("cve".to_string(), vuln.vulnerability_id.clone());

            findings.push(Finding {
                id,
                rule_id,
                title,
                description,
                category: RuleCategory::DependencySecurity,
                severity,
                confidence: Confidence::High,
                scanner: "trivy".to_string(),
                location: FileLocation {
                    path: rel_path.clone(),
                    start_line: 1,
                    end_line: Some(1),
                    start_column: None,
                    end_column: None,
                },
                evidence: Some(format!(
                    "{}@{} ({})",
                    vuln.pkg_name, vuln.installed_version, vuln.vulnerability_id
                )),
                standards: StandardsReference {
                    owasp_asvs: Some("5.0.0".to_string()),
                    owasp_top10: Some("2021-A06".to_string()),
                    cwe: vuln
                        .cwe_ids
                        .as_ref()
                        .and_then(|ids| ids.first().cloned())
                        .or_else(|| Some("CWE-1395".to_string())),
                    nist_ssdf: Some("PW.4".to_string()),
                    additional,
                },
                remediation_guidance: Some(fix_hint),
                verification_status: None,
                detected_at: now,
            });
        }
    }

    Ok(findings)
}

fn map_trivy_severity(raw: &str) -> Severity {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Informational,
    }
}

#[derive(Debug, Deserialize)]
struct TrivyRawReport {
    #[serde(rename = "Results", default)]
    results: Vec<TrivyTargetResult>,
}

#[derive(Debug, Deserialize)]
struct TrivyTargetResult {
    #[serde(rename = "Target")]
    target: String,
    #[serde(rename = "Vulnerabilities", default)]
    vulnerabilities: Option<Vec<TrivyVulnerability>>,
}

#[derive(Debug, Deserialize)]
struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    #[serde(rename = "PkgName")]
    pkg_name: String,
    #[serde(rename = "InstalledVersion")]
    installed_version: String,
    #[serde(rename = "FixedVersion", default)]
    fixed_version: Option<String>,
    #[serde(rename = "Title", default)]
    title: Option<String>,
    #[serde(rename = "Description", default)]
    description: Option<String>,
    #[serde(rename = "Severity", default)]
    severity: String,
    #[serde(rename = "CweIDs", default)]
    cwe_ids: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use techsoe_sentinel_core::{Language, ProjectDiscoveryReport};
    use techsoe_sentinel_rules::RuleEngine;

    const SAMPLE_TRIVY_JSON: &str = r#"{
      "SchemaVersion": 2,
      "Results": [
        {
          "Target": "package-lock.json",
          "Type": "npm",
          "Vulnerabilities": [
            {
              "VulnerabilityID": "CVE-2024-00001",
              "PkgName": "lodash",
              "InstalledVersion": "4.17.20",
              "FixedVersion": "4.17.21",
              "Title": "Prototype Pollution in lodash",
              "Description": "Command injection / prototype pollution vulnerability.",
              "Severity": "HIGH",
              "CweIDs": ["CWE-1321"]
            }
          ]
        }
      ]
    }"#;

    #[test]
    fn parses_trivy_json_into_normalized_dependency_findings() {
        let findings = parse_trivy_json(SAMPLE_TRIVY_JSON, Path::new(".")).unwrap();
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.rule_id, "TSS-DEP-001");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.category, RuleCategory::DependencySecurity);
        assert_eq!(f.standards.cwe.as_deref(), Some("CWE-1321"));
        assert_eq!(f.location.path, PathBuf::from("package-lock.json"));
        assert!(f
            .remediation_guidance
            .as_deref()
            .unwrap()
            .contains("4.17.21"));
    }

    #[test]
    fn missing_trivy_binary_returns_unavailable_status() {
        let mut config = SentinelConfig::default();
        config.scanners.trivy.enabled = true;
        config.scanners.trivy.binary_path = Some(PathBuf::from("missing-trivy-bin-xyz"));

        let discovery = ProjectDiscoveryReport {
            root: PathBuf::from("."),
            total_files_discovered: 1,
            skipped_files: 0,
            language_counts: BTreeMap::new(),
            detected_languages: vec![Language::JavaScript],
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

        let output = TrivyAdapter::new().scan(&ctx);
        assert_eq!(output.status, ScannerExecutionStatus::Unavailable);
        assert!(output.findings.is_empty());
    }
}
