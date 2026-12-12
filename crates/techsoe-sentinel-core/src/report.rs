use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::branding;
use crate::model::{Finding, Language, ScannerExecutionStatus, Severity};

/// Default filename for the latest saved scan report inside `reporting.output_dir`.
pub const LATEST_REPORT_FILENAME: &str = "latest-scan.json";

/// Overall scan execution outcome (PRD Section 14.3: scanner failure never yields PASS/Clean).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanOutcome {
    /// All enabled scanners succeeded and zero vulnerabilities were detected.
    Clean,
    /// One or more vulnerabilities were detected (check `scanners` for any partial failures).
    FindingsDetected,
    /// At least one enabled scanner failed or was unavailable; cannot claim a clean scan.
    Incomplete,
}

impl ScanOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanOutcome::Clean => "CLEAN",
            ScanOutcome::FindingsDetected => "FINDINGS_DETECTED",
            ScanOutcome::Incomplete => "INCOMPLETE",
        }
    }
}

/// Execution telemetry and status for a single scanner adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerRunSummary {
    pub scanner: String,
    pub status: ScannerExecutionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub findings_count: usize,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Counts of findings broken down by TechSoe Sentinel's five severity levels.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityDistribution {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
}

impl SeverityDistribution {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut dist = Self::default();
        for finding in findings {
            match finding.severity {
                Severity::Critical => dist.critical += 1,
                Severity::High => dist.high += 1,
                Severity::Medium => dist.medium += 1,
                Severity::Low => dist.low += 1,
                Severity::Informational => dist.informational += 1,
            }
        }
        dist
    }

    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.informational
    }
}

/// Product & scan metadata embedded in every TechSoe Sentinel report (PRD Section 6.6 & 18.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportMetadata {
    pub product: String,
    pub brand: String,
    pub website: String,
    pub sentinel_version: String,
    pub ruleset_version: String,
    pub project_name: String,
    pub target_path: PathBuf,
    pub scan_timestamp: DateTime<Utc>,
    pub files_discovered: usize,
    pub detected_languages: Vec<Language>,
}

impl ReportMetadata {
    pub fn new(
        project_name: impl Into<String>,
        target_path: PathBuf,
        sentinel_version: impl Into<String>,
        ruleset_version: impl Into<String>,
        files_discovered: usize,
        detected_languages: Vec<Language>,
    ) -> Self {
        Self {
            product: branding::PRODUCT_NAME.to_string(),
            brand: branding::BRAND.to_string(),
            website: branding::OFFICIAL_WEBSITE.to_string(),
            sentinel_version: sentinel_version.into(),
            ruleset_version: ruleset_version.into(),
            project_name: project_name.into(),
            target_path,
            scan_timestamp: Utc::now(),
            files_discovered,
            detected_languages,
        }
    }
}

/// Canonical structured TechSoe Sentinel security report (PRD Section 6.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub metadata: ReportMetadata,
    pub outcome: ScanOutcome,
    pub scanners: Vec<ScannerRunSummary>,
    pub total_findings: usize,
    pub severity_distribution: SeverityDistribution,
    pub findings: Vec<Finding>,
}

impl SecurityReport {
    /// Builds a `SecurityReport` from scanner summaries and normalized findings,
    /// computing severity distribution and enforcing that scanner failures or
    /// missing dependencies never produce a `Clean` (false PASS) outcome.
    pub fn build(
        metadata: ReportMetadata,
        scanners: Vec<ScannerRunSummary>,
        findings: Vec<Finding>,
    ) -> Self {
        let severity_distribution = SeverityDistribution::from_findings(&findings);
        let total_findings = findings.len();

        let has_scanner_issue = scanners.iter().any(|s| {
            matches!(
                s.status,
                ScannerExecutionStatus::Failed | ScannerExecutionStatus::Unavailable
            )
        });
        let has_any_successful_scanner = scanners
            .iter()
            .any(|s| s.status == ScannerExecutionStatus::Success);

        let outcome = if total_findings > 0 {
            ScanOutcome::FindingsDetected
        } else if has_scanner_issue || !has_any_successful_scanner {
            ScanOutcome::Incomplete
        } else {
            ScanOutcome::Clean
        };

        Self {
            metadata,
            outcome,
            scanners,
            total_findings,
            severity_distribution,
            findings,
        }
    }

    /// Returns true if any finding meets or exceeds `threshold`.
    pub fn exceeds_severity_threshold(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }

    /// Returns true if any enabled scanner failed or was unavailable.
    pub fn has_scanner_failures(&self) -> bool {
        self.scanners.iter().any(|s| {
            matches!(
                s.status,
                ScannerExecutionStatus::Failed | ScannerExecutionStatus::Unavailable
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, FileLocation, RuleCategory, StandardsReference};

    fn sample_meta() -> ReportMetadata {
        ReportMetadata::new(
            "demo",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            5,
            vec![Language::Php],
        )
    }

    fn sample_finding(severity: Severity) -> Finding {
        Finding {
            id: "tss-f-001".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection".to_string(),
            description: "Unsafe SQL".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("index.php"),
                start_line: 10,
                end_line: Some(10),
                start_column: None,
                end_column: None,
            },
            evidence: Some("$pdo->query($sql)".to_string()),
            standards: StandardsReference {
                cwe: Some("CWE-89".to_string()),
                ..Default::default()
            },
            remediation_guidance: Some("Use prepared statements".to_string()),
            verification_status: None,
            detected_at: Utc::now(),
        }
    }

    #[test]
    fn unavailable_scanner_with_zero_findings_never_produces_clean_pass() {
        let scanners = vec![
            ScannerRunSummary {
                scanner: "semgrep".to_string(),
                status: ScannerExecutionStatus::Unavailable,
                version: None,
                findings_count: 0,
                duration_ms: 2,
                message: Some("semgrep binary not found".to_string()),
            },
            ScannerRunSummary {
                scanner: "gitleaks".to_string(),
                status: ScannerExecutionStatus::Success,
                version: Some("8.18.0".to_string()),
                findings_count: 0,
                duration_ms: 15,
                message: None,
            },
        ];

        let report = SecurityReport::build(sample_meta(), scanners, Vec::new());
        assert_eq!(report.outcome, ScanOutcome::Incomplete);
        assert!(report.has_scanner_failures());
    }

    #[test]
    fn all_scanners_success_and_zero_findings_produces_clean() {
        let scanners = vec![ScannerRunSummary {
            scanner: "gitleaks".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("8.18.0".to_string()),
            findings_count: 0,
            duration_ms: 10,
            message: None,
        }];

        let report = SecurityReport::build(sample_meta(), scanners, Vec::new());
        assert_eq!(report.outcome, ScanOutcome::Clean);
        assert!(!report.has_scanner_failures());
    }

    #[test]
    fn severity_distribution_and_threshold_work() {
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 2,
            duration_ms: 50,
            message: None,
        }];
        let findings = vec![
            sample_finding(Severity::Critical),
            sample_finding(Severity::Medium),
        ];

        let report = SecurityReport::build(sample_meta(), scanners, findings);
        assert_eq!(report.outcome, ScanOutcome::FindingsDetected);
        assert_eq!(report.total_findings, 2);
        assert_eq!(report.severity_distribution.critical, 1);
        assert_eq!(report.severity_distribution.medium, 1);
        assert!(report.exceeds_severity_threshold(Severity::High));
        assert!(report.exceeds_severity_threshold(Severity::Critical));
    }
}
