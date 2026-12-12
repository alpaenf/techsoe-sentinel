use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use techsoe_sentinel_core::VerificationStatus;

use crate::error::{Result, VerificationError};
use crate::model::{RegressionTestStatus, VerificationReport};

pub const LATEST_VERIFICATION_FILENAME: &str = "latest-verification.json";
pub const VERIFICATION_HISTORY_FILENAME: &str = "verification-history.json";

/// Compact audit entry stored in the remediation/verification history log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub run_id: String,
    pub verified_at: DateTime<Utc>,
    pub project_name: String,
    pub status: VerificationStatus,
    pub baseline_total: usize,
    pub resolved_count: usize,
    pub remaining_count: usize,
    pub newly_introduced_count: usize,
    pub regression_test_status: RegressionTestStatus,
    pub summary: String,
}

impl From<&VerificationReport> for HistoryEntry {
    fn from(report: &VerificationReport) -> Self {
        Self {
            run_id: report.run_id.clone(),
            verified_at: report.verified_at,
            project_name: report.project_name.clone(),
            status: report.status,
            baseline_total: report.diff.baseline_total,
            resolved_count: report.diff.resolved.len(),
            remaining_count: report.diff.remaining.len(),
            newly_introduced_count: report.diff.newly_introduced.len(),
            regression_test_status: report.regression_tests.status,
            summary: report.summary.clone(),
        }
    }
}

/// Persistent history of verification runs for tracking remediation progress.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationHistory {
    pub entries: Vec<HistoryEntry>,
}

/// Saves a `VerificationReport` to disk as pretty JSON.
pub fn save_verification_report(report: &VerificationReport, path: &Path) -> Result<()> {
    ensure_parent(path)?;
    let json = serde_json::to_string_pretty(report)?;
    fs::write(path, json).map_err(|source| VerificationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Loads remediation history from disk, returning an empty history if the file does not exist yet.
pub fn load_history(path: &Path) -> Result<RemediationHistory> {
    if !path.exists() {
        return Ok(RemediationHistory::default());
    }
    let raw = fs::read_to_string(path).map_err(|source| VerificationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// Appends a verification run to the remediation history file on disk.
pub fn append_history(report: &VerificationReport, path: &Path) -> Result<RemediationHistory> {
    let mut history = load_history(path)?;
    history.entries.push(HistoryEntry::from(report));

    ensure_parent(path)?;
    let json = serde_json::to_string_pretty(&history)?;
    fs::write(path, json).map_err(|source| VerificationError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(history)
}

fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| VerificationError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::compare_reports;
    use crate::model::RegressionTestResult;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Language, ReportMetadata, ScannerExecutionStatus, ScannerRunSummary, SecurityReport,
    };
    use tempfile::tempdir;

    #[test]
    fn appends_and_reloads_remediation_history() {
        let dir = tempdir().unwrap();
        let history_path = dir.path().join(VERIFICATION_HISTORY_FILENAME);

        let meta = ReportMetadata::new(
            "demo",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            1,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 0,
            duration_ms: 10,
            message: None,
        }];
        let report = SecurityReport::build(meta, scanners, Vec::new());
        let ver = compare_reports(&report, &report, RegressionTestResult::not_run());

        append_history(&ver, &history_path).unwrap();
        append_history(&ver, &history_path).unwrap();

        let loaded = load_history(&history_path).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].status, VerificationStatus::Verified);
    }
}
