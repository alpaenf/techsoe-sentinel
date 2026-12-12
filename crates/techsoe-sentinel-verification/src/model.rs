use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use techsoe_sentinel_core::{
    Finding, ScanOutcome, ScannerRunSummary, VerificationStatus,
};

/// Execution status of an optional user-specified regression test command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RegressionTestStatus {
    NotRun,
    Passed,
    Failed,
}

/// Telemetry from an optional regression test execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionTestResult {
    pub status: RegressionTestStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_excerpt: Option<String>,
}

impl RegressionTestResult {
    pub fn not_run() -> Self {
        Self {
            status: RegressionTestStatus::NotRun,
            command: None,
            exit_code: None,
            duration_ms: 0,
            output_excerpt: None,
        }
    }
}

/// Categorized difference between baseline findings and re-scan findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDiff {
    pub baseline_total: usize,
    pub rescan_total: usize,
    pub resolved: Vec<Finding>,
    pub remaining: Vec<Finding>,
    pub newly_introduced: Vec<Finding>,
}

/// Canonical TechSoe Sentinel verification report (PRD Section 6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub run_id: String,
    pub product: String,
    pub brand: String,
    pub website: String,
    pub sentinel_version: String,
    pub project_name: String,
    pub target_path: PathBuf,
    pub verified_at: DateTime<Utc>,
    pub baseline_timestamp: DateTime<Utc>,
    pub status: VerificationStatus,
    pub rescan_outcome: ScanOutcome,
    pub scanners: Vec<ScannerRunSummary>,
    pub diff: FindingDiff,
    pub regression_tests: RegressionTestResult,
    /// Explicit audit list of checks actually executed (PRD Section 6.5).
    pub checks_performed: Vec<String>,
    pub summary: String,
}
