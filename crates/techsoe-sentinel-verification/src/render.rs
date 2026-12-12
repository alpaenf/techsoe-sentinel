use std::fmt::Write as _;

use techsoe_sentinel_core::{ScannerExecutionStatus, VerificationStatus};

use crate::error::Result;
use crate::model::{RegressionTestStatus, VerificationReport};

/// Renders a `VerificationReport` as pretty-printed JSON.
pub fn render_verification_json(report: &VerificationReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Renders a human-readable terminal verification summary (PRD Section 6.5).
pub fn render_verification_terminal(report: &VerificationReport) -> String {
    let mut out = String::new();

    let status_label = match report.status {
        VerificationStatus::Verified => "VERIFIED",
        VerificationStatus::PartiallyVerified => "PARTIALLY_VERIFIED",
        VerificationStatus::NotResolved => "NOT_RESOLVED",
        VerificationStatus::VerificationFailed => "VERIFICATION_FAILED",
    };

    let _ = writeln!(out, "Verification Run : {}", report.run_id);
    let _ = writeln!(out, "Project          : {}", report.project_name);
    let _ = writeln!(out, "Target           : {}", report.target_path.display());
    let _ = writeln!(
        out,
        "Baseline Scan    : {}",
        report.baseline_timestamp.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "Verified At      : {}",
        report.verified_at.to_rfc3339()
    );

    let _ = writeln!(out, "\nFinding Comparison:");
    let _ = writeln!(
        out,
        "  Baseline: {} | Re-scan: {} | Resolved: {} | Remaining: {} | Newly Introduced: {}",
        report.diff.baseline_total,
        report.diff.rescan_total,
        report.diff.resolved.len(),
        report.diff.remaining.len(),
        report.diff.newly_introduced.len()
    );

    if !report.diff.resolved.is_empty() {
        let _ = writeln!(out, "\nResolved Findings:");
        for f in &report.diff.resolved {
            let _ = writeln!(
                out,
                "  [RESOLVED] {} — {} ({}:{})",
                f.rule_id,
                f.title,
                f.location.path.display(),
                f.location.start_line
            );
        }
    }

    if !report.diff.remaining.is_empty() {
        let _ = writeln!(out, "\nRemaining Findings:");
        for f in &report.diff.remaining {
            let _ = writeln!(
                out,
                "  [REMAINING] [{}] {} — {} ({}:{})",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.title,
                f.location.path.display(),
                f.location.start_line
            );
        }
    }

    if !report.diff.newly_introduced.is_empty() {
        let _ = writeln!(out, "\nNewly Introduced Findings:");
        for f in &report.diff.newly_introduced {
            let _ = writeln!(
                out,
                "  [NEW] [{}] {} — {} ({}:{})",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.title,
                f.location.path.display(),
                f.location.start_line
            );
        }
    }

    let _ = writeln!(out, "\nScanners Executed:");
    for s in &report.scanners {
        let s_status = match s.status {
            ScannerExecutionStatus::Success => "SUCCESS",
            ScannerExecutionStatus::Failed => "FAILED",
            ScannerExecutionStatus::Unavailable => "UNAVAILABLE",
            ScannerExecutionStatus::Skipped => "SKIPPED",
        };
        let _ = writeln!(
            out,
            "  - {:<10} : {:<12} ({} finding(s), {}ms){}",
            s.scanner,
            s_status,
            s.findings_count,
            s.duration_ms,
            s.message
                .as_deref()
                .map(|m| format!(" — {m}"))
                .unwrap_or_default()
        );
    }

    let reg_label = match report.regression_tests.status {
        RegressionTestStatus::NotRun => "NOT_RUN",
        RegressionTestStatus::Passed => "PASSED",
        RegressionTestStatus::Failed => "FAILED",
    };
    let _ = writeln!(out, "\nRegression Tests : {reg_label}");
    if let Some(cmd) = &report.regression_tests.command {
        let _ = writeln!(
            out,
            "  Command        : {cmd} ({}ms)",
            report.regression_tests.duration_ms
        );
    }
    if let Some(excerpt) = &report.regression_tests.output_excerpt {
        let _ = writeln!(out, "  Output         : {excerpt}");
    }

    let _ = writeln!(out, "\nStatus           : {status_label}");
    let _ = writeln!(out, "Summary          : {}", report.summary);

    out
}
