use std::collections::HashMap;

use chrono::Utc;
use techsoe_sentinel_core::{branding, Finding, ScanOutcome, SecurityReport, VerificationStatus};
use techsoe_sentinel_scanners::{ScannerContext, ScannerOrchestrator};

use crate::model::{FindingDiff, RegressionTestResult, RegressionTestStatus, VerificationReport};

/// Re-scans the target using `orchestrator` and compares the fresh scan against `baseline`.
pub fn verify_with_orchestrator(
    baseline: &SecurityReport,
    orchestrator: &ScannerOrchestrator,
    ctx: &ScannerContext<'_>,
    sentinel_version: &str,
    regression_tests: RegressionTestResult,
) -> VerificationReport {
    let rescan = orchestrator.run(ctx, sentinel_version);
    compare_reports(baseline, &rescan, regression_tests)
}

/// Compares a `baseline` report against a `rescan` report and computes the strict
/// `VerificationStatus` per PRD Section 6.5 and 14.3.
pub fn compare_reports(
    baseline: &SecurityReport,
    rescan: &SecurityReport,
    regression_tests: RegressionTestResult,
) -> VerificationReport {
    let baseline_map: HashMap<String, &Finding> = baseline
        .findings
        .iter()
        .map(|f| (finding_match_key(f), f))
        .collect();

    let rescan_map: HashMap<String, &Finding> = rescan
        .findings
        .iter()
        .map(|f| (finding_match_key(f), f))
        .collect();

    let mut resolved = Vec::new();
    let mut remaining = Vec::new();
    let mut newly_introduced = Vec::new();

    for (key, base_finding) in &baseline_map {
        if let Some(current_finding) = rescan_map.get(key) {
            let mut f = (*current_finding).clone();
            f.verification_status = Some(VerificationStatus::NotResolved);
            remaining.push(f);
        } else {
            let mut f = (*base_finding).clone();
            f.verification_status = Some(VerificationStatus::Verified);
            resolved.push(f);
        }
    }

    for (key, current_finding) in &rescan_map {
        if !baseline_map.contains_key(key) {
            let mut f = (*current_finding).clone();
            f.verification_status = Some(VerificationStatus::NotResolved);
            newly_introduced.push(f);
        }
    }

    sort_findings(&mut resolved);
    sort_findings(&mut remaining);
    sort_findings(&mut newly_introduced);

    let diff = FindingDiff {
        baseline_total: baseline.findings.len(),
        rescan_total: rescan.findings.len(),
        resolved,
        remaining,
        newly_introduced,
    };

    let scanner_failed = rescan.has_scanner_failures() || rescan.outcome == ScanOutcome::Incomplete;
    let regression_failed = regression_tests.status == RegressionTestStatus::Failed;

    let (status, summary) = determine_status(&diff, scanner_failed, regression_failed);

    let mut checks_performed = Vec::new();
    for s in &rescan.scanners {
        checks_performed.push(format!(
            "scanner:{} ({:?}, {} finding(s))",
            s.scanner, s.status, s.findings_count
        ));
    }
    checks_performed.push(format!(
        "finding-diff (baseline: {}, rescan: {}, resolved: {}, remaining: {}, new: {})",
        diff.baseline_total,
        diff.rescan_total,
        diff.resolved.len(),
        diff.remaining.len(),
        diff.newly_introduced.len()
    ));
    match regression_tests.status {
        RegressionTestStatus::NotRun => {
            checks_performed.push("regression-tests: NOT_RUN (no --test-cmd provided)".to_string());
        }
        RegressionTestStatus::Passed => {
            checks_performed.push(format!(
                "regression-tests: PASSED ({})",
                regression_tests.command.as_deref().unwrap_or("custom")
            ));
        }
        RegressionTestStatus::Failed => {
            checks_performed.push(format!(
                "regression-tests: FAILED ({})",
                regression_tests.command.as_deref().unwrap_or("custom")
            ));
        }
    }

    let now = Utc::now();
    let run_id = format!("tss-verify-{}", now.format("%Y%m%d%H%M%S%3f"));

    VerificationReport {
        run_id,
        product: branding::PRODUCT_NAME.to_string(),
        brand: branding::BRAND.to_string(),
        website: branding::OFFICIAL_WEBSITE.to_string(),
        sentinel_version: rescan.metadata.sentinel_version.clone(),
        project_name: rescan.metadata.project_name.clone(),
        target_path: rescan.metadata.target_path.clone(),
        verified_at: now,
        baseline_timestamp: baseline.metadata.scan_timestamp,
        status,
        rescan_outcome: rescan.outcome,
        scanners: rescan.scanners.clone(),
        diff,
        regression_tests,
        checks_performed,
        summary,
    }
}

fn determine_status(
    diff: &FindingDiff,
    scanner_failed: bool,
    regression_failed: bool,
) -> (VerificationStatus, String) {
    // PRD Section 6.5 & 14.3: Never report VERIFIED if scanners failed/unavailable or tests failed.
    if scanner_failed {
        return (
            VerificationStatus::VerificationFailed,
            "Verification failed because one or more enabled scanners failed or were unavailable during re-scan.".to_string(),
        );
    }

    if regression_failed {
        return (
            VerificationStatus::VerificationFailed,
            "Verification failed because the regression test suite did not pass.".to_string(),
        );
    }

    if !diff.newly_introduced.is_empty() {
        return (
            VerificationStatus::VerificationFailed,
            format!(
                "Verification failed: {} newly introduced vulnerability finding(s) detected during re-scan.",
                diff.newly_introduced.len()
            ),
        );
    }

    if diff.remaining.is_empty() {
        return (
            VerificationStatus::Verified,
            if diff.baseline_total == 0 {
                "Verified clean: zero baseline findings and zero findings on re-scan.".to_string()
            } else {
                format!(
                    "Verified: all {} baseline finding(s) resolved with zero new vulnerabilities.",
                    diff.resolved.len()
                )
            },
        );
    }

    if !diff.resolved.is_empty() {
        return (
            VerificationStatus::PartiallyVerified,
            format!(
                "Partially verified: {} of {} baseline finding(s) resolved; {} remaining.",
                diff.resolved.len(),
                diff.baseline_total,
                diff.remaining.len()
            ),
        );
    }

    (
        VerificationStatus::NotResolved,
        format!(
            "Not resolved: all {} baseline finding(s) are still present on re-scan.",
            diff.remaining.len()
        ),
    )
}

fn finding_match_key(f: &Finding) -> String {
    if !f.id.trim().is_empty() {
        return f.id.clone();
    }
    let norm_path = f.location.path.to_string_lossy().replace('\\', "/");
    format!(
        "{}|{}|{}",
        f.rule_id.to_ascii_uppercase(),
        norm_path,
        f.location.start_line
    )
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.location.path.cmp(&b.location.path))
            .then_with(|| a.location.start_line.cmp(&b.location.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Language, ReportMetadata, RuleCategory, ScannerExecutionStatus,
        ScannerRunSummary, Severity, StandardsReference,
    };

    fn make_report(status: ScannerExecutionStatus, findings: Vec<Finding>) -> SecurityReport {
        let meta = ReportMetadata::new(
            "demo",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            2,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status,
            version: Some("1.90.0".to_string()),
            findings_count: findings.len(),
            duration_ms: 20,
            message: None,
        }];
        SecurityReport::build(meta, scanners, findings)
    }

    fn make_finding(id: &str, rule_id: &str, line: u32) -> Finding {
        Finding {
            id: id.to_string(),
            rule_id: rule_id.to_string(),
            title: rule_id.to_string(),
            description: "issue".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("login.php"),
                start_line: line,
                end_line: Some(line),
                start_column: None,
                end_column: None,
            },
            evidence: Some("code".to_string()),
            standards: StandardsReference::default(),
            remediation_guidance: None,
            verification_status: None,
            detected_at: Utc::now(),
        }
    }

    #[test]
    fn all_baseline_resolved_yields_verified() {
        let base = make_report(
            ScannerExecutionStatus::Success,
            vec![make_finding("f1", "TSS-DB-001", 9)],
        );
        let after = make_report(ScannerExecutionStatus::Success, Vec::new());

        let report = compare_reports(&base, &after, RegressionTestResult::not_run());
        assert_eq!(report.status, VerificationStatus::Verified);
        assert_eq!(report.diff.resolved.len(), 1);
        assert!(report.diff.remaining.is_empty());
        assert!(report.diff.newly_introduced.is_empty());
    }

    #[test]
    fn partial_fix_yields_partially_verified() {
        let base = make_report(
            ScannerExecutionStatus::Success,
            vec![
                make_finding("f1", "TSS-DB-001", 9),
                make_finding("f2", "TSS-XSS-001", 11),
            ],
        );
        let after = make_report(
            ScannerExecutionStatus::Success,
            vec![make_finding("f2", "TSS-XSS-001", 11)],
        );

        let report = compare_reports(&base, &after, RegressionTestResult::not_run());
        assert_eq!(report.status, VerificationStatus::PartiallyVerified);
        assert_eq!(report.diff.resolved.len(), 1);
        assert_eq!(report.diff.remaining.len(), 1);
    }

    #[test]
    fn no_fixes_yields_not_resolved() {
        let f1 = make_finding("f1", "TSS-DB-001", 9);
        let base = make_report(ScannerExecutionStatus::Success, vec![f1.clone()]);
        let after = make_report(ScannerExecutionStatus::Success, vec![f1]);

        let report = compare_reports(&base, &after, RegressionTestResult::not_run());
        assert_eq!(report.status, VerificationStatus::NotResolved);
        assert_eq!(report.diff.remaining.len(), 1);
    }

    #[test]
    fn new_vulnerability_or_scanner_failure_yields_verification_failed() {
        let base = make_report(
            ScannerExecutionStatus::Success,
            vec![make_finding("f1", "TSS-DB-001", 9)],
        );
        let with_new = make_report(
            ScannerExecutionStatus::Success,
            vec![make_finding("f-new", "TSS-CMD-001", 20)],
        );
        let report_new = compare_reports(&base, &with_new, RegressionTestResult::not_run());
        assert_eq!(report_new.status, VerificationStatus::VerificationFailed);
        assert_eq!(report_new.diff.newly_introduced.len(), 1);

        let unavailable = make_report(ScannerExecutionStatus::Unavailable, Vec::new());
        let report_unavail = compare_reports(&base, &unavailable, RegressionTestResult::not_run());
        assert_eq!(
            report_unavail.status,
            VerificationStatus::VerificationFailed
        );
    }
}
