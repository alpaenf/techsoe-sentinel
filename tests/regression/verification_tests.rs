use std::path::PathBuf;

use chrono::Utc;
use techsoe_sentinel_core::{
    discover_project, Confidence, DiscoveryOptions, FileLocation, Finding, Language,
    ReportMetadata, RuleCategory, ScannerExecutionStatus, ScannerRunSummary, SecurityReport,
    SentinelConfig, Severity, StandardsReference, VerificationStatus,
};
use techsoe_sentinel_rules::RuleEngine;
use techsoe_sentinel_scanners::{
    ScannerAdapter, ScannerContext, ScannerOrchestrator, ScannerOutput,
};
use techsoe_sentinel_verification::{
    append_history, compare_reports, load_history, render_verification_json,
    render_verification_terminal, save_verification_report, verify_with_orchestrator,
    RegressionTestResult, RegressionTestStatus, LATEST_VERIFICATION_FILENAME,
    VERIFICATION_HISTORY_FILENAME,
};
use tempfile::tempdir;

struct StaticAdapter {
    status: ScannerExecutionStatus,
    findings: Vec<Finding>,
}

impl ScannerAdapter for StaticAdapter {
    fn name(&self) -> &'static str {
        "semgrep"
    }

    fn is_enabled(&self, _config: &SentinelConfig) -> bool {
        true
    }

    fn scan(&self, _ctx: &ScannerContext<'_>) -> ScannerOutput {
        ScannerOutput {
            scanner_name: "semgrep".to_string(),
            scanner_version: Some("1.90.0-regression".to_string()),
            status: self.status,
            findings: self.findings.clone(),
            duration_ms: 15,
            message: None,
        }
    }
}

fn finding(id: &str, rule_id: &str, file: &str, line: u32, severity: Severity) -> Finding {
    Finding {
        id: id.to_string(),
        rule_id: rule_id.to_string(),
        title: format!("Rule {rule_id}"),
        description: "Test finding".to_string(),
        category: RuleCategory::DatabaseSecurity,
        severity,
        confidence: Confidence::High,
        scanner: "semgrep".to_string(),
        location: FileLocation {
            path: PathBuf::from(file),
            start_line: line,
            end_line: Some(line),
            start_column: None,
            end_column: None,
        },
        evidence: Some("sample evidence".to_string()),
        standards: StandardsReference {
            cwe: Some("CWE-89".to_string()),
            ..Default::default()
        },
        remediation_guidance: Some("Use parameterized queries.".to_string()),
        verification_status: None,
        detected_at: Utc::now(),
    }
}

fn baseline_report(findings: Vec<Finding>) -> SecurityReport {
    let meta = ReportMetadata::new(
        "vulnerable-app",
        PathBuf::from("tests/fixtures/vulnerable-app"),
        "0.1.0",
        "0.1.0",
        3,
        vec![Language::Php, Language::Python],
    );
    let scanners = vec![ScannerRunSummary {
        scanner: "semgrep".to_string(),
        status: ScannerExecutionStatus::Success,
        version: Some("1.90.0-regression".to_string()),
        findings_count: findings.len(),
        duration_ms: 20,
        message: None,
    }];
    SecurityReport::build(meta, scanners, findings)
}

#[test]
fn end_to_end_remediation_verification_workflow_and_history() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_dir = repo_root.join("tests/fixtures/vulnerable-app");
    let rules = RuleEngine::load_from_path(&repo_root.join("rules")).unwrap();
    let discovery = discover_project(&fixture_dir, &DiscoveryOptions::default()).unwrap();
    let config =
        SentinelConfig::for_project("vulnerable-app", discovery.detected_languages.clone());

    let ctx = ScannerContext {
        target_path: &fixture_dir,
        config: &config,
        discovery: &discovery,
        rule_engine: &rules,
        integrations_dir: &repo_root.join("integrations"),
        language_filter: None,
    };

    let f_sqli = finding(
        "tss-f-sqli",
        "TSS-DB-001",
        "login.php",
        9,
        Severity::Critical,
    );
    let f_xss = finding("tss-f-xss", "TSS-XSS-001", "login.php", 11, Severity::High);
    let baseline = baseline_report(vec![f_sqli.clone(), f_xss.clone()]);

    let tmp = tempdir().unwrap();
    let history_path = tmp.path().join(VERIFICATION_HISTORY_FILENAME);
    let latest_path = tmp.path().join(LATEST_VERIFICATION_FILENAME);

    // Step 1: Developer fixes SQLi, XSS still remains -> PARTIALLY_VERIFIED
    let partial_orch = ScannerOrchestrator::new(vec![Box::new(StaticAdapter {
        status: ScannerExecutionStatus::Success,
        findings: vec![f_xss.clone()],
    })]);
    let partial_ver = verify_with_orchestrator(
        &baseline,
        &partial_orch,
        &ctx,
        "0.1.0",
        RegressionTestResult::not_run(),
    );
    assert_eq!(partial_ver.status, VerificationStatus::PartiallyVerified);
    assert_eq!(partial_ver.diff.resolved.len(), 1);
    assert_eq!(partial_ver.diff.remaining.len(), 1);
    append_history(&partial_ver, &history_path).unwrap();

    // Step 2: Developer fixes XSS too, regression tests pass -> VERIFIED
    let clean_orch = ScannerOrchestrator::new(vec![Box::new(StaticAdapter {
        status: ScannerExecutionStatus::Success,
        findings: Vec::new(),
    })]);
    let passed_tests = RegressionTestResult {
        status: RegressionTestStatus::Passed,
        command: Some("cargo test".to_string()),
        exit_code: Some(0),
        duration_ms: 120,
        output_excerpt: Some("all tests passed".to_string()),
    };
    let clean_ver = verify_with_orchestrator(&baseline, &clean_orch, &ctx, "0.1.0", passed_tests);
    assert_eq!(clean_ver.status, VerificationStatus::Verified);
    assert_eq!(clean_ver.diff.resolved.len(), 2);
    assert!(clean_ver.diff.remaining.is_empty());
    assert!(clean_ver.diff.newly_introduced.is_empty());

    save_verification_report(&clean_ver, &latest_path).unwrap();
    let history = append_history(&clean_ver, &history_path).unwrap();
    assert_eq!(history.entries.len(), 2);

    let reloaded = load_history(&history_path).unwrap();
    assert_eq!(
        reloaded.entries[0].status,
        VerificationStatus::PartiallyVerified
    );
    assert_eq!(reloaded.entries[1].status, VerificationStatus::Verified);

    let terminal = render_verification_terminal(&clean_ver);
    assert!(terminal.contains("VERIFIED"));
    assert!(terminal.contains("TSS-DB-001"));
    let json = render_verification_json(&clean_ver).unwrap();
    assert!(json.contains("\"VERIFIED\""));
}

#[test]
fn failed_regression_tests_always_yield_verification_failed() {
    let base = baseline_report(vec![finding(
        "tss-f-1",
        "TSS-DB-001",
        "login.php",
        9,
        Severity::Critical,
    )]);
    let clean_rescan = baseline_report(Vec::new());
    let failed_tests = RegressionTestResult {
        status: RegressionTestStatus::Failed,
        command: Some("phpunit".to_string()),
        exit_code: Some(1),
        duration_ms: 55,
        output_excerpt: Some("1 failure".to_string()),
    };

    let ver = compare_reports(&base, &clean_rescan, failed_tests);
    assert_eq!(ver.status, VerificationStatus::VerificationFailed);
    assert!(ver.summary.contains("regression test"));
}
