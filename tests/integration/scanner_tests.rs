use std::path::{Path, PathBuf};

use techsoe_sentinel_core::{
    discover_project, DiscoveryOptions, ScanOutcome, ScannerExecutionStatus, SentinelConfig,
    Severity,
};
use techsoe_sentinel_report::{
    load_report_json, render_json, render_sarif, render_terminal, save_report_json,
};
use techsoe_sentinel_rules::RuleEngine;
use techsoe_sentinel_scanners::{
    parse_gitleaks_json, parse_semgrep_json, parse_trivy_json, ScannerAdapter, ScannerContext,
    ScannerOrchestrator, ScannerOutput,
};
use tempfile::tempdir;

#[test]
fn every_automated_rule_points_to_an_existing_integration_file() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let engine = RuleEngine::load_from_path(&repo_root.join("rules")).unwrap();

    for rule in engine.all() {
        if rule.detection.automated {
            let rel_file = rule
                .detection
                .rule_file
                .as_deref()
                .expect("automated rule must specify detection.rule_file");
            let full_path = repo_root.join(rel_file);
            assert!(
                full_path.exists(),
                "rule {} references missing detection file {}",
                rule.id,
                full_path.display()
            );
        }
    }
}

struct FixtureSemgrepAdapter;
struct FixtureGitleaksAdapter;

impl ScannerAdapter for FixtureSemgrepAdapter {
    fn name(&self) -> &'static str {
        "semgrep"
    }

    fn is_enabled(&self, config: &SentinelConfig) -> bool {
        config.scanners.semgrep.enabled
    }

    fn scan(&self, ctx: &ScannerContext<'_>) -> ScannerOutput {
        let json = r#"{
          "results": [
            {
              "check_id": "integrations.semgrep.tss-db-001-php-sql-injection",
              "path": "login.php",
              "start": { "line": 9, "col": 5 },
              "end": { "line": 9, "col": 78 },
              "extra": {
                "message": "Potential SQL injection via concatenated $_GET parameter.",
                "severity": "ERROR",
                "lines": "$stmt = $pdo->query(\"SELECT * FROM users WHERE username = '\" . $_GET['user'] . \"'\");",
                "metadata": {
                  "tss_id": "TSS-DB-001",
                  "severity": "critical",
                  "confidence": "HIGH",
                  "category": "database-security"
                }
              }
            },
            {
              "check_id": "integrations.semgrep.tss-cry-001-weak-hash-php",
              "path": "login.php",
              "start": { "line": 13, "col": 5 },
              "end": { "line": 13, "col": 30 },
              "extra": {
                "message": "Weak hash md5() detected.",
                "severity": "WARNING",
                "lines": "$legacy = md5($_GET['user']);",
                "metadata": {
                  "tss_id": "TSS-CRY-001",
                  "severity": "medium",
                  "confidence": "HIGH",
                  "category": "cryptography"
                }
              }
            }
          ],
          "errors": []
        }"#;

        let (findings, _) = parse_semgrep_json(json, ctx.target_path).unwrap();
        ScannerOutput {
            scanner_name: "semgrep".to_string(),
            scanner_version: Some("1.90.0-fixture".to_string()),
            status: ScannerExecutionStatus::Success,
            findings,
            duration_ms: 25,
            message: None,
        }
    }
}

impl ScannerAdapter for FixtureGitleaksAdapter {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn is_enabled(&self, config: &SentinelConfig) -> bool {
        config.scanners.gitleaks.enabled
    }

    fn scan(&self, ctx: &ScannerContext<'_>) -> ScannerOutput {
        let json = r#"[
          {
            "Description": "Hardcoded Generic API Key",
            "StartLine": 4,
            "EndLine": 4,
            "StartColumn": 1,
            "EndColumn": 45,
            "Match": "API_KEY = \"demo_synthetic_fixture_token_9988\"",
            "Secret": "demo_synthetic_fixture_token_9988",
            "File": "worker.py",
            "RuleID": "tss-generic-api-key"
          }
        ]"#;

        let findings =
            parse_gitleaks_json(json, ctx.target_path, ctx.config.reporting.redact_secrets)
                .unwrap();
        ScannerOutput {
            scanner_name: "gitleaks".to_string(),
            scanner_version: Some("8.18.0-fixture".to_string()),
            status: ScannerExecutionStatus::Success,
            findings,
            duration_ms: 12,
            message: None,
        }
    }
}

#[test]
fn full_scanner_pipeline_enriches_redacts_classifies_and_exports_reports() {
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

    let orchestrator = ScannerOrchestrator::new(vec![
        Box::new(FixtureSemgrepAdapter),
        Box::new(FixtureGitleaksAdapter),
    ]);

    let report = orchestrator.run(&ctx, "0.1.0");
    assert_eq!(report.outcome, ScanOutcome::FindingsDetected);
    assert_eq!(report.total_findings, 3);
    assert_eq!(report.severity_distribution.critical, 2);
    assert_eq!(report.severity_distribution.medium, 1);
    assert!(report.exceeds_severity_threshold(Severity::High));

    // Verify enrichment from RuleEngine populated OWASP ASVS, CWE, and remediation guidance
    let sqli = report
        .findings
        .iter()
        .find(|f| f.rule_id == "TSS-DB-001")
        .unwrap();
    assert_eq!(sqli.standards.cwe.as_deref(), Some("CWE-89"));
    assert_eq!(sqli.standards.owasp_asvs.as_deref(), Some("5.0.0"));
    assert!(sqli.remediation_guidance.is_some());

    // Verify secret evidence was redacted and raw secret does NOT appear in JSON or Terminal reports
    let json_text = render_json(&report).unwrap();
    let sarif_text = render_sarif(&report).unwrap();
    let terminal_text = render_terminal(&report);
    assert!(!json_text.contains("demo_synthetic_fixture_token_9988"));
    assert!(!sarif_text.contains("demo_synthetic_fixture_token_9988"));
    assert!(!terminal_text.contains("demo_synthetic_fixture_token_9988"));
    assert!(sarif_text.contains("\"version\": \"2.1.0\""));
    assert!(sarif_text.contains("TSS-DB-001"));
    assert!(terminal_text.contains("TSS-SEC-001"));
    assert!(terminal_text.contains("FINDINGS_DETECTED"));

    // Verify Trivy SCA parser integration
    let trivy_findings = parse_trivy_json(
        r#"{"Results":[{"Target":"composer.lock","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-12345","PkgName":"symfony/http-foundation","InstalledVersion":"6.0.0","FixedVersion":"6.4.1","Severity":"CRITICAL","CweIDs":["CWE-22"]}]}]}"#,
        &fixture_dir,
    )
    .unwrap();
    assert_eq!(trivy_findings.len(), 1);
    assert_eq!(trivy_findings[0].rule_id, "TSS-DEP-001");
    assert_eq!(trivy_findings[0].severity, Severity::Critical);

    // Verify JSON save & load roundtrip
    let tmp = tempdir().unwrap();
    let out_file = tmp.path().join("latest-scan.json");
    save_report_json(&report, &out_file).unwrap();
    let reloaded = load_report_json(&out_file).unwrap();
    assert_eq!(reloaded.total_findings, 3);
    assert_eq!(reloaded.metadata.project_name, "vulnerable-app");
}

#[test]
fn missing_external_scanners_produce_incomplete_not_clean() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_dir = repo_root.join("tests/fixtures/sample-app");
    let rules = RuleEngine::load_from_path(&repo_root.join("rules")).unwrap();
    let discovery = discover_project(&fixture_dir, &DiscoveryOptions::default()).unwrap();

    let mut config =
        SentinelConfig::for_project("sample-app", discovery.detected_languages.clone());
    config.scanners.semgrep.binary_path = Some(PathBuf::from("missing-semgrep-bin-xyz"));
    config.scanners.gitleaks.binary_path = Some(PathBuf::from("missing-gitleaks-bin-xyz"));

    let ctx = ScannerContext {
        target_path: Path::new(&fixture_dir),
        config: &config,
        discovery: &discovery,
        rule_engine: &rules,
        integrations_dir: &repo_root.join("integrations"),
        language_filter: None,
    };

    let orchestrator = ScannerOrchestrator::with_mvp_adapters();
    let report = orchestrator.run(&ctx, "0.1.0");

    assert_eq!(report.outcome, ScanOutcome::Incomplete);
    assert!(report.has_scanner_failures());
    assert_eq!(report.scanners.len(), 3);
    let enabled_statuses: Vec<_> = report
        .scanners
        .iter()
        .filter(|s| s.scanner != "trivy")
        .map(|s| s.status)
        .collect();
    assert!(enabled_statuses
        .iter()
        .all(|s| *s == ScannerExecutionStatus::Unavailable));
    let trivy_status = report
        .scanners
        .iter()
        .find(|s| s.scanner == "trivy")
        .unwrap()
        .status;
    assert_eq!(trivy_status, ScannerExecutionStatus::Skipped);
}
