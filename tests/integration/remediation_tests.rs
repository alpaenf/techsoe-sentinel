use std::path::PathBuf;

use chrono::Utc;
use techsoe_sentinel_core::{
    Confidence, FileLocation, Finding, Language, RemediationMode, ReportMetadata, RuleCategory,
    ScannerExecutionStatus, ScannerRunSummary, SecurityReport, Severity, StandardsReference,
};
use techsoe_sentinel_remediation::{
    generate_remediation_plan, render_for_agent, render_plan_json, save_remediation_output,
    AiAgent, RemediationOptions,
};
use techsoe_sentinel_rules::RuleEngine;
use tempfile::tempdir;

#[test]
fn all_five_agent_template_files_exist_in_repository() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let expected_templates = [
        "agents/universal/remediation-guide.md",
        "agents/codex/remediation-prompt.md",
        "agents/cursor/remediation-rule.md",
        "agents/claude-code/remediation-prompt.md",
        "agents/antigravity/remediation-workflow.md",
    ];

    for rel in expected_templates {
        let full = repo_root.join(rel);
        assert!(
            full.exists(),
            "missing agent template file {}",
            full.display()
        );
    }
}

fn build_fixture_report() -> SecurityReport {
    let meta = ReportMetadata::new(
        "vulnerable-app",
        PathBuf::from("tests/fixtures/vulnerable-app"),
        "0.1.0",
        "0.1.0",
        3,
        vec![Language::Php, Language::TypeScript, Language::Python],
    );
    let scanners = vec![
        ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 1,
            duration_ms: 40,
            message: None,
        },
        ScannerRunSummary {
            scanner: "gitleaks".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("8.18.0".to_string()),
            findings_count: 1,
            duration_ms: 15,
            message: None,
        },
    ];

    let findings = vec![
        Finding {
            id: "tss-f-sqli-01".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            description: "Unsafe SQL query concatenation.".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("login.php"),
                start_line: 9,
                end_line: Some(9),
                start_column: Some(5),
                end_column: Some(78),
            },
            evidence: Some("$stmt = $pdo->query(...);".to_string()),
            standards: StandardsReference {
                owasp_asvs: Some("5.0.0".to_string()),
                owasp_top10: Some("2021-A03".to_string()),
                cwe: Some("CWE-89".to_string()),
                nist_ssdf: Some("PW.8".to_string()),
                ..Default::default()
            },
            remediation_guidance: None,
            verification_status: None,
            detected_at: Utc::now(),
        },
        Finding {
            id: "tss-f-sec-01".to_string(),
            rule_id: "TSS-SEC-001".to_string(),
            title: "Hardcoded Secrets and Credentials Detection".to_string(),
            description: "Hardcoded API key found.".to_string(),
            category: RuleCategory::SecretManagement,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "gitleaks".to_string(),
            location: FileLocation {
                path: PathBuf::from("worker.py"),
                start_line: 4,
                end_line: Some(4),
                start_column: None,
                end_column: None,
            },
            evidence: Some("API_KEY = \"sk_l****88\"".to_string()),
            standards: StandardsReference {
                cwe: Some("CWE-798".to_string()),
                ..Default::default()
            },
            remediation_guidance: None,
            verification_status: None,
            detected_at: Utc::now(),
        },
    ];

    SecurityReport::build(meta, scanners, findings)
}

#[test]
fn remediation_plan_enriches_from_rules_and_renders_for_every_agent_and_mode() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let rules = RuleEngine::load_from_path(&repo_root.join("rules")).unwrap();
    let report = build_fixture_report();

    let modes = [
        RemediationMode::Suggest,
        RemediationMode::Assisted,
        RemediationMode::Autonomous,
    ];

    for agent in AiAgent::all() {
        for mode in modes {
            let plan = generate_remediation_plan(
                &report,
                &rules,
                &RemediationOptions {
                    agent,
                    mode,
                    ..Default::default()
                },
            );

            assert_eq!(plan.total_items, 2);
            // Strategy and checklist enriched from rules/database/tss-db-001-sql-injection.yaml
            let sqli = plan
                .items
                .iter()
                .find(|i| i.rule_id == "TSS-DB-001")
                .unwrap();
            assert_eq!(sqli.strategy, "parameterized-query");
            assert!(!sqli.references.is_empty());
            assert!(sqli.verification_checklist.len() >= 3);

            let rendered = render_for_agent(&plan);
            assert!(rendered.contains("TSS-DB-001"));
            assert!(rendered.contains("TSS-SEC-001"));
            assert!(rendered.contains("techsoe-sentinel verify"));
            assert!(rendered.contains("Preserve all existing application business logic"));

            let json = render_plan_json(&plan).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed["total_items"], 2);
            assert_eq!(parsed["agent"], agent.as_str());
        }
    }

    // Verify writing output to disk
    let tmp = tempdir().unwrap();
    let out_file = tmp.path().join("remediation/codex-instructions.md");
    let codex_plan = generate_remediation_plan(
        &report,
        &rules,
        &RemediationOptions {
            agent: AiAgent::Codex,
            mode: RemediationMode::Assisted,
            ..Default::default()
        },
    );
    save_remediation_output(&render_for_agent(&codex_plan), &out_file).unwrap();
    assert!(out_file.exists());
}
