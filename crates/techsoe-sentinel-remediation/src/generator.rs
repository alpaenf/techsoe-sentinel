use chrono::Utc;
use techsoe_sentinel_core::{
    branding, Finding, RemediationMode, RuleCategory, SecurityReport, Severity,
};
use techsoe_sentinel_rules::{RuleEngine, SecurityRule};

use crate::model::{AiAgent, RemediationItem, RemediationPlan};

/// Parameters controlling how remediation instructions are generated.
#[derive(Debug, Clone)]
pub struct RemediationOptions {
    pub agent: AiAgent,
    pub mode: RemediationMode,
    pub rule_filter: Option<String>,
    pub min_severity: Option<Severity>,
}

impl Default for RemediationOptions {
    fn default() -> Self {
        Self {
            agent: AiAgent::Universal,
            mode: RemediationMode::Suggest,
            rule_filter: None,
            min_severity: None,
        }
    }
}

/// Transforms a `SecurityReport` and `RuleEngine` into a structured `RemediationPlan`
/// completely locally without sending source code to any external AI service (PRD Section 14.4).
pub fn generate_remediation_plan(
    report: &SecurityReport,
    rule_engine: &RuleEngine,
    options: &RemediationOptions,
) -> RemediationPlan {
    let items: Vec<RemediationItem> = report
        .findings
        .iter()
        .filter(|finding| matches_filters(finding, options))
        .map(|finding| build_remediation_item(finding, rule_engine.get_by_id(&finding.rule_id)))
        .collect();

    let total_items = items.len();

    RemediationPlan {
        product: branding::PRODUCT_NAME.to_string(),
        brand: branding::BRAND.to_string(),
        website: branding::OFFICIAL_WEBSITE.to_string(),
        sentinel_version: report.metadata.sentinel_version.clone(),
        project_name: report.metadata.project_name.clone(),
        generated_at: Utc::now(),
        agent: options.agent,
        mode: options.mode,
        safety_boundaries: build_safety_boundaries(options.mode),
        total_items,
        items,
        global_verification_steps: vec![
            "Review all proposed code changes via `git diff` to confirm business logic is preserved."
                .to_string(),
            "Run the project's unit and regression test suites.".to_string(),
            "Execute `techsoe-sentinel verify` to re-scan and confirm vulnerabilities are resolved without introducing new issues."
                .to_string(),
            "Do NOT rely solely on AI agent confirmation — verification status must come from automated re-scanning."
                .to_string(),
        ],
    }
}

fn matches_filters(finding: &Finding, options: &RemediationOptions) -> bool {
    if let Some(ref rule_id) = options.rule_filter {
        if !finding.rule_id.eq_ignore_ascii_case(rule_id.trim()) {
            return false;
        }
    }
    if let Some(min_sev) = options.min_severity {
        if finding.severity < min_sev {
            return false;
        }
    }
    true
}

fn build_remediation_item(finding: &Finding, rule: Option<&SecurityRule>) -> RemediationItem {
    let strategy = rule
        .map(|r| r.remediation.strategy.clone())
        .unwrap_or_else(|| default_strategy(finding.category).to_string());

    let instruction = rule
        .map(|r| r.remediation.instruction.trim().to_string())
        .or_else(|| finding.remediation_guidance.clone())
        .unwrap_or_else(|| {
            "Remediate the reported security weakness following OWASP and CWE best practices."
                .to_string()
        });

    let references = rule
        .map(|r| r.remediation.references.clone())
        .unwrap_or_default();

    let security_impact = build_security_impact(finding);
    let fix_requirements = build_fix_requirements(finding, &strategy);
    let regression_test_recommendations =
        build_regression_tests(finding, rule.is_none_or(|r| r.verification.regression_test));

    let mut verification_checklist = rule
        .map(|r| r.verification.checklist.clone())
        .unwrap_or_default();
    if verification_checklist.is_empty() {
        verification_checklist.push(format!(
            "Confirm finding {} ({}) at {}:{} is resolved.",
            finding.finding_id_or_rule(),
            finding.rule_id,
            finding.location.path.display(),
            finding.location.start_line
        ));
        verification_checklist
            .push("Re-run `techsoe-sentinel verify` to validate the fix.".to_string());
    }

    RemediationItem {
        finding_id: finding.id.clone(),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        category: finding.category,
        severity: finding.severity,
        confidence: finding.confidence,
        location: finding.location.clone(),
        security_impact,
        standards: finding.standards.clone(),
        evidence: finding.evidence.clone(),
        strategy,
        instruction,
        fix_requirements,
        regression_test_recommendations,
        verification_checklist,
        references,
    }
}

trait FindingLabel {
    fn finding_id_or_rule(&self) -> &str;
}

impl FindingLabel for Finding {
    fn finding_id_or_rule(&self) -> &str {
        if self.id.is_empty() {
            &self.rule_id
        } else {
            &self.id
        }
    }
}

fn build_safety_boundaries(mode: RemediationMode) -> Vec<String> {
    let mut rules = vec![
        "Preserve all existing application business logic; do not modify unrelated code or files."
            .to_string(),
        "Do not disable, suppress, or weaken security rules or scanner checks to silence findings."
            .to_string(),
        "Never embed real secrets, tokens, or credentials in code, logs, or test files."
            .to_string(),
    ];

    match mode {
        RemediationMode::Suggest => {
            rules.push(
                "MODE=SUGGEST: Provide concrete remediation guidance and code examples ONLY — do NOT modify any source files."
                    .to_string(),
            );
        }
        RemediationMode::Assisted => {
            rules.push(
                "MODE=ASSISTED: Propose minimal, targeted diffs scoped strictly to affected files and wait for explicit developer approval before finalizing."
                    .to_string(),
            );
        }
        RemediationMode::Autonomous => {
            rules.push(
                "MODE=AUTONOMOUS: Operate strictly within version-controlled isolated changes, touch only files listed in this plan, run regression tests, and require `techsoe-sentinel verify` to pass."
                    .to_string(),
            );
        }
    }

    rules
}

fn build_security_impact(finding: &Finding) -> String {
    let risk_phrase = match finding.severity {
        Severity::Critical => {
            "Critical security risk that may allow full compromise or sensitive data exposure."
        }
        Severity::High => {
            "High security risk that can be exploited to undermine application security controls."
        }
        Severity::Medium => {
            "Moderate security risk that weakens defense-in-depth or exposes sensitive context."
        }
        Severity::Low => {
            "Limited security risk that should be hardened as part of secure coding hygiene."
        }
        Severity::Informational => {
            "Informational security finding worth reviewing for best-practice alignment."
        }
    };

    if finding.description.trim().is_empty() {
        risk_phrase.to_string()
    } else {
        format!("{} ({})", finding.description.trim(), risk_phrase)
    }
}

fn build_fix_requirements(finding: &Finding, strategy: &str) -> Vec<String> {
    vec![
        format!(
            "Address `{}` at `{}:{}` using strategy `{}`.",
            finding.rule_id,
            finding.location.path.display(),
            finding.location.start_line,
            strategy
        ),
        "Keep changes minimal and scoped strictly to the vulnerable code path.".to_string(),
        "Ensure existing functional behavior and public API contracts remain intact.".to_string(),
    ]
}

fn default_strategy(category: RuleCategory) -> &'static str {
    match category {
        RuleCategory::DatabaseSecurity => "parameterized-query",
        RuleCategory::InputValidation | RuleCategory::OutputEncoding => {
            "input-validation-and-output-encoding"
        }
        RuleCategory::SecretManagement => "externalize-and-rotate-secrets",
        RuleCategory::Cryptography => "modern-cryptography",
        RuleCategory::AuthenticationSecurity | RuleCategory::SessionManagement => {
            "hardened-authentication"
        }
        RuleCategory::ApiSecurity => "strict-api-policy",
        RuleCategory::ConfigurationSecurity | RuleCategory::InfrastructureSecurity => {
            "secure-by-default-configuration"
        }
        _ => "secure-coding-remediation",
    }
}

fn build_regression_tests(finding: &Finding, required: bool) -> Vec<String> {
    if !required {
        return vec![
            "Run existing automated tests to confirm no behavioral regressions.".to_string(),
        ];
    }

    let specific = match finding.category {
        RuleCategory::DatabaseSecurity => {
            "Add a test passing SQL metacharacters (e.g., `' OR '1'='1`) to confirm input is treated strictly as data via parameter binding."
        }
        RuleCategory::InputValidation | RuleCategory::OutputEncoding => {
            "Add a test with malicious payloads (e.g., `<script>alert(1)</script>` or shell metacharacters `; && |`) confirming safe encoding or rejection."
        }
        RuleCategory::SecretManagement => {
            "Add a configuration test verifying the credential is read from environment/secret storage and fails safely when unset."
        }
        RuleCategory::Cryptography => {
            "Add a unit test verifying the updated modern cryptographic algorithm produces expected digests/hashes and rejects legacy weak hashes."
        }
        RuleCategory::AuthenticationSecurity | RuleCategory::AuthorizationSecurity => {
            "Add an authentication test asserting unsigned, tampered, or unauthorized tokens/requests are strictly rejected."
        }
        RuleCategory::ApiSecurity => {
            "Add an API integration test confirming untrusted Origin headers are not reflected or granted wildcard access."
        }
        RuleCategory::ConfigurationSecurity | RuleCategory::InfrastructureSecurity => {
            "Add a configuration test ensuring debug/insecure flags default to false in production settings."
        }
        _ => {
            "Add a targeted security regression test covering both valid input and an adversarial edge case."
        }
    };

    vec![
        specific.to_string(),
        "Re-run the full existing test suite to confirm business logic remains unchanged."
            .to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Language, ReportMetadata, ScannerExecutionStatus,
        ScannerRunSummary, StandardsReference,
    };

    fn sample_report() -> SecurityReport {
        let meta = ReportMetadata::new(
            "demo-app",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            2,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 2,
            duration_ms: 30,
            message: None,
        }];
        let findings = vec![
            Finding {
                id: "tss-f-1".to_string(),
                rule_id: "TSS-DB-001".to_string(),
                title: "SQL Injection Prevention".to_string(),
                description: "Concatenated SQL query.".to_string(),
                category: RuleCategory::DatabaseSecurity,
                severity: Severity::Critical,
                confidence: Confidence::High,
                scanner: "semgrep".to_string(),
                location: FileLocation {
                    path: PathBuf::from("login.php"),
                    start_line: 9,
                    end_line: Some(9),
                    start_column: None,
                    end_column: None,
                },
                evidence: Some("$pdo->query($sql)".to_string()),
                standards: StandardsReference {
                    cwe: Some("CWE-89".to_string()),
                    owasp_asvs: Some("5.0.0".to_string()),
                    ..Default::default()
                },
                remediation_guidance: Some("Use prepared statements.".to_string()),
                verification_status: None,
                detected_at: Utc::now(),
            },
            Finding {
                id: "tss-f-2".to_string(),
                rule_id: "TSS-CRY-001".to_string(),
                title: "Weak Cryptographic Hash Algorithm".to_string(),
                description: "MD5 detected.".to_string(),
                category: RuleCategory::Cryptography,
                severity: Severity::Medium,
                confidence: Confidence::High,
                scanner: "semgrep".to_string(),
                location: FileLocation {
                    path: PathBuf::from("login.php"),
                    start_line: 13,
                    end_line: Some(13),
                    start_column: None,
                    end_column: None,
                },
                evidence: Some("md5($x)".to_string()),
                standards: StandardsReference {
                    cwe: Some("CWE-328".to_string()),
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
    fn generates_plan_with_mode_boundaries_and_filters() {
        let report = sample_report();
        let rules = RuleEngine::default();

        let opts = RemediationOptions {
            agent: AiAgent::Codex,
            mode: RemediationMode::Assisted,
            rule_filter: None,
            min_severity: Some(Severity::High),
        };

        let plan = generate_remediation_plan(&report, &rules, &opts);
        assert_eq!(plan.total_items, 1);
        assert_eq!(plan.items[0].rule_id, "TSS-DB-001");
        assert!(plan
            .safety_boundaries
            .iter()
            .any(|b| b.contains("MODE=ASSISTED")));
        assert!(!plan.items[0].regression_test_recommendations.is_empty());
    }

    #[test]
    fn filters_by_specific_rule_id_case_insensitively() {
        let report = sample_report();
        let rules = RuleEngine::default();

        let opts = RemediationOptions {
            rule_filter: Some("tss-cry-001".to_string()),
            ..Default::default()
        };

        let plan = generate_remediation_plan(&report, &rules, &opts);
        assert_eq!(plan.total_items, 1);
        assert_eq!(plan.items[0].rule_id, "TSS-CRY-001");
    }
}
