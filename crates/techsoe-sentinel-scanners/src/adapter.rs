use std::collections::HashSet;
use std::path::Path;

use techsoe_sentinel_core::{
    Finding, Language, ProjectDiscoveryReport, ReportMetadata, ScannerExecutionStatus,
    ScannerRunSummary, SecurityReport, SentinelConfig,
};
use techsoe_sentinel_rules::{RuleEngine, RULESET_VERSION};

use crate::gitleaks::GitleaksAdapter;
use crate::normalize::enrich_finding_with_rule;
use crate::semgrep::SemgrepAdapter;
use crate::trivy::TrivyAdapter;

/// Shared context passed to every `ScannerAdapter` during a scan run.
pub struct ScannerContext<'a> {
    pub target_path: &'a Path,
    pub config: &'a SentinelConfig,
    pub discovery: &'a ProjectDiscoveryReport,
    pub rule_engine: &'a RuleEngine,
    pub integrations_dir: &'a Path,
    pub language_filter: Option<Language>,
}

/// Output returned by an individual `ScannerAdapter`.
#[derive(Debug, Clone)]
pub struct ScannerOutput {
    pub scanner_name: String,
    pub scanner_version: Option<String>,
    pub status: ScannerExecutionStatus,
    pub findings: Vec<Finding>,
    pub duration_ms: u64,
    pub message: Option<String>,
}

impl ScannerOutput {
    pub fn to_summary(&self) -> ScannerRunSummary {
        ScannerRunSummary {
            scanner: self.scanner_name.clone(),
            status: self.status,
            version: self.scanner_version.clone(),
            findings_count: self.findings.len(),
            duration_ms: self.duration_ms,
            message: self.message.clone(),
        }
    }
}

/// Trait implemented by every external or built-in security scanner adapter (PRD Section 9.3).
/// Adding a new scanner only requires implementing this trait and registering it with the orchestrator.
pub trait ScannerAdapter: Send + Sync {
    fn name(&self) -> &'static str;
    fn is_enabled(&self, config: &SentinelConfig) -> bool;
    fn scan(&self, ctx: &ScannerContext<'_>) -> ScannerOutput;
}

/// Coordinates all registered scanner adapters, enriches and deduplicates findings,
/// and produces a canonical `SecurityReport`.
pub struct ScannerOrchestrator {
    adapters: Vec<Box<dyn ScannerAdapter>>,
}

impl ScannerOrchestrator {
    pub fn new(adapters: Vec<Box<dyn ScannerAdapter>>) -> Self {
        Self { adapters }
    }

    /// Creates the default orchestrator with Semgrep (SAST), Gitleaks (Secrets),
    /// and Trivy (SCA, opt-in via config `scanners.trivy.enabled`).
    pub fn with_mvp_adapters() -> Self {
        Self::new(vec![
            Box::new(SemgrepAdapter::new()),
            Box::new(GitleaksAdapter::new()),
            Box::new(TrivyAdapter::new()),
        ])
    }

    /// Executes all enabled adapters, normalizes & enriches findings, sorts deterministically,
    /// and returns a `SecurityReport`.
    pub fn run(&self, ctx: &ScannerContext<'_>, sentinel_version: &str) -> SecurityReport {
        let mut summaries = Vec::with_capacity(self.adapters.len());
        let mut all_findings = Vec::new();
        let mut seen_ids = HashSet::new();

        for adapter in &self.adapters {
            if !adapter.is_enabled(ctx.config) {
                summaries.push(ScannerRunSummary {
                    scanner: adapter.name().to_string(),
                    status: ScannerExecutionStatus::Skipped,
                    version: None,
                    findings_count: 0,
                    duration_ms: 0,
                    message: Some("disabled in configuration".to_string()),
                });
                continue;
            }

            tracing::debug!(scanner = adapter.name(), "running scanner adapter");
            let mut output = adapter.scan(ctx);

            for finding in &mut output.findings {
                enrich_finding_with_rule(finding, ctx.rule_engine);
            }

            // Filter out findings whose rule ID is explicitly disabled in config.
            let disabled_rules: HashSet<String> = ctx
                .config
                .rules
                .disabled
                .iter()
                .map(|id| id.trim().to_ascii_uppercase())
                .collect();

            output
                .findings
                .retain(|f| !disabled_rules.contains(&f.rule_id.to_ascii_uppercase()));

            summaries.push(output.to_summary());

            for finding in output.findings {
                if seen_ids.insert(finding.id.clone()) {
                    all_findings.push(finding);
                }
            }
        }

        // Deterministic sort: highest severity first, then file path, line, and rule ID.
        all_findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.location.path.cmp(&b.location.path))
                .then_with(|| a.location.start_line.cmp(&b.location.start_line))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let metadata = ReportMetadata::new(
            ctx.config.project.name.clone(),
            ctx.target_path.to_path_buf(),
            sentinel_version,
            RULESET_VERSION,
            ctx.discovery.total_files_discovered,
            ctx.discovery.detected_languages.clone(),
        );

        SecurityReport::build(metadata, summaries, all_findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, RuleCategory, ScanOutcome, Severity, StandardsReference,
    };

    struct MockScanner {
        name: &'static str,
        status: ScannerExecutionStatus,
        findings: Vec<Finding>,
    }

    impl ScannerAdapter for MockScanner {
        fn name(&self) -> &'static str {
            self.name
        }

        fn is_enabled(&self, _config: &SentinelConfig) -> bool {
            true
        }

        fn scan(&self, _ctx: &ScannerContext<'_>) -> ScannerOutput {
            ScannerOutput {
                scanner_name: self.name.to_string(),
                scanner_version: Some("1.0.0-mock".to_string()),
                status: self.status,
                findings: self.findings.clone(),
                duration_ms: 5,
                message: None,
            }
        }
    }

    fn dummy_discovery() -> ProjectDiscoveryReport {
        ProjectDiscoveryReport {
            root: PathBuf::from("."),
            total_files_discovered: 2,
            skipped_files: 0,
            language_counts: BTreeMap::new(),
            detected_languages: vec![Language::Php],
            files: Vec::new(),
        }
    }

    fn make_finding(id: &str, rule_id: &str, severity: Severity, line: u32) -> Finding {
        Finding {
            id: id.to_string(),
            rule_id: rule_id.to_string(),
            title: "Test finding".to_string(),
            description: "Desc".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity,
            confidence: Confidence::High,
            scanner: "mock".to_string(),
            location: FileLocation {
                path: PathBuf::from("index.php"),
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
    fn orchestrator_sorts_deduplicates_and_filters_disabled_rules() {
        let mut config = SentinelConfig::default();
        config.rules.disabled.push("TSS-CFG-001".to_string());
        let discovery = dummy_discovery();
        let rules = RuleEngine::default();
        let ctx = ScannerContext {
            target_path: Path::new("."),
            config: &config,
            discovery: &discovery,
            rule_engine: &rules,
            integrations_dir: Path::new("integrations"),
            language_filter: None,
        };

        let orchestrator = ScannerOrchestrator::new(vec![Box::new(MockScanner {
            name: "mock-sast",
            status: ScannerExecutionStatus::Success,
            findings: vec![
                make_finding("f-low", "TSS-CRY-001", Severity::Low, 20),
                make_finding("f-crit", "TSS-DB-001", Severity::Critical, 10),
                make_finding("f-crit", "TSS-DB-001", Severity::Critical, 10), // duplicate
                make_finding("f-disabled", "TSS-CFG-001", Severity::Medium, 5),
            ],
        })]);

        let report = orchestrator.run(&ctx, "0.1.0");
        assert_eq!(report.outcome, ScanOutcome::FindingsDetected);
        assert_eq!(report.total_findings, 2);
        assert_eq!(report.findings[0].severity, Severity::Critical);
        assert_eq!(report.findings[1].severity, Severity::Low);
    }

    #[test]
    fn orchestrator_marks_incomplete_when_adapter_fails() {
        let config = SentinelConfig::default();
        let discovery = dummy_discovery();
        let rules = RuleEngine::default();
        let ctx = ScannerContext {
            target_path: Path::new("."),
            config: &config,
            discovery: &discovery,
            rule_engine: &rules,
            integrations_dir: Path::new("integrations"),
            language_filter: None,
        };

        let orchestrator = ScannerOrchestrator::new(vec![Box::new(MockScanner {
            name: "mock-broken",
            status: ScannerExecutionStatus::Unavailable,
            findings: Vec::new(),
        })]);

        let report = orchestrator.run(&ctx, "0.1.0");
        assert_eq!(report.outcome, ScanOutcome::Incomplete);
        assert!(report.has_scanner_failures());
    }
}
