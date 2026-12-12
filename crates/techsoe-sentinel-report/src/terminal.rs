use std::fmt::Write as _;

use techsoe_sentinel_core::{Language, ScanOutcome, ScannerExecutionStatus, SecurityReport};

/// Renders a human-readable structured terminal report (PRD Section 6.6).
pub fn render_terminal(report: &SecurityReport) -> String {
    let mut out = String::new();

    let langs: Vec<&str> = report
        .metadata
        .detected_languages
        .iter()
        .map(Language::as_str)
        .collect();

    let _ = writeln!(out, "Project         : {}", report.metadata.project_name);
    let _ = writeln!(
        out,
        "Target          : {}",
        report.metadata.target_path.display()
    );
    let _ = writeln!(
        out,
        "Version         : TechSoe Sentinel v{} (ruleset v{})",
        report.metadata.sentinel_version, report.metadata.ruleset_version
    );
    let _ = writeln!(
        out,
        "Timestamp       : {}",
        report.metadata.scan_timestamp.to_rfc3339()
    );
    let _ = writeln!(
        out,
        "Files Discovered: {} | Languages: {}",
        report.metadata.files_discovered,
        if langs.is_empty() {
            "none".to_string()
        } else {
            langs.join(", ")
        }
    );

    let _ = writeln!(out, "\nScanners:");
    let _ = writeln!(
        out,
        "  {:<12} {:<13} {:<10} {:<10} DETAILS",
        "SCANNER", "STATUS", "FINDINGS", "TIME"
    );
    let _ = writeln!(out, "  {}", "-".repeat(78));
    for scanner in &report.scanners {
        let status_label = match scanner.status {
            ScannerExecutionStatus::Success => "SUCCESS",
            ScannerExecutionStatus::Failed => "FAILED",
            ScannerExecutionStatus::Unavailable => "UNAVAILABLE",
            ScannerExecutionStatus::Skipped => "SKIPPED",
        };
        let detail = scanner
            .message
            .as_deref()
            .or(scanner.version.as_deref())
            .unwrap_or("-");
        let _ = writeln!(
            out,
            "  {:<12} {:<13} {:<10} {:<10} {}",
            scanner.scanner,
            status_label,
            scanner.findings_count,
            format!("{}ms", scanner.duration_ms),
            detail
        );
    }

    let dist = &report.severity_distribution;
    let _ = writeln!(
        out,
        "\nSeverity Summary (Total: {}):",
        report.total_findings
    );
    let _ = writeln!(
        out,
        "  CRITICAL: {} | HIGH: {} | MEDIUM: {} | LOW: {} | INFO: {}",
        dist.critical, dist.high, dist.medium, dist.low, dist.informational
    );

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\nFindings:");
        for (idx, f) in report.findings.iter().enumerate() {
            let _ = writeln!(
                out,
                "  {}. [{}] {} — {} (confidence: {}, scanner: {})",
                idx + 1,
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.title,
                f.confidence.as_str().to_uppercase(),
                f.scanner
            );
            let _ = writeln!(
                out,
                "     Location   : {}:{}",
                f.location.path.display(),
                f.location.start_line
            );
            let mut refs = Vec::new();
            if let Some(cwe) = &f.standards.cwe {
                refs.push(cwe.clone());
            }
            if let Some(top10) = &f.standards.owasp_top10 {
                refs.push(format!("OWASP {top10}"));
            }
            if let Some(asvs) = &f.standards.owasp_asvs {
                refs.push(format!("ASVS {asvs}"));
            }
            if !refs.is_empty() {
                let _ = writeln!(out, "     Standards  : {}", refs.join(" | "));
            }
            if let Some(evidence) = &f.evidence {
                let _ = writeln!(out, "     Evidence   : {evidence}");
            }
            if let Some(rem) = &f.remediation_guidance {
                let _ = writeln!(out, "     Remediation: {rem}");
            }
        }
    }

    let outcome_note = match report.outcome {
        ScanOutcome::Clean => "CLEAN — all enabled scanners succeeded with zero findings.",
        ScanOutcome::FindingsDetected => {
            "FINDINGS_DETECTED — review findings and run `techsoe-sentinel explain <RULE_ID>`."
        }
        ScanOutcome::Incomplete => {
            "INCOMPLETE — one or more scanners failed or were unavailable (NOT a PASS)."
        }
    };
    let _ = writeln!(out, "\nOutcome: {outcome_note}");

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Finding, ReportMetadata, RuleCategory, ScannerRunSummary,
        Severity, StandardsReference,
    };

    #[test]
    fn renders_findings_and_scanner_statuses_clearly() {
        let meta = ReportMetadata::new(
            "demo-app",
            PathBuf::from("."),
            "0.1.0",
            "0.1.0",
            3,
            vec![Language::Php],
        );
        let scanners = vec![ScannerRunSummary {
            scanner: "semgrep".to_string(),
            status: ScannerExecutionStatus::Success,
            version: Some("1.90.0".to_string()),
            findings_count: 1,
            duration_ms: 88,
            message: None,
        }];
        let findings = vec![Finding {
            id: "tss-f-123".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            description: "Unsafe query".to_string(),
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
                owasp_top10: Some("2021-A03".to_string()),
                ..Default::default()
            },
            remediation_guidance: Some("Use prepared statements.".to_string()),
            verification_status: None,
            detected_at: Utc::now(),
        }];

        let report = SecurityReport::build(meta, scanners, findings);
        let rendered = render_terminal(&report);
        assert!(rendered.contains("TSS-DB-001"));
        assert!(rendered.contains("CRITICAL: 1"));
        assert!(rendered.contains("login.php:9"));
        assert!(rendered.contains("FINDINGS_DETECTED"));
    }
}
