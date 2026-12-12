use std::collections::BTreeMap;

use serde_json::{json, Value};
use techsoe_sentinel_core::{Finding, SecurityReport, Severity};

use crate::error::Result;

const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

/// Renders a `SecurityReport` into OASIS SARIF 2.1.0 JSON format compatible with
/// GitHub Code Scanning and IDE SARIF viewers (PRD FR-012).
pub fn render_sarif(report: &SecurityReport) -> Result<String> {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for finding in &report.findings {
        rules_map
            .entry(finding.rule_id.clone())
            .or_insert_with(|| build_sarif_rule(finding));
        results.push(build_sarif_result(finding));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    let sarif_doc = json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.metadata.product,
                        "organization": "TechSoe",
                        "version": report.metadata.sentinel_version,
                        "semanticVersion": report.metadata.sentinel_version,
                        "informationUri": report.metadata.website,
                        "rules": rules
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": !report.has_scanner_failures(),
                        "endTimeUtc": report.metadata.scan_timestamp.to_rfc3339(),
                        "properties": {
                            "outcome": report.outcome.as_str(),
                            "projectName": report.metadata.project_name,
                            "rulesetVersion": report.metadata.ruleset_version,
                            "scanners": report.scanners
                        }
                    }
                ],
                "results": results
            }
        ]
    });

    Ok(serde_json::to_string_pretty(&sarif_doc)?)
}

fn build_sarif_rule(finding: &Finding) -> Value {
    let mut tags = vec![
        "security".to_string(),
        finding.category.as_str().to_string(),
    ];
    if let Some(cwe) = &finding.standards.cwe {
        tags.push(format!("external/cwe/{}", cwe.to_ascii_lowercase()));
    }
    if let Some(top10) = &finding.standards.owasp_top10 {
        tags.push(format!("owasp/{top10}"));
    }

    json!({
        "id": finding.rule_id,
        "name": finding.title,
        "shortDescription": {
            "text": finding.title
        },
        "fullDescription": {
            "text": finding.description
        },
        "help": {
            "text": finding
                .remediation_guidance
                .as_deref()
                .unwrap_or("Run `techsoe-sentinel explain <RULE_ID>` for remediation guidance.")
        },
        "defaultConfiguration": {
            "level": sarif_level(finding.severity)
        },
        "properties": {
            "tags": tags,
            "security-severity": sarif_security_severity_score(finding.severity),
            "precision": finding.confidence.as_str()
        }
    })
}

fn build_sarif_result(finding: &Finding) -> Value {
    let uri = finding.location.path.to_string_lossy().replace('\\', "/");

    let mut region = json!({
        "startLine": finding.location.start_line.max(1)
    });

    if let Some(end_line) = finding.location.end_line {
        region["endLine"] = json!(end_line.max(finding.location.start_line.max(1)));
    }
    if let Some(start_col) = finding.location.start_column {
        if start_col > 0 {
            region["startColumn"] = json!(start_col);
        }
    }
    if let Some(end_col) = finding.location.end_column {
        if end_col > 0 {
            region["endColumn"] = json!(end_col);
        }
    }
    if let Some(evidence) = &finding.evidence {
        region["snippet"] = json!({ "text": evidence });
    }

    json!({
        "ruleId": finding.rule_id,
        "level": sarif_level(finding.severity),
        "message": {
            "text": finding.description
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": uri
                    },
                    "region": region
                }
            }
        ],
        "partialFingerprints": {
            "techsoeSentinelFingerprint/v1": finding.id
        },
        "properties": {
            "severity": finding.severity.as_str(),
            "confidence": finding.confidence.as_str(),
            "scanner": finding.scanner,
            "standards": finding.standards
        }
    })
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Informational => "note",
    }
}

fn sarif_security_severity_score(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "7.8",
        Severity::Medium => "5.3",
        Severity::Low => "3.1",
        Severity::Informational => "1.0",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::path::PathBuf;
    use techsoe_sentinel_core::{
        Confidence, FileLocation, Language, ReportMetadata, RuleCategory, ScannerExecutionStatus,
        ScannerRunSummary, StandardsReference,
    };

    #[test]
    fn renders_valid_sarif_2_1_0_document() {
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
            findings_count: 1,
            duration_ms: 20,
            message: None,
        }];
        let findings = vec![Finding {
            id: "tss-f-sarif01".to_string(),
            rule_id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            description: "Unsafe SQL query.".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            scanner: "semgrep".to_string(),
            location: FileLocation {
                path: PathBuf::from("src\\login.php"),
                start_line: 9,
                end_line: Some(9),
                start_column: Some(5),
                end_column: Some(45),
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
        let sarif_str = render_sarif(&report).unwrap();
        let doc: Value = serde_json::from_str(&sarif_str).unwrap();

        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "TECHSOE SENTINEL");
        assert_eq!(doc["runs"][0]["results"][0]["ruleId"], "TSS-DB-001");
        assert_eq!(doc["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "src/login.php"
        );
    }
}
