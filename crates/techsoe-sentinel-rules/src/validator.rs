use std::path::Path;

use crate::error::{Result, RuleError};
use crate::schema::{DetectionEngine, SecurityRule, RULE_ID_PREFIX};

/// Validates a parsed `SecurityRule` against TechSoe Sentinel PRD requirements.
pub fn validate_rule(rule: &SecurityRule, source_path: &Path) -> Result<()> {
    let fail = |reason: &str| {
        Err(RuleError::Validation {
            rule_id: rule.id.clone(),
            path: source_path.to_path_buf(),
            reason: reason.to_string(),
        })
    };

    if !is_valid_rule_id(&rule.id) {
        return fail(
            "id must follow format 'TSS-<AREA>-<NNN>' with uppercase alphanumeric area and at least 3 digits (e.g., TSS-DB-001)",
        );
    }

    if rule.title.trim().is_empty() {
        return fail("title cannot be empty");
    }

    if rule.description.trim().is_empty() {
        return fail("description cannot be empty");
    }

    if rule.languages.is_empty() {
        return fail("languages must contain at least one supported programming language");
    }

    if !rule.standards.has_any_reference() {
        return fail(
            "standards must include at least one specific standard reference (OWASP ASVS, OWASP Top 10, CWE, or NIST SSDF)",
        );
    }

    // PRD Section 10: Rules without detection logic must not be claimed as automated detection rules.
    if rule.detection.automated {
        if rule.detection.engine == DetectionEngine::Manual {
            return fail(
                "detection.engine 'manual' cannot have detection.automated = true",
            );
        }
        if !rule.detection.has_detection_logic() {
            return fail(
                "automated rules must define detection.rule_file or detection.pattern",
            );
        }
    }

    if rule.remediation.strategy.trim().is_empty() {
        return fail("remediation.strategy cannot be empty");
    }

    if rule.remediation.instruction.trim().is_empty() {
        return fail("remediation.instruction cannot be empty");
    }

    Ok(())
}

fn is_valid_rule_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix(RULE_ID_PREFIX) else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(area) = parts.next() else {
        return false;
    };
    let Some(number) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }

    let valid_area = !area.is_empty()
        && area
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    let valid_number = number.len() >= 3 && number.chars().all(|c| c.is_ascii_digit());

    valid_area && valid_number
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{DetectionSpec, RemediationSpec, VerificationSpec};
    use techsoe_sentinel_core::{Confidence, Language, RuleCategory, Severity, StandardsReference};

    fn sample_valid_rule() -> SecurityRule {
        SecurityRule {
            id: "TSS-DB-001".to_string(),
            title: "SQL Injection Prevention".to_string(),
            category: RuleCategory::DatabaseSecurity,
            severity: Severity::Critical,
            confidence: Confidence::High,
            languages: vec![Language::Php],
            standards: StandardsReference {
                owasp_asvs: Some("5.0.0".to_string()),
                cwe: Some("CWE-89".to_string()),
                ..Default::default()
            },
            description: "Detect unsafe SQL queries built from untrusted input.".to_string(),
            detection: DetectionSpec {
                engine: DetectionEngine::Semgrep,
                rule_file: Some("sql-injection.yaml".to_string()),
                pattern: None,
                automated: true,
            },
            remediation: RemediationSpec {
                strategy: "parameterized-query".to_string(),
                instruction: "Use prepared statements and parameterized queries.".to_string(),
                references: Vec::new(),
            },
            verification: VerificationSpec {
                required: true,
                regression_test: true,
                checklist: Vec::new(),
            },
            source_path: None,
        }
    }

    #[test]
    fn valid_rule_passes_validation() {
        let rule = sample_valid_rule();
        assert!(validate_rule(&rule, Path::new("rule.yaml")).is_ok());
    }

    #[test]
    fn rejects_non_tss_prefix() {
        let mut rule = sample_valid_rule();
        rule.id = "SEC-DB-001".to_string();
        assert!(validate_rule(&rule, Path::new("rule.yaml")).is_err());
    }

    #[test]
    fn rejects_automated_rule_without_detection_logic() {
        let mut rule = sample_valid_rule();
        rule.detection.rule_file = None;
        rule.detection.pattern = None;
        assert!(validate_rule(&rule, Path::new("rule.yaml")).is_err());
    }

    #[test]
    fn rejects_rule_without_standards_reference() {
        let mut rule = sample_valid_rule();
        rule.standards = StandardsReference::default();
        assert!(validate_rule(&rule, Path::new("rule.yaml")).is_err());
    }
}
