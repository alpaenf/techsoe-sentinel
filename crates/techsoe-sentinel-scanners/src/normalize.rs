use std::path::{Path, PathBuf};

use techsoe_sentinel_core::Finding;
use techsoe_sentinel_rules::RuleEngine;

/// Computes a deterministic 64-bit FNV-1a fingerprint ID for finding deduplication
/// and cross-scan comparison (Phase 4 verification).
pub fn compute_fingerprint(
    rule_id: &str,
    path: &Path,
    start_line: u32,
    scanner: &str,
) -> String {
    let normalized_path = path.to_string_lossy().replace('\\', "/");
    let input = format!(
        "{}|{}|{}|{}",
        rule_id.to_ascii_uppercase(),
        normalized_path,
        start_line,
        scanner.to_ascii_lowercase()
    );

    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }

    format!("tss-f-{hash:016x}")
}

/// Converts a finding path to a clean path relative to `target_root` when possible.
pub fn normalize_relative_path(raw_path: &Path, target_root: &Path) -> PathBuf {
    if let Ok(rel) = raw_path.strip_prefix(target_root) {
        return rel.to_path_buf();
    }
    if let (Ok(canon_raw), Ok(canon_root)) = (raw_path.canonicalize(), target_root.canonicalize()) {
        if let Ok(rel) = canon_raw.strip_prefix(&canon_root) {
            return rel.to_path_buf();
        }
    }
    raw_path.to_path_buf()
}

/// Masks a raw secret so sensitive credentials are never printed in full (PRD Section 14.4).
pub fn redact_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let len = chars.len();
    if len == 0 {
        return "[REDACTED]".to_string();
    }
    if len <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[len - 2..].iter().collect();
    format!("{prefix}****{suffix}")
}

/// Redacts occurrences of `secret` inside a code evidence line.
pub fn redact_line_with_secret(line: &str, secret: &str) -> String {
    let trimmed_secret = secret.trim();
    if trimmed_secret.is_empty() {
        return "[REDACTED]".to_string();
    }
    let masked = redact_secret(trimmed_secret);
    if line.contains(trimmed_secret) {
        line.replace(trimmed_secret, &masked)
    } else {
        masked
    }
}

/// Attempts to extract a canonical `TSS-<AREA>-<NNN>` rule ID from an external scanner check ID.
pub fn extract_tss_rule_id(external_id: &str) -> Option<String> {
    let upper = external_id.to_ascii_uppercase();
    let idx = upper.find("TSS-")?;
    let tail = &upper[idx..];

    let mut parts = tail.split('-');
    let prefix = parts.next()?; // "TSS"
    let area = parts.next()?;
    let number_segment = parts.next()?;

    let digits: String = number_segment
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();

    if !area.is_empty()
        && area
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && digits.len() >= 3
    {
        Some(format!("{prefix}-{area}-{digits}"))
    } else {
        None
    }
}

/// Enriches a normalized `Finding` with authoritative TechSoe Sentinel rule metadata
/// (title, category, OWASP/CWE/NIST standards, remediation guidance) when its `rule_id`
/// matches a rule loaded in `RuleEngine`.
pub fn enrich_finding_with_rule(finding: &mut Finding, rule_engine: &RuleEngine) {
    let Some(rule) = rule_engine.get_by_id(&finding.rule_id) else {
        return;
    };

    finding.rule_id = rule.id.clone();
    finding.category = rule.category;

    if finding.title.trim().is_empty() || finding.title == finding.rule_id {
        finding.title = rule.title.clone();
    }

    if finding.standards.owasp_asvs.is_none() {
        finding.standards.owasp_asvs = rule.standards.owasp_asvs.clone();
    }
    if finding.standards.owasp_top10.is_none() {
        finding.standards.owasp_top10 = rule.standards.owasp_top10.clone();
    }
    if finding.standards.cwe.is_none() {
        finding.standards.cwe = rule.standards.cwe.clone();
    }
    if finding.standards.nist_ssdf.is_none() {
        finding.standards.nist_ssdf = rule.standards.nist_ssdf.clone();
    }

    if finding.remediation_guidance.is_none() {
        finding.remediation_guidance = Some(rule.remediation.instruction.trim().to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_long_and_short_secrets_without_leaking_values() {
        assert_eq!(redact_secret("short"), "[REDACTED]");
        let raw = "demo_token_51AbCdEfGhIjKlMnOpQrStUvWxYz";
        let masked = redact_secret(raw);
        assert_eq!(masked, "demo****Yz");
        assert!(!masked.contains("51AbCdEf"));
    }

    #[test]
    fn redacts_secret_inside_evidence_line() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let line = format!("const AWS_KEY = \"{secret}\";");
        let redacted = redact_line_with_secret(&line, secret);
        assert!(!redacted.contains(secret));
        assert!(redacted.contains("AKIA****LE"));
    }

    #[test]
    fn extracts_tss_rule_id_from_namespaced_semgrep_check_id() {
        assert_eq!(
            extract_tss_rule_id("integrations.semgrep.tss-db-001-php-sqli"),
            Some("TSS-DB-001".to_string())
        );
        assert_eq!(
            extract_tss_rule_id("TSS-XSS-001"),
            Some("TSS-XSS-001".to_string())
        );
        assert_eq!(extract_tss_rule_id("generic.rule.id"), None);
    }

    #[test]
    fn fingerprint_is_deterministic_across_path_separators() {
        let a = compute_fingerprint("TSS-DB-001", Path::new("src\\login.php"), 42, "semgrep");
        let b = compute_fingerprint("tss-db-001", Path::new("src/login.php"), 42, "SEMGREP");
        assert_eq!(a, b);
        assert!(a.starts_with("tss-f-"));
    }
}
