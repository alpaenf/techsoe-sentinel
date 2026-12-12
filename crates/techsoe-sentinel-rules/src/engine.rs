use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use techsoe_sentinel_core::{Language, RuleCategory, Severity};

use crate::error::{Result, RuleError};
use crate::schema::SecurityRule;
use crate::validator::validate_rule;

/// Current TechSoe Sentinel built-in ruleset version.
pub const RULESET_VERSION: &str = "0.1.0";

/// Filtering criteria when querying rules from the engine.
#[derive(Debug, Default, Clone)]
pub struct RuleFilter {
    pub language: Option<Language>,
    pub category: Option<RuleCategory>,
    pub min_severity: Option<Severity>,
    pub automated_only: bool,
}

/// Loads, validates, indexes, and queries TechSoe Sentinel YAML security rules.
#[derive(Debug, Default, Clone)]
pub struct RuleEngine {
    rules: Vec<SecurityRule>,
}

impl RuleEngine {
    /// Loads and validates all YAML rule files recursively from a single directory or file.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        Self::load_from_paths(&[path.to_path_buf()], &[])
    }

    /// Loads and validates YAML rules from one or more directories/files while skipping disabled rule IDs.
    pub fn load_from_paths(paths: &[PathBuf], disabled_ids: &[String]) -> Result<Self> {
        let disabled: HashSet<String> = disabled_ids
            .iter()
            .map(|id| id.trim().to_ascii_uppercase())
            .collect();

        let mut rules = Vec::new();
        let mut seen_ids: HashMap<String, PathBuf> = HashMap::new();

        for root in paths {
            if !root.exists() {
                return Err(RuleError::PathNotFound(root.clone()));
            }

            if root.is_file() {
                Self::load_single_file(root, &disabled, &mut seen_ids, &mut rules)?;
                continue;
            }

            let mut file_paths = Vec::new();
            let walker = WalkBuilder::new(root)
                .hidden(false)
                .git_ignore(false)
                .build();

            for entry in walker.flatten() {
                let path = entry.path();
                if path.is_file() && is_yaml_file(path) {
                    file_paths.push(path.to_path_buf());
                }
            }
            file_paths.sort();

            for file_path in file_paths {
                Self::load_single_file(&file_path, &disabled, &mut seen_ids, &mut rules)?;
            }
        }

        rules.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Self { rules })
    }

    fn load_single_file(
        file_path: &Path,
        disabled: &HashSet<String>,
        seen_ids: &mut HashMap<String, PathBuf>,
        rules: &mut Vec<SecurityRule>,
    ) -> Result<()> {
        let raw = fs::read_to_string(file_path).map_err(|source| RuleError::Io {
            path: file_path.to_path_buf(),
            source,
        })?;

        let mut rule: SecurityRule =
            serde_yaml_ng::from_str(&raw).map_err(|source| RuleError::YamlParse {
                path: file_path.to_path_buf(),
                source,
            })?;

        validate_rule(&rule, file_path)?;

        let normalized_id = rule.id.to_ascii_uppercase();
        if let Some(first_path) = seen_ids.get(&normalized_id) {
            return Err(RuleError::DuplicateRuleId {
                rule_id: rule.id,
                first: first_path.clone(),
                second: file_path.to_path_buf(),
            });
        }
        seen_ids.insert(normalized_id.clone(), file_path.to_path_buf());

        if disabled.contains(&normalized_id) {
            return Ok(());
        }

        rule.source_path = Some(file_path.to_path_buf());
        rules.push(rule);
        Ok(())
    }

    /// Returns all loaded rules sorted by ID.
    pub fn all(&self) -> &[SecurityRule] {
        &self.rules
    }

    /// Returns the total number of loaded rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Finds a rule by its ID (case-insensitive).
    pub fn get_by_id(&self, id: &str) -> Option<&SecurityRule> {
        let needle = id.trim();
        self.rules
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(needle))
    }

    /// Filters rules by language, category, minimum severity, and automation flag.
    pub fn filter(&self, filter: &RuleFilter) -> Vec<&SecurityRule> {
        self.rules
            .iter()
            .filter(|rule| {
                if let Some(lang) = filter.language {
                    if !rule.languages.contains(&lang) {
                        return false;
                    }
                }
                if let Some(category) = filter.category {
                    if rule.category != category {
                        return false;
                    }
                }
                if let Some(min_sev) = filter.min_severity {
                    if rule.severity < min_sev {
                        return false;
                    }
                }
                !filter.automated_only || rule.detection.automated
            })
            .collect()
    }

    /// Returns rules applicable to at least one of the given detected languages.
    pub fn matching_languages(&self, languages: &[Language]) -> Vec<&SecurityRule> {
        if languages.is_empty() {
            return self.rules.iter().collect();
        }
        self.rules
            .iter()
            .filter(|rule| rule.languages.iter().any(|l| languages.contains(l)))
            .collect()
    }

    pub fn ruleset_version(&self) -> &'static str {
        RULESET_VERSION
    }
}

fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("yaml") | Some("yml")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const RULE_A: &str = r#"
id: TSS-DB-001
title: SQL Injection Prevention
category: database-security
severity: critical
confidence: high
languages:
  - php
  - python
standards:
  owasp_asvs: "5.0.0"
  cwe: "CWE-89"
description: Detect unsafe SQL queries built from untrusted user input.
detection:
  engine: semgrep
  rule_file: sql-injection.yaml
remediation:
  strategy: parameterized-query
  instruction: Replace string interpolation with prepared statements.
verification:
  required: true
  regression_test: true
"#;

    const RULE_B: &str = r#"
id: TSS-SEC-001
title: Hardcoded Credentials Detection
category: secret-management
severity: high
confidence: high
languages:
  - javascript
  - typescript
standards:
  owasp_top10: "2021-A07"
  cwe: "CWE-798"
description: Detect hardcoded secrets and API keys in source files.
detection:
  engine: gitleaks
  rule_file: gitleaks.toml
remediation:
  strategy: secret-manager
  instruction: Move secrets to environment variables or a secret manager.
verification:
  required: true
  regression_test: true
"#;

    #[test]
    fn loads_filters_and_explains_rules() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("database")).unwrap();
        fs::create_dir_all(dir.path().join("secrets")).unwrap();
        fs::write(dir.path().join("database/sql.yaml"), RULE_A).unwrap();
        fs::write(dir.path().join("secrets/creds.yaml"), RULE_B).unwrap();

        let engine = RuleEngine::load_from_path(dir.path()).unwrap();
        assert_eq!(engine.len(), 2);
        assert!(engine.get_by_id("tss-db-001").is_some());

        let php_rules = engine.filter(&RuleFilter {
            language: Some(Language::Php),
            ..Default::default()
        });
        assert_eq!(php_rules.len(), 1);
        assert_eq!(php_rules[0].id, "TSS-DB-001");

        let critical_only = engine.filter(&RuleFilter {
            min_severity: Some(Severity::Critical),
            ..Default::default()
        });
        assert_eq!(critical_only.len(), 1);
    }

    #[test]
    fn detects_duplicate_rule_ids() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("one.yaml"), RULE_A).unwrap();
        fs::write(dir.path().join("two.yaml"), RULE_A).unwrap();

        let result = RuleEngine::load_from_path(dir.path());
        assert!(matches!(result, Err(RuleError::DuplicateRuleId { .. })));
    }

    #[test]
    fn respects_disabled_rule_ids() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("one.yaml"), RULE_A).unwrap();
        fs::write(dir.path().join("two.yaml"), RULE_B).unwrap();

        let engine =
            RuleEngine::load_from_paths(&[dir.path().to_path_buf()], &["TSS-DB-001".to_string()])
                .unwrap();
        assert_eq!(engine.len(), 1);
        assert_eq!(engine.all()[0].id, "TSS-SEC-001");
    }
}
