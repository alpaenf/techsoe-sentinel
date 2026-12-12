use std::fs;
use std::path::PathBuf;

use techsoe_sentinel_core::{
    discover_project, DiscoveryOptions, Language, SentinelConfig, Severity, DEFAULT_CONFIG_FILENAME,
};
use techsoe_sentinel_rules::{RuleEngine, RuleFilter};
use tempfile::tempdir;

#[test]
fn repository_rules_directory_loads_and_validates_cleanly() {
    let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules");
    let engine = RuleEngine::load_from_path(&rules_dir)
        .expect("all repository YAML security rules must pass schema validation");

    assert!(
        engine.len() >= 30,
        "expected at least 30 MVP rules in rules/ (PRD Section 3.2), found {}",
        engine.len()
    );

    let sql_rule = engine
        .get_by_id("TSS-DB-001")
        .expect("TSS-DB-001 must exist in starter ruleset");
    assert_eq!(sql_rule.severity, Severity::Critical);
    assert!(sql_rule.languages.contains(&Language::Php));
    assert_eq!(sql_rule.standards.cwe.as_deref(), Some("CWE-89"));
}

#[test]
fn end_to_end_init_discovery_and_rule_matching() {
    let project = tempdir().unwrap();
    fs::create_dir_all(project.path().join("src")).unwrap();
    fs::create_dir_all(project.path().join("node_modules/fake")).unwrap();

    fs::write(
        project.path().join("src/login.php"),
        "<?php $u = $_GET['u'];",
    )
    .unwrap();
    fs::write(project.path().join("src/api.py"), "def handler(): pass").unwrap();
    fs::write(
        project.path().join("node_modules/fake/dep.js"),
        "var a = 1;",
    )
    .unwrap();

    let discovery = discover_project(project.path(), &DiscoveryOptions::default()).unwrap();
    assert_eq!(discovery.total_files_discovered, 2);
    assert_eq!(
        discovery.detected_languages,
        vec![Language::Php, Language::Python]
    );

    let cfg = SentinelConfig::for_project("sample-web", discovery.detected_languages.clone());
    let cfg_path = project.path().join(DEFAULT_CONFIG_FILENAME);
    cfg.save(&cfg_path, false).unwrap();

    let loaded_cfg = SentinelConfig::load(&cfg_path).unwrap();
    assert_eq!(loaded_cfg.project.name, "sample-web");
    assert!(!loaded_cfg.remediation.allow_external_ai);

    let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules");
    let engine = RuleEngine::load_from_path(&rules_dir).unwrap();
    let matched = engine.matching_languages(&loaded_cfg.project.languages);
    assert!(!matched.is_empty());

    let high_plus = engine.filter(&RuleFilter {
        language: Some(Language::Php),
        min_severity: Some(Severity::High),
        automated_only: true,
        ..Default::default()
    });
    assert!(!high_plus.is_empty());
}
