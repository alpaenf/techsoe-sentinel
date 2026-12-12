use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::Serialize;
use techsoe_sentinel_core::{
    discover_project, DiscoveryOptions, Language, ProjectDiscoveryReport, ScannerExecutionStatus,
    SentinelConfig, DEFAULT_CONFIG_FILENAME,
};
use techsoe_sentinel_rules::{RuleEngine, RuleFilter, RULESET_VERSION};

use crate::cli::{
    ExplainArgs, InitArgs, OutputFormat, RemediateArgs, ReportArgs, RulesArgs, RulesListArgs,
    RulesSubcommand, RulesValidateArgs, ScanArgs, VerifyArgs,
};

#[derive(Debug, Serialize)]
struct Phase1ScanSummary {
    product: &'static str,
    version: &'static str,
    ruleset_version: &'static str,
    timestamp: String,
    project_name: String,
    scanner_status: ScannerExecutionStatus,
    note: &'static str,
    discovery: ProjectDiscoveryReport,
    applicable_rules_count: usize,
    applicable_rule_ids: Vec<String>,
}

pub fn handle_init(args: InitArgs) -> Result<()> {
    let target_dir = if args.path == Path::new(".") {
        std::env::current_dir().context("failed to resolve current directory")?
    } else {
        args.path
    };

    if !target_dir.exists() {
        return Err(anyhow!(
            "target directory does not exist: {}",
            target_dir.display()
        ));
    }

    let discovery = discover_project(&target_dir, &DiscoveryOptions::default())
        .context("failed to discover project languages during init")?;

    let project_name = target_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unnamed-project");

    let config = SentinelConfig::for_project(project_name, discovery.detected_languages.clone());
    let config_path = target_dir.join(DEFAULT_CONFIG_FILENAME);
    config.save(&config_path, args.force)?;

    println!("Initialized TechSoe Sentinel configuration:");
    println!("  File     : {}", config_path.display());
    println!("  Project  : {}", config.project.name);
    if config.project.languages.is_empty() {
        println!("  Languages: (none detected yet)");
    } else {
        let langs: Vec<&str> = config
            .project
            .languages
            .iter()
            .map(Language::as_str)
            .collect();
        println!("  Languages: {}", langs.join(", "));
    }
    println!("  Privacy  : allow_external_ai = false, redact_secrets = true");

    Ok(())
}

pub fn handle_scan(args: ScanArgs, config_override: Option<&Path>) -> Result<()> {
    let (config, config_source) = load_config(&args.path, config_override)?;

    let language_filter = match args.language.as_deref() {
        Some(raw) => Some(raw.parse::<Language>()?),
        None => None,
    };

    let discovery_opts = DiscoveryOptions {
        exclude_patterns: config.scan.exclude.clone(),
        language_filter,
        respect_gitignore: config.scan.respect_gitignore,
        max_file_size_bytes: config.scan.max_file_size_kb * 1024,
    };

    let discovery = discover_project(&args.path, &discovery_opts)?;

    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let engine = load_rules_if_present(&rule_paths, &config.rules.disabled)?;

    let target_langs: Vec<Language> = match language_filter {
        Some(lang) => vec![lang],
        None => discovery.detected_languages.clone(),
    };
    let applicable_rules = engine.matching_languages(&target_langs);
    let applicable_rule_ids: Vec<String> =
        applicable_rules.iter().map(|r| r.id.clone()).collect();

    // Per PRD Section 14.3: Never report a fake PASS when scanner adapters have not executed.
    let summary = Phase1ScanSummary {
        product: "TechSoe Sentinel",
        version: env!("CARGO_PKG_VERSION"),
        ruleset_version: RULESET_VERSION,
        timestamp: Utc::now().to_rfc3339(),
        project_name: config.project.name.clone(),
        scanner_status: ScannerExecutionStatus::Skipped,
        note: "Phase 1 foundation complete (project discovery & rules engine active). External scanner adapters (Semgrep/Gitleaks) are scheduled for Phase 2.",
        discovery,
        applicable_rules_count: applicable_rules.len(),
        applicable_rule_ids,
    };

    match args.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        OutputFormat::Terminal => {
            println!("Scan Target     : {}", summary.discovery.root.display());
            println!("Project         : {}", summary.project_name);
            if let Some(src) = config_source {
                println!("Config          : {}", src.display());
            } else {
                println!("Config          : defaults (run `techsoe-sentinel init` to customize)");
            }
            println!(
                "Files Discovered: {} (skipped: {})",
                summary.discovery.total_files_discovered, summary.discovery.skipped_files
            );

            if summary.discovery.language_counts.is_empty() {
                println!("Languages       : none detected");
            } else {
                let breakdown: Vec<String> = summary
                    .discovery
                    .language_counts
                    .iter()
                    .map(|(lang, count)| format!("{lang} ({count})"))
                    .collect();
                println!("Languages       : {}", breakdown.join(", "));
            }

            println!(
                "Applicable Rules: {} (ruleset v{})",
                summary.applicable_rules_count, summary.ruleset_version
            );
            println!("Scanner Status  : SKIPPED (Phase 2 scanner adapters not yet executed — NOT a PASS)");
        }
        OutputFormat::Sarif => {
            println!("SARIF output formatting will be enabled once Phase 2 scanner findings are implemented.");
        }
    }

    Ok(())
}

pub fn handle_explain(args: ExplainArgs, config_override: Option<&Path>) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;
    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let engine = RuleEngine::load_from_paths(&rule_paths, &[])?;

    let rule = engine.get_by_id(&args.rule_id).ok_or_else(|| {
        anyhow!(
            "security rule '{}' not found in configured rules paths",
            args.rule_id
        )
    })?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(rule)?);
        return Ok(());
    }

    let langs: Vec<&str> = rule.languages.iter().map(Language::as_str).collect();
    println!("Rule ID    : {}", rule.id);
    println!("Title      : {}", rule.title);
    println!("Category   : {}", rule.category);
    println!(
        "Severity   : {} | Confidence: {}",
        rule.severity.as_str().to_uppercase(),
        rule.confidence.as_str().to_uppercase()
    );
    println!("Languages  : {}", langs.join(", "));
    println!(
        "Detection  : {} (automated: {}{})",
        rule.detection.engine,
        rule.detection.automated,
        rule.detection
            .rule_file
            .as_deref()
            .map(|f| format!(", file: {f}"))
            .unwrap_or_default()
    );

    println!("\nStandards:");
    if let Some(asvs) = &rule.standards.owasp_asvs {
        println!("  - OWASP ASVS   : {asvs}");
    }
    if let Some(top10) = &rule.standards.owasp_top10 {
        println!("  - OWASP Top 10 : {top10}");
    }
    if let Some(cwe) = &rule.standards.cwe {
        println!("  - MITRE CWE    : {cwe}");
    }
    if let Some(ssdf) = &rule.standards.nist_ssdf {
        println!("  - NIST SSDF    : {ssdf}");
    }

    println!("\nDescription:\n  {}", rule.description.trim());
    println!(
        "\nRemediation (strategy: {}):\n  {}",
        rule.remediation.strategy,
        rule.remediation.instruction.trim()
    );

    if !rule.remediation.references.is_empty() {
        println!("\nReferences:");
        for r in &rule.remediation.references {
            println!("  - {r}");
        }
    }

    println!(
        "\nVerification: required={}, regression_test={}",
        rule.verification.required, rule.verification.regression_test
    );
    for item in &rule.verification.checklist {
        println!("  [ ] {item}");
    }

    Ok(())
}

pub fn handle_rules(args: RulesArgs, config_override: Option<&Path>) -> Result<()> {
    match args.command {
        RulesSubcommand::List(list_args) => handle_rules_list(list_args, config_override),
        RulesSubcommand::Validate(val_args) => handle_rules_validate(val_args, config_override),
        RulesSubcommand::Update => {
            println!("TechSoe Sentinel Ruleset v{RULESET_VERSION}");
            println!("Remote ruleset synchronization will be added in an upcoming release.");
            println!("Local YAML rules are currently managed under ./rules/");
            Ok(())
        }
    }
}

fn handle_rules_list(args: RulesListArgs, config_override: Option<&Path>) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;
    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let engine = RuleEngine::load_from_paths(&rule_paths, &config.rules.disabled)?;

    let filter = RuleFilter {
        language: args.language.as_deref().map(str::parse).transpose()?,
        category: args.category.as_deref().map(str::parse).transpose()?,
        min_severity: args.severity.as_deref().map(str::parse).transpose()?,
        automated_only: false,
    };

    let matched = engine.filter(&filter);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&matched)?);
        return Ok(());
    }

    if matched.is_empty() {
        println!("No security rules matched the given filters.");
        return Ok(());
    }

    println!(
        "{:<14} {:<10} {:<10} {:<24} TITLE",
        "ID", "SEVERITY", "ENGINE", "CATEGORY"
    );
    println!("{}", "-".repeat(90));
    for rule in &matched {
        println!(
            "{:<14} {:<10} {:<10} {:<24} {}",
            rule.id,
            rule.severity.as_str().to_uppercase(),
            rule.detection.engine.as_str(),
            rule.category.as_str(),
            rule.title
        );
    }
    println!(
        "\nTotal: {} rule(s) (ruleset v{})",
        matched.len(),
        engine.ruleset_version()
    );

    Ok(())
}

fn handle_rules_validate(args: RulesValidateArgs, config_override: Option<&Path>) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;
    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let engine = RuleEngine::load_from_paths(&rule_paths, &[])?;

    println!(
        "Validation passed: {} security rule(s) verified against TechSoe Sentinel schema.",
        engine.len()
    );
    Ok(())
}

pub fn handle_remediate(args: RemediateArgs) -> Result<()> {
    println!(
        "AI Remediation Engine (target agent: {})",
        args.agent.as_str()
    );
    if let Some(input) = args.input {
        println!("  Input report: {}", input.display());
    }
    println!("  Status: Scheduled for Phase 3 (AI Remediation Engine).");
    Ok(())
}

pub fn handle_verify(args: VerifyArgs) -> Result<()> {
    println!("Verification Engine (target: {})", args.path.display());
    if let Some(baseline) = args.baseline {
        println!("  Baseline: {}", baseline.display());
    }
    println!("  Status: Scheduled for Phase 4 (Verification Engine).");
    Ok(())
}

pub fn handle_report(args: ReportArgs) -> Result<()> {
    println!("Security Reporting Engine (format: {:?})", args.format);
    if let Some(output) = args.output {
        println!("  Output path: {}", output.display());
    }
    println!("  Status: Scheduled for Phase 2 (Scanner & JSON Reporting).");
    Ok(())
}

fn load_config(
    project_root: &Path,
    config_override: Option<&Path>,
) -> Result<(SentinelConfig, Option<PathBuf>)> {
    if let Some(path) = config_override {
        let cfg = SentinelConfig::load(path)?;
        return Ok((cfg, Some(path.to_path_buf())));
    }
    Ok(SentinelConfig::load_or_default(project_root)?)
}

fn resolve_rule_paths(cli_override: Option<&Path>, config: &SentinelConfig) -> Vec<PathBuf> {
    if let Some(p) = cli_override {
        return vec![p.to_path_buf()];
    }
    if !config.rules.paths.is_empty() {
        return config.rules.paths.clone();
    }
    vec![PathBuf::from("rules")]
}

fn load_rules_if_present(paths: &[PathBuf], disabled: &[String]) -> Result<RuleEngine> {
    let existing: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.is_empty() {
        return Ok(RuleEngine::default());
    }
    Ok(RuleEngine::load_from_paths(&existing, disabled)?)
}
