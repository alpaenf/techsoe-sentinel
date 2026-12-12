use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use techsoe_sentinel_core::{
    discover_project, DiscoveryOptions, Language, RemediationMode, ScanOutcome, SentinelConfig,
    Severity, VerificationStatus, DEFAULT_CONFIG_FILENAME, LATEST_REPORT_FILENAME,
};
use techsoe_sentinel_dashboard::{DashboardConfig, DashboardServer};
use techsoe_sentinel_remediation::{
    generate_remediation_plan, render_for_agent, render_plan_json, save_remediation_output,
    AiAgent, RemediationOptions,
};
use techsoe_sentinel_report::{
    load_report_json, render_json, render_sarif, render_terminal, save_report_json,
};
use techsoe_sentinel_rules::{RuleEngine, RuleFilter, RULESET_VERSION};
use techsoe_sentinel_scanners::{ScannerContext, ScannerOrchestrator};
use techsoe_sentinel_verification::{
    append_history, load_history, render_verification_json, render_verification_terminal,
    run_regression_command, save_verification_report, verify_with_orchestrator,
    RegressionTestResult, LATEST_VERIFICATION_FILENAME, VERIFICATION_HISTORY_FILENAME,
};

use crate::cli::{
    AgentTarget, DashboardArgs, ExplainArgs, InitArgs, OutputFormat, RemediateArgs,
    RemediationModeArg, ReportArgs, RulesArgs, RulesListArgs, RulesSubcommand, RulesValidateArgs,
    ScanArgs, VerifyArgs,
};

/// Exit code convention for CI/CD and terminal safety (PRD Section 14.3):
/// - `0`: Clean scan (or findings strictly below threshold with all enabled scanners succeeding)
/// - `1`: Security findings met or exceeded fail-on-severity threshold
/// - `2`: Incomplete scan (one or more enabled scanners failed or were unavailable)
pub type CommandExitCode = i32;

pub fn handle_init(args: InitArgs) -> Result<CommandExitCode> {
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

    Ok(0)
}

pub fn handle_scan(args: ScanArgs, config_override: Option<&Path>) -> Result<CommandExitCode> {
    let (config, _config_source) = load_config(&args.path, config_override)?;

    let language_filter = match args.language.as_deref() {
        Some(raw) => Some(raw.parse::<Language>()?),
        None => None,
    };

    let fail_threshold = match args.fail_on.as_deref() {
        Some(raw) => Some(raw.parse::<Severity>()?),
        None => config.scan.fail_on_severity,
    };

    let discovery_opts = DiscoveryOptions {
        exclude_patterns: config.scan.exclude.clone(),
        language_filter,
        respect_gitignore: config.scan.respect_gitignore,
        max_file_size_bytes: config.scan.max_file_size_kb * 1024,
    };

    let discovery = discover_project(&args.path, &discovery_opts)?;

    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let rule_engine = load_rules_if_present(&rule_paths, &config.rules.disabled)?;
    let integrations_dir = resolve_integrations_dir(args.integrations.as_deref());

    let ctx = ScannerContext {
        target_path: &args.path,
        config: &config,
        discovery: &discovery,
        rule_engine: &rule_engine,
        integrations_dir: &integrations_dir,
        language_filter,
    };

    let orchestrator = ScannerOrchestrator::with_mvp_adapters();
    let report = orchestrator.run(&ctx, env!("CARGO_PKG_VERSION"));

    // Persist latest structured JSON report for `report`, `remediate`, and `verify` commands.
    let latest_report_path = config.reporting.output_dir.join(LATEST_REPORT_FILENAME);
    if let Err(err) = save_report_json(&report, &latest_report_path) {
        tracing::warn!(error = %err, path = %latest_report_path.display(), "failed to persist latest scan report");
    }

    let rendered = match args.format {
        OutputFormat::Terminal => render_terminal(&report),
        OutputFormat::Json => render_json(&report)?,
        OutputFormat::Sarif => render_sarif(&report)?,
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(output_path, &rendered)?;
        if args.format == OutputFormat::Terminal {
            println!("{rendered}");
        }
        eprintln!("Saved report to {}", output_path.display());
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    // Enforce PRD Section 14.3: scanner failures/unavailability NEVER produce a false PASS (exit 0).
    let exit_code = if let Some(threshold) = fail_threshold {
        if report.exceeds_severity_threshold(threshold) {
            1
        } else if report.has_scanner_failures() || report.outcome == ScanOutcome::Incomplete {
            2
        } else {
            0
        }
    } else if report.has_scanner_failures() || report.outcome == ScanOutcome::Incomplete {
        2
    } else {
        0
    };

    if args.dashboard {
        let dash_cfg = DashboardConfig {
            host: "127.0.0.1".to_string(),
            port: args.port,
            report_dir: config.reporting.output_dir.clone(),
            rules_paths: rule_paths,
            disabled_rules: config.rules.disabled.clone(),
            sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
            default_mode: config.remediation.mode,
        };
        launch_dashboard(dash_cfg, args.open)?;
        return Ok(exit_code);
    }

    Ok(exit_code)
}

pub fn handle_explain(
    args: ExplainArgs,
    config_override: Option<&Path>,
) -> Result<CommandExitCode> {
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
        return Ok(0);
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

    Ok(0)
}

pub fn handle_rules(args: RulesArgs, config_override: Option<&Path>) -> Result<CommandExitCode> {
    match args.command {
        RulesSubcommand::List(list_args) => handle_rules_list(list_args, config_override),
        RulesSubcommand::Validate(val_args) => handle_rules_validate(val_args, config_override),
        RulesSubcommand::Update => {
            println!("TechSoe Sentinel Ruleset v{RULESET_VERSION}");
            println!("Remote ruleset synchronization will be added in an upcoming release.");
            println!("Local YAML rules are currently managed under ./rules/");
            Ok(0)
        }
    }
}

fn handle_rules_list(
    args: RulesListArgs,
    config_override: Option<&Path>,
) -> Result<CommandExitCode> {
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
        return Ok(0);
    }

    if matched.is_empty() {
        println!("No security rules matched the given filters.");
        return Ok(0);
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

    Ok(0)
}

fn handle_rules_validate(
    args: RulesValidateArgs,
    config_override: Option<&Path>,
) -> Result<CommandExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;
    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let engine = RuleEngine::load_from_paths(&rule_paths, &[])?;

    println!(
        "Validation passed: {} security rule(s) verified against TechSoe Sentinel schema.",
        engine.len()
    );
    Ok(0)
}

pub fn handle_remediate(
    args: RemediateArgs,
    config_override: Option<&Path>,
) -> Result<CommandExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;

    let input_path = args
        .input
        .unwrap_or_else(|| config.reporting.output_dir.join(LATEST_REPORT_FILENAME));

    let report = load_report_json(&input_path)?;

    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);
    let rule_engine = load_rules_if_present(&rule_paths, &config.rules.disabled)?;

    let agent = match args.agent {
        AgentTarget::Universal => AiAgent::Universal,
        AgentTarget::Codex => AiAgent::Codex,
        AgentTarget::Cursor => AiAgent::Cursor,
        AgentTarget::ClaudeCode => AiAgent::ClaudeCode,
        AgentTarget::Antigravity => AiAgent::Antigravity,
    };

    let mode = match args.mode {
        Some(RemediationModeArg::Suggest) => RemediationMode::Suggest,
        Some(RemediationModeArg::Assisted) => RemediationMode::Assisted,
        Some(RemediationModeArg::Autonomous) => RemediationMode::Autonomous,
        None => config.remediation.mode,
    };

    let min_severity = args.severity.as_deref().map(str::parse).transpose()?;

    let options = RemediationOptions {
        agent,
        mode,
        rule_filter: args.rule,
        min_severity,
    };

    let plan = generate_remediation_plan(&report, &rule_engine, &options);

    let rendered = if args.json {
        render_plan_json(&plan)?
    } else {
        render_for_agent(&plan)
    };

    if let Some(output_path) = &args.output {
        save_remediation_output(&rendered, output_path)?;
        eprintln!(
            "Saved {} remediation instructions ({} finding(s)) to {}",
            agent.display_name(),
            plan.total_items,
            output_path.display()
        );
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    Ok(0)
}

pub fn handle_verify(args: VerifyArgs, config_override: Option<&Path>) -> Result<CommandExitCode> {
    let (config, _) = load_config(&args.path, config_override)?;
    let history_path = config
        .reporting
        .output_dir
        .join(VERIFICATION_HISTORY_FILENAME);

    if args.history {
        let history = load_history(&history_path)?;
        if args.format == OutputFormat::Json {
            println!("{}", serde_json::to_string_pretty(&history)?);
            return Ok(0);
        }
        if history.entries.is_empty() {
            println!(
                "No verification history recorded yet. Run `techsoe-sentinel verify` after a scan."
            );
            return Ok(0);
        }
        println!(
            "{:<26} {:<20} {:<10} {:<10} {:<6} PROJECT",
            "RUN ID", "STATUS", "RESOLVED", "REMAINING", "NEW"
        );
        println!("{}", "-".repeat(90));
        for entry in &history.entries {
            let status_str = match entry.status {
                VerificationStatus::Verified => "VERIFIED",
                VerificationStatus::PartiallyVerified => "PARTIALLY_VERIFIED",
                VerificationStatus::NotResolved => "NOT_RESOLVED",
                VerificationStatus::VerificationFailed => "VERIFICATION_FAILED",
            };
            println!(
                "{:<26} {:<20} {:<10} {:<10} {:<6} {}",
                entry.run_id,
                status_str,
                entry.resolved_count,
                entry.remaining_count,
                entry.newly_introduced_count,
                entry.project_name
            );
        }
        return Ok(0);
    }

    let baseline_path = args
        .baseline
        .unwrap_or_else(|| config.reporting.output_dir.join(LATEST_REPORT_FILENAME));
    let baseline = load_report_json(&baseline_path)?;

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
    let rule_engine = load_rules_if_present(&rule_paths, &config.rules.disabled)?;
    let integrations_dir = resolve_integrations_dir(args.integrations.as_deref());

    let ctx = ScannerContext {
        target_path: &args.path,
        config: &config,
        discovery: &discovery,
        rule_engine: &rule_engine,
        integrations_dir: &integrations_dir,
        language_filter,
    };

    let regression_result = match args.test_cmd.as_deref() {
        Some(cmd) => run_regression_command(cmd, &args.path)?,
        None => RegressionTestResult::not_run(),
    };

    let orchestrator = ScannerOrchestrator::with_mvp_adapters();
    let verification = verify_with_orchestrator(
        &baseline,
        &orchestrator,
        &ctx,
        env!("CARGO_PKG_VERSION"),
        regression_result,
    );

    let latest_ver_path = config
        .reporting
        .output_dir
        .join(LATEST_VERIFICATION_FILENAME);
    if let Err(err) = save_verification_report(&verification, &latest_ver_path) {
        tracing::warn!(error = %err, path = %latest_ver_path.display(), "failed to persist latest verification report");
    }
    if let Err(err) = append_history(&verification, &history_path) {
        tracing::warn!(error = %err, path = %history_path.display(), "failed to append verification history");
    }

    let rendered = match args.format {
        OutputFormat::Terminal => render_verification_terminal(&verification),
        OutputFormat::Json => render_verification_json(&verification)?,
        OutputFormat::Sarif => {
            return Err(anyhow!(
                "SARIF output is not supported for verify; use --format terminal or --format json"
            ));
        }
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(output_path, &rendered)?;
        if args.format == OutputFormat::Terminal {
            println!("{rendered}");
        }
        eprintln!("Saved verification report to {}", output_path.display());
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    let exit_code = match verification.status {
        VerificationStatus::Verified => 0,
        VerificationStatus::PartiallyVerified | VerificationStatus::NotResolved => 1,
        VerificationStatus::VerificationFailed => 2,
    };

    Ok(exit_code)
}

pub fn handle_report(args: ReportArgs, config_override: Option<&Path>) -> Result<CommandExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;

    let input_path = args
        .input
        .unwrap_or_else(|| config.reporting.output_dir.join(LATEST_REPORT_FILENAME));

    let report = load_report_json(&input_path)?;

    let rendered = match args.format {
        OutputFormat::Json => render_json(&report)?,
        OutputFormat::Terminal => render_terminal(&report),
        OutputFormat::Sarif => render_sarif(&report)?,
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(output_path, &rendered)?;
        eprintln!("Exported report to {}", output_path.display());
    } else {
        print!("{rendered}");
        if !rendered.ends_with('\n') {
            println!();
        }
    }

    Ok(0)
}

pub fn handle_dashboard(
    args: DashboardArgs,
    config_override: Option<&Path>,
) -> Result<CommandExitCode> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (config, _) = load_config(&cwd, config_override)?;
    let rule_paths = resolve_rule_paths(args.rules.as_deref(), &config);

    let dash_cfg = DashboardConfig {
        host: args.host,
        port: args.port,
        report_dir: config.reporting.output_dir,
        rules_paths: rule_paths,
        disabled_rules: config.rules.disabled,
        sentinel_version: env!("CARGO_PKG_VERSION").to_string(),
        default_mode: config.remediation.mode,
    };

    launch_dashboard(dash_cfg, args.open)?;
    Ok(0)
}

fn launch_dashboard(config: DashboardConfig, open_browser: bool) -> Result<()> {
    let report_dir_display = config.report_dir.display().to_string();
    let server = DashboardServer::bind(config)?;
    let url = server.display_url();

    println!("TechSoe Sentinel Local Dashboard is running:");
    println!("  URL        : {url}");
    println!("  Sync Dir   : {report_dir_display}");
    println!(
        "  Auto-Sync  : Active (re-run `techsoe-sentinel scan .` or `verify` in another terminal)"
    );
    println!("  Privacy    : Localhost-only — no source code is sent to external servers");
    println!("\nPress Ctrl+C to stop the dashboard.");

    if open_browser {
        try_open_browser(&url);
    }

    server.serve_forever()?;
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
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

    let existing_configured: Vec<PathBuf> = config
        .rules
        .paths
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    if !existing_configured.is_empty() {
        return existing_configured;
    }

    if let Some(bundled) = locate_bundled_asset_dir("rules") {
        return vec![bundled];
    }

    if !config.rules.paths.is_empty() {
        return config.rules.paths.clone();
    }
    vec![PathBuf::from("rules")]
}

fn resolve_integrations_dir(cli_override: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_override {
        return p.to_path_buf();
    }

    let local = PathBuf::from("integrations");
    if local.exists() {
        return local;
    }

    if let Some(bundled) = locate_bundled_asset_dir("integrations") {
        return bundled;
    }

    local
}

/// Locates bundled `rules/` or `integrations/` directories relative to the installed
/// `techsoe-sentinel` executable or user home installation (`~/.techsoe-sentinel/`),
/// allowing the CLI to run seamlessly from any external project folder.
fn locate_bundled_asset_dir(folder_name: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            candidates.push(exe_dir.join(folder_name));
            if let Some(parent) = exe_dir.parent() {
                candidates.push(parent.join(folder_name));
                if let Some(grandparent) = parent.parent() {
                    candidates.push(grandparent.join(folder_name));
                }
            }
        }
    }

    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let base = PathBuf::from(home).join(".techsoe-sentinel");
        candidates.push(base.join(folder_name));
        candidates.push(base.join("bin").join(folder_name));
    }

    candidates.into_iter().find(|p| p.is_dir())
}

fn load_rules_if_present(paths: &[PathBuf], disabled: &[String]) -> Result<RuleEngine> {
    let existing: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.is_empty() {
        return Ok(RuleEngine::default());
    }
    Ok(RuleEngine::load_from_paths(&existing, disabled)?)
}
