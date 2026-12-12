use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "techsoe-sentinel",
    version,
    about = "TechSoe Sentinel — Security Scanner & AI Remediation Toolkit",
    long_about = "TechSoe Sentinel — Security Scanner & AI Remediation Toolkit\nA Security Product by TechSoe (https://techsoe.com)\nDetect Vulnerabilities. Fix Securely. Verify Everything."
)]
pub struct Cli {
    /// Hide the TechSoe Sentinel startup banner
    #[arg(long, global = true)]
    pub no_banner: bool,

    /// Path to a custom techsoe-sentinel.yaml configuration file
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Enable verbose diagnostic logging
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a techsoe-sentinel.yaml configuration file in the project
    Init(InitArgs),

    /// Discover project files and scan source code for vulnerabilities
    Scan(ScanArgs),

    /// Explain a security vulnerability rule by ID (e.g. TSS-DB-001)
    Explain(ExplainArgs),

    /// Generate AI remediation instructions for a coding agent
    Remediate(RemediateArgs),

    /// Re-scan and verify previously remediated vulnerabilities
    Verify(VerifyArgs),

    /// Export a structured security report
    Report(ReportArgs),

    /// Launch the local web dashboard (http://localhost:3000) synced with terminal results
    Dashboard(DashboardArgs),

    /// Manage and inspect security rules
    Rules(RulesArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Target project directory (defaults to current directory)
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Overwrite an existing techsoe-sentinel.yaml file
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Target directory or file to scan
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Restrict scanning to a specific language (php, javascript, typescript, python)
    #[arg(short, long)]
    pub language: Option<String>,

    /// Path to security rules directory (overrides config)
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Path to scanner integrations directory (defaults to ./integrations)
    #[arg(long)]
    pub integrations: Option<PathBuf>,

    /// Output format for scan results
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional file path to write the rendered report
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Override fail-on-severity threshold (informational, low, medium, high, critical)
    #[arg(long)]
    pub fail_on: Option<String>,

    /// Launch the local web dashboard after scanning
    #[arg(long)]
    pub dashboard: bool,

    /// Port for the local web dashboard when --dashboard is used
    #[arg(long, default_value_t = 3000)]
    pub port: u16,

    /// Automatically open the browser when --dashboard is used
    #[arg(long)]
    pub open: bool,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Security rule ID to explain (e.g., TSS-DB-001)
    pub rule_id: String,

    /// Path to security rules directory
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Output rule explanation as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RemediateArgs {
    /// Target AI coding agent format
    #[arg(long, value_enum, default_value_t = AgentTarget::Universal)]
    pub agent: AgentTarget,

    /// Remediation operating mode (overrides config)
    #[arg(long, value_enum)]
    pub mode: Option<RemediationModeArg>,

    /// Path to a scan report JSON file (defaults to .techsoe-sentinel/reports/latest-scan.json)
    #[arg(short, long)]
    pub input: Option<PathBuf>,

    /// Path to security rules directory (overrides config)
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Restrict remediation instructions to a specific rule ID (e.g., TSS-DB-001)
    #[arg(long)]
    pub rule: Option<String>,

    /// Minimum finding severity to include (informational, low, medium, high, critical)
    #[arg(short, long)]
    pub severity: Option<String>,

    /// Output structured remediation plan as JSON
    #[arg(long)]
    pub json: bool,

    /// Optional output file path to write remediation instructions
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RemediationModeArg {
    Suggest,
    Assisted,
    Autonomous,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Target directory to re-scan for verification
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Baseline scan report to compare against (defaults to .techsoe-sentinel/reports/latest-scan.json)
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Restrict re-scanning to a specific language
    #[arg(short, long)]
    pub language: Option<String>,

    /// Path to security rules directory (overrides config)
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Path to scanner integrations directory (defaults to ./integrations)
    #[arg(long)]
    pub integrations: Option<PathBuf>,

    /// Optional explicit regression test command to execute (e.g., "cargo test" or "pytest")
    #[arg(long)]
    pub test_cmd: Option<String>,

    /// Output format for the verification report
    #[arg(long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file path for the verification report
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Display recorded remediation/verification history instead of running a new verification
    #[arg(long)]
    pub history: bool,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Report output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    pub format: OutputFormat,

    /// Input JSON scan report (defaults to .techsoe-sentinel/reports/latest-scan.json)
    #[arg(short, long)]
    pub input: Option<PathBuf>,

    /// Optional output file path
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DashboardArgs {
    /// Port to serve the local dashboard on
    #[arg(short, long, default_value_t = 3000)]
    pub port: u16,

    /// Bind host address (defaults to 127.0.0.1 for local-only safety)
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,

    /// Path to security rules directory (overrides config)
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Automatically open the dashboard in your default web browser
    #[arg(long)]
    pub open: bool,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub command: RulesSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RulesSubcommand {
    /// List available security rules
    List(RulesListArgs),

    /// Validate all YAML security rules against the TechSoe Sentinel schema
    Validate(RulesValidateArgs),

    /// Check for and update the security ruleset
    Update,
}

#[derive(Debug, Args)]
pub struct RulesListArgs {
    /// Filter rules by programming language
    #[arg(short, long)]
    pub language: Option<String>,

    /// Filter rules by security category
    #[arg(short, long)]
    pub category: Option<String>,

    /// Filter rules by minimum severity (informational, low, medium, high, critical)
    #[arg(short, long)]
    pub severity: Option<String>,

    /// Path to security rules directory
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Output rules list as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RulesValidateArgs {
    /// Path to security rules directory
    #[arg(long)]
    pub rules: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentTarget {
    Universal,
    Codex,
    Cursor,
    #[value(name = "claude-code")]
    ClaudeCode,
    Antigravity,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_core_mvp_commands() {
        let cli = Cli::try_parse_from(["techsoe-sentinel", "init"]).unwrap();
        assert!(matches!(cli.command, Commands::Init(_)));

        let cli = Cli::try_parse_from([
            "techsoe-sentinel",
            "scan",
            ".",
            "--language",
            "php",
            "--format",
            "json",
        ])
        .unwrap();
        match cli.command {
            Commands::Scan(args) => {
                assert_eq!(args.language.as_deref(), Some("php"));
                assert_eq!(args.format, OutputFormat::Json);
            }
            _ => panic!("expected Scan command"),
        }

        let cli = Cli::try_parse_from(["techsoe-sentinel", "explain", "TSS-DB-001"]).unwrap();
        assert!(matches!(cli.command, Commands::Explain(_)));

        let cli =
            Cli::try_parse_from(["techsoe-sentinel", "remediate", "--agent", "codex"]).unwrap();
        assert!(matches!(cli.command, Commands::Remediate(_)));

        let cli = Cli::try_parse_from(["techsoe-sentinel", "verify"]).unwrap();
        assert!(matches!(cli.command, Commands::Verify(_)));

        let cli = Cli::try_parse_from(["techsoe-sentinel", "report", "--format", "json"]).unwrap();
        assert!(matches!(cli.command, Commands::Report(_)));

        let cli = Cli::try_parse_from(["techsoe-sentinel", "rules", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Rules(RulesArgs {
                command: RulesSubcommand::List(_)
            })
        ));

        let cli = Cli::try_parse_from(["techsoe-sentinel", "dashboard", "--port", "3000"]).unwrap();
        assert!(matches!(cli.command, Commands::Dashboard(_)));
    }
}
