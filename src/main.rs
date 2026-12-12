mod cli;
mod commands;

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use techsoe_sentinel_core::branding::CLI_BANNER;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Commands, OutputFormat, RulesArgs, RulesSubcommand};

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();

    init_logging(cli.verbose);
    tracing::debug!(?cli, "parsed CLI arguments");

    if should_print_banner(&cli) {
        println!("{CLI_BANNER}\n");
    }

    let config_path = cli.config.as_deref();

    match cli.command {
        Commands::Init(args) => commands::handle_init(args),
        Commands::Scan(args) => commands::handle_scan(args, config_path),
        Commands::Explain(args) => commands::handle_explain(args, config_path),
        Commands::Remediate(args) => commands::handle_remediate(args, config_path),
        Commands::Verify(args) => commands::handle_verify(args, config_path),
        Commands::Report(args) => commands::handle_report(args, config_path),
        Commands::Dashboard(args) => commands::handle_dashboard(args, config_path),
        Commands::Rules(args) => commands::handle_rules(args, config_path),
    }
}

fn init_logging(verbose: bool) {
    let default_level = if verbose { "debug" } else { "warn" };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn should_print_banner(cli: &Cli) -> bool {
    if cli.no_banner {
        return false;
    }
    match &cli.command {
        Commands::Scan(args) => args.format == OutputFormat::Terminal,
        Commands::Verify(args) => args.format == OutputFormat::Terminal,
        Commands::Report(args) => args.format == OutputFormat::Terminal,
        Commands::Remediate(args) => !args.json,
        Commands::Explain(args) => !args.json,
        Commands::Rules(RulesArgs {
            command: RulesSubcommand::List(args),
        }) => !args.json,
        _ => true,
    }
}
