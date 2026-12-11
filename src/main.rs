//! Command-line entry point for envshield.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

use envshield::report::ScanReport;
use envshield::rules::Severity;
use envshield::scanner::{self, ScanConfig};

#[derive(Parser)]
#[command(
    name = "envshield",
    version,
    about = "Find secrets in a working tree before they reach a remote"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a directory for secrets
    Scan(ScanArgs),
    /// List the built-in rules
    Rules,
}

#[derive(Args)]
struct ScanArgs {
    /// Directory to scan
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Emit JSON instead of text
    #[arg(long)]
    json: bool,
    /// Lowest severity that fails the run
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,
    /// Disable the entropy rule
    #[arg(long)]
    no_entropy: bool,
    /// Minimum token length for the entropy rule
    #[arg(long, default_value_t = 20)]
    entropy_min_len: usize,
    /// Minimum entropy in bits per character for the entropy rule
    #[arg(long, default_value_t = 4.5)]
    entropy_threshold: f64,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    /// Fail on high severity findings only
    High,
    /// Fail on high and low severity findings
    Low,
    /// Never fail on findings
    None,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("envshield: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Scan(args) => run_scan(&args),
        Command::Rules => {
            let rules = envshield::rules::RuleSet::builtin().context("compiling rules")?;
            for id in rules.ids() {
                println!("{id}");
            }
            Ok(0)
        }
    }
}

fn run_scan(args: &ScanArgs) -> Result<u8> {
    let config = ScanConfig {
        entropy_min_len: args.entropy_min_len,
        entropy_threshold: args.entropy_threshold,
        entropy_enabled: !args.no_entropy,
    };
    let report: ScanReport = scanner::scan(&args.path, &config)
        .with_context(|| format!("scanning {}", args.path.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.text());
    }
    let failed = match args.fail_on {
        FailOn::None => false,
        FailOn::Low => !report.findings.is_empty(),
        FailOn::High => report.count_at_least(Severity::High) > 0,
    };
    Ok(u8::from(failed))
}
