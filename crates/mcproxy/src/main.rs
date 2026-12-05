#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "mcproxy", version = mcproxy::VERSION, about = "Scoped MCP security and observability proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a TOML configuration file and report every error with its path.
    #[command(name = "check-config")]
    CheckConfig {
        /// Path to the TOML configuration file.
        file: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { file } => match mcproxy::config::load_file(&file) {
            Ok(_) => {
                println!("config ok: {}", file.display());
                ExitCode::SUCCESS
            }
            Err(errors) => {
                for err in errors {
                    eprintln!("{err}");
                }
                ExitCode::FAILURE
            }
        },
    }
}
