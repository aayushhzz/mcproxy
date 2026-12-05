#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tokio::io::BufReader;

#[derive(Parser)]
#[command(
    name = "mcproxy",
    version = mcproxy::VERSION,
    about = "Scoped MCP security and observability proxy"
)]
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
    /// Run mcproxy as a stdio MCP server launched by a host.
    Stdio {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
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
        Command::Stdio { config } => {
            let cfg = match mcproxy::config::load_file(&config) {
                Ok(c) => c,
                Err(errors) => {
                    for err in errors {
                        eprintln!("{err}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let rt = match tokio::runtime::Runtime::new() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("failed to start runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            rt.block_on(async move {
                let server = match mcproxy::transport::stdio::StdioServer::new(cfg).await {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                };
                let stdin = BufReader::new(tokio::io::stdin());
                let stdout = tokio::io::stdout();
                if let Err(e) = server.serve(stdin, stdout).await {
                    eprintln!("stdio server error: {e}");
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            })
        }
    }
}
