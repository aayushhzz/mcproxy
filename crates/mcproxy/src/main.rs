#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mcproxy::policy::{EvalContext, PolicyEngine};
use serde_json::Value;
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
    /// Policy inspection commands.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Dry-run a tool call against policy and print the decision with rule IDs.
    Explain {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Caller agent_id.
        #[arg(long)]
        agent: String,
        /// Namespaced tool name (e.g. fs__read_file).
        #[arg(long)]
        tool: String,
        /// JSON object of tool arguments.
        #[arg(long, default_value = "{}")]
        args: String,
        /// Simulate a tainted run.
        #[arg(long, default_value_t = false)]
        tainted: bool,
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
        Command::Policy { action } => match action {
            PolicyCommand::Explain {
                config,
                agent,
                tool,
                args,
                tainted,
            } => {
                let cfg = match mcproxy::config::load_file(&config) {
                    Ok(c) => c,
                    Err(errors) => {
                        for err in errors {
                            eprintln!("{err}");
                        }
                        return ExitCode::FAILURE;
                    }
                };
                let engine = match PolicyEngine::from_config(&cfg) {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                };
                let args_val: Value = match serde_json::from_str(&args) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("invalid --args JSON: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let ctx = EvalContext {
                    run_tainted: tainted,
                    taint_labels: Vec::new(),
                };
                let decision = engine.evaluate(&agent, &tool, &args_val, &ctx);
                match serde_json::to_string_pretty(&decision) {
                    Ok(s) => {
                        println!("{s}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("failed to serialize decision: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
    }
}
