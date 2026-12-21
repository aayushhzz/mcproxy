#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use mcproxy::auth::mint_hs256_token;
use mcproxy::backend::{BackendRegistry, namespace_tool};
use mcproxy::config::SecurityProfile;
use mcproxy::home;
use mcproxy::pin::{Lockfile, canonical_tool_metadata, diff_tool_metadata, pin_hash};
use mcproxy::policy::{EvalContext, PolicyEngine};
use mcproxy::protect;
use mcproxy::scan::{has_high_finding, scan_tool_metadata};
use serde_json::{Value, json};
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
        /// Optional path to mcproxy.lock.
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
    },
    /// Policy inspection commands.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
    },
    /// Tool schema pin management (FR-PIN-7).
    Pins {
        #[command(subcommand)]
        action: PinsCommand,
    },
    /// Run mcproxy as a Streamable HTTP server (FR-CFG-4).
    Serve {
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Optional path to mcproxy.lock.
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
    },
    /// Dev-only JWT helper commands (FR-CFG-4).
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
    /// Human-in-the-loop approval CLI (FR-HITL-3, FR-CFG-4).
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCommand,
    },
    /// Audit log verification (FR-AUD-2, FR-CFG-4).
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
    /// Wrap one MCP server (stdio command or HTTP URL) with secure defaults and run stdio front.
    Protect {
        #[arg(long, value_parser = parse_security_profile, default_value = "standard")]
        profile: SecurityProfile,
        /// Remote MCP server URL (Streamable HTTP backend).
        #[arg(long, conflicts_with = "command")]
        url: Option<String>,
        /// TOML config path (default: ~/.mcproxy/config.toml or $MCPROXY_HOME/config.toml).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Lockfile path (default alongside config home).
        #[arg(long)]
        lockfile: Option<PathBuf>,
        /// Command and arguments for the wrapped stdio MCP server (after `--`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Import MCP settings from supported clients into ~/.mcproxy/config.toml and rewrite clients.
    Init {
        #[arg(long, value_parser = parse_security_profile, default_value = "standard")]
        profile: SecurityProfile,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

fn parse_security_profile(raw: &str) -> Result<SecurityProfile, String> {
    match raw {
        "minimal" => Ok(SecurityProfile::Minimal),
        "standard" => Ok(SecurityProfile::Standard),
        "strict" => Ok(SecurityProfile::Strict),
        other => Err(format!(
            "unknown profile '{other}' (expected minimal, standard, or strict)"
        )),
    }
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify the SHA-256 hash chain of an audit JSONL file.
    Verify {
        /// Path to the JSONL audit file.
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ApprovalsCommand {
    /// List pending approvals from the admin API.
    List {
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        admin_url: String,
        #[arg(long, default_value = "MCPROXY_ADMIN_TOKEN")]
        token_env: String,
    },
    /// Show one pending approval by ID.
    Show {
        id: String,
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        admin_url: String,
        #[arg(long, default_value = "MCPROXY_ADMIN_TOKEN")]
        token_env: String,
    },
    /// Approve a pending call.
    Approve {
        id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value_t = false)]
        remember_run: bool,
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        admin_url: String,
        #[arg(long, default_value = "MCPROXY_ADMIN_TOKEN")]
        token_env: String,
    },
    /// Deny a pending call.
    Deny {
        id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:8788")]
        admin_url: String,
        #[arg(long, default_value = "MCPROXY_ADMIN_TOKEN")]
        token_env: String,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Mint a dev HS256 JWT (refuses unless --dev and an HS256 key are configured).
    Mint {
        /// Explicitly opt in to dev-only token minting.
        #[arg(long, default_value_t = false)]
        dev: bool,
        /// Path to the TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Agent ID to place in the configured agent claim.
        #[arg(long)]
        agent: String,
        /// Optional subject (`sub`).
        #[arg(long)]
        sub: Option<String>,
        /// Lifetime in seconds (default 3600).
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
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

#[derive(Subcommand)]
enum PinsCommand {
    /// List all approved pins in the lockfile.
    List {
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
    },
    /// Compare live backend tool metadata against the lockfile and show field-level diffs.
    Diff {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
    },
    /// Scan and approve a single backend tool into the lockfile.
    Approve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
        /// Required when metadata scanning reports any high-severity finding.
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// Operator identity recorded in `approved_by`.
        #[arg(long, default_value = "operator")]
        by: String,
        backend: String,
        tool: String,
    },
    /// Scan and approve all tools on a backend into the lockfile.
    #[command(name = "approve-all")]
    ApproveAll {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
        /// Required when metadata scanning reports any high-severity finding.
        #[arg(long, default_value_t = false)]
        yes: bool,
        /// Operator identity recorded in `approved_by`.
        #[arg(long, default_value = "operator")]
        by: String,
        backend: String,
    },
    /// Revoke an approved pin from the lockfile.
    Revoke {
        #[arg(long, default_value = "mcproxy.lock")]
        lockfile: PathBuf,
        backend: String,
        tool: String,
    },
}

fn utc_timestamp_approx() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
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
        Command::Stdio { config, lockfile } => {
            let cfg = match mcproxy::config::load_file(&config) {
                Ok(c) => c,
                Err(errors) => {
                    for err in errors {
                        eprintln!("{err}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let lock = match Lockfile::load_or_default(&lockfile) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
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
                let server =
                    match mcproxy::transport::stdio::StdioServer::with_lockfile(cfg, lock).await {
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
        Command::Pins { action } => handle_pins(action),
        Command::Serve { config, lockfile } => handle_serve(config, lockfile),
        Command::Token { action } => handle_token(action),
        Command::Approvals { action } => handle_approvals(action),
        Command::Audit { action } => match action {
            AuditCommand::Verify { file } => match mcproxy::audit::verify_audit_file(&file) {
                Ok(report) => {
                    println!(
                        "audit ok: {} records verified (last seq {})",
                        report.records_verified, report.last_seq
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            },
        },
        Command::Protect {
            profile,
            url,
            config,
            lockfile,
            command,
        } => handle_protect(profile, url, config, lockfile, command),
        Command::Init { profile, dry_run } => handle_init(profile, dry_run),
    }
}

fn handle_protect(
    profile: SecurityProfile,
    url: Option<String>,
    config_path: Option<PathBuf>,
    lockfile_path: Option<PathBuf>,
    command: Vec<String>,
) -> ExitCode {
    let stdio_backend = if command.is_empty() {
        None
    } else {
        let mut parts = command;
        let cmd = parts.remove(0);
        Some((cmd, parts))
    };

    let built = match protect::build_protect_config(
        profile,
        stdio_backend.as_ref().map(|(c, a)| (c.as_str(), a.clone())),
        url.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let cfg_file = config_path.unwrap_or_else(home::config_path);
    let lock_file = lockfile_path.unwrap_or_else(home::lockfile_path);

    if let Err(e) = protect::write_protect_config(&cfg_file, &built) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }

    let cfg = match mcproxy::config::load_file(&cfg_file) {
        Ok(c) => c,
        Err(errors) => {
            for err in errors {
                eprintln!("{err}");
            }
            return ExitCode::FAILURE;
        }
    };
    let lock = match Lockfile::load_or_default(&lock_file) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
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
        let server = match mcproxy::transport::stdio::StdioServer::with_lockfile(cfg, lock).await {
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

fn handle_init(profile: SecurityProfile, dry_run: bool) -> ExitCode {
    let clients = mcproxy::init::discover_client_configs();
    if clients.is_empty() {
        eprintln!("no MCP client configs found under the current user home");
        return ExitCode::FAILURE;
    }
    let mcproxy_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mcproxy"));
    match mcproxy::init::run_init(&clients, profile, dry_run, &mcproxy_bin) {
        Ok(report) => {
            println!(
                "init {}: wrote {}, backends: {:?}",
                if dry_run { "dry-run" } else { "ok" },
                report.config_written.display(),
                report.backend_ids
            );
            if !report.clients_updated.is_empty() {
                println!("rewrote: {:?}", report.clients_updated);
            }
            if !report.backups.is_empty() {
                println!("backups: {:?}", report.backups);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn handle_approvals(action: ApprovalsCommand) -> ExitCode {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("failed to start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        let client = reqwest::Client::new();
        let (method, url, token_env, body) = match action {
            ApprovalsCommand::List {
                admin_url,
                token_env,
            } => (
                "GET",
                format!("{admin_url}/admin/approvals"),
                token_env,
                None,
            ),
            ApprovalsCommand::Show {
                id,
                admin_url,
                token_env,
            } => (
                "GET",
                format!("{admin_url}/admin/approvals/{id}"),
                token_env,
                None,
            ),
            ApprovalsCommand::Approve {
                id,
                reason,
                remember_run,
                admin_url,
                token_env,
            } => (
                "POST",
                format!("{admin_url}/admin/approvals/{id}/approve"),
                token_env,
                Some(json!({
                    "reason": reason,
                    "remember": if remember_run { Some("run") } else { None::<&str> }
                })),
            ),
            ApprovalsCommand::Deny {
                id,
                reason,
                admin_url,
                token_env,
            } => (
                "POST",
                format!("{admin_url}/admin/approvals/{id}/deny"),
                token_env,
                Some(json!({ "reason": reason })),
            ),
        };

        let Ok(token) = std::env::var(&token_env) else {
            eprintln!("missing admin token env var {token_env}");
            return ExitCode::FAILURE;
        };
        let mut req = if method == "GET" {
            client.get(&url)
        } else {
            client.post(&url)
        };
        req = req.bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    println!("{text}");
                    ExitCode::SUCCESS
                } else {
                    eprintln!("admin API error ({status}): {text}");
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("admin API request failed: {e}");
                ExitCode::FAILURE
            }
        }
    })
}

fn handle_serve(config: PathBuf, lockfile: PathBuf) -> ExitCode {
    let cfg = match mcproxy::config::load_file(&config) {
        Ok(c) => c,
        Err(errors) => {
            for err in errors {
                eprintln!("{err}");
            }
            return ExitCode::FAILURE;
        }
    };
    let listen = cfg
        .server
        .listen
        .clone()
        .unwrap_or_else(|| "127.0.0.1:8787".to_string());
    let lock = match Lockfile::load_or_default(&lockfile) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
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
        let server =
            match mcproxy::transport::http::HttpServer::new_with_lockfile(cfg, None, lock).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
        let listener = match tokio::net::TcpListener::bind(&listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("failed to bind {listen}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = axum::serve(listener, server.router()).await {
            eprintln!("http server error: {e}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    })
}

fn handle_token(action: TokenCommand) -> ExitCode {
    match action {
        TokenCommand::Mint {
            dev,
            config,
            agent,
            sub,
            ttl_secs,
        } => {
            if !dev {
                eprintln!("refusing to mint token: pass --dev (dev-only command)");
                return ExitCode::FAILURE;
            }
            let cfg = match mcproxy::config::load_file(&config) {
                Ok(c) => c,
                Err(errors) => {
                    for err in errors {
                        eprintln!("{err}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let Some(jwt_cfg) = &cfg.ingress.jwt else {
                eprintln!("refusing to mint token: [ingress.jwt] is not configured");
                return ExitCode::FAILURE;
            };
            let Some(env_name) = &jwt_cfg.hs256_key_env else {
                eprintln!("refusing to mint token: [ingress.jwt] hs256_key_env is not configured");
                return ExitCode::FAILURE;
            };
            let Ok(secret) = std::env::var(env_name) else {
                eprintln!("refusing to mint token: env var {env_name} is not set");
                return ExitCode::FAILURE;
            };
            if secret.is_empty() {
                eprintln!("refusing to mint token: env var {env_name} is empty");
                return ExitCode::FAILURE;
            }
            let Some(aud) = cfg.server.resource_uri.as_deref() else {
                eprintln!("refusing to mint token: server.resource_uri is not configured");
                return ExitCode::FAILURE;
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut claims = serde_json::Map::new();
            claims.insert("iss".into(), Value::String(jwt_cfg.issuer.clone()));
            claims.insert("aud".into(), Value::String(aud.to_string()));
            claims.insert(jwt_cfg.agent_claim.clone(), Value::String(agent.clone()));
            claims.insert("sub".into(), Value::String(sub.unwrap_or(agent)));
            claims.insert("iat".into(), json!(now));
            claims.insert("exp".into(), json!(now + ttl_secs));

            match mint_hs256_token(secret.as_bytes(), &Value::Object(claims)) {
                Ok(tok) => {
                    println!("{tok}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to mint token: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn handle_pins(action: PinsCommand) -> ExitCode {
    match action {
        PinsCommand::List { lockfile } => {
            let lock = match Lockfile::load_or_default(&lockfile) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let mut rows = Vec::new();
            for (backend, tools) in &lock.pins {
                for (tool, entry) in tools {
                    rows.push(json!({
                        "backend": backend,
                        "tool": tool,
                        "hash": entry.hash,
                        "approved_by": entry.approved_by,
                        "approved_at": entry.approved_at,
                    }));
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into())
            );
            ExitCode::SUCCESS
        }
        PinsCommand::Revoke {
            lockfile,
            backend,
            tool,
        } => {
            let mut lock = match Lockfile::load_file(&lockfile) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            if lock.revoke(&backend, &tool).is_none() {
                eprintln!("no pin found for {backend} {tool}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = lock.save_file(&lockfile) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            println!("revoked pin for {backend}/{tool}");
            ExitCode::SUCCESS
        }
        PinsCommand::Diff { config, lockfile } => {
            let cfg = match mcproxy::config::load_file(&config) {
                Ok(c) => c,
                Err(errors) => {
                    for err in errors {
                        eprintln!("{err}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let lock = match Lockfile::load_or_default(&lockfile) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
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
                let registry = BackendRegistry::start(&cfg.backends).await;
                let mut entries = Vec::new();
                for (backend_id, handle) in registry.iter() {
                    if handle.client.is_none() {
                        continue;
                    }
                    let live_tools = registry.list_backend_tools(backend_id).await;
                    for raw_tool in live_tools {
                        let Some(name) = raw_tool.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        let live_canon = canonical_tool_metadata(&raw_tool);
                        let live_hash = pin_hash(&live_canon);
                        match lock.get(backend_id, name) {
                            None => {
                                entries.push(json!({
                                    "backend": backend_id,
                                    "tool": name,
                                    "status": "unpinned",
                                    "live_hash": live_hash,
                                    "diff": [],
                                }));
                            }
                            Some(pin) if pin.hash == live_hash => {
                                entries.push(json!({
                                    "backend": backend_id,
                                    "tool": name,
                                    "status": "matched",
                                    "hash": pin.hash,
                                    "diff": [],
                                }));
                            }
                            Some(pin) => {
                                let pinned_val = pin
                                    .metadata_value()
                                    .unwrap_or_else(|_| Value::Object(Default::default()));
                                let diff = diff_tool_metadata(&pinned_val, &live_canon);
                                entries.push(json!({
                                    "backend": backend_id,
                                    "tool": name,
                                    "status": "drifted",
                                    "expected_hash": pin.hash,
                                    "live_hash": live_hash,
                                    "diff": diff,
                                }));
                            }
                        }
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into())
                );
                ExitCode::SUCCESS
            })
        }
        PinsCommand::Approve {
            config,
            lockfile,
            yes,
            by,
            backend,
            tool,
        } => approve_pins(config, lockfile, yes, by, backend, Some(tool)),
        PinsCommand::ApproveAll {
            config,
            lockfile,
            yes,
            by,
            backend,
        } => approve_pins(config, lockfile, yes, by, backend, None),
    }
}

fn approve_pins(
    config: PathBuf,
    lockfile: PathBuf,
    yes: bool,
    by: String,
    backend: String,
    single_tool: Option<String>,
) -> ExitCode {
    let cfg = match mcproxy::config::load_file(&config) {
        Ok(c) => c,
        Err(errors) => {
            for err in errors {
                eprintln!("{err}");
            }
            return ExitCode::FAILURE;
        }
    };
    let mut lock = match Lockfile::load_or_default(&lockfile) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{e}");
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
        let registry = BackendRegistry::start(&cfg.backends).await;
        let Some(handle) = registry.get(&backend) else {
            eprintln!("unknown backend: {backend}");
            return ExitCode::FAILURE;
        };
        if handle.client.is_none() {
            eprintln!("backend '{backend}' failed to start");
            return ExitCode::FAILURE;
        }

        // Collect all other namespaced tool names for cross-tool shadowing detection.
        let mut all_names = Vec::new();
        for (bid, h) in registry.iter() {
            if h.client.is_some() {
                for t in registry.list_backend_tools(bid).await {
                    if let Some(n) = t.get("name").and_then(Value::as_str)
                        && let Ok(ns) = namespace_tool(bid, n, &cfg.server.tool_separator)
                    {
                        all_names.push(ns);
                    }
                }
            }
        }

        let live_tools = registry.list_backend_tools(&backend).await;
        let targets: Vec<Value> = match &single_tool {
            Some(want) => live_tools
                .into_iter()
                .filter(|t| t.get("name").and_then(Value::as_str) == Some(want.as_str()))
                .collect(),
            None => live_tools,
        };

        if targets.is_empty() {
            eprintln!("no matching tool found on backend '{backend}'");
            return ExitCode::FAILURE;
        }

        let now = utc_timestamp_approx();
        for raw_tool in &targets {
            let name = raw_tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let findings = scan_tool_metadata(raw_tool, &handle.config.scan, &all_names);
            if !findings.is_empty() {
                eprintln!(
                    "scan findings for {backend}/{name}: {}",
                    serde_json::to_string(&findings).unwrap_or_default()
                );
            }
            if has_high_finding(&findings) && !yes {
                eprintln!(
                    "refusing to approve {backend}/{name}: high-severity scan findings require --yes"
                );
                return ExitCode::FAILURE;
            }
            let entry = lock.approve(&backend, name, raw_tool, &by, &now);
            println!("approved {backend}/{name} {}", entry.hash);
        }

        if let Err(e) = lock.save_file(&lockfile) {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    })
}
