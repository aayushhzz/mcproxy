//! `mcproxy init`: import host MCP client configs and rewrite them through per-server mcproxy wraps.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, HttpTransportConfig,
    IngressConfig, PinMode, SecurityProfile, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use crate::home::{self, ensure_home};
use crate::profile::apply_profile_backend_defaults;
use crate::protect::{self, ProtectError};

#[derive(Debug, Error)]
pub enum InitError {
    #[error("{path}: {message}")]
    ClientFile { path: PathBuf, message: String },
    #[error("no MCP client configs found to import")]
    NoClientsFound,
    #[error("{0}")]
    Protect(#[from] ProtectError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// One discovered client JSON file.
#[derive(Debug, Clone)]
pub struct ClientConfigFile {
    pub label: &'static str,
    pub path: PathBuf,
}

/// Result of an init run (dry-run or applied).
#[derive(Debug, Clone)]
pub struct InitReport {
    pub config_written: PathBuf,
    pub clients_updated: Vec<PathBuf>,
    pub backups: Vec<PathBuf>,
    pub backend_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawMcpServerEntry {
    command: Option<String>,
    args: Option<Vec<String>>,
    env: Option<BTreeMap<String, String>>,
    url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawMcpRoot {
    #[serde(rename = "mcpServers")]
    mcp_servers: Option<BTreeMap<String, RawMcpServerEntry>>,
}

/// Scan well-known MCP client config locations for the current user.
pub fn discover_client_configs() -> Vec<ClientConfigFile> {
    let mut out = Vec::new();
    let home = default_user_home();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    #[rustfmt::skip]
    let candidates: &[(&str, PathBuf)] = &[
        ("cursor", home.join(".cursor").join("mcp.json")),
        ("cursor-project", cwd.join(".cursor").join("mcp.json")),
        ("claude", home.join(".claude.json")),
        ("claude-project", cwd.join(".mcp.json")),
        ("claude-desktop", home.join("Library/Application Support/Claude/claude_desktop_config.json")),
        ("codex", home.join(".codex").join("config.json")),
        ("vscode", home.join(".vscode").join("mcp.json")),
        ("vscode-project", cwd.join(".vscode").join("mcp.json")),
        ("gemini", home.join(".gemini").join("settings.json")),
        ("gemini-project", cwd.join(".gemini").join("settings.json")),
    ];

    for (label, path) in candidates {
        if path.is_file() {
            out.push(ClientConfigFile {
                label,
                path: path.clone(),
            });
        }
    }
    out
}

/// Import MCP servers from `clients`, build mcproxy config, optionally rewrite client JSON.
pub fn run_init(
    clients: &[ClientConfigFile],
    profile: SecurityProfile,
    dry_run: bool,
    mcproxy_bin: &Path,
) -> Result<InitReport, InitError> {
    if clients.is_empty() {
        return Err(InitError::NoClientsFound);
    }

    let mut backends = Vec::new();
    let mut rewrites: Vec<(PathBuf, Value)> = Vec::new();

    for client in clients {
        let (parsed, text) = load_client_json(&client.path)?;
        let Some(servers) = parsed.mcp_servers else {
            continue;
        };
        if servers.is_empty() {
            continue;
        }

        let mut new_servers = Map::new();
        let mut changed = false;

        for (name, entry) in &servers {
            if entry_is_mcproxy_wrap(entry, mcproxy_bin) {
                new_servers.insert(name.clone(), entry_to_json(entry));
                continue;
            }

            let backend_id = format!("{}_{}", client.label, sanitize_backend_id(name));
            if let Some(url) = entry.url.as_deref().filter(|u| !u.trim().is_empty()) {
                backends.push(http_backend(&backend_id, url));
                new_servers.insert(
                    name.clone(),
                    mcproxy_profile_entry(mcproxy_bin, &backend_id, entry.env.as_ref()),
                );
                changed = true;
            } else if let Some(cmd) = entry.command.as_deref().filter(|c| !c.trim().is_empty()) {
                let args = entry.args.clone().unwrap_or_default();
                backends.push(stdio_backend(
                    &backend_id,
                    cmd,
                    args,
                    entry.env.clone().unwrap_or_default(),
                ));
                new_servers.insert(
                    name.clone(),
                    mcproxy_profile_entry(mcproxy_bin, &backend_id, entry.env.as_ref()),
                );
                changed = true;
            } else {
                new_servers.insert(name.clone(), entry_to_json(entry));
            }
        }

        if changed {
            let mut root: Value = serde_json::from_str(&text).unwrap_or(json!({}));
            root["mcpServers"] = Value::Object(new_servers);
            rewrites.push((client.path.clone(), root));
        }
    }

    if backends.is_empty() && rewrites.is_empty() {
        return Ok(InitReport {
            config_written: home::config_path(),
            clients_updated: Vec::new(),
            backups: Vec::new(),
            backend_ids: Vec::new(),
        });
    }

    if backends.is_empty() {
        return Err(InitError::NoClientsFound);
    }

    let backend_ids: Vec<String> = backends.iter().map(|b| b.id.clone()).collect();
    let mut cfg = Config {
        profile: Some(profile),
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "local".into(),
            }),
        },
        backends,
        rules: Vec::new(),
        ..Config::default()
    };
    apply_profile_backend_defaults(&mut cfg);

    let config_path = home::config_path();
    let mut backups = Vec::new();
    let mut clients_updated = Vec::new();

    if dry_run {
        return Ok(InitReport {
            config_written: config_path,
            clients_updated,
            backups,
            backend_ids,
        });
    }

    ensure_home(&home::mcproxy_home())?;
    write_merged_config(&config_path, &cfg)?;
    write_per_backend_protect_configs(&cfg)?;

    for (path, new_json) in rewrites {
        let backup = backup_path(&path);
        std::fs::copy(&path, &backup)?;
        backups.push(backup);
        let text = serde_json::to_string_pretty(&new_json).map_err(|e| InitError::ClientFile {
            path: path.clone(),
            message: e.to_string(),
        })?;
        std::fs::write(&path, format!("{text}\n"))?;
        clients_updated.push(path);
    }

    Ok(InitReport {
        config_written: config_path,
        clients_updated,
        backups,
        backend_ids,
    })
}

fn load_client_json(path: &Path) -> Result<(RawMcpRoot, String), InitError> {
    let text = std::fs::read_to_string(path).map_err(|e| InitError::ClientFile {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let parsed: RawMcpRoot = serde_json::from_str(&text).map_err(|e| InitError::ClientFile {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    Ok((parsed, text))
}

fn stdio_backend(
    id: &str,
    command: &str,
    args: Vec<String>,
    env: BTreeMap<String, String>,
) -> BackendConfig {
    BackendConfig {
        id: id.into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: command.into(),
            args,
            env_allow: Vec::new(),
            env,
            cwd: None,
        }),
        credentials: BackendCredentials::None,
        trust: TrustLevel::Untrusted,
        sensitive: false,
        pin_mode: PinMode::Tofu,
        timeout: None,
        max_result_bytes: None,
        truncate: false,
        required: false,
        scan: Default::default(),
    }
}

fn http_backend(id: &str, url: &str) -> BackendConfig {
    BackendConfig {
        id: id.into(),
        transport: BackendTransport::Http(HttpTransportConfig {
            url: url.into(),
            tls_pin_sha256: None,
        }),
        credentials: BackendCredentials::None,
        trust: TrustLevel::Untrusted,
        sensitive: false,
        pin_mode: PinMode::Tofu,
        timeout: None,
        max_result_bytes: None,
        truncate: false,
        required: false,
        scan: Default::default(),
    }
}

/// Point a client entry at a materialized per-backend protect config.
fn mcproxy_profile_entry(
    mcproxy_bin: &Path,
    backend_id: &str,
    env: Option<&BTreeMap<String, String>>,
) -> Value {
    let profile = home::profiles_dir().join(format!("{backend_id}.toml"));
    let lockfile = home::profiles_dir().join(format!("{backend_id}.lock"));
    let mut obj = json!({
        "command": mcproxy_bin.to_string_lossy(),
        "args": [
            "stdio",
            "--config",
            profile,
            "--lockfile",
            lockfile,
        ],
    });
    if let Some(env) = env
        && !env.is_empty()
    {
        obj["env"] = json!(env);
    }
    obj
}

fn entry_is_mcproxy_wrap(entry: &RawMcpServerEntry, mcproxy_bin: &Path) -> bool {
    let Some(cmd) = entry.command.as_deref() else {
        return false;
    };
    let bin_match = Path::new(cmd) == mcproxy_bin || cmd.ends_with("mcproxy");
    let args = entry.args.as_deref().unwrap_or_default();
    bin_match
        && args.first().is_some_and(|a| a == "stdio" || a == "protect")
        && args.iter().any(|a| a == "--config" || a == "--")
}

fn entry_to_json(entry: &RawMcpServerEntry) -> Value {
    let mut map = Map::new();
    if let Some(cmd) = &entry.command {
        map.insert("command".into(), json!(cmd));
    }
    if let Some(args) = &entry.args {
        map.insert("args".into(), json!(args));
    }
    if let Some(env) = &entry.env {
        map.insert("env".into(), json!(env));
    }
    if let Some(url) = &entry.url {
        map.insert("url".into(), json!(url));
    }
    Value::Object(map)
}

fn sanitize_backend_id(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() { "server".into() } else { out }
}

fn backup_path(original: &Path) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    original.with_extension(format!("bak.{stamp}"))
}

fn default_user_home() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home);
    }
    PathBuf::from("/tmp")
}

fn write_merged_config(path: &Path, cfg: &Config) -> Result<(), InitError> {
    if let Some(parent) = path.parent() {
        ensure_home(parent)?;
    }
    let text = render_merged_toml(cfg).map_err(InitError::Protect)?;
    std::fs::write(path, text)?;
    Ok(())
}

/// Materialize one-backend TOML files under [`home::profiles_dir`] for per-server wraps.
fn write_per_backend_protect_configs(cfg: &Config) -> Result<(), InitError> {
    let profiles_dir = home::profiles_dir();
    ensure_home(&profiles_dir)?;
    for backend in &cfg.backends {
        let mut single = cfg.clone();
        single.backends = vec![backend.clone()];
        let path = profiles_dir.join(format!("{}.toml", backend.id));
        protect::write_protect_config(&path, &single).map_err(InitError::Protect)?;
    }
    Ok(())
}

fn render_merged_toml(cfg: &Config) -> Result<String, ProtectError> {
    let profile = cfg
        .profile
        .ok_or_else(|| ProtectError::Toml("profile is required".into()))?;
    let profile_str = match profile {
        SecurityProfile::Minimal => "minimal",
        SecurityProfile::Standard => "standard",
        SecurityProfile::Strict => "strict",
    };
    let agent_id = cfg
        .ingress
        .stdio
        .as_ref()
        .map(|s| s.agent_id.as_str())
        .unwrap_or("local");
    let mut out =
        format!("profile = \"{profile_str}\"\n\n[ingress.stdio]\nagent_id = \"{agent_id}\"\n");
    for backend in &cfg.backends {
        out.push_str(&format!("\n[[backends]]\nid = \"{}\"\n", backend.id));
        out.push_str(&format!(
            "trust = \"{}\"\npin_mode = \"tofu\"\n",
            match backend.trust {
                TrustLevel::Trusted => "trusted",
                TrustLevel::Untrusted => "untrusted",
            },
        ));
        if backend.scan.spotlight {
            out.push_str("scan = { spotlight = true }\n");
        }
        match &backend.transport {
            BackendTransport::Stdio(stdio) => {
                out.push_str(&format!(
                    "transport = {{ stdio = {{ command = {:?}, args = {:?}, env = {:?}, env_allow = {:?} }} }}\n",
                    stdio.command, stdio.args, stdio.env, stdio.env_allow
                ));
            }
            BackendTransport::Http(http) => {
                out.push_str(&format!(
                    "transport = {{ http = {{ url = {:?} }} }}\n",
                    http.url
                ));
            }
        }
    }
    Ok(out)
}

/// Import a single JSON file (for tests) using the same logic as [`run_init`].
pub fn import_client_file(
    path: &Path,
    profile: SecurityProfile,
    dry_run: bool,
    mcproxy_bin: &Path,
) -> Result<InitReport, InitError> {
    run_init(
        &[ClientConfigFile {
            label: "test",
            path: path.to_path_buf(),
        }],
        profile,
        dry_run,
        mcproxy_bin,
    )
}
