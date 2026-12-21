//! `mcproxy protect`: wrap a single stdio or HTTP MCP backend with secure defaults.

use std::collections::BTreeMap;
use std::path::Path;

use thiserror::Error;

use crate::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, HttpTransportConfig,
    IngressConfig, PinMode, SecurityProfile, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use crate::home::{self, ensure_home};
use crate::profile::apply_profile_backend_defaults;

#[derive(Debug, Error)]
pub enum ProtectError {
    #[error("protect requires either --url <http> or a command after `--`")]
    MissingBackend,
    #[error("protect accepts only one of --url or a wrapped command")]
    AmbiguousBackend,
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("failed to serialize config: {0}")]
    Toml(String),
}

/// Build a fail-closed stdio-front config wrapping one MCP backend.
pub fn build_protect_config(
    profile: SecurityProfile,
    stdio_command: Option<(&str, Vec<String>)>,
    http_url: Option<&str>,
) -> Result<Config, ProtectError> {
    match (stdio_command, http_url) {
        (Some((cmd, args)), None) => Ok(wrap_stdio_backend("wrapped", cmd, args, profile)),
        (None, Some(url)) => Ok(wrap_http_backend("wrapped", url, profile)),
        (None, None) => Err(ProtectError::MissingBackend),
        (Some(_), Some(_)) => Err(ProtectError::AmbiguousBackend),
    }
}

fn wrap_stdio_backend(
    backend_id: &str,
    command: &str,
    args: Vec<String>,
    profile: SecurityProfile,
) -> Config {
    let mut cfg = Config {
        profile: Some(profile),
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "local".into(),
            }),
        },
        backends: vec![BackendConfig {
            id: backend_id.into(),
            transport: BackendTransport::Stdio(StdioTransportConfig {
                command: command.into(),
                args,
                env_allow: vec!["PATH".into()],
                env: BTreeMap::new(),
                cwd: None,
            }),
            credentials: BackendCredentials::None,
            trust: TrustLevel::Untrusted,
            sensitive: false,
            pin_mode: PinMode::Tofu,
            timeout: None,
            max_result_bytes: None,
            truncate: false,
            required: true,
            scan: Default::default(),
        }],
        rules: Vec::new(),
        ..Config::default()
    };
    apply_profile_backend_defaults(&mut cfg);
    cfg
}

fn wrap_http_backend(backend_id: &str, url: &str, profile: SecurityProfile) -> Config {
    let mut cfg = Config {
        profile: Some(profile),
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "local".into(),
            }),
        },
        backends: vec![BackendConfig {
            id: backend_id.into(),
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
            required: true,
            scan: Default::default(),
        }],
        rules: Vec::new(),
        ..Config::default()
    };
    apply_profile_backend_defaults(&mut cfg);
    cfg
}

/// Persist `config` under [`home::config_path`] (creates the home directory).
pub fn write_default_protect_config(cfg: &Config) -> Result<(), ProtectError> {
    let home = home::mcproxy_home();
    ensure_home(&home)?;
    write_protect_config(&home.join("config.toml"), cfg)
}

pub fn write_protect_config(path: &Path, cfg: &Config) -> Result<(), ProtectError> {
    if let Some(parent) = path.parent() {
        ensure_home(parent)?;
    }
    let text = render_protect_toml(cfg)?;
    std::fs::write(path, text)?;
    Ok(())
}

fn render_protect_toml(cfg: &Config) -> Result<String, ProtectError> {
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

    if cfg.backends.len() != 1 {
        return Err(ProtectError::Toml(
            "protect config expects exactly one backend".into(),
        ));
    }
    let backend = &cfg.backends[0];
    let mut out = format!(
        "profile = \"{profile_str}\"\n\n[ingress.stdio]\nagent_id = \"{agent_id}\"\n\n[[backends]]\nid = \"{}\"\n",
        backend.id
    );
    out.push_str(&format!(
        "trust = \"{}\"\npin_mode = \"{}\"\nrequired = {}\n",
        match backend.trust {
            TrustLevel::Trusted => "trusted",
            TrustLevel::Untrusted => "untrusted",
        },
        match backend.pin_mode {
            PinMode::Locked => "locked",
            PinMode::Tofu => "tofu",
            PinMode::Audit => "audit",
        },
        backend.required,
    ));
    if backend.scan.spotlight {
        out.push_str("scan = { spotlight = true }\n");
    }
    match &backend.transport {
        BackendTransport::Stdio(stdio) => {
            out.push_str(&format!(
                "transport = {{ stdio = {{ command = {:?}, args = {:?}, env_allow = {:?} }} }}\n",
                stdio.command, stdio.args, stdio.env_allow
            ));
        }
        BackendTransport::Http(http) => {
            out.push_str(&format!(
                "transport = {{ http = {{ url = {:?} }} }}\n",
                http.url
            ));
        }
    }
    Ok(out)
}
