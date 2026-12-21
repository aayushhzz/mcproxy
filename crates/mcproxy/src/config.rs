//! Configuration model, strict TOML parsing, and semantic validation (FR-CFG-1, FR-CFG-2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

/// A single configuration validation or parse error with its TOML path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{path}: {message}")]
pub struct ConfigError {
    pub path: String,
    pub message: String,
}

impl ConfigError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Top-level mcproxy configuration (SPEC Section 8).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Built-in secure profile; expands into `[[rules]]` before user rules when set.
    #[serde(default)]
    pub profile: Option<SecurityProfile>,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub ingress: IngressConfig,
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub tools: BTreeMap<String, ToolConfig>,
    #[serde(default)]
    pub agents: Vec<AgentConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: Option<String>,
    pub resource_uri: Option<String>,
    pub admin_listen: Option<String>,
    pub admin_token_env: Option<String>,
    #[serde(default = "default_tool_separator")]
    pub tool_separator: String,
    #[serde(default = "default_max_page")]
    pub max_page: usize,
    #[serde(default)]
    pub passthrough_methods: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: None,
            resource_uri: None,
            admin_listen: None,
            admin_token_env: None,
            tool_separator: default_tool_separator(),
            max_page: default_max_page(),
            passthrough_methods: Vec::new(),
        }
    }
}

fn default_tool_separator() -> String {
    "__".to_string()
}

fn default_max_page() -> usize {
    200
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    pub jwt: Option<JwtIngressConfig>,
    pub stdio: Option<StdioIngressConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtIngressConfig {
    pub issuer: String,
    pub jwks_url: Option<String>,
    pub hs256_key_env: Option<String>,
    #[serde(default = "default_agent_claim")]
    pub agent_claim: String,
}

fn default_agent_claim() -> String {
    "azp".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioIngressConfig {
    pub agent_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    pub id: String,
    pub transport: BackendTransport,
    #[serde(default)]
    pub credentials: BackendCredentials,
    #[serde(default)]
    pub trust: TrustLevel,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub pin_mode: PinMode,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
    pub max_result_bytes: Option<usize>,
    #[serde(default)]
    pub truncate: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub scan: ScanConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTransport {
    Stdio(StdioTransportConfig),
    Http(HttpTransportConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioTransportConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env_allow: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTransportConfig {
    pub url: String,
    /// Lowercase hex SHA-256 of the leaf certificate DER (FR-BE-7).
    #[serde(default)]
    pub tls_pin_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendCredentials {
    #[default]
    None,
    BearerEnv(String),
    OauthClientCredentials(OauthClientCredentialsConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OauthClientCredentialsConfig {
    pub token_url: String,
    pub client_id: String,
    pub client_secret_env: String,
    pub audience: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    Trusted,
    #[default]
    Untrusted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinMode {
    #[default]
    Locked,
    Tofu,
    Audit,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanConfig {
    #[serde(default)]
    pub block_on: ScanBlockOn,
    #[serde(default)]
    pub spotlight: bool,
    #[serde(default = "default_max_description_len")]
    pub max_description_len: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            block_on: ScanBlockOn::default(),
            spotlight: false,
            max_description_len: default_max_description_len(),
        }
    }
}

fn default_max_description_len() -> usize {
    2000
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanBlockOn {
    #[default]
    High,
    Medium,
    Never,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolConfig {
    pub risk: RiskClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    Minimal,
    Standard,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Read,
    Write,
    Delete,
    Egress,
    Exec,
    Financial,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    #[default]
    Supervised,
    Automated,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub id: String,
    pub limits: Option<AgentLimitsConfig>,
    #[serde(default)]
    pub autonomy: Autonomy,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLimitsConfig {
    pub rps: Option<u32>,
    pub burst: Option<u32>,
    pub max_calls: Option<u64>,
    pub max_output_bytes: Option<u64>,
    #[serde(default, with = "humantime_serde")]
    pub max_wall_time: Option<Duration>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub effect: Effect,
    #[serde(default)]
    pub args: BTreeMap<String, ArgConstraintConfig>,
    pub when: Option<RuleWhenConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
    Approve,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgConstraintConfig {
    pub path_within: Option<Vec<String>>,
    pub host_in: Option<Vec<String>>,
    pub schemes: Option<Vec<String>>,
    pub regex: Option<String>,
    #[serde(rename = "enum")]
    pub enum_values: Option<Vec<serde_json::Value>>,
    pub max_len: Option<usize>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub forbid: Option<bool>,
    /// When true, exec-risk shell metachar checks are skipped for this argument.
    pub allow_shell_meta: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleWhenConfig {
    pub run_tainted: Option<bool>,
    pub taint_labels: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_approval_timeout", with = "humantime_serde")]
    pub approval_timeout: Duration,
    #[serde(default = "default_loop_threshold")]
    pub loop_threshold: u32,
    #[serde(default = "default_loop_window", with = "humantime_serde")]
    pub loop_window: Duration,
    #[serde(default = "default_run_ttl", with = "humantime_serde")]
    pub run_ttl: Duration,
    #[serde(default = "default_max_fingerprints_per_run")]
    pub max_fingerprints_per_run: usize,
    #[serde(default = "default_min_taint_matches")]
    pub min_taint_matches: usize,
    #[serde(default = "default_backend_timeout", with = "humantime_serde")]
    pub default_backend_timeout: Duration,
    #[serde(default = "default_max_result_bytes")]
    pub max_result_bytes: usize,
    #[serde(default)]
    pub breaker: BreakerConfig,
    /// Per-run pending approval budget before fatigue harden (FR-HITL-7).
    #[serde(default = "default_approval_budget")]
    pub approval_budget: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            approval_timeout: default_approval_timeout(),
            loop_threshold: default_loop_threshold(),
            loop_window: default_loop_window(),
            run_ttl: default_run_ttl(),
            max_fingerprints_per_run: default_max_fingerprints_per_run(),
            min_taint_matches: default_min_taint_matches(),
            default_backend_timeout: default_backend_timeout(),
            max_result_bytes: default_max_result_bytes(),
            breaker: BreakerConfig::default(),
            approval_budget: default_approval_budget(),
        }
    }
}

fn default_approval_budget() -> u32 {
    5
}

fn default_approval_timeout() -> Duration {
    Duration::from_secs(120)
}

fn default_loop_threshold() -> u32 {
    5
}

fn default_loop_window() -> Duration {
    Duration::from_secs(60)
}

fn default_run_ttl() -> Duration {
    Duration::from_secs(3600)
}

fn default_max_fingerprints_per_run() -> usize {
    50_000
}

fn default_min_taint_matches() -> usize {
    2
}

fn default_backend_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_max_result_bytes() -> usize {
    1024 * 1024
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerConfig {
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    pub error_rate: Option<f64>,
    #[serde(default, with = "humantime_serde")]
    pub window: Option<Duration>,
    pub min_calls: Option<u32>,
    #[serde(default = "default_cooldown", with = "humantime_serde")]
    pub cooldown: Duration,
    #[serde(default = "default_probe_calls")]
    pub probe_calls: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_failure_threshold(),
            error_rate: None,
            window: None,
            min_calls: None,
            cooldown: default_cooldown(),
            probe_calls: default_probe_calls(),
        }
    }
}

fn default_failure_threshold() -> u32 {
    5
}

fn default_cooldown() -> Duration {
    Duration::from_secs(30)
}

fn default_probe_calls() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "default_audit_path")]
    pub path: String,
    #[serde(default)]
    pub preview: bool,
    pub max_file_bytes: Option<u64>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: default_audit_path(),
            preview: false,
            max_file_bytes: None,
        }
    }
}

fn default_audit_path() -> String {
    "mcproxy-audit.jsonl".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    pub metrics_listen: Option<String>,
    pub otlp: Option<OtlpConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    pub endpoint: String,
}

/// Return a copy of `cfg` with profile-built-in `[[rules]]` prepended (no-op when `profile` is unset).
pub fn expand_profile_config(cfg: &Config) -> Config {
    crate::profile::expand_profile_config(cfg)
}

/// Load and validate a configuration file from disk.
pub fn load_file(path: &Path) -> Result<Config, Vec<ConfigError>> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| vec![ConfigError::new(path.display().to_string(), e.to_string())])?;
    parse_str(&contents)
}

/// Parse and strictly validate a TOML configuration string.
pub fn parse_str(input: &str) -> Result<Config, Vec<ConfigError>> {
    let cfg: Config =
        toml::from_str(input).map_err(|e| vec![ConfigError::new("<toml>", e.to_string())])?;

    let mut errors = Vec::new();

    if let Ok(raw) = toml::from_str::<toml::Value>(input) {
        scan_value_for_secrets("", &raw, &mut errors);
    }

    cfg.validate(&mut errors);

    if errors.is_empty() {
        Ok(cfg)
    } else {
        Err(errors)
    }
}

impl Config {
    fn validate(&self, errors: &mut Vec<ConfigError>) {
        if self.server.tool_separator.is_empty() {
            errors.push(ConfigError::new(
                "server.tool_separator",
                "must not be empty",
            ));
        }

        if let Some(env_name) = &self.server.admin_token_env {
            validate_env_var_name("server.admin_token_env", env_name, errors);
        }

        if let Some(jwt) = &self.ingress.jwt {
            if jwt.issuer.trim().is_empty() {
                errors.push(ConfigError::new("ingress.jwt.issuer", "must not be empty"));
            }
            if jwt.jwks_url.is_none() && jwt.hs256_key_env.is_none() {
                errors.push(ConfigError::new(
                    "ingress.jwt",
                    "must set either jwks_url or hs256_key_env",
                ));
            }
            if let Some(url) = &jwt.jwks_url {
                validate_http_url("ingress.jwt.jwks_url", url, errors);
            }
            if let Some(env_name) = &jwt.hs256_key_env {
                validate_env_var_name("ingress.jwt.hs256_key_env", env_name, errors);
            }
        }

        if let Some(stdio) = &self.ingress.stdio
            && stdio.agent_id.trim().is_empty()
        {
            errors.push(ConfigError::new(
                "ingress.stdio.agent_id",
                "must not be empty",
            ));
        }

        let mut backend_ids = BTreeSet::new();
        for (i, backend) in self.backends.iter().enumerate() {
            let prefix = format!("backends[{i}]");
            if backend.id.trim().is_empty() {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    "must not be empty",
                ));
            } else if !backend_ids.insert(backend.id.as_str()) {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    format!("duplicate backend id '{}'", backend.id),
                ));
            }
            if !self.server.tool_separator.is_empty()
                && backend.id.contains(&self.server.tool_separator)
            {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    format!(
                        "must not contain tool_separator '{}'",
                        self.server.tool_separator
                    ),
                ));
            }

            match &backend.transport {
                BackendTransport::Stdio(stdio) => {
                    if stdio.command.trim().is_empty() {
                        errors.push(ConfigError::new(
                            format!("{prefix}.transport.stdio.command"),
                            "must not be empty",
                        ));
                    }
                    for (j, var) in stdio.env_allow.iter().enumerate() {
                        validate_env_var_name(
                            &format!("{prefix}.transport.stdio.env_allow[{j}]"),
                            var,
                            errors,
                        );
                    }
                    for (k, v) in &stdio.env {
                        let path = format!("{prefix}.transport.stdio.env.{k}");
                        if is_secret_key_name(k) {
                            errors.push(ConfigError::new(
                                &path,
                                "secret values must not be placed in config; pass via env_allow instead",
                            ));
                        } else if looks_like_secret_literal(v) {
                            errors.push(ConfigError::new(
                                &path,
                                "value looks like a secret literal; use env_allow instead",
                            ));
                        }
                    }
                }
                BackendTransport::Http(http) => {
                    validate_http_url(&format!("{prefix}.transport.http.url"), &http.url, errors);
                }
            }

            match &backend.credentials {
                BackendCredentials::None => {}
                BackendCredentials::BearerEnv(env_name) => {
                    validate_env_var_name(
                        &format!("{prefix}.credentials.bearer_env"),
                        env_name,
                        errors,
                    );
                }
                BackendCredentials::OauthClientCredentials(oauth) => {
                    validate_http_url(
                        &format!("{prefix}.credentials.oauth_client_credentials.token_url"),
                        &oauth.token_url,
                        errors,
                    );
                    if oauth.client_id.trim().is_empty() {
                        errors.push(ConfigError::new(
                            format!("{prefix}.credentials.oauth_client_credentials.client_id"),
                            "must not be empty",
                        ));
                    }
                    validate_env_var_name(
                        &format!("{prefix}.credentials.oauth_client_credentials.client_secret_env"),
                        &oauth.client_secret_env,
                        errors,
                    );
                }
            }
        }

        let mut agent_ids = BTreeSet::new();
        for (i, agent) in self.agents.iter().enumerate() {
            let prefix = format!("agents[{i}]");
            if agent.id.trim().is_empty() {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    "must not be empty",
                ));
            } else if !agent_ids.insert(agent.id.as_str()) {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    format!("duplicate agent id '{}'", agent.id),
                ));
            }
        }

        let mut rule_ids = BTreeSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            let prefix = format!("rules[{i}]");
            if rule.id.trim().is_empty() {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    "must not be empty",
                ));
            } else if !rule_ids.insert(rule.id.as_str()) {
                errors.push(ConfigError::new(
                    format!("{prefix}.id"),
                    format!("duplicate rule id '{}'", rule.id),
                ));
            }
            if rule.agents.is_empty() {
                errors.push(ConfigError::new(
                    format!("{prefix}.agents"),
                    "must list at least one agent or '*'",
                ));
            }
            if rule.tools.is_empty() {
                errors.push(ConfigError::new(
                    format!("{prefix}.tools"),
                    "must list at least one tool or glob",
                ));
            }
            for (ptr, constraint) in &rule.args {
                let arg_path = format!("{prefix}.args.\"{ptr}\"");
                if !ptr.starts_with('/') {
                    errors.push(ConfigError::new(
                        &arg_path,
                        "argument key must be a JSON pointer starting with '/'",
                    ));
                }
                if let (Some(min), Some(max)) = (constraint.min, constraint.max)
                    && min > max
                {
                    errors.push(ConfigError::new(&arg_path, "min must be <= max"));
                }
            }
        }
    }
}

fn validate_env_var_name(path: &str, value: &str, errors: &mut Vec<ConfigError>) {
    let valid_ident = !value.is_empty()
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');

    if !valid_ident || looks_like_secret_literal(value) {
        errors.push(ConfigError::new(
            path,
            "must be an environment variable name (e.g. MCPROXY_TOKEN), not a secret literal",
        ));
    }
}

fn validate_http_url(path: &str, url: &str, errors: &mut Vec<ConfigError>) {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        errors.push(ConfigError::new(path, "must be an http:// or https:// URL"));
        return;
    };

    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        errors.push(ConfigError::new(path, "URL must include a host"));
        return;
    }
    if authority.contains('@') {
        errors.push(ConfigError::new(
            path,
            "URL must not contain embedded credentials (userinfo)",
        ));
    }
}

fn is_secret_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_API_KEY")
        || upper.ends_with("_PRIVATE_KEY")
        || matches!(
            upper.as_str(),
            "TOKEN" | "SECRET" | "PASSWORD" | "API_KEY" | "PRIVATE_KEY"
        )
}

fn looks_like_secret_literal(value: &str) -> bool {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("sk_test_")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("ghs_")
        || trimmed.starts_with("ghu_")
        || trimmed.starts_with("ghr_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("xapp-")
        || trimmed.starts_with("AKIA")
        || trimmed.starts_with("ASIA")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("eyJ")
        || trimmed.contains("PRIVATE KEY-----")
}

/// Walk the parsed TOML tree to catch secret literals in any string field
/// not already covered by `*_env` checks.
fn scan_value_for_secrets(path: &str, value: &toml::Value, errors: &mut Vec<ConfigError>) {
    match value {
        toml::Value::Table(table) => {
            for (k, v) in table {
                // `*_env` fields are validated by `validate_env_var_name` to avoid duplicate errors.
                if k.ends_with("_env") {
                    continue;
                }
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                scan_value_for_secrets(&child, v, errors);
            }
        }
        toml::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let child = format!("{path}[{i}]");
                scan_value_for_secrets(&child, item, errors);
            }
        }
        toml::Value::String(s) if looks_like_secret_literal(s) => {
            errors.push(ConfigError::new(
                path,
                "secret literal is not allowed in config; use an *_env variable reference",
            ));
        }
        _ => {}
    }
}
