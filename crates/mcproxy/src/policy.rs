//! Pure, deterministic policy evaluation engine (FR-POL-1..FR-POL-8).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;

use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use url::{Host, Url};

use crate::config::{
    ArgConstraintConfig, Config, Effect, RiskClass, RuleWhenConfig, SecurityProfile,
};

/// Policy decision outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allow,
    Approve,
    Deny,
}

impl fmt::Display for DecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("allow"),
            Self::Approve => f.write_str("approve"),
            Self::Deny => f.write_str("deny"),
        }
    }
}

/// Complete, explainable policy decision object (FR-POL-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub decision: DecisionKind,
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub risk_class: RiskClass,
    pub eval_us: u64,
}

/// Pure request-scoped context passed into policy evaluation (no I/O).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalContext {
    pub run_tainted: bool,
    pub taint_labels: Vec<String>,
}

/// Errors encountered while compiling policy rules from config.
#[derive(Debug, Error)]
pub enum PolicyCompileError {
    #[error("rule '{rule_id}' arg '{pointer}': {message}")]
    InvalidConstraint {
        rule_id: String,
        pointer: String,
        message: String,
    },
}

#[derive(Debug, Clone)]
enum HostPattern {
    Exact(String),
    WildcardSuffix(String),
}

#[derive(Debug, Clone)]
struct CompiledArgConstraint {
    pointer: String,
    path_within: Option<Vec<Vec<String>>>,
    host_in: Option<Vec<HostPattern>>,
    schemes: Vec<String>,
    regex: Option<Regex>,
    enum_values: Option<Vec<Value>>,
    max_len: Option<usize>,
    min: Option<f64>,
    max: Option<f64>,
    forbid: bool,
    allow_shell_meta: bool,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    agents: Vec<String>,
    tools: Vec<String>,
    effect: Effect,
    args: Vec<CompiledArgConstraint>,
    when: Option<RuleWhenConfig>,
}

/// Compiled, immutable policy engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    rules: Vec<CompiledRule>,
    tool_risks: BTreeMap<String, RiskClass>,
    profile: Option<SecurityProfile>,
}

impl PolicyEngine {
    /// Compile a `PolicyEngine` from a validated `Config`.
    pub fn from_config(cfg: &Config) -> Result<Self, PolicyCompileError> {
        let expanded = crate::profile::expand_profile_config(cfg);
        let tool_risks = expanded
            .tools
            .iter()
            .map(|(name, t)| (name.clone(), t.risk))
            .collect();

        let mut rules = Vec::with_capacity(expanded.rules.len());
        for rule in &expanded.rules {
            let mut compiled_args = Vec::with_capacity(rule.args.len());
            for (ptr, c) in &rule.args {
                compiled_args.push(compile_constraint(&rule.id, ptr, c)?);
            }
            rules.push(CompiledRule {
                id: rule.id.clone(),
                agents: rule.agents.clone(),
                tools: rule.tools.clone(),
                effect: rule.effect,
                args: compiled_args,
                when: rule.when.clone(),
            });
        }

        Ok(Self {
            rules,
            tool_risks,
            profile: cfg.profile,
        })
    }

    /// Pure policy evaluation (FR-POL-1, FR-POL-2, FR-POL-3, FR-POL-7, FR-POL-8).
    /// Precedence: any `deny` > any `approve` > any `allow` > `default_deny`.
    pub fn evaluate(
        &self,
        agent_id: &str,
        tool_name: &str,
        args: &Value,
        ctx: &EvalContext,
    ) -> Decision {
        let started = Instant::now();
        let risk_class = self
            .tool_risks
            .get(tool_name)
            .copied()
            .unwrap_or_else(|| crate::profile::infer_risk_class(tool_name, None));

        // Secret-like argument keys are denied unless a matching rule constrains that pointer.
        let secret_keys = crate::guards::secret_coercion_keys(args);
        if !secret_keys.is_empty() {
            let covered = self.rules.iter().any(|rule| {
                agent_matches(&rule.agents, agent_id)
                    && tool_matches(&rule.tools, tool_name)
                    && matches!(rule.effect, Effect::Allow | Effect::Approve)
                    && secret_keys.iter().all(|k| {
                        let ptr = if k.starts_with('/') {
                            k.clone()
                        } else {
                            format!("/{}", k.replace('.', "/"))
                        };
                        rule.args
                            .iter()
                            .any(|c| c.pointer == ptr || c.pointer == *k)
                    })
            });
            if !covered {
                return Decision {
                    decision: DecisionKind::Deny,
                    rule_ids: vec!["oos_secret_param".into()],
                    reason: format!(
                        "out-of-scope secret-like parameter(s): {}",
                        secret_keys.join(", ")
                    ),
                    risk_class,
                    eval_us: started.elapsed().as_micros() as u64,
                };
            }
        }

        // Exec tools: reject shell metacharacters unless allow_shell_meta on a matching rule.
        if risk_class == RiskClass::Exec && crate::guards::args_contain_shell_meta(args) {
            let allows_meta = self.rules.iter().any(|rule| {
                agent_matches(&rule.agents, agent_id)
                    && tool_matches(&rule.tools, tool_name)
                    && matches!(rule.effect, Effect::Allow | Effect::Approve)
                    && rule.args.iter().any(|c| c.allow_shell_meta)
            });
            if !allows_meta {
                return Decision {
                    decision: DecisionKind::Deny,
                    rule_ids: vec!["shell_metachar".into()],
                    reason: "exec tool arguments contain shell metacharacters".into(),
                    risk_class,
                    eval_us: started.elapsed().as_micros() as u64,
                };
            }
        }

        // Egress / host_in: default SSRF blocklist for URL-shaped args (FR-POL-3).
        if risk_class == RiskClass::Egress {
            let mut explicit_hosts = Vec::new();
            for rule in &self.rules {
                if agent_matches(&rule.agents, agent_id)
                    && tool_matches(&rule.tools, tool_name)
                    && matches!(rule.effect, Effect::Allow | Effect::Approve)
                {
                    for c in &rule.args {
                        if let Some(hosts) = &c.host_in {
                            for h in hosts {
                                match h {
                                    HostPattern::Exact(s) => explicit_hosts.push(s.clone()),
                                    HostPattern::WildcardSuffix(_) => {}
                                }
                            }
                        }
                    }
                }
            }
            if let Err(msg) = scan_args_for_ssrf(args, &explicit_hosts) {
                return Decision {
                    decision: DecisionKind::Deny,
                    rule_ids: vec!["ssrf_blocked".into()],
                    reason: msg,
                    risk_class,
                    eval_us: started.elapsed().as_micros() as u64,
                };
            }
        }

        let mut deny_ids = Vec::new();
        let mut approve_ids = Vec::new();
        let mut allow_ids = Vec::new();
        let mut closest_failure: Option<String> = None;

        for rule in &self.rules {
            if !agent_matches(&rule.agents, agent_id)
                || !tool_matches(&rule.tools, tool_name)
                || !when_matches(rule.when.as_ref(), ctx)
            {
                continue;
            }

            if let Err(reason) = check_rule_args(&rule.args, args, rule.effect) {
                if !matches!(rule.effect, Effect::Deny) && closest_failure.is_none() {
                    closest_failure = Some(format!("rule '{}' failed: {reason}", rule.id));
                }
                continue;
            }

            match rule.effect {
                Effect::Deny => deny_ids.push(rule.id.clone()),
                Effect::Approve => approve_ids.push(rule.id.clone()),
                Effect::Allow => allow_ids.push(rule.id.clone()),
            }
        }

        let (decision, rule_ids, reason) = if !deny_ids.is_empty() {
            let reason = format!("denied by rule(s): {}", deny_ids.join(", "));
            (DecisionKind::Deny, deny_ids, reason)
        } else if !approve_ids.is_empty() {
            let reason = format!("approval required by rule(s): {}", approve_ids.join(", "));
            (DecisionKind::Approve, approve_ids, reason)
        } else if !allow_ids.is_empty() {
            let reason = format!("allowed by rule(s): {}", allow_ids.join(", "));
            (DecisionKind::Allow, allow_ids, reason)
        } else if self.profile.is_some() && crate::profile::args_path_has_traversal(args) {
            (
                DecisionKind::Deny,
                vec!["profile:path-traversal-deny".to_string()],
                "path traversal rejected by profile".to_string(),
            )
        } else if closest_failure.is_some() {
            let reason = closest_failure.unwrap_or_else(|| "constraint failed".to_string());
            (DecisionKind::Deny, vec!["default_deny".to_string()], reason)
        } else if let Some(profile) = self.profile
            && let Some((kind, rule_id, reason)) =
                crate::profile::profile_default_decision(profile, risk_class)
        {
            (kind, vec![rule_id.to_string()], reason)
        } else {
            let reason = "no matching policy rule".to_string();
            (DecisionKind::Deny, vec!["default_deny".to_string()], reason)
        };

        Decision {
            decision,
            rule_ids,
            reason,
            risk_class,
            eval_us: started.elapsed().as_micros() as u64,
        }
    }

    /// Whether `tools/list` should expose `tool_name` to `agent_id` (FR-POL-6).
    /// Returns true if at least one `allow` or `approve` rule matches `(agent_id, tool_name)`
    /// (ignoring arg constraints) and no unconditional `deny` rule matches.
    pub fn can_list_tool(&self, agent_id: &str, tool_name: &str) -> bool {
        let mut has_allow_or_approve = false;
        for rule in &self.rules {
            if !agent_matches(&rule.agents, agent_id) || !tool_matches(&rule.tools, tool_name) {
                continue;
            }
            match rule.effect {
                Effect::Deny if rule.args.is_empty() && rule.when.is_none() => return false,
                Effect::Allow | Effect::Approve => has_allow_or_approve = true,
                Effect::Deny => {}
            }
        }
        has_allow_or_approve
    }

    /// Resolve effective risk class for a tool using config + backend annotations (FR-POL-5).
    pub fn risk_class_for(&self, tool_name: &str, annotations: Option<&Value>) -> RiskClass {
        effective_risk_class(self.tool_risks.get(tool_name).copied(), annotations)
    }
}

/// Validate `tools/call` arguments against a tool's `inputSchema` (JSON Schema draft 2020-12, FR-POL-4).
/// Fails closed if the schema itself is invalid.
pub fn validate_tool_args(schema: &Value, args: &Value) -> Result<(), String> {
    let validator = jsonschema::draft202012::new(schema)
        .map_err(|e| format!("invalid tool inputSchema: {e}"))?;
    validator
        .validate(args)
        .map_err(|e| format!("schema_invalid_args: {e}"))
}

fn risk_rank(r: RiskClass) -> u8 {
    match r {
        RiskClass::Read => 0,
        RiskClass::Write => 1,
        RiskClass::Egress => 2,
        RiskClass::Delete => 3,
        RiskClass::Exec => 4,
        RiskClass::Financial => 5,
    }
}

fn tighten_risk(current: RiskClass, candidate: RiskClass) -> RiskClass {
    if risk_rank(candidate) > risk_rank(current) {
        candidate
    } else {
        current
    }
}

/// Compute effective risk class from optional config override and backend annotations (FR-POL-5).
/// Unclassified tools default to `Exec`. Backend hints can only tighten, never lower, a risk class.
pub fn effective_risk_class(
    configured: Option<RiskClass>,
    annotations: Option<&Value>,
) -> RiskClass {
    let mut risk = configured.unwrap_or(RiskClass::Exec);
    if let Some(ann) = annotations {
        if ann.get("openWorldHint").and_then(Value::as_bool) == Some(true) {
            risk = tighten_risk(risk, RiskClass::Egress);
        }
        if ann.get("destructiveHint").and_then(Value::as_bool) == Some(true) {
            risk = tighten_risk(risk, RiskClass::Delete);
        }
    }
    risk
}

fn compile_constraint(
    rule_id: &str,
    pointer: &str,
    cfg: &ArgConstraintConfig,
) -> Result<CompiledArgConstraint, PolicyCompileError> {
    let path_within = match &cfg.path_within {
        Some(prefixes) => {
            let mut compiled = Vec::with_capacity(prefixes.len());
            for p in prefixes {
                let segs =
                    normalize_abs_path(p).map_err(|msg| PolicyCompileError::InvalidConstraint {
                        rule_id: rule_id.to_string(),
                        pointer: pointer.to_string(),
                        message: format!("invalid path_within prefix '{p}': {msg}"),
                    })?;
                compiled.push(segs);
            }
            Some(compiled)
        }
        None => None,
    };

    let host_in = cfg.host_in.as_ref().map(|hosts| {
        hosts
            .iter()
            .map(|h| {
                let lower = h.to_ascii_lowercase();
                if let Some(suffix) = lower.strip_prefix("*.") {
                    HostPattern::WildcardSuffix(suffix.to_string())
                } else {
                    HostPattern::Exact(lower)
                }
            })
            .collect()
    });

    let schemes = cfg
        .schemes
        .as_ref()
        .map(|s| s.iter().map(|x| x.to_ascii_lowercase()).collect())
        .unwrap_or_else(|| vec!["https".to_string()]);

    let regex = match &cfg.regex {
        Some(pat) => {
            let anchored = format!("^(?:{pat})$");
            let re = Regex::new(&anchored).map_err(|e| PolicyCompileError::InvalidConstraint {
                rule_id: rule_id.to_string(),
                pointer: pointer.to_string(),
                message: format!("invalid regex: {e}"),
            })?;
            Some(re)
        }
        None => None,
    };

    Ok(CompiledArgConstraint {
        pointer: pointer.to_string(),
        path_within,
        host_in,
        schemes,
        regex,
        enum_values: cfg.enum_values.clone(),
        max_len: cfg.max_len,
        min: cfg.min,
        max: cfg.max,
        forbid: cfg.forbid.unwrap_or(false),
        allow_shell_meta: cfg.allow_shell_meta.unwrap_or(false),
    })
}

fn check_rule_args(
    constraints: &[CompiledArgConstraint],
    args: &Value,
    effect: Effect,
) -> Result<(), String> {
    let requires_applicable_constraint = constraints.iter().any(|c| {
        c.forbid
            || c.path_within.is_some()
            || c.host_in.is_some()
            || c.regex.is_some()
            || c.enum_values.is_some()
            || c.max_len.is_some()
            || c.min.is_some()
            || c.max.is_some()
    });
    let mut evaluated_constraint = false;

    for c in constraints {
        let val = args.pointer(&c.pointer);
        if c.forbid {
            if val.is_some() {
                return Err(format!("{} is forbidden", c.pointer));
            }
            continue;
        }

        let has_value_checks = c.path_within.is_some()
            || c.host_in.is_some()
            || c.regex.is_some()
            || c.enum_values.is_some()
            || c.max_len.is_some()
            || c.min.is_some()
            || c.max.is_some();

        if !has_value_checks {
            continue;
        }

        let Some(v) = val else {
            // Optional arguments: absence means this constraint does not apply.
            continue;
        };
        evaluated_constraint = true;

        if let Some(prefixes) = &c.path_within {
            let Some(s) = v.as_str() else {
                return Err(format!("{} path_within requires string", c.pointer));
            };
            check_path_within(s, prefixes)
                .map_err(|msg| format!("{} path_within: {msg}", c.pointer))?;
        }

        if let Some(hosts) = &c.host_in {
            let Some(s) = v.as_str() else {
                return Err(format!("{} host_in requires string URL", c.pointer));
            };
            check_host_in(s, hosts, &c.schemes)
                .map_err(|msg| format!("{} host_in: {msg}", c.pointer))?;
        }

        if let Some(allowed) = &c.enum_values
            && !allowed.contains(v)
        {
            return Err(format!("{} not in allowed enum", c.pointer));
        }

        if let Some(max_len) = c.max_len {
            let Some(s) = v.as_str() else {
                return Err(format!("{} max_len requires string", c.pointer));
            };
            if s.chars().count() > max_len {
                return Err(format!("{} exceeds max_len {max_len}", c.pointer));
            }
        }

        if let Some(re) = &c.regex {
            let Some(s) = v.as_str() else {
                return Err(format!("{} regex requires string", c.pointer));
            };
            if !re.is_match(s) {
                return Err(format!("{} does not match regex", c.pointer));
            }
        }

        if c.min.is_some() || c.max.is_some() {
            let Some(n) = v.as_f64() else {
                return Err(format!("{} min/max requires number", c.pointer));
            };
            if let Some(min) = c.min
                && n < min
            {
                return Err(format!("{} is below min {min}", c.pointer));
            }
            if let Some(max) = c.max
                && n > max
            {
                return Err(format!("{} exceeds max {max}", c.pointer));
            }
        }
    }

    if requires_applicable_constraint && !evaluated_constraint {
        return match effect {
            Effect::Deny | Effect::Approve => Err("no applicable arg constraints".into()),
            Effect::Allow => Ok(()),
        };
    }
    Ok(())
}

/// Normalize an absolute path per FR-POL-3:
/// percent-decode once, reject NUL and backslash, require absolute, normalize `.`/`..` lexically,
/// reject if normalization escapes `/`.
fn normalize_abs_path(raw: &str) -> Result<Vec<String>, &'static str> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err("contains NUL or backslash");
    }
    let decoded = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| "invalid UTF-8 after percent-decoding")?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return Err("contains NUL or backslash after decoding");
    }
    if !decoded.starts_with('/') {
        return Err("path must be absolute");
    }

    let mut segments: Vec<String> = Vec::new();
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err("path traversal escapes root");
                }
            }
            seg => segments.push(seg.to_string()),
        }
    }
    Ok(segments)
}

fn check_path_within(raw: &str, prefixes: &[Vec<String>]) -> Result<(), &'static str> {
    let segments = normalize_abs_path(raw)?;
    let matched = prefixes.iter().any(|prefix| {
        segments.len() >= prefix.len()
            && segments
                .iter()
                .zip(prefix.iter())
                .all(|(seg, pref)| seg == pref)
    });
    if matched {
        Ok(())
    } else {
        Err("outside allowed prefixes")
    }
}

fn check_host_in(
    raw: &str,
    patterns: &[HostPattern],
    allowed_schemes: &[String],
) -> Result<(), &'static str> {
    let parsed = Url::parse(raw).map_err(|_| "invalid URL")?;
    if !allowed_schemes.iter().any(|s| s == parsed.scheme()) {
        return Err("disallowed URL scheme");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL userinfo is forbidden");
    }
    let Some(host) = parsed.host() else {
        return Err("URL missing host");
    };

    // SSRF defaults: block metadata/loopback/link-local unless explicitly allowlisted.
    let host_s = match &host {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let explicitly_listed = patterns.iter().any(|p| match p {
        HostPattern::Exact(h) => {
            h.eq_ignore_ascii_case(&host_s) || h.eq_ignore_ascii_case(&format!("[{host_s}]"))
        }
        HostPattern::WildcardSuffix(_) => false,
    });
    if crate::guards::is_blocked_ssrf_host(&host_s) && !explicitly_listed {
        return Err("ssrf_blocked host");
    }

    let matched = match host {
        Host::Ipv4(ip) => {
            let s = ip.to_string();
            patterns
                .iter()
                .any(|p| matches!(p, HostPattern::Exact(h) if h == &s))
        }
        Host::Ipv6(ip) => {
            let plain = ip.to_string();
            let bracketed = format!("[{plain}]");
            patterns
                .iter()
                .any(|p| matches!(p, HostPattern::Exact(h) if h == &plain || h == &bracketed))
        }
        Host::Domain(dom) => {
            let lower = dom.trim_end_matches('.').to_ascii_lowercase();
            patterns.iter().any(|p| match p {
                HostPattern::Exact(h) => lower == *h,
                HostPattern::WildcardSuffix(suffix) => {
                    lower.len() > suffix.len() + 1
                        && lower.ends_with(suffix.as_str())
                        && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.'
                }
            })
        }
    };

    if matched {
        Ok(())
    } else {
        Err("host not in allowlist")
    }
}

/// Walk args for URL-looking strings and apply default SSRF blocklist.
fn scan_args_for_ssrf(args: &Value, explicit_allow: &[String]) -> Result<(), String> {
    match args {
        Value::String(s) => {
            if looks_like_url(s) {
                crate::guards::check_ssrf_url(s, explicit_allow)?;
            }
        }
        Value::Array(a) => {
            for v in a {
                scan_args_for_ssrf(v, explicit_allow)?;
            }
        }
        Value::Object(m) => {
            for v in m.values() {
                scan_args_for_ssrf(v, explicit_allow)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn looks_like_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn agent_matches(patterns: &[String], agent_id: &str) -> bool {
    patterns.iter().any(|p| p == "*" || p == agent_id)
}

fn tool_matches(patterns: &[String], tool_name: &str) -> bool {
    patterns.iter().any(|p| glob_match(p, tool_name))
}

fn when_matches(when: Option<&RuleWhenConfig>, ctx: &EvalContext) -> bool {
    let Some(w) = when else {
        return true;
    };
    if let Some(want) = w.run_tainted
        && ctx.run_tainted != want
    {
        return false;
    }
    if let Some(req_labels) = &w.taint_labels
        && !req_labels
            .iter()
            .all(|l| ctx.taint_labels.iter().any(|c| c == l))
    {
        return false;
    }
    true
}

/// Linear-time wildcard glob matcher where `*` matches zero or more characters.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0, 0);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

use std::path::Path;
use std::sync::{Arc, RwLock};

/// Atomic snapshot of config + compiled policy engine for hot reload (FR-CFG-3).
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub config: Config,
    pub engine: PolicyEngine,
}

/// Lock-free-read / atomic-swap policy store supporting SIGHUP/file hot reload (FR-CFG-3).
/// On any parse, validation, or compile failure, the previous snapshot stays active.
pub struct ReloadablePolicy {
    inner: RwLock<Arc<PolicySnapshot>>,
}

impl ReloadablePolicy {
    pub fn from_config(config: Config) -> Result<Self, PolicyCompileError> {
        let engine = PolicyEngine::from_config(&config)?;
        Ok(Self {
            inner: RwLock::new(Arc::new(PolicySnapshot { config, engine })),
        })
    }

    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        let config = crate::config::parse_str(input).map_err(|errs| {
            errs.into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        Self::from_config(config).map_err(|e| e.to_string())
    }

    /// Return the currently active policy snapshot.
    pub fn current(&self) -> Arc<PolicySnapshot> {
        Arc::clone(&self.inner.read().expect("reloadable policy read lock"))
    }

    /// Validate, compile, and atomically swap policy from a TOML string.
    /// Rejects invalid configs without modifying the active policy.
    pub fn reload_from_str(&self, input: &str) -> Result<(), String> {
        let config = crate::config::parse_str(input).map_err(|errs| {
            errs.into_iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        let engine = PolicyEngine::from_config(&config).map_err(|e| e.to_string())?;
        let mut guard = self.inner.write().expect("reloadable policy write lock");
        *guard = Arc::new(PolicySnapshot { config, engine });
        Ok(())
    }

    /// Validate, compile, and atomically swap policy from a file on disk.
    pub fn reload_from_file(&self, path: &Path) -> Result<(), String> {
        let contents = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        self.reload_from_str(&contents)
    }
}

/// Construct a fail-closed Deny decision on any internal security-stage error (NFR-SEC-1).
pub fn fail_closed_decision(stage: &str, detail: &str) -> Decision {
    Decision {
        decision: DecisionKind::Deny,
        rule_ids: vec![format!("internal_error_{stage}")],
        reason: format!("fail-closed internal error in {stage}: {detail}"),
        risk_class: RiskClass::Exec,
        eval_us: 0,
    }
}
