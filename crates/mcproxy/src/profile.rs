//! Secure profiles (`minimal` | `standard` | `strict`) and tool risk inference for zero-config mode.

use std::collections::BTreeMap;

use crate::config::{
    ArgConstraintConfig, Config, Effect, RiskClass, RuleConfig, SecurityProfile, TrustLevel,
};
use crate::policy::{DecisionKind, effective_risk_class};

/// Expand a config's `profile` into built-in `[[rules]]` inserted before any user rules.
pub fn expand_profile_config(cfg: &Config) -> Config {
    let Some(profile) = cfg.profile else {
        return cfg.clone();
    };

    let mut out = cfg.clone();
    let mut built_in = built_in_profile_rules(profile);
    built_in.append(&mut out.rules);
    out.rules = built_in;
    out
}

fn built_in_profile_rules(profile: SecurityProfile) -> Vec<RuleConfig> {
    let mut rules = vec![path_traversal_deny_rule()];

    if matches!(profile, SecurityProfile::Minimal) {
        rules.push(RuleConfig {
            id: "profile:minimal-allow-all".into(),
            agents: vec!["*".into()],
            tools: vec!["*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        });
    }

    rules
}

fn path_traversal_deny_rule() -> RuleConfig {
    let mut args = BTreeMap::new();
    args.insert(
        "/path".into(),
        ArgConstraintConfig {
            regex: Some(r"(?i)(\.\.|%2e%2e)".into()),
            ..ArgConstraintConfig::default()
        },
    );
    RuleConfig {
        id: "profile:path-traversal-deny".into(),
        agents: vec!["*".into()],
        tools: vec!["*".into()],
        effect: Effect::Deny,
        args,
        when: None,
    }
}

/// Infer tool risk from namespaced tool name and optional MCP annotations (name heuristics + hints).
pub fn infer_risk_class(tool_name: &str, annotations: Option<&serde_json::Value>) -> RiskClass {
    let local = tool_name
        .rsplit_once("__")
        .map(|(_, local)| local)
        .unwrap_or(tool_name);
    let hay = format!("{tool_name} {local}").to_ascii_lowercase();

    let from_name = if contains_any(
        &hay,
        &[
            "delete", "remove", "unlink", "rm_", "_rm", "destroy", "truncate",
        ],
    ) {
        RiskClass::Delete
    } else if contains_any(
        &hay,
        &[
            "fetch", "http", "https", "request", "download", "upload", "post", "put", "webhook",
            "url", "curl", "egress",
        ],
    ) {
        RiskClass::Egress
    } else if contains_any(
        &hay,
        &[
            "pay",
            "payment",
            "transfer",
            "invoice",
            "charge",
            "financial",
            "bank",
            "stripe",
            "purchase",
        ],
    ) {
        RiskClass::Financial
    } else if contains_any(
        &hay,
        &[
            "exec", "execute", "run", "shell", "bash", "command", "spawn", "process", "terminal",
            "script",
        ],
    ) {
        RiskClass::Exec
    } else if contains_any(
        &hay,
        &[
            "write", "create", "update", "patch", "append", "save", "mkdir", "move", "rename",
            "edit", "insert",
        ],
    ) {
        RiskClass::Write
    } else if contains_any(
        &hay,
        &[
            "read",
            "get",
            "list",
            "search",
            "find",
            "fetch_meta",
            "describe",
            "view",
            "open",
            "lookup",
            "query",
        ],
    ) {
        RiskClass::Read
    } else {
        RiskClass::Exec
    };

    effective_risk_class(Some(from_name), annotations)
}

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

pub fn is_sink_risk(risk: RiskClass) -> bool {
    !matches!(risk, RiskClass::Read)
}

/// True when `args` contains a `/path` string with `..` or percent-encoded traversal.
pub fn args_path_has_traversal(args: &serde_json::Value) -> bool {
    args.pointer("/path")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|raw| {
            let lower = raw.to_ascii_lowercase();
            lower.contains("..") || lower.contains("%2e%2e")
        })
}

/// Profile default when no explicit rule matched and no arg constraint failed.
pub fn profile_default_decision(
    profile: SecurityProfile,
    risk: RiskClass,
) -> Option<(DecisionKind, &'static str, String)> {
    match profile {
        SecurityProfile::Minimal => Some((
            DecisionKind::Allow,
            "profile:minimal-default",
            "minimal profile default allow".into(),
        )),
        SecurityProfile::Standard => {
            if is_sink_risk(risk) {
                Some((
                    DecisionKind::Approve,
                    "profile:standard-approve-sink",
                    format!("standard profile: {risk:?} sink requires approval"),
                ))
            } else {
                Some((
                    DecisionKind::Allow,
                    "profile:standard-allow-read",
                    "standard profile allows non-sink tools".into(),
                ))
            }
        }
        SecurityProfile::Strict => {
            if is_sink_risk(risk) {
                Some((
                    DecisionKind::Deny,
                    "profile:strict-deny-sink",
                    format!("strict profile: {risk:?} sink denied (allowlist required)"),
                ))
            } else {
                Some((
                    DecisionKind::Allow,
                    "profile:strict-allow-read",
                    "strict profile allows non-sink tools".into(),
                ))
            }
        }
    }
}

/// Apply trust-appropriate scan defaults for zero-config backends (`spotlight` on untrusted).
pub fn apply_profile_backend_defaults(cfg: &mut Config) {
    let Some(profile) = cfg.profile else {
        return;
    };
    let _ = profile;
    for backend in &mut cfg.backends {
        if backend.trust == TrustLevel::Untrusted {
            backend.scan.spotlight = true;
            if backend.scan.block_on == crate::config::ScanBlockOn::Never {
                backend.scan.block_on = crate::config::ScanBlockOn::High;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, IngressConfig, SecurityProfile, StdioIngressConfig};
    use crate::policy::{DecisionKind, EvalContext, PolicyEngine};
    use serde_json::json;

    #[test]
    fn infer_fetch_is_egress() {
        assert_eq!(infer_risk_class("web__fetch", None), RiskClass::Egress);
    }

    #[test]
    fn infer_read_file_is_read() {
        assert_eq!(infer_risk_class("fs__read_file", None), RiskClass::Read);
    }

    #[test]
    fn standard_profile_denies_dotdot_paths() {
        let cfg = Config {
            profile: Some(SecurityProfile::Standard),
            ingress: IngressConfig {
                jwt: None,
                stdio: Some(StdioIngressConfig {
                    agent_id: "local".into(),
                }),
            },
            ..Config::default()
        };
        let engine = PolicyEngine::from_config(&cfg).expect("engine");
        let d = engine.evaluate(
            "local",
            "fs__read_file",
            &json!({ "path": "/tmp/../../etc/passwd" }),
            &EvalContext::default(),
        );
        assert_eq!(d.decision, DecisionKind::Deny, "{:?}", d);
    }

    #[test]
    fn annotations_tighten_to_egress() {
        let ann = json!({ "openWorldHint": true });
        assert_eq!(
            infer_risk_class("fs__read_file", Some(&ann)),
            RiskClass::Egress
        );
    }
}
