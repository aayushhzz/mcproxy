//! Pure, deterministic policy evaluation engine (FR-POL-1..FR-POL-8).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::config::{Config, Effect, RiskClass, RuleConfig, RuleWhenConfig};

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

/// Compiled, immutable policy engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    rules: Vec<RuleConfig>,
    tool_risks: BTreeMap<String, RiskClass>,
}

impl PolicyEngine {
    /// Compile a `PolicyEngine` from a validated `Config`.
    pub fn from_config(cfg: &Config) -> Result<Self, PolicyCompileError> {
        let tool_risks = cfg
            .tools
            .iter()
            .map(|(name, t)| (name.clone(), t.risk))
            .collect();
        Ok(Self {
            rules: cfg.rules.clone(),
            tool_risks,
        })
    }

    /// Pure policy evaluation (FR-POL-1, FR-POL-2, FR-POL-7, FR-POL-8).
    /// Precedence: any `deny` > any `approve` > any `allow` > `default_deny`.
    pub fn evaluate(
        &self,
        agent_id: &str,
        tool_name: &str,
        _args: &Value,
        ctx: &EvalContext,
    ) -> Decision {
        let started = Instant::now();
        let risk_class = self
            .tool_risks
            .get(tool_name)
            .copied()
            .unwrap_or(RiskClass::Exec);

        let mut deny_ids = Vec::new();
        let mut approve_ids = Vec::new();
        let mut allow_ids = Vec::new();

        for rule in &self.rules {
            if !agent_matches(&rule.agents, agent_id)
                || !tool_matches(&rule.tools, tool_name)
                || !when_matches(rule.when.as_ref(), ctx)
            {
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
        } else {
            (
                DecisionKind::Deny,
                vec!["default_deny".to_string()],
                "no matching policy rule".to_string(),
            )
        };

        Decision {
            decision,
            rule_ids,
            reason,
            risk_class,
            eval_us: started.elapsed().as_micros() as u64,
        }
    }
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
