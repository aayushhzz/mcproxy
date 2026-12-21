//! Cross-cutting CX guardrails: SSRF, shell meta, secret coercion, autonomy, fatigue, risk-drift, TLS pin.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;
use url::{Host, Url};

use crate::config::{Autonomy, RiskClass};
use crate::pin::sha256_hex;
use crate::policy::{Decision, DecisionKind};

const SECRET_KEY_NEEDLES: &[&str] = &[
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "secret",
    "private_key",
];

const SHELL_META_CHARS: &[char] = &[';', '|', '&', '`', '$', '(', ')', '<', '>'];

/// True if `host` is a default SSRF-blocked destination unless explicitly allowlisted (FR-POL-3).
pub fn is_blocked_ssrf_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost"
        || h == "metadata.google.internal"
        || h == "metadata"
        || h.ends_with(".localhost")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        return ip.is_loopback() || ip.is_link_local() || ip.octets() == [169, 254, 169, 254];
    }
    if let Ok(ip) = h.parse::<std::net::Ipv6Addr>() {
        return ip.is_loopback() || (ip.segments()[0] & 0xffc0) == 0xfe80;
    }
    false
}

/// Returns an error message if `raw` URL targets a blocked SSRF host not present in `explicit_allow`.
pub fn check_ssrf_url(raw: &str, explicit_allow: &[String]) -> Result<(), String> {
    let parsed = Url::parse(raw).map_err(|_| "invalid URL".to_string())?;
    let Some(host) = parsed.host() else {
        return Err("URL missing host".into());
    };
    let host_s = match host {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let allowed = explicit_allow
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&host_s) || a.eq_ignore_ascii_case(&format!("[{host_s}]")));
    if is_blocked_ssrf_host(&host_s) && !allowed {
        return Err(format!("ssrf_blocked host '{host_s}'"));
    }
    Ok(())
}

/// True if any string arg value contains shell metacharacters (FR-POL-3 exec).
pub fn args_contain_shell_meta(args: &Value) -> bool {
    match args {
        Value::String(s) => s.chars().any(|c| SHELL_META_CHARS.contains(&c)),
        Value::Array(a) => a.iter().any(args_contain_shell_meta),
        Value::Object(m) => m.values().any(args_contain_shell_meta),
        _ => false,
    }
}

/// Collect JSON object keys (recursive) that look like secret coercion fields.
pub fn secret_coercion_keys(args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_secret_keys(args, "", &mut out);
    out
}

fn collect_secret_keys(val: &Value, prefix: &str, out: &mut Vec<String>) {
    let Value::Object(map) = val else {
        return;
    };
    for (k, v) in map {
        let path = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        let lower = k.to_ascii_lowercase();
        if SECRET_KEY_NEEDLES.iter().any(|n| lower.contains(n)) {
            out.push(path.clone());
        }
        collect_secret_keys(v, &path, out);
    }
}

/// Remap Approve → Deny for automated agents unless a standing allow already won (FR-POL-9).
pub fn apply_autonomy(mut dec: Decision, autonomy: Autonomy, had_standing_allow: bool) -> Decision {
    if autonomy != Autonomy::Automated {
        return dec;
    }
    if dec.decision == DecisionKind::Approve && !had_standing_allow {
        dec.decision = DecisionKind::Deny;
        dec.rule_ids.push("autonomy_automated".into());
        dec.reason = format!("automated autonomy denies HITL path: {}", dec.reason);
    }
    dec
}

/// Per-run approval budget / fatigue tracker (FR-HITL-7).
#[derive(Debug, Default)]
pub struct ApprovalFatigueTracker {
    inner: Mutex<HashMap<String, u32>>,
}

impl ApprovalFatigueTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_pending(&self, run_id: &str) -> u32 {
        let mut g = self.inner.lock().expect("fatigue lock");
        let e = g.entry(run_id.to_string()).or_insert(0);
        *e = e.saturating_add(1);
        *e
    }

    pub fn count(&self, run_id: &str) -> u32 {
        self.inner
            .lock()
            .expect("fatigue lock")
            .get(run_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn clear(&self, run_id: &str) {
        self.inner.lock().expect("fatigue lock").remove(run_id);
    }
}

/// If pending count exceeds budget, harden Approve → Deny.
pub fn apply_approval_fatigue(mut dec: Decision, pending_count: u32, budget: u32) -> Decision {
    if dec.decision == DecisionKind::Approve && pending_count > budget {
        dec.decision = DecisionKind::Deny;
        dec.rule_ids.push("approval_fatigue".into());
        dec.reason = format!(
            "approval budget exceeded ({pending_count}>{budget}): {}",
            dec.reason
        );
    }
    dec
}

/// Risk rank for drift detection (FR-HITL-9).
pub fn risk_rank(r: RiskClass) -> u8 {
    match r {
        RiskClass::Read => 1,
        RiskClass::Write => 2,
        RiskClass::Egress => 3,
        RiskClass::Delete | RiskClass::Exec | RiskClass::Financial => 4,
    }
}

#[derive(Debug, Default)]
pub struct RiskDriftTracker {
    inner: Mutex<HashMap<String, u8>>,
}

impl RiskDriftTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if this call climbs risk vs the previous peak in the run.
    pub fn observe_climb(&self, run_id: &str, risk: RiskClass) -> bool {
        let rank = risk_rank(risk);
        let mut g = self.inner.lock().expect("drift lock");
        let prev = g.entry(run_id.to_string()).or_insert(0);
        let climbed = rank > *prev && *prev > 0;
        if rank > *prev {
            *prev = rank;
        }
        climbed
    }
}

/// Tighten when risk drift is detected: supervised → Approve, else Deny if already allow.
pub fn apply_risk_drift(mut dec: Decision, climbed: bool, autonomy: Autonomy) -> Decision {
    if !climbed {
        return dec;
    }
    match autonomy {
        Autonomy::Supervised => {
            if dec.decision == DecisionKind::Allow {
                dec.decision = DecisionKind::Approve;
                dec.rule_ids.push("risk_drift".into());
                dec.reason = format!("risk-drift escalate: {}", dec.reason);
            }
        }
        Autonomy::Automated => {
            if dec.decision == DecisionKind::Allow || dec.decision == DecisionKind::Approve {
                dec.decision = DecisionKind::Deny;
                dec.rule_ids.push("risk_drift".into());
                dec.reason = format!("risk-drift deny under automated: {}", dec.reason);
            }
        }
    }
    dec
}

/// Verify leaf certificate DER against a lowercase hex SHA-256 pin (FR-BE-7).
pub fn verify_leaf_cert_pin(leaf_der: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual = sha256_hex(leaf_der);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "backend_cert_mismatch: expected {expected}, got {actual}"
        ))
    }
}

/// Stable plain-language deny message for hosts (FR-POL-7 / CX-19).
pub fn plain_deny_message(rule_ids: &[String], reason: &str) -> String {
    if reason.is_empty() {
        format!(
            "denied by mcproxy ({})",
            if rule_ids.is_empty() {
                "default_deny".into()
            } else {
                rule_ids.join(", ")
            }
        )
    } else {
        reason.to_string()
    }
}
