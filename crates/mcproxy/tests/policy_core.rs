//! Core policy rule evaluation, precedence, decision object, and purity tests (M2.1).

use mcproxy::config;
use mcproxy::policy::{DecisionKind, EvalContext, PolicyEngine};
use serde_json::json;

fn engine_from_toml(toml: &str) -> PolicyEngine {
    let cfg = config::parse_str(toml).expect("valid policy config");
    PolicyEngine::from_config(&cfg).expect("compile policy engine")
}

#[test]
fn default_deny_names_rule() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "allow-fs-read"
agents = ["research-bot"]
tools = ["fs__read_file"]
effect = "allow"
"#,
    );

    // Different agent -> default_deny
    let d1 = engine.evaluate(
        "other-bot",
        "fs__read_file",
        &json!({}),
        &EvalContext::default(),
    );
    assert_eq!(d1.decision, DecisionKind::Deny);
    assert_eq!(d1.rule_ids, vec!["default_deny"]);
    assert!(!d1.reason.is_empty());

    // Different tool -> default_deny
    let d2 = engine.evaluate(
        "research-bot",
        "fs__delete_file",
        &json!({}),
        &EvalContext::default(),
    );
    assert_eq!(d2.decision, DecisionKind::Deny);
    assert_eq!(d2.rule_ids, vec!["default_deny"]);
}

#[test]
fn deny_overrides_approve_and_allow() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "allow-all-fs"
agents = ["*"]
tools = ["fs__*"]
effect = "allow"

[[rules]]
id = "approve-deletes"
agents = ["*"]
tools = ["fs__delete_*"]
effect = "approve"

[[rules]]
id = "never-delete"
agents = ["*"]
tools = ["fs__delete_*"]
effect = "deny"
"#,
    );

    let d = engine.evaluate(
        "research-bot",
        "fs__delete_file",
        &json!({}),
        &EvalContext::default(),
    );
    assert_eq!(d.decision, DecisionKind::Deny);
    assert_eq!(d.rule_ids, vec!["never-delete"]);
}

#[test]
fn approve_overrides_allow() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "allow-all-fs"
agents = ["research-bot"]
tools = ["fs__*"]
effect = "allow"

[[rules]]
id = "writes-need-human"
agents = ["*"]
tools = ["fs__write_file"]
effect = "approve"
"#,
    );

    let d = engine.evaluate(
        "research-bot",
        "fs__write_file",
        &json!({}),
        &EvalContext::default(),
    );
    assert_eq!(d.decision, DecisionKind::Approve);
    assert_eq!(d.rule_ids, vec!["writes-need-human"]);

    // Non-write fs tool still allowed.
    let d_read = engine.evaluate(
        "research-bot",
        "fs__read_file",
        &json!({}),
        &EvalContext::default(),
    );
    assert_eq!(d_read.decision, DecisionKind::Allow);
    assert_eq!(d_read.rule_ids, vec!["allow-all-fs"]);
}

#[test]
fn decision_is_deterministic() {
    let engine = engine_from_toml(
        r#"
[tools."fs__write_file"]
risk = "write"

[[rules]]
id = "allow-read"
agents = ["bot-a"]
tools = ["fs__read_file"]
effect = "allow"

[[rules]]
id = "approve-write"
agents = ["*"]
tools = ["fs__write_file"]
effect = "approve"
"#,
    );

    let args = json!({ "path": "/data/docs/a.txt" });
    let ctx = EvalContext::default();
    let first = engine.evaluate("bot-a", "fs__write_file", &args, &ctx);
    for _ in 0..20 {
        let next = engine.evaluate("bot-a", "fs__write_file", &args, &ctx);
        assert_eq!(next.decision, first.decision);
        assert_eq!(next.rule_ids, first.rule_ids);
        assert_eq!(next.reason, first.reason);
        assert_eq!(next.risk_class, first.risk_class);
    }
}
