//! Policy argument constraint tests (M2.2, FR-POL-3).

use mcproxy::config;
use mcproxy::policy::{DecisionKind, EvalContext, PolicyEngine};
use serde_json::json;

fn engine_from_toml(toml: &str) -> PolicyEngine {
    let cfg = config::parse_str(toml).expect("valid policy config");
    PolicyEngine::from_config(&cfg).expect("compile policy engine")
}

#[test]
fn path_within_blocks_traversal() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "read-docs"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "allow"
args."/path" = { path_within = ["/data/docs"] }
"#,
    );

    let ctx = EvalContext::default();

    // Allowed paths inside /data/docs
    for ok in ["/data/docs", "/data/docs/a.txt", "/data/docs/sub/./b.md"] {
        let d = engine.evaluate("bot", "fs__read_file", &json!({ "path": ok }), &ctx);
        assert_eq!(d.decision, DecisionKind::Allow, "expected allow for {ok}");
    }

    // Traversal, percent-encoded traversal, backslash, NUL, relative path must all be denied.
    for bad in [
        "/data/docs/../../etc/passwd",
        "/data/docs/%2e%2e/secret.txt",
        "/data/docs/%2E%2E/%2e%2e/etc/passwd",
        "/data/docs/foo\\..\\..\\etc\\passwd",
        "/data/docs/a.txt\0.jpg",
        "/data/docs/a.txt%00.jpg",
        "data/docs/a.txt",
        "/etc/passwd",
    ] {
        let d = engine.evaluate("bot", "fs__read_file", &json!({ "path": bad }), &ctx);
        assert_eq!(d.decision, DecisionKind::Deny, "expected deny for {bad:?}");
        assert_eq!(d.rule_ids, vec!["default_deny"]);
        assert!(
            d.reason.contains("/path") || d.reason.contains("path_within"),
            "reason should name failing constraint for {bad:?}: {}",
            d.reason
        );
    }
}

#[test]
fn path_within_segment_boundary() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "read-docs"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "allow"
args."/path" = { path_within = ["/data/docs"] }
"#,
    );

    let ctx = EvalContext::default();
    let d = engine.evaluate(
        "bot",
        "fs__read_file",
        &json!({ "path": "/data/docs2/secret.txt" }),
        &ctx,
    );
    assert_eq!(d.decision, DecisionKind::Deny);

    let d_prefix = engine.evaluate(
        "bot",
        "fs__read_file",
        &json!({ "path": "/data/docs_extra/file" }),
        &ctx,
    );
    assert_eq!(d_prefix.decision, DecisionKind::Deny);
}

#[test]
fn host_in_suffix_on_dot_boundary() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "fetch-wiki"
agents = ["bot"]
tools = ["web__fetch"]
effect = "allow"
args."/url" = { host_in = ["*.wikipedia.org", "docs.rs"] }
"#,
    );

    let ctx = EvalContext::default();

    for ok in [
        "https://en.wikipedia.org/wiki/Rust",
        "https://sub.en.wikipedia.org/a",
        "https://docs.rs/serde",
    ] {
        let d = engine.evaluate("bot", "web__fetch", &json!({ "url": ok }), &ctx);
        assert_eq!(d.decision, DecisionKind::Allow, "expected allow for {ok}");
    }

    // Must not match fake suffix without dot boundary, bare apex for *.domain, or http scheme.
    for bad in [
        "https://evilwikipedia.org/x",
        "https://wikipedia.org/x",
        "https://notdocs.rs/x",
        "http://en.wikipedia.org/wiki/Rust",
        "file:///etc/passwd",
    ] {
        let d = engine.evaluate("bot", "web__fetch", &json!({ "url": bad }), &ctx);
        assert_eq!(d.decision, DecisionKind::Deny, "expected deny for {bad}");
    }
}

#[test]
fn host_in_rejects_userinfo_and_ip() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "fetch-wiki"
agents = ["bot"]
tools = ["web__fetch"]
effect = "allow"
args."/url" = { host_in = ["*.wikipedia.org", "docs.rs"] }
"#,
    );

    let ctx = EvalContext::default();
    for bad in [
        "https://user:pass@docs.rs/a",
        "https://docs.rs@evil.com/a",
        "https://127.0.0.1/secret",
        "https://[::1]/secret",
        "https://169.254.169.254/latest/meta-data",
    ] {
        let d = engine.evaluate("bot", "web__fetch", &json!({ "url": bad }), &ctx);
        assert_eq!(d.decision, DecisionKind::Deny, "expected deny for {bad}");
    }

    // Explicit IP literal in host_in is allowed when listed.
    let ip_engine = engine_from_toml(
        r#"
[[rules]]
id = "fetch-local"
agents = ["bot"]
tools = ["web__fetch"]
effect = "allow"
args."/url" = { host_in = ["127.0.0.1"], schemes = ["http", "https"] }
"#,
    );
    let d_ok = ip_engine.evaluate(
        "bot",
        "web__fetch",
        &json!({ "url": "http://127.0.0.1:8080/ok" }),
        &ctx,
    );
    assert_eq!(d_ok.decision, DecisionKind::Allow);
}

#[test]
fn scalar_constraints_enforced() {
    let engine = engine_from_toml(
        r#"
[[rules]]
id = "scoped-query"
agents = ["bot"]
tools = ["db__query"]
effect = "allow"
args."/env" = { enum = ["dev", "staging"] }
args."/table" = { regex = "[a-z_]+", max_len = 16 }
args."/limit" = { min = 1, max = 100 }
args."/raw_sql" = { forbid = true }
"#,
    );

    let ctx = EvalContext::default();

    // All constraints satisfied.
    let ok = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "users_v2".replace('2', ""), "limit": 50 }),
        &ctx,
    );
    assert_eq!(ok.decision, DecisionKind::Allow);

    // Enum failure.
    let bad_enum = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "prod", "table": "users", "limit": 10 }),
        &ctx,
    );
    assert_eq!(bad_enum.decision, DecisionKind::Deny);

    // Regex anchored failure (contains uppercase or digits).
    let bad_regex = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "users;DROP", "limit": 10 }),
        &ctx,
    );
    assert_eq!(bad_regex.decision, DecisionKind::Deny);

    // max_len failure.
    let bad_len = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "a_very_long_table_name", "limit": 10 }),
        &ctx,
    );
    assert_eq!(bad_len.decision, DecisionKind::Deny);

    // min / max failure.
    let bad_min = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "users", "limit": 0 }),
        &ctx,
    );
    assert_eq!(bad_min.decision, DecisionKind::Deny);

    let bad_max = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "users", "limit": 101 }),
        &ctx,
    );
    assert_eq!(bad_max.decision, DecisionKind::Deny);

    // forbid failure (argument present).
    let bad_forbid = engine.evaluate(
        "bot",
        "db__query",
        &json!({ "env": "dev", "table": "users", "limit": 10, "raw_sql": "SELECT 1" }),
        &ctx,
    );
    assert_eq!(bad_forbid.decision, DecisionKind::Deny);
}
