//! Config parsing, strict validation, and `check-config` CLI tests (FR-CFG-1, FR-CFG-2).

use std::path::PathBuf;
use std::process::Command;

fn demo_config_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/demo.toml")
}

#[test]
fn config_example_parses() {
    let path = demo_config_path();
    let cfg =
        mcproxy::config::load_file(&path).expect("examples/demo.toml must parse and validate");

    assert_eq!(cfg.backends.len(), 2);
    assert_eq!(cfg.backends[0].id, "fs");
    assert_eq!(cfg.backends[1].id, "web");
    assert_eq!(cfg.agents.len(), 1);
    assert_eq!(cfg.agents[0].id, "research-bot");
    assert_eq!(cfg.rules.len(), 4);

    let out = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args(["check-config", path.to_str().expect("utf8 path")])
        .output()
        .expect("run mcproxy check-config");
    assert!(
        out.status.success(),
        "check-config failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn config_unknown_key_rejected() {
    let bad_toml = r#"
[server]
listen = "127.0.0.1:8787"
bogus_option = true
"#;
    let err = mcproxy::config::parse_str(bad_toml).expect_err("unknown key must be rejected");
    let msg = err
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        msg.contains("bogus_option") || msg.contains("unknown field"),
        "error should mention unknown field: {msg}"
    );

    // Also verify unknown key inside a nested section is rejected.
    let nested_bad = r#"
[[backends]]
id = "fs"
transport = { stdio = { command = "echo", extra_key = 1 } }
trust = "trusted"
"#;
    assert!(
        mcproxy::config::parse_str(nested_bad).is_err(),
        "unknown nested key must be rejected"
    );
}

#[test]
fn config_secret_literal_rejected() {
    // 1. Secret literal placed in a *_env field instead of an env var name.
    let literal_in_env = r#"
[server]
admin_token_env = "sk-live-1234567890abcdef"
"#;
    let errs = mcproxy::config::parse_str(literal_in_env)
        .expect_err("secret literal in admin_token_env must be rejected");
    let msg = errs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        msg.contains("server.admin_token_env"),
        "error should report field path: {msg}"
    );

    // 2. Bearer token literal in backend credentials.
    let bearer_literal = r#"
[[backends]]
id = "web"
transport = { http = { url = "https://fetch.internal/mcp" } }
credentials = { bearer_env = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig" }
trust = "untrusted"
"#;
    let errs = mcproxy::config::parse_str(bearer_literal)
        .expect_err("Bearer literal in bearer_env must be rejected");
    let msg = errs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        msg.contains("backends[0].credentials.bearer_env"),
        "error should report field path: {msg}"
    );

    // 3. Direct non-*_env secret key (e.g. admin_token = "...") is rejected.
    let direct_secret_key = r#"
[server]
admin_token = "super-secret-value"
"#;
    assert!(
        mcproxy::config::parse_str(direct_secret_key).is_err(),
        "direct secret key must be rejected"
    );

    // 4. Secret literal embedded in a backend HTTP URL (userinfo).
    let url_creds = r#"
[[backends]]
id = "web"
transport = { http = { url = "https://user:secretpass@fetch.internal/mcp" } }
trust = "untrusted"
"#;
    let errs = mcproxy::config::parse_str(url_creds)
        .expect_err("URL with embedded credentials must be rejected");
    let msg = errs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        msg.contains("backends[0].transport.http.url"),
        "error should report URL field path: {msg}"
    );

    // 5. CLI check-config exits non-zero and prints the error path for a bad file.
    let tmp = std::env::temp_dir().join("mcproxy_test_bad_secret.toml");
    std::fs::write(&tmp, literal_in_env).expect("write temp config");
    let out = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args(["check-config", tmp.to_str().expect("utf8 path")])
        .output()
        .expect("run mcproxy check-config");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        !out.status.success(),
        "check-config must fail on invalid config"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("server.admin_token_env"),
        "check-config stderr should include field path: {stderr}"
    );
}
