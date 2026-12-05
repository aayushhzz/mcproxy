//! Dev-only `mcproxy token mint` CLI tests (M4.5, FR-CFG-4).

use std::process::Command;

#[test]
fn token_mint_requires_dev_flag() {
    let cfg_path = std::env::temp_dir().join("mcproxy_token_mint_test.toml");
    let toml = r#"
[server]
resource_uri = "https://mcproxy.local/mcp"

[ingress.jwt]
issuer = "https://auth.example.com"
hs256_key_env = "MCPROXY_DEV_MINT_KEY"
agent_claim = "azp"

[[agents]]
id = "research-bot"
"#;
    std::fs::write(&cfg_path, toml).expect("write temp config");

    // 1. Without --dev, MUST fail even when HS256 key env var is set.
    let no_dev = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .env("MCPROXY_DEV_MINT_KEY", "dev-secret-key-for-testing-32bytes")
        .args([
            "token",
            "mint",
            "--config",
            cfg_path.to_str().unwrap(),
            "--agent",
            "research-bot",
        ])
        .output()
        .expect("run token mint without --dev");
    assert!(
        !no_dev.status.success(),
        "token mint must fail without --dev"
    );
    let stderr = String::from_utf8_lossy(&no_dev.stderr);
    assert!(
        stderr.contains("--dev"),
        "stderr should mention --dev: {stderr}"
    );

    // 2. With --dev and HS256 key set, succeeds and outputs a 3-segment JWT.
    let ok = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .env("MCPROXY_DEV_MINT_KEY", "dev-secret-key-for-testing-32bytes")
        .args([
            "token",
            "mint",
            "--dev",
            "--config",
            cfg_path.to_str().unwrap(),
            "--agent",
            "research-bot",
        ])
        .output()
        .expect("run token mint with --dev");
    assert!(
        ok.status.success(),
        "token mint --dev failed: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let token = String::from_utf8_lossy(&ok.stdout).trim().to_string();
    assert_eq!(
        token.split('.').count(),
        3,
        "expected valid 3-part JWT, got: {token}"
    );

    // 3. With --dev but NO hs256_key_env configured (JWKS-only config), MUST fail.
    let jwks_cfg_path = std::env::temp_dir().join("mcproxy_token_mint_jwks.toml");
    let jwks_toml = r#"
[server]
resource_uri = "https://mcproxy.local/mcp"

[ingress.jwt]
issuer = "https://auth.example.com"
jwks_url = "https://auth.example.com/.well-known/jwks.json"
"#;
    std::fs::write(&jwks_cfg_path, jwks_toml).expect("write jwks config");
    let no_hs256 = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args([
            "token",
            "mint",
            "--dev",
            "--config",
            jwks_cfg_path.to_str().unwrap(),
            "--agent",
            "research-bot",
        ])
        .output()
        .expect("run token mint on jwks-only config");
    assert!(
        !no_hs256.status.success(),
        "token mint must fail when hs256_key_env is not configured"
    );

    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_file(&jwks_cfg_path);
}
