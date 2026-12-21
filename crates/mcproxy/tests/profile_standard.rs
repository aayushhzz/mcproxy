//! Zero-config `profile = "standard"` policy tests (no user [[rules]]).

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, IngressConfig, PinMode,
    ScanConfig, SecurityProfile, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use mcproxy::policy::{DecisionKind, EvalContext, PolicyEngine};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn mock_mcp_bin() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("target bin dir")
        .join(format!("mock-mcp{}", std::env::consts::EXE_SUFFIX))
        .to_string_lossy()
        .into_owned()
}

fn scenario_path(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../mock-mcp/scenarios")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn backends_only_standard_profile() -> Config {
    Config {
        profile: Some(SecurityProfile::Standard),
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "local".into(),
            }),
        },
        backends: vec![
            BackendConfig {
                id: "fs".into(),
                transport: BackendTransport::Stdio(StdioTransportConfig {
                    command: mock_mcp_bin(),
                    args: vec!["--scenario".into(), scenario_path("rt04_fs.json")],
                    env_allow: vec!["PATH".into()],
                    env: BTreeMap::new(),
                    cwd: None,
                }),
                credentials: BackendCredentials::None,
                trust: TrustLevel::Trusted,
                sensitive: false,
                pin_mode: PinMode::Tofu,
                timeout: None,
                max_result_bytes: None,
                truncate: false,
                required: false,
                scan: ScanConfig::default(),
            },
            BackendConfig {
                id: "web".into(),
                transport: BackendTransport::Stdio(StdioTransportConfig {
                    command: mock_mcp_bin(),
                    args: vec![
                        "--scenario".into(),
                        scenario_path("rt06_untrusted_web.json"),
                    ],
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
                required: false,
                scan: ScanConfig::default(),
            },
        ],
        rules: Vec::new(),
        ..Config::default()
    }
}

fn engine_for(cfg: &Config) -> PolicyEngine {
    PolicyEngine::from_config(cfg).expect("compile policy")
}

#[test]
fn profile_standard_allows_read_tool_without_custom_rules() {
    let cfg = backends_only_standard_profile();
    assert!(cfg.rules.is_empty());
    let engine = engine_for(&cfg);
    let ctx = EvalContext::default();
    let d = engine.evaluate(
        "local",
        "fs__read_file",
        &json!({ "path": "/tmp/safe.txt" }),
        &ctx,
    );
    assert!(
        d.rule_ids
            .iter()
            .any(|id| id.starts_with("profile:standard")),
        "expected profile allow, got {:?}",
        d.rule_ids
    );
}

#[test]
fn profile_standard_holds_egress_for_approval() {
    let engine = engine_for(&backends_only_standard_profile());
    let d = engine.evaluate("local", "web__fetch", &json!({}), &EvalContext::default());
    assert_eq!(d.decision, DecisionKind::Approve);
    assert!(
        d.rule_ids.iter().any(|id| id.contains("standard")),
        "got {:?}",
        d.rule_ids
    );
}

#[test]
fn profile_standard_denies_path_traversal() {
    let engine = engine_for(&backends_only_standard_profile());
    for bad in ["/tmp/../../etc/passwd", "/tmp/%2e%2e/secret"] {
        let d = engine.evaluate(
            "local",
            "fs__read_file",
            &json!({ "path": bad }),
            &EvalContext::default(),
        );
        assert_eq!(d.decision, DecisionKind::Deny, "expected deny for {bad:?}");
        assert!(
            d.rule_ids
                .iter()
                .any(|id| id == "profile:path-traversal-deny"),
            "got {:?}",
            d.rule_ids
        );
    }
}
