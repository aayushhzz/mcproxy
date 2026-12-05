//! Backend stdio transport, clean env, and isolated startup failure tests (M1.2).

use std::collections::BTreeMap;
use std::path::PathBuf;

use mcproxy::backend::{BackendRegistry, BackendStatus};
use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, PinMode, ScanConfig, StdioTransportConfig,
    TrustLevel,
};
use mcproxy::jsonrpc::ResponsePayload;
use mcproxy::transport::stdio::StdioBackendClient;
use serde_json::{Value, json};

fn mock_mcp_bin() -> String {
    let dir = PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("target bin dir")
        .to_path_buf();
    let bin = dir.join(format!("mock-mcp{}", std::env::consts::EXE_SUFFIX));
    bin.to_string_lossy().into_owned()
}

fn mock_backend_config(
    id: &str,
    scenario: Value,
    env_allow: Vec<String>,
    env: BTreeMap<String, String>,
) -> BackendConfig {
    BackendConfig {
        id: id.into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: mock_mcp_bin(),
            args: vec!["--scenario-json".into(), scenario.to_string()],
            env_allow,
            env,
            cwd: None,
        }),
        credentials: BackendCredentials::None,
        trust: TrustLevel::Trusted,
        sensitive: false,
        pin_mode: PinMode::Locked,
        timeout: None,
        max_result_bytes: None,
        truncate: false,
        required: false,
        scan: ScanConfig::default(),
    }
}

#[tokio::test]
async fn backend_stdio_initialize() {
    let scenario = json!({
        "server_name": "stdio-test-backend",
        "tools": [
            { "name": "ping_tool", "description": "Ping", "inputSchema": { "type": "object" } }
        ]
    });
    let cfg = StdioTransportConfig {
        command: mock_mcp_bin(),
        args: vec!["--scenario-json".into(), scenario.to_string()],
        env_allow: vec!["PATH".into()],
        env: BTreeMap::new(),
        cwd: None,
    };

    let client = StdioBackendClient::connect(&cfg)
        .await
        .expect("spawn stdio backend");
    let init = client
        .initialize("2025-11-25")
        .await
        .expect("initialize handshake");
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["serverInfo"]["name"], "stdio-test-backend");

    let list_resp = client
        .request("tools/list", None)
        .await
        .expect("tools/list");
    let ResponsePayload::Result(res) = list_resp.payload else {
        panic!("expected result payload");
    };
    assert_eq!(res["tools"][0]["name"], "ping_tool");
}

#[tokio::test]
async fn backend_env_is_scrubbed() {
    // Capture a parent env var that definitely exists (e.g. HOME or USER or PATH) and omit it from env_allow,
    // while explicitly allowing only one specific var + setting one explicit env key.
    let parent_var = std::env::vars()
        .find(|(k, v)| k != "PATH" && k != "MCPROXY_EXPLICIT_VAR" && !v.is_empty())
        .map(|(k, _)| k)
        .expect("at least one parent env var besides PATH");

    let scenario = json!({
        "tools": [
            { "name": "dump_env", "echo_env": true, "inputSchema": { "type": "object" } }
        ]
    });
    let mut explicit = BTreeMap::new();
    explicit.insert("MCPROXY_EXPLICIT_VAR".into(), "explicit-ok".into());

    let cfg = StdioTransportConfig {
        command: mock_mcp_bin(),
        args: vec!["--scenario-json".into(), scenario.to_string()],
        env_allow: vec!["PATH".into()],
        env: explicit,
        cwd: None,
    };

    let client = StdioBackendClient::connect(&cfg)
        .await
        .expect("spawn stdio backend");
    client.initialize("2025-11-25").await.expect("initialize");

    let resp = client
        .request(
            "tools/call",
            Some(json!({ "name": "dump_env", "arguments": {} })),
        )
        .await
        .expect("call dump_env");
    let ResponsePayload::Result(res) = resp.payload else {
        panic!("expected result payload");
    };
    let text = res["content"][0]["text"].as_str().expect("text");
    let child_env: BTreeMap<String, String> =
        serde_json::from_str(text).expect("parse child env JSON");

    assert_eq!(
        child_env.get("MCPROXY_EXPLICIT_VAR").map(String::as_str),
        Some("explicit-ok")
    );
    assert!(
        !child_env.contains_key(&parent_var),
        "parent env var {parent_var} must be scrubbed from backend child: {child_env:?}"
    );
}

#[tokio::test]
async fn backend_start_failure_is_isolated() {
    let good = mock_backend_config(
        "good",
        json!({
            "server_name": "good-backend",
            "tools": [{ "name": "hello", "inputSchema": { "type": "object" } }]
        }),
        vec!["PATH".into()],
        BTreeMap::new(),
    );
    let bad = BackendConfig {
        id: "broken".into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: "/nonexistent/mcproxy-definitely-missing-binary".into(),
            args: Vec::new(),
            env_allow: Vec::new(),
            env: BTreeMap::new(),
            cwd: None,
        }),
        credentials: BackendCredentials::None,
        trust: TrustLevel::Untrusted,
        sensitive: false,
        pin_mode: PinMode::Locked,
        timeout: None,
        max_result_bytes: None,
        truncate: false,
        required: false,
        scan: ScanConfig::default(),
    };

    let registry = BackendRegistry::start(&[bad, good]).await;
    let health = registry.health();

    assert!(
        matches!(health.get("broken"), Some(BackendStatus::Failed(_))),
        "broken backend must be reported as Failed, got {:?}",
        health.get("broken")
    );
    assert_eq!(health.get("good"), Some(&BackendStatus::Healthy));
    assert_eq!(registry.healthy_ids(), vec!["good"]);
}
