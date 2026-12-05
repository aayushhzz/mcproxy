//! `mcproxy policy explain` CLI and pipeline policy enforcement tests (M2.4, FR-CFG-4).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, IngressConfig, PinMode,
    RuleConfig, ScanConfig, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
use mcproxy::transport::stdio::StdioServer;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn demo_config_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/demo.toml")
}

fn mock_mcp_bin() -> String {
    let dir = PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("target bin dir")
        .to_path_buf();
    dir.join(format!("mock-mcp{}", std::env::consts::EXE_SUFFIX))
        .to_string_lossy()
        .into_owned()
}

#[tokio::test]
async fn policy_explain_prints_rule_ids() {
    let cfg_path = demo_config_path();
    let cfg_str = cfg_path.to_str().expect("utf8 path");

    // 1. Allowed read inside /data/docs -> prints "allow" and "research-read-docs".
    let ok = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args([
            "policy",
            "explain",
            "--config",
            cfg_str,
            "--agent",
            "research-bot",
            "--tool",
            "fs__read_file",
            "--args",
            r#"{"path":"/data/docs/readme.md"}"#,
        ])
        .output()
        .expect("run policy explain");
    assert!(
        ok.status.success(),
        "policy explain failed: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_json: Value =
        serde_json::from_slice(&ok.stdout).expect("policy explain must output valid JSON");
    assert_eq!(ok_json["decision"], "allow");
    assert_eq!(ok_json["rule_ids"], json!(["research-read-docs"]));

    // 2. Traversal attempt -> prints "deny" and "default_deny".
    let bad = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args([
            "policy",
            "explain",
            "--config",
            cfg_str,
            "--agent",
            "research-bot",
            "--tool",
            "fs__read_file",
            "--args",
            r#"{"path":"/data/docs/../../etc/passwd"}"#,
        ])
        .output()
        .expect("run policy explain traversal");
    assert!(bad.status.success());
    let bad_json: Value = serde_json::from_slice(&bad.stdout).expect("valid JSON");
    assert_eq!(bad_json["decision"], "deny");
    assert_eq!(bad_json["rule_ids"], json!(["default_deny"]));

    // 3. Denied delete -> prints "deny" and "never-delete".
    let del = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args([
            "policy",
            "explain",
            "--config",
            cfg_str,
            "--agent",
            "research-bot",
            "--tool",
            "fs__delete_file",
            "--args",
            "{}",
        ])
        .output()
        .expect("run policy explain delete");
    assert!(del.status.success());
    let del_json: Value = serde_json::from_slice(&del.stdout).expect("valid JSON");
    assert_eq!(del_json["decision"], "deny");
    assert_eq!(del_json["rule_ids"], json!(["never-delete"]));

    // 4. Verify live StdioServer pipeline enforces policy deny (-32002) with rule_ids.
    let backend = BackendConfig {
        id: "fs".into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: mock_mcp_bin(),
            args: vec![
                "--scenario-json".into(),
                json!({
                    "tools": [
                        { "name": "delete_file", "inputSchema": { "type": "object" } }
                    ]
                })
                .to_string(),
            ],
            env_allow: vec!["PATH".into()],
            env: BTreeMap::new(),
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
    };
    let live_cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "research-bot".into(),
            }),
        },
        backends: vec![backend],
        rules: vec![RuleConfig {
            id: "never-delete".into(),
            agents: vec!["*".into()],
            tools: vec!["fs__delete_*".into()],
            effect: Effect::Deny,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::new(live_cfg).await.expect("start server");
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    let call = Message::Request(Request::new(
        RequestId::Number(1),
        "tools/call",
        Some(json!({ "name": "fs__delete_file", "arguments": {} })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&call).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("resp");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Error(err) = resp.payload else {
        panic!("expected policy_denied error, got {:?}", resp.payload);
    };
    assert_eq!(err.code, codes::POLICY_DENIED);
    let data = err.data.expect("error data");
    assert_eq!(data["rule_ids"], json!(["never-delete"]));

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}
