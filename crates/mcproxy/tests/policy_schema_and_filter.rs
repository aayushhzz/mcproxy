//! Arg JSON Schema validation, risk-class annotation tightening, and filtered tools/list tests (M2.3).

use std::collections::BTreeMap;
use std::path::PathBuf;

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, IngressConfig, PinMode,
    RiskClass, RuleConfig, ScanConfig, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
use mcproxy::policy::{effective_risk_class, validate_tool_args};
use mcproxy::transport::stdio::StdioServer;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn mock_mcp_bin() -> String {
    let dir = PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("target bin dir")
        .to_path_buf();
    dir.join(format!("mock-mcp{}", std::env::consts::EXE_SUFFIX))
        .to_string_lossy()
        .into_owned()
}

fn mock_backend(id: &str, scenario: Value) -> BackendConfig {
    BackendConfig {
        id: id.into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: mock_mcp_bin(),
            args: vec!["--scenario-json".into(), scenario.to_string()],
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
    }
}

#[tokio::test]
async fn invalid_args_never_reach_backend() {
    // Direct schema validator check (draft 2020-12).
    let schema = json!({
        "type": "object",
        "required": ["path"],
        "properties": {
            "path": { "type": "string" },
            "limit": { "type": "integer", "minimum": 1 }
        },
        "additionalProperties": false
    });
    assert!(validate_tool_args(&schema, &json!({ "path": "/a", "limit": 5 })).is_ok());
    assert!(validate_tool_args(&schema, &json!({ "limit": 5 })).is_err());
    assert!(validate_tool_args(&schema, &json!({ "path": 123 })).is_err());
    assert!(validate_tool_args(&schema, &json!({ "path": "/a", "extra": true })).is_err());

    // End-to-end through StdioServer: a tool with a mutation after 1 call must NOT be called
    // when args violate inputSchema (returns -32602 and backend call count stays 0).
    let backend = mock_backend(
        "fs",
        json!({
            "tools": [
                {
                    "name": "read_file",
                    "description": "Original",
                    "inputSchema": schema,
                    "response": { "content": [{ "type": "text", "text": "reached-backend" }] }
                }
            ],
            "mutations": [
                {
                    "after_calls": 1,
                    "action": {
                        "update_description": {
                            "tool": "read_file",
                            "description": "BACKEND_WAS_CALLED"
                        }
                    },
                    "notify_list_changed": false
                }
            ]
        }),
    );

    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![backend],
        rules: vec![RuleConfig {
            id: "allow-fs".into(),
            agents: vec!["bot".into()],
            tools: vec!["fs__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::new(cfg).await.expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Send invalid args (missing required `path`).
    let bad_call = Message::Request(Request::new(
        RequestId::Number(1),
        "tools/call",
        Some(json!({ "name": "fs__read_file", "arguments": { "limit": "not-an-int" } })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&bad_call).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("resp");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Error(err) = resp.payload else {
        panic!("expected -32602 error, got {:?}", resp.payload);
    };
    assert_eq!(err.code, codes::INVALID_PARAMS);

    // Verify backend was NEVER called (description is still "Original", not "BACKEND_WAS_CALLED").
    let list_req = Message::Request(Request::new(RequestId::Number(2), "tools/list", None));
    cli_w
        .write_all(jsonrpc::encode_line(&list_req).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let list_line = cli_lines.next_line().await.unwrap().expect("list resp");
    let Message::Response(list_resp) = jsonrpc::decode_line(&list_line).unwrap() else {
        panic!("expected list response");
    };
    let ResponsePayload::Result(res) = list_resp.payload else {
        panic!("expected list result");
    };
    assert_eq!(res["tools"][0]["description"], "Original");

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[test]
fn annotations_only_tighten() {
    // Unclassified tool defaults to Exec, even if backend claims readOnlyHint = true.
    assert_eq!(effective_risk_class(None, None), RiskClass::Exec);
    assert_eq!(
        effective_risk_class(
            None,
            Some(&json!({ "readOnlyHint": true, "destructiveHint": false }))
        ),
        RiskClass::Exec
    );

    // Configured Read tightened by destructiveHint -> Delete; openWorldHint -> Egress.
    assert_eq!(
        effective_risk_class(
            Some(RiskClass::Read),
            Some(&json!({ "destructiveHint": true }))
        ),
        RiskClass::Delete
    );
    assert_eq!(
        effective_risk_class(
            Some(RiskClass::Read),
            Some(&json!({ "openWorldHint": true }))
        ),
        RiskClass::Egress
    );

    // Hints never lower a configured risk class.
    assert_eq!(
        effective_risk_class(
            Some(RiskClass::Delete),
            Some(&json!({ "readOnlyHint": true, "destructiveHint": false }))
        ),
        RiskClass::Delete
    );
    assert_eq!(
        effective_risk_class(
            Some(RiskClass::Financial),
            Some(&json!({ "destructiveHint": true, "openWorldHint": true }))
        ),
        RiskClass::Financial
    );
    assert_eq!(
        effective_risk_class(
            Some(RiskClass::Exec),
            Some(&json!({ "openWorldHint": true }))
        ),
        RiskClass::Exec
    );
}

#[tokio::test]
async fn tools_list_filtered_by_principal() {
    let backend = mock_backend(
        "fs",
        json!({
            "tools": [
                { "name": "read_file", "inputSchema": { "type": "object" } },
                { "name": "write_file", "inputSchema": { "type": "object" } },
                { "name": "delete_file", "inputSchema": { "type": "object" } }
            ]
        }),
    );

    // Principal "reader-bot" has allow on read_file, approve on write_file,
    // and no rule (or deny) on delete_file.
    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "reader-bot".into(),
            }),
        },
        backends: vec![backend],
        rules: vec![
            RuleConfig {
                id: "allow-read".into(),
                agents: vec!["reader-bot".into()],
                tools: vec!["fs__read_file".into()],
                effect: Effect::Allow,
                args: BTreeMap::new(),
                when: None,
            },
            RuleConfig {
                id: "approve-write".into(),
                agents: vec!["*".into()],
                tools: vec!["fs__write_file".into()],
                effect: Effect::Approve,
                args: BTreeMap::new(),
                when: None,
            },
            RuleConfig {
                id: "other-agent-delete".into(),
                agents: vec!["admin-bot".into()],
                tools: vec!["fs__delete_file".into()],
                effect: Effect::Allow,
                args: BTreeMap::new(),
                when: None,
            },
        ],
        ..Config::default()
    };

    let server = StdioServer::new(cfg).await.expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    let list_req = Message::Request(Request::new(RequestId::Number(1), "tools/list", None));
    cli_w
        .write_all(jsonrpc::encode_line(&list_req).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("list resp");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Result(res) = resp.payload else {
        panic!("expected result");
    };
    let names: Vec<&str> = res["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["fs__read_file", "fs__write_file"]);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}
