//! tools/call routing, ID remapping, and cancel/progress forwarding tests (M1.5, FR-PROTO-5).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, IngressConfig, PinMode,
    RuleConfig, ScanConfig, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Notification, Request, RequestId, ResponsePayload};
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

fn config_with_backends(backends: Vec<BackendConfig>) -> Config {
    Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "test-agent".into(),
            }),
        },
        backends,
        rules: vec![RuleConfig {
            id: "allow-test-agent".into(),
            agents: vec!["test-agent".into()],
            tools: vec!["*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    }
}

#[tokio::test]
async fn call_routes_to_backend() {
    let fs = mock_backend(
        "fs",
        json!({
            "tools": [
                {
                    "name": "read_file",
                    "inputSchema": { "type": "object" },
                    "response": { "content": [{ "type": "text", "text": "from-fs" }] }
                }
            ]
        }),
    );
    let web = mock_backend(
        "web",
        json!({
            "tools": [
                {
                    "name": "fetch",
                    "inputSchema": { "type": "object" },
                    "response": { "content": [{ "type": "text", "text": "from-web" }] }
                }
            ]
        }),
    );

    let server = StdioServer::new(config_with_backends(vec![fs, web]))
        .await
        .expect("start server");

    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Call fs__read_file
    let req1 = Message::Request(Request::new(
        RequestId::Number(10),
        "tools/call",
        Some(json!({ "name": "fs__read_file", "arguments": { "path": "/a" } })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&req1).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line1 = cli_lines.next_line().await.unwrap().expect("resp1");
    let Message::Response(resp1) = jsonrpc::decode_line(&line1).unwrap() else {
        panic!("expected response");
    };
    assert_eq!(resp1.id, Some(RequestId::Number(10)));
    let ResponsePayload::Result(r1) = resp1.payload else {
        panic!("expected result, got {:?}", resp1.payload);
    };
    assert_eq!(r1["content"][0]["text"], "from-fs");

    // Call web__fetch
    let req2 = Message::Request(Request::new(
        RequestId::String("call-web".into()),
        "tools/call",
        Some(json!({ "name": "web__fetch", "arguments": { "url": "https://example.com" } })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&req2).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line2 = cli_lines.next_line().await.unwrap().expect("resp2");
    let Message::Response(resp2) = jsonrpc::decode_line(&line2).unwrap() else {
        panic!("expected response");
    };
    assert_eq!(resp2.id, Some(RequestId::String("call-web".into())));
    let ResponsePayload::Result(r2) = resp2.payload else {
        panic!("expected result, got {:?}", resp2.payload);
    };
    assert_eq!(r2["content"][0]["text"], "from-web");

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn concurrent_ids_do_not_collide() {
    let backend = mock_backend(
        "echo",
        json!({
            "tools": [
                { "name": "slow", "delay_ms": 80, "inputSchema": { "type": "object" } },
                { "name": "fast", "delay_ms": 5, "inputSchema": { "type": "object" } }
            ]
        }),
    );

    let server = StdioServer::new(config_with_backends(vec![backend]))
        .await
        .expect("start server");

    let (client_io, server_io) = tokio::io::duplex(32768);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Send 6 interleaved concurrent requests (mix of slow and fast, int and string IDs).
    let requests = vec![
        (RequestId::Number(1), "echo__slow", "one"),
        (RequestId::Number(2), "echo__fast", "two"),
        (RequestId::String("s3".into()), "echo__slow", "three"),
        (RequestId::String("s4".into()), "echo__fast", "four"),
        (RequestId::Number(5), "echo__fast", "five"),
        (RequestId::Number(6), "echo__slow", "six"),
    ];

    for (id, tool, tag) in &requests {
        let msg = Message::Request(Request::new(
            id.clone(),
            "tools/call",
            Some(json!({ "name": tool, "arguments": { "tag": tag } })),
        ));
        cli_w
            .write_all(jsonrpc::encode_line(&msg).unwrap().as_bytes())
            .await
            .unwrap();
    }
    cli_w.flush().await.unwrap();

    let mut got: HashMap<RequestId, String> = HashMap::new();
    for _ in 0..requests.len() {
        let line = cli_lines.next_line().await.unwrap().expect("resp line");
        let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
            panic!("expected response");
        };
        let id = resp.id.expect("response id");
        let ResponsePayload::Result(res) = resp.payload else {
            panic!("expected result for {id:?}");
        };
        let text = res["content"][0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("echo json");
        got.insert(id, parsed["arguments"]["tag"].as_str().unwrap().to_string());
    }

    for (id, _, tag) in &requests {
        assert_eq!(got.get(id).map(String::as_str), Some(*tag));
    }

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn cancel_forwarded_to_backend() {
    let backend = mock_backend(
        "slow",
        json!({
            "tools": [
                { "name": "work", "delay_ms": 200, "inputSchema": { "type": "object" } },
                { "name": "get_cancelled", "report_cancelled": true, "inputSchema": { "type": "object" } }
            ]
        }),
    );

    let server = StdioServer::new(config_with_backends(vec![backend]))
        .await
        .expect("start server");

    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Start a slow tool call with client id 99.
    let call = Message::Request(Request::new(
        RequestId::Number(99),
        "tools/call",
        Some(json!({ "name": "slow__work", "arguments": {} })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&call).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    // Wait briefly so the call is in-flight, then send notifications/cancelled for id 99.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let cancel = Message::Notification(Notification::new(
        "notifications/cancelled",
        Some(json!({ "requestId": 99, "reason": "user aborted" })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&cancel).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    // Drain the response for id 99 (when the delayed call completes).
    let _ = cli_lines.next_line().await.unwrap().expect("resp 99");

    // Ask the mock backend which request IDs received notifications/cancelled.
    let check = Message::Request(Request::new(
        RequestId::Number(100),
        "tools/call",
        Some(json!({ "name": "slow__get_cancelled", "arguments": {} })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&check).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("resp 100");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Result(res) = resp.payload else {
        panic!("expected result, got {:?}", resp.payload);
    };
    let text = res["content"][0]["text"].as_str().expect("text");
    let cancelled: Vec<Value> = serde_json::from_str(text).expect("cancelled json array");
    assert!(
        !cancelled.is_empty(),
        "backend must have received forwarded notifications/cancelled"
    );
    // The forwarded requestId must be the remapped backend id (not raw 99, since backend ids start at 1).
    assert_ne!(
        cancelled[0],
        json!(99),
        "forwarded cancel should use the remapped backend requestId"
    );

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}
