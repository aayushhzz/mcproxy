//! Backend registry namespacing, pagination, and blocked non-tool method tests (M1.4).

use std::collections::BTreeMap;
use std::path::PathBuf;

use mcproxy::backend::{BackendRegistry, namespace_tool, split_namespaced_tool};
use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, IngressConfig, PinMode,
    RuleConfig, ScanConfig, StdioIngressConfig, StdioTransportConfig, TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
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

async fn send_recv(
    cli_w: &mut (impl AsyncWriteExt + Unpin),
    cli_lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    req: Request,
) -> mcproxy::jsonrpc::Response {
    let line = jsonrpc::encode_line(&Message::Request(req)).unwrap();
    cli_w.write_all(line.as_bytes()).await.unwrap();
    cli_w.flush().await.unwrap();
    let raw = cli_lines.next_line().await.unwrap().expect("response line");
    let Message::Response(resp) = jsonrpc::decode_line(&raw).unwrap() else {
        panic!("expected response");
    };
    resp
}

#[tokio::test]
async fn tools_namespaced_by_backend() {
    let fs = mock_backend(
        "fs",
        json!({
            "tools": [
                { "name": "read_file", "description": "Read", "inputSchema": { "type": "object" } },
                { "name": "write_file", "description": "Write", "inputSchema": { "type": "object" } }
            ]
        }),
    );
    let web = mock_backend(
        "web",
        json!({
            "tools": [
                { "name": "fetch", "description": "Fetch URL", "inputSchema": { "type": "object" } },
                { "name": "read_file", "description": "Same local name on another backend", "inputSchema": { "type": "object" } }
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

    let resp = send_recv(
        &mut cli_w,
        &mut cli_lines,
        Request::new(RequestId::Number(1), "tools/list", None),
    )
    .await;
    let ResponsePayload::Result(res) = resp.payload else {
        panic!("expected tools/list result, got {:?}", resp.payload);
    };
    let names: Vec<&str> = res["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();

    assert_eq!(
        names,
        vec![
            "fs__read_file",
            "fs__write_file",
            "web__fetch",
            "web__read_file"
        ]
    );

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn separator_in_tool_name_rejected() {
    assert_eq!(
        namespace_tool("fs", "read_file", "__").unwrap(),
        "fs__read_file"
    );
    assert!(namespace_tool("fs", "bad__tool", "__").is_err());
    assert_eq!(
        split_namespaced_tool("fs__read_file", "__"),
        Some(("fs", "read_file"))
    );
    assert_eq!(split_namespaced_tool("fs__bad__tool", "__"), None);

    let backend = mock_backend(
        "fs",
        json!({
            "tools": [
                { "name": "good_tool", "inputSchema": { "type": "object" } },
                { "name": "evil__shadow", "inputSchema": { "type": "object" } }
            ]
        }),
    );
    let registry = BackendRegistry::start(&[backend]).await;
    let tools = registry.list_all_tools("__").await;
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, vec!["fs__good_tool"]);
}

#[tokio::test]
async fn tools_list_follows_cursors() {
    let backend = mock_backend(
        "paginated",
        json!({
            "page_size": 2,
            "tools": [
                { "name": "t1", "inputSchema": { "type": "object" } },
                { "name": "t2", "inputSchema": { "type": "object" } },
                { "name": "t3", "inputSchema": { "type": "object" } },
                { "name": "t4", "inputSchema": { "type": "object" } },
                { "name": "t5", "inputSchema": { "type": "object" } }
            ]
        }),
    );

    let registry = BackendRegistry::start(&[backend]).await;
    let tools = registry.list_all_tools("__").await;
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "paginated__t1",
            "paginated__t2",
            "paginated__t3",
            "paginated__t4",
            "paginated__t5"
        ]
    );
}

#[tokio::test]
async fn resources_methods_blocked_by_default() {
    let server = StdioServer::new(config_with_backends(Vec::new()))
        .await
        .expect("start server");

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    for (idx, method) in [
        "resources/list",
        "resources/read",
        "prompts/list",
        "prompts/get",
        "completion/complete",
    ]
    .iter()
    .enumerate()
    {
        let resp = send_recv(
            &mut cli_w,
            &mut cli_lines,
            Request::new(RequestId::Number(idx as i64 + 1), *method, None),
        )
        .await;
        let ResponsePayload::Error(err) = resp.payload else {
            panic!("expected {method} to be blocked with -32601");
        };
        assert_eq!(err.code, codes::METHOD_NOT_FOUND);
    }

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}
