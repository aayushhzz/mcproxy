//! Client stdio front, initialize/version negotiation, and stdio principal tests (M1.3).

use mcproxy::auth::Principal;
use mcproxy::config;
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
use mcproxy::transport::stdio::{StdioServer, negotiate_protocol_version};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn minimal_stdio_config(agent_id: &str) -> config::Config {
    let toml = format!(
        r#"
[ingress.stdio]
agent_id = "{agent_id}"
"#
    );
    config::parse_str(&toml).expect("parse minimal stdio config")
}

#[tokio::test]
async fn stdio_initialize_negotiates_version() {
    assert_eq!(negotiate_protocol_version("2025-11-25"), Some("2025-11-25"));
    assert_eq!(negotiate_protocol_version("2025-06-18"), Some("2025-06-18"));

    let cfg = minimal_stdio_config("claude-code-local");
    let server = StdioServer::new(cfg).await.expect("create stdio server");

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Negotiate 2025-06-18
    let req = Message::Request(Request::new(
        RequestId::Number(1),
        "initialize",
        Some(json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test-host", "version": "0.1" }
        })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&req).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("response line");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Result(res) = resp.payload else {
        panic!("expected ok result, got {:?}", resp.payload);
    };
    assert_eq!(res["protocolVersion"], "2025-06-18");
    assert_eq!(res["serverInfo"]["name"], "mcproxy");

    // Also test 2025-11-25 on a fresh request
    let req2 = Message::Request(Request::new(
        RequestId::Number(2),
        "initialize",
        Some(json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test-host", "version": "0.1" }
        })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&req2).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line2 = cli_lines.next_line().await.unwrap().expect("response line");
    let Message::Response(resp2) = jsonrpc::decode_line(&line2).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Result(res2) = resp2.payload else {
        panic!("expected ok result");
    };
    assert_eq!(res2["protocolVersion"], "2025-11-25");

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn stdio_rejects_unknown_version() {
    assert_eq!(negotiate_protocol_version("2024-11-05"), None);
    assert_eq!(negotiate_protocol_version("1.0"), None);

    let cfg = minimal_stdio_config("claude-code-local");
    let server = StdioServer::new(cfg).await.expect("create stdio server");

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    let req = Message::Request(Request::new(
        RequestId::Number(1),
        "initialize",
        Some(json!({
            "protocolVersion": "2024-01-01",
            "capabilities": {},
            "clientInfo": { "name": "old-host", "version": "0.1" }
        })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&req).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("response line");
    let Message::Response(resp) = jsonrpc::decode_line(&line).unwrap() else {
        panic!("expected response");
    };
    let ResponsePayload::Error(err) = resp.payload else {
        panic!("expected error response for unknown protocol version");
    };
    assert_eq!(err.code, codes::INVALID_PARAMS);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn stdio_principal_from_config() {
    let cfg = minimal_stdio_config("claude-code-local");
    let principal = Principal::from_stdio_config(&cfg).expect("stdio principal");
    assert_eq!(principal.agent_id, "claude-code-local");
    assert!(principal.user.is_none());
    assert!(principal.scopes.is_empty());

    let server = StdioServer::new(cfg).await.expect("create stdio server");
    assert_eq!(server.principal().agent_id, "claude-code-local");

    // Missing [ingress.stdio] must fail closed.
    let empty_cfg = config::parse_str("").expect("empty config parses");
    assert!(Principal::from_stdio_config(&empty_cfg).is_err());
    assert!(StdioServer::new(empty_cfg).await.is_err());
}
