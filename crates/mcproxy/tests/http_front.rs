//! Streamable HTTP front tests: JSON response, SSE response, and 4 MiB body limit (M4.1, FR-PROTO-2).

use std::net::SocketAddr;

use mcproxy::config::Config;
use mcproxy::transport::http::{HttpServer, MAX_HTTP_BODY_BYTES};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_http_server(cfg: Config) -> SocketAddr {
    let server = HttpServer::new(cfg).await.expect("build http server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, server.router()).await;
    });
    addr
}

async fn raw_http_post(
    addr: SocketAddr,
    path: &str,
    accept: &str,
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: {accept}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

#[tokio::test]
async fn http_post_json_response() {
    let addr = spawn_http_server(Config::default()).await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "http-test", "version": "0.1" }
        }
    })
    .to_string();

    let (status, headers, resp_body) =
        raw_http_post(addr, "/mcp", "application/json", body.as_bytes()).await;
    assert_eq!(status, 200, "headers={headers}, body={resp_body}");
    assert!(
        headers.to_ascii_lowercase().contains("application/json"),
        "expected application/json content-type: {headers}"
    );
    let parsed: Value = serde_json::from_str(&resp_body).expect("json body");
    assert_eq!(parsed["id"], 1);
    assert_eq!(parsed["result"]["protocolVersion"], "2025-11-25");
}

#[tokio::test]
async fn http_sse_response() {
    let addr = spawn_http_server(Config::default()).await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    })
    .to_string();

    let (status, headers, resp_body) =
        raw_http_post(addr, "/mcp", "text/event-stream", body.as_bytes()).await;
    assert_eq!(status, 200, "headers={headers}, body={resp_body}");
    assert!(
        headers.to_ascii_lowercase().contains("text/event-stream"),
        "expected text/event-stream content-type: {headers}"
    );
    assert!(
        resp_body.contains("event: message\n") && resp_body.contains("data: "),
        "expected SSE event frame: {resp_body}"
    );
    let data_line = resp_body
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("SSE data line");
    let parsed: Value = serde_json::from_str(data_line).expect("SSE JSON payload");
    assert_eq!(parsed["id"], 2);
    assert_eq!(parsed["result"], json!({}));
}

#[tokio::test]
async fn http_body_limit_413() {
    let addr = spawn_http_server(Config::default()).await;
    let oversized = vec![b'a'; MAX_HTTP_BODY_BYTES + 1024];

    let (status, headers, _) = raw_http_post(addr, "/mcp", "application/json", &oversized).await;
    assert_eq!(
        status, 413,
        "expected 413 Payload Too Large for >4MiB body, got {status} ({headers})"
    );
}
