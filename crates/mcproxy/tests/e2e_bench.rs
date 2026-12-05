//! End-to-end localhost benchmark smoke test (M7.5, NFR-PERF-1, NFR-PERF-3, NFR-OPS-1).

use std::collections::BTreeMap;
use std::time::Instant;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::post;
use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, HttpTransportConfig,
    PinMode, RuleConfig, ScanConfig, TrustLevel,
};
use mcproxy::pin::Lockfile;
use mcproxy::transport::http::HttpServer;
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn percentile(sorted: &[u128], pct: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

#[tokio::test]
async fn e2e_bench_smoke() {
    // 1. Minimal mock HTTP backend on localhost.
    let backend_app = Router::new().route(
        "/mcp",
        post(|body: axum::body::Bytes| async move {
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            let resp = match method {
                "initialize" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "bench-be", "version": "0.1" }
                    }
                }),
                "tools/list" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": [{ "name": "echo", "inputSchema": { "type": "object" } }] }
                }),
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": "ok" }] }
                }),
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                resp.to_string(),
            )
        }),
    );

    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(be_listener, backend_app).await;
    });

    let cfg = Config {
        backends: vec![BackendConfig {
            id: "be".into(),
            transport: BackendTransport::Http(HttpTransportConfig {
                url: format!("http://{be_addr}/mcp"),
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
        }],
        rules: vec![RuleConfig {
            id: "allow-bench".into(),
            agents: vec!["*".into()],
            tools: vec!["be__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = HttpServer::new_with_lockfile(cfg, None, Lockfile::default())
        .await
        .expect("start bench proxy");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, server.router()).await;
    });

    let client = reqwest::Client::new();
    let payload_1k = "x".repeat(1024);
    let direct_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "echo", "arguments": { "data": payload_1k } }
    });
    let proxy_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "be__echo", "arguments": { "data": payload_1k } }
    });

    // Warmup
    for _ in 0..5 {
        let _ = client
            .post(format!("http://{be_addr}/mcp"))
            .json(&direct_body)
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("http://{proxy_addr}/mcp"))
            .json(&proxy_body)
            .send()
            .await
            .unwrap();
    }

    let n = 50usize;
    let mut direct_us = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        let r = client
            .post(format!("http://{be_addr}/mcp"))
            .json(&direct_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let _ = r.bytes().await.unwrap();
        direct_us.push(t.elapsed().as_micros());
    }

    let mut proxy_us = Vec::with_capacity(n);
    let wall = Instant::now();
    for _ in 0..n {
        let t = Instant::now();
        let r = client
            .post(format!("http://{proxy_addr}/mcp"))
            .json(&proxy_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let _ = r.bytes().await.unwrap();
        proxy_us.push(t.elapsed().as_micros());
    }
    let total_wall = wall.elapsed();

    direct_us.sort_unstable();
    proxy_us.sort_unstable();
    let direct_p50 = percentile(&direct_us, 50);
    let proxy_p50 = percentile(&proxy_us, 50);
    let proxy_p99 = percentile(&proxy_us, 99);
    let rps = (n as f64) / total_wall.as_secs_f64().max(1e-6);

    eprintln!(
        "e2e_bench_smoke: n={n} direct_p50={direct_p50}us proxy_p50={proxy_p50}us proxy_p99={proxy_p99}us rps={rps:.0}"
    );
    assert!(proxy_p50 > 0);
}
