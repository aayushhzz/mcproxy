//! Tracing spans, decision attributes, and W3C traceparent propagation tests (M6.3, FR-OBS-1, FR-OBS-2).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, HttpTransportConfig,
    PinMode, RuleConfig, ScanConfig, TrustLevel,
};
use mcproxy::pin::Lockfile;
use mcproxy::telemetry::{
    extract_trace_context, parse_traceparent, record_decision_on_span, request_span,
};
use mcproxy::transport::http::HttpServer;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

#[derive(Default, Clone)]
struct SpanCapture {
    fields: Arc<Mutex<HashMap<String, String>>>,
}

struct MapVisitor<'a>(&'a mut HashMap<String, String>);

impl Visit for MapVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }
}

impl Subscriber for SpanCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut guard = self.fields.lock().unwrap();
        span.record(&mut MapVisitor(&mut guard));
        Id::from_u64(1)
    }
    fn record(&self, _span: &Id, values: &Record<'_>) {
        let mut guard = self.fields.lock().unwrap();
        values.record(&mut MapVisitor(&mut guard));
    }
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn event(&self, _event: &Event<'_>) {}
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

#[test]
fn spans_have_decision_attributes() {
    let capture = SpanCapture::default();
    let fields = Arc::clone(&capture.fields);

    tracing::subscriber::with_default(capture, || {
        let span = request_span(
            "tools/call",
            Some("fs__read_file"),
            Some("sess-123"),
            "research-bot",
            "0af7651916cd43dd8448eb211c80319c",
        );
        let _enter = span.enter();
        record_decision_on_span(
            &span,
            "allow",
            &["research-read-docs".to_string()],
            &["untrusted".to_string()],
        );
    });

    let recorded = fields.lock().unwrap();
    assert_eq!(
        recorded.get("mcp.method.name").map(String::as_str),
        Some("tools/call")
    );
    assert_eq!(
        recorded.get("gen_ai.tool.name").map(String::as_str),
        Some("fs__read_file")
    );
    assert_eq!(
        recorded.get("mcp.session.id").map(String::as_str),
        Some("sess-123")
    );
    assert_eq!(
        recorded.get("mcproxy.agent_id").map(String::as_str),
        Some("research-bot")
    );
    assert_eq!(
        recorded.get("mcproxy.decision").map(String::as_str),
        Some("allow")
    );
    assert_eq!(
        recorded.get("mcproxy.rule_ids").map(String::as_str),
        Some("research-read-docs")
    );
    assert_eq!(
        recorded.get("mcproxy.taint").map(String::as_str),
        Some("untrusted")
    );
}

#[tokio::test]
async fn traceparent_propagated() {
    // 1. Unit test W3C traceparent parsing and _meta.traceparent extraction.
    let inbound_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let parsed = parse_traceparent(inbound_tp).expect("parse valid traceparent");
    assert_eq!(parsed.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(parsed.span_id, "00f067aa0ba902b7");
    assert_eq!(parsed.flags, 1);

    let from_meta = extract_trace_context(
        None,
        Some(&json!({ "_meta": { "traceparent": inbound_tp } })),
    );
    assert_eq!(from_meta.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");

    // 2. End-to-end HTTP propagation: inbound `traceparent` header -> forwarded to HTTP backend with same trace_id.
    let seen_tp: Arc<tokio::sync::Mutex<Vec<Option<String>>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_tp);

    let backend_app = Router::new().route(
        "/mcp",
        post(move |headers: HeaderMap, body: Bytes| {
            let seen = Arc::clone(&seen_clone);
            async move {
                let tp = headers
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                seen.lock().await.push(tp);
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
                            "serverInfo": { "name": "trace-be", "version": "0.1" }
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
            }
        }),
    );

    let be_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind be");
    let be_addr: SocketAddr = be_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(be_listener, backend_app).await;
    });

    let cfg = Config {
        backends: vec![BackendConfig {
            id: "tr".into(),
            transport: BackendTransport::Http(HttpTransportConfig {
                url: format!("http://{be_addr}/mcp"),
                tls_pin_sha256: None,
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
            id: "allow-all".into(),
            agents: vec!["*".into()],
            tools: vec!["tr__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = HttpServer::new_with_lockfile(cfg, None, Lockfile::default())
        .await
        .expect("build server");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, server.router()).await;
    });

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/mcp"))
        .header("traceparent", inbound_tp)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "tr__echo", "arguments": {} }
        }))
        .send()
        .await
        .expect("send tools/call");
    assert_eq!(resp.status(), 200);

    let observed = seen_tp.lock().await;
    let forwarded = observed
        .iter()
        .flatten()
        .find(|tp| tp.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
    assert!(
        forwarded.is_some(),
        "expected forwarded traceparent with inbound trace_id, saw {observed:?}"
    );
}
