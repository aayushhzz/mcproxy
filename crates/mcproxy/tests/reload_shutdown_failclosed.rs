//! Hot reload, graceful shutdown draining, and fail-closed internals tests (M6.5, FR-CFG-3, NFR-REL-2, NFR-SEC-1).

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Router;
use axum::routing::post;
use mcproxy::audit::{AuditRecordDraft, AuditSink};
use mcproxy::auth::JwtValidator;
use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, Effect, HttpTransportConfig,
    PinMode, RuleConfig, ScanConfig, TrustLevel,
};
use mcproxy::pin::{Lockfile, PinCheckOutcome, check_tool_pin};
use mcproxy::policy::{
    DecisionKind, EvalContext, ReloadablePolicy, fail_closed_decision, validate_tool_args,
};
use mcproxy::transport::http::HttpServer;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[test]
fn reload_swaps_policy_atomically() {
    let v1 = r#"
[[rules]]
id = "allow-read"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "allow"
"#;
    let store = ReloadablePolicy::from_toml_str(v1).expect("load v1");
    let ctx = EvalContext::default();

    assert_eq!(
        store
            .current()
            .engine
            .evaluate("bot", "fs__read_file", &json!({}), &ctx)
            .decision,
        DecisionKind::Allow
    );
    assert_eq!(
        store
            .current()
            .engine
            .evaluate("bot", "fs__write_file", &json!({}), &ctx)
            .decision,
        DecisionKind::Deny
    );

    // Hot-reload to v2: deny read_file, allow write_file.
    let v2 = r#"
[[rules]]
id = "deny-read"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "deny"

[[rules]]
id = "allow-write"
agents = ["bot"]
tools = ["fs__write_file"]
effect = "allow"
"#;
    let path = std::env::temp_dir().join("mcproxy_reload_v2.toml");
    std::fs::write(&path, v2).unwrap();
    store.reload_from_file(&path).expect("reload v2");
    let _ = std::fs::remove_file(&path);

    let snap = store.current();
    assert_eq!(
        snap.engine
            .evaluate("bot", "fs__read_file", &json!({}), &ctx)
            .decision,
        DecisionKind::Deny
    );
    assert_eq!(
        snap.engine
            .evaluate("bot", "fs__write_file", &json!({}), &ctx)
            .decision,
        DecisionKind::Allow
    );
}

#[test]
fn bad_reload_keeps_old_config() {
    let good = r#"
[[rules]]
id = "allow-read"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "allow"
"#;
    let store = ReloadablePolicy::from_toml_str(good).expect("load good");

    // 1. Syntax / unknown key error -> reload fails, old policy remains active.
    let bad_unknown = r#"
[server]
unknown_key = 123
"#;
    assert!(store.reload_from_str(bad_unknown).is_err());

    // 2. Invalid regex in rule -> reload fails, old policy remains active.
    let bad_regex = r#"
[[rules]]
id = "broken-regex"
agents = ["bot"]
tools = ["fs__read_file"]
effect = "allow"
args."/path" = { regex = "[unclosed" }
"#;
    assert!(store.reload_from_str(bad_regex).is_err());

    let ctx = EvalContext::default();
    let dec = store
        .current()
        .engine
        .evaluate("bot", "fs__read_file", &json!({}), &ctx);
    assert_eq!(dec.decision, DecisionKind::Allow);
    assert_eq!(dec.rule_ids, vec!["allow-read"]);
}

#[tokio::test]
async fn graceful_shutdown_drains() {
    // Slow HTTP backend (120ms) behind HttpServer.
    let backend_app = Router::new().route(
        "/mcp",
        post(|body: axum::body::Bytes| async move {
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            if method == "tools/call" {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            let resp = match method {
                "initialize" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "slow-be", "version": "0.1" }
                    }
                }),
                "tools/list" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": [{ "name": "slow_op", "inputSchema": { "type": "object" } }] }
                }),
                _ => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": "drained-ok" }] }
                }),
            };
            (
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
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
            tools: vec!["*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = HttpServer::new(cfg).await.expect("build server");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let srv_task = tokio::spawn(async move {
        server
            .serve_with_graceful_shutdown(
                listener,
                async move {
                    let _ = shutdown_rx.await;
                },
                Duration::from_secs(10),
            )
            .await
    });

    // Launch an in-flight slow request, then trigger shutdown while it is in progress.
    let client = reqwest::Client::new();
    let req_task = tokio::spawn(async move {
        client
            .post(format!("http://{addr}/mcp"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "be__slow_op", "arguments": {} }
            }))
            .send()
            .await
            .expect("in-flight request must complete during drain")
            .json::<Value>()
            .await
            .expect("json")
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    let _ = shutdown_tx.send(());

    let body = req_task.await.expect("req join");
    assert_eq!(body["result"]["content"][0]["text"], "drained-ok");
    srv_task
        .await
        .expect("srv join")
        .expect("graceful shutdown must succeed");
}

#[tokio::test]
async fn internal_error_fails_closed() {
    // 1. Auth: missing HS256 env var fails closed.
    let auth_cfg = mcproxy::config::parse_str(
        r#"
[server]
resource_uri = "https://mcproxy.local/mcp"

[ingress.jwt]
issuer = "https://auth.example.com"
hs256_key_env = "DEFINITELY_UNSET_MCPROXY_KEY_XYZ"
"#,
    )
    .unwrap();
    assert!(JwtValidator::from_config(&auth_cfg, None).is_err());

    // 2. Pin: corrupt / unpinned tool in locked mode fails closed (hidden).
    let mut lock = Lockfile::default();
    let out = check_tool_pin(
        &mut lock,
        "fs",
        PinMode::Locked,
        &json!({ "name": "mystery" }),
    );
    assert!(matches!(out, PinCheckOutcome::UnpinnedHidden { .. }));

    // 3. Policy / schema: invalid JSON Schema fails closed, and internal error decision is Deny.
    assert!(validate_tool_args(&json!({ "type": 12345 }), &json!({})).is_err());
    let dec = fail_closed_decision("policy", "unexpected internal error");
    assert_eq!(dec.decision, DecisionKind::Deny);
    assert!(dec.rule_ids[0].contains("internal_error"));

    // 4. Audit: failing sink fails closed with -32007.
    let sink = AuditSink::new_failing();
    let err = sink
        .emit(AuditRecordDraft {
            trace_id: "t".into(),
            run_id: "r".into(),
            agent_id: "a".into(),
            user: None,
            method: "tools/call".into(),
            tool: Some("fs__read".into()),
            backend: Some("fs".into()),
            risk_class: Some("read".into()),
            decision: "allow".into(),
            rule_ids: vec![],
            taint_labels: vec![],
            taint_matches: 0,
            pin_hash: None,
            args_hash: None,
            args_preview: None,
            latency_ms: 0,
            outcome: "ok".into(),
            error_code: None,
            event: None,
        })
        .expect_err("failing audit sink must fail closed");
    assert_eq!(err.rpc_code(), -32007);
}
