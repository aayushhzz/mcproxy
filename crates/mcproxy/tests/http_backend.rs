//! HTTP backend transport, credentials (no token passthrough), and OAuth client_credentials caching tests (M4.4, FR-BE-3).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use mcproxy::auth::mint_hs256_token;
use mcproxy::config::{
    AgentConfig, BackendConfig, BackendCredentials, BackendTransport, Config, Effect,
    HttpTransportConfig, IngressConfig, JwtIngressConfig, OauthClientCredentialsConfig, PinMode,
    RuleConfig, ScanConfig, ServerConfig, TrustLevel,
};
use mcproxy::pin::Lockfile;
use mcproxy::transport::http::{BackendCredentialProvider, HttpBackendClient, HttpServer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const DEV_SECRET: &[u8] = b"test-hs256-signing-secret-at-least-32-bytes";
const RESOURCE_URI: &str = "https://mcproxy.local/mcp";
const ISSUER: &str = "https://auth.example.com";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn spawn_mock_http_backend(seen_auth: Arc<Mutex<Vec<Option<String>>>>) -> SocketAddr {
    let app = Router::new().route(
        "/mcp",
        post(move |headers: HeaderMap, body: Bytes| {
            let seen = Arc::clone(&seen_auth);
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                seen.lock().await.push(auth);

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
                            "serverInfo": { "name": "mock-http-backend", "version": "0.1" }
                        }
                    }),
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{
                                "name": "echo",
                                "description": "Echo",
                                "inputSchema": { "type": "object" }
                            }]
                        }
                    }),
                    "tools/call" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "backend-ok" }]
                        }
                    }),
                    _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                };
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    resp.to_string(),
                )
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

#[tokio::test]
async fn inbound_token_never_forwarded() {
    let seen_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let backend_addr = spawn_mock_http_backend(Arc::clone(&seen_auth)).await;

    let cfg = Config {
        server: ServerConfig {
            resource_uri: Some(RESOURCE_URI.into()),
            ..ServerConfig::default()
        },
        ingress: IngressConfig {
            jwt: Some(JwtIngressConfig {
                issuer: ISSUER.into(),
                jwks_url: None,
                hs256_key_env: Some("MCPROXY_TEST_HS256_KEY".into()),
                agent_claim: "azp".into(),
            }),
            stdio: None,
        },
        backends: vec![BackendConfig {
            id: "remote".into(),
            transport: BackendTransport::Http(HttpTransportConfig {
                url: format!("http://{backend_addr}/mcp"),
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
        agents: vec![AgentConfig {
            id: "research-bot".into(),
            limits: None,
            autonomy: Default::default(),
        }],
        rules: vec![RuleConfig {
            id: "allow-remote".into(),
            agents: vec!["research-bot".into()],
            tools: vec!["remote__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = HttpServer::new_with_lockfile(cfg, Some(DEV_SECRET.to_vec()), Lockfile::default())
        .await
        .expect("build server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, server.router()).await;
    });

    let inbound_token = mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": "research-bot",
            "sub": "alice",
            "exp": now_secs() + 300
        }),
    )
    .expect("mint token");

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/mcp"))
        .bearer_auth(&inbound_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "remote__echo", "arguments": {} }
        }))
        .send()
        .await
        .expect("call remote__echo");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["result"]["content"][0]["text"], "backend-ok");

    let observed = seen_auth.lock().await;
    assert!(!observed.is_empty());
    for header_val in observed.iter() {
        assert!(
            header_val
                .as_deref()
                .is_none_or(|h| !h.contains(&inbound_token)),
            "inbound Authorization token MUST NEVER be forwarded to backend: {header_val:?}"
        );
    }
}

#[tokio::test]
async fn client_credentials_token_cached() {
    let token_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&token_hits);

    let token_app = Router::new().route(
        "/oauth/token",
        post(move |_body: Bytes| {
            let hits = Arc::clone(&hits_clone);
            async move {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    json!({
                        "access_token": format!("backend-tok-{n}"),
                        "token_type": "Bearer",
                        "expires_in": 3600
                    })
                    .to_string(),
                )
                    .into_response()
            }
        }),
    );
    let tok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tok_addr = tok_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(tok_listener, token_app).await;
    });

    let seen_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let backend_addr = spawn_mock_http_backend(Arc::clone(&seen_auth)).await;

    let oauth_cfg = OauthClientCredentialsConfig {
        token_url: format!("http://{tok_addr}/oauth/token"),
        client_id: "mcproxy-client".into(),
        client_secret_env: "UNUSED_IN_DIRECT_PROVIDER".into(),
        audience: Some("https://backend.internal/mcp".into()),
        scopes: vec!["tools:call".into()],
    };
    let provider = BackendCredentialProvider::oauth_with_secret(oauth_cfg, "test-secret".into());
    let client = HttpBackendClient::new(format!("http://{backend_addr}/mcp"), provider);

    // Three requests -> token endpoint must be hit ONLY ONCE (cached until expiry).
    client.initialize("2025-11-25").await.expect("init");
    let _ = client.request("tools/list", None).await.expect("list");
    let _ = client
        .request(
            "tools/call",
            Some(json!({ "name": "echo", "arguments": {} })),
        )
        .await
        .expect("call");

    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        1,
        "client_credentials token must be cached across calls"
    );
    let observed = seen_auth.lock().await;
    assert!(
        observed
            .iter()
            .all(|h| h.as_deref() == Some("Bearer backend-tok-1")),
        "all backend calls must carry the cached backend token: {observed:?}"
    );
}
