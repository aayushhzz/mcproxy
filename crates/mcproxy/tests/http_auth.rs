//! HTTP JWT auth, audience binding, RFC 9728 metadata, and per-request auth tests (M4.2).

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use mcproxy::auth::mint_hs256_token;
use mcproxy::config::{self, Config};
use mcproxy::transport::http::HttpServer;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const DEV_SECRET: &[u8] = b"test-hs256-signing-secret-at-least-32-bytes";
const RESOURCE_URI: &str = "https://mcproxy.local/mcp";
const ISSUER: &str = "https://auth.example.com";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn auth_config() -> Config {
    config::parse_str(&format!(
        r#"
[server]
resource_uri = "{RESOURCE_URI}"

[ingress.jwt]
issuer = "{ISSUER}"
hs256_key_env = "MCPROXY_TEST_HS256_KEY"
agent_claim = "azp"

[[agents]]
id = "research-bot"
"#
    ))
    .expect("parse auth config")
}

async fn spawn_auth_server() -> SocketAddr {
    let server = HttpServer::new_with_hs256_secret(auth_config(), Some(DEV_SECRET.to_vec()))
        .await
        .expect("build auth http server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, server.router()).await;
    });
    addr
}

fn ping_body() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })
}

#[tokio::test]
async fn jwt_wrong_audience_401() {
    let addr = spawn_auth_server().await;
    let client = reqwest::Client::new();
    let exp = now_secs() + 300;
    let token = mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": "https://other-service.example.com/mcp",
            "azp": "research-bot",
            "sub": "alice",
            "exp": exp
        }),
    )
    .expect("mint token");

    let resp = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&token)
        .json(&ping_body())
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn jwt_expired_401() {
    let addr = spawn_auth_server().await;
    let client = reqwest::Client::new();
    // Expired more than 60s leeway ago.
    let exp = now_secs() - 120;
    let token = mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": "research-bot",
            "sub": "alice",
            "exp": exp
        }),
    )
    .expect("mint token");

    let resp = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&token)
        .json(&ping_body())
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn unauthorized_has_resource_metadata() {
    let addr = spawn_auth_server().await;
    let client = reqwest::Client::new();

    // Missing Authorization header -> 401 with WWW-Authenticate resource_metadata
    let resp = client
        .post(format!("http://{addr}/mcp"))
        .json(&ping_body())
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 401);
    let www_auth = resp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .expect("WWW-Authenticate header");
    assert!(
        www_auth.contains("Bearer") && www_auth.contains("resource_metadata="),
        "expected Bearer resource_metadata in WWW-Authenticate: {www_auth}"
    );

    // Fetch RFC 9728 /.well-known/oauth-protected-resource
    let meta = client
        .get(format!(
            "http://{addr}/.well-known/oauth-protected-resource"
        ))
        .send()
        .await
        .expect("get metadata");
    assert_eq!(meta.status(), 200);
    let doc: Value = meta.json().await.expect("parse metadata json");
    assert_eq!(doc["resource"], RESOURCE_URI);
    assert_eq!(doc["authorization_servers"], json!([ISSUER]));
}

#[tokio::test]
async fn unknown_agent_403() {
    let addr = spawn_auth_server().await;
    let client = reqwest::Client::new();
    let exp = now_secs() + 300;
    let token = mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": "rogue-unregistered-agent",
            "sub": "mallory",
            "exp": exp
        }),
    )
    .expect("mint token");

    let resp = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&token)
        .json(&ping_body())
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn every_request_reauthenticated() {
    let addr = spawn_auth_server().await;
    let client = reqwest::Client::new();
    let exp = now_secs() + 300;
    let valid_token = mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": "research-bot",
            "sub": "alice",
            "exp": exp
        }),
    )
    .expect("mint token");

    // 1. Initialize with valid token -> 200 OK
    let init = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&valid_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0.1" }
            }
        }))
        .send()
        .await
        .expect("init");
    assert_eq!(init.status(), 200);
    let session_id = init
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // 2. Follow-up request with session id (if present) but NO token -> MUST still be 401.
    let mut req = client.post(format!("http://{addr}/mcp")).json(&ping_body());
    if let Some(sid) = session_id {
        req = req.header("mcp-session-id", sid);
    }
    let no_tok = req.send().await.expect("send without token");
    assert_eq!(no_tok.status(), 401);
}
