//! HTTP session principal binding and 128-bit random session ID tests (M4.3, FR-ING-5, FR-ING-6).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use mcproxy::auth::mint_hs256_token;
use mcproxy::config::{self, Config};
use mcproxy::transport::http::{HttpServer, generate_session_id};
use serde_json::json;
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

fn multi_agent_config() -> Config {
    config::parse_str(&format!(
        r#"
[server]
resource_uri = "{RESOURCE_URI}"

[ingress.jwt]
issuer = "{ISSUER}"
hs256_key_env = "MCPROXY_TEST_HS256_KEY"
agent_claim = "azp"

[[agents]]
id = "agent-a"

[[agents]]
id = "agent-b"
"#
    ))
    .expect("parse config")
}

async fn spawn_server() -> SocketAddr {
    let server = HttpServer::new_with_hs256_secret(multi_agent_config(), Some(DEV_SECRET.to_vec()))
        .await
        .expect("build server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, server.router()).await;
    });
    addr
}

fn token_for(agent: &str) -> String {
    mint_hs256_token(
        DEV_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": agent,
            "sub": format!("user-{agent}"),
            "exp": now_secs() + 300
        }),
    )
    .expect("mint token")
}

#[tokio::test]
async fn session_bound_to_principal() {
    let addr = spawn_server().await;
    let client = reqwest::Client::new();
    let tok_a = token_for("agent-a");
    let tok_b = token_for("agent-b");

    // 1. Agent A initializes and receives a Mcp-Session-Id.
    let init = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok_a)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "a", "version": "0.1" }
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
        .expect("Mcp-Session-Id header on initialize")
        .to_string();

    // 2. Agent A can reuse its own session -> 200 OK.
    let ok_a = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok_a)
        .header("mcp-session-id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .send()
        .await
        .expect("ping a");
    assert_eq!(ok_a.status(), 200);

    // 3. Agent B using Agent A's session with B's valid token -> 404 (session not found).
    let hijack = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok_b)
        .header("mcp-session-id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }))
        .send()
        .await
        .expect("hijack b");
    assert_eq!(hijack.status(), 404);

    // 4. Unknown session id -> 404.
    let unknown = client
        .post(format!("http://{addr}/mcp"))
        .bearer_auth(&tok_a)
        .header("mcp-session-id", "00000000000000000000000000000000")
        .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }))
        .send()
        .await
        .expect("unknown session");
    assert_eq!(unknown.status(), 404);
}

#[test]
fn session_ids_are_random() {
    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let id = generate_session_id();
        // 128-bit random hex = 32 URL-safe chars.
        assert_eq!(id.len(), 32, "expected 128-bit (32 hex char) session id");
        assert!(
            id.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "session id must be URL-safe: {id}"
        );
        assert!(seen.insert(id), "duplicate session id generated");
    }
}
