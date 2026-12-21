//! HITL approval queue, timeout, progress notifications, and admin API auth tests (M5.5).

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mcproxy::approval::{ApprovalOutcome, ApprovalQueue, ApprovalSubmission, admin_router};
use mcproxy::auth::{JwtValidator, mint_hs256_token};
use mcproxy::config::{self, RiskClass};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const ADMIN_TOKEN: &str = "admin-only-bearer-token-value";
const MCP_SECRET: &[u8] = b"mcp-jwt-signing-secret-at-least-32-bytes";
const RESOURCE_URI: &str = "https://mcproxy.local/mcp";
const ISSUER: &str = "https://auth.example.com";

#[tokio::test]
async fn approval_blocks_until_decided() {
    let queue = Arc::new(ApprovalQueue::new(
        Duration::from_secs(5),
        Duration::from_millis(25),
    ));
    let app = admin_router(Arc::clone(&queue), ADMIN_TOKEN.into(), None);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(16);
    let q_clone = Arc::clone(&queue);
    let waiter = tokio::spawn(async move {
        q_clone
            .request_approval(
                ApprovalSubmission {
                    agent_id: "research-bot".into(),
                    run_id: "run-1".into(),
                    tool: "web__http_post".into(),
                    risk_class: RiskClass::Egress,
                    args: json!({ "url": "https://example.com" }),
                    reasons: vec!["writes-need-human".into()],
                    taint_matches: 0,
                    taint_labels: vec![],
                    why_flagged: String::new(),
                },
                Some(prog_tx),
            )
            .await
    });

    // Wait until at least one progress tick arrives and the pending item is visible on the admin API.
    let first_tick = tokio::time::timeout(Duration::from_secs(2), prog_rx.recv())
        .await
        .expect("progress tick")
        .expect("tick value");
    assert!(first_tick >= 1);

    let http = reqwest::Client::new();
    let list_resp = http
        .get(format!("http://{addr}/admin/approvals"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("list approvals");
    assert_eq!(list_resp.status(), 200);
    let pending: Vec<Value> = list_resp.json().await.expect("parse list");
    assert_eq!(pending.len(), 1);
    let approval_id = pending[0]["id"].as_str().expect("id").to_string();

    // Approve via admin API.
    let approve_resp = http
        .post(format!(
            "http://{addr}/admin/approvals/{approval_id}/approve"
        ))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "reason": "verified by operator" }))
        .send()
        .await
        .expect("approve");
    assert_eq!(approve_resp.status(), 200);

    let outcome = waiter.await.expect("waiter join");
    assert!(
        matches!(outcome, ApprovalOutcome::Approved { .. }),
        "expected Approved, got {outcome:?}"
    );
}

#[tokio::test]
async fn approval_timeout_denies() {
    let queue = ApprovalQueue::new(Duration::from_millis(80), Duration::from_millis(30));
    let outcome = queue
        .request_approval(
            ApprovalSubmission {
                agent_id: "research-bot".into(),
                run_id: "run-timeout".into(),
                tool: "fs__write_file".into(),
                risk_class: RiskClass::Write,
                args: json!({ "path": "/data/out.txt" }),
                reasons: vec!["writes-need-human".into()],
                taint_matches: 0,
                taint_labels: vec![],
                why_flagged: String::new(),
            },
            None,
        )
        .await;

    assert_eq!(outcome, ApprovalOutcome::TimedOut);
    assert!(
        queue.list_pending().is_empty(),
        "timed-out approval must be removed from pending queue"
    );
}

#[tokio::test]
async fn admin_rejects_mcp_token() {
    let cfg = config::parse_str(&format!(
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
    .expect("parse config");
    let jwt = JwtValidator::from_config(&cfg, Some(MCP_SECRET.to_vec()))
        .expect("build jwt")
        .map(Arc::new);

    let queue = Arc::new(ApprovalQueue::new(
        Duration::from_secs(5),
        Duration::from_secs(10),
    ));
    let app = admin_router(queue, ADMIN_TOKEN.into(), jwt);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mcp_token = mint_hs256_token(
        MCP_SECRET,
        &json!({
            "iss": ISSUER,
            "aud": RESOURCE_URI,
            "azp": "research-bot",
            "sub": "alice",
            "exp": now + 300
        }),
    )
    .expect("mint mcp token");

    let http = reqwest::Client::new();
    // MCP-valid agent token MUST be rejected with 401 on the admin API (FR-HITL-6).
    let resp = http
        .get(format!("http://{addr}/admin/approvals"))
        .bearer_auth(&mcp_token)
        .send()
        .await
        .expect("call admin with mcp token");
    assert_eq!(resp.status(), 401);

    // Missing token -> 401.
    let no_auth = http
        .get(format!("http://{addr}/admin/approvals"))
        .send()
        .await
        .expect("call admin without token");
    assert_eq!(no_auth.status(), 401);

    // Valid admin token -> 200.
    let ok = http
        .get(format!("http://{addr}/admin/approvals"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .expect("call admin with admin token");
    assert_eq!(ok.status(), 200);
}
