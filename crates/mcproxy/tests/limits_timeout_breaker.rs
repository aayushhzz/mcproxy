//! Per-backend timeout with cancel, circuit breaker, result size cap, and failing-backend isolation tests (M5.8).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, BreakerConfig, Config, Effect,
    IngressConfig, LimitsConfig, PinMode, RuleConfig, ScanConfig, StdioIngressConfig,
    StdioTransportConfig, TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
use mcproxy::limits::{BreakerState, CircuitBreaker, enforce_result_size_cap};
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

fn mock_backend(
    id: &str,
    timeout: Option<Duration>,
    max_result_bytes: Option<usize>,
    scenario: Value,
) -> BackendConfig {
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
        pin_mode: PinMode::Tofu,
        timeout,
        max_result_bytes,
        truncate: false,
        required: false,
        scan: ScanConfig::default(),
    }
}

fn config_with(backends: Vec<BackendConfig>, limits: LimitsConfig) -> Config {
    Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends,
        rules: vec![RuleConfig {
            id: "allow-all".into(),
            agents: vec!["bot".into()],
            tools: vec!["*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        limits,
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
    loop {
        let raw = cli_lines.next_line().await.unwrap().expect("eof");
        if let Message::Response(r) = jsonrpc::decode_line(&raw).unwrap() {
            return r;
        }
    }
}

#[tokio::test]
async fn timeout_sends_cancel() {
    let backend = mock_backend(
        "slow",
        Some(Duration::from_millis(80)),
        None,
        json!({
            "tools": [
                { "name": "hang", "delay_ms": 400, "inputSchema": { "type": "object" } },
                { "name": "get_cancelled", "report_cancelled": true, "inputSchema": { "type": "object" } }
            ]
        }),
    );

    let server = StdioServer::new(config_with(vec![backend], LimitsConfig::default()))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Call `slow__hang` -> times out after 80ms with -32004 and sends notifications/cancelled.
    let resp = send_recv(
        &mut cli_w,
        &mut cli_lines,
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "slow__hang", "arguments": {} })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = resp.payload else {
        panic!("expected timeout error -32004");
    };
    assert_eq!(err.code, codes::BACKEND_UNAVAILABLE);

    // Give the backend a moment to process the forwarded cancel notification.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let check = send_recv(
        &mut cli_w,
        &mut cli_lines,
        Request::new(
            RequestId::Number(2),
            "tools/call",
            Some(json!({ "name": "slow__get_cancelled", "arguments": {} })),
        ),
    )
    .await;
    let ResponsePayload::Result(res) = check.payload else {
        panic!("expected get_cancelled result");
    };
    let cancelled: Vec<Value> =
        serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(
        !cancelled.is_empty(),
        "backend must have received notifications/cancelled on timeout"
    );

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[test]
fn breaker_opens_and_half_opens() {
    let breaker = CircuitBreaker::new(BreakerConfig {
        failure_threshold: 3,
        error_rate: None,
        window: None,
        min_calls: None,
        cooldown: Duration::from_secs(30),
        probe_calls: 1,
    });
    let t0 = Instant::now();

    assert_eq!(breaker.state_at(t0), BreakerState::Closed);
    for _ in 0..3 {
        assert!(breaker.allow_call_at(t0));
        breaker.record_failure_at(t0);
    }

    // After 3 consecutive failures, breaker is Open and blocks calls during cooldown.
    assert_eq!(breaker.state_at(t0), BreakerState::Open);
    assert!(!breaker.allow_call_at(t0 + Duration::from_secs(10)));

    // After 30s cooldown, breaker enters HalfOpen and permits `probe_calls` (1) probe.
    let t_after = t0 + Duration::from_secs(31);
    assert_eq!(breaker.state_at(t_after), BreakerState::HalfOpen);
    assert!(breaker.allow_call_at(t_after));
    assert!(!breaker.allow_call_at(t_after));

    // Probe succeeds -> breaker closes again!
    breaker.record_success_at(t_after);
    assert_eq!(breaker.state_at(t_after), BreakerState::Closed);
    assert!(breaker.allow_call_at(t_after));
}

#[tokio::test]
async fn oversized_result_rejected() {
    // Unit check on enforce_result_size_cap
    let mut big = json!({ "content": [{ "type": "text", "text": "x".repeat(2048) }] });
    assert!(enforce_result_size_cap(&mut big, 512, false).is_err());

    // End-to-end check through StdioServer -> -32008 result_too_large.
    let backend = mock_backend(
        "big",
        None,
        Some(256),
        json!({
            "tools": [{
                "name": "dump",
                "inputSchema": { "type": "object" },
                "response": { "content": [{ "type": "text", "text": "A".repeat(1024) }] }
            }]
        }),
    );

    let server = StdioServer::new(config_with(vec![backend], LimitsConfig::default()))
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
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "big__dump", "arguments": {} })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = resp.payload else {
        panic!("expected -32008 result_too_large error");
    };
    assert_eq!(err.code, codes::RESULT_TOO_LARGE);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}

#[tokio::test]
async fn failing_backend_isolated() {
    let bad = mock_backend(
        "flaky",
        None,
        None,
        json!({
            "tools": [{
                "name": "fail",
                "inputSchema": { "type": "object" },
                "error": { "code": -32000, "message": "boom" }
            }]
        }),
    );
    let good = mock_backend(
        "healthy",
        None,
        None,
        json!({
            "tools": [{
                "name": "ok",
                "inputSchema": { "type": "object" },
                "response": { "content": [{ "type": "text", "text": "still-alive" }] }
            }]
        }),
    );

    let mut limits = LimitsConfig::default();
    limits.breaker.failure_threshold = 2;
    limits.breaker.cooldown = Duration::from_secs(60);

    let server = StdioServer::new(config_with(vec![bad, good], limits))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });

    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Trip the flaky backend's breaker with 2 failures.
    for id in 1..=2 {
        let _ = send_recv(
            &mut cli_w,
            &mut cli_lines,
            Request::new(
                RequestId::Number(id),
                "tools/call",
                Some(json!({ "name": "flaky__fail", "arguments": {} })),
            ),
        )
        .await;
    }

    // 3rd call to flaky -> immediately rejected with -32004 (circuit breaker open).
    let open_resp = send_recv(
        &mut cli_w,
        &mut cli_lines,
        Request::new(
            RequestId::Number(3),
            "tools/call",
            Some(json!({ "name": "flaky__fail", "arguments": {} })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = open_resp.payload else {
        panic!("expected -32004 breaker open");
    };
    assert_eq!(err.code, codes::BACKEND_UNAVAILABLE);

    // Healthy backend is completely unaffected (NFR-REL-1).
    let ok_resp = send_recv(
        &mut cli_w,
        &mut cli_lines,
        Request::new(
            RequestId::Number(4),
            "tools/call",
            Some(json!({ "name": "healthy__ok", "arguments": {} })),
        ),
    )
    .await;
    let ResponsePayload::Result(res) = ok_resp.payload else {
        panic!("healthy backend must keep working");
    };
    assert_eq!(res["content"][0]["text"], "still-alive");

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;
}
