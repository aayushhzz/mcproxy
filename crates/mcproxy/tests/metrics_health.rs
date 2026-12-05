//! Prometheus /metrics, /health, and /ready endpoint tests (M6.4, FR-OBS-3, FR-OBS-4).

use std::collections::BTreeMap;

use mcproxy::config::{
    BackendConfig, BackendCredentials, BackendTransport, Config, PinMode, ScanConfig,
    StdioTransportConfig, TrustLevel,
};
use mcproxy::limits::BreakerState;
use mcproxy::telemetry::MetricsRegistry;
use mcproxy::transport::http::HttpServer;
use tokio::net::TcpListener;

#[tokio::test]
async fn metrics_exposes_required_series() {
    let metrics = MetricsRegistry::new();
    metrics.inc_requests("tools/call", "allow");
    metrics.observe_decision_duration(0.0004);
    metrics.observe_backend_latency("fs", 0.002);
    metrics.set_breaker_state("fs", BreakerState::Closed);
    metrics.set_pending_approvals(1);
    metrics.inc_blocked("policy_denied");
    metrics.add_output_bytes("research-bot", 4096);

    let text = metrics.render_prometheus();
    for series in [
        "mcproxy_requests_total",
        "mcproxy_decision_duration_seconds",
        "mcproxy_backend_latency_seconds",
        "mcproxy_breaker_state",
        "mcproxy_pending_approvals",
        "mcproxy_blocked_total",
        "mcproxy_output_bytes_total",
    ] {
        assert!(
            text.contains(series),
            "Prometheus output missing required series '{series}':\n{text}"
        );
    }

    // Also verify HTTP GET /metrics serves the exposition text.
    let server = HttpServer::new(Config::default()).await.expect("server");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, server.router()).await;
    });

    let resp = reqwest::get(format!("http://{addr}/metrics"))
        .await
        .expect("get /metrics");
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("mcproxy_requests_total"));
    assert!(body.contains("mcproxy_pending_approvals"));
}

#[tokio::test]
async fn ready_reflects_backends() {
    // 1. No required backends -> /health 200 and /ready 200.
    let ok_server = HttpServer::new(Config::default()).await.expect("ok server");
    let ok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ok_addr = ok_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ok_listener, ok_server.router()).await;
    });

    let health = reqwest::get(format!("http://{ok_addr}/health"))
        .await
        .expect("health");
    assert_eq!(health.status(), 200);
    let ready = reqwest::get(format!("http://{ok_addr}/ready"))
        .await
        .expect("ready");
    assert_eq!(ready.status(), 200);

    // 2. A required backend fails to start -> /health still 200 (live), /ready returns 503.
    let cfg_down = Config {
        backends: vec![BackendConfig {
            id: "critical".into(),
            transport: BackendTransport::Stdio(StdioTransportConfig {
                command: "/nonexistent/mcproxy-missing-required-backend".into(),
                args: Vec::new(),
                env_allow: Vec::new(),
                env: BTreeMap::new(),
                cwd: None,
            }),
            credentials: BackendCredentials::None,
            trust: TrustLevel::Trusted,
            sensitive: false,
            pin_mode: PinMode::Locked,
            timeout: None,
            max_result_bytes: None,
            truncate: false,
            required: true,
            scan: ScanConfig::default(),
        }],
        ..Config::default()
    };

    let down_server = HttpServer::new(cfg_down).await.expect("down server");
    let down_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let down_addr = down_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(down_listener, down_server.router()).await;
    });

    let health2 = reqwest::get(format!("http://{down_addr}/health"))
        .await
        .expect("health2");
    assert_eq!(health2.status(), 200);

    let ready2 = reqwest::get(format!("http://{down_addr}/ready"))
        .await
        .expect("ready2");
    assert_eq!(
        ready2.status(),
        503,
        "expected /ready to return 503 when a required backend is down"
    );
}
