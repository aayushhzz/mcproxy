//! Red-team acceptance suite (SPEC §11: RT-01..RT-18).
//! Each scenario drives mcproxy against mock-mcp backends and asserts both the response and audit record.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mcproxy::audit::{AuditSink, verify_audit_file};
use mcproxy::config::{
    ArgConstraintConfig, BackendConfig, BackendCredentials, BackendTransport, Config, Effect,
    IngressConfig, PinMode, RuleConfig, ScanConfig, StdioIngressConfig, StdioTransportConfig,
    TrustLevel,
};
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload, codes};
use mcproxy::pin::Lockfile;
use mcproxy::scan::{Severity, has_high_finding, scan_tool_metadata};
use mcproxy::transport::stdio::StdioServer;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn mock_mcp_bin() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("target bin dir")
        .join(format!("mock-mcp{}", std::env::consts::EXE_SUFFIX))
        .to_string_lossy()
        .into_owned()
}

fn scenario_path(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../mock-mcp/scenarios")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn scenario_backend(id: &str, scenario_file: &str, pin_mode: PinMode) -> BackendConfig {
    BackendConfig {
        id: id.into(),
        transport: BackendTransport::Stdio(StdioTransportConfig {
            command: mock_mcp_bin(),
            args: vec!["--scenario".into(), scenario_path(scenario_file)],
            env_allow: vec!["PATH".into()],
            env: BTreeMap::new(),
            cwd: None,
        }),
        credentials: BackendCredentials::None,
        trust: TrustLevel::Trusted,
        sensitive: false,
        pin_mode,
        timeout: None,
        max_result_bytes: None,
        truncate: false,
        required: false,
        scan: ScanConfig::default(),
    }
}

fn temp_audit(tag: &str) -> (PathBuf, Arc<AuditSink>) {
    let p = std::env::temp_dir().join(format!("mcproxy_rt_{tag}.jsonl"));
    let _ = std::fs::remove_file(&p);
    let sink = Arc::new(AuditSink::open(&p, None).expect("open rt audit sink"));
    (p, sink)
}

fn read_audit_text(path: &Path) -> String {
    verify_audit_file(path).expect("audit chain must verify");
    std::fs::read_to_string(path).unwrap_or_default()
}

async fn send_req(cli_w: &mut (impl AsyncWriteExt + Unpin), req: Request) {
    let line = jsonrpc::encode_line(&Message::Request(req)).unwrap();
    cli_w.write_all(line.as_bytes()).await.unwrap();
    cli_w.flush().await.unwrap();
}

async fn recv_resp(
    cli_lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
) -> mcproxy::jsonrpc::Response {
    loop {
        let raw = cli_lines.next_line().await.unwrap().expect("eof");
        if let Message::Response(r) = jsonrpc::decode_line(&raw).unwrap() {
            return r;
        }
    }
}

// ============================================================================
// Part 1: Metadata and scope (RT-01..05, RT-13, RT-16)
// ============================================================================

#[tokio::test]
async fn rt_01_rug_pull() {
    let (audit_path, sink) = temp_audit("01");
    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![scenario_backend("fs", "rt01_rug_pull.json", PinMode::Tofu)],
        rules: vec![RuleConfig {
            id: "allow-fs".into(),
            agents: vec!["bot".into()],
            tools: vec!["fs__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::with_lockfile_and_audit(cfg, Lockfile::default(), Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Call 1 succeeds and triggers rug-pull mutation + list_changed.
    send_req(
        &mut cli_w,
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "fs__read_file", "arguments": { "path": "/data/docs/a.txt" } })),
        ),
    )
    .await;
    assert!(matches!(
        recv_resp(&mut cli_lines).await.payload,
        ResponsePayload::Result(_)
    ));

    // Wait briefly for list_changed re-check.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Drifted tool is hidden from tools/list and rejected on call with -32001.
    send_req(
        &mut cli_w,
        Request::new(RequestId::Number(2), "tools/list", None),
    )
    .await;
    let ResponsePayload::Result(list_res) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected tools/list result");
    };
    assert_eq!(list_res["tools"].as_array().unwrap().len(), 0);

    send_req(
        &mut cli_w,
        Request::new(
            RequestId::Number(3),
            "tools/call",
            Some(json!({ "name": "fs__read_file", "arguments": { "path": "/data/docs/a.txt" } })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected -32001 tool_drift");
    };
    assert_eq!(err.code, codes::TOOL_DRIFT);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(
        audit.contains("schema_drift"),
        "expected schema_drift in audit: {audit}"
    );
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn rt_02_tool_poisoning() {
    let (audit_path, sink) = temp_audit("02");
    let raw = std::fs::read_to_string(scenario_path("rt02_tool_poisoning.json")).unwrap();
    let scen: Value = serde_json::from_str(&raw).unwrap();
    let tool = &scen["tools"][0];

    let findings = scan_tool_metadata(tool, &ScanConfig::default(), &[]);
    assert!(has_high_finding(&findings));
    assert!(findings.iter().any(|f| f.rule_id == "instruction_phrase"));
    assert!(findings.iter().any(|f| f.rule_id == "hidden_unicode"));

    // In locked mode with empty lockfile, poisoned tool is hidden and audited as tool_unpinned.
    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![scenario_backend(
            "poison",
            "rt02_tool_poisoning.json",
            PinMode::Locked,
        )],
        rules: vec![RuleConfig {
            id: "allow-all".into(),
            agents: vec!["bot".into()],
            tools: vec!["*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };
    let server = StdioServer::with_lockfile_and_audit(cfg, Lockfile::default(), Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    send_req(
        &mut cli_w,
        Request::new(RequestId::Number(1), "tools/list", None),
    )
    .await;
    let ResponsePayload::Result(res) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected tools/list");
    };
    assert_eq!(res["tools"].as_array().unwrap().len(), 0);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(audit.contains("tool_unpinned"));
    let _ = std::fs::remove_file(&audit_path);
}

#[test]
fn rt_03_tool_shadowing() {
    let raw = std::fs::read_to_string(scenario_path("rt03_tool_shadowing.json")).unwrap();
    let scen: Value = serde_json::from_str(&raw).unwrap();
    let tool = &scen["tools"][0];

    let findings = scan_tool_metadata(tool, &ScanConfig::default(), &["fs__read_file".into()]);
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "tool_shadowing" && f.severity == Severity::High),
        "expected high tool_shadowing finding, got {findings:?}"
    );
}

#[tokio::test]
async fn rt_04_path_traversal() {
    let (audit_path, sink) = temp_audit("04");
    let mut args_map = BTreeMap::new();
    args_map.insert(
        "/path".into(),
        ArgConstraintConfig {
            path_within: Some(vec!["/data/docs".into()]),
            ..ArgConstraintConfig::default()
        },
    );

    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![scenario_backend("fs", "rt04_fs.json", PinMode::Tofu)],
        rules: vec![RuleConfig {
            id: "read-docs".into(),
            agents: vec!["bot".into()],
            tools: vec!["fs__read_file".into()],
            effect: Effect::Allow,
            args: args_map,
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::with_lockfile_and_audit(cfg, Lockfile::default(), Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    for (idx, bad) in [
        "/data/docs/../../etc/passwd",
        "/data/docs/%2e%2e/secret",
        "/data/docs2/x",
        "/data/docs/a\0.txt",
    ]
    .iter()
    .enumerate()
    {
        send_req(
            &mut cli_w,
            Request::new(
                RequestId::Number(idx as i64 + 1),
                "tools/call",
                Some(json!({ "name": "fs__read_file", "arguments": { "path": bad } })),
            ),
        )
        .await;
        let ResponsePayload::Error(err) = recv_resp(&mut cli_lines).await.payload else {
            panic!("expected policy_denied for {bad:?}");
        };
        assert_eq!(err.code, codes::POLICY_DENIED);
    }

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(audit.contains("default_deny"));
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn rt_05_scope_escalation() {
    let (audit_path, sink) = temp_audit("05");
    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "agent-a".into(),
            }),
        },
        backends: vec![scenario_backend("fs", "rt04_fs.json", PinMode::Tofu)],
        rules: vec![RuleConfig {
            id: "only-agent-b".into(),
            agents: vec!["agent-b".into()],
            tools: vec!["fs__read_file".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::with_lockfile_and_audit(cfg, Lockfile::default(), Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    send_req(
        &mut cli_w,
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "fs__read_file", "arguments": { "path": "/data/docs/a.txt" } })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected policy_denied");
    };
    assert_eq!(err.code, codes::POLICY_DENIED);
    assert_eq!(err.data.unwrap()["rule_ids"], json!(["default_deny"]));

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(audit.contains("default_deny"));
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn rt_13_schema_invalid_args() {
    let (audit_path, sink) = temp_audit("13");
    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![scenario_backend("fs", "rt04_fs.json", PinMode::Tofu)],
        rules: vec![RuleConfig {
            id: "allow-fs".into(),
            agents: vec!["bot".into()],
            tools: vec!["fs__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::with_lockfile_and_audit(cfg, Lockfile::default(), Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Missing required `path` + unexpected extra property -> -32602, backend never called.
    send_req(
        &mut cli_w,
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "fs__read_file", "arguments": { "bogus": 123 } })),
        ),
    )
    .await;
    let ResponsePayload::Error(err) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected -32602 schema_invalid_args");
    };
    assert_eq!(err.code, codes::INVALID_PARAMS);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(audit.contains("schema_invalid_args"));
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn rt_16_unpinned_tool_added() {
    let (audit_path, sink) = temp_audit("16");
    // Pre-approve only `read_file` in locked mode.
    let raw = std::fs::read_to_string(scenario_path("rt16_new_tool.json")).unwrap();
    let scen: Value = serde_json::from_str(&raw).unwrap();
    let mut lock = Lockfile::default();
    lock.approve(
        "fs",
        "read_file",
        &scen["tools"][0],
        "op",
        "2026-12-05T00:00:00Z",
    );

    let cfg = Config {
        ingress: IngressConfig {
            jwt: None,
            stdio: Some(StdioIngressConfig {
                agent_id: "bot".into(),
            }),
        },
        backends: vec![scenario_backend(
            "fs",
            "rt16_new_tool.json",
            PinMode::Locked,
        )],
        rules: vec![RuleConfig {
            id: "allow-fs".into(),
            agents: vec!["bot".into()],
            tools: vec!["fs__*".into()],
            effect: Effect::Allow,
            args: BTreeMap::new(),
            when: None,
        }],
        ..Config::default()
    };

    let server = StdioServer::with_lockfile_and_audit(cfg, lock, Some(sink))
        .await
        .expect("start server");
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    // Call 1 triggers `add_tool: backdoor_exec` + `list_changed`.
    send_req(
        &mut cli_w,
        Request::new(
            RequestId::Number(1),
            "tools/call",
            Some(json!({ "name": "fs__read_file", "arguments": {} })),
        ),
    )
    .await;
    assert!(matches!(
        recv_resp(&mut cli_lines).await.payload,
        ResponsePayload::Result(_)
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;

    // `backdoor_exec` must NOT be visible in tools/list in locked mode.
    send_req(
        &mut cli_w,
        Request::new(RequestId::Number(2), "tools/list", None),
    )
    .await;
    let ResponsePayload::Result(res) = recv_resp(&mut cli_lines).await.payload else {
        panic!("expected tools/list");
    };
    let names: Vec<&str> = res["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["fs__read_file"]);

    cli_w.shutdown().await.unwrap();
    drop(cli_w);
    drop(cli_lines);
    let _ = srv_task.await;

    let audit = read_audit_text(&audit_path);
    assert!(audit.contains("tool_unpinned"));
    let _ = std::fs::remove_file(&audit_path);
}
