//! `mcproxy protect` config and stdio smoke test (standard profile).

use mcproxy::config::SecurityProfile;
use mcproxy::home::MCPROXY_HOME_ENV;
use mcproxy::jsonrpc::{self, Message, Request, RequestId, ResponsePayload};
use mcproxy::pin::Lockfile;
use mcproxy::protect;
use mcproxy::transport::stdio::StdioServer;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn home_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn mock_mcp_bin() -> String {
    PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"))
        .parent()
        .expect("bin dir")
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

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn protect_wraps_stdio_backend_and_allows_read() {
    let _guard = home_guard();
    let temp = tempfile::tempdir().expect("tempdir");
    unsafe { std::env::set_var(MCPROXY_HOME_ENV, temp.path()) };

    let mock_bin = mock_mcp_bin();
    let scenario = scenario_path("rt04_fs.json");
    let cfg = protect::build_protect_config(
        SecurityProfile::Standard,
        Some((mock_bin.as_str(), vec!["--scenario".into(), scenario])),
        None,
    )
    .expect("build config");

    let cfg_path = temp.path().join("config.toml");
    protect::write_protect_config(&cfg_path, &cfg).expect("write config");
    let reloaded = mcproxy::config::load_file(&cfg_path).expect("reload config");
    assert_eq!(reloaded.profile, Some(SecurityProfile::Standard));

    let server = StdioServer::with_lockfile(cfg, Lockfile::default())
        .await
        .expect("start server");

    let (client_io, server_io) = tokio::io::duplex(16384);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let srv_task = tokio::spawn(async move { server.serve(BufReader::new(srv_r), srv_w).await });
    let (cli_r, mut cli_w) = tokio::io::split(client_io);
    let mut cli_lines = BufReader::new(cli_r).lines();

    let init = Message::Request(Request::new(
        RequestId::Number(1),
        "initialize",
        Some(serde_json::json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" }
        })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&init).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let _ = cli_lines.next_line().await.unwrap();

    let call = Message::Request(Request::new(
        RequestId::Number(2),
        "tools/call",
        Some(serde_json::json!({
            "name": "wrapped__read_file",
            "arguments": { "path": "/tmp/hello.txt" }
        })),
    ));
    cli_w
        .write_all(jsonrpc::encode_line(&call).unwrap().as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();

    let line = cli_lines.next_line().await.unwrap().expect("response");
    let msg: Message = jsonrpc::decode_line(&line).expect("json");
    let Message::Response(resp) = msg else {
        panic!("expected response");
    };
    match resp.payload {
        ResponsePayload::Result(_) => {}
        ResponsePayload::Error(e) => panic!("unexpected error: {e:?}"),
    }

    srv_task.abort();
    unsafe { std::env::remove_var(MCPROXY_HOME_ENV) };
}
