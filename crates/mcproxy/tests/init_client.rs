//! `mcproxy init` client import tests.

use mcproxy::config::SecurityProfile;
use mcproxy::home::MCPROXY_HOME_ENV;
use mcproxy::init::import_client_file;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

fn home_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[test]
fn init_imports_stdio_server_and_rewrites_client() {
    let _guard = home_guard();
    let temp = tempfile::tempdir().expect("tempdir");
    unsafe { std::env::set_var(MCPROXY_HOME_ENV, temp.path()) };

    let client = temp.path().join("mcp.json");
    std::fs::write(
        &client,
        r#"{
  "mcpServers": {
    "fs": {
      "command": "/usr/bin/mcp-fs",
      "args": ["--root", "/data"]
    }
  }
}"#,
    )
    .expect("write client");

    let mcproxy_bin = PathBuf::from(env!("CARGO_BIN_EXE_mcproxy"));
    let report = import_client_file(&client, SecurityProfile::Standard, false, &mcproxy_bin)
        .expect("import");

    assert!(report.config_written.is_file());
    let cfg_text = std::fs::read_to_string(&report.config_written).expect("read config");
    assert!(cfg_text.contains("profile = \"standard\""));
    assert!(cfg_text.contains("test_fs"));
    assert!(cfg_text.contains("/usr/bin/mcp-fs"));

    let profile_toml = temp.path().join("profiles").join("test_fs.toml");
    assert!(
        profile_toml.is_file(),
        "per-server protect config should be written"
    );

    let rewritten: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&client).expect("read client"))
            .expect("json");
    let servers = rewritten["mcpServers"].as_object().expect("mcpServers");
    assert!(
        servers.contains_key("fs"),
        "original server name should be preserved"
    );
    assert!(
        !servers.contains_key("mcproxy"),
        "should not collapse to a single mcproxy entry"
    );
    let entry = &servers["fs"];
    assert_eq!(entry["command"], mcproxy_bin.to_string_lossy().as_ref());
    let args = entry["args"].as_array().expect("args");
    assert_eq!(args[0], "stdio");
    assert!(
        args.iter().any(|a| a.as_str() == Some("--config")),
        "wrap should pass --config"
    );
    let config_arg = args
        .iter()
        .position(|a| a.as_str() == Some("--config"))
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.as_str())
        .expect("config path");
    assert!(
        config_arg.ends_with("test_fs.toml"),
        "config path should be per-server profile: {config_arg}"
    );

    // Idempotent second run skips rewrite when already managed.
    let report2 = import_client_file(&client, SecurityProfile::Standard, true, &mcproxy_bin)
        .expect("dry-run idempotent");
    assert!(report2.backend_ids.is_empty());
    assert!(report2.clients_updated.is_empty());

    unsafe { std::env::remove_var(MCPROXY_HOME_ENV) };
}
