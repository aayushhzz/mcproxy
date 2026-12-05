//! Hash-chained audit sink, rotation, verification, and fail-closed tests (M6.1, FR-AUD-1, FR-AUD-2, FR-AUD-4).

use std::process::Command;

use mcproxy::audit::{AuditRecordDraft, AuditSink, verify_audit_chain, verify_audit_file};
use mcproxy::jsonrpc::codes;
use serde_json::Value;

fn sample_draft(tool: &str, decision: &str) -> AuditRecordDraft {
    AuditRecordDraft {
        trace_id: "0af7651916cd43dd8448eb211c80319c".into(),
        run_id: "run-1".into(),
        agent_id: "research-bot".into(),
        user: Some("alice".into()),
        method: "tools/call".into(),
        tool: Some(tool.into()),
        backend: Some("fs".into()),
        risk_class: Some("read".into()),
        decision: decision.into(),
        rule_ids: vec!["research-read-docs".into()],
        taint_labels: vec![],
        taint_matches: 0,
        pin_hash: Some("a".repeat(64)),
        args_hash: Some("b".repeat(64)),
        args_preview: None,
        latency_ms: 2,
        outcome: "ok".into(),
        error_code: None,
        event: None,
    }
}

#[test]
fn audit_record_has_required_fields() {
    let path = std::env::temp_dir().join("mcproxy_audit_fields.jsonl");
    let _ = std::fs::remove_file(&path);

    let sink = AuditSink::open(&path, None).expect("open audit sink");
    let rec = sink
        .emit(sample_draft("fs__read_file", "allow"))
        .expect("emit");
    assert_eq!(rec.seq, 1);

    let line = std::fs::read_to_string(&path).expect("read audit file");
    let val: Value = serde_json::from_str(line.trim()).expect("parse JSONL line");

    for field in [
        "ts",
        "seq",
        "trace_id",
        "run_id",
        "agent_id",
        "user",
        "method",
        "tool",
        "backend",
        "risk_class",
        "decision",
        "rule_ids",
        "taint_labels",
        "taint_matches",
        "pin_hash",
        "args_hash",
        "latency_ms",
        "outcome",
        "error_code",
        "event",
        "prev_hash",
        "hash",
    ] {
        assert!(
            val.get(field).is_some(),
            "audit record missing required field '{field}': {val}"
        );
    }

    let _ = std::fs::remove_file(&path);
}

#[test]
fn audit_verify_detects_edit() {
    let path = std::env::temp_dir().join("mcproxy_audit_tamper.jsonl");
    let _ = std::fs::remove_file(&path);

    let sink = AuditSink::open(&path, None).expect("open audit sink");
    sink.emit(sample_draft("fs__read_file", "allow")).unwrap();
    sink.emit(sample_draft("fs__write_file", "deny")).unwrap();
    sink.emit(sample_draft("fs__list_dir", "allow")).unwrap();

    // Clean chain verifies via library and CLI.
    assert!(verify_audit_file(&path).is_ok());
    let ok_cli = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args(["audit", "verify", path.to_str().unwrap()])
        .output()
        .expect("run audit verify");
    assert!(ok_cli.status.success());

    // Tamper line 2 (seq = 2): flip "deny" to "allow".
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    lines[1] = lines[1].replace("\"deny\"", "\"allow\"");
    std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

    let err = verify_audit_file(&path).expect_err("tampered chain must fail verification");
    let msg = err.to_string();
    assert!(
        msg.contains("seq 2") || msg.contains("2"),
        "expected broken seq 2 in error: {msg}"
    );

    // CLI also exits non-zero and reports seq 2.
    let bad_cli = Command::new(env!("CARGO_BIN_EXE_mcproxy"))
        .args(["audit", "verify", path.to_str().unwrap()])
        .output()
        .expect("run audit verify on tampered file");
    assert!(!bad_cli.status.success());
    assert!(String::from_utf8_lossy(&bad_cli.stderr).contains('2'));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn audit_failure_fails_closed() {
    // Opening an audit sink on a directory path fails; emitting to a failing sink returns an error
    // that maps to JSON-RPC -32007 audit_unavailable (FR-AUD-4).
    let dir = std::env::temp_dir();
    assert!(AuditSink::open(&dir, None).is_err());

    let sink = AuditSink::new_failing();
    let err = sink
        .emit(sample_draft("fs__read_file", "allow"))
        .expect_err("failing audit sink must fail closed");
    assert_eq!(err.rpc_code(), codes::AUDIT_UNAVAILABLE);
    assert!(!sink.is_writable());
}

#[test]
fn audit_rotation_links_chain() {
    let base = std::env::temp_dir().join("mcproxy_audit_rotate.jsonl");
    let rot1 = std::env::temp_dir().join("mcproxy_audit_rotate.jsonl.1");
    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&rot1);

    // Small max_file_bytes forces rotation after the first record.
    let sink = AuditSink::open(&base, Some(300)).expect("open rotating sink");
    let r1 = sink.emit(sample_draft("fs__read_file", "allow")).unwrap();
    let r2 = sink.emit(sample_draft("fs__write_file", "deny")).unwrap();

    assert!(rot1.exists(), "rotated segment .1 must exist");
    assert!(base.exists(), "active audit file must exist");
    assert_eq!(
        r2.prev_hash, r1.hash,
        "new rotated file must start with previous file's last hash"
    );

    // Verifying the two-file chain [rot1, base] succeeds end-to-end.
    verify_audit_chain(&[rot1.as_path(), base.as_path()])
        .expect("rotated chain must verify cleanly");

    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&rot1);
}
