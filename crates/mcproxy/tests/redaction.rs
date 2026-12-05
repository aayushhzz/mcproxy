//! Secret redaction across audit records, previews, and error strings (M6.2, FR-AUD-3, NFR-SEC-3).

use mcproxy::audit::{AuditRecordDraft, AuditSink, redact_secrets, redacted_args_preview};
use serde_json::json;

#[test]
fn secrets_absent_from_audit_logs_spans() {
    let seeded_secrets = [
        "sk-live-secret1234567890abcdef",
        "ghp_1234567890abcdef1234567890abcdef",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue",
        "AKIAIOSFODNN7EXAMPLE",
        "supersecretpassword123",
    ];

    let args = json!({
        "api_key": seeded_secrets[0],
        "gh_token": seeded_secrets[1],
        "auth": format!("Bearer {}", seeded_secrets[2]),
        "aws": seeded_secrets[3],
        "url": format!("https://admin:{}@db.internal/v1", seeded_secrets[4]),
    });

    // 1. Preview is redacted and capped at <= 200 chars (+ optional "...").
    let preview = redacted_args_preview(&args, 200);
    assert!(
        preview.chars().count() <= 203,
        "preview too long: {preview}"
    );
    for secret in &seeded_secrets {
        assert!(
            !preview.contains(secret),
            "seeded secret '{secret}' leaked into preview: {preview}"
        );
    }

    // 2. Direct error/log string redaction removes every seeded secret.
    let raw_err = format!(
        "backend error: Authorization: Bearer {} failed with key={} and AWS={} and url=https://u:{}@host",
        seeded_secrets[2], seeded_secrets[0], seeded_secrets[3], seeded_secrets[4]
    );
    let scrubbed = redact_secrets(&raw_err);
    for secret in &seeded_secrets {
        assert!(
            !scrubbed.contains(secret),
            "seeded secret '{secret}' leaked into scrubbed error: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("[REDACTED]"));

    // 3. AuditSink::emit scrubs any secret in args_preview/outcome before writing JSONL.
    let path = std::env::temp_dir().join("mcproxy_audit_redaction.jsonl");
    let _ = std::fs::remove_file(&path);
    let sink = AuditSink::open(&path, None).expect("open sink");
    sink.emit(AuditRecordDraft {
        trace_id: "trace-1".into(),
        run_id: "run-1".into(),
        agent_id: "bot".into(),
        user: None,
        method: "tools/call".into(),
        tool: Some("web__http_post".into()),
        backend: Some("web".into()),
        risk_class: Some("egress".into()),
        decision: "deny".into(),
        rule_ids: vec!["default_deny".into()],
        taint_labels: vec![],
        taint_matches: 0,
        pin_hash: None,
        args_hash: Some("0".repeat(64)),
        args_preview: Some(serde_json::to_string(&args).unwrap()),
        latency_ms: 1,
        outcome: raw_err,
        error_code: Some(-32002),
        event: None,
    })
    .expect("emit");

    let on_disk = std::fs::read_to_string(&path).expect("read audit");
    let _ = std::fs::remove_file(&path);
    for secret in &seeded_secrets {
        assert!(
            !on_disk.contains(secret),
            "seeded secret '{secret}' leaked into audit JSONL on disk: {on_disk}"
        );
    }
}
