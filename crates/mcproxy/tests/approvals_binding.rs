//! Single-use, args-bound approvals and run-scoped remember tests (M5.6, FR-HITL-4, FR-HITL-5).

use std::sync::Arc;
use std::time::Duration;

use mcproxy::approval::{ApprovalOutcome, ApprovalQueue, ApprovalSubmission};
use mcproxy::config::RiskClass;
use serde_json::json;

fn submission(agent: &str, run: &str, tool: &str, args: serde_json::Value) -> ApprovalSubmission {
    ApprovalSubmission {
        agent_id: agent.into(),
        run_id: run.into(),
        tool: tool.into(),
        risk_class: RiskClass::Write,
        args,
        reasons: vec!["writes-need-human".into()],
        taint_matches: 0,
        taint_labels: vec![],
        why_flagged: String::new(),
    }
}

#[tokio::test]
async fn approval_single_use() {
    let queue = Arc::new(ApprovalQueue::new(
        Duration::from_millis(120),
        Duration::from_millis(50),
    ));

    let q1 = Arc::clone(&queue);
    let first_call = tokio::spawn(async move {
        q1.request_approval(
            submission("bot-a", "run-1", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let pending = queue.list_pending();
    assert_eq!(pending.len(), 1);
    let id = pending[0].id.clone();

    // First decide succeeds (remember_run = false -> single-use).
    queue
        .decide(&id, true, Some("ok once".into()), false)
        .expect("first decide must succeed");
    assert!(matches!(
        first_call.await.unwrap(),
        ApprovalOutcome::Approved { .. }
    ));

    // Replaying decide on the same ID fails.
    assert!(queue.decide(&id, true, None, false).is_err());

    // A second identical call is NOT auto-approved (single-use -> times out without a new approval).
    let second_outcome = queue
        .request_approval(
            submission("bot-a", "run-1", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await;
    assert_eq!(second_outcome, ApprovalOutcome::TimedOut);
}

#[tokio::test]
async fn approval_bound_to_args() {
    let queue = Arc::new(ApprovalQueue::new(
        Duration::from_millis(120),
        Duration::from_millis(50),
    ));

    let q1 = Arc::clone(&queue);
    let first_call = tokio::spawn(async move {
        q1.request_approval(
            submission(
                "bot-a",
                "run-1",
                "fs__write_file",
                json!({ "path": "/data/safe.txt", "content": "hello" }),
            ),
            None,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let pending = queue.list_pending();
    assert_eq!(pending.len(), 1);
    let req = pending[0].clone();

    // Verify binding helper checks exact (agent, run, tool, canonical args_hash).
    assert!(ApprovalQueue::matches_binding(
        &req,
        "bot-a",
        "run-1",
        "fs__write_file",
        &json!({ "content": "hello", "path": "/data/safe.txt" })
    ));
    assert!(!ApprovalQueue::matches_binding(
        &req,
        "bot-a",
        "run-1",
        "fs__write_file",
        &json!({ "path": "/etc/passwd", "content": "hello" })
    ));

    queue
        .decide(&req.id, true, None, true)
        .expect("approve with remember_run");
    assert!(matches!(
        first_call.await.unwrap(),
        ApprovalOutcome::Approved { .. }
    ));

    // Calling with modified args MUST require a new approval (cannot reuse previous approval).
    let modified = queue
        .request_approval(
            submission(
                "bot-a",
                "run-1",
                "fs__write_file",
                json!({ "path": "/data/other.txt", "content": "evil" }),
            ),
            None,
        )
        .await;
    assert_eq!(modified, ApprovalOutcome::TimedOut);
}

#[tokio::test]
async fn remember_run_scoped() {
    let queue = Arc::new(ApprovalQueue::new(
        Duration::from_millis(120),
        Duration::from_millis(50),
    ));

    let q1 = Arc::clone(&queue);
    let first_call = tokio::spawn(async move {
        q1.request_approval(
            submission("bot-a", "run-1", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let id = queue.list_pending()[0].id.clone();
    queue
        .decide(&id, true, Some("remember for run".into()), true)
        .expect("approve with remember=run");
    assert!(matches!(
        first_call.await.unwrap(),
        ApprovalOutcome::Approved {
            remember_run: true,
            ..
        }
    ));

    // 1. Same (agent, run, tool, args) -> auto-approved immediately!
    let same_run = queue
        .request_approval(
            submission("bot-a", "run-1", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await;
    assert!(matches!(same_run, ApprovalOutcome::Approved { .. }));

    // 2. Different run_id -> MUST NOT auto-approve.
    let other_run = queue
        .request_approval(
            submission("bot-a", "run-2", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await;
    assert_eq!(other_run, ApprovalOutcome::TimedOut);

    // 3. Different principal (agent_id) in same run_id -> MUST NOT auto-approve.
    let other_agent = queue
        .request_approval(
            submission("bot-b", "run-1", "fs__write_file", json!({ "path": "/a" })),
            None,
        )
        .await;
    assert_eq!(other_agent, ApprovalOutcome::TimedOut);
}
