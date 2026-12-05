//! Rate limits, per-run budgets, and loop detection tests (M5.7, FR-LIM-1, FR-LIM-2, FR-LIM-3).

use std::time::{Duration, Instant};

use mcproxy::config::AgentLimitsConfig;
use mcproxy::limits::{BudgetError, LoopDetector, RateLimiter, RunBudgetTracker};
use serde_json::json;

#[test]
fn rate_limit_retry_after() {
    let limiter = RateLimiter::new();
    let t0 = Instant::now();

    // 2 rps with burst 2: first 2 calls succeed, 3rd returns Err(retry_after_ms > 0).
    assert!(limiter.check_at("bot-a", None, 2, 2, t0).is_ok());
    assert!(limiter.check_at("bot-a", None, 2, 2, t0).is_ok());
    let err = limiter
        .check_at("bot-a", None, 2, 2, t0)
        .expect_err("3rd call within same instant must be rate limited");
    assert!(
        err.retry_after_ms >= 400 && err.retry_after_ms <= 600,
        "expected ~500ms retry_after_ms for 2 rps, got {}",
        err.retry_after_ms
    );

    // After 500ms, 1 token refilled -> succeeds.
    assert!(
        limiter
            .check_at("bot-a", None, 2, 2, t0 + Duration::from_millis(500))
            .is_ok()
    );

    // Per-(agent, tool) bucket is independent from agent-wide bucket.
    assert!(
        limiter
            .check_at("bot-a", Some("web__fetch"), 1, 1, t0)
            .is_ok()
    );
    assert!(
        limiter
            .check_at("bot-a", Some("web__fetch"), 1, 1, t0)
            .is_err()
    );
}

#[test]
fn budget_exhausted_blocks_run() {
    let tracker = RunBudgetTracker::new();
    let limits = AgentLimitsConfig {
        rps: None,
        burst: None,
        max_calls: Some(2),
        max_output_bytes: Some(100),
        max_wall_time: Some(Duration::from_secs(10)),
    };
    let t0 = Instant::now();

    // Call 1 & 2 succeed within call limit.
    assert!(
        tracker
            .check_and_record_call_at("run-1", &limits, t0)
            .is_ok()
    );
    assert!(
        tracker
            .check_and_record_call_at("run-1", &limits, t0)
            .is_ok()
    );
    // Call 3 exceeds max_calls -> BudgetExhausted.
    assert!(matches!(
        tracker.check_and_record_call_at("run-1", &limits, t0),
        Err(BudgetError::MaxCallsExceeded)
    ));

    // Output bytes budget: exceeding 100 bytes blocks all further calls in that run.
    assert!(
        tracker
            .check_and_record_call_at("run-2", &limits, t0)
            .is_ok()
    );
    tracker.record_output_bytes("run-2", 120);
    assert!(matches!(
        tracker.check_and_record_call_at("run-2", &limits, t0),
        Err(BudgetError::MaxOutputBytesExceeded)
    ));

    // Wall time budget: after 11s, run is blocked.
    assert!(
        tracker
            .check_and_record_call_at("run-3", &limits, t0)
            .is_ok()
    );
    assert!(matches!(
        tracker.check_and_record_call_at("run-3", &limits, t0 + Duration::from_secs(11)),
        Err(BudgetError::MaxWallTimeExceeded)
    ));
}

#[test]
fn loop_detected_after_threshold() {
    let detector = LoopDetector::new(5, Duration::from_secs(60));
    let t0 = Instant::now();
    let args = json!({ "path": "/data/docs/a.txt" });

    // First 5 identical calls in the window are allowed.
    for i in 0..5 {
        assert!(
            detector
                .check_and_record_at("run-1", "fs__read_file", &args, t0 + Duration::from_secs(i))
                .is_ok(),
            "call {} should be allowed",
            i + 1
        );
    }

    // 6th identical call within 60s -> loop_detected!
    assert!(
        detector
            .check_and_record_at(
                "run-1",
                "fs__read_file",
                &args,
                t0 + Duration::from_secs(10)
            )
            .is_err(),
        "6th identical call must trigger loop_detected"
    );

    // Different args in same run is allowed.
    assert!(
        detector
            .check_and_record_at(
                "run-1",
                "fs__read_file",
                &json!({ "path": "/data/docs/b.txt" }),
                t0 + Duration::from_secs(10),
            )
            .is_ok()
    );

    // After window expires (t0 + 61s), old entries are pruned and calls resume.
    assert!(
        detector
            .check_and_record_at(
                "run-1",
                "fs__read_file",
                &args,
                t0 + Duration::from_secs(65)
            )
            .is_ok()
    );
}
