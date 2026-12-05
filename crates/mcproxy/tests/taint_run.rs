//! Run taint state, TTL expiry, and result `_meta["mcproxy/taint"]` tests (M5.1, FR-TNT-1, FR-TNT-6, FR-TNT-7).

use std::time::{Duration, Instant};

use mcproxy::config::{RiskClass, TrustLevel};
use mcproxy::taint::{TaintLabel, TaintTracker, attach_taint_meta};
use serde_json::json;

#[test]
fn untrusted_output_taints_run() {
    let tracker = TaintTracker::new(Duration::from_secs(3600), 50_000, 2);
    let now = Instant::now();

    assert!(tracker.run_labels_at("run-1", now).is_empty());

    // Output from untrusted backend taints run as `untrusted`.
    tracker.record_output_at(
        "run-1",
        TrustLevel::Untrusted,
        false,
        RiskClass::Read,
        &json!({ "content": [{ "type": "text", "text": "web page content" }] }),
        now,
    );
    assert_eq!(
        tracker.run_labels_at("run-1", now),
        vec![TaintLabel::Untrusted]
    );

    // Output from a sensitive trusted backend taints run as `sensitive`.
    tracker.record_output_at(
        "run-1",
        TrustLevel::Trusted,
        true,
        RiskClass::Read,
        &json!({ "content": [{ "type": "text", "text": "private customer data" }] }),
        now,
    );
    assert_eq!(
        tracker.run_labels_at("run-1", now),
        vec![TaintLabel::Untrusted, TaintLabel::Sensitive]
    );

    // Output from an egress tool on a trusted backend also taints run as `untrusted`.
    tracker.record_output_at(
        "run-2",
        TrustLevel::Trusted,
        false,
        RiskClass::Egress,
        &json!({ "content": [{ "type": "text", "text": "fetched" }] }),
        now,
    );
    assert_eq!(
        tracker.run_labels_at("run-2", now),
        vec![TaintLabel::Untrusted]
    );
}

#[test]
fn run_taint_expires() {
    let ttl = Duration::from_secs(60);
    let tracker = TaintTracker::new(ttl, 50_000, 2);
    let t0 = Instant::now();

    tracker.record_output_at(
        "run-exp",
        TrustLevel::Untrusted,
        true,
        RiskClass::Read,
        &json!({ "content": [{ "type": "text", "text": "hello" }] }),
        t0,
    );
    assert_eq!(
        tracker
            .run_labels_at("run-exp", t0 + Duration::from_secs(30))
            .len(),
        2
    );

    // After TTL elapses, taint expires automatically.
    assert!(
        tracker
            .run_labels_at("run-exp", t0 + Duration::from_secs(61))
            .is_empty()
    );

    // Operator clear_run removes taint immediately.
    tracker.record_output_at(
        "run-clear",
        TrustLevel::Untrusted,
        false,
        RiskClass::Read,
        &json!({}),
        t0,
    );
    tracker.clear_run("run-clear");
    assert!(tracker.run_labels_at("run-clear", t0).is_empty());
}

#[test]
fn result_meta_carries_taint() {
    let mut result = json!({
        "content": [{ "type": "text", "text": "body" }]
    });
    attach_taint_meta(&mut result, &[TaintLabel::Untrusted, TaintLabel::Sensitive]);

    assert_eq!(
        result["_meta"]["mcproxy/taint"],
        json!(["untrusted", "sensitive"])
    );
}
