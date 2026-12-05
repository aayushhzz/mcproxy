//! Run-level taint tracking, content fingerprints, and egress guardrails (FR-TNT-1..FR-TNT-7).

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::{RiskClass, TrustLevel};

/// Integrity and confidentiality taint labels (SPEC §3, FR-TNT-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLabel {
    Untrusted,
    Sensitive,
}

impl TaintLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Sensitive => "sensitive",
        }
    }
}

struct RunTaintState {
    labels: BTreeSet<TaintLabel>,
    last_active: Instant,
}

/// In-process per-run taint tracker with idle TTL expiration (FR-TNT-1, FR-TNT-6).
pub struct TaintTracker {
    runs: Mutex<HashMap<String, RunTaintState>>,
    run_ttl: Duration,
    max_fingerprints_per_run: usize,
    min_matches: usize,
}

impl TaintTracker {
    pub fn new(run_ttl: Duration, max_fingerprints_per_run: usize, min_matches: usize) -> Self {
        Self {
            runs: Mutex::new(HashMap::new()),
            run_ttl,
            max_fingerprints_per_run,
            min_matches,
        }
    }

    pub fn max_fingerprints_per_run(&self) -> usize {
        self.max_fingerprints_per_run
    }

    pub fn min_matches(&self) -> usize {
        self.min_matches
    }

    /// Record tool output for `run_id` at the current wall-clock time.
    pub fn record_output(
        &self,
        run_id: &str,
        trust: TrustLevel,
        sensitive_backend: bool,
        risk_class: RiskClass,
        result: &Value,
    ) -> Vec<TaintLabel> {
        self.record_output_at(
            run_id,
            trust,
            sensitive_backend,
            risk_class,
            result,
            Instant::now(),
        )
    }

    /// Record tool output for `run_id` at an explicit timestamp (deterministic for tests).
    pub fn record_output_at(
        &self,
        run_id: &str,
        trust: TrustLevel,
        sensitive_backend: bool,
        risk_class: RiskClass,
        _result: &Value,
        now: Instant,
    ) -> Vec<TaintLabel> {
        let mut added = BTreeSet::new();
        if trust == TrustLevel::Untrusted || risk_class == RiskClass::Egress {
            added.insert(TaintLabel::Untrusted);
        }
        if sensitive_backend {
            added.insert(TaintLabel::Sensitive);
        }
        if added.is_empty() {
            return Vec::new();
        }

        let mut runs = self.runs.lock().expect("taint lock");
        let entry = runs
            .entry(run_id.to_string())
            .or_insert_with(|| RunTaintState {
                labels: BTreeSet::new(),
                last_active: now,
            });
        if now.duration_since(entry.last_active) >= self.run_ttl {
            entry.labels.clear();
        }
        entry.last_active = now;
        for &l in &added {
            entry.labels.insert(l);
        }
        added.into_iter().collect()
    }

    /// Return active taint labels for `run_id` at the current wall-clock time.
    pub fn run_labels(&self, run_id: &str) -> Vec<TaintLabel> {
        self.run_labels_at(run_id, Instant::now())
    }

    /// Return active taint labels for `run_id` at `now`, expiring idle runs past `run_ttl`.
    pub fn run_labels_at(&self, run_id: &str, now: Instant) -> Vec<TaintLabel> {
        let mut runs = self.runs.lock().expect("taint lock");
        let Some(entry) = runs.get(run_id) else {
            return Vec::new();
        };
        if now.duration_since(entry.last_active) >= self.run_ttl {
            runs.remove(run_id);
            return Vec::new();
        }
        entry.labels.iter().copied().collect()
    }

    /// Clear all taint state for `run_id` (admin API clear, FR-TNT-6).
    pub fn clear_run(&self, run_id: &str) {
        self.runs.lock().expect("taint lock").remove(run_id);
    }
}

/// Attach `_meta["mcproxy/taint"]` to a tool result returned to the host (FR-TNT-7).
pub fn attach_taint_meta(result: &mut Value, labels: &[TaintLabel]) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    let meta = obj
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(meta_obj) = meta.as_object_mut() {
        let list: Vec<&str> = labels.iter().map(|l| l.as_str()).collect();
        meta_obj.insert("mcproxy/taint".into(), json!(list));
    }
}
