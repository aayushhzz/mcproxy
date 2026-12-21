//! Run-level taint tracking, bounded-LRU content fingerprints, and egress guardrails (FR-TNT-1..FR-TNT-7).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::{RiskClass, TrustLevel};

const FINGERPRINT_WINDOW: usize = 32;
const FINGERPRINT_STRIDE: usize = 8;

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

/// Bounded-capacity LRU map from 64-bit content fingerprint to taint labels (FR-TNT-2).
/// Raw content is never stored.
struct BoundedFingerprintLru {
    capacity: usize,
    epoch: u64,
    order: VecDeque<(u64, u64)>,
    map: HashMap<u64, (BTreeSet<TaintLabel>, u64)>,
}

impl BoundedFingerprintLru {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            epoch: 0,
            order: VecDeque::new(),
            map: HashMap::new(),
        }
    }

    fn insert(&mut self, fp: u64, label: TaintLabel) {
        if self.capacity == 0 {
            return;
        }
        self.epoch += 1;
        let current_epoch = self.epoch;
        let entry = self
            .map
            .entry(fp)
            .or_insert_with(|| (BTreeSet::new(), current_epoch));
        entry.0.insert(label);
        entry.1 = current_epoch;
        self.order.push_back((fp, current_epoch));

        while self.map.len() > self.capacity {
            let Some((old_fp, old_gen)) = self.order.pop_front() else {
                break;
            };
            if self
                .map
                .get(&old_fp)
                .is_some_and(|(_, latest_gen)| *latest_gen == old_gen)
            {
                self.map.remove(&old_fp);
            }
        }
    }

    fn get_labels(&self, fp: u64) -> Option<&BTreeSet<TaintLabel>> {
        self.map.get(&fp).map(|(labels, _)| labels)
    }

    fn clear(&mut self) {
        self.order.clear();
        self.map.clear();
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

struct RunTaintState {
    labels: BTreeSet<TaintLabel>,
    fingerprints: BoundedFingerprintLru,
    /// Fingerprint → sensitive source id (FR-TNT-9 multi-source aggregation).
    sensitive_sources: HashMap<u64, u32>,
    next_sensitive_source: u32,
    last_active: Instant,
}

/// Result of checking a sink tool's arguments against a run's taint state (FR-TNT-3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TaintMatchReport {
    pub run_labels: Vec<TaintLabel>,
    pub matched_by_label: BTreeMap<TaintLabel, usize>,
    /// Distinct sensitive-labeled fingerprint sources matched in args (FR-TNT-9 aggregation).
    pub distinct_sensitive_sources: usize,
    /// Set when response/UI steer or parasitic composition elevates scrutiny (FR-TNT-8).
    pub compositional_steer: bool,
}

impl TaintMatchReport {
    pub fn matches_for(&self, label: TaintLabel) -> usize {
        self.matched_by_label.get(&label).copied().unwrap_or(0)
    }

    pub fn has_content_match(&self, label: TaintLabel, min_matches: usize) -> bool {
        self.matches_for(label) >= min_matches
    }

    pub fn has_run_label(&self, label: TaintLabel) -> bool {
        self.run_labels.contains(&label)
    }

    pub fn total_matches(&self) -> usize {
        self.matched_by_label.values().sum()
    }

    /// Mark that response heuristics / parasitic chain require sink approval.
    pub fn with_compositional_steer(mut self) -> Self {
        self.compositional_steer = true;
        self
    }
}

/// In-process per-run taint tracker with idle TTL expiration and bounded-LRU fingerprints.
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
        result: &Value,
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

        let mut texts = Vec::new();
        collect_strings(result, &mut texts);

        let mut runs = self.runs.lock().expect("taint lock");
        let entry = runs
            .entry(run_id.to_string())
            .or_insert_with(|| RunTaintState {
                labels: BTreeSet::new(),
                fingerprints: BoundedFingerprintLru::new(self.max_fingerprints_per_run),
                sensitive_sources: HashMap::new(),
                next_sensitive_source: 0,
                last_active: now,
            });
        if now.duration_since(entry.last_active) >= self.run_ttl {
            entry.labels.clear();
            entry.fingerprints.clear();
            entry.sensitive_sources.clear();
            entry.next_sensitive_source = 0;
        }
        entry.last_active = now;
        for &l in &added {
            entry.labels.insert(l);
        }

        let sensitive_source_id = if added.contains(&TaintLabel::Sensitive) {
            entry.next_sensitive_source = entry.next_sensitive_source.saturating_add(1);
            Some(entry.next_sensitive_source)
        } else {
            None
        };

        for text in texts {
            for fp in extract_fingerprints(&text, FINGERPRINT_STRIDE) {
                for &l in &added {
                    entry.fingerprints.insert(fp, l);
                }
                if let Some(sid) = sensitive_source_id {
                    entry.sensitive_sources.insert(fp, sid);
                }
            }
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

    /// Number of distinct fingerprints currently stored for `run_id`.
    pub fn fingerprint_count(&self, run_id: &str) -> usize {
        self.runs
            .lock()
            .expect("taint lock")
            .get(run_id)
            .map(|r| r.fingerprints.len())
            .unwrap_or(0)
    }

    /// Check `args` against `run_id`'s taint labels and stored content fingerprints (FR-TNT-3).
    pub fn check_args(&self, run_id: &str, args: &Value) -> TaintMatchReport {
        self.check_args_at(run_id, args, Instant::now())
    }

    pub fn check_args_at(&self, run_id: &str, args: &Value, now: Instant) -> TaintMatchReport {
        let mut runs = self.runs.lock().expect("taint lock");
        let Some(entry) = runs.get(run_id) else {
            return TaintMatchReport::default();
        };
        if now.duration_since(entry.last_active) >= self.run_ttl {
            runs.remove(run_id);
            return TaintMatchReport::default();
        }

        let run_labels: Vec<TaintLabel> = entry.labels.iter().copied().collect();
        let mut arg_strings = Vec::new();
        collect_strings(args, &mut arg_strings);

        // Count distinct stored fingerprints matched in any argument string (stride = 1 for offset invariance).
        let mut seen_per_label: BTreeMap<TaintLabel, HashSet<u64>> = BTreeMap::new();
        let mut matched_sensitive_sources: HashSet<u32> = HashSet::new();
        for s in arg_strings {
            for fp in extract_fingerprints(&s, 1) {
                if let Some(labels) = entry.fingerprints.get_labels(fp) {
                    for &l in labels {
                        seen_per_label.entry(l).or_default().insert(fp);
                    }
                    if labels.contains(&TaintLabel::Sensitive)
                        && let Some(&sid) = entry.sensitive_sources.get(&fp)
                    {
                        matched_sensitive_sources.insert(sid);
                    }
                }
            }
        }

        let matched_by_label: BTreeMap<TaintLabel, usize> = seen_per_label
            .into_iter()
            .map(|(l, set)| (l, set.len()))
            .collect();

        TaintMatchReport {
            run_labels,
            matched_by_label,
            distinct_sensitive_sources: matched_sensitive_sources.len(),
            compositional_steer: false,
        }
    }

    /// Clear all taint state for `run_id` (admin API clear, FR-TNT-6).
    pub fn clear_run(&self, run_id: &str) {
        self.runs.lock().expect("taint lock").remove(run_id);
    }
}

/// Normalize text: lowercase and collapse consecutive whitespace into single ASCII spaces (FR-TNT-2).
pub fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_ws = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            in_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Extract 64-bit FNV-1a hashes over 32-character windows sampled every `stride` characters.
pub fn extract_fingerprints(input: &str, stride: usize) -> Vec<u64> {
    let normalized = normalize_text(input);
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() < FINGERPRINT_WINDOW || stride == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + FINGERPRINT_WINDOW <= chars.len() {
        out.push(fnv1a_window(&chars[i..i + FINGERPRINT_WINDOW]));
        i += stride;
    }
    out
}

fn fnv1a_window(window: &[char]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &ch in window {
        let mut buf = [0u8; 4];
        for &b in ch.encode_utf8(&mut buf).as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    hash
}

fn collect_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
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

use crate::policy::{Decision, DecisionKind};

fn decision_severity(d: DecisionKind) -> u8 {
    match d {
        DecisionKind::Allow => 0,
        DecisionKind::Approve => 1,
        DecisionKind::Deny => 2,
    }
}

fn tighten_decision(dec: &mut Decision, target: DecisionKind, rule_id: &str, reason: String) {
    let cur = decision_severity(dec.decision);
    let cand = decision_severity(target);
    if cand > cur {
        dec.decision = target;
        dec.rule_ids = vec![rule_id.to_string()];
        dec.reason = reason;
    } else if cand == cur
        && target != DecisionKind::Allow
        && !dec.rule_ids.iter().any(|r| r == rule_id)
    {
        dec.rule_ids.push(rule_id.to_string());
    }
}

/// Apply default taint guardrails (FR-TNT-4, FR-TNT-5). Taint can only tighten a decision,
/// never loosen it (Allow -> Approve/Deny, Approve -> Deny).
pub fn apply_taint_policy(
    mut base: Decision,
    risk_class: RiskClass,
    report: &TaintMatchReport,
    min_matches: usize,
) -> Decision {
    // 1. Sensitive content matched in args of an egress sink -> deny (`taint_sensitive_egress`).
    if risk_class == RiskClass::Egress
        && report.has_content_match(TaintLabel::Sensitive, min_matches)
    {
        tighten_decision(
            &mut base,
            DecisionKind::Deny,
            "taint_sensitive_egress",
            format!(
                "sensitive content matched ({} fingerprints) in egress sink args",
                report.matches_for(TaintLabel::Sensitive)
            ),
        );
    }

    // 2. Untrusted run calling egress|delete|exec|financial -> approve (`taint_untrusted_sink`).
    if report.has_run_label(TaintLabel::Untrusted)
        && matches!(
            risk_class,
            RiskClass::Egress | RiskClass::Delete | RiskClass::Exec | RiskClass::Financial
        )
    {
        tighten_decision(
            &mut base,
            DecisionKind::Approve,
            "taint_untrusted_sink",
            format!("untrusted run invoking {risk_class:?} sink requires approval"),
        );
    }

    // 2b. Response-heuristic / parasitic composition: same tighten as untrusted sink (FR-TNT-8).
    if report.compositional_steer
        && matches!(
            risk_class,
            RiskClass::Egress
                | RiskClass::Delete
                | RiskClass::Exec
                | RiskClass::Financial
                | RiskClass::Write
        )
    {
        tighten_decision(
            &mut base,
            DecisionKind::Approve,
            "taint_composition",
            "parasitic/tool-transfer or response-steer requires approval".into(),
        );
    }

    // 2c. Aggregation exfil across multiple sensitive sources (FR-TNT-9).
    if risk_class == RiskClass::Egress && report.distinct_sensitive_sources >= 2 {
        tighten_decision(
            &mut base,
            DecisionKind::Deny,
            "taint_aggregation_exfil",
            format!(
                "egress args match {} distinct sensitive sources",
                report.distinct_sensitive_sources
            ),
        );
    }

    // 3. Untrusted run with untrusted content matched in write sink args -> approve with evidence.
    if report.has_run_label(TaintLabel::Untrusted)
        && risk_class == RiskClass::Write
        && report.has_content_match(TaintLabel::Untrusted, min_matches)
    {
        tighten_decision(
            &mut base,
            DecisionKind::Approve,
            "taint_untrusted_content_to_sink",
            format!(
                "untrusted content matched ({} fingerprints) in write sink args",
                report.matches_for(TaintLabel::Untrusted)
            ),
        );
    }

    base
}
