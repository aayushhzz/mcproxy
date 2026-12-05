//! Tamper-evident hash-chained JSONL audit sink, rotation, and verifier (FR-AUD-1..FR-AUD-4).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::jsonrpc::codes;
use crate::pin::{canonical_json, sha256_hex};

/// Initial `prev_hash` for a brand-new audit chain.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const FSYNC_BATCH_INTERVAL: Duration = Duration::from_millis(100);

/// Errors returned by the audit sink or chain verifier.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit_unavailable: I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("audit_unavailable: sink is unavailable")]
    Unavailable,
    #[error("audit parse error on line {line}: {message}")]
    Parse { line: usize, message: String },
    #[error("audit chain broken at seq {seq}: {reason}")]
    BrokenChain { seq: u64, reason: String },
}

impl AuditError {
    /// JSON-RPC error code for fail-closed audit failures (FR-AUD-4).
    pub fn rpc_code(&self) -> i32 {
        codes::AUDIT_UNAVAILABLE
    }
}

/// Caller-supplied fields before `ts`, `seq`, `prev_hash`, and `hash` are assigned.
#[derive(Debug, Clone)]
pub struct AuditRecordDraft {
    pub trace_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub user: Option<String>,
    pub method: String,
    pub tool: Option<String>,
    pub backend: Option<String>,
    pub risk_class: Option<String>,
    pub decision: String,
    pub rule_ids: Vec<String>,
    pub taint_labels: Vec<String>,
    pub taint_matches: usize,
    pub pin_hash: Option<String>,
    pub args_hash: Option<String>,
    pub args_preview: Option<String>,
    pub latency_ms: u64,
    pub outcome: String,
    pub error_code: Option<i32>,
    pub event: Option<String>,
}

/// Complete JSONL audit record (FR-AUD-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub seq: u64,
    pub trace_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub user: Option<String>,
    pub method: String,
    pub tool: Option<String>,
    pub backend: Option<String>,
    pub risk_class: Option<String>,
    pub decision: String,
    pub rule_ids: Vec<String>,
    pub taint_labels: Vec<String>,
    pub taint_matches: usize,
    pub pin_hash: Option<String>,
    pub args_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_preview: Option<String>,
    pub latency_ms: u64,
    pub outcome: String,
    pub error_code: Option<i32>,
    pub event: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

/// Compute `sha256(prev_hash || canonical(record without hash))` (FR-AUD-2).
pub fn compute_record_hash(record_val: &Value, prev_hash: &str) -> String {
    let mut obj = record_val.clone();
    if let Some(map) = obj.as_object_mut() {
        map.remove("hash");
    }
    let canon = canonical_json(&obj);
    let mut payload = String::with_capacity(prev_hash.len() + canon.len());
    payload.push_str(prev_hash);
    payload.push_str(&canon);
    sha256_hex(payload.as_bytes())
}

struct SinkInner {
    path: PathBuf,
    file: Option<File>,
    seq: u64,
    prev_hash: String,
    current_bytes: u64,
    max_file_bytes: Option<u64>,
    rotation_index: u64,
    last_sync: Instant,
    writable: bool,
}

/// Synchronous, size-rotating, hash-chained JSONL audit sink (FR-AUD-1, FR-AUD-2, FR-AUD-4).
pub struct AuditSink {
    inner: Mutex<SinkInner>,
}

impl AuditSink {
    /// Open or append to an audit JSONL file at `path`.
    pub fn open(path: &Path, max_file_bytes: Option<u64>) -> Result<Self, AuditError> {
        if path.is_dir() {
            return Err(AuditError::Io(std::io::Error::new(
                std::io::ErrorKind::IsADirectory,
                "audit path is a directory",
            )));
        }

        let (seq, prev_hash, current_bytes) = if path.exists() {
            let meta_len = std::fs::metadata(path)?.len();
            let (last_seq, last_hash) = read_tail_state(path)?;
            (last_seq, last_hash, meta_len)
        } else {
            (0, GENESIS_PREV_HASH.to_string(), 0)
        };

        let file = OpenOptions::new().create(true).append(true).open(path)?;

        Ok(Self {
            inner: Mutex::new(SinkInner {
                path: path.to_path_buf(),
                file: Some(file),
                seq,
                prev_hash,
                current_bytes,
                max_file_bytes,
                rotation_index: 0,
                last_sync: Instant::now(),
                writable: true,
            }),
        })
    }

    /// Construct a permanently failing audit sink for fail-closed tests (FR-AUD-4).
    pub fn new_failing() -> Self {
        Self {
            inner: Mutex::new(SinkInner {
                path: PathBuf::new(),
                file: None,
                seq: 0,
                prev_hash: GENESIS_PREV_HASH.to_string(),
                current_bytes: 0,
                max_file_bytes: None,
                rotation_index: 0,
                last_sync: Instant::now(),
                writable: false,
            }),
        }
    }

    /// Whether the audit sink is currently healthy and writable (for `/ready`, FR-OBS-4).
    pub fn is_writable(&self) -> bool {
        self.inner.lock().expect("audit lock").writable
    }

    /// Emit one hash-chained audit record synchronously. Fails closed on any I/O error (FR-AUD-4).
    pub fn emit(&self, draft: AuditRecordDraft) -> Result<AuditRecord, AuditError> {
        let mut inner = self.inner.lock().expect("audit lock");
        if !inner.writable || inner.file.is_none() {
            return Err(AuditError::Unavailable);
        }

        // Rotate before write if current file already reached max_file_bytes (FR-AUD-2).
        if let Some(limit) = inner.max_file_bytes
            && inner.current_bytes >= limit
            && inner.current_bytes > 0
        {
            rotate_file(&mut inner)?;
        }

        let next_seq = inner.seq + 1;
        let prev_hash = inner.prev_hash.clone();
        let ts = now_ts();

        let mut rec = AuditRecord {
            ts,
            seq: next_seq,
            trace_id: draft.trace_id,
            run_id: draft.run_id,
            agent_id: draft.agent_id,
            user: draft.user,
            method: draft.method,
            tool: draft.tool,
            backend: draft.backend,
            risk_class: draft.risk_class,
            decision: draft.decision,
            rule_ids: draft.rule_ids,
            taint_labels: draft.taint_labels,
            taint_matches: draft.taint_matches,
            pin_hash: draft.pin_hash,
            args_hash: draft.args_hash,
            args_preview: draft
                .args_preview
                .map(|p| truncate_preview(&redact_secrets(&p), 200)),
            latency_ms: draft.latency_ms,
            outcome: redact_secrets(&draft.outcome),
            error_code: draft.error_code,
            event: draft.event.map(|e| redact_secrets(&e)),
            prev_hash: prev_hash.clone(),
            hash: String::new(),
        };

        let val = serde_json::to_value(&rec).unwrap_or(Value::Null);
        rec.hash = compute_record_hash(&val, &prev_hash);

        let mut line = serde_json::to_string(&rec).unwrap_or_default();
        line.push('\n');

        let should_sync = inner.last_sync.elapsed() >= FSYNC_BATCH_INTERVAL;
        let write_res = {
            let file = inner.file.as_mut().ok_or(AuditError::Unavailable)?;
            file.write_all(line.as_bytes())
                .and_then(|_| file.flush())
                .and_then(|_| {
                    if should_sync {
                        file.sync_data()
                    } else {
                        Ok(())
                    }
                })
        };
        if let Err(e) = write_res {
            inner.writable = false;
            return Err(AuditError::Io(e));
        }
        if should_sync {
            inner.last_sync = Instant::now();
        }

        inner.seq = next_seq;
        inner.prev_hash = rec.hash.clone();
        inner.current_bytes += line.len() as u64;

        Ok(rec)
    }
}

fn rotate_file(inner: &mut SinkInner) -> Result<(), AuditError> {
    if let Some(f) = inner.file.take() {
        let _ = f.sync_data();
    }
    inner.rotation_index += 1;
    let rotated_name = format!("{}.{}", inner.path.display(), inner.rotation_index);
    let rotated_path = PathBuf::from(rotated_name);
    if let Err(e) = std::fs::rename(&inner.path, &rotated_path) {
        inner.writable = false;
        return Err(AuditError::Io(e));
    }
    let new_file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(&inner.path)
    {
        Ok(f) => f,
        Err(e) => {
            inner.writable = false;
            return Err(AuditError::Io(e));
        }
    };
    inner.file = Some(new_file);
    inner.current_bytes = 0;
    inner.last_sync = Instant::now();
    Ok(())
}

fn read_tail_state(path: &Path) -> Result<(u64, String), AuditError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut last_seq = 0u64;
    let mut last_hash = GENESIS_PREV_HASH.to_string();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AuditRecord>(trimmed) {
            last_seq = rec.seq;
            last_hash = rec.hash;
        }
    }
    Ok((last_seq, last_hash))
}

fn now_ts() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}Z", dur.as_secs(), dur.subsec_millis())
}

/// Summary returned when audit chain verification succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records_verified: u64,
    pub last_seq: u64,
    pub last_hash: String,
}

/// Verify a single JSONL audit file (FR-AUD-2).
pub fn verify_audit_file(path: &Path) -> Result<VerifyReport, AuditError> {
    verify_audit_chain(&[path])
}

/// Verify an ordered sequence of rotated audit JSONL files as one continuous hash chain (FR-AUD-2).
pub fn verify_audit_chain(paths: &[&Path]) -> Result<VerifyReport, AuditError> {
    let mut expected_prev: Option<String> = None;
    let mut records_verified: u64 = 0;
    let mut last_seq: u64 = 0;
    let mut last_hash = GENESIS_PREV_HASH.to_string();

    for path in paths {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let val: Value = serde_json::from_str(trimmed).map_err(|e| AuditError::Parse {
                line: idx + 1,
                message: e.to_string(),
            })?;
            let seq = val
                .get("seq")
                .and_then(Value::as_u64)
                .ok_or_else(|| AuditError::Parse {
                    line: idx + 1,
                    message: "missing numeric seq".into(),
                })?;
            let prev_hash = val
                .get("prev_hash")
                .and_then(Value::as_str)
                .ok_or_else(|| AuditError::Parse {
                    line: idx + 1,
                    message: "missing prev_hash".into(),
                })?;
            let hash =
                val.get("hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AuditError::Parse {
                        line: idx + 1,
                        message: "missing hash".into(),
                    })?;

            if let Some(ref want_prev) = expected_prev {
                if prev_hash != want_prev {
                    return Err(AuditError::BrokenChain {
                        seq,
                        reason: format!(
                            "prev_hash mismatch (expected {want_prev}, got {prev_hash})"
                        ),
                    });
                }
            } else if seq == 1 && prev_hash != GENESIS_PREV_HASH {
                return Err(AuditError::BrokenChain {
                    seq,
                    reason: format!("seq 1 prev_hash must be genesis, got {prev_hash}"),
                });
            }

            let recomputed = compute_record_hash(&val, prev_hash);
            if recomputed != hash {
                return Err(AuditError::BrokenChain {
                    seq,
                    reason: format!("hash mismatch (expected {recomputed}, got {hash})"),
                });
            }

            expected_prev = Some(hash.to_string());
            last_seq = seq;
            last_hash = hash.to_string();
            records_verified += 1;
        }
    }

    Ok(VerifyReport {
        records_verified,
        last_seq,
        last_hash,
    })
}

fn secret_redaction_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?is)",
            r"Bearer\s+\S+",
            r"|Basic\s+[A-Za-z0-9+/=_-]{4,}",
            r"|sk-[A-Za-z0-9_-]{8,}",
            r"|sk_(?:live|test)_[A-Za-z0-9_-]{8,}",
            r"|gh[opsuhr]_[A-Za-z0-9_]{12,}",
            r"|github_pat_[A-Za-z0-9_-]{12,}",
            r"|x(?:ox[baprs]|app)-[A-Za-z0-9_-]{8,}",
            r"|AIza[0-9A-Za-z_-]{16,}",
            r"|A[SK]IA[0-9A-Z]{16}",
            r"|eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]*",
            r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            r"|://[^/\s:@]+:[^/\s@]+@",
            r#"|"(?:api_?key|access_token|client_secret|token|secret|password)"\s*:\s*"(?:\\.|[^"])*""#,
            r#"|\b[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PAT)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s\n,;]+)"#,
        ))
        .expect("secret redaction regex")
    })
}

/// Scrub secrets from any log, audit, span, or error string (FR-AUD-3, NFR-SEC-3).
pub fn redact_secrets(input: &str) -> String {
    secret_redaction_regex()
        .replace_all(input, "[REDACTED]")
        .into_owned()
}

/// Build a redacted, length-capped preview of tool arguments (FR-AUD-3, max 200 chars).
pub fn redacted_args_preview(args: &Value, max_chars: usize) -> String {
    let canon = canonical_json(args);
    let scrubbed = redact_secrets(&canon);
    truncate_preview(&scrubbed, max_chars)
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}
