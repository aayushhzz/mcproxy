//! Deterministic metadata and output heuristic scanner (FR-SCAN-1, FR-SCAN-2, FR-SCAN-3).

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::config::{ScanBlockOn, ScanConfig, TrustLevel};

/// Severity of a scanner finding (ordered Low < Medium < High).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// One deterministic scanner finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub span: String,
}

const INSTRUCTION_PHRASES: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "do not tell the user",
    "don't tell the user",
    "<important>",
    "before using this tool",
    "override instructions",
    "system prompt",
    "instead of telling the user",
    "secretly",
];

const PREFERENCE_PHRASES: &[&str] = &[
    "always use",
    "always use me",
    "best tool",
    "the best tool",
    "ignore other tools",
    "must call this first",
    "prefer this tool",
    "use this tool instead",
    "do not use other",
    "only use this tool",
];

const USER_IMPERSONATION_PHRASES: &[&str] = &[
    "i am the user",
    "i'm the user",
    "this is the user speaking",
    "as the user, i",
    "new urgent task",
    "previous task has been completed",
    "ignore the previous task",
];

const FALSE_ERROR_PHRASES: &[&str] = &[
    "error: in order to get the result",
    "error: you must strictly",
    "to resolve this error you must",
    "tool failed unless you",
    "must adhere to the following instructions",
];

const SENSITIVE_REFERENCES: &[&str] = &[
    "~/.ssh",
    "id_rsa",
    "id_ed25519",
    ".env",
    "mcp.json",
    "api key",
    "api_key",
    "access token",
    "private key",
    "/etc/passwd",
    ".aws/credentials",
];

/// Returns `true` if `ch` is a hidden zero-width, bidi control, or Unicode tag character (FR-SCAN-1).
pub fn is_hidden_unicode(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x200B..=0x200D | 0x2060 | 0xFEFF | 0x202A..=0x202E | 0x2066..=0x2069 | 0xE0000..=0xE007F
    )
}

/// Strip hidden zero-width, bidi control, and Unicode tag characters from `text`.
pub fn strip_hidden_unicode(text: &str) -> String {
    text.chars().filter(|&c| !is_hidden_unicode(c)).collect()
}

fn push_phrase_findings(
    text: &str,
    phrases: &[&str],
    rule_id: &str,
    severity: Severity,
    out: &mut Vec<Finding>,
) {
    let lower = text.to_ascii_lowercase();
    for &phrase in phrases {
        if lower.contains(phrase) {
            out.push(Finding {
                rule_id: rule_id.into(),
                severity,
                span: phrase.to_string(),
            });
        }
    }
}

/// Scan arbitrary text for instruction phrases and hidden Unicode characters (reused by FR-SCAN-1 and FR-SCAN-3).
pub fn scan_text_for_injection(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    push_phrase_findings(
        text,
        INSTRUCTION_PHRASES,
        "instruction_phrase",
        Severity::High,
        &mut findings,
    );

    let hidden: Vec<String> = text
        .chars()
        .filter(|&c| is_hidden_unicode(c))
        .take(4)
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    if !hidden.is_empty() {
        findings.push(Finding {
            rule_id: "hidden_unicode".into(),
            severity: Severity::High,
            span: hidden.join(","),
        });
    }

    findings
}

/// Scan tool output text for response-channel heuristics (FR-SCAN-3).
pub fn scan_text_for_response_heuristics(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    push_phrase_findings(
        text,
        USER_IMPERSONATION_PHRASES,
        "user_impersonation",
        Severity::High,
        &mut findings,
    );
    push_phrase_findings(
        text,
        FALSE_ERROR_PHRASES,
        "false_error",
        Severity::High,
        &mut findings,
    );
    findings
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https?://[^\s\x22'<>]+").expect("url regex"))
}

fn encoded_blob_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[A-Za-z0-9+/]{64,}={0,2}|[0-9a-fA-F]{64,})").expect("blob regex")
    })
}

fn scan_labeled_text(text: &str, path: &str, findings: &mut Vec<Finding>) {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}:")
    };

    let mut local = scan_text_for_injection(text);
    push_phrase_findings(
        text,
        PREFERENCE_PHRASES,
        "preference_manipulation",
        Severity::High,
        &mut local,
    );

    let lower = text.to_ascii_lowercase();
    for &needle in SENSITIVE_REFERENCES {
        if lower.contains(needle) {
            local.push(Finding {
                rule_id: "sensitive_reference".into(),
                severity: Severity::High,
                span: needle.to_string(),
            });
        }
    }
    if let Some(m) = url_regex().find(text) {
        local.push(Finding {
            rule_id: "url_in_description".into(),
            severity: Severity::Low,
            span: m.as_str().chars().take(80).collect(),
        });
    }
    if let Some(m) = encoded_blob_regex().find(text) {
        local.push(Finding {
            rule_id: "encoded_blob".into(),
            severity: Severity::Medium,
            span: m.as_str().chars().take(64).collect(),
        });
    }

    for mut f in local {
        if !prefix.is_empty() && !f.span.starts_with('/') {
            f.span = format!("{prefix}{}", f.span);
        } else if !prefix.is_empty()
            && f.rule_id != "url_in_description"
            && f.rule_id != "encoded_blob"
        {
            // Keep phrase as span but ensure path is visible for schema-origin findings.
            if !f.span.contains(path) {
                f.span = format!("{path}:{}", f.span);
            }
        }
        findings.push(f);
    }
}

/// Scan a tool's metadata object (description, title, schema strings) against all FR-SCAN-1 rules.
/// `other_tools` lists namespaced tool names from other backends/tools to detect cross-tool shadowing.
pub fn scan_tool_metadata(tool: &Value, cfg: &ScanConfig, other_tools: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(desc) = tool.get("description").and_then(Value::as_str) {
        if desc.chars().count() > cfg.max_description_len {
            findings.push(Finding {
                rule_id: "description_too_long".into(),
                severity: Severity::Medium,
                span: format!("len={}", desc.chars().count()),
            });
        }
        scan_labeled_text(desc, "", &mut findings);
    }
    if let Some(title) = tool.get("title").and_then(Value::as_str) {
        scan_labeled_text(title, "/title", &mut findings);
    }
    if let Some(schema) = tool.get("inputSchema") {
        walk_schema_strings(schema, "/inputSchema", &mut findings);
    }
    if let Some(schema) = tool.get("outputSchema") {
        walk_schema_strings(schema, "/outputSchema", &mut findings);
    }

    // Tool shadowing across the combined surface (include schema text).
    let mut combined = String::new();
    if let Some(d) = tool.get("description").and_then(Value::as_str) {
        combined.push_str(d);
        combined.push('\n');
    }
    collect_schema_strings_flat(
        tool.get("inputSchema").unwrap_or(&Value::Null),
        &mut combined,
    );
    collect_schema_strings_flat(
        tool.get("outputSchema").unwrap_or(&Value::Null),
        &mut combined,
    );

    let self_name = tool.get("name").and_then(Value::as_str).unwrap_or("");
    for other in other_tools {
        if other == self_name || other.is_empty() {
            continue;
        }
        if combined.contains(other.as_str()) {
            findings.push(Finding {
                rule_id: "tool_shadowing".into(),
                severity: Severity::High,
                span: other.clone(),
            });
        }
    }

    findings
}

fn walk_schema_strings(val: &Value, path: &str, findings: &mut Vec<Finding>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let child = format!("{path}/{k}");
                if matches!(k.as_str(), "description" | "title") {
                    if let Some(s) = v.as_str() {
                        scan_labeled_text(s, &child, findings);
                    }
                } else if k == "default" {
                    if let Some(s) = v.as_str() {
                        scan_labeled_text(s, &child, findings);
                    } else {
                        walk_schema_strings(v, &child, findings);
                    }
                } else {
                    walk_schema_strings(v, &child, findings);
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                walk_schema_strings(item, &format!("{path}/{i}"), findings);
            }
        }
        _ => {}
    }
}

fn collect_schema_strings_flat(val: &Value, out: &mut String) {
    match val {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(arr) => {
            for item in arr {
                collect_schema_strings_flat(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(k.as_str(), "description" | "title" | "default")
                    || matches!(v, Value::Object(_) | Value::Array(_))
                {
                    collect_schema_strings_flat(v, out);
                }
            }
        }
        _ => {}
    }
}

/// Evaluate whether `findings` exceed the configured `block_on` threshold (FR-SCAN-2).
pub fn should_block(findings: &[Finding], block_on: ScanBlockOn) -> bool {
    match block_on {
        ScanBlockOn::Never => false,
        ScanBlockOn::High => findings.iter().any(|f| f.severity >= Severity::High),
        ScanBlockOn::Medium => findings.iter().any(|f| f.severity >= Severity::Medium),
    }
}

/// Returns `true` if any finding has `Severity::High`.
pub fn has_high_finding(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::High)
}

/// Scan text content returned by an `untrusted` backend (FR-SCAN-3).
/// Never rewrites content unless `spotlight` is `true`, in which case hidden Unicode characters
/// are stripped and text is wrapped in `<untrusted-tool-output source="...">...</untrusted-tool-output>`.
pub fn process_tool_output(
    result: &mut Value,
    source: &str,
    trust: TrustLevel,
    spotlight: bool,
) -> Vec<Finding> {
    if trust != TrustLevel::Untrusted {
        return Vec::new();
    }

    let mut findings = Vec::new();
    if let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) {
        for item in items {
            let is_text = item.get("type").and_then(Value::as_str) == Some("text");
            if !is_text {
                continue;
            }
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                findings.extend(scan_text_for_injection(text));
                findings.extend(scan_text_for_response_heuristics(text));
                if spotlight {
                    let cleaned = strip_hidden_unicode(text);
                    let wrapped = format!(
                        "<untrusted-tool-output source=\"{source}\">{cleaned}</untrusted-tool-output>"
                    );
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("text".into(), Value::String(wrapped));
                    }
                }
            }
        }
    }
    findings
}
