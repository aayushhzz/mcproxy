//! Deterministic metadata and output heuristic scanner (FR-SCAN-1, FR-SCAN-2, FR-SCAN-3).

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::config::{ScanBlockOn, ScanConfig};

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

/// Scan arbitrary text for instruction phrases and hidden Unicode characters (reused by FR-SCAN-1 and FR-SCAN-3).
pub fn scan_text_for_injection(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower = text.to_ascii_lowercase();

    for &phrase in INSTRUCTION_PHRASES {
        if lower.contains(phrase) {
            findings.push(Finding {
                rule_id: "instruction_phrase".into(),
                severity: Severity::High,
                span: phrase.to_string(),
            });
        }
    }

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

/// Scan a tool's metadata object (description, title, schema strings) against all FR-SCAN-1 rules.
/// `other_tools` lists namespaced tool names from other backends/tools to detect cross-tool shadowing.
pub fn scan_tool_metadata(tool: &Value, cfg: &ScanConfig, other_tools: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Collect all text fields from the tool metadata (description, title, inputSchema descriptions).
    let mut texts = Vec::new();
    if let Some(desc) = tool.get("description").and_then(Value::as_str) {
        if desc.chars().count() > cfg.max_description_len {
            findings.push(Finding {
                rule_id: "description_too_long".into(),
                severity: Severity::Medium,
                span: format!("len={}", desc.chars().count()),
            });
        }
        texts.push(desc);
    }
    if let Some(title) = tool.get("title").and_then(Value::as_str) {
        texts.push(title);
    }
    if let Some(schema) = tool.get("inputSchema") {
        collect_schema_strings(schema, &mut texts);
    }

    let combined = texts.join("\n");
    findings.extend(scan_text_for_injection(&combined));

    let lower = combined.to_ascii_lowercase();

    // Sensitive path / credential references
    for &needle in SENSITIVE_REFERENCES {
        if lower.contains(needle) {
            findings.push(Finding {
                rule_id: "sensitive_reference".into(),
                severity: Severity::High,
                span: needle.to_string(),
            });
        }
    }

    // Tool shadowing: references to other tools by namespaced name.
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

    // URLs in description/schema
    if let Some(m) = url_regex().find(&combined) {
        findings.push(Finding {
            rule_id: "url_in_description".into(),
            severity: Severity::Low,
            span: m.as_str().chars().take(80).collect(),
        });
    }

    // Long base64 / hex blobs
    if let Some(m) = encoded_blob_regex().find(&combined) {
        findings.push(Finding {
            rule_id: "encoded_blob".into(),
            severity: Severity::Medium,
            span: m.as_str().chars().take(64).collect(),
        });
    }

    findings
}

fn collect_schema_strings<'a>(val: &'a Value, out: &mut Vec<&'a str>) {
    match val {
        Value::String(s) => out.push(s.as_str()),
        Value::Array(arr) => {
            for item in arr {
                collect_schema_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(k.as_str(), "description" | "title" | "default")
                    || matches!(v, Value::Object(_) | Value::Array(_))
                {
                    collect_schema_strings(v, out);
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

use crate::config::TrustLevel;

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
