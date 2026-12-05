//! Tool metadata canonicalization, SHA-256 pinning, lockfile, and drift detection (FR-PIN-*).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Canonical tool metadata fields included in pin calculation (FR-PIN-1).
pub const CANONICAL_TOOL_FIELDS: &[&str] = &[
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// Compute lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Serialize a `serde_json::Value` canonically: object keys sorted lexicographically,
/// no insignificant whitespace, UTF-8 (FR-PIN-1).
///
/// shortcut: uses serde_json number serialization instead of full RFC 8785 JCS ES6 float
/// formatting; upgrade to full JCS if non-integer float schemas need cross-language pin parity.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(k).expect("serialize JSON key");
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => {
            let encoded = serde_json::to_string(other).expect("serialize JSON scalar");
            out.push_str(&encoded);
        }
    }
}

/// Extract only the canonical tool fields (`name`, `title`, `description`, `inputSchema`,
/// `outputSchema`, `annotations`), omitting absent or null fields (FR-PIN-1).
pub fn canonical_tool_metadata(tool: &Value) -> Value {
    let mut out = Map::new();
    if let Some(obj) = tool.as_object() {
        for &field in CANONICAL_TOOL_FIELDS {
            if let Some(val) = obj.get(field)
                && !val.is_null()
            {
                out.insert(field.to_string(), val.clone());
            }
        }
    }
    Value::Object(out)
}

/// Canonical JSON string for a tool's pinned metadata (FR-PIN-1).
pub fn canonical_tool_json(tool: &Value) -> String {
    canonical_json(&canonical_tool_metadata(tool))
}

/// Lowercase hex SHA-256 pin hash of a tool's canonical metadata (FR-PIN-1).
pub fn pin_hash(tool: &Value) -> String {
    sha256_hex(canonical_tool_json(tool).as_bytes())
}
