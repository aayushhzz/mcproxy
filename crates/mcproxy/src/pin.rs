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

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::PinMode;

/// Errors produced while reading, writing, or parsing `mcproxy.lock`.
#[derive(Debug, Error)]
pub enum PinError {
    #[error("lockfile I/O error ({path}): {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("lockfile TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("lockfile TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

fn default_lock_version() -> u32 {
    1
}

/// One approved tool pin entry stored in `mcproxy.lock` (FR-PIN-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinEntry {
    pub hash: String,
    pub metadata: String,
    pub approved_by: String,
    pub approved_at: String,
}

impl PinEntry {
    /// Parse the stored canonical JSON metadata back into a `serde_json::Value`.
    pub fn metadata_value(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_str(&self.metadata)
    }
}

/// TOML lockfile storing approved tool pins per backend and tool (FR-PIN-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockfile {
    #[serde(default = "default_lock_version")]
    pub version: u32,
    #[serde(default)]
    pub pins: BTreeMap<String, BTreeMap<String, PinEntry>>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            version: default_lock_version(),
            pins: BTreeMap::new(),
        }
    }
}

impl Lockfile {
    /// Load a lockfile from disk.
    pub fn load_file(path: &Path) -> Result<Self, PinError> {
        let text = std::fs::read_to_string(path).map_err(|source| PinError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&text)
    }

    /// Load a lockfile from disk, returning an empty lockfile if the path does not exist.
    pub fn load_or_default(path: &Path) -> Result<Self, PinError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load_file(path)
    }

    /// Parse a lockfile from TOML text.
    pub fn from_toml_str(s: &str) -> Result<Self, PinError> {
        Ok(toml::from_str(s)?)
    }

    /// Serialize this lockfile to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, PinError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Write this lockfile to disk.
    pub fn save_file(&self, path: &Path) -> Result<(), PinError> {
        let text = self.to_toml_string()?;
        std::fs::write(path, text).map_err(|source| PinError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    /// Look up a pin entry by `(backend, tool)`.
    pub fn get(&self, backend: &str, tool: &str) -> Option<&PinEntry> {
        self.pins.get(backend).and_then(|m| m.get(tool))
    }

    /// Insert or update an approved pin for `(backend, tool)`.
    pub fn approve(
        &mut self,
        backend: &str,
        tool: &str,
        tool_value: &Value,
        approved_by: &str,
        approved_at: &str,
    ) -> PinEntry {
        let metadata = canonical_tool_json(tool_value);
        let hash = sha256_hex(metadata.as_bytes());
        let entry = PinEntry {
            hash,
            metadata,
            approved_by: approved_by.to_string(),
            approved_at: approved_at.to_string(),
        };
        self.pins
            .entry(backend.to_string())
            .or_default()
            .insert(tool.to_string(), entry.clone());
        entry
    }

    /// Remove a pin for `(backend, tool)`.
    pub fn revoke(&mut self, backend: &str, tool: &str) -> Option<PinEntry> {
        let entry = self.pins.get_mut(backend).and_then(|m| m.remove(tool));
        if self.pins.get(backend).is_some_and(BTreeMap::is_empty) {
            self.pins.remove(backend);
        }
        entry
    }
}

/// Field-level difference between pinned and live tool metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldDiff {
    pub field: String,
    pub old: Option<Value>,
    pub new: Option<Value>,
}

/// Compare two canonical tool metadata objects field by field.
pub fn diff_tool_metadata(pinned: &Value, live: &Value) -> Vec<FieldDiff> {
    let mut diffs = Vec::new();
    for &field in CANONICAL_TOOL_FIELDS {
        let old = pinned.get(field).filter(|v| !v.is_null()).cloned();
        let new = live.get(field).filter(|v| !v.is_null()).cloned();
        if old != new {
            diffs.push(FieldDiff {
                field: field.to_string(),
                old,
                new,
            });
        }
    }
    diffs
}

/// Result of checking a backend tool against the lockfile under a configured `PinMode`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheckOutcome {
    /// Tool matches its approved pin; host receives `pinned_metadata`.
    Matched {
        pinned_metadata: Value,
        hash: String,
    },
    /// First sighting in `tofu` mode; newly pinned and visible.
    TofuPinned {
        pinned_metadata: Value,
        hash: String,
    },
    /// Unpinned tool in `locked` mode; hidden from host and audited as `tool_unpinned`.
    UnpinnedHidden {
        backend: String,
        tool: String,
        live_hash: String,
    },
    /// Pin mismatch in `locked` or `tofu` mode; hidden and rejected with `-32001 tool_drift`.
    DriftHidden {
        backend: String,
        tool: String,
        expected_hash: String,
        live_hash: String,
        diff: Vec<FieldDiff>,
    },
    /// `audit` mode: visible even if unpinned or drifted; caller logs the drift/unpinned event.
    AuditAllowed {
        metadata: Value,
        expected_hash: Option<String>,
        live_hash: String,
        drifted: bool,
        diff: Vec<FieldDiff>,
    },
}

/// Evaluate a live backend tool object against `lockfile` according to `mode` (FR-PIN-3, FR-PIN-6).
pub fn check_tool_pin(
    lockfile: &mut Lockfile,
    backend: &str,
    mode: PinMode,
    live_tool: &Value,
) -> PinCheckOutcome {
    let tool_name = live_tool
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let live_canon = canonical_tool_metadata(live_tool);
    let live_hash = pin_hash(&live_canon);

    if let Some(entry) = lockfile.get(backend, &tool_name).cloned() {
        let pinned_val = entry
            .metadata_value()
            .unwrap_or_else(|_| Value::Object(Map::new()));
        if entry.hash == live_hash {
            return PinCheckOutcome::Matched {
                pinned_metadata: pinned_val,
                hash: entry.hash,
            };
        }
        let diff = diff_tool_metadata(&pinned_val, &live_canon);
        return match mode {
            PinMode::Audit => PinCheckOutcome::AuditAllowed {
                metadata: pinned_val,
                expected_hash: Some(entry.hash),
                live_hash,
                drifted: true,
                diff,
            },
            PinMode::Locked | PinMode::Tofu => PinCheckOutcome::DriftHidden {
                backend: backend.to_string(),
                tool: tool_name,
                expected_hash: entry.hash,
                live_hash,
                diff,
            },
        };
    }

    match mode {
        PinMode::Locked => PinCheckOutcome::UnpinnedHidden {
            backend: backend.to_string(),
            tool: tool_name,
            live_hash,
        },
        PinMode::Tofu => {
            let entry = lockfile.approve(backend, &tool_name, &live_canon, "tofu", "auto");
            let pinned_metadata = entry.metadata_value().unwrap_or(live_canon);
            PinCheckOutcome::TofuPinned {
                pinned_metadata,
                hash: entry.hash,
            }
        }
        PinMode::Audit => PinCheckOutcome::AuditAllowed {
            metadata: live_canon,
            expected_hash: None,
            live_hash,
            drifted: false,
            diff: Vec::new(),
        },
    }
}
