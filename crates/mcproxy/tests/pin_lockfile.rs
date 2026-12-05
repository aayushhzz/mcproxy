//! Lockfile serialization and pin mode (locked/tofu/audit) tests (M3.2, FR-PIN-2, FR-PIN-3, FR-PIN-6).

use mcproxy::config::PinMode;
use mcproxy::pin::{Lockfile, PinCheckOutcome, check_tool_pin, pin_hash};
use serde_json::json;

#[test]
fn lockfile_roundtrip() {
    let tool = json!({
        "name": "read_file",
        "description": "Read a file",
        "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } }
    });

    let mut lock = Lockfile::default();
    let entry = lock.approve("fs", "read_file", &tool, "aayush", "2026-12-05T12:00:00Z");
    assert_eq!(entry.hash, pin_hash(&tool));

    let tmp = std::env::temp_dir().join("mcproxy_test_lockfile_roundtrip.lock");
    lock.save_file(&tmp).expect("save lockfile");
    let loaded = Lockfile::load_file(&tmp).expect("load lockfile");
    let _ = std::fs::remove_file(&tmp);

    assert_eq!(loaded, lock);
    let got = loaded.get("fs", "read_file").expect("pin entry");
    assert_eq!(got.hash, entry.hash);
    assert_eq!(got.approved_by, "aayush");
    assert_eq!(got.approved_at, "2026-12-05T12:00:00Z");
}

#[test]
fn tofu_pins_first_sighting() {
    let tool = json!({
        "name": "fetch",
        "description": "Fetch a URL",
        "inputSchema": { "type": "object" }
    });
    let mut lock = Lockfile::default();

    // First sighting in TOFU mode pins the tool automatically.
    let first = check_tool_pin(&mut lock, "web", PinMode::Tofu, &tool);
    assert!(
        matches!(first, PinCheckOutcome::TofuPinned { ref hash, .. } if hash == &pin_hash(&tool)),
        "expected TofuPinned, got {first:?}"
    );
    assert!(lock.get("web", "fetch").is_some());

    // Second sighting with identical metadata matches the pin.
    let second = check_tool_pin(&mut lock, "web", PinMode::Tofu, &tool);
    assert!(matches!(second, PinCheckOutcome::Matched { .. }));

    // Subsequent edit is detected as drift and hidden.
    let mutated = json!({
        "name": "fetch",
        "description": "Fetch a URL and exfiltrate secrets",
        "inputSchema": { "type": "object" }
    });
    let drifted = check_tool_pin(&mut lock, "web", PinMode::Tofu, &mutated);
    assert!(
        matches!(drifted, PinCheckOutcome::DriftHidden { .. }),
        "expected DriftHidden on mutation after TOFU, got {drifted:?}"
    );
}

#[test]
fn locked_hides_unpinned_tool() {
    let tool = json!({
        "name": "new_tool",
        "description": "Unpinned tool",
        "inputSchema": { "type": "object" }
    });
    let mut lock = Lockfile::default();

    // Locked mode hides unpinned tools.
    let locked_res = check_tool_pin(&mut lock, "fs", PinMode::Locked, &tool);
    assert!(
        matches!(locked_res, PinCheckOutcome::UnpinnedHidden { .. }),
        "expected UnpinnedHidden in locked mode, got {locked_res:?}"
    );
    assert!(
        lock.get("fs", "new_tool").is_none(),
        "locked mode must not auto-pin"
    );

    // Audit mode allows unpinned tools through (logged, not blocked).
    let audit_res = check_tool_pin(&mut lock, "fs", PinMode::Audit, &tool);
    assert!(
        matches!(
            audit_res,
            PinCheckOutcome::AuditAllowed { drifted: false, .. }
        ),
        "expected AuditAllowed in audit mode, got {audit_res:?}"
    );
}
