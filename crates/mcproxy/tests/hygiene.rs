//! Workspace hygiene checks (NFR-SEC-2).

use std::path::Path;

/// Every crate root in `mcproxy` must open with `#![forbid(unsafe_code)]` so no module can opt back in.
#[test]
fn crate_forbids_unsafe() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for root in ["lib.rs", "main.rs"] {
        let text = std::fs::read_to_string(src.join(root)).expect("read crate root");
        let has_attr = text
            .lines()
            .map(str::trim)
            .take_while(|l| l.is_empty() || l.starts_with("//") || l.starts_with("#!"))
            .any(|l| l == "#![forbid(unsafe_code)]");
        assert!(
            has_attr,
            "src/{root} must declare #![forbid(unsafe_code)] before any item"
        );
    }
}
