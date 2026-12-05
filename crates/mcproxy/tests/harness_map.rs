//! Harness map regression checks (harness/HARNESS-LOG.md).

use std::path::Path;

/// drill-fake-0001: a unit's test read examples/demo.toml that no unit created.
/// AGENTS.md must tell the agent that a unit owns the fixtures its tests read.
#[test]
fn agents_md_assigns_fixture_ownership() {
    let agents = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../AGENTS.md");
    let text = std::fs::read_to_string(agents).expect("read AGENTS.md");
    assert!(
        text.lines()
            .any(|l| l.starts_with("- ") && l.contains("Fixtures:") && l.contains("same unit")),
        "AGENTS.md Rules must state that a unit creates every fixture its named tests read"
    );
}
