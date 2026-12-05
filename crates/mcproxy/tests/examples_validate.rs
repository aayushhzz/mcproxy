//! Validation tests for all example configs and dashboard assets (M7.6, NFR-QA-1).

use std::path::PathBuf;

use serde_json::Value;

#[test]
fn example_configs_validate() {
    let examples_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples");

    let mut toml_count = 0usize;
    for entry in std::fs::read_dir(&examples_dir)
        .expect("read examples/")
        .filter_map(Result::ok)
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            mcproxy::config::load_file(&path).unwrap_or_else(|errs| {
                panic!("example {} failed validation: {errs:?}", path.display())
            });
            toml_count += 1;
        }
    }
    assert!(
        toml_count >= 2,
        "expected at least 2 example TOML configs in examples/, found {toml_count}"
    );

    let grafana_path = examples_dir.join("grafana-dashboard.json");
    let raw = std::fs::read_to_string(&grafana_path).expect("read grafana-dashboard.json");
    let dash: Value = serde_json::from_str(&raw).expect("valid grafana JSON");
    assert!(
        dash["panels"].as_array().is_some_and(|p| p.len() >= 7),
        "expected >= 7 panels in grafana-dashboard.json"
    );
}
