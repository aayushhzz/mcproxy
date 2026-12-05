class: contract | map | tool | state | sensor | exit | wall | model

| date | run_id | failure | class | harness_change | regression_check |
|------|--------|---------|-------|----------------|------------------|
| 2026-12-05 | drill-fake-0001 | M0.3 test config_example_parses read examples/demo.toml that no unit creates | map | AGENTS.md Rules: a unit creates every fixture its named tests read, in the same unit | crates/mcproxy/tests/harness_map.rs::agents_md_assigns_fixture_ownership |
