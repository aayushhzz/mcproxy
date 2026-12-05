# PROGRESS

One line per entry. Update after every unit. Write here before acting on any decision.

## done
- M0.2 workspace hygiene: `#![forbid(unsafe_code)]` on mcproxy lib+bin, deny.toml, .github/workflows/ci.yml (checks.sh + cargo-deny); test crate_forbids_unsafe red then green; checks.sh green.

## current
- next: M0.3 (M0.1 is manual, left for a human)

## decisions
- M0.2: crate_forbids_unsafe reads src/lib.rs and src/main.rs and asserts the attribute precedes any item (source check; compiler enforces the forbid itself).
- M0.2: forbid applied to crate `mcproxy` only, per NFR-SEC-2 wording; mock-mcp left unchanged.
- M0.2: cargo-deny runs in CI only via EmbarkStudios/cargo-deny-action@v2 (`check advisories licenses`); it is a CI tool, not a crate dependency. Not installed locally, so deny.toml is unverified until the first CI run.

## dead_ends
- Running cargo directly in this session needs approval; used `bash harness/checks.sh` for red and green runs instead.

## blocked
-

## last_commit
- unit M0.2: forbid unsafe, cargo-deny config, CI workflow
