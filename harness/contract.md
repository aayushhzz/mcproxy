# Contract

goal: Build mcproxy v1 as specified in docs/SPEC.md, one unit of docs/PLAN.md at a time, in order.
output: Rust workspace (crates/mcproxy, crates/mock-mcp) where every docs/PLAN.md unit is ticked and backed by its named tests, plus docs/BENCHMARKS.md, README.md and examples/.

current_unit: the first unticked unit in docs/PLAN.md (set env UNIT=<id> for the run, e.g. UNIT=M0.2)

scope:
- crates/**
- bench/**
- examples/**
- docs/PLAN.md (tick units only; never delete or rename units or tests)
- docs/notes/**
- docs/BENCHMARKS.md
- README.md
- Cargo.toml
- .github/workflows/**
- deny.toml
- harness/PROGRESS.md, harness/HARNESS-LOG.md, harness/PROPOSALS.md

never:
- docs/SPEC.md (human edits only; propose changes in harness/PROGRESS.md decisions and stop)
- harness/walls.json, harness/hooks/**, harness/IMPROVE.md, harness/traces/**, harness/status.json, .claude/settings.json
- harness/checks.sh, harness/spec_trace.py, harness/contract.md (human approval)
- secrets, .env files, real credentials; network calls to anything but localhost in tests

done_when:
- [ ] Current unit's named tests exist, failed before the change and pass after it (test: names listed on the unit in docs/PLAN.md)
- [ ] Unit ticked in docs/PLAN.md and the trace gate accepts it (test: harness/spec_trace.py)
- [ ] v1 complete: all 43 units ticked, red-team suite RT-01..RT-18 green (test: cargo test -p mcproxy --test redteam)
- [ ] Full suite green (test: harness/checks.sh)

Each task-specific test above must fail before the change and pass after it (`harness/checks.sh` must already pass before starting).

tools:
- cargo (build, test, check, clippy, fmt, bench, add for SPEC §10 dependencies only)
- bash harness/checks.sh (all gates: test, typecheck, lint, build, spec trace)
- python3 harness/spec_trace.py (plan ↔ spec ↔ tests traceability)
- git status/diff/log/add/commit (no push)
- WebFetch on network_allow hosts (protocol and crate docs, for M0.1 and source-driven checks)

retry_cap: 2
budget_minutes: 30
budget_tokens: 100000
escalation: Aayush (repo owner)
