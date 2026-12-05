# AGENTS.md

mcproxy: Rust MCP security and observability proxy. Spec: `docs/SPEC.md`. Plan: `docs/PLAN.md`.

## Harness

### Start here
1. Read `harness/contract.md` and `harness/PROGRESS.md`.
2. At run start, read `harness/IMPROVE.md` and follow it if any trace in `harness/traces/` has a `failure` or `escalate` event.
3. Work only inside the contract scope, on the first unticked unit in `docs/PLAN.md`. One unit per run.

### Layout
- Architecture & requirements: `docs/SPEC.md` | Build loop & units: `docs/PLAN.md` | Testing: red-green per unit, `docs/PLAN.md` "How each unit is built"
- Code: `crates/mcproxy` (proxy, modules per SPEC §4.1), `crates/mock-mcp` (test backends)
- Harness: `harness/contract.md`, `harness/PROGRESS.md`, `harness/checks.sh`, `harness/spec_trace.py`, `harness/walls.json`, `harness/IMPROVE.md`, `harness/traces/`, `harness/HARNESS-LOG.md`, `harness/PROPOSALS.md`

### Rules
- Tests first; use the exact test names on the unit. Never tick a unit whose tests you did not write and run.
- Fixtures: a unit creates every fixture its named tests read (e.g. `examples/demo.toml`) in the same unit, inside contract scope; never assume an earlier unit made it.
- Security stages fail closed (SPEC D9). No `unsafe`. Only SPEC §10 dependencies.
- Never log raw tool arguments, results or tokens.

### Never touch
- `docs/SPEC.md` (propose changes in `harness/PROGRESS.md` decisions, then stop)
- `harness/walls.json`, `harness/hooks/**`, `.claude/settings.json`, `harness/IMPROVE.md`, `harness/traces/**`, `harness/status.json`
- `harness/checks.sh` gate lines and `harness/spec_trace.py` (add only, with human approval; never edit or delete)
- `harness/HARNESS-LOG.md` rows (append only)

### Commands
- Run all gates: `bash harness/checks.sh` (after every finished unit; commit after every green unit)

### Stop rules
- Do not edit `harness/walls.json`. Propose changes in `harness/PROPOSALS.md`.
- Do not edit a gate to pass it.
- Stop at the retry cap (2 per unit) or budget (30 minutes or 100000 tokens), or on the same error twice. Write state to `harness/PROGRESS.md`, notify Aayush, and stop (runner hooks emit `escalate`).
- Irreversible actions require human approval: deploy, delete, migrate, send, publish, force-push.
- Commit after each completed unit. Message: `unit <id>: <summary>`.
- Record every decision, dead end, and blocker in `harness/PROGRESS.md`.
- Never declare done unless every `done_when` item is checked and `harness/checks.sh` is green.
