# Autonomy profiles (FR-POL-9)

mcproxy supports two agent autonomy modes on each `[[agents]]` entry:

| Profile | Default | HITL (`Approve`) behavior |
|---|---|---|
| `supervised` | yes | Block for human approval; timeout → deny |
| `automated` | no | Remap `Approve` → `Deny` unless a standing `effect = "allow"` rule already authorized the call |

## Why

Runtime approval for every elevated step creates rubber-stamp fatigue (inverted-U oversight). Automated agents (API bots, open-weight workers) should not wait on humans: either a standing constitution allows the call, or mcproxy fails closed.

## Related controls

- **Approval budget / fatigue (FR-HITL-7):** after `limits.approval_budget` (default 5) pending approvals in a run, further `Approve` hardens to `Deny` (`approval_fatigue`).
- **Risk-drift (FR-HITL-9):** climbing risk classes in a run tightens subsequent sinks (supervised → approve; automated → deny).
- **CX scanners** (preference bias, schema-path poison, response heuristics) act at pin/list/deny time — no per-call HITL spam.

## Config sketch

```toml
[[agents]]
id = "ci-bot"
autonomy = "automated"

[[agents]]
id = "operator-cli"
autonomy = "supervised"

[limits]
approval_budget = 5
```
