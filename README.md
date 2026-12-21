# mcproxy

**mcproxy** is a local MCP blue team: a single Rust binary that sits between AI agents and MCP tool servers so security is on by default—policy, pinning, taint, approvals, and tamper-evident audit without a cloud control plane.

Use a hand-written TOML with `mcproxy stdio` / `mcproxy serve` ([60-Second Quickstart](#60-second-quickstart-claude-code-over-stdio)), or the zero-config commands `mcproxy protect` (wrap one backend) and `mcproxy init` (rewrite each client MCP server to a per-server protect config under `~/.mcproxy/profiles/`). See [Zero-config protect and init](#zero-config-protect-and-init).

## vs local firewalls vs enterprise gateways

- **Local MCP firewalls** (OpenMoat, LaunchSafe, Guardbee, Outpost, MCP Guardian, Microsoft AgentMesh) wrap stdio servers on your machine—similar lane to mcproxy. mcproxy differentiates on engine depth: default-deny argument constraints, canonical `mcproxy.lock` pins, run-level taint with HITL, hash-chained audit verify, and an in-repo red-team suite (RT-01..RT-18). Peers often lead on zero-config `wrap`/`init`; see [docs/notes/competitive.md](docs/notes/competitive.md).
- **Enterprise MCP gateways** (Kong, Cloudflare MCP portals, Gravitee, TrueFoundry, Portkey) centralize auth, registry, and fleet observability for org-wide endpoints. Use them when every agent must hit a managed URL; use mcproxy on the laptop (or beside a server) when call payloads must stay local and policy must be deterministic and testable.

**mcproxy** still enforces per-agent least privilege, tool metadata pinning, taint guardrails, human-in-the-loop approvals, load limits, OpenTelemetry tracing, and tamper-evident audit logging across one or more backend MCP servers.

## Why mcproxy?

1. **Over-broad authority** — Default-deny TOML policies scope every `(agent, tool)` with argument constraints (`path_within`, `host_in`, anchored `regex`, `enum`, `min`/`max`, `forbid`) and JSON Schema draft 2020-12 validation.
2. **Rug pulls & tool poisoning** — Canonical SHA-256 pins in `mcproxy.lock` ensure hosts only see operator-approved metadata byte-for-byte; drift hides the tool and rejects calls with `-32001 tool_drift`.
3. **Lethal trifecta (private data + untrusted content + egress)** — Run-level taint labels and bounded-LRU 32-char content fingerprints deny sensitive data exfiltration and gate untrusted-run sink calls on human approval.
4. **Visibility & containment** — Hash-chained JSONL audit logs (`mcproxy audit verify`), secret redaction everywhere, W3C `traceparent` + OTel spans, Prometheus `/metrics`, per-backend timeouts with cancel, loop detection, and circuit breakers.

## 60-Second Quickstart (Claude Code over stdio)

```bash
# 1. Build the single static binary (zero external services required)
cargo build --release -p mcproxy

# 2. Validate the example config
./target/release/mcproxy check-config examples/stdio-demo.toml

# 3. Inspect a policy decision before running
./target/release/mcproxy policy explain \
  --config examples/demo.toml \
  --agent research-bot \
  --tool fs__read_file \
  --args '{"path":"/data/docs/readme.md"}'

# 4. Register mcproxy with Claude Code
claude mcp add mcproxy -- ./target/release/mcproxy stdio --config examples/stdio-demo.toml
```

### Zero-config protect and init

```bash
# Wrap one stdio MCP server (writes ~/.mcproxy/config.toml, TOFU pins, profile=standard)
mcproxy protect --profile standard -- \
  npx -y @modelcontextprotocol/server-filesystem /path/to/docs

# Or wrap a Streamable HTTP MCP URL
mcproxy protect --profile standard --url https://example.internal/mcp

# Import MCP servers from Cursor / Claude / Gemini / Codex / VS Code configs
# (each server name is preserved and pointed at ~/.mcproxy/profiles/<id>.toml)
mcproxy init --profile standard --dry-run
mcproxy init --profile standard
```

Secure profiles: `minimal` (permissive allow + pins/scan), `standard` (default: allow reads, approve sinks, block `..` paths), `strict` (sinks denied unless you allowlist in `[[rules]]`). Set `profile = "standard"` in TOML or pass `--profile`.

Install from GitHub Releases: [examples/install.sh](examples/install.sh) (`MCPROXY_REPO=aayushhzz/mcproxy`). Sample client layout after init: [examples/clients/cursor-mcp.sample.json](examples/clients/cursor-mcp.sample.json). Override data dir in tests with `MCPROXY_HOME`.

## Architecture

```text
host/agent ──(stdio | Streamable HTTP + Bearer JWT)──▶ mcproxy ──(stdio child | Streamable HTTP + backend cred)──▶ backend A
                                                         │                                                      ──▶ backend B
                                                         ├─ admin API (127.0.0.1, admin token): approvals, health
                                                         ├─ /metrics (Prometheus)  └─ OTLP exporter (optional)
                                                         └─ mcproxy-audit.jsonl (SHA-256 hash-chained)
```

`tools/call` pipeline:
`1 ingress/auth → 2 route (namespace) → 3 pin check → 4 arg schema validation → 5 policy → 6 taint → 7 HITL approval → 8 rate/budget/loop/breaker → 9 backend call (timeout+cancel) → 10 output scan/spotlight/size cap/taint label → 11 respond + audit`

## Threat Coverage (Red-Team Suite `RT-01`..`RT-18`)

| Threat | Control | Red-Team Test |
|---|---|---|
| Spoofing / wrong audience / token passthrough | HS256/JWKS validation, RFC 8707 `aud`, RFC 9728 metadata, no inbound token forwarding | `rt_08_token_passthrough_and_audience` |
| Session hijacking | 128-bit random `Mcp-Session-Id` bound to creating principal (404 on mismatch) | `rt_09_session_hijack` |
| Rug pull / unpinned tool injection | Canonical SHA-256 `mcproxy.lock`, serve pinned metadata, `list_changed` re-check | `rt_01_rug_pull`, `rt_16_unpinned_tool_added` |
| Tool poisoning & shadowing | Deterministic metadata scanner (phrases, hidden Unicode, cross-tool refs), `--yes` gate | `rt_02_tool_poisoning`, `rt_03_tool_shadowing` |
| Path traversal & scope escalation | `path_within` (percent-decode, NUL/backslash/segment checks), default-deny, JSON Schema | `rt_04_path_traversal`, `rt_05_scope_escalation`, `rt_13_schema_invalid_args` |
| Indirect injection → exfiltration | Run taint labels, bounded-LRU fingerprints, HITL approval queue | `rt_06_untrusted_to_egress`, `rt_07_sensitive_exfiltration` |
| Approval replay / self-approval | Single-use canonical-args-bound approvals; admin API rejects MCP tokens (401) | `rt_14_approval_replay`, `rt_18_agent_cannot_approve` |
| Runaway loops, hanging backends, giant results | Loop detector, timeout + cancel, per-backend circuit breaker, 1 MiB result cap | `rt_10_runaway_loop`, `rt_11_slow_failing_backend`, `rt_12_oversized_result` |
| Audit tampering & secret leaks | SHA-256 hash-chained JSONL + `audit verify`, regex redaction everywhere | `rt_15_audit_tamper`, `rt_17_secret_redaction` |

## Sample Policy

See [examples/demo.toml](examples/demo.toml) and [examples/stdio-demo.toml](examples/stdio-demo.toml).

## Benchmarks

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md):
- **200-rule policy evaluation (`NFR-PERF-2`)**: **0.76 µs** (65× under the 50 µs budget).
- **Red-team suite**: **18 / 18** attacks blocked and audited (`cargo test -p mcproxy --test redteam`).

## Residual Risks

- Deterministic injection heuristics reduce risk but can miss novel phrasing.
- Content fingerprints miss paraphrased exfiltration (run-level taint is the sound backstop).
- A compromised `trusted` backend is trusted by definition; run untrusted backends in containers.
- Stdio identity is only as strong as the host process launching `mcproxy`.
- The proxy judges tool calls and arguments, not the model's internal reasoning.
