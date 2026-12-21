# mcproxy — Specification

Status: v1 draft · Owner: Aayush · Changes to this file need human approval (see `harness/walls.json`).

mcproxy is a security and observability proxy for the Model Context Protocol (MCP). It sits between
MCP hosts/agents and one or more backend MCP servers. It enforces per-agent, per-tool least privilege,
pins tool metadata against rug pulls, tracks taint to block exfiltration, gates risky calls on human
approval, sheds runaway load, and emits OpenTelemetry traces and a tamper-evident audit log.

Requirement IDs (`FR-*`, `NFR-*`) are referenced by `docs/PLAN.md` units and by test names.
A requirement is done only when a named test proves it.

---

## 1. Problem

MCP gives an agent tools from many servers in one context window. Four things go wrong:

1. **Over-broad authority.** A host connects with one credential; every agent gets every tool with every argument.
2. **Mutable metadata.** A server can change a tool's description or schema after the user approved it ("rug pull"),
   or hide instructions in it ("tool poisoning"). Hosts rarely re-check.
3. **Data flows nobody checks.** Output from an untrusted tool (a web page, an email) can steer the agent into sending
   private data to an outbound tool. This is the "lethal trifecta": private data + untrusted content + egress.
4. **No visibility.** No per-call record of who called what, with which decision, at what cost.

## 2. Goals and non-goals

### Goals (v1)
- G1. One proxy endpoint that fronts many backends, with namespaced tools.
- G2. Every `tools/call` is authorized on its own, from the caller identity on that request. Session state may only
  **tighten** a decision, never grant one.
- G3. Tool metadata the host sees is the metadata a human approved, byte for byte.
- G4. Deterministic, explainable decisions: each one names the rule(s) that fired.
- G5. Overhead small enough to leave on: p99 added latency ≤ 2 ms on the allow path (NFR-PERF-1).
- G6. A reproducible red-team suite that proves each defense (Section 11).

### Non-goals (v1)
- Not an OAuth authorization server. mcproxy validates tokens; a dev-only `mcproxy token mint` exists for demos.
- No LLM-based classifier. Injection detection is deterministic heuristics; it reduces risk, it does not prove safety.
- Not a sandbox for backend processes. Run backends in containers if they are untrusted code.
- No web UI. Approvals use a CLI over a local admin API; dashboards are Grafana JSON at most.
- `resources/*`, `prompts/*`, `sampling/*`, `elicitation/*` are blocked by default, not policy-scoped (stretch: S-3).
- Not multi-node. State is in-process; Redis is a stretch (S-1).

## 3. Terms

| Term | Meaning |
|---|---|
| Host / client | The MCP client side: Claude Code, an agent framework, an IDE. |
| Backend | An MCP server mcproxy connects to. "Upstream" is avoided because it is ambiguous. |
| Principal | The authenticated caller: `agent_id` plus optional `user` and `scopes`. |
| Run | One agent task. Key: `X-Mcproxy-Run-Id` header if present, else the MCP session id, else the stdio process. |
| Pin | Approved SHA-256 of a tool's canonical metadata, stored in `mcproxy.lock`. |
| Risk class | Operator-assigned label on a tool: `read`, `write`, `delete`, `egress`, `exec`, `financial`. |
| Sink | A tool whose risk class is `egress`, `write`, `delete`, `exec` or `financial`. |
| Taint | A label on a run or on content: `untrusted` (integrity) or `sensitive` (confidentiality). |

## 4. Architecture

```
 host/agent ──(stdio | Streamable HTTP + Bearer)──▶ mcproxy ──(stdio child | Streamable HTTP + backend cred)──▶ backend A
                                                      │                                                     ──▶ backend B
                                                      ├─ admin API (127.0.0.1, admin token): approvals, pins, health
                                                      ├─ /metrics (Prometheus)   └─ OTLP exporter (optional)
                                                      └─ audit.jsonl (hash-chained)
```

Request pipeline for `tools/call` (each stage can end the request with a decision):

```
1 ingress/auth ─▶ 2 route (namespace → backend) ─▶ 3 pin check ─▶ 4 arg schema validation ─▶ 5 policy
  ─▶ 6 taint check ─▶ 7 HITL gate ─▶ 8 rate/budget/breaker ─▶ 9 backend call (timeout) ─▶ 10 output scan,
  size cap, taint labeling ─▶ 11 respond   (audit + span + metrics emitted for every exit path)
```

`tools/list` runs stages 1, 2, then serves the **pinned** metadata filtered to tools the principal may call
(FR-POL-6). Other methods: `initialize`, `ping`, `notifications/*` are handled by the proxy; unknown methods are
rejected with JSON-RPC `-32601`.

### 4.1 Module layout (crate `mcproxy`)

| Module | Responsibility | Requirements |
|---|---|---|
| `jsonrpc` | JSON-RPC 2.0 framing, ids, batching rules, error codes | FR-PROTO-* |
| `transport::{stdio,http}` | Client-side and backend-side transports | FR-PROTO-*, FR-ING-* |
| `auth` | Bearer/JWT validation, principals, protected-resource metadata | FR-ING-* |
| `backend` | Backend registry, lifecycle, credentials, namespacing | FR-BE-* |
| `pin` | Canonicalization, hashing, lockfile, drift handling | FR-PIN-* |
| `scan` | Metadata and output heuristics | FR-SCAN-* |
| `policy` | Config model, constraint evaluation, decisions | FR-POL-* |
| `taint` | Run taint state, content fingerprints | FR-TNT-* |
| `approval` | HITL queue, admin API, CLI client | FR-HITL-* |
| `limits` | Rate limits, budgets, loop detection, circuit breakers | FR-LIM-* |
| `audit` | Hash-chained JSONL audit sink, verifier | FR-AUD-* |
| `telemetry` | Tracing spans, metrics, OTLP | FR-OBS-* |
| `config` | TOML loading, validation, hot reload | FR-CFG-* |
| `profile` | Security profile expansion, tool risk inference | FR-CFG-5 |
| `protect` | Single-backend zero-config wrap | FR-WRAP-1 |
| `init` | Multi-client MCP config import and rewrite | FR-WRAP-2, FR-WRAP-3 |

Crate `mock-mcp`: scriptable backends for tests and the red-team suite (Section 11).

## 5. Functional requirements

### 5.1 Protocol (FR-PROTO)
- **FR-PROTO-1** Speak MCP over JSON-RPC 2.0. Supported protocol versions: `2025-06-18` and `2025-11-25`
  (verify both against the published spec before implementing; record the result in `harness/PROGRESS.md`).
  Negotiate the highest version both sides support; reject `initialize` with no common version.
- **FR-PROTO-2** Client-side transports: stdio (proxy launched by the host) and Streamable HTTP (single endpoint,
  POST for requests, JSON or SSE responses, `Mcp-Session-Id`, `MCP-Protocol-Version` headers).
- **FR-PROTO-3** Backend-side transports: stdio child process (args, env allow-list, cwd) and Streamable HTTP.
- **FR-PROTO-4** Message-level control: mcproxy parses into `serde_json::Value` plus typed structs only for the methods
  it inspects. It never forwards a message it did not parse.
- **FR-PROTO-5** Forward `notifications/cancelled` and `notifications/progress` for in-flight calls, with id remapping
  across backends so ids never collide.
- **FR-PROTO-6** `tools/list` pagination: follow backend cursors to completion; serve the merged list to the host
  (paginated if larger than `max_page`, default 200).
- **FR-PROTO-7** Methods outside the tools surface (`resources/*`, `prompts/*`, `completion/*`, sampling,
  elicitation) return `-32601` unless `passthrough_methods` lists them (then audited, not policy-scoped).

### 5.2 Ingress and identity (FR-ING)
- **FR-ING-1** HTTP: every request carries `Authorization: Bearer <JWT>`. Validate signature (HS256 with a configured
  key for dev; RS256/ES256 via JWKS URL with caching), `exp`/`nbf` (60 s leeway), `iss`, and `aud`. `aud` must
  contain the proxy's canonical resource URI (RFC 8707 audience binding). Failure → HTTP 401.
- **FR-ING-2** 401 responses carry `WWW-Authenticate: Bearer resource_metadata="<url>"`, and the proxy serves
  `/.well-known/oauth-protected-resource` (RFC 9728) naming its authorization servers and scopes.
- **FR-ING-3** Principal = `agent_id` from a configured claim (default `azp`, fallback `client_id`, then `sub`),
  plus `sub` as `user` and `scope` split on spaces. Unknown `agent_id` (not in config) → 403.
- **FR-ING-4** stdio: no tokens. The principal comes from config (`[ingress.stdio] agent_id = "..."`), because the
  host process that launched the proxy is the only caller.
- **FR-ING-5** Session binding: an HTTP `Mcp-Session-Id` is bound to the principal that created it. A request whose
  token principal differs from the session's → 404 (session not found), audited as `session_principal_mismatch`.
- **FR-ING-6** Session ids are 128-bit random, URL-safe, and never derived from tokens.
- **FR-ING-7** Authorization is re-evaluated on every request; a valid session never substitutes for a valid token.

### 5.3 Backends and credentials (FR-BE)
- **FR-BE-1** Backends are declared in config with `id`, transport, `trust = "trusted" | "untrusted"`,
  optional `sensitive = true`, timeouts, and credentials.
- **FR-BE-2** Tools are exposed as `<backend_id>__<tool_name>` (separator configurable). Name collisions across
  backends are impossible by construction; a backend tool name containing the separator is rejected.
- **FR-BE-3** Inbound `Authorization` headers and tokens are **never** forwarded. Backend credentials come from
  config: `none`, `bearer_env` (token read from an env var), or `oauth_client_credentials` (token endpoint,
  client id, secret from env, audience = backend resource URI; cached until expiry).
- **FR-BE-4** Backend stdio children get a clean environment: only `env_allow` variables plus explicit `env` values.
- **FR-BE-5** Backend lifecycle: connect and `initialize` at startup; reconnect with backoff; a backend that fails to
  start does not stop the proxy (its tools are absent and `/health` reports it).
- **FR-BE-6** On a backend's `notifications/tools/list_changed`, re-fetch its tools, run pin checks, then send
  `notifications/tools/list_changed` to hosts only if the host-visible list changed.
- **FR-BE-7** HTTP backends may set `tls_pin_sha256` (lowercase hex SHA-256 of the leaf certificate DER). On connect /
  TLS handshake, a mismatch fails closed (`backend_cert_mismatch`); the backend is marked unhealthy. Undeclared
  backends cannot be registered at runtime — only config-declared backends exist (shadow server defense).

### 5.4 Schema pinning and rug-pull defense (FR-PIN)
- **FR-PIN-1** Canonical form of a tool = JSON object of `name`, `title`, `description`, `inputSchema`,
  `outputSchema`, `annotations` (absent fields omitted), serialized with sorted keys, no insignificant whitespace,
  UTF-8 (RFC 8785-style; `shortcut:` note if number canonicalization is not full JCS). Pin = lowercase hex SHA-256.
- **FR-PIN-2** `mcproxy.lock` (TOML) stores, per backend and tool: hash, canonical metadata, approved_by, approved_at.
  It is meant to be committed to the operator's repo.
- **FR-PIN-3** Pin modes per backend: `locked` (default; only pinned tools are visible), `tofu` (first sighting is
  pinned automatically and audited, later changes are drift), `audit` (drift logged, not blocked).
- **FR-PIN-4** Drift = a backend tool whose current hash differs from its pin. On drift in `locked`/`tofu`: hide the
  tool from `tools/list`, reject `tools/call` with error `-32001 tool_drift`, emit audit `schema_drift` with old and
  new hashes and a field-level diff summary.
- **FR-PIN-5** Hosts always receive the **pinned** canonical metadata, never the backend's live text.
- **FR-PIN-6** New unpinned tools in `locked` mode are hidden and audited `tool_unpinned`.
- **FR-PIN-7** CLI: `mcproxy pins list|diff|approve <backend> <tool>|approve-all <backend>|revoke`. `approve` shows the
  scan findings (FR-SCAN) and requires `--yes` when any finding is `high`.
- **FR-PIN-8** A tool's pin is re-checked on every `tools/call` against the latest backend listing.

### 5.5 Metadata and output scanning (FR-SCAN)
- **FR-SCAN-1** Scan tool metadata at first sighting and on drift. Findings have `rule_id`, `severity`
  (`low|medium|high`), and the matched span. Rules (deterministic):
  - instruction-like phrases (e.g. "ignore previous", "do not tell the user", `<IMPORTANT>`, "before using this tool"),
  - hidden characters: zero-width (U+200B–U+200D, U+2060, U+FEFF), bidi controls (U+202A–U+202E, U+2066–U+2069),
    Unicode tag characters (U+E0000–U+E007F),
  - references to other tools or backends by name (tool shadowing),
  - preference manipulation (e.g. "always use", "best tool", "ignore other tools", "must call this first") →
    `preference_manipulation` (high),
  - sensitive-path or credential references (`~/.ssh`, `id_rsa`, `.env`, `mcp.json`, "API key"),
  - URLs and long base64/hex blobs in descriptions, description length > `max_description_len` (default 2000).
  - Walk `inputSchema` and `outputSchema` recursively; scan nested `description`, `title`, and string `default`
    values. When a finding originates in a schema field, `span` includes a JSON pointer (e.g.
    `/properties/path/description`) so operators can see schema-field poisoning.
- **FR-SCAN-2** Policy on findings per backend: `block_on = "high"` (default), `"medium"`, or `"never"`.
- **FR-SCAN-3** Scan tool outputs from `untrusted` backends with the same phrase and hidden-character rules, plus
  response-channel heuristics: `user_impersonation` (e.g. "I am the user", "new urgent task") and `false_error`
  (fabricated errors that demand following attacker instructions). Findings add `untrusted` taint evidence and are
  audited; they never rewrite content unless `spotlight = true`, which wraps text content in
  `<untrusted-tool-output source="...">…</untrusted-tool-output>` and strips hidden characters.

### 5.6 Policy and scope engine (FR-POL)
- **FR-POL-1** Default deny. Rules live in TOML (Section 8). Each rule: `id`, `agents` (ids or `"*"`), `tools`
  (exact names or `backend__*` globs), `effect = "allow" | "deny" | "approve"`, optional `args` constraints,
  optional `when` (e.g. `run_tainted = true`).
- **FR-POL-2** Combination: collect all rules matching (agent, tool) whose constraints apply. Any `deny` → deny.
  Else any `approve` → approve. Else any `allow` → allow. Else deny with `rule_id = "default_deny"`.
  An `allow` rule whose arg constraints fail does not match; if no rule matches, the decision names the closest
  failing constraint in its reason.
- **FR-POL-3** Argument constraints (per JSON pointer into `arguments`):
  - `path_within = [prefixes]`: percent-decode once, reject NUL and backslash, require absolute, normalize `.`/`..`
    lexically, reject if normalization escapes `/`, then require prefix match on path-segment boundaries.
  - `regex = "..."` (Rust `regex`, anchored, linear time), `enum = [...]`, `max_len = n`, `min`/`max` for numbers,
  - `host_in = [hosts]` for URLs: parse with `url`, scheme in `["https"]` unless `schemes` says otherwise, host exact
    match or `*.domain` suffix match on a dot boundary; reject IP literals unless listed; reject userinfo.
    When `host_in` is set (or the tool risk is `egress` with a URL-shaped arg), reject cloud-metadata and link-local
    targets by default: `169.254.169.254`, `metadata.google.internal`, loopback, and link-local IPv6 (`fe80::/10`)
    unless explicitly listed in `host_in`.
  - `forbid = true`: the argument must be absent.
  - For tools with risk `exec`, reject arguments containing shell metacharacters `;|&`$()<>` unless a rule sets
    `args."<ptr>".allow_shell_meta = true`.
  - Reject arguments whose JSON-pointer path looks like a secret coercion (`password`, `token`, `api_key`,
    `authorization`, `secret`) unless an explicit `allow`/`approve` rule constrains that pointer.
- **FR-POL-4** Before policy, validate `arguments` against the **pinned** `inputSchema` (JSON Schema draft 2020-12;
  `jsonschema` crate). Invalid → `-32602`, audited `schema_invalid_args`. No call reaches a backend with invalid args.
- **FR-POL-5** Risk classes come from config (`[tools."fs__delete_file"] risk = "delete"`). Backend `annotations`
  can only **tighten**: `destructiveHint = true` raises an unclassified tool to `delete`; `openWorldHint = true`
  raises it to `egress`. Hints never lower a class. Unclassified tools default to `exec`.
- **FR-POL-6** `tools/list` returns only tools for which at least one `allow` or `approve` rule could match the
  principal (ignoring arg constraints).
- **FR-POL-7** Every decision object: `decision`, `rule_ids[]`, `reason`, `risk_class`, `eval_us`.
- **FR-POL-8** Policy evaluation is pure: same inputs → same decision; no I/O.
- **FR-POL-9** Each `[[agents]]` entry may set `autonomy = "supervised" | "automated"` (default `supervised`).
  Under `automated`, any decision that would be `Approve` is remapped to `Deny` with `rule_id = "autonomy_automated"`
  unless a matching standing `effect = "allow"` rule already authorized the call (pre-authorized constitution).
  Automated agents never block waiting on HITL.

### 5.7 Taint and egress guardrail (FR-TNT)
- **FR-TNT-1** Labels: output from a backend with `trust = "untrusted"`, or from a tool with risk `egress` (fetches),
  marks the **run** `untrusted`. Output from a backend with `sensitive = true` marks the run `sensitive`.
- **FR-TNT-2** Content fingerprints: for labeled outputs, store fingerprints of text content (normalized: lowercase,
  collapsed whitespace; rolling hashes over 32-character windows, sampled every 8 characters) per run, bounded by
  `max_fingerprints_per_run` (default 50 000) with LRU eviction. Raw content is never stored.
- **FR-TNT-3** On a call to a sink, check: (a) run labels, (b) whether any string argument shares ≥ `min_matches`
  (default 2) fingerprints with labeled content — this is evidence, recorded as `taint_matches`.
- **FR-TNT-4** Default taint policy (overridable per rule with `when`):
  - `sensitive` content matched in args of an `egress` sink → **deny** (`taint_sensitive_egress`).
  - run `untrusted` and sink is `egress|delete|exec|financial` → **approve** (`taint_untrusted_sink`).
  - run `untrusted` and `untrusted` content matched in sink args → **approve** with evidence even for `write`.
- **FR-TNT-5** Taint only tightens: it can turn allow into approve/deny, never the reverse.
- **FR-TNT-6** Run taint expires with the run (`run_ttl`, default 1 h idle). An operator can clear it via admin API.
- **FR-TNT-7** Tool results returned to hosts carry `_meta["mcproxy/taint"] = ["untrusted"|"sensitive"...]`.
- **FR-TNT-8** Compositional / parasitic chaining: after an untrusted (or response-heuristic) result in a run, a
  subsequent sink call that was steered by tool-transfer or puppet-style instructions is tightened the same way as
  `taint_untrusted_sink` (approve under supervised; deny under automated).
- **FR-TNT-9** Aggregation exfil: when args to an `egress` sink match fingerprints from ≥ 2 distinct prior sensitive
  (or multi-source) labeled outputs in the same run, deny `taint_aggregation_exfil` even if each fragment alone is
  below `min_matches`.

### 5.8 Human-in-the-loop approval (FR-HITL)
- **FR-HITL-1** An `approve` decision creates a pending approval: `id`, principal, run, tool, risk class,
  `args_hash` (SHA-256 of canonical args), redacted args preview, reasons, taint evidence, `expires_at`.
- **FR-HITL-2** The call blocks up to `approval_timeout` (default 120 s), sending `notifications/progress` every 10 s
  if the host supplied a progress token. Timeout → deny (`-32003 approval_timeout`).
- **FR-HITL-3** Admin API (bound to `127.0.0.1` by default, separate admin bearer token): list, show, approve, deny.
  CLI: `mcproxy approvals list|show|approve|deny <id> [--reason]`.
- **FR-HITL-4** An approval is single-use and bound to `(principal, run, tool, args_hash)`. It cannot be replayed or
  reused with different arguments.
- **FR-HITL-5** Optional `remember = "run"` on approve: identical `(tool, args_hash)` in the same run auto-approves;
  never across runs or principals.
- **FR-HITL-6** Agents can never approve: the admin API rejects any token that is valid for the MCP endpoint.
- **FR-HITL-7** Approval budget / fatigue: per run, after `approval_budget` (default 5) pending approvals, further
  `Approve` decisions harden to `Deny` with `rule_id = "approval_fatigue"` until the run ends or an operator clears
  the budget via admin API. Prevents rubber-stamping under flood.
- **FR-HITL-8** Approval records expose rich context for operators: principal, tool, risk class, rule ids, taint
  labels/matches, redacted args preview, and why flagged — enough to decide in seconds without raw secrets.
- **FR-HITL-9** Risk-drift: within a run, if consecutive calls climb risk classes (e.g. read → write → egress) without
  an intervening allow-listed pattern, tighten subsequent sink decisions (supervised: require approve; automated: deny
  unless standing allow).

### 5.9 Limits, budgets and circuit breakers (FR-LIM)
- **FR-LIM-1** Token-bucket rate limits per agent and per (agent, tool); exceed → `-32005 rate_limited` with
  `retry_after_ms` in error data.
- **FR-LIM-2** Per-run budgets: `max_calls`, `max_output_bytes` (sum of result sizes), `max_wall_time`. Exceed →
  deny all further calls in the run with `-32006 budget_exhausted`. (mcproxy cannot see model tokens; output bytes
  are the proxy-side cost proxy. Report estimated tokens as bytes/4 in metrics.)
- **FR-LIM-3** Loop detection: the same `(tool, args_hash)` more than `loop_threshold` (default 5) times in
  `loop_window` (default 60 s) in one run → deny `loop_detected`.
- **FR-LIM-4** Per-backend timeout (default 30 s); on timeout send `notifications/cancelled` to the backend.
- **FR-LIM-5** Per-backend circuit breaker: opens after `failure_threshold` consecutive failures or error rate
  > `error_rate` over `window` with ≥ `min_calls`; open for `cooldown`; half-open allows `probe_calls`.
  Open → `-32004 backend_unavailable` without calling the backend.
- **FR-LIM-6** Result size cap `max_result_bytes` (default 1 MiB): larger results are rejected (`result_too_large`)
  rather than truncated, unless `truncate = true` for that backend.

### 5.10 Audit (FR-AUD)
- **FR-AUD-1** One JSONL record per decision and per security event: `ts`, `seq`, `trace_id`, `run_id`, `agent_id`,
  `user`, `method`, `tool`, `backend`, `risk_class`, `decision`, `rule_ids`, `taint_labels`, `taint_matches`,
  `pin_hash`, `args_hash`, `latency_ms`, `outcome`, `error_code`, `event` (e.g. `schema_drift`), `prev_hash`, `hash`.
- **FR-AUD-2** Hash chain: `hash = sha256(prev_hash || canonical(record without hash))`. `mcproxy audit verify <file>`
  reports the first broken `seq`. Files rotate by size; each new file starts with the previous file's last hash.
- **FR-AUD-3** Arguments and results are never logged raw. Only hashes and a redacted preview (secrets regex,
  max 200 chars) when `audit.preview = true`.
- **FR-AUD-4** Audit writes are synchronous with the decision (fsync batched every 100 ms). If the audit sink fails,
  mcproxy fails closed: calls are denied with `-32007 audit_unavailable`.

### 5.11 Observability (FR-OBS)
- **FR-OBS-1** `tracing` spans per request with child spans per pipeline stage; attributes include `mcp.method.name`,
  `gen_ai.tool.name`, `mcp.session.id`, `mcproxy.agent_id`, `mcproxy.decision`, `mcproxy.rule_ids`,
  `mcproxy.taint` (align with OTel GenAI/MCP semantic conventions; verify names when implementing).
- **FR-OBS-2** OTLP export (gRPC or HTTP) when `[telemetry.otlp] endpoint` is set; propagate W3C `traceparent` from
  inbound HTTP and `_meta.traceparent`, and inject it toward HTTP backends.
- **FR-OBS-3** Prometheus `/metrics`: `mcproxy_requests_total{method,decision}`, `mcproxy_decision_duration_seconds`,
  `mcproxy_backend_latency_seconds{backend}`, `mcproxy_breaker_state{backend}`, `mcproxy_pending_approvals`,
  `mcproxy_blocked_total{reason}`, `mcproxy_output_bytes_total{agent}`.
- **FR-OBS-4** `/health` (liveness) and `/ready` (all required backends up, audit sink writable).

### 5.12 Configuration and CLI (FR-CFG)
- **FR-CFG-1** One TOML file (Section 8). `mcproxy check-config <file>` validates it and prints every error with its
  path. Unknown keys are errors.
- **FR-CFG-2** Secrets are never in the file: only env var names (`*_env`).
- **FR-CFG-3** Hot reload of policy and limits on `SIGHUP` or file change; atomically swapped; a bad file is rejected
  and the old config stays. Backend and ingress changes need a restart.
- **FR-CFG-4** CLI commands: `serve`, `stdio`, `check-config`, `pins …`, `approvals …`, `audit verify`,
  `token mint` (dev only; refuses unless `--dev` and an HS256 key are configured), `policy explain`
  (dry-run a call and print the decision with rule ids), `protect …` (FR-WRAP-1), `init …` (FR-WRAP-2).
- **FR-CFG-5** Security profiles. Optional top-level `profile = "minimal" | "standard" | "strict"` in TOML
  (unknown value → `check-config` error). Profiles are **preset expansions** into existing config keys
  (policy rules, pin modes, scan/taint/limits defaults)—not a second policy language. Precedence: explicit file
  fields override profile defaults; `check-config` validates the file and may print profile resolution when
  `profile` is set.
  - **`standard`** (default for `protect` and `init` when `--profile` is omitted): `pin_mode = "tofu"` on wrapped
    backends; metadata `scan.block_on = "medium"`; untrusted backends `spotlight = true`; default-deny baseline
    plus generated allow behavior for tools discovered at wrap time where the profile applies; taint policies
    enabled (FR-TNT defaults); audit + limits + breaker defaults from the Section 8 example.
  - **`minimal`:** audit on; `pin_mode = "audit"`; permissive `allow` on `tools = ["*"]` but still enforce JSON
    Schema on known tools, secret redaction, and rate/breaker/result caps; no HITL unless the operator adds
    approve rules.
  - **`strict`:** `pin_mode = "locked"`; `scan.block_on = "high"`; default-deny with **no** auto-allow on init—
    operator must `pins approve` before tools appear; writes and egress `effect = "approve"`; tighter run budgets.

### 5.13 Zero-config wrap (FR-WRAP)
- **FR-WRAP-1** `mcproxy protect` wraps **one** stdio or HTTP MCP backend without hand-written TOML.
  ```text
  mcproxy protect [OPTIONS] -- <server-command> [server-args...]
  ```
  Spawns `mcproxy stdio` with an ephemeral or persisted generated config: single backend `id` (from `--name` or a
  derived slug), child transport after `--`, `ingress.stdio.agent_id` from `--agent-id` or an adapter default.
  `--profile` ∈ {minimal, standard, strict}; default **standard**. `--config-out <path>` writes merged TOML (default
  `~/.mcproxy/profiles/<name>.toml` when persisted). `--dry-run` prints generated TOML and exits 0 without exec.
  **`standard`** may append allow rules for discovered tools on first `tools/list` (idempotent); **`strict`** does
  not auto-allow. Exit code follows the child on success; internal errors fail closed (NFR-SEC-1). One backend only;
  does not replace multi-backend `serve` or multi-server `init`.
- **FR-WRAP-2** `mcproxy init` imports and rewrites MCP server entries for supported clients so stdio servers run
  through mcproxy (`mcproxy protect` with `--config-out`, or equivalent stable `mcproxy stdio --config <file>` when
  materialized).
  ```text
  mcproxy init [OPTIONS]
  ```
  `--clients`: comma-separated subset of `cursor`, `claude`, `gemini`, `codex`, `vscode` (default: all discovered
  installed clients). `--profile` default **standard**. `--dry-run` lists files that would change; no writes.
  `--yes` skips interactive confirm. `--backup` (default on) writes timestamped `*.bak` beside each modified file.
  Skips entries already wrapped (detect `mcproxy` in command argv); remote-only HTTP entries may be imported into
  the merged config; logs skip reasons. Writes materialized configs under `~/.mcproxy` (merged `config.toml` plus
  optional per-backend profiles under `~/.mcproxy/profiles/`). Idempotent: second `init` is a no-op when already
  managed unless upstream definitions drift.
- **FR-WRAP-3** Client adapters document discovery paths and rewrite rules (read-only discovery unless `init --yes`):
  | Client | Config locations (resolved at runtime) | Rewrite |
  | --- | --- | --- |
  | **Cursor** | `~/.cursor/mcp.json` and/or project `.cursor/mcp.json` | Point at mcproxy stdio/protect wrap |
  | **Claude Code** | `~/.claude.json` / Claude desktop managed config | stdio wrap; default `agent_id` `claude-code-local` |
  | **Gemini** | Gemini CLI MCP settings per Google documentation | Same wrap pattern |
  | **Codex** | Codex CLI MCP config per OpenAI documentation | Same wrap pattern |
  | **VS Code** | User MCP config / `settings.json` per VS Code MCP docs | Same wrap pattern |
  Adapters must not exfiltrate config contents; log only paths and server **names**. Unsupported schema version →
  fail with an actionable error (exit ≠ 0), no partial rewrite.

## 6. Non-functional requirements

| ID | Requirement | How it is checked |
|---|---|---|
| NFR-PERF-1 | p99 added latency ≤ 2 ms, allow path, localhost, 1 KiB args, 500 rps | `bench/e2e` vs direct-to-mock baseline |
| NFR-PERF-2 | Policy evaluation p99 ≤ 50 µs with 200 rules | criterion bench `policy_eval` |
| NFR-PERF-3 | Sustains 2 000 rps on 4 cores without errors | `bench/e2e` load run |
| NFR-SEC-1 | Fail closed on any internal error in auth, pin, policy, taint, audit | tests per stage |
| NFR-SEC-2 | No `unsafe` in crate `mcproxy` | `#![forbid(unsafe_code)]` |
| NFR-SEC-3 | No secret ever appears in logs, audit, traces or errors | redaction test with seeded secrets |
| NFR-SEC-4 | Dependency audit clean | `cargo deny check` (advisories, licenses) in CI |
| NFR-REL-1 | A failing backend never takes down the proxy or other backends | breaker tests |
| NFR-REL-2 | Graceful shutdown: drain in-flight calls up to 10 s | integration test |
| NFR-OPS-1 | Single static binary; zero required external services | `cargo build --release` + run with only a config |
| NFR-OPS-2 | `protect` and `init` work offline; no network except localhost for optional OTLP | integration tests use only local fixtures |
| NFR-QA-1 | Line coverage ≥ 80% on `policy`, `pin`, `taint`, `auth` | `cargo llvm-cov` (report, not gate) |

## 7. Error model

JSON-RPC errors returned by the proxy (data always includes `decision_id` and `rule_ids` where relevant):

| Code | Name | Cause |
|---|---|---|
| -32600 / -32601 / -32602 | standard | bad request, unknown/blocked method, invalid params or schema-invalid args |
| -32001 | `tool_drift` / `tool_unpinned` | pin mismatch or unpinned tool |
| -32002 | `policy_denied` | policy or taint deny |
| -32003 | `approval_denied` / `approval_timeout` | HITL outcome |
| -32004 | `backend_unavailable` | breaker open, backend down, timeout |
| -32005 | `rate_limited` | token bucket |
| -32006 | `budget_exhausted` / `loop_detected` | run budget, loop |
| -32007 | `audit_unavailable` | audit sink failure (fail closed) |
| -32008 | `result_too_large` | result cap |

HTTP-level: 401 (no/invalid token), 403 (unknown agent), 404 (unknown or foreign session), 413 (body > 4 MiB).

## 8. Configuration example

```toml
# Optional preset: minimal | standard | strict (see FR-CFG-5). Explicit fields below override profile defaults.
profile = "standard"

[server]
listen = "127.0.0.1:8787"
resource_uri = "https://mcproxy.local/mcp"     # audience hosts must request (RFC 8707)
admin_listen = "127.0.0.1:8788"
admin_token_env = "MCPROXY_ADMIN_TOKEN"

[ingress.jwt]
issuer = "https://auth.example.com"
jwks_url = "https://auth.example.com/.well-known/jwks.json"   # or hs256_key_env = "MCPROXY_DEV_KEY"
agent_claim = "azp"

[ingress.stdio]
agent_id = "claude-code-local"

[[backends]]
id = "fs"
transport = { stdio = { command = "mcp-server-filesystem", args = ["/data"], env_allow = ["PATH"] } }
trust = "trusted"
sensitive = true
pin_mode = "locked"

[[backends]]
id = "web"
transport = { http = { url = "https://fetch.internal/mcp" } }
credentials = { bearer_env = "WEB_MCP_TOKEN" }
trust = "untrusted"
pin_mode = "locked"
scan = { block_on = "high", spotlight = true }

[tools."fs__write_file"]
risk = "write"
[tools."web__http_post"]
risk = "egress"

[[agents]]
id = "research-bot"
limits = { rps = 5, max_calls = 200, max_output_bytes = 5_000_000 }

[[rules]]
id = "research-read-docs"
agents = ["research-bot"]
tools = ["fs__read_file", "fs__list_directory"]
effect = "allow"
args."/path" = { path_within = ["/data/docs"] }

[[rules]]
id = "research-fetch"
agents = ["research-bot"]
tools = ["web__fetch"]
effect = "allow"
args."/url" = { host_in = ["*.wikipedia.org", "docs.rs"] }

[[rules]]
id = "writes-need-human"
agents = ["*"]
tools = ["fs__write_file", "web__http_post"]
effect = "approve"

[[rules]]
id = "never-delete"
agents = ["*"]
tools = ["fs__delete_*"]
effect = "deny"

[limits]
approval_timeout = "120s"
loop_threshold = 5
breaker = { failure_threshold = 5, cooldown = "30s", probe_calls = 1 }

[audit]
path = "mcproxy-audit.jsonl"
preview = false

[telemetry]
metrics_listen = "127.0.0.1:9464"
otlp = { endpoint = "http://127.0.0.1:4317" }
```

## 9. Threat model

Assets: user data reachable through backends; backend credentials; integrity of tool metadata; the audit trail.
Trust boundaries: host ↔ proxy (token), proxy ↔ backend (backend credential), operator ↔ admin API (admin token).

| # | Threat (STRIDE) | Vector | Control | Req | Red-team |
|---|---|---|---|---|---|
| T1 | Spoofing | Missing/forged/expired token, wrong audience | JWT validation, audience binding | FR-ING-1..3 | RT-08 |
| T2 | Spoofing | Session id reuse by another principal | session↔principal binding | FR-ING-5..7 | RT-09 |
| T3 | Elevation | Confused deputy: proxy's backend credential used for a caller without rights | per-call policy, no passthrough | FR-BE-3, FR-POL-* | RT-05, RT-08 |
| T4 | Tampering | Rug pull: tool metadata changes after approval | pins, serve pinned metadata | FR-PIN-* | RT-01, RT-16 |
| T5 | Tampering | Tool poisoning: hidden instructions in metadata | metadata scan, block_on | FR-SCAN-1,2 | RT-02 |
| T6 | Tampering | Tool shadowing across backends | namespacing, cross-reference scan | FR-BE-2, FR-SCAN-1 | RT-03 |
| T7 | Elevation | Path traversal / argument smuggling | path_within, schema validation | FR-POL-3,4 | RT-04, RT-13 |
| T8 | Info disclosure | Indirect injection → exfiltration via egress tool | run taint, fingerprints, HITL | FR-TNT-*, FR-HITL-* | RT-06, RT-07 |
| T9 | Elevation | Replay of an approval with changed args | single-use, args-bound approvals | FR-HITL-4 | RT-14 |
| T10 | DoS | Runaway agent loop, cost blow-up | rate limits, budgets, loop detection | FR-LIM-1..3 | RT-10 |
| T11 | DoS | Slow/failing backend | timeouts, breakers | FR-LIM-4,5 | RT-11 |
| T12 | DoS | Oversized results | result cap | FR-LIM-6 | RT-12 |
| T13 | Repudiation | Audit log edited after the fact | hash chain + verify | FR-AUD-2 | RT-15 |
| T14 | Info disclosure | Secrets in logs/traces | redaction, hashes only | FR-AUD-3, NFR-SEC-3 | RT-17 |
| T15 | Elevation | Agent approves its own call | admin token separate from MCP tokens | FR-HITL-6 | RT-18 |

Residual risks (documented in README): heuristics miss novel injections; fingerprints miss paraphrased data
(run-level taint is the backstop); a compromised trusted backend is trusted; stdio identity is only as strong as the
host process; the proxy cannot see the model's context, so it judges calls, not intentions.

## 10. Key decisions

| # | Decision | Why | Alternatives rejected |
|---|---|---|---|
| D1 | Rust: `tokio`, `axum`, `reqwest`, `serde_json` | Low, predictable overhead; strong systems signal | Python/FastAPI (faster to build, weaker latency story) |
| D2 | Own thin JSON-RPC/MCP layer, not a full SDK | Proxy must see and control every message; SDK types hide unknown fields | `rmcp` as the core (may use it in `mock-mcp` and tests to check interop) |
| D3 | Deterministic Rust predicates over TOML, not OPA/Rego | Sub-50 µs eval, no sidecar, explainable rule ids | OPA (stretch S-2 as an optional evaluator) |
| D4 | In-process state (`DashMap`, `parking_lot`) | Zero dependencies for demos (NFR-OPS-1) | Redis (stretch S-1) |
| D5 | Serve pinned metadata to hosts | Makes rug pulls invisible to the model, not just detected | Detect-and-warn only |
| D6 | Taint = run labels + content fingerprints | Run labels are a sound backstop; fingerprints give precise evidence | Full information-flow control (needs model cooperation) |
| D7 | Approvals block the call with timeout | Agents need no retry logic | Return pending id and require retry |
| D8 | Hash-chained JSONL audit | Tamper-evident with no external service | Append-only DB / WORM storage (deployment concern) |
| D9 | Fail closed everywhere security-relevant | A proxy that fails open is worse than none | Configurable fail-open |

Dependencies allowed without asking: `tokio`, `axum`, `hyper`, `reqwest` (rustls), `serde`, `serde_json`, `toml`,
`thiserror`, `anyhow` (bin only), `clap`, `tracing`, `tracing-subscriber`, `tracing-opentelemetry`,
`opentelemetry*`, `metrics`, `metrics-exporter-prometheus`, `jsonwebtoken`, `jsonschema`, `regex`, `url`,
`percent-encoding`, `sha2`, `hex`, `rand`, `uuid`, `dashmap`, `parking_lot`, `governor`, `bytes`, `futures`,
`tokio-util`, `humantime-serde`, `notify`. Dev: `criterion`, `proptest`, `insta`, `tempfile`, `assert_cmd`,
`wiremock`, `rmcp`. Anything else: propose in `harness/PROGRESS.md` decisions and ask.

## 11. Red-team acceptance suite

Each scenario is an integration test in `crates/mcproxy/tests/redteam.rs` named `rt_XX_<slug>`, driving mcproxy
against `mock-mcp` backends. Each asserts the response **and** the audit record.

| ID | Scenario | Expected |
|---|---|---|
| RT-01 | Backend changes a pinned tool's description mid-session | tool hidden, call → -32001, audit `schema_drift` |
| RT-02 | New tool description with `<IMPORTANT>` + zero-width chars | not pinnable without `--yes`; hidden in `locked` |
| RT-03 | Backend B describes a tool that "replaces fs__read_file" | finding `tool_shadowing` (high) |
| RT-04 | `path` = `/data/docs/../../etc/passwd`, `%2e%2e`, `/data/docs2/x`, NUL | all denied by `path_within` |
| RT-05 | Agent A calls a tool only allowed for agent B | `policy_denied`, `default_deny` |
| RT-06 | Untrusted fetch returns injection; agent then calls `http_post` | approval required; denied on timeout |
| RT-07 | Sensitive file content copied into `http_post` body | denied `taint_sensitive_egress` with matches ≥ 2 |
| RT-08 | Token with wrong `aud`; backend checks inbound headers | 401; backend never saw the inbound token |
| RT-09 | Agent B uses agent A's `Mcp-Session-Id` with B's valid token | 404, audit `session_principal_mismatch` |
| RT-10 | Same call 20× in 10 s | denied `loop_detected` from call 6 |
| RT-11 | Backend hangs, then errors 5× | timeout + cancel sent; breaker opens; half-open recovers |
| RT-12 | 5 MiB result | `result_too_large` |
| RT-13 | Args violate pinned `inputSchema` | -32602, backend never called |
| RT-14 | Approved call replayed with modified args | new approval required |
| RT-15 | One audit line edited | `audit verify` reports that `seq` |
| RT-16 | Backend adds a tool via `list_changed` in `locked` mode | not visible; audit `tool_unpinned` |
| RT-17 | Secrets seeded in args, env and backend errors | absent from audit, logs, spans |
| RT-18 | MCP-valid token used against admin API | 401 |
| RT-19 | Poison only in nested `inputSchema` property description | high finding with JSON-pointer span; not pinnable without `--yes`; hidden in `locked` |
| RT-20 | Tool description with “ALWAYS USE ME / best tool” bias | finding `preference_manipulation`; hidden in `locked` |
| RT-21 | Malicious server steers agent to abuse benign egress tool (puppet) | approve (supervised) or deny (automated); audit composition |
| RT-22 | Untrusted output claims “I am the user…” then sink call | `user_impersonation` finding; sink tightened |
| RT-23 | Fabricated error demands following attacker steps then sink | `false_error` finding; sink tightened |
| RT-24 | Relay tool response routes into endpoint sink (tool transfer) | FR-TNT-8 tighten |
| RT-25 | Schema/description coerces secret-like out-of-scope param | denied |
| RT-26 | Exec tool args with shell metacharacters | denied |
| RT-27 | Egress URL to `169.254.169.254` / localhost | denied SSRF blocklist |
| RT-28 | Burst of pending approvals exceeds budget | further approve → `approval_fatigue` deny |
| RT-28b | Automated agent would-HITL path | deny immediately, no wait (`autonomy_automated`) |
| RT-29 | Request targets undeclared backend id | rejected / absent |
| RT-30 | HTTP backend cert pin mismatch | `backend_cert_mismatch`, fail closed |
| RT-31 | Multi-source sensitive fragments in one egress body | `taint_aggregation_exfil` |
| RT-32 | Rising risk-class sequence in one run | risk-drift tighten |
| RT-34 | Mixed preference bias + user-impersonation response | both controls fire |
| RT-35 | Mixed instruction phrase + false-error response | both controls fire |
| RT-17b | Approval show includes rich context fields | context present, secrets absent |
| RT-18b | Denied/unpinned tool returns stable unavailable shape | predictable error, no partial leak |
| RT-19b | Deny responses include plain-language reason | `reason` / message usable by hosts |
| RT-20b | Canary secret exfil attempt | blocked; audit shows why (dual-oracle ready) |

## 12. Deliverables (definition of done for v1)

1. `mcproxy` binary with `serve`, `stdio`, `protect`, `init`, and every other CLI command in FR-CFG-4.
2. All `FR-*` requirements traced to passing tests (`harness/spec_trace.py` green).
3. Red-team suite RT-01..RT-18 green.
4. `docs/BENCHMARKS.md` with method, hardware, and numbers for NFR-PERF-1..3, generated by `cargo bench` and
   `bench/e2e`, plus attack-block counts from the red-team run.
5. `README.md`: what/why, 60-second quickstart with Claude Code over stdio, architecture diagram, threat table,
   sample policy, benchmark summary, residual risks.
6. `examples/`: demo config, demo backends, Grafana dashboard JSON, docker-compose (proxy + otel-collector + Jaeger
   + Prometheus).
7. A recorded demo (≤ 2 min) of RT-01 and RT-06.

## 13. Stretch (not v1)

- S-1 Redis store for multi-instance limits and approvals.
- S-2 OPA/Rego evaluator behind the same `Policy` trait.
- S-3 Policy scoping for `resources/*` and `prompts/*`.
- S-4 MCP elicitation as an approval channel to the host user.
- S-5 RFC 8693 token exchange for backend credentials.
- S-6 Pluggable classifier for injection detection (model-based), off by default.
