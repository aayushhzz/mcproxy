# Competitive landscape — MCP security proxies and gateways

Last updated: 2026-12-21. Sources are public docs, registries, and repos; features drift quickly—verify before product decisions.

## Positioning frame

| Layer | Who runs it | Typical buyer | Primary job |
| --- | --- | --- | --- |
| **Local blue team** | Developer laptop / CI | Individual dev, security-minded team | Wrap stdio MCP servers; default-deny tool calls; no cloud required |
| **Enterprise MCP gateway** | Platform / SRE | IT, platform eng, GRC | Central authZ, fleet registry, SSO, observability at org scale |

**mcproxy** targets the local blue-team layer first, with an engine depth story (policy, pins, taint/HITL, red-team suite) comparable to the strongest local peers—but without their zero-config `wrap` / `init` UX today.

Tagline: **Local MCP blue team — install once, wrap every agent, security on by default.**

---

## Local peers

### OpenMoat (`openmoat mcp wrap`, `openmoat init --mcp-proxy`)

- **Model:** Broader agent security product; MCP gateway is one opt-in layer per stdio server, tied to hook decisions and session taint.
- **Strengths:** Mature wrap/init UX; hook + gateway double-check; cross-server exfiltration holds; package-release pinning for `npx`/`uvx`/`docker`; deep MCP 2026 revision support; integrated audit with session lineage.
- **Gaps vs mcproxy:** Heavy coupling to OpenMoat hooks for attribution; not positioned as a standalone static binary; enterprise HTTP/JWT ingress is not the headline.
- **Takeaway:** Defines the UX bar for **per-server wrap** and **bulk init** on Claude/Cursor-class clients.

### LaunchSafe Agent Firewall (`launchsafe-firewall mcp wrap` / `mcp serve`)

- **Model:** Local-only firewall (127.0.0.1); stdio wrap per server + optional HTTP gateway for remote MCP; modes `full` | `hook` | `auto`.
- **Strengths:** Works for clients **without** hooks (Claude Desktop, VS Code); pins + hides poisoned tools; result scanning; OAuth audience rules for remote servers; verified against MCP 2026-07-28.
- **Gaps vs mcproxy:** MCP-only (native shell/file tools out of scope); Node-based CLI distribution; less emphasis on multi-backend namespacing, hash-chained audit verify, or formal red-team fixture suite in-repo.
- **Takeaway:** Closest **local peer** on “wrap stdio + protect clients that lack hooks.”

### Korneza Outpost (self-hosted proxy + optional hosted metadata plane)

- **Model:** Go reverse proxy; learns schemas from upstream `tools/list`; optional cloud control plane sees **metadata only** (hashes, definitions, aggregates)—never call payloads.
- **Strengths:** Structural validation (T1) sub-ms; rug-pull pinning on **full** tool definition; circuit breaker; published FP/FN rates for definition scanning; honest fail-open stance on anomaly tier.
- **Gaps vs mcproxy:** Policy/taint/HITL depth lighter; no single-binary Rust story; wrap UX is manual config + routes, not `init` across IDEs.
- **Takeaway:** Strong on **structural + drift** with transparent ML-adjacent scanning on definition changes (hosted), not per-call LLM in the hot path.

### Guardbee (`@guardbee/mcp-security-proxy`, `init --client cursor`)

- **Model:** npm transparent proxy (`npx … -- <server>`); gateway mode for multiple servers; optional hooks for non-MCP tools.
- **Strengths:** **`init` per client** (Cursor called out in install docs); PII/secret masking breadth; toxic-flow blocking; rules + optional classifier/LLM judge; Helm/Docker; MCP registry presence.
- **Gaps vs mcproxy:** Default rule-only injection recall is modest (documented F1); JavaScript supply chain vs static Rust binary; policy model is YAML interceptors, not deterministic TOML rule engine with `policy explain` + criterion budget.
- **Takeaway:** Best **distribution + init** story among npm peers; mcproxy should match `init` ergonomics without matching npm install surface.

### Microsoft AgentMesh MCP Proxy (`@microsoft/agentmesh-mcp-proxy protect`)

- **Model:** Public-preview npm wrapper; intercepts **`tools/call` only**; ships `minimal` | `standard` | `strict` | `enterprise` policy tiers.
- **Strengths:** **`protect` CLI** parity target for mcproxy M8; shadow mode; familiar YAML rules; Microsoft brand + governance toolkit narrative.
- **Gaps vs mcproxy:** Narrow interception surface; no tool-metadata pinning/taint/HITL/audit chain depth described at mcproxy v1 level; preview APIs.
- **Takeaway:** Validates **named profiles + protect** as market language; mcproxy differentiates on engine + fail-closed stages, not on being first with `protect`.

### MCP Guardian (several repos; lead: `rudraneel93/mcp-guardian`)

- **Model:** YAML policy proxy + dashboard; `onboard` to rewrite client config; STRIDE-oriented feature marketing.
- **Strengths:** Web dashboard; OAuth 2.1/mTLS; semantic shell analysis; multi-transport (stdio/HTTP/SSE/WS); cost/token budgets; CVE/typo-squat tooling.
- **Gaps vs mcproxy:** Complexity and attack surface of dashboard + npm; pinning/taint narrative less central than governance UI.
- **Alternate:** `cyberranger93/mcp-guardian` — slimmer local firewall, CI scan, JSONL audit (closer to mcproxy ops style).

### Honorable / adjacent

- **eqtylab/mcp-guardian** — realtime approvals UI, lighter scope.
- **metorial/outpost** — different “Outpost” (Metorial connector), not Korneza.

---

## Enterprise adjacent

These products secure **MCP at the organization boundary**. They complement—not replace—a laptop-local proxy unless the org bans direct MCP entirely.

### Kong AI Gateway (AI MCP Server + AI MCP Proxy plugin)

- **Role:** Convert REST to MCP tools, proxy upstream MCP, aggregate tools; OAuth/key-auth; rate limits; logging; sanitizer (preview) on tool args/results.
- **vs mcproxy:** Fleet-scale plugin model; no default stdio wrap on dev machines; argument-level policy exists but pin/taint/HITL story is not mcproxy’s integrated pipeline.
- **When customer picks Kong:** Central AI API/MCP ingress already on Kong; needs ACLs and observability more than sub-ms laptop policy.

### Cloudflare MCP Server Portals (Cloudflare One / Access)

- **Role:** Single portal URL; curated tools/prompts; aliases; Code Mode; Access auth; optional Gateway DLP on egress; private network upstreams via Gateway.
- **vs mcproxy:** Strong **identity + publication** layer; hiding a tool in the portal does not enforce if agents hit upstream directly (documented). No substitute for local wrap of arbitrary stdio servers.
- **When customer picks Cloudflare:** Zero Trust already standard; MCP is another SaaS behind Access.

### Gravitee AI Gateway (MCP Proxy + Agentic IAM)

- **Role:** Protocol-native MCP proxy; method/tool/argument/resource FGA (OpenFGA); OAuth2/DCR; RFC 8693 token exchange; throttling and MCP analytics.
- **vs mcproxy:** Deep **authZ modeling** for enterprises; not a single static binary on a laptop.
- **When customer picks Gravitee:** APIM/AM already in place; agents connect to managed endpoints, not raw `npx` servers.

### TrueFoundry AI Gateway (MCP integrations)

- **Role:** Hosted gateway; streamable HTTP; credential brokering; virtual MCP (merge tools); tool enable/disable and description overrides; agent endpoint with `mcp_servers` in body.
- **vs mcproxy:** Platform for ML teams; stdio hosted via gateway proxy but product is **cloud control plane**, not offline-first local wrap.
- **When customer picks TrueFoundry:** Model routing + MCP registry already on TrueFoundry.

### Portkey MCP Gateway (now Palo Alto / Prisma AIRS narrative)

- **Role:** Central registry; two-layer auth (client→Portkey, Portkey→upstream); RBAC per tool; rate limits; guardrails; full request logging; GA 2026-01.
- **vs mcproxy:** SaaS convenience (`https://mcp.portkey.ai/...`); mcproxy wins on **data residency / air-gapped** and deterministic local policy without shipping prompts to a vendor.
- **When customer picks Portkey:** Want managed OAuth and org-wide MCP inventory yesterday.

---

## Where mcproxy wins vs loses

### Wins (engine depth)

| Capability | mcproxy v1 | Typical local peer | Typical enterprise gateway |
| --- | --- | --- | --- |
| Default-deny TOML policy + arg constraints + JSON Schema | Core | Partial / YAML rules | Often ACL + rate limit |
| Canonical SHA-256 pins + `mcproxy.lock` + drift hide | Core | Session or first-list pin | Tool curation, not byte pins |
| Run taint + fingerprints + HITL approvals | Core | Some toxic-flow / session rules | Rare in gateway docs |
| Hash-chained audit + `audit verify` | Core | JSONL / event logs | Central logging |
| Red-team suite RT-01..18 in-repo | Core | Varied / absent | N/A |
| Streamable HTTP + JWT audience + session binding | Core | LaunchSafe remote path | Core for enterprise |
| Single static Rust binary, no required services | NFR-OPS-1 | Often Node/npm | Managed service |

### Loses (wrap UX / distribution)

| Gap | Who leads | mcproxy M8 direction |
| --- | --- | --- |
| One-command **wrap** of arbitrary stdio server | OpenMoat, LaunchSafe, Guardbee, AgentMesh | `mcproxy protect` (proposed) |
| **Rewrite all IDE MCP configs** | Guardbee `init`, OpenMoat `init --mcp-proxy` | `mcproxy init` + client adapters (proposed) |
| **Named security profiles** | AgentMesh, Guardbee defaults | `profile = minimal\|standard\|strict` (proposed) |
| npm `npx -y` zero-install | Most JS peers | `cargo install` / release binary + future installer |
| Non-MCP agent tools (shell, edits) | OpenMoat, Guardbee hooks, LaunchSafe firewall | Out of scope for MCP-only proxy (document clearly) |
| Hosted fleet UI / SSO registry | Portkey, TrueFoundry, Cloudflare, Gravitee | Optional future; not v1 |

---

## Strategic implication

1. **Do not compete on portal/registry first** — Cloudflare, Portkey, Gravitee, TrueFoundry own the “single org endpoint” story.
2. **Win the laptop** — Position mcproxy as the **blue team default** in front of every stdio MCP server, with profiles that map to the existing engine (not a second policy language).
3. **Ship wrap/init parity** — Without `protect` + `init`, evaluations compare README quickstarts (manual TOML + `claude mcp add`) against peers’ one-liners.
4. **Keep the proof** — Red-team green + `policy explain` + `audit verify` are the differentiation moat once UX is leveled.

---

## References (starting points)

- OpenMoat gateway: https://openmoat.dev/docs/mcp-servers/gateway/
- LaunchSafe MCP gateway: https://docs.launchsafe.com/agent-firewall/features/mcp-gateway
- Korneza Outpost: https://github.com/korneza/outpost
- Guardbee MCP security proxy: https://github.com/GuardBee/guardbee-mcp
- Microsoft AgentMesh MCP proxy: https://microsoft.github.io/agent-governance-toolkit/tutorials/policy-as-code/mcp-governance/
- rudraneel93 MCP Guardian: https://github.com/rudraneel93/mcp-guardian
- Kong MCP: https://developer.konghq.com/mcp/
- Cloudflare MCP portals: https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/
- Gravitee MCP proxy: https://documentation.gravitee.io/agent-management/build/mcp-proxies/create-an-mcp-proxy
- TrueFoundry MCP gateway: https://www.truefoundry.com/docs/ai-gateway/mcp-gateway-sdk-usage
- Portkey MCP Gateway: https://portkey.ai/docs/product/mcp-gateway