# MCP protocol facts (M0.1 verification)

Verified against published sources on 2026-12-21. Sources are linked inline.
This note backs SPEC FR-PROTO-1 / FR-PROTO-2 / FR-ING-* / FR-OBS-1 alignment; it does not amend `docs/SPEC.md`.

## 1. Protocol versions (FR-PROTO-1)

| Version | Spec index | Status |
|---|---|---|
| `2025-06-18` | https://modelcontextprotocol.io/specification/2025-06-18 | Published |
| `2025-11-25` | https://modelcontextprotocol.io/specification/2025-11-25 | Published (successor of 2025-06-18) |

**Verdict:** SPEC's supported set (`2025-06-18`, `2025-11-25`) matches the published MCP revisions. Both exist and define JSON-RPC 2.0 MCP.

### Version negotiation (lifecycle)

From both lifecycle pages
([2025-06-18](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle),
[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle)):

1. Client `initialize` MUST send a `protocolVersion` it supports (SHOULD be its latest).
2. If the server supports that version, it MUST respond with the **same** version.
3. Otherwise the server MUST respond with another version it supports (SHOULD be its latest).
4. If the client cannot use the version in the server response, it SHOULD disconnect.
5. After a successful `InitializeResult`, the client MUST send `notifications/initialized`.

Unsupported-version example error uses JSON-RPC `-32602` with `data.supported` / `data.requested`.

**mcproxy behavior:** `negotiate_protocol_version` accepts only the two SPEC versions (exact match). That is a valid subset of the published rule (server only echoes versions it supports).

### Notable 2025-11-25 deltas vs 2025-06-18

From the [2025-11-25 changelog](https://modelcontextprotocol.io/specification/2025-11-25/changelog):

- Experimental **tasks** capability (durable request tracking).
- Icons / richer `Implementation` metadata; tool/resource/prompt icons (SEP-973).
- URL-mode elicitation; sampling tool-calling params.
- Auth discovery: OIDC Discovery, Client ID Metadata Documents, incremental scope via `WWW-Authenticate`.
- Streamable HTTP: invalid `Origin` → **403**; SSE stream polling / server-initiated disconnect.
- Default JSON Schema dialect **2020-12** for MCP schemas.
- Clarification: tool input validation failures as tool-execution errors (not protocol errors) so models can self-correct.

None of these require a SPEC edit for v1: mcproxy already uses draft 2020-12 for args, and non-tools methods remain blocked unless `passthrough_methods`.

## 2. Transports and Streamable HTTP headers (FR-PROTO-2)

Sources:
[2025-06-18 transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports),
[2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

### stdio

- Newline-delimited JSON-RPC; messages MUST NOT contain embedded newlines.
- Server stdout = MCP messages only; stderr MAY be used for logging (2025-11-25 clarifies stderr is not only errors).
- Client launches server as subprocess.

### Streamable HTTP (replaces 2024-11-05 HTTP+SSE)

| Fact | Published requirement | SPEC / mcproxy |
|---|---|---|
| Single MCP endpoint | POST + GET on one path | Matches FR-PROTO-2 |
| POST body | One JSON-RPC request, notification, or response | Matches |
| POST `Accept` | MUST list `application/json` **and** `text/event-stream` | Client requirement; proxy as server returns either |
| Request response | `Content-Type: application/json` **or** `text/event-stream` | FR-PROTO-2 / M4.1 |
| Notification/response input | HTTP **202** empty body on accept | Implemented for non-requests where applicable |
| Protocol version header | Client MUST send `MCP-Protocol-Version: <version>` on subsequent HTTP requests | FR-PROTO-2 |
| Missing version header fallback | Server SHOULD assume `2025-03-26` if it cannot otherwise know | mcproxy negotiates at `initialize`; not a SPEC gap for supported pair |
| Unsupported version header | HTTP **400** | Matches |
| Session header | Assigned on `InitializeResult` response; required on later requests | FR-ING-5/6 |
| Session header spelling in docs | `Mcp-Session-Id` (2025-06-18) vs `MCP-Session-Id` (2025-11-25) | HTTP header names are case-insensitive; mcproxy uses `mcp-session-id` |
| Session charset | Visible ASCII `0x21`–`0x7E`; SHOULD be cryptographically secure | FR-ING-6 (128-bit URL-safe) |
| Unknown / terminated session | HTTP **404** | FR-ING-5 |
| Origin check | MUST validate `Origin`; 2025-11-25: invalid → **403** | Defense-in-depth; not called out as a separate FR — see decisions |
| Local bind | SHOULD bind localhost when local | Ops guidance |

## 3. Authorization (FR-ING-1..3, FR-BE-3)

Sources:
[2025-06-18 authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization),
[2025-11-25 authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization),
[RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707),
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728).

### MCP auth profile (HTTP transports)

- Authorization is OPTIONAL at the protocol level; when used over HTTP it SHOULD follow the MCP authorization spec.
- STDIO SHOULD NOT use this OAuth HTTP flow; credentials come from the environment / launcher (aligns with FR-ING-4).
- Protected MCP server = OAuth 2.1 **resource server**; client sends `Authorization: Bearer <token>` on **every** HTTP request (session never substitutes for a token) — FR-ING-7.
- **Token passthrough is forbidden:** server MUST NOT forward the inbound client token upstream; upstream calls use separately issued credentials — FR-BE-3.

### RFC 8707 (Resource Indicators)

- `resource` parameter: absolute URI, no fragment; SHOULD omit query.
- Authorization server SHOULD audience-restrict issued tokens to the indicated resource(s); JWT `aud` (or introspection) carries the restriction.
- MCP clients MUST send `resource` = canonical MCP server URI on auth and token requests.
- MCP servers MUST validate that presented tokens were issued for them as audience.

**Verdict:** SPEC FR-ING-1 (`aud` must contain the proxy's canonical `resource_uri`) matches RFC 8707 + MCP auth.

### RFC 9728 (Protected Resource Metadata)

- Metadata JSON at a `.well-known` URL derived from the resource identifier; default path suffix `oauth-protected-resource` (e.g. `GET /.well-known/oauth-protected-resource`).
- Key fields used by MCP: `resource` (REQUIRED), `authorization_servers`, `scopes_supported`, `bearer_methods_supported`.
- On **401**, resource servers use `WWW-Authenticate` with `resource_metadata="<url>"` (RFC 9728 §5.1). MCP 2025-11-25 also allows falling back to constructing the well-known URI when the header is absent (SEP-985); servers SHOULD still send the header.
- Example challenge shape:

```http
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
```

**Verdict:** SPEC FR-ING-2 matches RFC 9728 + MCP authorization discovery.

## 4. OTel GenAI / MCP semantic conventions (FR-OBS-1)

Sources (registry pages still list the attribute keys; docs note a move into the GenAI semconv repo):

- https://opentelemetry.io/docs/specs/semconv/registry/attributes/mcp/
- https://opentelemetry.io/docs/specs/semconv/registry/attributes/gen-ai/

| Attribute | Published | Used by mcproxy (FR-OBS-1) |
|---|---|---|
| `mcp.method.name` | Yes (method / notification name) | Yes |
| `mcp.session.id` | Yes | Yes |
| `mcp.protocol.version` | Yes | Not required by SPEC; optional enrichment |
| `mcp.resource.uri` | Yes (resources/* paths) | N/A while resources are blocked by default |
| `gen_ai.tool.name` | Yes | Yes |
| `mcproxy.agent_id` / `mcproxy.decision` / `mcproxy.rule_ids` / `mcproxy.taint` | Vendor attributes | Yes (SPEC-local; allowed alongside OTel) |

**Verdict:** SPEC FR-OBS-1 attribute names align with the published MCP/GenAI registries. No SPEC change needed.

## 5. Cross-check summary

| Claim in SPEC | Verified? |
|---|---|
| Speak MCP over JSON-RPC 2.0 | Yes |
| Support `2025-06-18` and `2025-11-25` | Yes — both published |
| Streamable HTTP: POST, JSON or SSE, `Mcp-Session-Id`, `MCP-Protocol-Version` | Yes |
| JWT `aud` = resource URI (RFC 8707) | Yes |
| `/.well-known/oauth-protected-resource` + `WWW-Authenticate` `resource_metadata` (RFC 9728) | Yes |
| No inbound token passthrough to backends | Yes (MCP auth MUST NOT) |
| OTel `mcp.method.name`, `gen_ai.tool.name`, `mcp.session.id` | Yes |

## 6. Informational gaps (no SPEC edit proposed for v1)

1. **Origin validation (403)** is mandatory in Streamable HTTP security warnings; SPEC does not name it as its own FR. mcproxy already requires Bearer auth on HTTP, which mitigates anonymous rebinding abuse; adding explicit Origin checks would be a hardening follow-up, not a FR-PROTO-1 blocker.
2. **`mcp.protocol.version` span attribute** is in the OTel registry but optional relative to FR-OBS-1's listed set.
3. **2025-11-25 tasks / icons / URL elicitation** are out of v1 scope (tools-focused proxy; non-tool methods default-deny).
)
