# PROGRESS

One line per entry. Update after every unit. Write here before acting on any decision.

## done
- M0.2 workspace hygiene: `#![forbid(unsafe_code)]` on mcproxy lib+bin, deny.toml, .github/workflows/ci.yml (checks.sh + cargo-deny); test crate_forbids_unsafe red then green; checks.sh green.
- M0.3 config model, strict TOML parsing (`#[serde(deny_unknown_fields)]`), secret-literal rejection (`*_env` identifier check + TOML value scan + URL userinfo check), `check-config` CLI, `examples/demo.toml`; tests `config_example_parses`, `config_unknown_key_rejected`, `config_secret_literal_rejected` red then green; checks.sh green.
- M0.4 JSON-RPC 2.0 codec (`crates/mcproxy/src/jsonrpc.rs`), line framing, strict envelope validation, SPEC §7 error codes + decision data helper; tests `jsonrpc_roundtrip_request`, `jsonrpc_rejects_invalid_version`, `jsonrpc_error_codes_match_spec` red then green; checks.sh green.
- M1.1 `mock-mcp` scriptable stdio backend (`crates/mock-mcp/src/main.rs`) supporting JSON scenarios, cursor pagination, delays, errors, env echo, and call-count mutations with `list_changed` notifications; tests `mock_lists_tools`, `mock_mutates_after_n_calls` red then green; checks.sh green.
- M1.2 Backend stdio transport (`crates/mcproxy/src/transport/stdio.rs`) with `env_clear` + `env_allow` + explicit `env`, async request/notification multiplexing, and `BackendRegistry` startup failure isolation (`crates/mcproxy/src/backend.rs`); tests `backend_stdio_initialize`, `backend_env_is_scrubbed`, `backend_start_failure_is_isolated` red then green; checks.sh green.
- M1.3 Client stdio front (`StdioServer`, `negotiate_protocol_version`, `mcproxy stdio --config <file>`) and `auth::Principal::from_stdio_config` (fail-closed when `[ingress.stdio]` missing); tests `stdio_initialize_negotiates_version`, `stdio_rejects_unknown_version`, `stdio_principal_from_config` red then green; checks.sh green.
- M1.4 Backend tool namespacing (`namespace_tool`, `split_namespaced_tool`), cursor-following `tools/list` merge + host `max_page` pagination, and default `-32601` blocking of non-tool methods (`resources/*`, `prompts/*`, `completion/*`); tests `tools_namespaced_by_backend`, `separator_in_tool_name_rejected`, `tools_list_follows_cursors`, `resources_methods_blocked_by_default` red then green; checks.sh green.
- M1.5 Concurrent `tools/call` routing, per-backend monotonic request ID remapping, `notifications/cancelled` forwarding with remapped `requestId`, and `notifications/progress` forwarding; `mock-mcp` updated with threaded delays + `report_cancelled`; tests `call_routes_to_backend`, `concurrent_ids_do_not_collide`, `cancel_forwarded_to_backend` red then green; checks.sh green.
- M2.1 Pure policy engine (`crates/mcproxy/src/policy.rs`) with `deny > approve > allow > default_deny` precedence, wildcard tool globs, `when` taint predicates, and `Decision` object; tests `default_deny_names_rule`, `deny_overrides_approve_and_allow`, `approve_overrides_allow`, `decision_is_deterministic` red then green; checks.sh green.
- M2.2 Policy argument constraints (`path_within` with percent-decode/traversal/segment-boundary checks, `host_in` with dot-boundary/scheme/userinfo/IP checks, anchored `regex`, `enum`, `max_len`, `min`/`max`, `forbid`, and closest-failure reporting); tests `path_within_blocks_traversal`, `path_within_segment_boundary`, `host_in_suffix_on_dot_boundary`, `host_in_rejects_userinfo_and_ip`, `scalar_constraints_enforced` red then green; checks.sh green.
- M2.3 JSON Schema draft 2020-12 arg validation (`validate_tool_args` via `jsonschema`, rejecting invalid args with `-32602` before reaching backends), risk-class tightening (`effective_risk_class`), and principal-filtered `tools/list` (`can_list_tool`); tests `invalid_args_never_reach_backend`, `annotations_only_tighten`, `tools_list_filtered_by_principal` red then green; checks.sh green.
- M2.4 Wired policy evaluation into `StdioServer::handle_tools_call` (`-32002` deny / `-32003` fail-closed approve), added `mcproxy policy explain` CLI, and added 200-rule criterion bench `benches/policy_eval.rs`; tests `policy_explain_prints_rule_ids`, `policy_eval` red then green; checks.sh green.
- M3.1 Canonical JSON serializer (`canonical_json`, `canonical_tool_metadata`, `canonical_tool_json`) and SHA-256 tool pinning (`pin_hash`, `sha256_hex`) in `crates/mcproxy/src/pin.rs`; tests `canonical_json_key_order_independent`, `pin_hash_changes_on_description_edit` red then green; checks.sh green.
- M3.2 `Lockfile` (`mcproxy.lock` TOML persistence), `FieldDiff`/`diff_tool_metadata`, and `check_tool_pin` for `locked`/`tofu`/`audit` modes; tests `lockfile_roundtrip`, `tofu_pins_first_sighting`, `locked_hides_unpinned_tool` red then green; checks.sh green.
- M3.3 Wired `Lockfile` into `StdioServer::with_lockfile`: serves pinned canonical metadata on `tools/list`, enforces pin check on every `tools/call` (`-32001 tool_drift`/`tool_unpinned`), and re-fetches + re-checks pins on `notifications/tools/list_changed` (forwarding only when host-visible list changes); tests `drift_hides_tool_and_rejects_call`, `host_sees_pinned_metadata`, `list_changed_triggers_recheck` red then green; checks.sh green.
- M3.4 Deterministic metadata scanner (`crates/mcproxy/src/scan.rs`): instruction phrases, hidden Unicode (zero-width/bidi/tag), tool shadowing, sensitive references, URLs, encoded blobs, length cap, and `should_block` (`high`/`medium`/`never`); tests `scan_flags_instruction_phrases`, `scan_flags_hidden_unicode`, `scan_flags_tool_shadowing`, `scan_block_on_threshold` red then green; checks.sh green.
- M3.5 `mcproxy pins` CLI (`list`, `diff`, `approve`, `approve-all`, `revoke`) with metadata scan findings and `--yes` gate on high-severity findings; tests `pins_approve_requires_yes_on_high`, `pins_diff_shows_field_changes` red then green; checks.sh green.
- M4.1 Streamable HTTP front (`crates/mcproxy/src/transport/http.rs`, `POST /mcp`, JSON and SSE responses, `MCP-Protocol-Version` header, 4 MiB `DefaultBodyLimit` → 413); tests `http_post_json_response`, `http_sse_response`, `http_body_limit_413` red then green; checks.sh green.
- M4.2 JWT validation (`auth::JwtValidator` with HS256 + JWKS caching, RFC 8707 `aud` binding, 60 s leeway, `azp`/`client_id`/`sub` principal, unknown agent → 403), RFC 9728 `/.well-known/oauth-protected-resource`, `WWW-Authenticate: Bearer resource_metadata="..."` on 401, and per-request auth; tests `jwt_wrong_audience_401`, `jwt_expired_401`, `unauthorized_has_resource_metadata`, `unknown_agent_403`, `every_request_reauthenticated` red then green; checks.sh green.
- M4.3 128-bit random URL-safe `Mcp-Session-Id` (`generate_session_id`) bound to creating `Principal`, returning 404 on unknown or foreign session; tests `session_bound_to_principal`, `session_ids_are_random` red then green; checks.sh green.
- M4.4 Streamable HTTP backend client (`HttpBackendClient`) + `BackendCredentialProvider` (`none`, `bearer_env`, cached `oauth_client_credentials`), unified `BackendClient` enum, and `HttpServer` `tools/list`+`tools/call` routing (never forwarding inbound `Authorization`); tests `inbound_token_never_forwarded`, `client_credentials_token_cached` red then green; checks.sh green.
- M4.5 Dev-only `mcproxy token mint --dev` (refuses without `--dev` or HS256 key) and `mcproxy serve` CLI; test `token_mint_requires_dev_flag` red then green; checks.sh green.
- M5.1 Run taint state (`taint::TaintTracker` with `Untrusted`/`Sensitive` labels, idle TTL expiration, operator clear) and `attach_taint_meta` (`_meta["mcproxy/taint"]`); tests `untrusted_output_taints_run`, `run_taint_expires`, `result_meta_carries_taint` red then green; checks.sh green.
- M5.2 Normalized 32-char rolling content fingerprints (stride 8 on output, stride 1 on args) with bounded-LRU eviction (`BoundedFingerprintLru`, `TaintTracker::check_args`); tests `fingerprint_matches_copied_text`, `fingerprint_ignores_unrelated_text`, `fingerprints_bounded_lru` red then green; checks.sh green.
- M5.3 Default taint policy (`apply_taint_policy`: `taint_sensitive_egress` deny, `taint_untrusted_sink` approve, `taint_untrusted_content_to_sink` approve, strictly monotonic tightening); tests `sensitive_to_egress_denied`, `untrusted_run_sink_needs_approval`, `taint_never_loosens` red then green; checks.sh green.
- M5.4 Untrusted backend output scanning and spotlighting (`scan::process_tool_output`: strips hidden Unicode and wraps text in `<untrusted-tool-output source="...">...</untrusted-tool-output>` only when `spotlight = true`); tests `untrusted_output_scanned`, `spotlight_wraps_and_strips` red then green; checks.sh green.

## current
- next: M5.5 (M0.1 is manual, left for a human)

## decisions
- M0.2: crate_forbids_unsafe reads src/lib.rs and src/main.rs and asserts the attribute precedes any item (source check; compiler enforces the forbid itself).
- M0.2: forbid applied to crate `mcproxy` only, per NFR-SEC-2 wording; mock-mcp left unchanged.
- M0.2: cargo-deny runs in CI only via EmbarkStudios/cargo-deny-action@v2 (`check advisories licenses`); it is a CI tool, not a crate dependency. Not installed locally, so deny.toml is unverified until the first CI run.
- M0.3: added SPEC §10 crates `clap`, `humantime-serde`, `serde`, `serde_json`, `thiserror`, `toml` to `crates/mcproxy/Cargo.toml`; created `examples/demo.toml` matching SPEC §8 as the fixture for `config_example_parses`.
- M0.3: `*_env` fields require valid `[A-Za-z_][A-Za-z0-9_]*` identifiers and reject known secret prefixes; non-`*_env` strings are scanned for secret literals and HTTP URLs reject embedded userinfo.
- M0.4: `jsonrpc::decode_value` rejects batch arrays, non-`"2.0"` versions, null request IDs, non-structured `params`, and responses with both or neither `result`/`error`; `ErrorObject::with_decision` populates `data.{decision_id, rule_ids}` per SPEC §7.

## dead_ends
- Running cargo directly in this session needs approval; used `bash harness/checks.sh` for red and green runs instead.

## blocked
-

## last_commit
- unit M5.4: untrusted output scanning and spotlighting
