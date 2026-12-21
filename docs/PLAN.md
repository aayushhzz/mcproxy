# mcproxy — Spec-driven development plan

Source of truth: `docs/SPEC.md`. This plan turns every requirement into ordered, test-first units.
`harness/spec_trace.py` (run by `harness/checks.sh`) enforces three rules on this file:

1. Every `FR-*`/`NFR-*` in the spec is claimed by at least one unit, and every id here exists in the spec.
2. Test names are unique across the plan.
3. A unit may be ticked `[x]` only when every test it names exists as `fn <name>` in the code
   (`manual` units are ticked by a human).

Unit line format (do not change; the gate parses it):
`- [ ] <id> <title> | reqs: <ids, comma-separated> | tests: <fn names, comma-separated, or manual>`

## How each unit is built (the loop)

1. **Read** the unit's requirements in `docs/SPEC.md`. If anything is ambiguous, stop and write the question in
   `harness/PROGRESS.md` → `blocked`. Never guess a spec; `docs/SPEC.md` edits need human approval.
2. **Red.** Write the named tests first. Run them; they must fail for the right reason.
3. **Green.** Write the least code that passes them. Only dependencies listed in SPEC §10.
4. **Gate.** `bash harness/checks.sh` (fmt, clippy `-D warnings`, check, tests, build, spec trace) must be green.
5. **Record.** Tick the unit, update `harness/PROGRESS.md`, commit `unit <id>: <summary>`.
6. **Milestone review.** After the last unit of a milestone, run the milestone's demo check below and a code review
   (`/code-review`), fix findings as a new unit if they change behavior.

Spec changes found mid-build: write the proposed change and reason under `decisions` in `harness/PROGRESS.md`,
stop, and let a human edit the spec. Then add or adjust units here.

## Size and order

Sizes are relative effort (S ≈ a sitting, M ≈ a day, L ≈ several days of focused work). Rough total for v1:
4–6 weeks part-time. Milestones are ordered so every milestone ends with something that runs.

| Milestone | What you can show at the end | Size |
|---|---|---|
| M0 Foundations | config validates, JSON-RPC codec, protocol facts verified | S |
| M1 Pass-through proxy | Claude Code → mcproxy (stdio) → 2 backends, namespaced tools | M |
| M2 Policy | per-agent allow/deny/approve with path and host constraints, `policy explain` | M |
| M3 Pinning & scanning | rug pulls and poisoned tools blocked, `mcproxy.lock` | M |
| M4 HTTP & identity | Streamable HTTP with JWT audience binding, no token passthrough | L |
| M5 Taint, HITL, limits | exfiltration blocked, approvals CLI, loops and dead backends contained | L |
| M6 Audit & observability | hash-chained audit, OTel traces in Jaeger, Prometheus metrics | M |
| M7 Red team, bench, ship | RT-01..18 green, benchmark report, README, demo | M |
| M8 Zero-config adoption | `protect`, `init`, profiles, release installer | M |

**MVP cut** (if you need something showable early): M0, M1, M2, M3, M5.1–M5.5, M6.1, and RT-01, 02, 04, 05, 06.
That is a stdio-only proxy with policy, pinning, taint and approvals — the core story without HTTP auth.

## M0 Foundations

- [x] M0.1 Verify protocol facts against official docs (MCP versions, Streamable HTTP headers, auth spec, RFC 8707/9728, OTel MCP semconv) into docs/notes/protocol.md | reqs: FR-PROTO-1 | tests: manual
- [x] M0.2 Workspace hygiene: forbid unsafe, cargo-deny config, CI workflow running harness/checks.sh | reqs: NFR-SEC-2, NFR-SEC-4 | tests: crate_forbids_unsafe
- [x] M0.3 Config model, strict TOML parsing, check-config command | reqs: FR-CFG-1, FR-CFG-2 | tests: config_example_parses, config_unknown_key_rejected, config_secret_literal_rejected
- [x] M0.4 JSON-RPC 2.0 codec and error codes | reqs: FR-PROTO-4 | tests: jsonrpc_roundtrip_request, jsonrpc_rejects_invalid_version, jsonrpc_error_codes_match_spec

## M1 Pass-through proxy

- [x] M1.1 mock-mcp: scriptable stdio backend (tools, scripted mutations, delays, errors) | reqs: FR-PROTO-3 | tests: mock_lists_tools, mock_mutates_after_n_calls
- [x] M1.2 Backend stdio transport, clean env, isolated startup failures | reqs: FR-PROTO-3, FR-BE-4, FR-BE-5 | tests: backend_stdio_initialize, backend_env_is_scrubbed, backend_start_failure_is_isolated
- [x] M1.3 Client stdio front, initialize and version negotiation, config principal | reqs: FR-PROTO-1, FR-PROTO-2, FR-ING-4 | tests: stdio_initialize_negotiates_version, stdio_rejects_unknown_version, stdio_principal_from_config
- [x] M1.4 Backend registry, namespacing, pagination, blocked non-tool methods | reqs: FR-BE-1, FR-BE-2, FR-PROTO-6, FR-PROTO-7 | tests: tools_namespaced_by_backend, separator_in_tool_name_rejected, tools_list_follows_cursors, resources_methods_blocked_by_default
- [x] M1.5 tools/call routing, id remapping, cancel and progress forwarding | reqs: FR-PROTO-5 | tests: call_routes_to_backend, concurrent_ids_do_not_collide, cancel_forwarded_to_backend

Demo check: `claude mcp add mcproxy -- mcproxy stdio --config examples/demo.toml`; Claude Code lists `fs__*` and `web__*`.

## M2 Policy

- [x] M2.1 Rule model, deny > approve > allow combination, decision object, purity | reqs: FR-POL-1, FR-POL-2, FR-POL-7, FR-POL-8 | tests: default_deny_names_rule, deny_overrides_approve_and_allow, approve_overrides_allow, decision_is_deterministic
- [x] M2.2 Argument constraints: path_within, host_in, regex, enum, max_len, min/max, forbid | reqs: FR-POL-3 | tests: path_within_blocks_traversal, path_within_segment_boundary, host_in_suffix_on_dot_boundary, host_in_rejects_userinfo_and_ip, scalar_constraints_enforced
- [x] M2.3 Schema validation of args, risk classes (hints only tighten), filtered tools/list | reqs: FR-POL-4, FR-POL-5, FR-POL-6 | tests: invalid_args_never_reach_backend, annotations_only_tighten, tools_list_filtered_by_principal
- [x] M2.4 Wire policy into the pipeline, `policy explain`, criterion bench | reqs: FR-CFG-4, NFR-PERF-2 | tests: policy_explain_prints_rule_ids, policy_eval

Demo check: `mcproxy policy explain` shows `default_deny` for traversal and the matching rule id for an allowed read.

## M3 Pinning and scanning

- [x] M3.1 Canonical JSON and SHA-256 pins | reqs: FR-PIN-1 | tests: canonical_json_key_order_independent, pin_hash_changes_on_description_edit
- [x] M3.2 mcproxy.lock and pin modes locked/tofu/audit | reqs: FR-PIN-2, FR-PIN-3, FR-PIN-6 | tests: lockfile_roundtrip, tofu_pins_first_sighting, locked_hides_unpinned_tool
- [x] M3.3 Drift enforcement, serve pinned metadata, list_changed re-check | reqs: FR-PIN-4, FR-PIN-5, FR-PIN-8, FR-BE-6 | tests: drift_hides_tool_and_rejects_call, host_sees_pinned_metadata, list_changed_triggers_recheck
- [x] M3.4 Metadata scanner rules and block_on threshold | reqs: FR-SCAN-1, FR-SCAN-2 | tests: scan_flags_instruction_phrases, scan_flags_hidden_unicode, scan_flags_tool_shadowing, scan_block_on_threshold
- [x] M3.5 pins CLI: list, diff, approve (with --yes on high findings), revoke | reqs: FR-PIN-7 | tests: pins_approve_requires_yes_on_high, pins_diff_shows_field_changes

Demo check: flip a mock tool's description; the host's tool list drops it and the audit shows `schema_drift`.

## M4 HTTP ingress and identity

- [x] M4.1 Streamable HTTP front: JSON and SSE responses, body limit | reqs: FR-PROTO-2 | tests: http_post_json_response, http_sse_response, http_body_limit_413
- [x] M4.2 JWT validation (HS256 dev, JWKS), audience binding, RFC 9728 metadata, per-request auth | reqs: FR-ING-1, FR-ING-2, FR-ING-3, FR-ING-7 | tests: jwt_wrong_audience_401, jwt_expired_401, unauthorized_has_resource_metadata, unknown_agent_403, every_request_reauthenticated
- [x] M4.3 Sessions bound to principals, random ids | reqs: FR-ING-5, FR-ING-6 | tests: session_bound_to_principal, session_ids_are_random
- [x] M4.4 HTTP backend transport and backend credentials, no passthrough | reqs: FR-BE-3 | tests: inbound_token_never_forwarded, client_credentials_token_cached
- [x] M4.5 Dev-only `token mint` | reqs: FR-CFG-4 | tests: token_mint_requires_dev_flag

Demo check: curl with a wrong-audience token gets 401 with `resource_metadata`; a right token lists tools.

## M5 Taint, HITL and limits

- [x] M5.1 Run state, taint labels, TTL, `_meta` taint on results | reqs: FR-TNT-1, FR-TNT-6, FR-TNT-7 | tests: untrusted_output_taints_run, run_taint_expires, result_meta_carries_taint
- [x] M5.2 Content fingerprints with bounded LRU | reqs: FR-TNT-2, FR-TNT-3 | tests: fingerprint_matches_copied_text, fingerprint_ignores_unrelated_text, fingerprints_bounded_lru
- [x] M5.3 Default taint policy, taint only tightens | reqs: FR-TNT-4, FR-TNT-5 | tests: sensitive_to_egress_denied, untrusted_run_sink_needs_approval, taint_never_loosens
- [x] M5.4 Output scanning and spotlighting for untrusted backends | reqs: FR-SCAN-3 | tests: untrusted_output_scanned, spotlight_wraps_and_strips
- [x] M5.5 Approval queue, blocking with progress, admin API and CLI | reqs: FR-HITL-1, FR-HITL-2, FR-HITL-3, FR-HITL-6 | tests: approval_blocks_until_decided, approval_timeout_denies, admin_rejects_mcp_token
- [x] M5.6 Single-use, args-bound approvals and run-scoped remember | reqs: FR-HITL-4, FR-HITL-5 | tests: approval_single_use, approval_bound_to_args, remember_run_scoped
- [x] M5.7 Rate limits, run budgets, loop detection | reqs: FR-LIM-1, FR-LIM-2, FR-LIM-3 | tests: rate_limit_retry_after, budget_exhausted_blocks_run, loop_detected_after_threshold
- [x] M5.8 Timeouts with cancel, circuit breakers, result size cap | reqs: FR-LIM-4, FR-LIM-5, FR-LIM-6, NFR-REL-1 | tests: timeout_sends_cancel, breaker_opens_and_half_opens, oversized_result_rejected, failing_backend_isolated

Demo check: fetch an injected page, then try `web__http_post`; the call waits; `mcproxy approvals deny` ends it.

## M6 Audit and observability

- [x] M6.1 Hash-chained audit sink, rotation, verify, fail closed | reqs: FR-AUD-1, FR-AUD-2, FR-AUD-4 | tests: audit_record_has_required_fields, audit_verify_detects_edit, audit_failure_fails_closed, audit_rotation_links_chain
- [x] M6.2 Redaction everywhere | reqs: FR-AUD-3, NFR-SEC-3 | tests: secrets_absent_from_audit_logs_spans
- [x] M6.3 Tracing spans, OTLP export, traceparent propagation | reqs: FR-OBS-1, FR-OBS-2 | tests: spans_have_decision_attributes, traceparent_propagated
- [x] M6.4 Prometheus metrics, /health, /ready | reqs: FR-OBS-3, FR-OBS-4 | tests: metrics_exposes_required_series, ready_reflects_backends
- [x] M6.5 Hot reload, graceful shutdown, fail-closed internals | reqs: FR-CFG-3, NFR-REL-2, NFR-SEC-1 | tests: reload_swaps_policy_atomically, bad_reload_keeps_old_config, graceful_shutdown_drains, internal_error_fails_closed

Demo check: docker compose up; one blocked call shows as a red span in Jaeger and a `blocked_total` bump.

## M7 Red team, benchmarks, ship

- [x] M7.1 mock-mcp scenario packs for every red-team case | reqs: FR-PROTO-3 | tests: mock_scenarios_load
- [x] M7.2 Red-team suite part 1: metadata and scope (RT-01..05, RT-13, RT-16) | reqs: FR-PIN-4, FR-SCAN-1, FR-POL-3 | tests: rt_01_rug_pull, rt_02_tool_poisoning, rt_03_tool_shadowing, rt_04_path_traversal, rt_05_scope_escalation, rt_13_schema_invalid_args, rt_16_unpinned_tool_added
- [x] M7.3 Red-team suite part 2: flows and identity (RT-06..09, RT-14, RT-17, RT-18) | reqs: FR-TNT-4, FR-ING-1, FR-ING-5, FR-HITL-4, FR-HITL-6, NFR-SEC-3 | tests: rt_06_untrusted_to_egress, rt_07_sensitive_exfiltration, rt_08_token_passthrough_and_audience, rt_09_session_hijack, rt_14_approval_replay, rt_17_secret_redaction, rt_18_agent_cannot_approve
- [x] M7.4 Red-team suite part 3: availability and audit (RT-10..12, RT-15) | reqs: FR-LIM-3, FR-LIM-5, FR-LIM-6, FR-AUD-2 | tests: rt_10_runaway_loop, rt_11_slow_failing_backend, rt_12_oversized_result, rt_15_audit_tamper
- [x] M7.5 End-to-end benchmark harness and docs/BENCHMARKS.md | reqs: NFR-PERF-1, NFR-PERF-3, NFR-OPS-1 | tests: e2e_bench_smoke
- [x] M7.6 README, examples, docker-compose, Grafana JSON, coverage report in CI | reqs: NFR-QA-1 | tests: example_configs_validate
- [ ] M7.7 Record the 2-minute demo (RT-01 and RT-06) | reqs: NFR-OPS-1 | tests: manual

## M8 Zero-config adoption

- [x] M8.1 Security profiles and path traversal guard | reqs: FR-CFG-5 | tests: profile_standard_allows_read_tool_without_custom_rules, profile_standard_holds_egress_for_approval, profile_standard_denies_path_traversal
- [x] M8.2 `mcproxy protect` single-backend stdio wrap | reqs: FR-WRAP-1 | tests: protect_wraps_stdio_backend_and_allows_read
- [x] M8.3 `mcproxy init` client import and rewrite | reqs: FR-WRAP-2, FR-WRAP-3 | tests: init_imports_stdio_server_and_rewrites_client
- [x] M8.4 Release workflow and install script | reqs: NFR-OPS-2 | tests: install_script_points_at_github_releases, release_workflow_lists_linux_arm64

## M9 CX Guardrails

- [x] M9.0 Land SPEC/PLAN CX deltas (autonomy, fatigue, RT-19+) | reqs: FR-POL-9, FR-HITL-7 | tests: manual
- [x] M9.1 Schema-path scan + preference_manipulation | reqs: FR-SCAN-1, FR-SCAN-2 | tests: rt_19_schema_field_poison, rt_20_preference_bias, scan_flags_preference_manipulation, scan_schema_path_attribution
- [x] M9.2 Response UI/FE heuristics + sink tighten | reqs: FR-SCAN-3, FR-TNT-4 | tests: rt_22_user_impersonation_response, rt_23_false_error_response
- [x] M9.3 Puppet + tool-transfer composition | reqs: FR-TNT-8 | tests: rt_21_puppet, rt_24_tool_transfer
- [x] M9.4 OOS secrets, shell metachar, SSRF blocklist | reqs: FR-POL-3 | tests: rt_25_oos_param, rt_26_shell_metachar, rt_27_ssrf_blocklist
- [x] M9.5 Autonomy automated/supervised + approval fatigue + risk-drift | reqs: FR-POL-9, FR-HITL-7, FR-HITL-9 | tests: rt_28_approval_fatigue, rt_32_goal_drift, rt_28b_automated_no_hitl_wait
- [x] M9.6 Shadow backend + unavailable/deny UX | reqs: FR-BE-7, FR-POL-7 | tests: rt_29_undeclared_backend, rt_18b_tool_unavailable_shape, rt_19b_deny_reason_plain
- [x] M9.7 Aggregation exfil | reqs: FR-TNT-9 | tests: rt_31_aggregation_exfil
- [x] M9.8 Backend TLS cert pin | reqs: FR-BE-7 | tests: rt_30_backend_cert_pin
- [x] M9.9 Mixed attacks + approval context + canary | reqs: FR-HITL-8, FR-SCAN-1, FR-SCAN-3 | tests: rt_34_mixed_pm_ui, rt_35_mixed_pi_fe, rt_17b_approval_context_fields, rt_20b_canary_exfil_demo
- [x] M9.10 Allow-path bench note + autonomy docs | reqs: NFR-PERF-1, FR-POL-9 | tests: e2e_bench_m8_scanners_smoke
