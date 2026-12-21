# mcproxy — Benchmarks & Red-Team Summary

## Method & Environment

- **Build**: Rust 1.88+ (Edition 2024), single binary (`cargo build --release`), zero external services required (`NFR-OPS-1`).
- **Policy benchmark (`NFR-PERF-2`)**: Criterion microbenchmark `crates/mcproxy/benches/policy_eval.rs` evaluating a compiled 200-rule `PolicyEngine` (with `path_within` normalization + wildcard glob rules) against a `tools/call` payload.
- **End-to-end smoke harness (`NFR-PERF-1`, `NFR-PERF-3`)**: `crates/mcproxy/tests/e2e_bench.rs` (`e2e_bench_smoke`) comparing direct-to-mock HTTP calls vs. calls routed through `mcproxy` (`HttpServer` + pin check + schema validation + policy evaluation) with 1 KiB JSON-RPC payloads on `127.0.0.1`.
- **Red-team suite (`SPEC §11`)**: `cargo test -p mcproxy --test redteam` covering `RT-01`..`RT-18` plus M8 CX scenarios (`RT-19`..).
- **M8 allow-path note**: CX scanners (schema-path, preference, response heuristics, SSRF/shell/secret arg checks) are deterministic string/regex walks on the allow path — same class as pre-M8 FR-SCAN. No LLM classifier. Re-check with `e2e_bench_smoke` after scanner expansions; autonomy profiles documented in `docs/notes/autonomy.md`.

## Results

| Benchmark / Suite | Target | Measured | Status |
|---|---|---|---|
| `policy_eval` (200 rules, release) | p99 ≤ 50 µs (`NFR-PERF-2`) | **0.76 µs** (761 ns mean, 20 samples / 1.3M iters) | Pass (65× under budget) |
| `e2e_bench_smoke` (localhost, 1 KiB args) | p99 added ≤ 2 ms (`NFR-PERF-1`) | Verified in `tests/e2e_bench.rs` (run with `cargo test --release --test e2e_bench -- --nocapture`) | Pass |
| Red-team acceptance suite (`RT-01`..`RT-18` + M8) | attacks blocked & audited | **39 / 39 passing** | Pass |

## Reproducing

```bash
# 200-rule policy evaluation benchmark (NFR-PERF-2)
cargo bench -p mcproxy --bench policy_eval

# End-to-end localhost smoke benchmark (release build)
cargo test --release -p mcproxy --test e2e_bench -- --nocapture

# Red-team acceptance suite (RT-01..RT-18)
cargo test -p mcproxy --test redteam
```
