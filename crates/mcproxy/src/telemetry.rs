//! Tracing spans (OTel GenAI/MCP semconv), W3C traceparent propagation, and OTLP export (FR-OBS-1, FR-OBS-2).

use axum::http::HeaderMap;
use rand::Rng;
use serde_json::{Value, json};
use tracing::{Span, info_span};

/// Parsed W3C `traceparent` context (`00-<trace_id>-<span_id>-<flags>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub flags: u8,
}

impl TraceContext {
    /// Generate a fresh random W3C trace context.
    pub fn generate() -> Self {
        Self {
            trace_id: random_hex(16),
            span_id: random_hex(8),
            flags: 1,
        }
    }

    /// Format a child `traceparent` header preserving `trace_id` with a fresh child `span_id`.
    pub fn child_traceparent(&self) -> String {
        let child_span = random_hex(8);
        format!("00-{}-{}-{:02x}", self.trace_id, child_span, self.flags)
    }

    /// Format this context as a W3C `traceparent` header value.
    pub fn to_traceparent(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.span_id, self.flags)
    }
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    if bytes.iter().all(|&b| b == 0) {
        bytes[num_bytes - 1] = 1;
    }
    hex::encode(bytes)
}

/// Parse and validate a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
pub fn parse_traceparent(raw: &str) -> Option<TraceContext> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() != 4 || parts[0] != "00" {
        return None;
    }
    let trace_id = parts[1].to_ascii_lowercase();
    let span_id = parts[2].to_ascii_lowercase();
    if trace_id.len() != 32
        || span_id.len() != 16
        || !trace_id.chars().all(|c| c.is_ascii_hexdigit())
        || !span_id.chars().all(|c| c.is_ascii_hexdigit())
        || trace_id.chars().all(|c| c == '0')
        || span_id.chars().all(|c| c == '0')
    {
        return None;
    }
    let flags = u8::from_str_radix(parts[3], 16).ok()?;
    Some(TraceContext {
        trace_id,
        span_id,
        flags,
    })
}

/// Extract W3C `traceparent` from inbound HTTP headers or JSON-RPC `params._meta.traceparent`,
/// generating a fresh trace context if neither is present (FR-OBS-2).
pub fn extract_trace_context(headers: Option<&HeaderMap>, params: Option<&Value>) -> TraceContext {
    if let Some(h) = headers
        && let Some(raw) = h.get("traceparent").and_then(|v| v.to_str().ok())
        && let Some(ctx) = parse_traceparent(raw)
    {
        return ctx;
    }
    if let Some(p) = params
        && let Some(raw) = p
            .get("_meta")
            .and_then(|m| m.get("traceparent"))
            .and_then(Value::as_str)
        && let Some(ctx) = parse_traceparent(raw)
    {
        return ctx;
    }
    TraceContext::generate()
}

/// Create a per-request `tracing::Span` carrying OTel MCP/GenAI and mcproxy attributes (FR-OBS-1).
pub fn request_span(
    method: &str,
    tool: Option<&str>,
    session_id: Option<&str>,
    agent_id: &str,
    trace_id: &str,
) -> Span {
    info_span!(
        "mcproxy.request",
        "mcp.method.name" = method,
        "gen_ai.tool.name" = tool.unwrap_or(""),
        "mcp.session.id" = session_id.unwrap_or(""),
        "mcproxy.agent_id" = agent_id,
        "mcproxy.decision" = tracing::field::Empty,
        "mcproxy.rule_ids" = tracing::field::Empty,
        "mcproxy.taint" = tracing::field::Empty,
        "trace_id" = trace_id,
    )
}

/// Record policy/taint decision attributes onto an active request span (FR-OBS-1).
pub fn record_decision_on_span(span: &Span, decision: &str, rule_ids: &[String], taint: &[String]) {
    span.record("mcproxy.decision", decision);
    span.record("mcproxy.rule_ids", rule_ids.join(",").as_str());
    span.record("mcproxy.taint", taint.join(",").as_str());
}

/// Export a minimal OTLP/HTTP JSON span payload when `[telemetry.otlp] endpoint` is configured (FR-OBS-2).
pub async fn export_otlp_span(
    endpoint: &str,
    trace_ctx: &TraceContext,
    method: &str,
    tool: Option<&str>,
    decision: &str,
) {
    let url = format!("{}/v1/traces", endpoint.trim_end_matches('/'));
    let payload = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "mcproxy" } }
                ]
            },
            "scopeSpans": [{
                "spans": [{
                    "traceId": trace_ctx.trace_id,
                    "spanId": trace_ctx.span_id,
                    "name": "mcproxy.request",
                    "attributes": [
                        { "key": "mcp.method.name", "value": { "stringValue": method } },
                        { "key": "gen_ai.tool.name", "value": { "stringValue": tool.unwrap_or("") } },
                        { "key": "mcproxy.decision", "value": { "stringValue": decision } }
                    ]
                }]
            }]
        }]
    });
    let _ = reqwest::Client::new().post(url).json(&payload).send().await;
}
