//! Streamable HTTP client front (FR-PROTO-2, FR-ING-*).

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::post;
use serde_json::{Value, json};

use crate::backend::BackendRegistry;
use crate::config::Config;
use crate::jsonrpc::{self, ErrorObject, Message, Request, Response, codes};
use crate::policy::{PolicyCompileError, PolicyEngine};
use crate::transport::stdio::{SUPPORTED_PROTOCOL_VERSIONS, negotiate_protocol_version};

/// Maximum allowed HTTP request body size (4 MiB per SPEC §7).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Errors encountered while initializing `HttpServer`.
#[derive(Debug, thiserror::Error)]
pub enum HttpInitError {
    #[error(transparent)]
    Policy(#[from] PolicyCompileError),
}

struct HttpState {
    _config: Config,
    _registry: Arc<BackendRegistry>,
    _policy: PolicyEngine,
}

/// Streamable HTTP MCP proxy server.
pub struct HttpServer {
    state: Arc<HttpState>,
}

impl HttpServer {
    /// Build an `HttpServer` from validated config and start configured backends.
    pub async fn new(config: Config) -> Result<Self, HttpInitError> {
        let policy = PolicyEngine::from_config(&config)?;
        let registry = Arc::new(BackendRegistry::start(&config.backends).await);
        Ok(Self {
            state: Arc::new(HttpState {
                _config: config,
                _registry: registry,
                _policy: policy,
            }),
        })
    }

    /// Build the Axum `Router` with 4 MiB body limit on `POST /mcp`.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/mcp", post(handle_mcp_post))
            .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
            .with_state(Arc::clone(&self.state))
    }
}

async fn handle_mcp_post(
    State(_state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    let text = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return rpc_error_http(
                None,
                ErrorObject::new(codes::PARSE_ERROR, "request body must be valid UTF-8", None),
                false,
            );
        }
    };

    let wants_sse = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/event-stream") && !a.contains("application/json"));

    let msg = match jsonrpc::decode_str(text) {
        Ok(m) => m,
        Err(e) => {
            return rpc_error_http(
                None,
                ErrorObject::new(e.code(), e.to_string(), None),
                wants_sse,
            );
        }
    };

    match msg {
        Message::Notification(_) => StatusCode::ACCEPTED.into_response(),
        Message::Response(_) => rpc_error_http(
            None,
            ErrorObject::new(
                codes::INVALID_REQUEST,
                "client must send requests or notifications",
                None,
            ),
            wants_sse,
        ),
        Message::Request(req) => {
            let resp = dispatch_http_request(req);
            rpc_response_http(resp, wants_sse)
        }
    }
}

fn dispatch_http_request(req: Request) -> Response {
    match req.method.as_str() {
        "initialize" => {
            let requested = req
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let Some(version) = requested.and_then(negotiate_protocol_version) else {
                return Response::error(
                    Some(req.id),
                    ErrorObject::new(
                        codes::INVALID_PARAMS,
                        format!(
                            "unsupported protocolVersion (supported: {})",
                            SUPPORTED_PROTOCOL_VERSIONS.join(", ")
                        ),
                        None,
                    ),
                );
            };
            Response::ok(
                req.id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": { "listChanged": true }
                    },
                    "serverInfo": {
                        "name": "mcproxy",
                        "version": crate::VERSION
                    }
                }),
            )
        }
        "ping" => Response::ok(req.id, json!({})),
        other => Response::error(
            Some(req.id),
            ErrorObject::new(
                codes::METHOD_NOT_FOUND,
                format!("method not found: {other}"),
                None,
            ),
        ),
    }
}

fn rpc_error_http(
    id: Option<jsonrpc::RequestId>,
    err: ErrorObject,
    wants_sse: bool,
) -> HttpResponse {
    rpc_response_http(Response::error(id, err), wants_sse)
}

fn rpc_response_http(resp: Response, wants_sse: bool) -> HttpResponse {
    let payload = jsonrpc::encode_str(&Message::Response(resp)).unwrap_or_else(|_| "{}".into());
    let mut headers = HeaderMap::new();
    headers.insert(
        "mcp-protocol-version",
        HeaderValue::from_static(SUPPORTED_PROTOCOL_VERSIONS[0]),
    );
    if wants_sse {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        let sse = format!("event: message\ndata: {payload}\n\n");
        (StatusCode::OK, headers, sse).into_response()
    } else {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        (StatusCode::OK, headers, payload).into_response()
    }
}
