//! Streamable HTTP client front with JWT auth and RFC 9728 metadata (FR-PROTO-2, FR-ING-*).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::{get, post};
use rand::Rng;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::auth::{AuthError, JwtValidator, Principal};
use crate::backend::BackendRegistry;
use crate::config::Config;
use crate::jsonrpc::{self, ErrorObject, Message, Request, Response, ResponsePayload, codes};
use crate::policy::{PolicyCompileError, PolicyEngine};
use crate::transport::stdio::{SUPPORTED_PROTOCOL_VERSIONS, negotiate_protocol_version};

/// Maximum allowed HTTP request body size (4 MiB per SPEC §7).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Generate a 128-bit random, URL-safe MCP session ID (FR-ING-6).
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Errors encountered while initializing `HttpServer`.
#[derive(Debug, thiserror::Error)]
pub enum HttpInitError {
    #[error(transparent)]
    Policy(#[from] PolicyCompileError),
    #[error(transparent)]
    Auth(#[from] AuthError),
}

struct HttpState {
    config: Config,
    jwt: Option<JwtValidator>,
    sessions: Mutex<HashMap<String, Principal>>,
    _registry: Arc<BackendRegistry>,
    _policy: PolicyEngine,
}

/// Streamable HTTP MCP proxy server.
pub struct HttpServer {
    state: Arc<HttpState>,
}

impl HttpServer {
    /// Build an `HttpServer` from validated config, reading HS256 key from env if configured.
    pub async fn new(config: Config) -> Result<Self, HttpInitError> {
        Self::new_with_hs256_secret(config, None).await
    }

    /// Build an `HttpServer` with an explicit HS256 signing secret (used in tests/dev).
    pub async fn new_with_hs256_secret(
        config: Config,
        hs256_secret: Option<Vec<u8>>,
    ) -> Result<Self, HttpInitError> {
        let policy = PolicyEngine::from_config(&config)?;
        let jwt = JwtValidator::from_config(&config, hs256_secret)?;
        let registry = Arc::new(BackendRegistry::start(&config.backends).await);
        Ok(Self {
            state: Arc::new(HttpState {
                config,
                jwt,
                sessions: Mutex::new(HashMap::new()),
                _registry: registry,
                _policy: policy,
            }),
        })
    }

    /// Build the Axum `Router` with 4 MiB body limit on `POST /mcp` and RFC 9728 metadata.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/mcp", post(handle_mcp_post))
            .route(
                "/.well-known/oauth-protected-resource",
                get(handle_protected_resource_metadata),
            )
            .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
            .with_state(Arc::clone(&self.state))
    }
}

fn resource_metadata_url(state: &HttpState) -> String {
    if let Some(uri) = &state.config.server.resource_uri
        && let Ok(parsed) = url::Url::parse(uri)
    {
        let origin = parsed.origin().ascii_serialization();
        if origin != "null" {
            return format!("{origin}/.well-known/oauth-protected-resource");
        }
    }
    "/.well-known/oauth-protected-resource".to_string()
}

fn unauthorized_response(state: &HttpState) -> HttpResponse {
    let meta_url = resource_metadata_url(state);
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&format!("Bearer resource_metadata=\"{meta_url}\"")) {
        headers.insert(header::WWW_AUTHENTICATE, val);
    }
    (StatusCode::UNAUTHORIZED, headers, "unauthorized").into_response()
}

async fn handle_protected_resource_metadata(State(state): State<Arc<HttpState>>) -> HttpResponse {
    let resource = state.config.server.resource_uri.clone().unwrap_or_default();
    let auth_servers: Vec<String> = state
        .config
        .ingress
        .jwt
        .as_ref()
        .map(|j| vec![j.issuer.clone()])
        .unwrap_or_default();

    let body = json!({
        "resource": resource,
        "authorization_servers": auth_servers,
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn authenticate_request(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<Option<Principal>, HttpResponse> {
    let Some(jwt) = &state.jwt else {
        return Ok(None);
    };

    let Some(raw_auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(unauthorized_response(state));
    };

    let Some(token) = raw_auth.strip_prefix("Bearer ").map(str::trim) else {
        return Err(unauthorized_response(state));
    };
    if token.is_empty() {
        return Err(unauthorized_response(state));
    }

    match jwt.validate_bearer(token).await {
        Ok(principal) => Ok(Some(principal)),
        Err(AuthError::UnknownAgent(_)) => {
            Err((StatusCode::FORBIDDEN, "unknown agent").into_response())
        }
        Err(_) => Err(unauthorized_response(state)),
    }
}

async fn handle_mcp_post(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> HttpResponse {
    // FR-ING-1, FR-ING-7: authenticate every request; never rely on session alone.
    let principal = match authenticate_request(&state, &headers).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // FR-ING-5: verify Mcp-Session-Id is bound to the authenticated principal.
    if let Some(session_id) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        let sessions = state.sessions.lock().await;
        match sessions.get(session_id) {
            None => return (StatusCode::NOT_FOUND, "session not found").into_response(),
            Some(owner) => {
                if let Some(ref caller) = principal
                    && (owner.agent_id != caller.agent_id || owner.user != caller.user)
                {
                    return (StatusCode::NOT_FOUND, "session not found").into_response();
                }
            }
        }
    }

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
            let is_initialize = req.method == "initialize";
            let resp = dispatch_http_request(req);
            let new_session_id =
                if is_initialize && matches!(resp.payload, ResponsePayload::Result(_)) {
                    let sid = generate_session_id();
                    if let Some(p) = principal {
                        state.sessions.lock().await.insert(sid.clone(), p);
                    }
                    Some(sid)
                } else {
                    None
                };
            rpc_response_http(resp, wants_sse, new_session_id.as_deref())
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
    rpc_response_http(Response::error(id, err), wants_sse, None)
}

fn rpc_response_http(resp: Response, wants_sse: bool, session_id: Option<&str>) -> HttpResponse {
    let payload = jsonrpc::encode_str(&Message::Response(resp)).unwrap_or_else(|_| "{}".into());
    let mut headers = HeaderMap::new();
    headers.insert(
        "mcp-protocol-version",
        HeaderValue::from_static(SUPPORTED_PROTOCOL_VERSIONS[0]),
    );
    if let Some(sid) = session_id
        && let Ok(val) = HeaderValue::from_str(sid)
    {
        headers.insert("mcp-session-id", val);
    }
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
