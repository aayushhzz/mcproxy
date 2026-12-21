//! Streamable HTTP client front, HTTP backend client, and backend credentials (FR-PROTO-2, FR-PROTO-3, FR-ING-*, FR-BE-3).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::{get, post};
use rand::Rng;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::auth::{AuthError, JwtValidator, Principal};
use crate::backend::{BackendRegistry, BackendStatus, namespace_tool, split_namespaced_tool};
use crate::config::{BackendCredentials, Config, OauthClientCredentialsConfig, PinMode};
use crate::jsonrpc::{
    self, ErrorObject, Message, Notification, Request, RequestId, Response, ResponsePayload, codes,
};
use crate::pin::{Lockfile, PinCheckOutcome, check_tool_pin};
use crate::policy::{
    DecisionKind, EvalContext, PolicyCompileError, PolicyEngine, validate_tool_args,
};
use crate::telemetry::{
    MetricsRegistry, TraceContext, extract_trace_context, record_decision_on_span, request_span,
};
use crate::transport::TransportError;
use crate::transport::stdio::{SUPPORTED_PROTOCOL_VERSIONS, negotiate_protocol_version};

/// Maximum allowed HTTP request body size (4 MiB per SPEC §7).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Generate a 128-bit random, URL-safe MCP session ID (FR-ING-6).
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Backend credential provider (FR-BE-3: never forwards inbound Authorization tokens).
pub enum BackendCredentialProvider {
    None,
    Bearer(String),
    OAuthClientCredentials {
        cfg: Box<OauthClientCredentialsConfig>,
        client_secret: String,
        cached: Mutex<Option<(String, Instant)>>,
    },
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    300
}

impl BackendCredentialProvider {
    /// Resolve backend credentials from config (reading `*_env` variables from the process env).
    pub fn from_config(creds: &BackendCredentials) -> Result<Self, TransportError> {
        match creds {
            BackendCredentials::None => Ok(Self::None),
            BackendCredentials::BearerEnv(env_name) => {
                let tok = std::env::var(env_name).map_err(|_| {
                    TransportError::Unsupported(format!("missing env var {env_name}"))
                })?;
                Ok(Self::Bearer(tok))
            }
            BackendCredentials::OauthClientCredentials(oauth) => {
                let secret = std::env::var(&oauth.client_secret_env).map_err(|_| {
                    TransportError::Unsupported(format!(
                        "missing env var {}",
                        oauth.client_secret_env
                    ))
                })?;
                Ok(Self::oauth_with_secret(oauth.clone(), secret))
            }
        }
    }

    /// Construct an OAuth client_credentials provider with an explicit secret (used in tests).
    pub fn oauth_with_secret(cfg: OauthClientCredentialsConfig, client_secret: String) -> Self {
        Self::OAuthClientCredentials {
            cfg: Box::new(cfg),
            client_secret,
            cached: Mutex::new(None),
        }
    }

    /// Return the `Authorization` header value for a backend request, caching OAuth tokens until expiry.
    pub async fn authorization_header(
        &self,
        http: &reqwest::Client,
    ) -> Result<Option<String>, TransportError> {
        match self {
            Self::None => Ok(None),
            Self::Bearer(tok) => Ok(Some(format!("Bearer {tok}"))),
            Self::OAuthClientCredentials {
                cfg,
                client_secret,
                cached,
            } => {
                let mut guard = cached.lock().await;
                if let Some((tok, expires_at)) = guard.as_ref()
                    && Instant::now() < *expires_at
                {
                    return Ok(Some(format!("Bearer {tok}")));
                }

                let mut form: Vec<(&str, String)> = vec![
                    ("grant_type", "client_credentials".into()),
                    ("client_id", cfg.client_id.clone()),
                    ("client_secret", client_secret.clone()),
                ];
                if let Some(aud) = &cfg.audience {
                    form.push(("audience", aud.clone()));
                }
                if !cfg.scopes.is_empty() {
                    form.push(("scope", cfg.scopes.join(" ")));
                }

                let resp = http
                    .post(&cfg.token_url)
                    .form(&form)
                    .send()
                    .await
                    .map_err(|e| TransportError::Unsupported(format!("oauth token error: {e}")))?;
                if !resp.status().is_success() {
                    return Err(TransportError::Unsupported(format!(
                        "oauth token endpoint returned {}",
                        resp.status()
                    )));
                }
                let parsed: OAuthTokenResponse = resp.json().await.map_err(|e| {
                    TransportError::Unsupported(format!("oauth token parse error: {e}"))
                })?;
                let ttl = parsed.expires_in.saturating_sub(30).max(1);
                let expires_at = Instant::now() + Duration::from_secs(ttl);
                let tok = parsed.access_token;
                *guard = Some((tok.clone(), expires_at));
                Ok(Some(format!("Bearer {tok}")))
            }
        }
    }
}

/// Async client connected to a Streamable HTTP MCP backend (FR-PROTO-3, FR-BE-3).
pub struct HttpBackendClient {
    url: String,
    http: reqwest::Client,
    creds: BackendCredentialProvider,
    next_id: AtomicI64,
    session_id: Mutex<Option<String>>,
    /// Optional leaf cert SHA-256 pin (FR-BE-7); checked via `verify_tls_pin`.
    tls_pin_sha256: Option<String>,
}

impl HttpBackendClient {
    pub fn new(url: String, creds: BackendCredentialProvider) -> Self {
        Self::with_tls_pin(url, creds, None)
    }

    pub fn with_tls_pin(
        url: String,
        creds: BackendCredentialProvider,
        tls_pin_sha256: Option<String>,
    ) -> Self {
        Self {
            url,
            http: reqwest::Client::new(),
            creds,
            next_id: AtomicI64::new(1),
            session_id: Mutex::new(None),
            tls_pin_sha256,
        }
    }

    /// Fail closed on leaf cert pin mismatch (FR-BE-7). Call with DER bytes from the TLS handshake.
    pub fn verify_tls_pin(&self, leaf_der: &[u8]) -> Result<(), TransportError> {
        let Some(pin) = &self.tls_pin_sha256 else {
            return Ok(());
        };
        crate::guards::verify_leaf_cert_pin(leaf_der, pin).map_err(TransportError::Unsupported)
    }

    pub fn next_request_id(&self) -> RequestId {
        RequestId::Number(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    pub async fn initialize(&self, protocol_version: &str) -> Result<Value, TransportError> {
        let params = json!({
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": "mcproxy",
                "version": crate::VERSION,
            }
        });
        let resp = self.request("initialize", Some(params)).await?;
        let result = match resp.payload {
            ResponsePayload::Result(v) => v,
            ResponsePayload::Error(err) => {
                return Err(TransportError::Rpc {
                    code: err.code,
                    message: err.message,
                });
            }
        };
        let _ = self.notify("notifications/initialized", None).await;
        Ok(result)
    }

    pub async fn request(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Response, TransportError> {
        let id = self.next_request_id();
        self.request_with_id(id, method, params).await
    }

    pub async fn request_with_id(
        &self,
        id: RequestId,
        method: &str,
        params: Option<Value>,
    ) -> Result<Response, TransportError> {
        self.request_with_id_and_trace(id, method, params, None)
            .await
    }

    pub async fn request_with_id_and_trace(
        &self,
        id: RequestId,
        method: &str,
        params: Option<Value>,
        traceparent: Option<&str>,
    ) -> Result<Response, TransportError> {
        let body = jsonrpc::encode_str(&Message::Request(Request::new(id, method, params)))?;
        let mut req = self
            .http
            .post(&self.url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(body);

        if let Some(auth) = self.creds.authorization_header(&self.http).await? {
            req = req.header(header::AUTHORIZATION, auth);
        }
        if let Some(sid) = self.session_id.lock().await.as_ref() {
            req = req.header("mcp-session-id", sid);
        }
        if let Some(tp) = traceparent {
            req = req.header("traceparent", tp);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| TransportError::Unsupported(format!("HTTP backend error: {e}")))?;

        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            *self.session_id.lock().await = Some(sid.to_string());
        }

        let text = resp
            .text()
            .await
            .map_err(|e| TransportError::Unsupported(format!("HTTP body read error: {e}")))?;
        let json_str = if let Some(data_line) = text.lines().find_map(|l| l.strip_prefix("data: "))
        {
            data_line
        } else {
            text.trim()
        };
        match jsonrpc::decode_str(json_str)? {
            Message::Response(r) => Ok(r),
            _ => Err(TransportError::Closed),
        }
    }

    pub async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), TransportError> {
        let body = jsonrpc::encode_str(&Message::Notification(Notification::new(method, params)))?;
        let mut req = self
            .http
            .post(&self.url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(auth) = self.creds.authorization_header(&self.http).await? {
            req = req.header(header::AUTHORIZATION, auth);
        }
        if let Some(sid) = self.session_id.lock().await.as_ref() {
            req = req.header("mcp-session-id", sid);
        }
        let _ = req.send().await;
        Ok(())
    }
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
    registry: Arc<BackendRegistry>,
    policy: PolicyEngine,
    lockfile: Mutex<Lockfile>,
    live_tools: Mutex<BTreeMap<String, Vec<Value>>>,
    metrics: MetricsRegistry,
}

/// Streamable HTTP MCP proxy server.
pub struct HttpServer {
    state: Arc<HttpState>,
}

impl HttpServer {
    /// Build an `HttpServer` from validated config, reading HS256 key from env if configured.
    pub async fn new(config: Config) -> Result<Self, HttpInitError> {
        Self::new_with_lockfile(config, None, Lockfile::default()).await
    }

    /// Build an `HttpServer` with an explicit HS256 signing secret (used in tests/dev).
    pub async fn new_with_hs256_secret(
        config: Config,
        hs256_secret: Option<Vec<u8>>,
    ) -> Result<Self, HttpInitError> {
        Self::new_with_lockfile(config, hs256_secret, Lockfile::default()).await
    }

    /// Build an `HttpServer` with explicit HS256 secret and `Lockfile`.
    pub async fn new_with_lockfile(
        config: Config,
        hs256_secret: Option<Vec<u8>>,
        lockfile: Lockfile,
    ) -> Result<Self, HttpInitError> {
        let policy = PolicyEngine::from_config(&config)?;
        let jwt = JwtValidator::from_config(&config, hs256_secret)?;
        let registry = Arc::new(BackendRegistry::start(&config.backends).await);

        let mut initial_live = BTreeMap::new();
        for (backend_id, handle) in registry.iter() {
            if handle.client.is_some() {
                let tools = registry.list_backend_tools(backend_id).await;
                initial_live.insert(backend_id.clone(), tools);
            }
        }

        Ok(Self {
            state: Arc::new(HttpState {
                config,
                jwt,
                sessions: Mutex::new(HashMap::new()),
                registry,
                policy,
                lockfile: Mutex::new(lockfile),
                live_tools: Mutex::new(initial_live),
                metrics: MetricsRegistry::new(),
            }),
        })
    }

    /// Build the Axum `Router` with 4 MiB body limit, RFC 9728 metadata, `/health`, `/ready`, and `/metrics`.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/mcp", post(handle_mcp_post))
            .route(
                "/.well-known/oauth-protected-resource",
                get(handle_protected_resource_metadata),
            )
            .route("/health", get(handle_health))
            .route("/ready", get(handle_ready))
            .route("/metrics", get(handle_metrics))
            .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
            .with_state(Arc::clone(&self.state))
    }

    /// Serve HTTP requests and drain in-flight calls on `shutdown` up to `drain_timeout` (NFR-REL-2).
    pub async fn serve_with_graceful_shutdown<F>(
        &self,
        listener: tokio::net::TcpListener,
        shutdown: F,
        drain_timeout: Duration,
    ) -> Result<(), std::io::Error>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let router = self.router();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_fut = std::future::IntoFuture::into_future(
            axum::serve(listener, router).with_graceful_shutdown(async move {
                shutdown.await;
                let _ = done_tx.send(());
            }),
        );

        tokio::pin!(server_fut);
        let mut shutdown_triggered = false;

        tokio::select! {
            res = &mut server_fut => res,
            _ = done_rx, if !shutdown_triggered => {
                shutdown_triggered = true;
                let _ = shutdown_triggered;
                match tokio::time::timeout(drain_timeout, server_fut).await {
                    Ok(res) => res,
                    Err(_) => Ok(()),
                }
            }
        }
    }
}

async fn handle_health(State(state): State<Arc<HttpState>>) -> HttpResponse {
    let mut backends = serde_json::Map::new();
    for (id, status) in state.registry.health() {
        let s = match status {
            BackendStatus::Healthy => "healthy",
            BackendStatus::Failed(_) => "failed",
        };
        backends.insert(id, Value::String(s.into()));
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        json!({ "status": "ok", "backends": backends }).to_string(),
    )
        .into_response()
}

async fn handle_ready(State(state): State<Arc<HttpState>>) -> HttpResponse {
    let all_required_up = state
        .registry
        .iter()
        .all(|(_, h)| !h.config.required || h.status == BackendStatus::Healthy);
    if all_required_up {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "ready": true }).to_string(),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "ready": false, "reason": "required backend unavailable" }).to_string(),
        )
            .into_response()
    }
}

async fn handle_metrics(State(state): State<Arc<HttpState>>) -> HttpResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.render_prometheus(),
    )
        .into_response()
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
            let trace_ctx = extract_trace_context(Some(&headers), req.params.as_ref());
            let session_hdr = headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let is_initialize = req.method == "initialize";
            let resp = dispatch_http_request(
                &state,
                principal.as_ref(),
                session_hdr.as_deref(),
                &trace_ctx,
                req,
            )
            .await;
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

async fn dispatch_http_request(
    state: &HttpState,
    principal: Option<&Principal>,
    session_id: Option<&str>,
    trace_ctx: &TraceContext,
    req: Request,
) -> Response {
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
        "tools/list" => handle_http_tools_list(state, principal, req).await,
        "tools/call" => handle_http_tools_call(state, principal, session_id, trace_ctx, req).await,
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

async fn handle_http_tools_list(
    state: &HttpState,
    principal: Option<&Principal>,
    req: Request,
) -> Response {
    let agent_id = principal.map(|p| p.agent_id.as_str()).unwrap_or("");
    let live_snapshot = state.live_tools.lock().await.clone();
    let mut lock = state.lockfile.lock().await;
    let sep = &state.config.server.tool_separator;
    let mut filtered = Vec::new();

    for (backend_id, raw_tools) in live_snapshot {
        let pin_mode = state
            .registry
            .get(&backend_id)
            .map(|h| h.config.pin_mode)
            .unwrap_or(PinMode::Locked);

        for raw_tool in &raw_tools {
            let Some(raw_name) = raw_tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Ok(namespaced) = namespace_tool(&backend_id, raw_name, sep) else {
                continue;
            };
            let pinned_meta = match check_tool_pin(&mut lock, &backend_id, pin_mode, raw_tool) {
                PinCheckOutcome::Matched {
                    pinned_metadata, ..
                }
                | PinCheckOutcome::TofuPinned {
                    pinned_metadata, ..
                }
                | PinCheckOutcome::AuditAllowed {
                    metadata: pinned_metadata,
                    ..
                } => pinned_metadata,
                PinCheckOutcome::UnpinnedHidden { .. } | PinCheckOutcome::DriftHidden { .. } => {
                    continue;
                }
            };
            if !state.policy.can_list_tool(agent_id, &namespaced) {
                continue;
            }
            let mut served = pinned_meta;
            if let Some(obj) = served.as_object_mut() {
                obj.insert("name".into(), Value::String(namespaced));
                filtered.push(served);
            }
        }
    }

    Response::ok(req.id, json!({ "tools": filtered }))
}

async fn handle_http_tools_call(
    state: &HttpState,
    principal: Option<&Principal>,
    session_id: Option<&str>,
    trace_ctx: &TraceContext,
    req: Request,
) -> Response {
    let client_id = req.id;
    let agent_id = principal.map(|p| p.agent_id.as_str()).unwrap_or("");
    let mut params = match req.params {
        Some(Value::Object(m)) => m,
        _ => {
            return Response::error(
                Some(client_id),
                ErrorObject::new(
                    codes::INVALID_PARAMS,
                    "tools/call requires params object",
                    None,
                ),
            );
        }
    };
    let Some(namespaced) = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return Response::error(
            Some(client_id),
            ErrorObject::new(
                codes::INVALID_PARAMS,
                "tools/call requires string name",
                None,
            ),
        );
    };
    let Some((backend_id, local_tool)) =
        split_namespaced_tool(&namespaced, &state.config.server.tool_separator)
    else {
        return Response::error(
            Some(client_id),
            ErrorObject::new(
                codes::INVALID_PARAMS,
                format!("invalid namespaced tool name: {namespaced}"),
                None,
            ),
        );
    };
    let Some(handle) = state.registry.get(backend_id) else {
        return Response::error(
            Some(client_id),
            ErrorObject::new(
                codes::BACKEND_UNAVAILABLE,
                format!("backend unavailable: {backend_id}"),
                None,
            ),
        );
    };
    let Some(backend_client) = handle.client.clone() else {
        return Response::error(
            Some(client_id),
            ErrorObject::new(
                codes::BACKEND_UNAVAILABLE,
                format!("backend unavailable: {backend_id}"),
                None,
            ),
        );
    };

    // Pin check
    let live_tool = state
        .live_tools
        .lock()
        .await
        .get(backend_id)
        .and_then(|tools| {
            tools
                .iter()
                .find(|t| t.get("name").and_then(Value::as_str) == Some(local_tool))
                .cloned()
        });
    let pinned_schema = if let Some(ref raw_tool) = live_tool {
        let mut lock = state.lockfile.lock().await;
        match check_tool_pin(&mut lock, backend_id, handle.config.pin_mode, raw_tool) {
            PinCheckOutcome::Matched {
                pinned_metadata, ..
            }
            | PinCheckOutcome::TofuPinned {
                pinned_metadata, ..
            }
            | PinCheckOutcome::AuditAllowed {
                metadata: pinned_metadata,
                ..
            } => pinned_metadata.get("inputSchema").cloned(),
            PinCheckOutcome::DriftHidden { .. } => {
                return Response::error(
                    Some(client_id),
                    ErrorObject::new(codes::TOOL_DRIFT, "tool_drift", None),
                );
            }
            PinCheckOutcome::UnpinnedHidden { .. } => {
                return Response::error(
                    Some(client_id),
                    ErrorObject::new(codes::TOOL_UNPINNED, "tool_unpinned", None),
                );
            }
        }
    } else {
        None
    };

    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if let Some(schema) = pinned_schema
        && let Err(msg) = validate_tool_args(&schema, &args)
    {
        return Response::error(
            Some(client_id),
            ErrorObject::new(codes::INVALID_PARAMS, msg, None),
        );
    }

    let span = request_span(
        "tools/call",
        Some(&namespaced),
        session_id,
        agent_id,
        &trace_ctx.trace_id,
    );
    let decision = {
        let _enter = span.enter();
        let d = state
            .policy
            .evaluate(agent_id, &namespaced, &args, &EvalContext::default());
        record_decision_on_span(&span, &d.decision.to_string(), &d.rule_ids, &[]);
        d
    };
    let rule_refs: Vec<&str> = decision.rule_ids.iter().map(String::as_str).collect();
    let decision_id = format!("dec-{:?}", client_id);
    match decision.decision {
        DecisionKind::Allow => {}
        DecisionKind::Deny => {
            return Response::error(
                Some(client_id),
                ErrorObject::with_decision(
                    codes::POLICY_DENIED,
                    decision.reason,
                    &decision_id,
                    &rule_refs,
                ),
            );
        }
        DecisionKind::Approve => {
            return Response::error(
                Some(client_id),
                ErrorObject::with_decision(
                    codes::APPROVAL_DENIED,
                    format!("approval required: {}", decision.reason),
                    &decision_id,
                    &rule_refs,
                ),
            );
        }
    }

    params.insert("name".into(), Value::String(local_tool.to_string()));
    let backend_req_id = backend_client.next_request_id();
    let child_tp = trace_ctx.child_traceparent();
    match backend_client
        .request_with_id_and_trace(
            backend_req_id,
            "tools/call",
            Some(Value::Object(params)),
            Some(&child_tp),
        )
        .await
    {
        Ok(mut r) => {
            r.id = Some(client_id);
            r
        }
        Err(e) => Response::error(
            Some(client_id),
            ErrorObject::new(codes::BACKEND_UNAVAILABLE, e.to_string(), None),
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
