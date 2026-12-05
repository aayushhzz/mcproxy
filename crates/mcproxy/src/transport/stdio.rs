//! Stdio transport for backend child processes (FR-PROTO-3, FR-BE-4).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};

use crate::auth::{AuthError, Principal};
use crate::backend::{BackendRegistry, split_namespaced_tool};
use crate::config::{Config, StdioTransportConfig};
use crate::jsonrpc::{
    self, ErrorObject, Message, Notification, Request, RequestId, Response, ResponsePayload, codes,
};
use crate::policy::{
    DecisionKind, EvalContext, PolicyCompileError, PolicyEngine, validate_tool_args,
};
use crate::transport::TransportError;

/// Supported MCP protocol versions (highest preference first, FR-PROTO-1).
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18"];

/// Negotiate the highest MCP protocol version supported by both client and proxy (FR-PROTO-1).
/// Returns `None` when the client requests an unsupported version.
pub fn negotiate_protocol_version(requested: &str) -> Option<&'static str> {
    SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|&v| v == requested)
}

/// Async client connected to a single stdio MCP backend child process.
pub struct StdioBackendClient {
    writer_tx: mpsc::Sender<String>,
    pending: Arc<Mutex<HashMap<RequestId, oneshot::Sender<Response>>>>,
    notifications_tx: broadcast::Sender<Notification>,
    next_id: AtomicI64,
    _child: Mutex<Child>,
}

impl StdioBackendClient {
    /// Spawn a stdio backend child with a scrubbed environment (`env_clear` + `env_allow` + `env`).
    pub async fn connect(cfg: &StdioTransportConfig) -> Result<Self, TransportError> {
        let mut cmd = Command::new(&cfg.command);
        cmd.args(&cfg.args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        if let Some(cwd) = &cfg.cwd {
            cmd.current_dir(cwd);
        }
        for var in &cfg.env_allow {
            if let Some(val) = std::env::var_os(var) {
                cmd.env(var, val);
            }
        }
        for (k, v) in &cfg.env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(TransportError::Spawn)?;
        let mut stdin = child.stdin.take().ok_or(TransportError::Closed)?;
        let stdout = child.stdout.take().ok_or(TransportError::Closed)?;

        let (writer_tx, mut writer_rx) = mpsc::channel::<String>(256);
        let pending: Arc<Mutex<HashMap<RequestId, oneshot::Sender<Response>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (notifications_tx, _) = broadcast::channel::<Notification>(128);

        // Writer task
        tokio::spawn(async move {
            while let Some(line) = writer_rx.recv().await {
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if stdin.flush().await.is_err() {
                    break;
                }
            }
        });

        // Reader task
        let pending_reader = Arc::clone(&pending);
        let notif_reader = notifications_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match jsonrpc::decode_line(trimmed) {
                    Ok(Message::Response(resp)) => {
                        if let Some(id) = &resp.id {
                            let tx = pending_reader.lock().await.remove(id);
                            if let Some(tx) = tx {
                                let _ = tx.send(resp);
                            }
                        }
                    }
                    Ok(Message::Notification(notif)) => {
                        let _ = notif_reader.send(notif);
                    }
                    Ok(Message::Request(_)) | Err(_) => {
                        // Unsolicited backend requests or malformed frames are ignored by the reader.
                    }
                }
            }
            // Drop all pending waiters so callers fail fast with TransportError::Closed.
            pending_reader.lock().await.clear();
        });

        Ok(Self {
            writer_tx,
            pending,
            notifications_tx,
            next_id: AtomicI64::new(1),
            _child: Mutex::new(child),
        })
    }

    /// Allocate a fresh monotonic backend request id.
    pub fn next_request_id(&self) -> RequestId {
        RequestId::Number(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Perform the MCP `initialize` + `notifications/initialized` handshake.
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
        self.notify("notifications/initialized", None).await?;
        Ok(result)
    }

    /// Send a JSON-RPC request with an auto-allocated id and wait for its response.
    pub async fn request(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Response, TransportError> {
        let id = self.next_request_id();
        self.request_with_id(id, method, params).await
    }

    /// Send a JSON-RPC request using a caller-supplied id and wait for its response.
    pub async fn request_with_id(
        &self,
        id: RequestId,
        method: &str,
        params: Option<Value>,
    ) -> Result<Response, TransportError> {
        let msg = Message::Request(Request::new(id.clone(), method, params));
        let line = jsonrpc::encode_line(&msg)?;
        let (tx, rx) = oneshot::channel();

        self.pending.lock().await.insert(id.clone(), tx);
        if self.writer_tx.send(line).await.is_err() {
            self.pending.lock().await.remove(&id);
            return Err(TransportError::Closed);
        }

        rx.await.map_err(|_| TransportError::Closed)
    }

    /// Send a JSON-RPC notification to the backend.
    pub async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), TransportError> {
        let msg = Message::Notification(Notification::new(method, params));
        let line = jsonrpc::encode_line(&msg)?;
        self.writer_tx
            .send(line)
            .await
            .map_err(|_| TransportError::Closed)
    }

    /// Subscribe to notifications emitted by this backend.
    pub fn subscribe_notifications(&self) -> broadcast::Receiver<Notification> {
        self.notifications_tx.subscribe()
    }
}

/// Errors encountered when initializing `StdioServer`.
#[derive(Debug, thiserror::Error)]
pub enum StdioInitError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Policy(#[from] PolicyCompileError),
}

struct ServerState {
    config: Config,
    principal: Principal,
    registry: Arc<BackendRegistry>,
    policy: PolicyEngine,
    tool_schemas: Mutex<HashMap<String, Value>>,
    in_flight: Mutex<HashMap<RequestId, (Arc<StdioBackendClient>, RequestId)>>,
}

/// Client-facing stdio MCP proxy server (FR-PROTO-1, FR-PROTO-2, FR-PROTO-5, FR-ING-4).
pub struct StdioServer {
    state: Arc<ServerState>,
}

impl StdioServer {
    /// Resolve the stdio principal from config, compile policy, and start all configured backends.
    pub async fn new(config: Config) -> Result<Self, StdioInitError> {
        let principal = Principal::from_stdio_config(&config)?;
        let policy = PolicyEngine::from_config(&config)?;
        let registry = Arc::new(BackendRegistry::start(&config.backends).await);

        let mut schemas = HashMap::new();
        for tool in registry.list_all_tools(&config.server.tool_separator).await {
            if let (Some(name), Some(schema)) = (
                tool.get("name").and_then(Value::as_str),
                tool.get("inputSchema"),
            ) {
                schemas.insert(name.to_string(), schema.clone());
            }
        }

        Ok(Self {
            state: Arc::new(ServerState {
                config,
                principal,
                registry,
                policy,
                tool_schemas: Mutex::new(schemas),
                in_flight: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Principal bound to this stdio session.
    pub fn principal(&self) -> &Principal {
        &self.state.principal
    }

    /// Access the backend registry.
    pub fn registry(&self) -> &BackendRegistry {
        &self.state.registry
    }

    /// Access the loaded configuration.
    pub fn config(&self) -> &Config {
        &self.state.config
    }

    /// Serve newline-delimited JSON-RPC 2.0 MCP requests over the given reader/writer pair.
    /// Requests execute concurrently so `notifications/cancelled` and parallel `tools/call`
    /// requests never block each other (FR-PROTO-5).
    pub async fn serve<R, W>(self, reader: R, mut writer: W) -> Result<(), TransportError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (writer_tx, mut writer_rx) = mpsc::channel::<String>(256);
        let writer_task = tokio::spawn(async move {
            while let Some(line) = writer_rx.recv().await {
                if writer.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
        });

        // Forward `notifications/progress` from healthy backends to the host.
        let mut notif_tasks = Vec::new();
        for (_, handle) in self.state.registry.iter() {
            if let Some(client) = &handle.client {
                let mut rx = client.subscribe_notifications();
                let tx = writer_tx.clone();
                notif_tasks.push(tokio::spawn(async move {
                    while let Ok(notif) = rx.recv().await {
                        if notif.method == "notifications/progress"
                            && let Ok(line) = jsonrpc::encode_line(&Message::Notification(notif))
                            && tx.send(line).await.is_err()
                        {
                            break;
                        }
                    }
                }));
            }
        }

        let mut request_tasks = Vec::new();
        let mut lines = reader.lines();
        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg = match jsonrpc::decode_line(trimmed) {
                Ok(m) => m,
                Err(e) => {
                    let resp = Message::Response(Response::error(
                        None,
                        ErrorObject::new(e.code(), e.to_string(), None),
                    ));
                    if let Ok(out) = jsonrpc::encode_line(&resp) {
                        let _ = writer_tx.send(out).await;
                    }
                    continue;
                }
            };

            match msg {
                Message::Request(req) => {
                    let state = Arc::clone(&self.state);
                    let tx = writer_tx.clone();
                    request_tasks.push(tokio::spawn(async move {
                        let resp = handle_request(state, req).await;
                        if let Ok(out) = jsonrpc::encode_line(&Message::Response(resp)) {
                            let _ = tx.send(out).await;
                        }
                    }));
                }
                Message::Notification(notif) => {
                    if notif.method == "notifications/cancelled" {
                        forward_cancel(&self.state, notif).await;
                    }
                }
                Message::Response(_) => {
                    // Unexpected client-side response; ignore.
                }
            }
        }

        // Wait for in-flight request tasks to finish before closing the writer.
        for task in request_tasks {
            let _ = task.await;
        }
        for task in notif_tasks {
            task.abort();
        }
        drop(writer_tx);
        let _ = writer_task.await;
        Ok(())
    }
}

async fn forward_cancel(state: &ServerState, notif: Notification) {
    let Some(mut params) = notif.params else {
        return;
    };
    let Some(raw_id) = params.get("requestId").cloned() else {
        return;
    };
    let client_id = match raw_id {
        Value::Number(n) => match n.as_i64() {
            Some(i) => RequestId::Number(i),
            None => return,
        },
        Value::String(s) => RequestId::String(s),
        _ => return,
    };

    let target = state.in_flight.lock().await.get(&client_id).cloned();
    if let Some((backend_client, backend_req_id)) = target {
        if let Some(obj) = params.as_object_mut()
            && let Ok(remapped) = serde_json::to_value(&backend_req_id)
        {
            obj.insert("requestId".into(), remapped);
        }
        let _ = backend_client
            .notify("notifications/cancelled", Some(params))
            .await;
    }
}

async fn handle_request(state: Arc<ServerState>, req: Request) -> Response {
    match req.method.as_str() {
        "initialize" => handle_initialize(req),
        "ping" => Response::ok(req.id, json!({})),
        "tools/list" => handle_tools_list(&state, req).await,
        "tools/call" => handle_tools_call(&state, req).await,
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

fn handle_initialize(req: Request) -> Response {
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

async fn handle_tools_list(state: &ServerState, req: Request) -> Response {
    let all = state
        .registry
        .list_all_tools(&state.config.server.tool_separator)
        .await;

    {
        let mut schemas = state.tool_schemas.lock().await;
        for tool in &all {
            if let (Some(name), Some(schema)) = (
                tool.get("name").and_then(Value::as_str),
                tool.get("inputSchema"),
            ) {
                schemas.insert(name.to_string(), schema.clone());
            }
        }
    }

    let filtered: Vec<Value> = all
        .into_iter()
        .filter(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| state.policy.can_list_tool(&state.principal.agent_id, name))
        })
        .collect();

    let offset = req
        .params
        .as_ref()
        .and_then(|p| p.get("cursor"))
        .and_then(Value::as_str)
        .and_then(|c| c.parse::<usize>().ok())
        .unwrap_or(0);

    let max_page = state.config.server.max_page.max(1);
    let start = offset.min(filtered.len());
    let end = (start + max_page).min(filtered.len());
    let mut result = json!({ "tools": &filtered[start..end] });
    if end < filtered.len() {
        result["nextCursor"] = Value::String(end.to_string());
    }
    Response::ok(req.id, result)
}

async fn handle_tools_call(state: &ServerState, req: Request) -> Response {
    let client_id = req.id;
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

    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Stage 4: Validate arguments against the tool's inputSchema before policy/backend (FR-POL-4).
    let schema = state.tool_schemas.lock().await.get(&namespaced).cloned();
    if let Some(schema) = schema
        && let Err(msg) = validate_tool_args(&schema, &args)
    {
        return Response::error(
            Some(client_id),
            ErrorObject::new(codes::INVALID_PARAMS, msg, None),
        );
    }

    // Stage 5: Evaluate policy (FR-POL-1..FR-POL-8).
    let decision = state.policy.evaluate(
        &state.principal.agent_id,
        &namespaced,
        &args,
        &EvalContext::default(),
    );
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

    let Some(backend_client) = state
        .registry
        .get(backend_id)
        .and_then(|h| h.client.as_ref().map(Arc::clone))
    else {
        return Response::error(
            Some(client_id),
            ErrorObject::new(
                codes::BACKEND_UNAVAILABLE,
                format!("backend unavailable: {backend_id}"),
                None,
            ),
        );
    };

    params.insert("name".into(), Value::String(local_tool.to_string()));
    let backend_req_id = backend_client.next_request_id();

    state.in_flight.lock().await.insert(
        client_id.clone(),
        (Arc::clone(&backend_client), backend_req_id.clone()),
    );

    let resp = backend_client
        .request_with_id(backend_req_id, "tools/call", Some(Value::Object(params)))
        .await;

    state.in_flight.lock().await.remove(&client_id);

    match resp {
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
