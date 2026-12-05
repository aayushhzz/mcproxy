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
use crate::backend::BackendRegistry;
use crate::config::{Config, StdioTransportConfig};
use crate::jsonrpc::{
    self, ErrorObject, Message, Notification, Request, RequestId, Response, ResponsePayload, codes,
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

/// Client-facing stdio MCP proxy server (FR-PROTO-1, FR-PROTO-2, FR-ING-4).
pub struct StdioServer {
    config: Config,
    principal: Principal,
    registry: Arc<BackendRegistry>,
}

impl StdioServer {
    /// Resolve the stdio principal from config and start all configured backends.
    pub async fn new(config: Config) -> Result<Self, AuthError> {
        let principal = Principal::from_stdio_config(&config)?;
        let registry = Arc::new(BackendRegistry::start(&config.backends).await);
        Ok(Self {
            config,
            principal,
            registry,
        })
    }

    /// Principal bound to this stdio session.
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Access the backend registry.
    pub fn registry(&self) -> &BackendRegistry {
        &self.registry
    }

    /// Access the loaded configuration.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Serve newline-delimited JSON-RPC 2.0 MCP requests over the given reader/writer pair.
    pub async fn serve<R, W>(self, reader: R, mut writer: W) -> Result<(), TransportError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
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
                    let out = jsonrpc::encode_line(&resp)?;
                    writer.write_all(out.as_bytes()).await?;
                    writer.flush().await?;
                    continue;
                }
            };

            match msg {
                Message::Request(req) => {
                    let resp = self.handle_request(req).await;
                    let out = jsonrpc::encode_line(&Message::Response(resp))?;
                    writer.write_all(out.as_bytes()).await?;
                    writer.flush().await?;
                }
                Message::Notification(_) => {
                    // `notifications/initialized` and other notifications require no response.
                }
                Message::Response(_) => {
                    // Unexpected client-side response; ignore.
                }
            }
        }
        Ok(())
    }

    async fn handle_request(&self, req: Request) -> Response {
        match req.method.as_str() {
            "initialize" => self.handle_initialize(req),
            "ping" => Response::ok(req.id, json!({})),
            "tools/list" => self.handle_tools_list(req).await,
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

    async fn handle_tools_list(&self, req: Request) -> Response {
        let all = self
            .registry
            .list_all_tools(&self.config.server.tool_separator)
            .await;

        let offset = req
            .params
            .as_ref()
            .and_then(|p| p.get("cursor"))
            .and_then(Value::as_str)
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0);

        let max_page = self.config.server.max_page.max(1);
        let start = offset.min(all.len());
        let end = (start + max_page).min(all.len());
        let mut result = json!({ "tools": &all[start..end] });
        if end < all.len() {
            result["nextCursor"] = Value::String(end.to_string());
        }
        Response::ok(req.id, result)
    }

    fn handle_initialize(&self, req: Request) -> Response {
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
}
