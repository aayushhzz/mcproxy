//! Backend registry, startup isolation, namespacing, and pagination (FR-BE-1..FR-BE-5, FR-PROTO-6).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::config::{BackendConfig, BackendTransport};
use crate::jsonrpc::{Notification, RequestId, Response, ResponsePayload};
use crate::transport::TransportError;
use crate::transport::http::{BackendCredentialProvider, HttpBackendClient};
use crate::transport::stdio::{SUPPORTED_PROTOCOL_VERSIONS, StdioBackendClient};

const MAX_CURSOR_PAGES: usize = 1000;

/// Unified async client for either a stdio child or Streamable HTTP backend.
#[derive(Clone)]
pub enum BackendClient {
    Stdio(Arc<StdioBackendClient>),
    Http(Arc<HttpBackendClient>),
}

impl BackendClient {
    pub fn next_request_id(&self) -> RequestId {
        match self {
            Self::Stdio(c) => c.next_request_id(),
            Self::Http(c) => c.next_request_id(),
        }
    }

    pub async fn request(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> Result<Response, TransportError> {
        match self {
            Self::Stdio(c) => c.request(method, params).await,
            Self::Http(c) => c.request(method, params).await,
        }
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
        match self {
            Self::Stdio(c) => c.request_with_id(id, method, params).await,
            Self::Http(c) => {
                c.request_with_id_and_trace(id, method, params, traceparent)
                    .await
            }
        }
    }

    pub async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), TransportError> {
        match self {
            Self::Stdio(c) => c.notify(method, params).await,
            Self::Http(c) => c.notify(method, params).await,
        }
    }

    pub fn subscribe_notifications(&self) -> Option<broadcast::Receiver<Notification>> {
        match self {
            Self::Stdio(c) => Some(c.subscribe_notifications()),
            Self::Http(_) => None,
        }
    }
}

/// Errors when building a namespaced tool identifier.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NamespaceError {
    #[error("separator must not be empty")]
    EmptySeparator,
    #[error("backend id or tool name must not be empty")]
    EmptyPart,
    #[error("backend id '{0}' must not contain tool separator '{1}'")]
    SeparatorInBackendId(String, String),
    #[error("tool name '{0}' must not contain tool separator '{1}'")]
    SeparatorInToolName(String, String),
}

/// Build `<backend_id><separator><tool_name>`, rejecting names that contain `separator` (FR-BE-2).
pub fn namespace_tool(
    backend_id: &str,
    tool_name: &str,
    separator: &str,
) -> Result<String, NamespaceError> {
    if separator.is_empty() {
        return Err(NamespaceError::EmptySeparator);
    }
    if backend_id.is_empty() || tool_name.is_empty() {
        return Err(NamespaceError::EmptyPart);
    }
    if backend_id.contains(separator) {
        return Err(NamespaceError::SeparatorInBackendId(
            backend_id.to_string(),
            separator.to_string(),
        ));
    }
    if tool_name.contains(separator) {
        return Err(NamespaceError::SeparatorInToolName(
            tool_name.to_string(),
            separator.to_string(),
        ));
    }
    Ok(format!("{backend_id}{separator}{tool_name}"))
}

/// Split a namespaced tool name into `(backend_id, tool_name)`, returning `None` if malformed
/// or if the tool portion itself contains `separator`.
pub fn split_namespaced_tool<'a>(
    namespaced: &'a str,
    separator: &str,
) -> Option<(&'a str, &'a str)> {
    if separator.is_empty() {
        return None;
    }
    let (backend_id, tool_name) = namespaced.split_once(separator)?;
    if backend_id.is_empty() || tool_name.is_empty() || tool_name.contains(separator) {
        return None;
    }
    Some((backend_id, tool_name))
}

/// Current lifecycle status of a configured backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendStatus {
    Healthy,
    Failed(String),
}

/// A managed backend entry in the registry.
pub struct BackendHandle {
    pub config: BackendConfig,
    pub client: Option<BackendClient>,
    pub status: BackendStatus,
}

/// Registry of all configured backends.
pub struct BackendRegistry {
    backends: BTreeMap<String, BackendHandle>,
}

impl BackendRegistry {
    /// Start and initialize all configured backends. Failures are isolated per backend (FR-BE-5).
    pub async fn start(configs: &[BackendConfig]) -> Self {
        let mut backends = BTreeMap::new();

        for cfg in configs {
            let (client, status) = match start_one(cfg).await {
                Ok(c) => (Some(c), BackendStatus::Healthy),
                Err(e) => (None, BackendStatus::Failed(e.to_string())),
            };
            backends.insert(
                cfg.id.clone(),
                BackendHandle {
                    config: cfg.clone(),
                    client,
                    status,
                },
            );
        }

        Self { backends }
    }

    /// Health map of every configured backend.
    pub fn health(&self) -> BTreeMap<String, BackendStatus> {
        self.backends
            .iter()
            .map(|(id, h)| (id.clone(), h.status.clone()))
            .collect()
    }

    /// Look up a backend by its configured id.
    pub fn get(&self, id: &str) -> Option<&BackendHandle> {
        self.backends.get(id)
    }

    /// Sorted list of healthy backend ids.
    pub fn healthy_ids(&self) -> Vec<&str> {
        self.backends
            .iter()
            .filter_map(|(id, h)| {
                if h.status == BackendStatus::Healthy {
                    Some(id.as_str())
                } else {
                    None
                }
            })
            .collect()
    }

    /// Iterate over all backend handles.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &BackendHandle)> {
        self.backends.iter()
    }

    /// Fetch raw (un-namespaced) tools from a single healthy backend, following cursors (FR-PROTO-6).
    pub async fn list_backend_tools(&self, backend_id: &str) -> Vec<Value> {
        let Some(client) = self
            .backends
            .get(backend_id)
            .and_then(|h| h.client.as_ref())
        else {
            return Vec::new();
        };
        fetch_backend_tools(client).await
    }

    /// Fetch and merge `tools/list` from all healthy backends, following `nextCursor` pagination
    /// to completion (FR-PROTO-6) and namespacing every valid tool (FR-BE-2).
    pub async fn list_all_tools(&self, separator: &str) -> Vec<Value> {
        let mut merged = Vec::new();
        for (backend_id, handle) in &self.backends {
            let Some(client) = &handle.client else {
                continue;
            };
            let backend_tools = fetch_backend_tools(client).await;
            for mut tool in backend_tools {
                let Some(raw_name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                match namespace_tool(backend_id, raw_name, separator) {
                    Ok(namespaced) => {
                        if let Some(obj) = tool.as_object_mut() {
                            obj.insert("name".into(), Value::String(namespaced));
                            merged.push(tool);
                        }
                    }
                    Err(_) => {
                        // Tool names containing the separator are rejected (FR-BE-2).
                    }
                }
            }
        }
        merged
    }
}

async fn fetch_backend_tools(client: &BackendClient) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_CURSOR_PAGES {
        let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
        let Ok(resp) = client.request("tools/list", params).await else {
            break;
        };
        let ResponsePayload::Result(res) = resp.payload else {
            break;
        };
        if let Some(tools) = res.get("tools").and_then(Value::as_array) {
            out.extend(tools.iter().cloned());
        }
        match res.get("nextCursor").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
            _ => break,
        }
    }

    out
}

async fn start_one(cfg: &BackendConfig) -> Result<BackendClient, TransportError> {
    match &cfg.transport {
        BackendTransport::Stdio(stdio_cfg) => {
            let client = StdioBackendClient::connect(stdio_cfg).await?;
            client.initialize(SUPPORTED_PROTOCOL_VERSIONS[0]).await?;
            Ok(BackendClient::Stdio(Arc::new(client)))
        }
        BackendTransport::Http(http_cfg) => {
            let creds = BackendCredentialProvider::from_config(&cfg.credentials)?;
            let client = HttpBackendClient::with_tls_pin(
                http_cfg.url.clone(),
                creds,
                http_cfg.tls_pin_sha256.clone(),
            );
            client.initialize(SUPPORTED_PROTOCOL_VERSIONS[0]).await?;
            Ok(BackendClient::Http(Arc::new(client)))
        }
    }
}
