//! Backend registry, startup isolation, and lifecycle management (FR-BE-1, FR-BE-4, FR-BE-5).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::{BackendConfig, BackendTransport};
use crate::transport::TransportError;
use crate::transport::stdio::{SUPPORTED_PROTOCOL_VERSIONS, StdioBackendClient};

/// Current lifecycle status of a configured backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendStatus {
    Healthy,
    Failed(String),
}

/// A managed backend entry in the registry.
pub struct BackendHandle {
    pub config: BackendConfig,
    pub client: Option<Arc<StdioBackendClient>>,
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
                Ok(c) => (Some(Arc::new(c)), BackendStatus::Healthy),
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
}

async fn start_one(cfg: &BackendConfig) -> Result<StdioBackendClient, TransportError> {
    match &cfg.transport {
        BackendTransport::Stdio(stdio_cfg) => {
            let client = StdioBackendClient::connect(stdio_cfg).await?;
            client.initialize(SUPPORTED_PROTOCOL_VERSIONS[0]).await?;
            Ok(client)
        }
        BackendTransport::Http(_) => Err(TransportError::Unsupported(
            "HTTP backend transport is not yet implemented".into(),
        )),
    }
}
