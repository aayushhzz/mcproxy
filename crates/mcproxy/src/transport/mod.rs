//! Client-side and backend-side MCP transports (FR-PROTO-2, FR-PROTO-3).

pub mod http;
pub mod stdio;

use thiserror::Error;

/// Errors produced by MCP transport operations.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("failed to spawn backend process: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON-RPC codec error: {0}")]
    Codec(#[from] crate::jsonrpc::CodecError),
    #[error("backend closed connection unexpectedly")]
    Closed,
    #[error("backend returned JSON-RPC error {code}: {message}")]
    Rpc { code: i32, message: String },
    #[error("unsupported transport: {0}")]
    Unsupported(String),
}
