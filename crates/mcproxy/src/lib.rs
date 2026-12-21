//! mcproxy: scoped MCP security and observability proxy. See docs/SPEC.md.
#![forbid(unsafe_code)]

pub mod approval;
pub mod audit;
pub mod auth;
pub mod backend;
pub mod config;
pub mod guards;
pub mod home;
pub mod init;
pub mod jsonrpc;
pub mod limits;
pub mod pin;
pub mod policy;
pub mod profile;
pub mod protect;
pub mod scan;
pub mod taint;
pub mod telemetry;
pub mod transport;

/// Crate version, exposed for `mcproxy --version` and audit records.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::VERSION.is_empty());
    }
}
