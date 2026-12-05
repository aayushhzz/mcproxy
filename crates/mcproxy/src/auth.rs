//! Caller identity (principals) and authentication helpers (FR-ING-*).

use thiserror::Error;

use crate::config::Config;

/// Authenticated caller identity attached to every request (SPEC §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub agent_id: String,
    pub user: Option<String>,
    pub scopes: Vec<String>,
}

/// Authentication / principal resolution errors.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("stdio ingress requires [ingress.stdio] agent_id in config")]
    MissingStdioPrincipal,
}

impl Principal {
    /// Resolve the stdio principal from `[ingress.stdio] agent_id` (FR-ING-4).
    /// Fails closed if `[ingress.stdio]` is absent or empty.
    pub fn from_stdio_config(cfg: &Config) -> Result<Self, AuthError> {
        let stdio = cfg
            .ingress
            .stdio
            .as_ref()
            .ok_or(AuthError::MissingStdioPrincipal)?;
        let agent_id = stdio.agent_id.trim();
        if agent_id.is_empty() {
            return Err(AuthError::MissingStdioPrincipal);
        }
        Ok(Self {
            agent_id: agent_id.to_string(),
            user: None,
            scopes: Vec::new(),
        })
    }
}
