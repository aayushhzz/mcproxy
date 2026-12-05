//! Caller identity (principals), JWT validation (HS256 + JWKS), and RFC 8707/9728 helpers (FR-ING-*).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header,
};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex;

use crate::config::Config;

const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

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
    #[error("JWT ingress requires server.resource_uri for audience binding")]
    MissingResourceUri,
    #[error("HS256 key env var '{0}' is not set or empty")]
    MissingHs256Env(String),
    #[error("missing or malformed Bearer token")]
    MissingToken,
    #[error("invalid or expired JWT: {0}")]
    InvalidToken(String),
    #[error("unknown agent_id '{0}'")]
    UnknownAgent(String),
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

/// Validates inbound `Authorization: Bearer <JWT>` tokens against HS256 or JWKS (FR-ING-1..3).
pub struct JwtValidator {
    issuer: String,
    audience: String,
    agent_claim: String,
    hs256_secret: Option<Vec<u8>>,
    jwks_url: Option<String>,
    jwks_cache: Mutex<Option<(Instant, JwkSet)>>,
    http: reqwest::Client,
    known_agents: HashSet<String>,
}

impl JwtValidator {
    /// Build a validator from config, reading `hs256_key_env` from the process environment unless
    /// an explicit `hs256_secret_override` is provided.
    pub fn from_config(
        cfg: &Config,
        hs256_secret_override: Option<Vec<u8>>,
    ) -> Result<Option<Self>, AuthError> {
        let Some(jwt_cfg) = &cfg.ingress.jwt else {
            return Ok(None);
        };
        let audience = cfg
            .server
            .resource_uri
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or(AuthError::MissingResourceUri)?;

        let hs256_secret = match hs256_secret_override {
            Some(s) => Some(s),
            None => match &jwt_cfg.hs256_key_env {
                Some(env_name) => {
                    let val = std::env::var(env_name)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| AuthError::MissingHs256Env(env_name.clone()))?;
                    Some(val.into_bytes())
                }
                None => None,
            },
        };

        let known_agents: HashSet<String> = cfg.agents.iter().map(|a| a.id.clone()).collect();

        Ok(Some(Self {
            issuer: jwt_cfg.issuer.clone(),
            audience,
            agent_claim: jwt_cfg.agent_claim.clone(),
            hs256_secret,
            jwks_url: jwt_cfg.jwks_url.clone(),
            jwks_cache: Mutex::new(None),
            http: reqwest::Client::new(),
            known_agents,
        }))
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Validate a raw Bearer JWT string and return the resolved `Principal`.
    pub async fn validate_bearer(&self, token: &str) -> Result<Principal, AuthError> {
        let header = decode_header(token).map_err(|e| AuthError::InvalidToken(e.to_string()))?;

        let (key, alg) = match header.alg {
            Algorithm::HS256 => {
                let secret = self
                    .hs256_secret
                    .as_ref()
                    .ok_or_else(|| AuthError::InvalidToken("HS256 is not configured".into()))?;
                (DecodingKey::from_secret(secret), Algorithm::HS256)
            }
            Algorithm::RS256 | Algorithm::ES256 => {
                let jwks = self.load_jwks().await?;
                let jwk = match &header.kid {
                    Some(kid) => jwks.find(kid),
                    None => jwks.keys.first(),
                }
                .ok_or_else(|| AuthError::InvalidToken("matching JWK not found".into()))?;
                let dk = DecodingKey::from_jwk(jwk)
                    .map_err(|e| AuthError::InvalidToken(e.to_string()))?;
                (dk, header.alg)
            }
            other => {
                return Err(AuthError::InvalidToken(format!(
                    "unsupported JWT alg: {other:?}"
                )));
            }
        };

        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.leeway = 60;
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let data = decode::<Value>(token, &key, &validation)
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;
        let claims = data.claims;

        // Extract agent_id: configured claim -> client_id -> sub (FR-ING-3).
        let agent_id = claims
            .get(&self.agent_claim)
            .and_then(Value::as_str)
            .or_else(|| claims.get("client_id").and_then(Value::as_str))
            .or_else(|| claims.get("sub").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| AuthError::InvalidToken("missing agent identity claim".into()))?
            .to_string();

        if !self.known_agents.contains(&agent_id) {
            return Err(AuthError::UnknownAgent(agent_id));
        }

        let user = claims
            .get("sub")
            .and_then(Value::as_str)
            .map(str::to_string);
        let scopes = claims
            .get("scope")
            .and_then(Value::as_str)
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default();

        Ok(Principal {
            agent_id,
            user,
            scopes,
        })
    }

    async fn load_jwks(&self) -> Result<JwkSet, AuthError> {
        let Some(url) = &self.jwks_url else {
            return Err(AuthError::InvalidToken("jwks_url is not configured".into()));
        };
        let mut cache = self.jwks_cache.lock().await;
        if let Some((fetched_at, set)) = cache.as_ref()
            && fetched_at.elapsed() < JWKS_CACHE_TTL
        {
            return Ok(set.clone());
        }
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| AuthError::InvalidToken(format!("JWKS fetch failed: {e}")))?;
        let set: JwkSet = resp
            .json()
            .await
            .map_err(|e| AuthError::InvalidToken(format!("JWKS parse failed: {e}")))?;
        *cache = Some((Instant::now(), set.clone()));
        Ok(set)
    }
}

/// Mint an HS256-signed JWT (dev/testing only, FR-CFG-4).
pub fn mint_hs256_token(secret: &[u8], claims: &Value) -> Result<String, AuthError> {
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| AuthError::InvalidToken(e.to_string()))
}
