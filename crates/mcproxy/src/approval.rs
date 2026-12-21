//! Human-in-the-loop (HITL) approval queue and local admin API (FR-HITL-1..FR-HITL-6).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response as HttpResponse};
use axum::routing::{get, post};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

use crate::auth::JwtValidator;
use crate::config::RiskClass;
use crate::pin::{canonical_json, sha256_hex};

/// Submission passed when a tool call requires human approval.
#[derive(Debug, Clone)]
pub struct ApprovalSubmission {
    pub agent_id: String,
    pub run_id: String,
    pub tool: String,
    pub risk_class: RiskClass,
    pub args: Value,
    pub reasons: Vec<String>,
    pub taint_matches: usize,
    /// Active taint labels for operator context (FR-HITL-8).
    pub taint_labels: Vec<String>,
    /// Plain-language why this was flagged (FR-HITL-8).
    pub why_flagged: String,
}

/// Public view of a pending approval (FR-HITL-1). Never carries raw unredacted secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub agent_id: String,
    pub run_id: String,
    pub tool: String,
    pub risk_class: RiskClass,
    pub args_hash: String,
    pub args_preview: String,
    pub reasons: Vec<String>,
    pub taint_matches: usize,
    #[serde(default)]
    pub taint_labels: Vec<String>,
    #[serde(default)]
    pub why_flagged: String,
    pub expires_at_unix: u64,
}

/// Outcome returned to a blocked `tools/call` waiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved {
        reason: Option<String>,
        remember_run: bool,
    },
    Denied {
        reason: Option<String>,
    },
    TimedOut,
}

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("approval '{0}' not found or already decided")]
    NotFound(String),
}

struct PendingEntry {
    request: ApprovalRequest,
    tx: oneshot::Sender<ApprovalOutcome>,
}

/// Bound key for single-use / run-scoped approval matching: `(agent_id, run_id, tool, args_hash)`.
type ApprovalScopeKey = (String, String, String, String);

/// In-process HITL approval queue (FR-HITL-1, FR-HITL-2, FR-HITL-4, FR-HITL-5).
pub struct ApprovalQueue {
    timeout: Duration,
    progress_interval: Duration,
    pending: Mutex<HashMap<String, PendingEntry>>,
    remembered: Mutex<HashSet<ApprovalScopeKey>>,
}

impl ApprovalQueue {
    pub fn new(timeout: Duration, progress_interval: Duration) -> Self {
        Self {
            timeout,
            progress_interval,
            pending: Mutex::new(HashMap::new()),
            remembered: Mutex::new(HashSet::new()),
        }
    }

    /// Block until an operator approves or denies the call, or until `timeout` elapses (FR-HITL-2).
    /// Sends monotonic progress ticks to `progress_tx` every `progress_interval`.
    pub async fn request_approval(
        &self,
        sub: ApprovalSubmission,
        progress_tx: Option<mpsc::Sender<u64>>,
    ) -> ApprovalOutcome {
        let canonical_args = canonical_json(&sub.args);
        let args_hash = sha256_hex(canonical_args.as_bytes());
        let scope_key: ApprovalScopeKey = (
            sub.agent_id.clone(),
            sub.run_id.clone(),
            sub.tool.clone(),
            args_hash.clone(),
        );

        // FR-HITL-5: run-scoped remember auto-approves identical (agent, run, tool, args_hash).
        if self
            .remembered
            .lock()
            .expect("remembered lock")
            .contains(&scope_key)
        {
            return ApprovalOutcome::Approved {
                reason: Some("remembered for run".into()),
                remember_run: true,
            };
        }

        let id = generate_approval_id();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let preview = crate::audit::redacted_args_preview(&sub.args, 200);

        let request = ApprovalRequest {
            id: id.clone(),
            agent_id: sub.agent_id,
            run_id: sub.run_id,
            tool: sub.tool,
            risk_class: sub.risk_class,
            args_hash,
            args_preview: preview,
            reasons: sub.reasons,
            taint_matches: sub.taint_matches,
            taint_labels: sub.taint_labels,
            why_flagged: sub.why_flagged,
            expires_at_unix: now_unix + self.timeout.as_secs(),
        };

        let (tx, mut rx) = oneshot::channel();
        self.pending
            .lock()
            .expect("pending lock")
            .insert(id.clone(), PendingEntry { request, tx });

        let deadline = tokio::time::sleep(self.timeout);
        tokio::pin!(deadline);

        let mut ticker =
            tokio::time::interval(self.progress_interval.max(Duration::from_millis(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so we emit after the first interval.
        ticker.tick().await;
        let mut tick_count: u64 = 0;

        loop {
            tokio::select! {
                res = &mut rx => {
                    return res.unwrap_or(ApprovalOutcome::Denied {
                        reason: Some("approval channel closed".into()),
                    });
                }
                _ = &mut deadline => {
                    self.pending.lock().expect("pending lock").remove(&id);
                    return ApprovalOutcome::TimedOut;
                }
                _ = ticker.tick() => {
                    tick_count += 1;
                    if let Some(ref ptx) = progress_tx {
                        let _ = ptx.try_send(tick_count);
                    }
                }
            }
        }
    }

    /// List all currently pending approvals.
    pub fn list_pending(&self) -> Vec<ApprovalRequest> {
        let guard = self.pending.lock().expect("pending lock");
        let mut items: Vec<ApprovalRequest> = guard.values().map(|e| e.request.clone()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    /// Inspect one pending approval by ID.
    pub fn get_pending(&self, id: &str) -> Option<ApprovalRequest> {
        self.pending
            .lock()
            .expect("pending lock")
            .get(id)
            .map(|e| e.request.clone())
    }

    /// Approve or deny a pending request (single-use; removes from pending immediately, FR-HITL-4).
    pub fn decide(
        &self,
        id: &str,
        approved: bool,
        reason: Option<String>,
        remember_run: bool,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let entry = self
            .pending
            .lock()
            .expect("pending lock")
            .remove(id)
            .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;

        let req = entry.request.clone();
        if approved && remember_run {
            let key: ApprovalScopeKey = (
                req.agent_id.clone(),
                req.run_id.clone(),
                req.tool.clone(),
                req.args_hash.clone(),
            );
            self.remembered.lock().expect("remembered lock").insert(key);
        }

        let outcome = if approved {
            ApprovalOutcome::Approved {
                reason,
                remember_run,
            }
        } else {
            ApprovalOutcome::Denied { reason }
        };
        let _ = entry.tx.send(outcome);
        Ok(req)
    }

    /// Clear any run-scoped remembered approvals for `run_id`.
    pub fn clear_run(&self, run_id: &str) {
        self.remembered
            .lock()
            .expect("remembered lock")
            .retain(|(_, r, _, _)| r != run_id);
    }

    /// Verify that an approval request is bound to the exact `(agent_id, run_id, tool, canonical args_hash)` (FR-HITL-4).
    pub fn matches_binding(
        req: &ApprovalRequest,
        agent_id: &str,
        run_id: &str,
        tool: &str,
        args: &Value,
    ) -> bool {
        let hash = sha256_hex(canonical_json(args).as_bytes());
        req.agent_id == agent_id
            && req.run_id == run_id
            && req.tool == tool
            && req.args_hash == hash
    }
}

fn generate_approval_id() -> String {
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    format!("apr_{}", hex::encode(bytes))
}

struct AdminState {
    queue: Arc<ApprovalQueue>,
    admin_token: String,
    mcp_jwt: Option<Arc<JwtValidator>>,
}

#[derive(Debug, Default, Deserialize)]
struct DecideBody {
    reason: Option<String>,
    #[serde(default)]
    remember: Option<String>,
}

/// Build the local Admin API router (FR-HITL-3, FR-HITL-6).
/// Rejects any token valid for the MCP endpoint with HTTP 401.
pub fn admin_router(
    queue: Arc<ApprovalQueue>,
    admin_token: String,
    mcp_jwt: Option<Arc<JwtValidator>>,
) -> Router {
    let state = Arc::new(AdminState {
        queue,
        admin_token,
        mcp_jwt,
    });
    Router::new()
        .route("/admin/approvals", get(admin_list))
        .route("/admin/approvals/{id}", get(admin_show))
        .route("/admin/approvals/{id}/approve", post(admin_approve))
        .route("/admin/approvals/{id}/deny", post(admin_deny))
        .with_state(state)
}

async fn check_admin_auth(state: &AdminState, headers: &HeaderMap) -> Result<(), HttpResponse> {
    if state.admin_token.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "admin auth not configured").into_response());
    }
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err((StatusCode::UNAUTHORIZED, "missing bearer token").into_response());
    };
    let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return Err((StatusCode::UNAUTHORIZED, "malformed bearer token").into_response());
    };

    // FR-HITL-6: agents can never approve; reject any token valid for the MCP endpoint.
    if let Some(jwt) = &state.mcp_jwt
        && jwt.validate_bearer(token).await.is_ok()
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            "MCP tokens cannot access admin API",
        )
            .into_response());
    }

    if token != state.admin_token {
        return Err((StatusCode::UNAUTHORIZED, "invalid admin token").into_response());
    }
    Ok(())
}

async fn admin_list(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> HttpResponse {
    if let Err(resp) = check_admin_auth(&state, &headers).await {
        return resp;
    }
    let list = state.queue.list_pending();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
    )
        .into_response()
}

async fn admin_show(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> HttpResponse {
    if let Err(resp) = check_admin_auth(&state, &headers).await {
        return resp;
    }
    match state.queue.get_pending(&id) {
        Some(req) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&req).unwrap_or_else(|_| "{}".into()),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn admin_approve(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> HttpResponse {
    if let Err(resp) = check_admin_auth(&state, &headers).await {
        return resp;
    }
    let parsed: DecideBody = serde_json::from_slice(&body).unwrap_or_default();
    let remember_run = parsed.remember.as_deref() == Some("run");
    match state.queue.decide(&id, true, parsed.reason, remember_run) {
        Ok(req) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "status": "approved", "id": req.id }).to_string(),
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn admin_deny(
    State(state): State<Arc<AdminState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> HttpResponse {
    if let Err(resp) = check_admin_auth(&state, &headers).await {
        return resp;
    }
    let parsed: DecideBody = serde_json::from_slice(&body).unwrap_or_default();
    match state.queue.decide(&id, false, parsed.reason, false) {
        Ok(req) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "status": "denied", "id": req.id }).to_string(),
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
