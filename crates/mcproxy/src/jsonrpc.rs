//! JSON-RPC 2.0 codec, framing, and SPEC §7 error codes (FR-PROTO-4).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// Required JSON-RPC protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// Standard JSON-RPC 2.0 and mcproxy SPEC §7 error codes.
pub mod codes {
    // Standard JSON-RPC 2.0 codes
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    // mcproxy domain codes (SPEC §7)
    pub const TOOL_DRIFT: i32 = -32001;
    pub const TOOL_UNPINNED: i32 = -32001;
    pub const POLICY_DENIED: i32 = -32002;
    pub const APPROVAL_DENIED: i32 = -32003;
    pub const APPROVAL_TIMEOUT: i32 = -32003;
    pub const BACKEND_UNAVAILABLE: i32 = -32004;
    pub const RATE_LIMITED: i32 = -32005;
    pub const BUDGET_EXHAUSTED: i32 = -32006;
    pub const LOOP_DETECTED: i32 = -32006;
    pub const AUDIT_UNAVAILABLE: i32 = -32007;
    pub const RESULT_TOO_LARGE: i32 = -32008;
    pub const BACKEND_CERT_MISMATCH: i32 = -32004;
}

/// Errors produced while decoding or encoding a JSON-RPC 2.0 message.
#[derive(Debug, Error)]
pub enum CodecError {
    #[error("JSON parse error: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("invalid JSON-RPC 2.0 message: {0}")]
    InvalidRequest(String),
}

impl CodecError {
    /// Corresponding JSON-RPC error code for this codec error.
    pub fn code(&self) -> i32 {
        match self {
            Self::Parse(_) => codes::PARSE_ERROR,
            Self::InvalidRequest(_) => codes::INVALID_REQUEST,
        }
    }
}

/// JSON-RPC request identifier (integer or string; null is disallowed on requests).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    Number(i64),
    String(String),
}

impl RequestId {
    fn from_value(v: Value) -> Result<Self, CodecError> {
        match v {
            Value::Number(n) => n
                .as_i64()
                .map(Self::Number)
                .ok_or_else(|| CodecError::InvalidRequest("id number must be an i64".into())),
            Value::String(s) => Ok(Self::String(s)),
            _ => Err(CodecError::InvalidRequest(
                "id must be an integer or string".into(),
            )),
        }
    }
}

/// A JSON-RPC 2.0 message: request, notification, or response.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request(Request),
    Notification(Notification),
    Response(Response),
}

/// A JSON-RPC 2.0 request (expects a response).
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub method: String,
    pub params: Option<Value>,
}

impl Request {
    pub fn new(id: RequestId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            id,
            method: method.into(),
            params,
        }
    }
}

/// A JSON-RPC 2.0 notification (no `id`, expects no response).
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub method: String,
    pub params: Option<Value>,
}

impl Notification {
    pub fn new(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            method: method.into(),
            params,
        }
    }
}

/// A JSON-RPC 2.0 response carrying either `result` or `error`.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub id: Option<RequestId>,
    pub payload: ResponsePayload,
}

/// Exclusive payload of a JSON-RPC 2.0 response.
#[derive(Debug, Clone, PartialEq)]
pub enum ResponsePayload {
    Result(Value),
    Error(ErrorObject),
}

impl Response {
    pub fn ok(id: RequestId, result: Value) -> Self {
        Self {
            id: Some(id),
            payload: ResponsePayload::Result(result),
        }
    }

    pub fn error(id: Option<RequestId>, error: ErrorObject) -> Self {
        Self {
            id,
            payload: ResponsePayload::Error(error),
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorObject {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl ErrorObject {
    pub fn new(code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            code,
            message: message.into(),
            data,
        }
    }

    /// Construct a proxy decision error carrying `decision_id` and `rule_ids` (SPEC §7).
    pub fn with_decision(
        code: i32,
        message: impl Into<String>,
        decision_id: &str,
        rule_ids: &[&str],
    ) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(json!({
                "decision_id": decision_id,
                "rule_ids": rule_ids,
            })),
        }
    }
}

/// Decode a JSON string into a strictly validated JSON-RPC 2.0 `Message`.
pub fn decode_str(input: &str) -> Result<Message, CodecError> {
    let value: Value = serde_json::from_str(input)?;
    decode_value(value)
}

/// Decode a single newline-delimited JSON-RPC frame (for stdio transport).
pub fn decode_line(line: &str) -> Result<Message, CodecError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(CodecError::InvalidRequest("empty line".into()));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(CodecError::InvalidRequest(
            "embedded newline in stdio JSON-RPC frame".into(),
        ));
    }
    decode_str(trimmed)
}

/// Decode a parsed `serde_json::Value` into a strictly validated JSON-RPC 2.0 `Message`.
pub fn decode_value(value: Value) -> Result<Message, CodecError> {
    let mut map = match value {
        Value::Object(m) => m,
        Value::Array(_) => {
            return Err(CodecError::InvalidRequest(
                "JSON-RPC batch arrays are not supported".into(),
            ));
        }
        _ => {
            return Err(CodecError::InvalidRequest(
                "JSON-RPC message must be an object".into(),
            ));
        }
    };

    match map.remove("jsonrpc") {
        Some(Value::String(v)) if v == JSONRPC_VERSION => {}
        _ => {
            return Err(CodecError::InvalidRequest(
                "jsonrpc field must be \"2.0\"".into(),
            ));
        }
    }

    let has_method = map.contains_key("method");
    let has_result = map.contains_key("result");
    let has_error = map.contains_key("error");

    if has_method {
        if has_result || has_error {
            return Err(CodecError::InvalidRequest(
                "request/notification must not contain result or error".into(),
            ));
        }
        let method = match map.remove("method") {
            Some(Value::String(m)) if !m.is_empty() => m,
            _ => {
                return Err(CodecError::InvalidRequest(
                    "method must be a non-empty string".into(),
                ));
            }
        };
        let params = match map.remove("params") {
            None => None,
            Some(p @ (Value::Object(_) | Value::Array(_))) => Some(p),
            Some(_) => {
                return Err(CodecError::InvalidRequest(
                    "params must be an object or array".into(),
                ));
            }
        };

        return match map.remove("id") {
            Some(id_val) => Ok(Message::Request(Request {
                id: RequestId::from_value(id_val)?,
                method,
                params,
            })),
            None => Ok(Message::Notification(Notification { method, params })),
        };
    }

    if has_result == has_error {
        return Err(CodecError::InvalidRequest(
            "response must contain exactly one of result or error".into(),
        ));
    }

    let id = match map.remove("id") {
        Some(Value::Null) => None,
        Some(v) => Some(RequestId::from_value(v)?),
        None => {
            return Err(CodecError::InvalidRequest(
                "response must include an id field".into(),
            ));
        }
    };

    if has_result {
        if id.is_none() {
            return Err(CodecError::InvalidRequest(
                "success response id must not be null".into(),
            ));
        }
        let result = map.remove("result").unwrap_or(Value::Null);
        Ok(Message::Response(Response {
            id,
            payload: ResponsePayload::Result(result),
        }))
    } else {
        let err_val = map.remove("error").unwrap_or(Value::Null);
        let error: ErrorObject = serde_json::from_value(err_val)
            .map_err(|e| CodecError::InvalidRequest(format!("invalid error object: {e}")))?;
        Ok(Message::Response(Response {
            id,
            payload: ResponsePayload::Error(error),
        }))
    }
}

/// Convert a `Message` to a `serde_json::Value` object.
pub fn to_value(msg: &Message) -> Result<Value, CodecError> {
    let mut map = Map::new();
    map.insert("jsonrpc".into(), Value::String(JSONRPC_VERSION.into()));

    match msg {
        Message::Request(req) => {
            map.insert("id".into(), serde_json::to_value(&req.id)?);
            map.insert("method".into(), Value::String(req.method.clone()));
            if let Some(params) = &req.params {
                map.insert("params".into(), params.clone());
            }
        }
        Message::Notification(notif) => {
            map.insert("method".into(), Value::String(notif.method.clone()));
            if let Some(params) = &notif.params {
                map.insert("params".into(), params.clone());
            }
        }
        Message::Response(resp) => {
            let id_val = match &resp.id {
                Some(id) => serde_json::to_value(id)?,
                None => Value::Null,
            };
            map.insert("id".into(), id_val);
            match &resp.payload {
                ResponsePayload::Result(res) => {
                    map.insert("result".into(), res.clone());
                }
                ResponsePayload::Error(err) => {
                    map.insert("error".into(), serde_json::to_value(err)?);
                }
            }
        }
    }

    Ok(Value::Object(map))
}

/// Encode a `Message` as compact JSON.
pub fn encode_str(msg: &Message) -> Result<String, CodecError> {
    let value = to_value(msg)?;
    Ok(serde_json::to_string(&value)?)
}

/// Encode a `Message` as a single newline-terminated JSON line (for stdio transport).
pub fn encode_line(msg: &Message) -> Result<String, CodecError> {
    let mut out = encode_str(msg)?;
    out.push('\n');
    Ok(out)
}
