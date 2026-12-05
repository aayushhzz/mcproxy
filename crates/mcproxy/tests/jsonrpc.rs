//! JSON-RPC 2.0 codec and SPEC §7 error code tests (FR-PROTO-4).

use mcproxy::jsonrpc::{
    self, ErrorObject, JSONRPC_VERSION, Message, Notification, Request, RequestId, Response, codes,
};
use serde_json::json;

#[test]
fn jsonrpc_roundtrip_request() {
    let req = Request::new(
        RequestId::Number(42),
        "tools/call",
        Some(json!({ "name": "fs__read_file", "arguments": { "path": "/data/docs/a.txt" } })),
    );
    let msg = Message::Request(req.clone());

    let encoded = jsonrpc::encode_str(&msg).expect("encode request");
    let decoded = jsonrpc::decode_str(&encoded).expect("decode request");
    assert_eq!(decoded, msg);

    // Line-delimited framing (stdio) must not embed newlines and must roundtrip.
    let line = jsonrpc::encode_line(&msg).expect("encode line");
    assert!(line.ends_with('\n'));
    assert_eq!(line.matches('\n').count(), 1);
    assert_eq!(jsonrpc::decode_line(&line).expect("decode line"), msg);

    // String request IDs, notifications, and responses also roundtrip cleanly.
    let str_req = Message::Request(Request::new(
        RequestId::String("req-1".into()),
        "tools/list",
        None,
    ));
    let raw = jsonrpc::encode_str(&str_req).expect("encode string-id request");
    assert_eq!(
        jsonrpc::decode_str(&raw).expect("decode string-id"),
        str_req
    );

    let notif = Message::Notification(Notification::new(
        "notifications/cancelled",
        Some(json!({ "requestId": 42 })),
    ));
    let raw = jsonrpc::encode_str(&notif).expect("encode notification");
    assert_eq!(
        jsonrpc::decode_str(&raw).expect("decode notification"),
        notif
    );

    let ok_resp = Message::Response(Response::ok(RequestId::Number(42), json!({ "tools": [] })));
    let raw = jsonrpc::encode_str(&ok_resp).expect("encode ok response");
    assert_eq!(
        jsonrpc::decode_str(&raw).expect("decode ok response"),
        ok_resp
    );

    let err_resp = Message::Response(Response::error(
        Some(RequestId::Number(42)),
        ErrorObject::with_decision(
            codes::POLICY_DENIED,
            "policy_denied",
            "dec-123",
            &["default_deny"],
        ),
    ));
    let raw = jsonrpc::encode_str(&err_resp).expect("encode error response");
    let decoded_err = jsonrpc::decode_str(&raw).expect("decode error response");
    assert_eq!(decoded_err, err_resp);
    assert_eq!(JSONRPC_VERSION, "2.0");
}

#[test]
fn jsonrpc_rejects_invalid_version() {
    let cases = [
        // Wrong version
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        // Missing jsonrpc field
        r#"{"id":1,"method":"ping"}"#,
        // Numeric jsonrpc field
        r#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#,
        // Batch array (disallowed)
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
        // Both result and error in response
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32600,"message":"bad"}}"#,
        // Neither result nor error nor method
        r#"{"jsonrpc":"2.0","id":1}"#,
        // Invalid params type (must be object or array if present)
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":"not-structured"}"#,
        // Invalid null id on request
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
    ];

    for raw in cases {
        assert!(
            jsonrpc::decode_str(raw).is_err(),
            "expected invalid JSON-RPC message to be rejected: {raw}"
        );
    }
}

#[test]
fn jsonrpc_error_codes_match_spec() {
    // Standard JSON-RPC 2.0 codes (SPEC §7)
    assert_eq!(codes::PARSE_ERROR, -32700);
    assert_eq!(codes::INVALID_REQUEST, -32600);
    assert_eq!(codes::METHOD_NOT_FOUND, -32601);
    assert_eq!(codes::INVALID_PARAMS, -32602);
    assert_eq!(codes::INTERNAL_ERROR, -32603);

    // mcproxy domain error codes (SPEC §7)
    assert_eq!(codes::TOOL_DRIFT, -32001);
    assert_eq!(codes::TOOL_UNPINNED, -32001);
    assert_eq!(codes::POLICY_DENIED, -32002);
    assert_eq!(codes::APPROVAL_DENIED, -32003);
    assert_eq!(codes::APPROVAL_TIMEOUT, -32003);
    assert_eq!(codes::BACKEND_UNAVAILABLE, -32004);
    assert_eq!(codes::RATE_LIMITED, -32005);
    assert_eq!(codes::BUDGET_EXHAUSTED, -32006);
    assert_eq!(codes::LOOP_DETECTED, -32006);
    assert_eq!(codes::AUDIT_UNAVAILABLE, -32007);
    assert_eq!(codes::RESULT_TOO_LARGE, -32008);

    // Error data carries decision_id and rule_ids per SPEC §7.
    let err = ErrorObject::with_decision(
        codes::POLICY_DENIED,
        "policy_denied",
        "dec-abc",
        &["never-delete"],
    );
    let data = err.data.expect("decision error must carry data");
    assert_eq!(data["decision_id"], "dec-abc");
    assert_eq!(data["rule_ids"], json!(["never-delete"]));
}
