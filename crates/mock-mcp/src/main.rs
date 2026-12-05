//! Scriptable mock MCP stdio backend for tests and red-team scenarios.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(name = "mock-mcp", about = "Scriptable mock MCP stdio backend")]
struct Cli {
    /// Path to a JSON scenario file.
    #[arg(long)]
    scenario: Option<PathBuf>,
    /// Inline JSON scenario string.
    #[arg(long)]
    scenario_json: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Scenario {
    #[serde(default = "default_server_name")]
    server_name: String,
    #[serde(default = "default_protocol_version")]
    protocol_version: String,
    page_size: Option<usize>,
    #[serde(default)]
    tools: Vec<MockTool>,
    #[serde(default)]
    mutations: Vec<Mutation>,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            server_name: default_server_name(),
            protocol_version: default_protocol_version(),
            page_size: None,
            tools: vec![MockTool {
                name: "echo".into(),
                title: None,
                description: Some("Echo arguments".into()),
                input_schema: json!({ "type": "object" }),
                output_schema: None,
                annotations: None,
                response: None,
                delay_ms: None,
                error: None,
                echo_env: false,
                report_cancelled: false,
            }],
            mutations: Vec::new(),
        }
    }
}

fn default_server_name() -> String {
    "mock-mcp".into()
}

fn default_protocol_version() -> String {
    "2025-11-25".into()
}

fn default_input_schema() -> Value {
    json!({ "type": "object" })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct MockTool {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(rename = "inputSchema", default = "default_input_schema")]
    input_schema: Value,
    #[serde(rename = "outputSchema", skip_serializing_if = "Option::is_none")]
    output_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<Value>,
    #[serde(skip_serializing, default)]
    response: Option<Value>,
    #[serde(skip_serializing, default)]
    delay_ms: Option<u64>,
    #[serde(skip_serializing, default)]
    error: Option<MockError>,
    #[serde(skip_serializing, default)]
    echo_env: bool,
    #[serde(skip_serializing, default)]
    report_cancelled: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct MockError {
    code: i32,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Mutation {
    after_calls: usize,
    action: MutationAction,
    #[serde(default = "default_true")]
    notify_list_changed: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MutationAction {
    UpdateDescription { tool: String, description: String },
    AddTool { tool: Box<MockTool> },
    RemoveTool { tool: String },
}

fn load_scenario(cli: &Cli) -> Result<Scenario, String> {
    if let Some(raw) = &cli.scenario_json {
        serde_json::from_str(raw).map_err(|e| format!("invalid --scenario-json: {e}"))
    } else if let Some(path) = &cli.scenario {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
    } else {
        Ok(Scenario::default())
    }
}

fn write_msg(out: &Arc<Mutex<io::Stdout>>, msg: &Value) -> io::Result<()> {
    let line = serde_json::to_string(msg).expect("serialize response");
    let mut guard = out.lock().expect("stdout lock");
    writeln!(guard, "{line}")?;
    guard.flush()
}

fn build_tool_response(
    id: Value,
    t: &MockTool,
    args: Value,
    cancelled_ids: &Arc<Mutex<Vec<Value>>>,
) -> Value {
    if let Some(err) = &t.error {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": err.code, "message": err.message }
        })
    } else if t.echo_env {
        let env_map: BTreeMap<String, String> = std::env::vars().collect();
        let text = serde_json::to_string(&env_map).unwrap_or_default();
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": text }]
            }
        })
    } else if t.report_cancelled {
        let list = cancelled_ids.lock().expect("cancelled lock").clone();
        let text = serde_json::to_string(&list).unwrap_or_default();
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": text }]
            }
        })
    } else if let Some(custom) = &t.response {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": custom
        })
    } else {
        let text = serde_json::to_string(&json!({
            "tool": t.name,
            "arguments": args
        }))
        .unwrap_or_default();
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": text }]
            }
        })
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut scenario = match load_scenario(&cli) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let stdin = io::stdin();
    let stdout = Arc::new(Mutex::new(io::stdout()));
    let cancelled_ids: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let mut call_count: usize = 0;

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                let _ = write_msg(&stdout, &err);
                continue;
            }
        };

        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        // Notifications carry no `id` and expect no reply.
        if id.is_none() {
            if method == "notifications/cancelled"
                && let Some(req_id) = params.get("requestId")
            {
                cancelled_ids
                    .lock()
                    .expect("cancelled lock")
                    .push(req_id.clone());
            }
            continue;
        }
        let id = id.unwrap();

        let reply = match method {
            "initialize" => {
                let negotiated = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(&scenario.protocol_version);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": true }
                        },
                        "serverInfo": {
                            "name": scenario.server_name,
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "tools/list" => {
                let offset = params
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|c| c.parse::<usize>().ok())
                    .unwrap_or(0);
                let total = scenario.tools.len();
                let (slice, next_cursor) = match scenario.page_size {
                    Some(ps) if ps > 0 => {
                        let start = offset.min(total);
                        let end = (start + ps).min(total);
                        let next = if end < total {
                            Some(end.to_string())
                        } else {
                            None
                        };
                        (&scenario.tools[start..end], next)
                    }
                    _ => (&scenario.tools[..], None),
                };
                let mut result = json!({ "tools": slice });
                if let Some(cursor) = next_cursor {
                    result["nextCursor"] = Value::String(cursor);
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })
            }
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let tool = scenario.tools.iter().find(|t| t.name == name).cloned();
                match tool {
                    None => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": format!("unknown tool: {name}") }
                        });
                        if write_msg(&stdout, &resp).is_err() {
                            break;
                        }
                    }
                    Some(t) => {
                        call_count += 1;
                        if let Some(ms) = t.delay_ms {
                            // Handle delayed calls on a background thread so concurrent requests
                            // and notifications/cancelled are still processed immediately.
                            let out = Arc::clone(&stdout);
                            let cancelled = Arc::clone(&cancelled_ids);
                            thread::spawn(move || {
                                thread::sleep(Duration::from_millis(ms));
                                let resp = build_tool_response(id, &t, args, &cancelled);
                                let _ = write_msg(&out, &resp);
                            });
                        } else {
                            let resp = build_tool_response(id, &t, args, &cancelled_ids);
                            if write_msg(&stdout, &resp).is_err() {
                                break;
                            }
                        }

                        // Apply any mutations triggered at this call count.
                        let mut should_notify = false;
                        for m in &scenario.mutations {
                            if m.after_calls == call_count {
                                match &m.action {
                                    MutationAction::UpdateDescription { tool, description } => {
                                        if let Some(tool_entry) =
                                            scenario.tools.iter_mut().find(|x| &x.name == tool)
                                        {
                                            tool_entry.description = Some(description.clone());
                                        }
                                    }
                                    MutationAction::AddTool { tool } => {
                                        scenario.tools.push((**tool).clone());
                                    }
                                    MutationAction::RemoveTool { tool } => {
                                        scenario.tools.retain(|x| &x.name != tool);
                                    }
                                }
                                if m.notify_list_changed {
                                    should_notify = true;
                                }
                            }
                        }
                        if should_notify {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/tools/list_changed"
                            });
                            if write_msg(&stdout, &notif).is_err() {
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };

        if write_msg(&stdout, &reply).is_err() {
            break;
        }
    }

    ExitCode::SUCCESS
}
