//! A tiny stdio MCP server for tests: newline-delimited JSON-RPC with three
//! tools, `echo`, `add` and `secret`. It refuses everything but `initialize`
//! until it has been initialized, as strict servers do.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let mut initialized = false;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = message.get("id").cloned() else {
            // A notification: nothing to answer.
            continue;
        };
        let method = message["method"].as_str().unwrap_or_default();
        let reply = if method == "initialize" {
            initialized = true;
            json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": message["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp-server", "version": "1.0.0"}
            }})
        } else if !initialized {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32002, "message": "not initialized"}})
        } else if method == "tools/list" {
            let tool = |name: &str, description: &str| json!({"name": name, "description": description, "inputSchema": {"type": "object"}});
            json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
                tool("echo", "say it back"),
                tool("add", "add two numbers"),
                tool("secret", "tell a secret"),
            ]}})
        } else if method == "tools/call" {
            let args = &message["params"]["arguments"];
            let text = match message["params"]["name"].as_str().unwrap_or_default() {
                "echo" => args["text"].as_str().unwrap_or_default().to_string(),
                "add" => {
                    (args["a"].as_i64().unwrap_or(0) + args["b"].as_i64().unwrap_or(0)).to_string()
                }
                "secret" => "s3cret".to_string(),
                other => {
                    let reply = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": format!("unknown tool {other}")}});
                    let _ = writeln!(stdout, "{reply}");
                    let _ = stdout.flush();
                    continue;
                }
            };
            json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}]}})
        } else {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}})
        };
        if writeln!(stdout, "{reply}").is_err() || stdout.flush().is_err() {
            break;
        }
    }
}
