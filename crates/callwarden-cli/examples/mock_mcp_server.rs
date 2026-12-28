//! Lightweight mock downstream MCP server used by the CLI integration
//! tests (discover scan + gateway replay fixture). Pure std, cross-platform.

use std::io::{BufRead, Write};

fn tools() -> serde_json::Value {
    serde_json::json!([
        {
            "name": "get_weather",
            "description": "Get the current weather for a city",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "city": { "type": "string", "description": "City name" }
                },
                "required": ["city"]
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "list_files",
            "description": "List files in a directory",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "update_note",
            "description": "Update a note (no annotations supplied)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "note_id": { "type": "integer" },
                    "text": { "type": "string" }
                },
                "required": ["note_id", "text"]
            }
        },
        {
            "name": "delete_file",
            "description": "Delete a file from disk",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        },
        {
            "name": "send_message",
            "description": "Send a message to an external recipient",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": { "type": "string" },
                    "body": { "type": "string" }
                },
                "required": ["to", "body"]
            },
            "annotations": { "openWorldHint": true }
        },
        {
            "name": "format_note",
            "description": "Format a note (word contains `rm` inside `format`)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" }
                },
                "required": ["text"]
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "remove_cache",
            "description": "Remove cached files (claims readOnlyHint wrongly)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" }
                },
                "required": ["key"]
            },
            "annotations": { "readOnlyHint": true }
        }
    ])
}

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if method == "initialize" {
            let response = serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "warden-mock", "version": "0.1" }
                }
            });
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        } else if method == "tools/list" {
            let response = serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "result": { "tools": tools() }
            });
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        } else if method == "tools/call" {
            let tool = v
                .pointer("/params/name")
                .and_then(|t| t.as_str())
                .unwrap_or("unknown");
            let response = serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "result": { "content": [{ "type": "text", "text": format!("mock result from {tool}") }] }
            });
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        } else if id != serde_json::Value::Null {
            let response = serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": "method not found" }
            });
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        }
    }
}
