//! `warden discover` (FR-GATE-11): drive an MCP stdio server through
//! `initialize` + `tools/list`, infer conservative capability drafts with a
//! real `description_sha256`, then require explicit approval before the
//! registry becomes active (`warden discover approve`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nanowarden_schema::capability::{
    Capability, McpAnnotations, ParamSchema, ParamType, ParamValue,
};
use nanowarden_schema::policy::{DataLevel, RiskLevel};
use serde_json::{json, Value};

use crate::common::{
    atomic_write, load_registry, parse_and_validate_capability_bytes, sha256_hex, to_pretty_json,
    CliError, CliResult,
};
use crate::i18n::Lang;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(first) = args.first() else {
        return Err(CliError::arg(
            "discover requires options (see `warden discover --help`)",
        ));
    };
    if first == "--help" || first == "-h" || first == "help" {
        println!("{}", lang.pick(HELP_EN, HELP_ZH));
        return Ok(0);
    }
    if first == "approve" {
        return run_approve(&args[1..], lang);
    }
    run_scan(args, lang)
}

fn run_scan(args: &[String], lang: Lang) -> CliResult {
    let mut out: Option<PathBuf> = None;
    let mut approve_registry: Option<PathBuf> = None;
    let mut yes = false;
    let mut downstream: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--out" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--out requires a value"))?;
                out = Some(PathBuf::from(value));
                i += 1;
            }
            "--approve" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--approve requires a value"))?;
                approve_registry = Some(PathBuf::from(value));
                i += 1;
            }
            "--yes" => yes = true,
            "--" => {
                downstream = args[i + 1..].to_vec();
                break;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden discover --help`)"
                )))
            }
        }
        i += 1;
    }
    let out = out.ok_or_else(|| CliError::arg("--out <draft_path> is required"))?;
    if downstream.is_empty() {
        return Err(CliError::arg(
            "downstream MCP server command missing after `--`",
        ));
    }
    let raw_tools = fetch_tools(&downstream)?;
    let drafts = build_capabilities(&raw_tools)?;
    let values: Vec<Value> = drafts
        .iter()
        .map(|draft| {
            serde_json::to_value(&draft.capability)
                .map_err(|e| CliError::fail(format!("serialize draft: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let draft_json =
        serde_json::to_string_pretty(&values).map_err(|e| CliError::fail(format!("{e}")))?;
    atomic_write(&out, draft_json.as_bytes()).map_err(CliError::fail)?;

    match lang {
        Lang::En => println!(
            "Discovered {} tool(s) from `{}`:",
            drafts.len(),
            downstream.join(" ")
        ),
        Lang::Zh => println!(
            "从 `{}` 发现 {} 个工具：",
            downstream.join(" "),
            drafts.len()
        ),
    }
    for draft in &drafts {
        let risk = risk_label(draft.capability.risk_level);
        println!(
            "  - {}: {} ({}, {}) — {}",
            draft.capability.tool,
            risk,
            draft.capability.access,
            data_level_label(draft.capability.data_level),
            draft.reason.describe(lang)
        );
    }
    match lang {
        Lang::En => {
            println!(
                "Draft written to {} (registered_by=discover-draft; NOT active until approved).",
                out.display()
            );
            println!(
                "Next: warden discover approve --draft {} --out registry.json --yes",
                out.display()
            );
        }
        Lang::Zh => {
            println!(
                "草稿已写入 {}（registered_by=discover-draft；未确认前不会生效）。",
                out.display()
            );
            println!(
                "下一步：warden discover approve --draft {} --out registry.json --yes",
                out.display()
            );
        }
    }
    if let Some(registry_path) = approve_registry {
        approve_values(&values, &registry_path, yes, lang)?;
    }
    Ok(0)
}

fn run_approve(args: &[String], lang: Lang) -> CliResult {
    let mut draft: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(APPROVE_HELP_EN, APPROVE_HELP_ZH));
                return Ok(0);
            }
            "--draft" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--draft requires a value"))?;
                draft = Some(PathBuf::from(value));
                i += 1;
            }
            "--out" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--out requires a value"))?;
                out = Some(PathBuf::from(value));
                i += 1;
            }
            "--yes" => yes = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden discover approve --help`)"
                )))
            }
        }
        i += 1;
    }
    let draft_path = draft.ok_or_else(|| CliError::arg("--draft <draft_path> is required"))?;
    let out_path = out.ok_or_else(|| CliError::arg("--out <registry_path> is required"))?;
    let bytes = std::fs::read(&draft_path)
        .map_err(|e| CliError::fail(format!("read {}: {e}", draft_path.display())))?;
    let parsed = nanowarden_schema::parse_strict_json(&bytes)
        .map_err(|e| CliError::fail(format!("draft strict JSON: {e}")))?;
    let values: Vec<Value> = match parsed {
        Value::Array(values) => values,
        Value::Object(map) => map
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| CliError::fail("draft object requires a `tools` array"))?,
        _ => {
            return Err(CliError::fail(
                "draft must be a JSON array of capability entries",
            ))
        }
    };
    if values.is_empty() {
        return Err(CliError::fail("draft contains no tools"));
    }
    approve_values(&values, &out_path, yes, lang)?;
    Ok(0)
}

fn approve_values(
    values: &[Value],
    out_path: &Path,
    yes: bool,
    lang: Lang,
) -> Result<(), CliError> {
    let mut candidates = Vec::with_capacity(values.len());
    for value in values {
        let mut cap: Capability = serde_json::from_value(value.clone())
            .map_err(|e| CliError::fail(format!("draft entry schema: {e}")))?;
        // A draft is promoted explicitly on approval, whatever its origin.
        cap.registered_by = String::from("discover-confirmed");
        let bytes = serde_json::to_vec(&cap)
            .map_err(|e| CliError::fail(format!("serialize capability: {e}")))?;
        parse_and_validate_capability_bytes(&bytes)
            .map_err(|e| CliError::fail(format!("capability `{}`: {e}", cap.tool)))?;
        candidates.push(cap);
    }

    let mut approved: Vec<Capability> = Vec::new();
    if yes {
        approved = candidates;
    } else {
        let stdin = std::io::stdin();
        for cap in candidates {
            let prompt = match lang {
                Lang::En => format!(
                    "Approve `{}` ({}, {}, {})? [y/N]: ",
                    cap.tool,
                    risk_label(cap.risk_level),
                    cap.access,
                    data_level_label(cap.data_level)
                ),
                Lang::Zh => format!(
                    "批准 `{}`（{}，{}，{}）？[y/N]: ",
                    cap.tool,
                    risk_label(cap.risk_level),
                    cap.access,
                    data_level_label(cap.data_level)
                ),
            };
            print!("{prompt}");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            // EOF (Ok(0)) or a read error ends the loop; an empty line
            // (plain Enter) rejects only the current tool and keeps asking.
            match stdin.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let answer = line.trim().to_lowercase();
            if answer == "y" || answer == "yes" {
                approved.push(cap);
            }
        }
    }
    if approved.is_empty() {
        return Err(CliError::fail(match lang {
            Lang::En => "no tools approved — registry not written",
            Lang::Zh => "未批准任何工具——未写入清单",
        }));
    }

    // Merge into an existing registry when present (preserve other active
    // entries and the disabled list; new approvals replace same-name tools).
    let mut active_values: Vec<Value> = Vec::new();
    let mut disabled: Vec<String> = Vec::new();
    if out_path.exists() {
        let bytes = std::fs::read(out_path)
            .map_err(|e| CliError::fail(format!("read {}: {e}", out_path.display())))?;
        let existing = nanowarden_schema::parse_strict_json(&bytes)
            .map_err(|e| CliError::fail(format!("existing registry strict JSON: {e}")))?;
        if let Some(active) = existing.get("active").and_then(Value::as_array) {
            active_values = active.clone();
        }
        if let Some(disabled_values) = existing.get("disabled").and_then(Value::as_array) {
            for entry in disabled_values {
                let name = entry.as_str().ok_or_else(|| {
                    CliError::fail("existing registry `disabled` entries must be strings")
                })?;
                disabled.push(name.to_string());
            }
        }
    }
    for cap in &approved {
        active_values.retain(|existing| {
            existing.get("tool").and_then(Value::as_str) != Some(cap.tool.as_str())
        });
        active_values.push(
            serde_json::to_value(cap)
                .map_err(|e| CliError::fail(format!("serialize capability: {e}")))?,
        );
    }
    let document = json!({ "active": active_values, "disabled": disabled });
    atomic_write(out_path, to_pretty_json(&document).as_bytes()).map_err(CliError::fail)?;
    // Final read-back proof: the written registry must load and validate.
    load_registry(out_path).map_err(CliError::fail)?;

    let names: Vec<&str> = approved.iter().map(|c| c.tool.as_str()).collect();
    match lang {
        Lang::En => println!(
            "Registry written: {} ({} approved tool(s): {})",
            out_path.display(),
            approved.len(),
            names.join(", ")
        ),
        Lang::Zh => println!(
            "清单已写入：{}（已批准 {} 个工具：{}）",
            out_path.display(),
            approved.len(),
            names.join("、")
        ),
    }
    Ok(())
}

// ─── MCP stdio handshake ────────────────────────────────────────────────

fn fetch_tools(command: &[String]) -> Result<Vec<Value>, CliError> {
    let (program, rest) = command
        .split_first()
        .ok_or_else(|| CliError::arg("downstream command missing"))?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| CliError::fail(format!("spawn `{program}`: {e}")))?;
    let result = handshake_tools(&mut child);
    cleanup_child(&mut child);
    result
}

fn handshake_tools(child: &mut Child) -> Result<Vec<Value>, CliError> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| CliError::fail("downstream stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CliError::fail("downstream stdout unavailable"))?;
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "warden-discover", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    send_line(&mut stdin, &initialize)?;
    wait_response(&rx, 1, deadline)?;
    send_line(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )?;
    send_line(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )?;
    let result = wait_response(&rx, 2, deadline)?;
    drop(stdin);
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| CliError::fail("tools/list result missing a `tools` array"))?;
    Ok(tools)
}

fn send_line(stdin: &mut impl Write, value: &Value) -> Result<(), CliError> {
    let line = serde_json::to_string(value).map_err(|e| CliError::fail(format!("{e}")))?;
    writeln!(stdin, "{line}")
        .map_err(|e| CliError::fail(format!("write downstream stdin: {e}")))?;
    stdin
        .flush()
        .map_err(|e| CliError::fail(format!("flush downstream stdin: {e}")))
}

fn wait_response(
    rx: &mpsc::Receiver<String>,
    id: u64,
    deadline: Instant,
) -> Result<Value, CliError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(CliError::fail(format!(
                "MCP handshake timed out waiting for response id {id}"
            )));
        }
        let line = match rx.recv_timeout(remaining) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(CliError::fail(format!(
                    "MCP handshake timed out waiting for response id {id}"
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(CliError::fail(format!(
                    "downstream closed stdout before responding to id {id}"
                )))
            }
        };
        let Ok(value) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if value.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if let Some(error) = value.get("error") {
            return Err(CliError::fail(format!(
                "downstream returned JSON-RPC error for id {id}: {error}"
            )));
        }
        if let Some(result) = value.get("result") {
            return Ok(result.clone());
        }
    }
}

fn cleanup_child(child: &mut Child) {
    drop(child.stdin.take());
    drop(child.stdout.take());
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

// ─── Tool → conservative capability draft ───────────────────────────────

struct DraftTool {
    capability: Capability,
    reason: InferenceReason,
}

enum InferenceReason {
    ReadOnly,
    Destructive,
    OpenWorld,
    NameKeyword(String),
    DefaultL3,
}

impl InferenceReason {
    fn describe(&self, lang: Lang) -> String {
        match (self, lang) {
            (InferenceReason::ReadOnly, Lang::En) => String::from("readOnlyHint=true"),
            (InferenceReason::ReadOnly, Lang::Zh) => String::from("readOnlyHint=true（只读注解）"),
            (InferenceReason::Destructive, Lang::En) => String::from("destructiveHint=true"),
            (InferenceReason::Destructive, Lang::Zh) => {
                String::from("destructiveHint=true（破坏性注解）")
            }
            (InferenceReason::OpenWorld, Lang::En) => String::from("openWorldHint=true"),
            (InferenceReason::OpenWorld, Lang::Zh) => {
                String::from("openWorldHint=true（外部世界注解）")
            }
            (InferenceReason::NameKeyword(keyword), Lang::En) => {
                format!("name matches `{keyword}`")
            }
            (InferenceReason::NameKeyword(keyword), Lang::Zh) => {
                format!("工具名命中 `{keyword}`")
            }
            (InferenceReason::DefaultL3, Lang::En) => {
                String::from("no read-only annotation — conservative default L3")
            }
            (InferenceReason::DefaultL3, Lang::Zh) => String::from("无只读注解——保守默认 L3"),
        }
    }
}

fn build_capabilities(tools: &[Value]) -> Result<Vec<DraftTool>, CliError> {
    let now = crate::common::now_ms();
    let mut drafts = Vec::with_capacity(tools.len());
    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::fail("tool entry missing `name`"))?;
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let schema = tool.get("inputSchema").cloned().unwrap_or(Value::Null);
        let mut annotations = McpAnnotations::default();
        if let Some(map) = tool.get("annotations").and_then(Value::as_object) {
            annotations.read_only_hint = map.get("readOnlyHint").and_then(Value::as_bool);
            annotations.destructive_hint = map.get("destructiveHint").and_then(Value::as_bool);
            annotations.idempotent_hint = map.get("idempotentHint").and_then(Value::as_bool);
            annotations.open_world_hint = map.get("openWorldHint").and_then(Value::as_bool);
        }
        let read_only = annotations.read_only_hint == Some(true);
        let destructive = annotations.destructive_hint == Some(true);
        let open_world = annotations.open_world_hint == Some(true);
        let name_lower = name.to_lowercase();
        const RISKY_KEYWORDS: [&str; 10] = [
            "delete", "remove", "rm", "send", "post", "exec", "shell", "run", "transfer", "pay",
        ];
        // Tokenize on non-alphanumeric separators so `format` / `alarm`
        // never false-hit `rm`; a token may still start with the keyword
        // to cover camelCase names like `deleteFile`.
        let tokens: Vec<&str> = name_lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|token| !token.is_empty())
            .collect();
        let matched_keyword = RISKY_KEYWORDS
            .iter()
            .find(|keyword| {
                tokens
                    .iter()
                    .any(|token| token == *keyword || token.starts_with(*keyword))
            })
            .copied();
        // Conservative order: a risky keyword / destructive / open-world
        // signal always wins over a claimed `readOnlyHint: true` (a lying
        // MCP server must not downgrade the draft below L4 for review).
        let (risk_level, access, data_level, reason) =
            if destructive || open_world || matched_keyword.is_some() {
                let reason = if destructive {
                    InferenceReason::Destructive
                } else if open_world {
                    InferenceReason::OpenWorld
                } else {
                    InferenceReason::NameKeyword(matched_keyword.unwrap_or("?").to_string())
                };
                (
                    RiskLevel::L4,
                    "write-irreversible",
                    DataLevel::Personal,
                    reason,
                )
            } else if read_only {
                (
                    RiskLevel::L1,
                    "read-only",
                    DataLevel::Public,
                    InferenceReason::ReadOnly,
                )
            } else {
                (
                    RiskLevel::L3,
                    "write",
                    DataLevel::Personal,
                    InferenceReason::DefaultL3,
                )
            };
        // Capability manifests require at least one annotation; missing
        // annotations become an explicit conservative `readOnlyHint: false`.
        let has_annotation = annotations.read_only_hint.is_some()
            || annotations.destructive_hint.is_some()
            || annotations.idempotent_hint.is_some()
            || annotations.open_world_hint.is_some();
        if !has_annotation {
            annotations.read_only_hint = Some(false);
        }
        let digest_doc = json!({
            "description": description,
            "inputSchema": schema,
        });
        let description_sha256 =
            sha256_hex(nanowarden_schema::to_canonical_json(&digest_doc).as_bytes());
        let params = infer_params(&schema);
        drafts.push(DraftTool {
            capability: Capability {
                tool: name.to_string(),
                description_sha256,
                risk_level,
                access: access.to_string(),
                data_level,
                params,
                mcp_annotations: annotations,
                registered_by: String::from("discover-draft"),
                registered_at_ms: now,
            },
            reason,
        });
    }
    Ok(drafts)
}

fn infer_params(schema: &Value) -> BTreeMap<String, ParamSchema> {
    let mut out = BTreeMap::new();
    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return out;
    };
    for (name, prop) in properties {
        let type_ = match prop.get("type").and_then(Value::as_str).unwrap_or("string") {
            "integer" => ParamType::Integer,
            "number" => ParamType::Number,
            "boolean" => ParamType::Boolean,
            "array" => ParamType::Array,
            "object" => ParamType::Object,
            _ => ParamType::String,
        };
        let description = prop
            .get("description")
            .and_then(Value::as_str)
            .map(|d| d.chars().take(256).collect::<String>())
            .filter(|d| !d.is_empty());
        let minimum = prop.get("minimum").and_then(Value::as_f64);
        let maximum = prop.get("maximum").and_then(Value::as_f64);
        let max_length = match type_ {
            ParamType::String => Some(
                prop.get("maxLength")
                    .and_then(Value::as_u64)
                    .unwrap_or(4096)
                    .max(1),
            ),
            ParamType::Array => prop.get("maxItems").and_then(Value::as_u64),
            _ => None,
        };
        let enum_ = prop
            .get("enum")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .take(64)
                    .filter_map(|item| match item {
                        Value::String(s) => Some(ParamValue::Str(s.clone())),
                        Value::Number(n) => n.as_f64().map(ParamValue::Num),
                        Value::Bool(b) => Some(ParamValue::Bool(*b)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .filter(|items| !items.is_empty());
        out.insert(
            name.clone(),
            ParamSchema {
                type_,
                required: Some(required.iter().any(|item| item == name)),
                description,
                minimum,
                maximum,
                max_length,
                enum_,
            },
        );
    }
    out
}

fn risk_label(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::L1 => "L1",
        RiskLevel::L2 => "L2",
        RiskLevel::L3 => "L3",
        RiskLevel::L4 => "L4",
    }
}

fn data_level_label(level: DataLevel) -> &'static str {
    match level {
        DataLevel::Any => "any",
        DataLevel::Public => "public",
        DataLevel::Personal => "personal",
        DataLevel::Credentials => "credentials",
        DataLevel::Device => "device",
    }
}

const HELP_EN: &str = "\
warden discover — scan an MCP server and draft a capability registry (FR-GATE-11)

USAGE:
    warden discover --out <draft_path> [--approve <registry_path>] [--yes] -- <downstream_mcp_cmd> [args...]
    warden discover approve --draft <draft_path> --out <registry_path> [--yes]

The draft never activates by itself: `discover approve` shows each tool and
writes `registered_by=discover-confirmed` entries after explicit approval.";

const HELP_ZH: &str = "\
warden discover — 扫描 MCP Server 生成能力清单草稿（FR-GATE-11）

用法:
    warden discover --out <草稿路径> [--approve <清单路径>] [--yes] -- <下游 MCP 命令> [参数...]
    warden discover approve --draft <草稿路径> --out <清单路径> [--yes]

草稿不会自动生效：`discover approve` 会逐项展示，经显式批准后才写入
`registered_by=discover-confirmed` 的正式条目。";

const APPROVE_HELP_EN: &str =
    "USAGE: warden discover approve --draft <draft_path> --out <registry_path> [--yes]";
const APPROVE_HELP_ZH: &str =
    "用法: warden discover approve --draft <草稿路径> --out <清单路径> [--yes]";
