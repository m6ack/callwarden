//! `warden scan-text` — run the deterministic `nanowarden-scan` input
//! scanner over supplied text and print its `GW-017` findings.
//!
//! Single text (`--text` / `--file`) or a batch of JSON strings on stdin
//! (`--stdin-jsonl`, one JSON string or `{"text": "..."}` object per line).
//! The scanner is a noise-reduction layer only; findings never allow.

use std::io::{BufRead, Write};

use nanowarden_scan::scan_input;
use serde_json::{json, Value};

use crate::common::{CliError, CliResult};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut text: Option<String> = None;
    let mut file: Option<String> = None;
    let mut stdin_jsonl = false;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--text" => {
                text = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--text requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--file" => {
                file = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--file requires a value"))?
                        .clone(),
                );
                i += 1;
            }
            "--stdin-jsonl" => stdin_jsonl = true,
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden scan-text --help`)"
                )))
            }
        }
        i += 1;
    }
    let sources =
        usize::from(text.is_some()) + usize::from(file.is_some()) + usize::from(stdin_jsonl);
    if sources != 1 {
        return Err(CliError::arg(
            "provide exactly one of --text <text>, --file <path>, or --stdin-jsonl",
        ));
    }
    if stdin_jsonl {
        return run_stdin_jsonl();
    }
    let input = if let Some(text) = text {
        text
    } else {
        let path = file.unwrap_or_default();
        std::fs::read_to_string(&path).map_err(|e| CliError::fail(format!("{path}: {e}")))?
    };
    let report = scan_findings_json(&input);
    if json_output {
        println!("{}", report);
    } else if report["clean"].as_bool() == Some(true) {
        println!("{}", lang.pick("clean: no findings", "干净：未命中规则"));
    } else {
        let count = report["findings"]
            .as_array()
            .map(|items| items.len())
            .unwrap_or(0);
        println!("{}: {count}", lang.pick("flagged: findings", "命中规则数"));
        if let Some(items) = report["findings"].as_array() {
            for item in items {
                let rule = item["rule"].as_str().unwrap_or("?");
                let code = item["code"].as_str().unwrap_or("GW-017");
                println!("  {code} {rule}");
            }
        }
        if report["truncated_or_capped"].as_bool() == Some(true) {
            println!(
                "{}",
                lang.pick(
                    "note: decoding hit a depth/expansion cap",
                    "提示：解码达到深度/展开上限"
                )
            );
        }
    }
    Ok(0)
}

fn run_stdin_jsonl() -> CliResult {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for (index, line) in stdin.lock().lines().enumerate() {
        let line = line.map_err(|e| CliError::fail(format!("stdin: {e}")))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(trimmed)
            .map_err(|e| CliError::arg(format!("line {}: invalid JSON: {e}", index + 1)))?;
        let text = match parsed {
            Value::String(text) => text,
            Value::Object(map) => match map.get("text").and_then(Value::as_str) {
                Some(text) => text.to_string(),
                None => {
                    return Err(CliError::arg(format!(
                        "line {}: object requires a string `text` field",
                        index + 1
                    )))
                }
            },
            _ => {
                return Err(CliError::arg(format!(
                    "line {}: expected a JSON string or {{\"text\": \"...\"}}",
                    index + 1
                )))
            }
        };
        let mut report = scan_findings_json(&text);
        report["index"] = json!(index);
        let rendered = serde_json::to_string(&report)
            .map_err(|e| CliError::fail(format!("serialize report: {e}")))?;
        if writeln!(stdout, "{rendered}").is_err() {
            break;
        }
    }
    let _ = stdout.flush();
    Ok(0)
}

fn scan_findings_json(text: &str) -> Value {
    let report = scan_input(text);
    let findings: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| serde_json::to_value(finding).unwrap_or(Value::Null))
        .collect();
    json!({
        "clean": report.is_clean(),
        "findings": findings,
        "truncated_or_capped": report.truncated_or_capped,
    })
}

const HELP_EN: &str = "\
warden scan-text — deterministic input scanner (GW-017 findings)

USAGE:
    warden scan-text --text <text> [--json]
    warden scan-text --file <path> [--json]
    warden scan-text --stdin-jsonl

Reads text and runs the nanowarden-scan input pipeline (normalization,
bounded decode, linear rules + 64-bit SimHash near-neighbour check). The
scanner is a noise-reduction layer only; findings may tighten decisions but
never allow. --stdin-jsonl accepts one JSON string or {\"text\": \"...\"}
object per line and writes one JSON report per line (with an `index`).";

const HELP_ZH: &str = "\
warden scan-text — 确定性输入扫描器（GW-017 发现）

用法:
    warden scan-text --text <文本> [--json]
    warden scan-text --file <路径> [--json]
    warden scan-text --stdin-jsonl

读取文本并运行 nanowarden-scan 输入管线（规范化、有界解码、线性规则 +
64 位 SimHash 近似模板检测）。扫描层只是降噪层：发现只能收紧判定、绝不
放行。--stdin-jsonl 每行接受一个 JSON 字符串或 {\"text\": \"...\"} 对象，
每行输出一条带 `index` 的 JSON 报告。";
