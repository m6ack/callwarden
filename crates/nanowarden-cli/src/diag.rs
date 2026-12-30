//! `warden diag` — one-command redacted diagnostic snapshot for bug reports.
//!
//! The snapshot contains only structural metadata: version, OS/architecture,
//! config-file presence and validation state, registry counts/risk
//! distribution, audit-chain verification summary (entry count, latest hash,
//! chain health, recent deny/need-confirm counts). It never reads or emits
//! environment variables, secret values, raw user messages, raw tool
//! arguments or local filesystem paths.

use std::path::{Path, PathBuf};

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_schema::audit::AuditEntry;
use nanowarden_schema::decision::Verdict;
use serde_json::{json, Value};

use crate::common::{atomic_write, now_ms, to_pretty_json, CliError, CliResult};
use crate::i18n::Lang;

const RECENT_WINDOW_DAYS: u64 = 7;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut config_dir: Option<PathBuf> = None;
    let mut audit: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--config-dir" => {
                config_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--config-dir requires a value")
                    })?));
                i += 1;
            }
            "--audit" => {
                audit = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--audit requires a value"))?,
                ));
                i += 1;
            }
            "--out" => {
                out = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--out requires a value"))?,
                ));
                i += 1;
            }
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden diag --help`)"
                )))
            }
        }
        i += 1;
    }
    let config_dir = config_dir.unwrap_or_else(|| PathBuf::from(".nanowarden"));
    let audit_path = audit.unwrap_or_else(|| config_dir.join("audit.jsonl"));
    let policy_path = config_dir.join("policy.json");
    let registry_path = config_dir.join("registry.json");

    let policy = policy_snapshot(&policy_path);
    let registry = registry_snapshot(&registry_path);
    let audit = audit_snapshot(&audit_path);
    let chain_ok = matches!(
        audit["chain"].as_str().unwrap_or("missing"),
        "valid" | "missing"
    );
    let ok = policy["valid"].as_bool().unwrap_or(false)
        && registry["valid"].as_bool().unwrap_or(false)
        && chain_ok;
    let recent_errors = audit["recent_errors"].as_u64().unwrap_or(0);

    let snapshot = json!({
        "schema": 1,
        "ok": ok,
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "config_dir_present": config_dir.is_dir(),
        "policy": policy,
        "registry": registry,
        "audit": audit,
        "recent_errors": recent_errors,
        "recent_window_days": RECENT_WINDOW_DAYS,
    });

    if let Some(path) = &out {
        atomic_write(path, to_pretty_json(&snapshot).as_bytes()).map_err(CliError::fail)?;
    }
    if json_output {
        println!("{}", to_pretty_json(&snapshot));
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!(
                "NanoWarden diagnostic snapshot — version {} · {} {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("  Config directory: present");
            println!(
                "  Policy: {}",
                if policy["valid"].as_bool().unwrap_or(false) {
                    format!(
                        "valid ({}, revision {})",
                        policy["policy_id"].as_str().unwrap_or("?"),
                        policy["revision"].as_u64().unwrap_or(0)
                    )
                } else if policy["present"].as_bool().unwrap_or(false) {
                    format!(
                        "INVALID ({})",
                        policy["error_code"].as_str().unwrap_or("invalid")
                    )
                } else {
                    String::from("missing")
                }
            );
            println!(
                "  Registry: {}",
                if registry["valid"].as_bool().unwrap_or(false) {
                    format!(
                        "valid ({} active, {} disabled; L1:{} L2:{} L3:{} L4:{})",
                        registry["active"].as_u64().unwrap_or(0),
                        registry["disabled"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L1"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L2"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L3"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L4"].as_u64().unwrap_or(0),
                    )
                } else if registry["present"].as_bool().unwrap_or(false) {
                    format!(
                        "INVALID ({})",
                        registry["error_code"].as_str().unwrap_or("invalid")
                    )
                } else {
                    String::from("missing")
                }
            );
            println!(
                "  Audit chain: {} (entries {}, latest hash {}, recent errors {})",
                audit["chain"].as_str().unwrap_or("missing"),
                audit["entries_total"].as_u64().unwrap_or(0),
                audit["latest_hash"].as_str().unwrap_or("(none)"),
                recent_errors
            );
            if let Some(path) = &out {
                println!("  Snapshot written: {}", path.display());
            }
        }
        Lang::Zh => {
            println!(
                "NanoWarden 诊断快照 — 版本 {} · {} {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!("  配置目录：存在");
            println!(
                "  策略：{}",
                if policy["valid"].as_bool().unwrap_or(false) {
                    format!(
                        "有效（{}，修订 {}）",
                        policy["policy_id"].as_str().unwrap_or("?"),
                        policy["revision"].as_u64().unwrap_or(0)
                    )
                } else if policy["present"].as_bool().unwrap_or(false) {
                    format!(
                        "无效（{}）",
                        policy["error_code"].as_str().unwrap_or("invalid")
                    )
                } else {
                    String::from("缺失")
                }
            );
            println!(
                "  能力清单：{}",
                if registry["valid"].as_bool().unwrap_or(false) {
                    format!(
                        "有效（活跃 {}、禁用 {}；L1:{} L2:{} L3:{} L4:{}）",
                        registry["active"].as_u64().unwrap_or(0),
                        registry["disabled"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L1"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L2"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L3"].as_u64().unwrap_or(0),
                        registry["risk_levels"]["L4"].as_u64().unwrap_or(0),
                    )
                } else if registry["present"].as_bool().unwrap_or(false) {
                    format!(
                        "无效（{}）",
                        registry["error_code"].as_str().unwrap_or("invalid")
                    )
                } else {
                    String::from("缺失")
                }
            );
            println!(
                "  审计链：{}（条目 {}，最新哈希 {}，最近错误 {}）",
                audit["chain"].as_str().unwrap_or("missing"),
                audit["entries_total"].as_u64().unwrap_or(0),
                audit["latest_hash"].as_str().unwrap_or("（无）"),
                recent_errors
            );
            if let Some(path) = &out {
                println!("  快照已写入：{}", path.display());
            }
        }
    }
    Ok(0)
}

fn policy_snapshot(path: &Path) -> Value {
    if !path.exists() {
        return json!({
            "present": false,
            "valid": false,
            "policy_id": null,
            "revision": null,
            "error_code": null,
        });
    }
    match std::fs::read(path) {
        Err(_) => json!({
            "present": true,
            "valid": false,
            "policy_id": null,
            "revision": null,
            "error_code": "unreadable",
        }),
        Ok(bytes) => match nanowarden_schema::parse_and_validate_policy(&bytes) {
            Ok(policy) => json!({
                "present": true,
                "valid": true,
                "policy_id": policy.policy_id,
                "revision": policy.revision,
                "error_code": null,
            }),
            Err(error) => json!({
                "present": true,
                "valid": false,
                "policy_id": null,
                "revision": null,
                "error_code": error.reason_code().to_string(),
            }),
        },
    }
}

fn registry_snapshot(path: &Path) -> Value {
    let empty_counts = json!({ "L1": 0, "L2": 0, "L3": 0, "L4": 0 });
    if !path.exists() {
        return json!({
            "present": false,
            "valid": false,
            "active": 0,
            "disabled": 0,
            "risk_levels": empty_counts,
            "error_code": null,
        });
    }
    let loaded = std::fs::read(path)
        .map_err(|_| "unreadable".to_string())
        .and_then(|bytes| {
            nanowarden_schema::parse_strict_json(&bytes)
                .map_err(|_| "invalid".to_string())
                .and_then(|_| {
                    crate::common::parse_registry_bytes(&bytes, "registry")
                        .map_err(|_| "invalid".to_string())
                })
        });
    match loaded {
        Ok(loaded) => {
            let mut l1 = 0usize;
            let mut l2 = 0usize;
            let mut l3 = 0usize;
            let mut l4 = 0usize;
            for capability in &loaded.active {
                match capability.risk_level {
                    nanowarden_schema::policy::RiskLevel::L1 => l1 += 1,
                    nanowarden_schema::policy::RiskLevel::L2 => l2 += 1,
                    nanowarden_schema::policy::RiskLevel::L3 => l3 += 1,
                    nanowarden_schema::policy::RiskLevel::L4 => l4 += 1,
                }
            }
            json!({
                "present": true,
                "valid": true,
                "active": loaded.active.len(),
                "disabled": loaded.disabled.len(),
                "risk_levels": { "L1": l1, "L2": l2, "L3": l3, "L4": l4 },
                "error_code": null,
            })
        }
        Err(code) => json!({
            "present": true,
            "valid": false,
            "active": 0,
            "disabled": 0,
            "risk_levels": empty_counts,
            "error_code": code,
        }),
    }
}

fn audit_snapshot(path: &Path) -> Value {
    if !path.exists() {
        return json!({
            "present": false,
            "entries_total": 0,
            "latest_hash": null,
            "chain": "missing",
            "broken_index": null,
            "parse_error_line": null,
            "recent_errors": 0,
            "recent_deny": 0,
            "recent_need_confirm": 0,
            "recent_window_days": RECENT_WINDOW_DAYS,
        });
    }
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(_) => {
            return json!({
                "present": true,
                "entries_total": 0,
                "latest_hash": null,
                "chain": "invalid",
                "broken_index": null,
                "parse_error_line": null,
                "recent_errors": 0,
                "recent_deny": 0,
                "recent_need_confirm": 0,
                "recent_window_days": RECENT_WINDOW_DAYS,
            })
        }
    };
    let mut entries: Vec<AuditEntry> = Vec::new();
    let mut parse_error_line: Option<usize> = None;
    for (line_index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(line) {
            Ok(entry) => entries.push(entry),
            Err(_) => {
                parse_error_line = Some(line_index + 1);
                break;
            }
        }
    }
    if let Some(line) = parse_error_line {
        return json!({
            "present": true,
            "entries_total": entries.len(),
            "latest_hash": entries.last().map(|entry| entry.hash.clone()),
            "chain": "invalid",
            "broken_index": null,
            "parse_error_line": line,
            "recent_errors": 0,
            "recent_deny": 0,
            "recent_need_confirm": 0,
            "recent_window_days": RECENT_WINDOW_DAYS,
        });
    }
    let (chain, broken_index) = match verify_chain(&entries) {
        ChainVerification::Valid => ("valid", None),
        ChainVerification::Broken { index } => ("broken", Some(index)),
    };
    let cutoff = now_ms().saturating_sub(RECENT_WINDOW_DAYS * 24 * 3600 * 1000);
    let mut recent_deny = 0u64;
    let mut recent_need_confirm = 0u64;
    for entry in entries.iter().filter(|entry| entry.ts_ms >= cutoff) {
        match entry.decision {
            Verdict::Deny => recent_deny += 1,
            Verdict::NeedConfirm => recent_need_confirm += 1,
            Verdict::Allow | Verdict::AllowFlagged => {}
        }
    }
    json!({
        "present": true,
        "entries_total": entries.len(),
        "latest_hash": entries.last().map(|entry| entry.hash.clone()),
        "chain": chain,
        "broken_index": broken_index,
        "parse_error_line": null,
        "recent_errors": recent_deny + recent_need_confirm,
        "recent_deny": recent_deny,
        "recent_need_confirm": recent_need_confirm,
        "recent_window_days": RECENT_WINDOW_DAYS,
    })
}

const HELP_EN: &str = "\
warden diag — export a redacted diagnostic snapshot for bug reports

USAGE:
    warden diag [--config-dir <dir>] [--audit <path>] [--out <file.json>] [--json]

OPTIONS:
    --config-dir <dir>   Directory containing policy.json / registry.json
                         [default: ./.nanowarden]
    --audit <path>       Audit JSONL path [default: <config-dir>/audit.jsonl]
    --out <file.json>    Write the redacted JSON snapshot to a file
    --json               Print the snapshot as JSON to stdout
    --help, -h           Show this help

The snapshot contains version, OS/architecture, policy/registry validity,
registry counts and risk distribution, audit-chain health (entries, latest
hash, recent error counts). It never includes environment variables, secret
values, raw user messages, raw tool arguments or local filesystem paths.";

const HELP_ZH: &str = "\
warden diag — 导出脱敏诊断快照（用于提交 GitHub Issue）

用法:
    warden diag [--config-dir <目录>] [--audit <路径>] [--out <file.json>] [--json]

选项:
    --config-dir <目录>   包含 policy.json / registry.json 的目录 [默认: ./.nanowarden]
    --audit <路径>        审计 JSONL 路径 [默认: <config-dir>/audit.jsonl]
    --out <file.json>     将脱敏 JSON 快照写入文件
    --json                将快照以 JSON 打印到 stdout
    --help, -h            显示帮助

快照仅包含版本、OS/架构、策略/注册表校验结果、注册表统计与风险分布、
审计链完整性摘要（条目数、最新哈希、最近错误计数），绝不包含环境变量、
密钥值、原始用户消息、原始工具参数或本机文件系统路径。";
