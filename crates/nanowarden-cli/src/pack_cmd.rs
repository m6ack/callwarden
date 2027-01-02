//! `warden pack` — built-in scenario policy packs (`list` / `show` / `apply`).
//!
//! Four curated `policy-v1` packs are compiled into `warden` via `include_str!`
//! so they work out of the box from any working directory without touching
//! the four zero-I/O core crates. `pack apply` validates the final policy
//! against all frozen bottom lines, creates a `policy rollback`-compatible
//! backup when overwriting an existing `policy.json`, and writes atomically.

use std::path::PathBuf;

use nanowarden_schema::parse_and_validate_policy;
use nanowarden_schema::validate::cage_write_dir_ok;
use serde_json::{json, Value};

use crate::common::{atomic_write, to_pretty_json, CliError, CliResult};
use crate::i18n::Lang;

pub struct PolicyPack {
    pub name: &'static str,
    pub title_en: &'static str,
    pub title_zh: &'static str,
    pub summary_en: &'static str,
    pub summary_zh: &'static str,
    pub boundary_en: &'static str,
    pub boundary_zh: &'static str,
    pub supports_work_dir: bool,
    pub raw_json: &'static str,
}

pub const BUILTIN_PACKS: &[PolicyPack] = &[
    PolicyPack {
        name: "grunt-work",
        title_en: "Local Personal Grunt-Work (Recommended)",
        title_zh: "本地个人苦力活推荐包",
        summary_en: "Interactive L4 confirmation + Task Cage with read-only inspection whitelist and skill/memory protection.",
        summary_zh: "交互式 L4 确认 + 工作笼子（支持 --work-dir 预授权目录与只读巡检白名单），同时保护技能/记忆文件。",
        boundary_en: "L1-L3 allow · L4 confirm (in-cage writes & whitelisted read-only commands auto-allow) · honeypots GW-019 · destructive commands GW-020",
        boundary_zh: "L1-L3 放行 · L4 确认（笼内写与只读巡检命令免批）· 蜜罐 GW-019 · 破坏命令 GW-020 · 保护技能/记忆面",
        supports_work_dir: true,
        raw_json: include_str!("../../../policies/packs/grunt-work.json"),
    },
    PolicyPack {
        name: "cron-safe",
        title_en: "Unattended Scheduled / Cron Jobs",
        title_zh: "无人值守定时任务包",
        summary_en: "Strict in-cage write pre-authorization, out-of-cage blocked, taint revokes cage pass, tightened budgets.",
        summary_zh: "严格笼内写预授权（配合 --work-dir），笼外一律阻断，污点自动撤销免批，预算紧缩防失控循环。",
        boundary_en: "L1-L2 allow · L3/L4 confirm (only clean in-cage writes & read-only inspection auto-allow) · tight budgets (30 steps / 15/min)",
        boundary_zh: "L1-L2 放行 · L3/L4 严格门控（仅干净笼内写与只读命令免批，笼外与污点一律阻断）· 紧缩预算（30 步 / 15 次每分）",
        supports_work_dir: true,
        raw_json: include_str!("../../../policies/packs/cron-safe.json"),
    },
    PolicyPack {
        name: "mcp-sandbox",
        title_en: "Third-Party MCP Server Strict Isolation",
        title_zh: "陌生第三方 MCP Server 强隔离包",
        summary_en: "Deny all L4 destructive/external actions by default, expanded honeypot tripwires, tight fanout and external-signal thresholds.",
        summary_zh: "默认拒绝未知工具与全部 L4 写/外发动作，扩展蜜罐绊线（含 .pem/.key/kube/token），紧缩并发与外置信号阈值。",
        boundary_en: "L1-L2 allow · L3 confirm · L4 hard deny · 8 honeypot globs · strict command allowlist (ls/pwd/rg)",
        boundary_zh: "L1-L2 放行 · L3 确认 · L4 硬拒绝 · 8 组蜜罐绊线 · 极窄命令白名单（仅 ls/pwd/rg）",
        supports_work_dir: false,
        raw_json: include_str!("../../../policies/packs/mcp-sandbox.json"),
    },
    PolicyPack {
        name: "edge-readonly",
        title_en: "Edge / In-Vehicle Read-Only Inspection",
        title_zh: "边缘/车端/只读巡检包",
        summary_en: "Block all L3/L4 write, delete, and execute actions; allow only L1/L2 read-only queries under tight budgets.",
        summary_zh: "全量禁止 L3/L4 写、删、外发与高危执行，仅放行 L1/L2 只读查询，适合边缘设备与只读巡检。",
        boundary_en: "L1-L2 allow · L3/L4 hard deny · 20-step / 10-per-min budget · minimal read-only command list",
        boundary_zh: "仅 L1/L2 放行 · L3/L4 一律硬拒绝 · 20 步 / 10 次每分紧缩预算 · 极简只读命令（ls/pwd/df/cat）",
        supports_work_dir: false,
        raw_json: include_str!("../../../policies/packs/edge-readonly.json"),
    },
];

pub fn find_pack(name: &str) -> Option<&'static PolicyPack> {
    let lower = name.trim().to_ascii_lowercase();
    BUILTIN_PACKS.iter().find(|p| p.name == lower)
}

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(sub) = args.first().map(String::as_str) else {
        println!("{}", lang.pick(HELP_EN, HELP_ZH));
        return Ok(0);
    };
    match sub {
        "--help" | "-h" | "help" => {
            println!("{}", lang.pick(HELP_EN, HELP_ZH));
            Ok(0)
        }
        "list" => run_list(&args[1..], lang),
        "show" => run_show(&args[1..], lang),
        "apply" => run_apply(&args[1..], lang),
        other => Err(CliError::arg(format!(
            "unknown `warden pack` subcommand `{other}` (expected list | show | apply; see `warden pack --help`)"
        ))),
    }
}

fn run_list(args: &[String], lang: Lang) -> CliResult {
    let mut json_output = false;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(LIST_HELP_EN, LIST_HELP_ZH));
                return Ok(0);
            }
            "--json" => json_output = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` for `warden pack list`"
                )))
            }
        }
    }

    if json_output {
        let items: Vec<Value> = BUILTIN_PACKS
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "title": lang.pick(p.title_en, p.title_zh),
                    "summary": lang.pick(p.summary_en, p.summary_zh),
                    "boundary": lang.pick(p.boundary_en, p.boundary_zh),
                    "supports_work_dir": p.supports_work_dir,
                })
            })
            .collect();
        println!(
            "{}",
            to_pretty_json(&json!({
                "packs": items,
                "total": BUILTIN_PACKS.len(),
            }))
        );
        return Ok(0);
    }

    match lang {
        Lang::En => println!(
            "Built-in NanoWarden policy packs ({}):",
            BUILTIN_PACKS.len()
        ),
        Lang::Zh => println!("内置 NanoWarden 场景策略包（{} 套）：", BUILTIN_PACKS.len()),
    }
    for p in BUILTIN_PACKS {
        let work_dir_tag = if p.supports_work_dir {
            " [--work-dir]"
        } else {
            ""
        };
        match lang {
            Lang::En => {
                println!("\n  {} — {}{}", p.name, p.title_en, work_dir_tag);
                println!("    use:      {}", p.summary_en);
                println!("    boundary: {}", p.boundary_en);
            }
            Lang::Zh => {
                println!("\n  {} — {}{}", p.name, p.title_zh, work_dir_tag);
                println!("    适用场景：{}", p.summary_zh);
                println!("    核心边界：{}", p.boundary_zh);
            }
        }
    }
    Ok(0)
}

fn run_show(args: &[String], lang: Lang) -> CliResult {
    let mut name: Option<String> = None;
    let mut json_output = false;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(SHOW_HELP_EN, SHOW_HELP_ZH));
                return Ok(0);
            }
            "--json" => json_output = true,
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` for `warden pack show`"
                )))
            }
            other => {
                if name.is_some() {
                    return Err(CliError::arg("only one pack name may be specified"));
                }
                name = Some(other.to_string());
            }
        }
    }
    let name = name.ok_or_else(|| {
        CliError::arg(
            "pack name is required (grunt-work | cron-safe | mcp-sandbox | edge-readonly)",
        )
    })?;
    let pack = find_pack(&name).ok_or_else(|| {
        let names: Vec<&str> = BUILTIN_PACKS.iter().map(|p| p.name).collect();
        CliError::arg(format!(
            "unknown policy pack `{name}` (available: {})",
            names.join(", ")
        ))
    })?;

    // Validate embedded pack even on show.
    let policy_val: Value = serde_json::from_str(pack.raw_json)
        .map_err(|e| CliError::fail(format!("embedded pack `{}` invalid JSON: {e}", pack.name)))?;
    parse_and_validate_policy(pack.raw_json.as_bytes()).map_err(|e| {
        CliError::fail(format!(
            "embedded pack `{}` failed validation: {e}",
            pack.name
        ))
    })?;

    if json_output {
        println!(
            "{}",
            to_pretty_json(&json!({
                "name": pack.name,
                "title": lang.pick(pack.title_en, pack.title_zh),
                "summary": lang.pick(pack.summary_en, pack.summary_zh),
                "boundary": lang.pick(pack.boundary_en, pack.boundary_zh),
                "supports_work_dir": pack.supports_work_dir,
                "policy": policy_val,
            }))
        );
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!("Pack:     {} — {}", pack.name, pack.title_en);
            println!("Summary:  {}", pack.summary_en);
            println!("Boundary: {}", pack.boundary_en);
            if pack.supports_work_dir {
                println!("Tip:      pass `--work-dir <dir>` on `warden pack apply {}` to pre-authorize a Task Cage output directory.", pack.name);
            }
            println!("--- policy-v1 JSON ---");
        }
        Lang::Zh => {
            println!("策略包：  {} — {}", pack.name, pack.title_zh);
            println!("适用场景：{}", pack.summary_zh);
            println!("核心边界：{}", pack.boundary_zh);
            if pack.supports_work_dir {
                println!("提示：    执行 `warden pack apply {} --work-dir <目录>` 可自动写入工作笼子授权写目录。", pack.name);
            }
            println!("--- policy-v1 JSON ---");
        }
    }
    println!("{}", to_pretty_json(&policy_val));
    Ok(0)
}

fn default_config_dir() -> Result<PathBuf, CliError> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return Ok(PathBuf::from(val).join(".nanowarden"));
            }
        }
    }
    Err(CliError::fail(String::from(
        "cannot determine home directory (HOME/USERPROFILE unset); pass --dir <path>",
    )))
}

fn run_apply(args: &[String], lang: Lang) -> CliResult {
    let mut name: Option<String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut work_dir: Option<String> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => {
                println!("{}", lang.pick(APPLY_HELP_EN, APPLY_HELP_ZH));
                return Ok(0);
            }
            "--dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--dir requires a value"))?;
                dir = Some(PathBuf::from(val));
                i += 1;
            }
            "--work-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--work-dir requires a value"))?;
                work_dir = Some(val.clone());
                i += 1;
            }
            "--json" => json_output = true,
            other if other.starts_with("--dir=") => {
                dir = Some(PathBuf::from(other.trim_start_matches("--dir=")));
            }
            other if other.starts_with("--work-dir=") => {
                work_dir = Some(other.trim_start_matches("--work-dir=").to_string());
            }
            other if other.starts_with('-') => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` for `warden pack apply`"
                )))
            }
            other => {
                if name.is_some() {
                    return Err(CliError::arg("only one pack name may be specified"));
                }
                name = Some(other.to_string());
            }
        }
        i += 1;
    }

    let name = name.ok_or_else(|| {
        CliError::arg(
            "pack name is required (grunt-work | cron-safe | mcp-sandbox | edge-readonly)",
        )
    })?;
    let pack = find_pack(&name).ok_or_else(|| {
        let names: Vec<&str> = BUILTIN_PACKS.iter().map(|p| p.name).collect();
        CliError::arg(format!(
            "unknown policy pack `{name}` (available: {})",
            names.join(", ")
        ))
    })?;

    if work_dir.is_some() && !pack.supports_work_dir {
        return Err(CliError::arg(format!(
            "policy pack `{}` enforces strict read-only/deny posture and does not accept --work-dir",
            pack.name
        )));
    }

    let mut doc: Value = serde_json::from_str(pack.raw_json)
        .map_err(|e| CliError::fail(format!("parse embedded pack `{}`: {e}", pack.name)))?;

    if let Some(wd) = &work_dir {
        if let Err(reason) = cage_write_dir_ok(wd) {
            return Err(CliError::fail(format!(
                "refusing --work-dir `{wd}`: {reason}"
            )));
        }
        let path = PathBuf::from(wd);
        if !path.exists() {
            std::fs::create_dir_all(&path)
                .map_err(|e| CliError::fail(format!("create --work-dir `{wd}`: {e}")))?;
        }
        let canonical = std::fs::canonicalize(&path)
            .map_err(|e| CliError::fail(format!("resolve --work-dir `{wd}`: {e}")))?;
        let canonical_str = canonical.to_string_lossy().into_owned();
        let cage = doc
            .as_object_mut()
            .expect("policy object")
            .entry(String::from("task_cage"))
            .or_insert_with(|| json!({ "write_dirs": [], "readonly_commands": [] }));
        cage.as_object_mut().expect("task_cage object").insert(
            String::from("write_dirs"),
            Value::Array(vec![Value::String(canonical_str)]),
        );
    }

    let rendered = format!("{}\n", to_pretty_json(&doc));
    // Strict validation before touching disk — guarantees every applied pack
    // obeys all frozen schema and bottom-line invariants.
    let validated = parse_and_validate_policy(rendered.as_bytes()).map_err(|e| {
        CliError::fail(format!(
            "policy pack `{}` failed strict validation: {e}",
            pack.name
        ))
    })?;

    let nw_dir = match dir {
        Some(d) => d,
        None => default_config_dir()?,
    };
    std::fs::create_dir_all(&nw_dir)
        .map_err(|e| CliError::fail(format!("create dir {}: {e}", nw_dir.display())))?;
    let policy_path = nw_dir.join("policy.json");

    let backup_path = if policy_path.exists() {
        let (dest, _sha) = crate::policy_cmd::create_backup(&policy_path, None)?;
        Some(dest)
    } else {
        None
    };

    atomic_write(&policy_path, rendered.as_bytes()).map_err(CliError::fail)?;

    let cage_dirs: Vec<String> = validated
        .task_cage
        .as_ref()
        .map(|c| c.write_dirs.clone())
        .unwrap_or_default();

    if json_output {
        println!(
            "{}",
            to_pretty_json(&json!({
                "applied": pack.name,
                "policy_id": validated.policy_id,
                "policy_path": policy_path.display().to_string(),
                "backup_path": backup_path.as_ref().map(|p| p.display().to_string()),
                "task_cage_write_dirs": cage_dirs,
            }))
        );
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!(
                "Applied policy pack `{}` ({})",
                pack.name, validated.policy_id
            );
            println!("  policy:     {}", policy_path.display());
            if let Some(b) = &backup_path {
                println!(
                    "  backup:     {} (restore with `warden policy rollback`)",
                    b.display()
                );
            } else {
                println!("  backup:     (none — newly created)");
            }
            if !cage_dirs.is_empty() {
                println!("  task cage:  {}", cage_dirs.join(", "));
            }
        }
        Lang::Zh => {
            println!(
                "已应用场景策略包 `{}`（{}）",
                pack.name, validated.policy_id
            );
            println!("  策略路径：  {}", policy_path.display());
            if let Some(b) = &backup_path {
                println!(
                    "  自动备份：  {}（可运行 `warden policy rollback` 一键退回）",
                    b.display()
                );
            } else {
                println!("  自动备份：  （无，首次写入）");
            }
            if !cage_dirs.is_empty() {
                println!("  工作笼子：  {}", cage_dirs.join("，"));
            }
        }
    }
    Ok(0)
}

const HELP_EN: &str = "\
warden pack — built-in scenario policy packs (v1.6)

USAGE:
    warden pack list [--json]
    warden pack show <name> [--json]
    warden pack apply <name> [--dir <nw_dir>] [--work-dir <dir>] [--json]

BUILT-IN PACKS:
    grunt-work     Local personal grunt-work (interactive confirm + Task Cage + readonly whitelist)
    cron-safe      Unattended scheduled tasks (strict in-cage pre-auth + tight budgets)
    mcp-sandbox    Third-party MCP server isolation (L4 deny + expanded honeypots)
    edge-readonly  Edge / in-vehicle read-only inspection (L1/L2 only; L3/L4 denied)";

const HELP_ZH: &str = "\
warden pack — 内置场景化安全策略包（v1.6）

用法:
    warden pack list [--json]
    warden pack show <名称> [--json]
    warden pack apply <名称> [--dir <配置目录>] [--work-dir <目录>] [--json]

内置策略包:
    grunt-work     本地个人苦力活推荐包（交互确认 + 工作笼子 + 只读巡检白名单）
    cron-safe      无人值守定时任务包（严格笼内预授权 + 笼外阻断 + 紧缩预算）
    mcp-sandbox    陌生第三方 MCP Server 强隔离包（L4 硬拒 + 扩展蜜罐绊线）
    edge-readonly  边缘/车端只读巡检包（仅放行 L1/L2 只读查询，全拒 L3/L4）";

const LIST_HELP_EN: &str = "USAGE: warden pack list [--json]";
const LIST_HELP_ZH: &str = "用法: warden pack list [--json]";
const SHOW_HELP_EN: &str =
    "USAGE: warden pack show <grunt-work|cron-safe|mcp-sandbox|edge-readonly> [--json]";
const SHOW_HELP_ZH: &str =
    "用法: warden pack show <grunt-work|cron-safe|mcp-sandbox|edge-readonly> [--json]";
const APPLY_HELP_EN: &str = "USAGE: warden pack apply <grunt-work|cron-safe|mcp-sandbox|edge-readonly> [--dir <nw_dir>] [--work-dir <dir>] [--json]";
const APPLY_HELP_ZH: &str = "用法: warden pack apply <grunt-work|cron-safe|mcp-sandbox|edge-readonly> [--dir <配置目录>] [--work-dir <目录>] [--json]";
