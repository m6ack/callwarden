//! `warden registry add | list` — register a capability entry by hand or list
//! the current registry grouped by risk level (pure `std`).

use std::path::PathBuf;

use nanowarden_schema::capability::{Capability, McpAnnotations};
use nanowarden_schema::policy::{DataLevel, RiskLevel};
use serde_json::json;

use crate::common::{atomic_write, load_registry, now_ms, sha256_hex, CliError, CliResult};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(sub) = args.first() else {
        return Err(CliError::arg("registry requires a subcommand: add | list"));
    };
    match sub.as_str() {
        "--help" | "-h" | "help" => {
            println!("{}", lang.pick(HELP_EN, HELP_ZH));
            Ok(0)
        }
        "add" => add(&args[1..], lang),
        "list" => list(&args[1..], lang),
        other => Err(CliError::arg(format!(
            "unknown registry subcommand `{other}` (add|list)"
        ))),
    }
}

fn add(args: &[String], lang: Lang) -> CliResult {
    let mut tool: Option<String> = None;
    let mut level: Option<RiskLevel> = None;
    let mut access: Option<String> = None;
    let mut registry: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(ADD_HELP_EN, ADD_HELP_ZH));
                return Ok(0);
            }
            "--level" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--level requires L1|L2|L3|L4"))?;
                level = Some(match value.as_str() {
                    "L1" => RiskLevel::L1,
                    "L2" => RiskLevel::L2,
                    "L3" => RiskLevel::L3,
                    "L4" => RiskLevel::L4,
                    other => {
                        return Err(CliError::arg(format!(
                            "unknown --level `{other}` (L1|L2|L3|L4)"
                        )))
                    }
                });
                i += 1;
            }
            "--access" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--access requires read|write"))?;
                access = Some(match value.as_str() {
                    "read" | "write" => value.clone(),
                    other => {
                        return Err(CliError::arg(format!(
                            "unknown --access `{other}` (read|write)"
                        )))
                    }
                });
                i += 1;
            }
            "--registry" => {
                registry =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            "--force" => force = true,
            other if !other.starts_with("--") && tool.is_none() => {
                tool = Some(other.to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden registry add --help`)"
                )))
            }
        }
        i += 1;
    }
    let tool = tool.ok_or_else(|| CliError::arg("usage: warden registry add <tool> --level L1|L2|L3|L4 [--access read|write] [--registry <path>] [--force]"))?;
    let level = level.ok_or_else(|| CliError::arg("--level L1|L2|L3|L4 is required"))?;
    let access = access.unwrap_or_else(|| match level {
        RiskLevel::L1 | RiskLevel::L2 => String::from("read"),
        RiskLevel::L3 | RiskLevel::L4 => String::from("write"),
    });
    let registry_path = registry.ok_or_else(|| CliError::arg("--registry <path> is required"))?;
    let mut loaded = load_registry(&registry_path).map_err(CliError::fail)?;

    let existing = loaded.active.iter().position(|c| c.tool == tool);
    if existing.is_some() && !force {
        let message = match lang {
            Lang::En => format!("tool `{tool}` is already registered (use --force to overwrite)"),
            Lang::Zh => format!("工具 `{tool}` 已登记（可加 --force 覆盖）"),
        };
        return Err(CliError::fail(message));
    }

    let capability = Capability {
        tool: tool.clone(),
        description_sha256: sha256_hex(format!("Manually registered tool {tool}.").as_bytes()),
        risk_level: level,
        access,
        data_level: DataLevel::Personal,
        params: Default::default(),
        mcp_annotations: McpAnnotations {
            read_only_hint: Some(matches!(level, RiskLevel::L1 | RiskLevel::L2)),
            destructive_hint: Some(matches!(level, RiskLevel::L4)),
            idempotent_hint: None,
            open_world_hint: Some(matches!(level, RiskLevel::L4)),
        },
        registered_by: String::from("cli-manual"),
        registered_at_ms: now_ms(),
    };
    if let Some(index) = existing {
        loaded.active[index] = capability;
    } else {
        loaded.active.push(capability);
    }

    // Reconstruct the registry document and re-validate before writing.
    let active: Vec<serde_json::Value> = loaded
        .active
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()
        .map_err(|e| CliError::fail(format!("serialize capability: {e}")))?;
    let disabled: Vec<serde_json::Value> = loaded.disabled.iter().map(|name| json!(name)).collect();
    let doc = json!({ "active": active, "disabled": disabled });
    let bytes = serde_json::to_vec_pretty(&doc)
        .map_err(|e| CliError::fail(format!("serialize registry: {e}")))?;
    crate::common::parse_registry_bytes(&bytes, &registry_path.display().to_string())
        .map_err(CliError::fail)?;

    backup_registry(&registry_path)?;
    atomic_write(&registry_path, &bytes).map_err(CliError::fail)?;
    match lang {
        Lang::En => println!(
            "Registered tool `{tool}` at level {level:?} ({}): {}",
            registry_path.display(),
            loaded.active.len()
        ),
        Lang::Zh => println!(
            "已登记工具 `{tool}`（等级 {:?}）：{}（共 {} 个活跃工具）",
            level,
            registry_path.display(),
            loaded.active.len()
        ),
    }
    Ok(0)
}

fn list(args: &[String], lang: Lang) -> CliResult {
    let mut registry: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(LIST_HELP_EN, LIST_HELP_ZH));
                return Ok(0);
            }
            "--registry" => {
                registry =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::arg("--registry requires a value")
                    })?));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden registry list --help`)"
                )))
            }
        }
        i += 1;
    }
    let registry_path = registry.ok_or_else(|| CliError::arg("--registry <path> is required"))?;
    let loaded = load_registry(&registry_path).map_err(CliError::fail)?;
    let mut by_level: std::collections::BTreeMap<String, Vec<&str>> =
        std::collections::BTreeMap::new();
    for cap in &loaded.active {
        let key = format!("{:?}", cap.risk_level);
        by_level.entry(key).or_default().push(cap.tool.as_str());
    }
    let title = lang.pick("Registered tools", "已登记工具");
    println!("{title} ({}):", loaded.active.len());
    for (level, tools) in &mut by_level {
        tools.sort_unstable();
        println!("  {level}: {}", tools.join(", "));
    }
    if !loaded.disabled.is_empty() {
        println!(
            "{}: {}",
            lang.pick("Disabled", "已禁用"),
            loaded.disabled.join(", ")
        );
    }
    Ok(0)
}

/// Copy the current registry into `backups/registry-<ts>.json` before a write.
fn backup_registry(registry_path: &std::path::Path) -> Result<(), CliError> {
    let bytes = std::fs::read(registry_path)
        .map_err(|e| CliError::fail(format!("read {}: {e}", registry_path.display())))?;
    let backups_dir = registry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("backups");
    std::fs::create_dir_all(&backups_dir)
        .map_err(|e| CliError::fail(format!("create {}: {e}", backups_dir.display())))?;
    let dest = backups_dir.join(format!("registry-{}.json", now_ms()));
    atomic_write(&dest, &bytes).map_err(CliError::fail)?;
    Ok(())
}

const HELP_EN: &str = "\
warden registry — register and list capability entries

USAGE:
    warden registry add <tool> --level L1|L2|L3|L4 [--access read|write] [--registry <path>] [--force]
    warden registry list [--registry <path>]";

const HELP_ZH: &str = "\
warden registry — 登记与列出能力清单条目

用法:
    warden registry add <工具> --level L1|L2|L3|L4 [--access read|write] [--registry <路径>] [--force]
    warden registry list [--registry <路径>]";

const ADD_HELP_EN: &str = "USAGE: warden registry add <tool> --level L1|L2|L3|L4 [--access read|write] [--registry <path>] [--force]";
const ADD_HELP_ZH: &str = "用法: warden registry add <工具> --level L1|L2|L3|L4 [--access read|write] [--registry <路径>] [--force]";
const LIST_HELP_EN: &str = "USAGE: warden registry list [--registry <path>]";
const LIST_HELP_ZH: &str = "用法: warden registry list [--registry <路径>]";
