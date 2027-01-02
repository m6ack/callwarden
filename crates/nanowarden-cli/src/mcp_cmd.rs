//! `warden mcp` — one-line MCP client configuration wrapping, lossless
//! unwrapping, and status inspection (`wrap` / `unwrap` / `status`).
//!
//! Pure `std`, zero external dependencies: edits standard
//! `{"mcpServers": { "<name>": { "command": "...", "args": [...] } }}`
//! configuration files idempotently while preserving every unrelated
//! top-level key and per-server field (`env`, `disabled`, etc.), and always
//! writes a timestamped backup before mutating disk.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use nanowarden_gateway::sandbox::{validate_write_dir, which};
use serde_json::{json, Value};

use crate::common::{atomic_write, now_ms, to_pretty_json, CliError, CliResult};
use crate::i18n::Lang;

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
        "wrap" => run_wrap(&args[1..], lang),
        "unwrap" => run_unwrap(&args[1..], lang),
        "status" => run_status(&args[1..], lang),
        other => Err(CliError::arg(format!(
            "unknown `warden mcp` subcommand `{other}` (expected wrap | unwrap | status; see `warden mcp --help`)"
        ))),
    }
}

#[derive(Debug, Clone)]
struct WrapOptions {
    config: PathBuf,
    server: Option<String>,
    gateway_bin: Option<String>,
    policy: Option<PathBuf>,
    registry: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    confirm_mode: Option<String>,
    sandbox: bool,
    write_dirs: Vec<String>,
    dry_run: bool,
}

#[derive(Debug, Clone)]
struct UnwrapOptions {
    config: PathBuf,
    server: Option<String>,
    dry_run: bool,
}

#[derive(Debug, Clone)]
struct StatusOptions {
    config: PathBuf,
    json_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WrappedSpec {
    policy: Option<String>,
    registry: Option<String>,
    audit_log: Option<String>,
    confirm_mode: Option<String>,
    sandbox: bool,
    sandbox_write_dirs: Vec<String>,
    sandbox_allow_net: bool,
    extra_args: Vec<String>,
    downstream_cmd: String,
    downstream_args: Vec<String>,
}

fn take_value<'a>(flag: &str, args: &'a [String], idx: &mut usize) -> Result<&'a str, CliError> {
    let value = args
        .get(*idx + 1)
        .ok_or_else(|| CliError::arg(format!("{flag} requires a value")))?;
    *idx += 1;
    Ok(value.as_str())
}

fn parse_wrap_args(args: &[String]) -> Result<WrapOptions, CliError> {
    let mut config: Option<PathBuf> = None;
    let mut server: Option<String> = None;
    let mut gateway_bin: Option<String> = None;
    let mut policy: Option<PathBuf> = None;
    let mut registry: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut confirm_mode: Option<String> = None;
    let mut sandbox = false;
    let mut write_dirs: Vec<String> = Vec::new();
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => {
                return Err(CliError {
                    code: 0,
                    message: String::new(),
                });
            }
            "--config" => config = Some(PathBuf::from(take_value("--config", args, &mut i)?)),
            "--server" => server = Some(take_value("--server", args, &mut i)?.to_string()),
            "--gateway-bin" => {
                gateway_bin = Some(take_value("--gateway-bin", args, &mut i)?.to_string())
            }
            "--policy" => policy = Some(PathBuf::from(take_value("--policy", args, &mut i)?)),
            "--registry" => registry = Some(PathBuf::from(take_value("--registry", args, &mut i)?)),
            "--audit-log" => {
                audit_log = Some(PathBuf::from(take_value("--audit-log", args, &mut i)?))
            }
            "--confirm-mode" => {
                let mode = take_value("--confirm-mode", args, &mut i)?;
                match mode {
                    "loopback" | "cli" => confirm_mode = Some(mode.to_string()),
                    other => {
                        return Err(CliError::arg(format!(
                            "unknown --confirm-mode `{other}` (loopback|cli)"
                        )))
                    }
                }
            }
            "--sandbox" => sandbox = true,
            "--write-dir" => {
                write_dirs.push(take_value("--write-dir", args, &mut i)?.to_string());
            }
            "--dry-run" => dry_run = true,
            other if other.starts_with("--config=") => {
                config = Some(PathBuf::from(other.trim_start_matches("--config=")));
            }
            other if other.starts_with("--server=") => {
                server = Some(other.trim_start_matches("--server=").to_string());
            }
            other if other.starts_with("--gateway-bin=") => {
                gateway_bin = Some(other.trim_start_matches("--gateway-bin=").to_string());
            }
            other if other.starts_with("--policy=") => {
                policy = Some(PathBuf::from(other.trim_start_matches("--policy=")));
            }
            other if other.starts_with("--registry=") => {
                registry = Some(PathBuf::from(other.trim_start_matches("--registry=")));
            }
            other if other.starts_with("--audit-log=") => {
                audit_log = Some(PathBuf::from(other.trim_start_matches("--audit-log=")));
            }
            other if other.starts_with("--confirm-mode=") => {
                let mode = other.trim_start_matches("--confirm-mode=");
                match mode {
                    "loopback" | "cli" => confirm_mode = Some(mode.to_string()),
                    other_m => {
                        return Err(CliError::arg(format!(
                            "unknown --confirm-mode `{other_m}` (loopback|cli)"
                        )))
                    }
                }
            }
            other if other.starts_with("--write-dir=") => {
                write_dirs.push(other.trim_start_matches("--write-dir=").to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown option `{other}` for `warden mcp wrap` (see `warden mcp --help`)"
                )))
            }
        }
        i += 1;
    }

    let config = config.ok_or_else(|| CliError::arg("--config <path> is required"))?;
    if !write_dirs.is_empty() {
        if !sandbox {
            return Err(CliError::arg(
                "--write-dir requires --sandbox (pass --sandbox to enable OS kernel sandbox)",
            ));
        }
        for dir in &write_dirs {
            validate_write_dir(dir)
                .map_err(|e| CliError::fail(format!("--write-dir refused: {e}")))?;
        }
    }

    Ok(WrapOptions {
        config,
        server,
        gateway_bin,
        policy,
        registry,
        audit_log,
        confirm_mode,
        sandbox,
        write_dirs,
        dry_run,
    })
}

fn parse_unwrap_args(args: &[String]) -> Result<UnwrapOptions, CliError> {
    let mut config: Option<PathBuf> = None;
    let mut server: Option<String> = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => return Err(CliError::arg("--help")),
            "--config" => config = Some(PathBuf::from(take_value("--config", args, &mut i)?)),
            "--server" => server = Some(take_value("--server", args, &mut i)?.to_string()),
            "--dry-run" => dry_run = true,
            other if other.starts_with("--config=") => {
                config = Some(PathBuf::from(other.trim_start_matches("--config=")));
            }
            other if other.starts_with("--server=") => {
                server = Some(other.trim_start_matches("--server=").to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown option `{other}` for `warden mcp unwrap` (see `warden mcp --help`)"
                )))
            }
        }
        i += 1;
    }
    let config = config.ok_or_else(|| CliError::arg("--config <path> is required"))?;
    Ok(UnwrapOptions {
        config,
        server,
        dry_run,
    })
}

fn parse_status_args(args: &[String]) -> Result<StatusOptions, CliError> {
    let mut config: Option<PathBuf> = None;
    let mut json_output = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => return Err(CliError::arg("--help")),
            "--config" => config = Some(PathBuf::from(take_value("--config", args, &mut i)?)),
            "--json" => json_output = true,
            other if other.starts_with("--config=") => {
                config = Some(PathBuf::from(other.trim_start_matches("--config=")));
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown option `{other}` for `warden mcp status` (see `warden mcp --help`)"
                )))
            }
        }
        i += 1;
    }
    let config = config.ok_or_else(|| CliError::arg("--config <path> is required"))?;
    Ok(StatusOptions {
        config,
        json_output,
    })
}

fn home_dir() -> Option<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return Some(PathBuf::from(val));
            }
        }
    }
    None
}

fn default_nanowarden_file(name: &str) -> Result<PathBuf, CliError> {
    let home = home_dir().ok_or_else(|| {
        CliError::fail(String::from(
            "cannot determine home directory (HOME/USERPROFILE unset); pass --policy/--registry/--audit-log explicitly",
        ))
    })?;
    Ok(home.join(".nanowarden").join(name))
}

fn gateway_exe_name() -> &'static str {
    if cfg!(windows) {
        "nanowarden-gateway.exe"
    } else {
        "nanowarden-gateway"
    }
}

fn is_gateway_command(cmd: &str) -> bool {
    let trimmed = cmd.trim().trim_end_matches(['/', '\\']);
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    basename == "nanowarden-gateway" || basename == "nanowarden-gateway.exe"
}

fn resolve_gateway_bin(explicit: Option<&str>) -> Result<String, CliError> {
    if let Some(path) = explicit {
        if path.trim().is_empty() {
            return Err(CliError::arg("--gateway-bin cannot be empty"));
        }
        return Ok(path.to_string());
    }
    let bin_name = gateway_exe_name();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Ok(sibling.to_string_lossy().into_owned());
            }
        }
    }
    if let Some(found) = which(bin_name) {
        return Ok(found.to_string_lossy().into_owned());
    }
    Err(CliError::fail(format!(
        "cannot find `{bin_name}` next to `warden` or on PATH; pass --gateway-bin <path>"
    )))
}

fn load_mcp_config(path: &Path) -> Result<(Value, serde_json::Map<String, Value>), CliError> {
    let raw =
        std::fs::read(path).map_err(|e| CliError::fail(format!("read {}: {e}", path.display())))?;
    let parsed = nanowarden_schema::parse_strict_json(&raw)
        .map_err(|e| CliError::fail(format!("parse {} as strict JSON: {e}", path.display())))?;
    if !parsed.is_object() {
        return Err(CliError::fail(format!(
            "{}: top-level JSON value must be an object",
            path.display()
        )));
    }
    let servers_obj = match parsed.get("mcpServers") {
        Some(v) => match v.as_object() {
            Some(map) => map.clone(),
            None => {
                return Err(CliError::fail(format!(
                    "{}: `mcpServers` must be a JSON object",
                    path.display()
                )))
            }
        },
        None => {
            return Err(CliError::fail(format!(
                "{}: missing top-level `mcpServers` object",
                path.display()
            )))
        }
    };
    Ok((parsed, servers_obj))
}

fn extract_string_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_wrapped_args(args: &[String]) -> Option<WrappedSpec> {
    let sep = args.iter().position(|a| a == "--")?;
    let gw_args = &args[..sep];
    let downstream = &args[sep + 1..];
    let (cmd, rest) = downstream.split_first()?;

    let mut spec = WrappedSpec {
        policy: None,
        registry: None,
        audit_log: None,
        confirm_mode: None,
        sandbox: false,
        sandbox_write_dirs: Vec::new(),
        sandbox_allow_net: false,
        extra_args: Vec::new(),
        downstream_cmd: cmd.clone(),
        downstream_args: rest.to_vec(),
    };

    let mut i = 0;
    while i < gw_args.len() {
        match gw_args[i].as_str() {
            "--policy" if i + 1 < gw_args.len() => {
                spec.policy = Some(gw_args[i + 1].clone());
                i += 2;
            }
            "--registry" if i + 1 < gw_args.len() => {
                spec.registry = Some(gw_args[i + 1].clone());
                i += 2;
            }
            "--audit-log" if i + 1 < gw_args.len() => {
                spec.audit_log = Some(gw_args[i + 1].clone());
                i += 2;
            }
            "--confirm-mode" if i + 1 < gw_args.len() => {
                spec.confirm_mode = Some(gw_args[i + 1].clone());
                i += 2;
            }
            "--sandbox" => {
                spec.sandbox = true;
                i += 1;
            }
            "--sandbox-write-dir" if i + 1 < gw_args.len() => {
                spec.sandbox_write_dirs.push(gw_args[i + 1].clone());
                i += 2;
            }
            "--sandbox-allow-net" => {
                spec.sandbox_allow_net = true;
                i += 1;
            }
            other if other.starts_with("--sandbox-write-dir=") => {
                spec.sandbox_write_dirs
                    .push(other.trim_start_matches("--sandbox-write-dir=").to_string());
                i += 1;
            }
            _ => {
                spec.extra_args.push(gw_args[i].clone());
                i += 1;
            }
        }
    }
    Some(spec)
}

struct GatewayWrapArgs<'a> {
    policy: &'a Path,
    registry: &'a Path,
    audit_log: &'a Path,
    confirm_mode: &'a str,
    sandbox: bool,
    write_dirs: &'a [String],
    sandbox_allow_net: bool,
    extra_args: &'a [String],
    downstream_cmd: &'a str,
    downstream_args: &'a [String],
}

fn build_gateway_args(spec: &GatewayWrapArgs<'_>) -> Vec<String> {
    let mut out = vec![
        String::from("--policy"),
        spec.policy.to_string_lossy().into_owned(),
        String::from("--registry"),
        spec.registry.to_string_lossy().into_owned(),
        String::from("--audit-log"),
        spec.audit_log.to_string_lossy().into_owned(),
        String::from("--confirm-mode"),
        spec.confirm_mode.to_string(),
    ];
    if spec.sandbox {
        out.push(String::from("--sandbox"));
        let mut sorted_dirs = spec.write_dirs.to_vec();
        sorted_dirs.sort();
        sorted_dirs.dedup();
        for dir in sorted_dirs {
            out.push(String::from("--sandbox-write-dir"));
            out.push(dir);
        }
        if spec.sandbox_allow_net {
            out.push(String::from("--sandbox-allow-net"));
        }
    }
    out.extend(spec.extra_args.iter().cloned());
    out.push(String::from("--"));
    out.push(spec.downstream_cmd.to_string());
    out.extend(spec.downstream_args.iter().cloned());
    out
}

/// Create a timestamped sibling backup `<file>.bak.<ts>` using Windows-safe
/// filename characters (no colons).
fn backup_file(path: &Path, raw_bytes: &[u8]) -> Result<PathBuf, CliError> {
    let ts = now_ms();
    let secs = ts / 1000;
    let sub = ts % 1000;
    let stamp = format!(
        "{}-{sub:03}",
        crate::common::format_utc(secs * 1000).replace([':', '-'], "")
    );
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::fail(format!("invalid config path {}", path.display())))?;
    let mut candidate = path.with_file_name(format!("{file_name}.bak.{stamp}"));
    let mut seq = 1u32;
    while candidate.exists() {
        candidate = path.with_file_name(format!("{file_name}.bak.{stamp}-{seq}"));
        seq += 1;
    }
    atomic_write(&candidate, raw_bytes).map_err(CliError::fail)?;
    Ok(candidate)
}

fn run_wrap(args: &[String], lang: Lang) -> CliResult {
    let opts = match parse_wrap_args(args) {
        Ok(o) => o,
        Err(CliError { code: 0, .. }) => {
            println!("{}", lang.pick(WRAP_HELP_EN, WRAP_HELP_ZH));
            return Ok(0);
        }
        Err(e) => return Err(e),
    };

    let raw_bytes = std::fs::read(&opts.config)
        .map_err(|e| CliError::fail(format!("read {}: {e}", opts.config.display())))?;
    let (mut doc, mut servers) = load_mcp_config(&opts.config)?;

    let gateway_bin = resolve_gateway_bin(opts.gateway_bin.as_deref())?;
    let default_policy = match &opts.policy {
        Some(p) => p.clone(),
        None => default_nanowarden_file("policy.json")?,
    };
    let default_registry = match &opts.registry {
        Some(p) => p.clone(),
        None => default_nanowarden_file("registry.json")?,
    };
    let default_audit = match &opts.audit_log {
        Some(p) => p.clone(),
        None => default_nanowarden_file("audit.jsonl")?,
    };
    let default_confirm = opts
        .confirm_mode
        .clone()
        .unwrap_or_else(|| String::from("loopback"));

    if let Some(target) = &opts.server {
        if !servers.contains_key(target) {
            return Err(CliError::fail(format!(
                "server `{target}` not found in {}",
                opts.config.display()
            )));
        }
    }

    let server_names: Vec<String> = match &opts.server {
        Some(name) => vec![name.clone()],
        None => servers.keys().cloned().collect(),
    };

    let mut wrapped_count = 0usize;
    let mut updated_count = 0usize;
    let mut skipped_count = 0usize;

    for name in &server_names {
        let Some(entry) = servers.get_mut(name) else {
            continue;
        };
        let Some(obj) = entry.as_object_mut() else {
            return Err(CliError::fail(format!(
                "mcpServers.{name} must be a JSON object"
            )));
        };
        let current_cmd = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::fail(format!("mcpServers.{name}.command must be a string")))?
            .to_string();
        let current_args = extract_string_array(obj.get("args"));

        if is_gateway_command(&current_cmd) {
            let Some(spec) = parse_wrapped_args(&current_args) else {
                skipped_count += 1;
                continue;
            };
            // Idempotent path: never double-wrap. Apply explicit overrides
            // in place when the caller changed sandbox / write-dir / flags.
            let wants_update = opts.sandbox
                || !opts.write_dirs.is_empty()
                || opts.confirm_mode.is_some()
                || opts.policy.is_some()
                || opts.registry.is_some()
                || opts.audit_log.is_some();

            if !wants_update {
                skipped_count += 1;
                continue;
            }

            let next_policy = opts.policy.clone().unwrap_or_else(|| {
                spec.policy
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| default_policy.clone())
            });
            let next_registry = opts.registry.clone().unwrap_or_else(|| {
                spec.registry
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| default_registry.clone())
            });
            let next_audit = opts.audit_log.clone().unwrap_or_else(|| {
                spec.audit_log
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| default_audit.clone())
            });
            let next_confirm = opts
                .confirm_mode
                .clone()
                .or_else(|| spec.confirm_mode.clone())
                .unwrap_or_else(|| default_confirm.clone());
            let next_sandbox = opts.sandbox || spec.sandbox;
            let next_write_dirs = if !opts.write_dirs.is_empty() {
                let mut dirs = opts.write_dirs.clone();
                dirs.sort();
                dirs.dedup();
                dirs
            } else {
                let mut dirs = spec.sandbox_write_dirs.clone();
                dirs.sort();
                dirs.dedup();
                dirs
            };
            let next_args = build_gateway_args(&GatewayWrapArgs {
                policy: &next_policy,
                registry: &next_registry,
                audit_log: &next_audit,
                confirm_mode: &next_confirm,
                sandbox: next_sandbox,
                write_dirs: &next_write_dirs,
                sandbox_allow_net: spec.sandbox_allow_net,
                extra_args: &spec.extra_args,
                downstream_cmd: &spec.downstream_cmd,
                downstream_args: &spec.downstream_args,
            });
            let cmd_changed = opts.gateway_bin.is_some() && current_cmd != gateway_bin;
            if next_args == current_args && !cmd_changed {
                skipped_count += 1;
                continue;
            }
            if cmd_changed {
                obj.insert(String::from("command"), Value::String(gateway_bin.clone()));
            }
            obj.insert(
                String::from("args"),
                Value::Array(next_args.into_iter().map(Value::String).collect()),
            );
            updated_count += 1;
            continue;
        }

        // Bare server: wrap it once while preserving env / disabled / other fields.
        let next_args = build_gateway_args(&GatewayWrapArgs {
            policy: &default_policy,
            registry: &default_registry,
            audit_log: &default_audit,
            confirm_mode: &default_confirm,
            sandbox: opts.sandbox,
            write_dirs: &opts.write_dirs,
            sandbox_allow_net: false,
            extra_args: &[],
            downstream_cmd: &current_cmd,
            downstream_args: &current_args,
        });
        obj.insert(String::from("command"), Value::String(gateway_bin.clone()));
        obj.insert(
            String::from("args"),
            Value::Array(next_args.into_iter().map(Value::String).collect()),
        );
        wrapped_count += 1;
    }

    let changed = wrapped_count > 0 || updated_count > 0;
    let mut backup_display = String::from("(none)");
    if opts.dry_run {
        backup_display = String::from("(dry-run, not written)");
    } else if changed {
        doc.as_object_mut()
            .expect("top-level object")
            .insert(String::from("mcpServers"), Value::Object(servers));
        let backup_path = backup_file(&opts.config, &raw_bytes)?;
        let rendered = format!("{}\n", to_pretty_json(&doc));
        atomic_write(&opts.config, rendered.as_bytes()).map_err(CliError::fail)?;
        backup_display = backup_path.display().to_string();
    }

    match lang {
        Lang::En => {
            if opts.dry_run {
                println!("MCP wrap preview (dry-run, no files modified):");
            } else {
                println!("MCP wrap complete:");
            }
            println!("  config:   {}", opts.config.display());
            println!(
                "  summary:  {wrapped_count} wrapped, {updated_count} updated, {skipped_count} skipped (already guarded)"
            );
            println!("  gateway:  {gateway_bin}");
            println!(
                "  sandbox:  {}",
                if opts.sandbox {
                    if opts.write_dirs.is_empty() {
                        String::from("enabled (no write dirs)")
                    } else {
                        format!("enabled (write_dirs: {})", opts.write_dirs.join(", "))
                    }
                } else {
                    String::from("unchanged/off")
                }
            );
            println!("  backup:   {backup_display}");
            if !default_policy.exists() && opts.policy.is_none() {
                println!(
                    "  hint:     default policy not found at {} — run `warden init` to initialize it",
                    default_policy.display()
                );
            }
        }
        Lang::Zh => {
            if opts.dry_run {
                println!("MCP 接管预览（dry-run，未修改文件）：");
            } else {
                println!("MCP 一键接管完成：");
            }
            println!("  配置文件：{}", opts.config.display());
            println!(
                "  变更汇总：新接管 {wrapped_count} 项，原地更新 {updated_count} 项，跳过已保护 {skipped_count} 项"
            );
            println!("  网关路径：{gateway_bin}");
            println!(
                "  OS 沙箱： {}",
                if opts.sandbox {
                    if opts.write_dirs.is_empty() {
                        String::from("已启用（未指定写目录）")
                    } else {
                        format!("已启用（授权写目录：{}）", opts.write_dirs.join("，"))
                    }
                } else {
                    String::from("未变更/关闭")
                }
            );
            println!("  自动备份：{backup_display}");
            if !default_policy.exists() && opts.policy.is_none() {
                println!(
                    "  提示：    默认策略 {} 尚未初始化，请先运行 `warden init`",
                    default_policy.display()
                );
            }
        }
    }
    Ok(0)
}

fn run_unwrap(args: &[String], lang: Lang) -> CliResult {
    let opts = match parse_unwrap_args(args) {
        Ok(o) => o,
        Err(CliError { code: 0, .. }) => {
            println!("{}", lang.pick(UNWRAP_HELP_EN, UNWRAP_HELP_ZH));
            return Ok(0);
        }
        Err(e) => return Err(e),
    };

    let raw_bytes = std::fs::read(&opts.config)
        .map_err(|e| CliError::fail(format!("read {}: {e}", opts.config.display())))?;
    let (mut doc, mut servers) = load_mcp_config(&opts.config)?;

    if let Some(target) = &opts.server {
        if !servers.contains_key(target) {
            return Err(CliError::fail(format!(
                "server `{target}` not found in {}",
                opts.config.display()
            )));
        }
    }

    let server_names: Vec<String> = match &opts.server {
        Some(name) => vec![name.clone()],
        None => servers.keys().cloned().collect(),
    };

    let mut unwrapped_count = 0usize;
    let mut skipped_count = 0usize;

    for name in &server_names {
        let Some(entry) = servers.get_mut(name) else {
            continue;
        };
        let Some(obj) = entry.as_object_mut() else {
            return Err(CliError::fail(format!(
                "mcpServers.{name} must be a JSON object"
            )));
        };
        let current_cmd = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::fail(format!("mcpServers.{name}.command must be a string")))?
            .to_string();
        let current_args = extract_string_array(obj.get("args"));

        if !is_gateway_command(&current_cmd) {
            skipped_count += 1;
            continue;
        }
        let Some(spec) = parse_wrapped_args(&current_args) else {
            skipped_count += 1;
            continue;
        };

        obj.insert(
            String::from("command"),
            Value::String(spec.downstream_cmd.clone()),
        );
        if spec.downstream_args.is_empty() {
            obj.remove("args");
        } else {
            obj.insert(
                String::from("args"),
                Value::Array(
                    spec.downstream_args
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        unwrapped_count += 1;
    }

    let mut backup_display = String::from("(none)");
    if opts.dry_run {
        backup_display = String::from("(dry-run, not written)");
    } else if unwrapped_count > 0 {
        doc.as_object_mut()
            .expect("top-level object")
            .insert(String::from("mcpServers"), Value::Object(servers));
        let backup_path = backup_file(&opts.config, &raw_bytes)?;
        let rendered = format!("{}\n", to_pretty_json(&doc));
        atomic_write(&opts.config, rendered.as_bytes()).map_err(CliError::fail)?;
        backup_display = backup_path.display().to_string();
    }

    match lang {
        Lang::En => {
            if opts.dry_run {
                println!("MCP unwrap preview (dry-run, no files modified):");
            } else {
                println!("MCP unwrap complete:");
            }
            println!("  config:   {}", opts.config.display());
            println!(
                "  summary:  {unwrapped_count} restored, {skipped_count} skipped (not wrapped)"
            );
            println!("  backup:   {backup_display}");
        }
        Lang::Zh => {
            if opts.dry_run {
                println!("MCP 还原预览（dry-run，未修改文件）：");
            } else {
                println!("MCP 还原完成：");
            }
            println!("  配置文件：{}", opts.config.display());
            println!("  变更汇总：无损还原 {unwrapped_count} 项，跳过未接管 {skipped_count} 项");
            println!("  自动备份：{backup_display}");
        }
    }
    Ok(0)
}

fn run_status(args: &[String], lang: Lang) -> CliResult {
    let opts = match parse_status_args(args) {
        Ok(o) => o,
        Err(CliError { code: 0, .. }) => {
            println!("{}", lang.pick(STATUS_HELP_EN, STATUS_HELP_ZH));
            return Ok(0);
        }
        Err(e) => return Err(e),
    };

    let (_doc, servers) = load_mcp_config(&opts.config)?;
    let ordered: BTreeMap<String, Value> = servers.into_iter().collect();

    let mut rows: Vec<Value> = Vec::with_capacity(ordered.len());
    let mut guarded_total = 0usize;
    let mut bare_total = 0usize;

    for (name, entry) in &ordered {
        let Some(obj) = entry.as_object() else {
            return Err(CliError::fail(format!(
                "mcpServers.{name} must be a JSON object"
            )));
        };
        let raw_cmd = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::fail(format!("mcpServers.{name}.command must be a string")))?;
        let raw_args = extract_string_array(obj.get("args"));

        let (guarded, spec) = if is_gateway_command(raw_cmd) {
            match parse_wrapped_args(&raw_args) {
                Some(s) => (true, Some(s)),
                None => (true, None),
            }
        } else {
            (false, None)
        };

        let (eff_cmd, eff_args, sandbox, write_dirs) = match spec {
            Some(s) => (
                s.downstream_cmd,
                s.downstream_args,
                s.sandbox,
                s.sandbox_write_dirs,
            ),
            None => (raw_cmd.to_string(), raw_args, false, Vec::new()),
        };

        let summary = if eff_args.is_empty() {
            eff_cmd.clone()
        } else {
            format!("{eff_cmd} {}", eff_args.join(" "))
        };

        if guarded {
            guarded_total += 1;
        } else {
            bare_total += 1;
        }

        rows.push(json!({
            "name": name,
            "status": if guarded { "guarded" } else { "bare" },
            "sandbox": sandbox,
            "sandbox_write_dirs": write_dirs,
            "command": eff_cmd,
            "args": eff_args,
            "command_summary": summary,
        }));
    }

    if opts.json_output {
        let report = json!({
            "config": opts.config.display().to_string(),
            "total": rows.len(),
            "guarded": guarded_total,
            "bare": bare_total,
            "servers": rows,
        });
        println!("{}", to_pretty_json(&report));
        return Ok(0);
    }

    match lang {
        Lang::En => {
            println!("MCP protection status ({})", opts.config.display());
            if rows.is_empty() {
                println!("  (no servers configured under mcpServers)");
            }
            for row in &rows {
                let sb = if row["sandbox"].as_bool().unwrap_or(false) {
                    let dirs = extract_string_array(row.get("sandbox_write_dirs"));
                    if dirs.is_empty() {
                        String::from("sandbox: on")
                    } else {
                        format!("sandbox: on ({})", dirs.join(", "))
                    }
                } else {
                    String::from("sandbox: off")
                };
                println!(
                    "  - {:<16} {:<8} {:<24} downstream: {}",
                    row["name"].as_str().unwrap_or(""),
                    row["status"].as_str().unwrap_or(""),
                    sb,
                    row["command_summary"].as_str().unwrap_or("")
                );
            }
            println!(
                "Summary: {} total, {} guarded, {} bare",
                rows.len(),
                guarded_total,
                bare_total
            );
        }
        Lang::Zh => {
            println!("MCP 保护状态（{}）", opts.config.display());
            if rows.is_empty() {
                println!("  （mcpServers 下未配置任何服务）");
            }
            for row in &rows {
                let sb = if row["sandbox"].as_bool().unwrap_or(false) {
                    let dirs = extract_string_array(row.get("sandbox_write_dirs"));
                    if dirs.is_empty() {
                        String::from("沙箱: 开")
                    } else {
                        format!("沙箱: 开（{}）", dirs.join("，"))
                    }
                } else {
                    String::from("沙箱: 关")
                };
                println!(
                    "  - {:<16} {:<8} {:<24} 下游命令: {}",
                    row["name"].as_str().unwrap_or(""),
                    if row["status"].as_str() == Some("guarded") {
                        "guarded"
                    } else {
                        "bare"
                    },
                    sb,
                    row["command_summary"].as_str().unwrap_or("")
                );
            }
            println!(
                "汇总：共 {} 项，已保护 {} 项，裸奔 {} 项",
                rows.len(),
                guarded_total,
                bare_total
            );
        }
    }
    Ok(0)
}

const HELP_EN: &str = "\
warden mcp — one-line MCP client configuration wrapping and restoration

USAGE:
    warden mcp wrap   --config <mcp.json> [--server <name>] [--sandbox --write-dir <dir>] [--dry-run]
    warden mcp unwrap --config <mcp.json> [--server <name>] [--dry-run]
    warden mcp status --config <mcp.json> [--json]

Run `warden mcp <wrap|unwrap|status> --help` for subcommand options.";

const HELP_ZH: &str = "\
warden mcp — MCP 客户端配置文件一键接管、无损还原与状态查看

用法:
    warden mcp wrap   --config <mcp.json> [--server <名称>] [--sandbox --write-dir <目录>] [--dry-run]
    warden mcp unwrap --config <mcp.json> [--server <名称>] [--dry-run]
    warden mcp status --config <mcp.json> [--json]

运行 `warden mcp <wrap|unwrap|status> --help` 查看子命令详细参数。";

const WRAP_HELP_EN: &str = "\
USAGE: warden mcp wrap --config <path> [--server <name>] [--gateway-bin <path>]
                        [--policy <path>] [--registry <path>] [--audit-log <path>]
                        [--confirm-mode loopback|cli] [--sandbox] [--write-dir <dir>]...
                        [--dry-run]";

const WRAP_HELP_ZH: &str = "\
用法: warden mcp wrap --config <路径> [--server <名称>] [--gateway-bin <路径>]
                      [--policy <路径>] [--registry <路径>] [--audit-log <路径>]
                      [--confirm-mode loopback|cli] [--sandbox] [--write-dir <目录>]...
                      [--dry-run]";

const UNWRAP_HELP_EN: &str = "\
USAGE: warden mcp unwrap --config <path> [--server <name>] [--dry-run]";

const UNWRAP_HELP_ZH: &str = "\
用法: warden mcp unwrap --config <路径> [--server <名称>] [--dry-run]";

const STATUS_HELP_EN: &str = "\
USAGE: warden mcp status --config <path> [--json]";

const STATUS_HELP_ZH: &str = "\
用法: warden mcp status --config <路径> [--json]";
