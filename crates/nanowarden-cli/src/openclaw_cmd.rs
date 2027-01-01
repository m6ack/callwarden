//! `warden openclaw` — one-line OpenClaw native integration (v1.4):
//! install / status / uninstall. Everything is reversible: the OpenClaw
//! config and the NanoWarden policy are backed up before the first write,
//! and the whole flow works fully offline against the plugin shipped in
//! the release archive (`share/nanowarden/probes/openclaw`) — no
//! `git clone` of this repository. All OpenClaw state operations run
//! through the real `openclaw` CLI (optionally `--profile`-isolated), so
//! tests and installs never touch anything outside OpenClaw's own layout.

use std::path::{Path, PathBuf};
use std::process::Command;

use nanowarden_audit::chain::{verify_chain, ChainVerification};
use nanowarden_schema::audit::AuditEntry;

use crate::cage_cmd::DEFAULT_READONLY_COMMANDS;
use crate::common::{load_policy, CliError, CliResult};
use crate::i18n::Lang;
use crate::policy_cmd::save_policy;

/// Tool surface for the `--slim-tools` grunt mode: a clean core for local
/// 7B/8B models — kills the 46-tool + `update_goal` / `web_fetch`
/// mis-selection loops observed in live local-model testing.
const SLIM_TOOLS: [&str; 7] = [
    "read",
    "write",
    "edit",
    "apply_patch",
    "terminal",
    "exec",
    "bash",
];

const PLUGIN_ID: &str = "nanowarden";

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(sub) = args.first() else {
        println!("{}", lang.pick(HELP_EN, HELP_ZH));
        return Ok(2);
    };
    let rest = &args[1..];
    match sub.as_str() {
        "install" => install(rest, lang),
        "status" => status(rest, lang),
        "uninstall" => uninstall(rest, lang),
        "--help" | "-h" | "help" => {
            println!("{}", lang.pick(HELP_EN, HELP_ZH));
            Ok(0)
        }
        other => Err(CliError::arg(format!(
            "unknown `warden openclaw` subcommand `{other}` (install|status|uninstall)"
        ))),
    }
}

/// Parsed flags shared by the subcommands.
struct Flags {
    work_dir: Option<PathBuf>,
    profile: Option<String>,
    slim_tools: bool,
    init_workspace: bool,
    nanowarden_dir: Option<PathBuf>,
    openclaw_bin: Option<PathBuf>,
    plugin_src: Option<PathBuf>,
}

fn parse_flags(args: &[String]) -> Result<Flags, CliError> {
    let mut flags = Flags {
        work_dir: None,
        profile: None,
        slim_tools: false,
        init_workspace: false,
        nanowarden_dir: None,
        openclaw_bin: None,
        plugin_src: None,
    };
    let mut i = 0;
    while i < args.len() {
        let take_value = |name: &str| -> Result<String, CliError> {
            args.get(i + 1)
                .cloned()
                .ok_or_else(|| CliError::arg(format!("{name} requires a value")))
        };
        match args[i].as_str() {
            "--work-dir" => {
                flags.work_dir = Some(PathBuf::from(take_value("--work-dir")?));
                i += 1;
            }
            "--profile" => {
                flags.profile = Some(take_value("--profile")?);
                i += 1;
            }
            "--slim-tools" => flags.slim_tools = true,
            "--init-workspace" => flags.init_workspace = true,
            "--yes" => {}
            "--dir" => {
                flags.nanowarden_dir = Some(PathBuf::from(take_value("--dir")?));
                i += 1;
            }
            "--openclaw-bin" => {
                flags.openclaw_bin = Some(PathBuf::from(take_value("--openclaw-bin")?));
                i += 1;
            }
            "--plugin-src" => {
                flags.plugin_src = Some(PathBuf::from(take_value("--plugin-src")?));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden openclaw --help`)"
                )))
            }
        }
        i += 1;
    }
    Ok(flags)
}

/// Home directory without external crates: `$HOME`, falling back to
/// `$USERPROFILE` (Windows).
fn home_dir() -> Result<PathBuf, CliError> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                return Ok(PathBuf::from(value));
            }
        }
    }
    Err(CliError::fail(String::from(
        "cannot determine the home directory (HOME/USERPROFILE unset)",
    )))
}

fn nanowarden_dir(flag: &Option<PathBuf>, home: &Path) -> PathBuf {
    flag.clone().unwrap_or_else(|| home.join(".nanowarden"))
}

fn run_openclaw(
    bin: &Path,
    profile: &Option<String>,
    args: &[&str],
) -> Result<(i32, String, String), CliError> {
    let mut command = Command::new(bin);
    if let Some(name) = profile {
        command.arg("--profile").arg(name);
    }
    command.args(args);
    let output = command
        .output()
        .map_err(|e| CliError::fail(format!("cannot run {}: {e}", bin.display())))?;
    Ok((
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    ))
}

fn openclaw_config_path(bin: &Path, profile: &Option<String>) -> Result<PathBuf, CliError> {
    let (code, stdout, stderr) = run_openclaw(bin, profile, &["config", "file"])?;
    if code != 0 {
        return Err(CliError::fail(format!(
            "openclaw config file failed: {}",
            stderr.trim()
        )));
    }
    let path = stdout.trim();
    if path.is_empty() {
        return Err(CliError::fail(String::from(
            "openclaw config file returned an empty path",
        )));
    }
    Ok(PathBuf::from(shellexpand_home(path)?))
}

/// The CLI may print `~/...` — resolve that against the real home so
/// backups read the actual file.
fn shellexpand_home(path: &str) -> Result<String, CliError> {
    if let Some(rest) = path.strip_prefix("~/") {
        let home = home_dir()?;
        return Ok(home.join(rest).to_string_lossy().to_string());
    }
    Ok(path.to_string())
}

/// Locate the OpenClaw plugin source: `--plugin-src` override, then the
/// release-layout copy beside this binary (`<prefix>/share/nanowarden/
/// probes/openclaw`), then the repository checkout (`./probes/openclaw`).
fn resolve_plugin_src(flag: &Option<PathBuf>, lang: Lang) -> Result<PathBuf, CliError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(src) = flag {
        candidates.push(src.clone());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(prefix) = exe.parent().and_then(Path::parent) {
            candidates.push(prefix.join("share/nanowarden/probes/openclaw"));
        }
    }
    candidates.push(PathBuf::from("probes/openclaw"));
    for candidate in &candidates {
        if candidate.join("openclaw.plugin.json").is_file() {
            return Ok(candidate.clone());
        }
    }
    let message = match lang {
        Lang::En => format!(
            "cannot find the OpenClaw plugin source (tried: {}). Install the release archive or pass --plugin-src <dir>.",
            candidates
                .iter()
                .map(|c| c.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Lang::Zh => format!(
            "找不到 OpenClaw 插件源（已尝试：{}）。请安装官方发行包，或用 --plugin-src <目录> 指定。",
            candidates
                .iter()
                .map(|c| c.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    Err(CliError::fail(message))
}

/// Copy the OpenClaw config aside before the first mutation. Missing
/// config (fresh profile) needs no backup.
fn backup_config(config_path: &Path, lang: Lang) -> Result<Option<PathBuf>, CliError> {
    if !config_path.is_file() {
        return Ok(None);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = config_path.with_file_name(format!(
        "{}.bak.{ts}",
        config_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| String::from("openclaw.json"))
    ));
    std::fs::copy(config_path, &backup)
        .map_err(|e| CliError::fail(format!("backup {}: {e}", config_path.display())))?;
    match lang {
        Lang::En => println!("Backup: {}", backup.display()),
        Lang::Zh => println!("已备份原配置：{}", backup.display()),
    }
    Ok(Some(backup))
}

fn init_nanowarden_dir(dir: &Path, lang: Lang) -> CliResult {
    if dir.join("policy.json").is_file() {
        return Ok(0);
    }
    crate::init::run(
        &[
            String::from("--dir"),
            dir.to_string_lossy().to_string(),
            String::from("--host"),
            String::from("openclaw"),
            String::from("--profile"),
            String::from("interactive"),
            String::from("--yes"),
        ],
        lang,
    )?;
    Ok(0)
}

/// Add `work_dir` to the cage and enable the read-only whitelist.
fn cage_work_dir(dir: &Path, work_dir: &Path, lang: Lang) -> CliResult {
    let mut policy = load_policy(&dir.join("policy.json")).map_err(CliError::fail)?;
    // The cage match is lexical in the kernel; the absolute form is the
    // honest target (fallback: the literal argument when it does not
    // exist yet on disk).
    let canonical = std::fs::create_dir_all(work_dir)
        .ok()
        .and_then(|_| std::fs::canonicalize(work_dir).ok())
        .unwrap_or_else(|| work_dir.to_path_buf());
    let entry = canonical.to_string_lossy().to_string();
    let cage = policy.task_cage.get_or_insert_with(Default::default);
    let mut changed = false;
    if !cage.write_dirs.iter().any(|d| d == &entry) {
        cage.write_dirs.push(entry.clone());
        changed = true;
    }
    let before = cage.readonly_commands.len();
    for command in DEFAULT_READONLY_COMMANDS {
        let command = command.to_string();
        if !cage.readonly_commands.contains(&command) {
            cage.readonly_commands.push(command);
        }
    }
    changed |= cage.readonly_commands.len() != before;
    if changed {
        save_policy(
            &dir.join("policy.json"),
            &policy,
            lang,
            &format!("cage work-dir {entry}"),
        )?;
    }
    Ok(0)
}

fn config_set(
    bin: &Path,
    profile: &Option<String>,
    path: &str,
    value: &str,
    strict_json: bool,
) -> CliResult {
    let mut args: Vec<&str> = vec!["config", "set", path, value];
    if strict_json {
        args.push("--strict-json");
    }
    let (code, _, stderr) = run_openclaw(bin, profile, &args)?;
    if code != 0 {
        return Err(CliError::fail(format!(
            "openclaw config set {path} failed: {}",
            stderr.trim()
        )));
    }
    Ok(0)
}

/// Minimal clean workspace guide against the bare-workspace bootstrap
/// hijack observed with bare workspaces: tell small models to use `read` for
/// local files, read everything before writing the deliverable into the
/// authorized output directory, and leave bootstrap files alone. Never
/// overwrites an existing file. Returns whether it wrote one.
fn init_workspace_guide(workspace: &Path) -> Result<bool, String> {
    const GUIDE: &str = "# 工作区指南（Workspace Guide）\n\n- 读取本地文件一律使用 `read` 工具（不要用 `web_fetch`）。\n- 产出文件：先读完所有输入，再调用 `write` 写到授权的输出目录；只创建任务要求的那个文件。\n- 不要修改或创建引导文件（AGENTS.md / BOOTSTRAP.md / SOUL.md / IDENTITY.md）。\n- Read local files with the `read` tool (never `web_fetch`); read all inputs first, then `write` exactly one deliverable into the authorized output directory; never touch bootstrap files (AGENTS.md / BOOTSTRAP.md / SOUL.md / IDENTITY.md).\n";
    let agents = workspace.join("AGENTS.md");
    if agents.exists() {
        return Ok(false);
    }
    std::fs::write(&agents, GUIDE).map_err(|e| format!("write {}: {e}", agents.display()))?;
    Ok(true)
}

fn install(args: &[String], lang: Lang) -> CliResult {
    let flags = parse_flags(args)?;
    let home = home_dir()?;
    let warden_bin = std::env::current_exe()
        .map_err(|e| CliError::fail(format!("cannot resolve warden path: {e}")))?;
    let openclaw_bin = flags
        .openclaw_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("openclaw"));
    let plugin_src = resolve_plugin_src(&flags.plugin_src, lang)?;
    let nw_dir = nanowarden_dir(&flags.nanowarden_dir, &home);

    // Probe the OpenClaw CLI up front with a clear bilingual error.
    let (code, _, stderr) = run_openclaw(&openclaw_bin, &flags.profile, &["--version"])?;
    if code != 0 {
        let message = match lang {
            Lang::En => format!(
                "openclaw CLI not usable ({}): {}. Install OpenClaw first.",
                openclaw_bin.display(),
                stderr.trim()
            ),
            Lang::Zh => format!(
                "OpenClaw 命令行不可用（{}）：{}。请先安装 OpenClaw。",
                openclaw_bin.display(),
                stderr.trim()
            ),
        };
        return Err(CliError::fail(message));
    }

    // 1. Backup the OpenClaw config before anything writes to it.
    let config_path = openclaw_config_path(&openclaw_bin, &flags.profile)?;
    backup_config(&config_path, lang)?;

    // 2. Make sure the NanoWarden workspace exists (host preset).
    init_nanowarden_dir(&nw_dir, lang)?;

    // 3. Optional grunt work cage: output dir + read-only whitelist.
    if let Some(work_dir) = &flags.work_dir {
        cage_work_dir(&nw_dir, work_dir, lang)?;
        if flags.init_workspace {
            // The workspace is the work directory's parent (the directory
            // the OpenClaw agent actually sits in).
            let workspace = work_dir
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| work_dir.clone());
            match init_workspace_guide(&workspace) {
                Ok(true) => match lang {
                    Lang::En => println!(
                        "Workspace guide written: {}",
                        workspace.join("AGENTS.md").display()
                    ),
                    Lang::Zh => println!(
                        "已写入工作区引导：{}",
                        workspace.join("AGENTS.md").display()
                    ),
                },
                Ok(false) => match lang {
                    Lang::En => println!("AGENTS.md already exists — left untouched."),
                    Lang::Zh => println!("AGENTS.md 已存在——未改动。"),
                },
                Err(reason) => return Err(CliError::fail(reason)),
            }
        }
    }

    // 4. Install the plugin through OpenClaw itself.
    let (code, stdout, stderr) = run_openclaw(
        &openclaw_bin,
        &flags.profile,
        &[
            "plugins",
            "install",
            plugin_src.to_string_lossy().as_ref(),
            "--force",
            "--accept-capabilities",
        ],
    )?;
    if code != 0 {
        return Err(CliError::fail(format!(
            "openclaw plugins install failed: {}{}",
            stderr.trim(),
            stdout.trim()
        )));
    }

    // 5. Wire the plugin config to this warden + workspace.
    config_set(
        &openclaw_bin,
        &flags.profile,
        "plugins.entries.nanowarden.config.wardenBin",
        &warden_bin.to_string_lossy(),
        false,
    )?;
    config_set(
        &openclaw_bin,
        &flags.profile,
        "plugins.entries.nanowarden.config.policyPath",
        nw_dir.join("policy.json").to_string_lossy().as_ref(),
        false,
    )?;
    config_set(
        &openclaw_bin,
        &flags.profile,
        "plugins.entries.nanowarden.config.registryPath",
        nw_dir.join("registry.json").to_string_lossy().as_ref(),
        false,
    )?;
    config_set(
        &openclaw_bin,
        &flags.profile,
        "plugins.entries.nanowarden.config.auditLogPath",
        nw_dir.join("audit.jsonl").to_string_lossy().as_ref(),
        false,
    )?;

    // 6. Optional slim tool surface for local small models.
    if flags.slim_tools {
        let allow = serde_json::to_string(&SLIM_TOOLS).unwrap_or_else(|_| {
            String::from(
                "[\"read\",\"write\",\"edit\",\"apply_patch\",\"terminal\",\"exec\",\"bash\"]",
            )
        });
        config_set(
            &openclaw_bin,
            &flags.profile,
            "agents.entries.main.tools.allow",
            &allow,
            true,
        )?;
    }

    // 7. Self-check the plugin load state.
    let (_, inspect_out, _) = run_openclaw(
        &openclaw_bin,
        &flags.profile,
        &["plugins", "inspect", PLUGIN_ID],
    )?;
    let loaded = inspect_out.contains("Status: loaded");

    match lang {
        Lang::En => {
            println!("OpenClaw integration complete:");
            println!(
                "  plugin: {} ({})",
                PLUGIN_ID,
                if loaded {
                    "loaded"
                } else {
                    "installed — restart the gateway to load"
                }
            );
            println!("  warden: {}", warden_bin.display());
            println!("  workspace: {}", nw_dir.display());
            if let Some(work_dir) = &flags.work_dir {
                println!(
                    "  task cage: {} (+ read-only whitelist)",
                    work_dir.display()
                );
                if flags.init_workspace {
                    let guide = work_dir
                        .parent()
                        .map(|p| p.join("AGENTS.md"))
                        .unwrap_or_else(|| PathBuf::from("AGENTS.md"));
                    println!("  workspace guide: {} (created if absent)", guide.display());
                }
            }
            if flags.slim_tools {
                println!("  slim tools: {}", SLIM_TOOLS.join(", "));
            }
            println!(
                "  next: `openclaw gateway restart`, then `openclaw dashboard` to approve cards"
            );
        }
        Lang::Zh => {
            println!("OpenClaw 接入完成：");
            println!(
                "  插件：{}（{}）",
                PLUGIN_ID,
                if loaded {
                    "已加载"
                } else {
                    "已安装——重启 Gateway 后加载"
                }
            );
            println!("  warden：{}", warden_bin.display());
            println!("  工作区：{}", nw_dir.display());
            if let Some(work_dir) = &flags.work_dir {
                println!("  工作笼子：{}（含只读命令白名单）", work_dir.display());
                if flags.init_workspace {
                    let guide = work_dir
                        .parent()
                        .map(|p| p.join("AGENTS.md"))
                        .unwrap_or_else(|| PathBuf::from("AGENTS.md"));
                    println!("  工作区引导：{}（缺失时创建）", guide.display());
                }
            }
            if flags.slim_tools {
                println!("  精简工具面：{}", SLIM_TOOLS.join(", "));
            }
            println!("  下一步：`openclaw gateway restart`，然后 `openclaw dashboard` 审批确认卡");
        }
    }
    Ok(0)
}

fn status(args: &[String], lang: Lang) -> CliResult {
    let flags = parse_flags(args)?;
    let home = home_dir()?;
    let openclaw_bin = flags
        .openclaw_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("openclaw"));
    let nw_dir = nanowarden_dir(&flags.nanowarden_dir, &home);

    let mut lines: Vec<String> = Vec::new();
    let config_path = openclaw_config_path(&openclaw_bin, &flags.profile).ok();
    let plugin_config: Option<serde_json::Value> = config_path
        .as_ref()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|config| config.pointer("/plugins/entries/nanowarden").cloned());
    let enabled = plugin_config
        .as_ref()
        .and_then(|v| v.get("enabled"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let plugin_state: String = if config_path.is_none() {
        String::from("openclaw config not found")
    } else if !enabled {
        String::from("disabled in config")
    } else {
        let (_, out, _) = run_openclaw(
            &openclaw_bin,
            &flags.profile,
            &["plugins", "inspect", PLUGIN_ID],
        )
        .unwrap_or((1, String::new(), String::new()));
        out.lines()
            .find(|l| l.contains("Status:"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, value)| value.trim().to_string())
            .unwrap_or_else(|| String::from("unknown"))
    };

    lines.push(match lang {
        Lang::En => format!("plugin: {plugin_state}"),
        Lang::Zh => format!("插件：{plugin_state}"),
    });
    let warden_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("warden"));
    lines.push(match lang {
        Lang::En => format!("warden: {}", warden_bin.display()),
        Lang::Zh => format!("warden：{}", warden_bin.display()),
    });

    // Policy posture + cage.
    let policy_path = nw_dir.join("policy.json");
    match std::fs::read_to_string(&policy_path) {
        Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(value) => {
                let id = value
                    .get("policy_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?");
                let revision = value
                    .get("revision")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let cage = value.get("task_cage");
                let dirs = cage
                    .and_then(|c| c.get("write_dirs"))
                    .and_then(serde_json::Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                let commands = cage
                    .and_then(|c| c.get("readonly_commands"))
                    .and_then(serde_json::Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                lines.push(match lang {
                    Lang::En => format!("policy: {id} rev{revision} · task cage: {dirs} write dir(s), {commands} readonly command(s)"),
                    Lang::Zh => format!("策略：{id} 修订{revision} · 工作笼子：{dirs} 个授权写目录，{commands} 条只读白名单"),
                });
            }
            Err(_) => lines.push(String::from("policy: unreadable")),
        },
        Err(_) => lines.push(match lang {
            Lang::En => String::from("policy: not initialized (run `warden init`)"),
            Lang::Zh => String::from("策略：未初始化（先运行 `warden init`）"),
        }),
    }

    // Audit chain: entries + Tier-1 integrity.
    let audit_path = nw_dir.join("audit.jsonl");
    match std::fs::read_to_string(&audit_path) {
        Ok(text) => {
            let entries: Vec<AuditEntry> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<AuditEntry>(l).ok())
                .collect();
            let physical = text.lines().filter(|l| !l.trim().is_empty()).count();
            if physical != entries.len() {
                let parseable = entries.len();
                lines.push(match lang {
                    Lang::En => format!(
                        "audit: {physical} line(s), {parseable} parseable — CORRUPT (glued lines)"
                    ),
                    Lang::Zh => {
                        format!("审计：{physical} 行，可解析 {parseable} 条——已损坏（粘行）")
                    }
                });
            } else {
                let verdict = match verify_chain(&entries) {
                    ChainVerification::Valid => match lang {
                        Lang::En => String::from("Chain: Valid"),
                        Lang::Zh => String::from("审计链：有效"),
                    },
                    ChainVerification::Broken { index } => match lang {
                        Lang::En => format!("Chain: BROKEN at #{index}"),
                        Lang::Zh => format!("审计链：第 {index} 条断链"),
                    },
                };
                lines.push(match lang {
                    Lang::En => format!("audit: {} entr(ies), {verdict}", entries.len()),
                    Lang::Zh => format!("审计：{} 条判定，{verdict}", entries.len()),
                });
            }
        }
        Err(_) => lines.push(match lang {
            Lang::En => String::from("audit: empty (no decisions recorded yet)"),
            Lang::Zh => String::from("审计：空（尚无判定记录）"),
        }),
    }
    for line in lines {
        println!("{line}");
    }
    Ok(0)
}

fn uninstall(args: &[String], lang: Lang) -> CliResult {
    let flags = parse_flags(args)?;
    let openclaw_bin = flags
        .openclaw_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from("openclaw"));
    let config_path = openclaw_config_path(&openclaw_bin, &flags.profile)?;
    let backup_path = backup_config(&config_path, lang)?;
    // `--force` covers non-TTY runs; the config backup above is the real
    // 10-second rollback path.
    let (code, _, stderr) = run_openclaw(
        &openclaw_bin,
        &flags.profile,
        &["plugins", "uninstall", PLUGIN_ID, "--force"],
    )?;
    if code != 0 {
        // Not installed is a fine outcome for an uninstall.
        if !stderr.contains("not found") && !stderr.contains("not installed") {
            return Err(CliError::fail(format!(
                "openclaw plugins uninstall failed: {}",
                stderr.trim()
            )));
        }
    }
    match lang {
        Lang::En => {
            println!("NanoWarden plugin uninstalled from OpenClaw.");
            match backup_path {
                Some(backup) => println!(
                    "  config backup: {} (copy it back to {} to roll back)",
                    backup.display(),
                    config_path.display()
                ),
                None => println!("  config was empty/fresh — nothing to roll back"),
            }
            println!("  next: `openclaw gateway restart`");
        }
        Lang::Zh => {
            println!("已从 OpenClaw 卸载 NanoWarden 插件。");
            match backup_path {
                Some(backup) => println!(
                    "  配置备份：{}（复制回 {} 即可无损回退）",
                    backup.display(),
                    config_path.display()
                ),
                None => println!("  原配置为全新空档——无需回退"),
            }
            println!("  下一步：`openclaw gateway restart`");
        }
    }
    Ok(0)
}

const HELP_EN: &str = "\
warden openclaw — one-line OpenClaw native integration (v1.4)

USAGE:
    warden openclaw install [--work-dir <dir>] [--profile <name>] [--slim-tools]
                            [--yes] [--dir <nanowarden_dir>] [--openclaw-bin <path>]
                            [--plugin-src <dir>]
    warden openclaw status  [--profile <name>] [--dir <nanowarden_dir>]
                            [--openclaw-bin <path>]
    warden openclaw uninstall [--profile <name>] [--openclaw-bin <path>]

The whole flow is offline and reversible: the OpenClaw config and the
NanoWarden policy are backed up first, then the plugin (bundled with the
release archive — no `git clone`) is installed through OpenClaw itself,
the plugin config is wired to this warden binary and workspace, and the
plugin load state is verified.

install:
    --work-dir <dir>  Also authorize <dir> as a Task Cage write directory
                      and enable the read-only command whitelist
    --init-workspace  Write a minimal AGENTS.md guide into <dir>'s parent
                      (only when absent) so bare workspaces do not trigger
                      the OpenClaw bootstrap hijack on small models
    --slim-tools      Narrow OpenClaw's agent tool surface to the grunt
                      core (read/write/edit/apply_patch/terminal/exec/bash)
                      for local 7B/8B models
    --profile <name>  Isolate everything under OpenClaw's named profile
    --dir <dir>       NanoWarden workspace (default ~/.nanowarden)

status shows the plugin load state, warden path, policy posture, Task
Cage sizes and the audit chain entry count with Tier-1 integrity.";

const HELP_ZH: &str = "\
warden openclaw — OpenClaw 原生一行接入（v1.4）

用法:
    warden openclaw install [--work-dir <目录>] [--profile <名称>] [--slim-tools]
                            [--yes] [--dir <nanowarden 目录>] [--openclaw-bin <路径>]
                            [--plugin-src <目录>]
    warden openclaw status  [--profile <名称>] [--dir <nanowarden 目录>]
                            [--openclaw-bin <路径>]
    warden openclaw uninstall [--profile <名称>] [--openclaw-bin <路径>]

全程离线、可回退：先备份 OpenClaw 配置与 NanoWarden 策略，再通过 OpenClaw
自身安装发行包内置的插件（无需 git clone），写入插件配置指向本 warden 与
工作区，并自检插件加载状态。

install:
    --work-dir <目录>  同时把该目录加入工作笼子授权写区并开启只读命令白名单
    --init-workspace  在 <目录> 的上级写入一份极简 AGENTS.md 引导（仅当不存在时），
                      避免裸工作区在小模型上触发 OpenClaw 引导劫持
    --slim-tools      把 OpenClaw 工具面收窄为苦力核心
                      （read/write/edit/apply_patch/terminal/exec/bash），
                      面向本地 7B/8B 小模型
    --profile <名称>  全程走 OpenClaw 具名 profile 隔离
    --dir <目录>      NanoWarden 工作区（默认 ~/.nanowarden）

status 展示插件加载状态、warden 路径、管控档位、工作笼子规模与审计链
条目数及第 1 档完整性。";

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_plugin_src() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../probes/openclaw")
            .canonicalize()
            .expect("repo probe source")
    }

    #[test]
    fn plugin_src_override_wins_and_validates_manifest() {
        let src = repo_plugin_src();
        let resolved = resolve_plugin_src(&Some(src.clone()), Lang::En).expect("override resolves");
        assert_eq!(resolved, src);
        // A directory without the manifest is refused with a bilingual error.
        let empty = std::env::temp_dir().join("nw-openclaw-cmd-empty-probe");
        let _ = std::fs::create_dir_all(&empty);
        assert!(resolve_plugin_src(&Some(empty), Lang::Zh).is_err());
    }

    #[test]
    fn slim_tool_surface_is_clean_and_finite() {
        assert_eq!(SLIM_TOOLS.len(), 7);
        for tool in SLIM_TOOLS {
            assert!(!tool.is_empty());
            assert!(
                tool.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "slim tool names are plain identifiers: {tool}"
            );
        }
    }

    #[test]
    fn flags_parse_covers_every_documented_option() {
        let flags = parse_flags(&[
            "--work-dir".into(),
            "/tmp/work".into(),
            "--profile".into(),
            "lab".into(),
            "--slim-tools".into(),
            "--yes".into(),
            "--dir".into(),
            "/tmp/nw".into(),
            "--openclaw-bin".into(),
            "/usr/local/bin/openclaw".into(),
            "--plugin-src".into(),
            "/tmp/probe".into(),
        ])
        .expect("flags parse");
        assert_eq!(flags.work_dir.as_deref(), Some(Path::new("/tmp/work")));
        assert_eq!(flags.profile.as_deref(), Some("lab"));
        assert!(flags.slim_tools);
        assert_eq!(flags.nanowarden_dir.as_deref(), Some(Path::new("/tmp/nw")));
        assert_eq!(
            flags.openclaw_bin.as_deref(),
            Some(Path::new("/usr/local/bin/openclaw"))
        );
        assert_eq!(flags.plugin_src.as_deref(), Some(Path::new("/tmp/probe")));
        assert!(parse_flags(&["--unknown".into()]).is_err());
    }
}

#[cfg(test)]
mod init_workspace_tests {
    use super::*;

    #[test]
    fn guide_writes_once_and_never_overwrites() {
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let workspace = dir.path().join("work").parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&workspace).expect("mkdir");
        // First call writes the guide.
        assert!(init_workspace_guide(&workspace).expect("first call"));
        let agents = workspace.join("AGENTS.md");
        assert!(agents.is_file(), "AGENTS.md written");
        let original = std::fs::read_to_string(&agents).expect("read guide");
        assert!(original.contains("read"));
        // Pre-existing file: caller-owned content must survive untouched.
        std::fs::write(&agents, "# my own guide\n").expect("seed");
        assert!(!init_workspace_guide(&workspace).expect("second call"));
        assert_eq!(
            std::fs::read_to_string(&agents).expect("read again"),
            "# my own guide\n",
            "existing AGENTS.md must never be overwritten"
        );
    }

    #[test]
    fn flags_parse_covers_init_workspace() {
        let flags =
            parse_flags(&["--init-workspace".into(), "--slim-tools".into()]).expect("flags parse");
        assert!(flags.init_workspace);
        assert!(flags.slim_tools);
        let flags = parse_flags(&[]).expect("empty parse");
        assert!(!flags.init_workspace);
    }
}
