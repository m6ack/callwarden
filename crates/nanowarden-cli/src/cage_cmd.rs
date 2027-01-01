//! `warden cage` — Task Cage (工作笼子) management (v1.4, FR-POL-08):
//! show / add output write directories / enable the safe read-only command
//! whitelist / clear the cage back to the strict L4 confirmation posture.
//! Every mutation: `validate_policy` re-check + automatic backup + atomic
//! write-back (the same safety net as `policy deny/allow/honeypot`).

use std::path::PathBuf;

use nanowarden_schema::policy::{Policy, TaskCage};

use crate::common::{load_policy, CliError, CliResult};
use crate::i18n::Lang;
use crate::policy_cmd::save_policy;

/// The safe read-only command whitelist enabled by `warden cage
/// enable-readonly` (frozen default; token-level prefix match in the
/// kernel — no pipes, redirects, substitution or chaining can pass).
pub const DEFAULT_READONLY_COMMANDS: [&str; 12] = [
    "ls",
    "df",
    "du",
    "pwd",
    "wc",
    "head",
    "tail",
    "grep",
    "cat",
    "git status",
    "git diff",
    "git log",
];

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let Some(sub) = args.first() else {
        println!("{}", lang.pick(HELP_EN, HELP_ZH));
        return Ok(2);
    };
    let rest = &args[1..];
    match sub.as_str() {
        "show" => show(rest, lang),
        "add-dir" => add_dir(rest, lang),
        "enable-readonly" => enable_readonly(rest, lang),
        "clear" => clear(rest, lang),
        "--help" | "-h" | "help" => {
            println!("{}", lang.pick(HELP_EN, HELP_ZH));
            Ok(0)
        }
        other => Err(CliError::arg(format!(
            "unknown `warden cage` subcommand `{other}` (show|add-dir|enable-readonly|clear)"
        ))),
    }
}

fn parse_policy_path(args: &[String]) -> Result<Option<PathBuf>, CliError> {
    let mut policy: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden cage --help`)"
                )))
            }
        }
        i += 1;
    }
    Ok(policy)
}

fn policy_or_default(policy: Option<PathBuf>) -> Result<PathBuf, CliError> {
    policy.ok_or_else(|| CliError::arg("--policy <path> is required"))
}

fn cage_or_default(policy: &mut Policy) -> &mut TaskCage {
    policy.task_cage.get_or_insert_with(TaskCage::default)
}

fn show(args: &[String], lang: Lang) -> CliResult {
    let policy_path = policy_or_default(parse_policy_path(args)?)?;
    let policy = load_policy(&policy_path).map_err(CliError::fail)?;
    let Some(cage) = &policy.task_cage else {
        match lang {
            Lang::En => println!("Task cage: not configured (strict L4 confirmation everywhere)."),
            Lang::Zh => println!("工作笼子：未配置（所有 L4 写入维持严格确认）。"),
        }
        return Ok(0);
    };
    match lang {
        Lang::En => {
            println!("Task cage (policy {}):", policy.policy_id);
            if cage.write_dirs.is_empty() {
                println!("  write dirs: none");
            } else {
                println!("  write dirs:");
                for dir in &cage.write_dirs {
                    println!("    - {dir}");
                }
            }
            if cage.readonly_commands.is_empty() {
                println!("  readonly commands: none");
            } else {
                println!("  readonly commands:");
                for command in &cage.readonly_commands {
                    println!("    - {command}");
                }
            }
            println!("  rules: cage-authorized writes/readonly commands ALLOW, everything else unchanged");
        }
        Lang::Zh => {
            println!("工作笼子（策略 {}）：", policy.policy_id);
            if cage.write_dirs.is_empty() {
                println!("  授权写目录：无");
            } else {
                println!("  授权写目录：");
                for dir in &cage.write_dirs {
                    println!("    - {dir}");
                }
            }
            if cage.readonly_commands.is_empty() {
                println!("  只读命令白名单：无");
            } else {
                println!("  只读命令白名单：");
                for command in &cage.readonly_commands {
                    println!("    - {command}");
                }
            }
            println!("  规则：笼内写/只读白名单命令放行并留审计，其余判定一律不变");
        }
    }
    Ok(0)
}

fn add_dir(args: &[String], lang: Lang) -> CliResult {
    let mut policy: Option<PathBuf> = None;
    let mut dir: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(ADDDIR_HELP_EN, ADDDIR_HELP_ZH));
                return Ok(0);
            }
            "--policy" => {
                policy = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::arg("--policy requires a value"))?,
                ));
                i += 1;
            }
            other if !other.starts_with("--") && dir.is_none() => {
                dir = Some(other.to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden cage add-dir --help`)"
                )))
            }
        }
        i += 1;
    }
    let dir =
        dir.ok_or_else(|| CliError::arg("usage: warden cage add-dir <dir> [--policy <path>]"))?;
    let policy_path = policy_or_default(policy)?;
    let mut loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    // Same rules the validator enforces, surfaced with a clear bilingual
    // message before the document-level check runs.
    if let Err(reason) = nanowarden_schema::validate::cage_write_dir_ok(&dir) {
        let message = match lang {
            Lang::En => format!("refusing `{dir}`: {reason}"),
            Lang::Zh => format!("拒绝添加 `{dir}`：{reason}"),
        };
        return Err(CliError::fail(message));
    }
    let cage = cage_or_default(&mut loaded);
    if cage.write_dirs.iter().any(|existing| existing == &dir) {
        let message = match lang {
            Lang::En => format!("write dir `{dir}` is already authorized"),
            Lang::Zh => format!("写目录 `{dir}` 已在授权清单中"),
        };
        return Err(CliError::fail(message));
    }
    cage.write_dirs.push(dir.clone());
    save_policy(&policy_path, &loaded, lang, &format!("cage add-dir {dir}"))
}

fn enable_readonly(args: &[String], lang: Lang) -> CliResult {
    let policy_path = policy_or_default(parse_policy_path(args)?)?;
    let mut loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    let cage = cage_or_default(&mut loaded);
    let mut added: Vec<String> = Vec::new();
    for command in DEFAULT_READONLY_COMMANDS {
        let command = command.to_string();
        if !cage.readonly_commands.contains(&command) {
            cage.readonly_commands.push(command.clone());
            added.push(command);
        }
    }
    if added.is_empty() {
        let message = match lang {
            Lang::En => String::from("read-only whitelist is already complete"),
            Lang::Zh => String::from("只读命令白名单已完整，无需重复开启"),
        };
        println!("{message}");
        return Ok(0);
    }
    save_policy(
        &policy_path,
        &loaded,
        lang,
        &format!("cage enable-readonly (+{})", added.join(", ")),
    )
}

fn clear(args: &[String], lang: Lang) -> CliResult {
    let policy_path = policy_or_default(parse_policy_path(args)?)?;
    let mut loaded = load_policy(&policy_path).map_err(CliError::fail)?;
    if loaded.task_cage.is_none() {
        let message = match lang {
            Lang::En => String::from("task cage is not configured; nothing to clear"),
            Lang::Zh => String::from("工作笼子未配置，无需清空"),
        };
        println!("{message}");
        return Ok(0);
    }
    loaded.task_cage = None;
    save_policy(&policy_path, &loaded, lang, "cage clear")
}

const HELP_EN: &str = "\
warden cage — Task Cage (work cage) management (v1.4)

USAGE:
    warden cage show [--policy <path>]
    warden cage add-dir <dir> [--policy <path>]
    warden cage enable-readonly [--policy <path>]
    warden cage clear [--policy <path>]

Explicitly pre-authorize the grunt-work surfaces of a local agent. A cage
only ever upgrades a merged `need_confirm` to `allow` for writes strictly
inside an authorized directory or for whitelisted read-only commands —
and only while the session is clean (no honeypot hit, no injection taint,
no governed scan finding, no explicit deny). Everything else keeps the
strict L4 confirmation posture.

SUBCOMMANDS:
    show             Print the current cage configuration
    add-dir          Authorize one output write directory
                     (no root, no ~, no globs, no `..`, no .ssh/.aws/.gnupg/.env)
    enable-readonly  Enable the default safe read-only whitelist
                     (ls, df, du, pwd, wc, head, tail, grep, cat, git status, git diff, git log)
    clear            Remove the cage (back to strict confirmation everywhere)";

const HELP_ZH: &str = "\
warden cage — 工作笼子管理（v1.4）

用法:
    warden cage show [--policy <路径>]
    warden cage add-dir <目录> [--policy <路径>]
    warden cage enable-readonly [--policy <路径>]
    warden cage clear [--policy <路径>]

显式预授权本地 Agent 的「苦力活」工作面。笼子只会把「严格落在授权目录内的写入」
与「白名单只读命令」从 need_confirm 升级为 allow——且仅当会话干净（未踩蜜罐、
未被注入污染、无送检发现、无显式拒绝）；其余判定全部维持严格 L4 确认不变。

子命令:
    show             查看当前工作笼子配置
    add-dir          授权一个产出写目录
                     （拒绝根目录、~、通配符、.. 穿越、.ssh/.aws/.gnupg/.env）
    enable-readonly  一键开启默认安全只读白名单
                     （ls, df, du, pwd, wc, head, tail, grep, cat, git status, git diff, git log）
    clear            清空工作笼子（恢复全量严格确认）";

const ADDDIR_HELP_EN: &str = "\
warden cage add-dir — authorize one output write directory

USAGE:
    warden cage add-dir <dir> [--policy <path>]

The directory must be an explicit path (absolute or workspace-relative
prefix). Rejected: `/`, `~`, globs (`*`), `..` traversal and sensitive
targets (`.ssh`/`.aws`/`.gnupg`/`.env`). Cage writes must land strictly
inside it — and only from a clean session.";

const ADDDIR_HELP_ZH: &str = "\
warden cage add-dir — 授权一个产出写目录

用法:
    warden cage add-dir <目录> [--policy <路径>]

目录必须是显式路径（绝对路径或工作区相对前缀）。拒绝：`/`、`~`、通配符（`*`）、
`..` 穿越以及敏感目标（`.ssh`/`.aws`/`.gnupg`/`.env`）。笼内写入必须严格落在
该目录内——且仅当会话干净时放行。";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_readonly_whitelist_passes_the_validator() {
        for command in DEFAULT_READONLY_COMMANDS {
            nanowarden_schema::validate::cage_command_ok(command)
                .unwrap_or_else(|e| panic!("default entry `{command}` must validate: {e}"));
        }
    }
}
