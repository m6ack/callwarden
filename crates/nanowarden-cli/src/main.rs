//! `warden` — NanoWarden local operations CLI (FR-MODE-09, FR-GATE-11,
//! FR-AUDIT-12, NR-UX-05). Pure `std` argument parsing, no CLI framework.

mod cage_cmd;
mod common;
mod diag;
mod discover;
mod eval_pipe;
mod i18n;
mod init;
mod learn;
mod mcp_cmd;
mod openclaw_cmd;
mod pack_cmd;
mod policy_cmd;
mod redteam;
mod registry_cmd;
mod replay;
mod sandbox_cmd;
mod scan_cmd;
mod status;

use common::{print_err, CliError};
use i18n::Lang;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        print_help(Lang::En);
        return 2;
    }
    let (lang, args) = match extract_lang(&raw) {
        Ok(pair) => pair,
        Err(message) => {
            print_err(Lang::En, &message);
            return 2;
        }
    };
    if args.is_empty() {
        print_help(lang);
        return 2;
    }
    match args[0].as_str() {
        "--help" | "-h" | "help" => {
            print_help(lang);
            return 0;
        }
        "--version" | "-V" => {
            println!("warden {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        _ => {}
    }
    let command = args[0].as_str();
    let rest = &args[1..];
    let result: Result<i32, CliError> = match command {
        "init" => init::run(rest, lang),
        "discover" => discover::run(rest, lang),
        "diag" => diag::run(rest, lang),
        "policy" => policy_cmd::run(rest, lang),
        "pack" => pack_cmd::run(rest, lang),
        "cage" => cage_cmd::run(rest, lang),
        "mcp" => mcp_cmd::run(rest, lang),
        "openclaw" => openclaw_cmd::run(rest, lang),
        "registry" => registry_cmd::run(rest, lang),
        "learn" => learn::run_learn(rest, lang),
        "lock" => learn::run_lock(rest, lang),
        "redteam" => redteam::run(rest, lang),
        "status" => status::run(rest, lang),
        "replay" => replay::run(rest, lang),
        "scan-text" => scan_cmd::run(rest, lang),
        "eval-pipe" => eval_pipe::run(rest, lang),
        "run" => sandbox_cmd::run(rest, lang),
        other => Err(CliError::arg(format!(
            "unknown command `{other}` (see `warden --help`)"
        ))),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            print_err(lang, &error.message);
            error.code
        }
    }
}

/// Extract the global `--lang en|zh` option (before any `--` separator)
/// and fall back to `NANOWARDEN_LANG` then English.
fn extract_lang(args: &[String]) -> Result<(Lang, Vec<String>), String> {
    let mut out = Vec::new();
    let mut explicit: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        if arg == "--lang" {
            let Some(value) = args.get(i + 1) else {
                return Err(String::from("--lang requires en|zh"));
            };
            explicit = Some(value.clone());
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--lang=") {
            explicit = Some(value.to_string());
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    let lang = match explicit.as_deref() {
        Some("zh") => Lang::Zh,
        Some("en") => Lang::En,
        Some(other) => return Err(format!("unknown language `{other}` (en|zh)")),
        None => {
            let env_lang = std::env::var("NANOWARDEN_LANG")
                .or_else(|_| std::env::var("LC_ALL"))
                .or_else(|_| std::env::var("LANG"))
                .unwrap_or_default();
            if env_lang.to_lowercase().contains("zh") {
                Lang::Zh
            } else {
                Lang::En
            }
        }
    };
    Ok((lang, out))
}

fn print_help(lang: Lang) {
    let text = lang.pick(HELP_EN, HELP_ZH);
    println!("{text}");
}

const HELP_EN: &str = "\
warden — NanoWarden local operations CLI

USAGE:
    warden [--lang en|zh] <command> [options]

COMMANDS:
    init        Write default policy.json, registry.json and backups/ (interactive wizard or --profile)
    discover    Scan an MCP server and draft (then approve) a capability registry
    diag        Export a redacted diagnostic snapshot for bug reports
    policy      validate | test | profile | deny | allow | honeypot | backup | rollback
    pack        Built-in scenario policy packs (v1.6): list | show | apply
    cage        Task Cage (v1.4): show | add-dir | enable-readonly | clear
    mcp         One-line MCP config management (v1.6): wrap | unwrap | status
    openclaw    One-line OpenClaw integration (v1.4): install | status | uninstall
    registry    add | list — register or list capability entries
    learn       Synthesize a least-privilege policy draft from a gateway --observe-log
    lock        Validate, back up and atomically apply a policy draft
    redteam     60-second local security check (dry-run attack + benign corpus)
    status      One-screen readiness and 7-day audit overview
    replay      Tiered audit log replay (Tier 1 integrity + Tier 2 policy metadata)
    scan-text   Run the deterministic input scanner (GW-017 findings) over text
    eval-pipe   (advanced) Local NDJSON stdin/stdout bridge for host bindings
    run         OS-sandboxed command execution (v1.4, fail-closed)

GLOBAL OPTIONS:
    --lang en|zh    Output language (default: en, or $NANOWARDEN_LANG)
    --help, -h      Show help
    --version, -V   Print version

EXIT CODES:
    0 success · 1 validation/blocked/tampered/failure · 2 argument error

Run `warden <command> --help` for command-specific options.";

const HELP_ZH: &str = "\
warden — NanoWarden 本地运维命令行

用法:
    warden [--lang en|zh] <命令> [选项]

命令:
    init        写出默认 policy.json、registry.json 与 backups/ 目录（交互向导或 --profile）
    discover    扫描 MCP Server 生成能力清单草稿，并确认后生效
    diag        导出脱敏诊断快照（用于提交 GitHub Issue）
    policy      validate | test | profile | deny | allow | honeypot | backup | rollback
    pack        内置场景化安全策略包（v1.6）：list | show | apply
    cage        工作笼子（v1.4）：show | add-dir | enable-readonly | clear
    mcp         MCP 配置一键接管与还原（v1.6）：wrap | unwrap | status
    openclaw    OpenClaw 一行接入（v1.4）：install | status | uninstall
    registry    add | list —— 登记或列出能力清单条目
    learn       从网关 --observe-log 观察日志合成最小权限策略草案
    lock        校验、备份并原子锁定应用策略草案
    redteam     60 秒本地安全体检（攻击与正常语料干跑评测）
    status      一屏就绪自检与近 7 天审计总览
    replay      分档审计回放（第 1 档完整性 + 第 2 档策略元数据）
    scan-text   对文本运行确定性输入扫描器（输出 GW-017 发现）
    eval-pipe   （高级）面向宿主绑定的本地 NDJSON stdin/stdout 管道桥
    run         OS 沙箱命令执行（v1.4，fail-closed）

全局选项:
    --lang en|zh    输出语言（默认 en，可用 $NANOWARDEN_LANG）
    --help, -h      显示帮助
    --version, -V   显示版本

退出码:
    0 成功 · 1 校验/拦截/篡改/失败 · 2 参数错误

用 `warden <命令> --help` 查看各命令选项。";
