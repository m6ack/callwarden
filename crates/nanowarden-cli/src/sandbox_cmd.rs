//! `warden run --sandbox` — container-free OS-level sandbox execution
//! (v1.4, NR-ISO-01): delegates rule generation and fail-closed execution to
//! `nanowarden_gateway::sandbox` (macOS Seatbelt / Linux Bubblewrap).

use nanowarden_gateway::sandbox::{
    bwrap_argv, canonical_home, seatbelt_profile, SandboxError, SandboxPlan,
};

use crate::common::{CliError, CliResult};
use crate::i18n::Lang;

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut sandbox = false;
    let mut allow_net = false;
    let mut dry_run = false;
    let mut write_dirs: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    let mut after_separator = false;
    while i < args.len() {
        let arg = &args[i];
        if after_separator {
            command.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--sandbox" => sandbox = true,
            "--allow-net" => allow_net = true,
            "--dry-run" => dry_run = true,
            "--write-dir" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--write-dir requires a value"))?;
                write_dirs.push(value.clone());
                i += 1;
            }
            "--" => after_separator = true,
            other if other.starts_with("--write-dir=") => {
                write_dirs.push(other.trim_start_matches("--write-dir=").to_string());
            }
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` before `--` (see `warden run --help`)"
                )))
            }
        }
        i += 1;
    }
    if !sandbox {
        let message = match lang {
            Lang::En => String::from(
                "`warden run` executes ONLY under the OS sandbox: pass --sandbox (fail-closed; unsandboxed execution is not offered)",
            ),
            Lang::Zh => String::from(
                "`warden run` 只在 OS 级沙箱下执行：必须传 --sandbox（fail-closed，不提供裸执行）",
            ),
        };
        return Err(CliError::arg(message));
    }
    if command.is_empty() {
        return Err(CliError::arg(
            "no command after `--` (usage: warden run --sandbox -- <command> [args...])",
        ));
    }
    let plan = SandboxPlan::build(&write_dirs, allow_net, &command).map_err(format_error(lang))?;
    if dry_run {
        print_plan(&plan, lang);
        return Ok(0);
    }
    execute(&plan, lang)
}

fn format_error(lang: Lang) -> impl FnOnce(SandboxError) -> CliError {
    move |err| {
        match err {
        SandboxError::InvalidWriteDir { dir, reason } => match lang {
            Lang::En => CliError::fail(format!("refusing --write-dir `{dir}`: {reason}")),
            Lang::Zh => CliError::fail(format!("拒绝 --write-dir `{dir}`：{reason}")),
        },
        SandboxError::UnsupportedPlatform { os } => match lang {
            Lang::En => CliError::fail(format!(
                "no OS sandbox for \"{os}\": NanoWarden supports macOS Seatbelt and Linux Bubblewrap; on Windows use WSL2 or container isolation. Refusing to run unsandboxed."
            )),
            Lang::Zh => CliError::fail(format!(
                "平台「{os}」暂无 OS 沙箱实现：NanoWarden 支持 macOS Seatbelt 与 Linux Bubblewrap；Windows 请用 WSL2 或容器隔离。拒绝裸执行。"
            )),
        },
        SandboxError::MissingBinary { binary, hint } => match lang {
            Lang::En => CliError::fail(format!(
                "{binary} not found — refusing to run unsandboxed (fail-closed). {hint}"
            )),
            Lang::Zh => CliError::fail(format!(
                "未找到 {binary}——拒绝裸执行（fail-closed）。{hint}"
            )),
        },
        SandboxError::Io(msg) => CliError::fail(msg),
    }
    }
}

fn print_plan(plan: &SandboxPlan, lang: Lang) {
    let os = std::env::consts::OS;
    match lang {
        Lang::En => {
            println!("sandbox plan (dry run, nothing executed):");
            println!("  platform: {os}");
            println!(
                "  write dirs: {}",
                if plan.write_dirs.is_empty() {
                    String::from("(none)")
                } else {
                    plan.write_dirs
                        .iter()
                        .map(|d| d.to_string_lossy().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            println!(
                "  network: {}",
                if plan.allow_net {
                    "allowed"
                } else {
                    "loopback only"
                }
            );
            println!("  command: {:?}", plan.command);
        }
        Lang::Zh => {
            println!("沙箱计划（dry-run，未执行）：");
            println!("  平台：{os}");
            println!(
                "  授权写目录：{}",
                if plan.write_dirs.is_empty() {
                    String::from("（无）")
                } else {
                    plan.write_dirs
                        .iter()
                        .map(|d| d.to_string_lossy().to_string())
                        .collect::<Vec<_>>()
                        .join("，")
                }
            );
            println!(
                "  网络：{}",
                if plan.allow_net {
                    "放行"
                } else {
                    "仅 loopback"
                }
            );
            println!("  命令：{:?}", plan.command);
        }
    }
    match os {
        "macos" => {
            let home = canonical_home();
            println!("--- seatbelt profile ---");
            print!("{}", seatbelt_profile(plan, &home));
        }
        "linux" => {
            let home = canonical_home();
            println!("--- bwrap argv ---");
            println!("{:?}", bwrap_argv(plan, &home));
        }
        _ => {
            println!("(no sandbox implementation for this platform — execution will fail closed)");
        }
    }
}

fn execute(plan: &SandboxPlan, lang: Lang) -> CliResult {
    // Check platform first so Windows/unsupported OS gets the localized refusal.
    plan.backend_label().map_err(format_error(lang))?;
    let mut prepared = plan.prepare_command().map_err(format_error(lang))?;
    let status = prepared.status().map_err(format_error(lang))?;
    Ok(status.code().unwrap_or(1))
}

const HELP_EN: &str = "\
warden run — execute a command under the OS sandbox (v1.4, fail-closed)

USAGE:
    warden run --sandbox [--write-dir <dir>]... [--allow-net] [--dry-run]
               -- <command> [args...]

Kernel-enforced rules (macOS Seatbelt / Linux Bubblewrap):
  - reads: system readable, but `.ssh` / `.aws` / `.gnupg` and every
    `.env*` file are denied (anywhere, including inside write dirs)
  - writes: denied everywhere except the declared `--write-dir`s and /dev/null
  - network: denied except loopback; `--allow-net` lifts the restriction

Fail-closed: without a usable sandbox binary the command is refused, never
run bare. Windows has no native kernel sandbox here — use WSL2/containers.

EXAMPLES:
    warden run --sandbox --write-dir /tmp/claw-out -- ls -la
    warden run --sandbox --write-dir /tmp/claw-out -- sh -c 'echo ok > /tmp/claw-out/x'
    warden run --sandbox --dry-run --write-dir /tmp/claw-out -- df -h";

const HELP_ZH: &str = "\
warden run — 在 OS 级沙箱下执行命令（v1.4，fail-closed）

用法:
    warden run --sandbox [--write-dir <目录>]... [--allow-net] [--dry-run]
               -- <命令> [参数...]

内核级强制规则（macOS Seatbelt / Linux Bubblewrap）:
  - 读取：系统可读，但 `.ssh` / `.aws` / `.gnupg` 与所有 `.env*` 文件
    一律拒绝（包括写目录内的）
  - 写入：除声明的 `--write-dir` 与 /dev/null 外全部拒绝
  - 网络：除 loopback 外全部拒绝；`--allow-net` 才放行外网

Fail-closed：找不到可用沙箱二进制即拒绝执行，绝不裸奔。Windows 暂无原生
内核沙箱——请用 WSL2/容器隔离。

示例:
    warden run --sandbox --write-dir /tmp/claw-out -- ls -la
    warden run --sandbox --write-dir /tmp/claw-out -- sh -c 'echo ok > /tmp/claw-out/x'
    warden run --sandbox --dry-run --write-dir /tmp/claw-out -- df -h";
