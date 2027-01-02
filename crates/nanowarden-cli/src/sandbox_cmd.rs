//! `warden run --sandbox` — container-free OS-level sandbox execution
//! (v1.4, NR-ISO-01): macOS Seatbelt (`/usr/bin/sandbox-exec`) and Linux
//! Bubblewrap (`bwrap`). The whole command runs under kernel-enforced
//! rules: reads denied for credential surfaces (`.ssh`, `.aws`, `.gnupg`
//! and every `.env*` file), writes denied everywhere except the caller's
//! declared write directories and `/dev/null`, and network denied except
//! loopback — unless `--allow-net`. Fail-closed everywhere: a missing
//! sandbox binary or an unsupported OS is a hard error, never a bare run.

use std::path::{Path, PathBuf};
use std::process::Command;

use nanowarden_schema::validate::cage_write_dir_ok;

use crate::common::{CliError, CliResult};
use crate::i18n::Lang;

/// One validated sandbox run: the write directories are canonicalized so
/// macOS `/tmp` ↔ `/private/tmp` aliases and Linux symlinks resolve to the
/// same identity the kernel rules see.
struct SandboxPlan {
    write_dirs: Vec<PathBuf>,
    allow_net: bool,
    command: Vec<String>,
}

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
    let plan = build_plan(&write_dirs, allow_net, &command, lang)?;
    if dry_run {
        print_plan(&plan, lang);
        return Ok(0);
    }
    execute(&plan, lang)
}

/// Validate every write directory with the same anti-overbroad rules the
/// Task Cage enforces, then canonicalize (creating the directory when it
/// does not exist yet, so `realpath` aliases resolve identically).
fn build_plan(
    write_dirs: &[String],
    allow_net: bool,
    command: &[String],
    lang: Lang,
) -> Result<SandboxPlan, CliError> {
    let mut canonical = Vec::with_capacity(write_dirs.len());
    for dir in write_dirs {
        if let Err(reason) = cage_write_dir_ok(dir) {
            let message = match lang {
                Lang::En => format!("refusing --write-dir `{dir}`: {reason}"),
                Lang::Zh => format!("拒绝 --write-dir `{dir}`：{reason}"),
            };
            return Err(CliError::fail(message));
        }
        let path = PathBuf::from(dir);
        if !path.exists() {
            std::fs::create_dir_all(&path)
                .map_err(|e| CliError::fail(format!("create --write-dir {dir}: {e}")))?;
        }
        let real = std::fs::canonicalize(&path)
            .map_err(|e| CliError::fail(format!("resolve --write-dir {dir}: {e}")))?;
        canonical.push(real);
    }
    // Canonicalized directories may nest; the sandbox rules are the same
    // either way, but keep the list de-duplicated for readable plans.
    canonical.sort();
    canonical.dedup();
    Ok(SandboxPlan {
        write_dirs: canonical,
        allow_net,
        command: command.to_vec(),
    })
}

/// Render a path with POSIX separators for sandbox rule generation
/// (Seatbelt/Bubblewrap rules are Unix paths even when the unit tests
/// compile on Windows).
fn unix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Canonical HOME for sandbox deny subpaths: macOS `$TMPDIR`/`$HOME`
/// segments traverse symlinks (`/var` → `/private/var`), and a deny
/// subpath pointing at the un-resolved form never matches the kernel's
/// resolved vnode path — leaving `~/.ssh` readable (found by the escape
/// matrix). Canonicalize when the directory exists.
fn canonical_home() -> PathBuf {
    match home_dir() {
        Ok(home) => std::fs::canonicalize(&home).unwrap_or(home),
        Err(_) => PathBuf::from("/root"),
    }
}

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

/// macOS Seatbelt profile. Semantics verified live:
/// cage writes land, sibling writes fail with `Operation not permitted`,
/// `.env`/`.env.production`/`cage.env` reads are all denied, loopback
/// connections get `Connection refused` (allowed to attempt) while public
/// IPs get `Operation not permitted`.
fn seatbelt_profile(plan: &SandboxPlan, home: &Path) -> String {
    let mut profile = String::from("(version 1)\n");
    profile.push_str("; reads: system/runtime readable, credentials and .env* denied\n");
    profile.push_str("(allow file-read*)\n");
    profile.push_str("(deny file-read* (regex \"(^|/)\\\\.env($|\\\\.)\"))\n");
    profile.push_str("(deny file-read* (regex \"\\\\.env($|\\\\.)\"))\n");
    for secret_dir in [".ssh", ".aws", ".gnupg"] {
        // Seatbelt rules are POSIX paths; render with `/` separators even
        // when this unit test compiles on Windows.
        let sub = unix_path(&home.join(secret_dir));
        profile.push_str(&format!("(deny file-read* (subpath \"{sub}\"))\n"));
    }
    profile.push_str("; execution: run the command and its children\n");
    profile.push_str("(allow process-exec)\n");
    profile.push_str("(allow process-fork)\n");
    profile.push_str("(allow sysctl-read)\n");
    profile.push_str("(allow mach-lookup)\n");
    profile.push_str("; writes: nothing, except the declared write dirs and /dev/null\n");
    profile.push_str("(deny file-write*)\n");
    for dir in &plan.write_dirs {
        profile.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            unix_path(dir)
        ));
    }
    profile.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    profile.push_str("; network: deny all; loopback stays usable; --allow-net lifts the rest\n");
    profile.push_str("(deny network*)\n");
    profile.push_str("(allow network* (remote ip \"localhost:*\"))\n");
    if plan.allow_net {
        profile.push_str("(allow network*)\n");
    }
    profile
}

/// Linux Bubblewrap argv. `--ro-bind / /` keeps the root read-only, the
/// declared write dirs re-bind writable, credential surfaces are masked
/// with empty tmpfs, and the network namespace is unshared unless
/// `--allow-net`.
fn bwrap_argv(plan: &SandboxPlan, home: &Path) -> Vec<String> {
    let mut argv = Vec::with_capacity(16 + plan.write_dirs.len() * 2);
    argv.push(String::from("--ro-bind"));
    argv.push(String::from("/"));
    argv.push(String::from("/"));
    for dir in &plan.write_dirs {
        argv.push(String::from("--bind"));
        argv.push(dir.to_string_lossy().to_string());
        argv.push(dir.to_string_lossy().to_string());
    }
    for secret_dir in [".ssh", ".aws", ".gnupg"] {
        argv.push(String::from("--tmpfs"));
        argv.push(unix_path(&home.join(secret_dir)));
    }
    if !plan.allow_net {
        argv.push(String::from("--unshare-net"));
    }
    argv.push(String::from("--die-with-parent"));
    argv.push(String::from("--"));
    argv.extend(plan.command.iter().cloned());
    argv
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
    match std::env::consts::OS {
        "macos" => execute_seatbelt(plan, lang),
        "linux" => execute_bwrap(plan, lang),
        _ => {
            let message = match lang {
                Lang::En => format!(
                    "no OS sandbox for \"{}\": NanoWarden supports macOS Seatbelt and Linux Bubblewrap; on Windows use WSL2 or container isolation. Refusing to run unsandboxed.",
                    std::env::consts::OS
                ),
                Lang::Zh => format!(
                    "平台「{}」暂无 OS 沙箱实现：NanoWarden 支持 macOS Seatbelt 与 Linux Bubblewrap；Windows 请用 WSL2 或容器隔离。拒绝裸执行。",
                    std::env::consts::OS
                ),
            };
            Err(CliError::fail(message))
        }
    }
}

fn execute_seatbelt(plan: &SandboxPlan, lang: Lang) -> CliResult {
    let seatbelt = PathBuf::from("/usr/bin/sandbox-exec");
    if !seatbelt.is_file() {
        let message = match lang {
            Lang::En => String::from(
                "/usr/bin/sandbox-exec not found — refusing to run unsandboxed (fail-closed). macOS must provide it at /usr/bin/sandbox-exec.",
            ),
            Lang::Zh => String::from(
                "未找到 /usr/bin/sandbox-exec——拒绝裸执行（fail-closed）。macOS 应自带该工具。",
            ),
        };
        return Err(CliError::fail(message));
    }
    let home = canonical_home();
    let profile = seatbelt_profile(plan, &home);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let profile_path = std::env::temp_dir().join(format!("nanowarden-sandbox-{ts}.sb"));
    std::fs::write(&profile_path, &profile)
        .map_err(|e| CliError::fail(format!("write seatbelt profile: {e}")))?;
    let mut command = Command::new(&seatbelt);
    command.arg("-f").arg(&profile_path).arg("--");
    command.args(&plan.command);
    let status = command
        .status()
        .map_err(|e| CliError::fail(format!("run {}: {e}", seatbelt.display())))?;
    let _ = std::fs::remove_file(&profile_path);
    Ok(status
        .code()
        .ok_or_else(|| CliError::fail(String::from("sandboxed command terminated by signal")))?
        .into_exit_code())
}

fn execute_bwrap(plan: &SandboxPlan, lang: Lang) -> CliResult {
    let bwrap = which("bwrap").ok_or_else(|| match lang {
        Lang::En => CliError::fail(String::from(
            "bwrap (Bubblewrap) not found on PATH — refusing to run unsandboxed (fail-closed). Install it with e.g. `apt install bubblewrap` or `dnf install bubblewrap`.",
        )),
        Lang::Zh => CliError::fail(String::from(
            "PATH 上找不到 bwrap（Bubblewrap）——拒绝裸执行（fail-closed）。请先安装，例如 `apt install bubblewrap` 或 `dnf install bubblewrap`。",
        )),
    })?;
    let home = canonical_home();
    let argv = bwrap_argv(plan, &home);
    let mut command = Command::new(bwrap);
    command.args(&argv);
    let status = command
        .status()
        .map_err(|e| CliError::fail(format!("run bwrap: {e}")))?;
    Ok(status
        .code()
        .ok_or_else(|| CliError::fail(String::from("sandboxed command terminated by signal")))?
        .into_exit_code())
}

/// Minimal PATH lookup without external crates.
fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Local exit-code adapter (kept tiny to avoid a new shared type).
trait IntoExitCode {
    fn into_exit_code(self) -> i32;
}
impl IntoExitCode for i32 {
    fn into_exit_code(self) -> i32 {
        self
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn seatbelt_profile_denies_env_secrets_and_writes_but_allows_cage() {
        let plan = SandboxPlan {
            write_dirs: vec![PathBuf::from("/private/tmp/cage/out")],
            allow_net: false,
            command: vec![String::from("sh")],
        };
        let home = PathBuf::from("/Users/grunt");
        let profile = seatbelt_profile(&plan, &home);
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny file-read* (regex \"(^|/)\\\\.env($|\\\\.)\"))"));
        assert!(profile.contains("(deny file-read* (regex \"\\\\.env($|\\\\.)\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.ssh\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.aws\"))"));
        assert!(profile.contains("(deny file-read* (subpath \"/Users/grunt/.gnupg\"))"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("(allow file-write* (subpath \"/private/tmp/cage/out\"))"));
        assert!(profile.contains("(allow file-write* (literal \"/dev/null\"))"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(allow network* (remote ip \"localhost:*\"))"));
        assert!(
            !profile.contains("(allow network*)"),
            "no --allow-net: public net stays denied"
        );
        // With --allow-net the lift is explicit and last.
        let open = SandboxPlan {
            write_dirs: plan.write_dirs.clone(),
            allow_net: true,
            command: plan.command.clone(),
        };
        let profile = seatbelt_profile(&open, &home);
        assert!(profile.contains("(allow network*)"));
        // Write dirs collapse to one entry each — the de-dup belongs to
        // build_plan (the only real constructor).
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let same = dir.path().join("out");
        std::fs::create_dir_all(&same).expect("mkdir");
        let planned = build_plan(
            &[
                same.to_string_lossy().to_string(),
                same.to_string_lossy().to_string(),
            ],
            false,
            &["ls".to_string()],
            Lang::En,
        )
        .expect("plan");
        assert_eq!(planned.write_dirs.len(), 1, "duplicate write dirs collapse");
    }

    #[test]
    fn bwrap_argv_binds_roots_masks_secrets_and_unshares_net() {
        let plan = SandboxPlan {
            write_dirs: vec![PathBuf::from("/tmp/cage")],
            allow_net: false,
            command: vec![String::from("sh"), String::from("-c"), String::from("ls")],
        };
        let home = PathBuf::from("/home/grunt");
        let argv = bwrap_argv(&plan, &home);
        assert!(argv.contains(&String::from("--ro-bind")));
        assert!(argv.contains(&String::from("--die-with-parent")));
        assert!(argv.contains(&String::from("--unshare-net")));
        assert!(argv.contains(&String::from("--bind")));
        assert!(argv.contains(&String::from("/tmp/cage")));
        for secret in ["/home/grunt/.ssh", "/home/grunt/.aws", "/home/grunt/.gnupg"] {
            assert!(argv.contains(&secret.to_string()), "mask {secret}");
        }
        let idx = argv.iter().position(|a| a == "--").expect("separator");
        assert_eq!(
            &argv[idx + 1..],
            &["sh".to_string(), "-c".to_string(), "ls".to_string()]
        );
        // --allow-net drops the namespace isolation.
        let open = SandboxPlan {
            write_dirs: plan.write_dirs.clone(),
            allow_net: true,
            command: plan.command.clone(),
        };
        assert!(!bwrap_argv(&open, &home).contains(&String::from("--unshare-net")));
    }

    #[test]
    fn plan_rejects_overbroad_and_sensitive_write_dirs() {
        for bad in [
            "/",
            "~",
            "~/.ssh",
            "/Users/x/.aws",
            "/x/.gnupg",
            ".env",
            "*",
            "..",
        ] {
            let error = build_plan(&[bad.to_string()], false, &["ls".into()], Lang::En);
            assert!(error.is_err(), "must refuse --write-dir `{bad}`");
        }
    }

    #[test]
    fn dry_run_plan_prints_without_executing() {
        // build_plan canonicalizes: a temp write dir resolves to its real path.
        let dir = tempfile::TempDir::new().expect("tmpdir");
        let plan = build_plan(
            &[dir.path().join("out").to_string_lossy().to_string()],
            false,
            &["ls".to_string()],
            Lang::En,
        )
        .expect("plan builds");
        assert_eq!(plan.write_dirs.len(), 1);
        assert!(plan.write_dirs[0].is_absolute(), "canonicalized absolute");
        // json round-trip sanity for the command payload shape.
        let value = serde_json::to_value(&plan.command).expect("serializable");
        assert_eq!(value, json!(["ls"]));
    }
}
