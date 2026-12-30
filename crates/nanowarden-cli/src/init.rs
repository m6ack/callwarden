//! `warden init` — write a bundled policy (four built-in control levels),
//! a registry (empty, example or the full OpenClaw preset) and the backups
//! directory. Purely `std`; no CLI framework.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use crate::common::{atomic_write, load_policy, load_registry, CliError, CliResult};
use crate::i18n::Lang;

/// Default personal-assistant policy (interactive control level).
pub const EMBEDDED_POLICY: &str = include_str!("../../../policies/personal-assistant-v1.json");
/// Example capability registry (seven everyday personal-assistant tools).
pub const EMBEDDED_EXAMPLE_REGISTRY: &str =
    include_str!("../../../policies/personal-assistant-registry.example.json");
/// Full OpenClaw 2026 built-in tool registry (written by `--host openclaw`).
pub const EMBEDDED_OPENCLAW_REGISTRY: &str =
    include_str!("../../../policies/openclaw-registry.example.json");
const PROFILE_OBSERVE: &str = include_str!("../../../policies/policy-observe.json");
const PROFILE_STRICT: &str = include_str!("../../../policies/policy-strict.json");
const PROFILE_READONLY: &str = include_str!("../../../policies/policy-readonly.json");
pub const EMPTY_REGISTRY: &str = "{\n  \"active\": [],\n  \"disabled\": []\n}\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Interactive,
    Observe,
    Strict,
    Readonly,
}

impl Profile {
    fn policy_bytes(self) -> &'static str {
        match self {
            Profile::Interactive => EMBEDDED_POLICY,
            Profile::Observe => PROFILE_OBSERVE,
            Profile::Strict => PROFILE_STRICT,
            Profile::Readonly => PROFILE_READONLY,
        }
    }
    fn parse(s: &str) -> Option<Profile> {
        match s {
            "interactive" => Some(Profile::Interactive),
            "observe" => Some(Profile::Observe),
            "strict" => Some(Profile::Strict),
            "readonly" => Some(Profile::Readonly),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    Generic,
    Openclaw,
    Mcp,
}

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut dir: Option<PathBuf> = None;
    let mut with_example_registry = false;
    let mut force = false;
    let mut host: Option<Host> = None;
    let mut profile: Option<Profile> = None;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", lang.pick(HELP_EN, HELP_ZH));
                return Ok(0);
            }
            "--dir" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--dir requires a value"))?;
                dir = Some(PathBuf::from(value));
                i += 1;
            }
            "--host" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::arg("--host requires generic|openclaw|mcp"))?;
                host = Some(match value.as_str() {
                    "generic" => Host::Generic,
                    "openclaw" => Host::Openclaw,
                    "mcp" => Host::Mcp,
                    other => {
                        return Err(CliError::arg(format!(
                            "unknown --host `{other}` (generic|openclaw|mcp)"
                        )))
                    }
                });
                i += 1;
            }
            "--profile" => {
                let value = args.get(i + 1).ok_or_else(|| {
                    CliError::arg("--profile requires interactive|observe|strict|readonly")
                })?;
                profile = Some(Profile::parse(value).ok_or_else(|| {
                    CliError::arg(format!(
                        "unknown --profile `{value}` (interactive|observe|strict|readonly)"
                    ))
                })?);
                i += 1;
            }
            "--yes" => yes = true,
            "--with-example-registry" => with_example_registry = true,
            "--force" => force = true,
            other => {
                return Err(CliError::arg(format!(
                    "unknown argument `{other}` (see `warden init --help`)"
                )))
            }
        }
        i += 1;
    }

    // Interactive two-step wizard only when stdin is a real terminal, no --yes,
    // and neither --profile, --host nor --with-example-registry was given
    // (an explicit host/registry or profile is a fully-specified non-interactive
    // request).
    if !yes
        && profile.is_none()
        && host.is_none()
        && !with_example_registry
        && std::io::stdin().is_terminal()
    {
        let mut input = String::new();
        if host.is_none() {
            print!("{}", lang.pick(WIZARD_HOST_EN, WIZARD_HOST_ZH));
            std::io::stdout().flush().ok();
            input.clear();
            let _ = std::io::stdin().read_line(&mut input);
            let choice = input.trim();
            host = Some(match choice {
                "1" | "openclaw" | "OpenClaw" => Host::Openclaw,
                "2" | "mcp" | "MCP" => Host::Mcp,
                _ => Host::Generic,
            });
        }
        print!("{}", lang.pick(WIZARD_PROFILE_EN, WIZARD_PROFILE_ZH));
        std::io::stdout().flush().ok();
        input.clear();
        let _ = std::io::stdin().read_line(&mut input);
        let choice = input.trim();
        profile = Some(match choice {
            "2" | "observe" => Profile::Observe,
            "3" | "strict" => Profile::Strict,
            "4" | "readonly" => Profile::Readonly,
            _ => Profile::Interactive,
        });
    }

    let host = host.unwrap_or(Host::Generic);
    let profile = profile.unwrap_or(Profile::Interactive);
    let dir = dir.unwrap_or_else(|| PathBuf::from(".nanowarden"));
    let policy_path = dir.join("policy.json");
    let registry_path = dir.join("registry.json");
    let backups_dir = dir.join("backups");

    if !force && (policy_path.exists() || registry_path.exists()) {
        let message = match lang {
            Lang::En => format!(
                "refusing to overwrite existing files in {} (use --force)",
                dir.display()
            ),
            Lang::Zh => format!(
                "{} 已存在策略或清单文件，拒绝覆盖（可加 --force）",
                dir.display()
            ),
        };
        return Err(CliError::fail(message));
    }

    std::fs::create_dir_all(&backups_dir)
        .map_err(|e| CliError::fail(format!("create {}: {e}", backups_dir.display())))?;
    atomic_write(&policy_path, profile.policy_bytes().as_bytes()).map_err(CliError::fail)?;
    let registry_bytes = match host {
        Host::Openclaw => EMBEDDED_OPENCLAW_REGISTRY,
        Host::Generic | Host::Mcp if with_example_registry => EMBEDDED_EXAMPLE_REGISTRY,
        Host::Generic | Host::Mcp => EMPTY_REGISTRY,
    };
    atomic_write(&registry_path, registry_bytes.as_bytes()).map_err(CliError::fail)?;

    // Self-check: the files we just wrote must pass the strict validators.
    let policy = load_policy(&policy_path).map_err(CliError::fail)?;
    let registry = load_registry(&registry_path).map_err(CliError::fail)?;

    match lang {
        Lang::En => {
            println!("Initialized NanoWarden workspace at {}", dir.display());
            println!("  profile:  {}", profile_name_en(profile));
            println!("  policy:   {}", policy_path.display());
            println!(
                "  registry: {} ({} active tool(s))",
                registry_path.display(),
                registry.active.len()
            );
            println!("  backups:  {}", backups_dir.display());
            println!(
                "Policy validated: {} revision {}",
                policy.policy_id, policy.revision
            );
            if profile == Profile::Observe {
                println!(
                    "Observe profile: run the gateway with --observe-log, then use \
                     `warden learn` / `warden lock` to tighten to least privilege."
                );
            }
            println!("Next steps:");
            println!(
                "  1. Discover tools: warden discover --out {} -- <your-mcp-server-cmd>",
                dir.join("discover-draft.json").display()
            );
            println!("  2. Start the gateway:");
            println!(
                "     nanowarden-gateway --policy {} --registry {} --audit-log {} -- <your-mcp-server-cmd>",
                policy_path.display(),
                registry_path.display(),
                dir.join("audit.jsonl").display()
            );
        }
        Lang::Zh => {
            println!("已初始化 NanoWarden 工作区：{}", dir.display());
            println!("  管控档:  {}", profile_name_zh(profile));
            println!("  策略:   {}", policy_path.display());
            println!(
                "  清单:   {}（{} 个活跃工具）",
                registry_path.display(),
                registry.active.len()
            );
            println!("  备份:   {}", backups_dir.display());
            println!(
                "策略校验通过：{} 修订 {}",
                policy.policy_id, policy.revision
            );
            if profile == Profile::Observe {
                println!(
                    "观察档：请为网关加 --observe-log，之后用 `warden learn` / `warden lock` \
                     收敛为最小权限。"
                );
            }
            println!("下一步：");
            println!(
                "  1. 发现工具：warden discover --out {} -- <你的 MCP Server 命令>",
                dir.join("discover-draft.json").display()
            );
            println!("  2. 启动网关：");
            println!(
                "     nanowarden-gateway --policy {} --registry {} --audit-log {} -- <你的 MCP Server 命令>",
                policy_path.display(),
                registry_path.display(),
                dir.join("audit.jsonl").display()
            );
        }
    }
    Ok(0)
}

fn profile_name_en(profile: Profile) -> &'static str {
    match profile {
        Profile::Interactive => "interactive (L1-L3 allow, L4 confirm)",
        Profile::Observe => "observe (L1-L3 allow, L4 confirm, relaxed budgets)",
        Profile::Strict => "strict (L1-L2 allow, L3 confirm, L4 deny)",
        Profile::Readonly => "readonly (L1-L2 allow, L3-L4 deny)",
    }
}

fn profile_name_zh(profile: Profile) -> &'static str {
    match profile {
        Profile::Interactive => "interactive（L1–L3 放行、L4 确认）",
        Profile::Observe => "observe（L1–L3 放行、L4 确认、放宽频控）",
        Profile::Strict => "strict（L1–L2 放行、L3 确认、L4 拒绝）",
        Profile::Readonly => "readonly（L1–L2 放行、L3–L4 拒绝）",
    }
}

const WIZARD_HOST_EN: &str = "Select host (1: OpenClaw, 2: MCP, 3: Generic) [3]: ";
const WIZARD_HOST_ZH: &str = "选择宿主（1: OpenClaw，2: MCP，3: 通用）[3]: ";
const WIZARD_PROFILE_EN: &str =
    "Select control level (1: interactive, 2: observe, 3: strict, 4: readonly) [1]: ";
const WIZARD_PROFILE_ZH: &str =
    "选择管控档（1: 桌面交互，2: 观察学习，3: 严格值守，4: 只读审计）[1]: ";

const HELP_EN: &str = "\
warden init — write the default local workspace

USAGE:
    warden init [--dir <path>] [--host generic|openclaw|mcp] \
[--profile interactive|observe|strict|readonly] [--yes] [--force]

OPTIONS:
    --dir <path>              Target directory [default: ./.nanowarden]
    --host <host>             Preset registry: openclaw (full built-in tool list),
                              mcp/generic (empty, or example with --with-example-registry)
    --profile <level>         Built-in control level [default: interactive]
    --yes                     Skip the interactive two-step wizard
    --with-example-registry   Copy the example registry instead of an empty one
    --force                   Overwrite existing policy.json / registry.json";

const HELP_ZH: &str = "\
warden init — 写出默认本地工作区

用法:
    warden init [--dir <路径>] [--host generic|openclaw|mcp] \
[--profile interactive|observe|strict|readonly] [--yes] [--force]

选项:
    --dir <路径>              目标目录 [默认: ./.nanowarden]
    --host <宿主>             预设清单：openclaw（完整内置工具表），mcp/generic（空模板，\
或加 --with-example-registry 用示例清单）
    --profile <档位>          内置管控档 [默认: interactive]
    --yes                     跳过两步交互问答
    --with-example-registry   复制示例能力清单而非空模板
    --force                   覆盖已有 policy.json / registry.json";
