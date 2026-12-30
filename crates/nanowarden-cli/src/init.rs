//! `warden init` — write the bundled default personal-assistant policy,
//! an (optionally example-populated) registry and the backups directory.

use std::path::PathBuf;

use crate::common::{atomic_write, load_policy, load_registry, CliError, CliResult};
use crate::i18n::Lang;

/// Default personal-assistant policy bundled into the binary (FR-MODE-09 /
/// NR-UX-02: default policy works out of the box).
pub const EMBEDDED_POLICY: &str = include_str!("../../../policies/personal-assistant-v1.json");
/// Example capability registry (seven everyday personal-assistant tools).
pub const EMBEDDED_EXAMPLE_REGISTRY: &str =
    include_str!("../../../policies/personal-assistant-registry.example.json");
pub const EMPTY_REGISTRY: &str = "{\n  \"active\": [],\n  \"disabled\": []\n}\n";

pub fn run(args: &[String], lang: Lang) -> CliResult {
    let mut dir: Option<PathBuf> = None;
    let mut with_example_registry = false;
    let mut force = false;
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
    atomic_write(&policy_path, EMBEDDED_POLICY.as_bytes()).map_err(CliError::fail)?;
    let registry_bytes = if with_example_registry {
        EMBEDDED_EXAMPLE_REGISTRY
    } else {
        EMPTY_REGISTRY
    };
    atomic_write(&registry_path, registry_bytes.as_bytes()).map_err(CliError::fail)?;

    // Self-check: the files we just wrote must pass the strict validators.
    let policy = load_policy(&policy_path).map_err(CliError::fail)?;
    let registry = load_registry(&registry_path).map_err(CliError::fail)?;

    match lang {
        Lang::En => {
            println!("Initialized NanoWarden workspace at {}", dir.display());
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
            println!("Next steps:");
            println!(
                "  1. Discover tools: warden discover --out {} -- <your-mcp-server-cmd>",
                dir.join("discover-draft.json").display()
            );
            println!(
                "     then approve:   warden discover approve --draft {} --out {} --yes",
                dir.join("discover-draft.json").display(),
                registry_path.display()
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
            println!("下一步：");
            println!(
                "  1. 发现工具：warden discover --out {} -- <你的 MCP Server 命令>",
                dir.join("discover-draft.json").display()
            );
            println!(
                "     再确认：  warden discover approve --draft {} --out {} --yes",
                dir.join("discover-draft.json").display(),
                registry_path.display()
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

const HELP_EN: &str = "\
warden init — write the default local workspace

USAGE:
    warden init [--dir <path>] [--with-example-registry] [--force]

OPTIONS:
    --dir <path>              Target directory [default: ./.nanowarden]
    --with-example-registry   Copy the example capability registry instead of an empty one
    --force                   Overwrite existing policy.json / registry.json";

const HELP_ZH: &str = "\
warden init — 写出默认本地工作区

用法:
    warden init [--dir <路径>] [--with-example-registry] [--force]

选项:
    --dir <路径>              目标目录 [默认: ./.nanowarden]
    --with-example-registry   复制示例能力清单而非空模板
    --force                   覆盖已有 policy.json / registry.json";
