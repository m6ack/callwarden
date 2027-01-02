# OS 沙箱执行（`warden run --sandbox`）

不用容器，给本地 Agent 的命令套上内核级笼子：`warden run --sandbox` 在 macOS Seatbelt 或 Linux Bubblewrap 下以 NanoWarden 的固定姿态执行单条命令——读取开放，凭据目录与 `.env*` 文件关闭，写入除你声明的目录外全部关闭，网络除 loopback 外关闭。全程 fail-closed：找不到可用沙箱二进制即拒绝执行，绝不回退裸跑。

```console
$ warden run --sandbox --write-dir /tmp/claw-out -- sh -c 'echo ok > /tmp/claw-out/result.txt'
$ warden run --sandbox --write-dir /tmp/claw-out -- python3 agent_task.py
$ warden run --sandbox --dry-run --write-dir /tmp/claw-out -- df -h   # 只打印计划不执行
```

## 内核强制规则

| 维度 | 姿态 |
|---|---|
| 读取 | 系统/运行时可读；`~/.ssh`、`~/.aws`、`~/.gnupg` 与所有 `.env*` 文件（任意目录，含写目录内）一律拒绝 |
| 写入 | 除声明的 `--write-dir`（已规范化，`/tmp` ↔ `/private/tmp` 别名行为一致）与 `/dev/null` 外全部拒绝 |
| 网络 | 除 loopback 外拒绝（表现为 `Connection refused` 而非 `Operation not permitted`）；`--allow-net` 才放行 |
| 参数 | `--write-dir` 复用工作笼子校验器——拒绝 `/`、`~`、通配符、`..`、`.ssh`/`.aws`/`.gnupg`/`.env` 目标 |
| 失败 | 缺 `sandbox-exec`/`bwrap`、平台不支持或参数非法都是硬错误（退出码 1/2），绝不裸跑 |

## 平台支持矩阵

| 平台 | 机制 | 安装 |
|---|---|---|
| macOS 12+ | Seatbelt（`/usr/bin/sandbox-exec`） | 系统自带，无需安装 |
| Linux | Bubblewrap（`bwrap`）：`--ro-bind / /`、写目录按 `--bind` 重挂可写、`~/.ssh`/`~/.aws`/`~/.gnupg` 空 tmpfs 遮蔽、`--unshare-net`、`--die-with-parent` | `apt install bubblewrap` / `dnf install bubblewrap` |
| Windows | v1.4 无原生内核沙箱 | 请在 WSL2 或容器内运行；否则命令 fail-closed |

## 与工作笼子及 MCP 网关配合（双层防线）

`warden cage add-dir` 控制**策略层**允许 Agent 写哪里；`warden run --sandbox --write-dir` 与 **`nanowarden-gateway --sandbox`** 控制**内核层**允许子进程写哪里。

- **单条命令沙箱**：苦力活建议两者同用——笼子授权 Agent 的 `write` 工具调用，同一目录传给 `--sandbox` 让 Agent 调出的命令也关在同一道栅栏里：

```console
$ warden cage add-dir ~/claw-work/out
$ warden run --sandbox --write-dir ~/claw-work/out -- bash /tmp/agent_generated.sh
```

- **下游 MCP Server 内核隔离（`nanowarden-gateway --sandbox`）**：直接把第三方或本地 MCP Server 子进程关进 OS 内核沙箱——即使下游 MCP Server 本身被攻破或上层策略故意放行，内核层依然焊死笼外写（`Operation not permitted`）、`.env`/`.ssh` 读取与公网连接，同时 `stdin`/`stdout` 保持 MCP JSON-RPC 协议零破坏：

```console
# 手动在网关上开启下游沙箱
$ nanowarden-gateway --policy ~/.nanowarden/policy.json --registry ~/.nanowarden/registry.json \
    --sandbox --sandbox-write-dir "$HOME/claw-work" -- <下游 MCP Server 命令>

# 或一行接管现有 MCP 客户端配置文件并自动开启沙箱
$ warden mcp wrap --config <mcp.json> --sandbox --write-dir "$HOME/claw-work"
```

## 已知局限

- macOS Seatbelt 不是对抗 root 用户的安全边界；sandbox-exec profile 是字符串规则——信任一次运行前先 `--dry-run` 审计。
- Bubblewrap 需要非特权用户命名空间；部分加固发行版默认关闭（`sysctl kernel.unprivileged_userns_clone`）。
- v1.4 无 Windows 原生沙箱；在该平台命令直接 fail-closed。
- 沙箱栅住的是进程，不是模型文本——动作层判定请配合 NanoWarden 策略引擎（OpenClaw 探针或 MCP 网关）使用。
