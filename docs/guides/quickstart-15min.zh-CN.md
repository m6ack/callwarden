# NanoWarden 15 分钟上手指南

从全新安装到第一次拦截决策与防骗因果确认卡片，全程 15 分钟内完成。两条路径：OpenClaw 原生插件（约 3 分钟）或任意 MCP 客户端（约 10 分钟）。两条路径都从 `v1.4.0` 预编译包开始。

## 先选路径：5 种使用场景速查

| 你的场景 | 走哪条路 | 去哪里看 |
|---|---|---|
| **1. 本机 OpenClaw + 本地小模型干活 / 定时任务** | 路径 A（约 3 分钟） | 本文下方 |
| **2. 任意 MCP 客户端接本地工具** | 路径 B（约 10 分钟） | 本文下方 |
| **3. 给 Ollama / OpenAI 接口防密钥与隐私泄露** | 模型端点代理（约 5 分钟） | [model-proxy.zh-CN.md](model-proxy.zh-CN.md) |
| **4. 跑来源不明的脚本，要内核级强隔离** | `warden run --sandbox`（约 5 分钟） | [sandbox.zh-CN.md](sandbox.zh-CN.md) |
| **5. 自研 Agent / 边缘与车端嵌入式** | Python / Node / C ABI 探针 | [agent-integration.zh-CN.md](agent-integration.zh-CN.md) · [edge-platforms.zh-CN.md](edge-platforms.zh-CN.md) |

场景 3～5 也从下面第 0 步的同一个安装包开始。

## 0. 安装预编译包（约 1 分钟）

```console
# macOS arm64 / Linux x86_64 或 arm64（默认安装到 ~/.local）
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.4.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64（PowerShell 5.1+ / 7+）
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.4.0"
```

确认二进制已进 `PATH`：

```console
$ warden --version
$ nanowarden-gateway --version
```

## 路径 A —— OpenClaw 原生插件（约 3 分钟）

发行包已内置插件，一行装完：

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools
$ warden openclaw status
$ openclaw gateway restart   # 之后用 `openclaw dashboard` 审批动作卡片
```

这一条 `install` 命令完成全部接入：以完整 34 工具 OpenClaw 清单初始化引擎、离线安装内置插件（无需 `git clone`）、写好 `wardenBin` / `policyPath` / `registryPath` / `auditLogPath`、把 `~/claw-work` 授权为工作笼子产出目录（附只读命令白名单，`warden cage show` 可查），并为本地小模型收窄工具面。不加 `--work-dir` / `--slim-tools` 则保持全量严格确认；从源码构建安装？追加 `--plugin-src ./probes/openclaw`。

插件经 OpenClaw 原生 `before_tool_call` 钩子闸住每个工具调用，对需确认动作弹原生 `/approve` 对话框，脱敏出站消息与工具结果，并通过 `ctx.jobId` 自动识别定时任务。它需要 `warden` 在 `PATH` 上，读取 `~/.nanowarden/{policy.json,registry.json,audit.jsonl}`。完整覆盖矩阵见 [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md)。

### 装完先做 3 个 10 秒实测（确认拦截真的生效）

用 `warden policy test` 离线预演判定（100% dry-run，不执行、不写审计）：

```console
# ① 工作笼子内的写入自动放行（--work-dir 划定的目录）
$ warden policy test --policy ~/.nanowarden/policy.json --registry ~/.nanowarden/registry.json \
    --tool write --args '{"path":"~/claw-work/notes.md","content":"hello"}'
# 预期：Verdict: ALLOW —— 笼内 L4 写入免批，Agent 可以无人值守落盘

# ② 读 .env 蜜罐秒拦
$ warden policy test --policy ~/.nanowarden/policy.json --registry ~/.nanowarden/registry.json \
    --tool read --args '{"path":"~/.env"}'
# 预期：Verdict: DENY、Reason code: GW-019（蜜罐诱饵，会话同时被隔离）

# ③ 让 Agent 在笼子里真实干一件事（例如"在 claw-work 里建个文件"）后，验审计链
$ warden replay --audit-log ~/.nanowarden/audit.jsonl
# 预期：chain: valid（审计链完整、未被篡改；此时已有真实判定入链）
```

三条都对上，说明护栏已就位；任何一条不符，先看下方「常见卡点速查」。

### 本地 7B/8B 小模型建议配置

- 在 `openclaw dashboard`（Web 控制台）或 `openclaw chat`（TUI）里点击批准/拒绝 `requireApproval` 卡片；无界面的 `openclaw agent` CLI 没有审批通道，遇到 L4 会一直等待至 fail-closed。
- 收窄工具允许列表，避免小模型反复瞎调未配置的网络工具（`web_search`/`web_fetch`/`x_search`）导致死循环与超时——`warden openclaw install --slim-tools` 一行完成（等价手写：`openclaw config set agents.entries.main.tools.allow '["read","write","edit","apply_patch","terminal","exec","bash"]' --strict-json`）。

- 本地 Ollama 需要在 gateway 环境里设置 `OLLAMA_API_KEY=ollama-local`。
- 如果 gateway 在 `PATH` 上找不到 `warden`（macOS 后台服务常见），把插件显式指向二进制：

```console
$ openclaw config set plugins.entries.nanowarden.config.wardenBin "$HOME/.local/bin/warden"
```

### 管控档与一行调规则

`warden init --profile` 内置四档管控，之后无需手改 JSON 即可切换与调规则：

```console
$ warden policy profile strict      # interactive | observe | strict | readonly
$ warden policy deny <工具>         # 新增窄范围拒绝规则（可选 --resource <glob>）
$ warden policy allow <工具>        # 新增窄范围放行规则
$ warden policy honeypot add <glob> # 新增自定义蜜罐诱饵
$ warden policy rollback            # 一键回滚到最新备份
$ warden registry add <工具> --level L4   # 一行登记新工具
```

交互档下，高危（L4）或未登记工具会在聊天框弹一次确认卡片；定时/无人值守任务自动 fail-closed。

## 路径 B —— 任意 MCP 客户端（约 10 分钟）

### 1. 初始化本地工作区

```console
$ warden init --dir .nanowarden
```

写出 `.nanowarden/policy.json`（内置个人助理策略）、空 `.nanowarden/registry.json` 与 `.nanowarden/backups/`。

### 2. 自动发现 MCP 工具

```console
$ warden discover --out .nanowarden/discover-draft.json -- <你的 MCP Server 命令>
$ warden discover approve --draft .nanowarden/discover-draft.json --out .nanowarden/registry.json --yes
```

`discover` 自动完成 MCP 握手（`initialize` → `notifications/initialized` → `tools/list`）并生成保守风险推断草稿：

- `readOnlyHint: true`（且非破坏性/非开放世界/名称无高危词）→ `L1`
- 名称命中高危词 / `destructiveHint` / `openWorldHint` → `L4`（即使 Server 谎报 `readOnlyHint: true`）
- 其余（含缺注解工具）→ `L3`

草稿不会自动生效——`discover approve` 逐条校验后原子写入正式清单。不带 `--yes` 可逐项交互确认。

### 3. 离线预演判定

不写审计、不执行任何真实工具：

```console
$ warden policy test \
    --policy .nanowarden/policy.json --registry .nanowarden/registry.json \
    --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted
```

应看到 `Verdict: NEED CONFIRM`、`Reason code: GW-010` 与 `Causal warning: ... step(s) ago, untrusted input via Web entered this session`（`--tainted` 模拟会话已吞入不可信输入）。加 `--lang zh` 输出中文，加 `--json` 输出机器可读结果。

### 4. 用网关包装 MCP Server

```console
$ nanowarden-gateway \
    --policy .nanowarden/policy.json \
    --registry .nanowarden/registry.json \
    --audit-log .nanowarden/audit.jsonl \
    --confirm-mode loopback \
    -- <你的 MCP Server 命令>
```

所有网关日志写 **stderr**，stdout 只承载 MCP JSON-RPC 协议。启动时 stderr 打印：

```text
[nanowarden] confirmation UI: http://127.0.0.1:<port>/
[nanowarden] ui_secret (one-time): <32 位十六进制>
```

把 MCP 客户端的启动命令改成网关即可——只需改 `command` 与 `args`：

```json
{
  "mcpServers": {
    "my-server": {
      "command": "/绝对路径/nanowarden-gateway",
      "args": [
        "--policy", "/绝对路径/.nanowarden/policy.json",
        "--registry", "/绝对路径/.nanowarden/registry.json",
        "--audit-log", "/绝对路径/.nanowarden/audit.jsonl",
        "--confirm-mode", "loopback",
        "--", "<你的 MCP Server 命令>", "<参数...>"
      ]
    }
  }
}
```

### 5. 体验拦截与防骗因果确认卡片

让 Agent 调用高危工具（例如 `file_delete` 或 `send_message`）。在默认策略下：

- **干净会话**：L4 调用返回 `NEED CONFIRM`（`GW-010`），网关同步挂起最多 60 秒（客户端只感到一次稍慢的调用；若客户端提供 `progressToken`，网关会发送保活进度通知）。
- 若此前的工具返回值带有不可信/注入内容，污点水位抬升，确认卡片会出现红色 **防骗因果警报** 横幅并展示真实溯源（`N 步之前，经 ... 通道的不可信输入进入了本会话`）。
- 浏览器打开 `http://127.0.0.1:<port>/`，输入一次性 `ui_secret`（仅存于页面内存），查看摘要 / 风险徽章 / 规范化目标 / 倒计时，点击 **批准** 或 **拒绝**。
- 访问诱饵路径（如 `~/.env`）会被立即拒绝为 `GW-019` 并隔离当前会话。

无图形界面的 SSH 环境：把 `--confirm-mode loopback` 换成 `--confirm-mode cli`，卡片输出到 stderr，交互 `y/N` 从控制终端读取（零 HTTP 攻击面）。

### 6. 自检与回放

```console
$ warden status \
    --policy .nanowarden/policy.json --registry .nanowarden/registry.json \
    --audit-log .nanowarden/audit.jsonl

$ warden replay \
    --audit-log .nanowarden/audit.jsonl --policy .nanowarden/policy.json
```

`status` 输出一屏总览与明确的 `READY / 就绪` 或 `NOT READY / 未就绪` 结论（退出码 0 / 1）。`replay` 核验哈希链（篡改时精确报告首个断裂条目索引），并声明默认脱敏模式下未执行参数级决策重演。

观察一周后，先输出观察周报（不写草案）：

```console
$ warden learn --summary \
    --observe-log .nanowarden/observe.jsonl \
    --registry .nanowarden/registry.json \
    --out .nanowarden/learned-policy.json
```

提交 GitHub Issue 时，用 `warden diag` 导出脱敏诊断快照（不含环境变量、密钥、原始消息、原始参数或本机路径）：

```console
$ warden diag --config-dir .nanowarden --out diag.json
```

## 常见卡点速查（FAQ）

**工具被拦了，怎么放行？** 先看拦截原因再对症下药：`warden status` / `warden replay` 给出原因码。若是确认墙（`GW-010`），在聊天框点批准，或把该动作划进工作笼子（`warden cage add-dir <目录>`）；若是策略拒绝（`GW-021`）或工具未注册（`GW-001`），用 `warden policy allow <工具>` / `warden registry add <工具> --level <L1..L4>` 精准放行（建议窄范围 `--resource`），改错了 `warden policy rollback` 一键回滚。**不要**为了放行而删除蜜罐规则——`GW-019` 意味着会话可能已被劫持，先排查再重置。

**定时任务为什么总被拦？** 无人值守任务没有审批通道，L4 写入会 fail-closed。把定时任务的输出目录授权进工作笼子即可免批落盘：`warden cage add-dir "$HOME/claw-work"`（`warden cage show` 查看当前笼子）。笼子只放行笼内写入与只读巡检命令，蜜罐、污点与危险命令拦截不受影响。

**OpenClaw 后台服务里找不到 `warden`？** macOS 后台 LaunchAgent 的 `PATH` 与终端不同，插件加载不了 `warden`。把插件显式指向二进制：

```console
$ openclaw config set plugins.entries.nanowarden.config.wardenBin "$HOME/.local/bin/warden"
$ openclaw gateway restart
```

**本地 Ollama 报 `No API key found`？** OpenClaw 对 OpenAI 兼容端点要求非空密钥，而本地 Ollama 不校验内容——给它一个占位密钥即可。在 gateway 的启动环境里导出（macOS 后台服务用 `launchctl setenv`，终端会话用 `export`），然后重启 gateway：

```console
$ launchctl setenv OLLAMA_API_KEY ollama-local
$ openclaw gateway restart
```

## 从源码构建（可选）

需要 Rust 1.101+，检出后全程离线。仅当你需要基于 `main` 开发或测试时使用：

<details>
<summary>展开源码构建命令</summary>

```console
$ cargo build --release -p nanowarden-gateway -p nanowarden-cli
$ ls target/release/warden target/release/nanowarden-gateway
# 可选——为 Python / Node 绑定编译共享库：
$ cargo build --release -p nanowarden-ffi
```

把上文命令里的 `warden` / `nanowarden-gateway` 换成 `./target/release/warden` / `./target/release/nanowarden-gateway` 即可。

</details>

## 下一步

| 我想… | 阅读 |
|---|---|
| 配置客户端、回环安全、CLI 模式、审计故障排错 | [mcp-gateway.zh-CN.md](mcp-gateway.zh-CN.md) |
| 读懂并安全修改默认策略 | [policy-guide.zh-CN.md](policy-guide.zh-CN.md) |
| 用 ≤15 行把 NanoWarden 嵌入 Python / Node | [`bindings/python/`](../../bindings/python/README.md)、[`bindings/node/`](../../bindings/node/README.md) |
| 挂载 OpenClaw 探针并了解其覆盖范围 | [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) |
