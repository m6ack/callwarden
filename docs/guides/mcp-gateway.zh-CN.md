# MCP 网关指南 — `nanowarden-gateway`

`nanowarden-gateway` 是透明的 MCP stdio 代理：存量 MCP 客户端只需修改 `command` + `args`。stdout 只承载 JSON-RPC 2.0 NDJSON 协议；所有网关日志（含回环确认地址与一次性 `ui_secret`）一律输出到 **stderr**。

## 1. 命令行参数

```text
nanowarden-gateway --policy <路径> --registry <路径> \
  [--audit-log <路径>] [--observe-log <路径>] [--confirm-mode loopback|cli] \
  [--confirm-timeout-s <秒>] [--fsync batch|always] [--lang en|zh] \
  [--principal <主体>] [--max-holds <n>] \
  [--sandbox [--sandbox-write-dir <目录>]... [--sandbox-allow-net]] \
  [--alert-webhook <url>] [--alert-format generic|feishu|dingtalk|slack] \
  -- <下游 MCP 命令> [参数...]
```

| 参数 | 默认值 | 含义 |
|---|---|---|
| `--policy <路径>` | `policy.json` | `policy-v1` 策略文档；启动时严格校验（Schema + 8 条底线） |
| `--registry <路径>` | `registry.json` | `{"active":[capability-v1...],"disabled":[...]}` |
| `--audit-log <路径>` | 无 | JSONL 审计哈希链文件；省略 = 不持久化 |
| `--observe-log <路径>` | 无 | 供 `warden learn` 使用的无敏结构化观察日志（仅工具/判定/目录前缀/host，绝不写原始参数） |
| `--confirm-mode <模式>` | `loopback` | `loopback`（127.0.0.1 网页卡片）或 `cli`（stderr 卡片 + 终端 `y/N`） |
| `--confirm-timeout-s <秒>` | `60` | 确认挂起窗口 |
| `--fsync <模式>` | `batch` | `batch`（默认，满足延迟预算）或 `always`（每条 `sync_data`） |
| `--lang <语言>` | `en` | 卡片/错误语言：`en` / `zh` |
| `--principal <id>` | `device-owner` | 服务端绑定主体，绝不从请求体读取 |
| `--max-holds <n>` | `8` | 有界挂起槽（超限 → `GW-009`） |
| `--sandbox` | 关闭 | 为下游 MCP Server 子进程启用 OS 内核沙箱（macOS Seatbelt / Linux Bubblewrap；不支持平台或缺 `bwrap` 严格 fail-closed） |
| `--sandbox-write-dir <目录>` | 无 | 配合 `--sandbox` 使用（可重复）：授权下游可写目录，拒绝 `/`、`~`、`.ssh`/`.aws`/`.gnupg`/`.env`、通配符 |
| `--sandbox-allow-net` | 关闭 | 配合 `--sandbox` 使用：放行下游公网访问（默认仅允许 loopback） |
| `--alert-webhook <url>` | 环境变量 `NANOWARDEN_ALERT_WEBHOOK` | 高危事件（`DENY` / `NEED_CONFIRM` / `GW-018`）异步脱敏 Webhook 告警；仅发元数据与原因短句，绝不外发原始参数或密钥，2 秒超时、0 ms 阻塞热路径 |
| `--alert-format <格式>` | `generic` | 告警载荷格式：`generic` / `feishu`（飞书）/ `dingtalk`（钉钉）/ `slack` |
| `--version`、`--help` | — | 版本 / 用法 |

## 2. 客户端配置：一行接管（`warden mcp wrap`）与手动包装

不需要手改 JSON，推荐用 `warden mcp wrap` 一行接管任意标准 `mcpServers` 配置文件（自动生成时间戳备份、保留 `env` 等所有其余字段、严格幂等不双层套壳，随时可无损还原）：

```console
# 一行接管全部 MCP Server，并叠加 OS 内核沙箱（仅允许写入 ~/claw-work、默认断网）
$ warden mcp wrap --config ~/path/to/mcp.json --sandbox --write-dir "$HOME/claw-work"

# 只接管指定 server，或预览变更不落盘
$ warden mcp wrap --config ~/path/to/mcp.json --server files --dry-run

# 查看每个 MCP Server 的保护状态、沙箱开关与下游命令摘要
$ warden mcp status --config ~/path/to/mcp.json
$ warden mcp status --config ~/path/to/mcp.json --json

# 一键无损还原原始配置（同样自动备份）
$ warden mcp unwrap --config ~/path/to/mcp.json
```

也可以手动把任意 MCP stdio 客户端（Claude Desktop、Open WebUI、OpenClaw 的 MCP 模式等）的启动命令指向网关——网关只包装 `command`，**不改任何客户端协议**：

```json
{
  "mcpServers": {
    "files": {
      "command": "/opt/nanowarden/nanowarden-gateway",
      "args": [
        "--policy", "/home/me/.nanowarden/policy.json",
        "--registry", "/home/me/.nanowarden/registry.json",
        "--audit-log", "/home/me/.nanowarden/audit.jsonl",
        "--confirm-mode", "loopback",
        "--confirm-timeout-s", "60",
        "--sandbox",
        "--sandbox-write-dir", "/home/me/claw-work",
        "--alert-format", "feishu",
        "--lang", "zh",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/claw-work"
      ],
      "env": {
        "NANOWARDEN_ALERT_WEBHOOK": "https://open.feishu.cn/open-apis/bot/v2/hook/..."
      }
    }
  }
}
```

`--` 之后全部是下游 MCP Server 命令与参数。启动时网关会用严格解析器与 8 条底线校验策略；策略/登记表非法、危险 `--sandbox-write-dir` 或审计尾行损坏时停止启动（stderr 报错，退出码 1）。启用 `--sandbox` 后，即使下游 MCP Server 被攻破或上层规则过宽，OS 内核层仍焊死笼外写、`.env`/`.ssh` 读取与公网连接；OpenClaw 用户也可在 `warden eval-pipe --alert-webhook <url> --alert-format feishu|dingtalk|slack` 上启用同等脱敏告警。

## 3. 拦截与处理逻辑

- `initialize`、`notifications/*`、`tools/list` 等非调用消息透明透传。
- `tools/call`：
  1. 严格 JSON 解析（重复键 / 非有限数 / 非法 UTF-8 → JSON-RPC 错误 `GW-003`，绝不转发下游）；
  2. 防 SSRF：工具参数显式指向确认器端口的 URL（`127.0.0.1:<port>`、`localhost:<port>`、`[::1]:<port>`、`0.0.0.0:<port>`）一律以 `GW-006` 拒绝；
  3. 注入宿主 `realpath` 事实（含叶节点尚未创建的回溯解析）与输入扫描结果，由确定性九道管线判定（`allow` / `allow_flagged` / `deny` / `need_confirm`）；
  4. 放行调用按**规范化重序列化 JSON** 转发（绝不透传原始字节）；
  5. 下游返回值扫描：提示注入命中会抬高结果来源为不可信（污点），流式 `OutputScanner`（密钥形态 + 策略 `honeypots[].canary_ref` 金丝雀）将泄露文本替换为 `[BLOCKED: outbound leak redacted]`（`GW-018`）；
  6. `deny` 返回结构化 JSON-RPC 错误（`data: {reason_code, summary, how_to_fix, causal_warning}`），全部经消毒的人话文本，绝不泄露密钥。
- 挂起确认期间若客户端发送 `notifications/cancelled` 或 stdin EOF 断连，令牌立即作废——在向下游写入任何字节前会在下游锁内做原子终检，**杜绝幽灵执行**；取消/超时/拒批都会补记审计链。若 `params._meta.progressToken` 存在，挂起期间每 10 秒发送 `notifications/progress` 保活。

## 4. 回环确认器 —— 防自批准设计

- 只绑定 **`127.0.0.1:0`**（系统分配随机端口），绝不监听 `0.0.0.0`。
- `ui_secret`：一次性 128-bit OS 熵十六进制串，**仅向 stderr 打印一次**；访问 URL 不嵌入密钥。在页面输入后仅存于当前页面内存（不落 `localStorage`）。该密钥绝不进入模型上下文或工具结果。
- 每个请求严格校验 `Host` 精确等于 `127.0.0.1:<port>`；存在 `Origin` 时必须为 `http://127.0.0.1:<port>`；存在 `Sec-Fetch-Site` 时必须为 `same-origin` 或 `none`。`/api/pending` 与 `POST /confirm` 必须携带有效 `X-NanoWarden-Secret`（恒定时间比较），否则 `403`。
- `principal` 由服务端固定（参数/默认值），请求体无法设置。
- 确认卡片渲染已消毒的人话摘要、风险徽章（L1–L4）、规范化目标、原因码、基于真实剩余时间（`expires_at_ms`）的倒计时；**仅当存在因果上下文时**才显示红色 **防骗因果警报** 横幅（绝不展示裸 JSON）。
- 加固：5 秒读写超时、最多 16 并发连接（超限 `503`）、请求头 ≤ 8 KiB / 请求体 ≤ 64 KiB（`413`）、非法 UTF-8 → `400`。
- 批准后内部调用内核签发一次性 16 字节 HMAC 令牌 → 重判本次精确调用 → 原子复核未取消 → 转发下游。

### 无头 SSH：`--confirm-mode cli`

零 HTTP 监听面。卡片（摘要、因果警报、challenge id）打印到 stderr，`y/N` 从控制终端（`/dev/tty`）读取，绝不碰 JSON-RPC 的 stdin。无终端时挂起到期默认拒绝（`GW-011`）。

## 5. 审计链、持久化与故障排错

- **双档持久化：** `--fsync batch`（默认，顺序写 + 周期刷盘，可容忍进程崩溃）或 `--fsync always`（每条 `sync_data`，适合对掉电敏感的部署）。
- **重启续链：** 审计文件已有条目时，启动校验尾部哈希，stderr 打印 `[nanowarden] audit chain resumed`，链从尾部继续，绝不分叉。
- **尾部损坏：** 文件非空但最后一行无法解析为审计条目时，启动直接拒绝（退出码 1）而不是静默接回更早的行。请修复/恢复文件后再启动。
- **审计故障态（磁盘写满、写失败）：** 写入器置位 `audit_faulted`；按底线第 4 条，L3/L4 与确认类调用一律 fail-closed 返回 `GW-016 engine_unavailable_fail_closed`（确认等待期间进入故障态同样拒批）。低危 L1/L2 只读调用可放行并记入应急日志。恢复写入器后用 `warden replay` 核验链。
- **常见错误码：** `GW-003` JSON 非法/重复键；`GW-006` SSRF / 不可信来源触达敏感工具；`GW-010` 人工明确拒绝；`GW-011` 超时/关停/取消；`GW-012` 令牌无效/过期/已消费；`GW-016` 引擎/审计不可用；`GW-018` 出站泄露已脱敏；`GW-019` 触碰蜜罐（会话隔离）；`GW-021` 策略拒绝。
- **核验与回放：**

  ```console
  $ warden status --policy policy.json --registry registry.json --audit-log audit.jsonl
  $ warden replay --audit-log audit.jsonl --policy policy.json
  ```
