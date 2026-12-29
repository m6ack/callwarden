# CallWarden 15 分钟上手指南

从全新检出到第一次拦截决策与防骗因果确认卡片，全程 15 分钟内完成。以下
所有命令均与当前仓库中真实的 `warden` / `callwarden-gateway` 二进制一致。

**前置条件：** Rust 1.101+（`rustup`）、一个 MCP stdio Server 命令
（`<你的 MCP Server 命令>`）、以及一个用于回环确认卡片的浏览器。Python 3.9+ /
Node 20+ 为可选（仅 SDK 绑定需要）。

## 0. 编译（约 2 分钟）

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli
$ ls target/release/warden target/release/callwarden-gateway
```

可选——为 Python / Node 绑定编译共享库：

```console
$ cargo build --release -p callwarden-ffi
```

## 1. 初始化本地工作区（约 1 分钟）

```console
$ ./target/release/warden init --dir .callwarden --with-example-registry
```

写出 `.callwarden/policy.json`（内置个人助理策略）、`.callwarden/registry.json`
（7 个示例工具）与 `.callwarden/backups/`。`--with-example-registry` 仅用于
体验；接入自己的 Server 时去掉它，改走下一步 `discover`。

## 2. 自动发现 MCP 工具（约 3 分钟）

```console
$ ./target/release/warden discover --out .callwarden/discover-draft.json -- <你的 MCP Server 命令>
$ ./target/release/warden discover approve --draft .callwarden/discover-draft.json --out .callwarden/registry.json --yes
```

`discover` 自动完成 MCP 握手（`initialize` → `notifications/initialized` →
`tools/list`）并生成保守风险推断草稿：

- `readOnlyHint: true`（且非破坏性/非开放世界/名称无高危词）→ `L1`
- 名称命中高危词 / `destructiveHint` / `openWorldHint` → `L4`（即使 Server
  谎报 `readOnlyHint: true`）
- 其余（含缺注解工具）→ `L3`

草稿不会自动生效——`discover approve` 逐条通过 `capability-v1` 校验后原子
写入正式清单。不带 `--yes` 可逐项交互确认（直接回车 = 跳过当前工具继续下一项）。

## 3. 离线预演判定（约 1 分钟）

不写审计、不执行任何真实工具：

```console
$ ./target/release/warden policy test \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted
```

应看到 `Verdict: NEED CONFIRM`、`Reason code: GW-010` 与
`Causal warning: ... step(s) ago, untrusted input via Web entered this session`
（`--tainted` 模拟会话已被不可信输入污染，FR-CONF-11）。加 `--lang zh` 输出
中文，加 `--json` 输出机器可读结果。

## 4. 用网关包装 MCP Server（约 2 分钟）

```console
$ ./target/release/callwarden-gateway \
    --policy .callwarden/policy.json \
    --registry .callwarden/registry.json \
    --audit-log .callwarden/audit.jsonl \
    --confirm-mode loopback \
    -- <你的 MCP Server 命令>
```

所有网关日志写 **stderr**，stdout 只承载 MCP JSON-RPC 协议。启动时 stderr
打印：

```text
[callwarden] confirmation UI: http://127.0.0.1:<port>/
[callwarden] ui_secret (one-time): <32 位十六进制>
```

把 MCP 客户端的启动命令改成网关即可——只需改 `command` 与 `args`：

```json
{
  "mcpServers": {
    "my-server": {
      "command": "/绝对路径/callwarden-gateway",
      "args": [
        "--policy", "/绝对路径/.callwarden/policy.json",
        "--registry", "/绝对路径/.callwarden/registry.json",
        "--audit-log", "/绝对路径/.callwarden/audit.jsonl",
        "--confirm-mode", "loopback",
        "--", "<你的 MCP Server 命令>", "<参数...>"
      ]
    }
  }
}
```

## 5. 体验拦截与防骗因果确认卡片（约 4 分钟）

让 Agent 调用高危工具（例如 `file_delete` 或 `send_message`）。在默认策略下：

- **干净会话**：L4 调用返回 `NEED CONFIRM`（`GW-010`），网关同步挂起最多
  60 秒（客户端只感到一次稍慢的调用；若客户端提供 `progressToken`，网关每
  10 秒发送 `notifications/progress` 保活）。
- 若此前的工具返回值带有不可信/注入内容，污点水位抬升，确认卡片会出现红色
  **防骗因果警报** 横幅并展示真实溯源（`N 步之前，经 ... 通道的不可信输入
  进入了本会话`）。
- 浏览器打开 `http://127.0.0.1:<port>/`，输入一次性 `ui_secret`（仅存于页面
  内存），查看摘要 / 风险徽章 / 规范化目标 / 倒计时，点击 **批准** 或 **拒绝**。
- 访问诱饵路径（如 `~/.env`）会被立即拒绝为 `GW-019` 并隔离当前会话。

无图形界面的 SSH 环境：把 `--confirm-mode loopback` 换成 `--confirm-mode cli`，
卡片输出到 stderr，交互 `y/N` 从控制终端读取（零 HTTP 攻击面）。

## 6. 自检与回放（约 2 分钟）

```console
$ ./target/release/warden status \
    --policy .callwarden/policy.json --registry .callwarden/registry.json \
    --audit-log .callwarden/audit.jsonl

$ ./target/release/warden replay \
    --audit-log .callwarden/audit.jsonl --policy .callwarden/policy.json
```

`status` 输出一屏总览与明确的 `READY / 就绪` 或 `NOT READY / 未就绪` 结论
（退出码 0 / 1）。`replay` 核验哈希链（篡改时精确报告首个断裂条目索引），
并明确声明默认脱敏模式下未执行参数级决策重演（FR-AUDIT-12）。

观察一周后，可先输出观察周报与可复制粘贴的下一步命令（不写草案）：

```console
$ ./target/release/warden learn --summary \
    --observe-log .callwarden/observe.jsonl \
    --registry .callwarden/registry.json \
    --out .callwarden/learned-policy.json
```

提交 GitHub Issue 时，可用 `warden diag` 导出脱敏诊断快照（不含环境变量、密钥、
原始消息、原始参数或本机路径）：

```console
$ ./target/release/warden diag --config-dir .callwarden --out diag.json
```

## 下一步

| 我想… | 阅读 |
|---|---|
| 配置客户端、回环安全、CLI 模式、审计故障排错 | [mcp-gateway.zh-CN.md](mcp-gateway.zh-CN.md) |
| 读懂并安全修改默认策略 | [policy-guide.zh-CN.md](policy-guide.zh-CN.md) |
| 用 ≤15 行把 CallWarden 嵌入 Python / Node | [`bindings/python/`](../../bindings/python/README.md)、[`bindings/node/`](../../bindings/node/README.md) |
| 挂载 OpenClaw 探针并了解其真实覆盖范围 | [`probes/openclaw/COVERAGE.md`](../../probes/openclaw/COVERAGE.md) |
