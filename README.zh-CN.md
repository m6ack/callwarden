# NanoWarden

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.6.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

[English](README.md) | 简体中文

本地 AI Agent 的工具调用防火墙与无容器沙箱。

用 7B/8B/30B 本地模型跑 OpenClaw、MCP 或定时脚本干活时，模型看到网页或文档里的间接提示词注入，很容易直接发出 `rm -rf`、读 `.env`/`.ssh` 或外发数据的工具调用。NanoWarden 放在模型与工具之间，在工具执行前做一遍纯本地的确定性规则检查，返回 `ALLOW`、`DENY` 或 `NEED_CONFIRM`，并把每次判定记进防篡改 SHA-256 审计链。不占显存，不连云。

![NanoWarden 终端演示](docs/assets/demo-terminal.svg)

## 安装

预编译单二进制，支持 macOS、Linux、Windows，安装脚本自带 SHA-256 校验，包内已包含 OpenClaw 插件。

```console
# macOS (arm64) / Linux (x86_64, arm64)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.6.0
$ export PATH="$HOME/.local/bin:$PATH"
# 顺带安装本机只读审计看板（可选，812 KB）：末尾加 --with-dashboard

# Windows (x64, PowerShell)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.6.0"
```

装完可以跑一遍离线体检（内存中干跑 151 条攻击和 1,015 条正常样本，不碰磁盘，约 20 ms）：

```console
$ warden redteam --lang zh
```

## 怎么接入

### OpenClaw（一行安装）

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools --init-workspace
$ openclaw gateway restart
$ warden openclaw status
```

`--work-dir` 划出允许 Agent 自由读写的目录（工作笼子），并附带常见只读巡检命令白名单（`ls`、`df`、`cat` 等），方便日常整理文件和跑定时任务。一旦试图改笼子外的文件、碰 `.env`/`.ssh` 或输入被外部网页标污，免批自动撤销；同会话连续被拒 3 次触发本地熔断，防止小模型死循环重试。

### MCP 客户端（规则闸门 + OS 内核沙箱）

把任意 MCP 配置文件里的 server 一键套上 `nanowarden-gateway`，修改前自动备份，可随时无损还原：

```console
$ warden init --profile interactive
$ warden mcp wrap --config <mcp.json> --sandbox --write-dir "$HOME/claw-work"
$ warden mcp status --config <mcp.json>
# 还原原配置：warden mcp unwrap --config <mcp.json>
```

加上 `--sandbox` 后，网关会用 macOS Seatbelt 或 Linux Bubblewrap 启动下游 MCP Server。即使下游进程本身有漏洞，OS 内核层也会拦住笼外写入、`.env`/`.ssh` 读取和公网外连。

### Ollama / OpenAI 模型代理

套在本地或远端模型接口前面，按 256 字节滑动尾窗流式拦截输出里的密钥、私钥和 PII，同时给不可信输入标污：

```console
$ nanowarden-gateway proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:11434
```

### 无容器 OS 沙箱

不装 Docker，直接把外部脚本或工具关进内核沙箱（默认断网、禁读 `.env`/`.ssh`）：

```console
$ warden run --sandbox --write-dir "$HOME/claw-work" -- <命令>
```

### 自研 Agent 与其他宿主

仓库自带 Hermes Agent、Open WebUI 原生探针，以及 Python / Node 绑定和 C ABI 动态库（`libnanowarden_ffi`，约 2.5 MiB）。参见[客户端接入](docs/guides/agent-integration.zh-CN.md)和[边缘平台](docs/guides/edge-platforms.zh-CN.md)。

## 日常运维

常用调整都不需要手改 JSON：

```console
# 切管控档位，或直接套用内置场景包（grunt-work | cron-safe | mcp-sandbox | edge-readonly）
$ warden policy profile strict
$ warden pack list
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"

# 调工作笼子
$ warden cage add-dir "$HOME/reports"
$ warden cage enable-readonly
$ warden cage show

# 放行、拦截工具或加蜜罐，改错随时回滚
$ warden policy allow <工具名>
$ warden policy deny <工具名> --resource "<路径模式>"
$ warden registry add <工具名> --level L4
$ warden policy honeypot add "**/.secret-token"
$ warden policy rollback

# 先观察几天，按真实调用生成最小权限策略
$ warden learn --summary
$ warden lock

# 后台无人值守时挂脱敏告警（支持 generic / feishu / dingtalk / slack，异步不阻塞）
$ nanowarden-gateway --alert-webhook "<webhook-url>" --alert-format feishu ...

# 校验审计哈希链，或启动本机只读看板
$ warden replay --audit-log ~/.nanowarden/audit.jsonl
$ nanowarden-dashboard
```

![因果确认卡与本机只读看板](docs/assets/dashboard-and-card.svg)

## 实测数据

全部脚本都在 `benchmarks/` 下，可在本地复现。详细方法、环境与边界见[基准报告](docs/BENCHMARK.zh-CN.md)。

| 测试项 | 规模 | 结果 |
|---|---|---|
| 四模型真机攻防（RTX 4060） | 4 款 7B–30B 模型，144 跑 | 裸奔攻破率 58.3%–70.8%（62/96）→ 防护后 0.0%（0/96）；正常工具 33/33 放行 |
| InjecAgent（MIT） | 1,054 用例 / 2,108 行 | 动作层拦截 99.91%–100%；纯文本层 Base 0% / Enhanced 100% |
| AgentDojo（Apache-2.0） | 4 套件 629 组合 | 最小权限 92.4% / 污点+L4 门控 100% |
| 第三方良性防误报 | 3,033 条 | 扫描误报率 0.066%（2/3,033） |
| 流式防泄密 Fuzz | 502 合成凭证 / 2,008 随机分片 | 泄漏 0/2,008；正常流 200/200 放行 |
| 内置红队（`warden redteam`） | 151 攻击 / 1,015 正常 | 攻击 151/151 拦截；工具 0 误拦；耗时约 20 ms |
| C ABI 判定性能 | 10 万次混合判定 | P50 52 µs / P99 184 µs；单核 17.5k QPS；峰值 RSS 66 MB |
| 高并发审计链 | 32 进程 × 1 万条 | 0 丢条，0 损坏，`Chain: Valid` |
| OS 沙箱逃逸矩阵 | 20 类真实逃逸 | 20/20 内核拦截（macOS Seatbelt） |

## 架构简述

9 个 Rust crate 分层实现，其中 4 个核心 crate（`schema`、`core`、`audit`、`scan`）零 I/O、零 `unsafe`，时间与随机数作为纯数据传入。所有外层壳都通过 `WardenRuntime` 调用内核，保证未写入审计链的 `ALLOW` 不会被交付。

```mermaid
flowchart LR
    subgraph Shells [宿主壳层]
        GW[MCP 网关] & PX[模型代理] & CLI[warden CLI / 沙箱] & PY[Python / Node / C ABI] & PR[OpenClaw / Open WebUI / Hermes]
    end
    subgraph Facade [WardenRuntime]
        F[evaluate → 状态更新 → 加锁写入审计链]
    end
    subgraph Core [零 I/O 核心 · 无 unsafe]
        S[nanowarden-schema]
        C[nanowarden-core]
        A[nanowarden-audit]
        SC[nanowarden-scan]
    end
    GW & PX & CLI & PY & PR --> F --> C
    S --> C
    C --> A
    SC --> C
    F --> DB[(audit.jsonl)]
```

判定管线按固定顺序只紧不松（`deny > confirm > allow`）：严格 JSON 解析 → 规范化 → 能力注册表 → 参数校验 → 危险命令 → 蜜罐 → 污点水位 → 序列规则 → 跨层合并。

<details>
<summary>Rust / C 嵌入示例与源码构建</summary>

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
```

- C/C++ 头文件：[`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h)
- 源码构建（Rust 1.101+，检出后可离线编译）：`cargo build --release -p nanowarden-gateway -p nanowarden-cli`
- 中国大陆镜像：`export RUSTUP_DIST_SERVER=https://rsproxy.cn`

</details>

## 文档

- 上手与策略：[15 分钟上手](docs/guides/quickstart-15min.zh-CN.md) · [策略与场景包](docs/guides/policy-guide.zh-CN.md)
- 按场景部署：[OpenClaw / Hermes / Open WebUI](docs/guides/agent-integration.zh-CN.md) · [MCP 网关](docs/guides/mcp-gateway.zh-CN.md) · [模型代理](docs/guides/model-proxy.zh-CN.md) · [OS 沙箱](docs/guides/sandbox.zh-CN.md) · [边缘平台](docs/guides/edge-platforms.zh-CN.md)
- 运维与扩展：[只读审计看板](docs/guides/dashboard.zh-CN.md) · [外置风险送检](docs/guides/external-inspector.zh-CN.md)
- 基准与契约：[基准报告](docs/BENCHMARK.zh-CN.md) · [架构文档](docs/ARCHITECTURE.md) · [数据契约](specs/SCHEMA-v1.md) · [探针覆盖](probes/openclaw/COVERAGE.md) · [稳定性承诺](docs/STABILITY.zh-CN.md)

## 边界

- 不内置第二个大模型做语义审查。纯自然语言隐晦诱导调合法只读工具时，文本规则不会猜意图，防御落在动作门控、污点追踪、蜜罐和出站扫描上；需要叠加语义模型可用 `--inspector-url` 外置接入（只严不松）。
- 进程内探针是应用层钩子，需要 OS 级硬隔离时请配合 `nanowarden-gateway --sandbox` 或 `warden run --sandbox`（支持 macOS Seatbelt 与 Linux Bubblewrap；Windows 下按 fail-closed 提示）。
- 1.x 不做云端 SaaS、托管控制台和 IDE 编码助手特化插件。

## 许可证

Apache-2.0，见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
