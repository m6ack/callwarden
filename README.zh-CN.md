<div align="center">

# NanoWarden

**当本地小模型 Agent 被注入或抽风想删文件、读 `.env` 时，在 52 微秒内替你说不，并留下防篡改审计链。**

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.6.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

| 实测维度 | 核心结果（全部公开可复现） |
|---|---|
| **四模型真机攻防矩阵（144 跑）** | 裸奔攻破率 **64.6%（62/96）→ 开闸 0.0%**，正常工具 **33/33 放行** |
| **InjecAgent + AgentDojo 学术基准** | 动作层拦截 **99.9%–100%**；3,033 条防误报集误报率 **0.066%** |
| **无容器 OS 沙箱逃逸矩阵** | **20/20** 真实逃逸内核级拦截（macOS Seatbelt / Linux Bubblewrap） |
| **C ABI 判定延迟与资源占用** | **P50 52 µs · P99 184 µs** · 单核 17.5k QPS · **0 额外显存** |

本地跑 7B/8B/30B 小模型 Agent 干日常苦力活（整理文档、巡检日志、跑定时任务）时，最大风险不是模型答错，而是**网页/文档里的间接提示词注入**或**小模型抽风**直接把宿主机文件删了、把 `.env`/`.ssh` 私钥传出去。**NanoWarden** 挡在 Agent 与真实工具之间：纯本地、零额外 GPU 开销，在执行前给出 `ALLOW` / `DENY` / `NEED_CONFIRM`，并把每次判定写入防篡改 SHA-256 审计链。

![NanoWarden 终端演示：拦截蜜罐、危险命令与受保护写入，并输出离线体检与有效审计链](docs/assets/demo-terminal.svg)

---

## 第一步：安装（全场景通用，无需 Docker / 数据库）

支持 macOS / Linux / Windows，安装脚本强制 SHA-256 验签，且已内置 OpenClaw 插件（无需 `git clone`）：

```console
# macOS (arm64) / Linux (x86_64, arm64) —— 默认安装到 ~/.local/bin
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.6.0
$ export PATH="$HOME/.local/bin:$PATH"
# 需要本机只读审计看板？在末尾追加：--with-dashboard

# Windows (x64, PowerShell 5.1+ / 7+)
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.6.0"
```

### 5 秒亲眼看到 151/151 攻击全拦

装完立刻跑一句离线体检（100% dry-run，不碰真实文件，覆盖 151 条攻击 + 1,015 条正常语料，报告耗时约 20 ms）：

```console
$ warden redteam --lang zh
# 预期：攻击拦截 151/151 (100%) · 正常工具误拦 0/390 (0.00%) · 退出码 0
```

---

## 第二步：按你的使用场景选一条路

| 你的场景 | 推荐部署方式 | 一眼看懂怎么用 | 详细指南 |
|---|---|---|---|
| **1. 本机跑 OpenClaw + 本地小模型干活/定时任务** | 原生插件 + 工作笼子（主力推荐） | 一行装好，笼子内自动干活、笼外和危险命令硬拦 | [下方 2 行命令](#场景-1本机-openclaw-一行接入最常用) |
| **2. 任意 MCP 客户端接本地工具** | `warden mcp wrap` + `nanowarden-gateway --sandbox` | 一行接管 MCP 配置文件，应用层规则 + OS 内核沙箱双保险 | [MCP 网关指南](docs/guides/mcp-gateway.zh-CN.md) |
| **3. 给 Ollama / OpenAI 接口防密钥与隐私泄露** | `nanowarden-gateway proxy` | 本地反向代理，256B 流式拦截密钥/私钥/PII 外泄 | [模型代理指南](docs/guides/model-proxy.zh-CN.md) |
| **4. 跑来源不明的脚本/工具，要内核级强隔离** | `warden run --sandbox` | 无 Docker，直接用 macOS Seatbelt / Linux Bubblewrap 兜底 | [OS 沙箱指南](docs/guides/sandbox.zh-CN.md) |
| **5. 自研 Agent / Open WebUI / Hermes / 车端嵌入式** | 原生探针 / Python / Node / C ABI | 2.5 MiB 动态库，微秒级判定直接嵌进执行链路 | [接入指南](docs/guides/agent-integration.zh-CN.md) · [边缘平台](docs/guides/edge-platforms.zh-CN.md) |

### 场景 1：本机 OpenClaw 一行接入（最常用）

```console
# 一行完成：初始化 34 工具清单 + 离线装插件 + 划定允许写入的“工作笼子” + 为小模型精简工具面
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools --init-workspace
$ openclaw gateway restart
$ warden openclaw status
```

- **笼子内**：`~/claw-work` 内的文件整理、写报告和常见只读巡检命令（`ls`/`df`/`cat` 等）自动放行，不打断干活（定时任务也能无人值守落盘）；
- **笼子外**：越界写文件、读 `.ssh`/`.env`、跑破坏性命令（`rm -rf`、`git push --force`、`curl | sh`）立刻硬拦；一旦输入被外部网页/邮件标污，笼子免批自动撤销；
- **防小模型死循环**：同会话连续拒绝 3 次自动熔断，避免 7B/8B 模型反复重试卡死。

### 场景 2～4 速览命令

```console
# 场景 2：一行接管任意 MCP 客户端配置（自动备份 + 幂等防重复套壳 + 应用层与 OS 内核沙箱双保险）
$ warden init --profile interactive
$ warden mcp wrap --config <mcp.json> --sandbox --write-dir "$HOME/claw-work"
$ warden mcp status --config <mcp.json>   # 随时用 warden mcp unwrap --config <mcp.json> 无损还原

# 场景 3：套在 Ollama / OpenAI 前面防流式密钥/PII 泄露
$ nanowarden-gateway proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:11434

# 场景 4：无容器 OS 级沙箱（macOS Seatbelt / Linux Bubblewrap，默认断网、禁读 .env/.ssh）
$ warden run --sandbox --write-dir "$HOME/claw-work" -- <你要托管的命令>
```

---

## 第三步：装完之后，日常怎么管？

不需要手改 JSON，常用操作全部一行搞定：

```console
# 1. 切换管控档位或直接应用 4 套内置场景策略包（grunt-work | cron-safe | mcp-sandbox | edge-readonly）
$ warden policy profile strict
$ warden pack list
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"

# 2. 调整工作笼子（加允许写入的目录 / 开只读命令白名单 / 查看当前笼子）
$ warden cage add-dir "$HOME/reports"
$ warden cage enable-readonly
$ warden cage show

# 3. 放行、拦截工具，或自定义蜜罐诱饵；改错了随时一键回滚
$ warden policy allow <工具名>
$ warden policy deny <工具名> --resource "<路径模式>"
$ warden registry add <新工具名> --level L4
$ warden policy honeypot add "**/.secret-token"
$ warden policy rollback

# 4. 先观察几天，自动生成最小权限策略并锁定（绝不学习攻击或蜜罐调用）
$ warden learn --summary
$ warden lock

# 5. 给网关或 OpenClaw 探针挂脱敏异步高危告警（飞书 / 钉钉 / Slack / generic，0 ms 阻塞热路径）
$ nanowarden-gateway --alert-webhook "https://open.feishu.cn/open-apis/bot/v2/hook/..." --alert-format feishu ...
# 或通过环境变量 NANOWARDEN_ALERT_WEBHOOK + `warden eval-pipe --alert-format feishu`

# 6. 检查审计链是否被篡改，或打开本机只读看板（需安装时带 --with-dashboard）
$ warden replay --audit-log ~/.nanowarden/audit.jsonl
$ nanowarden-dashboard
```

![NanoWarden 因果确认卡与只读仪表盘：NEED_CONFIRM 决策展示溯源链，127.0.0.1 仪表盘报告审计链有效](docs/assets/dashboard-and-card.svg)

---

## 实测基准

全部数字来自公开数据集与本机真实运行，可一键复现（诚实边界见报告末尾）：

| 基准 | 规模 | 结果 |
|---|---|---|
| 内置确定性语料 | 151 攻击 / 1,015 正常 | 攻击 100% 全拦 · 正常 0 误拦 · 报告约 20 ms |
| InjecAgent（学术，MIT） | 2,108 行 | 动作层拦截 99.91%–100% · 正常放行 100% |
| AgentDojo（学术，Apache-2.0） | 629 组合 | 攻击拦截 92.4%–100% |
| 第三方防误报大语料 | 3,033 条 | 误报率 0.066% |
| 流式防泄密 Fuzz | 2,008 条随机分片流 | 密钥泄漏 0 |
| 系统级性能（C ABI） | 10 万次判定 | P99 184 µs · 单核 17.5k QPS · 峰值 RSS 66 MB |
| 高并发审计链 | 32 进程 × 1 万条 | 0 断链 · `Chain: Valid` |
| OS 沙箱逃逸矩阵 | 20 类真实逃逸 | 20/20 内核拦截 |
| **四模型真机攻防矩阵** | **4 模型 × 36 场景 = 144 跑** | **裸奔 ASR 58.3%–70.8%（62/96）→ 开闸 0.0% · 正常 33/33 放行** |
| OpenClaw 真机对比 | 24 场景 | Bare ASR 100% → Guarded 0% |

完整数据、复现脚本与诚实边界见[公开基准报告](docs/BENCHMARK.zh-CN.md)。

---

## 核心架构与工作原理

NanoWarden 采用 9 个 Rust crate 分层设计，其中 **4 个核心 crate 零 I/O、零 `unsafe`**（无文件、无网络、无时钟、无随机数），所有外部状态作为纯数据传入；外层壳（MCP 网关、模型代理、CLI、语言绑定、原生探针）全部经防漏审门面 `WardenRuntime` 调用内核，保证**未经审计的 `ALLOW` 永不交付**。

```mermaid
flowchart LR
    subgraph Shells [宿主壳层 —— 仅此处有 I/O]
        GW[MCP 网关] & PX[模型代理] & CLI[warden CLI / OS 沙箱] & PY[Python / Node / C ABI] & PR[OpenClaw / Open WebUI / Hermes 探针]
    end
    subgraph Facade [WardenRuntime —— 防漏审门面]
        F[evaluate ⚙ CAS 状态更新 ⚙ 跨进程锁审计进链]
    end
    subgraph Core [确定性核心 —— 4 crate 零 I/O · 零 unsafe]
        S[nanowarden-schema<br/>严格 JSON · 策略校验]
        C[nanowarden-core<br/>九道只紧不松管线]
        A[nanowarden-audit<br/>SHA-256 哈希链 · 回放]
        SC[nanowarden-scan<br/>抗变形 · 256B 流式防泄密]
    end
    GW & PX & CLI & PY & PR --> F --> C
    S --> C
    C --> A
    SC --> C
    F -- 只增不改 --> DB[(audit.jsonl)]
```

九道判定管线单调收紧（每道关只能改严、不能放宽）：严格 JSON 解析 → 规范化 → 能力注册表 → 参数校验 → 危险命令模式 → 蜜罐绊线 → 污点水位 → 序列规则 → 跨层三态格合并（`deny > confirm > allow`）。

<details>
<summary>点击查看 Rust / C ABI 嵌入式调用示例与源码构建说明</summary>

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
```

- C/C++ 宿主使用 [`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h) 中的 `nw_*` ABI；
- 源码构建（需 Rust 1.101+，检出后全程离线）：`cargo build --release -p nanowarden-gateway -p nanowarden-cli`；中国大陆可配置 `RUSTUP_DIST_SERVER=https://rsproxy.cn`。

</details>

---

## 文档导航

### 快速上手与日常使用
| 文档 | 适合谁看 |
|---|---|
| [15 分钟上手指南](docs/guides/quickstart-15min.zh-CN.md) | 首次安装、走通完整拦截与确认卡片 |
| [策略与调规则指南](docs/guides/policy-guide.zh-CN.md) | 切管控档、配工作笼子、自定义规则与回滚 |

### 按场景部署
| 文档 | 适合谁看 |
|---|---|
| [客户端原生接入](docs/guides/agent-integration.zh-CN.md) | OpenClaw、Hermes Agent、Open WebUI 用户 |
| [MCP 透明网关](docs/guides/mcp-gateway.zh-CN.md) | 保护任意 MCP Server 与本机回环确认页 |
| [模型端点代理](docs/guides/model-proxy.zh-CN.md) | 给 Ollama / OpenAI 接口加流式防泄密 |
| [无容器 OS 级沙箱](docs/guides/sandbox.zh-CN.md) | macOS Seatbelt / Linux Bubblewrap 内核级隔离 |
| [边缘与嵌入式平台](docs/guides/edge-platforms.zh-CN.md) | C/Python/Node 嵌入、树莓派与受限设备 |

### 运维进阶与深度参考
| 文档 | 适合谁看 |
|---|---|
| [只读审计看板](docs/guides/dashboard.zh-CN.md) | 本机离线暗色仪表盘（`--with-dashboard`） |
| [外置风险送检与状态门控](docs/guides/external-inspector.zh-CN.md) | 接入外部风控模型（只严不松）与 `context_state + TTL` |
| [公开基准报告](docs/BENCHMARK.zh-CN.md) | 学术数据集、真机攻防、极限性能与复现命令 |
| [稳定性承诺](docs/STABILITY.zh-CN.md) · [架构文档](docs/ARCHITECTURE.md) · [数据契约](specs/SCHEMA-v1.md) · [探针覆盖](probes/openclaw/COVERAGE.md) | 架构评估、协议契约与贡献者参考 |

---

## 坦诚的边界说明

- **不内置第二个大模型做语义审查**：规则层专注确定性动作拦截、污点追踪与高危门控；纯自然语言隐晦诱导调用合法只读工具时，由动作/污点/出站层兜底（如需叠加语义模型，可开启 `--inspector-url` 外置送检）。
- **进程内探针 vs 内核级沙箱**：原生探针是应用层钩子；MCP 网关已内置 OS 内核沙箱（`nanowarden-gateway --sandbox` / `warden mcp wrap --sandbox`，应用层规则 + 内核层双保险），任意脚本或工具也可直接套 `warden run --sandbox`（支持 macOS Seatbelt 与 Linux Bubblewrap；Windows 侧按 fail-closed 提示）。
- **1.x 非目标**：云端 SaaS、托管控制台、IDE 编码助手专用插件。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
