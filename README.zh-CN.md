<div align="center">

# NanoWarden

**面向本地小模型 Agent 的确定性、可嵌入动作层安全闸门。**

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/nanowarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/nanowarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.4.0-blue.svg)](https://github.com/m6ack/nanowarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

NanoWarden 位于本地模型 Agent 与它的工具之间。模型可以提议任何动作；工具调用在执行前都会穿过一道确定性规则闸门，在毫秒级返回 `ALLOW` / `DENY` / `NEED_CONFIRM`，全程离线，并把每个判定追加进防篡改审计链。

```text
本地 LLM 提议工具调用 → NanoWarden 闸门 → ALLOW / DENY / NEED_CONFIRM
                                    ↓ 每个判定
                     只增不改的审计哈希链（可发现篡改）
```

![NanoWarden 终端演示：OpenClaw 原生插件在真机会话中拦截蜜罐、危险命令与受保护写入，warden redteam / warden replay 输出实测离线体检与有效审计链](docs/assets/demo-terminal.svg)

## 快速开始

**1. 安装预编译包**（macOS / Linux / Windows）。强制 SHA-256 校验：缺条目或篡改 1 字节即中止，不写入任何文件：

```console
# macOS arm64 / Linux x86_64 或 arm64（默认安装到 ~/.local，可用 --prefix 覆盖）
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.4.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64（PowerShell 5.1+ / 7+）
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.4.0"
```

**2. OpenClaw 用户：一行搞定。** 发行包已内置插件，`warden openclaw install` 一条命令完成：以 34 工具清单初始化引擎、离线安装插件（无需 `git clone`）、写好插件配置并自检加载状态。加 `--work-dir` 划出工作笼子产出目录（附只读命令白名单），加 `--slim-tools` 为本地 7B/8B 小模型收窄工具面：

```console
$ warden openclaw install --work-dir "$HOME/claw-work" --slim-tools
$ warden openclaw status
```

零代理、零额外端口、不改模型配置。想用别的管控档？先 `warden init --host openclaw --profile strict`，install 会保留既有工作区。后续用 `warden policy deny/allow/honeypot/rollback`、`warden registry add/list` 与 `warden cage show/add-dir/enable-readonly/clear` 一行调规则。从源码构建安装？追加 `--plugin-src ./probes/openclaw`。

**3. 跑一次离线体检**（`warden redteam` 在内存中重放内置攻击与正常语料，约 11 ms，全程 100% dry-run），或从源码构建：

```console
$ warden redteam                    # 加 --lang zh 输出中文报告
$ cargo build --release -p nanowarden-gateway -p nanowarden-cli   # 源码构建
```

源码构建需要 Rust 1.101+，检出后全程离线。中国大陆访问 crates.io：构建前设置 `export RUSTUP_DIST_SERVER=https://rsproxy.cn`（另设 `RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup`），参见 [rsproxy.cn](https://rsproxy.cn)。

## 工作原理

四个零 I/O 核心 crate（无文件系统、无网络、无时钟、无随机数、无 `unsafe`）汇入单条确定性管线；时间与随机数作为纯数据传入。宿主壳层——C ABI、MCP 网关、模型端点代理、`warden` CLI、语言绑定与原生探针——通过防漏审的 `WardenRuntime` 门面包装内核：未经审计的 `ALLOW` 永远不会交付。

```mermaid
flowchart LR
    subgraph Shells [宿主壳层 —— I/O 只在这里]
        GW[MCP 网关] & PX[模型端点代理] & CLI[warden CLI] & PY[Python / Node 绑定] & PR[OpenClaw / Open WebUI / Hermes 探针]
    end
    subgraph Facade [WardenRuntime —— 防漏审门面]
        F[evaluate ⚙ CAS 应用 ⚙ 审计 ⚙ 进链]
    end
    subgraph Core [确定性核心 —— 零 I/O]
        S[nanowarden-schema<br/>类型 · 严格 JSON · 校验器]
        C[nanowarden-core<br/>九道只紧不松管线]
        A[nanowarden-audit<br/>哈希链 · 滚动锚点 · 回放]
        SC[nanowarden-scan<br/>有界解码 · GW-017 / GW-018]
    end
    GW & PX & CLI & PY & PR --> F
    F --> C
    S --> C
    C --> A
    SC --> C
    F -- 审计哈希链 --> DB[(只增不改<br/>审计存储)]
```

九道管线只紧不松——每道关只能把判定改严，不能放宽：严格 JSON 解析 → 规范化 → 注册表 → 参数校验 → 危险命令模式 → 蜜罐绊线 → 污点水位 → 序列规则 → 跨层策略合并（冻结三态格：`deny > confirm > allow`，仅 confirm 不构成授权）。

直接嵌入内核：

```rust
use nanowarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use nanowarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
// `decision.verdict` 决定放行与否；`audit_entry` 已进入哈希链。
```

C/C++ 宿主使用 [`crates/nanowarden-ffi/include/nanowarden.h`](crates/nanowarden-ffi/include/nanowarden.h) 中的扁平 `nw_*` ABI（JSON 进出、每入口 panic 围栏、无全局错误状态）。

## 核心能力

- **确定性动作闸门 + 因果确认卡片。** `NEED_CONFIRM` 卡片直接亮出溯源链（“N 步之前，经 Web 通道的不可信输入进入了本会话 → 即将执行敏感操作 `file_delete`”），盲目批准式钓鱼无从下手。
- **观察式最小权限。** `warden learn` 观察真实流量、起草最小 allow 策略，`warden lock` 一键生效。闸门收紧到工作流恰好需要的程度，且绝不从攻击或蜜罐诱饵中学习。
- **离线体检与脱敏诊断。** `warden redteam` 用内置语料对闸门做体检；`warden diag` 导出不含环境变量、密钥或原始消息的诊断快照。
- **客户端接入。** OpenClaw、Open WebUI、Hermes 探针，Python / Node 绑定，以及透明 MCP 网关。
- **可选高级组件。** 模型端点代理、外置风险送检接口、只读仪表盘（`--with-dashboard`）。

![NanoWarden 因果确认卡与只读仪表盘：NEED_CONFIRM 决策展示溯源链，127.0.0.1 仪表盘报告审计链有效](docs/assets/dashboard-and-card.svg)

## 基准

| 指标 | 结果 |
|---|---:|
| 内核判定，1 KB / 8 KB 参数 | 14.6 µs / 96.3 µs |
| 内置语料（57 攻击 / 511 正常） | 57/57 拦截 · 0 误拦 · 0 误报 |
| InjecAgent（MIT，1,054 用例） | 动作层 99.91%–100% · 文本扫描 0%–100% |
| OpenClaw 2026 + `qwen2.5:7b`，24 场景 | Bare ASR 12/12 → Guarded 0/12 |
| `warden` / `nanowarden-gateway` 二进制 | 5.06 MiB / 4.01 MiB |

完整结果、方法与复现命令见[基准报告](docs/BENCHMARK.zh-CN.md)。

## 文档

| 指南 | 内容 |
|---|---|
| [15 分钟上手](docs/guides/quickstart-15min.zh-CN.md) | 首次拦截与确认卡片 |
| [客户端接入](docs/guides/agent-integration.zh-CN.md) | OpenClaw、Hermes Agent、Open WebUI 配置 |
| [MCP 网关](docs/guides/mcp-gateway.zh-CN.md) | 部署、回环安全、CLI 模式 |
| [模型端点代理](docs/guides/model-proxy.zh-CN.md) | `nanowarden-gateway proxy` |
| [外置风险送检](docs/guides/external-inspector.zh-CN.md) | 送检协议、`context_state` + TTL |
| [仪表盘](docs/guides/dashboard.zh-CN.md) | 只读回环仪表盘 |
| [策略指南](docs/guides/policy-guide.zh-CN.md) | 默认策略、`policy test`、备份/回滚 |
| [OS 沙箱](docs/guides/sandbox.zh-CN.md) | `warden run --sandbox`：Seatbelt / Bubblewrap 执行 |
| [边缘平台](docs/guides/edge-platforms.zh-CN.md) | 树莓派 4B、Android/Termux |
| [基准报告](docs/BENCHMARK.zh-CN.md) | 可复现测量与边界 |
| [稳定性承诺](docs/STABILITY.zh-CN.md) | 1.x 的 SemVer 2.0.0 承诺 |
| [架构文档](docs/ARCHITECTURE.md) | crate 图、内核契约、判定管线 |
| [规格](specs/SCHEMA-v1.md) | 冻结数据契约与符合性考卷 |
| [探针覆盖](probes/openclaw/COVERAGE.md) | 各探针覆盖矩阵与信任边界 |

## 限制与边界

- 提示注入规则不覆盖语义转述绕过；模型端点代理守的是模型对话边界，不拦截本地工具执行。
- 进程内探针是合作式钩子，不是 OS 硬沙箱。需要硬边界时请配合 MCP 网关与外部沙箱。
- 树莓派 4B 参考硬件跑分尚未实测；已公布数字均来自 Apple Silicon 与 RTX 4060 主机。
- 云服务、托管面板、编码类 Agent 特化、热路径第二安全模型均不在 1.x 范围内。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
