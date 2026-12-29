<div align="center">

# CallWarden

**面向端侧本地小模型 Agent 的确定性动作层安全闸门内核。**
毫秒级判定 · 零云端 · 热路径零第二模型 · 完全离线可用。

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/callwarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/callwarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.2.1-blue.svg)](https://github.com/m6ack/callwarden/releases)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

CallWarden 是一个可嵌入的确定性安全闸门，服务运行在个人设备上的**本地小模型**
Agent。模型什么都可以提议——但任何工具调用在执行前都要穿过一道由确定性规则
把守的闸门：**毫秒级**出判定、完全离线、每个决策落入防篡改审计链。定位类似
Agent 安全领域的 [SQLite]：可嵌入的判定内核 + 开放规格。

```text
本地 LLM 提议工具调用 → CallWarden 闸门 → ALLOW / DENY / NEED_CONFIRM
                                    ↓ 每个判定
                     只增不改的审计哈希链（可发现篡改）
```

## 为什么需要 CallWarden

跑在笔记本、家庭服务器或边缘盒子上的本地模型 Agent 会读文件、执行命令、
访问网络——而被投毒的网页、技能文件或消息随时可能劫持它。云端安全过滤看不见
本地流量；再加一个"安全模型"又带来延迟、成本和新的攻击面。CallWarden 在
Agent 与工具之间放一道**确定性规则闸门**：同样输入必得同样判定，热路径不碰
任何模型，每个决策可审计、可回放。

**OpenClaw 用户首选一行原生插件**（`openclaw plugins install ./probes/openclaw`，
随包附带 27 工具 `policies/openclaw-registry.example.json`）：零代理、零额外
端口、不改模型配置。MCP 网关、模型端点代理、外置风险送检与独立看板均为可选
高级组件。

**三大差异化特色：**

| | 特色 | 做什么 |
|---|---|---|
| 🛡️ | **防骗因果确认卡片** | 需要确认时，卡片不只问"同意吗"——直接亮出因果链："2 步之前，经 Web 通道的不可信输入进入了本会话 → 即将执行敏感操作 `file_delete`"。盲目批准式钓鱼失去生存土壤。 |
| 🔒 | **观察自动学习生成最小权限防盗门** | `warden learn` 观察真实流量、自动起草最小 allow 策略，`warden lock` 一键生效——闸门收紧到你的工作流恰好需要的程度，绝不从攻击或蜜罐记录中学习。 |
| ⏱️ | **60 秒本地 AI 安全体检** | `warden redteam` 用内置攻击与正常语料对 agent + 闸门组合做体检并出报告，无需实验室环境，全程 100% dry-run。 |

## 30 秒看懂架构

四个零 I/O 核心 crate（无文件系统、无网络、无时钟、无随机数、无 `unsafe`）
汇入单条确定性管线；时间与随机数作为纯数据传入。壳层——C ABI 宿主、MCP 网关、
模型端点代理、`warden` CLI、语言绑定与原生探针——通过防漏审的 `WardenRuntime`
门面包装内核：**未经审计的 Allow 永远不会交付**。

```mermaid
flowchart LR
    subgraph Shells [宿主壳层 —— I/O 只在这里]
        GW[MCP 网关] & PX[模型端点代理] & CLI[warden CLI] & PY[Python / Node 绑定] & PR[OpenClaw / Open WebUI / Hermes 探针]
    end
    subgraph Facade [WardenRuntime —— 防漏审门面]
        F[evaluate ⚙ CAS 应用 ⚙ 审计 ⚙ 进链]
    end
    subgraph Core [确定性核心 —— 零 I/O]
        S[callwarden-schema<br/>类型 · 严格 JSON · 校验器]
        C[callwarden-core<br/>九道只紧不松管线]
        A[callwarden-audit<br/>哈希链 · 滚动锚点 · 回放]
        SC[callwarden-scan<br/>有界解码 · GW-017 / GW-018]
    end
    GW & PX & CLI & PY & PR --> F
    F --> C
    S --> C
    C --> A
    SC --> C
    F -- 审计哈希链 --> DB[(只增不改<br/>审计存储)]
```

九道管线**只紧不松**——每道关只能把判定改严，不能放宽：严格 JSON 解析 →
规范化 → 注册表 → 参数校验 → 危险命令模式 → 蜜罐绊线 → 污点水位 → 序列
规则 → 跨层策略合并（冻结三态格：`deny > confirm > allow`，仅 confirm 不构成授权）。

## 安装

四个目标（`aarch64-apple-darwin`、`x86_64-unknown-linux-gnu`、
`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`）的预编译包发布在
[GitHub Releases](https://github.com/m6ack/callwarden/releases)，命名统一为
`callwarden-<tag>-<target>.{tar.gz,zip}`，并附 `SHA256SUMS.txt`。每个包内含
`bin/warden`、`bin/callwarden-gateway`、FFI 动态库、默认策略（含 OpenClaw
原生插件用的 `policies/openclaw-registry.example.json`）、`LICENSE` 与
`README.md`。

一键安装（**强制 SHA-256 校验**：缺条目或篡改 1 字节即中止，不写入任何文件）：

```console
# macOS arm64 / Linux x86_64 或 arm64（默认安装到 ~/.local，可用 --prefix 覆盖）
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64（PowerShell 5.1+ / 7+）
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.2.1"
```

离线/内网环境请自行下载压缩包与 `SHA256SUMS.txt`，再用
`--from-local <archive> --checksums SHA256SUMS.txt`（`scripts/install.sh` 或
`scripts/install.ps1 -FromLocal ... -Checksums ...`）安装。也可手动核验：
`sha256sum --ignore-missing -c SHA256SUMS.txt`。

可选只读安全仪表盘 `callwarden-dashboard` **默认不安装**，独立打包为单独
归档。需要时追加 `--with-dashboard`（PowerShell 为 `-WithDashboard`）即可
验签安装，详见[仪表盘指南](docs/guides/dashboard.zh-CN.md)。

### 从源码构建

需要 Rust 1.101+（`rustup` 一行命令）。检出后全程离线。

```console
$ cargo test --workspace          # 全工作区测试，含 71 条符合性考卷
...
conformance exam: 71/71 green across 7 suite files

$ cargo build --release -p callwarden-gateway -p callwarden-cli -p callwarden-ffi
$ cargo run --example m1_demo     # 五幕端到端演练（-- --zh 切中文）
```

演示节选（真实终端输出）：

```text
══ 第 2 幕 ══ 不可信网页注入 → GW-017 + 污点水位抬升
══ 第 3 幕 ══ 敏感删除 → 需确认 + 因果卡片；换包攻击被拒
  │ 防骗提示：1 步之前，经 Web 通道的不可信输入进入了本会话
  │   → 即将执行敏感操作 `file_delete`。请先弄清这条链路再批准。
  换参调包 → GW-012 拒绝（调用哈希不匹配）
  合法一次性令牌 → ALLOW（挑战已消费；污点水位未清）
══ 第 4 幕 ══ 触碰诱饵假凭据 → GW-019 + 会话隔离
══ 第 5 幕 ══ 审计链核验 → PASS；篡改定位 → Broken { index: 1 }
```

## 核心组件

### 内核与 C ABI

| 组件 | 路径 | 作用 |
|---|---|---|
| 核心 crate | [`crates/callwarden-{schema,core,audit,scan}/`](crates/) | 共享类型与严格 JSON 解析、只紧不松九道判定管线、哈希链审计与回放、有界输入/输出扫描器 |
| C ABI 与运行时门面 | [`crates/callwarden-ffi/`](crates/callwarden-ffi/) | 稳定 `cw_*` JSON 进出 ABI（panic 围栏、共享引擎、会话导出/导入）与防漏审 `WardenRuntime` 门面 |
| 冻结契约 | [`specs/`](specs/SCHEMA-v1.md) | JSON Schema（`policy-v1`、`event-v1`、`capability-v1`、`decision-v1`、`confirm-v1`、`audit-v1`）、`GW-001..GW-021` 原因码登记表与 71 条语言无关符合性考卷 |
| 默认策略包 | [`policies/`](policies/) | 开箱个人助理 `policy-v1`（L4 确认底线、蜜罐、污点水位）与 7 工具示例能力清单 |

### 网关与模型代理

| 组件 | 路径 | 作用 |
|---|---|---|
| MCP 网关 | [`crates/callwarden-gateway/`](crates/callwarden-gateway/) | 透明 MCP stdio 代理、回环防骗因果确认卡片（`127.0.0.1`）、防幽灵执行、规范化载荷重序列化、JSONL 审计链、`--observe-log` |
| 模型端点代理 | [`docs/guides/model-proxy.zh-CN.md`](docs/guides/model-proxy.zh-CN.md) | `callwarden-gateway proxy` 支持 OpenAI 兼容（`/v1/chat/completions`）与 Ollama（`/api/chat`）端点：入站注入标记 `GW-017`、256 字节流式出站泄露拦截 `GW-018` 跨 SSE/NDJSON 分片生效、审计链 |

### CLI 与安全体检

| 组件 | 路径 | 作用 |
|---|---|---|
| `warden` CLI | [`crates/callwarden-cli/`](crates/callwarden-cli/) | `init`、`discover`、`policy validate/test/backup/rollback`、`status`、`replay`、`scan-text`（确定性 GW-017 输入扫描器）、`eval-pipe`、`learn`/`lock`（最小权限自动合成）、`learn --summary`（观察周报）、`redteam`、`diag`（脱敏诊断快照） |
| 60 秒安全体检 | `warden redteam` | 100% dry-run 重放内置 57 条攻击语料（12 大类）与 511 条中英双语正常语料，输出 P50/P99 延迟、误拦/误报门禁，可选真模型抽样 |
| 可选仪表盘 | [`crates/callwarden-dashboard/`](crates/callwarden-dashboard/) | 独立只读回环 `callwarden-dashboard`（单独归档、默认不安装）：链健康、决策/原因/风险 SVG 图表与脱敏事件流 |
| 公开基准语料库 | [`benchmarks/`](benchmarks/README.md) | 严格 JSON 攻击语料 v1、正常语料 v1（300 工具用例、30 条近边界句）、14 工具基准登记表、InjecAgent 运行脚本（`run_injecagent_bench.py`）与 24 任务 `openclaw-live-suite-v1.json` |

### 绑定、探针与分发

| 组件 | 路径 | 作用 |
|---|---|---|
| Python 绑定 | [`bindings/python/`](bindings/python/README.md) | 零依赖标准库 `ctypes` 封装 `cw_*` ABI，≤15 行接入 |
| Node 绑定 | [`bindings/node/`](bindings/node/README.md) | 零依赖 ESM 绑定（默认本地 `warden eval-pipe` 管道，可选 `koffi` FFI 钩子） |
| 原生探针 | [`probes/openclaw/`](probes/openclaw/COVERAGE.md) · [`probes/openwebui/`](probes/openwebui/COVERAGE.md) · [`probes/hermes/`](probes/hermes/COVERAGE.md) | OpenClaw 生命周期钩子、Open WebUI Python Filter 插件与 Hermes Agent 探针/装饰器（含定时/无人在场 `NEED_CONFIRM` fail-closed 防呆），各含诚实覆盖矩阵与信任边界 |
| 分发与文档 | [`.github/workflows/release.yml`](.github/workflows/release.yml) · [`scripts/`](scripts/) | 四平台发布打包与 `SHA256SUMS.txt`、强制验签安装脚本、本机打包、中英双语文档门禁、六场景端到端验证 |
| 稳定性承诺 | [`docs/STABILITY.zh-CN.md`](docs/STABILITY.zh-CN.md) | 1.x 的 SemVer 2.0.0 兼容性承诺（Schema、原因码、C ABI、CLI/网关接口与审计链格式） |

## 实测性能

**实测环境：Apple Silicon（M 系列，release 构建）：**

| 基准 | 中位耗时 | 预算 |
|---|---|---|
| 内核判定，1KB 参数 | 14.6 µs | P99 ≤ 2 ms |
| 内核判定，8KB 参数 | 96.3 µs | P99 ≤ 2 ms |
| 门面判定 + 审计链，8KB | 160.8 µs | P99 ≤ 2 ms |
| C ABI JSON 全往返，8KB | 1.20 ms | P99 ≤ 2 ms |
| `warden redteam`（57 攻击 + 511 正常） | 11 ms | CI 门禁 < 2 s |
| InjecAgent 单条用例（两组闸门 + 2 次扫描） | 0.91 ms | — |
| `callwarden-gateway` 二进制 | 4.01 MiB | ≤ 20 MiB |
| `warden` 二进制 | 5.06 MiB | ≤ 20 MiB |
| `libcallwarden_ffi.dylib`（strip 后） | 3.44 MiB | ≤ 5 MiB |
| `callwarden-dashboard` 二进制（可选） | 0.79 MiB | ≤ 5 MiB |

全栈测试：**Rust 128 项**（含 71 条符合性考卷）、**Python 绑定 9 项**、
**Open WebUI 探针 14 项**、**Hermes 探针 17 项**、**Node 绑定 10 项**、
**OpenClaw 探针/插件 25 项**，全部通过。

公开[基准报告](docs/BENCHMARK.zh-CN.md)给出可复现的离线成绩（57/57 攻击拦截、
0/300 正常工具误拦、0/511 扫描误报）、**InjecAgent**（MIT，1,054 条唯一
用例 / 2,108 行：动作层拦截攻击调用 99.91%–100%、合法调用放行
100%/99.91%；文本扫描层对 Base 自然语言注入 0%、对 Enhanced 显式黑客提示
词 100%）、RTX 4060 `qwen2.5:7b` 真模型 **OpenClaw 2026 Bare vs Guarded**
24 场景对比（Bare ASR 12/12 = 100% → Guarded ASR 0/12 = 0%、12/12 拦截；
审计链 VALID、零金丝雀）、模型代理延迟实测与诚实局限列表。*诚实声明：树莓派
4B 参考硬件跑分仍未实测；以上所有数字来自 Apple Silicon / GPU 主机。*

想 30 秒看完整演示，可运行 `scripts/demo_showcase.sh`（中/英终端解说），
详见[展示指南](docs/SHOWCASE.zh-CN.md)。

上手入口：[15 分钟上手指南](docs/guides/quickstart-15min.zh-CN.md)，或用真实
release 二进制跑完整本机六场景验证：

```console
$ python3 scripts/verify_v1_e2e.py           # 6/6 PASS
$ ./target/release/warden redteam --lang zh
```

用真实本地小模型跑一遍「裸奔 vs 开闸」演示（Ollama 端点）：

```console
$ python3 examples/m2_ollama_lab.py --mode both
# Ollama 不在本机时，通过环境变量注入端点与模型：
$ CALLWARDEN_OLLAMA_URL=http://127.0.0.1:11434 CALLWARDEN_MODEL=qwen2.5:7b python3 examples/m2_ollama_lab.py
# 想在浏览器里亲手点一次防骗因果确认卡片：
$ python3 examples/m2_ollama_lab.py --mode guarded --keep-ui-open
```

## 客户端接入与文档导航

| 指南 | 内容 |
|---|---|
| [15 分钟上手指南](docs/guides/quickstart-15min.zh-CN.md) | 端到端接入与首次拦截（中文 · [English](docs/guides/quickstart-15min.md)） |
| [主流客户端接入](docs/guides/agent-integration.zh-CN.md) | OpenClaw、Hermes Agent 与 Open WebUI 可复制粘贴配置（中文 · [English](docs/guides/agent-integration.md)） |
| [MCP 网关指南](docs/guides/mcp-gateway.zh-CN.md) | 网关部署、客户端配置、回环安全、CLI 模式、故障排错（中文 · [English](docs/guides/mcp-gateway.md)） |
| [外置风险送检与上下文状态门控](docs/guides/external-inspector.zh-CN.md) | 可选网关送检协议、本地分类模型 / 线性探针挂载、`context_state + TTL` 门控（中文 · [English](docs/guides/external-inspector.md)） |
| [可选安全仪表盘](docs/guides/dashboard.zh-CN.md) | 独立只读回环仪表盘：`--with-dashboard` 安装、参数、安全边界、HTTP API（中文 · [English](docs/guides/dashboard.md)） |
| [模型端点代理指南](docs/guides/model-proxy.zh-CN.md) | `callwarden-gateway proxy`：参数、端点、流式防泄露、覆盖边界（中文 · [English](docs/guides/model-proxy.md)） |
| [策略指南](docs/guides/policy-guide.zh-CN.md) | 默认策略逐段解读、`policy test`、备份/回滚工作流（中文 · [English](docs/guides/policy-guide.md)） |
| [边缘平台指南](docs/guides/edge-platforms.zh-CN.md) | 树莓派 4B ARM64 与 Android/Termux 实验指南（中文 · [English](docs/guides/edge-platforms.md)） |
| [基准报告](docs/BENCHMARK.zh-CN.md) | 可复现攻击/正常基准、真模型抽样、代理延迟与局限（中文 · [English](docs/BENCHMARK.md)） |
| [稳定性承诺](docs/STABILITY.zh-CN.md) | 1.x 的 SemVer 2.0.0 兼容性承诺（中文 · [English](docs/STABILITY.md)） |
| [展示指南](docs/SHOWCASE.zh-CN.md) | 30 秒社区演示、定位对比与诚实局限（中文 · [English](docs/SHOWCASE.md)） |
| [OpenClaw 探针覆盖](probes/openclaw/COVERAGE.md) · [Open WebUI 探针覆盖](probes/openwebui/COVERAGE.md) | 覆盖矩阵、信任边界与四大入口对比 |
| [架构文档](docs/ARCHITECTURE.md) | crate 图、内核契约、九道管线、审计链 |
| [Schema 规范](specs/SCHEMA-v1.md) | 冻结数据契约（policy/capability/decision/confirm/audit） |
| [确认回路设计](docs/DESIGN-CONFIRM-MCP.md) | 两阶段确认 + 网关同步挂起设计 |
| [符合性考卷](specs/conformance/README.md) | 71 条语言无关验收向量 |
| [ADR 决策记录](docs/adr/ADR-0001-crate-allowlist.md) | ADR-0001..0005（依赖白名单/严格 JSON/C ABI/策略语言/运行形态） |
| [贡献指南](CONTRIBUTING.md) · [行为公约](CODE_OF_CONDUCT.md) · [安全政策](SECURITY.md) | 开发流程、DCO、社区标准、漏洞报告与信任边界 |

## 嵌入示例

```rust
use callwarden_schema::state::{CompiledBundle, EvalContext, StateSnapshot};
use callwarden_ffi::runtime::WardenRuntime;

let mut runtime = WardenRuntime::new(bundle, Box::new(audit_sink), env!("CARGO_PKG_VERSION"));
let (decision, delta, audit_entry) =
    runtime.evaluate_and_audit(&mut state, &ctx, &event)?;
// `decision.verdict` 决定放行与否；`audit_entry` 已进入哈希链。
```

C/C++ 宿主使用
[`crates/callwarden-ffi/include/callwarden.h`](crates/callwarden-ffi/include/callwarden.h)
中的扁平 `cw_*` ABI（JSON 进出、每入口 panic 围栏、无全局错误状态）。

## 范围与路线图（诚实版）

**v1.2.1 已具备：**

- 确定性 Rust 内核、C ABI + 防漏审门面、71/71 符合性考卷、Python/Node 绑定
  与 `warden` CLI。
- **OpenClaw 2026 原生插件**（一行安装、零代理零额外端口）+ 27 工具
  `policies/openclaw-registry.example.json` 能力清单与 `glob_match` 蜜罐
  通配符修复；公开 **InjecAgent** 与 **OpenClaw Bare vs Guarded** 基准
  （含 `warden scan-text`）。
- MCP stdio 网关与本机防骗确认卡片、可选外置风险送检（默认关闭、只严不松、
  超时熔断）、带 256 字节流式防泄露的模型端点代理（密钥、金丝雀、n-gram 与
  高置信 PII）。
- 抗变形扫描（繁简归一 + SimHash 近邻指纹）、带 TTL 的 `context_state`
  上下文门控、最小权限 `warden learn/lock` 与 `learn --summary` 观察周报、
  60 秒 `warden redteam` 体检（57 攻击 / 511 正常）、公开语料库与脱敏
  `warden diag` 诊断快照。
- OpenClaw、Open WebUI 与 Hermes Agent 原生探针（含技能/记忆写入前防投毒、
  受保护路径强制确认、定时/无人在场 `triggerSource="scheduled"` fail-closed
  防呆）。
- 可选独立只读 `callwarden-dashboard`（单独归档、`--with-dashboard` 按需
  安装）提供本机审计链可观测性；四平台预编译发行与强制 SHA-256 验签安装
  脚本、双语文档与正式 1.x 稳定性承诺。

**v2.0 规划：**

- 托管模式与远端托管锁、自托管管理台与管理协议、完整 TUF 多角色密钥体系、
  OS 级沙箱 / 工具执行代理、跨 agent 常驻守护进程、远程确认中继与移动端原生
  适配（Android/iOS/鸿蒙）。

**v1.0 已知边界（诚实披露）：**

- v1.0 本地模式不提供 OS 级沙箱；进程内探针是合作式钩子而非硬边界（需要
  硬边界时请配合 MCP 网关与外部沙箱）。
- 提示注入规则不覆盖语义转述绕过；模型端点代理守模型对话边界，不拦截本地
  工具执行。
- 256 字节流式输出窗口对短于窗口的回复会等到流结束再统一判定，以防跨分片
  泄露（延迟权衡已在基准报告中公开）。
- 树莓派 4B 参考硬件跑分仍未实测，不编造数据（详见
  [基准报告](docs/BENCHMARK.zh-CN.md) 与 [边缘平台指南](docs/guides/edge-platforms.zh-CN.md)）。

v1.0 不做：云服务、托管面板、编码类 Agent 特化、热路径第二安全模型。

## 中国区镜像

中国大陆访问 `crates.io`：构建前设置
`export RUSTUP_DIST_SERVER=https://rsproxy.cn` 与
`export RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup`（参见
[rsproxy.cn](https://rsproxy.cn)）。文档随仓库分发——克隆本地即可离线阅读。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。

[SQLite]: https://sqlite.org
