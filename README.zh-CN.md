<div align="center">

# CallWarden

**面向端侧本地小模型 Agent 的确定性动作层安全闸门内核。**
毫秒级判定 · 零云端 · 热路径零第二模型 · 完全离线可用。

[![CI](https://img.shields.io/github/actions/workflow/status/m6ack/callwarden/ci.yml?branch=main&label=CI)](https://github.com/m6ack/callwarden/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.101%2B-orange.svg)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/m6ack/callwarden/releases)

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

**三大差异化特色：**

| | 特色 | 做什么 |
|---|---|---|
| 🛡️ | **防骗因果确认卡片** | 需要确认时，卡片不只问"同意吗"——直接亮出因果链："2 步之前，经 Web 通道的不可信输入进入了本会话 → 即将执行敏感操作 `file_delete`"。盲目批准式钓鱼失去生存土壤。 |
| 🔒 | **观察自动学习生成最小权限防盗门** | `warden learn` 观察真实流量、自动起草最小 allow 策略，`warden lock` 一键生效——闸门收紧到你的工作流恰好需要的程度。 |
| ⏱️ | **60 秒本地 AI 安全体检** | `warden redteam` 用内置攻击语料对你的 agent + 闸门组合做体检并出报告，无需实验室环境。 |

## 30 秒看懂架构

四个零 I/O 核心 crate（无文件系统、无网络、无时钟、无随机数、无 `unsafe`）
汇入单条确定性管线；时间与随机数作为纯数据传入。壳层（C ABI 宿主、MCP
网关、`warden` CLI、Python/Node 绑定）通过防漏审的 `WardenRuntime` 门面
包装内核——**未经审计的 Allow 永远不会交付**。

```mermaid
flowchart LR
    subgraph Shells [宿主壳层 —— I/O 只在这里]
        GW[MCP 网关<br/>M2] & PX[模型端点代理<br/>M3] & CLI[warden CLI<br/>M2/M3] & PY[Python/Node<br/>绑定 M2/M3]
    end
    subgraph Facade [WardenRuntime —— 防漏审门面]
        F[evaluate ⚙ CAS 应用 ⚙ 审计 ⚙ 进链]
    end
    subgraph Core [确定性核心 —— 零 I/O]
        S[callwarden-schema<br/>类型 · 严格 JSON · 校验器]
        C[callwarden-core<br/>九道只紧不松管线]
        A[callwarden-audit<br/>哈希链 · 滚动锚点 · 回放]
        SC[callwarden-scan<br/>有界解码 · GW-017]
    end
    GW & PX & CLI & PY --> F
    F --> C
    S --> C
    C --> A
    SC --> C
    F -- 审计哈希链 --> DB[(只增不改<br/>审计存储)]
```

九道管线**只紧不松**——每道关只能把判定改严，不能放宽：严格 JSON 解析 →
规范化 → 注册表 → 参数校验 → 危险命令模式 → 蜜罐绊线 → 污点水位 → 序列
规则 → 跨层策略合并（冻结三态格：`deny > confirm > allow`，仅 confirm 不构成授权）。

## 安装（v1.0.0）

四个 1.0 目标（`aarch64-apple-darwin`、`x86_64-unknown-linux-gnu`、
`aarch64-unknown-linux-gnu`、`x86_64-pc-windows-msvc`）的预编译包发布在
[GitHub Releases](https://github.com/m6ack/callwarden/releases)，命名统一为
`callwarden-<tag>-<target>.{tar.gz,zip}`，并附 `SHA256SUMS.txt`。包内含
`bin/warden`、`bin/callwarden-gateway`、FFI 动态库、默认策略、`LICENSE` 与
`README.md`。

一键安装（**强制 SHA-256 校验**：缺条目或篡改 1 字节即中止，不写入任何文件）：

```console
# macOS arm64 / Linux x86_64 或 arm64（默认安装到 ~/.local，可用 --prefix 覆盖）
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.0.0
$ export PATH="$HOME/.local/bin:$PATH"

# Windows x64（PowerShell 5.1+ / 7+）
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.0.0"
```

离线/内网环境请自行下载压缩包与 `SHA256SUMS.txt`，再用
`--from-local <archive> --checksums SHA256SUMS.txt`（`scripts/install.sh` 或
`scripts/install.ps1 -FromLocal ... -Checksums ...`）安装。也可手动核验：
`sha256sum --ignore-missing -c SHA256SUMS.txt`。

## 30 秒立即体验（源码构建）

需要 Rust 1.101+（`rustup` 一行命令）。检出后全程离线。

```console
$ cargo test --workspace          # 全工作区测试，含 55 条符合性考卷
...
conformance exam: 55/55 green across 6 suite files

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

**实测性能与体积**（Apple Silicon，release 构建）：

| 基准 | 中位耗时 | 预算（NR-PERF-03） |
|---|---|---|
| 内核判定，1KB 参数 | 14.6 µs | P99 ≤ 2 ms |
| 内核判定，8KB 参数 | 96.3 µs | P99 ≤ 2 ms |
| 门面判定 + 审计链，8KB | 160.8 µs | P99 ≤ 2 ms |
| C ABI JSON 全往返，8KB | 1.20 ms | P99 ≤ 2 ms |
| 动态库（strip 后） | 3.35 MiB | ≤ 5 MiB |

*诚实声明：以上为 Apple Silicon 主机实测；树莓派 4B 参考硬件跑分仍未实测，
是尚未补齐的诚实缺口，详见 [docs/BENCHMARK-M3.zh-CN.md](docs/BENCHMARK-M3.zh-CN.md)。*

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

## 组件（v1.0.0 已就绪）

### M4 分发与文档

| 组件 | 路径 | 作用 |
|---|---|---|
| 发布工作流 | [`.github/workflows/release.yml`](.github/workflows/release.yml) | 构建并打包四个目标（`callwarden-<tag>-<target>.{tar.gz,zip}`）、汇总 `SHA256SUMS.txt`；tag 推送自动发布 GitHub Release（手动运行仅上传 artifact） |
| 安装与打包脚本 | [`scripts/install.sh`](scripts/install.sh)、[`scripts/install.ps1`](scripts/install.ps1)、[`scripts/package-release.sh`](scripts/package-release.sh) | 强制 SHA-256 校验的 Unix/Windows 一键与离线安装，以及本机可复现打包 |
| 客户端与边缘指南 | [`docs/guides/agent-integration.zh-CN.md`](docs/guides/agent-integration.zh-CN.md)、[`docs/guides/edge-platforms.zh-CN.md`](docs/guides/edge-platforms.zh-CN.md) | OpenClaw / Hermes Agent / Open WebUI 可粘贴接入配置；树莓派 4B / Termux 边缘指南（双语） |
| 双语文档门禁 | [`scripts/check_doc_parity.py`](scripts/check_doc_parity.py) | CI 强制中英成对、孤儿检测、非空与标题层级完整性校验 |
| 稳定性承诺 | [`docs/STABILITY.zh-CN.md`](docs/STABILITY.zh-CN.md) | 1.x 的 SemVer 2.0.0 公开契约承诺（Schema/原因码/C ABI/CLI 网关/审计链格式） |
| v1 全场景验证 | [`scripts/verify_v1_e2e.py`](scripts/verify_v1_e2e.py) | 面向真实 release 二进制的六大场景本机验证（网关、代理、学习锁定、体检、绑定/探针、打包安装与篡改拒绝） |

### M3 组件（已包含在 v1.0.0 中）

| 组件 | 路径 | 作用 |
|---|---|---|
| 模型端点代理 | [`crates/callwarden-gateway/src/proxy.rs`](crates/callwarden-gateway/src/proxy.rs)、[`docs/guides/model-proxy.zh-CN.md`](docs/guides/model-proxy.zh-CN.md) | 纯 `std` HTTP/1.1 回环代理，兼容 OpenAI/Ollama 端点：入站注入标记 `GW-017`、256 字节流式出站泄露拦截 `GW-018`、审计链 |
| 观察式最小权限 | `callwarden-gateway --observe-log`、`warden learn` / `warden lock` | 脱敏观察日志 → 最小 allow 策略草稿 → 差异预览、备份与原子锁定 |
| `warden redteam` + 语料 | [`crates/callwarden-cli/src/redteam.rs`](crates/callwarden-cli/src/redteam.rs)、[`benchmarks/`](benchmarks/README.md) | 100% dry-run 的 60 秒体检，覆盖 49 条攻击 + 505 条正常语料；可选真模型抽样 |
| Open WebUI 探针 | [`probes/openwebui/`](probes/openwebui/COVERAGE.md) | 零依赖 Python Filter 插件：`inlet` 注入/污点、`outlet` 密钥/金丝雀脱敏、`guard_tool_call` 调 Python 绑定、完整性基线、引擎不可用 fail-closed `GW-016` |
| 公开 M3 基准报告 | [`docs/BENCHMARK-M3.zh-CN.md`](docs/BENCHMARK-M3.zh-CN.md)（· [English](docs/BENCHMARK-M3.md)） | 可复现离线成绩、真模型 `qwen2.5:7b` 抽样、代理延迟增量、诚实局限披露 |

### M2 组件（已包含在 v1.0.0 中）

| 组件 | 路径 | 作用 |
|---|---|---|
| MCP 网关 | [`crates/callwarden-gateway/`](crates/callwarden-gateway/) | 透明 MCP stdio 代理、回环防骗因果确认卡片、防幽灵执行、JSONL 审计链 |
| `warden` CLI | [`crates/callwarden-cli/`](crates/callwarden-cli/) | `init`、`discover`、`policy validate/test/backup/rollback`、`status`、`replay`、`learn`/`lock`、`redteam`、高级 `eval-pipe` |
| 默认策略包 | [`policies/`](policies/) | 开箱个人助理 `policy-v1` + 7 工具示例能力清单 |
| Python 绑定 | [`bindings/python/`](bindings/python/README.md) | 零依赖 `ctypes` 封装冻结 `cw_*` ABI，≤15 行接入 |
| Node 绑定 | [`bindings/node/`](bindings/node/README.md) | 零依赖 ESM 绑定（默认本地 `eval-pipe` 管道，可选 `koffi` FFI 钩子） |
| OpenClaw 探针 | [`probes/openclaw/`](probes/openclaw/COVERAGE.md) | `beforeToolCall` / `afterToolResult` 钩子、技能/记忆完整性基线、诚实覆盖矩阵 |
| 手册与治理 | [`docs/guides/`](docs/guides/quickstart-15min.zh-CN.md)、[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | 15 分钟双语上手、网关/策略/模型代理指南、贡献者公约 v2.1 |
| 真模型实测脚本 | [`examples/m2_ollama_lab.py`](examples/m2_ollama_lab.py) | 零依赖 Ollama 工具调用实测：裸奔 vs 开闸对照、实时回环因果卡片、审计链核验 |

**`v1.0.0` 已就绪。** Apple Silicon 主机实测 release 产物体积：
`callwarden-gateway` 3.84 MiB、`warden` 4.77 MiB、`libcallwarden_ffi.dylib`
3.35 MiB。全栈测试：Rust 104 项（含 55 条符合性考卷）、Python 绑定 9 项、
Open WebUI 探针 9 项、Node 10 项、OpenClaw 6 项，全部通过。上手入口：
[15 分钟上手指南](docs/guides/quickstart-15min.zh-CN.md)，按客户端查看
[接入指南](docs/guides/agent-integration.zh-CN.md)，或跑完整本机六场景验证：

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli -p callwarden-ffi
$ python3 scripts/verify_v1_e2e.py           # 6/6 PASS
$ ./target/release/warden redteam --lang zh
```

用真实本地小模型跑一遍「裸奔 vs 开闸」实测脚本（实测环境：Apple Silicon
主机 + Ollama 提供的 `qwen2.5:7b` 模型）：

```console
$ cargo build --release -p callwarden-gateway -p callwarden-cli
$ python3 examples/m2_ollama_lab.py --mode both
# Ollama 不在本机时，通过环境变量注入你的端点与模型：
$ CALLWARDEN_OLLAMA_URL=http://127.0.0.1:11434 CALLWARDEN_MODEL=qwen2.5:7b python3 examples/m2_ollama_lab.py
# 想亲手在浏览器里点一次防骗因果确认卡片：
$ python3 examples/m2_ollama_lab.py --mode guarded --keep-ui-open
```

## 范围与路线图（诚实版）

- **M1 —— 已发布 ✅**：确定性核心（schema/core/audit/scan）、C ABI +
  防漏审门面、55 条语言无关符合性考卷、性能跑分。
- **M2 —— `v0.2.0-m2` 已就绪 ✅**：MCP 网关（存量 MCP 客户端零改动接入）、
  本机确认网页、`warden` CLI + 默认策略包、Python/Node 绑定、OpenClaw 探针、
  15 分钟手册、Ollama 真模型实测脚本。
- **M3 —— `v0.3.0-m3` 已发布 ✅**：模型端点代理（256 字节流式防泄露）、
  观察自动学习 `warden learn/lock`、`warden redteam` + 公开攻击/正常语料与
  M3 基准报告、Open WebUI 探针。
- **M4 —— `v1.0.0` 已就绪 ✅**：四平台预编译发布工作流、强制 SHA-256 校验的
  一键/离线安装脚本、OpenClaw / Hermes Agent / Open WebUI 接入指南与边缘平台
  指南、全量双语文档对齐门禁、1.x 稳定性承诺与六场景端到端验证脚本。
- **v1.0 已知范围边界**：托管模式、管理台、TUF 完整密钥体系、OS 沙箱 / 工具
  执行代理、跨 agent 常驻守护与移动端原生适配属于 v2.0；进程内探针是合作式
  钩子而非硬边界（`FR-GATE-13`）；提示注入规则不覆盖语义转述绕过；树莓派 4B
  真机跑分仍未实测。详见 [BENCHMARK-M3](docs/BENCHMARK-M3.zh-CN.md)、
  [各探针 COVERAGE 矩阵](probes/openwebui/COVERAGE.md) 与
  [边缘平台指南](docs/guides/edge-platforms.zh-CN.md)。
- **v2.0**：托管模式 + 管理台、TUF、OS 沙箱、物理设备 Agent。
- **后续 / v1.x**：文档站、每探针评测表、诊断包导出与定时任务触发挂载。

v1.0 不做：云服务、托管面板、编码类 Agent 特化、热路径第二安全模型。

## 文档索引

| 文档 | 内容 |
|---|---|
| [docs/guides/quickstart-15min.zh-CN.md](docs/guides/quickstart-15min.zh-CN.md) | 15 分钟端到端上手指南（中文 · [English](docs/guides/quickstart-15min.md)） |
| [docs/guides/mcp-gateway.zh-CN.md](docs/guides/mcp-gateway.zh-CN.md) | 网关部署、客户端配置、回环安全、CLI 模式、故障排错（中文 · [English](docs/guides/mcp-gateway.md)） |
| [docs/guides/policy-guide.zh-CN.md](docs/guides/policy-guide.zh-CN.md) | 默认策略逐段解读、`policy test`、备份/回滚工作流（中文 · [English](docs/guides/policy-guide.md)） |
| [docs/guides/model-proxy.zh-CN.md](docs/guides/model-proxy.zh-CN.md) | OpenAI/Ollama 模型端点代理：参数、端点、流式防泄露、覆盖边界（中文 · [English](docs/guides/model-proxy.md)） |
| [docs/guides/agent-integration.zh-CN.md](docs/guides/agent-integration.zh-CN.md) | OpenClaw、Hermes Agent、Open WebUI 可复制粘贴接入配置（中文 · [English](docs/guides/agent-integration.md)） |
| [docs/guides/edge-platforms.zh-CN.md](docs/guides/edge-platforms.zh-CN.md) | 树莓派 4B ARM64 与 Android/Termux 实验指南（中文 · [English](docs/guides/edge-platforms.md)） |
| [docs/STABILITY.zh-CN.md](docs/STABILITY.zh-CN.md) | 1.x 的 SemVer 2.0.0 兼容性承诺（中文 · [English](docs/STABILITY.md)） |
| [docs/BENCHMARK-M3.zh-CN.md](docs/BENCHMARK-M3.zh-CN.md) | M3 公开攻击/正常基准、真模型抽样、代理延迟与诚实局限（中文 · [English](docs/BENCHMARK-M3.md)） |
| [bindings/python/](bindings/python/README.md) · [bindings/node/](bindings/node/README.md) | 零依赖 Python / Node 绑定（≤15 行） |
| [probes/openclaw/COVERAGE.md](probes/openclaw/COVERAGE.md) | OpenClaw 探针覆盖矩阵与信任边界 |
| [probes/openwebui/COVERAGE.md](probes/openwebui/COVERAGE.md) | Open WebUI 探针覆盖矩阵、信任边界与四大入口对比 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | crate 图、内核契约、九道管线、审计链 |
| [specs/SCHEMA-v1.md](specs/SCHEMA-v1.md) | 冻结数据契约（policy/capability/decision/confirm/audit） |
| [docs/DESIGN-CONFIRM-MCP.md](docs/DESIGN-CONFIRM-MCP.md) | 两阶段确认 + 网关同步挂起设计 |
| [specs/conformance/](specs/conformance/README.md) | 55 条语言无关符合性考卷 |
| [docs/adr/](docs/adr/ADR-0001-crate-allowlist.md) | ADR-0001..0005（白名单/严格 JSON/C ABI/策略语言/运行形态） |
| [docs/REQUIREMENTS-zh.md](docs/REQUIREMENTS-zh.md) | 需求基线 v1.2.5（中文，封存正文 + 修订记录） |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 开发流程、DCO、底线清单、语言绑定与探针贡献路径 |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | 贡献者公约 v2.1 |
| [SECURITY.md](SECURITY.md) | 漏洞报告与信任边界 |

## 中国区镜像

中国大陆访问 `crates.io`：构建前设置
`export RUSTUP_DIST_SERVER=https://rsproxy.cn` 与
`export RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup`（参见
[rsproxy.cn](https://rsproxy.cn)）。文档随仓库分发——克隆本地即可离线阅读。

## 许可证

Apache-2.0 —— 见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。

[SQLite]: https://sqlite.org
