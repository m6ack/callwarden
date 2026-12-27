# CallWarden — 端侧 Agent 安全闸门内核

**An embeddable, deterministic security kernel for local-small-model agents.**

模型只能提议，执行前的每一道关由确定性规则把守：工具最小权限 · 提示注入降噪 · 人工确认回路 · 哈希链审计。不依赖云端，不依赖第二个模型，毫秒级决策，离线可用。

> 🚧 **Status: design phase (v1.2.1 requirements frozen).** 需求基线已冻结，架构骨架评审中，M1 编码未开始。API unstable。

## 为什么

本地小模型分不清「指令」和「数据」：一段网页文本、一封邮件、一个被篡改的技能文件，都可能让 agent 去执行危险操作。CallWarden 把安全控制做在**执行层**——模型之外、工具之前的必经之路上，用确定性规则给出可审计的裁决。不靠模型自觉，不靠云端裁判。

## 形态

| 形态 | 说明 |
|---|---|
| 进程内库 | Rust 核心（C ABI）+ Python / Node 绑定 + 原生探针（首个：OpenClaw） |
| 独立网关 | MCP 网关（任意 MCP 客户端零改造接入，v1.0 主入口）+ 模型端点代理（M3） |

每个工具调用经过九道确定性检查：严格解析 → 归一化 → 工具注册表 → 参数校验 → 危险命令 → 污染水位 → 序列规则 → 诱饵资源 → 策略四维与预算；裁决为放行 / 拦截（带原因码）/ 需人工确认（一次性令牌，绑定调用指纹）。每个裁决都进哈希链审计，篡改可检测，支持回放。

## 仓库布局

| 路径 | 内容 |
|---|---|
| `crates/callwarden-schema` | 数据类型、策略校验、原因码注册表（零 I/O） |
| `crates/callwarden-core` | 判定管线（零 I/O、零时钟） |
| `crates/callwarden-audit` | 哈希链审计、回放 |
| `crates/callwarden-scan` | 输入降噪层（归一化、有界解码、线性正则） |
| `crates/callwarden-ffi` | C ABI |
| `crates/callwarden-gateway` | MCP 网关（独立可执行） |
| `crates/callwarden-cli` | 命令行（status / discover / policy test / replay） |
| `docs/` | 需求基线、架构、ADR |
| `specs/` | 策略 Schema、探针契约、符合性测试向量 |

## 路线图

- **M1** 策略内核 + 符合性测试向量 + 树莓派 4B 真机基线（进程内判定 P99 ≤ 2 ms）
- **M2** 首个对外版本：绑定、本地 CLI、MCP 网关、OpenClaw 探针——个人玩家 15 分钟闭环
- **M3** 评测与多入口：模型端点代理、第二探针、公开攻防基准报告
- **M4** 稳定化与 1.0（安全审计、接口稳定承诺、四端预编译）
- **v2.0** 托管模式、管理台、TUF 完整体系、移动原生

文档：[需求规格说明书（v1.2.1，中文）](docs/REQUIREMENTS-zh.md) · 架构骨架与 ADR（`design/architecture-v1` 分支，评审中）

## 适用于 / 不适用于

适用于：本地个人助理 agent、端侧与家庭设备中枢、本地自托管对话平台的工具闸门与审计。
不适用于：编码类 agent（安全主防线是 OS / 容器沙箱）、云端工作流平台。通用协议（MCP）不设使用障碍，但官方不为这些场景提供探针与策略适配。完整边界见需求文档「非目标」。

## License

[Apache-2.0](LICENSE)
