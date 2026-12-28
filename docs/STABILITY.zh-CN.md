# 稳定性与兼容性承诺 —— CallWarden 1.x

CallWarden 的 `v1.x` 系列遵循 **[语义化版本 2.0.0](https://semver.org/lang/zh-CN/)**。
从 `v1.0.0` 起，下列公开契约在小版本之间保持向后兼容：新的 `1.x` 版本可以新增
可选字段、工具、命令、原因码或 C 符号，但不会删除既有契约，也不会改变其语义。

## 版本规则

- **MAJOR**：公开契约发生不兼容变更（保留给 `v2.x`）。
- **MINOR**：向后兼容的新增能力（新增可选字段、新原因码、新命令或 C 符号、
  新探针）。面向早期 `1.x` 编写的策略、能力登记表与审计日志在升级后仍然有效。
- **PATCH**：不改变契约的缺陷与安全修复。
- 按 `NR-COMP-01`，弃用功能至少提前一个小版本公告并附带迁移指引。

## v1.x 期间严格向后兼容的公开契约

| 契约 | 权威来源 | 1.x 期间承诺 |
|---|---|---|
| **Schema v1 JSON 格式** —— `policy-v1`、`event-v1`、`decision-v1`、`audit-v1`、`capability-v1` / 登记表信封 | [`specs/`](../specs/SCHEMA-v1.md) 与 `specs/*.schema.json` | 既有必填字段、类型与语义保持稳定，只允许新增可选字段。严格 JSON 规则（任意深度重复键、非有限数、非法 UTF-8 一律拒绝）继续强制。 |
| **原因码 `GW-001..GW-021`** | [`specs/reason-codes-v1.json`](../specs/reason-codes-v1.json) | 编号与语义只增不改：绝不重编号、不改变含义、不复用。新原因码使用下一个未占用的 `GW-0NN` 编号。 |
| **`cw_*` C ABI** | [`crates/callwarden-ffi/include/callwarden.h`](../crates/callwarden-ffi/include/callwarden.h) | 既有导出符号、参数顺序、所有权规则与整数错误码保持行为不变；允许新增符号。 |
| **核心 CLI 与网关接口** | `warden` 与 `callwarden-gateway` 二进制 | 核心 `warden` 子命令（`init`、`discover`、`policy validate/test/backup/rollback`、`status`、`replay`、`learn`、`lock`、`redteam`、`eval-pipe`）、`callwarden-gateway` 的 MCP stdio 模式与 `proxy` 模式、关键退出码（`0` 成功，`1` 校验/阻断/篡改/失败，`2` 参数错误）以及 `--json` 输出的键保持兼容。 |
| **JSONL 审计哈希链格式** | `audit-v1` Schema 与 `warden replay` | 审计条目 JSON 字段、规范化哈希链、截断锚点语义以及 `warden replay` 的核验行为，对任何早期 `1.x` 产生的日志仍可读取与验证。 |
| **默认策略与能力清单包** | `policies/` | 文件名与 policy/registry Schema 兼容性保持稳定；小版本可以收紧默认策略，但 L4 确认底线与八条不可关闭底线永不放宽。 |

## 不纳入 ABI 承诺（1.x 期间可能演进）

- **内部 Rust crate API** —— `callwarden-schema`、`callwarden-core`、
  `callwarden-audit`、`callwarden-scan`、`callwarden-gateway`、
  `callwarden-cli` 属于工作区内部实现 crate，其模块、函数、错误枚举与私有类型
  可能在小版本间调整。受冻结保护的公开契约是 `specs/`、`cw_*` C ABI 以及上述
  CLI/网关行为。
- **面向人类的 CLI 文本排版** —— 文案、列宽、颜色、进度提示与翻译可能在小版本
  间改进。脚本应消费 `--json` 输出或退出码，而不是人类可读文本。
- **内置确认网页外观** —— `127.0.0.1` 防骗确认卡片的 HTML/CSS/JS 视觉设计可能
  变化；属于契约的是其回环绑定、一次性口令、Host/Origin 校验与防骗语义，而非
  具体标记结构。
- **探针内部实现与实验性平台** —— OpenClaw 与 Open WebUI 探针的内部辅助模块、
  覆盖边界，以及 Android/Termux 实验构建步骤可能随宿主 API 演进；各探针行为以
  `probes/*/COVERAGE.md` 为准。
- **性能数字与基准结果** —— [`docs/BENCHMARK-M3.zh-CN.md`](BENCHMARK-M3.zh-CN.md)
  中的延迟、二进制体积与真模型数据是特定硬件上的实测值，不是契约保证；
  `docs/REQUIREMENTS-zh.md` 中的预算（如 NR-PERF-03）仍是目标值。

## 安全支持

安全修复覆盖最新的 `1.x` 小版本线。漏洞报告流程与支持版本表见
[`SECURITY.md`](../SECURITY.md)。
