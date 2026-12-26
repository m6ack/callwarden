# CallWarden — 端侧 Agent 安全闸门

**A security gate between LLM intent and tool execution.**
模型输出与工具执行之间的安全闸门：提示注入检测 · 工具最小权限 · 输出过滤 · 全量审计。

> 🚧 **Status: early development (v0.0.1).** API unstable. 核心闸门已可用，检测规则库正在扩充。

## Why

LLM agent 最大的风险不在「它会说什么」，在「它能让程序做什么」。模型只能提议，执行在外部程序里——所以安全控制应该做在执行层：每一次工具调用都过一道闸门。

CallWarden 是这道闸门的最小实现：

| 模块 | 做什么 | 对应风险 |
|---|---|---|
| 输入检测 | 对进入上下文的文本做注入模式扫描 | 提示注入 |
| 工具闸门 | 每次工具调用按白名单与策略校验，不通过即拒 | 越权调用 |
| 输出过滤 | 对模型生成物做落地前检查 | 数据泄露 |
| 审计链 | 每个决策追加进哈希链日志，篡改可检测 | 追溯与取证 |

## Quick Start

```python
from callwarden import Gate, Policy, ToolCall

policy = Policy(
    allowed_tools={"search", "get_weather"},
    sensitive_arg_keys={"password", "token", "secret"},
)
gate = Gate(policy)

decision = gate.evaluate(ToolCall(name="search", args={"q": "weather tomorrow"}))
if decision.allowed:
    result = do_search(**decision.call.args)   # 执行在你手里
else:
    print("拒绝：", decision.reason)

gate.audit.verify()   # 校验审计链完整性
```

> 注：`callwarden` 尚未发布到 PyPI，当前克隆仓库使用。

## Docs

- [设计说明（中文）](docs/DESIGN-zh.md)：威胁模型、四模块设计、决策流程。

## Roadmap

- [x] v0.0.1 策略闸门核心 + 哈希链审计 + 注入模式扫描基线
- [ ] v0.1 注入检测规则库扩充（中英双语、间接注入、编码变形）
- [ ] v0.2 agent 框架适配器（MCP 工具调用拦截）
- [ ] v0.3 输出过滤模块 + 审计链导出与核验工具

## 适用于

自研 agent 工具的运行时防护、agent 安全评估的对照实现、提示注入防护的教学演示。通用场景设计，不绑定任何业务领域。

## License

[MIT](LICENSE)
