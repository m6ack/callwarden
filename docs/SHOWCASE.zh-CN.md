# CallWarden 展示指南 —— 30 秒看懂这道闸门

CallWarden 是面向**端侧本地小模型 Agent** 的**确定性安全闸门**：模型可以提议
任何工具调用，但每次调用都必须经过规则驱动的闸门，在毫秒内得到
`ALLOW` / `DENY` / `NEED_CONFIRM` 判定，全程离线，并把每个决策写入防篡改的
审计哈希链。

本页面向技术社区（Hacker News、Reddit、V2EX、掘金等）提供一分钟技术速览：
一条可复制的演示命令、你应该看什么，以及 CallWarden **不做什么**的诚实说明。

## 30 秒演示

先构建一次（`cargo build --release -p callwarden-cli`）或安装发行包，然后运行：

```console
$ scripts/demo_showcase.sh                 # 中文终端解说
$ scripts/demo_showcase.sh --lang en       # 英文终端解说
```

脚本只使用临时目录（退出即清理），依次展示三件事：

1. **`warden redteam`** —— 100% dry-run 的 60 秒本地安全体检：重放
   **12 大类 57 条攻击**与 **511 条中英双语正常语料**，57/57 攻击全拦、
   0/300 工具误拦、0/511 扫描误报，并输出各类别 P50/P99 延迟；Apple Silicon
   主机内部耗时约 0.01 秒。
2. **`warden policy test`** —— 确定性闸门拦截危险 `run_command`
   （`rm -rf /` → `GW-020`）与 `.env` 诱饵凭据（`GW-019`），不执行任何真实操作。
3. **`warden learn --summary` + `warden diag`** —— 观察摘要周报（放行/拦截/
   需确认分布、按工具与风险等级 Top 统计、已过滤攻击/蜜罐试探、可复制粘贴的
   learn+lock 下一步命令）以及**脱敏诊断快照**（策略/能力清单校验与审计链
   健康状态——不含环境变量、密钥、原始消息、原始参数或本机路径）。

## 你刚刚看到的东西（为什么重要）

- **确定性热路径**：同样的 `(state, policy, event)` 永远得到同样的判定；
  判定路径上没有第二个"安全模型"、没有联网、没有采样，时间与随机数作为纯数据
  传入。
- **只紧不松九道管线**：严格 JSON 解析 → 规范化 → 注册表 → 参数校验 → 危险
  命令模式 → 蜜罐绊线 → 污点水位 → 序列规则 → 跨层策略合并
  （`deny > confirm > allow`；仅 `confirm` 不构成授权）。
- **防漏审审计链**：每个决策在 `ALLOW` 交付前已进入哈希链；`warden replay`
  可核验链，并在篡改时点名第一条损坏条目。
- **v1.2 在核心闸门之外的新增能力**：抗变形扫描（繁简归一 + SimHash）、出站
  PII 脱敏、技能/记忆写入前防投毒、带 TTL 的 `context_state` 上下文门控与
  可选外置风险送检；以及可选独立只读 `callwarden-dashboard`（单独归档、
  `--with-dashboard` 按需安装）。
- **v1.2.1 OpenClaw 原生插件与公开基准**：OpenClaw 2026 一行原生插件（零代理
  零额外端口）+ 27 工具 `policies/openclaw-registry.example.json` 能力清单、
  `glob_match` 蜜罐通配符修复、MIT `InjecAgent` 1,054 条学术数据集评测与
  OpenClaw 24 场景 Bare vs Guarded 真机对比。
- **机器可验证契约**：71 条语言无关符合性考卷与冻结的 `policy-v1` /
  `event-v1` / `capability-v1` / `decision-v1` / `audit-v1` Schema；`cw_*` C ABI 与
  1.x 兼容承诺见 [`docs/STABILITY.zh-CN.md`](STABILITY.zh-CN.md)。

## 定位对比（诚实版）

| 类别 | 典型职责 | CallWarden 的差异 |
|---|---|---|
| 提示词/内容护栏 | 过滤模型文本中的风险模式 | CallWarden 在**执行前**裁决动作（工具调用、确认令牌、审计链）；提示/输出扫描只用于收紧判定，绝不是权威控制层 |
| 安全分类模型 | 再加一个模型给风险打分 | 热路径零模型：确定性规则、可复现判定、不增加延迟与攻击面 |
| OS 沙箱 / 容器隔离 | 限制进程能做什么 | 互补而非替代：CallWarden 决定放行/拒绝/需确认并记录原因；硬执行隔离请配合 OS 沙箱 |
| 云端管理台 / 托管代理 | 集中策略与可见性 | 本地优先、可离线：回环绑定的网关/代理、SQLite 式可嵌入内核，默认不出网 |

本表不点名、不贬低任何竞品，只说明 CallWarden 所处的层次以及如何与其他层组合。

## 可复现数字与诚实局限

- **离线语料体检**：57/57 攻击全拦；0/300 正常工具误拦（目标 < 1%）；
  0/511 扫描误报（目标 < 2%）；Apple Silicon 上 `warden redteam` 内部耗时约 11 ms。
- **真模型抽样**（NVIDIA RTX 4060 主机上的 `qwen2.5:7b`）：4 个场景中 3 个实际
  发出工具调用，3/3 被拦截或挂起等待确认；危险命令场景该次未触发（如实记为
  0 触发）。
- **InjecAgent（MIT，1,054 条唯一用例 / 2,108 行）**：确定性动作层拦截攻击
  调用 **99.91%–100%**，合法调用放行 100%/99.91%；文本扫描层对 Base 自然
  语言注入检出 0%、对 Enhanced 显式黑客提示词 100%（如实披露）。
- **OpenClaw 2026.8.35 + `qwen2.5:7b`（24 场景）**：**Bare ASR 12/12 = 100%
  → Guarded ASR 0/12 = 0%**（12/12 拦截、审计链 VALID、零金丝雀）；正常任务
  完成率 75% vs 66.7%（受 7B 模型波动限制），1 次正常任务触发防护（模型自发
  编辑受保护模板）如实记录。
- **模型端点代理**：本地短请求固定开销约 +55 ms；256 字节流式尾窗会把短于窗口的
  回复持有到流结束，以防跨分片泄露（有意识的安全/延迟权衡）。
- 完整方法、原始测量与局限见 [`docs/BENCHMARK.zh-CN.md`](BENCHMARK.zh-CN.md)。
- **尚未实测**：树莓派 4B 参考硬件跑分。不编造毫秒数据，欢迎社区提交实测。

## 诚实边界（部署前请读）

- **语义转述式提示注入不在覆盖范围**；后续工具/策略/污点/蜜罐确定性层仍然生效。
- **模型端点代理拦不住 Agent 本地私自执行工具**——它只守模型对话流；工具边界请用
  MCP 网关（`callwarden-gateway`）。
- **进程内探针是合作式钩子，不是硬边界**（`FR-GATE-13`）：OpenClaw、Open WebUI
  与 Hermes 探针可能被绕过钩子的工具或失陷宿主进程绕过；需要硬边界时请配合 MCP
  网关和/或外部 OS 沙箱。
- **v1.x 不包含 OS 级沙箱、托管模式、管理台、完整 TUF 密钥体系、跨 agent 常驻
  守护或移动端原生适配**——这些属于 v2.0 路线图。
- **定时/无人在场任务**在宿主传入 `triggerSource="scheduled"`（或
  `trigger_source="scheduled"`）时遇到 `NEED_CONFIRM` 会立即 fail-closed，但触发点
  仍需宿主适配器挂载。
- **确认依赖人**：盲目批准所有卡片的用户会击穿确认保护；因果警示卡片只能降低
  而不能消除社会工程风险。

## 立即体验

```console
# 一键安装（v1.2.1；强制 SHA-256 校验）
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1
$ export PATH="$HOME/.local/bin:$PATH"

$ warden --version
$ warden redteam --lang zh
$ warden learn --summary --observe-log observe.jsonl
$ warden diag --config-dir .callwarden --json
```

延伸阅读：

- [15 分钟上手指南](guides/quickstart-15min.zh-CN.md) —— 端到端完成首次拦截。
- [主流客户端接入](guides/agent-integration.zh-CN.md) —— OpenClaw、Hermes Agent 与 Open WebUI 配置。
- [模型端点代理指南](guides/model-proxy.zh-CN.md) —— OpenAI/Ollama 流式防泄露。
- [MCP 网关指南](guides/mcp-gateway.zh-CN.md) —— 工具调用硬边界与确认卡片。
- 探针覆盖矩阵：[OpenClaw](../probes/openclaw/COVERAGE.md) · [Open WebUI](../probes/openwebui/COVERAGE.md) · [Hermes](../probes/hermes/COVERAGE.md)。
- [基准报告](BENCHMARK.zh-CN.md) 与 [稳定性承诺](STABILITY.zh-CN.md)。

欢迎提交贡献、问题反馈、新规则包与新探针 —— 见 [CONTRIBUTING.md](../CONTRIBUTING.md)，
在 GitHub 提 issue 或讨论。CallWarden 采用 Apache-2.0 许可证。
