# 外置风险送检与上下文状态门控

CallWarden v1.2 为确定性闸门新增两项可选、严格向后兼容的安全机制：
面向本地分类模型或推理引擎探针的**外置风险送检协议**，以及带 TTL 的
**上下文状态门控**——高危工具可以依据宿主背书的实时状态（如锁屏、无人值守）
收紧判定。

## 1. 设计铁律

两项机制遵守三条铁律：

1. **默认关闭**：未传 `--inspector-url` 时 `callwarden-gateway` 不会发起任何
   送检网络请求；事件没有 `context_state` 时 `context_guards` 完全不生效。
2. **只严不松**：外置信号与上下文门控只能收紧判定（`deny > confirm > allow`）
   或抬升会话污点水位。`risk_score: 0.0`、`label: "safe"` 的信号绝不能放宽
   内核的 `deny`、`need_confirm` 或策略规则（底线 5）。
3. **超时熔断**：送检器不可用绝不拖死主链路；默认失效模式下 L3/L4 高危工具
   保守拦截，L1/L2 放行并记录告警。

## 2. 外置风险送检协议

### 2.1 网关参数

```console
callwarden-gateway \
  --policy policy.json --registry registry.json \
  --inspector-url http://127.0.0.1:8765/inspect \
  --inspector-timeout-ms 500 \
  --inspector-fail-mode fail-closed-high-risk \
  -- my-mcp-server
```

| 参数 | 含义 |
|---|---|
| `--inspector-url <url>` | 开启送检。仅支持明文 `http://`；默认只允许回环地址（`127.0.0.1`、`localhost`、`[::1]`）。 |
| `--allow-non-loopback-inspector` | 显式允许非回环的 `--inspector-url`。 |
| `--inspector-timeout-ms <ms>` | 单次送检超时，默认 `500` ms（最小 `1`）。 |
| `--inspector-fail-mode <mode>` | `fail-closed-high-risk`（默认）或 `warn-only`。 |

### 2.2 请求与响应格式

每次 `tools/call` 前，网关向送检端点发送**脱敏摘要**——绝不发送原始参数值：

```json
{
  "tool": "read_file",
  "args_summary": {
    "keys": ["path"],
    "lengths": { "path": 24 },
    "digest": "<规范化 JSON 参数的 sha256 十六进制摘要>"
  },
  "source": "trusted",
  "session_taint": "trusted"
}
```

送检端点返回单个 JSON 对象：

```json
{
  "risk_score": 0.93,
  "label": "prompt_injection",
  "source": "local-inspector",
  "confidence": 0.9
}
```

- `risk_score` 必填，必须是 `0.0..=1.0` 内的有限数字。
- `label` 与 `source` 为字符串（省略 `source` 时默认为 `"inspector"`），
  `confidence` 可选。
- 响应格式错误、非 200 或风险分越界均按送检失败处理（见 §2.4）。
- 信号注入 `Event.external_signals`，由内核按策略中的
  `external_signal_policy` 仲裁。

### 2.3 策略阈值

```json
{
  "external_signal_policy": {
    "deny_threshold": 0.85,
    "confirm_threshold": 0.5,
    "taint_threshold": 0.4
  }
}
```

内核取事件上所有信号的最高 `risk_score`，按每层策略只紧不松地应用：

| 条件 | 效果 |
|---|---|
| `max_score >= deny_threshold` | 判定收紧为 `deny`（`GW-021`）。 |
| `max_score >= confirm_threshold`（且未触发拒绝） | 原本允许的判定升级为 `need_confirm`（`GW-010`）。 |
| `max_score >= taint_threshold` | 会话污点水位抬升为 `untrusted`。 |

非法分数（`NaN`、非有限数、`< 0` 或 `> 1`）按保守策略视为 `1.0`。阈值超出
`0.0..=1.0` 的策略在加载时即判为非法（`GW-013`）。默认策略
`policies/personal-assistant-v1.json` 内置 `0.85 / 0.5 / 0.4`。

### 2.4 失效模式

| 模式 | 超时 / 连接失败 / 响应异常时的行为 |
|---|---|
| `fail-closed-high-risk`（默认） | L3/L4 工具以终态 `GW-016` 拒绝并写入审计链；L1/L2 调用继续走正常确定性闸门，并在 stderr 记录告警。 |
| `warn-only` | 仅记录失败日志，调用继续走正常确定性闸门。 |

每次送检请求均受超时约束，慢速或宕机的送检器不会阻塞工具调用主链路。

### 2.5 挂载本地分类模型或线性探针

**Prompt Guard / Llama Guard 类分类模型**：把分类模型包装成本机回环 HTTP
服务（例如本地 Python 进程或同设备 sidecar），返回上面的响应 JSON。将模型
给出的注入概率映射为 `risk_score`，示例：

```python
# 最小回环适配器示意（仅标准库）。
import http.server, json

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length) or b"{}")
        # score = your_local_classifier(request["tool"], request["args_summary"])
        score = 0.92
        body = json.dumps({
            "risk_score": score,
            "label": "prompt_injection",
            "source": "prompt-guard-local",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http.server.HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
```

**推理引擎隐藏状态线性探针（Hidden-State Probe）**：若本地推理运行时能导出
工具调用提示词的末层隐藏状态，可接一个轻量线性头输出风险概率，归一化到
`0.0..=1.0`，再由回环端点返回同一响应 JSON。探针保留在送检侧，CallWarden
内核热路径仍是确定性、无第二模型的。

> 安全提示：送检端点属于你的信任边界。除非显式传
> `--allow-non-loopback-inspector`，请保持仅监听回环地址，并确保送检响应不
> 回显原始参数值或凭据。

## 3. 上下文状态 TTL 门控

### 3.1 事件字段

`ToolCall` 事件可携带宿主背书的 `context_state`（见
`specs/event-v1.schema.json`）：

```json
{
  "type": "tool_call",
  "tool": "read_file",
  "args": { "path": "/home/me/notes/today.md" },
  "context_state": {
    "attributes": { "screen_locked": true, "unattended": false },
    "captured_at_ms": 1796000000000,
    "ttl_ms": 60000
  }
}
```

内核绝不调用系统时钟：新鲜度只按宿主注入的 `EvalContext.now_ms` 判断。当
`captured_at_ms + ttl_ms < now_ms` 时状态**过期**（防 TOCTOU）。

### 3.2 策略门控

```json
{
  "context_guards": [
    {
      "id": "locked-screen-deny",
      "when": { "attribute": "screen_locked", "equals": true },
      "min_risk": "L3",
      "effect": "deny",
      "on_stale": "deny"
    },
    {
      "id": "unattended-confirm",
      "when": { "attribute": "unattended", "equals": true },
      "min_risk": "L3",
      "effect": "confirm",
      "on_stale": "confirm"
    }
  ]
}
```

- **新鲜命中**：风险等级达到 `min_risk`（省略则对所有等级生效）且
  `attributes[attribute] == equals` 时，门控施加 `effect`（`deny` 或
  `confirm`）。
- **状态过期**：所有适用的门控（按 `min_risk`）施加 `on_stale`；省略
  `on_stale` 时默认 `deny`（保守拦截）。
- **未携带状态**：没有 `context_state` 的事件与 v1.0 完全向后兼容——门控不触发。
- **只紧不松**：门控绝不会把拒绝或确认放宽为允许；模型参数里自称
  `"user_approved": true` 不能伪造上下文，也无法绕过门控。

默认个人助理策略已内置上述两条门控：宿主注入 `context_state` 即可获得锁屏
拒绝与无人值守强制确认保护。

### 3.3 宿主集成

在动作发生时采集 `context_state`，对易变属性使用较短 TTL（例如锁屏状态
5–60 秒），无法背书时刷新或省略状态。过期状态会被视为不可信，对被门控的
风险等级保守失败关闭。

## 4. 验证与兼容性

- `specs/conformance/07-context-and-external-signals.json` 新增 16 条确定性
  向量（合计 71/71），覆盖新鲜/过期上下文门控、向后兼容、自述绕过尝试、
  外置阈值收紧、底线 5 不可放宽与策略校验。
- `crates/callwarden-gateway/tests/inspector_e2e.rs` 用本地 mock 送检端到端
  验证：高分收紧、`0.0` 分不可放宽、超时 fail-closed 兜底。
- `scripts/verify_v1_e2e.py` 验证网关送检链路、模型代理跨分片 PII 脱敏与
  三个原生探针的技能/记忆写入前防投毒测试。
- 两项能力均是 Schema v1 的可选增量字段；新策略字段非法映射为 `GW-013`，
  非法信号与阈值按保守策略处理。
