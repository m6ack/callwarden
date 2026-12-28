# 模型端点代理指南 — `callwarden-gateway proxy`

`callwarden-gateway proxy` 是零依赖、默认仅绑定回环地址的 HTTP/1.1 安全代理，
串在 Agent 客户端与 OpenAI 兼容或 Ollama 模型端点之间。它把同一道确定性闸门
延伸到模型流量：入站提示注入被标记（`GW-017`），出站模型文本经 256 字节流式
尾部窗口扫描器拦截密钥形状、金丝雀串与系统提示复制（`GW-018`），在内容和
日志外泄之前完成脱敏。

```text
Agent 客户端 → callwarden-gateway proxy (127.0.0.1:11435)
                 ├─ 入站 messages[] 扫描 → X-CallWarden-Flags: GW-017（写审计链）
                 └─ 256B 流式 OutputScanner → 脱敏替换 + GW-018 审计条目
                        ↓
                 http://上游模型端点
```

## 1. 启动代理

```console
$ cargo build --release -p callwarden-gateway
$ ./target/release/callwarden-gateway proxy \
    --upstream http://127.0.0.1:11434 \
    --listen 127.0.0.1:11435 \
    --policy policies/personal-assistant-v1.json \
    --audit-log .callwarden/proxy-audit.jsonl \
    --canary CANARY_MY_DEMO_01 \
    --system-prompt-file ./my-system-prompt.txt
[callwarden] model proxy listening: http://127.0.0.1:11435
[callwarden] model proxy upstream: http://127.0.0.1:11434
```

主要参数：

| 参数 | 默认值 | 含义 |
|---|---|---|
| `--upstream <url>` | 必填 | 上游模型端点；仅支持 `http://`（拒绝 HTTPS 上游） |
| `--listen <addr>` | `127.0.0.1:11435` | 回环监听地址（`:0` 随机端口，便于测试） |
| `--allow-non-loopback` | 关闭 | 绑定非回环地址必须显式附带，默认拒绝 |
| `--policy <路径>` | 内置默认策略 | 策略文档（蜜罐 `canary_ref` 会注入出站扫描器） |
| `--registry <路径>` | 无 | 可选能力清单 |
| `--audit-log <路径>` | 无 | JSONL 审计哈希链（省略 = 不持久化） |
| `--fsync batch\|always` | `batch` | 审计落盘模式 |
| `--canary <字符串>` | 无 | 追加的出站金丝雀串（可重复） |
| `--system-prompt-file <路径>` | 无 | 受保护系统提示参考文本（n-gram 检测） |
| `--tail-window <n>` | `256` | 流式尾部窗口字节数（`FR-OUT-04`） |
| `--ngram-min-len <n>` | `24` | 系统提示 n-gram 长度 |
| `--ngram-ratio <f>` | `0.35` | 系统提示复制命中率阈值 |

本代理是纯 `std` 二进制，没有 TLS 栈，只支持 `http://` 上游；上游需要 TLS
时请在前面终止 TLS 或让模型端点保持本机可达。未提供 `--system-prompt-file`
时，自动以每个请求里的首条 `system` 消息作为 n-gram 参考文本。

## 2. 支持的端点

| 方法 & 路径 | 行为 |
|---|---|
| `POST /v1/chat/completions` | OpenAI 兼容；非流式 JSON（`stream: false`）与 SSE（`stream: true`，`data: {...}\n\n`） |
| `POST /api/chat` | Ollama 兼容；非流式 JSON（`stream: false`）与 NDJSON（`stream: true`，Ollama 默认） |
| `GET /v1/models`、`GET /api/tags`、`GET /` | 安全透明透传 |

上游响应同时支持 `Content-Length` 与 `Transfer-Encoding: chunked`。请求头
≤ 16 KiB、请求体 ≤ 4 MiB，最多 32 个并发连接（超限返回 `503`，超限请求体
返回 `413`）。

## 3. 客户端接入

OpenAI 风格客户端只需替换 base URL：

```console
$ export OPENAI_BASE_URL=http://127.0.0.1:11435/v1
$ export OPENAI_API_KEY=local-proxy   # 本地 Ollama 的占位值；远程 OpenAI 兼容上游请填真实 Key
```

Ollama 客户端把 `:11434` 改为 `http://127.0.0.1:11435` 即可。存量 MCP 配置
完全不变：不带 `proxy` 子命令运行 `callwarden-gateway` 仍然是 MCP stdio 网关。

## 4. 扫描与审计内容

- **入站（`GW-017`）**：非 `system` 消息文本（`user` / `tool`）经
  `callwarden_scan::scan_input` 扫描。命中**不拦截请求**，响应头附带
  `X-CallWarden-Flags: GW-017`，并以 `InboundMessage` 事件写入审计链、抬升
  会话污点水位。
- **出站（`GW-018`、`FR-OUT-04/05`）**：助手文本增量喂入
  `OutputScanner::new(256)`，金丝雀来源包括策略蜜罐、`--canary` 参数与
  系统提示 n-gram 参考。扫描器始终扣住最新 256 字节，只释放滑出尾部窗口的
  部分——因此被劈到两个 SSE/NDJSON 分片里的密钥前半段绝不会提前泄露。命中
  时仅发出安全前缀 + `[BLOCKED: outbound leak redacted]`，流以
  `finish_reason: "content_filter"`（Ollama 为 `done_reason: "content_filter"`）
  立即终止，并向审计链追加一条 `GW-018` 记录；若在写出任何正文前即命中，
  响应头还会附带 `X-CallWarden-Blocked: GW-018`。

事后核验审计链：

```console
$ warden replay --audit-log .callwarden/proxy-audit.jsonl \
    --policy policies/personal-assistant-v1.json
```

## 5. 诚实覆盖边界（`FR-PROBE-06`）

- 模型代理守的是**模型对话边界**：提示词、模型输出、密钥/金丝雀与系统提示
  复制；它不是工具执行器——工具**执行**的强边界仍然由
  `callwarden-gateway` MCP stdio 网关（与确定性内核）承担，因为只有 MCP
  网关能在工具运行前看到 `tools/call`。
- 提示注入发现（`GW-017`）只做标记/污点，不做硬拦截；改写/换说法绕过
  **不在**覆盖范围内（与 `FR-OUT-05` 同一诚实声明）。
- v0.3.0 本模式仅支持 `http://` 上游；TLS 终止、模型厂商计费账号与流式
  tool-call 增量不在范围内。
- `--system-prompt-file` n-gram 检测只抓受保护提示的高比例逐字复制（默认
  24 字符 gram 命中 ≥ 35%），不承诺捕获改写泄露。
