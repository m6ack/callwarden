# 可选只读安全仪表盘

`callwarden-dashboard` 是面向 CallWarden 审计链与观察日志的**独立、可选、
只读**本机 Web 仪表盘。它**默认不安装**，也绝不会打进核心发布包：核心
`warden` 与 `callwarden-gateway` 二进制的体积与行为保持不变，核心代码也不
依赖仪表盘 crate。

## 1. 安装可选仪表盘

默认安装行为完全不变，只安装核心包。需要仪表盘时追加
`--with-dashboard`（PowerShell 为 `-WithDashboard`）。安装脚本会额外下载独立
的 `callwarden-dashboard-<tag>-<target>` 压缩包，使用同一份 `SHA256SUMS.txt`
强制校验 SHA-256，然后把 `bin/callwarden-dashboard` 安装到 `warden` 旁边。

```console
# macOS arm64 / Linux x86_64 或 arm64
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1 --with-dashboard

# Windows x64
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.2.1 -WithDashboard"
```

离线 / 内网环境使用本地归档安装：

```console
$ sh scripts/install.sh \
    --from-local dist/callwarden-v1.2.1-<target>.tar.gz \
    --with-dashboard \
    --from-local-dashboard dist/callwarden-dashboard-v1.2.1-<target>.tar.gz \
    --checksums dist/SHA256SUMS.txt \
    --prefix "$HOME/.local"
```

省略 `--from-local-dashboard` 时，安装脚本会在核心归档同目录查找同后缀的
`callwarden-dashboard-<后缀>` 归档。只传 `--from-local-dashboard` 而不传
`--with-dashboard` 会被拒绝。

## 2. 启动仪表盘

仪表盘在前台运行，只读取已有日志；按 Ctrl+C 退出。

```console
$ callwarden-dashboard \
    --audit ~/.local/share/callwarden/audit.jsonl \
    --observe ~/.local/share/callwarden/observe.jsonl \
    --bind 127.0.0.1:8788
```

| 参数 | 含义 |
|---|---|
| `--audit <path>` | 要可视化的 JSONL 审计链文件（必填，只读）。 |
| `--observe <path>` | 可选 JSONL 观察日志（由 `--observe-log` 生成），用于风险等级分布图。 |
| `--bind <addr:port>` | 回环监听地址，默认 `127.0.0.1:8788`；只接受 `127.0.0.1`、`::1`、`localhost`。 |
| `--version`, `-V` | 输出版本号。 |
| `--help`, `-h` | 输出帮助。 |

然后在本地浏览器打开 <http://127.0.0.1:8788/>。页面完全内嵌（内联 CSS/JS +
原生 SVG 图表），无 CDN、无任何外部资源，离线可用，支持中/英文一键切换。

## 3. 安全边界

仪表盘刻意保持极窄的攻击面：

- **仅本机回环。** 启动时拒绝任何非回环地址（`0.0.0.0`、`::`、局域网/公网
  IP、域名），不提供公网暴露开关。
- **只读 HTTP 接口。** 只提供 `GET /`、`GET /api/summary`、
  `GET /api/events?limit=N`；`POST`、`PUT`、`DELETE`、`PATCH` 等方法一律返回
  `405 Method Not Allowed` 并带 `Allow: GET`。
- **非常驻守护进程。** 只在前台运行，退出进程即停止（无后台服务、无自启）。
- **只展示脱敏数据。** 只聚合裁决结果、原因码、风险等级、标记、策略/条目
  哈希前缀、链健康状态以及审计日志里的参数**键名**；绝不读取或展示原始
  参数值、密钥与文件内容。
- **完全离线 UI。** 页面设置严格的 `Content-Security-Policy`，不加载任何
  外部脚本、样式、字体或图片。

> 仪表盘是本地可观测性辅助工具，不是面向多用户的加固控制台。请保持仅监听
> 回环地址，不要通过端口转发或反向代理对外暴露。

## 4. 展示内容

- **KPI 卡片**：总决策数、放行率、拦截数、需确认数，以及审计链完整性徽章
  （`VALID` / `BROKEN` + 最新链头短哈希）。
- **决策趋势**：按小时堆叠的 SVG 柱图（放行 / 拦截 / 需确认）。
- **原因码分布**：高频原因码（`GW-010`、`GW-017`、`GW-018`、`GW-019`、
  `GW-020`、`GW-021` 等）及次数与占比。
- **风险等级分布**：来自可选观察日志的 L1–L4 统计（审计条目本身不含风险
  等级）。
- **脱敏事件流**：最新审计条目，包含时间、裁决、原因码、标记、参数键名、
  规则版本与条目短哈希；支持按放行 / 拦截 / 需确认过滤，并支持手动刷新或每
  5 秒自动刷新。

`BROKEN` 徽章可能来自被篡改的条目（哈希链不匹配）、畸形 JSONL 行或无法读取
的审计文件；摘要会在可定位时报告首个失败下标。

## 5. HTTP API

`GET /api/summary` 返回聚合后的仪表盘数据：

```json
{
  "audit": {
    "path": "/home/me/.local/share/callwarden/audit.jsonl",
    "entries_total": 42,
    "malformed_lines": 0,
    "chain_status": "VALID",
    "broken_index": null,
    "latest_hash": "…64 位十六进制…",
    "read_error": null
  },
  "decisions": {
    "total": 42,
    "allow": 28,
    "allow_flagged": 1,
    "deny": 9,
    "need_confirm": 4,
    "allow_rate_percent": 69.0
  },
  "by_reason_code": { "GW-019": 3, "GW-021": 6 },
  "by_risk_level": { "L1": 12, "L2": 9, "L3": 14, "L4": 7, "unknown": 0 },
  "timeline": [
    {
      "bucket_start_ms": 1795999200000,
      "total": 42,
      "allow": 29,
      "deny": 9,
      "need_confirm": 4
    }
  ],
  "observe": {
    "present": true,
    "records": 42,
    "malformed_lines": 0,
    "read_error": null
  }
}
```

`GET /api/events?limit=100` 按最新优先返回脱敏条目（`limit` 限制在
`1..=500`）：

```json
{
  "limit": 100,
  "total": 42,
  "entries_total": 42,
  "malformed_lines": 0,
  "chain_status": "VALID",
  "broken_index": null,
  "read_error": null,
  "events": [
    {
      "index": 41,
      "ts_ms": 1796000000000,
      "decision": "deny",
      "reason_code": "GW-019",
      "flags": [],
      "rule_version": "reason-codes@1, policy@personal-assistant-v1#1",
      "policy_hash": "…12 位十六进制…",
      "params_mode": "summary",
      "param_keys": ["path"],
      "event_digest": "…12 位十六进制…",
      "hash": "…12 位十六进制…",
      "prev_hash": "…12 位十六进制…"
    }
  ]
}
```

## 6. 从源码构建与测试

```console
$ cargo build --release -p callwarden-dashboard
$ ./target/release/callwarden-dashboard --version
$ cargo test -p callwarden-dashboard
```

仪表盘复用工作区既有的 `serde` / `serde_json` 依赖与
`callwarden-schema` / `callwarden-audit`，未新增任何外部 crate。
