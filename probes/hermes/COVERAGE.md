# Hermes Agent Probe — Coverage & Trust Boundary / 覆盖矩阵与信任边界

**Requirement refs:** FR-PROBE-01, FR-PROBE-12, FR-SCAN-06, FR-OUT-01/03, FR-TRACE-02, FR-GATE-13.

This probe is a **zero-dependency Python 3.9+ native probe**
(`callwarden_hermes.py`) that mounts the CallWarden deterministic gate on
Hermes Agent's tool-call, tool-result, inbound-message and skill/memory
lifecycle. It contains no policy logic of its own; verdicts come from the
frozen `cw_*` C ABI through `bindings/python/`. This file is the honest
coverage matrix required for every agent probe (`FR-PROBE-01`).

## 1. Covered mount points / 已覆盖挂载点

| Mount point | Entry | What CallWarden sees / 覆盖内容 | Status |
|---|---|---|---|
| Tool call proposal | `CallWardenHermesProbe.before_tool_call(tool_name, args, *, source="user", trigger_source="interactive", session_id="default")` | Calls `bindings/python` `Session.evaluate_tool_call` (9-stage deterministic gate, host `realpath` facts). Returns a structured verdict with `blocked`, `verdict`, `reason_code`, `summary`, `how_to_fix`, `retry_budget=1`, `challenge_id`, `causal_warning`, `audit_entry`. `need_confirm` invokes `on_need_confirm` callback or fails closed; `trigger_source="scheduled"` (alias `triggerSource="scheduled"`) always fails closed immediately without waiting for a human. / 经 Python 绑定调用确定性内核判定工具调用；拒绝带原因码/说明/修复建议与重试上限；需确认走回调或默认阻断；定时无人在场触发直接 fail-closed。 | ✅ v1.0 |
| Tool result ingestion | `after_tool_result(tool_name, result_text, *, session_id=...)` | Scans and redacts secret shapes (`sk-`, `AKIA`, `ghp_`, PEM headers), planted policy canaries and high-confidence personal information (CN mobile numbers, checksum-valid 18-digit IDs) into `[BLOCKED: outbound leak redacted]` / `[BLOCKED: outbound PII redacted]` (`GW-018`), then records the result into the per-session state so leak findings lift the taint watermark. / 工具结果密钥、金丝雀与高置信手机号/身份证号脱敏并记 `GW-018`，同时抬升会话污点水位。 | ✅ v1.2 |
| Inbound message | `on_user_message(text, *, source="web", session_id=...)` | Scans non-system inbound text for high-signal injection patterns (`GW-017` family). Findings never block the message; they are recorded into the session as untrusted content so the taint watermark rises for subsequent sensitive tool calls. / 入站文本扫描提示注入并抬升会话污点水位（只收紧，不阻断消息）。 | ✅ v1.0 |
| Skill / memory integrity | `snapshot_integrity(paths)` / `verify_integrity(baseline)` | SHA-256 baseline over configured Hermes skills / memory files with normalized relative keys; drift is reported as `added` / `deleted` / `modified` and surfaces `blocked: true` with repair guidance (`FR-TRACE-02` style). / 技能与记忆文件哈希基线，发现新增/删除/修改三类漂移并给出修复指引。 | ✅ v1.0 |
| Skill/memory write-time pre-scan | `before_tool_call` on write tools (`write_note`, `edit_file`, `update_skill`, `save_memory`, …) | Configurable `protected_paths` (defaults: `MEMORY.md`, `AGENTS.md`, `SOUL.md`, `memory/`, `skills/`, `prompts/`) gate write targets: high-signal injection content in the proposed args is blocked immediately with `GW-017` (no write, no confirmation), clean content is forced to `need_confirm` (`GW-010`, fail-closed under `trigger_source="scheduled"`). Honest boundary: in-process — only writes routed through `before_tool_call` / `guard_tool` are seen. / 受保护路径写入前预扫描；仍受进程内边界限制。 | ✅ v1.2 |
| One-line tool mounting | `guard_tool(probe, tool_name)` decorator | Wraps a Hermes tool function; derives tool arguments from the call signature, evaluates `before_tool_call`, runs the function only when allowed, otherwise raises `HermesToolBlocked` carrying the structured verdict. / 装饰器包装工具函数，放行才执行，阻断抛结构化异常。 | ✅ v1.0 |
| Decision record | `before_tool_call` → `audit_entry` | Each allowed/denied decision returns the chained `audit_entry` object to the host. / 每次判定返回对应审计条目对象。 | ✅ returned per decision |
| JSONL audit persistence | — | The Python `ctypes` binding wraps the in-memory `cw_*` ABI and does not own a JSONL sink file; persisting the hash chain to disk is done by `warden eval-pipe --audit-log` (Node) or `callwarden-gateway` / `callwarden-gateway proxy` (Rust). / Python 绑定不直接写 JSONL 审计文件；持久化需经 `warden eval-pipe`、网关或模型代理。 | ⚠️ not mounted here |

## 2. Not covered yet / 未覆盖与诚实局限

| Surface | Why not covered | Path forward |
|---|---|---|
| Hard execution boundary | The probe runs **inside** the Hermes Python process; a tool plugin that never calls `before_tool_call` / `guard_tool`, or arbitrary code execution inside the agent host, bypasses the probe. / 探针运行在 Agent 进程内，未接入钩子的工具或宿主任意代码可绕过。 | Wrap tools with `callwarden-gateway` MCP stdio proxy and/or an OS sandbox (`FR-GATE-13`) |
| Scheduled-task trigger hook | The probe supports the fail-closed `trigger_source` / `triggerSource="scheduled"` path, but the **host must call** `before_tool_call(..., trigger_source="scheduled")` from its scheduler; the probe does not poll or discover Hermes background jobs. / 探针支持定时无人在场 fail-closed 分支，但宿主调度器必须显式传入 `trigger_source="scheduled"`，探针不主动发现后台任务。 | Hermes scheduler integration / host adapter |
| System-prompt n-gram leak detection | This lightweight probe focuses on secret shapes and planted canaries (`GW-018` key/canary rules). Verbose system-prompt copying is caught by the Rust model-endpoint proxy's 256-byte streaming `OutputScanner` (`FR-OUT-05`). / 轻量探针不做系统提示 n-gram 检测。 | Use `callwarden-gateway proxy` in front of the model |
| Paraphrase prompt-injection evasion | The Python scanner mirrors the compact high-signal core rules; paraphrased instructions are not detected (`FR-OUT-05` honesty statement). / 改写/换说法绕过不在覆盖范围。 | Community rule packs / future classifier |
| JSONL audit persistence / rolling anchors | Python `ctypes` binding has no persistent sink parameter; it returns audit entries to the host only. / 见上表。 | Run `warden eval-pipe --audit-log` or the Rust gateway/proxy |
| Resident integrity polling | `verify_integrity()` is callable at startup and on demand; the probe runs no background daemon (`ADR-0005`). / 需宿主调用，无常驻轮询。 | Host scheduler |
| Automatic Hermes tool wrapping | Hermes tools are arbitrary Python callables; the host must apply `guard_tool(...)` / call `before_tool_call` explicitly in its tool registry. / 需在工具注册表显式挂载 `guard_tool` 或调用 `before_tool_call`。 | Tool registry snippet in the integration guide |
| OS-level sandbox / shell isolation | Not provided by the probe. / 不提供系统级沙箱。 | External runtime (containers, seatbelt, AppArmor) |

## 3. Trust boundary (honest statement) / 信任边界诚实声明

**FR-GATE-13:** deterministic blocking is only enforceable at a boundary the
agent cannot bypass. This probe runs **in-process inside Hermes Agent**: if a
Hermes tool does not route its calls through `before_tool_call` / `guard_tool`,
or if the agent process is compromised, the probe cannot stop the action. The
probe is a strong ergonomic default for cooperative Hermes deployments,
**not** a hard security boundary. For a hard boundary, wrap the agent's MCP
tools with `callwarden-gateway` (MCP stdio proxy) and/or the model endpoint
with `callwarden-gateway proxy`, and run the host under an external OS
sandbox. / 本探针运行在 Hermes Agent 进程内；若 Tool 不经 `before_tool_call` /
`guard_tool` 或进程被攻陷，探针无法阻止动作。它是合作式部署的强默认，而非硬
安全边界；需要硬边界时请改用 MCP 网关 / 模型端点代理并配合外部运行时隔离。

Additional limitations / 其他诚实局限:

- `on_user_message` and `after_tool_result` scanning is pure Python: NFKC
  normalization + zero-width stripping + traditional→simplified folding + the
  compact high-signal rule set (same intent as `callwarden-scan`'s core
  rules); it does not claim parity with the Rust scanner's bounded decoder,
  SimHash near-neighbour fingerprints or heuristic rule packs. Write-time
  pre-scan is in-process and only sees writes routed through
  `before_tool_call` / `guard_tool`.
- Source labels (`user`, `web`, `file`, `tool`, `scheduled`, …) are mapped
  onto the core's three source tiers (`trusted` / `semi_trusted` /
  `untrusted`); unknown labels are conservatively treated as untrusted.
- The probe is **dry-run by construction** for tools: `before_tool_call`
  returns a verdict; executing or rejecting the underlying tool is the
  caller's responsibility (see `guard_tool` for a raising decorator).

## 4. Native probe comparison / 原生探针横向对比

| Dimension / 维度 | **OpenClaw probe** (`probes/openclaw`) | **Open WebUI probe** (`probes/openwebui`) | **Hermes probe** (`probes/hermes`) |
|---|---|---|---|
| Language & host / 语言与宿主 | Node ESM hooks for OpenClaw | Python Filter plugin for Open WebUI | Python 3.9+ probe/decorator for Hermes Agent |
| Tool-call gate / 工具判定 | `beforeToolCall` via Node binding | `guard_tool_call` via Python binding | `before_tool_call` + `guard_tool` via Python binding |
| Inbound prompt scan / 入站注入 | not intercepted (use proxy) | `inlet` → `GW-017` + taint | `on_user_message` → `GW-017` + taint |
| Outbound result scan / 出站脱敏 | `afterToolResult` → `GW-018` | `outlet` → `GW-018` | `after_tool_result` → `GW-018` |
| Write-time pre-scan / 写入前防投毒 | `beforeToolCall` protected paths → `GW-017` / `need_confirm` | `guard_tool_call` protected paths → `GW-017` / `need_confirm` | `before_tool_call` protected paths → `GW-017` / `need_confirm` |
| Integrity baseline / 完整性 | skills/memory SHA-256 | prompt/plugin SHA-256 | skills/memory SHA-256 |
| Unattended scheduled trigger / 定时无人在场 | `triggerSource: "scheduled"` fail-closed | `trigger_source="scheduled"` fail-closed | `trigger_source="scheduled"` fail-closed |
| Audit persistence / 审计链落盘 | `eval-pipe --audit-log` | returned to host (no sink) | returned to host (no sink) |
| Hard boundary? / 硬边界 | ❌ in-process cooperative | ❌ in-process cooperative | ❌ in-process cooperative |

For a hard tool boundary use [`callwarden-gateway`](../../docs/guides/mcp-gateway.md)
(MCP stdio proxy) and/or [`callwarden-gateway proxy`](../../docs/guides/model-proxy.md)
for model prompt/output coverage.

## 5. Test discipline / 测试纪律

`tests/test_hermes_probe.py` runs with the Python standard library `unittest`
only (zero third-party dependencies) and exercises normal allow, honeypot
`GW-019`, L4 `need_confirm` (default fail-closed, callback approve/deny),
output redaction + taint lift, inbound injection + taint, integrity drift
(`added` / `deleted` / `modified`), engine-unavailable fail-closed `GW-016`,
and the `guard_tool` decorator.

```console
$ cargo build -p callwarden-ffi
$ python3 -m unittest discover -s probes/hermes/tests -v
```
