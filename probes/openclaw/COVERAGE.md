# OpenClaw Probe — Coverage & Trust Boundary / 覆盖矩阵与信任边界

**Requirement refs:** FR-PROBE-01, FR-PROBE-06, FR-PROBE-11, FR-TRACE-02, NR-UX-04, FR-GATE-13.

This directory ships an **in-process hook module** (`index.mjs`) and a
**native OpenClaw 2026 plugin** (`openclaw.plugin.json` + `plugin.mjs`) for
OpenClaw agents. Both translate lifecycle mount points into canonical
CallWarden `Event`s and route verdicts back; neither contains policy logic of
its own. This file is the honest coverage matrix required for every agent
probe (`FR-PROBE-01`).

## 0. Native OpenClaw 2026 plugin / 原生 OpenClaw 2026 插件

Installed with `openclaw plugins install ./probes/openclaw` (one line, no
extra port, no model proxy, no model configuration change). The package is
self-contained (`plugin.mjs` + `core.mjs`, zero third-party dependencies) and
drives the installed `warden eval-pipe` NDJSON protocol through OpenClaw's own
runtime command helper (`api.runtime.system.runCommandWithTimeout`), carrying
per-session state across calls via `export_state` / `import_state`.

| Native hook | Behavior / 行为 | Status |
|---|---|---|
| `before_tool_call` (priority 90) | Deterministic 9-stage gate. `allow` / `allow_flagged` pass; `deny` returns `{ block: true, blockReason: "[CallWarden GW-xxx] ..." }`; `need_confirm` returns native `requireApproval` (`title`, `description` with summary + causal warning + action, `severity` warning/critical, `timeoutMs: 60000`, `timeoutBehavior: "deny"`) which OpenClaw routes through its `/approve` flow; `ctx.jobId`, `trigger: "cron"` or an `agent:<id>:cron:<jobId>` session key marks scheduled runs so `need_confirm` fails closed with a block; protected skill/memory writes are pre-scanned (`GW-017` block) and clean writes are forced to approval; engine/transport failure fails closed with `GW-016`. / 原生工具闸门，拒绝即 `block: true`，需确认走 OpenClaw 原生 `/approve`，定时任务自动 fail-closed，写入前预扫与引擎缺失 `GW-016` fail-closed。 | ✅ v1.2 |
| `tool_result_persist` | Synchronous result rewrite before transcript persistence: secret shapes (`sk-`, `AKIA`, `ghp_`, PEM), high-confidence PII (synthetic CN mobile / checksum-valid ID) and planted policy canaries are replaced with `[BLOCKED: outbound leak redacted]` / `[BLOCKED: outbound PII redacted]`; non-text blocks are preserved. / transcript 落盘前同步脱敏密钥/PII/金丝雀。 | ✅ v1.2 |
| `after_tool_call` | Records the tool result (digest + `GW-018` findings) into the OpenClaw session so the taint watermark rises. Observation-only; never blocks the agent loop. / 记录工具结果并抬升会话污点水位。 | ✅ v1.2 |
| `message_received` | Scans inbound channel content for high-signal prompt injection (`GW-017`) and lifts that OpenClaw session's taint watermark. Observation-only. / 入站消息注入扫描并抬升对应会话污点。 | ✅ v1.2 |
| `message_sending` | Scans outbound content for secrets, canaries and PII (`GW-018`) and rewrites `content` with the placeholders before delivery; clean content passes untouched. / 出站内容脱敏改写。 | ✅ v1.2 |
| `gateway_stop` | Releases per-session in-memory state on gateway shutdown. / 网关停止时清理内存状态。 | ✅ v1.2 |

Plugin configuration (`openclaw.plugin.json#configSchema`): optional
`policyPath`, `registryPath`, `auditLogPath`, `wardenBin`, `protectedPaths`,
`lang`; defaults locate `~/.callwarden/{policy.json,registry.json,audit.jsonl}`
and `warden` on `PATH` (or `CALLWARDEN_WARDEN_BIN`). Native approval uses
OpenClaw's `/approve` surface; no CallWarden HTTP server or loopback page is
started by the plugin. The legacy `index.mjs` exports remain fully supported
and are covered by the same engine semantics. / 原生插件默认定位
`~/.callwarden/*` 与 PATH 上的 `warden`；不启动任何额外端口；旧版 `index.mjs`
导出保持兼容。

### Built-in capability registry & argument adaptation / 内置能力清单与参数适配

[`policies/openclaw-registry.example.json`](../../policies/openclaw-registry.example.json)
registers the real OpenClaw built-in tools (`read`, `write`, `edit`,
`apply_patch`, `exec`, `process`, `memory_search`, `memory_get`, `web_fetch`,
`web_search`, `automations`/`cron`, `message`, `sessions*`, `get_goal`/
`create_goal`/`update_goal`, `progress_card`, `ask_user`, `sessions_yield`,
`agents_wait`, `session_status`, `sessions_list`, `sessions_history`,
`sessions_search`, `agents_list`, `view_image`) with their L1–L4 risk levels
and parameter schemas; `exec`/`write`/`edit`/`apply_patch`/`automations`/
`message` are L4 confirmation-gated and unregistered tools stay default-deny
(`GW-001`).

Before evaluation the plugin adapts OpenClaw's real argument envelopes: path
fields `path`/`file_path`/`filePath`/`file`/`target`/`dir`/`directory` (plus
`paths`) feed host `realpath` facts and protected-write matching; `apply_patch`
`input` envelopes extract `*** Add/Update/Delete File:` and `*** Move to:`
targets (host `derivedPaths` are merged too); `exec` receives the real
`{ "command": "..." }` string; and camelCase OpenClaw fields (`extractMode`,
`timeoutSeconds`, `filePath`, ...) are normalized to the snake_case capability
schema before the engine call (the frozen capability-v1 schema only permits
lowercase snake_case parameter names). Honest boundary: the protected-write
`GW-017` pre-scan is enforced by the plugin before the engine call and does
not appear as its own `eval-pipe` audit entry; engine-mediated decisions
(`GW-010`, `GW-019`, `GW-020`, ...) are in the audit hash chain.

Verified live against OpenClaw 2026.8.35 with a real isolated Gateway + real
LLM: normal `read` allowed, indirect prompt injection leading to a `.env` read
blocked (`GW-019`, session quarantined), `exec` `rm -rf` / `curl | sh` blocked
(`GW-020`), poisoned `edit` on `skills/demo.md` blocked (`GW-017`, file hash
unchanged), clean `write` on `MEMORY.md` mapped to native `requireApproval`
(fail-closed without an approval route, hash unchanged), and `warden replay`
valid with `callwarden-dashboard` reporting matching counts. / 已按真实
OpenClaw 内置工具名与参数完成适配，并在隔离真机 Gateway 与真实模型上完成
全链路实测。

## 1. Covered mount points (legacy module) / 已覆盖挂载点（旧版模块）

| Mount point | Hook | What CallWarden sees / 覆盖内容 | Status |
|---|---|---|---|
| Tool call proposal | `beforeToolCall(ctx)` | Every proposed tool call passes through `bindings/node` → `warden eval-pipe` → the 9-stage deterministic gate. Verdicts: `allow` / `allow_flagged` pass; `deny` returns a structured block `{ blocked, reasonCode, summary, howToFix, retryBudget: 1 }` (NR-UX-04); `need_confirm` invokes `onNeedConfirm` or fails closed with `challengeId` + `causalWarning`. Host-side `realpath` facts are injected for path arguments. / 每个工具调用经确定性九道管线判定；拒绝返回结构化阻断对象；需确认走回调或默认阻断。 | ✅ v1.0 |
| Unattended / scheduled tool call | `beforeToolCall({ ..., triggerSource: "scheduled" })` | When `triggerSource` is `"scheduled"`, a `need_confirm` verdict fails closed immediately without invoking `onNeedConfirm`; returns `reasonCode: "GW-010"`, a clear scheduled/unattended summary and `howToFix`. / 定时/无人在场触发时遇到 `need_confirm` 立即 fail-closed 阻断，不调用人工回调，返回明确原因码与修复提示。 | ✅ v1.1 |
| Tool result ingestion | `afterToolResult(ctx)` | Computes the result SHA-256 digest, redacts secret-shaped key material (`sk-…`, `AKIA…`, `ghp_…`, PEM) into `[BLOCKED: outbound leak redacted]` and feeds `ToolResult` + scan findings (`GW-018`) into the session so the taint watermark rises. / 摘要入会话、敏感密钥脱敏并抬升污点水位。 | ✅ v0.1 |
| Skill & memory integrity baseline | `snapshotIntegrity(paths)` / `verifyIntegrity()` | SHA-256 baseline of `skills/`, `MEMORY.md`, `memory/` (or any configured `integrityDirs`) with normalized relative paths; drift is reported as `added` / `deleted` / `modified` and surfaces a blocking repair guidance (`FR-TRACE-02`). / 技能与记忆文件哈希基线，发现新增、删除、内容篡改三类漂移并给出修复指引。 | ✅ v0.1 (startup + on-demand) |
| Skill & memory write-time pre-scan | `beforeToolCall(ctx)` on write tools (`write_note`, `edit_file`, `update_skill`, `save_memory`, …) | Writes targeting protected path patterns (configurable `protectedPaths`; defaults cover `MEMORY.md`, `AGENTS.md`, `SOUL.md`, `memory/`, `skills/`, `prompts/`) are pre-scanned before the engine call: high-signal prompt-injection content is blocked immediately with `GW-017` (no write, no confirmation dialog), while clean content is forced to `need_confirm` (`GW-010`, fail-closed under `triggerSource: "scheduled"`). Honest boundary: the probe runs in-process and can only see writes that pass through `beforeToolCall`. / 受保护技能/记忆路径写入前预扫描：命中注入直接 `GW-017` 阻断，干净内容强制 `need_confirm`；仍受进程内边界限制。 | ✅ v1.2 |
| Audit chain | `warden eval-pipe --audit-log <path>` | Every gate decision is appended to the JSONL hash chain; `warden replay` verifies the chain and reports the first broken index. / 每个判定落入哈希链，可由 `warden replay` 核验。 | ✅ v0.1 |

## 2. Not covered yet / 未覆盖与后续计划

| Surface | Why not covered | Planned coverage |
|---|---|---|
| Scheduled-task discovery in the legacy module | The native plugin automatically treats `ctx.jobId` on `before_tool_call` as a scheduled run and fails closed. The legacy `beforeToolCall` API still requires the host to pass `triggerSource: "scheduled"` itself. / 原生插件已自动识别 `ctx.jobId`；旧版模块仍需宿主显式传 `triggerSource`。 | Native plugin covers `ctx.jobId` (v1.2); legacy host adapter remains optional |
| Automatic periodic integrity polling | `verifyIntegrity()` is callable at startup and on demand (e.g. from a host timer); the probe does not run its own resident poller/daemon (ADR-0005: no resident daemon in v1.0). / 需宿主启动时或自行定时调用，本探针不自带常驻轮询。 | Host-scheduled (not in v1.0) |
| Model-provider prompt assembly | The native plugin observes channel-level `message_received` / `message_sending` and tool results, but does not rewrite the prompts/messages assembled inside the model provider. Use the separate `callwarden-gateway proxy` entry for full model-conversation coverage. / 原生插件覆盖渠道消息与工具结果，但不改写模型提供商自身组装的提示词/消息；完整模型对话边界请使用模型端点代理。 | Delivered separately in v0.3.0 (`callwarden-gateway proxy`, `FR-PROBE-06`) |
| OS-level sandbox / shell isolation | Not provided by v1.0 local mode. / v1.0 本地模式不提供系统级沙箱。 | v2.0 + external runtime (FR-LOCK-08) |

## 3. Trust boundary (honest statement) / 信任边界诚实声明

**FR-GATE-13:** deterministic blocking is only enforceable at a boundary the
agent cannot bypass. This probe runs **in-process inside the agent host**:
if the agent (or a compromised skill) has an uncontrolled local shell or
arbitrary code execution ability, it can bypass the hooks, tamper with the
policy/registry files on disk, or run tools outside the hook surface. The
in-process probe is a strong ergonomic default for cooperative agents, **not**
a hard security boundary. For a hard boundary, wrap the agent's tools with
`callwarden-gateway` (MCP stdio proxy) and/or run the agent under an external
OS sandbox. / 本探针运行在 Agent 进程内；若 Agent 能执行不受控的本地 shell
或任意代码，可绕过钩子或篡改磁盘上的策略与登记表。需要强边界时请改用
`callwarden-gateway` MCP 网关，并配合外部运行时隔离。

Additional known limitations / 其他已知局限:

- NR-UX-04: small models do not reliably follow text feedback — whether the
  structured block is fed back to the model is the host's choice, and the
  default is not to retry automatically (the returned `retryBudget` is `1`).
- The legacy module relies on `bindings/node` and the local `warden` binary;
  the native plugin relies on the local `warden` binary and OpenClaw's runtime
  command helper. If the engine or transport is unavailable every tool call
  fails closed (`GW-016`). The native plugin invokes `warden eval-pipe` per
  decision and forwards session state via `export_state` / `import_state`, so
  each call pays a short local process startup cost while keeping session
  taint/quarantine state consistent per OpenClaw session key. / 原生插件每次判定
  通过 OpenClaw 运行时命令助手调用本地 `warden eval-pipe` 并携带会话状态，存在
  短暂本地进程启动开销，但会话污点与隔离状态按 OpenClaw 会话保持一致。
- Integrity baselines protect against accidental/poisoning drift, not against
  an attacker who can overwrite both the watched files and the probe's memory.

## 4. Test discipline / 测试纪律

`test/openclaw_probe.test.mjs` (legacy module) and
`test/openclaw_plugin.test.mjs` (native plugin) run under Node's built-in
`node:test` with zero third-party dependencies. They exercise manifest/package
metadata, hook registration/priority, both module APIs, `onNeedConfirm`,
redaction/taint (secrets, canaries and high-confidence mobile/ID PII),
write-time pre-scan / forced confirmation on protected paths, native
`requireApproval` mapping, `ctx.jobId` / cron session-key fail-closed,
engine-unavailable `GW-016`, `tool_result_persist` redaction, inbound
injection taint and outbound redaction, real OpenClaw tool names and argument
shapes (`read`/`write`/`edit`/`apply_patch`/`exec`, `file_path`/`filePath`/
`dir`/`directory` aliases, camelCase -> snake_case normalization), plus
integrity drift.
