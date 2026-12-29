# OpenClaw Probe — Coverage & Trust Boundary / 覆盖矩阵与信任边界

**Requirement refs:** FR-PROBE-01, FR-PROBE-06, FR-PROBE-11, FR-TRACE-02, NR-UX-04, FR-GATE-13.

This probe is an **in-process hook module** for OpenClaw agents. It translates
lifecycle mount points into canonical CallWarden `Event`s and routes verdicts
back; it contains no policy logic of its own. This file is the honest coverage
matrix required for every agent probe (`FR-PROBE-01`).

## 1. Covered mount points / 已覆盖挂载点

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
| Scheduled-task discovery / automatic trigger hook | The probe supports the fail-closed `triggerSource: "scheduled"` path, but the **host must pass that flag** (or call `beforeToolCall` from its scheduler); the probe does not discover cron/background tasks by itself (`FR-TRACE-03` host adapter remains an open gap). / 探针支持定时无人在场 fail-closed 分支，但宿主必须显式传入 `triggerSource: "scheduled"`（或在调度器触发时调用 `beforeToolCall`），探针本身不主动发现 cron/后台任务。 | v1.x (host adapter) |
| Automatic periodic integrity polling | `verifyIntegrity()` is callable at startup and on demand (e.g. from a host timer); the probe does not run its own resident poller/daemon (ADR-0005: no resident daemon in v1.0). / 需宿主启动时或自行定时调用，本探针不自带常驻轮询。 | Host-scheduled (not in v1.0) |
| Model prompt / context ingestion (pre-prompt inspection) | OpenClaw hooks used here are tool-surface hooks; prompt text is not intercepted. Use the separate `callwarden-gateway proxy` entry for prompt/output coverage. / 本探针未拦截提示词输入；提示与输出边界请使用独立的模型端点代理入口。 | Delivered separately in v0.3.0 (`callwarden-gateway proxy`, `FR-PROBE-06`) |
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
- The probe relies on `bindings/node` and the local `warden` binary; if the
  engine/bridge is unavailable every call fails closed.
- Integrity baselines protect against accidental/poisoning drift, not against
  an attacker who can overwrite both the watched files and the probe's memory.

## 4. Test discipline / 测试纪律

`test/openclaw_probe.test.mjs` runs under Node's built-in `node:test` with
zero third-party dependencies and exercises `beforeToolCall`,
`afterToolResult`, `onNeedConfirm`, redaction/taint (secrets + high-confidence
mobile/ID PII), write-time pre-scan / forced confirmation on protected paths,
and integrity drift.
