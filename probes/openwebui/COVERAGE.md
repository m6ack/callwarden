# Open WebUI Probe — Coverage & Trust Boundary / 覆盖矩阵与信任边界

**Requirement refs:** FR-PROBE-01, FR-PROBE-12, FR-SCAN-06, FR-OUT-01/03, FR-TRACE-02, FR-GATE-13.

This probe is a **zero-dependency Python Open WebUI Filter plugin**
(`callwarden_filter.py`) that mounts the CallWarden deterministic gate on
Open WebUI's message lifecycle and exposes a `guard_tool_call` helper for
Open WebUI Tool plugins. It contains no policy logic of its own; tool-call
verdicts come from the frozen `cw_*` C ABI through `bindings/python/`.
This file is the honest coverage matrix required for every agent probe
(`FR-PROBE-01`).

## 1. Covered mount points / 已覆盖挂载点

| Mount point | Entry | What CallWarden sees / 覆盖内容 | Status |
|---|---|---|---|
| Prompt ingestion | `Filter.inlet(body, __user__)` | Non-`system` prompt text (`user` / `tool`) is scanned for high-signal injection patterns (`GW-017` family). Findings do **not** block the request; they are recorded into the per-user session as an untrusted `ToolResult`-style event so the taint watermark rises for subsequent sensitive tool calls. / 入站非 system 文本扫描提示注入并抬升会话污点水位。 | ✅ v1.0.0 |
| Model output | `Filter.outlet(body, __user__)` | Assistant content (`messages[].assistant.content`, `choices[].message/delta.content`, `choices[].text`) is scanned for secret shapes (`sk-`, `AKIA`, `ghp_`, PEM headers), planted canaries and high-confidence personal information (CN mobile numbers, checksum-valid 18-digit IDs); matches are replaced with `[BLOCKED: outbound leak redacted]` / `[BLOCKED: outbound PII redacted]` (`GW-018`) and recorded into the session. / 出站助手文本密钥、金丝雀与高置信手机号/身份证号脱敏并记 `GW-018`。 | ✅ v1.2 |
| Tool call proposal | `Filter.guard_tool_call(tool, args, source, __user__, trigger_source="interactive")` | Calls `bindings/python` `Session.evaluate_tool_call` (9-stage deterministic gate, host `realpath` facts). Returns a structured verdict: `allow` / `allow_flagged` pass, `deny` returns `blocked: true` + reason code + summary, `need_confirm` returns `blocked: true` + `challenge_id` + `causal_warning`. Engine/shared-library failure returns fail-closed `GW-016` for L3/L4 and unknown-risk tools (L1/L2 allowed flagged). With `trigger_source="scheduled"` (alias `triggerSource="scheduled"`), `need_confirm` fails closed immediately with a scheduled/unattended `how_to_fix` and never depends on a human popup. / 经 Python 绑定调用确定性内核判定工具调用；引擎不可用时高危工具 fail-closed `GW-016`；定时无人在场触发遇到需确认立即 fail-closed 并给出修复提示。 | ✅ v1.1 |
| Skill/memory write-time pre-scan | `Filter.guard_tool_call` on write tools (`write_note`, `edit_file`, `update_skill`, `save_memory`, …) | Configurable `protected_paths` (defaults: `MEMORY.md`, `AGENTS.md`, `SOUL.md`, `memory/`, `skills/`, `prompts/`) gate write targets: high-signal injection content in the proposed args is blocked immediately with `GW-017` (no write, no confirmation), clean content is forced to `need_confirm` (`GW-010`, fail-closed under `trigger_source="scheduled"`). Honest boundary: in-process — only writes routed through `guard_tool_call` are seen. / 受保护路径写入前预扫描；仍受进程内边界限制。 | ✅ v1.2 |
| Prompt / plugin integrity | `snapshot_integrity()` / `verify_integrity(paths, baseline)` | SHA-256 baseline over configured prompt / plugin / skill files with normalized relative keys; drift is reported as `added` / `deleted` / `modified` and surfaces `blocked: true` with repair guidance (`FR-TRACE-02` style). / 提示词与插件文件哈希基线，发现新增/删除/修改三类漂移。 | ✅ v1.0.0 |
| Decision record | `guard_tool_call` → `audit_entry` | Each allowed/denied decision returns the chained `audit_entry` object to the host. / 每次判定返回对应审计条目对象。 | ✅ returned per decision |
| JSONL audit persistence | — | The Python `ctypes` binding wraps the in-memory `cw_*` ABI and does not own a JSONL sink file; persisting the hash chain to disk is done by `warden eval-pipe --audit-log` (Node) or `callwarden-gateway` / `callwarden-gateway proxy` (Rust). / Python 绑定不直接写 JSONL 审计文件；持久化需经 `warden eval-pipe`、网关或模型代理。 | ⚠️ not mounted here |

## 2. Not covered yet / 未覆盖与诚实局限

| Surface | Why not covered | Path forward |
|---|---|---|
| Hard execution boundary | The Filter runs **inside** the Open WebUI Python process; a Tool plugin that never calls `guard_tool_call`, or arbitrary code execution inside the server host, bypasses the probe. / 探针运行在 Open WebUI 进程内，未接入钩子的工具或宿主任意代码可绕过。 | Wrap tools with `callwarden-gateway` MCP stdio proxy and/or an OS sandbox (`FR-GATE-13`) |
| System-prompt n-gram leak detection | This lightweight probe focuses on secret shapes and planted canaries (`GW-018` key/canary rules). Verbose system-prompt copying is caught by the Rust model-endpoint proxy's 256-byte streaming `OutputScanner` (`FR-OUT-05`). / 轻量探针不做系统提示 n-gram 检测。 | Use `callwarden-gateway proxy` in front of the model |
| Paraphrase prompt-injection evasion | The Python scanner mirrors the compact high-signal core rules; paraphrased instructions are not detected (`FR-OUT-05` honesty statement). / 改写/换说法绕过不在覆盖范围。 | Community rule packs / future classifier |
| JSONL audit persistence / rolling anchors | Python `ctypes` binding has no persistent sink parameter; it returns audit entries to the host only. / 见上表。 | Run `warden eval-pipe --audit-log` or the Rust gateway/proxy |
| Resident integrity polling | `verify_integrity()` is callable at startup and on demand; the probe runs no background daemon (`ADR-0005`). / 需宿主调用，无常驻轮询。 | Host scheduler |
| Scheduled-task discovery | The probe fails closed for `trigger_source="scheduled"`, but the host must pass that flag/call `guard_tool_call`; Open WebUI does not expose cron/background triggers automatically. / 探针支持 `trigger_source="scheduled"` fail-closed，但需宿主显式传参调用，Open WebUI 不会自动发现后台任务。 | Host adapter |
| Native Open WebUI Tool auto-wrapping | Open WebUI tools are arbitrary Python functions; the host must call `guard_tool_call` (or raise on `blocked`) in its Tool implementation. / 需 Tool 插件显式调用 `guard_tool_call`。 | Tool template/snippet in docs |
| OS-level sandbox / shell isolation | Not provided by the probe. / 不提供系统级沙箱。 | External runtime (containers, seatbelt, AppArmor) |

## 3. Trust boundary (honest statement) / 信任边界诚实声明

**FR-GATE-13:** deterministic blocking is only enforceable at a boundary the
agent cannot bypass. This probe runs **in-process inside Open WebUI**: if an
Open WebUI Tool plugin does not route its tool calls through
`guard_tool_call`, or if the server process is compromised, the probe cannot
stop the action. The probe is a strong ergonomic default for cooperative
Open WebUI deployments, **not** a hard security boundary. For a hard
boundary, wrap the agent's MCP tools with `callwarden-gateway` (MCP stdio
proxy) and/or the model endpoint with `callwarden-gateway proxy`, and run the
host under an external OS sandbox. / 本探针运行在 Open WebUI 进程内；若 Tool
插件不经 `guard_tool_call` 或服务器进程被攻陷，探针无法阻止动作。它是合作式
部署的强默认，而非硬安全边界；需要硬边界时请改用 MCP 网关 / 模型端点代理并
配合外部运行时隔离。

Additional limitations / 其他诚实局限:

- `inlet`/`outlet` scanning is pure Python: NFKC normalization + zero-width
  stripping + traditional→simplified folding + the compact high-signal rule
  set (same intent as `callwarden-scan`'s core rules); it does not claim
  parity with the Rust scanner's bounded decoder, SimHash near-neighbour
  fingerprints or community rule packs. Write-time pre-scan is in-process and
  only sees writes routed through `guard_tool_call`.
- The probe is **dry-run by construction** for tools: `guard_tool_call`
  returns a verdict; executing or rejecting the underlying tool is the
  caller's responsibility.
- `pydantic` is imported only when Open WebUI provides it (for the `Valves`
  form); with no pydantic installed, a plain-class fallback keeps the tests
  and CLI usage zero-dependency.

## 4. Four-entry horizontal comparison / 四大入口横向对比

| Dimension / 维度 | **MCP gateway** (`callwarden-gateway`) | **Model endpoint proxy** (`callwarden-gateway proxy`) | **OpenClaw probe** (`probes/openclaw`) | **Open WebUI probe** (`probes/openwebui`) |
|---|---|---|---|---|
| Form / 形态 | External stdio proxy process (`FR-GATE-12`) | Loopback HTTP/1.1 proxy (`FR-PROBE-06`) | In-process Node hook module | In-process Python Filter plugin |
| What it gates / 管辖边界 | Every MCP `tools/call` before execution | Prompt messages + model output stream | `beforeToolCall` / `afterToolResult` hooks | `inlet` / `outlet` + `guard_tool_call` |
| Hard boundary? / 硬边界 | ✅ Yes (agent cannot bypass without leaving MCP) | Partial: gates the model conversation, **not** local tool execution | ❌ In-process (cooperative) | ❌ In-process (cooperative) |
| Prompt injection / 入站注入 | Tool call args scanned (`GW-017`), taint + causal card | `messages[]` scanned → `X-CallWarden-Flags: GW-017` | Tool results scanned / taint; prompts not intercepted | `inlet` scans prompts → `GW-017` findings → taint |
| Outbound leak / 出站防泄露 | Tool results scanned, canary redaction (`GW-018`) | **256B streaming** tail-window + canary + n-gram + PII (`GW-018`) | Result text redaction (`GW-018`, secrets + PII) | Assistant text secret/canary/PII redaction (`GW-018`) |
| Tool verdicts / 工具判定 | Full 9-stage core, confirmation hold, ghost guard | n/a (does not execute tools) | Full 9-stage core via `warden eval-pipe` | Full 9-stage core via Python `ctypes` binding |
| Confirmation UX / 确认交互 | 127.0.0.1 anti-phishing card / CLI `y/N` | n/a | `onNeedConfirm` callback (fail-closed) | `need_confirm` returns `challenge_id` + `causal_warning` to host |
| Audit chain / 审计链 | JSONL hash chain + resume | JSONL hash chain (prompt/output entries) | `eval-pipe --audit-log` JSONL chain | `audit_entry` per decision returned to host (no JSONL sink in probe) |
| Integrity baseline / 完整性 | n/a (withstand via host FS) | `--system-prompt-file` reference | Skills/memory SHA-256 drift | Prompt/plugin SHA-256 drift |
| Best fit / 适用场景 | Stock MCP clients needing a hard boundary | Local/remote model endpoints guarding prompts & output | OpenClaw agents with lifecycle hooks | Open WebUI deployments using Filters + guarded Tool plugins |

## 5. Test discipline / 测试纪律

`tests/test_openwebui_probe.py` runs with the Python standard library
`unittest` only (zero pytest / Open WebUI runtime dependency) and exercises
`inlet` injection taint, `outlet` secret & canary redaction, `guard_tool_call`
allow / honeypot `GW-019` / L4 `need_confirm` / engine-unavailable fail-closed
`GW-016`, and integrity drift detection (`added` / `deleted` / `modified`).

```console
$ cargo build -p callwarden-ffi          # ctypes binding shared library
$ python3 -m unittest discover -s probes/openwebui/tests -v
```
