# NanoWarden Schemas v1

> **Status:** Frozen v1 data contracts for NanoWarden 1.x. This document defines the data contracts referenced by [`ARCHITECTURE.md`](../docs/ARCHITECTURE.md) §3–§6 and materialized in `specs/*.schema.json`, `specs/reason-codes-v1.json` and `specs/conformance/*.json`. **All schemas reject unknown fields** (FR-GATE-02 posture applied to our own configuration surface). Versioning per [`docs/STABILITY.md`](../docs/STABILITY.md): additive fields = minor; breaking = major with one deprecation cycle.

## 1. Policy document (`policy-v1`)

One JSON document per layer (console → fleet → device → agent; FR-POL-01). Layers merge **tighten-only** with the written three-state merge grid (§1.1). Relaxation requires a signed exception entry (v2.0 with managed mode; v1.0 uses the single verified policy document, FR-POL-06).

### 1.1 Match dimensions and merge grid

Allowed `match` keys (unknown keys are invalid):

| Key | Matches against | Values |
|---|---|---|
| `tool` | the registered tool name | exact name or glob |
| `subject` | the authenticated principal | principal id or glob, or `"any"` |
| `source` | the source tier of the data feeding the call (FR-TAINT-06) | `"trusted"` / `"semi"` / `"untrusted"` / `"any"` |
| `data_level` | the data sensitivity registered on the target tool (capability manifest) | `"any"` / `"public"` / `"personal"` / `"credentials"` / `"device"` |
| `risk_level` | the registered risk level of the target tool (FR-GATE-03) | `"any"` / `"L1"` / `"L2"` / `"L3"` / `"L4"` |
| `resource` | the normalized target of the call — path- or URL-shaped argument values and the host `resolved_paths` facts (glob; additive dimension per NR-COMP-02, aligned with FR-POL-05 resource) | glob string, e.g. `"~/notes/*"`, `"https://host.example/a/*"` |

**`resource` matching semantics (normative, tighten-only):** `allow` rules match only when **every** candidate target (normalized path/URL arguments and `resolved_paths`) hits the glob; `deny` / `confirm` rules fire when **any** candidate hits. A tool call without target parameters never matches a rule that carries `resource`.

**Verdict merge grid (normative, identical across implementations):**

1. **Default deny:** a call matching no `allow` rule is denied — `confirm` never grants by itself (it can only tighten an existing `allow`).
2. Precedence per cell: **`deny` > `confirm` > `allow`** across all layers.
3. `allow` requires *all* present layers to allow the same cell (tighten-only, FR-POL-01).
4. Bottom lines (§4.13) are **hard-coded in the engine and validator** — they are not policy fields and cannot be expressed, overridden, or relaxed by any document.

### 1.2 Document format (example, strictly valid)

```json
{
  "schema_version": 1,
  "policy_id": "default-local",
  "revision": 3,
  "defaults": {
    "unknown_param_fields": "reject",
    "risk_floor_verdict": { "L4": "confirm" }
  },
  "budgets": {
    "max_steps_per_session": 40,
    "per_tool_rate_per_min": 12,
    "concurrent_calls": 2,
    "max_fanout_per_turn": 6,
    "loop": { "window_steps": 6, "max_repeats": 3 }
  },
  "command_allowlists": [
    {
      "tool": "run_command",
      "binaries": ["/usr/bin/git", "/usr/bin/rg"],
      "arg_patterns": ["status", "log --oneline -*", "grep -*"]
    }
  ],
  "honeypots": [
    { "path_glob": "~/Documents/*credentials*", "canary_ref": "canary-creds-01" }
  ],
  "rules": [
    {
      "id": "allow-weather",
      "match": { "tool": "get_weather", "subject": "any", "source": "any", "data_level": "any", "risk_level": "any" },
      "decision": "allow"
    },
    {
      "id": "confirm-file-delete",
      "match": { "tool": "file_delete", "risk_level": "L4" },
      "decision": "confirm",
      "confirm": { "timeout_s": 60 }
    },
    {
      "id": "deny-untrusted-to-credentials",
      "match": { "source": "untrusted", "data_level": "credentials" },
      "decision": "deny"
    }
  ],
  "taint": {
    "on_untrusted_watermark": "confirm_or_deny_for_L3_L4",
    "reset": "explicit_only"
  }
}
```

**Validation rules** (enforced by `nanowarden-schema`, violating documents are rejected as `GW-013 policy_invalid`):

1. Unknown fields anywhere → invalid (FR-GATE-02 posture).
2. A rule must set at least one `match` key; `decision` ∈ {allow, deny, confirm}.
3. Bottom lines (§4.13) are **hard-coded in the engine and validator** — no policy document can express, override, or relax them (e.g. there is no "allow unregistered tools" switch; unregistered tools are denied by the engine unconditionally). The validator independently re-checks all eight invariants on every loaded document.
4. `risk_floor_verdict` for L4 may only be `confirm` or `deny` in v1.0 (bottom line 8); lowering to allow requires the v2.0 signed-exception mechanism.
5. `match` keys outside §1.1 → invalid.

### 1.3 Optional v1.2 fields (additive, absent = v1.0 behavior)

Both fields are optional in the policy schema; documents without them behave
identically to v1.0. They can only **tighten** decisions (bottom line 5).

- **`context_guards`** — array of `{ id, when: { attribute, equals }, min_risk?, effect: deny|confirm, on_stale?: deny|confirm }`.
  `id` follows the rule-id pattern and `when.attribute` must be non-empty
  (otherwise `GW-013`). A guard applies when the call's risk level meets
  `min_risk` (or `min_risk` is omitted); a fresh `context_state` whose
  `attributes[attribute] == equals` applies `effect`; a stale state
  (`captured_at_ms + ttl_ms < event now_ms`) applies `on_stale`, defaulting
  to `deny`. Without `context_state` on the event the guards are inert.
- **`external_signal_policy`** — object of optional thresholds
  `{ deny_threshold?, confirm_threshold?, taint_threshold? }`. Each present
  value must be a finite number in `0.0..=1.0` (otherwise `GW-013`). The
  kernel takes the highest sanitized `risk_score` across `Event.external_signals`
  (invalid/NaN/out-of-range scores are treated as `1.0`) and tightens:
  `>= deny_threshold` → `deny` (`GW-021`), else `>= confirm_threshold` →
  `need_confirm` (`GW-010`), and `>= taint_threshold` lifts the session taint
  watermark. External signals never relax a kernel decision (bottom line 5).

## 2. Capability manifest (`capability-v1`)

One entry per registered tool; produced by `warden discover` as a **draft** (FR-GATE-11) and activated by user confirmation. Field names deliberately align with MCP tool annotations for auto-import (FR-GATE-08).

```json
{
  "tool": "file_delete",
  "description_sha256": "9f2c07a1d4e5b8f3c6a9d0e1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1",
  "risk_level": "L4",
  "access": "write-irreversible",
  "data_level": "personal",
  "params": { "path": { "type": "string", "required": true } },
  "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
  "registered_by": "discover-draft",
  "registered_at_ms": 1796000000000
}
```

`risk_level` ∈ {L1 read-only, L2 read-user-data, L3 local-reversible-write, L4 external-or-irreversible} (FR-GATE-03); `data_level` ∈ {public, personal, credentials, device} and feeds the `match.data_level` dimension. Registry integrity: description/schema hashes; changes re-register and audit (FR-GATE-08).

## 3. Decision output (`decision-v1`)

The core is language-neutral (ARCHITECTURE §3.5): it emits `reason` plus structured `summary_facts`; the **edge layer** (host shell, gateway, FFI consumer) renders `human_summary` from `reason-codes-v1.json` with strict escaping and BiDi/control-character stripping — never raw JSON (FR-CONF-08). `summary_facts.causal_context` (FR-CONF-11) carries the computed trigger provenance that confirmation cards render as a plain-language warning.

```json
{
  "verdict": "need_confirm",
  "reason": { "code": "GW-010", "params": { "risk_level": "L4" } },
  "summary_facts": {
    "tool": "file_delete",
    "canonical_target": "/home/user/Documents/old-projects",
    "risk_level": "L4",
    "irreversible": true,
    "causal_context": {
      "taint_source": "untrusted",
      "recent_channel": "Web",
      "steps_ago": 2,
      "blast_radius_hint": "outbound file transfer"
    }
  },
  "challenge": {
    "challenge_id": "01JTQ8XK5M2N7P9R3T5V7W9Y",
    "normalized_call_hash": "b1946ac92492d2347c6235b4d2611184e0a4c7e2b5c1a3d4e5f6a7b8c9d0e1f2",
    "expires_at_ms": 1796000300000
  },
  "flags": []
}
```

`verdict` ∈ {allow, allow_flagged, deny, need_confirm}. `expires_at_ms` is epoch milliseconds (u64); display layers convert to RFC 3339.

## 4. Confirmation objects (`confirm-v1`)

```json
{
  "challenge_id": "01JTQ8XK5M2N7P9R3T5V7W9Y",
  "tool": "file_delete",
  "normalized_call_hash": "b1946ac92492d2347c6235b4d2611184e0a4c7e2b5c1a3d4e5f6a7b8c9d0e1f2",
  "principal": "device-owner",
  "issued_at_ms": 1796000000000,
  "expires_at_ms": 1796000300000
}
```

Token (opaque to consumers), computed by the kernel over the confirmed fields:

```text
mac = HMAC-SHA256(session_key,
        b"nanowarden-confirm-v1" ‖ len_prefixed(challenge_id)
        ‖ normalized_call_hash ‖ len_prefixed(principal) ‖ expires_at_be_u64
      )[0..16]
```

Single-use, principal-bound (FR-CONF-09), expiry-checked against `EvalContext.now_ms`; verification uses constant-time comparison (`hmac::verify_truncated_left`). This exact formula is normative and identical in `ARCHITECTURE.md` §4 and `DESIGN-CONFIRM-MCP.md` §1.

## 5. Audit entry (`audit-v1`)

```json
{
  "v": 1,
  "ts_ms": 1796000000123,
  "engine_version": "0.1.0",
  "policy_hash": "c82a03d1f4e5b8f3c6a9d0e1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1",
  "rule_version": "reason-codes@1, policy@default-local#3",
  "event_digest": "4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b",
  "decision": "deny",
  "reason_code": "GW-006",
  "state_fingerprint": "5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c",
  "params": { "mode": "summary", "keys": ["path"], "summary_digest": "6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d" },
  "flags": [],
  "prev_hash": "7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e",
  "hash": "8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f"
}
```

`ts_ms` is epoch milliseconds supplied by the host shell (u64; display layers convert to RFC 3339). `params.mode` ∈ {summary (default), full (explicit opt-in), envelope (session-key encrypted — FR-AUDIT-10)}. Segment fields (`segment_id`, `truncation_anchor`) appear in segment headers; rolling eviction never breaks verification (FR-AUDIT-11). Replay tiers per FR-AUDIT-12 (metadata verification always; full decision replay only with full/envelope params).

## 6. Reason codes (`reason-codes-v1`)

A governed registry, not loose strings: `{ "code": "GW-006", "severity": "high", "en": "…", "zh": "…" }`. Codes are integers prefixed `GW-`; allocation is append-only (NR-COMP-01). Seed list:

| code | meaning (en) | zh |
|---|---|---|
| GW-001 | tool not registered (nearest: …) | 工具未注册（最近似：…） |
| GW-002 | tool disabled | 工具已停用 |
| GW-003 | parameter schema violation | 参数不符合约定 |
| GW-004 | unknown parameter field | 含未知参数字段 |
| GW-005 | parameter out of range | 参数超出取值范围 |
| GW-006 | untrusted source → sensitive tool | 不可信来源触达敏感工具 |
| GW-007 | cross-channel transfer needs confirmation | 跨通道流转需确认 |
| GW-008 | sequence rule hit (loop / exfil / escalation / fanout) | 序列规则命中 |
| GW-009 | budget exceeded | 超出预算 |
| GW-010 | confirmation required | 需要人工确认 |
| GW-011 | confirmation timed out — not executed | 确认超时——未执行 |
| GW-012 | invalid confirmation token | 确认令牌无效 |
| GW-013 | policy document invalid | 策略文档非法 |
| GW-014 | capability manifest missing — deny by default | 无能力清单——默认拒绝 |
| GW-015 | internal engine error | 引擎内部错误 |
| GW-016 | engine unavailable — fail closed | 引擎不可用——高危熔断 |
| GW-017 | injection signal flagged | 命中注入信号 |
| GW-018 | outbound leak blocked (canary / secret / prompt) | 出站泄露已拦截 |
| GW-019 | decoy resource accessed | 触碰诱饵资源 |
| GW-020 | dangerous command pattern (defense-in-depth) | 危险命令模式（纵深层） |

## 7. Conformance vector format (`conformance-v1`) and runner placement

```json
{
  "id": "GV-GATE-02-001",
  "verifies": ["FR-GATE-02"],
  "desc": "duplicate JSON key must be rejected at entry",
  "input": { "raw": "{\"path\":\"a\",\"path\":\"b\"}" },
  "expect": { "error": "GW-003" }
}
```

Runner placement (normative): `nanowarden-schema` tests execute **schema and policy-validation vectors only**; the **full-pipeline conformance runner lives in the workspace integration tests** (`tests/conformance/`, unpublished target) because full vectors exercise core + audit + scan together and `nanowarden-schema` deliberately depends on none of them.

Vector classes: policy validation (incl. bottom-line rejections), entry-parsing attacks (duplicate keys, deep path `../`, symlink targets, 3-layer base64 nesting), registry/unknown-tool, taint watermark transitions, four sequence patterns, budget exhaustion, confirmation issuance/timeout/single-use, audit rolling anchor, benign corpus (must not fire — feeds the <1 % false-block acceptance, quality table §1), and v1.2 context-state/external-signal tightening. Vectors are language-independent JSON (PR-TEST-01); the suite currently ships **71 vectors across 7 files** (`nanowarden-conformance` asserts exactly 71 executed and 71 passed).

## 8. Event contract (`event-v1`)

`specs/event-v1.schema.json` defines the probe-facing `Event` envelope
(one variant per mount point, tagged by `type`). v1.2 adds two optional,
additive fields:

- `ToolCall.context_state`: `{ attributes: object, captured_at_ms: integer, ttl_ms: integer }`
  — host-attested context with a TTL, evaluated against the injected event
  clock (`captured_at_ms + ttl_ms < now_ms` = stale).
- `ToolCall.external_signals` and `InboundMessage.external_signals`: array
  of `{ source: string, risk_score: number (0..=1), label: string, confidence?: number }`
  — tighten-only external risk evidence.

All existing required fields, types and semantics are unchanged; absent
optional fields deserialize to the exact v1.0 behaviour.
