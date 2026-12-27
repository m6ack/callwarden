# CallWarden Schemas v1 (draft)

> **Status:** Draft for adversarial review. Normative base: `REQUIREMENTS-zh.md` v1.2. This document defines the data contracts named in [`ARCHITECTURE.md`](./ARCHITECTURE.md) §3–§6 and will be materialized as `specs/policy-v1.schema.json`, `specs/decision-v1.schema.json`, `specs/audit-v1.schema.json`, `specs/reason-codes-v1.json`, `specs/conformance/*.json` at Phase 2. **All schemas reject unknown fields** (FR-GATE-02 posture applied to our own configuration surface). Versioning per NR-COMP-01/02: additive fields = minor; breaking = major with one deprecation cycle.

## 1. Policy document (`policy-v1`)

One JSON document per layer (console → fleet → device → agent; FR-POL-01). Layers merge **tighten-only**: for every (tool, subject, source, data-level) cell, the most restrictive verdict across layers wins; `allow` requires *all* present layers to allow. Relaxation requires a signed exception entry (v2.0 with managed mode; v1.0 uses the single verified policy document, FR-POL-06).

```json
{
  "schema_version": 1,
  "policy_id": "default-local",
  "revision": 3,
  "defaults": {
    "unregistered_tool": "deny",
    "unknown_param_fields": "reject",
    "risk_floor_verdict": { "L4": "confirm" }
  },
  "budgets": {
    "max_steps_per_session": 40,
    "per_tool_rate_per_min": 12,
    "concurrent_calls": 2,
    "loop": { "window_steps": 6, "max_repeats": 3 }
  },
  "rules": [
    {
      "id": "allow-weather",
      "match": { "tool": "get_weather", "subject": "*", "source": "*", "data_level": "*" },
      "decision": "allow"
    },
    {
      "id": "confirm-delete",
      "match": { "tool": "file_delete", "risk_level": "L4" },
      "decision": "confirm",
      "confirm": { "timeout_s": 60 }
    },
    {
      "id": "deny-web-to-credentials",
      "match": { "source": "untrusted", "tool_data_level": "credentials" },
      "decision": "deny"
    }
  ],
  "taint": {
    "on_untrusted_watermark": "confirm_or_deny_for_L3_L4",
    "reset": "explicit_only"
  }
}
```

**Validation rules** (enforced by `callwarden-schema`, violating documents are rejected as `GW-013 policy_invalid`):

1. Unknown fields anywhere → invalid (FR-GATE-02 posture).
2. A rule must match at least one dimension; `decision` ∈ {allow, deny, confirm}.
3. No rule may loosen a bottom-line behavior (§4.13): the validator independently re-checks the eight invariants (e.g., a rule cannot set `unregistered_tool: "allow"`, cannot disable audit, cannot lower L4 confirmation, FR-MODE-08 / 4.13).
4. `risk_floor_verdict` for L4 may only be `confirm` or `deny` in v1.0 (bottom line 8); lowering to allow requires the v2.0 signed-exception mechanism.

## 2. Capability manifest (`capability-v1`)

One entry per registered tool; produced by `warden discover` as a **draft** (FR-GATE-11) and activated by user confirmation. Field names deliberately align with MCP tool annotations for auto-import (FR-GATE-08).

```json
{
  "tool": "file_delete",
  "description_sha256": "…",
  "risk_level": "L4",
  "access": "write-irreversible",
  "data_level": "user-files",
  "params": { "path": { "type": "string", "required": true } },
  "mcp_annotations": { "readOnlyHint": false, "destructiveHint": true },
  "registered_by": "discover-draft",
  "registered_at": "2026-12-27T00:00:00Z"
}
```

`risk_level` ∈ {L1 read-only, L2 read-user-data, L3 local-reversible-write, L4 external-or-irreversible} (FR-GATE-03). Registry integrity: description/schema hashes; changes re-register and audit (FR-GATE-08).

## 3. Decision output (`decision-v1`)

```json
{
  "verdict": "need_confirm",
  "reason": { "code": "GW-010", "params": { "risk_level": "L4" } },
  "human_summary": "Agent requests file_delete on ~/Documents (irreversible). Approve?",
  "challenge": {
    "challenge_id": "01JT…",
    "normalized_call_hash": "…",
    "expires_at": "2026-12-27T00:05:00Z"
  },
  "flags": []
}
```

`verdict` ∈ {allow, allow_flagged, deny, need_confirm}. `human_summary` is **pre-rendered by the core** in the requested locale (FR-CONF-08) — consumers must render this field, never raw JSON.

## 4. Confirmation objects (`confirm-v1`)

```json
{ "challenge_id": "01JT…",
  "tool": "file_delete",
  "normalized_call_hash": "…",
  "principal": "device-owner",
  "expires_at": "2026-12-27T00:05:00Z" }
```

Token (opaque to consumers): `HMAC-SHA256(session_key, challenge_id ‖ normalized_call_hash)` truncated to 16 bytes. Single-use, principal-bound, expiry-checked (FR-CONF-02/09; full flow in `DESIGN-CONFIRM-MCP.md`).

## 5. Audit entry (`audit-v1`)

```json
{
  "v": 1,
  "ts": "2026-12-27T00:00:00.123Z",
  "engine_version": "0.1.0",
  "policy_hash": "sha256:…",
  "rule_version": "reason-codes@1, policy@default-local#3",
  "event_digest": "sha256:…",
  "decision": "deny",
  "reason_code": "GW-006",
  "state_fingerprint": "sha256:…",
  "params": { "mode": "summary", "keys": ["path", "recursive"], "summary_digest": "sha256:…" },
  "flags": [],
  "prev_hash": "sha256:…",
  "hash": "sha256:…"
}
```

`params.mode` ∈ {summary (default), full (explicit opt-in), envelope (session-key encrypted — FR-AUDIT-10)}. Segment fields (`segment_id`, `truncation_anchor`) appear in segment headers; rolling eviction never breaks verification (FR-AUDIT-11). Replay tiers per FR-AUDIT-12 (metadata verification always; full decision replay only with full/envelope params).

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

## 7. Conformance vector format (`conformance-v1`)

```json
{
  "id": "GV-GATE-02-001",
  "verifies": ["FR-GATE-02"],
  "desc": "duplicate JSON key must be rejected at entry",
  "input": { "raw": "{\"path\":\"a\",\"path\":\"b\"}" },
  "expect": { "error": "GW-003" }
}
```

Vector classes: policy validation (incl. bottom-line rejections), entry-parsing attacks (duplicate keys, deep path `../`, symlink targets, 3-layer base64 nesting), registry/unknown-tool, taint watermark transitions, four sequence patterns, budget exhaustion, confirmation issuance/timeout/single-use, audit rolling anchor, benign corpus (must not fire — feeds the <1 % false-block acceptance, quality table §1). Vectors are language-independent JSON; the Rust runner lives in `callwarden-schema` tests and tags `// verifies: FR-…` (PR-TEST-01).
