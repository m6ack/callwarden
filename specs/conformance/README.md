# NanoWarden Conformance Vectors

Language-independent JSON test vectors for the frozen contracts (`specs/*.schema.json`,
`specs/reason-codes-v1.json`, `SCHEMA-v1.md`). Every implementation of those contracts
must pass **all** vectors in this directory; the workspace runner asserts exactly 71
executed and 71 passed across 7 suite files.

Normative bases: `specs/SCHEMA-v1.md`, `docs/ARCHITECTURE.md`,
`docs/DESIGN-CONFIRM-MCP.md`, `docs/STABILITY.md`, ADR-0002.

## File layout

| File | Area | Coverage |
|---|---|---|
| `01-entry-parsing.json` | strict JSON entry + lexical normalization | duplicate keys (top & nested), non-finite numbers, trailing content, invalid UTF-8, NUL stripping, unknown param fields, deep `../` folding, Unicode NFC folding |
| `02-policy-validation.json` | `policy-v1` validation + verdict merge grid | unknown fields, empty/unknown `match`, bottom-line attempts, `risk_floor_verdict` L4, three-state precedence, cross-layer tighten-only merge |
| `03-registry-and-params.json` | capability registry & parameter checks | unregistered (nearest-name hint), disabled, missing required param, unknown param field, out-of-range, manifest-missing default deny, command allowlist, dangerous-command defense-in-depth |
| `04-taint-and-sequence.json` | taint watermark, sequence rules, honeypot | untrusted→sensitive, confirm does not clear watermark, plain message does not clear, explicit `ResetTaint`, read-then-exfiltrate, loop, risk escalation, fanout, decoy trip + quarantine |
| `05-confirm-and-audit.json` | confirmation loop + audit chain | valid token issue/consume, replay, consent-swap, principal swap, expiry, causal context on cards, chain tamper detection, truncation anchor, summary params mode |
| `06-benign-smoke.json` | false-block corpus (must NOT fire) | weather, notes read, confirmed local tidy-up, smart-home read-only, legal multi-step flow, CJK and plain-text conversation inputs |
| `07-context-and-external-signals.json` | v1.2 context-state gating + external risk signals | fresh/stale context guards (deny/confirm/default deny), backward compatibility without context_state, `min_risk` floor, self-reported approval bypass attempt, external deny/confirm/taint thresholds, `0.0` non-relaxation against kernel deny/need_confirm, out-of-range score handling, policy validation of new fields |

## Vector format

Each file is one JSON object:

```json
{
  "suite": "area-name",
  "vectors": [
    {
      "id": "GV-AREA-001",
      "verifies": ["FR-GATE-02"],
      "desc": "one-line description",
      "input": { },
      "expect": { }
    }
  ]
}
```

- `id` — globally unique across all files, pattern `^GV-[A-Z0-9]+-[0-9]{3}$`.
- `verifies` — contract/requirement identifiers (FR-*/NR-*/PR-*) used for traceability.
- `desc` — English, one line.
- `input` / `expect` — shapes depend on `input.target`, below. `expect` states the
  **observable outcome only**; it never prescribes internal design.

## Targets and input/expect shapes

### `entry-parse` — strict JSON profile (ADR-0002) + kernel normalization

`input`: `{ "target": "entry-parse", "raw": "<exact JSON text>" }`
or `{ "target": "entry-parse", "raw_base64": "<base64 of raw bytes>" }` when the bytes are
not representable as a JSON string (invalid UTF-8, NUL).

`expect`: `{ "accept": true, "normalized": { ... } }` (normalized = post-normalization
value where asserted) **or** `{ "error": "GW-003" }`.

Strict profile rejects: duplicate keys at any depth, `NaN`/`Infinity`/`-Infinity`,
invalid UTF-8, trailing content after the top value. Kernel normalization then strips NUL,
applies Unicode NFC and folds `..` path segments (FR-GATE-13 split: host `realpath` facts
arrive pre-resolved; the kernel never does I/O).

### `policy-validate` — `policy-v1` document validation

`input`: `{ "target": "policy-validate", "policy": { ... } }`
`expect`: `{ "accept": true }` **or** `{ "error": "GW-013" }`.

### `pipeline` — full evaluation pipeline (runner: `crates/nanowarden-conformance`)

```json
{
  "target": "pipeline",
  "policies": { "agent": { ... }, "device": { ... } },
  "registry": { "active": [ <capability-v1 entries> ], "disabled": ["tool-name"] },
  "ctx": { "now_ms": 1796000000000, "session_key_hex": "00112233445566778899aabbccddeeff" },
  "events": [ <Event> ]
}
```

All keys except `events` are optional; `policy` (single document) may be used instead of
`policies`. Layer merge order is console → fleet → device → agent (FR-POL-01, tighten-only).
Defaults: `ctx.now_ms` = `1796000000000`, `session_key_hex` =
`00112233445566778899aabbccddeeff`, one session `s-1`, principal `device-owner`.

`expect`: `{ "verdicts": [ <VerdictExpect> ], "quarantined": true }` — `verdicts` contains
exactly one entry per **verdict-producing** event, in order. State-only events (session
boundaries, inbound messages, tool results, context injections, output checks) contribute
state transitions but no verdict entry.

`VerdictExpect` keys (all optional except `verdict`):

| Key | Meaning |
|---|---|
| `verdict` | `allow` / `allow_flagged` / `deny` / `need_confirm` |
| `reason_code` | exact `GW-*` code asserted (bottom line 2) |
| `reason_code_present` | `true` — a reason code from the registry must be present; used where the frozen seed registry does not pin the allocation |
| `nearest` | nearest registered tool name reported with `GW-001` |
| `causal_context_present` | `true` — `summary_facts.causal_context` must be present (FR-CONF-11) |
| `causal_taint_source` | asserted `causal_context.taint_source` (`null` = must be absent) |
| `no_raw_json_render` | `true` — decision output must carry reason + summary facts only, never an edge-rendered human string or raw JSON dump (FR-CONF-08) |

### Event encoding (canonical, one object per entry in `events`)

Event field names follow `ARCHITECTURE.md` §3.1. Defaults (omit to use): `session` `s-1`,
`principal` `device-owner`, `source` `trusted`, `channel` `LocalUser`, `scan_findings` `[]`,
`resolved_paths` `[]`, `extractables` `[]`, `ok` `true`, `confirm_token` absent.

```text
{ "type": "tool_call",       "tool", "args": {...}, "source", "channel",
  "confirm": { "challenge_from": N, "reuse": true?, "mac_hex": "..."? },
  "at_ms"?: epoch-ms override of ctx.now_ms for this call,
  "principal"?: override, "resolved_paths": [ {"path","resolved"} ] }
{ "type": "tool_result",     "tool", "ok", "data_class", "content_digest": "<64hex>" }
{ "type": "context_injected","content_digest" }
{ "type": "inbound_message", "content_digest" }
{ "type": "model_request",   "prompt_digest", "tools_offered": [...] }
{ "type": "output_checked",  "content_digest", "findings": [], "final_chunk": true }
{ "type": "asset_change",    "asset_kind": "Skill"|"Memory"|"Config", "content_digest" }
{ "type": "schedule_trigger","job_id", "authorized_at_ms" }
{ "type": "reset_taint",     "confirm": { "challenge_from": N } }
{ "type": "session_begin" }  { "type": "session_end" }
```

`confirm.challenge_from` — index into the `verdicts` of earlier events; the harness mints
a `ConfirmToken` for that recorded challenge with the vector `session_key` and attaches it
to this call. `reuse: true` mints the identical token again after it was consumed (replay).
`mac_hex` overrides the MAC with explicit bytes (corruption cases). Token minting for
`reset_taint` follows the same `confirm` shape over the canonical reset call.

### `audit-verify` — audit chain verification

`input`: `{ "target": "audit-verify", "entries": [ <audit-v1 entries> ] }`
`expect`: `{ "chain_valid": true }` or `{ "chain_valid": false, "broken_at": N }` (0-based
index of the first failing entry).

Rolling truncation:
`input`: `{ "target": "audit-verify", "evicted_tail_hash": "<64hex>",
            "segment_header": { "segment_id", "truncation_anchor" },
            "next_entries": [ ... ] }`
`expect`: `{ "anchor_ok": true }` — the anchor equals the declared evicted tail digest and
the next segment's first `prev_hash` chains onto it.

Summary params mode:
`input`: `{ "target": "audit-verify", "entry": { ... } }`
`expect`: `{ "schema_valid": true, "mode": "summary", "no_raw_params": true }`.

## Normative encodings pinned by these vectors

**Canonical JSON** (audit chain & any digest over documents): UTF-8 bytes of the JSON value
serialized with object keys sorted lexicographically at every depth, `null`-valued keys
omitted, separators `,` and `:`, no insignificant whitespace, `ensure_ascii=false`
(non-ASCII characters stay raw).

**Audit chain**: `hash_n = SHA256( ASCII(prev_hash) ‖ canonical_json(entry without "hash") )`,
hex lowercase; genesis `prev_hash` is 64 ASCII zeros. `truncation_anchor` of a new segment
equals the `hash` of the evicted segment's tail entry (FR-AUDIT-11).

**ConfirmToken MAC** (identical to the normative formula; the byte encoding below is pinned
by these vectors and must be implemented exactly):

```text
mac = HMAC-SHA256(session_key,
        b"nanowarden-confirm-v1"
        ‖ u32be(len) ‖ utf8(challenge_id)
        ‖ bytes.fromhex(normalized_call_hash)
        ‖ u32be(len) ‖ utf8(principal)
        ‖ u64be(expires_at_ms)
      )[0..16]           // rendered as 32 lowercase hex chars
```

`len_prefixed(x)` = 4-byte unsigned big-endian byte length followed by the UTF-8 bytes.
Vector `session_key_hex` is 16 bytes; HMAC accepts it directly.

## Runner placement (normative, SCHEMA-v1 §7)

`nanowarden-schema` unit tests execute `entry-parse` and `policy-validate` vectors only.
The full-pipeline runner (`pipeline`, `audit-verify`) lives in `crates/nanowarden-conformance`
because it needs core + audit + scan together and `nanowarden-schema` deliberately depends
on none of them.
