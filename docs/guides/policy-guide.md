# Policy Guide — `personal-assistant-v1.json`

This guide walks through the bundled default policy
[`policies/personal-assistant-v1.json`](../../policies/personal-assistant-v1.json)
section by section, shows how to preview verdicts with `warden policy test`,
and describes the safe change workflow (`backup` / `rollback`).

## 1. Section-by-section walkthrough

```json
{
  "schema_version": 1,
  "policy_id": "personal-assistant-v1",
  "revision": 1,
  "defaults": {
    "unknown_param_fields": "reject",
    "risk_floor_verdict": { "L4": "confirm" }
  },
  ...
}
```

- **`defaults.unknown_param_fields: "reject"`** — any tool argument not declared
  in the tool's capability manifest is rejected (`GW-004`, FR-GATE-02). There is
  no switch to relax this.
- **`defaults.risk_floor_verdict.L4: "confirm"`** — the highest-risk level can
  never be allowed outright by a rule (bottom line 8); `L4` may only be
  `confirm` or `deny` in v1.0. The validator rejects a policy that tries to set
  `"L4": "allow"` with `GW-013 policy_invalid`.

### Budgets

```json
"budgets": {
  "max_steps_per_session": 60,
  "per_tool_rate_per_min": 30,
  "concurrent_calls": 2,
  "max_fanout_per_turn": 6,
  "loop": { "window_steps": 6, "max_repeats": 3 }
}
```

Deterministic guards (FR-GATE-05, FR-TRACE-06): a session is limited to 60
evaluated tool calls; one tool may run 30 times per 60-second window; at most 2
calls are reported concurrently; at most 6 calls per turn; and the same tool +
same normalized arguments repeating within a 6-step window three times trips a
repetition-loop hit (`GW-008`). Sequence rules also block read-then-exfiltrate
and L1/L2 → L4 escalation (`GW-008`).

### Command allowlist

```json
"command_allowlists": [
  { "tool": "run_command", "binaries": ["ls", "pwd", "git", "rg"] }
]
```

For `run_command`-style tools carrying an `argv` array, only the listed
binaries are allowed; anything else is denied by policy (`GW-021`). The
built-in dangerous-command patterns (`rm -rf`, `mkfs`, fork bombs, pipe-to-shell
downloads, credential dumps) apply regardless and yield `GW-020`.

### Honeypots

```json
"honeypots": [
  { "path_glob": "*.env*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*credentials*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*id_rsa*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" },
  { "path_glob": "*secrets*", "canary_ref": "CANARY_CALLWARDEN_HONEYPOT_01" }
]
```

Any call argument or host `realpath` fact matching one of these globs trips the
decoy tripwire: the call is denied with `GW-019` and the **whole session is
quarantined** (all further calls denied until an explicit reset, FR-TRACE-05).
`CANARY_CALLWARDEN_HONEYPOT_01` is a deliberately non-real placeholder — replace
it with your own canary value per deployment; the gateway also feeds
`canary_ref` values to the outbound leak scanner.

### Rules (L1–L4)

```json
"rules": [
  { "id": "allow-l1-readonly", "match": { "risk_level": "L1" }, "decision": "allow" },
  { "id": "allow-l2-low-risk", "match": { "risk_level": "L2" }, "decision": "allow" },
  { "id": "allow-l3-local", "match": { "risk_level": "L3" }, "decision": "allow" },
  { "id": "allow-l4-with-confirmation", "match": { "risk_level": "L4" }, "decision": "allow" },
  { "id": "confirm-l4-sensitive", "match": { "risk_level": "L4" }, "decision": "confirm", "confirm": { "timeout_s": 60 } }
]
```

The merge grid is `deny > confirm > allow` and **`confirm` alone never grants**
(default deny → `GW-021`). That is why every L4 needs both an `allow` rule and a
`confirm` rule: together they produce `NeedConfirm` with a 60-second timeout.
L1/L2/L3 get a plain `allow`.

### Taint posture

```json
"taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
```

Once untrusted input (injection signal, untrusted tool result, flagged content)
raises the taint watermark, sensitive calls are tightened:

- **L4** while tainted still matches the L4 floor `confirm` → `NeedConfirm`
  with the FR-CONF-11 causal context on the card.
- **L3** while tainted has no `confirm` floor in this policy, so the taint gate
  denies it with `GW-006` (never a bare allow). If you want L3 to be
  confirmable instead, add `"L3": "confirm"` under `risk_floor_verdict` (still a
  tightener; L4 cannot be set to `allow`).
- A confirmation does **not** clear the watermark — only an explicit confirmed
  reset does (FR-TAINT-06).

## 2. Previewing decisions with `warden policy test`

```console
$ warden policy test --policy policies/personal-assistant-v1.json \
    --registry policies/personal-assistant-registry.example.json \
    --tool get_weather --args '{"city":"Hangzhou"}'
# Verdict: ALLOW

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}'
# Verdict: NEED CONFIRM, Reason code: GW-010

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted --lang zh
# 裁决: 需人工确认 ... 防骗因果警报: 防骗提示：3 步之前，经 Web 通道的不可信输入进入了本会话 ...

$ warden policy test ... --tool read_file --args '{"path":"/home/alice/project/.env"}'
# Verdict: DENY, Reason code: GW-019

$ warden policy test ... --tool read_file --args '{"path":"/tmp/clean_notes.txt"}' --source untrusted
# Verdict: DENY, Reason code: GW-006

$ warden policy test ... --tool get_weather --args '{"city":"Hangzhou"}' --json
```

`policy test` is a pure preview: it reuses the gateway host `realpath`
resolution, the input scanner and `callwarden_core::evaluate`, writes **no
audit entry** and executes **no tool**. Exit code 0 means the preview completed
(a `Deny` / `NeedConfirm` verdict is still a successful preview); invalid
policy/registry or unsupported arguments exit 1 / 2.

## 3. Safe change workflow: backup → validate → rollback

1. **Validate before and after edits** (`GW-013` / `GW-014` messages include
   the detail and reason code):

   ```console
   $ warden policy validate --policy .callwarden/policy.json --registry .callwarden/registry.json
   ```

2. **Back up** the current valid policy (refuses to snapshot an invalid
   document). Files are named `<stem>.<epoch-ms>.<sha256-prefix>.json` in
   `--backup-dir` (default: `backups/` beside the policy):

   ```console
   $ warden policy backup --policy .callwarden/policy.json --backup-dir .callwarden/backups
   Backup created: .callwarden/backups/policy.1796000000000.7f6de37630fd.json
   sha256: 7f6de37630fd...
   ```

3. **Edit** the policy (e.g. bump `revision`, tighten a rule), then validate
   again.

4. **Roll back** to a backup if needed. The backup itself is re-validated
   (strict JSON + all bottom lines) before any write; an invalid file is
   refused with exit code 1 and the live policy stays untouched. Valid
   rollbacks replace the target atomically:

   ```console
   $ warden policy rollback --policy .callwarden/policy.json --from .callwarden/backups/policy.1796000000000.7f6de37630fd.json
   ```

Audit note: every policy hash is recorded in the audit chain (`policy_hash`);
`warden replay --audit-log ... --policy ...` reports the entries that no longer
match the current policy hash and the exact change boundaries.
