# Policy Guide — `personal-assistant-v1.json`

This guide walks through the bundled default policy
[`policies/personal-assistant-v1.json`](../../policies/personal-assistant-v1.json)
section by section, shows how to preview verdicts with `warden policy test`,
and describes the safe change workflow (`backup` / `rollback`).

## 0. Four profiles × Task Cage: pick in 5 seconds

Not sure where to start? Pick a profile first, then decide whether to open a
task cage for the working directory:

| Profile (`warden policy profile`) | L3 read/inspect actions | L4 high-risk actions | What the Task Cage pre-approves | Who it is for |
|---|---|---|---|---|
| **interactive** (recommended default) | allowed | confirmation card | in-cage writes + read-only inspection commands | Everyday human-in-the-loop use without interruptions |
| **observe** | allowed | confirmation card (same verdicts as interactive) | same as interactive; pairs with `--observe-log` | Run `warden learn` weekly reports first, then tighten automatically |
| **strict** | confirmation card | denied outright | read-only cage commands only | Sensitive machines and unattended runs; tighten first |
| **readonly** | denied outright | denied outright | nothing (explicit deny outranks the cage) | Pure inspection/forensics; only L1/L2 listings stay allowed |

The Task Cage is orthogonal to the profile: `warden cage add-dir <dir>`
pre-approves writes into a directory, and `warden cage enable-readonly`
additionally allows the read-only command whitelist (`ls`/`df`/`cat`).
Honeypots (`GW-019`), dangerous-command patterns (`GW-020`), the taint
watermark and explicit denies outrank the cage in **every profile × cage
combination** — the cage only pre-approves in-cage writes and never relaxes
a safety floor. Mistakes roll back with `warden policy rollback`.

### Built-in scenario policy packs (`warden pack list / show / apply`)

Need a ready-made posture without tuning individual fields? `warden` compiles
in four curated `policy-v1` scenario packs (works from any working directory,
strictly validated before writing, and creates a `warden policy rollback`
compatible backup automatically):

| Pack (`warden pack apply`) | L3 / L4 posture | Key traits | Best for |
|---|---|---|---|
| **`grunt-work`** | L3 allow · L4 confirm (supports `--work-dir`) | Interactive confirm + Task Cage + read-only command whitelist (`ls`/`df`/`cat`/`git status`) + skill/memory protection | Everyday local personal grunt work (recommended) |
| **`cron-safe`** | L3/L4 gated (supports `--work-dir`) | Only clean in-cage writes & read-only inspection auto-allow; outside writes & taint blocked; tight budgets (30 steps / 15 per min) | Scheduled / unattended background jobs |
| **`mcp-sandbox`** | L3 confirm · L4 hard deny | Denies all L4 destructive/external calls and unregistered tools, 8 expanded honeypots (`.pem`/`.key`/`kube`/`token`), minimal allowlist | Untrusted third-party MCP servers |
| **`edge-readonly`** | L3/L4 hard deny | Allows L1/L2 read-only queries only, 20-step / 10-per-min budget, blocks all write/delete/execute | Edge boxes, Raspberry Pi, read-only inspection |

```console
$ warden pack list                                          # list all 4 packs
$ warden pack show cron-safe                                # inspect summary & JSON
$ warden pack apply cron-safe --work-dir "$HOME/claw-work"  # backup + apply
$ warden policy rollback --policy ~/.nanowarden/policy.json # restore anytime
```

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
  in the tool's capability manifest is rejected (`GW-004`). There is
  no switch to relax this.
- **`defaults.risk_floor_verdict.L4: "confirm"`** — the highest-risk level can
  never be allowed outright by a rule (bottom line 8); `L4` may only be
  `confirm` or `deny`. The validator rejects a policy that tries to set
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

Deterministic guards: a session is limited to 60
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
  { "path_glob": "*.env*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*credentials*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*id_rsa*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" },
  { "path_glob": "*secrets*", "canary_ref": "CANARY_NANOWARDEN_HONEYPOT_01" }
]
```

Any call argument or host `realpath` fact matching one of these globs trips the
decoy tripwire: the call is denied with `GW-019` and the **whole session is
quarantined** (all further calls denied until an explicit reset).
`CANARY_NANOWARDEN_HONEYPOT_01` is a deliberately non-real placeholder — replace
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

### Task Cage (v1.4)

```json
"task_cage": {
  "write_dirs": ["/home/me/claw-work/out"],
  "readonly_commands": ["ls", "df", "du", "pwd", "wc", "head", "tail", "grep", "cat", "git status", "git diff", "git log"]
}
```

An explicit operator pre-authorization for local grunt-work. The kernel
upgrades a merged `need_confirm` to a bare `allow` — and nothing else — when
ALL five conditions hold: the write target sits strictly inside a
`write_dirs` directory, the target is neither a honeypot nor a protected
skill/memory surface nor a sensitive path (`.env`/`.ssh`/`.aws`/`.gnupg`),
the session is clean (no quarantine, no untrusted taint, no governed scan
finding), no explicit deny rule matched, and the write content carries no
injection signal. A read-only command passes the same way when it is a
single simple command (no pipes, redirects, substitution or chaining) whose
argv starts with one of the whitelisted prefixes. Everything else — deny,
honeypots, dangerous commands, unattended fail-closed — keeps tightening
exactly as before. Manage it with `warden cage show / add-dir /
enable-readonly / clear`; absent `task_cage` means the strict v1.0–v1.3
posture everywhere.

### Taint posture

```json
"taint": { "on_untrusted_watermark": "confirm_or_deny_for_L3_L4", "reset": "explicit_only" }
```

Once untrusted input (injection signal, untrusted tool result, flagged content)
raises the taint watermark, sensitive calls are tightened:

- **L4** while tainted still matches the L4 floor `confirm` → `NeedConfirm`
  with the causal context on the card.
- **L3** while tainted has no `confirm` floor in this policy, so the taint gate
  denies it with `GW-006` (never a bare allow). If you want L3 to be
  confirmable instead, add `"L3": "confirm"` under `risk_floor_verdict` (still a
  tightener; L4 cannot be set to `allow`).
- A confirmation does **not** clear the watermark — only an explicit confirmed
  reset does.

## 2. Previewing decisions with `warden policy test`

```console
$ warden policy test --policy policies/personal-assistant-v1.json \
    --registry policies/personal-assistant-registry.example.json \
    --tool get_weather --args '{"city":"Hangzhou"}'
# Verdict: ALLOW

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}'
# Verdict: NEED CONFIRM, Reason code: GW-010

$ warden policy test ... --tool file_delete --args '{"path":"/tmp/old.txt"}' --tainted --lang zh
# 判定: 需人工确认 ... 防骗因果警报: 防骗提示：3 步之前，经 Web 通道的不可信输入进入了本会话 ...

$ warden policy test ... --tool read_file --args '{"path":"/home/alice/project/.env"}'
# Verdict: DENY, Reason code: GW-019

$ warden policy test ... --tool read_file --args '{"path":"/tmp/clean_notes.txt"}' --source untrusted
# Verdict: DENY, Reason code: GW-006

$ warden policy test ... --tool get_weather --args '{"city":"Hangzhou"}' --json
```

`policy test` is a pure preview: it reuses the gateway host `realpath`
resolution, the input scanner and `nanowarden_core::evaluate`, writes **no
audit entry** and executes **no tool**. Exit code 0 means the preview completed
(a `Deny` / `NeedConfirm` verdict is still a successful preview); invalid
policy/registry or unsupported arguments exit 1 / 2.

## 3. Safe change workflow: backup → validate → rollback

1. **Validate before and after edits** (`GW-013` / `GW-014` messages include
   the detail and reason code):

   ```console
   $ warden policy validate --policy .nanowarden/policy.json --registry .nanowarden/registry.json
   ```

2. **Back up** the current valid policy (refuses to snapshot an invalid
   document). Files are named `<stem>.<epoch-ms>.<sha256-prefix>.json` in
   `--backup-dir` (default: `backups/` beside the policy):

   ```console
   $ warden policy backup --policy .nanowarden/policy.json --backup-dir .nanowarden/backups
   Backup created: .nanowarden/backups/policy.1796000000000.7f6de37630fd.json
   sha256: 7f6de37630fd...
   ```

3. **Edit** the policy (e.g. bump `revision`, tighten a rule), then validate
   again.

4. **Roll back** to a backup if needed. The backup itself is re-validated
   (strict JSON + all bottom lines) before any write; an invalid file is
   refused with exit code 1 and the live policy stays untouched. Valid
   rollbacks replace the target atomically:

   ```console
   $ warden policy rollback --policy .nanowarden/policy.json --from .nanowarden/backups/policy.1796000000000.7f6de37630fd.json
   ```

Audit note: every policy hash is recorded in the audit chain (`policy_hash`);
`warden replay --audit-log ... --policy ...` reports the entries that no longer
match the current policy hash and the exact change boundaries.

## 4. Observation-driven least privilege: `warden learn` & `warden lock`

Hand-writing a tight policy is the hardest part of getting started. The
gateway can instead record a **privacy-preserving observation log** and
`warden learn` turns it into a least-privilege `policy-v1` draft.

1. **Record observations** — add `--observe-log <path>` to the gateway. One
   JSONL line per tool call records only the structural envelope: tool,
   registry risk level, verdict, reason code, the resolved **parent
   directory prefixes**, lowercase URL **hosts** (no userinfo/path/query)
   and the per-session step. Raw argument values, file contents and secrets
   are never written.

   ```console
   $ nanowarden-gateway --policy .nanowarden/policy.json \
       --registry .nanowarden/registry.json \
       --audit-log .nanowarden/audit.jsonl \
       --observe-log .nanowarden/observe.jsonl \
       --confirm-mode loopback -- <your-mcp-server-cmd>
   ```

2. **Synthesize a draft** — `warden learn` accepts only `allow` /
   `allow_flagged` observations that did not trip a honeypot (`GW-019`).
   Denied, need-confirm and honeypot records are counted in the summary and
   **never become permissions**:

   ```console
   $ warden learn --observe-log .nanowarden/observe.jsonl \
       --registry .nanowarden/registry.json \
       --out .nanowarden/learned-policy.json
   ```

   What the generated draft contains:

   - **one precise rule per actually observed tool** (all broad risk-level
     allow rules from the default policy are removed);
   - for path-taking tools, `match.resource` globs built from the observed
     parent directories (e.g. `/workspace/notes/**`) — reading files outside
     those trees is denied (`GW-021`);
   - for observed **L4** tools, a paired `allow` + `confirm` rule
     (`confirm.timeout_s` inherited from the base policy or 60 s, never
     below 10 s) — the L4 human-confirmation floor is never weakened;
   - **tightened budgets**: `max_steps_per_session` from the maximum
     observed session step and `per_tool_rate_per_min` from the busiest
     60-second window, each `× --headroom` (default `1.5`, ceiling),
     floored by `--min-steps` (default `10`) and always
     `min(base, learned)` — budgets can only tighten, never widen;
   - inherited `defaults` (`unknown_param_fields: reject`, L4 floor),
     `honeypots`, `taint` and only the observed `command_allowlists`;
   - the result is validated with `parse_and_validate_policy` before it is
     written — an invalid draft is never saved.

   Options: `--base-policy <path>` (default: the bundled
   `personal-assistant-v1`), `--policy-id <id>` (default:
   `<base-id>-learned`), `--headroom`, `--min-steps`, `--json`.

3. **Lock it in** — review the diff, confirm, and let `warden lock` back up
   the live policy first:

   ```console
   $ warden lock --draft .nanowarden/learned-policy.json \
       --policy .nanowarden/policy.json
   # shows policy_id / revision / rule / tool / budget changes, asks [y/N]
   # (answer y, or pass --yes for non-interactive scripts)
   # -> writes backups/policy.<ts>.<sha256-prefix>.json first,
   #    atomically replaces the live policy and re-validates it,
   #    then prints the exact rollback command
   ```

   An invalid draft or a declined prompt leaves the live policy and backup
   directory untouched.

4. **Roll back if needed**:

   ```console
   $ warden policy rollback --policy .nanowarden/policy.json \
       --from .nanowarden/backups/policy.<ts>.<sha256-prefix>.json
   ```

### Weekly observation digest

Before synthesizing a draft, `warden learn --summary` prints a weekly digest
without writing any file: time range, allow/allow_flagged/deny/need_confirm
distribution, top tools and risk levels, filtered attack/honeypot probe
counts and a copy-paste learn + lock next command (`--json` and `--lang zh|en`
supported). For issue reports, `warden diag --config-dir .nanowarden --out
diag.json` exports a redacted policy/registry/audit-chain snapshot that never
includes environment variables, secrets, raw messages, raw arguments or local
paths.

If you already have a hand-tuned base policy (custom honeypots, budgets or
command allowlists), pass it with `--base-policy`; `learn` inherits its
guard floors and only tightens what it observes.
