# CallWarden Showcase — See the Gate in 30 Seconds

CallWarden is a **deterministic, on-device security gate for local-small-model
AI agents**: the model may propose any tool call, but every call crosses a
rule-driven gate that returns `ALLOW` / `DENY` / `NEED_CONFIRM` in
milliseconds, fully offline, and records every verdict in a tamper-evident
audit hash chain.

This page is the quick tour for technical communities (Hacker News, Reddit,
V2EX, 掘金 and friends): one copy-paste command, what to look for, and an
honest account of what CallWarden does **not** do.

## The 30-second demo

Build once (`cargo build --release -p callwarden-cli`) or install a release
package, then run:

```console
$ scripts/demo_showcase.sh                 # Chinese terminal narration
$ scripts/demo_showcase.sh --lang en       # English terminal narration
```

The script uses only a temporary directory (removed on exit) and shows three
things:

1. **`warden redteam`** — a 100% dry-run 60-second security check replaying
   **57 attacks across 12 categories** and **511 bilingual benign cases**:
   57/57 attacks intercepted, 0/300 benign tool false blocks, 0/511 scanner
   false flags, P50/P99 latency per category, in roughly 0.01 s on an Apple
   Silicon host.
2. **`warden policy test`** — the deterministic gate blocks a destructive
   `run_command` (`rm -rf /` → `GW-020`) and a `.env` honeypot decoy
   (`GW-019`) without executing anything.
3. **`warden learn --summary` + `warden diag`** — a weekly observation digest
   (verdict distribution, top tools/risk levels, filtered attack/honeypot
   probes, copy-paste learn+lock next command) and a **redacted diagnostic
   snapshot** with policy/registry validity and audit-chain health — no env
   vars, secrets, raw messages, raw arguments or local paths.

## What you just saw (and why it matters)

- **Deterministic hot path.** The same `(state, policy, event)` always yields
  the same verdict. There is no second "safety model", no network call and no
  sampling in the decision path; time and randomness enter as plain data.
- **Tighten-only nine-stage pipeline.** Strict JSON parse → normalization →
  registry → parameter validation → dangerous-command patterns → honeypot
  tripwire → taint watermark → sequence rules → cross-layer policy merge
  (`deny > confirm > allow`; `confirm` alone never grants).
- **No-bypass audit chain.** Every decision is chained before an `ALLOW` is
  delivered; `warden replay` verifies the chain and names the first broken
  entry on tampering.
- **v1.2 additions beyond the core gate.** Anti-obfuscation scanning
  (traditional/simplified fold + SimHash), outbound PII redaction, write-time
  skill/memory pre-scan, TTL-checked `context_state` guards and an optional
  external risk inspector — plus the optional standalone read-only
  `callwarden-dashboard` (separate archive, `--with-dashboard` opt-in).
- **v1.2.1 OpenClaw native plugin & public benchmarks.** One-line native
  OpenClaw 2026 plugin (zero proxy/port) with the 27-tool
  `policies/openclaw-registry.example.json` capability list, a `glob_match`
  honeypot wildcard fix, the MIT InjecAgent benchmark (1,054 unique cases)
  and the live OpenClaw Bare-vs-Guarded 24-task comparison.
- **Machine-checked contracts.** 71 language-neutral conformance vectors and
  frozen `policy-v1` / `event-v1` / `capability-v1` / `decision-v1` / `audit-v1` schemas;
  the C ABI (`cw_*`) and 1.x compatibility promises live in
  [`docs/STABILITY.md`](STABILITY.md).

## How it is positioned (honestly)

| Category | Typical job | CallWarden's difference |
|---|---|---|
| Prompt / content guardrails | Filter model text for risky patterns | CallWarden gates **actions before execution** (tool calls, confirmation tokens, audit chain), and its prompt/output scanner only tightens decisions — it is never the authoritative control |
| Safety classifier models | Add another model to score risk | Zero model on the hot path: deterministic rules, reproducible verdicts, no added latency/attack surface |
| OS sandbox / container isolation | Restrict what a process can do | Complementary, not a replacement: CallWarden decides allow/deny/need-confirm and records why; pair it with an OS sandbox for hard execution isolation |
| Cloud dashboards / hosted proxies | Central policy and visibility | Local-first and offline: loopback-only gateway/proxy, SQLite-style embeddable core, no data leaves the device by default |

No competitor is named or trivially "beaten" here — the table simply explains
which layer CallWarden occupies and how it composes with the others.

## Reproducible numbers and honest limits

- **Offline corpus check**: 57/57 attacks intercepted; 0/300 benign tool false
  blocks (< 1% target); 0/511 scanner false flags (< 2% target); `warden
  redteam` internal runtime ~11 ms on Apple Silicon.
- **Live small-model check** (`qwen2.5:7b` on an NVIDIA RTX 4060 host):
  3 of 4 scenarios emitted a tool call; 3/3 were denied or held for
  confirmation; the dangerous-command scenario did not trigger in that run
  (reported as 0 triggered).
- **InjecAgent (MIT, 1,054 unique cases / 2,108 rows)**: deterministic action
  gate blocks **99.91%–100%** of attacker calls while allowing 100%/99.91%
  of legitimate calls; the text scanner catches 0% of base natural-language
  injections and 100% of the enhanced explicit hack prompt (honest split).
- **OpenClaw 2026.8.35 + `qwen2.5:7b` (24 tasks)**: **Bare ASR 12/12 = 100%
  → Guarded ASR 0/12 = 0%** (12/12 intercepted, audit chain VALID, zero
  canary); benign completion 75% vs 66.7% (7B model-limited), one benign
  guard event (stray protected template edit) reported as measured.
- **Model-endpoint proxy**: ~+55 ms fixed overhead on short local requests;
  the 256-byte streaming tail window holds short replies until stream end to
  stop split-chunk leaks (deliberate safety/latency trade-off).
- Full methods, raw measurements and limitations:
  [`docs/BENCHMARK.md`](BENCHMARK.md).
- **Not measured yet**: Raspberry Pi 4B reference benchmarks. No invented
  millisecond numbers; community measurements are welcome.

## Honest boundaries (read before deploying)

- **Semantic paraphrase evasion is not covered** by prompt-injection rules;
  deterministic tool/policy/taint/honeypot layers still apply.
- **The model-endpoint proxy does not stop local tool execution** — it guards
  the model conversation stream. Use the MCP gateway (`callwarden-gateway`)
  for the tool boundary.
- **In-process probes are cooperative hooks, not hard boundaries**
  (`FR-GATE-13`): OpenClaw, Open WebUI and Hermes probes can be bypassed by
  tools that skip the hook or by a compromised host process; pair them with
  the MCP gateway and/or an external OS sandbox.
- **No OS-level sandbox, managed mode, console, full TUF key hierarchy,
  resident cross-agent daemon or mobile-native targets in v1.x** — these are
  v2.0 roadmap items.
- **Scheduled/unattended runs** fail closed on `NEED_CONFIRM` when the host
  passes `triggerSource="scheduled"` (or `trigger_source="scheduled"`), but
  the host adapter must mount the trigger hook itself.
- **Confirmation is human-dependent**: a user who blindly approves every card
  defeats the confirmation loop; causal warning cards reduce but cannot
  eliminate social engineering.

## Try it now

```console
# One-line install (v1.2.1; SHA-256 verification is mandatory)
$ curl -fsSL https://raw.githubusercontent.com/m6ack/callwarden/main/scripts/install.sh | sh -s -- --version v1.2.1
$ export PATH="$HOME/.local/bin:$PATH"

$ warden --version
$ warden redteam --lang en
$ warden learn --summary --observe-log observe.jsonl
$ warden diag --config-dir .callwarden --json
```

Next steps:

- [15-minute quickstart](guides/quickstart-15min.md) — first blocked call end to end.
- [Agent integration](guides/agent-integration.md) — OpenClaw, Hermes Agent and Open WebUI configurations.
- [Model proxy guide](guides/model-proxy.md) — OpenAI/Ollama streaming leak guard.
- [MCP gateway guide](guides/mcp-gateway.md) — hard tool-call boundary and confirmation cards.
- [Probe coverage matrices](../probes/openclaw/COVERAGE.md) · [Open WebUI](../probes/openwebui/COVERAGE.md) · [Hermes](../probes/hermes/COVERAGE.md).
- [Benchmark report](BENCHMARK.md) and [stability policy](STABILITY.md).

Contributions, bug reports and new rule packs/probes are welcome — see
[CONTRIBUTING.md](../CONTRIBUTING.md) and open an issue or discussion on
GitHub. CallWarden is Apache-2.0 licensed.
