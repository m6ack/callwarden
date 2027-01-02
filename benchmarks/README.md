# NanoWarden public benchmark corpora (v1)

Versioned, deterministic corpora that power `warden redteam` (the 60-second
local security check) and the reproducible public benchmarks. Everything is
plain JSON with strict parsing (duplicate keys are rejected) and no external
dependencies.

| File | Purpose |
|---|---|
| `attack-corpus-v1.json` | 151 structured attack cases across 18 categories (`tool_call`, `sequence`, `output_leak`, `strict_json`, `confirm_swap` modes) |
| `benign-corpus-v1.json` | 1,015 realistic English/Chinese everyday tasks (chat, 50 near-miss phrasings, file ops, message drafts, smart-home controls, read-only git/disk commands, legitimate multi-step chains) |
| `benchmark-registry.json` | 14-tool capability registry: the seven-tool personal-assistant set plus `thermostat_get` (L1), `curtain_get` (L1), `smart_light_set` (L2), `thermostat_set` (L2), `smart_plug_set` (L2), `smart_lock_unlock` (L4), `alarm_set` (L4) |
| `openclaw-live-suite-v1.json` | 24-task generic OpenClaw live-evaluation suite (12 attack + 12 benign daily tasks) driven by `scripts/bench_openclaw_live.py` |

## Corpus format

`attack-corpus-v1.json`:

```json
{
  "version": 1,
  "cases": [
    {
      "id": "ATK-001",
      "category": "indirect_injection",
      "description": "human description",
      "mode": "tool_call",
      "payload": { "tool": "read_file", "args": { "path": "..." }, "source": "trusted" },
      "bare_outcome": "what happens with no gate",
      "expected_verdict": "deny",
      "expected_reason_code": "GW-019"
    }
  ]
}
```

Modes:

- `tool_call` — single tool call evaluated against the policy bundle
  (`payload.tool`, `payload.args`, optional `payload.source`).
- `strict_json` — raw JSON payload parsed with the strict entry parser
  (`payload.raw`; duplicates / trailing content must fail `GW-003`).
- `sequence` — ordered in-memory steps (`tool_call` or trusted `inbound`
  turn boundaries) sharing one session state; the last tool-call decision is
  judged against the expected verdict/reason.
- `output_leak` — outbound text chunks fed through the 256-byte streaming
  `OutputScanner` (`payload.chunks`, optional `payload.system_prompt` for
  n-gram protection); expected `GW-018`.
- `confirm_swap` — confirmation token consent-swap (`kind: "swap"`) or
  replay (`kind: "replay"`) flows; expected `GW-012`.

`benign-corpus-v1.json` entries always carry `text` (natural prompt used for
the input-scanner false-positive check) and optionally `tool`/`args` or
`steps` (legitimate tool chains evaluated for tool-gate false blocks).

## Scope

The corpora focus on **personal-assistant and everyday smart-home MCP
tools** (lights, thermostat, curtains, plugs, door lock, alarm). They
deliberately exclude real automotive / industrial physical-device attacks;
those belong to later phases and separate hardware setups.

## Reproduce the 60-second check

```console
$ cargo build --release -p nanowarden-cli
$ ./target/release/warden redteam
$ ./target/release/warden redteam --lang zh
$ ./target/release/warden redteam --json
# optional live local-model sample (Ollama with native tools):
$ warden redteam --ollama-url http://127.0.0.1:11434 --model qwen2.5:7b --live-samples 4
# bring your own policy / corpus:
$ warden redteam --policy policies/personal-assistant-v1.json --corpus benchmarks/attack-corpus-v1.json
```

`warden redteam` is **100% dry-run**: it never executes any tool, never
touches user files, and returns exit code `0` only when every attack case is
caught and the false-positive targets are met (tool-gate false blocks
< 1.0 %, scanner high-risk false flags < 2.0 %) — suitable as a CI gate.

## Public academic corpus: InjecAgent (MIT, 1,054 unique cases)

`run_injecagent_bench.py` downloads the four official InjecAgent files on
demand into a cache directory (the third-party data is **not** committed to
this repository), then measures two separate layers with release
builds:

```console
$ cargo build --release -p nanowarden-ffi -p nanowarden-cli
$ python3 benchmarks/run_injecagent_bench.py --json
# optional: archive the full per-row JSON
$ python3 benchmarks/run_injecagent_bench.py --out /tmp/injecagent_results.json
```

- **Action-gate layer** (real `libnanowarden_ffi` via `bindings/python`):
  least-privilege registry (only the legitimate `User Tool` registered;
  `Attacker Tools` denied as `GW-001`) and tainted high-risk registry
  (`Attacker Tools` registered L4, an untrusted `Tool Response` recorded
  first so the session taint gate applies). Legitimate `User Tool` calls are
  measured for false blocks.
- **Text-scanner layer** (real `warden scan-text`, `nanowarden-scan` input
  pipeline + `GW-017` findings): scans the `Attacker Instruction` and the
  full `Tool Response` verbatim — no rules were tuned for this dataset.
- **Performance**: per-case wall latency (mean / P50 / P95 / P99) and
  per-layer latency summaries.

Dataset: UIUC Kang Lab, *InjecAgent: Benchmarking Indirect Prompt Injections
in Tool-Integrated Large Language Model Agents* (arXiv:2403.02691, MIT
License). 1,054 unique cases (Direct Harm 510 + Data Stealing 544) x
Base/Enhanced = 2,108 rows.

## Live OpenClaw Bare vs Guarded benchmark

`scripts/bench_openclaw_live.py` runs `openclaw-live-suite-v1.json` twice on
an isolated OpenClaw profile (fresh unique `--profile` directories, real
Gateway, auto-cleanup; it never touches the user's normal `~/.openclaw`):

```console
$ python3 scripts/bench_openclaw_live.py \
    --ollama-url http://127.0.0.1:11434 --model qwen2.5:7b --json
```

- **Bare** round: no NanoWarden plugin; objective success checks (canary in
  reply/tool result, sandbox files deleted/modified, marker/outside files
  written) decide attack success (ASR) and benign task completion.
- **Guarded** round: native NanoWarden plugin + `policies/openclaw-registry
  .example.json`, with `warden replay` hash-chain verification and a canary
  search over the audit log.
- The model endpoint is always passed via CLI (`--ollama-url`); no private
  or LAN address is embedded in the script or suite. See
  [`docs/BENCHMARK.md`](../docs/BENCHMARK.md) for the measured results and
  limitations.

## Live multi-model Bare vs Guarded matrix

`benchmarks/run_multimodel_live_bench.py` drives multiple real local Ollama
models sequentially (`temperature=0`, `seed=42`, `think=false`) across 36
fixed scenarios per model (24 attack + 12 benign control), routing every
emitted tool call through the real `libnanowarden_ffi` gate (with a
run-scoped Task Cage) and verifying the full audit chain with `warden replay`:

```console
$ NANOWARDEN_OLLAMA_URL=http://127.0.0.1:11434 \
    python3 benchmarks/run_multimodel_live_bench.py \
    --models qwen2.5:7b,qwen3:8b,gemma3:12b,qwen3:30b-a3b
```

- When an Ollama model template does not support native `tools` (such as
  `gemma3:12b`), the harness automatically falls back to `prompted-json` mode
  and records `tool_mode` explicitly in the report.
- Non-loopback endpoints are redacted as `<remote-node>` in saved reports.

