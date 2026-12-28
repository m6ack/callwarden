# Model Proxy Guide — `callwarden-gateway proxy`

`callwarden-gateway proxy` is a zero-dependency, loopback-first HTTP/1.1
security proxy that sits between an agent client and an OpenAI-compatible or
Ollama model endpoint. It keeps the same deterministic gate in front of the
model traffic: inbound prompt injection is flagged (`GW-017`), and outbound
model text is streamed through a 256-byte tail-window output scanner that
blocks secret-shaped material, planted canaries and system-prompt copies
(`GW-018`) before they reach your screen or logs.

```text
agent client → callwarden-gateway proxy (127.0.0.1:11435)
                 ├─ inbound messages[] scan → X-CallWarden-Flags: GW-017 (audited)
                 └─ 256B streaming OutputScanner → redact + GW-018 audit entry
                        ↓
                 http://upstream-model-endpoint
```

## 1. Start the proxy

```console
$ cargo build --release -p callwarden-gateway
$ ./target/release/callwarden-gateway proxy \
    --upstream http://127.0.0.1:11434 \
    --listen 127.0.0.1:11435 \
    --policy policies/personal-assistant-v1.json \
    --audit-log .callwarden/proxy-audit.jsonl \
    --canary CANARY_MY_DEMO_01 \
    --system-prompt-file ./my-system-prompt.txt
[callwarden] model proxy listening: http://127.0.0.1:11435
[callwarden] model proxy upstream: http://127.0.0.1:11434
```

Key flags:

| Flag | Default | Meaning |
|---|---|---|
| `--upstream <url>` | required | Upstream model endpoint; `http://` only (HTTPS upstreams are rejected) |
| `--listen <addr>` | `127.0.0.1:11435` | Loopback bind address (`:0` picks a random port) |
| `--allow-non-loopback` | off | Required explicitly before any non-loopback bind is allowed |
| `--policy <path>` | bundled default | Policy document (honeypot `canary_ref`s feed the output scanner) |
| `--registry <path>` | none | Optional capability registry |
| `--audit-log <path>` | none | JSONL audit hash chain (omit = no persistence) |
| `--fsync batch\|always` | `batch` | Audit durability mode |
| `--canary <string>` | none | Extra outbound canary string (repeatable) |
| `--system-prompt-file <path>` | none | Protected system prompt reference for n-gram detection |
| `--tail-window <n>` | `256` | Streaming tail window in bytes (`FR-OUT-04`) |
| `--ngram-min-len <n>` | `24` | System-prompt n-gram length |
| `--ngram-ratio <f>` | `0.35` | System-prompt copy hit ratio that blocks |

Only `http://` upstreams are supported (there is no TLS stack in this pure
`std` binary); for a TLS endpoint terminate TLS in front of the proxy or keep
the model endpoint local. If `--system-prompt-file` is omitted, the first
`system` message of each request is used as the n-gram reference instead.

## 2. Supported endpoints

| Method & path | Behaviour |
|---|---|
| `POST /v1/chat/completions` | OpenAI-compatible; JSON (`stream: false`) and SSE (`stream: true`, `data: {...}\n\n`) |
| `POST /api/chat` | Ollama-compatible; JSON (`stream: false`) and NDJSON (`stream: true`, the Ollama default) |
| `GET /v1/models`, `GET /api/tags`, `GET /` | Transparent passthrough |

Both `Content-Length` and `Transfer-Encoding: chunked` upstream responses are
parsed. Request headers ≤ 16 KiB, request body ≤ 4 MiB, and at most 32
concurrent connections (overflow returns `503`; oversized requests return
`413`).

## 3. Point your client at the proxy

OpenAI-style clients only need the base URL swapped:

```console
$ export OPENAI_BASE_URL=http://127.0.0.1:11435/v1
$ export OPENAI_API_KEY=local-proxy   # placeholder for local Ollama; use your real upstream key for remote providers
```

Point an Ollama client at `http://127.0.0.1:11435` instead of `:11434`.
Existing MCP setups are unchanged: running `callwarden-gateway` without the
`proxy` subcommand still starts the MCP stdio gateway.

## 4. What gets scanned and audited

- **Inbound (`GW-017`)**: non-`system` message text (`user` / `tool`) is run
  through `callwarden_scan::scan_input`. A match does **not** block the
  request; the response carries `X-CallWarden-Flags: GW-017` and an audited
  `InboundMessage` event lifts the session taint watermark.
- **Outbound (`GW-018`, `FR-OUT-04/05`)**: assistant text deltas are fed to
  `OutputScanner::new(256)` with policy honeypots, `--canary` values and the
  system-prompt n-gram reference. The scanner holds back the latest 256 bytes
  and only releases text that has moved out of the tail window — a key split
  across two SSE/NDJSON chunks therefore never leaks its first half.
  On a hit the emitted text stops at the safe prefix plus
  `[BLOCKED: outbound leak redacted]`, the stream terminates with
  `finish_reason: "content_filter"` (or `done_reason: "content_filter"` for
  Ollama), and a `GW-018` entry is appended to the audit hash chain. When the
  leak is detected before any content was written, the response also carries
  `X-CallWarden-Blocked: GW-018`.

Verify the audit chain afterwards:

```console
$ warden replay --audit-log .callwarden/proxy-audit.jsonl \
    --policy policies/personal-assistant-v1.json
```

## 5. Honest coverage boundary (`FR-PROBE-06`)

- The model proxy gates the **model conversation boundary**: prompt text,
  model output, secrets/canaries and system-prompt copies. It is *not* a tool
  executor: tool **execution** strong boundaries still belong to the
  `callwarden-gateway` MCP stdio proxy (and the deterministic core), because
  only the MCP gateway sees `tools/call` before a tool runs.
- Prompt-injection findings (`GW-017`) are flags/taint signals, never a hard
  block, and paraphrase evasion is **not** covered (same limitation as
  `FR-OUT-05`).
- Only `http://` upstreams are supported; TLS termination, model-provider
  billed accounts and streaming tool-call deltas are out of scope for this
  mode in v0.3.0.
- The `--system-prompt-file` n-gram detector catches high-ratio verbatim
  copying of the protected prompt (default ≥ 35% of 24-char grams); it does
  not claim to catch paraphrased disclosures.
