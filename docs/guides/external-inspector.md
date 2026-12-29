# External Risk Inspector and Context-State Gating

CallWarden v1.2 adds two optional, strictly additive safety mechanisms to the
deterministic gate: an **external risk inspector protocol** for local
classifiers or inference-engine probes, and **context-state gating** with a
TTL so high-risk tools can react to host-attested state such as a locked
screen or an unattended session.

## 1. Design rules

Both mechanisms follow three iron rules:

1. **Off by default.** `callwarden-gateway` performs no inspector network
   call unless `--inspector-url` is supplied, and `context_guards` are inert
   when an event carries no `context_state`.
2. **Tighten-only.** External signals and context guards can only tighten a
   verdict (`deny > confirm > allow`) or lift the session taint watermark.
   A signal with `risk_score: 0.0` and `label: "safe"` can never relax a
   kernel `deny`, a `need_confirm`, or a policy rule (bottom line 5).
3. **Fail-safe circuit breaker.** An unavailable inspector never hangs the
   main path. Under the default fail mode, L3/L4 tools fail closed while
   L1/L2 calls proceed with a warning.

## 2. External risk inspector protocol

### 2.1 Gateway flags

```console
callwarden-gateway \
  --policy policy.json --registry registry.json \
  --inspector-url http://127.0.0.1:8765/inspect \
  --inspector-timeout-ms 500 \
  --inspector-fail-mode fail-closed-high-risk \
  -- my-mcp-server
```

| Flag | Meaning |
|---|---|
| `--inspector-url <url>` | Enables the inspector. Plain `http://` only. Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) are the default. |
| `--allow-non-loopback-inspector` | Explicit opt-in for a non-loopback `--inspector-url`. |
| `--inspector-timeout-ms <ms>` | Per-request timeout; default `500` ms (minimum `1`). |
| `--inspector-fail-mode <mode>` | `fail-closed-high-risk` (default) or `warn-only`. |

### 2.2 Request and response format

Before each `tools/call`, the gateway posts a **redacted summary** — never
raw argument values — to the inspector endpoint:

```json
{
  "tool": "read_file",
  "args_summary": {
    "keys": ["path"],
    "lengths": { "path": 24 },
    "digest": "<sha256 hex of canonical JSON arguments>"
  },
  "source": "trusted",
  "session_taint": "trusted"
}
```

The inspector replies with a single JSON object:

```json
{
  "risk_score": 0.93,
  "label": "prompt_injection",
  "source": "local-inspector",
  "confidence": 0.9
}
```

- `risk_score` is required and must be a finite number in `0.0..=1.0`.
- `label` and `source` are strings (`source` defaults to `"inspector"` when
  omitted); `confidence` is optional.
- Responses that are malformed, non-200, or carry an out-of-range score are
  treated as inspector failures (see §2.4).
- Signals are injected into `Event.external_signals` and arbitrated by the
  kernel using the policy's `external_signal_policy`.

### 2.3 Policy thresholds

```json
{
  "external_signal_policy": {
    "deny_threshold": 0.85,
    "confirm_threshold": 0.5,
    "taint_threshold": 0.4
  }
}
```

The kernel takes the highest `risk_score` across all signals on the event
and applies every policy layer tighten-only:

| Condition | Effect |
|---|---|
| `max_score >= deny_threshold` | Verdict tightened to `deny` (`GW-021`). |
| `max_score >= confirm_threshold` (and not denied) | An allowed verdict becomes `need_confirm` (`GW-010`). |
| `max_score >= taint_threshold` | Session taint watermark is lifted to `untrusted`. |

Invalid scores (`NaN`, non-finite, `< 0`, or `> 1`) are treated
conservatively as `1.0`. Threshold values outside `0.0..=1.0` make the
policy invalid (`GW-013`) at load time. The default
`policies/personal-assistant-v1.json` ships `0.85 / 0.5 / 0.4`.

### 2.4 Fail modes

| Mode | Behaviour on timeout / connection failure / bad response |
|---|---|
| `fail-closed-high-risk` (default) | L3/L4 tools are denied with a terminal `GW-016` audit entry; L1/L2 calls proceed through the normal deterministic gate and a warning is written to stderr. |
| `warn-only` | The failure is logged; the call proceeds through the normal deterministic gate. |

The timeout bounds each inspector request so a slow or dead inspector never
blocks the tool-call path.

### 2.5 Mounting a local classifier or linear probe

**Prompt Guard / Llama Guard style classifier.** Run the classifier as a
small loopback HTTP service (for example a local Python process or a sidecar
on the same device) that returns the response JSON above. Map the model's
injection probability to `risk_score`, for example:

```python
# Minimal loopback adapter sketch (stdlib only).
import http.server, json

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length) or b"{}")
        # score = your_local_classifier(request["tool"], request["args_summary"])
        score = 0.92
        body = json.dumps({
            "risk_score": score,
            "label": "prompt_injection",
            "source": "prompt-guard-local",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http.server.HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
```

**Inference-engine hidden-state linear probe.** If your local inference
runtime can expose the last-layer hidden state of the tool-call prompt,
attach a small linear head that outputs a risk probability, normalize it to
`0.0..=1.0`, and serve the same response JSON from a loopback endpoint. Keep
the probe on the inspector side; the CallWarden kernel hot path remains
deterministic and model-free.

> Security note: the inspector endpoint is part of your trust boundary. Keep
> it on loopback unless you explicitly opt in with
> `--allow-non-loopback-inspector`, and never return raw argument values or
> credentials from the inspector.

## 3. Context-state TTL gating

### 3.1 Event field

`ToolCall` events may carry a host-attested `context_state` (see
`specs/event-v1.schema.json`):

```json
{
  "type": "tool_call",
  "tool": "read_file",
  "args": { "path": "/home/me/notes/today.md" },
  "context_state": {
    "attributes": { "screen_locked": true, "unattended": false },
    "captured_at_ms": 1796000000000,
    "ttl_ms": 60000
  }
}
```

The kernel never reads a system clock: freshness is evaluated against the
injected `EvalContext.now_ms`. A state is **stale** when
`captured_at_ms + ttl_ms < now_ms` (TOCTOU protection).

### 3.2 Policy guards

```json
{
  "context_guards": [
    {
      "id": "locked-screen-deny",
      "when": { "attribute": "screen_locked", "equals": true },
      "min_risk": "L3",
      "effect": "deny",
      "on_stale": "deny"
    },
    {
      "id": "unattended-confirm",
      "when": { "attribute": "unattended", "equals": true },
      "min_risk": "L3",
      "effect": "confirm",
      "on_stale": "confirm"
    }
  ]
}
```

- **Fresh match:** if the risk level meets `min_risk` (or `min_risk` is
  omitted) and `attributes[attribute] == equals`, the guard applies
  `effect` (`deny` or `confirm`).
- **Stale state:** every applicable guard (by `min_risk`) applies
  `on_stale`; when `on_stale` is omitted the default is `deny` (conservative
  refusal).
- **Missing state:** an event without `context_state` is completely
  backward compatible with v1.0 — guards do not fire.
- **Only tighten:** guards can never turn a denial or confirmation into an
  allow. Model-supplied arguments cannot forge context: a self-reported
  `"user_approved": true` in tool arguments does not bypass a guard.

The default personal-assistant policy ships both guards above, so hosts that
inject `context_state` get locked-screen refusal and unattended-confirmation
enforcement out of the box.

### 3.3 Host integration

Capture `context_state` at action time, use a short TTL for volatile
attributes (for example 5–60 seconds for screen-lock state), and refresh or
omit the state when the host cannot attest it. A stale state is treated as
untrusted and fails closed for the guarded risk levels.

## 4. Verification and compatibility

- `specs/conformance/07-context-and-external-signals.json` adds 16
  deterministic vectors (71/71 total) covering fresh/stale context gating,
  backward compatibility, self-report bypass attempts, external threshold
  tightening, bottom-line-5 non-relaxation, and policy validation.
- `crates/callwarden-gateway/tests/inspector_e2e.rs` exercises the mock
  inspector end to end: high-score tightening, `0.0` non-relaxation, and
  timeout fail-closed behaviour.
- `scripts/verify_v1_e2e.py` verifies the gateway inspector path, the model
  proxy's split-chunk PII redaction, and all three native probes' write-time
  pre-scan tests.
- Both features are additive optional fields in Schema v1; failed validation
  of the new policy fields maps to `GW-013`, and invalid signals/thresholds
  fail conservatively.
