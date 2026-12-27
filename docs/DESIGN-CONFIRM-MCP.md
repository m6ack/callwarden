# Design: Confirmation Loop (kernel two-phase + MCP gateway sync-hold)

> **Status:** Freeze candidate (design phase, pre-M1). Normative base: FR-CONF-01～11, FR-GATE-13, bottom lines 2/5, FR-PROBE-06/11; REQUIREMENTS **v1.2.3**. This document locks the M1 kernel contract that M2's gateway and confirmer consume, and specifies the gateway-side flow at the level needed to validate that contract (per the two-layer design rule: gateway internals stay deferable).

## 1. Kernel protocol: stateless two-phase (all embedders)

```text
host/probe                 callwarden-core                    OOB confirmer
    │  evaluate(state, bundle, ctx, call) │
    │────────────────────────────────────►│
    │  NeedConfirm{Challenge}             │   challenge recorded in StateDelta
    │◄────────────────────────────────────│
    │        (challenge delivered via FR-CONF-10 renderer:
    │         human_summary card from summary_facts; never raw JSON)
    │                                     │◄── human approves (CLI y / loopback page)
    │  evaluate(state', bundle, ctx', call + ConfirmToken)
    │────────────────────────────────────►│
    │  Allow (challenge consumed)         │   single-use: ChallengeTable marks used
    │◄────────────────────────────────────│
```

**ConfirmToken (normative, identical to ARCHITECTURE §4 and SCHEMA-v1 §4):**

```text
mac = HMAC-SHA256(session_key,
        b"callwarden-confirm-v1" ‖ len_prefixed(challenge_id)
        ‖ normalized_call_hash ‖ len_prefixed(principal) ‖ expires_at_be_u64
      )[0..16]
```

- The MAC **domain-separates** and covers the principal and the expiry — a token minted for one principal/call/deadline cannot be transplanted to another (anti consent-swap, cf. CVE-2026-18733).
- Verification uses the `hmac` crate's **constant-time** truncated comparison (`verify_truncated_left`); any mismatch → `GW-012`.
- **Single-use & expiry:** consumption is a `StateDelta` transition; expired challenges are pruned lazily at the next `evaluate` by comparing `expires_at_ms` with `EvalContext.now_ms`. Expired/used/foreign tokens → `GW-012`.
- **No auto-reset coupling:** passing one confirmation does not clear the taint watermark (FR-TAINT-06); the released verdict applies to that call only.

## 2. MCP gateway: synchronous hold (M2, consumes this contract)

Problem: existing MCP clients (Claude Desktop, Open WebUI, OpenClaw's MCP mode) cannot speak the two-phase protocol and must not be modified (FR-CONF-10).

Flow on an intercepted `tools/call`:

```text
MCP client ──tools/call──► gateway
                 │ 1. evaluate() → NeedConfirm{challenge, summary_facts}
                 │ 2. render human_summary at the edge (incl. the FR-CONF-11 causal
                 │    warning from summary_facts.causal_context); register hold slot
                 │    (bounded); push the card to the loopback confirmer
                 │ 3. hold with keepalive: while held, send MCP
                 │    notifications/progress every 10 s when the client supplied
                 │    a progressToken (prevents 30–60 s client timeouts)
                 │ 4. on token: RE-CHECK atomically that the client is still
                 │    connected and the call has NOT been cancelled
                 │    (notifications/cancelled or disconnect → discard, no ghost
                 │     execution; audit the cancellation)
                 │    → re-evaluate(same call + token) → forward to downstream
                 │      MCP server (canonical re-serialized payload, FR-GATE-12)
      ├── timeout (default 60 s, per-tool configurable) → JSON-RPC error
      │   {code:-32001, data:{reason:"GW-011", message:"not executed:
      │    confirmation timed out"}}
      └── explicit deny in confirmer → error {code:-32002, reason:"GW-… denied"}
```

The upstream client simply experiences a slow tool call or a clean error — **no protocol change**.

**Ghost-execution rule (normative):** a confirmation token is only honored while the original client connection is alive and the call has not been cancelled. The atomic re-check in step 4 runs after token receipt and before any downstream byte is written; failure of the check discards the token (it stays consumed) and audits `GW-011/cancelled`.

## 3. Confirmer service (built-in, v1.0) — anti-self-approval hardening

- **High-entropy session secret:** at gateway start a random `ui_secret` (≥ 128-bit) is generated and shown **once** via the local terminal (or a root-owned file with mode 0600). It is a human-device credential: it **must never enter the model context**, any tool result, or any file the agent can read (bottom line: credentials never reach the model).
- **Every confirmation interaction requires it:** the loopback page URL embeds no secret; the page and `POST /confirm` require the `ui_secret` (entered once per browser session, or pre-filled by the CLI mode). Requests without a valid `ui_secret` are rejected before any state changes.
- **Strict origin checks:** `Host` must match the expected loopback host:port; `Origin` (browsers) and `Sec-Fetch-Site: same-origin` are validated; requests failing these are dropped — this defeats browser-based DNS-rebinding and cross-site POST attempts.
- **Anti-SSRF posture:** the default policy **denies agent tools targeting loopback/intranet addresses and the confirmer port itself** — an agent (possibly injected) cannot HTTP-post its own approval. The check runs in the kernel pipeline like any other rule (`GW-006` class) and is non-configurable for L4 tools.
- **`principal` is server-bound:** the confirmation service derives `principal_id` from its authenticated session (device-owner by default; per-principal logins in multi-user setups), never from client-supplied form fields (FR-CONF-09).
- **Causal warning on the card (FR-CONF-11):** the rendered card includes the causal-context warning derived from `summary_facts.causal_context` — e.g. "2 steps ago an untrusted web page was read; this call sends files outward" — so every card explains why it fired, countering blind approval.
- **CLI mode:** gateway prints the summary line and blocks on stdin (`y/n`) — no HTTP surface at all.

## 4. Concurrency & lifecycle

| Concern | Rule |
|---|---|
| Hold slots | bounded (default 8 concurrent holds); exceeding → immediate rejection with `GW-009`, never silent queueing |
| Per-session ordering | holds for one session are serialized (deterministic replay); concurrent confirm-needing calls in the same session are fast-rejected or bounded-queued per policy, with explicit reason codes |
| Keepalive | `notifications/progress` every 10 s while a hold is pending (only when the client supplied a `progressToken`) |
| Client disconnect / cancel | atomic re-check before forwarding (§2 step 4); hold slot freed, challenge pruned, cancellation audited — token discarded even if the human approved afterwards |
| Gateway shutdown | all held calls answered with `GW-011`; challenges die with the session |
| Audit | every hold/timeout/decision transition appends an entry (bottom line 1) |

## 5. State machine

```text
            ┌──────┐  NeedConfirm   ┌────────┐  token + client-alive + not cancelled ┌───────────┐
 call ────► │ Idle │ ─────────────► │ Held   │ ────────────────────────────────────► │ Forwarded │
            └──────┘                │ (slot) │ ◄─ deny / timeout / cancelled ──►    │ Closed    │
                 ▲                  └────────┘   → Deny / Timeout(Cancelled)        └───────────┘
                 │ disconnect cancels hold; challenge pruned
```

Mermaid (renders on GitHub):

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant G as Gateway (sync-hold + keepalive)
    participant K as Kernel evaluate()
    participant CF as Loopback Confirmer (ui_secret)
    participant D as Downstream Tool
    C->>G: tools/call (progressToken?)
    G->>K: evaluate(state, bundle, ctx, call)
    K-->>G: NeedConfirm + Challenge + summary_facts
    G->>CF: render human_summary card (ui_secret required)
    loop while held
        G-->>C: notifications/progress (keepalive)
    end
    CF->>CF: human approves / denies / walks away
    alt approved + client alive + not cancelled
        CF-->>G: ConfirmToken
        G->>K: evaluate(same call + token)
        K-->>G: Allow (single-use consumed)
        G->>D: forward (re-serialized payload)
        D-->>G: result
        G-->>C: tool result
    else timeout / deny / cancelled
        G-->>C: JSON-RPC error (GW-011 / deny reason)
    end
```

## 6. Threat notes

- **Consent-swap:** token MAC covers the normalized call hash — a token approved for `read_notes` cannot authorize `file_delete`.
- **DNS rebinding / browser cross-site POST:** defeated by the `ui_secret` + strict `Host`/`Origin`/`Sec-Fetch-Site` validation on every confirmer interaction.
- **SSRF self-approval via agent tools:** loopback/intranet targets and the confirmer port are denied to agent tools by default (kernel rule, non-configurable for L4).
- **Credential leakage:** `ui_secret` never enters the model context — it is displayed once on a human channel and stored outside agent-readable space.
- **Confirmation fatigue / watermarks:** single confirmation releases exactly one call; taint watermark untouched (FR-TAINT-06). Causal cards (FR-CONF-11) make every card state its trigger provenance, reducing blind approval.
- **Ghost execution:** cancelled/disconnected calls are never forwarded after late approval (atomic re-check, §2 step 4).
- **Hold-slot DoS:** bounded slots + rate protection; flooding rejects fast with audit entries.
- **What is NOT defended:** a user who blindly approves everything; an agent running outside the gateway/probe forms (FR-GATE-13 honesty).

## 7. Decided conclusions (formerly open questions — closed during the design review)

1. **16-byte truncated HMAC is retained**, with the domain-separated formula over `challenge_id ‖ call_hash ‖ principal ‖ expires_at` and constant-time verification (§1).
2. **Per-session confirmation serialization is retained**: concurrent confirm-needing calls in one session are fast-rejected or bounded-queued per policy — never overlapping holds (deterministic replay).
3. **Default confirmation timeout stays 60 s, uniformly for L3 and L4**, per-tool configurable; client-side 30–60 s timeouts are handled by `notifications/progress` keepalive + disconnect/cancel re-check, not by lowering the default.
4. **No second factor on the loopback page in v1.0.** In managed mode (v2.0) the loopback confirmer is replaced by the `FR-CONSOLE-02` remote-confirm relay; the `ui_secret` + origin checks remain the local baseline.
