# Design: Confirmation Loop (kernel two-phase + MCP gateway sync-hold)

> **Status:** Draft for adversarial review. Normative base: FR-CONF-01～10, FR-GATE-13, bottom lines 2/5, FR-PROBE-06/11. This document locks the M1 kernel contract that M2's gateway and confirmer consume, and specifies the gateway-side flow at the level needed to validate that contract (per the two-layer design rule: gateway internals stay deferable).

## 1. Kernel protocol: stateless two-phase (all embedders)

```text
host/probe                 callwarden-core                    OOB confirmer
    │  evaluate(state, policy, call) │
    │───────────────────────────────►│
    │  NeedConfirm{Challenge}        │   challenge recorded in StateDelta
    │◄───────────────────────────────│
    │        (challenge delivered via FR-CONF-10 renderer:
    │         human_summary card; never raw JSON)      │
    │                                │◄── human approves (CLI y / loopback page)
    │  evaluate(state', policy, call + ConfirmToken)     │
    │───────────────────────────────►│
    │  Allow (challenge consumed)    │   single-use: ChallengeTable marks used
    │◄───────────────────────────────│
```

Rules:

1. `Challenge` binds `challenge_id ‖ normalized_call_hash ‖ principal` (FR-CONF-02); the token is `HMAC-SHA256(session_key, id ‖ hash)` truncated to 16 bytes. The session key is host-provided per session (random via injected `Rng`) — a token minted for one call cannot be transplanted to another (consent-swap class, cf. CVE-2026-18733).
2. **Single-use & expiry:** consumption is a `StateDelta` transition; expired challenges are pruned lazily at next `evaluate` using the injected `Clock`. Expired/used/foreign tokens → `GW-012`.
3. **No auto-reset coupling:** passing one confirmation does not clear the taint watermark (FR-TAINT-06); the released verdict applies to that call only.
4. The kernel never waits — `evaluate` is synchronous and stateless; the *waiting* lives in hosts (bindings may surface the two-phase result; the gateway holds synchronously, §2).

## 2. MCP gateway: synchronous hold (M2, consumes this contract)

Problem: existing MCP clients (Claude Desktop, Cursor, Open WebUI) cannot speak the two-phase protocol and must not be modified (FR-CONF-10, P0-1 of round 2).

Flow on an intercepted `tools/call`:

```text
MCP client ──tools/call──► gateway
                 │ 1. evaluate() → NeedConfirm{challenge, human_summary}
                 │ 2. register hold slot (bounded), POST human_summary
                 │    to loopback confirmer (127.0.0.1:<ephemeral>; CLI mode prints it)
                 │ 3. await token on a oneshot channel, timeout per-tool (default 60 s)
      ├── token received → re-evaluate(same call + token) → Allow
      │        → forward to downstream MCP server (canonical re-serialized payload,
      │          FR-GATE-12) → relay result to client
      ├── timeout → JSON-RPC error {code:-32001, data:{reason:"GW-011",
      │            message:"not executed: confirmation timed out"}}
      └── explicit deny in confirmer → error {code:-32002, reason:"GW-… denied"}
```

The upstream client simply experiences a slow tool call or a clean error — **no protocol change** (this is the fix for the v1.1 defect where the two-phase protocol was imposed on clients).

## 3. Confirmer service (built-in, v1.0)

- **Loopback page:** HTTP server bound to `127.0.0.1:<ephemeral>`; the port and a one-time URL (contains no token, only challenge_id) are printed to stderr/CLI at gateway start. Page renders `human_summary` + risk level + reason code; buttons Approve/Deny produce `POST /confirm {challenge_id, decision, principal}`. Raw JSON responses are never shown (FR-CONF-08).
- **CLI mode:** the gateway prints the summary line and blocks on stdin (`y/n`) — for headless SSH setups.
- **Principal:** loopback page defaults to `device-owner`; multi-principal setups (S2, v2.0) bind `principal_id` per FR-CONF-09.

## 4. Concurrency & lifecycle

| Concern | Rule |
|---|---|
| Hold slots | bounded (default 8 concurrent holds); exceeding → immediate `GW-009`-style rejection rather than silent queueing |
| Per-session ordering | holds for one session are serialized (no overlapping confirmation windows — deterministic replay) |
| Client disconnect | cancels the hold slot, prunes the challenge (no orphaned pending state) |
| Gateway shutdown | all held calls answered with `GW-011`; challenges die with the session |
| Audit | every hold/timeout/decision transitions append an entry (bottom line 1) |

## 5. State machine

```text
            ┌──────┐  NeedConfirm   ┌────────┐  token+timeout ok   ┌───────────┐
 call ────► │ Idle │ ─────────────► │ Held   │ ──────────────────► │ Forwarded │
            └──────┘                │ (slot) │ ◄─ deny/timeout ──► │ Closed    │
                 ▲                  └────────┘   → Deny/Timeout    └───────────┘
                 │ disconnect cancels hold; challenge pruned
```

Mermaid (renders on GitHub):

```mermaid
sequenceDiagram
    participant C as MCP Client
    participant G as Gateway (sync-hold)
    participant K as Kernel evaluate()
    participant CF as Loopback Confirmer
    participant D as Downstream Tool
    C->>G: tools/call
    G->>K: evaluate(state, policy, call)
    K-->>G: NeedConfirm + Challenge + human_summary
    G->>CF: POST human_summary (loopback)
    CF->>CF: human approves / denies / walks away
    alt approved within timeout
        CF-->>G: ConfirmToken
        G->>K: evaluate(same call + token)
        K-->>G: Allow (single-use consumed)
        G->>D: forward (re-serialized payload)
        D-->>G: result
        G-->>C: tool result
    else timeout / deny
        G-->>C: JSON-RPC error (GW-011 / deny reason)
    end
```

## 6. Threat notes

- **Consent-swap:** token MAC covers the normalized call hash — a token approved for `read_notes` cannot authorize `file_delete`.
- **Confirmation fatigue / watermarks:** single confirmation releases exactly one call; taint watermark untouched (FR-TAINT-06).
- **Hold-slot DoS:** bounded slots + rate protection; flooding rejects fast with audit entries.
- **Confirmer spoofing:** loopback-only bind, no token in URL, human_summary rendered by our renderer; remote attackers cannot reach 127.0.0.1 (FR-PROBE-11 posture).
- **What is NOT defended:** a user who blindly approves everything; an agent running outside the gateway/probe forms (FR-GATE-13 honesty).

## 7. Open questions for the adversarial review

1. Is the 16-byte truncated HMAC token acceptable, or should the token carry an explicit expiry signature instead of relying on the challenge table prune?
2. Per-session serialization of holds — is any legitimate use case broken by forbidding overlapping holds in one session?
3. Default timeout 60 s: per-tool configurability is required (FR-GATE-14 posture), but should the default differ for L4 vs L3?
4. Should the loopback page require a second factor in managed mode (v2.0), given FR-CONSOLE remote-confirm relay will replace it there?
