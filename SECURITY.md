# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x (`1.0.0`) | ✅ security fixes (current) |
| 0.3.0-m3 | ❌ end of support — upgrade to 1.x |
| 0.2.0-m2 | ❌ end of support — upgrade to 1.x |
| 0.1.0-m1 | ❌ end of support — upgrade to 1.x |
| < 0.1.0 | ❌ pre-release history |

## Reporting a vulnerability

**Do NOT open a public issue for security vulnerabilities.**

1. Preferred: open a private
   [GitHub Security Advisory](https://github.com/m6ack/callwarden/security/advisories/new).
2. Alternative: contact the maintainers listed in [NOTICE](NOTICE) directly.

We acknowledge reports within **5 business days** and aim to provide an
initial assessment within **10 business days**. Coordinated disclosure is the
default: we publish a fix and a CVE-linked advisory together, and credit
reporters who wish to be named.

## Trust boundary — what CallWarden does and does not defend

CallWarden is a **local, in-process/library software gate**. Read this
before deploying:

**In scope (enforced deterministically, on every tool call):**

- Tool allow/deny/confirm policy across stacked policy layers
  (tighten-only merge; `deny > confirm > allow`).
- Unregistered-tool default deny and disabled-tool deny (bottom line 3).
- Taint watermark: untrusted input feeding sensitive tools is denied or
  requires confirmation (FR-TAINT-06).
- Sequence rules: read-then-exfiltrate, repetition loops, L1→L4 risk
  escalation, per-turn fanout (FR-TRACE-06).
- Honeypot decoy tripwire with session quarantine (FR-TAINT-04/TRACE-05).
- One-shot, principal-bound, expiry-checked confirmation tokens with
  consent-swap protection (FR-CONF-02/09).
- Append-only, tamper-evident audit hash chain with rolling truncation
  anchors (FR-AUDIT-01/11).

**The eight non-disableable bottom lines** (documented in `AGENTS.md` and `docs/ARCHITECTURE.md`) apply in
every configuration — no policy document, environment flag, or API call can
turn them off. The most operationally important: every decision enters the
audit chain (1); every deny/confirm carries a reason code (2); tools without
a capability manifest are denied (3); secrets never reach audit or logs in
plaintext (6).

**Out of scope / residual risks — read honestly:**

- **No OS-level sandbox.** CallWarden gates *decisions*, not execution. A
  tool that is ALLOWED still executes with the host process's privileges.
  Pair CallWarden with your OS sandbox (containers, seatbelt, AppArmor) for
  defense in depth.
- **TOCTOU residual risk.** The kernel evaluates host-resolved path facts,
  but time-of-check to time-of-use races on the filesystem remain the
  host's responsibility (FR-GATE-13 documents this honestly).
- **Confirmation is human-dependent.** A user who blindly approves every
  card defeats the confirmation loop; causal cards (FR-CONF-11) mitigate
  but cannot eliminate social engineering.
- **Paraphrase evasion is NOT covered** by prompt-injection detection
  (FR-OUT-05 documents this); community rule packs may add coverage.
- **Skill/memory lifecycle** (install-time poisoning of agent skill files)
  is detection + quarantine only in v1.0 (FR-TRACE-02); no write hook
  interception for hookless agents.
- **Physical attacks, kernel exploits, and compromised hosts** are outside
  any software gate's threat model.

## Safe harbor

We consider good-faith security research on CallWarden — including fuzzing
the parsers, differential testing of the policy merge grid, and attempts to
bypass the confirmation protocol on your own devices — to be authorized and
welcome, provided you respect the disclosure process above.
