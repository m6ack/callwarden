# ADR-0005: Dual-form runtime for v1.0 — no resident daemon

**Status:** Accepted · **Refs:** FR-CONSOLE-08, NR-PERF-03, NR-REL-02/04

## Context

Two embedding shapes are plausible for v1.0: (a) a resident local daemon that multiple agents share via IPC, or (b) no daemon — the core lives inside each host (bindings/probes) plus standalone gateway binaries. The daemon adds process supervision, IPC security, upgrade coordination, and is a precondition of the v2.0 managed-mode design; shipping it in v1.0 re-inflates the scope that the v2.0 re-partition deliberately removed.

## Decision

v1.0 ships exactly two runtime forms:

1. **In-process library** (bindings / native probes) — core embedded in the host process; host owns I/O, clock, persistence.
2. **Standalone executable gateway** (`nanowarden-gateway`: MCP stdio gateway and `proxy` model-endpoint mode) — embeds the same core, adds downstream forwarding with canonical re-serialization and the built-in loopback confirmation service.

A cross-agent resident daemon (separate process + local IPC + FR-CONSOLE-08 sharing) is **v2.0**, together with managed mode.

## Consequences

- Performance budgets are measured per form (in-process ≤2 ms; gateway/proxy ≤10 ms incl. local forwarding), not for an IPC daemon (NR-PERF-03).
- Cross-agent rules (e.g. "data read by agent A must not leave via agent B") are explicitly **not** available in v1.0 — documented limitation, enabled by the v2.0 daemon.
- "Engine unavailable → fail-closed" (NR-REL-04) applies to the gateway/probe relationship; in-process form fails only with host-process failure.
- Trust boundary honesty (FR-LOCK-08, FR-GATE-13): v1.0 local mode has no anti-tamper isolation; managed-mode isolation is v2.0.
