# AGENTS.md — Engineering Conventions for Coding Agents & Contributors

> This is a **public repository** — every line may be read by anyone. Zero secrets, zero real-user data, zero employer or internal-system references. Examples use synthetic scenarios only (`example.com`, `demo-user`).
> Requirements of record: [`docs/REQUIREMENTS-zh.md`](docs/REQUIREMENTS-zh.md) (**frozen v1.2.1**, Chinese; English edition pending). Requirements changes go through the revision process recorded in that document — never edit requirement text ad hoc.

## What this repo is

**CallWarden** — an embeddable, deterministic on-device security kernel for agents whose brain is a local small model. The model may only *propose*; every tool call passes deterministic gates before execution. v1.0 scope: Rust policy kernel (C ABI) + Python/Node bindings + MCP gateway (primary entry) + OpenClaw probe + local-mode CLI + public small-model benchmark. Managed mode, console, full TUF and mobile-native adaptation belong to the **v2.0 roadmap**.

Design is two-layer: `docs/ARCHITECTURE.md` + `specs/` contracts are frozen before M1 coding; milestone-local design is written just before its milestone. Architecture docs currently live on the `design/architecture-v1` branch pending adversarial review.

## Crate dependency rules (hard)

Crates: `crates/callwarden-{schema,core,audit,scan,ffi,gateway,cli}`.

- `schema`, `core`, `audit`, `scan` **must not** do I/O: no filesystem, no network, no system clock, no randomness. Host interaction only via injected traits (`Clock`, `Rng`, `AuditSink`) defined in `callwarden-schema` (NR-PORT-04).
- No `unsafe` outside `callwarden-ffi`. No `unwrap()`/`expect()` in shipped crates (tests may).
- Dependencies are allowlist-only (ADR-0001): anything new needs an ADR and green `cargo-deny`. **Hand-rolled cryptography is forbidden** (NR-SEC-04).
- Regex: the `regex` crate only — linear time, RE2-style subset; no backtracking, no lookaround, no backreferences (FR-SCAN-06, NR-SEC-01).
- JSON at any entry boundary is strict: duplicate keys, non-finite numbers, invalid UTF-8 are illegal (ADR-0002).

## Non-negotiable invariants (bottom lines, REQUIREMENTS §4.13)

1. Every decision is appended to the audit chain.
2. Every denial/confirmation carries a reason code.
3. Tools without a capability manifest are denied — there is no "default allow".
4. Engine failure/timeout → high-risk tools fail closed; L1 read-only may pass flagged.
5. External signals (scan hits, classifiers) may only **tighten** decisions, never allow.
6. Secret material never enters audit logs or traces in plaintext.

(Managed mode adds items 7–8; v2.0.)

## Coding workflow (per task)

1. **Plan first** — write the approach, files touched, and tests before any code; get it approved.
2. **Implement against conformance vectors** — `specs/conformance/*.json` are the acceptance exam; a vector that is red when it should be green blocks hand-off.
3. **Red-team the diff** — a zero-context reviewer session receives only the diff + requirement slice + the invariant list above, and tries to break it.
4. **Fix, commit, close the session.** Every test cites what it verifies: `// verifies: FR-GATE-12`.

## Verification (all must pass before any hand-off)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

CI enforces the same set on every push.

## Language & docs

- Code and comments: **English only** (NR-DOC-02).
- Docs: Chinese/English paired; core pages enforced by CI, full coverage from M4 (NR-DOC-01).
- `dev-docs/` (one level above this repo) is the maintainer's private process archive — never reference it here.
