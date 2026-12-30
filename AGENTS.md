# AGENTS.md — Engineering Conventions for Coding Agents & Contributors

> This is a **public repository** — every line may be read by anyone. Zero secrets, zero real-user data, zero employer or internal-system references. Examples use synthetic scenarios only (`example.com`, `demo-user`).
> Normative contracts live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`specs/SCHEMA-v1.md`](specs/SCHEMA-v1.md) and [`docs/STABILITY.md`](docs/STABILITY.md). Never change a frozen contract ad hoc; schema or ABI changes require an ADR and a compatibility review.

## What this repo is

**NanoWarden** — an embeddable, deterministic on-device security kernel for agents whose brain is a local small model. The model may only *propose*; every tool call passes deterministic gates before execution.

v1.0 ships the Rust policy kernel with a C ABI, zero-dependency Python/Node bindings, the `nanowarden-gateway` MCP stdio gateway with loopback anti-phishing confirmation cards, the `nanowarden-gateway proxy` model-endpoint proxy, the `warden` local CLI (`init`, `discover`, `policy`, `status`, `replay`, `learn`, `lock`, `redteam`, `eval-pipe`), OpenClaw and Open WebUI native probes, and public attack/benign benchmark corpora. Managed mode, console, full TUF key hierarchy and mobile-native adaptation belong to the **v2.0 roadmap**.

## Crate dependency rules (hard)

Crates: `crates/nanowarden-{schema,core,audit,scan,ffi,gateway,cli}`.

- `schema`, `core`, `audit`, `scan` **must not** do I/O: no filesystem, no network, no subprocesses, no system clock, no randomness. Host interaction only through injected seams (`AuditSink`, host-supplied `EvalContext` pure values and state snapshots).
- No `unsafe` outside `nanowarden-ffi`. No `unwrap()`/`expect()` in shipped crates (tests may).
- Dependencies are allowlist-only (ADR-0001): anything new needs an ADR and green `cargo-deny`. **Hand-rolled cryptography is forbidden.**
- Regex: the `regex` crate only — linear time, RE2-style subset; no backtracking, no lookaround, no backreferences.
- JSON at any entry boundary is strict: duplicate keys, non-finite numbers, invalid UTF-8 are illegal (ADR-0002).

## Non-negotiable invariants (bottom lines)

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
3. **Red-team the diff** — a zero-context reviewer session receives only the diff + relevant contract slice + the invariant list above, and tries to break it.
4. **Fix, commit, close the session.** Cite the behavior a test verifies (`// verifies: ...`) where practical.

## Verification (all must pass before any hand-off)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
python3 scripts/check_doc_parity.py
python3 scripts/verify_v1_e2e.py   # requires release binaries
```

CI enforces these checks on every push.

## Language & docs

- Code and comments: **English only**.
- User-facing documentation: Chinese/English pairs, enforced by `scripts/check_doc_parity.py` in CI (for example `README.md` ↔ `README.zh-CN.md`, `docs/*.md` ↔ `docs/*.zh-CN.md`, and `docs/guides/*.md` ↔ `docs/guides/*.zh-CN.md`).
