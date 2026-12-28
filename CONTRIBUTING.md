# Contributing to CallWarden

Thanks for considering a contribution! This project keeps a deliberately
small, auditable dependency surface and a hard architectural discipline —
please read this file fully before opening a PR.

## Developer quick check

Run all of these before submitting (CI enforces every one):

```console
$ cargo fmt --all -- --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --workspace          # includes the 55/55 conformance exam
$ cargo run --example m1_demo     # smoke test
$ cargo deny check                # dependency allowlist / licenses / advisories
```

## Commit convention

- **Conventional Commits** (`feat(scope): ...`, `fix: ...`, `docs: ...`).
- **DCO required**: sign off every commit with `git commit -s` (your
  `-s` line certifies you wrote it or have the right to submit it under
  Apache-2.0).
- No secrets, no internal identifiers, no private paths in commits.

## Architectural bottom lines (non-negotiable)

The four core crates — `callwarden-schema`, `callwarden-core`,
`callwarden-audit`, `callwarden-scan` — must stay:

1. **Zero I/O**: no filesystem, no network, no subprocesses.
2. **Zero clock**: no `SystemTime`, no `Instant` — time enters as plain
   data via `EvalContext` (NR-PORT-04).
3. **Zero randomness**: no RNG calls — nonces are host-supplied data.
4. **Zero `unsafe`** and zero `unwrap()`/`expect()`/`panic!()` in shipped
   code paths.
5. **Dependencies from the Tier-1 allowlist only**
   ([ADR-0001](docs/adr/ADR-0001-crate-allowlist.md)); additions require an
   ADR plus a supply-chain note (maintainer, release cadence). Hand-rolled
   cryptography is banned (NR-SEC-04).
6. **Tighten-only semantics**: any new rule, signal or finding may only
   make a verdict stricter, never looser (bottom line 5).

The FFI crate (`callwarden-ffi`) is the only place allowed to use `unsafe`
(raw-pointer shims), and every export must be panic-fenced.

## Adding conformance vectors

Every behavioral change to the frozen contracts should come with vectors in
`specs/conformance/`. Vectors are language-independent JSON documents with
`id`/`verifies`/`desc`/`input`/`expect` — see
[specs/conformance/README.md](specs/conformance/README.md) for the format
and the normative byte-level encodings. The unified runner
(`crates/callwarden-conformance`) asserts **exactly 55 executed, 55
passed** — vectors are never skipped silently.

## Adding a new language binding (PR-GOV-01)

New bindings are thin hosts over the **frozen C ABI** in
[`crates/callwarden-ffi/include/callwarden.h`](crates/callwarden-ffi/include/callwarden.h).
Do not fork the evaluation pipeline or duplicate policy logic in another
language — marshal JSON into `cw_*` calls and map the returned reason codes.

Requirements for a new binding:

1. **Zero required runtime dependencies** where the language allows it (see
   `bindings/python/` — stdlib `ctypes` only — and `bindings/node/` — no
   `dependencies`, default `warden eval-pipe` child-process transport with
   an optional `koffi` FFI hook).
2. **≤ 15-line quickstart** in `examples/quickstart_15loc.py` /
   `examples/quickstart_15loc.mjs` showing policy load, one wrapped tool, one
   blocked high-risk or honeypot call (NR-UX-02).
3. **Host responsibilities** live in the binding: `realpath` resolution
   (including nonexistent leaf nodes) for path fields, clock (`now_ms`),
   OS-secure nonces/session keys, and strict string lifetime handling
   (every `cw_*`-allocated string is freed with `cw_free_string` in a
   `finally` block; `cw_version` is static and never freed).
4. **API symmetry**: session/session-state export-import, tool-call
   evaluation, tool-result recording, audit-chain verification, idempotent
   `close()`.
5. **Tests**: a dependency-free test suite (`unittest`, `node:test`, …) that
   runs in CI and covers allow, honeypot deny (`GW-019`), `NeedConfirm`
   (`GW-010`), export/import, and audit-chain valid/tampered cases.
6. **Conformance self-check**: `cargo test --workspace` must stay green with
   the 55/55 conformance exam untouched; `specs/` is never modified by a
   binding PR. Add a `README.md` under `bindings/<lang>/` with install and
   test commands.

Open an issue first to coordinate naming and package layout. Reviewers check
the ABI ownership rules (no double-free, no freed static string) and that
no policy or reason-code logic leaked into the binding.

## Adding a new agent probe (PR-GOV-01)

Probes translate an agent's tool-call surface into the canonical `Event`
encoding (ARCHITECTURE §3.1) and route verdicts back. Start from
[docs/DESIGN-CONFIRM-MCP.md](docs/DESIGN-CONFIRM-MCP.md), keep the probe
side free of policy logic, and open a
[agent-probe issue](.github/ISSUE_TEMPLATE/agent_probe.yml) first so we can
coordinate mount-point semantics (FR-PROBE-03).

Every new probe under `probes/<agent>/` **must ship a `COVERAGE.md`** that
honestly discloses (FR-PROBE-01):

1. **Covered mount points** — which host lifecycle hooks are wired, what
   canonical `Event`s they emit, and what they do not observe.
2. **Not covered / later milestones** — explicit list of surfaces outside the
   probe (e.g. scheduled-task hooks, model-endpoint prompt inspection) with
   the milestone that will cover them.
3. **Trust boundary** — the FR-GATE-13 statement: in-process hooks are
   bypassable by an agent with uncontrolled local shell or arbitrary code
   execution; for a hard boundary point users at `callwarden-gateway` and/or
   an external OS sandbox.
4. **Tests** — a dependency-free test suite (`node:test` for
   `probes/openclaw/`) exercising the hooks and any integrity monitors.

See [`probes/openclaw/COVERAGE.md`](probes/openclaw/COVERAGE.md) as the
reference format.

## Optional community rule packs

Prompt-injection / obfuscation rule packs (t2s, homoglyph, split-letter)
live OUTSIDE the core crates as optional data packs (FR-SCAN-02/05 scope
decision). Submit them via the
[rule-pack issue](.github/ISSUE_TEMPLATE/rule_pack.yml) template with
precision/recall numbers on the benign corpus — the shipped gate must keep
its <1% false-block rate.

## License

By contributing you agree your contributions are licensed under Apache-2.0.
