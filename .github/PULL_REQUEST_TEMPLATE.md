<!--
Title: conventional commit style, e.g. "feat(core): enforce per-turn fanout across layers"
-->

## What & why

<!-- One paragraph: the problem and the approach. Link issues. -->

## Requirement traceability

- Verifies: behavior/contract references (e.g. conformance GV-* ids or contract sections in `specs/SCHEMA-v1.md` / `docs/ARCHITECTURE.md`)
- Conformance vectors added/updated: list GV-* ids, or "n/a (no contract change)"

## Architectural bottom lines

- [ ] Core crates (`schema`/`core`/`audit`/`scan`): zero I/O, clock, randomness, `unsafe`; no `unwrap`/`expect`/`panic!` in shipped code
- [ ] Dependencies: only from the ADR-0001 Tier-1 allowlist (or an ADR + supply-chain note is linked)
- [ ] Tighten-only: nothing in this change can relax a verdict (bottom line 5)
- [ ] No secrets or private identifiers in code, tests or commit messages

## Gates (CI runs these; verify locally first)

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets -- -D warnings` (0 warnings)
- [ ] `cargo test --workspace` — including the **55/55 conformance exam**
- [ ] `cargo run --example m1_demo` smoke pass
- [ ] `cargo deny check`

## DCO

- [ ] All commits signed off (`git commit -s`), Apache-2.0 contributions.
