# ADR-0004: Policy language — own minimal schema, Cedar-aligned

**Status:** Accepted (requirements-level decision FR-POL-05, recorded here as architecture ADR) · **Refs:** FR-POL-01/03/05, NR-COMP-02

## Context

Cedar (AWS) is formally verified with a Rust implementation; OPA/Rego is expressive. But our policy surface exceeds authorization-only semantics: budgets, session sequence rules, taint watermarks, confirmation coupling. Cedar's permit/forbid model would cover only part of it, forcing a second semantics layer anyway; adopting it now also breaks the zero-runtime-allowlist discipline (one more core dependency) and locks an upgrade door.

## Decision

v1.0 ships an **own minimal declarative policy schema** (JSON, `policy-v1`, see SCHEMA-v1 §1) as pure data with cross-implementation conformance vectors. Grammar concepts (principal / action / resource, explicit deny dominance) stay aligned with Cedar so a **Cedar adapter remains a one-way-feasible v1.x upgrade**; behavioral semantics (budgets, sequences, taint) are implemented in `callwarden-core`.

## Consequences

- We own the merge/eval semantics and their test burden (tighten-only layering, §SCHEMA-v1 merge rules).
- No policy-engine dependency in v1.0 (ADR-0001 stays minimal).
- Migration path to Cedar later is schema translation + adapter crate; user policies translate mechanically because of deliberate concept alignment.
- The tighten-only merge algorithm and the bottom-line validator are the security-critical pieces of this decision and get dedicated red-team review during M1 (schema/policy-validator task, conformance-vector gated).
