# Stability & Compatibility Policy — CallWarden 1.x

CallWarden follows **[Semantic Versioning 2.0.0](https://semver.org/)** for
the `v1.x` line. Starting with `v1.0.0`, the public contracts listed below are
backward compatible across minor releases: a new `1.x` release may add
optional fields, tools, commands, reason codes or C symbols, but will not
remove or change the meaning of existing ones.

## Versioning rules

- **MAJOR**: incompatible changes to a public contract (reserved for `v2.x`).
- **MINOR**: backward-compatible additions (new optional fields, new reason
  codes, new commands or C symbols, new probes). Policies, registries and
  audit logs written for an earlier `1.x` release remain valid.
- **PATCH**: backward-compatible bug and security fixes with no contract
  change.
- Per `NR-COMP-01`, a deprecation is announced at least one minor release
  before removal and accompanied by migration guidance.

## Public contracts covered by the v1.x compatibility promise

| Contract | Source of truth | Promise across 1.x |
|---|---|---|
| **Schema v1 JSON formats** — `policy-v1`, `event-v1`, `decision-v1`, `audit-v1`, `capability-v1` / registry envelope | [`specs/`](../specs/SCHEMA-v1.md) and `specs/*.schema.json` | Existing required fields, types and semantics stay stable; only optional fields may be added. Strict JSON rules (duplicate keys, non-finite numbers, invalid UTF-8 rejected) stay enforced. |
| **Reason codes `GW-001..GW-021`** | [`specs/reason-codes-v1.json`](../specs/reason-codes-v1.json) | Numbers and meanings are append-only: never renumbered, renamed in meaning, or reused. New codes use the next unused `GW-0NN` number. |
| **`cw_*` C ABI** | [`crates/callwarden-ffi/include/callwarden.h`](../crates/callwarden-ffi/include/callwarden.h) | Existing exported symbols, argument order, ownership rules and integer error codes keep their behavior; new symbols may be added. |
| **Core CLI & gateway interfaces** | `warden` and `callwarden-gateway` binaries | Core `warden` subcommands (`init`, `discover`, `policy validate/test/backup/rollback`, `status`, `replay`, `learn`, `lock`, `redteam`, `eval-pipe`), `callwarden-gateway` MCP stdio mode and `proxy` mode, their key exit codes (`0` success, `1` validation/blocked/tampered/failure, `2` argument error) and `--json` output keys remain compatible. |
| **JSONL audit hash-chain format** | `audit-v1` schema and `warden replay` | Entry JSON fields, canonical hash chaining, truncation-anchor semantics and `warden replay` verification behavior remain readable for chains produced by any earlier `1.x` release. |
| **Default policy & registry bundles** | `policies/` | File names and policy/registry schema compatibility remain stable; tightening defaults may change in a minor release but L4 confirmation floor and the eight non-disableable bottom lines never loosen. |

## Not covered by ABI compatibility (may evolve in 1.x)

- **Internal Rust crate APIs** — `callwarden-schema`, `callwarden-core`,
  `callwarden-audit`, `callwarden-scan`, `callwarden-gateway` and
  `callwarden-cli` are workspace-internal implementation crates; their
  modules, functions, error enums and private types may change between minor
  releases. The frozen public contracts are `specs/`, the `cw_*` C ABI and
  the CLI/gateway behaviors above.
- **Human-facing CLI text layout** — wording, column widths, colors,
  progress messages and translations may improve between minor releases.
  Scripts should consume `--json` output or exit codes, not human prose.
- **Loopback confirmation web page appearance** — the built-in HTML, CSS
  and JavaScript design of the `127.0.0.1` confirmation card may change
  visually; its loopback/one-time-secret/Host/Origin/anti-phishing security
  properties are part of the contract, the exact markup is not.
- **Probe internals and experimental platforms** — internal helper modules
  of the OpenClaw and Open WebUI probes, their coverage gaps, and Android /
  Termux experimental build steps may change as host APIs evolve. Probe
  behavior is documented per probe in `probes/*/COVERAGE.md`.
- **Performance numbers & benchmarks** — latency, binary size and live model
  numbers in [`docs/BENCHMARK.md`](BENCHMARK.md) are measurements on
  specific hardware, not contractual guarantees; budgets in
  the published performance budgets (e.g. NR-PERF-03) remain the targets.

## Security support

Security fixes are provided for the latest `1.x` minor line. See
[`SECURITY.md`](../SECURITY.md) for reporting and the supported-version
table.
