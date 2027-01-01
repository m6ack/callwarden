# Optional Read-Only Security Dashboard

`nanowarden-dashboard` is an **optional, standalone, read-only** local web
dashboard for NanoWarden audit chains and observation logs. It is **not
installed by default** and is never bundled in the core release archive: the
core `warden` and `nanowarden-gateway` binaries keep their size and behaviour
unchanged, and nothing depends on the dashboard crate.

## 1. Install the optional dashboard

Default installation is unchanged and installs only the core package. To add
the dashboard, pass `--with-dashboard` (PowerShell: `-WithDashboard`). The
installer downloads the separate `nanowarden-dashboard-<tag>-<target>`
archive, verifies its SHA-256 against the same `SHA256SUMS.txt`, and installs
`bin/nanowarden-dashboard` next to `warden`.

```console
# macOS arm64 / Linux x86_64 or arm64
$ curl -fsSL https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.sh | sh -s -- --version v1.4.0 --with-dashboard

# Windows x64
> powershell -ExecutionPolicy Bypass -Command "iwr https://raw.githubusercontent.com/m6ack/nanowarden/main/scripts/install.ps1 -OutFile $env:TEMP\install.ps1; & $env:TEMP\install.ps1 -Version v1.4.0 -WithDashboard"
```

Offline / air-gapped installation from local archives:

```console
$ sh scripts/install.sh \
    --from-local dist/nanowarden-v1.4.0-<target>.tar.gz \
    --with-dashboard \
    --from-local-dashboard dist/nanowarden-dashboard-v1.4.0-<target>.tar.gz \
    --checksums dist/SHA256SUMS.txt \
    --prefix "$HOME/.local"
```

When `--from-local-dashboard` is omitted, the installer looks for the sibling
`nanowarden-dashboard-<same-suffix>` archive next to the core archive. A
`--from-local-dashboard` flag without `--with-dashboard` is rejected.

## 2. Start the dashboard

The dashboard runs in the foreground and reads existing logs only. Stop it
with Ctrl+C.

```console
$ nanowarden-dashboard \
    --audit ~/.local/share/nanowarden/audit.jsonl \
    --observe ~/.local/share/nanowarden/observe.jsonl \
    --bind 127.0.0.1:8788
```

| Flag | Meaning |
|---|---|
| `--audit <path>` | JSONL audit chain to visualize (required, read-only). |
| `--observe <path>` | Optional JSONL observation log (from `--observe-log`) used for the risk-level distribution. |
| `--bind <addr:port>` | Loopback listen address; default `127.0.0.1:8788`. Only `127.0.0.1`, `::1` and `localhost` are accepted. |
| `--version`, `-V` | Print the version. |
| `--help`, `-h` | Print help. |

Then open <http://127.0.0.1:8788/> in a local browser. The interface is fully
embedded (inline CSS/JS and native SVG charts), works offline with no CDN or
external assets, and switches between English and Chinese with one click.

## 3. Security boundary

The dashboard is deliberately narrow by design:

- **Loopback only.** Binding any non-loopback address (`0.0.0.0`, `::`,
  LAN/WAN IPs, hostnames) is rejected at startup. There is no public-exposure
  switch.
- **Read-only HTTP surface.** Only `GET /`, `GET /api/summary` and
  `GET /api/events?limit=N` are served. `POST`, `PUT`, `DELETE`, `PATCH` and
  every other method return `405 Method Not Allowed` with `Allow: GET`.
- **No resident daemon.** It is a foreground process only; exiting the
  process stops the dashboard (no background service, no auto-start).
- **Sanitized data only.** The dashboard aggregates decision verdicts, reason
  codes, risk levels, flags, policy/entry hash prefixes, chain health and
  sanitized parameter **key names** from the audit log. Raw argument values,
  secrets and file contents are never read from the audit log and never
  rendered.
- **Offline UI.** The HTML page sets a strict `Content-Security-Policy` and
  loads no external scripts, styles, fonts or images.

> The dashboard is a local observability convenience, not a hardened
> multi-user console. Keep it on loopback and do not expose it through port
> forwarding or a reverse proxy.

## 4. What it shows

- **KPI cards**: total decisions, allow rate, denied count, need-confirm
  count, and an audit chain status badge (`VALID` / `BROKEN` plus the latest
  chain-head short hash).
- **Decision trend**: stacked hourly SVG bars for allow / deny / need-confirm.
- **Reason code breakdown**: top reason codes (`GW-010`, `GW-017`, `GW-018`,
  `GW-019`, `GW-020`, `GW-021`, …) with counts and shares.
- **Risk level distribution**: L1–L4 counts from the optional observation
  log (the audit log itself carries no risk level).
- **Sanitized event stream**: the latest audit entries with time, verdict,
  reason code, flags, parameter key names, rule version and short entry hash;
  filter by allow / deny / need-confirm and refresh manually or every 5
  seconds.

A `BROKEN` badge can come from a tampered entry (hash-chain mismatch), a
malformed JSONL line, or an unreadable audit file; the summary reports the
first failing index where known.

## 5. HTTP API

`GET /api/summary` returns the aggregated dashboard payload:

```json
{
  "audit": {
    "path": "/home/me/.local/share/nanowarden/audit.jsonl",
    "entries_total": 42,
    "malformed_lines": 0,
    "chain_status": "VALID",
    "broken_index": null,
    "latest_hash": "…64 hex chars…",
    "read_error": null
  },
  "decisions": {
    "total": 42,
    "allow": 28,
    "allow_flagged": 1,
    "deny": 9,
    "need_confirm": 4,
    "allow_rate_percent": 69.0
  },
  "by_reason_code": { "GW-019": 3, "GW-021": 6 },
  "by_risk_level": { "L1": 12, "L2": 9, "L3": 14, "L4": 7, "unknown": 0 },
  "timeline": [
    {
      "bucket_start_ms": 1795999200000,
      "total": 42,
      "allow": 29,
      "deny": 9,
      "need_confirm": 4
    }
  ],
  "observe": {
    "present": true,
    "records": 42,
    "malformed_lines": 0,
    "read_error": null
  }
}
```

`GET /api/events?limit=100` returns the most recent sanitized entries first
(`limit` is clamped to `1..=500`):

```json
{
  "limit": 100,
  "total": 42,
  "entries_total": 42,
  "malformed_lines": 0,
  "chain_status": "VALID",
  "broken_index": null,
  "read_error": null,
  "events": [
    {
      "index": 41,
      "ts_ms": 1796000000000,
      "decision": "deny",
      "reason_code": "GW-019",
      "flags": [],
      "rule_version": "reason-codes@1, policy@personal-assistant-v1#1",
      "policy_hash": "…12 hex…",
      "params_mode": "summary",
      "param_keys": ["path"],
      "event_digest": "…12 hex…",
      "hash": "…12 hex…",
      "prev_hash": "…12 hex…"
    }
  ]
}
```

## 6. Build and test from source

```console
$ cargo build --release -p nanowarden-dashboard
$ ./target/release/nanowarden-dashboard --version
$ cargo test -p nanowarden-dashboard
```

The dashboard shares the workspace `serde` / `serde_json` dependencies and
`nanowarden-schema` / `nanowarden-audit`; it adds no new external crate.
