---
id: cli-and-config
title: CLI, prowler.toml & Assertions
summary: CLI subcommands, flags, prowler.toml manifest schema, v1 assertion rules, and deterministic exit codes.
when_to_read: Implementing prowler-cli commands, flag parsing, prowler.toml deserialization, or prowler-core assertion evaluation.
depends_on: [schema, probes]
status: active
---

# CLI, `prowler.toml` & Assertions

Binary name: **`prowler`** (standardize on `prowler` everywhere).

## 1. CLI Commands & Flags

```text
prowler check <TARGET> [FLAGS]
prowler check --config <PATH> [FLAGS]
prowler tui [PROWLER_TOML]
```

### `prowler check` Flags
| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `<TARGET>` | Positional | — | Hostname or URL (e.g. `example.com`, `https://api.example.com/health`). Mutually exclusive with `--config`. |
| `-c, --config <PATH>` | Path | — | Run all targets & assertions defined in `prowler.toml`. |
| `--json` | Bool | `false` | Emit canonical `DiagnosticReport` (or JSON array for multi-target config) to stdout. |
| `-v, --verbose` | Bool | `false` | Expand full DNS records, full certificate chain, and per-hop HTTP headers in terminal output. |
| `--watch <DURATION>` | Duration | — | Re-poll on interval (e.g. `5s`, `30s`) until `Ctrl-C`. Incompatible with `--config` CI exit codes unless `--json` NDJSON streaming is used. |
| `--http1.1` / `--http2` / `--http3` | Bool (exclusive) | auto | Pin HTTP probe protocol. |
| `--only <PROBES>` | CSV | all | Comma-separated subset: `dns,transport,tls,http,trace`. |
| `--trace` | Bool | `false` | Include pure-Rust unprivileged Linux traceroute probe (`IP_RECVERR`). |
| `--no-dns-public` | Bool | `false` | Skip `1.1.1.1`, `8.8.8.8`, `9.9.9.9` (use system + authoritative only). |
| `--timeout <MS>` | `u64` | `5000` | Per-probe timeout in milliseconds. |
| `--max-redirects <N>` | `usize` | `10` | Maximum HTTP redirects to follow. |
| `--resolve <IP>` | IP | — | Override resolved IP for TCP/TLS/HTTP/Trace while keeping hostname for SNI and `Host` header. |
| `-H, --header <K:V>` | String (repeatable) | — | Custom HTTP request header (e.g. `-H "Authorization: Bearer ..."`). |

### `prowler tui [PROWLER_TOML] [--refresh <DURATION>]`
- Launches the `ratatui` interactive dashboard.
- If a config path is omitted, checks `./prowler.toml`, then `$XDG_CONFIG_HOME/prowler/prowler.toml`, then `~/.config/prowler/prowler.toml`; if absent, opens empty (`a` to add target).
- `--refresh <DURATION>` (optional, e.g. `30s`, `1m`) overrides all `[tui.refresh]` intervals uniformly.

## 2. Exit Codes (CI Contract)

| Code | Meaning |
| :---: | :--- |
| `0` | Execution completed and **all** configured assertions passed (or no assertions were configured and no fatal input error occurred). |
| `1` | One or more assertions failed (or target unreachable when assertions depend on that probe). |
| `2` | Invalid CLI arguments, malformed target URL, unreadable/invalid `prowler.toml`, or invalid regex/config schema. |

## 3. `prowler.toml` Schema

```toml
[defaults]
timeout_ms = 5000
include_public_dns = true
max_redirects = 10

[tui.refresh]
transport_secs = 15
http_secs = 15 # alias: https_secs
dns_secs = 60
tls_secs = 300
trace_secs = 300

[[targets]]
name = "Production API"
url = "https://api.example.com/health"
protocol = "auto" # "auto" | "http1.1" | "http2" | "http3"
# origin_ip = "203.0.113.10" # optional origin IP override (keeps hostname for SNI/Host)
# [targets.headers]
# Authorization = "Bearer token"

[targets.assert]
min_tls = "1.3"                       # "1.2" | "1.3"
min_cert_expiry_days = 14             # i64
require_alpn = "h2"                   # "http/1.1" | "h2" | "h3"
expected_status = 200                 # u16 (final HTTP status)
max_ttfb_ms = 300                     # u64 (final hop TTFB <= 300ms)
no_resolver_drift = true              # bool
require_ocsp_stapling = false         # bool

[targets.assert.expected_dns]
A = ["93.184.216.34"]                 # exact set or subset match per record type
CAA = ["0 issue \"letsencrypt.org\""]
```

## 4. Assertion Evaluation Rules (`prowler-core/src/assert.rs`)

- Every configured field in `[targets.assert]` produces one `AssertionResult` in `DiagnosticReport.assertions`.
- If the required probe has `ProbeStatus::Error` or `ProbeStatus::Skipped`, every assertion depending on it evaluates to `passed = false` with `actual = "<probe error/skipped>"`.
- `DiagnosticReport.passed` is `assertions.iter().all(|a| a.passed)`.
- `expected_dns`: compare normalized values (lowercase, strip trailing `.`) against the primary (`system`) resolver's answer set for each specified record type; pass if every expected value is present.
