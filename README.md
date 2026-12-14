# Prowler

A fast, single-binary, stateless CLI and interactive TUI for deep endpoint diagnostics across **DNS**, **TCP/UDP(QUIC) transport**, **TLS/X.509**, **HTTP/1.1–HTTP/2–HTTP/3**, and **unprivileged Linux traceroute**.

Replaces multi-step `dig`, `openssl s_client`, `curl -v`, and `traceroute` workflows with a single deterministic command and canonical JSON/CI output.

## Capabilities
- **DNS Resolution & Hygiene:** Parallel queries (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `CAA`) across system, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`, and authoritative NS (`RD=0`) with automatic TCP fallback (`TC=1`), DNSSEC `AD` flags, normalized drift detection, authoritative SOA serial sync, and SPF/DMARC checks.
- **Dual-Stack Transport:** Parallel IPv4 (`A`) vs IPv6 (`AAAA`) TCP connect timing (distinguishing local lack of IPv6 from real IPv6 blackholes) + UDP/443 QUIC reachability.
- **TLS & Certificate Audit:** TLS version, cipher suite, ALPN, key-exchange group, OCSP stapling, SAN match, exact verification failure reasons, and full X.509 chain inspection (even on expired/invalid chains).
- **HTTP/1.1–2–3 Waterfall:** Isolated phase timings (`DNS`, `TCP/QUIC`, `TLS`, `TTFB`, `Total`), protocol pinning (`--http1.1`, `--http2`, `--http3`), redirect hop tracing, `--resolve <IP>` origin override, and custom `-H` headers.
- **Unprivileged Pure-Rust Traceroute:** Parallel UDP TTL probing via Linux `IP_RECVERR` (`MSG_ERRQUEUE`) — zero external binaries, no `root` / `CAP_NET_RAW` — with parallel PTR hostnames and Team Cymru DNS ASN + Org + Country.
- **Root-Cause Findings & CI Gates:** Deterministic `[ERROR]`/`[WARN]`/`[INFO]` diagnoses with actionable hints, declarative `prowler.toml` assertions, and exit codes (`0` pass, `1` assertion fail, `2` invalid input/config).
- **Interactive `ratatui` TUI:** Split-pane dashboard with `1:Overview` (Findings + 4-layer health + Waterfall + 60-sample Latency Trend Sparkline), `2:HTTP/Hops`, `3:TLS/Certs`, `4:DNS`, `5:Trace`, `6:Assertions`, and per-probe auto-refresh intervals.

## Build & Export (Container-First, Static `musl`)

All builds, linting, and tests run inside Docker (`DOCKER_BUILDKIT=1`):

```bash
# Format & Clippy (-D warnings)
DOCKER_BUILDKIT=1 docker build --target lint .

# Unit + local ephemeral integration tests (no internet required)
DOCKER_BUILDKIT=1 docker build --target test .

# Build minimal non-root scratch runtime image (~12 MB)
DOCKER_BUILDKIT=1 docker build --target runtime -t prowler:local .

# Export static x86_64-unknown-linux-musl binary to ./dist/prowler
DOCKER_BUILDKIT=1 docker build --target runtime --output type=local,dest=./dist .
```

## Quick Start

```bash
# Single-shot summary with root-cause findings
./dist/prowler check https://example.com

# Verbose dump (full DNS records, full cert chain, per-hop HTTP headers) + traceroute
./dist/prowler check https://example.com -v --trace

# Test an origin server directly behind a CDN with a custom header
./dist/prowler check https://api.example.com/health --resolve 203.0.113.10 -H "Authorization: Bearer token"

# Machine-readable canonical JSON (schema_version = 1)
./dist/prowler check https://example.com --json

# Concurrent CI gate check against prowler.toml (exits 0/1/2)
./dist/prowler check -c prowler.toml

# Interactive TUI (auto-discovers ./prowler.toml or ~/.config/prowler/prowler.toml)
./dist/prowler tui
```

## TUI Keybindings
- `j` / `k` or `↓` / `↑` — Select target or scroll active detail pane
- `Enter` / `Esc` (or `h` / `l`) — Focus Detail pane / Return focus to Targets pane
- `1`–`6` or `Tab` / `Shift-Tab` — Switch views (`Overview`, `HTTP/Hops`, `TLS/Certs`, `DNS`, `Trace`, `Assertions`)
- `Enter` / `Space` (in `HTTP/Hops`) — Expand/collapse hop headers
- `a` / `d` — Add / delete target
- `r` / `R` — Force full refresh of selected / all targets
- `p` — Pause/resume live auto-refresh
- `?` / `q` — Help / Quit

## Architecture & Specs
See [docs/README.md](docs/README.md) for the full architecture, `DiagnosticReport` schema, probe rules, CLI/config, TUI, and testing specifications.
