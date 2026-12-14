# prowler

Fast, single-binary CLI and interactive TUI for endpoint diagnostics — replaces `dig`, `openssl s_client`, `curl -v`, and `traceroute`.

## What It Checks
- **DNS:** Multi-resolver queries (`system`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`, authoritative), drift detection, DNSSEC, SOA sync, and SPF/DMARC.
- **Transport:** Parallel IPv4/IPv6 TCP reachability and UDP/443 QUIC probes.
- **TLS & Certificates:** Negotiated TLS version, cipher, ALPN, OCSP stapling, SAN verification, and full X.509 chain inspection.
- **HTTP/1.1–2–3:** Phase-by-phase handshake waterfall, redirect chains, protocol pinning, `--resolve` origin override, and custom headers.
- **Traceroute:** Pure-Rust, unprivileged Linux UDP traceroute with PTR hostnames and ASN/Org/Country lookup.
- **CI Gates & TUI:** Declarative `prowler.toml` assertions (exit codes `0`/`1`/`2`), `--json` output, and a live `ratatui` dashboard.

## Quick Start

```bash
# Run a diagnostic summary (add -v for full dump, --trace for hops)
prowler check https://example.com

# Machine-readable JSON output
prowler check https://example.com --json

# Run CI assertions from prowler.toml
prowler check -c prowler.toml

# Launch interactive TUI
prowler tui
```

## Build (Docker)

```bash
# Lint, test, and build static musl image
DOCKER_BUILDKIT=1 docker buildx bake

# Export static binary and sample config to ./dist/
DOCKER_BUILDKIT=1 docker buildx bake dist
```

## Documentation
See [docs/README.md](docs/README.md) for architecture, JSON schema, `prowler.toml` assertions, and TUI keybindings.
