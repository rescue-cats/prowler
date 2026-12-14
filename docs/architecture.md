---
id: architecture
title: Architecture & Rust/musl Stack
summary: Cargo workspace layout, strict prowler-core vs prowler-cli boundary, and pure-Rust static musl crate stack.
when_to_read: Creating the workspace, adding dependencies, enforcing crate boundaries, or solving musl static-linking constraints.
depends_on: []
status: active
---

# Architecture & Rust/`musl` Stack

## 1. Workspace Layout

```text
prowler/
├── Cargo.toml                  # Workspace root (resolver = "2")
├── Cargo.lock                  # Locked dependency graph (--locked Docker builds)
├── Dockerfile                  # Multi-stage musl build (cacher, lint, test, builder, runtime)
├── .dockerignore
├── .gitignore
├── .github/workflows/ci.yml    # Container-first CI (lint, test, runtime)
├── README.md
├── GEMINI.md
├── prowler.toml                # Sample multi-endpoint manifest
├── docs/                       # Normative agent specs (see docs/README.md)
└── crates/
    ├── prowler-core/           # Pure diagnostic library (no CLI/TUI/ANSI deps)
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── report.rs       # Canonical DiagnosticReport & ProbeResult types
    │   │   ├── target.rs       # Target URL/host parsing & normalization
    │   │   ├── assert.rs       # Declarative assertion evaluator
    │   │   ├── diagnose.rs     # Deterministic root-cause findings & hints engine
    │   │   └── probes/
    │   │       ├── mod.rs      # Orchestrator (parallel probe fan-out + timeouts)
    │   │       ├── dns.rs      # Multi-resolver DNS, TCP fallback, drift, SOA/SPF/DMARC
    │   │       ├── transport.rs# Dual-stack TCP (v4/v6) + UDP/443 QUIC reachability
    │   │       ├── tls.rs      # TLS handshake, X.509 chain, SAN match, OCSP
    │   │       ├── http.rs     # H1/H2/H3 waterfall, redirects, --resolve, -H
    │   │       └── trace.rs    # Unprivileged Linux IP_RECVERR traceroute + PTR/ASN
    │   └── tests/              # Local ephemeral server integration tests
    └── prowler-cli/            # Binary crate (`prowler`)
        ├── src/
        │   ├── main.rs         # Entrypoint, concurrent --config, exit codes (0/1/2)
        │   ├── cli.rs          # clap CLI definitions
        │   ├── config.rs       # prowler.toml loader & validator
        │   ├── output.rs       # Compact/verbose terminal summary & --json renderer
        │   └── tui/            # ratatui + crossterm interactive dashboard
        └── tests/              # CLI exit-code integration tests (0, 1, 2)
```

## 2. Strict Architectural Boundary

| Layer | Allowed Responsibilities | Forbidden Dependencies / Concerns |
| :--- | :--- | :--- |
| `prowler-core` | Async protocol execution, microsecond timing, X.509 parsing, resolver diffing, assertion evaluation, `serde` report types | `clap`, `ratatui`, `crossterm`, ANSI colors, `println!`, interactive prompts, process exit codes |
| `prowler-cli` | CLI flag parsing, `prowler.toml` I/O, `--watch` loop, JSON/text output formatting, `ratatui` TUI, exit codes | Raw socket/DNS/TLS/HTTP protocol logic |

`prowler-core` must remain embeddable in headless cloud workers without refactoring.

## 3. Pure-Rust `musl`-Safe Crate Stack

All dependencies **must** compile statically for `x86_64-unknown-linux-musl` with **zero C/OpenSSL system libraries** (`openssl-sys` is forbidden).

| Concern | Crate(s) | Notes |
| :--- | :--- | :--- |
| Async runtime | `tokio` (`rt-multi-thread`, `net`, `time`, `sync`, `macros`, `signal`, `process`) | Single runtime across probes & TUI |
| TLS & Crypto | `rustls` (`ring` provider, **not** `aws-lc-rs`), `tokio-rustls`, `webpki-roots` | `ring` builds cleanly on `musl`; `webpki-roots` bundles Mozilla CAs so `scratch` containers need no `/etc/ssl/certs` |
| DNS | `hickory-proto`, `hickory-resolver` | Pure-Rust UDP/TCP DNS queries, DNSSEC flags, PTR & Team Cymru ASN lookups |
| HTTP/1.1 & HTTP/2 | `hyper` 1.x, `hyper-util`, `http`, `http-body-util`, `bytes` | Direct access to DNS -> TCP -> TLS -> TTFB -> Total boundaries |
| QUIC & HTTP/3 | `quinn`, `h3`, `h3-quinn` | Pure-Rust QUIC/H3 over `rustls`; also used for UDP/443 reachability |
| Traceroute | `libc` | Unprivileged Linux `IP_RECVERR` / `IPV6_RECVERR` (`MSG_ERRQUEUE`) syscalls |
| X.509 & OCSP | `x509-parser` | Leaf/intermediate/root inspection, SANs, validity, signature algorithms |
| Serialization | `serde`, `serde_json`, `toml` | Versioned JSON reports and `prowler.toml` config |
| Errors & Time | `thiserror` (core), `anyhow` (cli), `chrono` (or `time`) | Typed errors in `prowler-core`; UTC RFC3339 timestamps |
| CLI & TUI | `clap` (derive), `ratatui`, `crossterm` | `prowler-cli` only |
| Dev/Test | `rcgen` | Programmatic cert fixtures (valid, expired, broken chain) in tests |

## 4. Non-Goals (Scope Guardrails)

- No user accounts, cloud sync, auth flows, telemetry, background daemons, or persistent databases (SQLite/files).
- Every execution is stateless and self-contained in memory.
