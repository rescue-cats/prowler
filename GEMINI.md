# GEMINI.md — Network & Protocol Diagnostic CLI/TUI (`prowler`)

## 1. Mission & Product Identity
Build a fast, single-binary, low-config CLI and interactive TUI for deep endpoint diagnostics across DNS, TCP/UDP transport, TLS, and HTTP/1.1–HTTP/2–HTTP/3. The tool replaces multi-step `dig`, `openssl s_client`, and `curl -v` debugging workflows with a single deterministic command and human- or machine-readable output.

## 2. Architectural Boundary (Strict Separation)
Structure the codebase as two distinct layers so the core engine can later be embedded into headless cloud workers without refactoring:

1. **`prowler-core` (Diagnostic Library):**
   - Pure, stateless protocol execution, timing measurement, assertion evaluation, and report serialization.
   - Zero dependency on CLI argument parsers, terminal UI libraries, ANSI escape codes, or interactive prompts.
   - Returns a canonical, versioned `DiagnosticReport` data structure for every execution.
2. **`prowler-cli` (CLI & TUI Binary):**
   - Thin orchestration and presentation layer consuming `prowler-core`.
   - Responsible for CLI flag parsing, loading declarative `prowler.toml` manifests, mapping assertion failures to process exit codes, printing `--json` output, and rendering the interactive TUI.

## 3. Core Diagnostic Capabilities
Implement modular probes that execute asynchronously and record phase-by-phase latency in microseconds:

- **DNS Resolution Probe:**
  - Query `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, and `CAA` records in parallel across the system resolver, public resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), and authoritative nameservers.
  - Capture query latency, TTLs, DNSSEC validation flags, and cross-resolver record drift.
- **Transport Reachability Probe:**
  - Measure TCP connect latency and verify UDP port reachability (specifically validating UDP/443 availability required for QUIC/HTTP/3).
- **TLS & Certificate Audit Probe:**
  - Inspect negotiated TLS version, cipher suite, ALPN selection (`h3`, `h2`, `http/1.1`), and key-exchange group.
  - Parse the full certificate chain (leaf, intermediates, root): subject, issuer, SANs, validity dates, days until expiration, signature algorithm, chain completeness, and OCSP stapling status.
- **HTTP & Handshake Waterfall Probe:**
  - Measure isolated timing phases: DNS lookup -> TCP/QUIC connect -> TLS handshake -> Time to First Byte (TTFB) -> total response time.
  - Support explicit protocol pinning (`--http1.1`, `--http2`, `--http3`) and trace redirect chains with per-hop status codes and headers.

## 4. Operating Modes & Interfaces
- **Single-Shot CLI (`prowler check <target> [flags]`):**
  - Default to a compact, scannable terminal summary.
  - Support `--json` for deterministic, schema-versioned JSON output suitable for pipelines and scripts.
  - Support `--watch <interval>` for live terminal re-polling.
- **Interactive TUI (`prowler tui [prowler.toml]`):**
  - Multi-endpoint dashboard with keyboard-driven navigation, live refresh toggles, expandable handshake waterfalls, certificate chain drill-downs, and side-by-side resolver diffs.
- **Declarative Config (`prowler.toml`) & CI Gates:**
  - Allow users to define targets and pass/fail assertions (e.g., minimum TLS version, minimum certificate expiry days, required ALPN protocol, expected DNS answers).
  - Exit with code `0` when all assertions pass, `1` when any assertion fails, and `2` on invalid input or configuration errors.

## 5. Explicit Scope Guardrails (Non-Goals)
- Do **not** implement user accounts, cloud sync, authentication flows, telemetry, background daemons, or persistent SQLite/file databases in this repository.
- Keep every run stateless and self-contained in memory.

## 6. Coding & Verification Standards
- Define and stabilize the `DiagnosticReport` schema before implementing TUI widgets.
- Write unit tests for certificate parsing, resolver diffing, and assertion evaluation using static fixtures (expired certs, missing intermediates, cipher downgrades, resolver mismatches).
- Write integration tests against local ephemeral test servers (local DNS responder and local TLS/HTTP/2/HTTP/3 test listeners) rather than external internet hosts.
- Run formatting, linting, and the full test suite before completing any task.

## 7. Detailed Specifications (`docs/`)
For token-efficient implementation details (Rust/`musl` stack, `DiagnosticReport` schema, probe rules, CLI/`prowler.toml`, `ratatui` TUI, and Docker/testing), start at `docs/README.md` and load **only** the frontmatter-tagged spec docs relevant to your task.

## 8. Branching & Pull Request Workflow
- Use trunk-based short-lived branches directly off `main` — do **not** use a `develop` branch.
- Name branches with a conventional prefix: `feat/<name>`, `bug/<name>`, `chore/<name>`, `docs/<name>`, `refactor/<name>`, or `release/<version>`.
- Never commit or push directly to `main`; open a Pull Request targeting `main` and wait for CI (`verify`) and user review/merge.
