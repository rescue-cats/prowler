---
id: testing-and-docker
title: Testing & Container-First musl Build
summary: Docker multi-stage musl build (cargo-chef + scratch), unit fixtures with rcgen, and local ephemeral test servers.
when_to_read: Writing Dockerfile, .dockerignore, unit/integration tests, or running build/lint/test commands.
depends_on: [architecture, probes]
status: active
---

# Testing & Container-First `musl` Build

## 1. Container-First Execution Policy

Never install toolchains or run host builds (`cargo build`, `cargo test`, `cargo clippy`). **All** compilation, linting, testing, and execution run inside Docker with `DOCKER_BUILDKIT=1`.

### Multi-Stage `Dockerfile` Targets
1. **`chef`** (`lukemathwalker/cargo-chef:latest-rust-1.92-alpine` + `musl-dev`, `gcc`, `lld`, `rustfmt`, `clippy`): Base toolchain image with `CARGO_INCREMENTAL=0` for smaller, faster-to-cache layers.
2. **`planner`**: Copies `Cargo.toml`, `Cargo.lock`, and `crates/` and runs `cargo chef prepare --recipe-path recipe.json`.
3. **`cacher-dev`**: Runs `cargo chef cook --all-targets --locked --recipe-path recipe.json` with `lld` (`RUSTFLAGS="-C link-arg=-fuse-ld=lld"`), producing a cacheable image layer of pre-compiled debug/test dependencies.
4. **`cacher`**: Runs `cargo chef cook --release --locked --target x86_64-unknown-linux-musl` (`RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-fuse-ld=lld"`), producing a cacheable image layer with both registry sources and pre-compiled release dependencies.
5. **`lint`** (`FROM cacher-dev`): Runs `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings`.
6. **`test`** (`FROM cacher-dev`): Runs `cargo test --locked --workspace` (binds only to `127.0.0.1` ephemeral ports; requires no internet access).
7. **`builder`** (`FROM cacher`): Compiles and strips static binary `prowler` (`--release --locked --target x86_64-unknown-linux-musl`) and creates minimal `/tmp/passwd` for non-root `65532:65532`.
8. **`runtime`** (`scratch`):
   - Copies only `/etc/passwd` and the static `prowler` binary from `builder`, running as `USER 65532:65532`.
   - Works without OS `/etc/ssl/certs` because `prowler-core` embeds Mozilla CAs via `webpki-roots`.
   - `ENTRYPOINT ["/prowler"]`.
9. **`export`** (`scratch`):
   - Clean host-export stage used by `docker buildx bake dist`, outputting only `prowler` and `prowler.example.toml` (no `/etc/passwd`).

### `.dockerignore`
Exclude `.git`, `.gitignore`, `.github/`, `target/`, `dist/`, `*.log`, `.env*`, `.DS_Store`, `docs/`, `GEMINI.md`, `README.md`, and `docker-bake.hcl`.

### Standard Commands
```bash
# Run lint, test, and runtime concurrently in one BuildKit DAG (recommended)
DOCKER_BUILDKIT=1 docker buildx bake

# Export static x86_64-unknown-linux-musl binary to ./dist/prowler
DOCKER_BUILDKIT=1 docker buildx bake dist

# Or run individual targets directly
DOCKER_BUILDKIT=1 docker build --target lint .
DOCKER_BUILDKIT=1 docker build --target test .
DOCKER_BUILDKIT=1 docker build --target runtime -t prowler:local .

# Run CLI / TUI in container
docker run --rm prowler:local check https://example.com --json
docker run --rm -it prowler:local tui
```

## 2. Unit Test Strategy (`prowler-core`)

Use deterministic in-memory fixtures (no network I/O):
- **Certificates (`rcgen`):** Generate valid leaf+intermediate+root chains, expired certs (`days_until_expiry < 0`), missing intermediate chains (`chain_complete = false`), SAN mismatches, and self-signed certs; verify `x509-parser` extraction and `TlsReport` fields.
- **Resolver Diffing:** Feed synthetic `ResolverResult` vectors (case differences, trailing-dot differences -> no drift; differing IPs/TTLs -> expected `ResolverDrift`).
- **Assertion Engine:** Test every v1 assertion (`min_tls`, `min_cert_expiry_days`, `require_alpn`, `expected_status`, `max_ttfb_ms`, `expected_dns`, `no_resolver_drift`, `require_ocsp_stapling`), including `ProbeStatus::Error` / `Skipped` propagation.
- **Schema Stability:** Snapshot/round-trip `DiagnosticReport` JSON serialization and verify `schema_version == 1`.

## 3. Integration Tests (`crates/prowler-core/tests/`)

Never depend on external internet hosts. Spawn local ephemeral servers on `127.0.0.1:0`:
- **Local DNS Responder:** `tokio::net::UdpSocket` decoding/encoding DNS messages via `hickory-proto`, serving canned `A`, `AAAA`, `TXT`, `CAA`, `NS` records (simulating drift between two local responder ports, plus a UDP `TC=1` + TCP fallback integration test).
- **Local TLS + HTTP/1.1 & HTTP/2 Server:** `tokio::net::TcpListener` + `tokio-rustls` + `hyper` with `rcgen`-generated test certs, supporting multi-hop `301`/`302` redirects and configurable latency.
- **Local QUIC / HTTP/3 Server:** `quinn::Endpoint` + `h3-quinn` on `127.0.0.1:0` verifying UDP/QUIC reachability and `--http3` waterfall timings.
- **Loopback Unprivileged Traceroute Test:** Runs `IP_RECVERR` traceroute against `127.0.0.1` without root to verify kernel error-queue parsing inside Docker.
- **CLI Exit-Code Tests (`crates/prowler-cli/tests/`):** Verify exit code `0` (pass), `1` (assertion fail), and `2` (invalid flags / malformed `prowler.toml`).

## 4. Verification Gate (Before Completing Any Task)
Run `DOCKER_BUILDKIT=1 docker buildx bake` (or the 3 individual targets):
1. `lint` passes `rustfmt --check` and `clippy --workspace --all-targets -D warnings`.
2. `test` passes all unit & ephemeral integration tests.
3. `runtime` builds the static `musl` binary on `scratch`.

In CI (`.github/workflows/ci.yml`), `docker/bake-action@v6` executes `verify` with `type=gha,mode=max` per-target caching, `concurrency` cancellation, and `paths-ignore` for docs-only changes.
