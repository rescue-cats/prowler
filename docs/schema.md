---
id: schema
title: DiagnosticReport Schema (v1)
summary: Canonical versioned JSON/Rust data model for probe outputs, microsecond timings, partial failures, and assertions.
when_to_read: Defining or modifying prowler-core report structs, JSON serialization, assertion inputs, or TUI data bindings.
depends_on: [architecture]
status: active
---

# `DiagnosticReport` Schema (v1)

Stabilize these types in `crates/prowler-core/src/report.rs` **before** implementing CLI formatters or TUI widgets.

## 1. Core Conventions

- **Versioning:** Top-level integer `schema_version: u32` (current: `1`). Breaking changes increment `schema_version`.
- **Timings:** All durations are `u64` microseconds with `_us` suffix (e.g., `dns_us`, `connect_us`, `tls_us`, `ttfb_us`, `total_us`).
- **Timestamps:** UTC RFC3339 strings (`checked_at`, certificate `not_before` / `not_after`).
- **Deterministic Output:** Sort map keys and record lists (e.g., DNS answers, SANs) so `--json` output is diff-friendly across runs.
- **Partial Failures:** Never abort the whole report when one probe fails. Wrap every probe section in `ProbeResult<T>`.

## 2. Envelope & `ProbeResult<T>`

```rust
pub struct DiagnosticReport {
    pub schema_version: u32,          // 1
    pub checked_at: String,           // UTC RFC3339
    pub target: TargetInfo,           // raw input, normalized host, port, scheme, path
    pub total_duration_us: u64,
    pub dns: ProbeResult<DnsReport>,
    pub transport: ProbeResult<TransportReport>,
    pub tls: ProbeResult<TlsReport>,
    pub http: ProbeResult<HttpReport>,
    pub trace: ProbeResult<TraceReport>,
    pub findings: Vec<DiagnosticFinding>, // derived root-cause findings & hints
    pub assertions: Vec<AssertionResult>,
    pub passed: bool,                 // true iff all assertions passed (or none configured)
}

pub enum ProbeStatus { Ok, Error, Skipped }

pub struct ProbeResult<T> {
    pub status: ProbeStatus,          // serialized as "ok" | "error" | "skipped"
    pub duration_us: u64,
    pub data: Option<T>,              // Some when Ok (or partial data if applicable)
    pub error: Option<ProbeError>,    // Some when Error
}

pub struct ProbeError {
    pub code: String,                 // e.g. "timeout", "nxdomain", "tls_handshake_failed", "udp_blocked"
    pub message: String,
}
```

## 3. Probe Payload Schemas

### `DnsReport`
- `resolvers: Vec<ResolverResult>` — each contains `name` (`"system"`, `"1.1.1.1"`, `"8.8.8.8"`, `"9.9.9.9"`, `"authoritative:<ns>"`), `server_ip`, `duration_us`, `rcode` (`"NOERROR" | "NXDOMAIN" | "SERVFAIL" | ...`), `dnssec_ad: bool`, `records: Vec<DnsRecord>`, `error: Option<ProbeError>`.
- `DnsRecord`: `record_type` (`A | AAAA | CNAME | NS | MX | TXT | CAA`), `value: String`, `ttl: u32`.
- `drift: Vec<ResolverDrift>` — per `record_type` diff when two or more succeeding resolvers return differing normalized answer sets (`record_type`, `differences: BTreeMap<String, Vec<String>>`).
- `has_drift: bool`.
- `zone_health: Option<ZoneHealthReport>` — `zone_apex`, `soa_serials` (per authoritative NS), `soa_in_sync`, `spf_records`, `dmarc_record`, `dmarc_policy`.

### `TransportReport`
- `resolved_ip: String` (primary IP used for transport probes).
- `tcp: ProbeResult<TcpReachability>` — `port: u16`, `connect_us: u64`, `peer_addr: String`.
- `tcp_v4: Option<ProbeResult<TcpReachability>>`, `tcp_v6: Option<ProbeResult<TcpReachability>>` (dual-stack IPv4 vs IPv6 TCP comparison; IPv6 client-side `ENETUNREACH` tagged `code = "no_ipv6_route"`).
- `udp_quic: ProbeResult<UdpQuicReachability>` — `port: u16` (default `443`), `handshake_us: u64`, `quic_version: Option<String>`.

### `TlsReport`
- `tls_version: String` (e.g. `"TLSv1.3"`, `"TLSv1.2"`).
- `cipher_suite: String`.
- `alpn: Option<String>` (`"h3"`, `"h2"`, `"http/1.1"`).
- `key_exchange_group: Option<String>` (e.g. `"X25519"`, `"secp256r1"`).
- `handshake_us: u64`.
- `chain_complete: bool` (validated against trusted root store), `chain_error: Option<String>` (exact verification failure reason), `hostname_matches_san: Option<bool>`.
- `ocsp_stapled: bool`, `ocsp_status: Option<String>` (`"present"` when stapled).
- `certificates: Vec<CertInfo>` (ordered leaf -> intermediate(s) -> root if sent):
  - `role`: `"leaf" | "intermediate" | "root"`
  - `subject: String`, `issuer: String`
  - `sans: Vec<String>`
  - `not_before: String`, `not_after: String`
  - `days_until_expiry: i64` (negative if expired)
  - `signature_algorithm: String`
  - `serial_hex: String`

### `HttpReport`
- `pinned_protocol: Option<String>` (`"http/1.1" | "h2" | "h3"`).
- `negotiated_protocol: String`.
- `final_url: String`, `final_status: u16`.
- `diagnostic_headers: BTreeMap<String, String>` (key troubleshooting headers from final hop: `server`, `via`, `x-cache`, `cf-cache-status`, `cf-ray`, `alt-svc`, `strict-transport-security`, `content-type`, etc.).
- `hops: Vec<HttpHop>` — each hop records:
  - `url: String`, `status: u16`, `protocol: String`
  - `timings: HttpTimings` (`dns_us`, `connect_us`, `tls_us`, `ttfb_us`, `total_us`)
  - `headers: BTreeMap<String, Vec<String>>` (selected/relevant response headers, lowercase keys)
  - `body_bytes: u64`

### `TraceReport`
- `target_ip: String`, `max_hops: u8`, `reached: bool`.
- `hops: Vec<TraceHop>` — `ttl: u8`, `ip: Option<String>`, `hostname: Option<String>` (PTR), `asn: Option<String>`, `org: Option<String>`, `country: Option<String>`, `rtt_us: Option<u64>`, `reached_destination: bool`.

### `DiagnosticFinding`
- `severity`: `"error" | "warn" | "info"`.
- `category`: `"dns" | "transport" | "tls" | "http"`.
- `summary: String`, `hint: Option<String>`.

### `AssertionResult`
- `rule: String` (e.g. `"min_tls"`, `"min_cert_expiry_days"`).
- `passed: bool`.
- `expected: String`, `actual: String`.
- `message: Option<String>`.
