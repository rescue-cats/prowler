---
id: probes
title: Protocol Probes Specification
summary: Execution semantics, concurrency, timeouts, and edge-case rules for DNS, Transport, TLS, HTTP, and Traceroute probes.
when_to_read: Implementing or debugging any probe in prowler-core/src/probes/.
depends_on: [architecture, schema]
status: active
---

# Protocol Probes Specification

## 1. Execution Orchestration

- **Default scope:** Run 4 core probes (`dns`, `transport`, `tls`, `http`) with all resolvers enabled; `trace` runs when `--trace`, `--only trace`, or TUI mode is active.
- **Filtering & override escape hatches:**
  - `only_probes: Option<HashSet<ProbeKind>>` (`--only dns,tls,trace`): non-selected probes return `ProbeStatus::Skipped`.
  - `include_public_dns: bool` (default `true`; disabled via `--no-dns-public` for airgapped/private networks).
  - `origin_ip: Option<IpAddr>` (`--resolve <IP>` / `origin_ip`): forces target IP for Transport, TLS, HTTP, and Trace while keeping hostname for SNI and `Host`.
  - `http_headers: Vec<(String, String)>` (`-H` / `[targets.headers]`): custom HTTP request headers.
- **Timeouts:** Bounded per-probe timeout (`default: 5_000 ms`, configurable). A timed-out probe returns `ProbeStatus::Error` with `code = "timeout"` without cancelling sibling probes.
- **Concurrency:**
  1. Run DNS probe first (needed to obtain target IPv4/IPv6 unless `origin_ip` or IP literal is given).
  2. Run Transport (dual-stack TCP + UDP/443 QUIC), TLS, HTTP, and (if enabled) Trace concurrently via `tokio::join!`.
  3. Derive deterministic `DiagnosticFinding`s via `diagnose::refresh_findings`.

## 2. DNS Resolution Probe (`probes/dns.rs`)

- **Record types queried in parallel:** `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `CAA`.
- **Resolvers queried in parallel:**
  1. System resolver (`/etc/resolv.conf` via `hickory-resolver`).
  2. Public resolvers (`1.1.1.1:53`, `8.8.8.8:53`, `9.9.9.9:53`) unless `include_public_dns == false`.
  3. Authoritative nameserver(s): discovered by walking up labels from the target host to the nearest zone apex with `NS` records, resolving one authoritative NS IP, and querying it directly with `RD=0`.
- **DNSSEC & TCP Fallback:** Set `DO` bit (`EDNS0`); record `rcode` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, etc.) and `AD` flag. Automatically retry over length-prefixed TCP when UDP responses set `TC=1` (truncated). Filter `RRSIG`/`OPT` records from answer lists and drift comparison.
- **Zone & Email Hygiene:** Query `SOA` (`RD=0`) across up to 4 authoritative NS in parallel to check serial sync (`soa_in_sync`), extract `v=spf1` TXT records, and query `_dmarc.<apex>` (`dmarc_record`, `dmarc_policy`).
- **Drift detection:** Normalize each resolver's answers per `record_type` (lowercase hostnames, strip trailing dots, sort) and compare across all succeeding resolvers. Populate `DnsReport.drift` and `has_drift`.

## 3. Transport Reachability Probe (`probes/transport.rs`)

- **Dual-Stack TCP:** Measure `TcpStream::connect((ip, port))` in parallel for both primary IPv4 (`tcp_v4`) and IPv6 (`tcp_v6`) when both exist. Tag client-side IPv6 `ENETUNREACH`/`EHOSTUNREACH` as `code = "no_ipv6_route"` so findings distinguish local IPv4-only networks from real IPv6 blackholes.
- **UDP/443 (QUIC):** Raw UDP is stateless; verify UDP/443 reachability by initiating a QUIC handshake (`quinn::Endpoint`) to `(ip, 443)` (or target port if explicitly HTTPS/QUIC) with ALPN `["h3"]`.
  - Record `handshake_us` and negotiated `quic_version` on success.
  - On timeout or ICMP unreachable, return `ProbeStatus::Error` (`code = "udp_blocked"` or `"timeout"`).
  - Skip UDP/QUIC when target scheme is plain `http://` unless explicitly requested.

## 4. TLS & Certificate Audit Probe (`probes/tls.rs`)

- **Handshake:** Perform a dedicated `tokio-rustls` handshake over TCP with SNI set to the target hostname and ALPN offered as `["h2", "http/1.1"]` (or pinned protocol).
- **Inspection:**
  - Extract negotiated `tls_version`, `cipher_suite`, `alpn`, and `key_exchange_group` (`CommonState::negotiated_key_exchange_group()`).
  - Capture raw peer certificate chain and parse every certificate with `x509-parser`: subject, issuer, SANs (DNS/IP), `not_before`, `not_after`, `days_until_expiry`, signature algorithm, serial.
  - **Verification vs Inspection:** Use a custom `rustls::client::danger::ServerCertVerifier` wrapper around `WebPkiServerVerifier` (`webpki-roots`) so **expired/self-signed/incomplete chains still complete inspection** while setting `chain_complete: false` and capturing the exact verification failure reason rather than aborting before cert parsing.
  - **OCSP Stapling:** Capture `ocsp_response` passed into `InspectingCertVerifier::verify_server_cert`. Set `ocsp_stapled = !resp.is_empty()` and `ocsp_status = Some("present")` when stapled.

## 5. HTTP & Handshake Waterfall Probe (`probes/http.rs`)

- **Isolated phase timings per hop:**
  - `dns_us`: DNS resolution for hop host (0 if IP literal).
  - `connect_us`: TCP connect (H1/H2) or QUIC connect (H3).
  - `tls_us`: TLS handshake duration (for H3/QUIC, report combined QUIC+TLS handshake in `tls_us` and `0` or transport-setup in `connect_us`, documented consistently).
  - `ttfb_us`: Time from request write completion to first response header byte received.
  - `total_us`: End-to-end duration including response body drain (capped at a safe diagnostic read limit, e.g. 1 MiB, to prevent OOM on huge downloads).
- **Protocol pinning:**
  - Default (auto): negotiate H2/H1.1 via ALPN over TLS (or H1.1 for `http://`).
  - `--http1.1`: ALPN `["http/1.1"]`, `hyper::client::conn::http1`.
  - `--http2`: ALPN `["h2"]`, `hyper::client::conn::http2`.
  - `--http3`: QUIC + `h3` over UDP (fail if UDP/QUIC unavailable).
- **Redirect tracing:** Follow `301`, `302`, `303`, `307`, `308` up to `max_redirects` (default `10`), recording a full `HttpHop` for every hop, and extract key `diagnostic_headers` (`server`, `via`, `x-cache`, `cf-cache-status`, `cf-ray`, `alt-svc`, `strict-transport-security`, `content-type`, `age`) from the final hop.

## 6. Unprivileged Traceroute Probe (`probes/trace.rs`)

- **Linux `IP_RECVERR` (`MSG_ERRQUEUE`):** Open non-blocking `SOCK_DGRAM` UDP sockets for TTLs `1..=30` concurrently with `IP_TTL`/`IPV6_UNICAST_HOPS` and `IP_RECVERR`/`IPV6_RECVERR` enabled; read ICMP `Time Exceeded` and `Destination Unreachable` offender IPs from `recvmsg(..., MSG_ERRQUEUE)` without `root` or `CAP_NET_RAW`.
- **Enrichment:** Run parallel UDP DNS PTR lookups (`in-addr.arpa.` / `ip6.arpa.`) and (when `include_public_dns == true`) Team Cymru DNS ASN + Org + Country lookups (`origin.asn.cymru.com.` / `origin6.asn.cymru.com.` + `AS<num>.asn.cymru.com.`) for public hop IPs, skipping RFC1918/CGNAT/loopback addresses.
