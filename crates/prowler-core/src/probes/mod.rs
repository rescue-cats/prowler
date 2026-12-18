pub mod dns;
pub mod http;
pub mod tls;
pub mod trace;
pub mod transport;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use rustls::pki_types::CertificateDer;

use crate::probes::dns::{DnsProbeConfig, extract_primary_ip, extract_primary_ips, run_dns_probe};
use crate::probes::http::{HttpMethod, HttpProbeConfig, HttpProtocolPin, run_http_probe};
use crate::probes::tls::{TlsProbeConfig, run_tls_probe};
use crate::probes::trace::{TraceProbeConfig, run_trace_probe};
use crate::probes::transport::{TransportProbeConfig, run_transport_probe};
use crate::report::{DiagnosticReport, ProbeResult, ProbeStatus, SCHEMA_VERSION, TargetInfo};
use crate::ssrf::is_private_or_reserved_ip;
use crate::target::TargetKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    Dns,
    Transport,
    Tls,
    Http,
    Trace,
}

impl FromStr for ProbeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dns" => Ok(Self::Dns),
            "transport" => Ok(Self::Transport),
            "tls" => Ok(Self::Tls),
            "http" => Ok(Self::Http),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "unknown probe '{other}' (expected: dns, transport, tls, http, trace)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub timeout: Duration,
    pub include_system_dns: bool,
    pub include_public_dns: bool,
    pub include_trace: bool,
    pub only_probes: Option<HashSet<ProbeKind>>,
    pub protocol_pin: HttpProtocolPin,
    pub http_method: HttpMethod,
    pub http_body: Option<String>,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub origin_ip: Option<IpAddr>,
    pub http_headers: Vec<(String, String)>,
    pub custom_dns_resolvers: Option<Vec<(String, SocketAddr)>>,
    pub custom_root_certs: Option<Vec<CertificateDer<'static>>>,
    pub block_private_ips: bool,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(5000),
            include_system_dns: true,
            include_public_dns: true,
            include_trace: false,
            only_probes: None,
            protocol_pin: HttpProtocolPin::Auto,
            http_method: HttpMethod::Get,
            http_body: None,
            follow_redirects: true,
            max_redirects: 10,
            origin_ip: None,
            http_headers: Vec::new(),
            custom_dns_resolvers: None,
            custom_root_certs: None,
            block_private_ips: false,
        }
    }
}

impl CheckOptions {
    fn should_run(&self, target: &TargetInfo, kind: ProbeKind) -> bool {
        if let Some(set) = &self.only_probes {
            return set.contains(&kind);
        }
        match target.kind() {
            TargetKind::Http => match kind {
                ProbeKind::Trace => self.include_trace,
                _ => true,
            },
            TargetKind::Tcp => match kind {
                ProbeKind::Dns | ProbeKind::Transport => true,
                ProbeKind::Trace => self.include_trace,
                ProbeKind::Tls | ProbeKind::Http => false,
            },
            TargetKind::Tls => match kind {
                ProbeKind::Dns | ProbeKind::Transport | ProbeKind::Tls => true,
                ProbeKind::Trace => self.include_trace,
                ProbeKind::Http => false,
            },
            TargetKind::Dns => matches!(kind, ProbeKind::Dns),
            TargetKind::Trace => matches!(
                kind,
                ProbeKind::Dns | ProbeKind::Transport | ProbeKind::Trace
            ),
        }
    }
}

/// Evaluate base health criteria for a `DiagnosticReport` according to its `TargetKind`.
///
/// For `TargetKind::Http`, fails if the HTTP probe itself errored (while allowing
/// `Skipped` when running `--only dns`/`--only tls`). For non-HTTP kinds (`tcp`, `tls`,
/// `dns`, `trace`), checks that the primary protocol probe succeeded.
#[must_use]
pub fn base_probe_passed(report: &DiagnosticReport) -> bool {
    match report.target.kind() {
        TargetKind::Http => report.http.status != ProbeStatus::Error,
        TargetKind::Tcp => {
            report.transport.status == ProbeStatus::Ok
                && report
                    .transport
                    .data
                    .as_ref()
                    .is_some_and(|t| t.tcp.status == ProbeStatus::Ok)
        }
        TargetKind::Tls => {
            report.tls.status == ProbeStatus::Ok
                && report.tls.data.as_ref().is_some_and(|t| {
                    t.chain_error.is_none() && t.hostname_matches_san != Some(false)
                })
        }
        TargetKind::Dns => report.dns.status == ProbeStatus::Ok,
        TargetKind::Trace => report.trace.status == ProbeStatus::Ok,
    }
}

pub async fn run_check(target: &TargetInfo, opts: &CheckOptions) -> DiagnosticReport {
    let total_start = Instant::now();
    let checked_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let target_kind = target.kind();

    let dns_result = if opts.should_run(target, ProbeKind::Dns) {
        let dns_cfg = DnsProbeConfig {
            timeout: opts.timeout,
            include_system_dns: opts.include_system_dns,
            include_public_dns: opts.include_public_dns,
            custom_resolvers: opts.custom_dns_resolvers.clone(),
        };
        run_dns_probe(&target.host, &dns_cfg).await
    } else {
        ProbeResult::skipped()
    };

    let (dns_v4, dns_v6) = if let Some(forced) = opts.origin_ip {
        match forced {
            IpAddr::V4(v4) => (Some(v4), None),
            IpAddr::V6(v6) => (None, Some(v6)),
        }
    } else {
        extract_primary_ips(&dns_result)
    };
    let resolved_ip = match opts.origin_ip {
        Some(ip) => Some(ip),
        None => resolve_target_ip(target, &dns_result, opts.timeout).await,
    };

    let ssrf_blocked_msg: Option<String> = if opts.block_private_ips {
        let mut blocked = None;
        for candidate in [
            opts.origin_ip,
            resolved_ip,
            dns_v4.map(IpAddr::V4),
            dns_v6.map(IpAddr::V6),
        ]
        .into_iter()
        .flatten()
        {
            if is_private_or_reserved_ip(candidate) {
                blocked = Some(format!(
                    "target {} resolved to blocked private or reserved IP {candidate}",
                    target.host
                ));
                break;
            }
        }
        blocked
    } else {
        None
    };

    let transport_fut = async {
        if !opts.should_run(target, ProbeKind::Transport) {
            return ProbeResult::skipped();
        }
        if let Some(msg) = &ssrf_blocked_msg {
            return ProbeResult::error(0, "ssrf_blocked", msg.clone());
        }
        let Some(ip) = resolved_ip else {
            return ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP");
        };
        let cfg = TransportProbeConfig {
            timeout: opts.timeout,
            check_udp_quic: target_kind == TargetKind::Http
                && (target.scheme == "https" || opts.protocol_pin == HttpProtocolPin::Http3),
            custom_root_certs: opts.custom_root_certs.clone(),
        };
        run_transport_probe(&target.host, ip, dns_v4, dns_v6, target.port, &cfg).await
    };

    let tls_fut = async {
        let tls_applicable = target.scheme == "https" || target_kind == TargetKind::Tls;
        if !opts.should_run(target, ProbeKind::Tls) || !tls_applicable {
            return ProbeResult::skipped();
        }
        if let Some(msg) = &ssrf_blocked_msg {
            return ProbeResult::error(0, "ssrf_blocked", msg.clone());
        }
        let Some(ip) = resolved_ip else {
            return ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP");
        };
        let alpn = match opts.protocol_pin {
            HttpProtocolPin::Http11 => vec![b"http/1.1".to_vec()],
            HttpProtocolPin::Http2 => vec![b"h2".to_vec()],
            HttpProtocolPin::Http3 => vec![b"h3".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()],
            HttpProtocolPin::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let cfg = TlsProbeConfig {
            timeout: opts.timeout,
            alpn_protocols: alpn,
            custom_root_certs: opts.custom_root_certs.clone(),
        };
        run_tls_probe(&target.host, ip, target.port, &cfg).await
    };

    let http_fut = async {
        if !opts.should_run(target, ProbeKind::Http) {
            return ProbeResult::skipped();
        }
        if let Some(msg) = &ssrf_blocked_msg {
            return ProbeResult::error(0, "ssrf_blocked", msg.clone());
        }
        let cfg = HttpProbeConfig {
            timeout: opts.timeout,
            protocol_pin: opts.protocol_pin,
            method: opts.http_method,
            body: opts.http_body.as_ref().map(|s| Bytes::from(s.clone())),
            follow_redirects: opts.follow_redirects,
            max_redirects: opts.max_redirects,
            custom_headers: opts.http_headers.clone(),
            force_ip: opts.origin_ip,
            custom_root_certs: opts.custom_root_certs.clone(),
            block_private_ips: opts.block_private_ips,
        };
        run_http_probe(target, resolved_ip, &cfg).await
    };

    let trace_fut = async {
        if !opts.should_run(target, ProbeKind::Trace) {
            return ProbeResult::skipped();
        }
        if let Some(msg) = &ssrf_blocked_msg {
            return ProbeResult::error(0, "ssrf_blocked", msg.clone());
        }
        let Some(ip) = resolved_ip else {
            return ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP");
        };
        let cfg = TraceProbeConfig {
            timeout: opts.timeout,
            enrich_asn_dns: opts.include_public_dns,
            ..TraceProbeConfig::default()
        };
        run_trace_probe(ip, &cfg).await
    };

    let (transport, tls, http, mut trace) =
        tokio::join!(transport_fut, tls_fut, http_fut, trace_fut);

    if let Some(trace_report) = trace.data.as_mut() {
        trace_report.classification = Some(crate::path_classify::classify_trace_report(
            trace_report,
            &transport,
            &http,
        ));
    }

    let mut report = DiagnosticReport {
        schema_version: SCHEMA_VERSION,
        checked_at,
        target: target.clone(),
        total_duration_us: total_start.elapsed().as_micros() as u64,
        dns: dns_result,
        transport,
        tls,
        http,
        trace,
        findings: Vec::new(),
        assertions: Vec::new(),
        passed: true,
    };
    report.passed = base_probe_passed(&report);
    crate::diagnose::refresh_findings(&mut report);
    report
}

async fn resolve_target_ip(
    target: &TargetInfo,
    dns_result: &ProbeResult<crate::report::DnsReport>,
    timeout_dur: Duration,
) -> Option<IpAddr> {
    if let Ok(ip) = IpAddr::from_str(&target.host) {
        return Some(ip);
    }
    if let Some(ip) = extract_primary_ip(dns_result) {
        return Some(ip);
    }
    let lookup = tokio::time::timeout(
        timeout_dur,
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    .ok()?
    .ok()?;
    lookup.into_iter().next().map(|s| s.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{TcpReachability, TlsReport, TransportReport};
    use crate::target::parse_target;

    #[test]
    fn non_http_target_kinds_select_expected_probes() {
        let opts = CheckOptions::default();

        let tcp = parse_target("tcp://db.internal:5432").unwrap();
        assert!(opts.should_run(&tcp, ProbeKind::Dns));
        assert!(opts.should_run(&tcp, ProbeKind::Transport));
        assert!(!opts.should_run(&tcp, ProbeKind::Tls));
        assert!(!opts.should_run(&tcp, ProbeKind::Http));
        assert!(!opts.should_run(&tcp, ProbeKind::Trace));

        let tls = parse_target("tls://mail.example.com:465").unwrap();
        assert!(opts.should_run(&tls, ProbeKind::Dns));
        assert!(opts.should_run(&tls, ProbeKind::Transport));
        assert!(opts.should_run(&tls, ProbeKind::Tls));
        assert!(!opts.should_run(&tls, ProbeKind::Http));

        let dns = parse_target("dns://example.com").unwrap();
        assert!(opts.should_run(&dns, ProbeKind::Dns));
        assert!(!opts.should_run(&dns, ProbeKind::Transport));
        assert!(!opts.should_run(&dns, ProbeKind::Tls));
        assert!(!opts.should_run(&dns, ProbeKind::Http));

        let trace = parse_target("trace://1.1.1.1").unwrap();
        assert!(opts.should_run(&trace, ProbeKind::Dns));
        assert!(opts.should_run(&trace, ProbeKind::Transport));
        assert!(opts.should_run(&trace, ProbeKind::Trace));
        assert!(!opts.should_run(&trace, ProbeKind::Http));
    }

    #[test]
    fn base_probe_passed_evaluates_tcp_and_tls_health() {
        let tcp_target = parse_target("tcp://127.0.0.1:5432").unwrap();
        let mut report = DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-06-01T00:00:00Z".to_string(),
            target: tcp_target,
            total_duration_us: 1000,
            dns: ProbeResult::skipped(),
            transport: ProbeResult::error(1000, "refused", "connection refused"),
            tls: ProbeResult::skipped(),
            http: ProbeResult::skipped(),
            trace: ProbeResult::skipped(),
            findings: vec![],
            assertions: vec![],
            passed: true,
        };
        assert!(!base_probe_passed(&report));

        report.transport = ProbeResult::ok(
            1000,
            TransportReport {
                resolved_ip: "127.0.0.1".to_string(),
                tcp: ProbeResult::ok(
                    1000,
                    TcpReachability {
                        port: 5432,
                        connect_us: 1000,
                        peer_addr: "127.0.0.1:5432".to_string(),
                    },
                ),
                tcp_v4: None,
                tcp_v6: None,
                udp_quic: ProbeResult::skipped(),
            },
        );
        assert!(base_probe_passed(&report));

        let tls_target = parse_target("tls://mail.example.com:465").unwrap();
        report.target = tls_target;
        report.tls = ProbeResult::ok(
            2000,
            TlsReport {
                tls_version: "TLSv1.3".to_string(),
                cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
                alpn: None,
                key_exchange_group: None,
                handshake_us: 2000,
                chain_complete: false,
                chain_error: Some("self-signed".to_string()),
                hostname_matches_san: Some(true),
                ocsp_stapled: false,
                ocsp_status: None,
                certificates: vec![],
            },
        );
        assert!(!base_probe_passed(&report));

        let http_target = parse_target("https://example.com").unwrap();
        report.target = http_target;
        report.http = ProbeResult::skipped();
        assert!(base_probe_passed(&report));
        report.http = ProbeResult::error(500, "max_redirects_exceeded", "too many redirects");
        assert!(!base_probe_passed(&report));
    }
}
