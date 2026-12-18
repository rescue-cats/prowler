pub mod dns;
pub mod http;
pub mod tls;
pub mod trace;
pub mod transport;

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::probes::dns::{DnsProbeConfig, extract_primary_ip, extract_primary_ips, run_dns_probe};
use crate::probes::http::{HttpMethod, HttpProbeConfig, HttpProtocolPin, run_http_probe};
use crate::probes::tls::{TlsProbeConfig, run_tls_probe};
use crate::probes::trace::{TraceProbeConfig, run_trace_probe};
use crate::probes::transport::{TransportProbeConfig, run_transport_probe};
use crate::report::{DiagnosticReport, ProbeResult, ProbeStatus, SCHEMA_VERSION, TargetInfo};
use crate::ssrf::is_private_or_reserved_ip;
use crate::target::TargetKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Dns,
    Transport,
    Tls,
    Http,
    Trace,
}

impl ProbeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Transport => "transport",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_true() -> bool {
    true
}

/// Independent per-layer probe enablement flags.
///
/// Allows callers to configure each diagnostic layer (DNS, TCP/Transport, TLS,
/// HTTP, Trace) independently of `TargetKind` defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeLayers {
    #[serde(default = "default_true")]
    pub dns: bool,
    #[serde(default = "default_true")]
    pub transport: bool,
    #[serde(default = "default_true")]
    pub tls: bool,
    #[serde(default = "default_true")]
    pub http: bool,
    #[serde(default)]
    pub trace: bool,
}

impl Default for ProbeLayers {
    fn default() -> Self {
        Self {
            dns: true,
            transport: true,
            tls: true,
            http: true,
            trace: false,
        }
    }
}

impl ProbeLayers {
    /// Derive default layer flags matching a legacy `TargetKind` and `include_trace`.
    #[must_use]
    pub const fn for_target_kind(kind: TargetKind, include_trace: bool) -> Self {
        match kind {
            TargetKind::Http => Self {
                dns: true,
                transport: true,
                tls: true,
                http: true,
                trace: include_trace,
            },
            TargetKind::Tcp => Self {
                dns: true,
                transport: true,
                tls: false,
                http: false,
                trace: include_trace,
            },
            TargetKind::Tls => Self {
                dns: true,
                transport: true,
                tls: true,
                http: false,
                trace: include_trace,
            },
            TargetKind::Dns => Self {
                dns: true,
                transport: false,
                tls: false,
                http: false,
                trace: false,
            },
            TargetKind::Trace => Self {
                dns: true,
                transport: true,
                tls: false,
                http: false,
                trace: true,
            },
        }
    }

    /// Convert enabled layer flags into the `HashSet<ProbeKind>` consumed by `CheckOptions::only_probes`.
    #[must_use]
    pub fn to_probe_set(self) -> HashSet<ProbeKind> {
        let mut set = HashSet::with_capacity(5);
        if self.dns {
            set.insert(ProbeKind::Dns);
        }
        if self.transport {
            set.insert(ProbeKind::Transport);
        }
        if self.tls {
            set.insert(ProbeKind::Tls);
        }
        if self.http {
            set.insert(ProbeKind::Http);
        }
        if self.trace {
            set.insert(ProbeKind::Trace);
        }
        set
    }

    /// Build `ProbeLayers` from a `HashSet<ProbeKind>`.
    #[must_use]
    pub fn from_probe_set(set: &HashSet<ProbeKind>) -> Self {
        Self {
            dns: set.contains(&ProbeKind::Dns),
            transport: set.contains(&ProbeKind::Transport),
            tls: set.contains(&ProbeKind::Tls),
            http: set.contains(&ProbeKind::Http),
            trace: set.contains(&ProbeKind::Trace),
        }
    }

    /// Returns `true` if at least one probe layer is enabled.
    #[must_use]
    pub const fn any_enabled(self) -> bool {
        self.dns || self.transport || self.tls || self.http || self.trace
    }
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
    /// Configure explicit independent probe layers via `only_probes` and `include_trace`.
    #[must_use]
    pub fn with_probe_layers(mut self, layers: ProbeLayers) -> Self {
        self.include_trace = layers.trace;
        self.only_probes = Some(layers.to_probe_set());
        self
    }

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

fn transport_healthy(report: &DiagnosticReport) -> bool {
    report.transport.status == ProbeStatus::Ok
        && report
            .transport
            .data
            .as_ref()
            .is_some_and(|t| t.tcp.status == ProbeStatus::Ok)
}

fn tls_healthy(report: &DiagnosticReport) -> bool {
    report.tls.status == ProbeStatus::Ok
        && report
            .tls
            .data
            .as_ref()
            .is_some_and(|t| t.chain_error.is_none() && t.hostname_matches_san != Some(false))
}

fn executed_probes_healthy(report: &DiagnosticReport) -> bool {
    let dns_ok = report.dns.status == ProbeStatus::Skipped || report.dns.status == ProbeStatus::Ok;
    let transport_ok = report.transport.status == ProbeStatus::Skipped || transport_healthy(report);
    let tls_ok = report.tls.status == ProbeStatus::Skipped || tls_healthy(report);
    let http_ok = report.http.status != ProbeStatus::Error;
    let trace_ok =
        report.trace.status == ProbeStatus::Skipped || report.trace.status == ProbeStatus::Ok;
    dns_ok && transport_ok && tls_ok && http_ok && trace_ok
}

/// Evaluate base health criteria for a `DiagnosticReport` according to its `TargetKind`
/// and whichever probe layers were actually executed.
///
/// When `http` ran on an HTTP target, health is determined by HTTP status (preserving
/// existing full-stack HTTP behavior). When `http` was skipped (e.g. `--only dns`,
/// `--only tls`, or independent layer flags without HTTP), every executed layer must
/// be healthy. For non-HTTP kinds (`tcp`, `tls`, `dns`, `trace`), checks the primary
/// protocol probe plus any explicitly enabled higher layers (TLS/HTTP).
#[must_use]
pub fn base_probe_passed(report: &DiagnosticReport) -> bool {
    match report.target.kind() {
        TargetKind::Http => {
            if report.http.status != ProbeStatus::Skipped {
                report.http.status != ProbeStatus::Error
            } else {
                executed_probes_healthy(report)
            }
        }
        TargetKind::Tcp => {
            if report.transport.status == ProbeStatus::Skipped {
                return executed_probes_healthy(report);
            }
            transport_healthy(report)
                && (report.tls.status == ProbeStatus::Skipped || tls_healthy(report))
                && report.http.status != ProbeStatus::Error
        }
        TargetKind::Tls => {
            if report.tls.status == ProbeStatus::Skipped {
                return executed_probes_healthy(report);
            }
            tls_healthy(report) && report.http.status != ProbeStatus::Error
        }
        TargetKind::Dns => {
            if report.dns.status == ProbeStatus::Skipped {
                return executed_probes_healthy(report);
            }
            report.dns.status == ProbeStatus::Ok
                && (report.transport.status == ProbeStatus::Skipped || transport_healthy(report))
                && (report.tls.status == ProbeStatus::Skipped || tls_healthy(report))
                && report.http.status != ProbeStatus::Error
        }
        TargetKind::Trace => {
            if report.trace.status == ProbeStatus::Skipped {
                return executed_probes_healthy(report);
            }
            report.trace.status == ProbeStatus::Ok
                && (report.tls.status == ProbeStatus::Skipped || tls_healthy(report))
                && report.http.status != ProbeStatus::Error
        }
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
            check_udp_quic: opts.should_run(target, ProbeKind::Http)
                && (target.scheme == "https" || opts.protocol_pin == HttpProtocolPin::Http3),
            custom_root_certs: opts.custom_root_certs.clone(),
        };
        run_transport_probe(&target.host, ip, dns_v4, dns_v6, target.port, &cfg).await
    };

    let tls_fut = async {
        let explicit_tls = opts
            .only_probes
            .as_ref()
            .is_some_and(|s| s.contains(&ProbeKind::Tls));
        let tls_applicable =
            explicit_tls || target.scheme == "https" || target_kind == TargetKind::Tls;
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
        // While TLS ran with chain_error, skipped HTTP must still reflect TLS failure.
        assert!(!base_probe_passed(&report));
        report.tls = ProbeResult::skipped();
        assert!(base_probe_passed(&report));
        report.http = ProbeResult::error(500, "max_redirects_exceeded", "too many redirects");
        assert!(!base_probe_passed(&report));
    }

    #[test]
    fn probe_layers_roundtrip_and_override_target_kind_defaults() {
        let layers = ProbeLayers {
            dns: false,
            transport: true,
            tls: true,
            http: false,
            trace: true,
        };
        let opts = CheckOptions::default().with_probe_layers(layers);
        let http_target = parse_target("https://example.com").unwrap();
        assert!(!opts.should_run(&http_target, ProbeKind::Dns));
        assert!(opts.should_run(&http_target, ProbeKind::Transport));
        assert!(opts.should_run(&http_target, ProbeKind::Tls));
        assert!(!opts.should_run(&http_target, ProbeKind::Http));
        assert!(opts.should_run(&http_target, ProbeKind::Trace));
        assert!(opts.include_trace);

        let tcp_target = parse_target("tcp://mail.example.com:465").unwrap();
        assert!(opts.should_run(&tcp_target, ProbeKind::Tls));
        assert!(opts.should_run(&tcp_target, ProbeKind::Trace));

        let roundtripped = ProbeLayers::from_probe_set(&layers.to_probe_set());
        assert_eq!(roundtripped, layers);

        let json = serde_json::to_string(&layers).unwrap();
        let decoded: ProbeLayers = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, layers);
    }

    #[test]
    fn probe_layers_for_target_kind_matches_legacy_defaults() {
        assert_eq!(
            ProbeLayers::for_target_kind(TargetKind::Http, false),
            ProbeLayers {
                dns: true,
                transport: true,
                tls: true,
                http: true,
                trace: false,
            }
        );
        assert_eq!(
            ProbeLayers::for_target_kind(TargetKind::Dns, true),
            ProbeLayers {
                dns: true,
                transport: false,
                tls: false,
                http: false,
                trace: false,
            }
        );
        assert_eq!(
            ProbeLayers::for_target_kind(TargetKind::Trace, false),
            ProbeLayers {
                dns: true,
                transport: true,
                tls: false,
                http: false,
                trace: true,
            }
        );
    }

    #[test]
    fn base_probe_passed_evaluates_executed_layers_when_http_skipped() {
        let http_target = parse_target("https://example.com").unwrap();
        let mut report = DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-06-01T00:00:00Z".to_string(),
            target: http_target,
            total_duration_us: 1000,
            dns: ProbeResult::error(100, "nxdomain", "no such host"),
            transport: ProbeResult::skipped(),
            tls: ProbeResult::skipped(),
            http: ProbeResult::skipped(),
            trace: ProbeResult::skipped(),
            findings: vec![],
            assertions: vec![],
            passed: true,
        };
        assert!(!base_probe_passed(&report));

        report.dns = ProbeResult::skipped();
        report.transport = ProbeResult::error(200, "timeout", "tcp connect timed out");
        assert!(!base_probe_passed(&report));
    }
}
