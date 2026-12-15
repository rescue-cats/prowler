pub mod dns;
pub mod http;
pub mod tls;
pub mod trace;
pub mod transport;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use rustls::pki_types::CertificateDer;

use crate::probes::dns::{DnsProbeConfig, extract_primary_ip, extract_primary_ips, run_dns_probe};
use crate::probes::http::{HttpProbeConfig, HttpProtocolPin, run_http_probe};
use crate::probes::tls::{TlsProbeConfig, run_tls_probe};
use crate::probes::trace::{TraceProbeConfig, run_trace_probe};
use crate::probes::transport::{TransportProbeConfig, run_transport_probe};
use crate::report::{DiagnosticReport, ProbeResult, SCHEMA_VERSION, TargetInfo};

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
    pub include_public_dns: bool,
    pub include_trace: bool,
    pub only_probes: Option<HashSet<ProbeKind>>,
    pub protocol_pin: HttpProtocolPin,
    pub max_redirects: usize,
    pub origin_ip: Option<IpAddr>,
    pub http_headers: Vec<(String, String)>,
    pub custom_dns_resolvers: Option<Vec<(String, SocketAddr)>>,
    pub custom_root_certs: Option<Vec<CertificateDer<'static>>>,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(5000),
            include_public_dns: true,
            include_trace: false,
            only_probes: None,
            protocol_pin: HttpProtocolPin::Auto,
            max_redirects: 10,
            origin_ip: None,
            http_headers: Vec::new(),
            custom_dns_resolvers: None,
            custom_root_certs: None,
        }
    }
}

impl CheckOptions {
    fn should_run(&self, kind: ProbeKind) -> bool {
        match &self.only_probes {
            Some(set) => set.contains(&kind),
            None => match kind {
                ProbeKind::Trace => self.include_trace,
                _ => true,
            },
        }
    }
}

pub async fn run_check(target: &TargetInfo, opts: &CheckOptions) -> DiagnosticReport {
    let total_start = Instant::now();
    let checked_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    let dns_result = if opts.should_run(ProbeKind::Dns) {
        let dns_cfg = DnsProbeConfig {
            timeout: opts.timeout,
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

    let transport_fut = async {
        if !opts.should_run(ProbeKind::Transport) {
            return ProbeResult::skipped();
        }
        let Some(ip) = resolved_ip else {
            return ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP");
        };
        let cfg = TransportProbeConfig {
            timeout: opts.timeout,
            check_udp_quic: target.scheme == "https" || opts.protocol_pin == HttpProtocolPin::Http3,
            custom_root_certs: opts.custom_root_certs.clone(),
        };
        run_transport_probe(&target.host, ip, dns_v4, dns_v6, target.port, &cfg).await
    };

    let tls_fut = async {
        if !opts.should_run(ProbeKind::Tls) || target.scheme != "https" {
            return ProbeResult::skipped();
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
        if !opts.should_run(ProbeKind::Http) {
            return ProbeResult::skipped();
        }
        let cfg = HttpProbeConfig {
            timeout: opts.timeout,
            protocol_pin: opts.protocol_pin,
            max_redirects: opts.max_redirects,
            custom_headers: opts.http_headers.clone(),
            force_ip: opts.origin_ip,
            custom_root_certs: opts.custom_root_certs.clone(),
        };
        run_http_probe(target, resolved_ip, &cfg).await
    };

    let trace_fut = async {
        if !opts.should_run(ProbeKind::Trace) {
            return ProbeResult::skipped();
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
