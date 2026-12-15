use std::io::IsTerminal;
use std::time::Duration;

use anyhow::bail;
use prowler_core::{DiagnosticReport, FindingSeverity, ProbeStatus};

pub fn should_use_color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

pub fn parse_watch_duration(raw: &str) -> anyhow::Result<Duration> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(ms) = s.strip_suffix("ms") {
        let val: u64 = ms.parse()?;
        if val == 0 {
            bail!("--watch interval must be > 0");
        }
        return Ok(Duration::from_millis(val));
    }
    if let Some(secs) = s.strip_suffix('s') {
        let val: u64 = secs.parse()?;
        if val == 0 {
            bail!("--watch interval must be > 0");
        }
        return Ok(Duration::from_secs(val));
    }
    if let Some(mins) = s.strip_suffix('m') {
        let val: u64 = mins.parse()?;
        if val == 0 {
            bail!("--watch interval must be > 0");
        }
        return Ok(Duration::from_secs(val.saturating_mul(60)));
    }
    let val: u64 = s.parse()?;
    if val == 0 {
        bail!("--watch interval must be > 0");
    }
    Ok(Duration::from_secs(val))
}

struct Palette {
    reset: &'static str,
    bold: &'static str,
    dim: &'static str,
    red: &'static str,
    green: &'static str,
    yellow: &'static str,
    cyan: &'static str,
}

impl Palette {
    fn new(color: bool) -> Self {
        if color {
            Self {
                reset: "\x1b[0m",
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                red: "\x1b[31m",
                green: "\x1b[32m",
                yellow: "\x1b[33m",
                cyan: "\x1b[36m",
            }
        } else {
            Self {
                reset: "",
                bold: "",
                dim: "",
                red: "",
                green: "",
                yellow: "",
                cyan: "",
            }
        }
    }
}

pub fn render_summary(
    label: Option<&str>,
    report: &DiagnosticReport,
    verbose: bool,
    use_color: bool,
) -> String {
    let p = Palette::new(use_color);
    let mut out = String::new();

    let (badge, badge_color) = if report.passed {
        ("PASS", p.green)
    } else {
        ("FAIL", p.red)
    };
    let header_name = label.unwrap_or(&report.target.raw);
    out.push_str(&format!(
        "{}{}[{badge}]{} {}{header_name}{} ({}://{}:{}{})  {}total={:.1}ms{}\n",
        p.bold,
        badge_color,
        p.reset,
        p.bold,
        p.reset,
        report.target.scheme,
        report.target.host,
        report.target.port,
        report.target.path,
        p.dim,
        us_to_ms(report.total_duration_us),
        p.reset
    ));

    // Findings & Root-Cause Hints
    if !report.findings.is_empty() {
        out.push_str(&format!("  {}Findings:{}\n", p.bold, p.reset));
        for f in &report.findings {
            let (tag, color) = match f.severity {
                FindingSeverity::Error => ("ERROR", p.red),
                FindingSeverity::Warn => ("WARN ", p.yellow),
                FindingSeverity::Info => ("INFO ", p.cyan),
            };
            out.push_str(&format!(
                "    {}{}[{tag}]{} [{}] {}\n",
                p.bold, color, p.reset, f.category, f.summary
            ));
            if let Some(hint) = &f.hint {
                out.push_str(&format!("            {}Hint: {hint}{}\n", p.dim, p.reset));
            }
        }
    }

    // DNS
    match (&report.dns.status, &report.dns.data, &report.dns.error) {
        (ProbeStatus::Ok, Some(dns), _) => {
            let ok_count = dns.resolvers.iter().filter(|r| r.error.is_none()).count();
            let rcode = dns
                .resolvers
                .first()
                .map(|r| r.rcode.as_str())
                .unwrap_or("-");
            let drift_str = if dns.has_drift {
                format!("{}DRIFT{}", p.yellow, p.reset)
            } else {
                "ok".to_string()
            };
            out.push_str(&format!(
                "  DNS:       {ok_count}/{} resolvers  rcode={rcode}  drift={drift_str}  ({:.1}ms)\n",
                dns.resolvers.len(),
                us_to_ms(report.dns.duration_us)
            ));
            if let Some(zh) = &dns.zone_health {
                let soa_str = if zh.soa_in_sync {
                    format!("{}in-sync{}", p.green, p.reset)
                } else {
                    format!("{}OUT-OF-SYNC{}", p.yellow, p.reset)
                };
                let spf_str = match zh.spf_records.len() {
                    0 => "none".to_string(),
                    1 => "ok".to_string(),
                    n => format!("{}MULTI({n}){}", p.red, p.reset),
                };
                let dmarc_str = zh
                    .dmarc_policy
                    .as_deref()
                    .map(|pol| format!("p={pol}"))
                    .unwrap_or_else(|| "none".to_string());
                out.push_str(&format!(
                    "    {}Zone:    SOA={soa_str} ({} NS)  SPF={spf_str}  DMARC={dmarc_str}{}\n",
                    p.dim,
                    zh.soa_serials.len(),
                    p.reset
                ));
            }
            if verbose {
                for res in &dns.resolvers {
                    let ad = if res.dnssec_ad { " [AD]" } else { "" };
                    if let Some(err) = &res.error {
                        out.push_str(&format!(
                            "    {:<26} {}ERROR ({}): {}{}\n",
                            res.name, p.red, err.code, err.message, p.reset
                        ));
                    } else {
                        out.push_str(&format!(
                            "    {:<26} {:<15} rcode={} ({:.1}ms){ad}\n",
                            res.name,
                            res.server_ip,
                            res.rcode,
                            us_to_ms(res.duration_us)
                        ));
                        for rec in &res.records {
                            out.push_str(&format!(
                                "      {:<6} {} {}(TTL {}s){}\n",
                                rec.record_type, rec.value, p.dim, rec.ttl, p.reset
                            ));
                        }
                    }
                }
            }
        }
        (ProbeStatus::Error, _, Some(err)) => {
            out.push_str(&format!(
                "  DNS:       {}ERROR [{}] {}{}\n",
                p.red, err.code, err.message, p.reset
            ));
        }
        _ => out.push_str("  DNS:       skipped\n"),
    }

    // Transport
    match (
        &report.transport.status,
        &report.transport.data,
        &report.transport.error,
    ) {
        (ProbeStatus::Ok, Some(tr), _) => {
            let fmt_tcp = |res: &prowler_core::ProbeResult<prowler_core::TcpReachability>| match (
                &res.status,
                &res.data,
                &res.error,
            ) {
                (ProbeStatus::Ok, Some(tcp), _) => format!("{:.1}ms", us_to_ms(tcp.connect_us)),
                (ProbeStatus::Error, _, Some(e)) => {
                    if e.code == "no_ipv6_route" {
                        format!("{}no-route{}", p.dim, p.reset)
                    } else {
                        format!("{}err({}){}", p.red, e.code, p.reset)
                    }
                }
                _ => "skipped".to_string(),
            };
            let tcp_str = match (&tr.tcp_v4, &tr.tcp_v6) {
                (Some(v4), Some(v6)) => format!("v4={} v6={}", fmt_tcp(v4), fmt_tcp(v6)),
                _ => fmt_tcp(&tr.tcp),
            };
            let udp_str = match (&tr.udp_quic.status, &tr.udp_quic.data, &tr.udp_quic.error) {
                (ProbeStatus::Ok, Some(u), _) => {
                    format!("QUIC {:.1}ms", us_to_ms(u.handshake_us))
                }
                (ProbeStatus::Error, _, Some(e)) => {
                    format!("{}err({}){}", p.yellow, e.code, p.reset)
                }
                _ => "skipped".to_string(),
            };
            out.push_str(&format!(
                "  Transport: ip={}  tcp={tcp_str}  udp/quic={udp_str}\n",
                tr.resolved_ip
            ));
        }
        (ProbeStatus::Error, _, Some(err)) => {
            out.push_str(&format!(
                "  Transport: {}ERROR [{}] {}{}\n",
                p.red, err.code, err.message, p.reset
            ));
        }
        _ => out.push_str("  Transport: skipped\n"),
    }

    // TLS
    match (&report.tls.status, &report.tls.data, &report.tls.error) {
        (ProbeStatus::Ok, Some(tls), _) => {
            let alpn = tls.alpn.as_deref().unwrap_or("-");
            let expiry = tls
                .certificates
                .first()
                .map(|c| format!("{}d", c.days_until_expiry))
                .unwrap_or_else(|| "-".to_string());
            let chain = if tls.chain_complete {
                format!("{}valid{}", p.green, p.reset)
            } else {
                format!("{}INVALID{}", p.red, p.reset)
            };
            let san = match tls.hostname_matches_san {
                Some(true) => "ok".to_string(),
                Some(false) => format!("{}MISMATCH{}", p.red, p.reset),
                None => "-".to_string(),
            };
            let ocsp = if tls.ocsp_stapled { "yes" } else { "no" };
            out.push_str(&format!(
                "  TLS:       {}  alpn={alpn}  chain={chain}  san={san}  expiry={expiry}  ocsp={ocsp}  ({:.1}ms)\n",
                tls.tls_version,
                us_to_ms(tls.handshake_us)
            ));
            if let Some(err) = &tls.chain_error {
                out.push_str(&format!("    {}Verify Error: {err}{}\n", p.red, p.reset));
            }
            if verbose {
                for cert in &tls.certificates {
                    out.push_str(&format!(
                        "    [{:?}] {} | issuer={} | expires={}d | alg={}\n",
                        cert.role,
                        cert.subject,
                        cert.issuer,
                        cert.days_until_expiry,
                        cert.signature_algorithm
                    ));
                    if !cert.sans.is_empty() {
                        out.push_str(&format!(
                            "      {}SANs: {}{}\n",
                            p.dim,
                            cert.sans.join(", "),
                            p.reset
                        ));
                    }
                }
            }
        }
        (ProbeStatus::Error, _, Some(err)) => {
            out.push_str(&format!(
                "  TLS:       {}ERROR [{}] {}{}\n",
                p.red, err.code, err.message, p.reset
            ));
        }
        _ => out.push_str("  TLS:       skipped\n"),
    }

    // HTTP
    match (&report.http.status, &report.http.data, &report.http.error) {
        (ProbeStatus::Ok, Some(http), _) => {
            let t = http.hops.last().map(|h| &h.timings);
            let waterfall = match t {
                Some(t) => format!(
                    "dns={:.1}ms tcp={:.1}ms tls={:.1}ms ttfb={:.1}ms total={:.1}ms",
                    us_to_ms(t.dns_us),
                    us_to_ms(t.connect_us),
                    us_to_ms(t.tls_us),
                    us_to_ms(t.ttfb_us),
                    us_to_ms(t.total_us),
                ),
                None => "-".to_string(),
            };
            let method = http.method.as_deref().unwrap_or("GET");
            out.push_str(&format!(
                "  HTTP:      {} {} {}  hops={}  [{waterfall}]\n",
                method,
                http.negotiated_protocol,
                http.final_status,
                http.hops.len()
            ));
            if !http.diagnostic_headers.is_empty() {
                let compact: Vec<String> = http
                    .diagnostic_headers
                    .iter()
                    .take(4)
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                out.push_str(&format!(
                    "    {}Headers: {}{}\n",
                    p.dim,
                    compact.join(" | "),
                    p.reset
                ));
            }
            if verbose {
                for (idx, hop) in http.hops.iter().enumerate() {
                    out.push_str(&format!(
                        "    Hop #{idx}: [{}] {} {} ({:.1}ms, {}B)\n",
                        hop.status,
                        hop.protocol,
                        hop.url,
                        us_to_ms(hop.timings.total_us),
                        hop.body_bytes
                    ));
                    for (k, vals) in &hop.headers {
                        out.push_str(&format!(
                            "      {}{k}: {}{}\n",
                            p.dim,
                            vals.join(", "),
                            p.reset
                        ));
                    }
                }
            }
        }
        (ProbeStatus::Error, _, Some(err)) => {
            out.push_str(&format!(
                "  HTTP:      {}ERROR [{}] {}{}\n",
                p.red, err.code, err.message, p.reset
            ));
        }
        _ => out.push_str("  HTTP:      skipped\n"),
    }

    // Trace (only shown when requested / not skipped)
    match (
        &report.trace.status,
        &report.trace.data,
        &report.trace.error,
    ) {
        (ProbeStatus::Ok, Some(trace), _) => {
            let status = if trace.reached {
                format!("{}reached{}", p.green, p.reset)
            } else {
                format!("{}incomplete{}", p.yellow, p.reset)
            };
            out.push_str(&format!(
                "  Trace:     {} hops -> {} ({status}, {:.1}ms)\n",
                trace.hops.len(),
                trace.target_ip,
                us_to_ms(report.trace.duration_us)
            ));
            for hop in &trace.hops {
                match (&hop.ip, hop.rtt_us) {
                    (Some(ip), Some(rtt)) => {
                        let host_str = hop
                            .hostname
                            .as_deref()
                            .map(|h| format!(" ({h})"))
                            .unwrap_or_default();
                        let meta_str = format_hop_asn_geo(hop);
                        let dest_mark = if hop.reached_destination {
                            " [DEST]"
                        } else {
                            ""
                        };
                        out.push_str(&format!(
                            "    {:>2}  {:<15} {:>6.1}ms{}{}{}{}{}\n",
                            hop.ttl,
                            ip,
                            us_to_ms(rtt),
                            host_str,
                            p.dim,
                            meta_str,
                            p.reset,
                            dest_mark
                        ));
                    }
                    _ => {
                        out.push_str(&format!(
                            "    {:>2}  {}* (timeout){}\n",
                            hop.ttl, p.dim, p.reset
                        ));
                    }
                }
            }
        }
        (ProbeStatus::Error, _, Some(err)) => {
            out.push_str(&format!(
                "  Trace:     {}ERROR [{}] {}{}\n",
                p.red, err.code, err.message, p.reset
            ));
        }
        _ => {}
    }

    if !report.assertions.is_empty() {
        out.push_str(&format!("  {}Assertions:{}\n", p.bold, p.reset));
        for a in &report.assertions {
            let (mark, color) = if a.passed {
                ("PASS", p.green)
            } else {
                ("FAIL", p.red)
            };
            out.push_str(&format!(
                "    {}[{mark}]{} {}: expected {}, actual {}\n",
                color, p.reset, a.rule, a.expected, a.actual
            ));
        }
    }

    out
}

fn format_hop_asn_geo(hop: &prowler_core::TraceHop) -> String {
    let mut parts = Vec::new();
    if let Some(asn) = &hop.asn {
        if let Some(org) = &hop.org {
            parts.push(format!("{asn} {org}"));
        } else {
            parts.push(asn.clone());
        }
    }
    if let Some(cc) = &hop.country {
        parts.push(cc.clone());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("  [{}]", parts.join(" · "))
    }
}

fn us_to_ms(us: u64) -> f64 {
    us as f64 / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_watch_durations() {
        assert_eq!(parse_watch_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(
            parse_watch_duration("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_watch_duration("2m").unwrap(),
            Duration::from_secs(120)
        );
        assert_eq!(parse_watch_duration("10").unwrap(), Duration::from_secs(10));
        assert!(parse_watch_duration("0s").is_err());
    }
}
