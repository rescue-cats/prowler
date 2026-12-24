use crate::report::{DiagnosticFinding, DiagnosticReport, FindingSeverity, ProbeStatus};

pub fn derive_findings(report: &DiagnosticReport) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    diagnose_dns(report, &mut findings);
    diagnose_transport(report, &mut findings);
    diagnose_tls(report, &mut findings);
    diagnose_http(report, &mut findings);

    // Order errors first, then warnings, then info.
    findings.sort_by_key(|f| f.severity);
    findings
}

pub fn refresh_findings(report: &mut DiagnosticReport) {
    report.findings = derive_findings(report);
}

fn diagnose_dns(report: &DiagnosticReport, out: &mut Vec<DiagnosticFinding>) {
    match (&report.dns.status, &report.dns.data, &report.dns.error) {
        (ProbeStatus::Error, _, Some(err)) => {
            out.push(DiagnosticFinding {
                severity: FindingSeverity::Error,
                category: "dns".to_string(),
                summary: format!("DNS resolution failed ({}): {}", err.code, err.message),
                hint: Some(
                    "Check domain spelling, nameserver health, or try --no-dns-public on private networks."
                        .to_string(),
                ),
            });
        }
        (ProbeStatus::Ok, Some(dns), _) => {
            let nxdomain = dns
                .resolvers
                .iter()
                .any(|r| r.error.is_none() && r.rcode.eq_ignore_ascii_case("NXDOMAIN"));
            let servfail = dns
                .resolvers
                .iter()
                .any(|r| r.error.is_none() && r.rcode.eq_ignore_ascii_case("SERVFAIL"));
            let dnssec_failed_resolvers: Vec<&str> = dns
                .resolvers
                .iter()
                .filter(|r| r.error.is_none() && r.dnssec_validation_failed == Some(true))
                .map(|r| r.name.as_str())
                .collect();

            let recursive_ok: Vec<_> = dns
                .resolvers
                .iter()
                .filter(|r| !r.name.starts_with("authoritative:") && r.error.is_none())
                .collect();
            let recursive_cnames: Vec<&str> = recursive_ok
                .iter()
                .flat_map(|r| {
                    r.records
                        .iter()
                        .filter(|rec| rec.record_type == "CNAME")
                        .map(|rec| rec.value.as_str())
                })
                .collect();
            let recursive_has_ip = recursive_ok.iter().any(|r| {
                r.records
                    .iter()
                    .any(|rec| rec.record_type == "A" || rec.record_type == "AAAA")
            });
            let is_dangling_cname = !recursive_cnames.is_empty() && (nxdomain || !recursive_has_ip);

            if is_dangling_cname {
                let target_cname = recursive_cnames[0].trim_end_matches('.');
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!(
                        "Dangling CNAME: '{}' points to '{}' with no resolving A/AAAA record",
                        report.target.host, target_cname
                    ),
                    hint: Some(
                        "Remove the stale CNAME or reclaim the target service to prevent subdomain takeover."
                            .to_string(),
                    ),
                });
            } else if nxdomain {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!(
                        "Domain '{}' returned NXDOMAIN (does not exist)",
                        report.target.host
                    ),
                    hint: Some(
                        "Verify the hostname or check DNS zone delegation at your registrar."
                            .to_string(),
                    ),
                });
            } else if !dnssec_failed_resolvers.is_empty() {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!(
                        "DNSSEC validation failed on {} (SERVFAIL resolved with CD=1)",
                        dnssec_failed_resolvers.join(", ")
                    ),
                    hint: Some(
                        "The zone resolved when DNSSEC checking was disabled. Check DS records at the registrar, expired RRSIG signatures, or NSEC/NSEC3 chain issues."
                            .to_string(),
                    ),
                });
            } else if servfail {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!("Resolver returned SERVFAIL for '{}'", report.target.host),
                    hint: Some(
                        "Often caused by broken DNSSEC DS records or unreachable authoritative nameservers."
                            .to_string(),
                    ),
                });
            }

            let mut lame_auth: Vec<String> = dns
                .resolvers
                .iter()
                .filter(|r| {
                    r.name.starts_with("authoritative:")
                        && r.error.is_none()
                        && r.authoritative_aa == Some(false)
                })
                .map(|r| {
                    r.name
                        .strip_prefix("authoritative:")
                        .unwrap_or(&r.name)
                        .to_string()
                })
                .collect();
            if let Some(zh) = &dns.zone_health {
                for soa in &zh.soa_serials {
                    if soa.error.is_none()
                        && soa.authoritative_aa == Some(false)
                        && !lame_auth
                            .iter()
                            .any(|n| n.eq_ignore_ascii_case(&soa.nameserver))
                    {
                        lame_auth.push(soa.nameserver.clone());
                    }
                }
            }
            if !lame_auth.is_empty() {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!(
                        "Lame delegation: {} did not set the Authoritative Answer (AA) flag",
                        lame_auth.join(", ")
                    ),
                    hint: Some(
                        "The delegated nameserver is not configured as authoritative for this zone. Verify NS records at your registrar match your DNS host."
                            .to_string(),
                    ),
                });
            }

            let has_ip = dns.resolvers.iter().any(|r| {
                r.error.is_none()
                    && r.records
                        .iter()
                        .any(|rec| rec.record_type == "A" || rec.record_type == "AAAA")
            });
            let has_other_records = dns
                .resolvers
                .iter()
                .any(|r| r.error.is_none() && !r.records.is_empty());

            if !nxdomain && !is_dangling_cname && !has_ip && has_other_records {
                let present_types: Vec<String> = {
                    let mut types: Vec<String> = dns
                        .resolvers
                        .iter()
                        .flat_map(|r| r.records.iter().map(|rec| rec.record_type.clone()))
                        .collect();
                    types.sort();
                    types.dedup();
                    types
                };
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "dns".to_string(),
                    summary: format!(
                        "No A/AAAA address records for '{}' (only {} found)",
                        report.target.host,
                        present_types.join(", ")
                    ),
                    hint: Some(
                        "Add an A/AAAA/ALIAS record for this hostname, or probe a subdomain (e.g. www.<domain>)."
                            .to_string(),
                    ),
                });
            }

            if dns.has_drift {
                let ad_true: Vec<&str> = recursive_ok
                    .iter()
                    .filter(|r| r.rcode.eq_ignore_ascii_case("NOERROR") && r.dnssec_ad)
                    .map(|r| r.name.as_str())
                    .collect();
                let ad_false: Vec<&str> = recursive_ok
                    .iter()
                    .filter(|r| r.rcode.eq_ignore_ascii_case("NOERROR") && !r.dnssec_ad)
                    .map(|r| r.name.as_str())
                    .collect();
                if ad_true.len() >= 2 && !ad_false.is_empty() {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Error,
                        category: "dns".to_string(),
                        summary: format!(
                            "Suspected resolver anomaly: {} returned unvalidated (AD=0) diverging records while {} validated DNSSEC (AD=1)",
                            ad_false.join(", "),
                            ad_true.join(", ")
                        ),
                        hint: Some(
                            "A single resolver disagreeing without DNSSEC validation can indicate stale/poisoned cache or DNS interception. Compare directly against authoritative NS."
                                .to_string(),
                        ),
                    });
                } else {
                    let types: Vec<&str> =
                        dns.drift.iter().map(|d| d.record_type.as_str()).collect();
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Warn,
                        category: "dns".to_string(),
                        summary: format!("Cross-resolver DNS drift on {}", types.join(", ")),
                        hint: Some(
                            "Expected for GeoDNS/CDN anycast; otherwise indicates propagation lag or split-horizon DNS."
                                .to_string(),
                        ),
                    });
                }
            }

            let failed_resolvers: Vec<&str> = dns
                .resolvers
                .iter()
                .filter(|r| r.error.is_some())
                .map(|r| r.name.as_str())
                .collect();
            if !failed_resolvers.is_empty() {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Warn,
                    category: "dns".to_string(),
                    summary: format!("Resolver(s) failed: {}", failed_resolvers.join(", ")),
                    hint: Some(
                        "UDP/53 to external resolvers may be filtered by a local firewall."
                            .to_string(),
                    ),
                });
            }

            if let Some(zh) = &dns.zone_health {
                let total_ns = zh.soa_serials.len();
                let failed_ns: Vec<&str> = zh
                    .soa_serials
                    .iter()
                    .filter(|s| s.error.is_some() || s.serial.is_none())
                    .map(|s| s.nameserver.as_str())
                    .collect();
                if total_ns > 0 && !failed_ns.is_empty() {
                    let all_failed = failed_ns.len() == total_ns;
                    out.push(DiagnosticFinding {
                        severity: if all_failed {
                            FindingSeverity::Error
                        } else {
                            FindingSeverity::Warn
                        },
                        category: "dns".to_string(),
                        summary: if all_failed {
                            format!(
                                "All authoritative nameservers failed SOA check ({total_ns}/{total_ns} unreachable)"
                            )
                        } else {
                            format!(
                                "Authoritative nameserver(s) unreachable or missing SOA ({}/{total_ns} failed: {})",
                                failed_ns.len(),
                                failed_ns.join(", ")
                            )
                        },
                        hint: Some(
                            "Check authoritative nameserver availability, firewall rules (UDP/TCP 53), and zone delegation."
                                .to_string(),
                        ),
                    });
                }

                if !zh.soa_in_sync {
                    let serials: Vec<String> = zh
                        .soa_serials
                        .iter()
                        .filter_map(|s| s.serial.map(|n| format!("{}={n}", s.nameserver)))
                        .collect();
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Warn,
                        category: "dns".to_string(),
                        summary: format!(
                            "Authoritative NS SOA serials out of sync ({})",
                            serials.join(", ")
                        ),
                        hint: Some(
                            "Secondary nameservers may have stale zone transfers (check AXFR/IXFR/NOTIFY)."
                                .to_string(),
                        ),
                    });
                }

                if zh.spf_records.len() > 1 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Error,
                        category: "dns".to_string(),
                        summary: format!(
                            "Multiple SPF (v=spf1) TXT records found ({}) — violates RFC 7208",
                            zh.spf_records.len()
                        ),
                        hint: Some(
                            "Merge all SPF mechanisms into a single v=spf1 TXT record to prevent PermError rejections."
                                .to_string(),
                        ),
                    });
                }

                let has_mx = dns.resolvers.iter().any(|r| {
                    r.error.is_none() && r.records.iter().any(|rec| rec.record_type == "MX")
                });
                if (has_mx || !zh.spf_records.is_empty()) && zh.dmarc_record.is_none() {
                    let apex = zh.zone_apex.as_deref().unwrap_or(&report.target.host);
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Info,
                        category: "dns".to_string(),
                        summary: format!("No DMARC record found at _dmarc.{apex}"),
                        hint: Some(
                            "Add a _dmarc TXT record (starting with p=none) to monitor email spoofing."
                                .to_string(),
                        ),
                    });
                } else if zh.dmarc_policy.as_deref() == Some("none") {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Info,
                        category: "dns".to_string(),
                        summary: "DMARC policy is p=none (monitoring only, not enforcing)"
                            .to_string(),
                        hint: Some(
                            "Move toward p=quarantine or p=reject once legitimate senders pass SPF/DKIM."
                                .to_string(),
                        ),
                    });
                }
            }
        }
        _ => {}
    }
}

fn diagnose_transport(report: &DiagnosticReport, out: &mut Vec<DiagnosticFinding>) {
    match (
        &report.transport.status,
        &report.transport.data,
        &report.transport.error,
    ) {
        (ProbeStatus::Error, _, Some(err)) if err.code != "no_resolved_ip" => {
            out.push(DiagnosticFinding {
                severity: FindingSeverity::Error,
                category: "transport".to_string(),
                summary: format!("Transport probe failed ({}): {}", err.code, err.message),
                hint: None,
            });
        }
        (ProbeStatus::Ok, Some(tr), _) => {
            if let (ProbeStatus::Error, Some(err)) = (&tr.tcp.status, &tr.tcp.error) {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "transport".to_string(),
                    summary: format!(
                        "TCP/{} unreachable on {} ({})",
                        report.target.port, tr.resolved_ip, err.code
                    ),
                    hint: Some(
                        "Verify firewall/security-group rules and that the service is listening."
                            .to_string(),
                    ),
                });
            }

            if let (Some(v4), Some(v6)) = (&tr.tcp_v4, &tr.tcp_v6) {
                match (&v4.status, &v6.status) {
                    (ProbeStatus::Ok, ProbeStatus::Error) => {
                        let v6_code = v6.error.as_ref().map(|e| e.code.as_str()).unwrap_or("");
                        if v6_code == "no_ipv6_route" {
                            out.push(DiagnosticFinding {
                                severity: FindingSeverity::Info,
                                category: "transport".to_string(),
                                summary: "Host has AAAA (IPv6) records, but this client has no IPv6 route"
                                    .to_string(),
                                hint: None,
                            });
                        } else {
                            out.push(DiagnosticFinding {
                                severity: FindingSeverity::Warn,
                                category: "transport".to_string(),
                                summary: format!(
                                    "Dual-stack issue: IPv4 TCP succeeded, but IPv6 TCP failed ({v6_code})"
                                ),
                                hint: Some(
                                    "Broken AAAA records cause Happy Eyeballs stalls (~250ms+) for dual-stack clients."
                                        .to_string(),
                                ),
                            });
                        }
                    }
                    (ProbeStatus::Ok, ProbeStatus::Ok) => {
                        if let (Some(d4), Some(d6)) = (&v4.data, &v6.data)
                            && d6.connect_us > d4.connect_us.saturating_mul(2)
                            && d6.connect_us.saturating_sub(d4.connect_us) >= 50_000
                        {
                            out.push(DiagnosticFinding {
                                severity: FindingSeverity::Warn,
                                category: "transport".to_string(),
                                summary: format!(
                                    "IPv6 TCP ({:.1}ms) is >2x slower than IPv4 ({:.1}ms)",
                                    d6.connect_us as f64 / 1000.0,
                                    d4.connect_us as f64 / 1000.0
                                ),
                                hint: Some(
                                    "Check IPv6 peering/routing path to this origin or CDN."
                                        .to_string(),
                                ),
                            });
                        }
                    }
                    _ => {}
                }
            }

            if let (ProbeStatus::Error, Some(err)) = (&tr.udp_quic.status, &tr.udp_quic.error) {
                let advertises_h3 = report
                    .http
                    .data
                    .as_ref()
                    .and_then(|h| h.diagnostic_headers.get("alt-svc"))
                    .is_some_and(|v| v.contains("h3"));
                out.push(DiagnosticFinding {
                    severity: if advertises_h3 {
                        FindingSeverity::Warn
                    } else {
                        FindingSeverity::Info
                    },
                    category: "transport".to_string(),
                    summary: format!(
                        "UDP/{} (QUIC/HTTP3) unreachable ({})",
                        report.target.port, err.code
                    ),
                    hint: Some(if advertises_h3 {
                        "Server advertises HTTP/3 via Alt-Svc, but UDP/443 is blocked or dropped on this network."
                            .to_string()
                    } else {
                        "Host does not serve QUIC on UDP/443 or UDP/443 is filtered.".to_string()
                    }),
                });
            }
        }
        _ => {}
    }
}

fn diagnose_tls(report: &DiagnosticReport, out: &mut Vec<DiagnosticFinding>) {
    match (&report.tls.status, &report.tls.data, &report.tls.error) {
        (ProbeStatus::Error, _, Some(err)) if err.code != "no_resolved_ip" => {
            out.push(DiagnosticFinding {
                severity: FindingSeverity::Error,
                category: "tls".to_string(),
                summary: format!("TLS handshake failed ({}): {}", err.code, err.message),
                hint: Some(
                    "Ensure the port speaks TLS and supports TLS 1.2+ with modern ciphers."
                        .to_string(),
                ),
            });
        }
        (ProbeStatus::Ok, Some(tls), _) => {
            if !tls.chain_complete {
                let detail = tls
                    .chain_error
                    .as_deref()
                    .unwrap_or("certificate chain failed WebPKI verification");
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "tls".to_string(),
                    summary: format!("TLS certificate validation failed: {detail}"),
                    hint: Some(
                        "Check for expired certs, self-signed certs, missing intermediate CA bundles, or SNI/SAN mismatch."
                            .to_string(),
                    ),
                });
            }

            if tls.hostname_matches_san == Some(false) {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "tls".to_string(),
                    summary: format!(
                        "Hostname '{}' does not match any certificate SAN",
                        report.target.host
                    ),
                    hint: Some(
                        "Re-issue the certificate with this hostname in Subject Alternative Names."
                            .to_string(),
                    ),
                });
            }

            if let Some(leaf) = tls.certificates.first() {
                if leaf.days_until_expiry < 0 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Error,
                        category: "tls".to_string(),
                        summary: format!(
                            "Leaf certificate EXPIRED {} days ago ({})",
                            leaf.days_until_expiry.abs(),
                            leaf.not_after
                        ),
                        hint: Some("Renew and deploy a valid certificate immediately.".to_string()),
                    });
                } else if leaf.days_until_expiry < 14 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Warn,
                        category: "tls".to_string(),
                        summary: format!(
                            "Leaf certificate expires in {} days ({})",
                            leaf.days_until_expiry, leaf.not_after
                        ),
                        hint: Some("Check automated renewal (ACME/cert-manager) soon.".to_string()),
                    });
                } else if leaf.days_until_expiry < 30 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Info,
                        category: "tls".to_string(),
                        summary: format!(
                            "Leaf certificate expires in {} days",
                            leaf.days_until_expiry
                        ),
                        hint: None,
                    });
                }
            }

            if tls.tls_version == "TLSv1.2" {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Warn,
                    category: "tls".to_string(),
                    summary: "Negotiated TLSv1.2 instead of TLSv1.3".to_string(),
                    hint: Some(
                        "Enable TLS 1.3 for 1-RTT handshakes and forward-secret modern ciphers."
                            .to_string(),
                    ),
                });
            }
        }
        _ => {}
    }
}

fn diagnose_http(report: &DiagnosticReport, out: &mut Vec<DiagnosticFinding>) {
    match (&report.http.status, &report.http.data, &report.http.error) {
        (ProbeStatus::Error, _, Some(err)) if err.code != "dns_failed" => {
            out.push(DiagnosticFinding {
                severity: FindingSeverity::Error,
                category: "http".to_string(),
                summary: format!("HTTP request failed ({}): {}", err.code, err.message),
                hint: None,
            });
        }
        (ProbeStatus::Ok, Some(http), _) => {
            if http.final_status >= 500 {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Error,
                    category: "http".to_string(),
                    summary: format!("Server returned HTTP {} ({})", http.final_status, http.final_url),
                    hint: Some("Check upstream application logs, origin health, or reverse-proxy timeouts.".to_string()),
                });
            } else if http.final_status >= 400 {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Warn,
                    category: "http".to_string(),
                    summary: format!(
                        "Endpoint returned HTTP {} ({})",
                        http.final_status, http.final_url
                    ),
                    hint: Some(
                        "Verify request path, auth requirements, or WAF/rate-limit rules."
                            .to_string(),
                    ),
                });
            }

            if http.hops.len() > 2 {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Warn,
                    category: "http".to_string(),
                    summary: format!(
                        "Redirect chain has {} hops to {}",
                        http.hops.len(),
                        http.final_url
                    ),
                    hint: Some("Consolidate redirects to cut extra round-trips.".to_string()),
                });
            }

            if let Some(last) = http.hops.last() {
                let ttfb_ms = last.timings.ttfb_us / 1_000;
                if ttfb_ms >= 500 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Warn,
                        category: "http".to_string(),
                        summary: format!("Slow Time to First Byte: {ttfb_ms}ms"),
                        hint: Some(
                            "High TTFB usually points to backend/DB latency or CDN cache miss."
                                .to_string(),
                        ),
                    });
                }

                let total = last.timings.total_us.max(1);
                let tls_pct = (last.timings.tls_us * 100) / total;
                if tls_pct >= 60 && last.timings.tls_us >= 50_000 {
                    out.push(DiagnosticFinding {
                        severity: FindingSeverity::Info,
                        category: "http".to_string(),
                        summary: format!(
                            "TLS handshake accounted for {tls_pct}% of hop time ({:.1}ms)",
                            last.timings.tls_us as f64 / 1000.0
                        ),
                        hint: None,
                    });
                }
            }

            if report.target.scheme == "https"
                && !http
                    .diagnostic_headers
                    .contains_key("strict-transport-security")
            {
                out.push(DiagnosticFinding {
                    severity: FindingSeverity::Info,
                    category: "http".to_string(),
                    summary: "Missing Strict-Transport-Security (HSTS) header".to_string(),
                    hint: Some("Consider enabling HSTS to prevent downgrade attacks.".to_string()),
                });
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::report::{
        DnsRecord, DnsReport, ProbeResult, ResolverResult, SCHEMA_VERSION, TargetInfo,
    };

    #[test]
    fn diagnoses_missing_apex_a_records_when_mx_exists() {
        let report = DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-12-14T16:00:00Z".to_string(),
            target: TargetInfo {
                raw: "catz.dev.br".to_string(),
                host: "catz.dev.br".to_string(),
                port: 443,
                scheme: "https".to_string(),
                path: "/".to_string(),
            },
            total_duration_us: 100_000,
            dns: ProbeResult::ok(
                50_000,
                DnsReport {
                    resolvers: vec![ResolverResult {
                        name: "system".to_string(),
                        server_ip: "1.1.1.1".to_string(),
                        duration_us: 10_000,
                        rcode: "NOERROR".to_string(),
                        dnssec_ad: false,
                        authoritative_aa: None,
                        dnssec_validation_failed: None,
                        records: vec![DnsRecord {
                            record_type: "MX".to_string(),
                            value: "10 mail.example.com.".to_string(),
                            ttl: 300,
                        }],
                        error: None,
                    }],
                    drift: Vec::new(),
                    has_drift: false,
                    zone_health: None,
                },
            ),
            transport: ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP"),
            tls: ProbeResult::error(0, "no_resolved_ip", "could not resolve target IP"),
            http: ProbeResult::error(10_000, "dns_failed", "Name does not resolve"),
            trace: ProbeResult::skipped(),
            findings: Vec::new(),
            assertions: Vec::new(),
            passed: true,
        };

        let findings = derive_findings(&report);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, FindingSeverity::Error);
        assert_eq!(findings[0].category, "dns");
        assert!(findings[0].summary.contains("No A/AAAA"));
        assert!(findings[0].hint.is_some());
        let _ = BTreeMap::<String, String>::new();
    }

    fn base_dns_report(dns: DnsReport) -> DiagnosticReport {
        DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-12-18T12:00:00Z".to_string(),
            target: TargetInfo {
                raw: "app.example.com".to_string(),
                host: "app.example.com".to_string(),
                port: 443,
                scheme: "https".to_string(),
                path: "/".to_string(),
            },
            total_duration_us: 100_000,
            dns: ProbeResult::ok(50_000, dns),
            transport: ProbeResult::skipped(),
            tls: ProbeResult::skipped(),
            http: ProbeResult::skipped(),
            trace: ProbeResult::skipped(),
            findings: Vec::new(),
            assertions: Vec::new(),
            passed: true,
        }
    }

    #[test]
    fn diagnoses_confirmed_dnssec_validation_failure_via_cd_retry() {
        let report = base_dns_report(DnsReport {
            resolvers: vec![ResolverResult {
                name: "1.1.1.1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                duration_us: 10_000,
                rcode: "SERVFAIL".to_string(),
                dnssec_ad: false,
                authoritative_aa: None,
                dnssec_validation_failed: Some(true),
                records: Vec::new(),
                error: None,
            }],
            drift: Vec::new(),
            has_drift: false,
            zone_health: None,
        });
        let findings = derive_findings(&report);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Error
                && f.summary.contains("DNSSEC validation failed")
                && f.summary.contains("CD=1")
        }));
    }

    #[test]
    fn diagnoses_lame_delegation_when_authoritative_aa_is_false() {
        let report = base_dns_report(DnsReport {
            resolvers: vec![
                ResolverResult {
                    name: "1.1.1.1".to_string(),
                    server_ip: "1.1.1.1".to_string(),
                    duration_us: 10_000,
                    rcode: "NOERROR".to_string(),
                    dnssec_ad: false,
                    authoritative_aa: None,
                    dnssec_validation_failed: None,
                    records: vec![DnsRecord {
                        record_type: "A".to_string(),
                        value: "93.184.216.34".to_string(),
                        ttl: 300,
                    }],
                    error: None,
                },
                ResolverResult {
                    name: "authoritative:ns1.example.com".to_string(),
                    server_ip: "198.51.100.1".to_string(),
                    duration_us: 15_000,
                    rcode: "NOERROR".to_string(),
                    dnssec_ad: false,
                    authoritative_aa: Some(false),
                    dnssec_validation_failed: None,
                    records: vec![DnsRecord {
                        record_type: "A".to_string(),
                        value: "93.184.216.34".to_string(),
                        ttl: 300,
                    }],
                    error: None,
                },
            ],
            drift: Vec::new(),
            has_drift: false,
            zone_health: None,
        });
        let findings = derive_findings(&report);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Error && f.summary.contains("Lame delegation")
        }));
    }

    #[test]
    fn diagnoses_dangling_cname_as_takeover_risk() {
        let report = base_dns_report(DnsReport {
            resolvers: vec![ResolverResult {
                name: "1.1.1.1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                duration_us: 10_000,
                rcode: "NXDOMAIN".to_string(),
                dnssec_ad: false,
                authoritative_aa: None,
                dnssec_validation_failed: None,
                records: vec![DnsRecord {
                    record_type: "CNAME".to_string(),
                    value: "old-app.azurewebsites.net.".to_string(),
                    ttl: 300,
                }],
                error: None,
            }],
            drift: Vec::new(),
            has_drift: false,
            zone_health: None,
        });
        let findings = derive_findings(&report);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Error
                && f.summary.contains("Dangling CNAME")
                && f.summary.contains("old-app.azurewebsites.net")
        }));
    }

    #[test]
    fn diagnoses_unreachable_authoritative_nameservers() {
        use crate::report::{SoaSerialResult, ZoneHealthReport};
        let report = base_dns_report(DnsReport {
            resolvers: vec![ResolverResult {
                name: "1.1.1.1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                duration_us: 10_000,
                rcode: "NOERROR".to_string(),
                dnssec_ad: false,
                authoritative_aa: None,
                dnssec_validation_failed: None,
                records: vec![DnsRecord {
                    record_type: "A".to_string(),
                    value: "93.184.216.34".to_string(),
                    ttl: 300,
                }],
                error: None,
            }],
            drift: Vec::new(),
            has_drift: false,
            zone_health: Some(ZoneHealthReport {
                zone_apex: Some("example.com".to_string()),
                apex_ns: vec!["ns1.example.com".to_string(), "ns2.example.com".to_string()],
                soa_serials: vec![
                    SoaSerialResult {
                        nameserver: "ns1.example.com".to_string(),
                        server_ip: "198.51.100.1".to_string(),
                        serial: Some(2026121801),
                        authoritative_aa: Some(true),
                        duration_us: Some(12_000),
                        error: None,
                    },
                    SoaSerialResult {
                        nameserver: "ns2.example.com".to_string(),
                        server_ip: "198.51.100.2".to_string(),
                        serial: None,
                        authoritative_aa: None,
                        duration_us: Some(500_000),
                        error: Some("timeout".to_string()),
                    },
                ],
                soa_in_sync: true,
                spf_records: Vec::new(),
                dmarc_record: None,
                dmarc_policy: None,
            }),
        });
        let findings = derive_findings(&report);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Warn && f.summary.contains("1/2 failed: ns2.example.com")
        }));
    }

    #[test]
    fn diagnoses_lame_secondary_nameserver_from_soa_check() {
        use crate::report::{SoaSerialResult, ZoneHealthReport};
        let report = base_dns_report(DnsReport {
            resolvers: vec![ResolverResult {
                name: "1.1.1.1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                duration_us: 10_000,
                rcode: "NOERROR".to_string(),
                dnssec_ad: false,
                authoritative_aa: None,
                dnssec_validation_failed: None,
                records: vec![DnsRecord {
                    record_type: "A".to_string(),
                    value: "93.184.216.34".to_string(),
                    ttl: 300,
                }],
                error: None,
            }],
            drift: Vec::new(),
            has_drift: false,
            zone_health: Some(ZoneHealthReport {
                zone_apex: Some("example.com".to_string()),
                apex_ns: vec!["ns1.example.com".to_string(), "ns2.example.com".to_string()],
                soa_serials: vec![
                    SoaSerialResult {
                        nameserver: "ns1.example.com".to_string(),
                        server_ip: "198.51.100.1".to_string(),
                        serial: Some(2026121801),
                        authoritative_aa: Some(true),
                        duration_us: Some(12_000),
                        error: None,
                    },
                    SoaSerialResult {
                        nameserver: "ns2.example.com".to_string(),
                        server_ip: "198.51.100.2".to_string(),
                        serial: Some(2026121801),
                        authoritative_aa: Some(false),
                        duration_us: Some(15_000),
                        error: None,
                    },
                ],
                soa_in_sync: true,
                spf_records: Vec::new(),
                dmarc_record: None,
                dmarc_policy: None,
            }),
        });
        let findings = derive_findings(&report);
        assert!(findings.iter().any(|f| {
            f.severity == FindingSeverity::Error
                && f.summary.contains("Lame delegation: ns2.example.com")
        }));
    }
}
