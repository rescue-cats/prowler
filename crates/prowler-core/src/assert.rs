use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::report::{AssertionResult, DiagnosticReport, ProbeStatus};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TargetAssertions {
    pub min_tls: Option<String>,
    pub min_cert_expiry_days: Option<i64>,
    pub require_alpn: Option<String>,
    pub expected_status: Option<u16>,
    pub max_ttfb_ms: Option<u64>,
    pub no_resolver_drift: Option<bool>,
    pub require_ocsp_stapling: Option<bool>,
    #[serde(default)]
    pub expected_dns: BTreeMap<String, Vec<String>>,
}

impl TargetAssertions {
    pub fn is_empty(&self) -> bool {
        self.min_tls.is_none()
            && self.min_cert_expiry_days.is_none()
            && self.require_alpn.is_none()
            && self.expected_status.is_none()
            && self.max_ttfb_ms.is_none()
            && self.no_resolver_drift.is_none()
            && self.require_ocsp_stapling.is_none()
            && self.expected_dns.is_empty()
    }
}

pub fn apply_assertions(report: &mut DiagnosticReport, rules: &TargetAssertions) {
    let results = evaluate_assertions(report, rules);
    report.passed = crate::probes::base_probe_passed(report) && results.iter().all(|a| a.passed);
    report.assertions = results;
}

pub fn evaluate_assertions(
    report: &DiagnosticReport,
    rules: &TargetAssertions,
) -> Vec<AssertionResult> {
    let mut results = Vec::new();

    if let Some(min_tls) = &rules.min_tls {
        results.push(eval_min_tls(report, min_tls));
    }

    if let Some(min_days) = rules.min_cert_expiry_days {
        results.push(eval_min_cert_expiry(report, min_days));
    }

    if let Some(alpn) = &rules.require_alpn {
        results.push(eval_require_alpn(report, alpn));
    }

    if let Some(status) = rules.expected_status {
        results.push(eval_expected_status(report, status));
    }

    if let Some(max_ttfb_ms) = rules.max_ttfb_ms {
        results.push(eval_max_ttfb_ms(report, max_ttfb_ms));
    }

    if rules.no_resolver_drift == Some(true) {
        results.push(eval_no_resolver_drift(report));
    }

    if rules.require_ocsp_stapling == Some(true) {
        results.push(eval_require_ocsp_stapling(report));
    }

    for (record_type, expected_values) in &rules.expected_dns {
        results.push(eval_expected_dns(report, record_type, expected_values));
    }

    results
}

fn probe_unavailable_label(status: ProbeStatus) -> &'static str {
    match status {
        ProbeStatus::Error => "<probe error>",
        ProbeStatus::Skipped => "<probe skipped>",
        ProbeStatus::Ok => "<missing data>",
    }
}

fn tls_version_rank(version: &str) -> Option<u8> {
    match version.trim().to_ascii_lowercase().as_str() {
        "1.0" | "tlsv1.0" | "tlsv1_0" => Some(10),
        "1.1" | "tlsv1.1" | "tlsv1_1" => Some(11),
        "1.2" | "tlsv1.2" | "tlsv1_2" => Some(12),
        "1.3" | "tlsv1.3" | "tlsv1_3" => Some(13),
        _ => None,
    }
}

fn eval_min_tls(report: &DiagnosticReport, min_tls: &str) -> AssertionResult {
    let Some(expected_rank) = tls_version_rank(min_tls) else {
        return AssertionResult {
            rule: "min_tls".to_string(),
            passed: false,
            expected: min_tls.to_string(),
            actual: "<invalid rule>".to_string(),
            message: Some(format!("unsupported min_tls value '{min_tls}'")),
        };
    };

    if report.tls.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "min_tls".to_string(),
            passed: false,
            expected: format!(">= TLS {min_tls}"),
            actual: probe_unavailable_label(report.tls.status).to_string(),
            message: report.tls.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(tls) = &report.tls.data else {
        return AssertionResult {
            rule: "min_tls".to_string(),
            passed: false,
            expected: format!(">= TLS {min_tls}"),
            actual: "<missing data>".to_string(),
            message: None,
        };
    };

    let actual_rank = tls_version_rank(&tls.tls_version);
    let passed = actual_rank.is_some_and(|r| r >= expected_rank);

    AssertionResult {
        rule: "min_tls".to_string(),
        passed,
        expected: format!(">= TLS {min_tls}"),
        actual: tls.tls_version.clone(),
        message: if passed {
            None
        } else {
            Some(format!(
                "negotiated {} is below required minimum {}",
                tls.tls_version, min_tls
            ))
        },
    }
}

fn eval_min_cert_expiry(report: &DiagnosticReport, min_days: i64) -> AssertionResult {
    if report.tls.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "min_cert_expiry_days".to_string(),
            passed: false,
            expected: format!(">= {min_days}d"),
            actual: probe_unavailable_label(report.tls.status).to_string(),
            message: report.tls.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(leaf) = report
        .tls
        .data
        .as_ref()
        .and_then(|t| t.certificates.first())
    else {
        return AssertionResult {
            rule: "min_cert_expiry_days".to_string(),
            passed: false,
            expected: format!(">= {min_days}d"),
            actual: "<no leaf certificate>".to_string(),
            message: Some("no leaf certificate presented".to_string()),
        };
    };

    let passed = leaf.days_until_expiry >= min_days;
    AssertionResult {
        rule: "min_cert_expiry_days".to_string(),
        passed,
        expected: format!(">= {min_days}d"),
        actual: format!("{}d", leaf.days_until_expiry),
        message: if passed {
            None
        } else {
            Some(format!(
                "leaf certificate expires in {} days (minimum {})",
                leaf.days_until_expiry, min_days
            ))
        },
    }
}

fn eval_require_alpn(report: &DiagnosticReport, required: &str) -> AssertionResult {
    if required.eq_ignore_ascii_case("h3")
        && report.http.status == ProbeStatus::Ok
        && let Some(http) = &report.http.data
        && http.negotiated_protocol.eq_ignore_ascii_case("h3")
    {
        return AssertionResult {
            rule: "require_alpn".to_string(),
            passed: true,
            expected: required.to_string(),
            actual: http.negotiated_protocol.clone(),
            message: None,
        };
    }

    if report.tls.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "require_alpn".to_string(),
            passed: false,
            expected: required.to_string(),
            actual: probe_unavailable_label(report.tls.status).to_string(),
            message: report.tls.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let actual = report
        .tls
        .data
        .as_ref()
        .and_then(|t| t.alpn.clone())
        .unwrap_or_else(|| "<none>".to_string());
    let passed = actual.eq_ignore_ascii_case(required);

    AssertionResult {
        rule: "require_alpn".to_string(),
        passed,
        expected: required.to_string(),
        actual: actual.clone(),
        message: if passed {
            None
        } else {
            Some(format!("expected ALPN '{required}', got '{actual}'"))
        },
    }
}

fn eval_expected_status(report: &DiagnosticReport, expected_status: u16) -> AssertionResult {
    if report.http.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "expected_status".to_string(),
            passed: false,
            expected: expected_status.to_string(),
            actual: probe_unavailable_label(report.http.status).to_string(),
            message: report.http.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(http) = &report.http.data else {
        return AssertionResult {
            rule: "expected_status".to_string(),
            passed: false,
            expected: expected_status.to_string(),
            actual: "<missing data>".to_string(),
            message: None,
        };
    };

    let passed = http.final_status == expected_status;
    AssertionResult {
        rule: "expected_status".to_string(),
        passed,
        expected: expected_status.to_string(),
        actual: http.final_status.to_string(),
        message: if passed {
            None
        } else {
            Some(format!(
                "expected HTTP status {expected_status}, got {}",
                http.final_status
            ))
        },
    }
}

fn eval_max_ttfb_ms(report: &DiagnosticReport, max_ttfb_ms: u64) -> AssertionResult {
    if report.http.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "max_ttfb_ms".to_string(),
            passed: false,
            expected: format!("<= {max_ttfb_ms}ms"),
            actual: probe_unavailable_label(report.http.status).to_string(),
            message: report.http.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(hop) = report.http.data.as_ref().and_then(|h| h.hops.last()) else {
        return AssertionResult {
            rule: "max_ttfb_ms".to_string(),
            passed: false,
            expected: format!("<= {max_ttfb_ms}ms"),
            actual: "<no http hops>".to_string(),
            message: None,
        };
    };

    let limit_us = max_ttfb_ms.saturating_mul(1_000);
    let passed = hop.timings.ttfb_us <= limit_us;
    let actual_ms = hop.timings.ttfb_us as f64 / 1000.0;

    AssertionResult {
        rule: "max_ttfb_ms".to_string(),
        passed,
        expected: format!("<= {max_ttfb_ms}ms"),
        actual: format!("{actual_ms:.2}ms"),
        message: if passed {
            None
        } else {
            Some(format!(
                "TTFB {actual_ms:.2}ms exceeded limit {max_ttfb_ms}ms"
            ))
        },
    }
}

fn eval_no_resolver_drift(report: &DiagnosticReport) -> AssertionResult {
    if report.dns.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "no_resolver_drift".to_string(),
            passed: false,
            expected: "no drift".to_string(),
            actual: probe_unavailable_label(report.dns.status).to_string(),
            message: report.dns.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(dns) = &report.dns.data else {
        return AssertionResult {
            rule: "no_resolver_drift".to_string(),
            passed: false,
            expected: "no drift".to_string(),
            actual: "<missing data>".to_string(),
            message: None,
        };
    };

    let passed = !dns.has_drift;
    let drifted_types: Vec<&str> = dns.drift.iter().map(|d| d.record_type.as_str()).collect();
    AssertionResult {
        rule: "no_resolver_drift".to_string(),
        passed,
        expected: "no drift".to_string(),
        actual: if passed {
            "no drift".to_string()
        } else {
            format!("drift on {}", drifted_types.join(", "))
        },
        message: if passed {
            None
        } else {
            Some(format!(
                "resolver drift detected for record types: {}",
                drifted_types.join(", ")
            ))
        },
    }
}

fn eval_require_ocsp_stapling(report: &DiagnosticReport) -> AssertionResult {
    if report.tls.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "require_ocsp_stapling".to_string(),
            passed: false,
            expected: "stapled".to_string(),
            actual: probe_unavailable_label(report.tls.status).to_string(),
            message: report.tls.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let stapled = report.tls.data.as_ref().is_some_and(|t| t.ocsp_stapled);
    AssertionResult {
        rule: "require_ocsp_stapling".to_string(),
        passed: stapled,
        expected: "stapled".to_string(),
        actual: if stapled { "stapled" } else { "not stapled" }.to_string(),
        message: if stapled {
            None
        } else {
            Some("server did not present a stapled OCSP response".to_string())
        },
    }
}

fn normalize_dns_val(val: &str) -> String {
    val.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn eval_expected_dns(
    report: &DiagnosticReport,
    record_type: &str,
    expected_values: &[String],
) -> AssertionResult {
    let rtype_upper = record_type.trim().to_ascii_uppercase();
    let rule = format!("expected_dns.{rtype_upper}");
    let expected_str = expected_values.join(", ");

    if report.dns.status != ProbeStatus::Ok {
        return AssertionResult {
            rule,
            passed: false,
            expected: expected_str,
            actual: probe_unavailable_label(report.dns.status).to_string(),
            message: report.dns.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let primary = report.dns.data.as_ref().and_then(|d| {
        d.resolvers
            .iter()
            .find(|r| r.name == "system" && r.error.is_none())
            .or_else(|| d.resolvers.iter().find(|r| r.error.is_none()))
    });

    let Some(resolver) = primary else {
        return AssertionResult {
            rule,
            passed: false,
            expected: expected_str,
            actual: "<no succeeding resolver>".to_string(),
            message: None,
        };
    };

    let actual_set: BTreeSet<String> = resolver
        .records
        .iter()
        .filter(|r| r.record_type.eq_ignore_ascii_case(&rtype_upper))
        .map(|r| normalize_dns_val(&r.value))
        .collect();

    let missing: Vec<String> = expected_values
        .iter()
        .filter(|exp| !actual_set.contains(&normalize_dns_val(exp)))
        .cloned()
        .collect();

    let passed = missing.is_empty();
    let actual_joined = if actual_set.is_empty() {
        "<none>".to_string()
    } else {
        actual_set.into_iter().collect::<Vec<_>>().join(", ")
    };

    AssertionResult {
        rule,
        passed,
        expected: expected_str,
        actual: actual_joined,
        message: if passed {
            None
        } else {
            Some(format!(
                "missing expected {rtype_upper} record(s): {}",
                missing.join(", ")
            ))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{
        CertInfo, CertRole, DnsRecord, DnsReport, HttpHop, HttpReport, HttpTimings, ProbeResult,
        ResolverDrift, ResolverResult, SCHEMA_VERSION, TargetInfo, TlsReport,
    };

    fn sample_passing_report() -> DiagnosticReport {
        DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-12-14T16:00:00Z".to_string(),
            target: TargetInfo {
                raw: "https://api.example.com".to_string(),
                host: "api.example.com".to_string(),
                port: 443,
                scheme: "https".to_string(),
                path: "/".to_string(),
            },
            total_duration_us: 50_000,
            dns: ProbeResult::ok(
                10_000,
                DnsReport {
                    resolvers: vec![ResolverResult {
                        name: "system".to_string(),
                        server_ip: "1.1.1.1".to_string(),
                        duration_us: 10_000,
                        rcode: "NOERROR".to_string(),
                        dnssec_ad: true,
                        records: vec![
                            DnsRecord {
                                record_type: "A".to_string(),
                                value: "93.184.216.34".to_string(),
                                ttl: 300,
                            },
                            DnsRecord {
                                record_type: "CNAME".to_string(),
                                value: "Edge.Example.COM.".to_string(),
                                ttl: 300,
                            },
                        ],
                        error: None,
                    }],
                    drift: Vec::new(),
                    has_drift: false,
                    zone_health: None,
                },
            ),
            transport: ProbeResult::skipped(),
            tls: ProbeResult::ok(
                15_000,
                TlsReport {
                    tls_version: "TLSv1.3".to_string(),
                    cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
                    alpn: Some("h2".to_string()),
                    key_exchange_group: Some("X25519".to_string()),
                    handshake_us: 15_000,
                    chain_complete: true,
                    chain_error: None,
                    hostname_matches_san: Some(true),
                    ocsp_stapled: true,
                    ocsp_status: Some("present".to_string()),
                    certificates: vec![CertInfo {
                        role: CertRole::Leaf,
                        subject: "CN=api.example.com".to_string(),
                        issuer: "CN=Example CA".to_string(),
                        sans: vec!["api.example.com".to_string()],
                        not_before: "2026-01-01T00:00:00Z".to_string(),
                        not_after: "2027-01-01T00:00:00Z".to_string(),
                        days_until_expiry: 45,
                        signature_algorithm: "1.2.840.10045.4.3.2".to_string(),
                        serial_hex: "01:02".to_string(),
                    }],
                },
            ),
            http: ProbeResult::ok(
                25_000,
                HttpReport {
                    pinned_protocol: None,
                    negotiated_protocol: "h2".to_string(),
                    final_url: "https://api.example.com/".to_string(),
                    final_status: 200,
                    diagnostic_headers: BTreeMap::new(),
                    hops: vec![HttpHop {
                        url: "https://api.example.com/".to_string(),
                        status: 200,
                        protocol: "h2".to_string(),
                        timings: HttpTimings {
                            dns_us: 1_000,
                            connect_us: 5_000,
                            tls_us: 10_000,
                            ttfb_us: 120_000,
                            total_us: 150_000,
                        },
                        headers: BTreeMap::new(),
                        body_bytes: 128,
                    }],
                },
            ),
            trace: ProbeResult::skipped(),
            findings: Vec::new(),
            assertions: Vec::new(),
            passed: true,
        }
    }

    #[test]
    fn evaluates_all_v1_assertions_passing() {
        let mut report = sample_passing_report();
        let mut expected_dns = BTreeMap::new();
        expected_dns.insert("A".to_string(), vec!["93.184.216.34".to_string()]);
        expected_dns.insert("CNAME".to_string(), vec!["edge.example.com".to_string()]);

        let rules = TargetAssertions {
            min_tls: Some("1.3".to_string()),
            min_cert_expiry_days: Some(30),
            require_alpn: Some("h2".to_string()),
            expected_status: Some(200),
            max_ttfb_ms: Some(200),
            no_resolver_drift: Some(true),
            require_ocsp_stapling: Some(true),
            expected_dns,
        };

        apply_assertions(&mut report, &rules);
        assert!(report.passed);
        assert_eq!(report.assertions.len(), 9);
        assert!(report.assertions.iter().all(|a| a.passed));
    }

    #[test]
    fn fails_on_downgrade_expiry_drift_and_probe_errors() {
        let mut report = sample_passing_report();
        report.tls.data.as_mut().unwrap().tls_version = "TLSv1.2".to_string();
        report.tls.data.as_mut().unwrap().certificates[0].days_until_expiry = 5;
        report.tls.data.as_mut().unwrap().ocsp_stapled = false;
        report.dns.data.as_mut().unwrap().has_drift = true;
        report.dns.data.as_mut().unwrap().drift.push(ResolverDrift {
            record_type: "A".to_string(),
            differences: BTreeMap::new(),
        });
        report.http = ProbeResult::error(100, "timeout", "timed out");

        let rules = TargetAssertions {
            min_tls: Some("1.3".to_string()),
            min_cert_expiry_days: Some(14),
            require_alpn: Some("h3".to_string()),
            expected_status: Some(200),
            max_ttfb_ms: Some(100),
            no_resolver_drift: Some(true),
            require_ocsp_stapling: Some(true),
            expected_dns: BTreeMap::new(),
        };

        apply_assertions(&mut report, &rules);
        assert!(!report.passed);
        assert!(report.assertions.iter().all(|a| !a.passed));
    }
}
