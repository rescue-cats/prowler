use std::collections::{BTreeMap, BTreeSet};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
    pub require_dnssec: Option<bool>,
    pub body_contains: Option<String>,
    pub body_regex: Option<String>,
    #[serde(default)]
    pub json_path_eq: BTreeMap<String, String>,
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
            && self.require_dnssec.is_none()
            && self.body_contains.is_none()
            && self.body_regex.is_none()
            && self.json_path_eq.is_empty()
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

    if rules.require_dnssec == Some(true) {
        results.push(eval_require_dnssec(report));
    }

    if let Some(needle) = &rules.body_contains {
        results.push(eval_body_contains(report, needle));
    }

    if let Some(pattern) = &rules.body_regex {
        results.push(eval_body_regex(report, pattern));
    }

    for (path, expected_val) in &rules.json_path_eq {
        results.push(eval_json_path_eq(report, path, expected_val));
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

fn eval_require_dnssec(report: &DiagnosticReport) -> AssertionResult {
    if report.dns.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "require_dnssec".to_string(),
            passed: false,
            expected: "DNSSEC AD validated".to_string(),
            actual: probe_unavailable_label(report.dns.status).to_string(),
            message: report.dns.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(dns) = &report.dns.data else {
        return AssertionResult {
            rule: "require_dnssec".to_string(),
            passed: false,
            expected: "DNSSEC AD validated".to_string(),
            actual: "<missing data>".to_string(),
            message: None,
        };
    };

    let recursive: Vec<_> = dns
        .resolvers
        .iter()
        .filter(|r| !r.name.starts_with("authoritative:") && r.error.is_none())
        .collect();
    let ad_count = recursive.iter().filter(|r| r.dnssec_ad).count();
    let passed = !recursive.is_empty() && ad_count > 0;

    AssertionResult {
        rule: "require_dnssec".to_string(),
        passed,
        expected: "DNSSEC AD validated".to_string(),
        actual: format!("{ad_count}/{} resolvers set AD flag", recursive.len()),
        message: if passed {
            None
        } else {
            Some("no recursive DNS resolver returned a validated DNSSEC AD flag".to_string())
        },
    }
}

fn eval_body_contains(report: &DiagnosticReport, needle: &str) -> AssertionResult {
    if report.http.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "body_contains".to_string(),
            passed: false,
            expected: format!("contains '{needle}'"),
            actual: probe_unavailable_label(report.http.status).to_string(),
            message: report.http.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(body) = report
        .http
        .data
        .as_ref()
        .and_then(|h| h.response_body.as_deref())
    else {
        return AssertionResult {
            rule: "body_contains".to_string(),
            passed: false,
            expected: format!("contains '{needle}'"),
            actual: "<no response body>".to_string(),
            message: Some("HTTP response body was not captured (e.g. HEAD request)".to_string()),
        };
    };

    let passed = body.contains(needle);
    AssertionResult {
        rule: "body_contains".to_string(),
        passed,
        expected: format!("contains '{needle}'"),
        actual: if passed {
            "matched".to_string()
        } else {
            format!("not found ({} bytes inspected)", body.len())
        },
        message: if passed {
            None
        } else {
            Some(format!("response body did not contain '{needle}'"))
        },
    }
}

fn eval_body_regex(report: &DiagnosticReport, pattern: &str) -> AssertionResult {
    let re = match RegexBuilder::new(pattern).size_limit(256 * 1024).build() {
        Ok(r) => r,
        Err(err) => {
            return AssertionResult {
                rule: "body_regex".to_string(),
                passed: false,
                expected: format!("matches /{pattern}/"),
                actual: "<invalid regex>".to_string(),
                message: Some(format!("invalid body_regex '{pattern}': {err}")),
            };
        }
    };

    if report.http.status != ProbeStatus::Ok {
        return AssertionResult {
            rule: "body_regex".to_string(),
            passed: false,
            expected: format!("matches /{pattern}/"),
            actual: probe_unavailable_label(report.http.status).to_string(),
            message: report.http.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(body) = report
        .http
        .data
        .as_ref()
        .and_then(|h| h.response_body.as_deref())
    else {
        return AssertionResult {
            rule: "body_regex".to_string(),
            passed: false,
            expected: format!("matches /{pattern}/"),
            actual: "<no response body>".to_string(),
            message: Some("HTTP response body was not captured (e.g. HEAD request)".to_string()),
        };
    };

    let passed = re.is_match(body);
    AssertionResult {
        rule: "body_regex".to_string(),
        passed,
        expected: format!("matches /{pattern}/"),
        actual: if passed {
            "matched".to_string()
        } else {
            format!("no match ({} bytes inspected)", body.len())
        },
        message: if passed {
            None
        } else {
            Some(format!("response body did not match regex /{pattern}/"))
        },
    }
}

fn resolve_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let trimmed = path
        .trim()
        .strip_prefix("$.")
        .or_else(|| path.trim().strip_prefix('$'))
        .unwrap_or(path.trim());
    if trimmed.is_empty() {
        return Some(root);
    }

    let mut current = root;
    for raw_seg in trimmed.split('.') {
        if raw_seg.is_empty() {
            continue;
        }
        // Support `items[0]` syntax as well as `items.0`
        if let Some((key, rest)) = raw_seg.split_once('[') {
            if !key.is_empty() {
                current = current.get(key)?;
            }
            for bracket in rest.split('[') {
                let idx_str = bracket.trim_end_matches(']');
                let idx: usize = idx_str.parse().ok()?;
                current = current.get(idx)?;
            }
        } else if let Some(arr) = current.as_array() {
            let idx: usize = raw_seg.parse().ok()?;
            current = arr.get(idx)?;
        } else {
            current = current.get(raw_seg)?;
        }
    }
    Some(current)
}

fn json_value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn eval_json_path_eq(report: &DiagnosticReport, path: &str, expected: &str) -> AssertionResult {
    let rule = format!("json_path_eq.{path}");

    if report.http.status != ProbeStatus::Ok {
        return AssertionResult {
            rule,
            passed: false,
            expected: expected.to_string(),
            actual: probe_unavailable_label(report.http.status).to_string(),
            message: report.http.error.as_ref().map(|e| e.message.clone()),
        };
    }

    let Some(body) = report
        .http
        .data
        .as_ref()
        .and_then(|h| h.response_body.as_deref())
    else {
        return AssertionResult {
            rule,
            passed: false,
            expected: expected.to_string(),
            actual: "<no response body>".to_string(),
            message: Some("HTTP response body was not captured (e.g. HEAD request)".to_string()),
        };
    };

    let parsed: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(err) => {
            return AssertionResult {
                rule,
                passed: false,
                expected: expected.to_string(),
                actual: "<invalid json>".to_string(),
                message: Some(format!("response body is not valid JSON: {err}")),
            };
        }
    };

    match resolve_json_path(&parsed, path) {
        Some(val) => {
            let actual = json_value_to_string(val);
            let passed = actual == expected;
            AssertionResult {
                rule,
                passed,
                expected: expected.to_string(),
                actual: actual.clone(),
                message: if passed {
                    None
                } else {
                    Some(format!(
                        "JSON path '{path}' returned '{actual}', expected '{expected}'"
                    ))
                },
            }
        }
        None => AssertionResult {
            rule,
            passed: false,
            expected: expected.to_string(),
            actual: "<missing path>".to_string(),
            message: Some(format!("JSON path '{path}' not found in response body")),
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
                        authoritative_aa: None,
                        dnssec_validation_failed: None,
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
                    method: Some("GET".to_string()),
                    pinned_protocol: None,
                    negotiated_protocol: "h2".to_string(),
                    final_url: "https://api.example.com/".to_string(),
                    final_status: 200,
                    diagnostic_headers: BTreeMap::new(),
                    hops: vec![HttpHop {
                        url: "https://api.example.com/".to_string(),
                        status: 200,
                        protocol: "h2".to_string(),
                        tls_version: Some("TLSv1.3".to_string()),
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
                    response_body: Some(
                        r#"{"status":"ok","services":[{"name":"payments","healthy":true}]}"#
                            .to_string(),
                    ),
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
            ..TargetAssertions::default()
        };

        apply_assertions(&mut report, &rules);
        assert!(report.passed);
        assert_eq!(report.assertions.len(), 9);
        assert!(report.assertions.iter().all(|a| a.passed));
    }

    #[test]
    fn evaluates_v04_body_json_path_and_dnssec_assertions() {
        let mut report = sample_passing_report();
        report.dns.data.as_mut().unwrap().resolvers[0]
            .records
            .extend([
                DnsRecord {
                    record_type: "MX".to_string(),
                    value: "10 mail.example.com.".to_string(),
                    ttl: 300,
                },
                DnsRecord {
                    record_type: "TXT".to_string(),
                    value: "v=spf1 include:_spf.example.com ~all".to_string(),
                    ttl: 300,
                },
                DnsRecord {
                    record_type: "CAA".to_string(),
                    value: r#"0 issue "letsencrypt.org""#.to_string(),
                    ttl: 300,
                },
            ]);

        let mut json_path_eq = BTreeMap::new();
        json_path_eq.insert("$.status".to_string(), "ok".to_string());
        json_path_eq.insert("services[0].healthy".to_string(), "true".to_string());
        json_path_eq.insert("services.0.name".to_string(), "payments".to_string());

        let mut expected_dns = BTreeMap::new();
        expected_dns.insert("MX".to_string(), vec!["10 mail.example.com".to_string()]);
        expected_dns.insert(
            "TXT".to_string(),
            vec!["v=spf1 include:_spf.example.com ~all".to_string()],
        );
        expected_dns.insert(
            "CAA".to_string(),
            vec![r#"0 issue "letsencrypt.org""#.to_string()],
        );

        let rules = TargetAssertions {
            require_dnssec: Some(true),
            body_contains: Some("payments".to_string()),
            body_regex: Some(r#""status"\s*:\s*"ok""#.to_string()),
            json_path_eq,
            expected_dns,
            ..TargetAssertions::default()
        };

        apply_assertions(&mut report, &rules);
        assert!(report.passed, "assertions: {:?}", report.assertions);
        assert_eq!(report.assertions.len(), 9);
        assert!(report.assertions.iter().all(|a| a.passed));

        // Now test failure cases
        report.dns.data.as_mut().unwrap().resolvers[0].dnssec_ad = false;
        let fail_rules = TargetAssertions {
            require_dnssec: Some(true),
            body_contains: Some("missing-token".to_string()),
            body_regex: Some(r"nonexistent\d+".to_string()),
            json_path_eq: BTreeMap::from([("$.status".to_string(), "degraded".to_string())]),
            ..TargetAssertions::default()
        };
        apply_assertions(&mut report, &fail_rules);
        assert!(!report.passed);
        assert!(report.assertions.iter().all(|a| !a.passed));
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
            ..TargetAssertions::default()
        };

        apply_assertions(&mut report, &rules);
        assert!(!report.passed);
        assert!(report.assertions.iter().all(|a| !a.passed));
    }
}
