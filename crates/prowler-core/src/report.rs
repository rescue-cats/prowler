use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::path_classify::PathClassification;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetInfo {
    pub raw: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub path: String,
}

impl TargetInfo {
    #[must_use]
    pub fn kind(&self) -> crate::target::TargetKind {
        crate::target::TargetKind::from_scheme(&self.scheme)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeResult<T> {
    pub status: ProbeStatus,
    pub duration_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProbeError>,
}

impl<T> ProbeResult<T> {
    pub fn ok(duration_us: u64, data: T) -> Self {
        Self {
            status: ProbeStatus::Ok,
            duration_us,
            data: Some(data),
            error: None,
        }
    }

    pub fn error(duration_us: u64, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::Error,
            duration_us,
            data: None,
            error: Some(ProbeError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }

    pub fn skipped() -> Self {
        Self {
            status: ProbeStatus::Skipped,
            duration_us: 0,
            data: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticFinding {
    pub severity: FindingSeverity,
    pub category: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiagnosticReport {
    pub schema_version: u32,
    pub checked_at: String,
    pub target: TargetInfo,
    pub total_duration_us: u64,
    pub dns: ProbeResult<DnsReport>,
    pub transport: ProbeResult<TransportReport>,
    pub tls: ProbeResult<TlsReport>,
    pub http: ProbeResult<HttpReport>,
    #[serde(default = "ProbeResult::skipped")]
    pub trace: ProbeResult<TraceReport>,
    #[serde(default)]
    pub findings: Vec<DiagnosticFinding>,
    pub assertions: Vec<AssertionResult>,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsReport {
    pub resolvers: Vec<ResolverResult>,
    pub drift: Vec<ResolverDrift>,
    pub has_drift: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_health: Option<ZoneHealthReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZoneHealthReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_apex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apex_ns: Vec<String>,
    pub soa_serials: Vec<SoaSerialResult>,
    pub soa_in_sync: bool,
    pub spf_records: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmarc_record: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmarc_policy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SoaSerialResult {
    pub nameserver: String,
    pub server_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_aa: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolverResult {
    pub name: String,
    pub server_ip: String,
    pub duration_us: u64,
    #[serde(default)]
    pub rcode: String,
    pub dnssec_ad: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_aa: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_validation_failed: Option<bool>,
    pub records: Vec<DnsRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProbeError>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecord {
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolverDrift {
    pub record_type: String,
    pub differences: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportReport {
    pub resolved_ip: String,
    pub tcp: ProbeResult<TcpReachability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_v4: Option<ProbeResult<TcpReachability>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_v6: Option<ProbeResult<TcpReachability>>,
    pub udp_quic: ProbeResult<UdpQuicReachability>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TcpReachability {
    pub port: u16,
    pub connect_us: u64,
    pub peer_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UdpQuicReachability {
    pub port: u16,
    pub handshake_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsReport {
    pub tls_version: String,
    pub cipher_suite: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_exchange_group: Option<String>,
    pub handshake_us: u64,
    pub chain_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_matches_san: Option<bool>,
    pub ocsp_stapled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp_status: Option<String>,
    pub certificates: Vec<CertInfo>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertRole {
    Leaf,
    Intermediate,
    Root,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertInfo {
    pub role: CertRole,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub days_until_expiry: i64,
    pub signature_algorithm: String,
    pub serial_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_protocol: Option<String>,
    pub negotiated_protocol: String,
    pub final_url: String,
    pub final_status: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub diagnostic_headers: BTreeMap<String, String>,
    pub hops: Vec<HttpHop>,
    /// Bounded UTF-8 response body preview of the final hop (in-memory only for
    /// `body_contains` / `body_regex` / `json_path_eq` assertions; omitted from JSON).
    #[serde(skip)]
    pub response_body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpHop {
    pub url: String,
    pub status: u16,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    pub timings: HttpTimings,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpTimings {
    pub dns_us: u64,
    pub connect_us: u64,
    pub tls_us: u64,
    pub ttfb_us: u64,
    pub total_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TraceReport {
    pub target_ip: String,
    pub max_hops: u8,
    pub reached: bool,
    pub hops: Vec<TraceHop>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<PathClassification>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceHop {
    pub ttl: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    pub reached_destination: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssertionResult {
    pub rule: String,
    pub passed: bool,
    pub expected: String,
    pub actual: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_report_json_roundtrip_and_schema_version() {
        let report = DiagnosticReport {
            schema_version: SCHEMA_VERSION,
            checked_at: "2026-12-14T16:00:00Z".to_string(),
            target: TargetInfo {
                raw: "https://example.com".to_string(),
                host: "example.com".to_string(),
                port: 443,
                scheme: "https".to_string(),
                path: "/".to_string(),
            },
            total_duration_us: 42_500,
            dns: ProbeResult::skipped(),
            transport: ProbeResult::error(1_200, "udp_blocked", "UDP/443 timed out"),
            tls: ProbeResult::skipped(),
            http: ProbeResult::skipped(),
            trace: ProbeResult::skipped(),
            findings: Vec::new(),
            assertions: vec![AssertionResult {
                rule: "min_tls".to_string(),
                passed: false,
                expected: "1.3".to_string(),
                actual: "skipped".to_string(),
                message: Some("TLS probe skipped".to_string()),
            }],
            passed: false,
        };

        let json = serde_json::to_string(&report).expect("serialize report");
        let parsed: DiagnosticReport = serde_json::from_str(&json).expect("deserialize report");

        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed, report);
        assert!(json.contains("\"status\":\"skipped\""));
        assert!(json.contains("\"status\":\"error\""));
    }
}
