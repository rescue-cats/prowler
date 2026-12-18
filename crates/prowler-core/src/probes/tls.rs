use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;

use crate::report::{CertInfo, CertRole, ProbeResult, TlsReport};

#[derive(Debug, Clone)]
pub struct TlsProbeConfig {
    pub timeout: Duration,
    pub alpn_protocols: Vec<Vec<u8>>,
    pub custom_root_certs: Option<Vec<CertificateDer<'static>>>,
}

#[derive(Debug, Default)]
pub struct CertVerifyOutcome {
    pub chain_complete: bool,
    pub verify_error: Option<String>,
    pub ocsp_stapled: bool,
}

#[derive(Debug)]
struct InspectingCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    outcome: Arc<Mutex<CertVerifyOutcome>>,
}

impl ServerCertVerifier for InspectingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let res = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Ok(mut guard) = self.outcome.lock() {
            guard.ocsp_stapled = !ocsp_response.is_empty();
            match res {
                Ok(_) => {
                    guard.chain_complete = true;
                    guard.verify_error = None;
                }
                Err(err) => {
                    guard.chain_complete = false;
                    guard.verify_error = Some(err.to_string());
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_inspecting_client_config(
    alpn_protocols: Vec<Vec<u8>>,
    custom_roots: Option<&[CertificateDer<'static>]>,
) -> Result<(ClientConfig, Arc<Mutex<CertVerifyOutcome>>), String> {
    // Intentionally using `ring` for C-free static `musl` builds.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(extra) = custom_roots {
        for cert in extra {
            root_store
                .add(cert.clone())
                .map_err(|e| format!("failed to add custom root cert: {e}"))?;
        }
    }

    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
        .build()
        .map_err(|e| format!("failed to build WebPkiServerVerifier: {e}"))?;

    let outcome = Arc::new(Mutex::new(CertVerifyOutcome::default()));
    let verifier = Arc::new(InspectingCertVerifier {
        inner,
        outcome: outcome.clone(),
    });

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;

    Ok((cfg, outcome))
}

pub(crate) fn format_protocol_version(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    }
}

pub async fn run_tls_probe(
    host: &str,
    ip: IpAddr,
    port: u16,
    cfg: &TlsProbeConfig,
) -> ProbeResult<TlsReport> {
    let started = Instant::now();
    let addr = SocketAddr::new(ip, port);

    let (client_cfg, outcome) = match build_inspecting_client_config(
        cfg.alpn_protocols.clone(),
        cfg.custom_root_certs.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "tls_config_failed",
                err,
            );
        }
    };

    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(sn) => sn,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "invalid_sni",
                err.to_string(),
            );
        }
    };

    let stream = match timeout(cfg.timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "tcp_connect_failed",
                err.to_string(),
            );
        }
        Err(_) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "timeout",
                format!("TCP connect to {addr} timed out"),
            );
        }
    };

    let handshake_start = Instant::now();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tls_stream = match timeout(cfg.timeout, connector.connect(server_name, stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "tls_handshake_failed",
                err.to_string(),
            );
        }
        Err(_) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "timeout",
                format!("TLS handshake with {addr} timed out"),
            );
        }
    };
    let handshake_us = handshake_start.elapsed().as_micros() as u64;

    let (_, conn) = tls_stream.get_ref();

    let tls_version = conn
        .protocol_version()
        .map(format_protocol_version)
        .unwrap_or_else(|| "unknown".to_string());

    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".to_string());

    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());

    let key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));

    let (chain_complete, chain_error, ocsp_stapled) = outcome
        .lock()
        .map(|g| (g.chain_complete, g.verify_error.clone(), g.ocsp_stapled))
        .unwrap_or((false, None, false));
    let ocsp_status = if ocsp_stapled {
        Some("present".to_string())
    } else {
        None
    };

    let now = Utc::now();
    let certificates = conn
        .peer_certificates()
        .map(|certs| {
            let slices: Vec<&[u8]> = certs.iter().map(|c| c.as_ref()).collect();
            parse_certificate_chain(&slices, now)
        })
        .unwrap_or_default();

    let hostname_matches_san = certificates
        .first()
        .map(|leaf| host_matches_sans(host, &leaf.sans));

    ProbeResult::ok(
        started.elapsed().as_micros() as u64,
        TlsReport {
            tls_version,
            cipher_suite,
            alpn,
            key_exchange_group,
            handshake_us,
            chain_complete,
            chain_error,
            hostname_matches_san,
            ocsp_stapled,
            ocsp_status,
            certificates,
        },
    )
}

pub fn parse_certificate_chain(der_certs: &[&[u8]], now: DateTime<Utc>) -> Vec<CertInfo> {
    let total = der_certs.len();
    let mut out = Vec::with_capacity(total);

    for (idx, der) in der_certs.iter().enumerate() {
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
            continue;
        };

        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();

        let role = if idx == 0 {
            CertRole::Leaf
        } else if idx + 1 == total && subject == issuer {
            CertRole::Root
        } else {
            CertRole::Intermediate
        };

        let mut sans = Vec::new();
        if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
            for gn in &san_ext.value.general_names {
                match gn {
                    GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                            sans.push(Ipv4Addr::from(octets).to_string());
                        } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                            sans.push(Ipv6Addr::from(octets).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        sans.sort();
        sans.dedup();

        let not_before_ts = cert.validity().not_before.timestamp();
        let not_after_ts = cert.validity().not_after.timestamp();

        let not_before = DateTime::<Utc>::from_timestamp(not_before_ts, 0)
            .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
            .unwrap_or_default();
        let not_after = DateTime::<Utc>::from_timestamp(not_after_ts, 0)
            .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
            .unwrap_or_default();

        let days_until_expiry = (not_after_ts - now.timestamp()) / 86_400;

        out.push(CertInfo {
            role,
            subject,
            issuer,
            sans,
            not_before,
            not_after,
            days_until_expiry,
            signature_algorithm: readable_sig_algorithm(
                &cert.signature_algorithm.algorithm.to_id_string(),
            ),
            serial_hex: cert.raw_serial_as_string(),
        });
    }

    out
}

fn readable_sig_algorithm(oid: &str) -> String {
    match oid {
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512".to_string(),
        "1.2.840.113549.1.1.11" => "RSA-SHA256".to_string(),
        "1.2.840.113549.1.1.12" => "RSA-SHA384".to_string(),
        "1.2.840.113549.1.1.13" => "RSA-SHA512".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.5" => "RSA-SHA1 (weak)".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => other.to_string(),
    }
}

pub fn host_matches_sans(host: &str, sans: &[String]) -> bool {
    let target = host.trim().trim_end_matches('.').to_ascii_lowercase();
    for san in sans {
        let s = san.trim().trim_end_matches('.').to_ascii_lowercase();
        if s == target {
            return true;
        }
        if let Some(suffix) = s.strip_prefix("*.")
            && let Some(rest) = target.strip_suffix(suffix)
            && let Some(label) = rest.strip_suffix('.')
            && !label.is_empty()
            && !label.contains('.')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, date_time_ymd};

    #[test]
    fn parses_valid_and_expired_rcgen_certificates() {
        let mut valid_params = CertificateParams::new(vec![
            "api.example.com".to_string(),
            "example.com".to_string(),
        ])
        .expect("params");
        valid_params.not_before = date_time_ymd(2026, 1, 1);
        valid_params.not_after = date_time_ymd(2027, 6, 1);
        let key = KeyPair::generate().expect("key");
        let valid_cert = valid_params.self_signed(&key).expect("self signed");

        let mut expired_params =
            CertificateParams::new(vec!["old.example.com".to_string()]).expect("expired params");
        expired_params.not_before = date_time_ymd(2020, 1, 1);
        expired_params.not_after = date_time_ymd(2021, 1, 1);
        let expired_cert = expired_params.self_signed(&key).expect("expired cert");

        let now = DateTime::parse_from_rfc3339("2026-12-14T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let parsed_valid = parse_certificate_chain(&[valid_cert.der().as_ref()], now);
        assert_eq!(parsed_valid.len(), 1);
        assert_eq!(parsed_valid[0].role, CertRole::Leaf);
        assert_eq!(parsed_valid[0].sans, vec!["api.example.com", "example.com"]);
        assert!(parsed_valid[0].days_until_expiry > 100);

        let parsed_expired = parse_certificate_chain(&[expired_cert.der().as_ref()], now);
        assert_eq!(parsed_expired.len(), 1);
        assert!(parsed_expired[0].days_until_expiry < 0);
    }
}
