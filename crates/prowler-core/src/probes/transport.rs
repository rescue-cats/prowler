use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::probes::tls::build_inspecting_client_config;
use crate::report::{ProbeResult, TcpReachability, TransportReport, UdpQuicReachability};

#[derive(Debug, Clone)]
pub struct TransportProbeConfig {
    pub timeout: Duration,
    pub check_udp_quic: bool,
    pub custom_root_certs: Option<Vec<CertificateDer<'static>>>,
}

pub async fn run_transport_probe(
    host: &str,
    primary_ip: IpAddr,
    v4_ip: Option<Ipv4Addr>,
    v6_ip: Option<Ipv6Addr>,
    port: u16,
    cfg: &TransportProbeConfig,
) -> ProbeResult<TransportReport> {
    let started = Instant::now();
    let primary_addr = SocketAddr::new(primary_ip, port);

    let effective_v4 = v4_ip.or(match primary_ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    });
    let effective_v6 = v6_ip.or(match primary_ip {
        IpAddr::V6(v6) => Some(v6),
        IpAddr::V4(_) => None,
    });

    let v4_fut = async {
        match effective_v4 {
            Some(ip) => Some(probe_tcp(SocketAddr::new(IpAddr::V4(ip), port), cfg.timeout).await),
            None => None,
        }
    };

    let v6_fut = async {
        match effective_v6 {
            Some(ip) => Some(probe_tcp(SocketAddr::new(IpAddr::V6(ip), port), cfg.timeout).await),
            None => None,
        }
    };

    let udp_fut = async {
        if cfg.check_udp_quic {
            probe_udp_quic(
                host,
                primary_addr,
                cfg.timeout,
                cfg.custom_root_certs.as_deref(),
            )
            .await
        } else {
            ProbeResult::skipped()
        }
    };

    let (tcp_v4, tcp_v6, udp_quic) = tokio::join!(v4_fut, v6_fut, udp_fut);
    let tcp = match primary_ip {
        IpAddr::V4(_) => tcp_v4.clone().unwrap_or_else(ProbeResult::skipped),
        IpAddr::V6(_) => tcp_v6.clone().unwrap_or_else(ProbeResult::skipped),
    };
    let elapsed_us = started.elapsed().as_micros() as u64;

    ProbeResult::ok(
        elapsed_us,
        TransportReport {
            resolved_ip: primary_ip.to_string(),
            tcp,
            tcp_v4,
            tcp_v6,
            udp_quic,
        },
    )
}

async fn probe_tcp(addr: SocketAddr, per_timeout: Duration) -> ProbeResult<TcpReachability> {
    let started = Instant::now();
    match timeout(per_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let connect_us = started.elapsed().as_micros() as u64;
            let peer_addr = stream
                .peer_addr()
                .map(|p| p.to_string())
                .unwrap_or_else(|_| addr.to_string());
            ProbeResult::ok(
                connect_us,
                TcpReachability {
                    port: addr.port(),
                    connect_us,
                    peer_addr,
                },
            )
        }
        Ok(Err(err)) => {
            let is_no_route = addr.is_ipv6()
                && matches!(
                    err.raw_os_error(),
                    Some(libc::ENETUNREACH) | Some(libc::EHOSTUNREACH) | Some(libc::EADDRNOTAVAIL)
                );
            let code = if is_no_route {
                "no_ipv6_route"
            } else {
                "tcp_connect_failed"
            };
            ProbeResult::error(started.elapsed().as_micros() as u64, code, err.to_string())
        }
        Err(_) => ProbeResult::error(
            started.elapsed().as_micros() as u64,
            "timeout",
            format!("TCP connect to {addr} timed out"),
        ),
    }
}

async fn probe_udp_quic(
    host: &str,
    addr: SocketAddr,
    per_timeout: Duration,
    custom_roots: Option<&[CertificateDer<'static>]>,
) -> ProbeResult<UdpQuicReachability> {
    let started = Instant::now();

    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid v4 bind")
    } else {
        "[::]:0".parse().expect("valid v6 bind")
    };

    let (tls_config, _) = match build_inspecting_client_config(vec![b"h3".to_vec()], custom_roots) {
        Ok(cfg) => cfg,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "quic_tls_config_failed",
                err,
            );
        }
    };

    let quic_crypto = match QuicClientConfig::try_from(Arc::new(tls_config)) {
        Ok(c) => c,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "quic_crypto_failed",
                err.to_string(),
            );
        }
    };

    let mut endpoint = match quinn::Endpoint::client(bind_addr) {
        Ok(ep) => ep,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "udp_bind_failed",
                err.to_string(),
            );
        }
    };
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let connecting = match endpoint.connect(addr, host) {
        Ok(c) => c,
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "quic_connect_failed",
                err.to_string(),
            );
        }
    };

    match timeout(per_timeout, connecting).await {
        Ok(Ok(conn)) => {
            let handshake_us = started.elapsed().as_micros() as u64;
            conn.close(0u32.into(), b"prowler probe complete");
            ProbeResult::ok(
                handshake_us,
                UdpQuicReachability {
                    port: addr.port(),
                    handshake_us,
                    quic_version: Some("QUICv1".to_string()),
                },
            )
        }
        Ok(Err(err)) => ProbeResult::error(
            started.elapsed().as_micros() as u64,
            "udp_blocked",
            err.to_string(),
        ),
        Err(_) => ProbeResult::error(
            started.elapsed().as_micros() as u64,
            "timeout",
            format!("UDP/QUIC handshake to {addr} timed out"),
        ),
    }
}
