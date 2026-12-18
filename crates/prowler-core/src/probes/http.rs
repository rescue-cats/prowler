use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::probes::tls::build_inspecting_client_config;
use crate::report::{HttpHop, HttpReport, HttpTimings, ProbeResult, TargetInfo};
use crate::ssrf::is_private_or_reserved_ip;
use crate::target::parse_target;

const MAX_BODY_READ_BYTES: u64 = 1024 * 1024;
const MAX_BODY_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Head,
    Post,
    Put,
}

impl HttpMethod {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            other => Err(format!(
                "unsupported HTTP method '{other}' (expected: GET, HEAD, POST, PUT)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpProtocolPin {
    #[default]
    Auto,
    Http11,
    Http2,
    Http3,
}

impl HttpProtocolPin {
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Http11 => Some("http/1.1"),
            Self::Http2 => Some("h2"),
            Self::Http3 => Some("h3"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpProbeConfig {
    pub timeout: Duration,
    pub protocol_pin: HttpProtocolPin,
    pub method: HttpMethod,
    pub body: Option<Bytes>,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub custom_headers: Vec<(String, String)>,
    pub force_ip: Option<IpAddr>,
    pub custom_root_certs: Option<Vec<CertificateDer<'static>>>,
    pub block_private_ips: bool,
}

pub async fn run_http_probe(
    initial_target: &TargetInfo,
    initial_ip: Option<IpAddr>,
    cfg: &HttpProbeConfig,
) -> ProbeResult<HttpReport> {
    let started = Instant::now();
    let mut current = initial_target.clone();
    let mut pre_resolved_ip = initial_ip;
    let mut current_method = cfg.method;
    let mut current_body = cfg.body.clone();
    let mut hops = Vec::new();
    let mut final_body: Option<String> = None;

    for hop_idx in 0..=cfg.max_redirects {
        let hop_res = execute_single_hop(
            &current,
            pre_resolved_ip.take(),
            current_method,
            current_body.as_ref(),
            cfg,
        )
        .await;
        let (hop, location, body_preview) = match hop_res {
            Ok(v) => v,
            Err((code, msg)) => {
                return ProbeResult::error(started.elapsed().as_micros() as u64, code, msg);
            }
        };

        let status = hop.status;
        hops.push(hop);
        final_body = body_preview;

        let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
        if !is_redirect || !cfg.follow_redirects {
            break;
        }

        if hop_idx == cfg.max_redirects {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "max_redirects_exceeded",
                format!("exceeded max redirects ({})", cfg.max_redirects),
            );
        }

        let Some(loc) = location else {
            break;
        };

        // RFC 9110 §15.4: 303 (and 301/302 after POST) switches to GET without body.
        if status == 303 || (matches!(status, 301 | 302) && current_method == HttpMethod::Post) {
            current_method = HttpMethod::Get;
            current_body = None;
        }

        match resolve_redirect_target(&current, &loc) {
            Ok(next) => {
                if next.host == current.host {
                    pre_resolved_ip = initial_ip;
                }
                current = next;
            }
            Err(err) => {
                return ProbeResult::error(
                    started.elapsed().as_micros() as u64,
                    "invalid_redirect",
                    err,
                );
            }
        }
    }

    let final_hop = hops.last().expect("at least one hop");
    let diagnostic_headers = extract_diagnostic_headers(&final_hop.headers);
    let report = HttpReport {
        method: Some(cfg.method.as_str().to_string()),
        pinned_protocol: cfg.protocol_pin.as_str().map(str::to_string),
        negotiated_protocol: final_hop.protocol.clone(),
        final_url: final_hop.url.clone(),
        final_status: final_hop.status,
        diagnostic_headers,
        hops,
        response_body: final_body,
    };

    ProbeResult::ok(started.elapsed().as_micros() as u64, report)
}

async fn execute_single_hop(
    target: &TargetInfo,
    pre_resolved_ip: Option<IpAddr>,
    method: HttpMethod,
    body: Option<&Bytes>,
    cfg: &HttpProbeConfig,
) -> Result<(HttpHop, Option<String>, Option<String>), (&'static str, String)> {
    let hop_start = Instant::now();

    let (ip, dns_us) = if let Some(forced) = cfg.force_ip {
        if cfg.block_private_ips && is_private_or_reserved_ip(forced) {
            return Err((
                "ssrf_blocked",
                format!("forced IP {forced} is in a blocked private or reserved range"),
            ));
        }
        (forced, 0)
    } else if let Ok(ip) = IpAddr::from_str(&target.host) {
        if cfg.block_private_ips && is_private_or_reserved_ip(ip) {
            return Err((
                "ssrf_blocked",
                format!("target IP {ip} is in a blocked private or reserved range"),
            ));
        }
        (ip, 0)
    } else if cfg.block_private_ips
        && let Some(pinned) = pre_resolved_ip
    {
        if is_private_or_reserved_ip(pinned) {
            return Err((
                "ssrf_blocked",
                format!(
                    "target {} resolved to blocked private or reserved IP {pinned}",
                    target.host
                ),
            ));
        }
        (pinned, 0)
    } else {
        let dns_start = Instant::now();
        let lookup_res = timeout(
            cfg.timeout,
            tokio::net::lookup_host((target.host.as_str(), target.port)),
        )
        .await;

        match lookup_res {
            Ok(Ok(addrs)) => {
                let resolved: Vec<SocketAddr> = addrs.collect();
                if cfg.block_private_ips {
                    for sock in &resolved {
                        if is_private_or_reserved_ip(sock.ip()) {
                            return Err((
                                "ssrf_blocked",
                                format!(
                                    "target {} resolved to blocked private or reserved IP {}",
                                    target.host,
                                    sock.ip()
                                ),
                            ));
                        }
                    }
                }
                if let Some(sock) = resolved.first() {
                    (sock.ip(), dns_start.elapsed().as_micros() as u64)
                } else if let Some(ip) = pre_resolved_ip {
                    if cfg.block_private_ips && is_private_or_reserved_ip(ip) {
                        return Err((
                            "ssrf_blocked",
                            format!(
                                "target {} resolved to blocked private or reserved IP {ip}",
                                target.host
                            ),
                        ));
                    }
                    (ip, dns_start.elapsed().as_micros() as u64)
                } else {
                    return Err(("dns_failed", format!("no IP returned for {}", target.host)));
                }
            }
            Ok(Err(e)) => {
                if let Some(ip) = pre_resolved_ip {
                    if cfg.block_private_ips && is_private_or_reserved_ip(ip) {
                        return Err((
                            "ssrf_blocked",
                            format!(
                                "target {} resolved to blocked private or reserved IP {ip}",
                                target.host
                            ),
                        ));
                    }
                    (ip, dns_start.elapsed().as_micros() as u64)
                } else {
                    return Err(("dns_failed", e.to_string()));
                }
            }
            Err(_) => {
                if let Some(ip) = pre_resolved_ip {
                    if cfg.block_private_ips && is_private_or_reserved_ip(ip) {
                        return Err((
                            "ssrf_blocked",
                            format!(
                                "target {} resolved to blocked private or reserved IP {ip}",
                                target.host
                            ),
                        ));
                    }
                    (ip, dns_start.elapsed().as_micros() as u64)
                } else {
                    return Err((
                        "timeout",
                        format!("DNS lookup timed out for {}", target.host),
                    ));
                }
            }
        }
    };

    let addr = SocketAddr::new(ip, target.port);
    let url = format_url(target);

    if cfg.protocol_pin == HttpProtocolPin::Http3 {
        return execute_http3_hop(target, addr, &url, method, body, dns_us, hop_start, cfg).await;
    }

    let connect_start = Instant::now();
    let tcp = timeout(cfg.timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ("timeout", format!("TCP connect to {addr} timed out")))?
        .map_err(|e| ("tcp_connect_failed", e.to_string()))?;
    let connect_us = connect_start.elapsed().as_micros() as u64;

    if target.scheme == "http" {
        if cfg.protocol_pin == HttpProtocolPin::Http2 {
            return Err((
                "protocol_mismatch",
                "HTTP/2 pinning requires https:// target".to_string(),
            ));
        }
        return send_hyper_http1(
            tcp,
            target,
            &url,
            method,
            body,
            None,
            dns_us,
            connect_us,
            0,
            hop_start,
            cfg.timeout,
            &cfg.custom_headers,
        )
        .await;
    }

    let alpn = match cfg.protocol_pin {
        HttpProtocolPin::Http11 => vec![b"http/1.1".to_vec()],
        HttpProtocolPin::Http2 => vec![b"h2".to_vec()],
        HttpProtocolPin::Auto | HttpProtocolPin::Http3 => {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
    };

    let (client_cfg, _) = build_inspecting_client_config(alpn, cfg.custom_root_certs.as_deref())
        .map_err(|e| ("tls_config_failed", e))?;

    let server_name =
        ServerName::try_from(target.host.clone()).map_err(|e| ("invalid_sni", e.to_string()))?;

    let tls_start = Instant::now();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tls_stream = timeout(cfg.timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| ("timeout", format!("TLS handshake to {addr} timed out")))?
        .map_err(|e| ("tls_handshake_failed", e.to_string()))?;
    let tls_us = tls_start.elapsed().as_micros() as u64;

    let negotiated_alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned());
    let tls_version = tls_stream
        .get_ref()
        .1
        .protocol_version()
        .map(crate::probes::tls::format_protocol_version);

    let use_h2 = match cfg.protocol_pin {
        HttpProtocolPin::Http2 => true,
        HttpProtocolPin::Http11 => false,
        _ => negotiated_alpn.as_deref() == Some("h2"),
    };

    if use_h2 {
        send_hyper_http2(
            tls_stream,
            target,
            &url,
            method,
            body,
            tls_version,
            dns_us,
            connect_us,
            tls_us,
            hop_start,
            cfg.timeout,
            &cfg.custom_headers,
        )
        .await
    } else {
        send_hyper_http1(
            tls_stream,
            target,
            &url,
            method,
            body,
            tls_version,
            dns_us,
            connect_us,
            tls_us,
            hop_start,
            cfg.timeout,
            &cfg.custom_headers,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_hyper_http1<S>(
    stream: S,
    target: &TargetInfo,
    url: &str,
    method: HttpMethod,
    req_body: Option<&Bytes>,
    tls_version: Option<String>,
    dns_us: u64,
    connect_us: u64,
    tls_us: u64,
    hop_start: Instant,
    per_timeout: Duration,
    custom_headers: &[(String, String)],
) -> Result<(HttpHop, Option<String>, Option<String>), (&'static str, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = timeout(per_timeout, hyper::client::conn::http1::handshake(io))
        .await
        .map_err(|_| ("timeout", "HTTP/1.1 handshake timed out".to_string()))?
        .map_err(|e| ("http_handshake_failed", e.to_string()))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = build_request(target, method, req_body, custom_headers, false)?;
    let ttfb_start = Instant::now();
    let mut resp = timeout(per_timeout, sender.send_request(req))
        .await
        .map_err(|_| ("timeout", "HTTP/1.1 request timed out".to_string()))?
        .map_err(|e| ("http_request_failed", e.to_string()))?;
    let ttfb_us = ttfb_start.elapsed().as_micros() as u64;

    let status = resp.status().as_u16();
    let (headers, location) = collect_headers(resp.headers());

    let mut body_bytes = 0u64;
    let mut captured = Vec::new();
    if method != HttpMethod::Head {
        let body = resp.body_mut();
        while let Ok(Some(frame_res)) = timeout(per_timeout, body.frame()).await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        body_bytes += data.len() as u64;
                        if captured.len() < MAX_BODY_CAPTURE_BYTES {
                            let remain = MAX_BODY_CAPTURE_BYTES - captured.len();
                            captured.extend_from_slice(&data[..data.len().min(remain)]);
                        }
                        if body_bytes >= MAX_BODY_READ_BYTES {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    let body_preview = if method == HttpMethod::Head {
        None
    } else {
        Some(String::from_utf8_lossy(&captured).into_owned())
    };

    let hop = HttpHop {
        url: url.to_string(),
        status,
        protocol: "http/1.1".to_string(),
        tls_version,
        timings: HttpTimings {
            dns_us,
            connect_us,
            tls_us,
            ttfb_us,
            total_us: hop_start.elapsed().as_micros() as u64,
        },
        headers,
        body_bytes,
    };

    Ok((hop, location, body_preview))
}

#[allow(clippy::too_many_arguments)]
async fn send_hyper_http2<S>(
    stream: S,
    target: &TargetInfo,
    url: &str,
    method: HttpMethod,
    req_body: Option<&Bytes>,
    tls_version: Option<String>,
    dns_us: u64,
    connect_us: u64,
    tls_us: u64,
    hop_start: Instant,
    per_timeout: Duration,
    custom_headers: &[(String, String)],
) -> Result<(HttpHop, Option<String>, Option<String>), (&'static str, String)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = timeout(
        per_timeout,
        hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
    )
    .await
    .map_err(|_| ("timeout", "HTTP/2 handshake timed out".to_string()))?
    .map_err(|e| ("http_handshake_failed", e.to_string()))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = build_request(target, method, req_body, custom_headers, true)?;
    let ttfb_start = Instant::now();
    let mut resp = timeout(per_timeout, sender.send_request(req))
        .await
        .map_err(|_| ("timeout", "HTTP/2 request timed out".to_string()))?
        .map_err(|e| ("http_request_failed", e.to_string()))?;
    let ttfb_us = ttfb_start.elapsed().as_micros() as u64;

    let status = resp.status().as_u16();
    let (headers, location) = collect_headers(resp.headers());

    let mut body_bytes = 0u64;
    let mut captured = Vec::new();
    if method != HttpMethod::Head {
        let body = resp.body_mut();
        while let Ok(Some(frame_res)) = timeout(per_timeout, body.frame()).await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        body_bytes += data.len() as u64;
                        if captured.len() < MAX_BODY_CAPTURE_BYTES {
                            let remain = MAX_BODY_CAPTURE_BYTES - captured.len();
                            captured.extend_from_slice(&data[..data.len().min(remain)]);
                        }
                        if body_bytes >= MAX_BODY_READ_BYTES {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }

    let body_preview = if method == HttpMethod::Head {
        None
    } else {
        Some(String::from_utf8_lossy(&captured).into_owned())
    };

    let hop = HttpHop {
        url: url.to_string(),
        status,
        protocol: "h2".to_string(),
        tls_version,
        timings: HttpTimings {
            dns_us,
            connect_us,
            tls_us,
            ttfb_us,
            total_us: hop_start.elapsed().as_micros() as u64,
        },
        headers,
        body_bytes,
    };

    Ok((hop, location, body_preview))
}

#[allow(clippy::too_many_arguments)]
async fn execute_http3_hop(
    target: &TargetInfo,
    addr: SocketAddr,
    url: &str,
    method: HttpMethod,
    req_body: Option<&Bytes>,
    dns_us: u64,
    hop_start: Instant,
    cfg: &HttpProbeConfig,
) -> Result<(HttpHop, Option<String>, Option<String>), (&'static str, String)> {
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("v4 bind")
    } else {
        "[::]:0".parse().expect("v6 bind")
    };

    let (tls_cfg, _) =
        build_inspecting_client_config(vec![b"h3".to_vec()], cfg.custom_root_certs.as_deref())
            .map_err(|e| ("tls_config_failed", e))?;
    let quic_crypto = QuicClientConfig::try_from(Arc::new(tls_cfg))
        .map_err(|e| ("quic_crypto_failed", e.to_string()))?;

    let mut endpoint =
        quinn::Endpoint::client(bind_addr).map_err(|e| ("udp_bind_failed", e.to_string()))?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let tls_start = Instant::now();
    let connecting = endpoint
        .connect(addr, &target.host)
        .map_err(|e| ("quic_connect_failed", e.to_string()))?;
    let conn = timeout(cfg.timeout, connecting)
        .await
        .map_err(|_| ("timeout", format!("QUIC/H3 connect to {addr} timed out")))?
        .map_err(|e| ("quic_connect_failed", e.to_string()))?;
    let tls_us = tls_start.elapsed().as_micros() as u64;

    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| ("h3_init_failed", e.to_string()))?;

    let driver_task = tokio::spawn(async move {
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut req_builder = Request::builder().method(method.as_str()).uri(url);
    let has_ua = cfg
        .custom_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    if !has_ua {
        req_builder = req_builder.header("user-agent", "prowler/0.1");
    }
    let has_cl = cfg
        .custom_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if let Some(body) = req_body
        && !has_cl
    {
        req_builder = req_builder.header("content-length", body.len().to_string());
    }
    for (k, v) in &cfg.custom_headers {
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    let req = req_builder
        .body(())
        .map_err(|e| ("http_request_build_failed", e.to_string()))?;

    let ttfb_start = Instant::now();
    let mut stream = timeout(cfg.timeout, send_request.send_request(req))
        .await
        .map_err(|_| ("timeout", "HTTP/3 send_request timed out".to_string()))?
        .map_err(|e| ("h3_request_failed", e.to_string()))?;
    if let Some(body) = req_body
        && !body.is_empty()
    {
        stream
            .send_data(body.clone())
            .await
            .map_err(|e| ("h3_send_body_failed", e.to_string()))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| ("h3_finish_failed", e.to_string()))?;

    let resp = timeout(cfg.timeout, stream.recv_response())
        .await
        .map_err(|_| ("timeout", "HTTP/3 response timed out".to_string()))?
        .map_err(|e| ("h3_response_failed", e.to_string()))?;
    let ttfb_us = ttfb_start.elapsed().as_micros() as u64;

    let status = resp.status().as_u16();
    let (headers, location) = collect_headers(resp.headers());

    let mut body_bytes = 0u64;
    let mut captured = Vec::new();
    if method != HttpMethod::Head {
        while let Ok(Ok(Some(mut chunk))) = timeout(cfg.timeout, stream.recv_data()).await {
            let len = chunk.remaining();
            body_bytes += len as u64;
            if captured.len() < MAX_BODY_CAPTURE_BYTES {
                let remain = MAX_BODY_CAPTURE_BYTES - captured.len();
                let take = len.min(remain);
                let slice = chunk.copy_to_bytes(take);
                captured.extend_from_slice(&slice);
            }
            if body_bytes >= MAX_BODY_READ_BYTES {
                break;
            }
        }
    }

    conn.close(0u32.into(), b"done");
    driver_task.abort();

    let body_preview = if method == HttpMethod::Head {
        None
    } else {
        Some(String::from_utf8_lossy(&captured).into_owned())
    };

    let hop = HttpHop {
        url: url.to_string(),
        status,
        protocol: "h3".to_string(),
        tls_version: Some("TLSv1.3".to_string()),
        timings: HttpTimings {
            dns_us,
            connect_us: 0,
            tls_us,
            ttfb_us,
            total_us: hop_start.elapsed().as_micros() as u64,
        },
        headers,
        body_bytes,
    };

    Ok((hop, location, body_preview))
}

fn build_request(
    target: &TargetInfo,
    method: HttpMethod,
    req_body: Option<&Bytes>,
    custom_headers: &[(String, String)],
    is_http2: bool,
) -> Result<Request<Full<Bytes>>, (&'static str, String)> {
    let default_port = if target.scheme == "http" { 80 } else { 443 };
    let formatted_host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let host_header = if target.port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{}", target.port)
    };

    let custom_host = custom_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());
    let has_ua = custom_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    let has_accept = custom_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept"));
    let has_cl = custom_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));

    let mut builder = if is_http2 {
        // RFC 9113 §8.3.1: HTTP/2 requests MUST carry `:scheme` and SHOULD carry
        // the target host in `:authority` via an absolute-form URI so `hyper` emits
        // `:scheme: https` and `:authority: <host>` instead of defaulting to `http`.
        let authority = custom_host.unwrap_or(&host_header);
        let uri = format!("{}://{}{}", target.scheme, authority, target.path);
        Request::builder().method(method.as_str()).uri(uri)
    } else {
        let mut b = Request::builder().method(method.as_str()).uri(&target.path);
        if custom_host.is_none() {
            b = b.header("host", host_header);
        }
        b
    };

    if !has_ua {
        builder = builder.header("user-agent", "prowler/0.1");
    }
    if !has_accept {
        builder = builder.header("accept", "*/*");
    }
    let body_bytes = req_body.cloned().unwrap_or_default();
    if (!body_bytes.is_empty() || matches!(method, HttpMethod::Post | HttpMethod::Put)) && !has_cl {
        builder = builder.header("content-length", body_bytes.len().to_string());
    }
    for (k, v) in custom_headers {
        if is_http2 && k.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }

    builder
        .body(Full::new(body_bytes))
        .map_err(|e| ("http_request_build_failed", e.to_string()))
}

fn extract_diagnostic_headers(headers: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, String> {
    const KEYS: [&str; 10] = [
        "server",
        "via",
        "x-cache",
        "cf-cache-status",
        "cf-ray",
        "x-served-by",
        "alt-svc",
        "strict-transport-security",
        "content-type",
        "age",
    ];
    let mut out = BTreeMap::new();
    for key in KEYS {
        if let Some(vals) = headers.get(key)
            && !vals.is_empty()
        {
            out.insert(key.to_string(), vals.join(", "));
        }
    }
    out
}

fn collect_headers(map: &http::HeaderMap) -> (BTreeMap<String, Vec<String>>, Option<String>) {
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut location = None;

    for (name, val) in map {
        let key = name.as_str().to_ascii_lowercase();
        let value = String::from_utf8_lossy(val.as_bytes()).into_owned();
        if key == "location" && location.is_none() {
            location = Some(value.clone());
        }
        headers.entry(key).or_default().push(value);
    }

    (headers, location)
}

fn format_url(target: &TargetInfo) -> String {
    let default_port = if target.scheme == "http" { 80 } else { 443 };
    let host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    if target.port == default_port {
        format!("{}://{}{}", target.scheme, host, target.path)
    } else {
        format!(
            "{}://{}:{}{}",
            target.scheme, host, target.port, target.path
        )
    }
}

fn resolve_redirect_target(current: &TargetInfo, location: &str) -> Result<TargetInfo, String> {
    let loc = location.trim();
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        parse_target(loc).map_err(|e| e.to_string())
    } else if loc.starts_with("//") {
        parse_target(&format!("{}:{loc}", current.scheme)).map_err(|e| e.to_string())
    } else if loc.starts_with('/') {
        let mut next = current.clone();
        next.path = loc.to_string();
        next.raw = format_url(&next);
        Ok(next)
    } else if loc.starts_with('?') {
        let base_path = current
            .path
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(&current.path);
        let mut next = current.clone();
        next.path = format!("{base_path}{loc}");
        next.raw = format_url(&next);
        Ok(next)
    } else {
        let mut next = current.clone();
        next.path = format!("/{loc}");
        next.raw = format_url(&next);
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_request_sets_absolute_uri_for_http2_and_origin_form_for_http1() {
        let target = parse_target("https://www.locaweb.com.br/").unwrap();

        let h1 = build_request(&target, HttpMethod::Get, None, &[], false).unwrap();
        assert_eq!(h1.uri().to_string(), "/");
        assert_eq!(h1.headers().get("host").unwrap(), "www.locaweb.com.br");

        let h2 = build_request(&target, HttpMethod::Get, None, &[], true).unwrap();
        assert_eq!(h2.uri().scheme_str(), Some("https"));
        assert_eq!(
            h2.uri().authority().map(|a| a.as_str()),
            Some("www.locaweb.com.br")
        );
        assert_eq!(h2.uri().path(), "/");
        assert!(h2.headers().get("host").is_none());

        let custom = vec![("Host".to_string(), "override.example.com".to_string())];
        let h2_custom = build_request(&target, HttpMethod::Get, None, &custom, true).unwrap();
        assert_eq!(
            h2_custom.uri().authority().map(|a| a.as_str()),
            Some("override.example.com")
        );
        assert!(h2_custom.headers().get("host").is_none());

        let body = Bytes::from_static(br#"{"ping":true}"#);
        let post = build_request(&target, HttpMethod::Post, Some(&body), &[], false).unwrap();
        assert_eq!(post.method().as_str(), "POST");
        assert_eq!(post.headers().get("content-length").unwrap(), "13");
    }
}
