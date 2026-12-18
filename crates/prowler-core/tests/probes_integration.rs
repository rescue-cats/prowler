use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, TXT};
use hickory_proto::rr::{RData, Record, RecordType};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prowler_core::{
    CheckOptions, HttpMethod, HttpProtocolPin, ProbeKind, ProbeStatus, TargetAssertions,
    apply_assertions, parse_target, run_check,
};
use quinn::crypto::rustls::QuicServerConfig;
use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

fn generate_local_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert_der, key_der)
}

async fn spawn_dns_responder(answer_ip: Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_op_code(req.op_code())
                .set_recursion_desired(req.recursion_desired())
                .set_recursion_available(true)
                .set_authentic_data(true)
                .set_response_code(ResponseCode::NoError);

            for query in req.queries() {
                resp.add_query(query.clone());
                match query.query_type() {
                    RecordType::A => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            300,
                            RData::A(A(answer_ip)),
                        ));
                    }
                    RecordType::TXT => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            300,
                            RData::TXT(TXT::new(vec!["v=prowler-test".to_string()])),
                        ));
                    }
                    _ => {}
                }
            }

            if let Ok(wire) = resp.to_vec() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });

    addr
}

#[tokio::test]
async fn dns_probe_queries_local_responders_and_detects_drift() {
    let r1 = spawn_dns_responder(Ipv4Addr::new(127, 0, 0, 1)).await;
    let r2 = spawn_dns_responder(Ipv4Addr::new(127, 0, 0, 2)).await;

    let target = parse_target("https://test.local").unwrap();
    let mut only = HashSet::new();
    only.insert(ProbeKind::Dns);

    let opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only),
        custom_dns_resolvers: Some(vec![
            ("local-1".to_string(), r1),
            ("local-2".to_string(), r2),
        ]),
        ..CheckOptions::default()
    };

    let report = run_check(&target, &opts).await;
    assert_eq!(report.dns.status, ProbeStatus::Ok);
    let dns = report.dns.data.expect("dns data");
    assert_eq!(dns.resolvers.len(), 2);
    assert!(dns.has_drift);
    assert_eq!(dns.drift.len(), 1);
    assert_eq!(dns.drift[0].record_type, "A");
    assert!(dns.resolvers.iter().all(|r| r.dnssec_ad));
}

#[tokio::test]
async fn tls_and_http2_probe_with_redirects_against_local_server() {
    let (cert_der, key_der) = generate_local_cert();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let io = TokioIo::new(tls);
                let svc = service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                    if req.uri().path() == "/old" {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", "/final")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    } else {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("x-prowler", "ok")
                                .body(Full::new(Bytes::from_static(b"hello prowler")))
                                .unwrap(),
                        )
                    }
                });

                if is_h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let target = parse_target(&format!("https://127.0.0.1:{}/old", addr.port())).unwrap();
    let opts = CheckOptions {
        timeout: Duration::from_secs(3),
        include_public_dns: false,
        custom_root_certs: Some(vec![cert_der]),
        ..CheckOptions::default()
    };

    let report = run_check(&target, &opts).await;

    assert_eq!(report.transport.status, ProbeStatus::Ok);
    let transport = report.transport.data.expect("transport");
    assert_eq!(transport.tcp.status, ProbeStatus::Ok);

    assert_eq!(report.tls.status, ProbeStatus::Ok);
    let tls = report.tls.data.expect("tls");
    assert!(tls.chain_complete);
    assert_eq!(tls.alpn.as_deref(), Some("h2"));
    assert_eq!(tls.certificates.len(), 1);

    assert_eq!(report.http.status, ProbeStatus::Ok);
    let http = report.http.data.expect("http");
    assert_eq!(http.negotiated_protocol, "h2");
    assert_eq!(http.final_status, 200);
    assert_eq!(http.hops.len(), 2);
    assert_eq!(http.hops[0].status, 302);
    assert_eq!(http.hops[0].tls_version.as_deref(), Some("TLSv1.3"));
    assert_eq!(http.hops[1].status, 200);
    assert_eq!(http.hops[1].tls_version.as_deref(), Some("TLSv1.3"));
    assert_eq!(http.hops[1].body_bytes, 13);
}

#[tokio::test]
async fn quic_transport_and_http3_probe_against_local_server() {
    let (cert_der, key_der) = generate_local_cert();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_cfg = QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-proto", "h3")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from_static(b"hello h3")).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });

    let target = parse_target(&format!("https://127.0.0.1:{}/h3", addr.port())).unwrap();
    let mut only = HashSet::new();
    only.insert(ProbeKind::Transport);
    only.insert(ProbeKind::Http);

    let opts = CheckOptions {
        timeout: Duration::from_secs(3),
        only_probes: Some(only),
        protocol_pin: HttpProtocolPin::Http3,
        custom_root_certs: Some(vec![cert_der]),
        ..CheckOptions::default()
    };

    let report = run_check(&target, &opts).await;

    assert_eq!(report.transport.status, ProbeStatus::Ok);
    let transport = report.transport.data.expect("transport");
    assert_eq!(transport.udp_quic.status, ProbeStatus::Ok);
    assert_eq!(
        transport.udp_quic.data.unwrap().quic_version.as_deref(),
        Some("QUICv1")
    );

    assert_eq!(report.http.status, ProbeStatus::Ok);
    let http = report.http.data.expect("http");
    assert_eq!(http.negotiated_protocol, "h3");
    assert_eq!(http.final_status, 200);
    assert_eq!(http.hops[0].tls_version.as_deref(), Some("TLSv1.3"));
    assert_eq!(http.hops[0].body_bytes, 8);
}

#[tokio::test]
async fn trace_probe_reaches_loopback_without_root() {
    let target = parse_target("http://127.0.0.1:80").unwrap();
    let mut only = HashSet::new();
    only.insert(ProbeKind::Trace);

    let opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only),
        ..CheckOptions::default()
    };

    let report = run_check(&target, &opts).await;
    assert_eq!(report.trace.status, ProbeStatus::Ok);
    let trace = report.trace.data.expect("trace data");
    assert_eq!(trace.target_ip, "127.0.0.1");
    assert!(trace.reached);
    assert_eq!(trace.hops.len(), 1);
    assert_eq!(trace.hops[0].ip.as_deref(), Some("127.0.0.1"));
}

#[tokio::test]
async fn dns_probe_falls_back_to_tcp_when_udp_response_is_truncated() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind(addr).await.unwrap();

    // UDP responder always replies with TC=1 (truncated)
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = udp_socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_op_code(req.op_code())
                .set_truncated(true)
                .set_response_code(ResponseCode::NoError);
            for q in req.queries() {
                resp.add_query(q.clone());
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = udp_socket.send_to(&wire, peer).await;
            }
        }
    });

    // TCP responder returns full TXT answer
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut qbuf = vec![0u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_err() {
                    return;
                }
                let Ok(req) = Message::from_vec(&qbuf) else {
                    return;
                };
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(req.op_code())
                    .set_response_code(ResponseCode::NoError);
                for q in req.queries() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::TXT {
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::TXT(TXT::new(vec!["tcp-fallback-ok".to_string()])),
                        ));
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let prefix = (wire.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&prefix).await;
                    let _ = stream.write_all(&wire).await;
                }
            });
        }
    });

    let target = parse_target("https://truncated.local").unwrap();
    let mut only = HashSet::new();
    only.insert(ProbeKind::Dns);
    let opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only),
        custom_dns_resolvers: Some(vec![("local-tc".to_string(), addr)]),
        ..CheckOptions::default()
    };

    let report = run_check(&target, &opts).await;
    assert_eq!(report.dns.status, ProbeStatus::Ok);
    let dns = report.dns.data.expect("dns data");
    assert!(
        dns.resolvers[0]
            .records
            .iter()
            .any(|r| r.record_type == "TXT" && r.value == "tcp-fallback-ok")
    );
}

#[tokio::test]
async fn http_methods_body_assertions_no_follow_and_ssrf_guard() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let method = req.method().as_str().to_string();
                    let path = req.uri().path().to_string();
                    let body_bytes = req
                        .into_body()
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();
                    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

                    if path == "/redirect" {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", "http://169.254.169.254/latest/meta-data/")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }

                    if method == "HEAD" {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("x-method", "HEAD")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }

                    let payload = format!(
                        r#"{{"method":"{method}","echo":{},"ok":true}}"#,
                        serde_json::to_string(&body_str).unwrap()
                    );
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(payload)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 1. POST with JSON body + body_contains + body_regex + json_path_eq assertions
    let target = parse_target(&format!("http://{addr}/api")).unwrap();
    let mut only_http = HashSet::new();
    only_http.insert(ProbeKind::Http);
    let opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only_http.clone()),
        http_method: HttpMethod::Post,
        http_body: Some("hello-prowler".to_string()),
        ..CheckOptions::default()
    };
    let mut report = run_check(&target, &opts).await;
    assert_eq!(report.http.status, ProbeStatus::Ok);
    assert_eq!(
        report.http.data.as_ref().unwrap().method.as_deref(),
        Some("POST")
    );
    let rules = TargetAssertions {
        expected_status: Some(200),
        body_contains: Some("hello-prowler".to_string()),
        body_regex: Some(r#""method"\s*:\s*"POST""#.to_string()),
        json_path_eq: BTreeMap::from([
            ("$.method".to_string(), "POST".to_string()),
            ("$.echo".to_string(), "hello-prowler".to_string()),
            ("$.ok".to_string(), "true".to_string()),
        ]),
        ..TargetAssertions::default()
    };
    apply_assertions(&mut report, &rules);
    assert!(report.passed, "assertions: {:?}", report.assertions);

    // 2. HEAD request completes cleanly without hanging
    let head_opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only_http.clone()),
        http_method: HttpMethod::Head,
        ..CheckOptions::default()
    };
    let head_report = run_check(&target, &head_opts).await;
    assert_eq!(head_report.http.status, ProbeStatus::Ok);
    assert_eq!(head_report.http.data.as_ref().unwrap().final_status, 200);

    // 3. follow_redirects = false stops at 302 without following to 169.254.169.254
    let redir_target = parse_target(&format!("http://{addr}/redirect")).unwrap();
    let no_follow_opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only_http.clone()),
        follow_redirects: false,
        ..CheckOptions::default()
    };
    let no_follow_report = run_check(&redir_target, &no_follow_opts).await;
    assert_eq!(no_follow_report.http.status, ProbeStatus::Ok);
    assert_eq!(
        no_follow_report.http.data.as_ref().unwrap().final_status,
        302
    );
    assert_eq!(no_follow_report.http.data.as_ref().unwrap().hops.len(), 1);

    // 4. block_private_ips = true blocks direct loopback connection with ssrf_blocked
    let ssrf_opts = CheckOptions {
        timeout: Duration::from_secs(2),
        only_probes: Some(only_http),
        block_private_ips: true,
        ..CheckOptions::default()
    };
    let ssrf_report = run_check(&target, &ssrf_opts).await;
    assert_eq!(ssrf_report.http.status, ProbeStatus::Error);
    assert_eq!(
        ssrf_report.http.error.as_ref().unwrap().code,
        "ssrf_blocked"
    );
    assert!(!ssrf_report.passed);
}
