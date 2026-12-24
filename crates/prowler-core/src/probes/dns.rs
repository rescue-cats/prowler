use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_resolver::system_conf::read_system_conf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::report::{
    DnsRecord, DnsReport, ProbeError, ProbeResult, ResolverDrift, ResolverResult, SoaSerialResult,
    ZoneHealthReport,
};

const RECORD_TYPES: [RecordType; 7] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::NS,
    RecordType::MX,
    RecordType::TXT,
    RecordType::CAA,
];

const PUBLIC_RESOLVERS: [(&str, &str); 3] = [
    ("1.1.1.1", "1.1.1.1:53"),
    ("8.8.8.8", "8.8.8.8:53"),
    ("9.9.9.9", "9.9.9.9:53"),
];

struct DiscoveredZone {
    apex: Name,
    apex_ns: Vec<String>,
    ns_addrs: Vec<(String, SocketAddr)>,
}

#[derive(Debug, Clone)]
pub struct DnsProbeConfig {
    pub timeout: Duration,
    pub include_system_dns: bool,
    pub include_public_dns: bool,
    pub custom_resolvers: Option<Vec<(String, SocketAddr)>>,
}

pub async fn run_dns_probe(host: &str, cfg: &DnsProbeConfig) -> ProbeResult<DnsReport> {
    let started = Instant::now();

    if IpAddr::from_str(host).is_ok() {
        return ProbeResult::skipped();
    }

    let query_name = match Name::from_ascii(host) {
        Ok(mut n) => {
            n.set_fqdn(true);
            n
        }
        Err(err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "invalid_hostname",
                err.to_string(),
            );
        }
    };

    let mut targets: Vec<(String, SocketAddr, bool)> = Vec::new();
    let mut auth_zone: Option<DiscoveredZone> = None;
    let mut secondary_auth_ns: Vec<(String, SocketAddr)> = Vec::new();

    if let Some(custom) = &cfg.custom_resolvers {
        for (name, addr) in custom {
            targets.push((name.clone(), *addr, true));
        }
    } else {
        if cfg.include_system_dns
            && let Some(sys_addr) = system_resolver_addr()
        {
            targets.push(("system".to_string(), sys_addr, true));
        }

        if cfg.include_public_dns {
            for (name, addr_str) in PUBLIC_RESOLVERS {
                if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                    targets.push((name.to_string(), addr, true));
                }
            }
        }

        if let Some(zone) =
            discover_authoritative_zone(&query_name, cfg.include_system_dns, cfg.timeout).await
        {
            if let Some((auth_name, auth_addr)) = zone.ns_addrs.first() {
                targets.push((format!("authoritative:{auth_name}"), *auth_addr, false));
            }
            if zone.ns_addrs.len() > 1 {
                secondary_auth_ns = zone.ns_addrs[1..].to_vec();
            }
            auth_zone = Some(zone);
        }
    }

    if targets.is_empty() {
        return ProbeResult::error(
            started.elapsed().as_micros() as u64,
            "no_resolvers",
            "no DNS resolvers available",
        );
    }

    let mut handles = Vec::with_capacity(targets.len());
    for (name, addr, rd) in targets {
        let qname = query_name.clone();
        let per_timeout = cfg.timeout;
        handles.push(tokio::spawn(async move {
            query_resolver_all_types(&name, addr, &qname, rd, per_timeout).await
        }));
    }

    // Run SOA serial sync + _dmarc lookup in parallel with standard DNS queries
    let include_system_dns = cfg.include_system_dns;
    let zone_fut = async {
        if let Some(zone) = auth_zone {
            Some(
                collect_zone_health(
                    &zone.apex,
                    zone.apex_ns,
                    &zone.ns_addrs,
                    include_system_dns,
                    cfg.timeout,
                )
                .await,
            )
        } else {
            None
        }
    };

    let (resolver_pairs, mut zone_health) = tokio::join!(
        async {
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(pair) = handle.await {
                    out.push(pair);
                }
            }
            out
        },
        zone_fut
    );

    let mut resolvers = Vec::with_capacity(resolver_pairs.len());
    let mut failed_types = Vec::with_capacity(resolver_pairs.len());
    for (res, failed) in resolver_pairs {
        resolvers.push(res);
        failed_types.push(failed);
    }

    if let Some(zh) = &mut zone_health {
        zh.spf_records = extract_spf_records(&resolvers);
    }

    let mut drift = compute_resolver_drift_with_failures(&resolvers, &failed_types);

    // Conditional forensic fan-out: only query secondary authoritative NS for full
    // records when SOA serials diverge, primary NS failed/lame, or drift was detected.
    if !secondary_auth_ns.is_empty()
        && should_fanout_authoritative(&resolvers, zone_health.as_ref(), !drift.is_empty())
    {
        let mut fanout_handles = Vec::with_capacity(secondary_auth_ns.len());
        for (ns_name, addr) in secondary_auth_ns {
            let label = format!("authoritative:{ns_name}");
            let qname = query_name.clone();
            let per_timeout = cfg.timeout;
            fanout_handles.push(tokio::spawn(async move {
                query_resolver_all_types(&label, addr, &qname, false, per_timeout).await
            }));
        }
        for handle in fanout_handles {
            if let Ok((res, failed)) = handle.await {
                resolvers.push(res);
                failed_types.push(failed);
            }
        }
        if let Some(zh) = &mut zone_health {
            zh.spf_records = extract_spf_records(&resolvers);
        }
        drift = compute_resolver_drift_with_failures(&resolvers, &failed_types);
    }

    let has_drift = !drift.is_empty();
    let any_ok = resolvers.iter().any(|r| r.error.is_none());
    let elapsed_us = started.elapsed().as_micros() as u64;

    if !any_ok {
        let msg = resolvers
            .first()
            .and_then(|r| r.error.as_ref().map(|e| e.message.clone()))
            .unwrap_or_else(|| "all DNS resolvers failed".to_string());
        return ProbeResult::error(elapsed_us, "dns_failed", msg);
    }

    ProbeResult::ok(
        elapsed_us,
        DnsReport {
            resolvers,
            drift,
            has_drift,
            zone_health,
        },
    )
}

pub fn extract_primary_ips(dns: &ProbeResult<DnsReport>) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let Some(report) = dns.data.as_ref() else {
        return (None, None);
    };
    let mut v4 = None;
    let mut v6 = None;
    for resolver in &report.resolvers {
        if resolver.error.is_some() {
            continue;
        }
        for rec in &resolver.records {
            if v4.is_none()
                && rec.record_type == "A"
                && let Ok(ip) = Ipv4Addr::from_str(&rec.value)
            {
                v4 = Some(ip);
            }
            if v6.is_none()
                && rec.record_type == "AAAA"
                && let Ok(ip) = Ipv6Addr::from_str(&rec.value)
            {
                v6 = Some(ip);
            }
        }
        if v4.is_some() && v6.is_some() {
            break;
        }
    }
    (v4, v6)
}

pub fn extract_primary_ip(dns: &ProbeResult<DnsReport>) -> Option<IpAddr> {
    let (v4, v6) = extract_primary_ips(dns);
    v4.map(IpAddr::V4).or_else(|| v6.map(IpAddr::V6))
}

fn system_resolver_addr() -> Option<SocketAddr> {
    let (cfg, _) = read_system_conf().ok()?;
    cfg.name_servers().first().map(|ns| {
        let port = ns.connections.first().map_or(53, |c| c.port);
        SocketAddr::new(ns.ip, port)
    })
}

fn bootstrap_resolver_addr(include_system_dns: bool) -> Option<SocketAddr> {
    if include_system_dns && let Some(sys) = system_resolver_addr() {
        return Some(sys);
    }
    "1.1.1.1:53".parse::<SocketAddr>().ok()
}

async fn discover_authoritative_zone(
    name: &Name,
    include_system_dns: bool,
    per_timeout: Duration,
) -> Option<DiscoveredZone> {
    let bootstrap = bootstrap_resolver_addr(include_system_dns)?;

    let mut current = name.clone();
    let (apex, ns_hosts) = loop {
        if let Ok(msg) = udp_query(bootstrap, &current, RecordType::NS, true, per_timeout).await {
            let mut found: Vec<Name> = msg
                .answers
                .iter()
                .filter_map(|r| match &r.data {
                    RData::NS(ns) => Some(ns.0.clone()),
                    _ => None,
                })
                .collect();
            found.sort();
            found.dedup();
            if !found.is_empty() {
                break (current, found);
            }
        }
        if current.num_labels() <= 2 {
            return None;
        }
        current = current.base_name();
    };

    let mut apex_ns: Vec<String> = ns_hosts
        .iter()
        .map(|n| n.to_ascii().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    apex_ns.sort();
    apex_ns.dedup();

    let mut handles = Vec::new();
    for ns_host in ns_hosts.into_iter().take(4) {
        handles.push(tokio::spawn(async move {
            let msg = udp_query(bootstrap, &ns_host, RecordType::A, true, per_timeout)
                .await
                .ok()?;
            let ip = msg.answers.iter().find_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                _ => None,
            })?;
            Some((
                ns_host.to_ascii().trim_end_matches('.').to_string(),
                SocketAddr::new(ip, 53),
            ))
        }));
    }

    let mut resolved = Vec::new();
    for h in handles {
        if let Ok(Some(pair)) = h.await {
            resolved.push(pair);
        }
    }

    if resolved.is_empty() {
        None
    } else {
        Some(DiscoveredZone {
            apex,
            apex_ns,
            ns_addrs: resolved,
        })
    }
}

async fn collect_zone_health(
    apex: &Name,
    apex_ns: Vec<String>,
    ns_list: &[(String, SocketAddr)],
    include_system_dns: bool,
    per_timeout: Duration,
) -> ZoneHealthReport {
    let apex_str = apex.to_ascii().trim_end_matches('.').to_string();
    let mut soa_handles = Vec::with_capacity(ns_list.len());
    for (ns_name, addr) in ns_list {
        let qname = apex.clone();
        let ns_name = ns_name.clone();
        let addr = *addr;
        soa_handles.push(tokio::spawn(async move {
            let soa_start = Instant::now();
            match udp_query(addr, &qname, RecordType::SOA, false, per_timeout).await {
                Ok(msg) => {
                    let duration_us = soa_start.elapsed().as_micros() as u64;
                    let serial = msg.answers.iter().find_map(|r| match &r.data {
                        RData::SOA(soa) => Some(soa.serial),
                        _ => None,
                    });
                    SoaSerialResult {
                        nameserver: ns_name,
                        server_ip: addr.ip().to_string(),
                        serial,
                        authoritative_aa: Some(msg.metadata.authoritative),
                        duration_us: Some(duration_us),
                        error: if serial.is_none() {
                            Some("no SOA record in answer".to_string())
                        } else {
                            None
                        },
                    }
                }
                Err(err) => SoaSerialResult {
                    nameserver: ns_name,
                    server_ip: addr.ip().to_string(),
                    serial: None,
                    authoritative_aa: None,
                    duration_us: Some(soa_start.elapsed().as_micros() as u64),
                    error: Some(err.message),
                },
            }
        }));
    }

    let dmarc_fut = async {
        let bootstrap = bootstrap_resolver_addr(include_system_dns)?;
        let dmarc_name = Name::from_ascii(format!("_dmarc.{apex_str}.")).ok()?;
        let msg = udp_query(bootstrap, &dmarc_name, RecordType::TXT, true, per_timeout)
            .await
            .ok()?;
        msg.answers.iter().find_map(|r| match &r.data {
            RData::TXT(txt) => {
                let val = txt
                    .txt_data
                    .iter()
                    .map(|b| String::from_utf8_lossy(b))
                    .collect::<Vec<_>>()
                    .join("");
                val.to_ascii_lowercase()
                    .starts_with("v=dmarc1")
                    .then_some(val)
            }
            _ => None,
        })
    };

    let (soa_serials, dmarc_record) = tokio::join!(
        async {
            let mut out = Vec::with_capacity(soa_handles.len());
            for h in soa_handles {
                if let Ok(res) = h.await {
                    out.push(res);
                }
            }
            out
        },
        dmarc_fut
    );

    let soa_in_sync = check_soa_in_sync(&soa_serials);
    let dmarc_policy = dmarc_record.as_deref().and_then(parse_dmarc_policy);

    ZoneHealthReport {
        zone_apex: Some(apex_str),
        apex_ns,
        soa_serials,
        soa_in_sync,
        spf_records: Vec::new(),
        dmarc_record,
        dmarc_policy,
    }
}

/// Returns `true` when full record queries should fan out to secondary authoritative
/// nameservers (forensic mode): SOA serial mismatch, any secondary SOA failure/lame
/// delegation, primary authoritative NS failure/lame delegation, or resolver drift.
pub fn should_fanout_authoritative(
    resolvers: &[ResolverResult],
    zone_health: Option<&ZoneHealthReport>,
    has_drift: bool,
) -> bool {
    if has_drift {
        return true;
    }
    if let Some(zh) = zone_health
        && (!zh.soa_in_sync
            || zh
                .soa_serials
                .iter()
                .any(|s| s.error.is_some() || s.authoritative_aa == Some(false)))
    {
        return true;
    }
    resolvers.iter().any(|r| {
        is_authoritative_resolver(r)
            && (r.error.is_some()
                || !r.rcode.eq_ignore_ascii_case("NOERROR")
                || r.authoritative_aa == Some(false))
    })
}

pub fn check_soa_in_sync(serials: &[SoaSerialResult]) -> bool {
    let distinct: BTreeSet<u32> = serials.iter().filter_map(|s| s.serial).collect();
    distinct.len() <= 1
}

pub fn parse_dmarc_policy(record: &str) -> Option<String> {
    for part in record.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("p")
        {
            let policy = v.trim().to_ascii_lowercase();
            if !policy.is_empty() {
                return Some(policy);
            }
        }
    }
    None
}

fn extract_spf_records(resolvers: &[ResolverResult]) -> Vec<String> {
    let primary = resolvers
        .iter()
        .find(|r| r.name == "system" && r.error.is_none())
        .or_else(|| resolvers.iter().find(|r| r.error.is_none()));
    let Some(res) = primary else {
        return Vec::new();
    };
    res.records
        .iter()
        .filter(|r| {
            r.record_type == "TXT" && r.value.trim().to_ascii_lowercase().starts_with("v=spf1")
        })
        .map(|r| r.value.clone())
        .collect()
}

async fn query_resolver_all_types(
    name: &str,
    server: SocketAddr,
    qname: &Name,
    recursion_desired: bool,
    per_timeout: Duration,
) -> (ResolverResult, BTreeSet<String>) {
    let started = Instant::now();
    let mut handles = Vec::with_capacity(RECORD_TYPES.len());

    for rtype in RECORD_TYPES {
        let q = qname.clone();
        handles.push((
            rtype,
            tokio::spawn(async move {
                udp_query_with_retry(server, &q, rtype, recursion_desired, per_timeout).await
            }),
        ));
    }

    let mut records = Vec::new();
    let mut failed_types = BTreeSet::new();
    let mut dnssec_ad = false;
    let mut authoritative_aa: Option<bool> = None;
    let mut rcode = String::new();
    let mut first_error: Option<ProbeError> = None;
    let mut succeeded = 0usize;

    for (rtype, handle) in handles {
        match handle.await {
            Ok(Ok(msg)) => {
                succeeded += 1;
                let code_str = format!("{:?}", msg.metadata.response_code).to_ascii_uppercase();
                if rcode.is_empty() || code_str != "NOERROR" {
                    rcode = code_str.clone();
                }
                if msg.metadata.authentic_data {
                    dnssec_ad = true;
                }
                if !recursion_desired {
                    authoritative_aa =
                        Some(authoritative_aa.unwrap_or(false) || msg.metadata.authoritative);
                }
                if code_str != "NOERROR" && msg.answers.is_empty() {
                    failed_types.insert(rtype.to_string());
                }
                for ans in &msg.answers {
                    if matches!(ans.record_type(), RecordType::RRSIG | RecordType::OPT) {
                        continue;
                    }
                    records.push(DnsRecord {
                        record_type: ans.record_type().to_string(),
                        value: format_rdata(&ans.data),
                        ttl: ans.ttl,
                    });
                }
            }
            Ok(Err(err)) => {
                failed_types.insert(rtype.to_string());
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
            Err(join_err) => {
                failed_types.insert(rtype.to_string());
                if first_error.is_none() {
                    first_error = Some(ProbeError {
                        code: "task_error".to_string(),
                        message: join_err.to_string(),
                    });
                }
            }
        }
    }

    records.sort_by(|a, b| {
        a.record_type
            .cmp(&b.record_type)
            .then_with(|| a.value.cmp(&b.value))
    });
    records.dedup_by(|a, b| a.record_type == b.record_type && a.value == b.value);

    let dnssec_validation_failed = if recursion_desired && rcode.eq_ignore_ascii_case("SERVFAIL") {
        match udp_query_with_flags(server, qname, RecordType::A, true, true, per_timeout).await {
            Ok(cd_msg) => {
                let cd_code = format!("{:?}", cd_msg.metadata.response_code).to_ascii_uppercase();
                Some(cd_code != "SERVFAIL")
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let result = ResolverResult {
        name: name.to_string(),
        server_ip: server.ip().to_string(),
        duration_us: started.elapsed().as_micros() as u64,
        rcode: if rcode.is_empty() {
            "ERROR".to_string()
        } else {
            rcode
        },
        dnssec_ad,
        authoritative_aa,
        dnssec_validation_failed,
        records,
        error: if succeeded == 0 { first_error } else { None },
    };

    (result, failed_types)
}

async fn udp_query_with_retry(
    server: SocketAddr,
    name: &Name,
    rtype: RecordType,
    recursion_desired: bool,
    per_timeout: Duration,
) -> Result<Message, ProbeError> {
    match udp_query(server, name, rtype, recursion_desired, per_timeout).await {
        Ok(msg) => Ok(msg),
        Err(_) => {
            tokio::time::sleep(Duration::from_millis(150)).await;
            udp_query(server, name, rtype, recursion_desired, per_timeout).await
        }
    }
}

async fn udp_query(
    server: SocketAddr,
    name: &Name,
    rtype: RecordType,
    recursion_desired: bool,
    per_timeout: Duration,
) -> Result<Message, ProbeError> {
    udp_query_with_flags(server, name, rtype, recursion_desired, false, per_timeout).await
}

async fn udp_query_with_flags(
    server: SocketAddr,
    name: &Name,
    rtype: RecordType,
    recursion_desired: bool,
    checking_disabled: bool,
    per_timeout: Duration,
) -> Result<Message, ProbeError> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let socket = UdpSocket::bind(bind_addr).await.map_err(|e| ProbeError {
        code: "socket_bind_failed".to_string(),
        message: e.to_string(),
    })?;

    let tx_id: u16 = (Instant::now().elapsed().subsec_nanos() as u16) ^ u16::from(rtype);
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = recursion_desired;
    msg.metadata.checking_disabled = checking_disabled;
    msg.add_query(Query::query(name.clone(), rtype));

    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    edns.set_dnssec_ok(true);
    msg.set_edns(edns);

    let wire = msg.to_vec().map_err(|e| ProbeError {
        code: "dns_encode_failed".to_string(),
        message: e.to_string(),
    })?;

    let fut = async {
        socket
            .send_to(&wire, server)
            .await
            .map_err(|e| ProbeError {
                code: "dns_send_failed".to_string(),
                message: e.to_string(),
            })?;

        let mut buf = vec![0u8; 4096];
        let (len, _) = socket.recv_from(&mut buf).await.map_err(|e| ProbeError {
            code: "dns_recv_failed".to_string(),
            message: e.to_string(),
        })?;

        let resp = Message::from_vec(&buf[..len]).map_err(|e| ProbeError {
            code: "dns_decode_failed".to_string(),
            message: e.to_string(),
        })?;

        if resp.metadata.truncation {
            return tcp_query(server, &wire, per_timeout).await;
        }

        Ok(resp)
    };

    timeout(per_timeout, fut).await.map_err(|_| ProbeError {
        code: "timeout".to_string(),
        message: format!("DNS query to {server} timed out"),
    })?
}

async fn tcp_query(
    server: SocketAddr,
    wire: &[u8],
    per_timeout: Duration,
) -> Result<Message, ProbeError> {
    let fut = async {
        let mut stream = TcpStream::connect(server).await.map_err(|e| ProbeError {
            code: "dns_tcp_connect_failed".to_string(),
            message: e.to_string(),
        })?;

        let len_prefix = (wire.len() as u16).to_be_bytes();
        stream
            .write_all(&len_prefix)
            .await
            .map_err(|e| ProbeError {
                code: "dns_tcp_write_failed".to_string(),
                message: e.to_string(),
            })?;
        stream.write_all(wire).await.map_err(|e| ProbeError {
            code: "dns_tcp_write_failed".to_string(),
            message: e.to_string(),
        })?;

        let mut resp_len_buf = [0u8; 2];
        stream
            .read_exact(&mut resp_len_buf)
            .await
            .map_err(|e| ProbeError {
                code: "dns_tcp_read_failed".to_string(),
                message: e.to_string(),
            })?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp_buf)
            .await
            .map_err(|e| ProbeError {
                code: "dns_tcp_read_failed".to_string(),
                message: e.to_string(),
            })?;

        Message::from_vec(&resp_buf).map_err(|e| ProbeError {
            code: "dns_decode_failed".to_string(),
            message: e.to_string(),
        })
    };

    timeout(per_timeout, fut).await.map_err(|_| ProbeError {
        code: "timeout".to_string(),
        message: format!("DNS TCP fallback query to {server} timed out"),
    })?
}

fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::CNAME(v) => v.0.to_ascii(),
        RData::NS(v) => v.0.to_ascii(),
        RData::MX(mx) => format!("{} {}", mx.preference, mx.exchange.to_ascii()),
        RData::TXT(txt) => txt
            .txt_data
            .iter()
            .map(|b| String::from_utf8_lossy(b))
            .collect::<Vec<_>>()
            .join(""),
        other => other.to_string(),
    }
}

fn normalize_record_value(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_authoritative_resolver(res: &ResolverResult) -> bool {
    res.name.starts_with("authoritative:")
}

fn resolver_has_cname(res: &ResolverResult) -> bool {
    res.rcode.eq_ignore_ascii_case("NOERROR")
        && res
            .records
            .iter()
            .any(|r| r.record_type.eq_ignore_ascii_case("CNAME"))
}

fn is_authoritative_cname_prefix_match(by_resolver: &BTreeMap<String, Vec<String>>) -> bool {
    let mut recursive_sets: BTreeSet<&Vec<String>> = BTreeSet::new();
    let mut auth_sets: Vec<&Vec<String>> = Vec::new();

    for (name, vals) in by_resolver {
        if name.starts_with("authoritative:") {
            auth_sets.push(vals);
        } else {
            recursive_sets.insert(vals);
        }
    }

    if recursive_sets.len() != 1 || auth_sets.is_empty() {
        return false;
    }

    let Some(recursive_chain) = recursive_sets.into_iter().next() else {
        return false;
    };

    auth_sets.into_iter().all(|auth_vals| {
        !auth_vals.is_empty() && auth_vals.iter().all(|v| recursive_chain.contains(v))
    })
}

pub fn compute_resolver_drift(resolvers: &[ResolverResult]) -> Vec<ResolverDrift> {
    let empty_failures = vec![BTreeSet::new(); resolvers.len()];
    compute_resolver_drift_with_failures(resolvers, &empty_failures)
}

pub fn compute_resolver_drift_with_failures(
    resolvers: &[ResolverResult],
    failed_types: &[BTreeSet<String>],
) -> Vec<ResolverDrift> {
    let ok_resolvers: Vec<(usize, &ResolverResult)> = resolvers
        .iter()
        .enumerate()
        .filter(|(_, r)| r.error.is_none())
        .collect();
    if ok_resolvers.len() < 2 {
        return Vec::new();
    }

    let mut all_types: BTreeSet<String> = BTreeSet::new();
    for (_, res) in &ok_resolvers {
        for rec in &res.records {
            if rec.record_type.eq_ignore_ascii_case("RRSIG") {
                continue;
            }
            all_types.insert(rec.record_type.clone());
        }
    }

    let mut drifts = Vec::new();
    for rtype in all_types {
        let mut by_resolver: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut distinct_sets: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut valid_count = 0usize;

        for (idx, res) in &ok_resolvers {
            // Exclude resolvers whose sub-query for this record type failed/timed out
            if failed_types
                .get(*idx)
                .is_some_and(|set| set.contains(&rtype))
            {
                continue;
            }
            let mut vals: Vec<String> = res
                .records
                .iter()
                .filter(|r| r.record_type == rtype)
                .map(|r| normalize_record_value(&r.value))
                .collect();
            // Also exclude resolvers that returned a non-NOERROR RCODE with empty answers
            if vals.is_empty() && !res.rcode.eq_ignore_ascii_case("NOERROR") {
                continue;
            }
            // Non-recursive authoritative nameservers queried with RD=0 return only the
            // first-hop CNAME (and empty A/AAAA) when delegating to an external zone.
            if vals.is_empty()
                && (rtype.eq_ignore_ascii_case("A") || rtype.eq_ignore_ascii_case("AAAA"))
                && is_authoritative_resolver(res)
                && resolver_has_cname(res)
            {
                continue;
            }
            vals.sort();
            vals.dedup();
            valid_count += 1;
            distinct_sets.insert(vals.clone());
            by_resolver.insert(res.name.clone(), vals);
        }

        if valid_count >= 2 && distinct_sets.len() > 1 {
            if rtype.eq_ignore_ascii_case("CNAME")
                && is_authoritative_cname_prefix_match(&by_resolver)
            {
                continue;
            }
            drifts.push(ResolverDrift {
                record_type: rtype,
                differences: by_resolver,
            });
        }
    }

    drifts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver_with(name: &str, records: Vec<(&str, &str)>) -> ResolverResult {
        ResolverResult {
            name: name.to_string(),
            server_ip: "127.0.0.1".to_string(),
            duration_us: 100,
            rcode: "NOERROR".to_string(),
            dnssec_ad: false,
            authoritative_aa: None,
            dnssec_validation_failed: None,
            records: records
                .into_iter()
                .map(|(t, v)| DnsRecord {
                    record_type: t.to_string(),
                    value: v.to_string(),
                    ttl: 300,
                })
                .collect(),
            error: None,
        }
    }

    #[test]
    fn no_drift_when_case_or_trailing_dot_differs() {
        let r1 = resolver_with("system", vec![("CNAME", "CDN.Example.COM.")]);
        let r2 = resolver_with("1.1.1.1", vec![("CNAME", "cdn.example.com")]);
        assert!(compute_resolver_drift(&[r1, r2]).is_empty());
    }

    #[test]
    fn ignores_rrsig_differences_in_drift() {
        let r1 = resolver_with(
            "system",
            vec![("A", "93.184.216.34"), ("RRSIG", "sig-resolver-1")],
        );
        let r2 = resolver_with("1.1.1.1", vec![("A", "93.184.216.34")]);
        assert!(compute_resolver_drift(&[r1, r2]).is_empty());
    }

    #[test]
    fn detects_drift_when_answers_differ() {
        let r1 = resolver_with("system", vec![("A", "93.184.216.34")]);
        let r2 = resolver_with("1.1.1.1", vec![("A", "93.184.216.99")]);
        let drift = compute_resolver_drift(&[r1, r2]);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].record_type, "A");
        assert_eq!(drift[0].differences["system"], vec!["93.184.216.34"]);
        assert_eq!(drift[0].differences["1.1.1.1"], vec!["93.184.216.99"]);
    }

    #[test]
    fn parses_dmarc_policy_and_checks_soa_sync() {
        assert_eq!(
            parse_dmarc_policy("v=DMARC1; p=reject; rua=mailto:sec@example.com").as_deref(),
            Some("reject")
        );
        assert_eq!(
            parse_dmarc_policy("v=DMARC1; p=None;").as_deref(),
            Some("none")
        );
        assert!(check_soa_in_sync(&[
            SoaSerialResult {
                nameserver: "ns1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                serial: Some(2026121401),
                authoritative_aa: Some(true),
                duration_us: Some(10_000),
                error: None,
            },
            SoaSerialResult {
                nameserver: "ns2".to_string(),
                server_ip: "1.1.1.2".to_string(),
                serial: Some(2026121401),
                authoritative_aa: Some(true),
                duration_us: Some(12_000),
                error: None,
            },
        ]));
        assert!(!check_soa_in_sync(&[
            SoaSerialResult {
                nameserver: "ns1".to_string(),
                server_ip: "1.1.1.1".to_string(),
                serial: Some(2026121401),
                authoritative_aa: Some(true),
                duration_us: Some(10_000),
                error: None,
            },
            SoaSerialResult {
                nameserver: "ns2".to_string(),
                server_ip: "1.1.1.2".to_string(),
                serial: Some(2026121402),
                authoritative_aa: Some(true),
                duration_us: Some(12_000),
                error: None,
            },
        ]));
    }

    #[test]
    fn conditional_authoritative_fanout_triggers_only_when_degraded() {
        let healthy_resolvers = vec![
            resolver_with("1.1.1.1", vec![("A", "93.184.216.34")]),
            ResolverResult {
                authoritative_aa: Some(true),
                ..resolver_with(
                    "authoritative:ns1.example.com",
                    vec![("A", "93.184.216.34")],
                )
            },
        ];
        let healthy_zh = ZoneHealthReport {
            zone_apex: Some("example.com".to_string()),
            apex_ns: vec!["ns1.example.com".to_string(), "ns2.example.com".to_string()],
            soa_serials: vec![
                SoaSerialResult {
                    nameserver: "ns1.example.com".to_string(),
                    server_ip: "198.51.100.1".to_string(),
                    serial: Some(2026122401),
                    authoritative_aa: Some(true),
                    duration_us: Some(10_000),
                    error: None,
                },
                SoaSerialResult {
                    nameserver: "ns2.example.com".to_string(),
                    server_ip: "198.51.100.2".to_string(),
                    serial: Some(2026122401),
                    authoritative_aa: Some(true),
                    duration_us: Some(14_000),
                    error: None,
                },
            ],
            soa_in_sync: true,
            spf_records: Vec::new(),
            dmarc_record: None,
            dmarc_policy: None,
        };

        // Healthy routine run: no fan-out
        assert!(!should_fanout_authoritative(
            &healthy_resolvers,
            Some(&healthy_zh),
            false
        ));

        // Drift detected: fan-out
        assert!(should_fanout_authoritative(
            &healthy_resolvers,
            Some(&healthy_zh),
            true
        ));

        // SOA out of sync: fan-out
        let mut skew_zh = healthy_zh.clone();
        skew_zh.soa_in_sync = false;
        assert!(should_fanout_authoritative(
            &healthy_resolvers,
            Some(&skew_zh),
            false
        ));

        // Secondary NS lame delegation: fan-out
        let mut lame_zh = healthy_zh.clone();
        lame_zh.soa_serials[1].authoritative_aa = Some(false);
        assert!(should_fanout_authoritative(
            &healthy_resolvers,
            Some(&lame_zh),
            false
        ));

        // Primary NS failure: fan-out (fallback to secondary NS)
        let mut failed_primary = healthy_resolvers.clone();
        failed_primary[1].rcode = "SERVFAIL".to_string();
        assert!(should_fanout_authoritative(
            &failed_primary,
            Some(&healthy_zh),
            false
        ));
    }

    #[test]
    fn excludes_failed_subquery_from_drift_calculation() {
        let r1 = resolver_with(
            "1.1.1.1",
            vec![("A", "93.184.216.34"), ("TXT", "v=spf1 -all")],
        );
        let r2 = resolver_with(
            "8.8.8.8",
            vec![("A", "93.184.216.34"), ("TXT", "v=spf1 -all")],
        );
        // r3 had a transient UDP timeout on TXT sub-query (empty TXT, but A succeeded)
        let r3 = resolver_with("9.9.9.9", vec![("A", "93.184.216.34")]);

        let failed = vec![
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from(["TXT".to_string()]),
        ];

        let drift = compute_resolver_drift_with_failures(&[r1, r2, r3], &failed);
        assert!(
            drift.is_empty(),
            "failed TXT sub-query must not cause false drift"
        );
    }

    #[test]
    fn no_drift_for_authoritative_external_cname_delegation() {
        let r1 = resolver_with(
            "1.1.1.1",
            vec![
                ("CNAME", "www.example.com.edgekey.net."),
                ("CNAME", "e83882.dscb.akamaiedge.net."),
                ("A", "2.18.20.71"),
                ("AAAA", "2600:1419:4e00:5::17db:43c8"),
            ],
        );
        let r2 = resolver_with(
            "8.8.8.8",
            vec![
                ("CNAME", "www.example.com.edgekey.net."),
                ("CNAME", "e83882.dscb.akamaiedge.net."),
                ("A", "2.18.20.71"),
                ("AAAA", "2600:1419:4e00:5::17db:43c8"),
            ],
        );
        // Non-recursive authoritative NS only returns the first-hop CNAME and no A/AAAA
        let auth = resolver_with(
            "authoritative:ns1.example.com",
            vec![("CNAME", "www.example.com.edgekey.net.")],
        );

        let drift = compute_resolver_drift(&[r1, r2, auth]);
        assert!(
            drift.is_empty(),
            "authoritative external CNAME delegation must not cause false drift: {drift:?}"
        );
    }

    #[test]
    fn excludes_authoritative_empty_a_on_cname_when_recursive_geodns_differs() {
        let r1 = resolver_with(
            "1.1.1.1",
            vec![
                ("CNAME", "www.example.com.edgekey.net."),
                ("CNAME", "e83882.dscb.akamaiedge.net."),
                ("A", "95.100.156.166"),
            ],
        );
        let r2 = resolver_with(
            "8.8.8.8",
            vec![
                ("CNAME", "www.example.com.edgekey.net."),
                ("CNAME", "e83882.dscb.akamaiedge.net."),
                ("A", "2.18.20.71"),
            ],
        );
        let auth = resolver_with(
            "authoritative:ns1.example.com",
            vec![("CNAME", "www.example.com.edgekey.net.")],
        );

        let drift = compute_resolver_drift(&[r1, r2, auth]);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].record_type, "A");
        assert!(
            !drift[0]
                .differences
                .contains_key("authoritative:ns1.example.com")
        );
        assert_eq!(drift[0].differences.len(), 2);
    }

    #[test]
    fn detects_real_cname_drift_when_authoritative_disagrees_with_recursive() {
        let r1 = resolver_with(
            "1.1.1.1",
            vec![
                ("CNAME", "old.cdn.net."),
                ("CNAME", "edge.old.cdn.net."),
                ("A", "1.2.3.4"),
            ],
        );
        let r2 = resolver_with(
            "8.8.8.8",
            vec![
                ("CNAME", "old.cdn.net."),
                ("CNAME", "edge.old.cdn.net."),
                ("A", "1.2.3.4"),
            ],
        );
        let auth = resolver_with(
            "authoritative:ns1.example.com",
            vec![("CNAME", "new.cdn.net.")],
        );

        let drift = compute_resolver_drift(&[r1, r2, auth]);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].record_type, "CNAME");
    }

    #[test]
    fn still_detects_missing_a_on_authoritative_without_cname() {
        let r1 = resolver_with("1.1.1.1", vec![("A", "1.2.3.4")]);
        let r2 = resolver_with("8.8.8.8", vec![("A", "1.2.3.4")]);
        // Authoritative has no CNAME and no A record (e.g. stale cache after deletion)
        let auth = resolver_with("authoritative:ns1.example.com", vec![]);

        let drift = compute_resolver_drift(&[r1, r2, auth]);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].record_type, "A");
        assert!(drift[0].differences["authoritative:ns1.example.com"].is_empty());
    }
}
