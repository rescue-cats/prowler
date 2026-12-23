use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_resolver::system_conf::read_system_conf;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::report::{ProbeResult, TraceHop, TraceReport};

const DEFAULT_MAX_HOPS: u8 = 30;
const BASE_UDP_PORT: u16 = 33434;

#[derive(Debug, Clone)]
pub struct TraceProbeConfig {
    pub timeout: Duration,
    pub max_hops: u8,
    pub enrich_asn_dns: bool,
}

impl Default for TraceProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(2000),
            max_hops: DEFAULT_MAX_HOPS,
            enrich_asn_dns: true,
        }
    }
}

pub async fn run_trace_probe(ip: IpAddr, cfg: &TraceProbeConfig) -> ProbeResult<TraceReport> {
    let started = Instant::now();
    let max_hops = cfg.max_hops.clamp(1, 64);
    let wait_budget = cfg.timeout.min(Duration::from_millis(2500));

    let raw_res =
        tokio::task::spawn_blocking(move || trace_linux_errqueue(ip, max_hops, wait_budget)).await;

    let mut hops = match raw_res {
        Ok(Ok(h)) => h,
        Ok(Err(msg)) => {
            return ProbeResult::error(started.elapsed().as_micros() as u64, "trace_failed", msg);
        }
        Err(join_err) => {
            return ProbeResult::error(
                started.elapsed().as_micros() as u64,
                "task_error",
                join_err.to_string(),
            );
        }
    };

    let reached = hops.iter().any(|h| h.reached_destination);
    hops = trim_trace_hops(hops);

    // Enrich hops with PTR hostnames and Team Cymru DNS ASN+Org+Country
    enrich_hops(&mut hops, cfg.enrich_asn_dns, Duration::from_millis(600)).await;

    ProbeResult::ok(
        started.elapsed().as_micros() as u64,
        TraceReport {
            target_ip: ip.to_string(),
            max_hops,
            reached,
            hops,
            classification: None,
        },
    )
}

#[cfg(target_os = "linux")]
struct OwnedFd(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct PendingHop {
    ttl: u8,
    fd: OwnedFd,
    sent_at: Instant,
    done: bool,
    hop: TraceHop,
}

#[cfg(target_os = "linux")]
fn trace_linux_errqueue(
    target_ip: IpAddr,
    max_hops: u8,
    wait_budget: Duration,
) -> Result<Vec<TraceHop>, String> {
    let mut pending: Vec<PendingHop> = Vec::with_capacity(max_hops as usize);
    let payload = b"prowler-trace";

    for ttl in 1..=max_hops {
        let port = BASE_UDP_PORT.saturating_add(u16::from(ttl));
        let (domain, ttl_level, ttl_opt, recverr_opt) = match target_ip {
            IpAddr::V4(_) => (
                libc::AF_INET,
                libc::IPPROTO_IP,
                libc::IP_TTL,
                libc::IP_RECVERR,
            ),
            IpAddr::V6(_) => (
                libc::AF_INET6,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                libc::IPV6_RECVERR,
            ),
        };

        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_UDP,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "socket() failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = OwnedFd(raw_fd);

        let ttl_val: libc::c_int = i32::from(ttl);
        let one: libc::c_int = 1;
        unsafe {
            if libc::setsockopt(
                fd.0,
                ttl_level,
                ttl_opt,
                (&raw const ttl_val).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                return Err(format!(
                    "setsockopt(TTL) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if libc::setsockopt(
                fd.0,
                ttl_level,
                recverr_opt,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) != 0
            {
                return Err(format!(
                    "setsockopt(RECVERR) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        let sent_at = Instant::now();
        let send_rc = match target_ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = port.to_be();
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                unsafe {
                    libc::sendto(
                        fd.0,
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const sa).cast(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = port.to_be();
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                unsafe {
                    libc::sendto(
                        fd.0,
                        payload.as_ptr().cast(),
                        payload.len(),
                        0,
                        (&raw const sa).cast(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };

        if send_rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("sendto() failed on TTL {ttl}: {err}"));
        }

        pending.push(PendingHop {
            ttl,
            fd,
            sent_at,
            done: false,
            hop: TraceHop {
                ttl,
                ip: None,
                hostname: None,
                asn: None,
                org: None,
                country: None,
                rtt_us: None,
                reached_destination: false,
            },
        });
    }

    let deadline = Instant::now() + wait_budget;
    let mut earliest_reached_ttl: Option<u8> = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut indices: Vec<usize> = Vec::new();

        for (idx, item) in pending.iter().enumerate() {
            if item.done {
                continue;
            }
            if let Some(reached_ttl) = earliest_reached_ttl
                && item.ttl > reached_ttl
            {
                continue;
            }
            pollfds.push(libc::pollfd {
                fd: item.fd.0,
                events: libc::POLLERR | libc::POLLIN,
                revents: 0,
            });
            indices.push(idx);
        }

        if pollfds.is_empty() {
            break;
        }

        let rem_ms = deadline.saturating_duration_since(now).as_millis().min(100) as libc::c_int;
        let ready =
            unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, rem_ms) };
        if ready <= 0 {
            continue;
        }

        for (p_idx, pfd) in pollfds.iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            let item = &mut pending[indices[p_idx]];
            if let Some((responder_ip, reached_dest)) = read_errqueue_reply(item.fd.0, target_ip) {
                let rtt_us = item.sent_at.elapsed().as_micros() as u64;
                item.done = true;
                item.hop.ip = Some(responder_ip.to_string());
                item.hop.rtt_us = Some(rtt_us);
                item.hop.reached_destination = reached_dest || responder_ip == target_ip;
                if item.hop.reached_destination {
                    earliest_reached_ttl =
                        Some(earliest_reached_ttl.map_or(item.ttl, |cur| cur.min(item.ttl)));
                }
            }
        }
    }

    Ok(pending.into_iter().map(|p| p.hop).collect())
}

#[cfg(target_os = "linux")]
fn read_errqueue_reply(fd: libc::c_int, target_ip: IpAddr) -> Option<(IpAddr, bool)> {
    let mut data_buf = [0u8; 256];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast(),
        iov_len: data_buf.len(),
    };
    let mut ctrl_buf = [0u8; 512];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl_buf.as_mut_ptr().cast();
    msg.msg_controllen = ctrl_buf.len() as _;

    let rc = unsafe { libc::recvmsg(fd, &raw mut msg, libc::MSG_ERRQUEUE) };
    if rc < 0 {
        return None;
    }

    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !cmsg.is_null() {
        let level = unsafe { (*cmsg).cmsg_level };
        let ctype = unsafe { (*cmsg).cmsg_type };

        if (level == libc::SOL_IP && ctype == libc::IP_RECVERR)
            || (level == libc::SOL_IPV6 && ctype == libc::IPV6_RECVERR)
        {
            let ee_ptr = unsafe { libc::CMSG_DATA(cmsg) }.cast::<libc::sock_extended_err>();
            let ee = unsafe { std::ptr::read_unaligned(ee_ptr) };
            let offender_ptr = unsafe {
                ee_ptr
                    .cast::<u8>()
                    .add(std::mem::size_of::<libc::sock_extended_err>())
            };

            let is_icmp_v4 = ee.ee_origin == libc::SO_EE_ORIGIN_ICMP;
            let is_icmp_v6 = ee.ee_origin == libc::SO_EE_ORIGIN_ICMP6;
            if is_icmp_v4 || is_icmp_v6 {
                let reached = (is_icmp_v4 && ee.ee_type == 3) || (is_icmp_v6 && ee.ee_type == 1);
                if let Some(ip) = parse_offender_ip(offender_ptr, target_ip) {
                    return Some((ip, reached));
                }
            }
        }

        cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
    }

    None
}

#[cfg(target_os = "linux")]
fn parse_offender_ip(ptr: *const u8, fallback_family: IpAddr) -> Option<IpAddr> {
    let sa_family = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sa_family_t>()) };
    match i32::from(sa_family) {
        libc::AF_INET => {
            let sa = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in>()) };
            let octets = sa.sin_addr.s_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        libc::AF_INET6 => {
            let sa = unsafe { std::ptr::read_unaligned(ptr.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)))
        }
        _ => match fallback_family {
            IpAddr::V4(_) | IpAddr::V6(_) => None,
        },
    }
}

#[cfg(not(target_os = "linux"))]
fn trace_linux_errqueue(
    _target_ip: IpAddr,
    _max_hops: u8,
    _wait_budget: Duration,
) -> Result<Vec<TraceHop>, String> {
    Err("unprivileged IP_RECVERR traceroute is only supported on Linux".to_string())
}

pub fn trim_trace_hops(hops: Vec<TraceHop>) -> Vec<TraceHop> {
    if let Some(dest_idx) = hops.iter().position(|h| h.reached_destination) {
        return hops.into_iter().take(dest_idx + 1).collect();
    }

    if let Some(last_resp_idx) = hops.iter().rposition(|h| h.ip.is_some()) {
        let keep = (last_resp_idx + 4).min(hops.len());
        return hops.into_iter().take(keep).collect();
    }

    hops.into_iter().take(5).collect()
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

pub fn ip_to_ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa.", nibbles.join("."))
        }
    }
}

pub fn ip_to_cymru_origin_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.origin.asn.cymru.com.")
        }
        IpAddr::V6(v6) => {
            let mut nibbles = Vec::with_capacity(32);
            for byte in v6.octets().iter().rev() {
                nibbles.push(format!("{:x}", byte & 0x0f));
                nibbles.push(format!("{:x}", byte >> 4));
            }
            format!("{}.origin6.asn.cymru.com.", nibbles.join("."))
        }
    }
}

/// Parses Team Cymru origin TXT: `"13335 | 104.16.0.0/14 | US | arin | 2014-03-28"`
pub fn parse_cymru_origin_txt(txt: &str) -> Option<(String, Option<String>)> {
    let parts: Vec<&str> = txt.split('|').map(str::trim).collect();
    if parts.len() < 3 {
        return None;
    }
    let first_asn = parts[0].split_whitespace().next()?;
    if first_asn.is_empty() || !first_asn.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let asn = format!("AS{first_asn}");
    let country = (!parts[2].is_empty()).then(|| parts[2].to_ascii_uppercase());
    Some((asn, country))
}

/// Parses Team Cymru ASN TXT: `"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"`
pub fn parse_cymru_asn_txt(txt: &str) -> Option<String> {
    let parts: Vec<&str> = txt.split('|').map(str::trim).collect();
    let org_raw = *parts.get(4)?;
    if org_raw.is_empty() {
        return None;
    }
    // Strip trailing ", XX" country code if present
    let cleaned = match org_raw.rsplit_once(',') {
        Some((head, tail)) if tail.trim().len() == 2 => head.trim(),
        _ => org_raw,
    };
    Some(cleaned.to_string())
}

async fn enrich_hops(hops: &mut [TraceHop], enrich_asn_dns: bool, per_timeout: Duration) {
    let mut unique_ips: Vec<IpAddr> = hops
        .iter()
        .filter_map(|h| h.ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()))
        .collect();
    unique_ips.sort();
    unique_ips.dedup();

    if unique_ips.is_empty() {
        return;
    }

    // Parallel PTR + Team Cymru DNS ASN/Org/Country lookups
    let resolver = read_system_conf()
        .ok()
        .and_then(|(cfg, _)| {
            cfg.name_servers().first().map(|ns| {
                let port = ns.connections.first().map_or(53, |c| c.port);
                SocketAddr::new(ns.ip, port)
            })
        })
        .or_else(|| "1.1.1.1:53".parse::<SocketAddr>().ok());

    let mut ptr_map: HashMap<String, String> = HashMap::new();
    let mut asn_map: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut org_map: HashMap<String, String> = HashMap::new();

    if let Some(server) = resolver {
        let mut ptr_handles = Vec::with_capacity(unique_ips.len());
        let mut origin_handles = Vec::new();

        for &ip in &unique_ips {
            ptr_handles.push(tokio::spawn(async move {
                let host = lookup_ptr(server, ip, per_timeout).await;
                (ip.to_string(), host)
            }));

            if enrich_asn_dns && is_public_ip(ip) {
                origin_handles.push(tokio::spawn(async move {
                    let origin_name = ip_to_cymru_origin_name(ip);
                    let txt = lookup_txt(server, &origin_name, per_timeout).await;
                    let parsed = txt.as_deref().and_then(parse_cymru_origin_txt);
                    (ip.to_string(), parsed)
                }));
            }
        }

        for h in ptr_handles {
            if let Ok((ip_str, Some(hostname))) = h.await {
                ptr_map.insert(ip_str, hostname);
            }
        }

        let mut unique_asns: Vec<String> = Vec::new();
        for h in origin_handles {
            if let Ok((ip_str, Some((asn, country)))) = h.await {
                unique_asns.push(asn.clone());
                asn_map.insert(ip_str, (asn, country));
            }
        }

        unique_asns.sort();
        unique_asns.dedup();

        let mut org_handles = Vec::with_capacity(unique_asns.len());
        for asn in unique_asns {
            org_handles.push(tokio::spawn(async move {
                let qname = format!("{asn}.asn.cymru.com.");
                let txt = lookup_txt(server, &qname, per_timeout).await;
                let org = txt.as_deref().and_then(parse_cymru_asn_txt);
                (asn, org)
            }));
        }

        for h in org_handles {
            if let Ok((asn, Some(org))) = h.await {
                org_map.insert(asn, org);
            }
        }
    }

    for hop in hops.iter_mut() {
        let Some(ip_str) = hop.ip.clone() else {
            continue;
        };
        if let Some(host) = ptr_map.get(&ip_str) {
            hop.hostname = Some(host.clone());
        }
        if let Some((asn, cymru_country)) = asn_map.get(&ip_str) {
            hop.asn = Some(asn.clone());
            if let Some(org) = org_map.get(asn) {
                hop.org = Some(org.clone());
            }
            hop.country = cymru_country.clone();
        }
    }
}

async fn lookup_ptr(server: SocketAddr, ip: IpAddr, per_timeout: Duration) -> Option<String> {
    let ptr_name = Name::from_ascii(ip_to_ptr_name(ip)).ok()?;
    let resp = dns_udp_query(server, ptr_name, RecordType::PTR, per_timeout).await?;
    resp.answers.iter().find_map(|rec| match &rec.data {
        RData::PTR(name) => Some(name.0.to_ascii().trim_end_matches('.').to_string()),
        _ => None,
    })
}

async fn lookup_txt(server: SocketAddr, name_str: &str, per_timeout: Duration) -> Option<String> {
    let qname = Name::from_ascii(name_str).ok()?;
    let resp = dns_udp_query(server, qname, RecordType::TXT, per_timeout).await?;
    resp.answers.iter().find_map(|rec| match &rec.data {
        RData::TXT(txt) => Some(
            txt.txt_data
                .iter()
                .map(|b| String::from_utf8_lossy(b))
                .collect::<Vec<_>>()
                .join(""),
        ),
        _ => None,
    })
}

async fn dns_udp_query(
    server: SocketAddr,
    qname: Name,
    rtype: RecordType,
    per_timeout: Duration,
) -> Option<Message> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;

    let tx_id = (Instant::now().elapsed().subsec_nanos() as u16) ^ u16::from(rtype);
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(qname, rtype));

    let wire = msg.to_vec().ok()?;
    let fut = async {
        socket.send_to(&wire, server).await.ok()?;
        let mut buf = [0u8; 1024];
        let (len, _) = socket.recv_from(&mut buf).await.ok()?;
        Message::from_vec(&buf[..len]).ok()
    };

    timeout(per_timeout, fut).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_ipv6_ptr_and_cymru_names() {
        assert_eq!(
            ip_to_ptr_name(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            "34.216.184.93.in-addr.arpa."
        );
        assert_eq!(
            ip_to_cymru_origin_name(IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))),
            "229.132.16.104.origin.asn.cymru.com."
        );
        let v6_ptr = ip_to_ptr_name(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(v6_ptr.starts_with("1.0.0.0."));
        assert!(v6_ptr.ends_with(".ip6.arpa."));
    }

    #[test]
    fn parses_team_cymru_txt_records() {
        let (asn, cc) =
            parse_cymru_origin_txt("13335 | 104.16.0.0/14 | US | arin | 2014-03-28").unwrap();
        assert_eq!(asn, "AS13335");
        assert_eq!(cc.as_deref(), Some("US"));

        let org =
            parse_cymru_asn_txt("13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US").unwrap();
        assert_eq!(org, "CLOUDFLARENET");
    }

    #[test]
    fn detects_public_vs_private_ips() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(200, 230, 213, 51))));
    }

    #[test]
    fn trims_hops_after_destination_reached() {
        let hops = vec![
            TraceHop {
                ttl: 1,
                ip: Some("10.0.0.1".to_string()),
                hostname: None,
                asn: None,
                org: None,
                country: None,
                rtt_us: Some(500),
                reached_destination: false,
            },
            TraceHop {
                ttl: 2,
                ip: Some("1.1.1.1".to_string()),
                hostname: None,
                asn: None,
                org: None,
                country: None,
                rtt_us: Some(5000),
                reached_destination: true,
            },
            TraceHop {
                ttl: 3,
                ip: None,
                hostname: None,
                asn: None,
                org: None,
                country: None,
                rtt_us: None,
                reached_destination: false,
            },
        ];
        let trimmed = trim_trace_hops(hops);
        assert_eq!(trimmed.len(), 2);
        assert!(trimmed[1].reached_destination);
    }
}
