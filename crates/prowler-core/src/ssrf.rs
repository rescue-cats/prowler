use std::net::{IpAddr, Ipv4Addr};

/// Returns `true` if `ip` belongs to a loopback, private (RFC 1918 / ULA),
/// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`),
/// unspecified, broadcast, multicast, documentation, or reserved address range.
///
/// IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible, and NAT64 (`64:ff9b::/96`) IPv6
/// addresses are unwrapped and checked recursively against the IPv4 rules.
#[must_use]
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_v4(v4);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_reserved_v4(v4);
            }
            // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1 handled below)
            if segs[..6] == [0; 6] && !(segs[6] == 0 && segs[7] <= 1) {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_reserved_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique Local Address fc00::/7
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local unicast fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
                // Deprecated site-local fec0::/10
                || (segs[0] & 0xffc0) == 0xfec0
                // Documentation 2001:db8::/32
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

fn is_private_or_reserved_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // 0.0.0.0/8 ("this host on this network")
        || o[0] == 0
        // Shared Address Space / CGNAT 100.64.0.0/10 (RFC 6598)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // IETF Protocol Assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved for future use 240.0.0.0/4
        || o[0] >= 240
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn classifies_private_metadata_and_public_ips() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "2001:db8::1",
        ];
        for s in blocked {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(is_private_or_reserved_ip(ip), "expected {s} to be blocked");
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
        ];
        for s in allowed {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(!is_private_or_reserved_ip(ip), "expected {s} to be allowed");
        }
    }
}
