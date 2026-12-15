use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::report::TargetInfo;

/// Protocol / probe mode for a target.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Http,
    Tcp,
    Tls,
    Dns,
    Trace,
}

impl TargetKind {
    #[must_use]
    pub fn from_scheme(scheme: &str) -> Self {
        match scheme.trim().to_ascii_lowercase().as_str() {
            "tcp" => Self::Tcp,
            "tls" => Self::Tls,
            "dns" => Self::Dns,
            "trace" | "icmp" => Self::Trace,
            _ => Self::Http,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Trace => "trace",
        }
    }
}

impl FromStr for TargetKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "http" | "https" => Ok(Self::Http),
            "tcp" => Ok(Self::Tcp),
            "tls" => Ok(Self::Tls),
            "dns" => Ok(Self::Dns),
            "trace" | "icmp" => Ok(Self::Trace),
            other => Err(format!(
                "unsupported target kind '{other}' (expected: http, tcp, tls, dns, trace)"
            )),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("target cannot be empty")]
    Empty,
    #[error("unsupported scheme '{0}' (expected: http, https, tcp, tls, dns, trace)")]
    UnsupportedScheme(String),
    #[error("missing host in target '{0}'")]
    MissingHost(String),
    #[error("missing port in tcp target '{0}' (expected tcp://host:port)")]
    MissingPort(String),
    #[error("invalid port '{0}'")]
    InvalidPort(String),
}

pub fn parse_target(raw: &str) -> Result<TargetInfo, TargetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TargetError::Empty);
    }

    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => {
            let lower = s.to_ascii_lowercase();
            let normalized = match lower.as_str() {
                "http" | "https" | "tcp" | "tls" | "dns" | "trace" => lower,
                "icmp" => "trace".to_string(),
                _ => return Err(TargetError::UnsupportedScheme(lower)),
            };
            (normalized, r)
        }
        None => ("https".to_string(), trimmed),
    };

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let suffix = &rest[idx..];
            let normalized_path = if suffix.starts_with('/') {
                suffix.to_string()
            } else if suffix.starts_with('?') {
                format!("/{suffix}")
            } else {
                "/".to_string()
            };
            (&rest[..idx], normalized_path)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(TargetError::MissingHost(raw.to_string()));
    }

    let default_port: Option<u16> = match scheme.as_str() {
        "http" => Some(80),
        "https" | "tls" | "trace" => Some(443),
        "dns" => Some(53),
        "tcp" => None,
        _ => Some(443),
    };

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end_bracket = after_bracket
            .find(']')
            .ok_or_else(|| TargetError::MissingHost(raw.to_string()))?;
        let ipv6_host = &after_bracket[..end_bracket];
        let remainder = &after_bracket[end_bracket + 1..];
        let port = if let Some(port_str) = remainder.strip_prefix(':') {
            if port_str.is_empty() {
                default_port.ok_or_else(|| TargetError::MissingPort(raw.to_string()))?
            } else {
                port_str
                    .parse::<u16>()
                    .map_err(|_| TargetError::InvalidPort(port_str.to_string()))?
            }
        } else if remainder.is_empty() {
            default_port.ok_or_else(|| TargetError::MissingPort(raw.to_string()))?
        } else {
            return Err(TargetError::InvalidPort(remainder.to_string()));
        };
        (ipv6_host.to_string(), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = if port_str.is_empty() {
            default_port.ok_or_else(|| TargetError::MissingPort(raw.to_string()))?
        } else {
            port_str
                .parse::<u16>()
                .map_err(|_| TargetError::InvalidPort(port_str.to_string()))?
        };
        (h.to_ascii_lowercase(), port)
    } else {
        let port = default_port.ok_or_else(|| TargetError::MissingPort(raw.to_string()))?;
        (authority.to_ascii_lowercase(), port)
    };

    if host.is_empty() {
        return Err(TargetError::MissingHost(raw.to_string()));
    }

    Ok(TargetInfo {
        raw: trimmed.to_string(),
        host,
        port,
        scheme,
        path,
    })
}

/// Parse a target string using an explicit `TargetKind` when the input may omit a scheme
/// (e.g., `db.internal:5432` with `TargetKind::Tcp`).
pub fn parse_target_with_kind(kind: TargetKind, raw: &str) -> Result<TargetInfo, TargetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TargetError::Empty);
    }
    if trimmed.contains("://") {
        let mut info = parse_target(trimmed)?;
        match kind {
            TargetKind::Http => {}
            TargetKind::Tcp => info.scheme = "tcp".to_string(),
            TargetKind::Tls => info.scheme = "tls".to_string(),
            TargetKind::Dns => info.scheme = "dns".to_string(),
            TargetKind::Trace => info.scheme = "trace".to_string(),
        }
        return Ok(info);
    }

    let prefixed = match kind {
        TargetKind::Http => trimmed.to_string(),
        TargetKind::Tcp => format!("tcp://{trimmed}"),
        TargetKind::Tls => format!("tls://{trimmed}"),
        TargetKind::Dns => format!("dns://{trimmed}"),
        TargetKind::Trace => format!("trace://{trimmed}"),
    };
    let mut info = parse_target(&prefixed)?;
    info.raw = trimmed.to_string();
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_hostname_as_https_443() {
        let info = parse_target("Example.COM").unwrap();
        assert_eq!(info.scheme, "https");
        assert_eq!(info.kind(), TargetKind::Http);
        assert_eq!(info.host, "example.com");
        assert_eq!(info.port, 443);
        assert_eq!(info.path, "/");
    }

    #[test]
    fn parses_explicit_http_url_with_port_and_path() {
        let info = parse_target("http://api.example.com:8080/health?ok=1").unwrap();
        assert_eq!(info.scheme, "http");
        assert_eq!(info.kind(), TargetKind::Http);
        assert_eq!(info.host, "api.example.com");
        assert_eq!(info.port, 8080);
        assert_eq!(info.path, "/health?ok=1");
    }

    #[test]
    fn parses_non_http_schemes() {
        let tcp = parse_target("tcp://db.internal:5432").unwrap();
        assert_eq!(tcp.kind(), TargetKind::Tcp);
        assert_eq!(tcp.host, "db.internal");
        assert_eq!(tcp.port, 5432);

        let tls = parse_target("tls://mail.example.com:465").unwrap();
        assert_eq!(tls.kind(), TargetKind::Tls);
        assert_eq!(tls.host, "mail.example.com");
        assert_eq!(tls.port, 465);

        let dns = parse_target("dns://example.com").unwrap();
        assert_eq!(dns.kind(), TargetKind::Dns);
        assert_eq!(dns.host, "example.com");
        assert_eq!(dns.port, 53);

        let trace = parse_target("trace://1.1.1.1").unwrap();
        assert_eq!(trace.kind(), TargetKind::Trace);
        assert_eq!(trace.host, "1.1.1.1");

        let bare_tcp = parse_target_with_kind(TargetKind::Tcp, "redis.internal:6379").unwrap();
        assert_eq!(bare_tcp.kind(), TargetKind::Tcp);
        assert_eq!(bare_tcp.host, "redis.internal");
        assert_eq!(bare_tcp.port, 6379);
    }

    #[test]
    fn tcp_without_port_returns_missing_port() {
        assert_eq!(
            parse_target("tcp://db.internal"),
            Err(TargetError::MissingPort("tcp://db.internal".to_string()))
        );
    }

    #[test]
    fn parses_ipv6_literal_with_port() {
        let info = parse_target("https://[::1]:8443/status").unwrap();
        assert_eq!(info.host, "::1");
        assert_eq!(info.port, 8443);
        assert_eq!(info.path, "/status");
    }

    #[test]
    fn parses_rfc3986_empty_port_and_query_without_slash() {
        let empty_port = parse_target("https://www.locaweb.com.br:/").unwrap();
        assert_eq!(empty_port.host, "www.locaweb.com.br");
        assert_eq!(empty_port.port, 443);
        assert_eq!(empty_port.path, "/");

        let ipv6_empty = parse_target("http://[::1]:/health").unwrap();
        assert_eq!(ipv6_empty.host, "::1");
        assert_eq!(ipv6_empty.port, 80);
        assert_eq!(ipv6_empty.path, "/health");

        let query_only = parse_target("https://www.locaweb.com.br?utm=1").unwrap();
        assert_eq!(query_only.host, "www.locaweb.com.br");
        assert_eq!(query_only.port, 443);
        assert_eq!(query_only.path, "/?utm=1");
    }

    #[test]
    fn rejects_unsupported_scheme_and_empty() {
        assert_eq!(parse_target("   "), Err(TargetError::Empty));
        assert_eq!(
            parse_target("ftp://example.com"),
            Err(TargetError::UnsupportedScheme("ftp".to_string()))
        );
    }
}
