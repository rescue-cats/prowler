use thiserror::Error;

use crate::report::TargetInfo;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("target cannot be empty")]
    Empty,
    #[error("unsupported scheme '{0}' (expected 'http' or 'https')")]
    UnsupportedScheme(String),
    #[error("missing host in target '{0}'")]
    MissingHost(String),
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
            if lower != "http" && lower != "https" {
                return Err(TargetError::UnsupportedScheme(lower));
            }
            (lower, r)
        }
        None => ("https".to_string(), trimmed),
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(TargetError::MissingHost(raw.to_string()));
    }

    let default_port = if scheme == "http" { 80 } else { 443 };

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end_bracket = after_bracket
            .find(']')
            .ok_or_else(|| TargetError::MissingHost(raw.to_string()))?;
        let ipv6_host = &after_bracket[..end_bracket];
        let remainder = &after_bracket[end_bracket + 1..];
        let port = if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| TargetError::InvalidPort(port_str.to_string()))?
        } else if remainder.is_empty() {
            default_port
        } else {
            return Err(TargetError::InvalidPort(remainder.to_string()));
        };
        (ipv6_host.to_string(), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| TargetError::InvalidPort(port_str.to_string()))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_hostname_as_https_443() {
        let info = parse_target("Example.COM").unwrap();
        assert_eq!(info.scheme, "https");
        assert_eq!(info.host, "example.com");
        assert_eq!(info.port, 443);
        assert_eq!(info.path, "/");
    }

    #[test]
    fn parses_explicit_http_url_with_port_and_path() {
        let info = parse_target("http://api.example.com:8080/health?ok=1").unwrap();
        assert_eq!(info.scheme, "http");
        assert_eq!(info.host, "api.example.com");
        assert_eq!(info.port, 8080);
        assert_eq!(info.path, "/health?ok=1");
    }

    #[test]
    fn parses_ipv6_literal_with_port() {
        let info = parse_target("https://[::1]:8443/status").unwrap();
        assert_eq!(info.host, "::1");
        assert_eq!(info.port, 8443);
        assert_eq!(info.path, "/status");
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
