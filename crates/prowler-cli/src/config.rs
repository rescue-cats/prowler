use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, bail};
use prowler_core::{HttpMethod, HttpProtocolPin, TargetAssertions, parse_target};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProwlerConfig {
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub tui: TuiConfig,
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuiConfig {
    #[serde(default)]
    pub refresh: TuiRefreshConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuiRefreshConfig {
    #[serde(default = "default_transport_secs")]
    pub transport_secs: u64,
    #[serde(default = "default_http_secs", alias = "https_secs")]
    pub http_secs: u64,
    #[serde(default = "default_dns_secs")]
    pub dns_secs: u64,
    #[serde(default = "default_tls_secs")]
    pub tls_secs: u64,
    #[serde(default = "default_trace_secs")]
    pub trace_secs: u64,
}

impl Default for TuiRefreshConfig {
    fn default() -> Self {
        Self {
            transport_secs: default_transport_secs(),
            http_secs: default_http_secs(),
            dns_secs: default_dns_secs(),
            tls_secs: default_tls_secs(),
            trace_secs: default_trace_secs(),
        }
    }
}

fn default_transport_secs() -> u64 {
    15
}

fn default_http_secs() -> u64 {
    15
}

fn default_dns_secs() -> u64 {
    60
}

fn default_tls_secs() -> u64 {
    300
}

fn default_trace_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_include_public_dns")]
    pub include_public_dns: bool,
    #[serde(default = "default_max_redirects")]
    pub max_redirects: usize,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            timeout_ms: default_timeout_ms(),
            include_public_dns: default_include_public_dns(),
            max_redirects: default_max_redirects(),
        }
    }
}

fn default_timeout_ms() -> u64 {
    5000
}

fn default_include_public_dns() -> bool {
    true
}

fn default_max_redirects() -> usize {
    10
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub name: Option<String>,
    pub url: String,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub method: Option<HttpMethod>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
    #[serde(default)]
    pub origin_ip: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub assert: TargetAssertions,
}

impl TargetConfig {
    pub fn parsed_origin_ip(&self) -> anyhow::Result<Option<IpAddr>> {
        match &self.origin_ip {
            Some(raw) => {
                let ip = IpAddr::from_str(raw.trim()).with_context(|| {
                    format!("invalid origin_ip '{raw}' for target '{}'", self.url)
                })?;
                Ok(Some(ip))
            }
            None => Ok(None),
        }
    }

    pub fn protocol_pin(&self) -> anyhow::Result<HttpProtocolPin> {
        match self
            .protocol
            .as_deref()
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "auto" => Ok(HttpProtocolPin::Auto),
            "http1.1" | "http/1.1" => Ok(HttpProtocolPin::Http11),
            "http2" | "h2" => Ok(HttpProtocolPin::Http2),
            "http3" | "h3" => Ok(HttpProtocolPin::Http3),
            other => bail!(
                "invalid protocol '{other}' for target '{}' (expected auto, http1.1, http2, http3)",
                self.url
            ),
        }
    }
}

pub fn load_config(path: &Path, require_targets: bool) -> anyhow::Result<ProwlerConfig> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read config '{}'", path.display()))?;
    let cfg: ProwlerConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML in '{}'", path.display()))?;

    validate_config(&cfg, require_targets)?;
    Ok(cfg)
}

fn validate_config(cfg: &ProwlerConfig, require_targets: bool) -> anyhow::Result<()> {
    if require_targets && cfg.targets.is_empty() {
        bail!("config must define at least one [[targets]] entry");
    }
    if cfg.defaults.timeout_ms == 0 {
        bail!("defaults.timeout_ms must be greater than 0");
    }
    if cfg.tui.refresh.transport_secs == 0
        || cfg.tui.refresh.http_secs == 0
        || cfg.tui.refresh.dns_secs == 0
        || cfg.tui.refresh.tls_secs == 0
        || cfg.tui.refresh.trace_secs == 0
    {
        bail!("all [tui.refresh] intervals must be greater than 0");
    }

    for target in &cfg.targets {
        parse_target(&target.url)
            .with_context(|| format!("invalid target url '{}'", target.url))?;
        let _ = target.protocol_pin()?;
        let _ = target.parsed_origin_ip()?;
        if let Some(min_tls) = &target.assert.min_tls {
            let norm = min_tls.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "1.2" | "1.3" | "tlsv1.2" | "tlsv1.3") {
                bail!(
                    "invalid assert.min_tls '{min_tls}' for target '{}' (expected '1.2' or '1.3')",
                    target.url
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_prowler_toml() {
        let toml_str = r#"
[defaults]
timeout_ms = 3000
include_public_dns = false

[[targets]]
name = "API"
url = "https://api.example.com/health"
protocol = "http2"

[targets.assert]
min_tls = "1.3"
min_cert_expiry_days = 14
expected_status = 200
max_ttfb_ms = 300
no_resolver_drift = true
"#;
        let cfg: ProwlerConfig = toml::from_str(toml_str).unwrap();
        validate_config(&cfg, true).unwrap();
        assert_eq!(cfg.defaults.timeout_ms, 3000);
        assert!(!cfg.defaults.include_public_dns);
        assert_eq!(cfg.targets.len(), 1);
        assert_eq!(
            cfg.targets[0].protocol_pin().unwrap(),
            HttpProtocolPin::Http2
        );
    }

    #[test]
    fn parses_tui_refresh_including_https_secs_alias() {
        let toml_str = r#"
[tui.refresh]
transport_secs = 15
https_secs = 20
dns_secs = 60
tls_secs = 180
"#;
        let cfg: ProwlerConfig = toml::from_str(toml_str).unwrap();
        validate_config(&cfg, false).unwrap();
        assert_eq!(cfg.tui.refresh.transport_secs, 15);
        assert_eq!(cfg.tui.refresh.http_secs, 20);
        assert_eq!(cfg.tui.refresh.dns_secs, 60);
        assert_eq!(cfg.tui.refresh.tls_secs, 180);
    }

    #[test]
    fn rejects_empty_targets_when_required_and_invalid_protocol() {
        let empty: ProwlerConfig = toml::from_str("[defaults]\ntimeout_ms = 1000\n").unwrap();
        assert!(validate_config(&empty, true).is_err());
        assert!(validate_config(&empty, false).is_ok());

        let bad_proto: ProwlerConfig =
            toml::from_str("[[targets]]\nurl = \"https://example.com\"\nprotocol = \"spdy\"\n")
                .unwrap();
        assert!(validate_config(&bad_proto, true).is_err());
    }
}
