use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "prowler",
    version,
    about = "Fast single-binary network & protocol diagnostic CLI/TUI"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run single-shot or config-driven endpoint diagnostics
    Check(CheckArgs),
    /// Launch the interactive ratatui multi-endpoint dashboard
    Tui(TuiArgs),
}

#[derive(Debug, Args)]
#[command(
    group(
        ArgGroup::new("input")
            .required(true)
            .args(["target", "config"])
    ),
    group(
        ArgGroup::new("protocol_pin")
            .args(["http1_1", "http2", "http3"])
    )
)]
pub struct CheckArgs {
    /// Target hostname or URL (e.g. example.com or https://api.example.com/health)
    pub target: Option<String>,

    /// Path to declarative prowler.toml manifest
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// Emit canonical DiagnosticReport JSON to stdout
    #[arg(long)]
    pub json: bool,

    /// Expand full DNS records, certificate chain, and per-hop HTTP headers
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// Re-poll on interval (e.g. 5s, 30s)
    #[arg(long)]
    pub watch: Option<String>,

    /// Pin HTTP probe to HTTP/1.1
    #[arg(long = "http1.1")]
    pub http1_1: bool,

    /// Pin HTTP probe to HTTP/2
    #[arg(long = "http2")]
    pub http2: bool,

    /// Pin HTTP probe to HTTP/3 (QUIC)
    #[arg(long = "http3")]
    pub http3: bool,

    /// Include pure-Rust unprivileged traceroute probe
    #[arg(long)]
    pub trace: bool,

    /// Comma-separated subset of probes to execute (dns,transport,tls,http,trace)
    #[arg(long, value_delimiter = ',')]
    pub only: Option<Vec<String>>,

    /// Skip public DNS resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9)
    #[arg(long = "no-dns-public")]
    pub no_dns_public: bool,

    /// Per-probe timeout in milliseconds
    #[arg(long, default_value_t = 5000)]
    pub timeout: u64,

    /// Maximum HTTP redirects to follow
    #[arg(long = "max-redirects", default_value_t = 10)]
    pub max_redirects: usize,

    /// Override resolved IP address for TCP/TLS/HTTP/Trace (keeps hostname for SNI & Host header)
    #[arg(long = "resolve")]
    pub resolve: Option<String>,

    /// Custom HTTP request header (repeatable, e.g. -H "Authorization: Bearer ...")
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,

    /// HTTP request method (GET, HEAD, POST, PUT)
    #[arg(short = 'X', long = "method")]
    pub method: Option<String>,

    /// Optional HTTP request body (for POST/PUT)
    #[arg(short = 'd', long = "body")]
    pub body: Option<String>,

    /// Do not follow HTTP 3xx redirects
    #[arg(long = "no-follow-redirects")]
    pub no_follow_redirects: bool,

    /// Block connections and redirects to private, loopback, or cloud-metadata IP ranges
    #[arg(long = "block-private-ips")]
    pub block_private_ips: bool,
}

#[derive(Debug, Args)]
pub struct TuiArgs {
    /// Optional path to prowler.toml manifest
    pub config: Option<PathBuf>,

    /// Override auto-refresh interval for all probes (e.g. 15s, 1m)
    #[arg(long)]
    pub refresh: Option<String>,
}
