mod cli;
mod config;
mod output;
mod tui;

use std::collections::HashSet;
use std::net::IpAddr;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use prowler_core::{
    CheckOptions, DiagnosticReport, HttpMethod, HttpProtocolPin, ProbeKind, TargetAssertions,
    apply_assertions, parse_target, run_check,
};
use tokio::sync::Semaphore;

const MAX_CONCURRENT_CHECKS: usize = 8;

use crate::cli::{CheckArgs, Cli, Commands};
use crate::config::load_config;
use crate::output::{parse_watch_duration, render_summary, should_use_color};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    match cli.command {
        Commands::Check(args) => run_check_command(args).await,
        Commands::Tui(args) => tui::run_tui(args.config, args.refresh).await,
    }
}

async fn run_check_command(args: CheckArgs) -> ExitCode {
    let only_probes = match parse_only_probes(args.only.as_deref()) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let watch_interval = match args.watch.as_deref() {
        Some(raw) => match parse_watch_duration(raw) {
            Ok(d) => Some(d),
            Err(err) => {
                eprintln!("error: invalid --watch duration '{raw}': {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let cli_protocol_pin = if args.http1_1 {
        Some(HttpProtocolPin::Http11)
    } else if args.http2 {
        Some(HttpProtocolPin::Http2)
    } else if args.http3 {
        Some(HttpProtocolPin::Http3)
    } else {
        None
    };

    let cli_origin_ip = match args.resolve.as_deref() {
        Some(raw) => match IpAddr::from_str(raw.trim()) {
            Ok(ip) => Some(ip),
            Err(err) => {
                eprintln!("error: invalid --resolve IP '{raw}': {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let cli_headers = match parse_cli_headers(&args.headers) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let cli_method = match args.method.as_deref() {
        Some(raw) => match HttpMethod::from_str(raw) {
            Ok(m) => Some(m),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    if let Some(config_path) = &args.config {
        let cfg = match load_config(config_path, true) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("error: {err:#}");
                return ExitCode::from(2);
            }
        };

        let mut planned = Vec::with_capacity(cfg.targets.len());
        for t in cfg.targets {
            let target = match parse_target(&t.url) {
                Ok(parsed) => parsed,
                Err(err) => {
                    eprintln!("error: invalid target '{}': {err}", t.url);
                    return ExitCode::from(2);
                }
            };
            let pin = match cli_protocol_pin {
                Some(p) => p,
                None => match t.protocol_pin() {
                    Ok(p) => p,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                },
            };
            let origin_ip = match cli_origin_ip {
                Some(ip) => Some(ip),
                None => match t.parsed_origin_ip() {
                    Ok(ip) => ip,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                },
            };
            let mut merged_headers: Vec<(String, String)> = t.headers.into_iter().collect();
            merged_headers.extend(cli_headers.iter().cloned());

            let opts = CheckOptions {
                timeout: Duration::from_millis(cfg.defaults.timeout_ms),
                include_public_dns: cfg.defaults.include_public_dns && !args.no_dns_public,
                include_trace: args.trace,
                only_probes: only_probes.clone(),
                protocol_pin: pin,
                http_method: cli_method.or(t.method).unwrap_or(HttpMethod::Get),
                http_body: args.body.clone().or(t.body),
                follow_redirects: !args.no_follow_redirects && t.follow_redirects.unwrap_or(true),
                max_redirects: cfg.defaults.max_redirects,
                origin_ip,
                http_headers: merged_headers,
                block_private_ips: args.block_private_ips,
                ..CheckOptions::default()
            };
            planned.push((t.name, target, opts, t.assert));
        }

        loop {
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CHECKS));
            let mut handles = Vec::with_capacity(planned.len());
            for (idx, (name, target, opts, assertions)) in planned.iter().enumerate() {
                let sem = sem.clone();
                let name = name.clone();
                let target = target.clone();
                let opts = opts.clone();
                let assertions = assertions.clone();
                handles.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    let mut report = run_check(&target, &opts).await;
                    if !assertions.is_empty() {
                        apply_assertions(&mut report, &assertions);
                    }
                    (idx, name, report)
                }));
            }

            let mut indexed: Vec<(usize, Option<String>, DiagnosticReport)> =
                Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(item) = h.await {
                    indexed.push(item);
                }
            }
            indexed.sort_by_key(|(idx, _, _)| *idx);
            let reports: Vec<(Option<String>, DiagnosticReport)> = indexed
                .into_iter()
                .map(|(_, name, report)| (name, report))
                .collect();

            let all_passed = reports.iter().all(|(_, r)| r.passed);

            if args.json {
                let raw_reports: Vec<&DiagnosticReport> = reports.iter().map(|(_, r)| r).collect();
                let rendered = if watch_interval.is_some() {
                    serde_json::to_string(&raw_reports)
                } else {
                    serde_json::to_string_pretty(&raw_reports)
                };
                match rendered {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("error: failed to serialize reports: {err}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                if watch_interval.is_some() {
                    print!("\x1B[2J\x1B[1;1H");
                }
                let use_color = should_use_color();
                for (name, report) in &reports {
                    print!(
                        "{}",
                        render_summary(name.as_deref(), report, args.verbose, use_color)
                    );
                }
            }

            let Some(interval) = watch_interval else {
                return if all_passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            };

            tokio::select! {
                _ = tokio::signal::ctrl_c() => return ExitCode::SUCCESS,
                _ = tokio::time::sleep(interval) => {}
            }
        }
    }

    let Some(target_raw) = args.target else {
        eprintln!("error: missing target or --config");
        return ExitCode::from(2);
    };

    let target = match parse_target(&target_raw) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let opts = CheckOptions {
        timeout: Duration::from_millis(args.timeout),
        include_public_dns: !args.no_dns_public,
        include_trace: args.trace,
        only_probes,
        protocol_pin: cli_protocol_pin.unwrap_or(HttpProtocolPin::Auto),
        http_method: cli_method.unwrap_or(HttpMethod::Get),
        http_body: args.body,
        follow_redirects: !args.no_follow_redirects,
        max_redirects: args.max_redirects,
        origin_ip: cli_origin_ip,
        http_headers: cli_headers,
        block_private_ips: args.block_private_ips,
        ..CheckOptions::default()
    };

    loop {
        let mut report = run_check(&target, &opts).await;
        apply_assertions(&mut report, &TargetAssertions::default());

        if args.json {
            let rendered = if watch_interval.is_some() {
                serde_json::to_string(&report)
            } else {
                serde_json::to_string_pretty(&report)
            };
            match rendered {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("error: failed to serialize report: {err}");
                    return ExitCode::from(2);
                }
            }
        } else {
            if watch_interval.is_some() {
                print!("\x1B[2J\x1B[1;1H");
            }
            print!(
                "{}",
                render_summary(None, &report, args.verbose, should_use_color())
            );
        }

        let Some(interval) = watch_interval else {
            return if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
        };

        tokio::select! {
            _ = tokio::signal::ctrl_c() => return ExitCode::SUCCESS,
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

fn parse_cli_headers(raw_headers: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((k, v)) = raw.split_once(':') else {
            return Err(format!("invalid --header '{raw}' (expected 'Name: Value')"));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(format!("empty header name in '{raw}'"));
        }
        out.push((key.to_string(), v.trim().to_string()));
    }
    Ok(out)
}

fn parse_only_probes(only: Option<&[String]>) -> Result<Option<HashSet<ProbeKind>>, String> {
    let Some(list) = only else {
        return Ok(None);
    };
    let mut set = HashSet::new();
    for item in list {
        set.insert(ProbeKind::from_str(item)?);
    }
    Ok(Some(set))
}
