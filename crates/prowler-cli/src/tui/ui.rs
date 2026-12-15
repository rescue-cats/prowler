use std::collections::BTreeSet;
use std::time::Instant;

use prowler_core::{DiagnosticReport, FindingSeverity, ProbeKind, ProbeStatus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Sparkline, Table, Tabs, Wrap,
};

use crate::tui::state::{AppState, DetailTab, FocusPane, InputMode, TargetBadge, TargetEntry};

pub fn draw(frame: &mut Frame, app: &AppState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, outer[0], app);

    let main_panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
        .split(outer[1]);

    render_targets_pane(frame, main_panes[0], app);
    render_detail_pane(frame, main_panes[1], app);
    render_footer(frame, outer[2], app);

    match &app.input_mode {
        InputMode::AddTarget(buf) => render_add_target_modal(frame, buf),
        InputMode::Help => render_help_modal(frame),
        InputMode::Normal => {}
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let p = &app.refresh_policy;
    let live_span = if app.live_refresh {
        Span::styled(
            format!(
                " [Live: ON http:{}s tcp:{}s dns:{}s tls:{}s trace:{}s] ",
                p.http.as_secs(),
                p.transport.as_secs(),
                p.dns.as_secs(),
                p.tls.as_secs(),
                p.trace.as_secs()
            ),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " [Live: PAUSED] ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut spans = vec![
        Span::styled(
            " Prowler TUI ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        live_span,
        Span::styled(" [? Help]", Style::default().fg(Color::DarkGray)),
    ];

    if let Some(msg) = &app.status_message {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(msg, Style::default().fg(Color::Red)));
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let focus_hint = match app.focus {
        FocusPane::Targets => "Enter:Inspect  a:Add  d:Del",
        FocusPane::Detail => "Esc:Targets  Enter:Expand",
    };
    let text =
        format!(" j/k:Move  {focus_hint}  1-6/Tab:Views  r/R:Refresh  p:Pause  ?:Help  q:Quit");
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(Color::DarkGray)),
        area,
    );
}

fn render_targets_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let is_active = app.focus == FocusPane::Targets;
    let border_style = if is_active {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let title = if is_active {
        format!(" Targets ({}) [ACTIVE] ", app.targets.len())
    } else {
        format!(" Targets ({}) ", app.targets.len())
    };

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(border_style);

    if app.targets.is_empty() {
        let empty = Paragraph::new(
            "No targets loaded.\n\nPress 'a' to add a target\nor pass prowler.toml.",
        )
        .block(block)
        .style(Style::default().fg(Color::DarkGray))
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let items: Vec<ListItem> = app
        .targets
        .iter()
        .enumerate()
        .map(|(idx, entry)| target_list_item(entry, idx == app.selected_target))
        .collect();

    frame.render_widget(List::new(items).block(block), area);
}

fn target_list_item(entry: &TargetEntry, selected: bool) -> ListItem<'static> {
    let (badge_ch, badge_color) = match entry.badge() {
        TargetBadge::Pass => ("●", Color::Green),
        TargetBadge::Warn => ("▲", Color::Yellow),
        TargetBadge::Fail => ("✖", Color::Red),
        TargetBadge::Loading => ("◌", Color::Cyan),
        TargetBadge::Idle => ("○", Color::DarkGray),
    };

    let prefix = if selected { "> " } else { "  " };
    let name_style = if selected {
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };

    let subline = if entry.is_loading {
        "probing...".to_string()
    } else if let Some(r) = &entry.report {
        let ms = r.total_duration_us as f64 / 1000.0;
        let proto = r
            .http
            .data
            .as_ref()
            .map(|h| format!("{} {}", h.negotiated_protocol, h.final_status))
            .or_else(|| r.http.error.as_ref().map(|e| e.code.clone()))
            .unwrap_or_else(|| "-".to_string());
        let issue_count = r
            .findings
            .iter()
            .filter(|f| matches!(f.severity, FindingSeverity::Error | FindingSeverity::Warn))
            .count();
        if issue_count > 0 {
            format!("{ms:.0}ms · {proto} · {issue_count} issue(s)")
        } else {
            format!("{ms:.0}ms · {proto}")
        }
    } else {
        "pending".to_string()
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(prefix, name_style),
            Span::styled(format!("{badge_ch} "), Style::default().fg(badge_color)),
            Span::styled(entry.name.clone(), name_style),
        ]),
        Line::from(vec![
            Span::raw("    "),
            Span::styled(subline, Style::default().fg(Color::DarkGray)),
        ]),
    ];

    ListItem::new(lines)
}

fn render_detail_pane(frame: &mut Frame, area: Rect, app: &AppState) {
    let is_active = app.focus == FocusPane::Detail;
    let border_style = if is_active {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let title = if is_active {
        " Detail View [ACTIVE] "
    } else {
        " Detail View "
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let tab_titles: Vec<Line> = DetailTab::ALL
        .iter()
        .map(|t| Line::from(t.title()))
        .collect();
    let tabs = Tabs::new(tab_titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border_style)
                .title(title),
        )
        .select(app.active_tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, chunks[0]);

    let body_block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style);

    let Some(entry) = app.current_target() else {
        frame.render_widget(
            Paragraph::new("Select or add a target to inspect diagnostics.").block(body_block),
            chunks[1],
        );
        return;
    };

    let Some(report) = &entry.report else {
        let msg = if entry.is_loading {
            format!("Running probes for {}...", entry.target.raw)
        } else {
            format!("Press 'r' to probe {}.", entry.target.raw)
        };
        frame.render_widget(Paragraph::new(msg).block(body_block), chunks[1]);
        return;
    };

    let inner = body_block.inner(chunks[1]);
    frame.render_widget(body_block, chunks[1]);

    match app.active_tab {
        DetailTab::Overview => render_overview_tab(frame, inner, app, entry, report),
        DetailTab::HttpHops => render_http_hops_tab(frame, inner, app, entry, report),
        DetailTab::TlsCerts => render_tls_tab(frame, inner, app, entry, report),
        DetailTab::Dns => render_dns_tab(frame, inner, app, entry, report),
        DetailTab::Trace => render_trace_tab(frame, inner, app, entry, report),
        DetailTab::Assertions => render_assertions_tab(frame, inner, app, report),
    }
}

fn format_probe_age(entry: &TargetEntry, kind: ProbeKind) -> String {
    match entry.last_probe_at.get(&kind) {
        Some(ts) => {
            let secs = Instant::now().saturating_duration_since(*ts).as_secs();
            if secs < 60 {
                format!("{secs}s ago")
            } else {
                format!("{}m{}s ago", secs / 60, secs % 60)
            }
        }
        None => "pending".to_string(),
    }
}

fn render_overview_tab(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    entry: &TargetEntry,
    report: &DiagnosticReport,
) {
    let mut lines: Vec<Line> = Vec::new();

    // 1. Findings & Root-Cause Diagnosis
    lines.push(Line::from(Span::styled(
        "Diagnosis & Findings:",
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )));
    if report.findings.is_empty() {
        lines.push(Line::from(Span::styled(
            "  ● All layers healthy — no issues detected.",
            Style::default().fg(Color::Green),
        )));
    } else {
        for f in &report.findings {
            let (tag, color) = match f.severity {
                FindingSeverity::Error => ("[ERROR]", Color::Red),
                FindingSeverity::Warn => ("[WARN] ", Color::Yellow),
                FindingSeverity::Info => ("[INFO] ", Color::Cyan),
            };
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(tag, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Span::raw(format!(" [{}] {}", f.category, f.summary)),
            ]));
            if let Some(hint) = &f.hint {
                lines.push(Line::from(Span::styled(
                    format!("          Hint: {hint}"),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
    }

    lines.push(Line::from(""));

    // 2. 4-Layer At-a-Glance Health Strip
    lines.push(Line::from(Span::styled(
        "Layer Summary:",
        Style::default()
            .fg(Color::White)
            .add_modifier(Modifier::BOLD),
    )));

    let dns_line = match (&report.dns.status, &report.dns.data, &report.dns.error) {
        (ProbeStatus::Ok, Some(d), _) => {
            let ok = d.resolvers.iter().filter(|r| r.error.is_none()).count();
            let rcode = d.resolvers.first().map(|r| r.rcode.as_str()).unwrap_or("-");
            format!(
                "{ok}/{} ok  rcode={rcode}  drift={}  ({:.0}ms, {})",
                d.resolvers.len(),
                if d.has_drift { "YES" } else { "no" },
                us_to_ms(report.dns.duration_us),
                format_probe_age(entry, ProbeKind::Dns)
            )
        }
        (ProbeStatus::Error, _, Some(e)) => format!("ERROR [{}] {}", e.code, e.message),
        _ => "skipped".to_string(),
    };
    lines.push(Line::from(format!("  DNS:       {dns_line}")));

    let tr_line = match (
        &report.transport.status,
        &report.transport.data,
        &report.transport.error,
    ) {
        (ProbeStatus::Ok, Some(tr), _) => {
            let tcp_str = match (&tr.tcp_v4, &tr.tcp_v6) {
                (Some(v4), Some(v6)) => {
                    let s4 = format_tcp_short(v4);
                    let s6 = format_tcp_short(v6);
                    format!("v4={s4} v6={s6}")
                }
                _ => format_tcp_short(&tr.tcp),
            };
            let udp = match (&tr.udp_quic.status, &tr.udp_quic.data, &tr.udp_quic.error) {
                (ProbeStatus::Ok, Some(u), _) => format!("QUIC {:.1}ms", us_to_ms(u.handshake_us)),
                (ProbeStatus::Error, _, Some(e)) => format!("ERR({})", e.code),
                _ => "skipped".to_string(),
            };
            format!(
                "ip={}  TCP={tcp_str}  UDP/443={udp}  ({})",
                tr.resolved_ip,
                format_probe_age(entry, ProbeKind::Transport)
            )
        }
        (ProbeStatus::Error, _, Some(e)) => format!("ERROR [{}] {}", e.code, e.message),
        _ => "skipped".to_string(),
    };
    lines.push(Line::from(format!("  Transport: {tr_line}")));

    let tls_line = match (&report.tls.status, &report.tls.data, &report.tls.error) {
        (ProbeStatus::Ok, Some(tls), _) => {
            let exp = tls
                .certificates
                .first()
                .map(|c| format!("{}d", c.days_until_expiry))
                .unwrap_or_else(|| "-".to_string());
            let san = match tls.hostname_matches_san {
                Some(true) => "SAN=ok",
                Some(false) => "SAN=MISMATCH",
                None => "SAN=-",
            };
            format!(
                "{}  alpn={}  chain={}  {san}  expiry={exp}  ocsp={}  ({})",
                tls.tls_version,
                tls.alpn.as_deref().unwrap_or("-"),
                if tls.chain_complete {
                    "valid"
                } else {
                    "INVALID"
                },
                if tls.ocsp_stapled { "yes" } else { "no" },
                format_probe_age(entry, ProbeKind::Tls)
            )
        }
        (ProbeStatus::Error, _, Some(e)) => format!("ERROR [{}] {}", e.code, e.message),
        _ => "skipped".to_string(),
    };
    lines.push(Line::from(format!("  TLS:       {tls_line}")));

    let http_line = match (&report.http.status, &report.http.data, &report.http.error) {
        (ProbeStatus::Ok, Some(h), _) => format!(
            "{} {} {}  hops={}  total={:.1}ms  ({})",
            h.method.as_deref().unwrap_or("GET"),
            h.negotiated_protocol,
            h.final_status,
            h.hops.len(),
            h.hops
                .last()
                .map(|hop| us_to_ms(hop.timings.total_us))
                .unwrap_or(0.0),
            format_probe_age(entry, ProbeKind::Http)
        ),
        (ProbeStatus::Error, _, Some(e)) => format!("ERROR [{}] {}", e.code, e.message),
        _ => "skipped".to_string(),
    };
    lines.push(Line::from(format!("  HTTP:      {http_line}")));

    // 3. Waterfall bars + key diagnostic headers
    if let Some(http) = &report.http.data {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "HTTP Handshake Waterfall (final hop):",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )));
        append_waterfall_bars(&mut lines, area.width, http);

        if !http.diagnostic_headers.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Key Response Headers:",
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            )));
            for (k, v) in &http.diagnostic_headers {
                lines.push(Line::from(vec![
                    Span::styled(format!("  {k}: "), Style::default().fg(Color::Cyan)),
                    Span::raw(v.clone()),
                ]));
            }
        }
    }

    if let Some(stats) = entry.history_stats()
        && area.height >= 12
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(4)])
            .split(area);

        frame.render_widget(
            Paragraph::new(lines)
                .scroll((app.scroll_offset, 0))
                .wrap(Wrap { trim: false }),
            chunks[0],
        );

        let spark_title = format!(
            " Latency Trend ({} samples · ok={:.0}% · min={}ms p50={}ms p95={}ms max={}ms jitter={}ms) ",
            stats.count,
            stats.ok_pct,
            stats.min_ms,
            stats.p50_ms,
            stats.p95_ms,
            stats.max_ms,
            stats.jitter_ms
        );
        let spark = Sparkline::default()
            .block(
                Block::default()
                    .title(spark_title)
                    .borders(Borders::TOP)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .data(&stats.sparkline)
            .style(Style::default().fg(Color::Cyan));
        frame.render_widget(spark, chunks[1]);
    } else {
        frame.render_widget(
            Paragraph::new(lines)
                .scroll((app.scroll_offset, 0))
                .wrap(Wrap { trim: false }),
            area,
        );
    }
}

fn format_tcp_short(res: &prowler_core::ProbeResult<prowler_core::TcpReachability>) -> String {
    match (&res.status, &res.data, &res.error) {
        (ProbeStatus::Ok, Some(t), _) => format!("{:.1}ms", us_to_ms(t.connect_us)),
        (ProbeStatus::Error, _, Some(e)) => {
            if e.code == "no_ipv6_route" {
                "no-route".to_string()
            } else {
                format!("ERR({})", e.code)
            }
        }
        _ => "skipped".to_string(),
    }
}

fn append_waterfall_bars(lines: &mut Vec<Line<'_>>, width: u16, http: &prowler_core::HttpReport) {
    let bar_width = width.saturating_sub(28).clamp(10, 44) as usize;
    let Some(last_hop) = http.hops.last() else {
        return;
    };
    let t = &last_hop.timings;
    let total = t.total_us.max(1);
    let transfer_us = t
        .total_us
        .saturating_sub(t.dns_us + t.connect_us + t.tls_us + t.ttfb_us);
    let phases = [
        ("DNS     ", t.dns_us, Color::Blue),
        ("TCP/QUIC", t.connect_us, Color::Cyan),
        ("TLS     ", t.tls_us, Color::Magenta),
        ("TTFB    ", t.ttfb_us, Color::Yellow),
        ("Transfer", transfer_us, Color::Green),
    ];

    for (label, dur, color) in phases {
        let filled = ((dur as f64 / total as f64) * bar_width as f64).round() as usize;
        let filled = filled.min(bar_width);
        let fill_n = filled.max(usize::from(dur > 0));
        let bar = format!(
            "{}{}",
            "█".repeat(fill_n),
            "░".repeat(bar_width.saturating_sub(fill_n))
        );
        lines.push(Line::from(vec![
            Span::raw(format!("  {label} ")),
            Span::styled(bar, Style::default().fg(color)),
            Span::raw(format!(" {:>7.1}ms", us_to_ms(dur))),
        ]));
    }
}

fn render_http_hops_tab(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    entry: &TargetEntry,
    report: &DiagnosticReport,
) {
    let mut lines: Vec<Line> = vec![Line::from(Span::styled(
        format!(
            "Checked: HTTP {}  |  Transport {}  (j/k select hop, Enter to expand headers)",
            format_probe_age(entry, ProbeKind::Http),
            format_probe_age(entry, ProbeKind::Transport)
        ),
        Style::default().fg(Color::DarkGray),
    ))];
    lines.push(Line::from(""));

    match (&report.http.status, &report.http.data, &report.http.error) {
        (ProbeStatus::Ok, Some(http), _) => {
            for (idx, hop) in http.hops.iter().enumerate() {
                let selected = app.focus == FocusPane::Detail && app.selected_hop == idx;
                let expanded = app.expanded_hops.contains(&idx);
                let marker = if expanded { "▼" } else { "▶" };
                let style = if selected {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {marker} #{idx} [{}] {} {} ({:.1}ms, {}B)",
                        hop.status,
                        hop.protocol,
                        hop.url,
                        us_to_ms(hop.timings.total_us),
                        hop.body_bytes
                    ),
                    style,
                )));
                lines.push(Line::from(Span::styled(
                    format!(
                        "      dns={:.1}ms  tcp={:.1}ms  tls={:.1}ms  ttfb={:.1}ms  total={:.1}ms",
                        us_to_ms(hop.timings.dns_us),
                        us_to_ms(hop.timings.connect_us),
                        us_to_ms(hop.timings.tls_us),
                        us_to_ms(hop.timings.ttfb_us),
                        us_to_ms(hop.timings.total_us),
                    ),
                    Style::default().fg(Color::DarkGray),
                )));

                if expanded {
                    for (k, vals) in &hop.headers {
                        lines.push(Line::from(Span::styled(
                            format!("      {k}: {}", vals.join(", ")),
                            Style::default().fg(Color::Gray),
                        )));
                    }
                }
            }
        }
        (ProbeStatus::Error, _, Some(err)) => {
            lines.push(Line::from(Span::styled(
                format!("HTTP ERROR [{}]: {}", err.code, err.message),
                Style::default().fg(Color::Red),
            )));
        }
        _ => lines.push(Line::from("HTTP probe skipped.")),
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_tls_tab(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    entry: &TargetEntry,
    report: &DiagnosticReport,
) {
    let Some(tls) = &report.tls.data else {
        let msg = report
            .tls
            .error
            .as_ref()
            .map(|e| format!("TLS ERROR [{}]: {}", e.code, e.message))
            .unwrap_or_else(|| "TLS probe skipped.".to_string());
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(Color::Yellow)),
            area,
        );
        return;
    };

    let san_text = match tls.hostname_matches_san {
        Some(true) => ("Matches Hostname", Color::Green),
        Some(false) => ("HOSTNAME MISMATCH", Color::Red),
        None => ("Unknown", Color::DarkGray),
    };

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "Checked: TLS {}  (interval: {}s, press 'r' to force refresh)",
                format_probe_age(entry, ProbeKind::Tls),
                app.refresh_policy.tls.as_secs()
            ),
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(vec![
            Span::styled(
                "TLS Handshake: ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "{}  cipher={}  ALPN={}  KX={}  ({:.1}ms)",
                tls.tls_version,
                tls.cipher_suite,
                tls.alpn.as_deref().unwrap_or("-"),
                tls.key_exchange_group.as_deref().unwrap_or("-"),
                us_to_ms(tls.handshake_us)
            )),
        ]),
        Line::from(vec![
            Span::styled(
                "Validation:    ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if tls.chain_complete {
                    "Chain Valid"
                } else {
                    "Chain INVALID"
                },
                Style::default().fg(if tls.chain_complete {
                    Color::Green
                } else {
                    Color::Red
                }),
            ),
            Span::raw("  |  SAN: "),
            Span::styled(san_text.0, Style::default().fg(san_text.1)),
            Span::raw(format!(
                "  |  OCSP: {}",
                if tls.ocsp_stapled { "Stapled" } else { "None" }
            )),
        ]),
    ];

    if let Some(err) = &tls.chain_error {
        lines.push(Line::from(Span::styled(
            format!("Verify Error:  {err}"),
            Style::default().fg(Color::Red),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Certificate Chain (j/k in detail pane to inspect):",
        Style::default().add_modifier(Modifier::BOLD),
    )));

    for (idx, cert) in tls.certificates.iter().enumerate() {
        let selected = idx == app.selected_cert;
        let style = if selected {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let prefix = if selected { "  > " } else { "    " };
        lines.push(Line::from(Span::styled(
            format!(
                "{prefix}[{:?}] {} (expires in {}d)",
                cert.role, cert.subject, cert.days_until_expiry
            ),
            style,
        )));
    }

    if let Some(cert) = tls.certificates.get(app.selected_cert) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Selected Certificate Details:",
            Style::default().add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!("  Subject:    {}", cert.subject)));
        lines.push(Line::from(format!("  Issuer:     {}", cert.issuer)));
        lines.push(Line::from(format!(
            "  SANs:       {}",
            cert.sans.join(", ")
        )));
        lines.push(Line::from(format!(
            "  Validity:   {} -> {} ({} days)",
            cert.not_before, cert.not_after, cert.days_until_expiry
        )));
        lines.push(Line::from(format!(
            "  Sig Alg:    {}  |  Serial: {}",
            cert.signature_algorithm, cert.serial_hex
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_dns_tab(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    entry: &TargetEntry,
    report: &DiagnosticReport,
) {
    let Some(dns) = &report.dns.data else {
        let msg = report
            .dns
            .error
            .as_ref()
            .map(|e| format!("DNS ERROR [{}]: {}", e.code, e.message))
            .unwrap_or_else(|| "DNS probe skipped.".to_string());
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(Color::Yellow)),
            area,
        );
        return;
    };

    let mut lines: Vec<Line> = vec![Line::from(Span::styled(
        format!(
            "Checked: DNS {}  (interval: {}s, drift: {}, j/k to scroll)",
            format_probe_age(entry, ProbeKind::Dns),
            app.refresh_policy.dns.as_secs(),
            if dns.has_drift { "DRIFT" } else { "none" }
        ),
        Style::default().fg(Color::DarkGray),
    ))];
    lines.push(Line::from(""));

    // Resolver summary strip
    lines.push(Line::from(Span::styled(
        "Resolvers:",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    for res in &dns.resolvers {
        let ad = if res.dnssec_ad { " [AD]" } else { "" };
        if let Some(err) = &res.error {
            lines.push(Line::from(Span::styled(
                format!("  {:<26} ERROR ({}): {}", res.name, err.code, err.message),
                Style::default().fg(Color::Red),
            )));
        } else {
            lines.push(Line::from(format!(
                "  {:<26} {:<15} rcode={:<8} {:>5.1}ms{ad}",
                res.name,
                res.server_ip,
                res.rcode,
                us_to_ms(res.duration_us)
            )));
        }
    }

    if let Some(zh) = &dns.zone_health {
        lines.push(Line::from(""));
        let sync_span = if zh.soa_in_sync {
            Span::styled("IN SYNC", Style::default().fg(Color::Green))
        } else {
            Span::styled(
                "OUT OF SYNC",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        };
        let apex = zh.zone_apex.as_deref().unwrap_or("-");
        lines.push(Line::from(vec![
            Span::styled(
                format!("Zone & Email Hygiene ({apex}) — SOA: "),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            sync_span,
        ]));
        for soa in &zh.soa_serials {
            let val = match (soa.serial, &soa.error) {
                (Some(s), _) => format!("serial={s}"),
                (None, Some(e)) => format!("ERR: {e}"),
                (None, None) => "no SOA".to_string(),
            };
            lines.push(Line::from(format!(
                "  NS {:<24} {:<15} {val}",
                soa.nameserver, soa.server_ip
            )));
        }
        let spf_summary = match zh.spf_records.len() {
            0 => "none".to_string(),
            1 => zh.spf_records[0].clone(),
            n => format!("MULTIPLE ({n} records — RFC 7208 violation)"),
        };
        lines.push(Line::from(format!("  SPF:   {spf_summary}")));
        let dmarc_summary = match (&zh.dmarc_policy, &zh.dmarc_record) {
            (Some(pol), Some(rec)) => format!("p={pol} ({rec})"),
            (None, Some(rec)) => rec.clone(),
            _ => "none".to_string(),
        };
        lines.push(Line::from(format!("  DMARC: {dmarc_summary}")));
    }

    let drifted_types: BTreeSet<&str> = dns.drift.iter().map(|d| d.record_type.as_str()).collect();
    let mut record_types: BTreeSet<&str> = BTreeSet::new();
    for res in &dns.resolvers {
        for rec in &res.records {
            record_types.insert(rec.record_type.as_str());
        }
    }

    if record_types.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "No DNS records returned by any resolver.",
            Style::default().fg(Color::Yellow),
        )));
    } else {
        for rtype in record_types {
            let is_drifted = drifted_types.contains(rtype);
            lines.push(Line::from(""));
            let mut header_spans = vec![Span::styled(
                format!("── {rtype} Records "),
                Style::default()
                    .fg(if is_drifted {
                        Color::Yellow
                    } else {
                        Color::Cyan
                    })
                    .add_modifier(Modifier::BOLD),
            )];
            if is_drifted {
                header_spans.push(Span::styled(
                    "[DIFF DETECTED]",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            lines.push(Line::from(header_spans));

            for res in &dns.resolvers {
                if res.error.is_some() {
                    continue;
                }
                let vals: Vec<String> = res
                    .records
                    .iter()
                    .filter(|r| r.record_type == rtype)
                    .map(|r| format!("{} (TTL {}s)", r.value, r.ttl))
                    .collect();
                let val_str = if vals.is_empty() {
                    "<none>".to_string()
                } else {
                    vals.join(", ")
                };
                let style = if is_drifted {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default()
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {:<24} ", res.name),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(val_str, style),
                ]));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .scroll((app.scroll_offset, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_trace_tab(
    frame: &mut Frame,
    area: Rect,
    app: &AppState,
    entry: &TargetEntry,
    report: &DiagnosticReport,
) {
    let Some(trace) = &report.trace.data else {
        let msg = report
            .trace
            .error
            .as_ref()
            .map(|e| format!("Trace ERROR [{}]: {}", e.code, e.message))
            .unwrap_or_else(|| {
                "Traceroute probe pending or skipped. Press 'r' to run.".to_string()
            });
        frame.render_widget(
            Paragraph::new(msg).style(Style::default().fg(Color::Yellow)),
            area,
        );
        return;
    };

    let status_span = if trace.reached {
        Span::styled(
            "Reached",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "Incomplete",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            format!(
                "Checked: Trace {}  (interval: {}s, j/k to scroll)",
                format_probe_age(entry, ProbeKind::Trace),
                app.refresh_policy.trace.as_secs()
            ),
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(vec![
            Span::styled("Route: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!(
                "{} hops -> {}  |  Status: ",
                trace.hops.len(),
                trace.target_ip
            )),
            status_span,
            Span::raw(format!("  ({:.1}ms)", us_to_ms(report.trace.duration_us))),
        ]),
        Line::from(""),
    ];

    let max_rtt = trace
        .hops
        .iter()
        .filter_map(|h| h.rtt_us)
        .max()
        .unwrap_or(1)
        .max(1);
    let bar_width = 16usize;

    for hop in &trace.hops {
        match (&hop.ip, hop.rtt_us) {
            (Some(ip), Some(rtt)) => {
                let filled = ((rtt as f64 / max_rtt as f64) * bar_width as f64).round() as usize;
                let fill_n = filled.clamp(1, bar_width);
                let bar = format!(
                    "{}{}",
                    "█".repeat(fill_n),
                    "░".repeat(bar_width.saturating_sub(fill_n))
                );
                let bar_color = if hop.reached_destination {
                    Color::Green
                } else if rtt > 100_000 {
                    Color::Yellow
                } else {
                    Color::Cyan
                };
                let host_str = hop
                    .hostname
                    .as_deref()
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                let mut meta_parts = Vec::new();
                if let Some(asn) = &hop.asn {
                    if let Some(org) = &hop.org {
                        meta_parts.push(format!("{asn} {org}"));
                    } else {
                        meta_parts.push(asn.clone());
                    }
                }
                if let Some(cc) = &hop.country {
                    meta_parts.push(cc.clone());
                }
                let meta_span = if meta_parts.is_empty() {
                    Span::raw("")
                } else {
                    Span::styled(
                        format!("  [{}]", meta_parts.join(" · ")),
                        Style::default().fg(Color::DarkGray),
                    )
                };
                let dest_span = if hop.reached_destination {
                    Span::styled(
                        " [DEST]",
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::raw("")
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {:>2}  ", hop.ttl),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(bar, Style::default().fg(bar_color)),
                    Span::raw(format!(" {:>6.1}ms  {:<15}{host_str}", us_to_ms(rtt), ip)),
                    meta_span,
                    dest_span,
                ]));
            }
            _ => {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {:>2}  {}  * (no response)",
                        hop.ttl,
                        "░".repeat(bar_width)
                    ),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .scroll((app.scroll_offset, 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_assertions_tab(frame: &mut Frame, area: Rect, app: &AppState, report: &DiagnosticReport) {
    if report.assertions.is_empty() {
        frame.render_widget(
            Paragraph::new("No assertions configured for this target.\nDefine [targets.assert] in prowler.toml to enable CI gates.")
                .style(Style::default().fg(Color::DarkGray)),
            area,
        );
        return;
    }

    let header = Row::new(["Status", "Rule", "Expected", "Actual"]).style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = report
        .assertions
        .iter()
        .skip(app.scroll_offset as usize)
        .map(|a| {
            let (status, color) = if a.passed {
                ("PASS", Color::Green)
            } else {
                ("FAIL", Color::Red)
            };
            Row::new([
                Cell::from(status).style(Style::default().fg(color)),
                Cell::from(a.rule.clone()),
                Cell::from(a.expected.clone()),
                Cell::from(a.actual.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(24),
            Constraint::Percentage(30),
            Constraint::Percentage(40),
        ],
    )
    .header(header);

    frame.render_widget(table, area);
}

fn render_add_target_modal(frame: &mut Frame, buf: &str) {
    let area = centered_rect(60, 20, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(" Add Target (Enter to add, Esc to cancel) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let p = Paragraph::new(format!("> {buf}_")).block(block);
    frame.render_widget(p, area);
}

fn render_help_modal(frame: &mut Frame) {
    let area = centered_rect(70, 60, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::default()
        .title(" Prowler Keybindings (Esc to close) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let text = "\
j / k or ↓ / ↑     Select next/prev target (or scroll Detail pane)
Enter (on Targets) Focus Detail pane for selected target
Esc (in Detail)    Return focus to Targets pane
h / l or ← / →     Switch focus between Targets pane and Detail pane
1-6 / Tab / S-Tab  Switch Detail tab (Overview, HTTP, TLS, DNS, Trace, Assertions)
Enter / Space      Expand or collapse selected HTTP hop headers
a / d              Add new target / Delete selected target
r / R              Force full refresh of selected / all targets
p                  Toggle live auto-refresh ON / OFF
?                  Toggle this help modal
q / Ctrl-C         Quit cleanly";
    frame.render_widget(Paragraph::new(text).block(block), area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(v[1])[1]
}

fn us_to_ms(us: u64) -> f64 {
    us as f64 / 1000.0
}
