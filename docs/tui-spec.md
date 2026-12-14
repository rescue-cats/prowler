---
id: tui-spec
title: Interactive TUI Specification (ratatui)
summary: Elm-style async event loop, split-pane layout, detail tabs, and keybindings for prowler tui.
when_to_read: Implementing or modifying anything under crates/prowler-cli/src/tui/.
depends_on: [schema, cli-and-config]
status: active
---

# Interactive TUI Specification (`ratatui` + `crossterm`)

All TUI code lives exclusively in `crates/prowler-cli/src/tui/` and consumes only `DiagnosticReport` from `prowler-core`.

## 1. Async State Architecture (Elm / TEA Pattern)

Never block the terminal render loop on network I/O.

- **`AppState`:** Holds `targets: Vec<TargetEntry>` (config + latest `Option<DiagnosticReport>` + `is_loading: bool` + per-probe `last_probe_at: HashMap<ProbeKind, Instant>`), `selected_target: usize`, `active_tab: DetailTab`, `live_refresh: bool`, `refresh_policy: ProbeRefreshPolicy` (configurable via `[tui.refresh]` in `prowler.toml` or `--refresh`), `scroll_offset: u16`, `expanded_hops: HashSet<usize>`, and `cert_index: usize`.
- **Per-Probe Scheduling & Merge:** Auto-refresh ticks only run probes whose interval has elapsed (`transport_secs`, `http_secs`/`https_secs`, `dns_secs`, `tls_secs`, `trace_secs`), merging updated sections into the cached `DiagnosticReport`, refreshing findings, recording in-memory history samples (up to 60), and re-evaluating assertions. Manual `r` / `R` always force a full refresh of all 5 probes.
- **Event Bus (`tokio::sync::mpsc`):**
  - `Event::Key(KeyEvent)` — from dedicated `crossterm` event task.
  - `Event::Tick` — periodic UI redraw / live-refresh trigger.
  - `Event::ProbeStarted(usize)` / `Event::ProbeCompleted(usize, DiagnosticReport)` — sent by background `tokio::spawn` tasks calling `prowler_core::run_check(...)`.
- **Clean Terminal Restoration:** Always restore raw mode and alternate screen on exit **and** inside a panic hook.

## 2. Split-Pane Layout

```text
┌─ Prowler TUI ─── [Live: ON http:15s tcp:15s dns:60s tls:300s trace:300s] [? Help] ─┐
│ Targets (28%) [ACTIVE] │ Detail View (72%)                                          │
│                        │ [1:Overview][2:HTTP][3:TLS][4:DNS][5:Trace][6:Assertions]  │
│ > ● api.example.com    │ ────────────────────────────────────────────────────────── │
│     42ms · h2 200      │  Diagnosis & Findings + Layer Summary + Waterfall          │
│   ▲ edge.example.com   │  + Key Headers                                             │
│     310ms · 1 issue(s) │  ── Latency Trend Sparkline (60 samples · p50/p95/jitter)  │
│   ✖ old.example.com    │                                                            │
│     cert expires 3d    │                                                            │
├────────────────────────┴────────────────────────────────────────────────────────────┤
│ j/k:Move  Enter:Inspect  a:Add  d:Del  1-6/Tab:Views  r/R:Refresh  p:Pause  q:Quit  │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

### Status Badges (Left Pane)
- `●` (Green): All probes ok & assertions passed.
- `▲` (Yellow): Probes ok, but warning condition (e.g., DNS resolver drift, cert < 30d).
- `✖` (Red): Assertion failure or probe error.
- `◌` (Cyan/Dim): Probe currently in flight.

## 3. Detail Tabs (Right Pane)

1. **`1: Overview` (Default Landing View):**
   - Top **Diagnosis & Findings** card with color-coded `[ERROR]`/`[WARN]`/`[INFO]` root causes and actionable hints.
   - 4-layer at-a-glance health strip (`DNS`, `Transport`, `TLS`, `HTTP`) with per-probe freshness timestamps.
   - Proportional horizontal HTTP waterfall bars (`DNS` | `TCP/QUIC` | `TLS` | `TTFB` | `Transfer`), key diagnostic response headers, and an in-memory **Latency Trend Sparkline** (last 60 samples: uptime %, min/p50/p95/max, jitter).
2. **`2: HTTP / Hops`:**
   - Full redirect hop list with per-hop phase timings; pressing `Enter` expands/collapses response headers.
3. **`3: TLS / Certs`:**
   - Handshake summary: TLS version, cipher suite, ALPN, key-exchange group, chain completeness + exact `chain_error`, SAN match status, OCSP stapling.
   - Certificate chain list (`Leaf` -> `Intermediate` -> `Root`); `j/k` drills into subject, issuer, SANs, validity dates, days until expiry, readable signature algorithm, serial.
4. **`4: DNS`:**
   - Resolver summary strip (`rcode`, latency, `[AD]`), **Zone & Email Hygiene** (authoritative NS SOA serial sync, SPF, DMARC policy), followed by stacked per-record-type sections with full wrapped values, TTLs, and `[DIFF DETECTED]` highlights.
5. **`5: Trace`:**
   - Pure-Rust unprivileged traceroute (`IP_RECVERR`) hop path with proportional RTT latency bars, IP, PTR reverse-DNS hostname, Team Cymru `[AS<num> <ORG> · <CC>]` tag, and `[DEST]` badge.
6. **`6: Assertions`:**
   - Table of all `AssertionResult` rows (`PASS`/`FAIL`, rule, expected, actual).

## 4. Keybindings

| Key(s) | Action |
| :--- | :--- |
| `j` / `k` or `↓` / `↑` | Select next / previous target (or scroll focused detail pane) |
| `Enter` (on Targets) / `Esc` (in Detail) | Focus Detail pane / Return focus to Targets pane |
| `h` / `l` or `←` / `→` | Switch focus between Targets pane and Detail pane |
| `1`–`6` or `Tab` / `Shift-Tab` | Switch active Detail tab |
| `Enter` / `Space` (in Detail) | Expand/collapse selected HTTP hop headers |
| `a` / `d` | Add a new target / delete selected target (when Targets pane focused) |
| `r` | Trigger immediate full refresh of selected target (`R` refreshes all targets) |
| `p` | Toggle live auto-refresh ON / OFF |
| `q` / `Ctrl-C` | Exit cleanly |
