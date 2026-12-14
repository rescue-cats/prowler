use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_HISTORY_SAMPLES: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySample {
    pub latency_ms: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HistoryStats {
    pub count: usize,
    pub ok_pct: f64,
    pub min_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub max_ms: u64,
    pub jitter_ms: u64,
    pub sparkline: Vec<u64>,
}

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use prowler_core::{
    CheckOptions, DiagnosticReport, FindingSeverity, ProbeKind, ProbeStatus, TargetAssertions,
    TargetInfo, apply_assertions, parse_target, refresh_findings,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRefreshPolicy {
    pub transport: Duration,
    pub http: Duration,
    pub dns: Duration,
    pub tls: Duration,
    pub trace: Duration,
}

impl Default for ProbeRefreshPolicy {
    fn default() -> Self {
        Self {
            transport: Duration::from_secs(15),
            http: Duration::from_secs(15),
            dns: Duration::from_secs(60),
            tls: Duration::from_secs(300),
            trace: Duration::from_secs(300),
        }
    }
}

impl ProbeRefreshPolicy {
    pub fn uniform(interval: Duration) -> Self {
        Self {
            transport: interval,
            http: interval,
            dns: interval,
            tls: interval,
            trace: interval,
        }
    }

    pub fn interval_for(&self, kind: ProbeKind) -> Duration {
        match kind {
            ProbeKind::Transport => self.transport,
            ProbeKind::Http => self.http,
            ProbeKind::Dns => self.dns,
            ProbeKind::Tls => self.tls,
            ProbeKind::Trace => self.trace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    Overview,
    HttpHops,
    TlsCerts,
    Dns,
    Trace,
    Assertions,
}

impl DetailTab {
    pub const ALL: [DetailTab; 6] = [
        DetailTab::Overview,
        DetailTab::HttpHops,
        DetailTab::TlsCerts,
        DetailTab::Dns,
        DetailTab::Trace,
        DetailTab::Assertions,
    ];

    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::HttpHops => 1,
            Self::TlsCerts => 2,
            Self::Dns => 3,
            Self::Trace => 4,
            Self::Assertions => 5,
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = self.index();
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::HttpHops => "2:HTTP/Hops",
            Self::TlsCerts => "3:TLS/Certs",
            Self::Dns => "4:DNS",
            Self::Trace => "5:Trace",
            Self::Assertions => "6:Assertions",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Targets,
    Detail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    AddTarget(String),
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetBadge {
    Loading,
    Pass,
    Warn,
    Fail,
    Idle,
}

#[derive(Debug, Clone)]
pub struct TargetEntry {
    pub name: String,
    pub target: TargetInfo,
    pub options: CheckOptions,
    pub assertions: TargetAssertions,
    pub report: Option<DiagnosticReport>,
    pub is_loading: bool,
    pub last_probe_at: HashMap<ProbeKind, Instant>,
    pub history: VecDeque<HistorySample>,
}

impl TargetEntry {
    pub fn all_probes() -> HashSet<ProbeKind> {
        HashSet::from([
            ProbeKind::Dns,
            ProbeKind::Transport,
            ProbeKind::Tls,
            ProbeKind::Http,
            ProbeKind::Trace,
        ])
    }

    pub fn due_probes(&self, policy: &ProbeRefreshPolicy, now: Instant) -> HashSet<ProbeKind> {
        let mut due = HashSet::new();
        for kind in [
            ProbeKind::Dns,
            ProbeKind::Transport,
            ProbeKind::Tls,
            ProbeKind::Http,
            ProbeKind::Trace,
        ] {
            let interval = policy.interval_for(kind);
            let is_due = self
                .last_probe_at
                .get(&kind)
                .is_none_or(|prev| now.saturating_duration_since(*prev) >= interval);
            if is_due {
                due.insert(kind);
            }
        }
        due
    }

    pub fn merge_report(
        &mut self,
        mut incoming: DiagnosticReport,
        ran_probes: &HashSet<ProbeKind>,
        now: Instant,
    ) {
        for &kind in ran_probes {
            self.last_probe_at.insert(kind, now);
        }

        if let Some(existing) = &mut self.report {
            existing.checked_at = incoming.checked_at;
            existing.total_duration_us = incoming.total_duration_us;
            if ran_probes.contains(&ProbeKind::Dns) {
                existing.dns = incoming.dns;
            }
            if ran_probes.contains(&ProbeKind::Transport) {
                existing.transport = incoming.transport;
            }
            if ran_probes.contains(&ProbeKind::Tls) {
                existing.tls = incoming.tls;
            }
            if ran_probes.contains(&ProbeKind::Http) {
                existing.http = incoming.http;
            }
            if ran_probes.contains(&ProbeKind::Trace) {
                existing.trace = incoming.trace;
            }
            refresh_findings(existing);
            if !self.assertions.is_empty() {
                apply_assertions(existing, &self.assertions);
            }
        } else {
            refresh_findings(&mut incoming);
            if !self.assertions.is_empty() {
                apply_assertions(&mut incoming, &self.assertions);
            }
            self.report = Some(incoming);
        }

        if ran_probes.contains(&ProbeKind::Http) || ran_probes.contains(&ProbeKind::Transport) {
            self.record_history_sample();
        }
    }

    fn record_history_sample(&mut self) {
        let Some(report) = &self.report else {
            return;
        };
        let http_ms = report
            .http
            .data
            .as_ref()
            .and_then(|h| h.hops.last())
            .map(|hop| hop.timings.total_us / 1_000);
        let tcp_ms = report
            .transport
            .data
            .as_ref()
            .and_then(|t| t.tcp.data.as_ref())
            .map(|t| t.connect_us / 1_000);
        let latency_ms = http_ms.or(tcp_ms).unwrap_or(0);
        let ok = report.passed
            && report.http.status != ProbeStatus::Error
            && report.transport.status != ProbeStatus::Error;

        if self.history.len() >= MAX_HISTORY_SAMPLES {
            self.history.pop_front();
        }
        self.history.push_back(HistorySample { latency_ms, ok });
    }

    pub fn history_stats(&self) -> Option<HistoryStats> {
        if self.history.is_empty() {
            return None;
        }
        let count = self.history.len();
        let ok_count = self.history.iter().filter(|s| s.ok).count();
        let ok_pct = (ok_count as f64 * 100.0) / count as f64;
        let sparkline: Vec<u64> = self.history.iter().map(|s| s.latency_ms).collect();

        let mut sorted: Vec<u64> = self
            .history
            .iter()
            .filter(|s| s.ok)
            .map(|s| s.latency_ms)
            .collect();
        if sorted.is_empty() {
            sorted = sparkline.clone();
        }
        sorted.sort_unstable();

        let min_ms = *sorted.first().unwrap_or(&0);
        let max_ms = *sorted.last().unwrap_or(&0);
        let p50_ms = sorted[sorted.len() / 2];
        let p95_idx = ((sorted.len().saturating_sub(1)) * 95) / 100;
        let p95_ms = sorted[p95_idx];

        let jitter_ms = if sparkline.len() >= 2 {
            let diffs: u64 = sparkline.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
            diffs / (sparkline.len() as u64 - 1)
        } else {
            0
        };

        Some(HistoryStats {
            count,
            ok_pct,
            min_ms,
            p50_ms,
            p95_ms,
            max_ms,
            jitter_ms,
            sparkline,
        })
    }

    pub fn badge(&self) -> TargetBadge {
        if self.is_loading {
            return TargetBadge::Loading;
        }
        let Some(r) = &self.report else {
            return TargetBadge::Idle;
        };
        let has_error_finding = r
            .findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Error);
        if !r.passed
            || has_error_finding
            || r.dns.status == ProbeStatus::Error
            || r.transport.status == ProbeStatus::Error
            || r.tls.status == ProbeStatus::Error
            || r.http.status == ProbeStatus::Error
        {
            return TargetBadge::Fail;
        }

        let has_warn_finding = r
            .findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Warn);
        if has_warn_finding {
            TargetBadge::Warn
        } else {
            TargetBadge::Pass
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    RefreshSelected(usize),
    RefreshAll,
}

pub struct AppState {
    pub targets: Vec<TargetEntry>,
    pub default_options: CheckOptions,
    pub selected_target: usize,
    pub active_tab: DetailTab,
    pub focus: FocusPane,
    pub live_refresh: bool,
    pub refresh_policy: ProbeRefreshPolicy,
    pub selected_hop: usize,
    pub expanded_hops: HashSet<usize>,
    pub selected_cert: usize,
    pub scroll_offset: u16,
    pub input_mode: InputMode,
    pub status_message: Option<String>,
}

impl AppState {
    pub fn new(
        targets: Vec<TargetEntry>,
        refresh_policy: ProbeRefreshPolicy,
        default_options: CheckOptions,
    ) -> Self {
        Self {
            targets,
            default_options,
            selected_target: 0,
            active_tab: DetailTab::Overview,
            focus: FocusPane::Targets,
            live_refresh: true,
            refresh_policy,
            selected_hop: 0,
            expanded_hops: HashSet::new(),
            selected_cert: 0,
            scroll_offset: 0,
            input_mode: InputMode::Normal,
            status_message: None,
        }
    }

    pub fn current_target(&self) -> Option<&TargetEntry> {
        self.targets.get(self.selected_target)
    }

    pub fn reset_detail_selection(&mut self) {
        self.selected_hop = 0;
        self.expanded_hops.clear();
        self.selected_cert = 0;
        self.scroll_offset = 0;
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }

        match &mut self.input_mode {
            InputMode::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
                ) {
                    self.input_mode = InputMode::Normal;
                }
                return Action::None;
            }
            InputMode::AddTarget(buf) => match key.code {
                KeyCode::Esc => {
                    self.input_mode = InputMode::Normal;
                    self.status_message = None;
                    return Action::None;
                }
                KeyCode::Backspace => {
                    buf.pop();
                    return Action::None;
                }
                KeyCode::Char(c) => {
                    buf.push(c);
                    return Action::None;
                }
                KeyCode::Enter => {
                    let raw = buf.trim().to_string();
                    self.input_mode = InputMode::Normal;
                    if raw.is_empty() {
                        return Action::None;
                    }
                    match parse_target(&raw) {
                        Ok(target) => {
                            let idx = self.targets.len();
                            self.targets.push(TargetEntry {
                                name: raw,
                                target,
                                options: self.default_options.clone(),
                                assertions: TargetAssertions::default(),
                                report: None,
                                is_loading: false,
                                last_probe_at: HashMap::new(),
                                history: VecDeque::new(),
                            });
                            self.selected_target = idx;
                            self.reset_detail_selection();
                            self.status_message = None;
                            return Action::RefreshSelected(idx);
                        }
                        Err(err) => {
                            self.status_message = Some(format!("Invalid target: {err}"));
                            return Action::None;
                        }
                    }
                }
                _ => return Action::None,
            },
            InputMode::Normal => {}
        }

        match key.code {
            KeyCode::Char('q') => Action::Quit,
            KeyCode::Char('?') => {
                self.input_mode = InputMode::Help;
                Action::None
            }
            KeyCode::Char('a') => {
                self.input_mode = InputMode::AddTarget(String::new());
                self.status_message = None;
                Action::None
            }
            KeyCode::Char('d') => {
                if self.focus == FocusPane::Targets && !self.targets.is_empty() {
                    self.targets.remove(self.selected_target);
                    if self.selected_target >= self.targets.len() && !self.targets.is_empty() {
                        self.selected_target = self.targets.len() - 1;
                    }
                    self.reset_detail_selection();
                }
                Action::None
            }
            KeyCode::Char('p') => {
                self.live_refresh = !self.live_refresh;
                Action::None
            }
            KeyCode::Char('r') => {
                if !self.targets.is_empty() {
                    Action::RefreshSelected(self.selected_target)
                } else {
                    Action::None
                }
            }
            KeyCode::Char('R') => {
                if !self.targets.is_empty() {
                    Action::RefreshAll
                } else {
                    Action::None
                }
            }
            KeyCode::Char('1') => {
                self.active_tab = DetailTab::Overview;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Char('2') => {
                self.active_tab = DetailTab::HttpHops;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Char('3') => {
                self.active_tab = DetailTab::TlsCerts;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Char('4') => {
                self.active_tab = DetailTab::Dns;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Char('5') => {
                self.active_tab = DetailTab::Trace;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Char('6') => {
                self.active_tab = DetailTab::Assertions;
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                self.scroll_offset = 0;
                Action::None
            }
            KeyCode::Esc => {
                self.focus = FocusPane::Targets;
                Action::None
            }
            KeyCode::Char('h') | KeyCode::Left => {
                self.focus = FocusPane::Targets;
                Action::None
            }
            KeyCode::Char('l') | KeyCode::Right => {
                self.focus = FocusPane::Detail;
                Action::None
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.move_down();
                Action::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.move_up();
                Action::None
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                if self.focus == FocusPane::Targets {
                    if !self.targets.is_empty() {
                        self.focus = FocusPane::Detail;
                    }
                } else {
                    self.toggle_expand();
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    fn move_down(&mut self) {
        match self.focus {
            FocusPane::Targets => {
                if !self.targets.is_empty() && self.selected_target + 1 < self.targets.len() {
                    self.selected_target += 1;
                    self.reset_detail_selection();
                }
            }
            FocusPane::Detail => match self.active_tab {
                DetailTab::HttpHops => {
                    let hop_count = self
                        .current_target()
                        .and_then(|t| t.report.as_ref())
                        .and_then(|r| r.http.data.as_ref())
                        .map(|h| h.hops.len())
                        .unwrap_or(0);
                    if hop_count > 0 && self.selected_hop + 1 < hop_count {
                        self.selected_hop += 1;
                    }
                }
                DetailTab::TlsCerts => {
                    let cert_count = self
                        .current_target()
                        .and_then(|t| t.report.as_ref())
                        .and_then(|r| r.tls.data.as_ref())
                        .map(|t| t.certificates.len())
                        .unwrap_or(0);
                    if cert_count > 0 && self.selected_cert + 1 < cert_count {
                        self.selected_cert += 1;
                    }
                }
                DetailTab::Overview | DetailTab::Dns | DetailTab::Trace | DetailTab::Assertions => {
                    self.scroll_offset = self.scroll_offset.saturating_add(1);
                }
            },
        }
    }

    fn move_up(&mut self) {
        match self.focus {
            FocusPane::Targets => {
                if self.selected_target > 0 {
                    self.selected_target -= 1;
                    self.reset_detail_selection();
                }
            }
            FocusPane::Detail => match self.active_tab {
                DetailTab::HttpHops => {
                    self.selected_hop = self.selected_hop.saturating_sub(1);
                }
                DetailTab::TlsCerts => {
                    self.selected_cert = self.selected_cert.saturating_sub(1);
                }
                DetailTab::Overview | DetailTab::Dns | DetailTab::Trace | DetailTab::Assertions => {
                    self.scroll_offset = self.scroll_offset.saturating_sub(1);
                }
            },
        }
    }

    fn toggle_expand(&mut self) {
        if self.active_tab == DetailTab::HttpHops {
            if self.expanded_hops.contains(&self.selected_hop) {
                self.expanded_hops.remove(&self.selected_hop);
            } else {
                self.expanded_hops.insert(self.selected_hop);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn handles_navigation_tabs_focus_pause_add_and_delete() {
        let t1 = TargetEntry {
            name: "a".to_string(),
            target: parse_target("https://a.example.com").unwrap(),
            options: CheckOptions::default(),
            assertions: TargetAssertions::default(),
            report: None,
            is_loading: false,
            last_probe_at: HashMap::new(),
            history: VecDeque::new(),
        };
        let t2 = TargetEntry {
            name: "b".to_string(),
            target: parse_target("https://b.example.com").unwrap(),
            options: CheckOptions::default(),
            assertions: TargetAssertions::default(),
            report: None,
            is_loading: false,
            last_probe_at: HashMap::new(),
            history: VecDeque::new(),
        };

        let mut app = AppState::new(
            vec![t1, t2],
            ProbeRefreshPolicy::default(),
            CheckOptions::default(),
        );
        assert_eq!(app.active_tab, DetailTab::Overview);
        assert_eq!(app.focus, FocusPane::Targets);

        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.selected_target, 1);

        // Enter on target switches focus to Detail; Esc returns to Targets
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.focus, FocusPane::Detail);
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.focus, FocusPane::Targets);

        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.active_tab, DetailTab::HttpHops);
        app.handle_key(key(KeyCode::BackTab));
        assert_eq!(app.active_tab, DetailTab::Overview);

        app.handle_key(key(KeyCode::Char('4')));
        assert_eq!(app.active_tab, DetailTab::Dns);

        app.handle_key(key(KeyCode::Char('p')));
        assert!(!app.live_refresh);

        app.handle_key(key(KeyCode::Char('a')));
        for ch in "example.org".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        let act = app.handle_key(key(KeyCode::Enter));
        assert_eq!(act, Action::RefreshSelected(2));
        assert_eq!(app.targets.len(), 3);

        app.handle_key(key(KeyCode::Char('d')));
        assert_eq!(app.targets.len(), 2);
        assert_eq!(app.selected_target, 1);
    }

    #[test]
    fn due_probes_respects_per_probe_intervals() {
        let mut entry = TargetEntry {
            name: "a".to_string(),
            target: parse_target("https://a.example.com").unwrap(),
            options: CheckOptions::default(),
            assertions: TargetAssertions::default(),
            report: None,
            is_loading: false,
            last_probe_at: HashMap::new(),
            history: VecDeque::new(),
        };
        let policy = ProbeRefreshPolicy {
            transport: Duration::from_secs(15),
            http: Duration::from_secs(15),
            dns: Duration::from_secs(60),
            tls: Duration::from_secs(180),
            trace: Duration::from_secs(300),
        };
        let t0 = Instant::now();
        assert_eq!(entry.due_probes(&policy, t0).len(), 5);

        for k in TargetEntry::all_probes() {
            entry.last_probe_at.insert(k, t0);
        }

        let due_20s = entry.due_probes(&policy, t0 + Duration::from_secs(20));
        assert!(due_20s.contains(&ProbeKind::Transport));
        assert!(due_20s.contains(&ProbeKind::Http));
        assert!(!due_20s.contains(&ProbeKind::Dns));
        assert!(!due_20s.contains(&ProbeKind::Tls));
        assert!(!due_20s.contains(&ProbeKind::Trace));
    }
}
