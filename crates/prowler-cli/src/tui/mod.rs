pub mod state;
pub mod ui;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event as CEvent, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use prowler_core::{CheckOptions, DiagnosticReport, ProbeKind, parse_target, run_check};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc;

use crate::config::load_config;
use crate::output::parse_watch_duration;
use crate::tui::state::{Action, AppState, ProbeRefreshPolicy, TargetEntry};

enum AppEvent {
    Key(KeyEvent),
    Tick,
    ProbeStarted(usize),
    ProbeCompleted(usize, Box<DiagnosticReport>, HashSet<ProbeKind>),
}

pub async fn run_tui(config_arg: Option<PathBuf>, refresh_override: Option<String>) -> ExitCode {
    let (targets, mut refresh_policy, default_options) = match load_initial_state(config_arg) {
        Ok(triple) => triple,
        Err(err) => {
            eprintln!("error: {err:#}");
            return ExitCode::from(2);
        }
    };

    if let Some(raw) = refresh_override {
        match parse_watch_duration(&raw) {
            Ok(d) => refresh_policy = ProbeRefreshPolicy::uniform(d),
            Err(err) => {
                eprintln!("error: invalid --refresh duration '{raw}': {err}");
                return ExitCode::from(2);
            }
        }
    }

    if let Err(err) = run_tui_loop(targets, refresh_policy, default_options).await {
        eprintln!("error: TUI failed: {err:#}");
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}

fn discover_default_config() -> Option<PathBuf> {
    let local = Path::new("prowler.toml");
    if local.exists() {
        return Some(local.to_path_buf());
    }

    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        let candidate = PathBuf::from(xdg).join("prowler").join("prowler.toml");
        if candidate.exists() {
            return Some(candidate);
        }
    }

    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let candidate = PathBuf::from(home)
            .join(".config")
            .join("prowler")
            .join("prowler.toml");
        if candidate.exists() {
            return Some(candidate);
        }
    }

    None
}

fn load_initial_state(
    config_arg: Option<PathBuf>,
) -> anyhow::Result<(Vec<TargetEntry>, ProbeRefreshPolicy, CheckOptions)> {
    let config_path = config_arg.or_else(discover_default_config);

    let Some(path) = config_path else {
        return Ok((
            Vec::new(),
            ProbeRefreshPolicy::default(),
            CheckOptions::default(),
        ));
    };

    let cfg = load_config(&path, false)?;
    let policy = ProbeRefreshPolicy {
        transport: Duration::from_secs(cfg.tui.refresh.transport_secs),
        http: Duration::from_secs(cfg.tui.refresh.http_secs),
        dns: Duration::from_secs(cfg.tui.refresh.dns_secs),
        tls: Duration::from_secs(cfg.tui.refresh.tls_secs),
        trace: Duration::from_secs(cfg.tui.refresh.trace_secs),
    };
    let default_options = CheckOptions {
        timeout: Duration::from_millis(cfg.defaults.timeout_ms),
        include_public_dns: cfg.defaults.include_public_dns,
        max_redirects: cfg.defaults.max_redirects,
        ..CheckOptions::default()
    };

    let mut entries = Vec::with_capacity(cfg.targets.len());
    for t in cfg.targets {
        let target = parse_target(&t.url)?;
        let pin = t.protocol_pin()?;
        let origin_ip = t.parsed_origin_ip()?;
        let http_headers: Vec<(String, String)> = t.headers.into_iter().collect();
        let opts = CheckOptions {
            protocol_pin: pin,
            origin_ip,
            http_headers,
            ..default_options.clone()
        };
        entries.push(TargetEntry {
            name: t.name.unwrap_or_else(|| t.url.clone()),
            target,
            options: opts,
            assertions: t.assert,
            report: None,
            is_loading: false,
            last_probe_at: HashMap::new(),
            history: VecDeque::new(),
        });
    }

    Ok((entries, policy, default_options))
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original(info);
    }));
}

async fn run_tui_loop(
    targets: Vec<TargetEntry>,
    refresh_policy: ProbeRefreshPolicy,
    default_options: CheckOptions,
) -> anyhow::Result<()> {
    install_panic_hook();
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_event_loop(&mut terminal, targets, refresh_policy, default_options).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    res
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    targets: Vec<TargetEntry>,
    refresh_policy: ProbeRefreshPolicy,
    default_options: CheckOptions,
) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::channel::<AppEvent>(128);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let key_tx = tx.clone();
    let stop_reader = stop_flag.clone();
    std::thread::spawn(move || {
        while !stop_reader.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(100)).unwrap_or(false)
                && let Ok(CEvent::Key(key)) = event::read()
                && key.kind == KeyEventKind::Press
                && key_tx.blocking_send(AppEvent::Key(key)).is_err()
            {
                break;
            }
        }
    });

    let tick_tx = tx.clone();
    let tick_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        loop {
            interval.tick().await;
            if tick_tx.send(AppEvent::Tick).await.is_err() {
                break;
            }
        }
    });

    let mut app = AppState::new(targets, refresh_policy, default_options);

    // Initial full probe across all configured targets
    spawn_all_full_probes(&mut app, &tx);

    loop {
        terminal.draw(|f| ui::draw(f, &app))?;

        let Some(ev) = rx.recv().await else {
            break;
        };

        match ev {
            AppEvent::Key(key) => match app.handle_key(key) {
                Action::Quit => break,
                Action::RefreshSelected(idx) => {
                    spawn_probes_for(&mut app, idx, TargetEntry::all_probes(), &tx);
                }
                Action::RefreshAll => spawn_all_full_probes(&mut app, &tx),
                Action::None => {}
            },
            AppEvent::Tick => {
                if app.live_refresh {
                    let now = Instant::now();
                    let policy = app.refresh_policy;
                    for idx in 0..app.targets.len() {
                        if app.targets[idx].is_loading {
                            continue;
                        }
                        let due = app.targets[idx].due_probes(&policy, now);
                        if !due.is_empty() {
                            spawn_probes_for(&mut app, idx, due, &tx);
                        }
                    }
                }
            }
            AppEvent::ProbeStarted(idx) => {
                if let Some(entry) = app.targets.get_mut(idx) {
                    entry.is_loading = true;
                }
            }
            AppEvent::ProbeCompleted(idx, report, ran_probes) => {
                if let Some(entry) = app.targets.get_mut(idx) {
                    entry.is_loading = false;
                    entry.merge_report(*report, &ran_probes, Instant::now());
                }
            }
        }
    }

    stop_flag.store(true, Ordering::Relaxed);
    tick_task.abort();
    Ok(())
}

fn spawn_all_full_probes(app: &mut AppState, tx: &mpsc::Sender<AppEvent>) {
    for idx in 0..app.targets.len() {
        spawn_probes_for(app, idx, TargetEntry::all_probes(), tx);
    }
}

fn spawn_probes_for(
    app: &mut AppState,
    idx: usize,
    probes: HashSet<ProbeKind>,
    tx: &mpsc::Sender<AppEvent>,
) {
    let Some(entry) = app.targets.get_mut(idx) else {
        return;
    };
    if entry.is_loading || probes.is_empty() {
        return;
    }
    entry.is_loading = true;

    let target = entry.target.clone();
    let mut opts = entry.options.clone();
    opts.only_probes = Some(probes.clone());
    let tx = tx.clone();

    tokio::spawn(async move {
        let _ = tx.send(AppEvent::ProbeStarted(idx)).await;
        let report = run_check(&target, &opts).await;
        let _ = tx
            .send(AppEvent::ProbeCompleted(idx, Box::new(report), probes))
            .await;
    });
}
