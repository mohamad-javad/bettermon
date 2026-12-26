use anyhow::{Context, Result};
use bettermon::cli::CliArgs;
use bettermon::collectors::ethtool::EthtoolCollector;
use bettermon::collectors::netlink::collect_links_and_addrs;
use bettermon::collectors::procfs::{collect_snmp_summary, collect_softnet_stat};
use bettermon::ebpf::btf::DropReasonResolver;
use bettermon::ebpf::{EbpfEngine, EbpfRawData};
use bettermon::metrics::MetricsEngine;
use bettermon::model::{EbpfEngineStatus, Snapshot};
use bettermon::tuning::TuningManager;
use bettermon::ui::tabs::tuning::TuningModal;
use bettermon::ui::widgets::{fmt_count_mode, fmt_rate_unit, DisplayPrefs};
use bettermon::ui::{self, AppState};
use clap::Parser;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

enum CollectorCmd {
    ToggleRepairChecksum,
    ResetErrors,
    RestoreErrors,
    SetPaused(bool),
    Shutdown,
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
        enable_raw_mode().context("enable raw mode")?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)
            .context("enter alternate screen")?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend).context("init ratatui terminal")?;
        Ok(terminal)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
    }
}

struct Runtime {
    ethtool: EthtoolCollector,
    metrics: MetricsEngine,
    ebpf: Option<EbpfEngine>,
    fallback_resolver: DropReasonResolver,
    ebpf_last_error: Option<String>,
    is_root: bool,
    hostname: String,
    kernel_release: String,
    interval_ms: u64,
}

impl Runtime {
    fn new(args: &CliArgs) -> Self {
        let is_root = unsafe { libc::geteuid() == 0 };
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "linux".to_string());
        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let fallback_resolver = DropReasonResolver::load();
        let mut ebpf = None;
        let mut ebpf_last_error = None;

        if !args.no_ebpf {
            let init_ifaces = collect_links_and_addrs()
                .unwrap_or_default()
                .into_iter()
                .map(|l| (l.ifindex, l.name))
                .collect::<Vec<_>>();
            match EbpfEngine::start(&init_ifaces, args.repair_checksum) {
                Ok(engine) => ebpf = Some(engine),
                Err(e) => {
                    ebpf_last_error = Some(e.to_string());
                }
            }
        } else {
            ebpf_last_error = Some("Disabled via --no-ebpf".to_string());
        }

        Self {
            ethtool: EthtoolCollector::new(),
            metrics: MetricsEngine::new(),
            ebpf,
            fallback_resolver,
            ebpf_last_error,
            is_root,
            hostname,
            kernel_release,
            interval_ms: args.interval_ms.max(100),
        }
    }

    fn sample(&mut self) -> Result<Snapshot> {
        let links = collect_links_and_addrs().context("collect netlink interfaces")?;
        let iface_pairs: Vec<(u32, String)> =
            links.iter().map(|l| (l.ifindex, l.name.clone())).collect();

        let mut eth_map = HashMap::with_capacity(links.len());
        for l in &links {
            eth_map.insert(l.ifindex, self.ethtool.collect(l.ifindex, &l.name));
        }

        let (ebpf_raw, attached_ifaces, ebpf_status) = if let Some(engine) = self.ebpf.as_mut() {
            engine.sync_interfaces(&iface_pairs);
            let raw = engine.read_snapshot();
            let attached = engine.attached_ifaces.clone();
            let xdp_cnt = attached.values().filter(|a| a.xdp_attached).count();
            let tc_cnt = attached.values().filter(|a| a.tc_attached).count();
            let status = EbpfEngineStatus {
                active: true,
                tracepoints_attached: engine.tracepoints_attached,
                repair_checksum_enabled: engine.repair_checksum,
                btf_reasons_loaded: engine.resolver.len(),
                xdp_attached_count: xdp_cnt,
                tc_attached_count: tc_cnt,
                status_message: if engine.load_warning.is_some() {
                    "CO-RE eBPF active (partial fallback — see note below)".to_string()
                } else {
                    "CO-RE eBPF probes attached (XDP + TC + tp_btf)".to_string()
                },
                last_error: engine.load_warning.clone(),
            };
            (raw, attached, status)
        } else {
            let status = EbpfEngineStatus {
                active: false,
                tracepoints_attached: false,
                repair_checksum_enabled: false,
                btf_reasons_loaded: self.fallback_resolver.len(),
                xdp_attached_count: 0,
                tc_attached_count: 0,
                status_message: if self.is_root {
                    "eBPF load failed despite root privileges (see details below)".to_string()
                } else {
                    "Running without eBPF (run with sudo for XDP/TC/kfree_skb)".to_string()
                },
                last_error: self.ebpf_last_error.clone(),
            };
            (EbpfRawData::default(), HashMap::new(), status)
        };

        let softnet = collect_softnet_stat();
        let snmp = collect_snmp_summary();
        let resolver = self
            .ebpf
            .as_ref()
            .map(|e| &e.resolver)
            .unwrap_or(&self.fallback_resolver);

        Ok(self.metrics.build_snapshot(
            Instant::now(),
            self.interval_ms,
            self.is_root,
            self.hostname.clone(),
            self.kernel_release.clone(),
            links,
            eth_map,
            ebpf_status,
            &ebpf_raw,
            &attached_ifaces,
            resolver,
            softnet,
            snmp,
        ))
    }

    fn toggle_repair_checksum(&mut self) {
        if let Some(engine) = self.ebpf.as_mut() {
            let target = !engine.repair_checksum;
            if let Err(e) = engine.set_repair_checksum(target) {
                self.ebpf_last_error = Some(e.to_string());
            } else {
                self.ebpf_last_error = None;
            }
        }
    }
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
        default_hook(info);
    }));
}

fn selected_iface_name<'a>(snap: &'a Snapshot, state: &AppState) -> &'a str {
    snap.interfaces
        .get(state.selected_iface)
        .map(|i| i.link.name.as_str())
        .unwrap_or("")
}

fn handle_tuning_modal_key(
    key: crossterm::event::KeyEvent,
    state: &mut AppState,
    snap: &Snapshot,
    tuning_mgr: &mut TuningManager,
) {
    let iface_name = selected_iface_name(snap, state).to_string();
    let current_modal = std::mem::replace(&mut state.tuning.modal, TuningModal::None);

    match current_modal {
        TuningModal::None => {}
        TuningModal::Search => match key.code {
            KeyCode::Esc => {
                state.tuning.search_query.clear();
                state.tuning.clamp();
            }
            KeyCode::Enter => {
                state.tuning.clamp();
            }
            KeyCode::Backspace => {
                state.tuning.search_query.pop();
                state.tuning.param_idx = 0;
                state.tuning.clamp();
                state.tuning.modal = TuningModal::Search;
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                state.tuning.search_query.push(c);
                state.tuning.param_idx = 0;
                state.tuning.clamp();
                state.tuning.modal = TuningModal::Search;
            }
            _ => {
                state.tuning.modal = TuningModal::Search;
            }
        },
        TuningModal::ConfirmRevertAll => match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => match tuning_mgr.revert_all_to_defaults() {
                Ok(msg) => {
                    state.tuning.refresh_all(tuning_mgr, &iface_name);
                    state.tuning.set_status(msg, false);
                }
                Err(e) => {
                    state.tuning.set_status(format!("Revert all failed: {e}"), true);
                }
            },
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                state.tuning.set_status("Revert all cancelled.", false);
            }
            _ => {
                state.tuning.modal = TuningModal::ConfirmRevertAll;
            }
        },
        TuningModal::Edit {
            item_id,
            mut input,
            ..
        } => match key.code {
            KeyCode::Esc => {}
            KeyCode::Enter => {
                if let Some(item) = state.tuning.find_item_by_id(&item_id).cloned() {
                    match tuning_mgr.apply_item(&item, &input) {
                        Ok(msg) => {
                            state.tuning.refresh_all(tuning_mgr, &iface_name);
                            state.tuning.set_status(msg, false);
                        }
                        Err(e) => {
                            state.tuning.modal = TuningModal::Edit {
                                item_id,
                                input,
                                error: Some(e.to_string()),
                            };
                        }
                    }
                }
            }
            KeyCode::Backspace => {
                input.pop();
                state.tuning.modal = TuningModal::Edit {
                    item_id,
                    input,
                    error: None,
                };
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                input.push(c);
                state.tuning.modal = TuningModal::Edit {
                    item_id,
                    input,
                    error: None,
                };
            }
            _ => {
                state.tuning.modal = TuningModal::Edit {
                    item_id,
                    input,
                    error: None,
                };
            }
        },
    }
}

fn handle_event(
    ev: Event,
    state: &mut AppState,
    snap: &Snapshot,
    cmd_tx: &mpsc::Sender<CollectorCmd>,
    tuning_mgr: &mut TuningManager,
) {
    match ev {
        Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
            if state.active_tab == 5 && state.tuning.is_modal_open() {
                handle_tuning_modal_key(key, state, snap, tuning_mgr);
                return;
            }

            let iface_name = selected_iface_name(snap, state).to_string();

            // Tab 6 Tuning-specific shortcuts (processed before global `u`/`n` etc.).
            if state.active_tab == 5 {
                match key.code {
                    KeyCode::Char('m') if key.kind == KeyEventKind::Press => {
                        state.tuning.switch_domain(tuning_mgr, &iface_name);
                        return;
                    }
                    KeyCode::Char('h') | KeyCode::Char('[') => {
                        state.tuning.prev_group();
                        return;
                    }
                    KeyCode::Char('l') | KeyCode::Char(']') => {
                        state.tuning.next_group();
                        return;
                    }
                    KeyCode::Char('/') if key.kind == KeyEventKind::Press => {
                        state.tuning.modal = TuningModal::Search;
                        return;
                    }
                    KeyCode::Enter | KeyCode::Char('e') if key.kind == KeyEventKind::Press => {
                        state.tuning.open_edit_modal();
                        return;
                    }
                    KeyCode::Char(' ') if key.kind == KeyEventKind::Press => {
                        if let Some(item) = state.tuning.selected_item().cloned() {
                            if item.read_only || !item.available {
                                state.tuning.set_status(
                                    format!("'{}' is read-only or unavailable.", item.name),
                                    true,
                                );
                            } else if let Some(next_val) = item.kind.next_toggle_value(&item.current)
                            {
                                match tuning_mgr.apply_item(&item, &next_val) {
                                    Ok(msg) => {
                                        state.tuning.refresh_all(tuning_mgr, &iface_name);
                                        state.tuning.set_status(msg, false);
                                    }
                                    Err(e) => {
                                        state.tuning.set_status(format!("Apply failed: {e}"), true);
                                    }
                                }
                            } else {
                                state.tuning.open_edit_modal();
                            }
                        }
                        return;
                    }
                    KeyCode::Char('x') | KeyCode::Backspace if key.kind == KeyEventKind::Press => {
                        if let Some(item) = state.tuning.selected_item().cloned() {
                            match tuning_mgr.revert_item(&item) {
                                Ok(msg) => {
                                    state.tuning.refresh_all(tuning_mgr, &iface_name);
                                    state.tuning.set_status(msg, false);
                                }
                                Err(e) => {
                                    state.tuning.set_status(format!("Revert failed: {e}"), true);
                                }
                            }
                        }
                        return;
                    }
                    KeyCode::Char('P') | KeyCode::Char('w') if key.kind == KeyEventKind::Press => {
                        match tuning_mgr.persist_current_overrides(
                            &state.tuning.sysctl_items,
                            &state.tuning.ethtool_items,
                        ) {
                            Ok(msg) => {
                                state.tuning.refresh_all(tuning_mgr, &iface_name);
                                state.tuning.set_status(msg, false);
                            }
                            Err(e) => {
                                state.tuning.set_status(format!("Persist failed: {e}"), true);
                            }
                        }
                        return;
                    }
                    KeyCode::Char('R') if key.kind == KeyEventKind::Press => {
                        state.tuning.modal = TuningModal::ConfirmRevertAll;
                        return;
                    }
                    KeyCode::Char('r') | KeyCode::F(5) if key.kind == KeyEventKind::Press => {
                        state.tuning.refresh_all(tuning_mgr, &iface_name);
                        state.tuning.set_status("Refreshed sysctl & ethtool values.", false);
                        return;
                    }
                    _ => {}
                }
            }

            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => state.should_quit = true,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    state.should_quit = true;
                }
                KeyCode::Char('1') => state.set_tab(0),
                KeyCode::Char('2') => state.set_tab(1),
                KeyCode::Char('3') => state.set_tab(2),
                KeyCode::Char('4') => state.set_tab(3),
                KeyCode::Char('5') => state.set_tab(4),
                KeyCode::Char('6') => {
                    state.set_tab(5);
                    state.tuning.ensure_loaded(tuning_mgr, &iface_name);
                }
                KeyCode::Tab | KeyCode::Right => {
                    state.next_tab();
                    if state.active_tab == 5 {
                        state.tuning.ensure_loaded(tuning_mgr, &iface_name);
                    }
                }
                KeyCode::BackTab | KeyCode::Left => {
                    state.prev_tab();
                    if state.active_tab == 5 {
                        state.tuning.ensure_loaded(tuning_mgr, &iface_name);
                    }
                }
                KeyCode::Up => {
                    state.prev_iface(snap.interfaces.len());
                    if state.active_tab == 5 {
                        let next_if = selected_iface_name(snap, state).to_string();
                        state.tuning.refresh_ethtool(tuning_mgr, &next_if);
                    }
                }
                KeyCode::Down => {
                    state.next_iface(snap.interfaces.len());
                    if state.active_tab == 5 {
                        let next_if = selected_iface_name(snap, state).to_string();
                        state.tuning.refresh_ethtool(tuning_mgr, &next_if);
                    }
                }
                KeyCode::Char('j') => state.scroll_down(snap, 1),
                KeyCode::Char('k') => state.scroll_up(snap, 1),
                KeyCode::PageDown => state.scroll_down(snap, 10),
                KeyCode::PageUp => state.scroll_up(snap, 10),
                KeyCode::Home | KeyCode::Char('g') => state.scroll_top(),
                KeyCode::End | KeyCode::Char('G') => state.scroll_bottom(snap),
                KeyCode::Char('p') if key.kind == KeyEventKind::Press => {
                    state.paused = !state.paused;
                    let _ = cmd_tx.send(CollectorCmd::SetPaused(state.paused));
                }
                KeyCode::Char('u') if key.kind == KeyEventKind::Press => {
                    state.toggle_rate_unit();
                }
                KeyCode::Char('n') if key.kind == KeyEventKind::Press => {
                    state.toggle_number_format();
                }
                KeyCode::Char('z')
                    if state.active_tab == 2 && key.kind == KeyEventKind::Press =>
                {
                    state.errors_non_zero_only = !state.errors_non_zero_only;
                    state.error_scroll = 0;
                    state.error_table_state.select(Some(0));
                    *state.error_table_state.offset_mut() = 0;
                }
                KeyCode::Char('f')
                    if state.active_tab == 2 && key.kind == KeyEventKind::Press =>
                {
                    state.errors_selected_iface_only = !state.errors_selected_iface_only;
                    state.error_scroll = 0;
                    state.error_table_state.select(Some(0));
                    *state.error_table_state.offset_mut() = 0;
                }
                KeyCode::Char('c')
                    if state.active_tab == 2
                        && key.kind == KeyEventKind::Press
                        && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    let _ = cmd_tx.send(CollectorCmd::ResetErrors);
                    state.error_scroll = 0;
                    state.error_table_state.select(Some(0));
                    *state.error_table_state.offset_mut() = 0;
                }
                KeyCode::Char('C')
                    if state.active_tab == 2 && key.kind == KeyEventKind::Press =>
                {
                    let _ = cmd_tx.send(CollectorCmd::RestoreErrors);
                    state.error_scroll = 0;
                    state.error_table_state.select(Some(0));
                    *state.error_table_state.offset_mut() = 0;
                }
                KeyCode::Char('r')
                    if state.active_tab == 4 && key.kind == KeyEventKind::Press =>
                {
                    let _ = cmd_tx.send(CollectorCmd::ToggleRepairChecksum);
                }
                _ => {}
            }
        }
        Event::Mouse(mouse) => match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if state.handle_tab_click(mouse.column, mouse.row) && state.active_tab == 5 {
                    let iface_name = selected_iface_name(snap, state).to_string();
                    state.tuning.ensure_loaded(tuning_mgr, &iface_name);
                }
            }
            MouseEventKind::ScrollDown => state.scroll_down(snap, 3),
            MouseEventKind::ScrollUp => state.scroll_up(snap, 3),
            _ => {}
        },
        _ => {}
    }
}

fn main() -> Result<()> {
    let args = CliArgs::parse();
    install_signal_handlers();

    // Non-interactive tuning recovery/boot commands (run before eBPF/TUI init).
    if args.apply_persisted {
        let mgr = TuningManager::system_default();
        let results = mgr.apply_all_persisted()?;
        if results.is_empty() {
            println!("No persisted bettermon tuning settings found.");
        } else {
            for line in results {
                println!("{line}");
            }
        }
        return Ok(());
    }
    if args.revert_all {
        let mut mgr = TuningManager::system_default();
        let msg = mgr.revert_all_to_defaults()?;
        println!("{msg}");
        return Ok(());
    }

    let mut rt = Runtime::new(&args);

    let display = DisplayPrefs {
        rate_unit: args.rate_unit,
        number_format: args.number_format,
    };

    // Non-interactive `--once` / `--json` mode: take 2 samples to compute live rates.
    if args.once || args.json {
        let _ = rt.sample()?;
        thread::sleep(Duration::from_millis(rt.interval_ms));
        let snap = rt.sample()?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&snap)?);
        } else {
            print_text_summary(&snap, display);
        }
        return Ok(());
    }

    let initial_snap = rt.sample()?;
    let interval = Duration::from_millis(rt.interval_ms);
    let shared_snap: Arc<Mutex<Option<Snapshot>>> = Arc::new(Mutex::new(None));
    let shared_snap_bg = Arc::clone(&shared_snap);
    let (cmd_tx, cmd_rx) = mpsc::channel::<CollectorCmd>();

    // Run blocking Netlink/ethtool/procfs collection on a background thread so UI
    // scrolling (`j`/`k`/PgUp/PgDn/mouse) stays completely lag-free at ~60 FPS.
    let collector_thread = thread::spawn(move || {
        let mut paused = false;
        let mut last_sample = Instant::now();

        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            let mut force_sample = false;
            loop {
                match cmd_rx.try_recv() {
                    Ok(CollectorCmd::ToggleRepairChecksum) => {
                        rt.toggle_repair_checksum();
                        force_sample = true;
                    }
                    Ok(CollectorCmd::ResetErrors) => {
                        rt.metrics.reset_error_counters();
                        force_sample = true;
                    }
                    Ok(CollectorCmd::RestoreErrors) => {
                        rt.metrics.restore_cumulative_errors();
                        force_sample = true;
                    }
                    Ok(CollectorCmd::SetPaused(p)) => paused = p,
                    Ok(CollectorCmd::Shutdown) | Err(mpsc::TryRecvError::Disconnected) => return,
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }

            if force_sample || (!paused && last_sample.elapsed() >= interval) {
                if let Ok(next) = rt.sample() {
                    if let Ok(mut slot) = shared_snap_bg.lock() {
                        *slot = Some(next);
                    }
                }
                last_sample = Instant::now();
            }

            thread::sleep(Duration::from_millis(20));
        }
    });

    install_panic_hook();
    let _guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;

    let mut state = AppState {
        display,
        ..Default::default()
    };
    let mut tuning_mgr = TuningManager::system_default();
    let mut snap = initial_snap;

    if let Some(pref) = args.interface.as_deref() {
        if let Some(idx) = snap.interfaces.iter().position(|i| i.link.name == pref) {
            state.selected_iface = idx;
            state.iface_table_state.select(Some(idx));
        }
    }

    while !state.should_quit && !STOP_REQUESTED.load(Ordering::SeqCst) {
        if let Ok(mut slot) = shared_snap.lock() {
            if let Some(next) = slot.take() {
                snap = next;
            }
        }

        terminal.draw(|f| ui::render(f, &mut state, &snap))?;

        // Poll quickly (~60 FPS) and drain all queued input events before redrawing.
        if event::poll(Duration::from_millis(16))? {
            handle_event(event::read()?, &mut state, &snap, &cmd_tx, &mut tuning_mgr);
            while !state.should_quit && event::poll(Duration::ZERO)? {
                handle_event(event::read()?, &mut state, &snap, &cmd_tx, &mut tuning_mgr);
            }
        }
    }

    // Restore terminal before joining background thread so exit feels instant.
    drop(_guard);
    let _ = cmd_tx.send(CollectorCmd::Shutdown);
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    let _ = collector_thread.join();

    Ok(())
}

fn print_text_summary(snap: &Snapshot, display: DisplayPrefs) {
    println!(
        "bettermon snapshot ({} | kernel {} | eBPF: {} | unit: {} | mode: {})",
        snap.hostname,
        snap.kernel_release,
        if snap.ebpf_status.active {
            "ACTIVE"
        } else {
            "LIMITED"
        },
        display.rate_unit.short_label(),
        display.number_format.short_label(),
    );
    if let Some(err) = snap.ebpf_status.last_error.as_deref() {
        println!("eBPF note: {err}");
    }
    println!(
        "Grand Total Errors: {} (PHY:{} NIC:{} RING:{} RAM:{} SOCK:{})",
        fmt_count_mode(snap.errors.grand_total, display.number_format),
        fmt_count_mode(snap.errors.total_physical_phy, display.number_format),
        fmt_count_mode(snap.errors.total_nic_hardware, display.number_format),
        fmt_count_mode(snap.errors.total_driver_ring_xdp, display.number_format),
        fmt_count_mode(snap.errors.total_kernel_ram, display.number_format),
        fmt_count_mode(snap.errors.total_socket_protocol, display.number_format),
    );
    for i in &snap.interfaces {
        println!(
            "  {:<16} {:<8} RX(all):{:>14} | RX(clean):{:>14} ({:.1}%) | L1:{:>14} | RXp:{:>9} TXp:{:>9} | errs:{}",
            i.link.name,
            i.link.operstate,
            fmt_rate_unit(i.rates.rx_with_errors_bps, display.rate_unit, display.number_format),
            fmt_rate_unit(i.rates.rx_without_errors_bps, display.rate_unit, display.number_format),
            i.rates.rx_clean_pct,
            fmt_rate_unit(i.rates.l1_wire_rx_bps, display.rate_unit, display.number_format),
            fmt_count_mode(i.link.stats64.rx_packets, display.number_format),
            fmt_count_mode(i.link.stats64.tx_packets, display.number_format),
            fmt_count_mode(i.total_errors, display.number_format),
        );
    }
}
