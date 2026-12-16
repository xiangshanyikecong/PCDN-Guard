//! The graphical front end: one engine thread, one immediate-mode window reading its panel.
//!
//! Everything the window can do goes through `Cmd` into the same `Engine` the CLI drives, so a
//! verdict cannot look different depending on which front end asked for it. The UI thread never
//! touches the sampler, the ETW session, the WFP handle or the hosts file.

mod theme;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use egui::{
    pos2, Align, Align2, Button, Color32, FontFamily, FontId, Frame, Layout, Margin, Pos2, Rect,
    RichText, ScrollArea, Sense, SliderClamping, Stroke, TextEdit, Ui, Vec2,
};
use egui_plot::{uniform_grid_spacer, Corner, Legend, Line, Plot, PlotPoints};

use crate::config::Config;
use crate::enforce::hosts;
use crate::guard::{Engine, Kind, Panel as EnginePanel, ProcRow};
use crate::i18n::{self, Lang};
use crate::score::Mode;
use crate::win::{human_rate, human_rate_opt, replace_atomic, trunc};

use theme::{action_color, glyph, level_color, palette, Palette};

/// What the window may ask the engine to do.
pub enum Cmd {
    /// `id` numbers the press: the worker stamps it back when the mode has been applied, so the
    /// window retires the request it actually made rather than any panel carrying the same mode.
    Mode {
        id: u64,
        mode: Mode,
    },
    Interval(f64),
    Floor(f64),
    MaxActions(usize),
    ReleaseWindows(u32),
    Dry(bool),
    Lang(Lang),
    ReleaseImage(String),
    ReleaseAll,
    CutEndpoints(Vec<String>),
    /// `confirmed` is the enforcing mode the operator agreed the next launch would carry, checked
    /// by the worker against the mode it is about to serialize.
    SaveConfig {
        path: PathBuf,
        confirmed: Option<Mode>,
    },
}

/// One command's answer for the window: the line for 时间线, plus anything the worker has to say
/// about the panel it publishes alongside it.
struct Reply {
    kind: Kind,
    text: String,
    ack: Option<u64>,
    refused: Option<Refused>,
}

impl Reply {
    fn line(kind: Kind, text: String) -> Self {
        Reply {
            kind,
            text,
            ack: None,
            refused: None,
        }
    }
}

/// A save the worker bounced: the run it was asked about is a rehearsal and the mode about to be
/// written has not been confirmed. `mode` is the live one, which is what the confirmation has to
/// name — not the one the window happened to be showing.
#[derive(Clone)]
struct Refused {
    path: PathBuf,
    mode: Mode,
}

#[derive(Clone)]
struct Entry {
    t: f64,
    kind: Kind,
    text: String,
}

#[derive(Clone, Copy)]
struct Sample {
    t: f64,
    /// The wire's uplink rate, or `None` when the primary adapter had no counter delta behind it. A
    /// plotted zero there would be a measured idle link, which is the opposite of what happened.
    up: Option<f64>,
    tcp: f64,
    /// The window's residual, or `None` when its adapter subtraction was void. A plotted zero would be
    /// a claim about traffic this collector could not see, so the series has no point there at all.
    unattr: Option<f64>,
}

#[derive(Default)]
struct Shared {
    panel: EnginePanel,
    log: VecDeque<Entry>,
    hist: VecDeque<Sample>,
    ticks: u64,
    fatal: Option<String>,
    /// Highest press id the worker has applied.
    mode_ack: u64,
    /// The last save the worker refused, counted so a repeat bounce is noticed too.
    refused: Option<Refused>,
    bounces: u64,
}

const LOG_CAP: usize = 500;
const HIST_CAP: usize = 240;
/// How long a pressed write confirmation stays valid.
const CONFIRM_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Processes,
    Endpoints,
    Timeline,
    Settings,
}

/// Values the operator is holding on a slider right now. The engine is the source of truth for
/// a panel, and it only sees a value once the gesture ends — so a slider bound straight to
/// `panel` snaps back under the pointer while the engine is still asleep, and writes one timeline
/// line per frame of the drag.
#[derive(Default)]
struct Drag {
    interval: Option<f32>,
    floor: Option<f32>,
    max: Option<i32>,
    release: Option<i32>,
}

/// A save the operator has to confirm: `dry` is a run flag and has no place in the file, so an
/// enforcing mode written during a rehearsal really does enforce on the next launch. The path and
/// the mode the warning named — agreeing to 软限速 is not agreement to 硬封断 — plus the moment it
/// was armed, so a confirmation left standing while the operator walked away expires.
struct Armed {
    path: PathBuf,
    mode: Mode,
    at: std::time::Instant,
}

pub struct App {
    shared: Arc<Mutex<Shared>>,
    tx: Sender<Cmd>,
    tab: Tab,
    dark: bool,
    filter: String,
    show_all: bool,
    selected: Option<u32>,
    autoscroll: bool,
    endpoint_input: String,
    seen_ticks: u64,
    panel: EnginePanel,
    log: VecDeque<Entry>,
    hist: VecDeque<Sample>,
    toast: Option<(String, Kind)>,
    drag: Drag,
    waiting: Option<std::time::Instant>,
    /// The mode a press asked for that the worker has not applied yet, with the id that press
    /// carried. `panel` only updates when the engine answers, so without this a second click inside
    /// that gap compared against a stale mode and was dropped: Observe right after HardBlock, the
    /// press that matters most, did nothing.
    mode_req: Option<(u64, Mode)>,
    mode_seq: u64,
    confirm_save: Option<Armed>,
    bounces_seen: u64,
}

impl App {
    fn new(shared: Arc<Mutex<Shared>>, tx: Sender<Cmd>) -> Self {
        let panel = lock(&shared).panel.clone();
        Self {
            shared,
            tx,
            tab: Tab::Overview,
            dark: true,
            filter: String::new(),
            show_all: false,
            selected: None,
            autoscroll: true,
            endpoint_input: String::new(),
            seen_ticks: 0,
            panel,
            log: VecDeque::new(),
            hist: VecDeque::new(),
            toast: None,
            drag: Drag::default(),
            waiting: None,
            mode_req: None,
            mode_seq: 0,
            confirm_save: None,
            bounces_seen: 0,
        }
    }

    /// The mode to show as current: the engine's once it has answered this press, otherwise the one
    /// the operator last pressed.
    fn mode(&self) -> Mode {
        self.mode_req.map(|(_, m)| m).unwrap_or(self.panel.mode)
    }

    /// Copy the engine's output only when a window or a command has actually landed.
    fn sync(&mut self) {
        let g = lock(&self.shared);
        if g.ticks == self.seen_ticks && g.fatal.is_none() {
            return;
        }
        // The press is answered: the panel below it is the engine's, so the fast repaint loop can
        // stop. A command that never came back (engine dead) gives up after two seconds.
        self.waiting = None;
        self.seen_ticks = g.ticks;
        self.panel = g.panel.clone();
        // Only the worker's acknowledgement of *this* id retires the press. A panel that merely
        // carries the same mode can be an older publication still on its way, and dropping the
        // request then leaves a queued mode change invisible in the header.
        self.mode_req = pending_mode(self.mode_req, g.mode_ack);
        if g.bounces != self.bounces_seen {
            self.bounces_seen = g.bounces;
            if let Some(f) = g.refused.clone() {
                let going = f.mode.as_label();
                self.confirm_save = Some(Armed {
                    path: f.path,
                    mode: f.mode,
                    at: std::time::Instant::now(),
                });
                self.toast = Some((
                    t!(
                        "引擎没有写入 {going} —— 本次运行是演练，再按一次确认写入。",
                        "the engine did not write {going} — this run is a rehearsal, press again to confirm"
                    ),
                    Kind::Fail,
                ));
            }
        }
        self.log = g.log.clone();
        self.hist = g.hist.clone();
    }

    fn send(&self, cmd: Cmd) {
        let _ = self.tx.send(cmd);
    }

    /// A command the panel is now waiting on: repaint fast until the engine's answer shows up,
    /// instead of letting a press sit invisible until the next 200 ms poll.
    fn ask(&mut self, cmd: Cmd) {
        self.send(cmd);
        self.waiting = Some(std::time::Instant::now());
    }

    /// Press a mode, tagging the request so only the answer to this press clears it.
    fn ask_mode(&mut self, mode: Mode) {
        self.mode_seq += 1;
        self.mode_req = Some((self.mode_seq, mode));
        self.ask(Cmd::Mode {
            id: self.mode_seq,
            mode,
        });
    }
}

fn lock(s: &Arc<Mutex<Shared>>) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// The press still outstanding: the worker's id retires it, and a request the worker has not
/// reached yet keeps the header showing what the operator pressed.
fn pending_mode(req: Option<(u64, Mode)>, ack: u64) -> Option<(u64, Mode)> {
    req.filter(|(id, _)| *id > ack)
}

/// What a file written during a rehearsal does to the next launch: it enforces, because the dry
/// flag is a run option and has no place in it. Observe asks for nothing.
fn save_needs_confirm(dry: bool, mode: Mode) -> bool {
    dry && mode != Mode::Observe
}

/// The worker's side of the confirmation: bounce a save that needs one unless the operator already
/// pressed for this very mode. A consent armed for another mode is not an answer to this one.
fn save_bounced(dry: bool, mode: Mode, confirmed: Option<Mode>) -> bool {
    save_needs_confirm(dry, mode) && confirmed != Some(mode)
}

/// A standing confirmation covers the path and the mode it was armed with, and only while it is
/// younger than the expiry.
fn armed_matches(armed: &Armed, path: &Path, mode: Mode, elapsed: Duration) -> bool {
    armed.path == path && armed.mode == mode && elapsed < CONFIRM_TTL
}

/// Neither half of the exit cancels the other: a window that closed cleanly does not mean the
/// recovery ledger landed, and a ledger that landed does not mean the window ended well.
fn close_outcome(window: anyhow::Result<()>, closing: anyhow::Result<()>) -> anyhow::Result<()> {
    match (window, closing) {
        (Ok(()), c) => c,
        (w, Ok(())) => w,
        (Err(w), Err(c)) => Err(anyhow::anyhow!("{w} · {c}")),
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        theme::install_fonts(&ctx);
        theme::apply(&ctx, self.dark);
        self.sync();

        let p = palette(self.dark);
        let fatal = lock(&self.shared).fatal.clone();

        egui::Panel::top("header")
            .frame(
                Frame::new()
                    .fill(p.app)
                    .stroke(Stroke::new(1.0, p.stroke))
                    .inner_margin(12.0),
            )
            .show(ui, |ui| header(ui, &p, self, fatal.is_some()));
        egui::Panel::left("rail")
            .exact_size(88.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(Frame::new().fill(p.rail).stroke(Stroke::new(1.0, p.stroke)))
            .show(ui, |ui| rail(ui, &p, self));
        egui::Panel::bottom("status").show(ui, |ui| status_bar(ui, &p, self));

        egui::CentralPanel::default_margins().show(ui, |ui| {
            if let Some(e) = fatal {
                ui.label(
                    RichText::new(t!("引擎未能启动", "the engine could not start"))
                        .size(16.0)
                        .strong()
                        .color(p.critical),
                );
                ui.label(RichText::new(e).size(13.0).color(p.text_secondary));
                return;
            }
            match self.tab {
                Tab::Overview => overview(ui, &p, self),
                Tab::Processes => processes(ui, &p, self),
                Tab::Endpoints => endpoints(ui, &p, self),
                Tab::Timeline => timeline(ui, &p, self),
                Tab::Settings => settings(ui, &p, self),
            }
        });

        if let Some((msg, kind)) = self.toast.take() {
            toast(&ctx, &p, msg, kind);
        }
        // Poll fast while a press is still unacknowledged; the engine services the channel in
        // slices now, so the wait is a frame or two, not a measurement window.
        let impatient = self
            .waiting
            .map(|t| t.elapsed() < Duration::from_secs(2))
            .unwrap_or(false);
        if !impatient {
            self.waiting = None;
        }
        ctx.request_repaint_after(Duration::from_millis(if impatient { 40 } else { 200 }));
    }
}

/// Start the engine on its own thread and open the window.
pub fn run(cfg: Config, dry: bool) -> anyhow::Result<()> {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let (tx, rx) = channel::<Cmd>();
    let worker = shared.clone();
    {
        let mut g = lock(&shared);
        g.panel.mode = cfg.mode;
        g.panel.interval = cfg.interval_secs;
        g.panel.floor_bps = cfg.min_up_bps;
        g.panel.max_actions = cfg.max_actions;
        g.panel.release_windows = cfg.release_windows;
        g.panel.dry = dry;
    }
    let worker = std::thread::spawn(move || engine_loop(cfg, dry, rx, worker));

    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([1000.0, 660.0])
            .with_title("PCDN-Guard"),
        ..Default::default()
    };
    let outcome = eframe::run_native(
        "PCDN-Guard",
        opts,
        Box::new(move |_cc| Ok(Box::new(App::new(shared.clone(), tx)) as Box<dyn eframe::App>)),
    );
    // `run_native` returns once the App is dropped, and the App owned the command sender, so the
    // engine sees the channel close and writes its recovery ledger on the way out. Joining waits
    // for that write and carries its result back: exiting while it is still pending loses the
    // original priority class and the filter list, which is the difference between a block the
    // operator can undo and one only `wf.msc` can. Joined on the error path too, where the window
    // may have closed after a press.
    let closing = worker.join().unwrap_or_else(|_| {
        Err(anyhow::anyhow!(t!(
            "引擎线程未能正常结束",
            "the engine thread did not finish cleanly"
        )))
    });
    close_outcome(outcome.map_err(|e| anyhow::anyhow!("gui: {e}")), closing)
}

fn engine_loop(
    cfg: Config,
    dry: bool,
    rx: Receiver<Cmd>,
    shared: Arc<Mutex<Shared>>,
) -> anyhow::Result<()> {
    let mut eng = match Engine::start(cfg, dry) {
        Ok(e) => e,
        Err(e) => {
            let mut g = lock(&shared);
            g.fatal = Some(e.to_string());
            return Ok(());
        }
    };
    publish(&shared, &eng, Reply::line(Kind::Info, eng.header()));

    loop {
        // Wait out the window in short slices instead of one sleep. A press has to reach the
        // engine within a frame or two: `set_mode` and `set_floor` are instant, and the only
        // thing that genuinely takes a window is the next measurement, so the sleep was never
        // what made the button slow — the loop around it was.
        //
        // `window` is remembered for the whole loop, including the sample below: an
        // `Cmd::Interval` pressed mid-window changes what the *next* deadline is, not what this
        // span measured. Normalising an already-elapsed window by a length it did not wait would
        // scale every rate, share and streak in the panel by the ratio of the two.
        let window = eng.cfg().interval_secs;
        let until = std::time::Instant::now() + Duration::from_secs_f64(window);
        loop {
            match rx.try_recv() {
                Ok(cmd) => {
                    if let Some(r) = command(&mut eng, cmd) {
                        publish(&shared, &eng, r);
                    }
                    // A command that let the engine write its own line — the language switch —
                    // would otherwise sit in that queue until the next window closed.
                    flush_lines(&shared, &mut eng);
                }
                // The window closed: the App that owned the sender is gone, and with it the only
                // reader of a queued line. The closing write therefore leaves through the thread's
                // result, where `run` can fail the process on it.
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return eng.flush_state().map_err(|e| {
                        anyhow::anyhow!(t!(
                            "退出时的处置记录未写入 state.json：{e}",
                            "the closing recovery record was not written to state.json: {e}"
                        ))
                    });
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    let now = std::time::Instant::now();
                    if now >= until {
                        break;
                    }
                    std::thread::sleep((until - now).min(Duration::from_millis(80)));
                }
            }
        }

        let lines = eng.tick_for(window);
        let panel = eng.panel();
        let sample = Sample {
            t: panel.t,
            up: panel.nic_up_rate(),
            tcp: panel.tcp_up_total,
            unattr: panel.unattributed_up,
        };
        // A throttle or a block that has not been persisted yet is one closed window away from
        // being unrecoverable, so flush every window rather than only on exit.
        let closing = eng.flush_state();
        eng.report_state(closing);
        let mut g = lock(&shared);
        for l in lines {
            g.log.push_back(Entry {
                t: l.t,
                kind: l.kind,
                text: l.text,
            });
            while g.log.len() > LOG_CAP {
                g.log.pop_front();
            }
        }
        g.hist.push_back(sample);
        while g.hist.len() > HIST_CAP {
            g.hist.pop_front();
        }
        g.panel = panel;
        g.ticks += 1;
    }
}

/// Apply one operator command and say what happened. `None` means the command already spoke for
/// itself inside the engine, so publishing a copy here would show the sentence twice in 时间线.
fn command(eng: &mut Engine, cmd: Cmd) -> Option<Reply> {
    Some(match cmd {
        Cmd::Mode { id, mode } => {
            eng.set_mode(mode);
            let label = mode.as_label();
            Reply {
                kind: Kind::Info,
                text: t!("模式已切换为{label}", "mode → {label}"),
                ack: Some(id),
                refused: None,
            }
        }
        Cmd::Interval(v) => {
            eng.set_interval(v);
            let secs = eng.cfg().interval_secs;
            Reply::line(
                Kind::Info,
                t!("采样窗口改为 {secs:.1} 秒", "window → {secs:.1}s"),
            )
        }
        Cmd::Floor(v) => {
            eng.set_floor(v);
            let floor = human_rate(eng.cfg().min_up_bps);
            Reply::line(
                Kind::Info,
                t!("起量阈值改为 {floor}", "floor → {floor} upload"),
            )
        }
        Cmd::MaxActions(n) => {
            eng.set_max_actions(n);
            let cap = eng.cfg().max_actions;
            Reply::line(
                Kind::Info,
                t!("同时处置上限改为 {cap}", "action cap → {cap}"),
            )
        }
        Cmd::ReleaseWindows(n) => {
            eng.set_release_windows(n);
            let wins = eng.cfg().release_windows;
            Reply::line(
                Kind::Info,
                t!(
                    "连续 {wins} 个安静窗口后自动解除软限速",
                    "release after {wins} clean window(s)"
                ),
            )
        }
        Cmd::Dry(d) => {
            eng.set_dry(d);
            Reply::line(Kind::Info, dry_notice(d))
        }
        Cmd::Lang(l) => {
            // `set_lang` puts its own confirmation in the engine's queue.
            eng.set_lang(l);
            return None;
        }
        Cmd::ReleaseImage(i) => Reply::line(Kind::Release, eng.release_image(&i)),
        Cmd::ReleaseAll => Reply::line(Kind::Release, eng.release_all().join(" · ")),
        Cmd::CutEndpoints(d) => Reply::line(Kind::Sink, eng.cut_endpoints(&d)),
        Cmd::SaveConfig { path, confirmed } => {
            let p = path.display().to_string();
            // The file is written from the live run, so the live run decides whether the press needs
            // a confirmation: the panel the window is painting can be a frame behind a `Dry` or a
            // mode request that is already sitting in this same queue.
            let (mode, dry) = (eng.cfg().mode, eng.panel().dry);
            if save_bounced(dry, mode, confirmed) {
                let going = mode.as_label();
                return Some(Reply {
                    kind: Kind::Fail,
                    text: t!(
                        "{going} 未写入 {p} —— 本次运行是演练，确认后才写",
                        "{going} not written to {p} — this run is a rehearsal, confirm first"
                    ),
                    ack: None,
                    refused: Some(Refused { path, mode }),
                });
            }
            let json = eng.config_json(&path);
            Reply::line(
                Kind::Info,
                match write_config(&path, &json) {
                    Ok(_) => t!("配置已写入 {p}", "config written to {p}"),
                    // A settings file that refused to land has to say so here: the operator's next
                    // launch reads the old numbers and believes they were saved.
                    Err(e) => t!("配置写入失败：{e}", "config not written: {e}"),
                },
            )
        }
    })
}

/// Write the engine's config, creating the directory a first save needs. `%LOCALAPPDATA%` exists,
/// but `--config` and a hand-typed path can point at a folder nobody made yet, and a bare
/// `File::create` error would then read as a permissions problem. The bytes land through a staged
/// rename beside the target, so a write that dies halfway — a full disk is the usual one — leaves
/// the previous file intact and parseable instead of truncated. The staging name is unique per
/// call, so two GUI processes saving the same path cannot rename each other's bytes and report
/// success for a file that holds the other one's settings.
fn write_config(path: &Path, json: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    replace_atomic(path, json.as_bytes())
}

/// Splits the manual-cut input into endpoints keyed the way the hosts writer commits them. A
/// spelling like `Node.Example.com` must produce `node.example.com` here: the engine holds sinks
/// and restores under the writer's key, and a raw-cased hand cut would sit in the file under one
/// name while the holds remembered another.
fn endpoint_tokens(input: &str) -> Vec<String> {
    input
        .split([',', ' ', '\n', ';'])
        .map(hosts::canonical)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Append one line the UI triggered, outside of a measurement window, and hand the panel back in
/// its new shape. Republishing the panel is what makes a press read as done: the engine applied
/// the change the moment the command arrived, and only the window was still asleep. The press id and
/// any bounced save travel in the same lock section, so the window never sees an answer stamped on a
/// panel that has not moved yet.
fn publish(shared: &Arc<Mutex<Shared>>, eng: &Engine, r: Reply) {
    let mut g = lock(shared);
    if let Some(id) = r.ack {
        g.mode_ack = g.mode_ack.max(id);
    }
    if let Some(f) = r.refused {
        g.bounces += 1;
        g.refused = Some(f);
    }
    g.log.push_back(Entry {
        t: eng.t(),
        kind: r.kind,
        text: r.text,
    });
    while g.log.len() > LOG_CAP {
        g.log.pop_front();
    }
    g.panel = eng.panel();
    g.ticks += 1;
}

/// Take the lines the engine queued while handling a command and put them on screen. `tick_now`
/// empties the same queue at the end of a window, so a line is handed over exactly once — here or
/// there, never twice.
fn flush_lines(shared: &Arc<Mutex<Shared>>, eng: &mut Engine) {
    let lines = eng.drain();
    if lines.is_empty() {
        return;
    }
    let mut g = lock(shared);
    for l in lines {
        g.log.push_back(Entry {
            t: l.t,
            kind: l.kind,
            text: l.text,
        });
        while g.log.len() > LOG_CAP {
            g.log.pop_front();
        }
    }
    g.ticks += 1;
}

// ---------------------------------------------------------------- chrome

fn header(ui: &mut Ui, p: &Palette, a: &mut App, fatal: bool) {
    let mode = a.mode();
    let up = a.panel.nic_up_rate();
    let (wfp, etw, dry) = (a.panel.wfp, a.panel.etw_ok, a.panel.dry);
    // Wrapped, not a bare horizontal row: the three mode buttons plus the status chips need more
    // than the 1000 px minimum window, and the chips were the first thing to fall off the edge.
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("\u{EA18}").size(20.0).color(p.accent));
        ui.label(
            RichText::new("PCDN-Guard")
                .size(19.0)
                .strong()
                .color(p.text),
        );
        ui.add_space(14.0);
        for m in [Mode::Observe, Mode::SoftLimit, Mode::HardBlock] {
            let r = ui.add_sized(
                [104.0, 30.0],
                Button::selectable(mode == m, RichText::new(m.as_label()).size(13.0)),
            );
            if r.clicked() && mode != m && !fatal {
                a.ask_mode(m);
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            // 140 px has to hold the English label, which is the wider pair here.
            let undo = t!("全部恢复", "Restore all");
            if ui
                .add_sized(
                    [140.0, 30.0],
                    Button::new(format!("{}  {undo}", glyph::UNDO)),
                )
                .on_hover_text(restore_all_hint())
                .clicked()
            {
                a.ask(Cmd::ReleaseAll);
                a.toast = Some((
                    t!(
                        "正在请求引擎撤销全部处置",
                        "asking the engine to undo everything"
                    ),
                    Kind::Release,
                ));
            }
            ui.label(
                RichText::new(format!("↑ {}", human_rate_opt(up)))
                    .size(16.0)
                    .strong()
                    .color(if up.unwrap_or(0.0) > 8e6 {
                        p.caution
                    } else {
                        p.accent
                    }),
            );
            chip(
                ui,
                p,
                wfp,
                &t!("过滤器引擎", "filter engine"),
                &t!("过滤器引擎需要管理员", "filter engine needs admin"),
            );
            chip(
                ui,
                p,
                etw,
                &t!("TCP 计数", "tcp counts"),
                &t!("无 TCP 计数", "no tcp counts"),
            );
            chip(
                ui,
                p,
                !dry,
                &t!("执行中", "enforcing"),
                &t!("演练模式", "dry run"),
            );
        });
    });
    if mode == Mode::HardBlock && !wfp {
        ui.label(
            RichText::new(t!(
                "已选择硬阻断，但过滤器引擎未打开 — 请以管理员身份重新启动。判定、日志与域名截断仍然有效。",
                "hard-block selected, but the filter engine is closed — relaunch elevated. reporting \
                 and endpoint sinkholing still work.",
            ))
            .size(12.0)
            .color(p.caution),
        );
    }
}

/// What 全部恢复 actually promises. Both halves of the hold are the engine's own bookkeeping: the
/// release list is keyed by image, and the endpoints it took out of hosts are remembered the same
/// way, so neither comes back on its own until the mode changes or the verdict that caused it stops.
/// What no hold covers is a rule the operator has since changed — and a domain another program
/// sinks on its own is never this command's to promise anything about.
fn restore_all_hint() -> String {
    t!(
        "解除本引擎加上的全部软限速、过滤器与域名截断。完整解除的进程在本模式内保持已恢复 —— 换模式、或它自己安静下来后才会重新判定。被清掉的域名同样保持：本引擎记住它自己清除的端点，只要不换模式、该家族也不再安静，下一窗口不会把它们再灌回去。",
        "lift every throttle, filter and endpoint cut this engine can reach. a process that came fully \
         off stays released for this mode — judged again only when the mode changes or its own verdict \
         goes quiet. the domains this command cleared out of hosts stay cleared the same way: the \
         engine remembers the endpoints it removed, so the next window cannot sinkhole them back until \
         the mode changes or that family stops being judged on its own."
    )
}

/// What the rehearsal switch promises. "Report only" describes what the scorer does on its own; the
/// controls the operator presses are carried out for real either way, and an endpoint named by hand is
/// one of them. Leaving that half unsaid made a dry run look inert while the hosts file was being edited.
fn dry_notice(on: bool) -> String {
    if on {
        t!(
            "已开启演练 — 引擎只报告、不自行处置；手动恢复和你亲手填写的域名截断仍会真的写入",
            "dry run on — the engine reports instead of acting, but Release and a domain you name by \
             hand are still written for real"
        )
    } else {
        t!("已关闭演练 — 开始执行处置", "dry run off — enforcing")
    }
}

/// The same promise, where an empty action list would otherwise read as "nothing works right now".
fn dry_idle_notice() -> String {
    t!(
        "演练模式 —— 引擎不会自行处置；手动恢复和手填的域名截断仍然生效",
        "dry run — the engine acts on nothing by itself; Release and a domain you name by hand still act"
    )
}

fn chip(ui: &mut Ui, p: &Palette, ok: bool, on: &str, off: &str) {
    let (txt, col) = if ok {
        (on, p.success)
    } else {
        (off, p.caution)
    };
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.stroke))
        .corner_radius(theme::R_CONTROL)
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("\u{E945}").size(11.0).color(col));
                ui.label(RichText::new(txt).size(12.0).color(p.text_secondary));
            });
        });
}

fn rail(ui: &mut Ui, p: &Palette, a: &mut App) {
    ui.add_space(6.0);
    let items = [
        (Tab::Overview, glyph::DASHBOARD, t!("总览", "Overview")),
        (Tab::Processes, glyph::PROCESS, t!("进程", "Processes")),
        (Tab::Endpoints, glyph::NETWORK, t!("域名", "Endpoints")),
        (Tab::Timeline, glyph::LOG, t!("时间线", "Timeline")),
        (Tab::Settings, glyph::SETTINGS, t!("设置", "Settings")),
    ];
    for (tab, icon, label) in items {
        if rail_item(ui, p, a.tab == tab, icon, &label) {
            a.tab = tab;
        }
    }
}

/// A NavigationView item: icon over label, accent pill on the selected one. Painted by hand
/// rather than built from a Button — the button's own padding is what squeezed every label
/// down to "Process…".
fn rail_item(ui: &mut Ui, p: &Palette, selected: bool, icon: &str, label: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(76.0, 52.0), Sense::click());
    if selected {
        ui.painter().rect_filled(
            rect.shrink(2.0),
            theme::R_CONTROL,
            theme::tint(p.accent, 0.20),
        );
        let pill = Rect::from_min_size(
            pos2(rect.min.x + 2.0, rect.center().y - 9.0),
            Vec2::new(3.0, 18.0),
        );
        ui.painter()
            .rect_filled(pill, egui::CornerRadius::same(3), p.accent);
    } else if resp.hovered() {
        ui.painter()
            .rect_filled(rect.shrink(2.0), theme::R_CONTROL, p.card_hover);
    }
    let fg = if selected { p.text } else { p.text_secondary };
    for (dy, text, size) in [(-11.0, icon, 15.0), (9.0, label, 11.0)] {
        ui.painter().text(
            pos2(rect.center().x, rect.center().y + dy),
            Align2::CENTER_CENTER,
            text,
            FontId::new(size, FontFamily::Proportional),
            fg,
        );
    }
    resp.clicked()
}

fn status_bar(ui: &mut Ui, p: &Palette, a: &App) {
    let panel = a.panel.clone();
    ui.horizontal(|ui| {
        let dim = |s: String| RichText::new(s).size(12.0).color(p.text_muted);
        // Format captures only see names in scope, so every value interpolated below is bound
        // first; the rate strings are ASCII either way and read as numbers in both languages.
        let (n, adapter) = (
            panel.n,
            if panel.uplink.is_empty() {
                "—"
            } else {
                &panel.uplink
            },
        );
        let (attr, unattr) = (
            human_rate(panel.tcp_up_total),
            // A void window's residual is unknown, and "0 B/s" is the one answer that reads as a clean
            // bill of health. The dash is what the adapter line above already uses for "no data".
            panel
                .unattributed_up
                .map(|u| human_rate(u.max(0.0)))
                .unwrap_or_else(|| "—".to_owned()),
        );
        let cut = panel.sunk.len();
        ui.label(dim(t!("窗口 #{n}", "window #{n}")));
        ui.separator();
        ui.label(dim(t!("上行网卡：{adapter}", "uplink adapter: {adapter}")));
        ui.separator();
        ui.label(dim(format!("↓ {}", human_rate(panel.nic_down))));
        ui.separator();
        ui.label(dim(t!(
            "已归因 {attr} · 未归因 {unattr}",
            "attributed {attr} · unattributed {unattr}"
        )));
        ui.separator();
        ui.label(
            RichText::new(t!("已切断 {cut} 个域名", "{cut} endpoint(s) cut"))
                .size(12.0)
                .color(if panel.sunk.is_empty() {
                    p.text_muted
                } else {
                    p.caution
                }),
        );
        if !panel.spared.is_empty() {
            // The keys are protocol (`Panel::spared` stores them, the log prints them); only the
            // label is shown, through the same mapping `guard` uses.
            let spared = panel
                .spared
                .iter()
                .map(|(r, c)| {
                    let reason = i18n::spared(r);
                    t!("{c} 个{reason}", "{c} {r}")
                })
                .collect::<Vec<_>>()
                .join(ts!("、", ", "));
            ui.separator();
            ui.label(
                RichText::new(t!("已放行：{spared}", "left alone by {spared}"))
                    .size(12.0)
                    .color(p.success),
            );
        }
    });
}

// ---------------------------------------------------------------- overview

fn overview(ui: &mut Ui, p: &Palette, a: &mut App) {
    let panel = a.panel.clone();
    let hist = a.hist.clone();
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let top = panel.rows.first();
            let interval = panel.interval;
            let moving = panel.rows.iter().filter(|r| r.up > 0.0).count();
            // The wire figure once, so the card value and the caution colour cannot disagree about
            // whether this window measured anything.
            let wire = panel.nic_up_rate();
            let acting = panel.acted.len();
            let (cap, wins) = (panel.max_actions, panel.release_windows);
            let cards = vec![
                Kpi {
                    title: t!("当前上行", "uplink now"),
                    value: human_rate_opt(wire),
                    sub: match (wire, panel.n) {
                        (Some(_), _) => t!(
                            "每 {interval:.1} 秒一个窗口",
                            "every {interval:.1}s window"
                        ),
                        (None, 0) => t!(
                            "还没有采到一个完整窗口",
                            "no completed window has been measured yet"
                        ),
                        (None, _) => t!(
                            "本窗口没有可用的上行计数读数，这不是静默",
                            "this window had no usable uplink counter reading, which is not an idle link"
                        ),
                    },
                    accent: if wire.is_some() { p.accent } else { p.caution },
                },
                Kpi {
                    title: t!("已归因", "attributed"),
                    value: human_rate(panel.tcp_up_total),
                    sub: t!(
                        "{moving} 个进程在产生流量",
                        "{moving} process(es) moving bytes"
                    ),
                    accent: p.success,
                },
                Kpi {
                    title: t!("未归因", "unattributed"),
                    value: match panel.unattributed_up {
                        Some(u) => human_rate(u.max(0.0)),
                        None => t!("不可用", "unavailable"),
                    },
                    sub: match (panel.unattributed_up, panel.n) {
                        (Some(_), _) => t!(
                            "QUIC、UDP 与隧道 —— 内核事件看不到这些",
                            "quic / udp / tunnel — kernel events miss these"
                        ),
                        // The two `None`s are different news. Before the first window closes, nothing
                        // has failed; after one has, the uplink figures refused to reconcile — and
                        // which of the two it is decides whether the operator should wait or check
                        // the adapters.
                        (None, 0) => t!(
                            "还没有采到一个完整窗口",
                            "no completed window has been measured yet"
                        ),
                        (None, _) => t!(
                            "本窗口的上行拆分数没能对上，给不出上界",
                            "this window's uplink figures did not reconcile, so there is no bound to show"
                        ),
                    },
                    accent: match panel.unattributed_up {
                        // An unbounded window is the case the operator cannot read off the number, so
                        // it gets the same colour as a large one rather than the calm grey of a zero.
                        None => p.caution,
                        Some(u) if wire.is_some_and(|d| d > 1e6 && u > d * 0.5) => p.caution,
                        Some(_) => p.text_secondary,
                    },
                },
                Kpi {
                    title: t!("正在处置", "acting on"),
                    value: acting.to_string(),
                    sub: t!(
                        "上限 {cap} 个 · 连续 {wins} 个安静窗口后解除",
                        "cap {cap} · release after {wins} clean window(s)"
                    ),
                    accent: if panel.acted.is_empty() {
                        p.text_secondary
                    } else {
                        p.critical
                    },
                },
                Kpi {
                    title: t!("最重进程", "heaviest"),
                    value: top.map(|r| human_rate(r.up)).unwrap_or_else(|| "—".into()),
                    sub: match top {
                        Some(r) => {
                            let (name, score) = (r.name.clone(), r.score);
                            t!("{name} · 评分 {score}", "{name} · score {score}")
                        }
                        None => t!("没有超过阈值的进程", "nothing over the floor"),
                    },
                    accent: top
                        .map(|r| level_color(r.level, p))
                        .unwrap_or(p.text_secondary),
                },
            ];
            kpi_row(ui, p, &cards);

            ui.add_space(12.0);
            let w = ui.available_width();
            // The residual line is named for what it is, not for the card. The legend groups by name,
            // so a series drawn in pieces still reads as the one figure, and the row a checkbox toggles
            // says which figure it turns off rather than repeating the heading above it.
            let title = t!("上行总量与可归因量", "uplink against what we can attribute");
            let residual = t!("未归因", "unattributed");
            card(ui, p, &title, w, |ui| plot(ui, p, &hist, &residual));

            ui.add_space(12.0);
            let gap = 12.0;
            let left_w = (ui.available_width() - gap) * 0.56;
            // Top-aligned: the enforcement list grows and shrinks, and centred rows would slide.
            ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                // The gap between the two cards is added by hand, so the layout's own 8 px has to go —
                // counting both pushed the pair wider than the split asked for.
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        card(ui, p, &t!("处置中", "enforcement"), left_w, |ui| {
                            acted(ui, p, a, &panel)
                        });
                    },
                );
                ui.add_space(gap);
                let right_w = ui.available_width();
                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        card(
                            ui,
                            p,
                            &t!("判定依据", "evidence behind the verdict"),
                            right_w,
                            |ui| evidence(ui, p, a.selected, &panel),
                        );
                    },
                );
            });
        });
}

struct Kpi {
    title: String,
    value: String,
    sub: String,
    accent: Color32,
}

/// The headline strip. Columns are counted from the room that is actually there and then share
/// it evenly, so the row fits at 1240 px, at the 1000 px minimum, and in either language — a
/// wrapped row of fixed-width cards was what spilled off the right edge instead.
fn kpi_row(ui: &mut Ui, p: &Palette, cards: &[Kpi]) {
    const GAP: f32 = 10.0;
    const MIN: f32 = 188.0;
    let avail = ui.available_width().max(MIN);
    let cols = ((avail + GAP) / (MIN + GAP))
        .floor()
        .max(1.0)
        .min(cards.len() as f32) as usize;
    let w = (avail - GAP * (cols as f32 - 1.0)) / cols as f32;
    for i in (0..cards.len()).step_by(cols) {
        if i > 0 {
            ui.add_space(GAP);
        }
        let end = (i + cols).min(cards.len());
        ui.horizontal(|ui| {
            // The row owns its gap. `Ui::horizontal` advances by `width + item_spacing.x` after
            // every item, so the hand-added GAP on top of the default 8 px made each row
            // `(cols - 1) * 8` wider than the room it had been measured against, and the fifth
            // card ran past the right edge. Setting the spacing to GAP makes the arithmetic at
            // the top of this function exact: `cols * w + (cols - 1) * GAP == avail`.
            ui.spacing_mut().item_spacing.x = GAP;
            for c in &cards[i..end] {
                kpi(ui, p, c, w);
            }
        });
    }
}

fn kpi(ui: &mut Ui, p: &Palette, c: &Kpi, width: f32) {
    const M: f32 = 12.0;
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.stroke))
        .corner_radius(theme::R_CONTROL)
        .inner_margin(M)
        .show(ui, |ui| {
            // A Frame inherits the parent layout, and these sit in a row — without this the
            // title, value and note would all flow onto one line.
            ui.vertical(|ui| {
                ui.set_width((width - 2.0 * M).max(120.0));
                ui.label(
                    RichText::new(i18n::caption(&c.title))
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.label(RichText::new(&c.value).size(21.0).strong().color(c.accent));
                ui.label(RichText::new(&c.sub).size(11.0).color(p.text_secondary));
            });
        });
}

fn card(ui: &mut Ui, p: &Palette, title: &str, width: f32, body: impl FnOnce(&mut Ui)) {
    // Callers pass the room they have, so `width` is the *outer* box: every card in this panel is
    // sized from `ui.available_width()`, and letting the 12 px margins sit on top of that pushed
    // each card 24 px past the right edge, which is what scrolled the whole page sideways.
    const M: f32 = 12.0;
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.stroke))
        .corner_radius(theme::R_CONTROL)
        .inner_margin(M)
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width((width - 2.0 * M).max(200.0));
                ui.label(
                    RichText::new(i18n::caption(title))
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.add_space(6.0);
                body(ui);
            });
        });
}

/// One slider row. The handle follows the pointer from the App's own copy while the gesture is
/// open, and the engine gets exactly one value when it ends — bound straight to the panel, a
/// slider jumped back mid-drag and wrote a timeline line per frame. The held value survives the
/// release as well and is dropped once the panel comes back agreeing with it, so the handle never
/// flicks to the old number while the engine catches up. Returns whether it committed a value.
fn slid<T: Copy + PartialEq>(
    ui: &mut Ui,
    held: &mut Option<T>,
    waiting: &mut Option<std::time::Instant>,
    from_panel: T,
    build: impl FnOnce(&mut T) -> egui::Slider,
    cmd: impl FnOnce(T) -> Cmd,
    tx: &Sender<Cmd>,
) -> bool {
    let mut v = held.unwrap_or(from_panel);
    // `Edits`, not egui's default `Always`: a loaded value outside the rail — a 60 s window from a
    // config file on a 2–30 s slider — would otherwise be rewritten to the rail's end the first
    // time Settings paints, `changed()` would report that as an edit, and the run would silently
    // lose the interval it was started with. A gesture still cannot leave the range.
    let r = ui.add(build(&mut v).clamping(SliderClamping::Edits));
    if r.dragged() {
        *held = Some(v);
        return false;
    }
    if r.drag_stopped() || r.changed() {
        // `drag_stopped` is the end of a gesture, `changed` without a drag is a keyboard step or
        // a rail click. Either way the engine gets one value, not one per frame.
        if v != from_panel {
            *held = Some(v);
            *waiting = Some(std::time::Instant::now());
            let _ = tx.send(cmd(v));
            return true;
        }
        *held = None;
        return false;
    }
    // Idle frame: give up the hold once the engine agrees with what we showed.
    if matches!(held, Some(x) if *x == from_panel) {
        *held = None;
    }
    false
}

/// One drawable stretch of the residual series: a run of windows that actually bounded their
/// uplink, plus the legend entry it belongs to.
struct Segment {
    name: String,
    points: PlotPoints<'static>,
}

/// One rate series, in megabits, broken into runs of windows that were actually measured.
///
/// egui_plot joins whatever points it is handed, so dropping the unmeasured windows out of one
/// continuous series draws a straight line across the hole: two windows that say nothing at all end up
/// represented as a trend, and a rate that fell to a measured zero looks like a claim the collector
/// never made. Each uninterrupted run of `Some` becomes its own line instead, and the lines carry the
/// same name — which the legend groups into one entry rather than one per break.
fn broken_series(
    hist: &VecDeque<Sample>,
    name: &str,
    mut measured: impl FnMut(&Sample) -> Option<f64>,
) -> Vec<Segment> {
    let mut runs: Vec<Vec<[f64; 2]>> = Vec::new();
    let mut run: Vec<[f64; 2]> = Vec::new();
    for s in hist {
        match measured(s) {
            Some(u) => run.push([s.t, u.max(0.0) * 8.0 / 1e6]),
            None if run.is_empty() => (),
            None => {
                runs.push(std::mem::take(&mut run));
            }
        }
    }
    if !run.is_empty() {
        runs.push(run);
    }
    runs.into_iter()
        .map(|points| Segment {
            name: name.to_string(),
            points: PlotPoints::new(points),
        })
        .collect()
}

fn plot(ui: &mut Ui, p: &Palette, hist: &VecDeque<Sample>, name: &str) {
    if hist.len() < 2 {
        ui.label(
            RichText::new(t!("正在采集前几个窗口…", "collecting the first windows…"))
                .size(12.0)
                .color(p.text_muted),
        );
        return;
    }
    // Megabits, because that is the unit the axis claims and the unit an ISP contract is quoted
    // in. The panel stores bytes/second, so the conversion belongs here and not in the label.
    //
    // The wire line is cut like the residual one: a window whose primary adapter had no previous
    // reading did not carry zero, and drawing `0` there invents an idle link between two real ones.
    let up_label = t!("网线上行", "uplink on the wire");
    let up = broken_series(hist, &up_label, |s| s.up);
    let tcp: PlotPoints = hist.iter().map(|s| [s.t, s.tcp * 8.0 / 1e6]).collect();
    // A window that could not bound its residual contributes no point, and the line stops there: one
    // series drawn across the hole would turn two windows that measured nothing into a trend.
    let gap = broken_series(hist, name, |s| s.unattr);
    Plot::new("uplink")
        .height(180.0)
        .show_x(false)
        .include_y(0.0)
        // Body, not Small: the legend takes its font from here, and Small is 9 px, which is a
        // legible Latin caption and a grey smudge in Han. Insertion order, because the Chinese
        // entries sort differently by codepoint and the three lines should stay top-to-bottom.
        .legend(
            Legend::default()
                .position(Corner::RightTop)
                .text_style(egui::TextStyle::Body)
                .follow_insertion_order(true),
        )
        .y_axis_label(RichText::new("Mbps").size(11.0).color(p.text_muted))
        // The real numbers on the axis. egui_plot's default log-10 grid takes a 0–10 Mbps window
        // down to 1 Mbps lines 18 px apart, and a Y label under 20 px is dropped outright — the
        // axis then carried nothing but "0" under a word that said Mbps. Four labelled lines,
        // snapped to a 1/2/5 × 10ⁿ step, stay above the fade-in floor at this height.
        .y_grid_spacer(uniform_grid_spacer(|input| {
            let step = nice_axis_step(input.bounds.1 - input.bounds.0);
            [step / 4.0, step, step * 4.0]
        }))
        .y_axis_formatter(move |mark, range| {
            // Decimals follow the step, so a 0.5 Mbps line reads "0.5" and a 2 Mbps line reads
            // "2" — the number on the axis is the value, not a rounded guess at it.
            let step = nice_axis_step(range.end() - range.start());
            let decimals = (-step.log10()).ceil().max(0.0) as usize;
            format!("{:.*}", decimals, mark.value)
        })
        .show(ui, |pl| {
            // One line per measured run, all under the same name: the legend groups by name, so a
            // break in the series costs a segment rather than an extra legend row.
            //
            // A window with no reading still gets an item, and through `add` rather than `line`: the
            // latter drops an empty series, and the legend rebuilds its hidden set from the items a
            // frame shows — so a series that vanishes while hidden comes back switched on when it next
            // has a point, undoing the choice the operator made.
            if up.is_empty() {
                pl.add(
                    Line::new(up_label.as_str(), PlotPoints::new(Vec::<[f64; 2]>::new()))
                        .stroke(Stroke::new(1.6, p.accent)),
                );
            }
            for g in up {
                pl.line(Line::new(&g.name, g.points).stroke(Stroke::new(1.6, p.accent)));
            }
            pl.line(
                Line::new(t!("已归因到进程", "attributed to a pid"), tcp)
                    .stroke(Stroke::new(1.6, p.success)),
            );
            if gap.is_empty() {
                pl.add(
                    Line::new(name, PlotPoints::new(Vec::<[f64; 2]>::new()))
                        .stroke(Stroke::new(1.2, p.caution)),
                );
            }
            for g in gap {
                pl.line(Line::new(&g.name, g.points).stroke(Stroke::new(1.2, p.caution)));
            }
        });
}

/// A 1/2/5 × 10ⁿ step that splits a visible span into about four labelled lines.
fn nice_axis_step(span: f64) -> f64 {
    let want = (span / 4.0).clamp(0.01, 1e9);
    let mag = 10f64.powi(want.log10().floor() as i32);
    let m = want / mag;
    let k = if m < 1.5 {
        1.0
    } else if m < 3.5 {
        2.0
    } else if m < 7.0 {
        5.0
    } else {
        10.0
    };
    k * mag
}

fn acted(ui: &mut Ui, p: &Palette, a: &mut App, panel: &EnginePanel) {
    if panel.acted.is_empty() {
        let idle = if panel.dry {
            dry_idle_notice()
        } else {
            t!("当前没有进程被处置", "nothing is being enforced right now")
        };
        ui.label(RichText::new(idle).size(12.0).color(p.text_muted));
        return;
    }
    let cols = fit(ui, &[150.0, 104.0, 44.0, 80.0, 46.0, 74.0]);
    head(
        ui,
        p,
        &cols,
        &[
            t!("进程", "process"),
            t!("已执行", "applied"),
            t!("评分", "score"),
            t!("PID", "pids"),
            t!("安静", "quiet"),
            String::new(),
        ],
    );
    for t in &panel.acted {
        let mut release = false;
        row(ui, p, &cols, false, |ui, i| match i {
            0 => ui.label(RichText::new(trunc(&t.name, 24)).size(12.5).color(p.text)),
            1 => {
                // want ahead of applied: the action cap is deferring the escalation, not skipping it.
                // The display labels move; `as_str` stays in the log and the state file.
                let (applied, want) = (t.applied.as_label(), t.want.as_label());
                let txt = if t.want > t.applied {
                    format!("{applied} → {want}")
                } else {
                    applied.to_owned()
                };
                ui.label(
                    RichText::new(txt)
                        .size(12.5)
                        .strong()
                        .color(action_color(t.applied, p)),
                )
            }
            2 => ui.label(
                RichText::new(t.score.to_string())
                    .size(12.5)
                    .color(p.text_secondary),
            ),
            3 => ui.label(
                RichText::new(
                    t.pids
                        .iter()
                        .map(|x| x.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                )
                .size(11.5)
                .color(p.text_muted),
            ),
            4 => ui.label(
                RichText::new(format!("{}/{}", t.calm, panel.release_windows))
                    .size(11.5)
                    .color(p.text_muted),
            ),
            _ => {
                let r = ui.add_sized([66.0, 24.0], Button::new(t!("解除", "Release")));
                release = r.clicked();
                r
            }
        });
        // One muted line under the row: what the undo will restore, and the signal that put it here.
        let mut notes: Vec<String> = Vec::new();
        if !t.throttled.is_empty() {
            let n = t.throttled.len();
            notes.push(t!("{n} 个子进程待恢复", "{n} pid(s) to restore"));
        }
        if let Some(why) = t.evidence.last() {
            notes.push(trunc(why.trim(), 70).to_owned());
        }
        if !notes.is_empty() {
            ui.label(
                RichText::new(format!("    {}", notes.join(ts!("、", " · "))))
                    .size(11.0)
                    .color(p.text_muted),
            );
        }
        if release {
            a.ask(Cmd::ReleaseImage(t.image.clone()));
            let name = t.name.clone();
            a.toast = Some((t!("正在解除 {name}", "releasing {name}"), Kind::Release));
        }
    }
}

fn evidence(ui: &mut Ui, p: &Palette, selected: Option<u32>, panel: &EnginePanel) {
    let pick = panel
        .rows
        .iter()
        .find(|r| Some(r.pid) == selected)
        .or_else(|| panel.rows.first());
    let Some(r) = pick else {
        ui.label(
            RichText::new(t!(
                "还没有进程达到起量阈值",
                "no process over the floor yet"
            ))
            .size(12.0)
            .color(p.text_muted),
        );
        return;
    };
    let level = i18n::level(r.level);
    ui.label(
        RichText::new(format!("{} · PID {} · {}", r.name, r.pid, level))
            .size(13.0)
            .strong()
            .color(level_color(r.level, p)),
    );
    ui.label(
        RichText::new(trunc(&r.image, 70))
            .size(11.0)
            .color(p.text_muted),
    );
    let up = human_rate(r.up);
    let (tcp, udp, est, listen) = (r.tcp_peers, r.udp_fanout, r.tcp_est, r.tcp_listen);
    ui.label(
        RichText::new(t!(
            "上行 {up} · TCP 对端 {tcp} 个 · UDP 端点 {udp} 个 · 已建立 {est} 个 · 监听 {listen} 个",
            "up {up} · {tcp} tcp peer(s) · {udp} udp socket(s) · {est} established · {listen} listening"
        ))
        .size(12.0)
        .color(p.text_secondary),
    );
    if let Some(f) = &r.family {
        // The family is a rule id and stays as written; only the caption moves.
        ui.label(
            RichText::new(t!("规则家族：{f}", "family: {f}"))
                .size(12.0)
                .color(p.text_secondary),
        );
    }
    if let Some(s) = r.spared {
        let reason = i18n::spared(s);
        ui.label(
            RichText::new(t!("按策略放行：{reason}", "policy: left alone as {reason}"))
                .size(12.0)
                .color(p.success),
        );
    }
    ui.add_space(4.0);
    if r.evidence.is_empty() {
        ui.label(
            RichText::new(t!(
                "本窗口没有记录判定依据",
                "no evidence recorded for this window"
            ))
            .size(12.0)
            .color(p.text_muted),
        );
    }
    for e in &r.evidence {
        ui.label(RichText::new(e.trim()).size(12.0).color(p.text));
    }
}

// ---------------------------------------------------------------- processes

fn processes(ui: &mut Ui, p: &Palette, a: &mut App) {
    let cols = fit(
        ui,
        &[52.0, 186.0, 90.0, 88.0, 48.0, 74.0, 100.0, 68.0, 68.0, 92.0],
    );
    ui.horizontal(|ui| {
        // The search matches against the English rule id as well as the name and the path, so the
        // hint says what a user can type, not what the columns are called.
        let hint = t!("进程名、路径或规则", "name, path or rule");
        ui.add_sized(
            [300.0, 30.0],
            TextEdit::singleline(&mut a.filter).hint_text(format!("{}  {hint}", glyph::SEARCH)),
        );
        ui.checkbox(&mut a.show_all, t!("显示静默进程", "show quiet processes"));
        let rows = a.panel.rows.len();
        ui.label(
            RichText::new(t!("共 {rows} 行", "{rows} row(s)"))
                .size(12.0)
                .color(p.text_muted),
        );
    });
    ui.add_space(4.0);
    head(
        ui,
        p,
        &cols,
        &[
            t!("PID", "pid"),
            t!("进程", "process"),
            t!("上行", "upload"),
            t!("下行", "download"),
            t!("评分", "score"),
            t!("等级", "level"),
            t!("动作", "action"),
            t!("TCP 对端", "tcp peers"),
            t!("UDP 端点", "udp socks"),
            t!("规则", "rule"),
        ],
    );

    let filter = a.filter.to_lowercase();
    let rows: Vec<ProcRow> = a
        .panel
        .rows
        .iter()
        .filter(|r| a.show_all || r.up >= 1024.0)
        .filter(|r| {
            filter.is_empty()
                || r.name.to_lowercase().contains(&filter)
                || r.image.to_lowercase().contains(&filter)
                || r.rule.as_deref().unwrap_or("").contains(&filter)
        })
        .cloned()
        .collect();

    let mut picked: Option<u32> = None;
    // The table would otherwise swallow the whole viewport and push the evidence card below it.
    let rows_h = (ui.available_height() - 240.0).max(180.0);
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .max_height(rows_h)
        .show(ui, |ui| {
            for r in rows {
                let resp = row(ui, p, &cols, a.selected == Some(r.pid), |ui, i| match i {
                    0 => ui.label(
                        RichText::new(r.pid.to_string())
                            .size(11.5)
                            .color(p.text_muted),
                    ),
                    1 => ui.label(RichText::new(trunc(&r.name, 28)).size(12.5).color(p.text)),
                    2 => ui.label(
                        RichText::new(human_rate(r.up))
                            .size(12.5)
                            .strong()
                            .color(p.text),
                    ),
                    // Down is context, not a signal: a PCDN node pushes bytes, a client pulls them.
                    3 => ui.label(
                        RichText::new(human_rate(r.down))
                            .size(12.5)
                            .color(p.text_secondary),
                    ),
                    4 => ui.label(
                        RichText::new(r.score.to_string())
                            .size(12.5)
                            .color(p.text_secondary),
                    ),
                    5 => ui.label(
                        RichText::new(i18n::level(r.level))
                            .size(12.0)
                            .color(level_color(r.level, p)),
                    ),
                    6 => {
                        // The spare reason is a policy key on the row, so it goes through the same map
                        // the status bar and `guard` use.
                        let txt = match r.spared {
                            Some(s) => {
                                let reason = i18n::spared(s);
                                t!("已放行 · {reason}", "spared · {reason}")
                            }
                            None => r.action.as_label().to_owned(),
                        };
                        ui.label(
                            RichText::new(txt)
                                .size(12.0)
                                .color(action_color(r.action, p)),
                        )
                    }
                    7 => ui.label(
                        RichText::new(r.tcp_peers.to_string())
                            .size(12.0)
                            .color(p.text_secondary),
                    ),
                    8 => ui.label(
                        RichText::new(r.udp_fanout.to_string())
                            .size(12.0)
                            .color(p.text_secondary),
                    ),
                    _ => ui.label(
                        RichText::new(r.rule.clone().unwrap_or_else(|| "—".into()))
                            .size(11.5)
                            .color(p.text_muted),
                    ),
                });
                if resp.clicked() {
                    picked = Some(r.pid);
                }
            }
        });
    if let Some(pid) = picked {
        a.selected = Some(pid);
    }

    let panel = a.panel.clone();
    let sel = a.selected;
    let w = ui.available_width();
    ui.add_space(10.0);
    // The evidence block is longer than the space left under the table, so it scrolls inside its
    // own card instead of running off behind the status bar.
    let ev_h = (ui.available_height() - 56.0).max(120.0);
    card(
        ui,
        p,
        &t!("判定依据", "evidence behind the verdict"),
        w,
        |ui| {
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(ev_h)
                .show(ui, |ui| {
                    evidence(ui, p, sel, &panel);
                });
        },
    );
}

// ---------------------------------------------------------------- endpoints

/// One subscription as a panel line: whose list, what it brought, how old it is, and whether this run
/// merged it.
///
/// A string builder rather than a column of widgets, so the sentence can be read in both languages by a
/// test — the same reason `dry_notice` exists. The skipped tally is on the line because the number that
/// matters to an operator is not how many names arrived but how many the tool refused to take.
fn feed_line(m: &crate::rules::feed::Meta, on: bool) -> String {
    let a = m.shown();
    let r = m.rules;
    let e = m.endpoints;
    let age = m.shown_age();
    // The switch and the merge are different facts. A cached list the config never names, or one that
    // clashed and was dropped, is not "in effect" however `use_feeds` reads — and the reason an operator
    // opens this card is to find out whether a name came from the list they added.
    let state = if !on {
        t!("未启用", "not in effect")
    } else if !m.merged {
        t!("已缓存，本次未合并", "cached, not merged this run")
    } else if m.stale() {
        t!("已过期，仍按上次内容", "stale, last content still used")
    } else {
        t!("已生效", "in effect")
    };
    let cut = m.delivery + m.syntax + m.over_cap + m.shadowed + m.process_count;
    if cut == 0 {
        t!(
            "{a} · {r} 条规则 / {e} 个端点 · {age} · {state}",
            "{a} · {r} rule(s) / {e} endpoint(s) · {age} · {state}"
        )
    } else {
        t!(
            "{a} · {r} 条规则 / {e} 个端点 · {age} · {state} · 未采纳 {cut} 项",
            "{a} · {r} rule(s) / {e} endpoint(s) · {age} · {state} · {cut} not taken"
        )
    }
}

fn endpoints(ui: &mut Ui, p: &Palette, a: &mut App) {
    let panel = a.panel.clone();
    let w = ui.available_width();
    card(
        ui,
        p,
        &t!("已截断的域名", "sinkholed endpoints"),
        w,
        |ui| {
            if panel.sunk.is_empty() {
                let idle = if panel.sinkhole_open {
                    t!(
                        "还没有截断任何域名 —— 需要先有一个家族达到「可疑」",
                        "no endpoint cut yet — a family has to reach suspect first"
                    )
                } else {
                    t!(
                    "域名截断已关闭：需要硬阻断模式，并在配置中开启 sinkhole_domains",
                    "endpoint sinkholing is off: it needs hard-block mode and sinkhole_domains in the config"
                )
                };
                ui.label(RichText::new(idle).size(12.0).color(p.text_muted));
            } else {
                ui.horizontal_wrapped(|ui| {
                    for d in &panel.sunk {
                        Frame::new()
                            .fill(p.input)
                            .stroke(Stroke::new(1.0, p.stroke))
                            .corner_radius(theme::R_CONTROL)
                            .inner_margin(Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                // The domain and the sinkhole address are data, not chrome.
                                ui.label(
                                    RichText::new(format!("{d} → 0.0.0.0"))
                                        .size(12.0)
                                        .color(p.caution),
                                );
                            });
                    }
                });
                // The boundary of the lever, named where the operator is looking at the result: hosts
                // only answers a name the system resolver was asked about. A client that resolves its
                // nodes through a built-in HTTPDNS never asks, so those peers stay reachable while the
                // chips above read like a cut.
                ui.add_space(6.0);
                ui.label(
                    RichText::new(t!(
                        "只截断走系统解析的名字 —— 客户端内置 HTTPDNS 解析出的节点不经过 hosts",
                        "only names the system resolver is asked about are cut — nodes a client resolves through its own HTTPDNS never pass through hosts"
                    ))
                    .size(12.0)
                    .color(p.text_muted),
                );
            }
        },
    );

    ui.add_space(12.0);
    let w = ui.available_width();
    card(
        ui,
        p,
        &t!("手动截断域名", "cut an endpoint by hand"),
        w,
        |ui| {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [440.0, 30.0],
                    TextEdit::singleline(&mut a.endpoint_input).hint_text(t!(
                        "pcdn.example.com、node.example.cn —— 用逗号或空格分隔",
                        "pcdn.example.com, node.example.cn — comma or space separated"
                    )),
                );
                if ui
                    .add_sized([140.0, 30.0], Button::new(t!("写入 hosts", "Add to hosts")))
                    .clicked()
                {
                    let doms = endpoint_tokens(&a.endpoint_input);
                    if doms.is_empty() {
                        a.toast = Some((t!("没有需要截断的域名", "nothing to cut"), Kind::Fail));
                    } else {
                        let n = doms.len();
                        a.toast = Some((
                            t!("正在截断 {n} 个域名", "cutting {n} endpoint(s)"),
                            Kind::Sink,
                        ));
                        a.ask(Cmd::CutEndpoints(doms));
                        a.endpoint_input.clear();
                    }
                }
            });
            ui.label(
            RichText::new(t!(
                "与判定走的是同一段代码：hosts 里只有一个区块，恢复时逐字节还原。通配域名（如 \
                 “*.szbdyd.com”）需要 DNS 层拦截 —— hosts 只能写主域名。",
                "Written through the same code path as a verdict: one region in hosts, byte-exact on \
                 restore. A wildcard name (\"*.szbdyd.com\") needs the DNS layer — hosts only carries \
                 the apex.",
            ))
            .size(11.5)
            .color(p.text_muted),
        );
        },
    );

    ui.add_space(12.0);
    let w = ui.available_width();
    let on = panel.feeds_on;
    card(ui, p, &t!("订阅清单", "subscribed lists"), w, |ui| {
        if panel.feeds.is_empty() {
            ui.label(
                    RichText::new(t!(
                        "没有订阅清单：这里的域名只来自内置规则表。要订阅一份社区清单，先跑 \
                         `pcdn-guard feed --url https://…` 取回它，再把同一个地址写进配置的 feeds，并开启 use_feeds。",
                        "no subscribed list: every endpoint here comes from the built-in table. To follow a \
                         community list, fetch it once with `pcdn-guard feed --url https://...`, then write \
                         that same URL into `feeds` in the config and turn on `use_feeds` — a cached list \
                         nobody declared is never loaded."
                    ))
                    .size(12.0)
                    .color(p.text_muted),
                );
        } else {
            for m in &panel.feeds {
                let live = on && m.merged;
                ui.label(RichText::new(feed_line(m, on)).size(12.0).color(if live {
                    p.text_secondary
                } else {
                    p.text_muted
                }));
            }
            // The limit of the lever, said where the names it taught are on screen: a fetched list
            // can name a vendor's node, it cannot decide that this machine stops answering it.
            ui.add_space(6.0);
            ui.label(
                    RichText::new(t!(
                        "订阅清单只补充名字与端点：进程匹配会被去掉，处置哪条流程、断不断，仍由本地规则与档位决定；\
                         要切断订阅里的域名，请用 block --domain <域名>。远程清单也不会自己更新 —— \
                         重新取回请跑 `pcdn-guard feed --all`。",
                        "a subscribed list adds names and endpoints only: its process matchers are dropped, so \
                         what gets acted on is still decided by the local rules and the tier, and cutting a \
                         subscribed domain is `block --domain <name>`. Nothing here re-downloads on its own — \
                         run `pcdn-guard feed --all` to refresh the declared lists."
                    ))
                    .size(11.5)
                    .color(p.text_muted),
                );
        }
    });

    ui.add_space(12.0);
    let w = ui.available_width();
    card(
        ui,
        p,
        &t!("截断意味着什么", "what the cut means"),
        w,
        |ui| {
            ui.label(
            RichText::new(t!(
                "Windows 解析器先读 hosts 再查 DNS，所以即使 TUN 网卡下发的是假地址，被截断的域名也答不出来。\\\
                 视频会退回 CDN 分发，只有 P2P 上行会停下来。恢复会删掉整个区块，包括上一次运行留下的条目。",
                "The Windows resolver reads hosts before DNS, so a sinkholed name stops answering even \
                 behind a TUN adapter that hands out fake addresses. Video playback falls back to CDN \
                 delivery; only the peer upload stops. Restore undoes the region, including entries an \
                 earlier run left behind.",
            ))
            .size(12.5)
            .color(p.text_secondary),
        );
        },
    );
}

// ---------------------------------------------------------------- timeline

fn timeline(ui: &mut Ui, p: &Palette, a: &mut App) {
    ui.horizontal(|ui| {
        ui.checkbox(&mut a.autoscroll, t!("跟随最新", "follow"));
        let n = a.log.len();
        ui.label(
            RichText::new(t!("共 {n} 条", "{n} line(s)"))
                .size(12.0)
                .color(p.text_muted),
        );
    });
    ui.add_space(4.0);
    let log: Vec<Entry> = a.log.iter().cloned().collect();
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .stick_to_bottom(a.autoscroll)
        .show(ui, |ui| {
            for e in log {
                let col = match e.kind {
                    Kind::Act | Kind::Fail => p.critical,
                    Kind::Sink => p.caution,
                    Kind::Release => p.success,
                    Kind::Pulse => p.text_secondary,
                    Kind::Info => p.text_muted,
                };
                let prefix = if e.kind == Kind::Pulse {
                    String::new()
                } else {
                    format!("{:>6.0}s  ", e.t)
                };
                ui.label(
                    RichText::new(format!("{prefix}{}", e.text))
                        .monospace()
                        .size(12.0)
                        .color(col),
                );
            }
        });
}

// ---------------------------------------------------------------- settings

fn settings(ui: &mut Ui, p: &Palette, a: &mut App) {
    let panel = a.panel.clone();
    // The pressed mode, not the panel's: the two differ for a frame or two, and a second click in
    // that gap would otherwise compare against the stale one and be swallowed.
    let mode = a.mode();
    let w = ui.available_width();
    card(ui, p, &t!("执行到哪一步", "how far to go"), w, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(t!("模式", "mode"))
                    .size(12.5)
                    .color(p.text_secondary),
            );
            for m in [Mode::Observe, Mode::SoftLimit, Mode::HardBlock] {
                if ui.selectable_label(mode == m, m.as_label()).clicked() && mode != m {
                    a.ask_mode(m);
                }
            }
            ui.add_space(18.0);
            let mut dry = panel.dry;
            if ui
                .checkbox(&mut dry, t!("演练（只报告）", "dry run (report only)"))
                .changed()
            {
                a.ask(Cmd::Dry(dry));
            }
        });
        ui.label(
            RichText::new(t!(
                "观察模式让守护进程保持只读 · 软限速按调度优先级压低进程 · 硬封断可以在过滤器引擎处切断，并把厂商域名灌进黑洞。",
                "observe keeps the guard read-only · soft-limit caps a process by scheduling priority · \
                 hard-block may cut it at the filter engine and sinkhole its vendor endpoints.",
            ))
            .size(11.5)
            .color(p.text_muted),
        );
    });

    ui.add_space(12.0);
    let w = ui.available_width();
    card(ui, p, &t!("界面语言", "panel language"), w, |ui| {
        // The global is process-wide, so the engine's answer is already the panel's own state —
        // no round trip through Panel, and the labels below repaint in the new language the
        // moment the engine takes the command.
        let here = i18n::get();
        ui.horizontal(|ui| {
            for (lang, name) in [(Lang::Zh, "中文"), (Lang::En, "English")] {
                // Vendor names stay as they are written, so this pair is not translated.
                if ui.selectable_label(here == lang, name).clicked() && here != lang {
                    a.ask(Cmd::Lang(lang));
                }
            }
        });
        ui.label(
            RichText::new(t!(
                "语言立即生效；只有按下「写入当前设置」时才会连同其它配置一起落盘。时间线里的历史行保持写入时的语言，方便对照日志排查。",
                "the switch takes effect at once, but only reaches the file when 写入当前设置 / Write \
                 current settings is pressed. lines already in the timeline keep the language they \
                 were written in, so an old log still reads the same.",
            ))
            .size(11.5)
            .color(p.text_muted),
        );
    });

    ui.add_space(12.0);
    let w = ui.available_width();
    card(
        ui,
        p,
        &t!("测量与克制", "measurement and restraint"),
        w,
        |ui| {
            // egui paints a slider rail with the shared inactive control fill, which on this palette
            // is the card colour, so the track would be invisible. Scoped to this card so the
            // buttons everywhere else keep Fluent's flat fill.
            ui.style_mut().spacing.slider_rail_height = 4.0;
            let v = ui.visuals_mut();
            v.widgets.inactive.bg_fill = p.track;
            v.slider_trailing_fill = true;
            v.selection.bg_fill = theme::tint(p.accent, 0.85);

            slid(
                ui,
                &mut a.drag.interval,
                &mut a.waiting,
                panel.interval as f32,
                |v| {
                    egui::Slider::new(v, 2.0..=30.0)
                        .text(t!("采样窗口", "window"))
                        .suffix(ts!(" 秒", " s"))
                },
                |v| Cmd::Interval(v as f64),
                &a.tx,
            );
            // The panel stores bytes/second; the rail is labelled in megabits, so both directions of
            // the conversion live here rather than in a suffix that would lie about the number.
            slid(
                ui,
                &mut a.drag.floor,
                &mut a.waiting,
                (panel.floor_bps * 8.0 / 1e6) as f32,
                |v| {
                    egui::Slider::new(v, 0.4..=400.0)
                        .logarithmic(true)
                        .max_decimals(1)
                        .text(t!("低于此值忽略", "ignore below"))
                        .suffix(" Mbps")
                },
                |v| Cmd::Floor(v as f64 * 1e6 / 8.0),
                &a.tx,
            );
            // The same threshold in the unit the rest of the panel counts in. Megabits on the rail and
            // KiB/s everywhere else read as two different numbers otherwise; this one tracks the handle
            // while it moves, so it never quotes a value the engine is not about to get.
            let held = a.drag.floor.unwrap_or((panel.floor_bps * 8.0 / 1e6) as f32) as f64;
            let floor = human_rate(held * 1e6 / 8.0);
            ui.label(
                RichText::new(t!(
                    "当前阈值约合 {floor} 上行",
                    "the rail is about {floor} upload"
                ))
                .size(11.0)
                .color(p.text_muted),
            );
            slid(
                ui,
                &mut a.drag.max,
                &mut a.waiting,
                panel.max_actions as i32,
                |v| egui::Slider::new(v, 0..=16).text(t!("同时处置上限", "simultaneous actions")),
                |v| Cmd::MaxActions(v.max(0) as usize),
                &a.tx,
            );
            slid(
                ui,
                &mut a.drag.release,
                &mut a.waiting,
                panel.release_windows as i32,
                |v| {
                    egui::Slider::new(v, 1..=24).text(t!(
                        "连续多少个安静窗口后解除限速",
                        "clean windows before a throttle lifts"
                    ))
                },
                |v| Cmd::ReleaseWindows(v.max(1) as u32),
                &a.tx,
            );
            ui.label(
            RichText::new(t!(
                "突发型客户端在短窗口里会说谎；撑过连续窗口的才是持续上传者。硬封断不会自动解除 —— 只有恢复能把它带回来。",
                "short windows lie about bursty clients; the streak is what carries a sustained uploader \
                 past likely. a block never self-releases — restore is the only way back.",
            ))
            .size(11.5)
            .color(p.text_muted),
        );
        },
    );

    ui.add_space(12.0);
    let w = ui.available_width();
    card(ui, p, &t!("配置文件", "config file"), w, |ui| {
        let path = Config::default_path().unwrap_or_else(|| PathBuf::from("config.json"));
        ui.label(
            RichText::new(path.display().to_string())
                .size(12.0)
                .color(p.text_secondary),
        );
        // The rehearsal flag is not a config field, so nothing in the written file says the next
        // launch only reports: saving `hard-block` from a dry run arms it. The first press says so
        // and names the mode it armed; a second one on that same path and mode, within a minute, is
        // what writes. The worker checks the live run either way, because the panel below it can be
        // a frame behind a rehearsal or a mode press still in the queue.
        let armed = a
            .confirm_save
            .as_ref()
            .is_some_and(|x| armed_matches(x, &path, mode, x.at.elapsed()));
        let warns = save_needs_confirm(panel.dry, mode);
        let going = mode.as_label();
        ui.horizontal(|ui| {
            let label = if warns && !armed {
                t!("写入当前设置", "Write current settings")
            } else if warns {
                t!("确认写入 {going}", "Confirm {going}")
            } else {
                t!("确认写入设置", "Confirm write")
            };
            if ui
                .add_sized([186.0, 30.0], Button::new(label))
                .on_hover_text(t!(
                    "由引擎写出当前运行的配置，包括模式、窗口与阈值",
                    "writes the running config: mode, window and thresholds"
                ))
                .clicked()
            {
                let p = path.display().to_string();
                if warns && !armed {
                    a.confirm_save = Some(Armed {
                        path: path.clone(),
                        mode,
                        at: std::time::Instant::now(),
                    });
                    a.toast = Some((
                        t!(
                            "当前处于演练：这个文件保存后，下次启动会直接执行 {going}。再按一次确认写入。",
                            "this run is dry: the file would enforce {going} on the next launch. press again to confirm."
                        ),
                        Kind::Fail,
                    ));
                } else {
                    a.confirm_save = None;
                    a.ask(Cmd::SaveConfig {
                        path: path.clone(),
                        confirmed: warns.then_some(mode),
                    });
                    a.toast = Some((
                        t!("已请求引擎保存到 {p}", "asked the engine to save {p}"),
                        Kind::Info,
                    ));
                }
            }
            ui.label(
                RichText::new(t!(
                    "由引擎自己写出，所以保存的文件不会和正在运行的配置脱节",
                    "the engine writes it, so a saved file cannot drift from what is running"
                ))
                .size(11.5)
                .color(p.text_muted),
            );
        });
        if warns {
            ui.label(
                RichText::new(t!(
                    "注意：演练状态不会写入配置 —— 这份文件里的 {going} 在下次启动时即生效。",
                    "note: the dry-run flag is not saved — this file starts the next run in {going}."
                ))
                .size(11.5)
                .color(p.caution),
            );
        }
    });
}

// ---------------------------------------------------------------- table plumbing

/// Room a row of `n` fixed-width cells actually has. `Ui::horizontal` advances by
/// `width + item_spacing.x` after every item, so cells measured against `available_width()` alone
/// left the row `(n - 1) * item_spacing.x` too wide — that is the amount the tables and the
/// headline strip ran past the right edge.
fn row_room(ui: &Ui, n: usize) -> f32 {
    let gaps = ui.spacing().item_spacing.x * (n.saturating_sub(1) as f32);
    (ui.available_width() - gaps).max(0.0)
}

/// Scale a fixed column list down to the room that is actually there. The widths are picked for a
/// 1240 px window, and at the 1000 px minimum the same numbers ran past the right edge — the page
/// then scrolled sideways, which is what read as a broken layout. Proportions survive the shrink;
/// a column never goes below what a two-character header needs. The inter-column spacing is
/// subtracted here, so a scaled row ends exactly on the edge instead of one gap beyond it.
fn fit(ui: &Ui, cols: &[f32]) -> Vec<f32> {
    const MIN_COL: f32 = 34.0;
    let avail = row_room(ui, cols.len());
    let sum: f32 = cols.iter().sum();
    if avail <= 0.0 || sum <= avail || sum <= 0.0 {
        return cols.to_vec();
    }
    let k = avail / sum;
    cols.iter().map(|c| (c * k).max(MIN_COL)).collect()
}

fn head<T: AsRef<str>>(ui: &mut Ui, p: &Palette, cols: &[f32], labels: &[T]) {
    ui.horizontal(|ui| {
        for (l, w) in labels.iter().zip(cols.iter()) {
            // cross_justify, so the column advances by its width and not by the label's width.
            // Column headers are short phrases, so they stay on one line in either language.
            let layout = Layout::top_down(Align::Min).with_cross_justify(true);
            ui.allocate_ui_with_layout(Vec2::new(*w, 20.0), layout, |ui| {
                ui.label(RichText::new(l.as_ref()).size(11.0).color(p.text_muted));
            });
        }
    });
    ui.separator();
}

/// One row of a fixed-width table: egui has no table widget, so the column widths come from the
/// caller and the row owns the hover fill, the selection outline and the click response.
fn row(
    ui: &mut Ui,
    p: &Palette,
    cols: &[f32],
    selected: bool,
    mut cell: impl FnMut(&mut Ui, usize) -> egui::Response,
) -> egui::Response {
    let h = 26.0;
    let start = ui.cursor().min;
    // The row is `sum + (n - 1) * item_spacing.x` wide, because the horizontal layout adds the
    // spacing after every cell. Measuring the hover fill and the click target by the column widths
    // alone left the last ~70 px of a wide table outside the response rect: clicks there did
    // nothing, which read as a control that would not react.
    let gaps = ui.spacing().item_spacing.x * (cols.len().saturating_sub(1) as f32);
    let total: f32 = cols.iter().sum::<f32>() + gaps;
    let rect = Rect::from_min_max(start, Pos2::new(start.x + total, start.y + h));
    if ui.rect_contains_pointer(rect) && !selected {
        ui.painter().rect_filled(rect, 4, p.card_hover);
    }
    ui.horizontal(|ui| {
        let layout = Layout::top_down(Align::Min).with_cross_justify(true);
        for (i, w) in cols.iter().enumerate() {
            ui.allocate_ui_with_layout(Vec2::new(*w, h), layout, |ui| {
                cell(ui, i);
            });
        }
    });
    let bottom = ui.cursor().min.y.max(rect.max.y);
    let full = Rect::from_min_max(rect.min, pos2(rect.max.x, bottom));
    if selected {
        ui.painter().rect_stroke(
            full,
            4,
            Stroke::new(1.0, p.accent),
            egui::StrokeKind::Middle,
        );
    }
    // Salting the enclosing Ui's id, so the same row position in two tables stays two widgets.
    let id = ui
        .scope_id()
        .with(("row", full.min.y as i32, full.min.x as i32));
    ui.interact(full, id, Sense::click())
}

fn toast(ctx: &egui::Context, p: &Palette, msg: String, kind: Kind) {
    let col = match kind {
        Kind::Fail => p.critical,
        Kind::Release => p.success,
        Kind::Sink => p.caution,
        _ => p.accent,
    };
    egui::Area::new(egui::Id::unique("toast"))
        .anchor(egui::Align2::LEFT_BOTTOM, [16.0, -64.0])
        .show(ctx, |ui| {
            Frame::new()
                .fill(p.card)
                .stroke(Stroke::new(1.0, col))
                .corner_radius(theme::R_CONTROL)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(msg).size(12.5).color(p.text));
                });
        });
}

#[cfg(test)]
mod tests {
    use super::{
        armed_matches, broken_series, close_outcome, dry_idle_notice, dry_notice, endpoint_tokens,
        feed_line, lock, pending_mode, restore_all_hint, save_bounced, save_needs_confirm,
        write_config, App, Armed, Cmd, Refused, Sample, Segment, Shared, CONFIRM_TTL,
    };
    use crate::enforce::hosts;
    use crate::i18n::{with_lang, Lang};
    use crate::score::Mode;
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::channel;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// One directory per test: they run in parallel, and a shared folder is a race that looks like
    /// a broken module.
    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pcdn-guard-gui-{}-{name}", std::process::id()))
    }

    fn armed(mode: Mode, path: &str) -> Armed {
        Armed {
            path: PathBuf::from(path),
            mode,
            at: Instant::now(),
        }
    }

    /// A window whose adapter subtraction came back void has no residual to say anything about, and
    /// egui_plot joins whatever points it is handed: dropping the hole from one continuous series draws
    /// a straight line across it, so two windows that measured nothing end up shown as a trend and a
    /// residual that fell to a measured zero reads as a claim the collector never made. Each run of
    /// measured windows has to be its own line — and all of them the same legend entry, or the plot
    /// grows a row per outage.
    #[test]
    fn an_unmeasured_window_breaks_the_residual_line_rather_than_joining_it() {
        let sample = |t: f64, unattr: Option<f64>| Sample {
            t,
            up: Some(10.0),
            tcp: 4.0,
            unattr,
        };
        let segs = |hist: &[Sample]| {
            let deq: VecDeque<Sample> = hist.iter().copied().collect();
            broken_series(&deq, "未归因", |s| s.unattr)
        };

        assert!(segs(&[]).is_empty(), "nothing collected draws nothing");
        let measured = segs(&[
            sample(1.0, Some(2e6)),
            sample(2.0, Some(0.0)),
            sample(3.0, Some(1e6)),
        ]);
        assert_eq!(measured.len(), 1, "a full window was split for no reason");
        let ys = |s: &Segment| s.points.points().iter().map(|p| p.y).collect::<Vec<f64>>();
        // Megabits, because that is what the axis label says.
        assert_eq!(ys(&measured[0]), vec![16.0, 0.0, 8.0]);

        let holes = segs(&[
            sample(1.0, None),
            sample(2.0, Some(1e6)),
            sample(3.0, None),
            sample(4.0, Some(2e6)),
            sample(5.0, None),
        ]);
        assert_eq!(
            holes.len(),
            2,
            "the unmeasured windows were joined into one line across them"
        );
        assert_eq!(
            holes.iter().map(&ys).collect::<Vec<_>>(),
            vec![vec![8.0], vec![16.0]],
            "a void window leaked a point, or the runs were merged in the wrong order"
        );
        assert!(
            holes.iter().all(|h| h.name == "未归因"),
            "each break added its own legend row"
        );

        // A residual that went negative is an overshoot in the subtraction, not a value under the
        // axis the card claims to start at zero.
        let over = segs(&[sample(1.0, Some(-5e6))]);
        assert_eq!(ys(&over[0]), vec![0.0]);
    }

    /// The same rule for the wire line: a window whose primary adapter had no previous reading moved
    /// nothing that this collector can say so, and joining the neighbours across it draws an idle
    /// link the machine never reported.
    #[test]
    fn a_window_without_an_uplink_baseline_has_no_point_on_the_wire_line() {
        let sample = |t: f64, up: Option<f64>| Sample {
            t,
            up,
            tcp: 4.0,
            unattr: Some(0.0),
        };
        let wire = |hist: &[Sample]| {
            let deq: VecDeque<Sample> = hist.iter().copied().collect();
            broken_series(&deq, "网线上行", |s| s.up)
        };
        let ys = |s: &Segment| s.points.points().iter().map(|p| p.y).collect::<Vec<f64>>();

        let full = wire(&[
            sample(1.0, Some(2e6)),
            sample(2.0, Some(0.0)),
            sample(3.0, Some(1e6)),
        ]);
        assert_eq!(full.len(), 1, "a measured window was split for no reason");
        assert_eq!(ys(&full[0]), vec![16.0, 0.0, 8.0]);

        let holes = wire(&[
            sample(1.0, Some(2e6)),
            sample(2.0, None),
            sample(3.0, Some(1e6)),
        ]);
        assert_eq!(
            holes.iter().map(&ys).collect::<Vec<_>>(),
            vec![vec![16.0], vec![8.0]],
            "an unmeasured window was plotted as a zero, or the runs were merged across it"
        );
        assert!(
            holes.iter().all(|h| h.name == "网线上行"),
            "each break added its own legend row"
        );
        // Every window unmeasured leaves the series empty, and the plot still has to hand the legend
        // an item: a line that disappears while hidden comes back switched on.
        assert!(
            wire(&[sample(1.0, None), sample(2.0, None)]).is_empty(),
            "an absent baseline became a plotted zero"
        );
    }

    /// The header keeps showing the mode a press asked for until the worker says it applied *that*
    /// press. Any panel carrying the same mode answers instead — an earlier publication still on its
    /// way retires the request, the queued mode then lands, and the next press on the mode the
    /// operator can see is swallowed as a no-op.
    #[test]
    fn only_the_matching_ack_retires_a_mode_press() {
        let pressed = Some((7u64, Mode::Observe));
        assert_eq!(pending_mode(pressed, 7), None);
        assert_eq!(pending_mode(pressed, 6), pressed);
        // An id the worker has already passed can only mean the press was overtaken, so it is
        // answered either way.
        assert_eq!(pending_mode(Some((4, Mode::HardBlock)), 9), None);
        assert_eq!(pending_mode(None, 0), None);
    }

    /// The same rule walked through the panel's own state: 硬封断 then 观察 pressed back to back,
    /// with the worker still emptying the queue. 观察 has to stay the mode on screen until the
    /// worker says it applied press 2, whichever panel arrived in between.
    #[test]
    fn a_stale_panel_does_not_answer_a_queued_mode_press() {
        let (tx, rx) = channel::<Cmd>();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let mut a = App::new(shared.clone(), tx);
        a.ask_mode(Mode::HardBlock);
        a.ask_mode(Mode::Observe);
        assert_eq!(a.mode(), Mode::Observe);
        // Each press carries its own id, in order.
        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::Mode {
                id: 1,
                mode: Mode::HardBlock
            })
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::Mode {
                id: 2,
                mode: Mode::Observe
            })
        ));

        let mut g = lock(&shared);
        g.panel.mode = Mode::Observe;
        g.ticks += 1;
        drop(g);
        a.sync();
        // Nothing applied yet: press 2 is still the outstanding one.
        assert_eq!(a.mode_req, Some((2, Mode::Observe)));

        // The worker applies press 1: 观察 is queued behind it, so the header must not move.
        let mut g = lock(&shared);
        g.panel.mode = Mode::HardBlock;
        g.mode_ack = 1;
        g.ticks += 1;
        drop(g);
        a.sync();
        assert_eq!(a.mode_req, Some((2, Mode::Observe)));
        assert_eq!(a.mode(), Mode::Observe);

        // Press 2 lands, so the pressed mode is retired and a fresh 硬封断 goes out as its own press.
        let mut g = lock(&shared);
        g.panel.mode = Mode::Observe;
        g.mode_ack = 2;
        g.ticks += 1;
        drop(g);
        a.sync();
        assert_eq!(a.mode_req, None);
        assert_eq!(a.mode(), Mode::Observe);
        a.ask_mode(Mode::HardBlock);
        assert_eq!(a.mode_req, Some((3, Mode::HardBlock)));
        assert!(matches!(
            rx.try_recv(),
            Ok(Cmd::Mode {
                id: 3,
                mode: Mode::HardBlock
            })
        ));
    }

    /// A save the worker bounced reaches Settings: the confirmation is armed for the mode the
    /// engine was about to write, which is the only one the operator has now been shown.
    #[test]
    fn a_bounced_save_arms_the_confirmation_for_the_live_mode() {
        let (tx, _rx) = channel::<Cmd>();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let mut a = App::new(shared.clone(), tx);
        let path = PathBuf::from("c:/users/op/config.json");
        {
            let mut g = lock(&shared);
            g.panel.mode = Mode::HardBlock;
            g.panel.dry = true;
            g.bounces = 1;
            g.refused = Some(Refused {
                path: path.clone(),
                mode: Mode::HardBlock,
            });
            g.ticks += 1;
        }
        a.sync();
        let armed = a.confirm_save.as_ref().expect("a bounce arms the write");
        assert_eq!(armed.path, path);
        assert_eq!(armed.mode, Mode::HardBlock);
        assert!(
            a.toast.is_some(),
            "the operator is told why nothing was saved"
        );
        // A press for the same path and mode is the confirmation the worker asked for; the same
        // press under the mode the warning never named is not.
        assert!(armed_matches(armed, &path, Mode::HardBlock, Duration::ZERO));
        assert!(!armed_matches(
            armed,
            &path,
            Mode::SoftLimit,
            Duration::ZERO
        ));
    }

    /// A confirmation is consent to one mode. Arming it under 软限速 and pressing again once the
    /// header moved to 硬封断 must not write the harsher mode on the older answer.
    #[test]
    fn a_confirmation_covers_the_mode_and_path_it_was_armed_for() {
        let p = Path::new("c:/users/op/config.json");
        let a = armed(Mode::SoftLimit, "c:/users/op/config.json");
        let young = Duration::from_secs(5);
        assert!(armed_matches(&a, p, Mode::SoftLimit, young));
        assert!(!armed_matches(&a, p, Mode::HardBlock, young));
        assert!(!armed_matches(
            &a,
            Path::new("c:/other/config.json"),
            Mode::SoftLimit,
            young
        ));
        // Walked away from the panel: the standing confirmation is not an open licence.
        assert!(!armed_matches(
            &a,
            p,
            Mode::SoftLimit,
            CONFIRM_TTL + Duration::from_millis(1)
        ));
    }

    #[test]
    fn only_an_enforcing_mode_needs_confirming_in_a_rehearsal() {
        assert!(!save_needs_confirm(false, Mode::HardBlock));
        assert!(!save_needs_confirm(false, Mode::SoftLimit));
        assert!(!save_needs_confirm(true, Mode::Observe));
        assert!(save_needs_confirm(true, Mode::SoftLimit));
        assert!(save_needs_confirm(true, Mode::HardBlock));
    }

    /// The write is decided by the run the engine is in, not by the panel the window is painting:
    /// a 演练 command queued just ahead of the save has already changed what the file will do on the
    /// next launch.
    #[test]
    fn the_worker_bounces_a_save_it_was_not_shown_consent_for() {
        assert!(save_bounced(true, Mode::HardBlock, None));
        assert!(save_bounced(true, Mode::HardBlock, Some(Mode::SoftLimit)));
        assert!(!save_bounced(true, Mode::HardBlock, Some(Mode::HardBlock)));
        assert!(!save_bounced(false, Mode::HardBlock, None));
        assert!(!save_bounced(true, Mode::Observe, None));
    }

    /// A window that closed cleanly says nothing about the recovery ledger, and a ledger that
    /// landed says nothing about the window. Losing either half turns an unrecoverable block into an
    /// exit code of zero.
    #[test]
    fn the_exit_reports_both_halves_of_the_close() {
        let win = |s: &str| Err(anyhow::anyhow!(s.to_owned()));
        assert!(close_outcome(Ok(()), Ok(())).is_ok());
        assert_eq!(
            close_outcome(Ok(()), win("ledger"))
                .unwrap_err()
                .to_string(),
            "ledger"
        );
        assert_eq!(
            close_outcome(win("gui: window"), Ok(()))
                .unwrap_err()
                .to_string(),
            "gui: window"
        );
        assert_eq!(
            close_outcome(win("gui: window"), win("ledger"))
                .unwrap_err()
                .to_string(),
            "gui: window · ledger"
        );
    }

    /// `std::fs::write` truncates the target before it fills it, so a save that fails halfway leaves
    /// the next launch with a file it cannot parse. Staging next to the target and renaming keeps
    /// the config the operator had. The staging name is unique per call, so the
    /// failure is forced through the target — a read-only destination, which Windows refuses to
    /// rename over — rather than through a hand-named staging file.
    #[test]
    fn a_failed_save_keeps_the_config_that_was_there() {
        let dir = tmp("atomic");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("config.json");
        let prev = r#"{"mode":"observe"}"#;
        std::fs::write(&f, prev).unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&f, p).unwrap();
        assert!(write_config(&f, r#"{"mode":"hard-block"}"#).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), prev);
        // Whatever the per-call staging file was named, none of them outlives the failed save.
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        assert!(
            strays.is_empty(),
            "staging files survived the failure: {strays:?}"
        );
        // Windows-only: taking the read-only attribute back off is what lets the rename land; the
        // Unix lint has no meaning for an NTFS attribute.
        #[allow(clippy::permissions_set_readonly_false)]
        let uncork = |file: &Path| {
            let mut p = std::fs::metadata(file).unwrap().permissions();
            p.set_readonly(false);
            std::fs::set_permissions(file, p).unwrap();
        };
        uncork(&f);
        write_config(&f, r#"{"mode":"hard-block"}"#).unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            r#"{"mode":"hard-block"}"#
        );
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        assert!(strays.is_empty(), "the staging file outlived the rename");
        // A first save to a hand-typed path whose parent nobody made still lands.
        let nested = dir.join("deep").join("deeper").join("config.json");
        write_config(&nested, "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&nested).unwrap(), "{}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The hand-typed cut goes out under the same key the
    /// hosts writer commits, so the engine's `sunk`/hold bookkeeping recognises it. A raw spelling
    /// here would write `node.example.com` into hosts while the verdict kept comparing
    /// `Node.Example.com` past the hold and reinstalling the entry.
    #[test]
    fn hand_cut_endpoints_take_the_hosts_writer_key() {
        let toks = endpoint_tokens("Node.Example.com,  PCDN.Example.CN pcdn.example.com;");
        assert_eq!(
            toks,
            vec!["node.example.com", "pcdn.example.cn", "pcdn.example.com"]
        );
        assert_eq!(toks[0], hosts::canonical("NODE.Example.COM"));
        assert!(endpoint_tokens("  ,, ;").is_empty());
    }

    /// Both halves of "Restore all" hold, and the hint says so without promising more than the
    /// engine can keep: a domain this command never wrote is not covered by its memory.
    #[test]
    fn the_restore_hint_covers_processes_and_endpoints_alike() {
        let en = with_lang(Lang::En, restore_all_hint);
        assert!(en.contains("stays released"), "{en}");
        assert!(en.contains("endpoints it removed"), "{en}");
        assert!(!en.contains("no such hold"), "{en}");
        let zh = with_lang(Lang::Zh, restore_all_hint);
        assert!(zh.contains("域名同样保持"), "{zh}");
        assert_ne!(en, zh);
    }

    /// Rehearsal leaves the hand controls live, and the notice is the only place the operator learns
    /// that: a banner saying merely "the engine reports" reads as an inert window while the endpoint
    /// box is still editing a file the whole machine reads.
    #[test]
    fn the_rehearsal_notice_admits_the_controls_that_still_write() {
        let en_on = with_lang(Lang::En, || dry_notice(true));
        let en_idle = with_lang(Lang::En, dry_idle_notice);
        assert!(
            en_on.contains("Release") && en_on.contains("name by hand"),
            "{en_on}"
        );
        assert!(
            en_idle.contains("Release") && en_idle.contains("name by hand"),
            "{en_idle}"
        );
        let zh_on = with_lang(Lang::Zh, || dry_notice(true));
        let zh_idle = with_lang(Lang::Zh, dry_idle_notice);
        assert!(
            zh_on.contains("手动恢复") && zh_on.contains("域名截断"),
            "{zh_on}"
        );
        assert!(
            zh_idle.contains("手动恢复") && zh_idle.contains("域名截断"),
            "{zh_idle}"
        );
        // Turning it off says the opposite thing, and says it in both languages.
        assert!(with_lang(Lang::En, || dry_notice(false)).contains("enforcing"));
        assert_ne!(en_on, zh_on);
    }

    /// The subscription line has to answer four questions at once — whose list, how much it brought, how
    /// old it is, whether it is in effect — and say the fourth differently from the third, because a
    /// cached-but-unused feed and a stale-but-used one look the same to an operator who only sees a date.
    #[test]
    fn the_feed_line_says_whose_list_and_whether_it_was_merged() {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let m = crate::rules::feed::Meta {
            url: "https://feeds.example.org/pcdn/list.json".into(),
            attribution: "Community list".into(),
            fetched_at: secs,
            rules: 3,
            endpoints: 61,
            merged: true,
            ..Default::default()
        };
        let on = with_lang(Lang::En, || feed_line(&m, true));
        assert!(
            on.starts_with("Community list · 3 rule(s) / 61 endpoint(s)"),
            "{on}"
        );
        assert!(on.contains("updated just now"), "{on}");
        assert!(on.contains("in effect"), "{on}");
        assert!(!on.contains("stale"), "{on}");
        assert!(!on.contains("not taken"), "{on}");
        let off = with_lang(Lang::En, || feed_line(&m, false));
        assert!(off.contains("not in effect"), "{off}");
        // A list sitting in the cache that this run never merged is the third answer, and it must not
        // borrow either of the other two words.
        let apart = crate::rules::feed::Meta {
            merged: false,
            ..m.clone()
        };
        let cached = with_lang(Lang::En, || feed_line(&apart, true));
        assert!(cached.contains("cached, not merged"), "{cached}");
        assert!(!cached.contains("in effect"), "{cached}");
        // An undated sidecar is not reported as updated a moment ago.
        let undated = crate::rules::feed::Meta {
            attribution: "Community list".into(),
            merged: true,
            ..Default::default()
        };
        assert!(
            with_lang(Lang::En, || feed_line(&undated, true)).contains("update time unknown"),
            "{on}"
        );
        // Past a week the list is still the one the operator chose, and the line has to carry both
        // halves: the age, and that nothing was dropped for being old.
        let old = crate::rules::feed::Meta {
            attribution: "Community list".into(),
            fetched_at: secs - 8 * 24 * 3600,
            shadowed: 2,
            delivery: 1,
            merged: true,
            ..Default::default()
        };
        let en_old = with_lang(Lang::En, || feed_line(&old, true));
        assert!(
            en_old.contains("stale, last content still used"),
            "{en_old}"
        );
        assert!(en_old.contains("8 days ago"), "{en_old}");
        assert!(en_old.contains("3 not taken"), "{en_old}");
        let zh = with_lang(Lang::Zh, || feed_line(&old, true));
        assert!(
            zh.contains("Community list") && zh.contains("条规则"),
            "{zh}"
        );
        assert!(zh.contains("已过期，仍按上次内容"), "{zh}");
        assert!(zh.contains("未采纳 3 项"), "{zh}");
        assert!(!zh.contains("in effect"), "{zh}");
    }
}
