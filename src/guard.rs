use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::time::Instant;

use serde::Serialize;

use crate::collect::procs;
use crate::collect::sampler::{ProcStat, Sampler, Snapshot};
use crate::config::Config;
use crate::enforce::hosts;
use crate::enforce::throttle;
use crate::enforce::wfp::Guard;
use crate::i18n::Lang;
use crate::rules::{Registry, Tier};
use crate::score::{Action, Judge, Level, Mode};
use crate::win::{self, human_rate};

/// One enforcement target. A WFP app-id filter keys on the image path, so that is the
/// map key; throttling is per-pid, so the live pids ride along.
#[derive(Default)]
struct Track {
    name: String,
    want: Action,
    applied: Action,
    calm: u32,
    pids: Vec<u32>,
    /// pid plus the priority class it had before we touched it, so release is exact.
    throttled: Vec<(u32, u32)>,
    score: u16,
    evidence: Vec<String>,
}

struct Want {
    action: Action,
    pids: Vec<u32>,
    score: u16,
    name: String,
    evidence: Vec<String>,
}

#[derive(Serialize)]
struct LogLine {
    t: f64,
    image: String,
    name: String,
    pids: Vec<u32>,
    score: u16,
    action: &'static str,
    evidence: Vec<String>,
}

/// What we left behind, so `unblock-all` can undo throttling after a crash that skipped
/// the in-memory state. WFP filters describe themselves, so `blocked` is for reporting.
#[derive(Serialize, serde::Deserialize, Default)]
struct StateFile {
    /// pid plus the priority class to restore.
    throttled: Vec<(u32, u32)>,
    /// Every image we installed WFP filters for, either kind: a datagram cut and a full block
    /// undo through the same sweep, so one list keeps `unblock-all`'s report honest.
    blocked: Vec<String>,
    /// Endpoints this run put in the hosts region, for reporting only: `unblock-all` clears
    /// the region itself, which also removes entries another process or run added.
    hosts: Vec<String>,
}

/// Why a line was emitted, so a graphical front end can colour it without re-parsing text and
/// the CLI can keep printing plain sentences.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The periodic status heartbeat: printed bare, without the elapsed-seconds prefix.
    Pulse,
    Info,
    Act,
    Sink,
    Release,
    Fail,
}

#[derive(Clone)]
pub struct Line {
    pub t: f64,
    pub kind: Kind,
    pub text: String,
}

/// A track as a table row: the same facts the console line was built from.
#[derive(Clone)]
pub struct Acted {
    pub image: String,
    pub name: String,
    pub want: Action,
    pub applied: Action,
    pub calm: u32,
    pub pids: Vec<u32>,
    pub throttled: Vec<(u32, u32)>,
    pub score: u16,
    pub evidence: Vec<String>,
}

/// One process as the last window saw it, verdict included, so the panel can sort, filter and
/// show evidence without re-running the judge.
#[derive(Clone)]
pub struct ProcRow {
    pub pid: u32,
    pub name: String,
    pub image: String,
    pub up: f64,
    pub down: f64,
    pub score: u16,
    pub level: &'static str,
    pub action: Action,
    pub rule: Option<String>,
    pub family: Option<String>,
    pub tcp_peers: usize,
    pub udp_peers: usize,
    pub tcp_est: usize,
    pub tcp_listen: usize,
    /// Which policy floor protected this process, so a spared call is visible, not silent.
    pub spared: Option<&'static str>,
    pub evidence: Vec<String>,
}

/// Everything a redraw needs, taken out of the engine so the UI thread never touches the
/// sampler, the ETW session or the WFP handle.
#[derive(Clone, Default)]
pub struct Panel {
    pub n: u32,
    pub t: f64,
    pub mode: Mode,
    pub dry: bool,
    pub interval: f64,
    pub uplink: String,
    pub nic_up: f64,
    pub nic_down: f64,
    pub tcp_up_total: f64,
    pub unattributed_up: f64,
    pub etw_ok: bool,
    pub wfp: bool,
    pub rows: Vec<ProcRow>,
    pub acted: Vec<Acted>,
    pub spared: Vec<(&'static str, usize)>,
    pub sunk: Vec<String>,
    pub sinkhole_open: bool,
    pub floor_bps: f64,
    pub max_actions: usize,
    pub release_windows: u32,
}

/// The measure-decide-enforce loop, with the printing taken out. `run` (the CLI) and the GUI
/// both drive this, so a decision can never look different in one front end than in the other.
pub struct Engine {
    cfg: Config,
    dry: bool,
    reg: std::sync::Arc<Registry>,
    sampler: Sampler,
    guard: Option<Guard>,
    judge: Judge,
    tracks: HashMap<String, Track>,
    log: Option<std::fs::File>,
    t0: Instant,
    // Endpoints we already sinkholed this run, and whether the attempt is even open: hosts is
    // a system file, so one refusal is enough to stop asking every window.
    sunk: HashSet<String>,
    sinkhole_closed: Option<String>,
    n: u32,
    // The per-window line is throttled, so keep the run-wide tally: a short run of the
    // conferencing floor should still be able to say that it saw the calls and skipped them.
    spared_run: HashMap<&'static str, usize>,
    last_spared: HashMap<&'static str, usize>,
    lines: Vec<Line>,
    rows: Vec<ProcRow>,
    snap: Option<Snapshot>,
}

impl Engine {
    pub fn start(cfg: Config, dry: bool) -> anyhow::Result<Self> {
        let reg = match &cfg.rules {
            Some(p) => std::sync::Arc::new(
                Registry::builtin()
                    .with_file(std::path::Path::new(p))
                    .map_err(|e| anyhow::anyhow!("rules {p}: {e}"))?,
            ),
            None => std::sync::Arc::new(Registry::builtin()),
        };
        let sampler = Sampler::start()?;
        // WFP needs admin; observe and soft-limit still work without it.
        let judge = Judge::new(reg.clone());
        let log = cfg.log.as_ref().and_then(|p| open_log(p));
        Ok(Self {
            cfg,
            dry,
            reg,
            sampler,
            guard: Guard::open().ok(),
            judge,
            tracks: HashMap::new(),
            log,
            t0: Instant::now(),
            sunk: HashSet::new(),
            sinkhole_closed: None,
            n: 0,
            spared_run: HashMap::new(),
            last_spared: HashMap::new(),
            lines: Vec::new(),
            rows: Vec::new(),
            snap: None,
        })
    }

    pub fn cfg(&self) -> &Config {
        &self.cfg
    }

    /// Windows measured so far: the CLI's `--windows` bound counts these.
    pub fn windows(&self) -> u32 {
        self.n
    }

    /// Hard-block is the one mode that is pointless without the filter engine. The CLI treats
    /// that as a fatal error; the GUI shows it as a chip so the operator can elevate and retry.
    pub fn hard_block_blocked(&self) -> bool {
        self.guard.is_none() && self.cfg.mode == Mode::HardBlock
    }

    pub fn set_mode(&mut self, m: Mode) {
        self.cfg.mode = m;
        // Opening the engine is cheap and idempotent; doing it here means an operator who
        // elevated after launch still gets real blocks without restarting the run.
        if m == Mode::HardBlock && self.guard.is_none() {
            self.guard = Guard::open().ok();
        }
        // Bound before the templates: `t!` only formats, so every value it prints is a name.
        let mode = m.as_label();
        let wfp = if self.guard.is_some() {
            ts!("筛选引擎已打开", "wfp open")
        } else {
            ts!("筛选引擎不可用（需管理员）", "wfp unavailable (needs admin)")
        };
        let endpoints = if self.sinkhole_open() {
            ts!("节点域名走 hosts", "endpoints via hosts")
        } else {
            ts!("节点域名未启用", "endpoints off")
        };
        self.say(
            Kind::Info,
            &t!("{mode} 模式 · {wfp} · {endpoints}", "mode → {mode} · {wfp} · {endpoints}"),
        );
    }

    /// Short windows lie about bursty clients, so the UI's slider cannot ask for nonsense.
    pub fn set_interval(&mut self, secs: f64) {
        self.cfg.interval_secs = secs.clamp(1.0, 120.0);
    }

    pub fn set_floor(&mut self, bps: f64) {
        self.cfg.min_up_bps = bps.max(0.0);
    }

    pub fn set_max_actions(&mut self, n: usize) {
        self.cfg.max_actions = n.min(32);
    }

    pub fn set_release_windows(&mut self, n: u32) {
        self.cfg.release_windows = n.clamp(1, 240);
    }

    pub fn set_dry(&mut self, dry: bool) {
        self.dry = dry;
    }

    /// Panel language, kept in the config so a saved file records what the operator chose.
    /// The process global moves first: the engine writes the lines the panel is about to show,
    /// and a switch is only honest if the confirmation itself arrives in the new language.
    pub fn set_lang(&mut self, lang: Lang) {
        self.cfg.language = lang;
        crate::i18n::set(lang);
        self.say(
            Kind::Info,
            &t!("界面语言已切换为中文", "panel language switched to English"),
        );
    }

    pub fn dry(&self) -> bool {
        self.dry
    }

    /// The run banner: `key=value` on purpose, in both languages. It is the one line a support
    /// report or a script greps, and the GUI's timeline shows it first — a Chinese operator
    /// reads the values, not the keys. `lang=` says which language the lines *below* it were
    /// written in, because a switch mid-run changes those and not this.
    pub fn header(&self) -> String {
        format!(
            "guard mode={} window={:.1}s release-after={} max_actions={} floor={} dry={} wfp={} endpoints={} lang={}",
            self.cfg.mode.as_str(),
            self.cfg.interval_secs,
            self.cfg.release_windows,
            self.cfg.max_actions,
            human_rate(self.cfg.min_up_bps),
            self.dry,
            if self.guard.is_some() { "open" } else { "unavailable (needs admin)" },
            if self.sinkhole_open() { "hosts" } else { "off" },
            self.cfg.language.as_str(),
        )
    }

    fn sinkhole_open(&self) -> bool {
        self.cfg.sinkhole_domains && self.cfg.mode == Mode::HardBlock && hosts::path().is_some()
    }

    fn say(&mut self, kind: Kind, text: &str) {
        self.lines.push(Line { t: self.t0.elapsed().as_secs_f64(), kind, text: text.into() });
    }

    /// Lines the engine queued outside a window — a mode switch, a release, a language change.
    /// The CLI only reads what `tick` hands back, but the panel needs the sentence the moment the
    /// operator caused it, or the confirmation of a press arrives one window late.
    pub fn drain(&mut self) -> Vec<Line> {
        std::mem::take(&mut self.lines)
    }

    /// One measurement window. Blocks for `interval_secs`, then hands back what it decided.
    pub fn tick(&mut self) -> Vec<Line> {
        std::thread::sleep(std::time::Duration::from_secs_f64(self.cfg.interval_secs));
        self.tick_now()
    }

    /// Decide on the window that has already elapsed, without waiting for one. The panel needs
    /// this: a mode switch pressed at the start of a 5 s window would otherwise sit unacknowledged
    /// until the sleep ended, which reads as a dead button rather than as a slow measurement.
    /// The sampler measures its own wall-clock span, so slicing the sleep does not skew rates.
    pub fn tick_now(&mut self) -> Vec<Line> {
        self.n += 1;
        let snap = self.sampler.tick(self.cfg.interval_secs);
        let alive: HashSet<u32> = procs::snapshot().keys().copied().collect();
        let sink_open = self.sinkhole_open();
        let verdicts = self.judge.evaluate(&snap, self.cfg.mode);

        let mut wants: HashMap<String, Want> = HashMap::new();
        let mut spared: HashMap<&'static str, usize> = HashMap::new();
        let mut rows: Vec<ProcRow> = Vec::with_capacity(snap.procs.len());
        let mut pending: Vec<String> = Vec::new();
        for (p, v) in &verdicts {
            rows.push(row(p, v, self.cfg.leave_alone_reason(&p.name, &p.image)));
            if p.up() < self.cfg.min_up_bps {
                continue;
            }
            let spared_by = self.cfg.leave_alone_reason(&p.name, &p.image);
            // Worth naming even when the score alone would not have acted: "2 conferencing"
            // is the operator's proof that a live call was seen and deliberately skipped.
            if v.level >= Level::Suspect {
                if let Some(r) = spared_by {
                    *spared.entry(r).or_default() += 1;
                }
            }
            // A report-only family is spared *because* its endpoints can be cut instead, so
            // this is checked before the action gate, not after it. An app the operator
            // whitelist protects gets no endpoint cut either: `allow` means leave it alone.
            if sink_open && spared_by.is_none() {
                if let Some(doms) = endpoints_for(&self.reg, v) {
                    for d in doms {
                        if !self.sunk.contains(d) && !pending.contains(d) {
                            pending.push(d.clone());
                        }
                    }
                }
            }
            if v.action == Action::None {
                continue;
            }
            if spared_by.is_some() {
                continue;
            }
            let key = p.image.to_lowercase();
            // A cut that did not quiet the process is itself evidence: with the datagram path
            // closed, bytes still moving on TCP can only come from TCP, and the next rung is the
            // block. Only for a process a rule actually named — an unmatched one never gets cut
            // outright from a judge.
            let cut_already = matches!(self.tracks.get(&key), Some(t) if t.applied == Action::CutUdp);
            let tcp_still_loud = p.tcp_up >= (self.cfg.min_up_bps * 2.0).max(1_000_000.0);
            let mut act = v.action;
            let mut escalated = false;
            if cut_already && act == Action::CutUdp && tcp_still_loud && v.rule.is_some() && v.tier == Tier::HardBlock {
                act = Action::Block;
                escalated = true;
            }
            let w = wants.entry(key).or_insert(Want {
                action: Action::None,
                pids: Vec::new(),
                score: 0,
                name: p.name.clone(),
                evidence: v.evidence.clone(),
            });
            if escalated {
                let tcp = p.tcp_up * 8.0 / 1e6;
                let line = t!(
                    "↑ 已切断 UDP，TCP 上仍有 {tcp:.1} Mbps — 升级为硬封断",
                    "↑ datagram path already cut and {tcp:.1} Mbps still moves on TCP — escalate to block"
                );
                if !w.evidence.iter().any(|e| e == &line) {
                    w.evidence.push(line);
                }
            }
            w.action = w.action.max(act);
            w.score = w.score.max(v.score);
            if !w.pids.contains(&p.pid) {
                w.pids.push(p.pid);
            }
        }
        rows.sort_by(|a, b| b.up.total_cmp(&a.up));

        if !pending.is_empty() {
            self.sinkhole(&pending);
        }
        // Copy, not drain: the heartbeat below still reports this window's tally.
        for (r, c) in spared.iter() {
            *self.spared_run.entry(*r).or_default() += *c;
        }
        self.last_spared = spared;

        for (image, w) in &wants {
            let t = self.tracks.entry(image.clone()).or_default();
            t.name.clone_from(&w.name);
            t.want = w.action;
            t.score = w.score;
            t.evidence.clone_from(&w.evidence);
            t.pids.clone_from(&w.pids);
            t.calm = 0;
        }
        for (image, t) in self.tracks.iter_mut() {
            if !wants.contains_key(image) {
                t.want = Action::None;
                t.calm += 1;
                t.pids.retain(|p| alive.contains(p));
            }
        }

        let active = self.tracks.values().filter(|t| t.applied != Action::None).count();
        let mut room = self.cfg.max_actions.saturating_sub(active);
        let mut todo: Vec<(String, Action)> = Vec::new();
        let mut capped: Vec<String> = Vec::new();
        for (image, t) in self.tracks.iter() {
            if t.want <= t.applied {
                continue;
            }
            if room == 0 {
                capped.push(format!("{}:{}", win::trunc(&t.name, 20), t.applied.as_label()));
                continue;
            }
            room -= 1;
            todo.push((image.clone(), t.want));
        }
        if !capped.is_empty() {
            let cap = self.cfg.max_actions;
            let list = capped.join(" ");
            self.say(
                Kind::Fail,
                &t!(
                    "已达同时处置上限 {cap}，{list} 维持现有力度",
                    "cap of {cap} reached, leaving {list} at its current level"
                ),
            );
        }

        for (image, want) in todo {
            let Some(t) = self.tracks.get_mut(&image) else { continue };
            let (name, pids, score, ev) = (t.name.clone(), t.pids.clone(), t.score, t.evidence.clone());
            let (ok, note, done) = apply(self.guard.as_ref(), &image, &pids, &t.throttled, want, self.dry);
            if !done.is_empty() {
                for d in &done {
                    if !t.throttled.iter().any(|(p, _)| *p == d.0) {
                        t.throttled.push(*d);
                    }
                }
                // Persist immediately: a guard killed by Ctrl-C must still be undoable.
                record_throttled(&done);
            }
            if ok && !self.dry {
                t.applied = want;
                if want.needs_wfp() {
                    // The filter is the whole point now; a leftover IDLE priority would only
                    // confuse the next `status` reading.
                    t.throttled.clear();
                }
            }
            let word = verb(want, self.dry);
            let pids_s = pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
            let why = ev.first().map(|e| e.trim()).unwrap_or("");
            let tail = if note.is_empty() {
                String::new()
            } else if ok {
                // A throttle that took on one pid of four is not a success: the
                // count that reaches state.json has to match what the line says.
                t!("  部分成功：{note}", "  partial: {note}")
            } else {
                t!("  失败：{note}", "  FAILED: {note}")
            };
            self.say(
                if note.is_empty() { Kind::Act } else { Kind::Fail },
                &t!(
                    "{word} {name} 进程号[{pids_s}] 评分 {score} — {why}{tail}",
                    "{word} {name} pid[{pids_s}] score {score} — {why}{tail}"
                ),
            );
            if want.needs_wfp() && ok && !self.dry {
                self.flush_state();
            }
            if let Some(f) = self.log.as_mut() {
                write_log(
                    f,
                    &LogLine {
                        t: self.t0.elapsed().as_secs_f64(),
                        image,
                        name,
                        pids,
                        score,
                        action: act_str(want),
                        evidence: ev,
                    },
                );
            }
        }

        // A throttle is a measurement, so it lifts once the process behaves. A block is a
        // decision: it stays until `unblock`/`unblock-all`, because a blocked process
        // legitimately stops moving bytes and would otherwise look innocent.
        let mut relax: Vec<(String, Vec<(u32, u32)>, String)> = Vec::new();
        for (image, t) in self.tracks.iter() {
            let expired = t.calm >= self.cfg.release_windows;
            if t.applied == Action::Throttle && (expired || t.pids.is_empty()) {
                relax.push((image.clone(), t.throttled.clone(), t.name.clone()));
            }
        }
        for (image, pids, name) in relax {
            let (done, errs) = if self.dry {
                (0, Vec::new())
            } else {
                let (done, errs) = throttle::release_all(&pids);
                forget_throttled(&pids.iter().map(|(p, _)| *p).collect::<Vec<_>>());
                (done, errs)
            };
            if let Some(t) = self.tracks.get_mut(&image) {
                t.throttled.clear();
                t.applied = Action::None;
            }
            if let Some(e) = errs.first() {
                self.say(Kind::Fail, &t!("恢复 {name}（{image}）失败：{e}", "release {name} {image}: {e}"));
            } else if self.dry {
                self.say(Kind::Release, &t!("拟解除 {name} 的软限速", "would release throttle {name}"));
            } else if done > 0 {
                let n = pids.len();
                self.say(
                    Kind::Release,
                    &t!("已解除 {name} 的软限速（{n} 个进程号）", "release throttle {name} ({n} pid(s))"),
                );
            }
        }
        self.tracks.retain(|_, t| {
            t.applied != Action::None || (t.want != Action::None && t.calm < self.cfg.release_windows)
        });

        if self.n == 1 || self.n % 12 == 0 {
            let held: Vec<&Track> = self.tracks.values().filter(|t| t.applied != Action::None).collect();
            // The reason key is policy vocabulary, so it is looked up rather than printed raw.
            let spared: Vec<String> = self
                .last_spared
                .iter()
                .map(|(r, c)| {
                    let label = crate::i18n::spared(r);
                    t!("{label} ×{c}", "{c} {label}")
                })
                .collect();
            let n = self.n;
            let up = human_rate(snap.nic_up);
            let attr = human_rate(snap.tcp_up_total);
            let acting = held.len();
            let held_list = held
                .iter()
                .map(|t| {
                    let name = win::trunc(&t.name, 14);
                    let action = t.applied.as_label();
                    format!("{name}:{action}")
                })
                .collect::<Vec<_>>()
                .join(" ");
            let held_s = if held.is_empty() {
                String::new()
            } else {
                t!("（{held_list}）", " ({held_list})")
            };
            let spared_s = if spared.is_empty() {
                String::new()
            } else {
                let list = spared.join("、");
                t!(" · 按策略放行：{list}", " · left alone by {list}")
            };
            self.say(
                Kind::Pulse,
                &t!(
                    "[{n}] 上行 {up} · 已归因 {attr} · 正在处置 {acting}{held_s}{spared_s}",
                    "[{n}] up {up} · attributed {attr} · acting on {acting}{held_s}{spared_s}"
                ),
            );
        }

        self.rows = rows;
        self.snap = Some(snap);
        std::mem::take(&mut self.lines)
    }

    /// Write the region. One refusal (not elevated, file locked) closes the lever for the run
    /// instead of failing every window against the same wall.
    fn sinkhole(&mut self, pending: &[String]) {
        if self.dry {
            let n = pending.len();
            let list = pending.join(" ");
            self.say(
                Kind::Sink,
                &t!("拟黑洞 {n} 个节点域名：{list}", "would sinkhole {n} endpoint(s): {list}"),
            );
            self.sunk.extend(pending.iter().cloned());
            return;
        }
        if let Some(e) = self.sinkhole_closed.clone() {
            self.say(Kind::Sink, &t!("节点域名未切断：{e}", "endpoints not cut: {e}"));
            return;
        }
        let Some(file) = hosts::path() else {
            self.sinkhole_closed = Some("no %SystemRoot% hosts file".into());
            return;
        };
        match hosts::apply(&file, pending) {
            Ok(r) => {
                self.sunk.extend(r.added.iter().cloned());
                for x in &r.refused {
                    self.say(
                        Kind::Sink,
                        &t!("hosts：已拒绝 {x}（通配后缀要改 DNS 层）", "hosts: refused {x} (a suffix needs the DNS layer)"),
                    );
                }
                if !r.added.is_empty() {
                    let added = r.added.len();
                    let total = r.total;
                    let sink = hosts::SINK4;
                    let path = file.display().to_string();
                    self.say(
                        Kind::Sink,
                        &t!(
                            "已黑洞 {added} 个节点域名 → {sink}（{path} 内共 {total} 个）— 播放回退到 CDN，\
                             对端上传停止；`unblock-all` 可还原",
                            "SINKHOLE {added} endpoint(s) → {sink} ({total} total in {path}) — playback \
                             falls back to CDN, peers stop; `unblock-all` reverts"
                        ),
                    );
                    self.flush_state();
                }
            }
            Err(e) => {
                self.sinkhole_closed = Some(e.to_string());
                self.say(Kind::Fail, &t!("hosts：{e}", "hosts: {e}"));
            }
        }
    }

    /// Operator override: lift everything we did to one image. Returns the sentence to show.
    pub fn release_image(&mut self, image: &str) -> String {
        let Some(t) = self.tracks.get_mut(image) else {
            return t!("{image} 当前没有被处置", "{image} is not being enforced right now");
        };
        let name = t.name.clone();
        let applied = t.applied;
        let mut out: Vec<String> = Vec::new();
        if applied.needs_wfp() {
            match &self.guard {
                Some(g) => {
                    // Both filter families carry the image in their labels, and the engine treats a
                    // missing filter as no error, so lifting both costs nothing when only one was
                    // ever installed.
                    let filters = match (g.unblock_app(image), g.unblock_udp(image)) {
                        (Ok(n), Ok(m)) => Ok((n, m)),
                        (Err(e), _) | (_, Err(e)) => Err(e),
                    };
                    match filters {
                        Ok((n, m)) => out.push(t!(
                            "已解除 {name} 的封断：移除 {n} 条全量过滤器、{m} 条 UDP 过滤器",
                            "unblock {name}: {n} app filter(s), {m} datagram filter(s) removed"
                        )),
                        Err(e) => out.push(t!(
                            "解除 {name} 的封断失败：{e}",
                            "unblock {name} failed: {e}"
                        )),
                    }
                }
                None => out.push(t!(
                    "{name} 仍被封断：筛选引擎需要管理员权限",
                    "{name} stays blocked: the filter engine needs elevation"
                )),
            }
        }
        if !t.throttled.is_empty() {
            let pids: Vec<u32> = t.throttled.iter().map(|(p, _)| *p).collect();
            let (done, errs) = throttle::release_all(&t.throttled);
            forget_throttled(&pids);
            t.throttled.clear();
            match errs.first() {
                Some(e) => out.push(t!("恢复 {name}：{e}", "release {name}: {e}")),
                None => out.push(t!(
                    "已解除 {name} 的软限速（{done} 个进程号）",
                    "release throttle {name} ({done} pid(s))"
                )),
            }
        }
        t.applied = Action::None;
        t.want = Action::None;
        // Past the release bar, so the next retain() drops the row instead of re-showing it.
        t.calm = self.cfg.release_windows;
        self.flush_state();
        if out.is_empty() {
            t!("{name} 此前未被处置", "{name} was not enforced")
        } else {
            out.join(" · ")
        }
    }

    /// Undo everything this engine can reach, the same way `unblock-all` does from a shell.
    pub fn release_all(&mut self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        match &self.guard {
            Some(g) => {
                out.push(match g.unblock_all() {
                    Ok(n) => t!("移除 {n} 条过滤器", "removed {n} filter(s)"),
                    Err(e) => t!("过滤器：{e}", "filters: {e}"),
                })
            }
            None => out.push(t!("筛选引擎未打开（非管理员）", "no filter engine open (not elevated)")),
        }
        let pairs: Vec<(u32, u32)> = self.tracks.values().flat_map(|t| t.throttled.clone()).collect();
        if !pairs.is_empty() {
            let pids: Vec<u32> = pairs.iter().map(|(p, _)| *p).collect();
            let (done, _) = throttle::release_all(&pairs);
            forget_throttled(&pids);
            out.push(t!("已恢复 {done} 个被软限速的进程", "released {done} throttled process(es)"));
        }
        match hosts::path() {
            Some(f) if hosts::is_ours(&f) => match hosts::clear(&f) {
                Ok(n) => out.push(t!("hosts：移除 {n} 个被黑洞的节点域名", "hosts: removed {n} sinkholed endpoint(s)")),
                Err(e) => out.push(t!("hosts：{e}", "hosts: {e}")),
            },
            Some(f) => {
                let path = f.display().to_string();
                out.push(t!("hosts：{path} 未改动", "hosts: {path} is untouched"));
            }
            None => out.push("hosts: no %SystemRoot% hosts file".into()),
        }
        for t in self.tracks.values_mut() {
            t.applied = Action::None;
            t.throttled.clear();
            t.calm = self.cfg.release_windows;
        }
        self.sunk.clear();
        self.flush_state();
        out
    }

    pub fn endpoints(&self) -> Vec<String> {
        let mut v: Vec<String> = self.sunk.iter().cloned().collect();
        v.sort();
        v
    }

    /// Operator-initiated cut: a domain named in the panel goes through the same writer the
    /// verdict loop uses, so it inherits the dry-run path, the refusal list and the dedup.
    pub fn cut_endpoints(&mut self, doms: &[String]) -> String {
        if doms.is_empty() {
            return t!("未填写节点域名", "no endpoint named");
        }
        let before = self.sunk.len();
        self.sinkhole(doms);
        let added = self.sunk.len().saturating_sub(before);
        let want = doms.len();
        if self.dry {
            return t!("拟黑洞 {want} 个节点域名（演练模式）", "would sinkhole {want} endpoint(s) (dry run)");
        }
        t!("已黑洞 {added}/{want} 个节点域名", "{added} of {want} endpoint(s) now sinkholed")
    }

    /// Snapshot of what the operator should see right now.
    pub fn panel(&self) -> Panel {
        let snap = self.snap.as_ref();
        let mut acted: Vec<Acted> = self
            .tracks
            .iter()
            .filter(|(_, t)| t.applied != Action::None)
            .map(|(image, t)| Acted {
                // The map key, not the display name: `release_image` and the WFP rules are
                // indexed by the lowercased image path.
                image: image.clone(),
                name: t.name.clone(),
                want: t.want,
                applied: t.applied,
                calm: t.calm,
                pids: t.pids.clone(),
                throttled: t.throttled.clone(),
                score: t.score,
                evidence: t.evidence.clone(),
            })
            .collect();
        acted.sort_by(|a, b| b.score.cmp(&a.score));
        let mut spared: Vec<(&'static str, usize)> = self.last_spared.iter().map(|(r, c)| (*r, *c)).collect();
        spared.sort();
        Panel {
            n: self.n,
            t: self.t0.elapsed().as_secs_f64(),
            mode: self.cfg.mode,
            dry: self.dry,
            interval: self.cfg.interval_secs,
            uplink: snap.map(|s| s.uplink.clone()).unwrap_or_default(),
            nic_up: snap.map(|s| s.nic_up).unwrap_or(0.0),
            nic_down: snap.map(|s| s.nic_down).unwrap_or(0.0),
            tcp_up_total: snap.map(|s| s.tcp_up_total).unwrap_or(0.0),
            unattributed_up: snap.map(|s| s.unattributed_up).unwrap_or(0.0),
            etw_ok: snap.map(|s| s.etw_ok).unwrap_or(false),
            wfp: self.guard.is_some(),
            rows: self.rows(),
            acted,
            spared,
            sunk: self.endpoints(),
            sinkhole_open: self.sinkhole_open(),
            floor_bps: self.cfg.min_up_bps,
            max_actions: self.cfg.max_actions,
            release_windows: self.cfg.release_windows,
        }
    }

    fn rows(&self) -> Vec<ProcRow> {
        self.rows.clone()
    }

    /// Elapsed seconds since the run started, for stamping lines the UI triggers itself.
    pub fn t(&self) -> f64 {
        self.t0.elapsed().as_secs_f64()
    }

    /// The live settings as the file format, so the GUI can save exactly what is running
    /// instead of reconstructing a Config from its own copy of the numbers.
    pub fn config_json(&self) -> String {
        serde_json::to_string_pretty(&self.cfg).unwrap_or_else(|_| "{}".into())
    }

    /// Persist what is still applied, so a closed window cannot strand a throttle or a block.
    pub fn flush_state(&self) {
        let mut state = StateFile {
            throttled: self.tracks.values().flat_map(|t| t.throttled.clone()).collect(),
            blocked: self
                .tracks
                .iter()
                .filter(|(_, t)| t.applied.needs_wfp())
                .map(|(i, _)| i.clone())
                .collect(),
            hosts: self.sunk.iter().cloned().collect(),
        };
        state.hosts.sort();
        save_state(&state);
    }

    /// The closing sentence, identical in shape to the one the console prints.
    pub fn summary(&self) -> String {
        let mut state = StateFile {
            throttled: self.tracks.values().flat_map(|t| t.throttled.clone()).collect(),
            blocked: self
                .tracks
                .iter()
                .filter(|(_, t)| t.applied.needs_wfp())
                .map(|(i, _)| i.clone())
                .collect(),
            hosts: self.sunk.iter().cloned().collect(),
        };
        state.hosts.sort();
        let mut spared: Vec<(&&str, &usize)> = self.spared_run.iter().collect();
        spared.sort();
        let n = self.n;
        let (hard, udp) = (
            self.tracks.values().filter(|t| t.applied == Action::Block).count(),
            self.tracks.values().filter(|t| t.applied == Action::CutUdp).count(),
        );
        let throttled = state.throttled.len();
        let cut = state.hosts.len();
        let left = if spared.is_empty() {
            String::new()
        } else {
            let list = spared
                .iter()
                .map(|(r, c)| {
                    let label = crate::i18n::spared(r);
                    t!("{label} ×{c}", "{c} {label}")
                })
                .collect::<Vec<_>>()
                .join("、");
            t!(
                " · 按策略放行：{list}（窗口内出现次数）",
                " · left alone by {list} (window sightings)"
            )
        };
        t!(
            "运行 {n} 个窗口后停止：封断 {hard} 个、UDP 截断 {udp} 个，软限速 {throttled} 个进程号，仍有 {cut} 个节点域名被切断{left}",
            "stopped after {n} window(s): {hard} block(s), {udp} datagram cut(s), {throttled} throttled \
             pid(s), {cut} endpoint(s) still cut{left}"
        )
    }
}

/// The endpoints that go with the family a verdict blames. Gated on the same evidence bar as
/// an action, because a sinkhole is the harsher lever: it affects every process on the machine
/// and survives the run. A free function on purpose — it is called from inside the verdict loop,
/// where the judge's mutable borrow is still live and a `&self` method would overlap it.
fn endpoints_for<'r>(reg: &'r Registry, v: &crate::score::Verdict) -> Option<&'r [String]> {
    if v.level < Level::Suspect {
        return None;
    }
    let id = v.rule.as_deref()?;
    reg.find(id).filter(|r| !r.domains.is_empty()).map(|r| r.domains.as_slice())
}

fn row(p: &ProcStat, v: &crate::score::Verdict, spared: Option<&'static str>) -> ProcRow {
    ProcRow {
        pid: p.pid,
        name: p.name.clone(),
        image: p.image.clone(),
        up: p.up(),
        down: p.tcp_down,
        score: v.score,
        level: v.level.as_str(),
        action: v.action,
        rule: v.rule.clone(),
        family: v.family.clone(),
        tcp_peers: p.tcp_peers,
        udp_peers: p.udp_peers,
        tcp_est: p.tcp_est,
        tcp_listen: p.tcp_listen,
        spared,
        evidence: v.evidence.clone(),
    }
}

pub fn run(cfg: Config, windows: u32, dry: bool) -> anyhow::Result<()> {
    let mode_needs_admin = cfg.mode == Mode::HardBlock;
    let mut eng = Engine::start(cfg, dry)?;
    if mode_needs_admin && eng.hard_block_blocked() {
        anyhow::bail!("hard-block needs the WFP engine — run elevated");
    }
    println!("{}", eng.header());
    loop {
        for l in eng.tick() {
            match l.kind {
                Kind::Pulse => println!("{}", l.text),
                _ => println!("{:>7.0}s  {}", l.t, l.text),
            }
        }
        if windows != 0 && eng.windows() >= windows {
            break;
        }
    }
    eng.flush_state();
    let summary = eng.summary();
    println!(
        "{}",
        t!(
            "{summary} — 用 `pcdn-guard unblock-all` 撤销",
            "{summary} — `pcdn-guard unblock-all` undoes it"
        )
    );
    Ok(())
}

fn verb(a: Action, dry: bool) -> &'static str {
    match (a, dry) {
        (Action::Block, false) => ts!("已封断", "BLOCK"),
        (Action::CutUdp, false) => ts!("已阻断 UDP", "CUT-UDP"),
        (Action::Throttle, false) => ts!("已软限速", "THROTTLE"),
        (Action::Block, true) => ts!("拟封断", "would block"),
        (Action::CutUdp, true) => ts!("拟阻断 UDP", "would cut udp"),
        (Action::Throttle, true) => ts!("拟软限速", "would throttle"),
        (Action::None, _) => ts!("无动作", "no action"),
    }
}

/// The JSON field in `decisions.log`: `Action::as_str`, kept English whatever the panel speaks,
/// so a log written in one language stays greppable from the other.
fn act_str(a: Action) -> &'static str {
    a.as_str()
}

fn apply(
    guard: Option<&Guard>,
    image: &str,
    pids: &[u32],
    throttled: &[(u32, u32)],
    want: Action,
    dry: bool,
) -> (bool, String, Vec<(u32, u32)>) {
    if dry || want == Action::None {
        return (true, String::new(), Vec::new());
    }
    match want {
        Action::Block => match guard {
            None => (false, "no WFP engine (not elevated)".into(), Vec::new()),
            Some(g) => match g.block_app(image) {
                Ok(_) => {
                    if !throttled.is_empty() {
                        let _ = throttle::release_all(throttled);
                    }
                    (true, String::new(), Vec::new())
                }
                Err(e) => (false, e.to_string(), Vec::new()),
            },
        },
        // The datagram cut: same engine, narrower filters. DNS (UDP/53) and loopback stay open,
        // so the process keeps resolving and its local control channel — it just stops carrying
        // peer traffic.
        Action::CutUdp => match guard {
            None => (false, "no WFP engine (not elevated)".into(), Vec::new()),
            Some(g) => match g.block_udp(image) {
                Ok(_) => {
                    if !throttled.is_empty() {
                        let _ = throttle::release_all(throttled);
                    }
                    (true, String::new(), Vec::new())
                }
                Err(e) => (false, e.to_string(), Vec::new()),
            },
        },
        Action::Throttle => {
            let mut done: Vec<(u32, u32)> = Vec::new();
            let mut errs: Vec<String> = Vec::new();
            for p in pids {
                if throttled.iter().any(|(t, _)| t == p) {
                    continue;
                }
                let orig = throttle::priority(*p).unwrap_or(0);
                match throttle::set(*p, true, orig) {
                    Ok(()) => done.push((*p, orig)),
                    Err(e) => errs.push(e.to_string()),
                }
            }
            (!done.is_empty() || errs.is_empty(), errs.join("; "), done)
        }
        Action::None => (true, String::new(), Vec::new()),
    }
}

fn open_log(path: &str) -> Option<std::fs::File> {
    if let Some(d) = std::path::Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::OpenOptions::new().create(true).append(true).open(path).ok()
}

fn write_log(f: &mut std::fs::File, l: &LogLine) {
    if let Ok(j) = serde_json::to_string(l) {
        let _ = writeln!(f, "{j}");
    }
}

fn save_state(s: &StateFile) {
    let Some(p) = Config::state_path() else { return };
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(j) = serde_json::to_string_pretty(s) {
        let _ = std::fs::write(p, j);
    }
}

pub fn load_state() -> Option<(Vec<(u32, u32)>, Vec<String>)> {
    let s = read();
    Some((s.throttled, s.blocked))
}

/// The record as written; `load_state` keeps its two-tuple shape for the CLI commands.
fn read() -> StateFile {
    let p = match Config::state_path() {
        Some(p) => p,
        None => return StateFile::default(),
    };
    std::fs::read_to_string(p)
        .ok()
        .and_then(|t| serde_json::from_str::<StateFile>(&t).ok())
        .unwrap_or_default()
}

/// Merge freshly throttled pids into the on-disk record, so a later `unblock-all` from a
/// different shell restores the exact priority class rather than assuming NORMAL.
pub fn record_throttled(pairs: &[(u32, u32)]) {
    let mut st = read();
    for (p, o) in pairs {
        if !st.throttled.iter().any(|(x, _)| x == p) {
            st.throttled.push((*p, *o));
        }
    }
    save_state(&st);
}

/// Drop pids from the record once they have been released.
pub fn forget_throttled(pids: &[u32]) {
    let mut st = read();
    st.throttled.retain(|(p, _)| !pids.contains(p));
    save_state(&st);
}
