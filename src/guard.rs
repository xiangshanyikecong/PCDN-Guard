use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::Context;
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

/// One sampled process instance: the number plus the stamp that says *which* process held it when
/// the bytes were counted. A pid alone is not an identity — it outlives its process, and an action
/// taken on the heir punishes something we never measured.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    pid: u32,
    created: u64,
}

/// One enforcement target. A WFP app-id filter keys on the image path, so that is the
/// map key; throttling is per-pid, so the live pids ride along.
#[derive(Default)]
struct Track {
    name: String,
    want: Action,
    applied: Action,
    calm: u32,
    pids: Vec<Seen>,
    /// The instances we softened, each with the priority class it had before we touched it,
    /// so a release is exact and can refuse a pid that changed hands in between.
    throttled: Vec<throttle::Target>,
    score: u16,
    evidence: Vec<String>,
}

struct Want {
    action: Action,
    pids: Vec<Seen>,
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
pub struct StateFile {
    /// Every softened instance, with its stamp and original class.
    pub throttled: Vec<throttle::Target>,
    /// Every image we installed WFP filters for, either kind: a datagram cut and a full block
    /// undo through the same sweep, so one list keeps `unblock-all`'s report honest.
    pub blocked: Vec<String>,
    /// Endpoints this run put in the hosts region, for reporting only: `unblock-all` clears
    /// the region itself, which also removes entries another process or run added.
    pub hosts: Vec<String>,
    /// The addresses a `block --domain` pinned in WFP, per domain.
    #[serde(default)]
    pub pins: Vec<Pin>,
}

/// One address pin, recorded at install time so `unblock --domain` can lift exactly it.
///
/// The undo cannot re-resolve: the point of the block is that the name may no longer answer (or
/// may answer with something else entirely once hosts points it at 127.0.0.1), and a pin that is
/// not recorded is a persistent filter with no name to remove it by — `--no-hosts` blocks would be
/// `wf.msc`-only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Pin {
    pub domain: String,
    pub ip: String,
    pub port: Option<u16>,
    pub proto: Option<u8>,
    /// Which installation of this endpoint the row is the undo for, from [`crate::win::new_claim`].
    ///
    /// A release deletes the filter it read, then retires the row it read — and between the two,
    /// another run can install that endpoint again and record a row identical in every field above.
    /// Matched on the tuple, that retirement deletes the record of a filter that is installed again
    /// with an owner, and `unblock --domain` is left reporting no address for a rule still cutting
    /// traffic. `0` is a row this build never stamped, matched by its tuple the way it always was.
    #[serde(default)]
    pub claim: u64,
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
    pub throttled: Vec<throttle::Target>,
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
    pub udp_fanout: usize,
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
///
/// `dry` is a contract about the *automatic* path only: a rehearsal window records what it would
/// have written — the verdict line, the hosts preview, the endpoint preview — and changes nothing
/// on the machine. The operator's own commands are not part of that rehearsal. `release_image`,
/// `release_all` and the manual block/unblock commands act for real however `dry` is set, because a
/// rehearsal that cannot undo the enforcing run before it is worse than a label that overstates it:
/// the only way back from a persistent filter is a release that works. The panel says this in as many
/// words, and the log lines a release produces carry no `would` prefix so the two stay tellable apart.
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
    /// Endpoints a dry run only *pretended* to cut. Kept apart from `sunk` on purpose: a preview
    /// that lands in the applied set suppresses the real write once the operator turns the dry
    /// flag off, and it shows up in `status` as a cut that never happened.
    preview: HashSet<String>,
    // Keys this run has acted on, so `flush_state` may rewrite them and must not touch the rest:
    // a second guard instance or a `block` from another shell owns records this engine has never
    // seen, and rebuilding the file from tracks alone deletes their only undo. A throttle claim is
    // the whole instance, stamp included — the number alone cannot tell our throttle from the one
    // somebody took out on the process that replaced ours.
    own_pids: HashSet<throttle::Target>,
    own_images: HashSet<String>,
    own_hosts: HashSet<String>,
    /// Endpoint pins a sweep of this run confirmed deleted, as [`pin_token`] strings. `unblock-all`
    /// removes every filter this program owns whoever installed it, so those rows describe nothing
    /// after the sweep; a pin recorded afterwards is not in here and stays.
    own_pins: HashSet<String>,
    /// Images the operator lifted by hand. The scorer would otherwise reach the same verdict in
    /// the next window and reinstall what was just released, which turns "Restore all" into a
    /// one-window pause. The hold ends when the image's own verdict clears or the mode changes.
    released: HashSet<String>,
    /// Images whose WFP half the operator released while a soft limit could not be restored. The
    /// block is gone and stays gone for this mode; the row still shows the throttle, because that
    /// effect really is installed and the next release press has to be able to reach it. Without
    /// this, the same verdict that produced the block reinstalls the filters a button press removed
    /// the moment the scorer looks at the process again.
    released_wfp: HashSet<String>,
    /// Node domains "Restore all" pulled out of hosts, held the same way as a released image. The
    /// image hold cannot cover them: an endpoint is cut for a report-only verdict too, and that
    /// process never gets a track for the release to mark.
    held_endpoints: HashSet<String>,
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
    pub fn start(mut cfg: Config, dry: bool) -> anyhow::Result<Self> {
        // The GUI builds its config from live panel numbers, so the window is checked here as well
        // as on the CLI paths: this is the last point before a sampler thread starts sleeping on it.
        cfg.check()?;
        let reg = match &cfg.rules {
            Some(p) => std::sync::Arc::new(
                Registry::builtin()
                    .with_file(std::path::Path::new(p))
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "rules {p}: {e} — the file a config names has to exist; use \"rules\": \
                             null for the built-in registry"
                        )
                    })?,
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
            preview: HashSet::new(),
            own_pids: HashSet::new(),
            own_images: HashSet::new(),
            own_hosts: HashSet::new(),
            own_pins: HashSet::new(),
            released: HashSet::new(),
            released_wfp: HashSet::new(),
            held_endpoints: HashSet::new(),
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
        // A hand release speaks about the mode it was made in: lifting a throttle under
        // soft-limit is not a promise to spare the same process once the operator asks for blocks.
        self.released.clear();
        self.released_wfp.clear();
        self.held_endpoints.clear();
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
            ts!(
                "筛选引擎不可用（需管理员）",
                "wfp unavailable (needs admin)"
            )
        };
        let endpoints = if self.sinkhole_open() {
            ts!("节点域名走 hosts", "endpoints via hosts")
        } else {
            ts!("节点域名未启用", "endpoints off")
        };
        self.say(
            Kind::Info,
            &t!(
                "{mode} 模式 · {wfp} · {endpoints}",
                "mode → {mode} · {wfp} · {endpoints}"
            ),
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

    /// Flip the rehearsal flag. It retires the automatic writes only; the operator's own
    /// release and block commands keep acting, as the `Engine` docs and the panel both say.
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

    /// A ledger write that failed is a throttle that cannot be undone later, so it is a line in
    /// the log rather than an `let _ =`. Public because the panel persists on its own.
    pub fn report_state(&mut self, r: anyhow::Result<()>) {
        if let Err(e) = r {
            let m = e.to_string();
            self.say(
                Kind::Fail,
                &t!(
                    "状态未写入 state.json：{m}",
                    "state.json was not written: {m}"
                ),
            );
        }
    }

    fn sinkhole_open(&self) -> bool {
        self.cfg.sinkhole_domains && self.cfg.mode == Mode::HardBlock && hosts::path().is_some()
    }

    fn say(&mut self, kind: Kind, text: &str) {
        self.lines.push(Line {
            t: self.t0.elapsed().as_secs_f64(),
            kind,
            text: text.into(),
        });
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
        let window = self.cfg.interval_secs;
        self.tick_for(window)
    }

    /// `tick_now` for a caller that scheduled its own wait. The sampler divides by the wall-clock
    /// span it measured, floored at half the window it was asked for, so a GUI window that was
    /// planned at 60 s and is closed after an operator drops the slider to 5 s would otherwise
    /// normalise a 60 s sample by 2.5 s and print a rate 24× too high.
    pub fn tick_for(&mut self, window: f64) -> Vec<Line> {
        self.n += 1;
        let snap = self.sampler.tick(window);
        // pid → creation stamp, not just a set of numbers: a track that keeps a pid whose process
        // exited would carry a dead instance into its next action, and one whose holder changed
        // hands would carry a live but unrelated one.
        let alive: HashMap<u32, u64> = procs::snapshot()
            .into_iter()
            .map(|(pid, i)| (pid, i.created))
            .collect();
        let sink_open = self.sinkhole_open();
        let verdicts = self.judge.evaluate(&snap, self.cfg.mode);

        let mut wants: HashMap<String, Want> = HashMap::new();
        let mut spared: HashMap<&'static str, usize> = HashMap::new();
        let mut rows: Vec<ProcRow> = Vec::with_capacity(snap.procs.len());
        let mut pending: Vec<String> = Vec::new();
        for (p, v) in &verdicts {
            let spared_by = self.cfg.leave_alone_reason(&p.name, &p.image);
            // A release the operator pressed holds this image back for the rest of the mode, and the
            // row has to say why: a judged process with nothing happening to it otherwise reads as
            // a broken control, not as a decision that was taken and honoured.
            let held = self.released.contains(&p.image.to_lowercase());
            let shown = match spared_by {
                Some(r) => Some(r),
                None if held => Some("released by hand"),
                None => None,
            };
            rows.push(row(p, v, shown));
            if p.up() < self.cfg.min_up_bps {
                continue;
            }
            // Worth naming even when the score alone would not have acted: "2 conferencing"
            // is the operator's proof that a live call was seen and deliberately skipped.
            if v.level >= Level::Suspect {
                if let Some(r) = spared_by {
                    *spared.entry(r).or_default() += 1;
                }
            }
            // A report-only family is spared *because* its endpoints can be cut instead, so
            // this is checked before the action gate, not after it. An app the operator
            // whitelist protects gets no endpoint cut either: `allow` means leave it alone. And
            // neither does one they just released by hand, or "restore" would last one window.
            if sink_open && spared_by.is_none() && !held {
                if let Some(doms) = endpoints_for(&self.reg, v) {
                    let more = endpoints_to_cut(
                        doms,
                        &self.sunk,
                        &pending,
                        &self.held_endpoints,
                        &self.preview,
                        self.dry,
                    );
                    pending.extend(more);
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
            let cut_already =
                matches!(self.tracks.get(&key), Some(t) if t.applied == Action::CutUdp);
            let tcp_still_loud = p.tcp_up >= (self.cfg.min_up_bps * 2.0).max(1_000_000.0);
            let mut act = v.action;
            // The cut is the evidence-gathering step: with the datagram path closed, whatever keeps
            // moving can only be TCP. That makes a loud window worth reading — and it is still one
            // window, so it is read against the same persistence the judge requires of a block.
            let escalated = earns_block(
                cut_already,
                act,
                tcp_still_loud,
                v.rule.is_some(),
                v.tier,
                v.tcp_streak,
            );
            if escalated {
                act = Action::Block;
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
            if !w.pids.iter().any(|s| s.pid == p.pid) {
                w.pids.push(Seen {
                    pid: p.pid,
                    created: p.created,
                });
            }
        }
        rows.sort_by(|a, b| b.up.total_cmp(&a.up));

        if !pending.is_empty() {
            self.sinkhole(&pending, false);
        }
        // Copy, not drain: the heartbeat below still reports this window's tally.
        for (r, c) in spared.iter() {
            *self.spared_run.entry(*r).or_default() += *c;
        }
        self.last_spared = spared;

        for (image, w) in &wants {
            let t = self.tracks.entry(image.clone()).or_default();
            t.name.clone_from(&w.name);
            t.score = w.score;
            t.evidence.clone_from(&w.evidence);
            t.pids.clone_from(&w.pids);
            t.calm = 0;
            // Nothing installed and the operator said "restore": keep the judgement on the row,
            // drop the intention. An effect that is still in place keeps its own want, so a release
            // that failed halfway stays offered instead of being quietly re-applied over.
            t.want = wanted(
                self.released.contains(image),
                self.released_wfp.contains(image),
                w.action,
                t.applied,
            );
            if t.applied == Action::None && t.throttled.is_empty() {
                // Nothing is installed any more, so there is no half-finished release left to
                // protect: whoever throttled it next, or let the process exit, settled it.
                self.released_wfp.remove(image);
            }
        }
        for (image, t) in self.tracks.iter_mut() {
            if !wants.contains_key(image) {
                t.want = Action::None;
                t.calm += 1;
                t.pids.retain(|s| {
                    alive
                        .get(&s.pid)
                        // A sample with no stamp (the process was unopenable while it was read) stays
                        // on the list by number; `throttle::set` refuses the write unless it can
                        // confirm the instance, so an unknown stamp is not an excuse to act.
                        .is_some_and(|c| s.created == 0 || *c == s.created)
                });
            }
        }
        // The verdict went quiet on its own, so the hold has nothing left to protect and a later
        // flare-up is the operator's business again. Done from the hold's own side, not from the
        // track loop above: an image whose process exited has no track left to visit, and a hold
        // nobody can clear would keep the scorer from ever naming that process again.
        let quiet: Vec<String> = self
            .released
            .iter()
            .filter(|i| !wants.contains_key(i.as_str()))
            .cloned()
            .collect();
        for i in quiet {
            self.released.remove(&i);
        }

        let active = self
            .tracks
            .values()
            .filter(|t| t.applied != Action::None)
            .count();
        let mut room = self.cfg.max_actions.saturating_sub(active);
        let mut todo: Vec<(String, Action)> = Vec::new();
        let mut capped: Vec<String> = Vec::new();
        for (image, t) in self.tracks.iter() {
            // The cap counts images, not actions on them: escalating a datagram cut to a block, or
            // catching up a pid that joined a process already throttled, changes no image from
            // inactive to active and so needs no slot of its own. Charging it anyway froze the
            // strongest offender at a weaker lever whenever the cap was tight.
            let unthrottled = owes_catch_up(
                self.released.contains(image.as_str())
                    || self.released_wfp.contains(image.as_str()),
                t.want,
                t.applied,
                &t.throttled,
                &t.pids,
            );
            if t.want <= t.applied && !unthrottled {
                continue;
            }
            let needs_slot = t.applied == Action::None;
            if needs_slot && room == 0 {
                capped.push(format!(
                    "{}:{}",
                    win::trunc(&t.name, 20),
                    t.applied.as_label()
                ));
                continue;
            }
            if needs_slot {
                room -= 1;
            }
            todo.push((image.clone(), t.want.max(t.applied)));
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

        // Ownership of a ledger key is claimed by a change that landed, not by an intention: a
        // previewed or failed action leaves the other writer's record alone. See the `own_*` fields.
        let mut freed: Vec<(throttle::Target, bool)> = Vec::new();
        for (image, want) in todo {
            let Some(t) = self.tracks.get_mut(&image) else {
                continue;
            };
            let (name, pids, score, ev) =
                (t.name.clone(), t.pids.clone(), t.score, t.evidence.clone());
            let (ok, note, held) = apply(
                self.guard.as_ref(),
                &image,
                &pids,
                &t.throttled,
                want,
                self.dry,
            );
            // The ledger comes back as the whole post-action truth, so it replaces the row and the
            // shared file follows the difference: a record dropped without a release would outlive
            // its own undo, and one added without a write would be lost to a crash.
            let prev = std::mem::replace(&mut t.throttled, held);
            // Instance, not number: a row whose process exited and whose pid was handed to a new one
            // is retired, and the new claim must not be treated as the old row still standing.
            let gone: Vec<throttle::Target> = prev
                .iter()
                .copied()
                .filter(|p| {
                    !t.throttled
                        .iter()
                        .any(|h| h.pid == p.pid && h.created == p.created)
                })
                .collect();
            let added: Vec<throttle::Target> = t
                .throttled
                .iter()
                .copied()
                .filter(|h| {
                    !prev
                        .iter()
                        .any(|p| p.pid == h.pid && p.created == h.created)
                })
                .collect();
            let mut ledger: Option<String> = None;
            let mut retired = true;
            if !gone.is_empty() {
                match forget_throttled(&gone) {
                    Ok(()) => {}
                    Err(e) => {
                        retired = false;
                        ledger = Some(e.to_string());
                    }
                }
            }
            if retired && !added.is_empty() {
                // Persist immediately: a guard killed by Ctrl-C must still be undoable.
                match record_throttled(&added) {
                    Ok(rows) => adopt_rows(&mut t.throttled, &rows),
                    Err(e) => ledger = Some(e.to_string()),
                }
            }
            if ok && !self.dry {
                t.applied = want;
            }
            // An image enters the ledger only with a filter this run actually installed. Claiming one
            // that was merely previewed, or whose install failed, hands `flush_state` the other
            // writer's row to rewrite while this run holds nothing to put back in it.
            if ok && !self.dry && want.needs_wfp() {
                self.own_images.insert(image.clone());
            }
            // Collected instead of marked inline: a pid released without its row being retired would
            // look like the other writer's business to `persist`.
            freed.extend(gone.iter().copied().map(|g| (g, retired)));
            if let Some(m) = ledger {
                self.say(
                    Kind::Fail,
                    &t!(
                        "记录未写入 state.json：{m}",
                        "the ledger was not written: {m}"
                    ),
                );
            }
            let word = verb(want, self.dry);
            let pids_s = pids
                .iter()
                .map(|s| s.pid.to_string())
                .collect::<Vec<_>>()
                .join(",");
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
                if note.is_empty() {
                    Kind::Act
                } else {
                    Kind::Fail
                },
                &t!(
                    "{word} {name} 进程号[{pids_s}] 评分 {score} — {why}{tail}",
                    "{word} {name} pid[{pids_s}] score {score} — {why}{tail}"
                ),
            );
            if want.needs_wfp() && ok && !self.dry {
                let closing = self.flush_state();
                self.report_state(closing);
            }
            let mut log_err: Option<String> = None;
            if let Some(f) = self.log.as_mut() {
                log_err = write_log(
                    f,
                    &LogLine {
                        t: self.t0.elapsed().as_secs_f64(),
                        image,
                        name,
                        pids: pids.iter().map(|s| s.pid).collect(),
                        score,
                        action: act_str(want),
                        evidence: ev,
                    },
                )
                .err()
                .map(|e| e.to_string());
            }
            // Reported after the file borrow, and the lever closes for the run: a full disk would
            // otherwise answer every window with the same error line.
            if let Some(m) = log_err {
                self.log = None;
                self.say(
                    Kind::Fail,
                    &t!("决策日志已停用：{m}", "decisions.log disabled: {m}"),
                );
            }
        }

        // A throttle is a measurement, so it lifts once the process behaves. A block is a
        // decision: it stays until `unblock`/`unblock-all`, because a blocked process
        // legitimately stops moving bytes and would otherwise look innocent.
        let mut relax: Vec<(String, Vec<throttle::Target>, String)> = Vec::new();
        for (image, t) in self.tracks.iter() {
            let expired = t.calm >= self.cfg.release_windows;
            if t.applied == Action::Throttle && (expired || t.pids.is_empty()) {
                relax.push((image.clone(), t.throttled.clone(), t.name.clone()));
            }
        }
        for (image, pids, name) in relax {
            let mut ledger = Ok(());
            let rel = if self.dry {
                throttle::Release::default()
            } else {
                let rel = throttle::release_all(&pids);
                ledger = forget_throttled(&rel.done);
                let written = ledger.is_ok();
                freed.extend(rel.done.iter().copied().map(|d| (d, written)));
                rel
            };
            if self.dry {
                let n = pids.len();
                self.say(
                    Kind::Release,
                    &t!(
                        "拟解除 {name} 的软限速（{n} 个进程号）",
                        "would release throttle {name} ({n} pid(s))"
                    ),
                );
                continue;
            }
            if let Some(t) = self.tracks.get_mut(&image) {
                if !rel.clean() {
                    // A pid we could not put back keeps its record and the image stays throttled:
                    // dropping the row here would strand a live process at IDLE with no undo left.
                    t.throttled
                        .retain(|x| !rel.done.iter().any(|d| d.same_claim(x)));
                    t.calm = 0;
                } else {
                    t.throttled.clear();
                    t.applied = Action::None;
                }
            }
            if let Some((t, e)) = rel.failed.first() {
                let pid = t.pid;
                let m = rel.failed.len();
                self.say(
                    Kind::Fail,
                    &t!(
                        "恢复 {name}（{image}）失败：{m} 个进程号未还原，首个 {pid}：{e}",
                        "release {name} {image}: {m} pid(s) unrestored, first {pid}: {e}"
                    ),
                );
            } else if !rel.done.is_empty() {
                let n = rel.done.len();
                self.say(
                    Kind::Release,
                    &t!(
                        "已解除 {name} 的软限速（{n} 个进程号）",
                        "release throttle {name} ({n} pid(s))"
                    ),
                );
            }
            self.report_state(ledger);
        }
        self.book_claims(&freed);
        self.tracks.retain(|_, t| {
            t.applied != Action::None
                || (t.want != Action::None && t.calm < self.cfg.release_windows)
        });

        if self.n == 1 || self.n.is_multiple_of(12) {
            let held: Vec<&Track> = self
                .tracks
                .values()
                .filter(|t| t.applied != Action::None)
                .collect();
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
    ///
    /// `by_hand` is the operator naming the domain themselves, and it is the one cut a rehearsal does
    /// not downgrade: "report only" describes what the scorer decides on its own, not what the
    /// operator pressed, and a preview they cannot see in the file reads as a broken button.
    fn sinkhole(&mut self, pending: &[String], by_hand: bool) {
        if self.dry && !by_hand {
            let n = pending.len();
            let list = pending.join(" ");
            self.say(
                Kind::Sink,
                &t!(
                    "拟黑洞 {n} 个节点域名：{list}",
                    "would sinkhole {n} endpoint(s): {list}"
                ),
            );
            // Deduped in `preview`, never in `sunk`: a preview that joined the applied set would
            // hide the domain from `status` *and* stop the next real run from writing it.
            self.preview.extend(pending.iter().cloned());
            return;
        }
        if let Some(e) = self.sinkhole_closed.clone() {
            self.say(
                Kind::Sink,
                &t!("节点域名未切断：{e}", "endpoints not cut: {e}"),
            );
            return;
        }
        let Some(file) = hosts::path() else {
            self.sinkhole_closed = Some("no %SystemRoot% hosts file".into());
            return;
        };
        match hosts::apply(&file, pending) {
            Ok(r) => {
                self.sunk.extend(r.added.iter().cloned());
                self.own_hosts.extend(r.added.iter().cloned());
                for x in &r.refused {
                    self.say(
                        Kind::Sink,
                        &t!(
                            "hosts：已拒绝 {x}（通配后缀要改 DNS 层）",
                            "hosts: refused {x} (a suffix needs the DNS layer)"
                        ),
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
                    let closing = self.flush_state();
                    self.report_state(closing);
                }
            }
            Err(e) => {
                self.say(Kind::Fail, &t!("hosts：{e}", "hosts: {e}"));
                if e.downcast_ref::<hosts::Conflict>().is_none() {
                    // Not elevated, or a file this program may not touch: asking again every window
                    // reaches the same wall, so the lever closes for the run.
                    self.sinkhole_closed = Some(e.to_string());
                }
                // A conflict is the other case: the bytes this window compared are stale, or the
                // file is held open by whatever saved them. Nothing about the cut has changed, so
                // the next window reads fresh bytes and tries again on its own.
            }
        }
    }

    /// Operator override: lift everything we did to one image. Returns the sentence to show.
    ///
    /// The row is only marked released once both filter families came back clean and every
    /// throttle restored or exited. Clearing `applied` after a delete that failed leaves a
    /// persistent filter dropping traffic with nothing in the panel to lift it, and dropping a
    /// throttle record whose restore failed loses the original class. Retrying is free — the keys
    /// are hashed from the names and a filter that is not there is not an error — so keeping the
    /// control available costs nothing and is the only way back short of `wf.msc`.
    ///
    /// Dry mode does not gate this: an undo asked for by hand is carried out for real, which is
    /// what lets a rehearsal clean up after the enforcing run that preceded it.
    pub fn release_image(&mut self, image: &str) -> String {
        let Some(t) = self.tracks.get_mut(image) else {
            return t!(
                "{image} 当前没有被处置",
                "{image} is not being enforced right now"
            );
        };
        let name = t.name.clone();
        let applied = t.applied;
        let mut out: Vec<String> = Vec::new();
        let mut wfp_ok = true;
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
                        Err(e) => {
                            wfp_ok = false;
                            out.push(t!(
                                "解除 {name} 的封断失败：{e}",
                                "unblock {name} failed: {e}"
                            ));
                        }
                    }
                }
                None => {
                    wfp_ok = false;
                    out.push(t!(
                        "{name} 仍被封断：筛选引擎需要管理员权限",
                        "{name} stays blocked: the filter engine needs elevation"
                    ));
                }
            }
        }
        let mut throttle_ok = true;
        let mut freed: Vec<(throttle::Target, bool)> = Vec::new();
        let mut ledger = Ok(());
        if !t.throttled.is_empty() {
            let rel = throttle::release_all(&t.throttled);
            // Only a confirmed restore (or an instance that exited) retires a record; the failed
            // pids keep theirs and this control stays offered.
            ledger = forget_throttled(&rel.done);
            let written = ledger.is_ok();
            freed = rel.done.iter().copied().map(|d| (d, written)).collect();
            t.throttled
                .retain(|x| !rel.done.iter().any(|d| d.same_claim(x)));
            throttle_ok = rel.clean();
            let done = rel.done.len();
            match rel.failed.first() {
                Some((row, why)) => {
                    let pid = row.pid;
                    out.push(t!(
                        "恢复 {name}：pid {pid} {why}",
                        "release {name}: pid {pid} {why}"
                    ))
                }
                None => out.push(t!(
                    "已解除 {name} 的软限速（{done} 个进程号）",
                    "release throttle {name} ({done} pid(s))"
                )),
            }
        }
        if wfp_ok && throttle_ok {
            t.applied = Action::None;
            t.want = Action::None;
            self.released.insert(image.to_string());
            out.push(t!(
                "{name} 在本模式内保持已恢复，不会再自动处置",
                "{name} stays released for this mode"
            ));
            // Past the release bar, so the next retain() drops the row instead of re-showing it.
            t.calm = self.cfg.release_windows;
        } else if wfp_ok && t.applied.needs_wfp() {
            // The filters are gone even though a process stayed at idle. Leaving `applied` on the
            // block would keep the ledger claiming a block that no longer exists and, worse, let
            // the panel offer "restore" for a decision that was already carried out.
            t.applied = Action::Throttle;
            // And the block stays gone: the same verdict is still standing, so without this hold the
            // next window installs the filters this button just removed, and the operator's release
            // lasts as long as it takes the sampler to blink.
            self.released_wfp.insert(image.to_string());
        }
        self.book_claims(&freed);
        self.own_images.insert(image.to_string());
        if let Err(e) = ledger {
            out.push(t!("记录未更新：{e}", "the ledger was not updated: {e}"));
        }
        if let Err(e) = self.flush_state() {
            out.push(t!("记录未写入：{e}", "state.json was not written: {e}"));
        }
        if out.is_empty() {
            t!("{name} 此前未被处置", "{name} was not enforced")
        } else {
            out.join(" · ")
        }
    }

    /// Undo everything this engine can reach, the same way `unblock-all` does from a shell. The
    /// images that come fully off are held back from re-enforcement for the rest of the mode, so the
    /// button is a decision and not a one-window pause; `released` says which ones.
    ///
    /// Each lever reports its own outcome and a track is only cleared for the part that actually
    /// came back. Blanket-clearing after a partial filter sweep tells the operator the machine is
    /// open while a persistent filter still drops traffic, and wiping the throttle ledger when a
    /// restore failed throws away the only copy of that process's original class — both also hide
    /// the row that keeps the Release control offered.
    ///
    /// Like `release_image`, this ignores `dry`: restoring a process and lifting a filter are what
    /// the button is for, and a rehearsal that leaves them behind has nothing to end it.
    pub fn release_all(&mut self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut wfp = false;
        // Read the pin records before the sweep, not after: a row that appears while the filter
        // engine is being walked describes a filter this sweep never saw, and retiring it would
        // hand a live block back to `unblock --ip` as its only undo.
        let swept: Vec<Pin> = load_pins();
        match &self.guard {
            Some(g) => match g.unblock_all() {
                Ok((n, failed)) => {
                    wfp = failed.is_empty();
                    if wfp {
                        out.push(t!("移除 {n} 条过滤器", "removed {n} filter(s)"));
                    } else {
                        let m = failed.len();
                        let first = failed[0].clone();
                        out.push(t!(
                            "移除 {n} 条过滤器，另有 {m} 条未能删除：{first}",
                            "removed {n} filter(s), {m} could not be deleted: {first}"
                        ));
                    }
                }
                Err(e) => out.push(t!("过滤器：{e}", "filters: {e}")),
            },
            // No engine means no sweep: whatever is installed stays installed.
            None => out.push(t!(
                "筛选引擎未打开（非管理员）",
                "no filter engine open (not elevated)"
            )),
        }
        // The panel's control has to reach what an earlier run left behind as well: the ledger is
        // the only list of those pids, and a throttle this engine never made still needs its class
        // back. Tracks first (they are the visible ones), then anything on disk we have not seen.
        let mut pairs: Vec<throttle::Target> = self
            .tracks
            .values()
            .flat_map(|t| t.throttled.clone())
            .collect();
        let (saved, saved_blocked) = load_state();
        for t in saved {
            // Instance, not number: a track holding the process that took our pid over must not
            // swallow the ledger row for the instance that exited, or its class stays at IDLE.
            if !pairs.iter().any(|p| p.same_claim(&t)) {
                pairs.push(t);
            }
        }
        pairs.sort_by_key(|t| (t.pid, t.created));
        if !pairs.is_empty() {
            let rel = throttle::release_all(&pairs);
            // Only the finished instances leave the shared ledger; a live pid we could not restore
            // keeps its record so the next sweep — or `unblock-all` after a restart — still knows
            // what its priority was.
            let ledger = forget_throttled(&rel.done);
            let written = ledger.is_ok();
            self.book_claims(
                &rel.done
                    .iter()
                    .copied()
                    .map(|d| (d, written))
                    .collect::<Vec<_>>(),
            );
            for t in self.tracks.values_mut() {
                t.throttled
                    .retain(|x| !rel.done.iter().any(|d| d.same_claim(x)));
            }
            let done = rel.done.len();
            if let Err(e) = ledger {
                out.push(t!("记录未更新：{e}", "the ledger was not updated: {e}"));
            }
            match rel.failed.first() {
                Some((row, why)) => {
                    let pid = row.pid;
                    out.push(t!(
                        "软限速未能全部恢复（{done} 个已还原）：pid {pid} {why}",
                        "throttle release incomplete ({done} restored): pid {pid} {why}"
                    ))
                }
                None => out.push(t!(
                    "已恢复 {done} 个被软限速的进程",
                    "released {done} throttled process(es)"
                )),
            }
        }
        // `clear` answers the two questions `is_ours` conflated: whether there was anything of
        // ours to remove, and whether the file could be read or written at all.
        let mut hosts_clean = true;
        let mut cleared: Vec<String> = Vec::new();
        match hosts::path() {
            Some(f) => match hosts::clear(&f) {
                Ok(gone) if gone.is_empty() => {
                    // Not "the file is untouched": an empty marker pair left by an earlier run is
                    // removed by this same call, and a name the operator took out of hosts by hand
                    // leaves nothing here to report.
                    let path = f.display().to_string();
                    out.push(t!(
                        "hosts：{path} 内没有本引擎的域名",
                        "hosts: no endpoint of ours was in {path}"
                    ));
                }
                Ok(gone) => {
                    let n = gone.len();
                    out.push(t!(
                        "hosts：移除 {n} 个被黑洞的节点域名",
                        "hosts: removed {n} sinkholed endpoint(s)"
                    ));
                    cleared = gone;
                }
                Err(e) => {
                    hosts_clean = false;
                    out.push(t!("hosts：{e}", "hosts: {e}"));
                }
            },
            None => out.push("hosts: no %SystemRoot% hosts file".into()),
        }
        let mut lifted: Vec<String> = Vec::new();
        for (image, t) in self.tracks.iter_mut() {
            if !wfp && t.applied.needs_wfp() {
                // Still blocked in the engine: the row has to keep saying so.
                continue;
            }
            let was_blocked = t.applied.needs_wfp();
            t.applied = if t.throttled.is_empty() {
                Action::None
            } else {
                Action::Throttle
            };
            if was_blocked && t.applied == Action::Throttle {
                // The filters came off and one process did not, which is the same half-release
                // `release_image` holds. Without it the next Block verdict installs the filters this
                // button just removed, and the restore lasts as long as it takes to blink.
                self.released_wfp.insert(image.clone());
            }
            t.calm = self.cfg.release_windows;
            // Whatever came fully off goes on hold, or the next window scores the same image the
            // same way and puts back what this button was pressed to remove.
            if t.applied == Action::None {
                lifted.push(image.clone());
            }
        }
        let held_back = lifted.len();
        self.released.extend(lifted);
        if held_back > 0 {
            out.push(t!(
                "{held_back} 个镜像在本模式内保持已恢复",
                "{held_back} image(s) stay released for this mode"
            ));
        }
        // A filter sweep removes every filter this program owns, whichever process installed it,
        // so the images recorded on disk are ours to clear too — leaving them there would report a
        // block that no longer exists. The endpoint rows go with them for the same reason: the
        // per-address filters came out of `block --domain`, and the sweep deleted them whoever
        // pressed the button. A row read after the snapshot above is not in this set, so a pin
        // installed during or after the sweep keeps its undo.
        if wfp {
            self.own_images.extend(saved_blocked);
            self.own_pins.extend(swept.iter().map(pin_token));
        }
        self.own_images.extend(self.tracks.keys().cloned());
        if hosts_clean {
            let gone = released_hosts(&self.sunk, &cleared);
            let n = gone.len();
            self.own_hosts.extend(gone.iter().cloned());
            // Held directly, not through the image: an endpoint can be cut for a process whose
            // verdict is report-only, and that image never gets a track to hold it back from.
            self.held_endpoints.extend(gone);
            self.sunk.clear();
            self.preview.clear();
            if n > 0 {
                out.push(t!(
                    "{n} 个节点域名在本模式内保持已解除",
                    "{n} endpoint(s) stay released for this mode"
                ));
            }
        }
        if let Err(e) = self.flush_state() {
            out.push(t!("记录未写入：{e}", "state.json was not written: {e}"));
        }
        out
    }

    pub fn endpoints(&self) -> Vec<String> {
        let mut v: Vec<String> = self.sunk.iter().cloned().collect();
        v.sort();
        v
    }

    /// Operator-initiated cut: a domain named in the panel goes through the same writer the
    /// verdict loop uses, so it inherits the refusal list and the dedup. Rehearsal mode does not
    /// downgrade it — the same rule that lets "Release" work in a dry run, since nothing the scorer
    /// decided is being applied here.
    pub fn cut_endpoints(&mut self, doms: &[String]) -> String {
        if doms.is_empty() {
            return t!("未填写节点域名", "no endpoint named");
        }
        let before = self.sunk.len();
        // Named by hand, so the automatic hold from an earlier "Restore all" is lifted for these:
        // the operator is retrying the cut, not asking the scorer to guess again. The same press is
        // the explicit retry a closed lever needs — elevation may have arrived since it closed.
        let doms: Vec<String> = doms.iter().map(|d| hosts::canonical(d)).collect();
        for d in &doms {
            self.held_endpoints.remove(d);
        }
        self.sinkhole_closed = None;
        self.sinkhole(&doms, true);
        let added = self.sunk.len().saturating_sub(before);
        let want = doms.len();
        let done = t!(
            "已黑洞 {added}/{want} 个节点域名",
            "{added} of {want} endpoint(s) now sinkholed"
        );
        if self.dry {
            return t!(
                "{done}（演练模式下手动截断仍然生效）",
                "{done} (a hand cut writes even in a rehearsal)"
            );
        }
        done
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
                pids: t.pids.iter().map(|s| s.pid).collect(),
                throttled: t.throttled.clone(),
                score: t.score,
                evidence: t.evidence.clone(),
            })
            .collect();
        acted.sort_by_key(|a| std::cmp::Reverse(a.score));
        let mut spared: Vec<(&'static str, usize)> =
            self.last_spared.iter().map(|(r, c)| (*r, *c)).collect();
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
    ///
    /// A relative `rules`/`log` means "relative to the directory this process started in" — that is
    /// how the running engine opened them. Written verbatim into a config in another directory they
    /// would point at a different file, or none, on the next launch, so the outgoing copy carries
    /// the absolute paths this run actually uses. `dest` only backs up a process with no cwd.
    pub fn config_json(&self, dest: &std::path::Path) -> String {
        let mut cfg = self.cfg.clone();
        let base = std::env::current_dir().ok().or_else(|| {
            dest.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_path_buf())
        });
        if let Some(base) = base {
            for slot in [&mut cfg.rules, &mut cfg.log] {
                let Some(rel) = slot.as_ref().map(std::path::PathBuf::from) else {
                    continue;
                };
                if rel.is_relative() {
                    *slot = Some(base.join(rel).to_string_lossy().into_owned());
                }
            }
        }
        serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".into())
    }

    /// Book the pid claims a release left behind.
    ///
    /// A deletion that reached the file needs no further claim: holding on to it makes the next flush
    /// delete whatever a later writer recorded for that same instance. A deletion that failed stays
    /// claimed, so the retry runs from here instead of leaving an undo row for a process that already
    /// got its class back.
    fn book_claims(&mut self, done: &[(throttle::Target, bool)]) {
        for (t, written) in done {
            if *written {
                self.own_pids.remove(t);
            } else {
                self.own_pids.insert(*t);
            }
        }
    }

    /// What this run has applied, in the shape the ledger file stores it.
    fn ledger(&self) -> StateFile {
        let mut ours = StateFile {
            throttled: self
                .tracks
                .values()
                .flat_map(|t| t.throttled.clone())
                .collect(),
            blocked: self
                .tracks
                .iter()
                .filter(|(_, t)| t.applied.needs_wfp())
                .map(|(i, _)| i.clone())
                .collect(),
            hosts: self.sunk.iter().cloned().collect(),
            // The engine sinkholes by name and never resolves, so it writes no pin row of its own:
            // `block --domain` owns those. What this run does say about them is in `own_pins` — an
            // endpoint filter its sweep confirmed deleted retires its row, and a pin recorded after
            // the sweep is not claimed, so it survives this flush.
            pins: Vec::new(),
        };
        ours.throttled.sort_by_key(|t| t.pid);
        ours.blocked.sort();
        ours.hosts.sort();
        ours
    }

    /// Persist what is still applied, so a closed window cannot strand a throttle or a block.
    pub fn flush_state(&mut self) -> anyhow::Result<()> {
        let ours = self.ledger();
        self.persist(&ours)
    }

    /// Write our half of the ledger, keeping what belongs to someone else.
    ///
    /// `state.json` is the only undo record a later process can read, and this engine sees only
    /// its own tracks: a guard started while an earlier run's throttle was still on disk would
    /// otherwise overwrite that entry with an empty list, and the throttled process would keep its
    /// IDLE class until somebody edited it back by hand. Keys this run acted on (`own_*`, filled as
    /// actions land and as releases are confirmed) are replaced with the current view; everything
    /// else on disk stays. The whole merge runs inside the file's lock, so a CLI writer cannot
    /// lose its record between our read and our write.
    fn persist(&mut self, ours: &StateFile) -> anyhow::Result<()> {
        // Two claims, because the two questions differ: `writing` is what this run is recording now,
        // `own_pids` is what an earlier release settled without being able to write. A row matching
        // neither belongs to another writer and stays untouched, so a CLI throttle recorded after
        // our last window cannot be dropped between our read and our write.
        let writing = ours.throttled.clone();
        let claims = self.own_pids.clone();
        let images = &self.own_images;
        let hosts = &self.own_hosts;
        let pins: HashSet<String> = self.own_pins.iter().cloned().collect();
        let ours_pins = ours.pins.clone();
        let r = with_state(|st| {
            st.throttled.retain(|t| {
                // A claim only entitles this run to delete the row its release finished. If the
                // process is throttled again — by us or by another writer holding the same class —
                // the row is a live undo, not the tail of our old one.
                !writing.iter().any(|w| w.same_claim(t)) && !claims.iter().any(|c| c.retires(t))
            });
            st.throttled.extend(ours.throttled.iter().copied());
            st.throttled.sort_by_key(|t| (t.pid, t.created));
            st.throttled
                .dedup_by(|a, b| a.pid == b.pid && a.created == b.created);
            merge_keys(&mut st.blocked, &ours.blocked, images);
            merge_keys(&mut st.hosts, &ours.hosts, hosts);
            merge_pins(&mut st.pins, &ours_pins, &pins);
        });
        // A spent pin claim must not outlive the write that applied it. Image and host claims stay,
        // because those say "this run released it, keep it released"; a pin claim only says "the row I
        // read before the sweep is mine to delete". Held after that, it silently retires the *next*
        // row for the same domain and endpoint — one another shell recorded for a filter this engine
        // never deleted — and `unblock --domain` is left with no address to work from.
        if r.is_ok() {
            self.own_pins.clear();
        }
        r
    }

    /// The closing sentence, identical in shape to the one the console prints.
    pub fn summary(&self) -> String {
        let state = self.ledger();
        let mut spared: Vec<(&&str, &usize)> = self.spared_run.iter().collect();
        spared.sort();
        let n = self.n;
        let (hard, udp) = (
            self.tracks
                .values()
                .filter(|t| t.applied == Action::Block)
                .count(),
            self.tracks
                .values()
                .filter(|t| t.applied == Action::CutUdp)
                .count(),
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

/// Whether a live datagram cut earns the step up to a full block.
///
/// The cut already closed the UDP path, so anything still moving on that endpoint has to be TCP, and
/// one loud window is genuine evidence. It is still only one window: a block is the irreversible
/// action, so the escalation answers to the same persistence the judge requires before it will block
/// on its own. Without that, a process with no history could be blocked by the single window the cut
/// happened to produce — a different, stricter policy depending on which branch of the ladder it
/// climbed.
fn earns_block(
    cut_already: bool,
    act: Action,
    tcp_still_loud: bool,
    named: bool,
    tier: Tier,
    tcp_streak: u32,
) -> bool {
    cut_already
        && act == Action::CutUdp
        && tcp_still_loud
        && named
        && tier == Tier::HardBlock
        && tcp_streak >= crate::score::BLOCK_TCP_WINDOWS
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
    reg.find(id)
        .filter(|r| !r.domains.is_empty())
        .map(|r| r.domains.as_slice())
}

/// The rule's endpoints that a window still wants cut, named under the key [`hosts::apply`] commits
/// with. A custom rule can spell `Node.Example.com` while the hosts file, the `sunk` set and the
/// "Restore all" hold all carry `node.example.com`; comparing the rule's own spelling walks past every
/// one of them and reinstalls what the operator just took out.
///
/// A hold suppresses the write; a preview suppresses only another preview, because a dry run records
/// what it would have written without the domain ever reaching the file.
fn endpoints_to_cut(
    doms: &[String],
    sunk: &HashSet<String>,
    pending: &[String],
    held: &HashSet<String>,
    preview: &HashSet<String>,
    dry: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in doms.iter().map(|d| hosts::canonical(d)) {
        if sunk.contains(&d) || pending.contains(&d) || held.contains(&d) || out.contains(&d) {
            continue;
        }
        if dry && preview.contains(&d) {
            continue;
        }
        out.push(d);
    }
    out
}

/// Does an image that is already softened owe a fresh throttle to a process that joined it?
///
/// Catch-up exists so a new process of a throttled image is softened without spending a cap slot on an
/// image that is active already. It must not turn into new work on an image the operator released: a
/// hold can leave `want` at Throttle on purpose — the throttle that failed to come back has to stay
/// offered — and reading that as a licence to soften every pid that joins the image since makes the
/// release add an effect instead of leaving the failed part available for retry.
fn owes_catch_up(
    held: bool,
    want: Action,
    applied: Action,
    rows: &[throttle::Target],
    pids: &[Seen],
) -> bool {
    !held
        && want == Action::Throttle
        && applied == Action::Throttle
        && pids.iter().any(|s| {
            // A record on the previous holder of this pid does not cover the instance the sample just
            // scored, so the new one is still owed its throttle.
            !rows
                .iter()
                .any(|x| x.pid == s.pid && (s.created == 0 || x.created == s.created))
        })
}

/// What a window should *want* from an image. A hand release suppresses the action while leaving
/// the judgement standing, but only over an image that is actually clear: if a filter or a
/// throttle record survived the release, the row has to keep asking for the lever that removes it.
fn wanted(released: bool, wfp_released: bool, verdict: Action, applied: Action) -> Action {
    if released && applied == Action::None && verdict > Action::None {
        Action::None
    } else if wfp_released && verdict.needs_wfp() && !applied.needs_wfp() {
        // The operator's release removed the filters and could not restore the throttle. Asking for
        // the block again would take back the half of that press that worked, so the want is capped
        // at what is genuinely still installed — and at nothing, if the throttle went too.
        if applied == Action::None {
            Action::None
        } else {
            Action::Throttle
        }
    } else {
        verdict
    }
}

/// Everything a "Restore all" press has to keep down afterwards: the endpoints this process tracked,
/// plus every name the hosts file handed back. An entry an earlier run wrote sits in our region and in
/// no live `sunk` set, and holding back only the tracked names lets the next window sinkhole the rest
/// straight back in. Names are folded to the key [`hosts::apply`] commits with, which is the form the
/// hold is read in.
fn released_hosts(tracked: &HashSet<String>, cleared: &[String]) -> HashSet<String> {
    tracked
        .iter()
        .cloned()
        .chain(cleared.iter().map(|d| hosts::canonical(d)))
        .collect()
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
        udp_fanout: p.udp_fanout,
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
    if let Err(e) = eng.flush_state() {
        let m = e.to_string();
        println!(
            "{}",
            t!(
                "状态未写入 state.json：{m}",
                "state.json was not written: {m}"
            )
        );
    }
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

/// Run one action and hand back the process' throttle ledger *after* it.
///
/// The third element is the complete list of pids still holding a soft limit, not a delta: the
/// caller stores it verbatim, so a record can never be lost by a branch forgetting to clear it.
/// A hard block releases any soft limit first, but a release that fails leaves those targets on
/// the ledger — the original priority class exists nowhere else, and dropping the row would strand
/// the process at IDLE for good.
///
/// Returns `(took_effect, note_for_the_log, still_throttled)`.
fn apply(
    guard: Option<&Guard>,
    image: &str,
    pids: &[Seen],
    throttled: &[throttle::Target],
    want: Action,
    dry: bool,
) -> (bool, String, Vec<throttle::Target>) {
    if dry || want == Action::None {
        return (true, String::new(), throttled.to_vec());
    }
    match want {
        Action::Block => match guard {
            None => (
                false,
                "no WFP engine (not elevated)".into(),
                throttled.to_vec(),
            ),
            Some(g) => match g.block_app(image) {
                Ok(_) => lift_soft_limit(image, throttled),
                Err(e) => (false, e.to_string(), throttled.to_vec()),
            },
        },
        // The datagram cut: same engine, narrower filters. DNS (UDP/53) and loopback stay open,
        // so the process keeps resolving and its local control channel — it just stops carrying
        // peer traffic.
        Action::CutUdp => match guard {
            None => (
                false,
                "no WFP engine (not elevated)".into(),
                throttled.to_vec(),
            ),
            Some(g) => match g.block_udp(image) {
                Ok(_) => lift_soft_limit(image, throttled),
                Err(e) => (false, e.to_string(), throttled.to_vec()),
            },
        },
        Action::Throttle => {
            let mut done: Vec<throttle::Target> = throttled.to_vec();
            let mut errs: Vec<String> = Vec::new();
            for s in pids {
                if let Some(i) = done.iter().position(|t| t.pid == s.pid) {
                    if s.created == 0 || done[i].created == s.created {
                        continue;
                    }
                    // The instance we softened is gone and the number now belongs to the process this
                    // window scored. Retire the dead row before writing the live one: two claims on
                    // one pid means the second release restores to the first stranger's class.
                    done.remove(i);
                }
                // Read from one handle, so the saved class and the stamp describe the same process,
                // and refuse the action unless that handle still names the instance the sample
                // measured. `throttle::set` then re-asks on the handle it writes through.
                let live = throttle::target(s.pid);
                if s.created == 0 {
                    // Nothing ties the bytes this window scored to the process standing on this
                    // number now: the sample could not open it. `set` would verify its write against
                    // a stamp it read itself, which proves the write landed on whatever is there —
                    // not that it is the thing that uploaded. Skip; a later sample may read it.
                    errs.push(format!(
                        "{}: its creation time was unreadable in the sample, so it is not safe to throttle this process",
                        s.pid
                    ));
                    continue;
                }
                if live.created != s.created {
                    errs.push(format!(
                        "{}: the process behind the number changed between the sample and the action",
                        s.pid
                    ));
                    continue;
                }
                // The class the process has right now is committed before this command overwrites it.
                // Recording after the write only covered a run that lived long enough to record: a
                // guard stopped between the two left the process at IDLE with no undo on disk. A row
                // for a write that never landed is taken back out below, so nothing here reports a
                // throttle that is not running.
                //
                // The claim is chosen here rather than left to `set`, because the pending row and the
                // row this call returns have to name the same act: a release spends a row by its
                // claim, and two claims for one application is a row nobody can retire.
                let live = throttle::Target {
                    claim: crate::win::new_claim(),
                    ..live
                };
                // The journal describes the worst case this call may leave behind, not the case it
                // expects: the power request is usually refused on a desktop, and the refresh below
                // corrects the row to what actually landed. But a run that dies between the write
                // and that refresh would otherwise have recorded no power obligation at all, and a
                // later release that believes it restores the class, reports success, and leaves the
                // process sitting on a power throttle no record mentions.
                let journal = throttle::Target {
                    power: true,
                    ..live
                };
                let pending = match record_throttled(std::slice::from_ref(&journal)) {
                    Ok(rows) => rows.first().copied().unwrap_or(journal),
                    Err(e) => {
                        errs.push(format!(
                            "{}: its original class could not be recorded, so it was left alone: {e}",
                            live.pid
                        ));
                        continue;
                    }
                };
                match throttle::set(live, true) {
                    Ok(t) => {
                        // The write landed; the row is refreshed with what it actually did, power flag
                        // included. A refresh that fails still has the pending row on disk, so the
                        // priority is put back rather than held down by a record this run cannot finish.
                        if let Err(e) = record_throttled(std::slice::from_ref(&t)) {
                            match throttle::set(t, false) {
                                Ok(_) => {
                                    let _ = forget_throttled(std::slice::from_ref(&pending));
                                    errs.push(format!(
                                        "{}: state write failed, so its priority was put back: {e}",
                                        t.pid
                                    ))
                                }
                                Err(re) => {
                                    // The rollback is what failed. The pending row is this instance's
                                    // undo and now describes a live throttle, so it stays, and the line
                                    // says how to spend it if this run never gets that far.
                                    errs.push(format!(
                                        "{}: state write failed and the priority could not be restored ({re}) — it is at IDLE, with its original class recorded; `throttle --off --pid {}` restores it",
                                        t.pid, t.pid
                                    ));
                                    done.push(pending);
                                }
                            }
                        } else {
                            done.push(t);
                        }
                    }
                    Err(e) => {
                        // Refused before it wrote anything, so the pending row is not the undo of a
                        // change. It comes back out — by its claim, which is this call's own, so the
                        // delete cannot take the row of an application that started meanwhile.
                        if let Err(re) = forget_throttled(std::slice::from_ref(&pending)) {
                            errs.push(format!(
                                "{}: {e} (and its pending record could not be cleared: {re})",
                                live.pid
                            ));
                        } else {
                            errs.push(e.to_string());
                        }
                    }
                }
            }
            (!done.is_empty() || errs.is_empty(), errs.join("; "), done)
        }
        Action::None => (true, String::new(), throttled.to_vec()),
    }
}

/// Escalating to a hard rule makes the soft limit pointless, so lift it — but keep whatever the
/// OS refused to give back, with the reason in the note.
fn lift_soft_limit(
    image: &str,
    throttled: &[throttle::Target],
) -> (bool, String, Vec<throttle::Target>) {
    if throttled.is_empty() {
        return (true, String::new(), Vec::new());
    }
    let rel = throttle::release_all(throttled);
    if rel.clean() {
        return (true, String::new(), Vec::new());
    }
    // The rows themselves: `Release` reports the record it refused, and looking one up by pid
    // would hand back the first row standing on that number, whichever instance it described.
    let left: Vec<throttle::Target> = rel.failed.iter().map(|(t, _)| *t).collect();
    let m = rel.failed.len();
    let first = rel.failed[0].1.clone();
    (
        true,
        t!(
            "已封断，但 {m} 个进程号的软限速未还原（{image}）：{first}",
            "blocked, but {m} pid(s) kept their soft limit ({image}): {first}"
        ),
        left,
    )
}

fn open_log(path: &str) -> Option<std::fs::File> {
    if let Some(d) = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()
}

fn write_log(f: &mut std::fs::File, l: &LogLine) -> std::io::Result<()> {
    let j = serde_json::to_string(l)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    writeln!(f, "{j}")?;
    // Unbuffered enough that a decision survives the process being killed: the log is the
    // operator's record of what was done to which pid, and a lost tail is a lost defence.
    f.flush()
}

/// Write the ledger without the lock, for callers already inside [`with_state`].
fn write_state(p: &std::path::Path, s: &StateFile) -> anyhow::Result<()> {
    let j = serde_json::to_string_pretty(s)?;
    crate::win::replace_atomic(p, j.as_bytes()).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))
}

/// Read, change and write the ledger as one locked transaction, staged through a temp file.
///
/// Every writer goes through here — the engine's own persistence and the CLI's one-shot
/// `throttle`/`unblock-all` commands — because a merge that reads outside the lock is a merge that
/// loses whoever else wrote in between: two `pcdn-guard throttle` shells can each read the same
/// record and each write a complete document, and the last one erases the other pid's undo even
/// though both throttles took. The rename is what protects a *reader* — the GUI, or `unblock-all`
/// after a crash — which would otherwise see an empty or half-written file, or nothing at all if
/// the writer were killed between the truncate and the last byte.
pub fn with_state<T>(f: impl FnOnce(&mut StateFile) -> T) -> anyhow::Result<T> {
    let p =
        Config::state_path().context(t!("找不到 state.json 的位置", "no path for state.json"))?;
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _lock = win::FileLock::acquire(&p, Duration::from_secs(5))?;
    let mut st = match read_at(&p) {
        // Only a file that is not there means an empty ledger. Anything else that came back empty —
        // unreadable, unparseable, a shape this build does not know — is a ledger somebody still
        // needs, and overwriting it with our own view would be the last thing written to it.
        Ok(s) => s,
        Err(Ledger::Absent) => StateFile::default(),
        Err(Ledger::Bad(e)) => {
            warn_bad_state(&e);
            anyhow::bail!(t!(
                "{e} — 台账读不了，先修复或删除它，否则本工具不写记录",
                "{e} — the ledger cannot be read; repair or remove it before this tool records changes"
            ));
        }
    };
    let out = f(&mut st);
    write_state(&p, &st)?;
    Ok(out)
}

/// Read the ledger as one locked snapshot, and hand back the answer without writing the file.
///
/// [`with_state`] is a transaction: it stages a fresh document and renames it over the ledger even
/// when its closure only answered a question. For a read that is pure cost, and the wrong failure
/// mode — a file that is readable but cannot be replaced comes back as an error, and a caller that
/// reads "could not tell me" as "nothing is recorded" releases a filter it never names, then reports
/// success. Writers keep going through `with_state`; this is for the questions with no side effects.
fn peek_state<T>(f: impl FnOnce(&StateFile) -> T) -> anyhow::Result<T> {
    let p =
        Config::state_path().context(t!("找不到 state.json 的位置", "no path for state.json"))?;
    // The same lock a writer takes: a snapshot read alongside an in-flight merge describes a file
    // whose pins were staged but not yet renamed, which is the same lie as an unlocked read.
    let _lock = win::FileLock::acquire(&p, Duration::from_secs(5))?;
    let st = match read_at(&p) {
        Ok(s) => s,
        Err(Ledger::Absent) => StateFile::default(),
        Err(Ledger::Bad(e)) => {
            warn_bad_state(&e);
            anyhow::bail!(t!(
                "{e} — 台账读不了，无法据此解除",
                "{e} — the ledger cannot be read, so nothing can be released from it"
            ));
        }
    };
    Ok(f(&st))
}

/// The ledger as it stands on disk: `(throttled instances, blocked images)`.
pub fn load_state() -> (Vec<throttle::Target>, Vec<String>) {
    let s = read();
    (s.throttled, s.blocked)
}

/// Pins as the file recorded them, so a sweep that removed them can retire exactly those rows.
pub fn load_pins() -> Vec<Pin> {
    read().pins
}

/// What came back from the ledger path.
enum Ledger {
    /// No file: nothing has been recorded yet, which is an empty ledger.
    Absent,
    /// There is a file and this build cannot use it. Its contents are somebody's undo record, so
    /// they are kept on disk and said out loud rather than replaced.
    Bad(String),
}

/// What the file says, with a warning when it is there but unusable: a corrupt record stands for
/// live filters and throttles nobody will undo, and starting from an empty ledger would hide that.
fn read() -> StateFile {
    let p = match Config::state_path() {
        Some(p) => p,
        None => return StateFile::default(),
    };
    match read_at(&p) {
        Ok(s) => s,
        Err(Ledger::Absent) => StateFile::default(),
        // A reader may fall back to "nothing recorded" — it is the writer that must not. The
        // operator still has to hear that the file is there and unusable.
        Err(Ledger::Bad(e)) => {
            warn_bad_state(&e);
            StateFile::default()
        }
    }
}

fn read_at(p: &std::path::Path) -> Result<StateFile, Ledger> {
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Ledger::Absent),
        // A file we cannot read is not a file that is empty: it may be locked by the writer that
        // just took a throttle down, and answering "nothing recorded" here would erase that claim.
        Err(e) => return Err(Ledger::Bad(format!("{}: {e}", p.display()))),
    };
    match serde_json::from_str::<StateFile>(&text) {
        Ok(s) => Ok(s),
        Err(e) => Err(Ledger::Bad(format!("{}: {e}", p.display()))),
    }
}

/// Once per run: the engine merges the ledger every window, and the same broken file would
/// otherwise print the same line over and over.
fn warn_bad_state(what: &str) {
    static DONE: std::sync::Once = std::sync::Once::new();
    let mut once = false;
    DONE.call_once(|| once = true);
    if once {
        eprintln!("[state] {what}");
    }
}

/// Fold one key list into another: the disk entries this run owns are dropped, then its own list
/// is added, so a key belonging to a different writer is never rewritten here.
fn merge_keys(disk: &mut Vec<String>, ours: &[String], owned: &HashSet<String>) {
    disk.retain(|k| !owned.contains(k));
    for k in ours {
        if !disk.contains(k) {
            disk.push(k.clone());
        }
    }
    disk.sort();
    disk.dedup();
}

/// The ledger key of one endpoint pin: its own record, not the address alone.
///
/// Two names can resolve to one CDN address, and the release of the first must leave the second's
/// row standing, so a claim is always taken and checked per `(domain, ip, port, proto)`. The
/// optional halves print as an empty field rather than `None`: a key is compared only with keys
/// built the same way, and an unset port and port 0 must not read as the same rule.
/// Whether two rows name the same endpoint: the whole tuple, both optional halves included. An
/// unset port means "every port", which is a wider rule than any particular one, not the same rule
/// with the port left blank.
fn same_endpoint(a: &Pin, b: &Pin) -> bool {
    a.ip == b.ip && a.port == b.port && a.proto == b.proto
}

/// Whether `released` was deleted with the installation this row describes, so the row is its undo
/// and not the record of a filter installed again underneath it.
fn retires_pin(released: &Pin, row: &Pin) -> bool {
    if !same_endpoint(released, row) {
        return false;
    }
    if released.claim != 0 || row.claim != 0 {
        return released.claim == row.claim;
    }
    true
}

fn pin_key(p: &Pin) -> String {
    let port = p.port.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
    let proto = p.proto.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
    format!("{}\u{1}{}\u{1}{port}\u{1}{proto}", p.domain, p.ip)
}

/// The identity a retirement is checked against: the endpoint *and* the installation, so a row a
/// reinstall rewrote after this run read it is not the row this run deleted.
pub fn pin_token(p: &Pin) -> String {
    format!("{}\u{1}{:x}", pin_key(p), p.claim)
}

/// Fold the pin records the same way [`merge_keys`] folds a name list: rows this run confirmed
/// deleted come out, rows it recorded go in, and anything another writer added since stays.
fn merge_pins(disk: &mut Vec<Pin>, ours: &[Pin], owned: &HashSet<String>) {
    disk.retain(|p| !owned.contains(&pin_token(p)));
    for p in ours {
        if !disk.iter().any(|x| pin_key(x) == pin_key(p)) {
            disk.push(p.clone());
        }
    }
    disk.sort_by_key(pin_key);
    disk.dedup_by(|a, b| pin_key(a) == pin_key(b));
}

/// Merge freshly throttled pids into the on-disk record, so a later `unblock-all` from a
/// different shell restores the exact priority class rather than assuming NORMAL.
///
/// The rows come back as the ledger now holds them, which is the caller's only chance to agree: a
/// track that keeps its own pre-merge view is what the next flush writes back, and that view can say
/// `IDLE` where an earlier writer had saved `NORMAL`.
pub fn record_throttled(targets: &[throttle::Target]) -> anyhow::Result<Vec<throttle::Target>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    with_state(|st| {
        let mut out = Vec::with_capacity(targets.len());
        for t in targets {
            match st.throttled.iter_mut().find(|x| x.same_claim(t)) {
                Some(x) => {
                    *x = merge_record(*x, *t);
                    out.push(*x);
                }
                None => {
                    st.throttled.push(*t);
                    out.push(*t);
                }
            }
        }
        out
    })
}

/// Fold the rows the ledger kept back into the track, which is what every later flush writes. A track
/// row read off an already-throttled process says IDLE; left alone it would overwrite the NORMAL class
/// an earlier writer saved, and the eventual release would leave the process soft-limited for good.
fn adopt_rows(track: &mut [throttle::Target], rows: &[throttle::Target]) {
    for row in rows {
        if let Some(cur) = track.iter_mut().find(|x| x.same_claim(row)) {
            *cur = *row;
        }
    }
}

/// Fold a new claim into the row this pid already has.
///
/// Throttling an already-throttled process reads back IDLE, and saving that as "the original class"
/// turns the undo into a no-op that leaves the process soft-limited forever. So the class already on
/// disk wins, and the row is only replaced when the stamp says the number changed hands.
fn merge_record(old: throttle::Target, new: throttle::Target) -> throttle::Target {
    // An unstamped row cannot be shown to describe the same instance as a stamped one, so its saved
    // class is not inheritable: a `HIGH` recorded for a process that has since exited would be
    // written next to the new stamp and handed back to whatever took the number, which is a privilege
    // change dressed as a restore. The fresh reading is this instance's own.
    if old.created == 0 && new.created != 0 {
        return new;
    }
    if old.created != 0 && new.created != 0 && old.created != new.created {
        return new;
    }
    throttle::Target {
        pid: new.pid,
        // A row written by an older build, or by a pid we could not open, gains its stamp as soon as
        // somebody can read one.
        created: if old.created != 0 {
            old.created
        } else {
            new.created
        },
        priority: if old.priority != 0 {
            old.priority
        } else {
            new.priority
        },
        power: old.power || new.power,
        // The row belongs to whoever acted last. Its contents stay the union of both obligations,
        // and its claim says which release is entitled to delete it.
        claim: if new.claim != 0 { new.claim } else { old.claim },
    }
}

/// Drop finished records once their throttle has been released.
///
/// Keyed by instance, not by number: a row for the process that held `pid` yesterday must not
/// delete the row a newer instance got when it was throttled under the same number, or that second
/// throttle is left running with no undo behind it.
pub fn forget_throttled(done: &[throttle::Target]) -> anyhow::Result<()> {
    if done.is_empty() {
        return Ok(());
    }
    // The live readings happen before the sidecar is claimed, never inside the transaction: a
    // stamped row needs neither, and an older unstamped file can name dozens of pids, each of which
    // would hold the ledger lock for as long as the process table takes to walk — long enough to
    // cost a concurrent writer its five-second deadline and turn its release into a retryable
    // failure. An answer that goes stale here is the same answer the release already acted on.
    let probe: Vec<(throttle::Target, throttle::Instance, Option<u32>)> = done
        .iter()
        .map(|d| (*d, throttle::instance(*d), throttle::priority(d.pid)))
        .collect();
    with_state(|st| {
        // The claim, not the contents. Between the release and this write another command may have
        // throttled the same instance again and saved the very class we just restored, and a row
        // whose class agrees with ours is no proof that ours is the one it recorded: a stamped
        // release only spends a row carrying its own claim. A row nobody stamped (`0`, from an older
        // file) is the one case left to the live reading of the process, which a pid that will not
        // answer, or a class that is not back where the row says, both refuse to confirm.
        st.throttled.retain(|t| {
            !probe
                .iter()
                .any(|(d, now, cur)| d.retires_with(t, *now, *cur))
        })
    })
}

/// Remember which addresses a domain name was pinned to, alongside the hosts entry that goes with
/// it, so the undo can be exact rather than another guess at what DNS said.
pub fn record_block(domain: &str, pins: &[Pin]) -> anyhow::Result<()> {
    let domain = domain.to_lowercase();
    let pins = pins.to_vec();
    with_state(|st| {
        if !st.hosts.contains(&domain) {
            st.hosts.push(domain.clone());
        }
        for mut p in pins {
            if p.claim == 0 {
                p.claim = crate::win::new_claim();
            }
            match st
                .pins
                .iter_mut()
                .find(|x| x.domain == p.domain && same_endpoint(x, &p))
            {
                // A reinstall of an endpoint already on the ledger takes the row over, the way a
                // second throttle takes over a priority row: one row per installed filter, and its
                // claim names the release that may delete it. Keeping both rows would strand one of
                // them — the filter is a single object, and a row for an installation nobody can act
                // on again is a record no sweep will ever clear.
                Some(x) => *x = p,
                None => st.pins.push(p),
            }
        }
        st.hosts.sort();
    })
}

/// A domain's pins, and which of them a domain that is *still blocked* also claims.
///
/// Two vendor names can resolve to one CDN address; lifting the first must not silently open the
/// second, so those endpoints come back in `shared` and the caller leaves their filters alone.
///
/// A surviving row is the claim, whatever the name's hosts entry says — see [`shared_live`]. The
/// debt that shifts to is an orphan row under a name nobody released properly, which is why
/// `unblock --ip` retires the rows whose filters it deleted instead of leaving them to park another
/// domain's endpoint forever.
///
/// Reading leaves the record untouched, which is the point. A release that dies halfway still has
/// every row to name the filters it left behind, so nothing here has to be handed back before the
/// engine is opened — and a read has no business rewriting the file it was only asked about, which is
/// why it goes through [`peek_state`] instead of the writer's transaction. A ledger that cannot be
/// renamed is not a ledger that is empty, and answering "no pins" here is how a release reports
/// success with its filters still installed.
pub fn read_pins(domain: &str) -> anyhow::Result<(Vec<Pin>, Vec<Pin>)> {
    let domain = domain.to_lowercase();
    peek_state(|st| partition_pins(st, &domain))
}

/// The rows under `domain`, and the subset a still-blocked second domain shares.
fn partition_pins(st: &StateFile, domain: &str) -> (Vec<Pin>, Vec<Pin>) {
    let mine: Vec<Pin> = st
        .pins
        .iter()
        .filter(|p| p.domain == domain)
        .cloned()
        .collect();
    let shared: Vec<Pin> = mine
        .iter()
        .filter(|p| shared_live(st, p))
        .cloned()
        .collect();
    (mine, shared)
}

/// Whether another domain's row still claims this exact endpoint.
///
/// The rows are the WFP ownership record, which is why nothing here consults the hosts list. A name
/// can leave `st.hosts` with its pins still on the ledger — a port-scoped release drops the name as
/// soon as its hosts entry is gone, and leaves every address it was not asked to cut — and reading
/// that absence as "nobody owns this filter" deletes an endpoint the other name is still held under.
/// A surviving row is the only claim worth respecting, and a row whose release failed is the case
/// where the over-cautious answer is the safe one: the filter is installed either way.
fn shared_live(st: &StateFile, p: &Pin) -> bool {
    st.pins
        .iter()
        .any(|q| q.domain != p.domain && same_endpoint(q, p))
}

/// Retire the rows a finished release accounted for, and only those.
///
/// The caller passes a row for each filter it confirmed deleted, plus — when it was asked to release
/// the whole name and nothing failed — the rows it skipped because another blocked domain still
/// claims them. That last part is safe precisely while that claim is live: the other name's own row
/// is what lifts the shared filter later, so keeping ours would strand it under a domain that has
/// nothing left to undo. A row another run recorded while this release was working is in neither list
/// and stays.
///
/// `handed_off` is re-asked at commit for the mirror-image hazard: two releases of two names sharing
/// one endpoint can each read the other's row as the live claim, skip the filter, and then both
/// retire their own row. The filter stays installed with no record naming it, so the next
/// `unblock --domain` reports no address to work from. Asked here, inside the lock, that is whichever
/// commit runs second finding the endpoint already ownerless — and it keeps exactly one row.
///
/// Answers with the rows this domain still has on the ledger, which is what the caller reports.
pub fn retire_pins(domain: &str, deleted: &[Pin], handed_off: &[Pin]) -> anyhow::Result<usize> {
    // Folded before anything compares against it, and folded the same way every other entry point
    // does: the rows are written lowercase, so an early return that matched the caller's spelling
    // would answer a question the rest of this function never asks.
    let domain = domain.to_lowercase();
    if deleted.is_empty() && handed_off.is_empty() {
        // Counted through the reader's transaction, not the lenient `read`: the caller is about to
        // decide whether the name still owes anything, and a corrupt ledger that `read` folds into
        // "no rows" is the same lie this file refused at every other read.
        return peek_state(|st| st.pins.iter().filter(|p| p.domain == domain).count());
    }
    let deleted = deleted.to_vec();
    let handed_off = handed_off.to_vec();
    with_state(|st| {
        retire_rows(st, &domain, &deleted);
        let owned = handover_owned(st, &handed_off);
        retire_rows(st, &domain, &owned);
        // Reported from the ledger rather than from the caller's own arithmetic: a handover this
        // transaction refused to honour is a row that is still owed.
        st.pins.iter().filter(|p| p.domain == domain).count()
    })
}

/// The handed-off rows this ledger still lets the release retire: the ones somebody else still owns.
///
/// Spent from the ledger under the lock rather than from the list the caller assembled outside it, so
/// a commit that arrives second finds the endpoint already ownerless and keeps the row.
fn handover_owned(st: &StateFile, handed_off: &[Pin]) -> Vec<Pin> {
    handed_off
        .iter()
        .filter(|p| shared_live(st, p))
        .cloned()
        .collect()
}

/// Drop the listed rows of one domain, matched the way the release matched their filters.
fn retire_rows(st: &mut StateFile, domain: &str, done: &[Pin]) {
    st.pins
        .retain(|p| !(p.domain == domain && done.iter().any(|q| retires_pin(q, p))))
}

/// Drop the endpoint rows whose filters an address-wide release just deleted.
///
/// An orphan row is not a harmless leftover here. [`shared_live`] reads a surviving row as the claim
/// that keeps another domain's release from deleting a shared filter, so a row whose filter is gone
/// parks that endpoint under every name that resolves to it — forever, with nothing left to lift.
/// `unblock --ip` deletes filters by name sweep, whoever recorded them, so the rows it outranks go
/// with them; a port-scoped release leaves the whole-address rows alone because it left their
/// filters installed.
pub fn retire_endpoint(ip: std::net::IpAddr, port: Option<u16>) -> anyhow::Result<usize> {
    let addr = ip.to_string();
    with_state(|st| {
        st.pins
            .retain(|p| !(p.ip == addr && port.is_none_or(|w| p.port == Some(w))));
        st.pins.iter().filter(|p| p.ip == addr).count()
    })
}

/// Drop a domain from the record once its hosts entry is gone.
pub fn forget_host(domain: &str) -> anyhow::Result<()> {
    let domain = domain.to_lowercase();
    with_state(|st| st.hosts.retain(|h| h != &domain))
}

#[cfg(test)]
mod tests {
    use super::{
        adopt_rows, earns_block, endpoints_to_cut, handover_owned, merge_record, owes_catch_up,
        released_hosts, retires_pin, wanted, Seen,
    };
    use crate::enforce::throttle;
    use crate::score::Action;
    use std::collections::HashSet;

    /// Two throttles of one instance must not turn the undo into a no-op: the second reads
    /// back the IDLE class the first left there, and saving that as "original" releases nothing.
    #[test]
    fn a_second_throttle_keeps_the_class_the_first_one_found() {
        let disk = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        let again = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: true,
            claim: 0x1_0000_0020,
        };
        let m = merge_record(disk, again);
        assert_eq!(
            m.priority, 0x20,
            "the recorded original class was overwritten"
        );
        assert!(m.power, "a lever the second call landed lost its record");

        // The number changed hands: that row is a different process's, stamp and all.
        let recycled = throttle::Target {
            pid: 7,
            created: 999,
            priority: 0x40,
            power: false,
            claim: 0,
        };
        let m = merge_record(disk, recycled);
        assert_eq!((m.created, m.priority), (999, 0x40));

        // An older row with no stamp and no class learns both instead of keeping the hole.
        let blind = throttle::Target::default();
        let blind = throttle::Target { pid: 7, ..blind };
        let m = merge_record(blind, again);
        assert_eq!((m.created, m.priority), (111, 0x40));
    }

    /// The row written before the priority change is the one the write folds into, not a row the write
    /// replaces: the pending record holds the class the process had, and the refresh adds the power
    /// flag the pre-write reading could not know. A later window re-reading the process at IDLE must
    /// still not move that class onto the record, or the undo restores nothing.
    #[test]
    fn a_pending_row_is_what_the_write_folds_into() {
        let pending = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        let applied = throttle::Target {
            power: true,
            ..pending
        };
        assert_eq!(merge_record(pending, applied), applied);
        let reread = throttle::Target {
            priority: 0x40,
            power: true,
            ..pending
        };
        let folded = merge_record(pending, reread);
        assert_eq!((folded.priority, folded.power), (0x20, true), "{folded:?}");
    }

    /// The track is what the next flush writes, so the merged ledger row has to reach it: a row that
    /// read IDLE off an already-throttled process would otherwise replace the NORMAL class an earlier
    /// writer saved, and a row for another instance of the number is not this track's to rewrite.
    #[test]
    fn the_track_adopts_the_class_the_ledger_kept() {
        let mine = throttle::Target {
            pid: 9,
            created: 200,
            priority: 0x40,
            power: true,
            claim: 0,
        };
        let other = throttle::Target {
            pid: 9,
            created: 100,
            priority: 0x80,
            power: false,
            claim: 0,
        };
        let mut track = vec![mine];
        // What the disk answered for this instance: the class the first writer recorded.
        let kept = throttle::Target {
            priority: 0x20,
            ..mine
        };
        adopt_rows(&mut track, &[kept, other]);
        assert_eq!(track.len(), 1);
        assert_eq!(
            track[0].priority, 0x20,
            "the flush would overwrite the undo"
        );
        assert_eq!(track[0].created, 200);
    }

    /// A row that never recorded a stamp cannot be shown to describe the process now standing on the
    /// number: it may belong to one that exited, and `same_claim` matches it to anything for the
    /// opposite reason — one release must not delete a row it did not finish. So the saved class may
    /// travel from it to a stamped record, but never the other way round.
    #[test]
    fn an_unstamped_class_does_not_become_a_live_process_original() {
        let legacy = throttle::Target {
            pid: 8,
            created: 0,
            priority: 0x80,
            power: true,
            claim: 0,
        };
        let fresh = throttle::Target {
            pid: 8,
            created: 4242,
            priority: 0x20,
            power: false,
            claim: 0,
        };
        let m = merge_record(legacy, fresh);
        assert_eq!(
            m.priority, 0x20,
            "a dead process's HIGH was written as this instance's original class"
        );
        assert_eq!(m.created, 4242);
        assert!(
            !m.power,
            "an unverifiable power lever moved onto the new instance"
        );

        // Two unstamped rows are still one record: with nothing to compare, the class already on
        // disk is the only reading anybody has.
        let also = throttle::Target {
            pid: 8,
            created: 0,
            priority: 0x20,
            power: true,
            claim: 0,
        };
        let m = merge_record(legacy, also);
        assert_eq!((m.created, m.priority), (0, 0x80));
        assert!(m.power);
    }

    /// The "Restore all" contract: a release holds the image back for the rest of the mode, but it
    /// is not allowed to hide an effect that is still installed — that row is the only way the
    /// operator gets offered the lever that removes it.
    #[test]
    fn a_release_holds_a_clear_image_but_not_a_live_one() {
        assert_eq!(
            wanted(true, false, Action::Block, Action::None),
            Action::None
        );
        assert_eq!(
            wanted(true, false, Action::Throttle, Action::None),
            Action::None
        );
        // Still blocked in the engine: the release failed, so the want survives to offer it again.
        assert_eq!(
            wanted(true, false, Action::Block, Action::Block),
            Action::Block
        );
        // Nothing on hold behaves exactly as the verdict says.
        assert_eq!(
            wanted(false, false, Action::Block, Action::None),
            Action::Block
        );
        assert_eq!(
            wanted(false, false, Action::None, Action::None),
            Action::None
        );
        assert_eq!(
            wanted(true, false, Action::None, Action::None),
            Action::None
        );
    }

    /// "Restore all" holds back every name the hosts file gave back, not just the endpoints the engine
    /// was tracking: an entry an earlier run wrote is in our region and in no live `sunk` set, so a
    /// hold built from the tracked names alone re-sinkholed it on the next window.
    #[test]
    fn restore_all_holds_every_name_the_file_gave_back() {
        let tracked: HashSet<String> = ["a.com".to_string(), "b.com".to_string()]
            .into_iter()
            .collect();
        let cleared = vec!["B.COM ".to_string(), "c.com".to_string()];
        let mut got: Vec<String> = released_hosts(&tracked, &cleared).into_iter().collect();
        got.sort();
        assert_eq!(
            got,
            [
                "a.com".to_string(),
                "b.com".to_string(),
                "c.com".to_string()
            ]
        );
    }

    /// The verdict compares endpoints under the writer's key, so a rule spelling that differs only in
    /// case stops re-cutting a domain "Restore all" released, and two spellings of one name do not
    /// reach the hosts file as two rows.
    #[test]
    fn a_rule_spelling_is_cut_under_the_hosts_key() {
        let sunk: HashSet<String> = ["node.example.com".to_string()].into_iter().collect();
        let held: HashSet<String> = ["held.example.com".to_string()].into_iter().collect();
        let preview: HashSet<String> = ["seen.example.com".to_string()].into_iter().collect();
        let rule = vec![
            "Node.Example.com".to_string(),
            " HELD.example.com ".to_string(),
            "Seen.Example.com".to_string(),
            "New.Example.com".to_string(),
            "new.example.com".to_string(),
        ];
        // Enforcing: the sunk and held names drop out, the previewed one still reaches the file, and
        // the two spellings of the new name collapse into one row.
        assert_eq!(
            endpoints_to_cut(&rule, &sunk, &[], &held, &preview, false),
            vec![
                "seen.example.com".to_string(),
                "new.example.com".to_string()
            ]
        );
        // Rehearsal: a name the last preview already named is not previewed twice.
        assert_eq!(
            endpoints_to_cut(&rule, &sunk, &[], &held, &preview, true),
            vec!["new.example.com".to_string()]
        );
        // A name already collected for this window is not collected again.
        let pending = vec!["new.example.com".to_string()];
        assert_eq!(
            endpoints_to_cut(&rule, &sunk, &pending, &held, &preview, false),
            vec!["seen.example.com".to_string()]
        );
    }

    /// The cut is the evidence-gathering step, so the window after it is worth reading — but it is one
    /// window. An escalation that ignores the judge's persistence requirement blocks a process the judge
    /// would only have throttled, which makes the ladder's shape depend on which rung it climbed.
    #[test]
    fn a_cut_earns_a_block_at_the_same_persistence_as_the_judge() {
        use crate::rules::Tier;
        let need = crate::score::BLOCK_TCP_WINDOWS;
        assert!(
            !earns_block(true, Action::CutUdp, true, true, Tier::HardBlock, need - 1),
            "one loud window after a cut bought a block"
        );
        assert!(earns_block(
            true,
            Action::CutUdp,
            true,
            true,
            Tier::HardBlock,
            need
        ));
        // The rest of the gate still holds at a full streak.
        assert!(!earns_block(
            true,
            Action::Throttle,
            true,
            true,
            Tier::HardBlock,
            need
        ));
        assert!(!earns_block(
            false,
            Action::CutUdp,
            true,
            true,
            Tier::HardBlock,
            need
        ));
        assert!(!earns_block(
            true,
            Action::CutUdp,
            false,
            true,
            Tier::HardBlock,
            need
        ));
        assert!(!earns_block(
            true,
            Action::CutUdp,
            true,
            false,
            Tier::HardBlock,
            need
        ));
        assert!(!earns_block(
            true,
            Action::CutUdp,
            true,
            true,
            Tier::SoftLimit,
            need
        ));
    }

    /// The half-release contract: a press that lifted the filters but could not restore the throttle
    /// holds the WFP half only. The verdict is still standing, so asking for the block again would
    /// take back the part of the release the operator asked for; asking for nothing would hide a
    /// process still sitting at IDLE, and the retry lever would disappear with the row.
    #[test]
    fn a_released_block_stays_released_while_its_throttle_is_pending() {
        assert_eq!(
            wanted(false, true, Action::CutUdp, Action::Throttle),
            Action::Throttle
        );
        assert_eq!(
            wanted(false, true, Action::Block, Action::Throttle),
            Action::Throttle
        );
        // The throttle went too, so the row has nothing left to offer.
        assert_eq!(
            wanted(false, true, Action::Block, Action::None),
            Action::None
        );
        // A block that survived the press keeps being offered, hold or no hold.
        assert_eq!(
            wanted(false, true, Action::Block, Action::Block),
            Action::Block
        );
        // A soft limit is not a filter: the hold says nothing about it.
        assert_eq!(
            wanted(false, true, Action::Throttle, Action::None),
            Action::Throttle
        );
        // And with no hold at all the verdict is the want.
        assert_eq!(
            wanted(false, false, Action::Block, Action::None),
            Action::Block
        );
    }

    fn pin(domain: &str, ip: &str, port: Option<u16>) -> super::Pin {
        super::Pin {
            domain: domain.into(),
            ip: ip.into(),
            port,
            proto: Some(6),
            claim: 0,
        }
    }

    /// Two names on one CDN address: releasing the first must leave the filter for the second, and
    /// releasing the second must actually delete it. A row kept for retry bookkeeping under a name
    /// that has already been released used to count as a shared claim here, so neither release ever
    /// ran `release_pin` and the endpoint stayed blocked while both commands reported success.
    #[test]
    fn the_last_live_name_on_an_endpoint_loses_its_filter() {
        let mut st = super::StateFile {
            pins: vec![
                pin("a.cdn", "1.2.3.4", Some(443)),
                pin("b.cdn", "1.2.3.4", Some(443)),
            ],
            hosts: vec!["a.cdn".into(), "b.cdn".into()],
            ..Default::default()
        };
        let (mine_a, shared_a) = super::partition_pins(&st, "a.cdn");
        assert_eq!(mine_a.len(), 1);
        assert_eq!(
            shared_a.len(),
            1,
            "b still claims the endpoint, so a must not lift it"
        );

        // a is finished: its filters are gone or handed to b, so every row it read is retired, and
        // the hosts entry goes with them.
        let mut retire = mine_a.clone();
        retire.extend(shared_a.iter().cloned());
        super::retire_rows(&mut st, "a.cdn", &retire);
        st.hosts.retain(|h| h != "a.cdn");
        assert_eq!(st.pins, vec![pin("b.cdn", "1.2.3.4", Some(443))]);

        let (mine_b, shared_b) = super::partition_pins(&st, "b.cdn");
        assert!(
            shared_b.is_empty(),
            "a released name held b's endpoint open forever"
        );
        super::retire_rows(&mut st, "b.cdn", &mine_b);
        assert!(st.pins.is_empty(), "b's own row outlived its release");
    }

    /// A release only accounts for the rows it read. If `block --domain` records another address for
    /// the same name while the sweep is running, that row names a filter nothing here deleted, so it
    /// has to survive the prune — dropping it by domain would leave the filter installed with no
    /// record of it, which is the same hole as never recording it.
    #[test]
    fn a_row_recorded_after_the_snapshot_outlives_the_prune() {
        let mut st = super::StateFile {
            pins: vec![
                pin("a.cdn", "1.2.3.4", Some(443)),
                pin("a.cdn", "5.6.7.8", None),
                pin("b.cdn", "1.2.3.4", Some(443)),
            ],
            hosts: vec!["a.cdn".into(), "b.cdn".into()],
            ..Default::default()
        };
        super::retire_rows(&mut st, "a.cdn", &[pin("a.cdn", "1.2.3.4", Some(443))]);
        assert!(
            st.pins
                .iter()
                .any(|p| p.domain == "a.cdn" && p.ip == "5.6.7.8"),
            "the prune was scoped by domain, not by the rows this sweep confirmed"
        );
        assert_eq!(
            st.pins.len(),
            2,
            "a row can only be retired under its own domain"
        );
    }

    /// Reading is not taking. A sweep that deleted nothing — the engine could not be opened, the
    /// command was interrupted — must leave every row in place, because those rows are the only
    /// thing that names the filters still installed.
    #[test]
    fn a_sweep_that_confirmed_nothing_retires_nothing() {
        let st = super::StateFile {
            pins: vec![pin("a.cdn", "1.2.3.4", Some(443))],
            hosts: vec!["a.cdn".into()],
            ..Default::default()
        };
        let before = st.pins.clone();
        let mut after = st;
        super::retire_rows(&mut after, "a.cdn", &[]);
        assert_eq!(
            after.pins, before,
            "an empty confirmation emptied the record"
        );
    }

    /// A row is the record of one installation, not of an endpoint. If `block --domain` installs the
    /// same address again while a release is deleting the old filter, the tuple matches both rows and
    /// only the claim says which filter the sweep actually took out. Spending the newer row would
    /// leave the second filter cutting traffic with no address record and no `unblock --domain` to
    /// lift it, which is the hole a claim exists to close.
    #[test]
    fn a_release_only_spends_the_installation_it_read() {
        let read = super::Pin {
            claim: 0x1_0000_0001,
            ..pin("a.cdn", "1.2.3.4", Some(443))
        };
        let reinstalled = super::Pin {
            claim: 0x1_0000_0002,
            ..read.clone()
        };
        assert!(
            retires_pin(&read, &read),
            "a release can no longer retire its own row"
        );
        assert!(
            !retires_pin(&read, &reinstalled),
            "the sweep spent a row it never deleted the filter for"
        );
        assert!(
            !retires_pin(&reinstalled, &read),
            "a finished release retired the row of the installation that replaced it"
        );

        // A row written before claims existed has no installation to agree with. An unstamped release
        // is all the ledger can match it with, so the tuple still decides; a stamped one proves a
        // different installation and may not clear an older record.
        let legacy = pin("a.cdn", "1.2.3.4", Some(443));
        assert!(retires_pin(&legacy, &legacy));
        assert!(
            !retires_pin(&read, &legacy),
            "a stamped release spent a row it cannot show it deleted"
        );
        assert!(
            !retires_pin(&legacy, &reinstalled),
            "an unstamped release spent a row it cannot show it deleted"
        );
    }

    /// Two releases of two names sharing one endpoint can each read the other's row as the live claim,
    /// skip the filter, and then retire their own row. Outside the ledger both answers are correct; at
    /// commit, whichever transaction lands second finds an endpoint nobody owns any more and keeps its
    /// row, so the installed filter still has a name that can lift it.
    #[test]
    fn only_one_of_two_overlapping_releases_hands_the_endpoint_off() {
        let mut st = super::StateFile {
            pins: vec![
                pin("a.cdn", "1.2.3.4", Some(443)),
                pin("b.cdn", "1.2.3.4", Some(443)),
            ],
            hosts: vec!["a.cdn".into(), "b.cdn".into()],
            ..Default::default()
        };
        let a_hand = pin("a.cdn", "1.2.3.4", Some(443));
        let b_hand = pin("b.cdn", "1.2.3.4", Some(443));
        assert_eq!(
            handover_owned(&st, std::slice::from_ref(&a_hand)).len(),
            1,
            "b owns the endpoint, so a may hand it over"
        );

        // a commits: it never deleted the shared filter, and its row is retired on b's account.
        let mine = handover_owned(&st, std::slice::from_ref(&a_hand));
        super::retire_rows(&mut st, "a.cdn", &mine);
        st.hosts.retain(|h| h != "a.cdn");

        assert_eq!(
            handover_owned(&st, std::slice::from_ref(&b_hand)).len(),
            0,
            "b is the last owner, so its row is the only record the filter has left"
        );
    }

    /// Reading is not taking here either: a release that hands a row over must not be handed the row
    /// of a name it never read, and a row whose filter this command deleted is retired whatever the
    /// other names say about the endpoint.
    #[test]
    fn a_handover_only_covers_a_row_another_name_still_owns() {
        let st = super::StateFile {
            pins: vec![
                pin("a.cdn", "1.2.3.4", Some(443)),
                pin("b.cdn", "1.2.3.4", Some(8443)),
            ],
            hosts: vec!["a.cdn".into(), "b.cdn".into()],
            ..Default::default()
        };
        let other = pin("a.cdn", "9.9.9.9", Some(443));
        assert!(
            handover_owned(&st, std::slice::from_ref(&other)).is_empty(),
            "a row nobody else claims cannot be handed off"
        );
        let ours = pin("a.cdn", "1.2.3.4", Some(443));
        assert!(
            handover_owned(&st, std::slice::from_ref(&ours)).is_empty(),
            "b owns a different port, so a still owes the release of 443"
        );
    }

    fn row(pid: u32, created: u64) -> throttle::Target {
        throttle::Target {
            pid,
            created,
            priority: 0x20,
            power: false,
            claim: 0,
        }
    }

    /// The row belongs to the application that acted last: its contents are the union of both
    /// obligations, and its claim says which release is entitled to delete it. An unstamped rewrite
    /// must not erase a claim that the stamped release still needs, or the row outlives every
    /// completion that could account for it.
    #[test]
    fn a_row_keeps_the_claim_of_the_last_application() {
        let stamped = row(7, 111);
        let stamped = throttle::Target {
            claim: 0xA,
            ..stamped
        };
        let blind = throttle::Target {
            power: true,
            claim: 0,
            ..stamped
        };
        assert_eq!(merge_record(stamped, blind).claim, 0xA);
        assert_eq!(merge_record(blind, stamped).claim, 0xA);

        // A second application takes the row over, and the release that already finished with the
        // first one no longer owns it.
        let again = throttle::Target {
            claim: 0xB,
            ..stamped
        };
        assert_eq!(
            merge_record(stamped, again).claim,
            0xB,
            "the row stayed owed to a release that completed"
        );
        assert_eq!(merge_record(row(7, 111), blind).claim, 0);
    }

    /// A hold is the operator's press over an image, and it stands until something is re-applied.
    /// Catch-up is not a new action on the image, so reading a held `want` as permission to soften
    /// every process that joins afterwards makes a release that failed halfway add an effect instead
    /// of leaving the failed part available for retry.
    #[test]
    fn a_held_image_owes_no_catch_up() {
        let throttled = row(7, 111);
        let pids = [
            Seen {
                pid: 7,
                created: 111,
            },
            Seen {
                pid: 8,
                created: 222,
            },
        ];
        let live = [Seen {
            pid: 7,
            created: 111,
        }];
        assert!(
            owes_catch_up(
                false,
                Action::Throttle,
                Action::Throttle,
                &[throttled],
                &pids
            ),
            "a process with no record on an active throttle is still owed one"
        );
        assert!(
            !owes_catch_up(
                true,
                Action::Throttle,
                Action::Throttle,
                &[throttled],
                &pids
            ),
            "a released image was not asked for another throttle"
        );
        assert!(
            !owes_catch_up(
                false,
                Action::Throttle,
                Action::Throttle,
                &[throttled],
                &live
            ),
            "an instance already recorded is not new work"
        );
        // A recycled number is a different process: the record on the previous holder says nothing
        // about the instance the window just scored.
        let heir = [Seen {
            pid: 7,
            created: 999,
        }];
        assert!(owes_catch_up(
            false,
            Action::Throttle,
            Action::Throttle,
            &[throttled],
            &heir
        ));
        // Only a throttle verdict catches up. A cut or a block escalates through `want` and needs its
        // cap slot, and an image with nothing installed is not a catch-up candidate.
        assert!(!owes_catch_up(
            false,
            Action::Block,
            Action::Throttle,
            &[throttled],
            &pids
        ));
        assert!(!owes_catch_up(
            false,
            Action::Throttle,
            Action::None,
            &[throttled],
            &pids
        ));
    }
}
