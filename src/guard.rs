use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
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
use crate::win::{self, human_rate, human_rate_opt};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// Whether `nic_up` came from a counter this window actually read. See
    /// [`crate::collect::sampler::Snapshot::nic_up_measured`]: a panel that renders the zero of an
    /// unmeasured adapter as `0 B/s` reports an idle uplink it never saw.
    pub nic_up_measured: bool,
    pub nic_down: f64,
    pub tcp_up_total: f64,
    /// What the window's uplink did not attribute to a named pid, in bytes/second, or `None` when the
    /// window could not bound its own subtraction. Not the same report as `Some(0.0)`: the zero says
    /// the adapter carried nothing TCP missed, the absence says this window could not tell.
    pub unattributed_up: Option<f64>,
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
    /// Subscribed rule lists this run knows about. Present whether or not they were merged, and each one
    /// says for itself through `merged`: a support report that showed only a rule count could not tell a
    /// fetched name from a built-in one, which is the question the report exists to answer.
    pub feeds: Vec<crate::rules::feed::Meta>,
    /// The config switch, kept beside the per-list answer because the two say different things: this is
    /// what the operator asked for, `merged` is what this run did.
    pub feeds_on: bool,
}

impl Panel {
    /// The uplink rate as a claim about the wire: `None` when no counter was read behind it, so a
    /// front end renders an unavailable figure rather than the idle link a bare `nic_up` implies. The
    /// same rule [`crate::collect::sampler::Snapshot::nic_up_rate`] applies to the snapshot, because a
    /// panel is only ever a copy of one.
    pub fn nic_up_rate(&self) -> Option<f64> {
        self.nic_up_measured.then_some(self.nic_up)
    }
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
    /// The subscription lists this run knows about, from the sidecars read at start: the ones that
    /// merged when `use_feeds` is on, otherwise every cached list. Each carries its own `merged`, so a
    /// list that is on disk but was never declared cannot render as in effect. Copied to the panel so a
    /// front end can answer "whose list named this endpoint, and how old is it" without touching the
    /// disk or the network while the loop runs.
    feed_metas: Vec<crate::rules::feed::Meta>,
}

impl Engine {
    pub fn start(mut cfg: Config, dry: bool) -> anyhow::Result<Self> {
        // The GUI builds its config from live panel numbers, so the window is checked here as well
        // as on the CLI paths: this is the last point before a sampler thread starts sleeping on it.
        cfg.check()?;
        let mut reg = match &cfg.rules {
            // Applied to the built-ins first, in the order the operator wrote it: which of two local
            // rules a process reaches is decided by this file, and by nothing a server sent.
            Some(p) => Registry::builtin()
                .with_file(std::path::Path::new(p))
                .map_err(|e| {
                    anyhow::anyhow!(
                        "rules {p}: {e} — the file a config names has to exist; use \"rules\": \
                             null for the built-in registry"
                    )
                })?,
            None => Registry::builtin(),
        };
        // Feeds go in after the local table, and a feed that cannot load is reported rather than fatal:
        // the built-ins have to keep working when a publisher's server does not.
        let mut feed_lines: Vec<Line> = Vec::new();
        let feed_metas = if cfg.use_feeds && !cfg.feeds.is_empty() {
            let (rows, mut metas, notes) = crate::rules::feed::load_all(&cfg.feeds);
            for n in &notes {
                feed_lines.push(Line {
                    t: 0.0,
                    kind: Kind::Fail,
                    text: n.clone(),
                });
            }
            // Merged once, and on failure the table is left exactly as it was: a feed whose rows clash
            // with the built-ins (two lists naming one id) must not half-apply. A fetched row whose id
            // one of the local rules already holds loses its place, and with it its endpoints — which is
            // the price of the rule above, that a name from a server cannot decide what this machine's
            // own file matches first. It is said per list rather than as one total, because a card that
            // reads "in effect" for a list that contributed nothing describes a table the run does not have.
            let admitted = reg.admits(&rows);
            match reg.with_added_rows(&rows) {
                Ok(next) => {
                    reg = next;
                    feed_lines.extend(admit_lists(&mut metas, &admitted));
                }
                Err(e) => {
                    let e = e.to_string();
                    feed_lines.push(Line {
                        t: 0.0,
                        kind: Kind::Fail,
                        text: t!(
                            "订阅规则与规则表冲突，已整体忽略：{e}",
                            "the subscribed rows clashed with the table and were dropped together: {e}"
                        ),
                    });
                }
            }
            // Reported as loaded or as dropped, either way: the panel's job is to say what the names
            // came from, and a card that hides a list that failed to merge is how an operator ends up
            // believing a subscription is working.
            metas
        } else {
            // Not merged this run. Read the cache anyway, so the panel can tell "never fetched" from
            // "fetched, and `use_feeds` is off" — the second one is a setting to find, the first is a
            // command to run, and only the card distinguishes them.
            crate::rules::feed::cached()
        };
        let reg = std::sync::Arc::new(reg);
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
            released: HashSet::new(),
            released_wfp: HashSet::new(),
            held_endpoints: HashSet::new(),
            sinkhole_closed: None,
            n: 0,
            spared_run: HashMap::new(),
            last_spared: HashMap::new(),
            lines: feed_lines,
            rows: Vec::new(),
            snap: None,
            feed_metas,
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
                if let Some(doms) = endpoints_for(&self.reg, v, self.cfg.sinkhole_quarantine) {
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
                self.cfg.mode,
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
            let mut spent_rows = 0usize;
            if retired && !added.is_empty() {
                // Persist immediately: a guard killed by Ctrl-C must still be undoable. Written back
                // rather than folded in: [`fold_row`] re-stamps the row it merges with, so an
                // image the ledger already holds under a *newer* claim would come out of this write
                // carrying this run's older one, and the release that newer application needs could
                // no longer find its record. [`recover_throttled`] unions the obligations and leaves
                // the newer claim alone, which is the whole of what this path wants.
                match recover_throttled(&added) {
                    Ok(rows) => {
                        adopt_rows(
                            &mut t.throttled,
                            &rows.iter().flatten().copied().collect::<Vec<_>>(),
                        );
                        // A refused row is one the process stopped owing while it was being written: a
                        // release restored the class, or the pid changed hands. The track keeps no copy,
                        // because the next flush would put the spent claim back on the ledger.
                        let before = t.throttled.len();
                        t.throttled.retain(|x| {
                            !added
                                .iter()
                                .zip(rows.iter())
                                .any(|(a, got)| got.is_none() && a.same_claim(x))
                        });
                        spent_rows = before - t.throttled.len();
                    }
                    Err(e) => ledger = Some(e.to_string()),
                }
            }
            // A soft limit is only in force while a row stands for it. Every row can be refused by the
            // recovery above — a CLI release finished between `apply` and the write-back — and marking
            // the track throttled then costs the run an action slot, shows the panel a lever with no
            // process behind it, and keeps the next window from re-acting on the image. A WFP action is
            // its own effect: its filters are installed whatever the throttle rows say.
            let stands = action_stands(want, &t.throttled);
            if !self.dry {
                if !stands {
                    t.applied = Action::None;
                } else if ok {
                    t.applied = want;
                }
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
            if spent_rows > 0 {
                self.say(
                    Kind::Release,
                    &t!(
                        "{name} 的 {spent_rows} 条软限速在记账前已被解除，账本没有复活它",
                        "{spent_rows} soft limit(s) on {name} were lifted before their rows were written, so the ledger did not bring them back"
                    ),
                );
            }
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
            let mut tail = if note.is_empty() {
                String::new()
            } else if ok {
                // A throttle that took on one pid of four is not a success: the
                // count that reaches state.json has to match what the line says.
                t!("  部分成功：{note}", "  partial: {note}")
            } else {
                t!("  失败：{note}", "  FAILED: {note}")
            };
            if !self.dry && !stands {
                // The line below says THROTTLE, so it has to say what the ledger answered about it.
                tail.push_str(&t!(
                    "  未生效：进程已不再受软限速",
                    "  did not stand: no soft limit is left on the process"
                ));
            }
            self.say(
                if !ok {
                    Kind::Fail
                } else if !self.dry && !stands {
                    Kind::Release
                } else if note.is_empty() {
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
            let (rel, ledger) = if self.dry {
                (throttle::Release::default(), Ok(()))
            } else {
                let (rel, ledger) = release_retire(&pids);
                let written = ledger.is_ok();
                freed.extend(rel.done.iter().copied().map(|d| (d, written)));
                (rel, ledger)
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
            let up = human_rate_opt(snap.nic_up_rate());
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
                            "hosts：已拒绝 {x}（原因见括号）",
                            "hosts: refused {x} (the reason is in parentheses)"
                        ),
                    );
                }
                for x in &r.released {
                    let d = x.clone();
                    self.say(
                        Kind::Sink,
                        &t!(
                            "hosts：{d} 是本版本保护的分发域名，早前写下的条目已撤下",
                            "hosts: {d} is a delivery name this build protects, so the entry written under it has been taken back out"
                        ),
                    );
                    self.sunk.remove(&d);
                    // `own_hosts` keeps the name on purpose: the ledger entry this run did not write but
                    // has just made untrue is retired by the flush, and a set that forgot the name would
                    // leave `state.json` reporting a sinkhole that is no longer in the file.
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
            // Only a confirmed restore (or an instance that exited) retires a record; the failed
            // pids keep theirs and this control stays offered. Both halves happen under the one
            // ledger hold, so no application can slip between the write and the prune.
            let (rel, wrote) = release_retire(&t.throttled);
            ledger = wrote;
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
    /// the button is for, and a rehearsal that leaves them behind has nothing to end it. A press that
    /// could not restore a priority class still keeps the filter half of itself: the sweep deleted
    /// those filters, and the row that stays to show the throttle also has to be the reason the next
    /// verdict does not install them again.
    pub fn release_all(&mut self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut wfp = false;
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
                    // Retire the endpoint records against the store, not against a list read before
                    // the sweep: a rule reinstalled while the engine was being walked came off with
                    // the older copy, and a row kept for it would sit as the owner of an address
                    // nothing cuts any more. A filter the engine refused to delete is still holding
                    // its row, which is why this runs whatever the delete count says.
                    match sweep_pins(g) {
                        Ok(s) => {
                            let retired = s.retired;
                            let kept = s.kept;
                            if retired > 0 {
                                out.push(t!(
                                    "{retired} 条端点记录随扫描清除",
                                    "{retired} endpoint record(s) retired with the sweep"
                                ));
                            }
                            if kept > 0 {
                                out.push(t!(
                                    "保留 {kept} 条仍在封断的端点记录",
                                    "kept {kept} endpoint record(s) whose rule is still installed"
                                ));
                            }
                            if !s.opaque.is_empty() {
                                let first = s.opaque[0].clone();
                                let m = s.opaque.len();
                                out.push(t!(
                                    "{m} 条端点规则读不回条件，端点记录全部保留（如 {first}）",
                                    "{m} endpoint rule(s) could not be read back, so every endpoint record stayed (for example {first})"
                                ));
                            }
                        }
                        // The filters are gone and the rows are not, which is a ledger that reports
                        // blocks nobody installed: say so instead of letting the next window rewrite
                        // the same answer.
                        Err(e) => {
                            let why = e.to_string();
                            out.push(t!(
                                "端点记录未能清理：{why}",
                                "the endpoint records could not be pruned: {why}"
                            ))
                        }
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
        // back.
        let tracked: Vec<throttle::Target> = self
            .tracks
            .values()
            .flat_map(|t| t.throttled.clone())
            .collect();
        let (saved, saved_blocked) = load_state();
        // Images the ledger still names as blocked, folded the way a track key is. Their filters went
        // with the sweep's whoever installed them, and an engine that never tracked the image has no
        // row to hold the release in — this list is the only thing that says so.
        let on_disk: HashSet<String> = saved_blocked.iter().map(|i| i.to_lowercase()).collect();
        let pairs = release_sweep(&tracked, &saved);
        if !pairs.is_empty() {
            // Only the finished instances leave the shared ledger; a live pid we could not restore
            // keeps its record so the next sweep — or `unblock-all` after a restart — still knows
            // what its priority was. The prune runs inside the same hold as the writes.
            let (rel, ledger) = release_retire(&pairs);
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
        let mut owed: usize = 0;
        for (image, t) in self.tracks.iter_mut() {
            let blocked = t.applied.needs_wfp() || on_disk.contains(image.as_str());
            let Some((applied, half)) = restore_outcome(wfp, blocked, !t.throttled.is_empty())
            else {
                continue;
            };
            t.applied = applied;
            if half {
                // The filters came off and one process did not, which is the same half-release
                // `release_image` holds. Without it the next Block verdict installs the filters this
                // button just removed, and the restore lasts as long as it takes to blink.
                self.released_wfp.insert(image.clone());
                owed += 1;
            }
            t.calm = self.cfg.release_windows;
            // Whatever came fully off goes on hold, or the next window scores the same image the
            // same way and puts back what this button was pressed to remove.
            if t.applied == Action::None {
                lifted.push(image.clone());
            }
        }
        // A held row can only ask for what is still installed, so a release that could not restore a
        // throttle has to be said out loud: the button did remove the block, and the process is still
        // sitting at IDLE with its undo on the ledger.
        let mut rest: usize = 0;
        if wfp {
            for image in &on_disk {
                if !self.tracks.contains_key(image.as_str()) && self.released.insert(image.clone())
                {
                    rest += 1;
                }
            }
        }
        let held_back = lifted.len() + rest;
        self.released.extend(lifted);
        if held_back > 0 {
            out.push(t!(
                "{held_back} 个镜像在本模式内保持已恢复",
                "{held_back} image(s) stay released for this mode"
            ));
        }
        if owed > 0 {
            out.push(t!(
                "{owed} 个镜像保持封断已解除，但其软限速仍未还原",
                "{owed} image(s) stay unblocked with a soft limit still owed"
            ));
        }
        // A filter sweep removes every filter this program owns, whichever process installed it,
        // so the images recorded on disk are ours to clear too — leaving them there would report a
        // block that no longer exists. The endpoint rows were settled beside the sweep itself, in
        // [`sweep_pins`], against the rules the engine still holds rather than against a snapshot of
        // the ledger: a rule reinstalled during the sweep came off with the older copy, and a rule
        // installed after it is read back here and keeps its row.
        if wfp {
            self.own_images.extend(saved_blocked);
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
            nic_up_measured: snap.map(|s| s.nic_up_measured).unwrap_or(false),
            nic_down: snap.map(|s| s.nic_down).unwrap_or(0.0),
            tcp_up_total: snap.map(|s| s.tcp_up_total).unwrap_or(0.0),
            unattributed_up: snap.and_then(|s| s.unattributed_up),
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
            feeds: self.feed_metas.clone(),
            feeds_on: self.cfg.use_feeds,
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
            // `block --domain` owns those, and a release settles them beside the sweep it came from
            // (see [`sweep_pins`]) rather than carrying a claim through to this flush.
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
        // `own_pids` is what an earlier release settled without being able to write: a row it entitles
        // us to delete, and nothing else belongs to this run's releases. Our own live rows are a
        // different question and are folded in below, so a CLI throttle recorded after our last window
        // is neither dropped between our read and our write nor silently re-stamped.
        let claims = self.own_pids.clone();
        let images = &self.own_images;
        let hosts = &self.own_hosts;
        let r = with_state(|st| {
            // A claim only entitles this run to delete the row its release finished. If the process is
            // throttled again — by us or by another writer holding the same class — the row is a live
            // undo, not the tail of our old one.
            st.throttled
                .retain(|t| !claims.iter().any(|c| c.retires(t)));
            // Then this run's rows are layered on, not pasted over: a row the file holds under a claim
            // this run never wrote describes an application somebody else made after our last read,
            // and a flush that replaced it outright left that throttle with no owner.
            st.throttled = fold_rows(&st.throttled, &ours.throttled);
            st.throttled
                .dedup_by(|a, b| a.pid == b.pid && a.created == b.created);
            merge_keys(&mut st.blocked, &ours.blocked, images);
            merge_keys(&mut st.hosts, &ours.hosts, hosts);
        });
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

/// Say what each subscribed list actually contributed to the table this run, and set the flag the panel
/// renders as "in effect".
///
/// Split out of the merge because it is the half that can be tested without a sampler, an elevated engine
/// or a cache directory: given the rows the registry took and the lists those rows came from, it decides
/// which list may claim to be loaded. `merged` used to be set for every list that reached this branch,
/// which was true while the feeds were merged ahead of the operator's file and stopped being true the
/// moment they went behind it — a list whose only row answered to a local rule's id entered nothing, and
/// the same run could report it in effect with the cached counts beside it. Which rows came from which list is
/// [`crate::rules::feed::Meta::rows_from`], so a status line asking the same question is answered by the same
/// rule rather than by a second copy of it that drifts the first time admission changes.
fn admit_lists(
    metas: &mut [crate::rules::feed::Meta],
    admitted: &[&crate::rules::Rule],
) -> Vec<Line> {
    let mut out = Vec::new();
    for m in metas.iter_mut() {
        let took = m.rows_from(admitted);
        let left: Vec<String> = m
            .ids
            .iter()
            .filter(|i| !took.iter().any(|r| &r.id == *i))
            .cloned()
            .collect();
        m.merged = !took.is_empty();
        let n = took.len();
        let e: usize = took.iter().map(|r| r.domains.len()).sum();
        let a = m.shown();
        let age = m.shown_age();
        let (kind, text) = if left.is_empty() {
            (
                Kind::Info,
                t!(
                    "订阅生效：{a}，{n} 条规则 / {e} 个端点，{age}（只给名字与出处，进程匹配已去掉，处置仍看本地规则）",
                    "feed in effect: {a}, {n} rule(s) / {e} endpoint(s), {age} (names and attribution only; \
                     its process matchers were dropped, enforcement stays local)"
                ),
            )
        } else {
            // Named rather than counted: the fix is to rename one of the two rules, and that needs the id,
            // not the number of rows that lost to it.
            let d = win::trunc(&left.join(", "), 80);
            let l = left.len();
            if took.is_empty() {
                (
                    Kind::Fail,
                    t!(
                        "订阅未生效：{a} 的 {l} 条规则与本地规则同名，一条都没有并入：{d}",
                        "{a} merged nothing: its {l} row(s) answer to a local rule's id: {d}"
                    ),
                )
            } else {
                (
                    Kind::Info,
                    t!(
                        "订阅部分生效：{a}，并入 {n} 条规则 / {e} 个端点，另有 {l} 条与本地同名未采纳：{d}",
                        "{a} merged part of itself: {n} rule(s) / {e} endpoint(s) in, {l} row(s) left out \
                         for answering to a local rule's id: {d}"
                    ),
                )
            }
        };
        out.push(Line { t: 0.0, kind, text });
    }
    out
}

/// Whether a live datagram cut earns the step up to a full block.
///
/// The cut already closed the UDP path, so anything still moving on that endpoint has to be TCP, and
/// one loud window is genuine evidence. It is still only one window: a block is the irreversible
/// action, so the escalation answers to the same persistence the judge requires before it will block
/// on its own. Without that, a process with no history could be blocked by the single window the cut
/// happened to produce — a different, stricter policy depending on which branch of the ladder it
/// climbed.
///
/// The state of the enforcement ledger, not this window's verdict, is what says a cut is in place.
/// Reading the verdict instead made the branch unreachable: a cut works, so the next window's residual
/// is quiet, so `udp_heavy` is false, so the judge stops offering `CutUdp` and asks for a throttle —
/// the process that is uploading on TCP *because* the cut held was the one the escalation could no
/// longer see. `cut_already` is the fact; `act` was only ever a report about the same fact.
fn earns_block(
    cut_already: bool,
    mode: Mode,
    tcp_still_loud: bool,
    named: bool,
    tier: Tier,
    tcp_streak: u32,
) -> bool {
    cut_already
        // `decide` clamps a cut below hard-block mode, so an escalation has to answer to the same
        // ceiling: `--mode soft-limit` means nothing in the run may break the process.
        && mode == Mode::HardBlock
        && tcp_still_loud
        && named
        && tier == Tier::HardBlock
        && tcp_streak >= crate::score::BLOCK_TCP_WINDOWS
}

/// The endpoints that go with the family a verdict blames. Gated on the same evidence bar as
/// an action, because a sinkhole is the harsher lever: it affects every process on the machine
/// and survives the run. A quarantined family waits for `sinkhole_quarantine` on top of that bar —
/// an unconfirmed name is not the same claim as a confirmed one, and hard-block mode alone does not
/// upgrade a guess into a fact.
///
/// `v.rule` is the id of the *process* row the judge matched, so a row that names only endpoints — a
/// built-in vendor family with no executable, or any subscribed list, which [`crate::rules::feed`]
/// strips of matchers before it reaches the table — never appears here. Its endpoints are still real
/// and still listed in `status`, and cutting them stays an act the operator names: one endpoint with
/// `block --domain <name>`, or the whole family once those names are written into the local rule file,
/// which is the layer this lookup is allowed to act on. Feeding a fetched domain list straight into the
/// sinkhole would be exactly the authority this layer refuses, and it would be machine-wide for every
/// process at once.
///
/// Free function on purpose — it is called from inside the verdict loop, where the judge's mutable
/// borrow is still live and a `&self` method would overlap it.
fn endpoints_for<'r>(
    reg: &'r Registry,
    v: &crate::score::Verdict,
    quarantine: bool,
) -> Option<&'r [String]> {
    if v.level < Level::Suspect {
        return None;
    }
    let id = v.rule.as_deref()?;
    reg.find(id)
        .filter(|r| r.conf == crate::rules::Conf::Verified || quarantine)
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

/// What "Restore all" leaves on one image's row: `(applied, keep-the-WFP-half-released)`, or `None`
/// when the row has to keep saying what it said before.
///
/// `blocked` is answered from the ledger as well as from the track, because the sweep deletes every
/// filter this program owns whoever installed it: an image another run blocked has no row here, and
/// nothing else would tell the next window that its filters are gone and the operator asked for them
/// to stay gone. A soft limit the OS refused to give back is the reason the WFP half has to be held
/// apart from the image: the row still shows the lever that is really installed, so the next release
/// press can reach it, while the verdict that is still standing must not buy the block back.
fn restore_outcome(wfp_gone: bool, blocked: bool, left_throttled: bool) -> Option<(Action, bool)> {
    if !wfp_gone && blocked {
        // Still blocked in the engine: the row has to keep saying so.
        return None;
    }
    let applied = if left_throttled {
        Action::Throttle
    } else {
        Action::None
    };
    Some((applied, blocked && left_throttled))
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
                // One application, in the order the ledger needs: journal, write, finalise. The
                // ordering lives in [`soften`] because the command line has to keep it too, and a
                // batch that writes every pid first and records afterwards only has an undo for a run
                // that survives its own loop.
                match soften(live) {
                    Soften::Applied(t) => done.push(t),
                    Soften::Unrecorded(e) => errs.push(format!(
                        "{}: its original class could not be recorded, so it was left alone: {e}",
                        live.pid
                    )),
                    Soften::Refused { write, undo } => errs.push(match undo {
                        None => write,
                        Some(re) => format!(
                            "{}: {write} (and its ledger row could not be put back: {re})",
                            live.pid
                        ),
                    }),
                    Soften::Restored { write, undo } => errs.push(match undo {
                        None => format!(
                            "{}: state write failed, so its priority was put back: {write}",
                            live.pid
                        ),
                        Some(re) => format!(
                            "{}: state write failed, so its priority was put back: {write} (and its spent record could not be cleared: {re})",
                            live.pid
                        ),
                    }),
                    // Not a success: the throttle this window asked for is not in force, whatever the
                    // write achieved before the release read it. The refusal can be a class put back or
                    // an instance that is no longer there, and this arm cannot tell which.
                    Soften::Released(why) => errs.push(format!(
                        "{}: {why}, and the ledger found no restore owed for it",
                        live.pid
                    )),
                    Soften::Stranded {
                        row,
                        restore,
                        recorded,
                        ..
                    } => {
                        // `restore` describes the write that refused, not where the class ended: a
                        // rollback can put the class back and still refuse over a power hint that will
                        // not clear. Say what the process actually is, and let the row name the class it
                        // holds for it, rather than claiming an IDLE that was already lifted.
                        let at = throttle::priority(live.pid);
                        let where_ = match at {
                            Some(v) if v == row.priority => {
                                format!("its class is back at {v:#06x} and only the power hint is stuck")
                            }
                            Some(v) => format!("its class is still {v:#06x}"),
                            None => "its class no longer reads back".to_string(),
                        };
                        // Only a record the ledger was read to still hold may be offered as the way
                        // back. An unreadable file cannot promise the row is there, and an operator who
                        // runs the undo command on that promise finds nothing to release.
                        let undo = if recorded {
                            format!(
                                "its original class is recorded, so `throttle --off --pid {}` restores it",
                                live.pid
                            )
                        } else {
                            // `status`, not `throttle`: a bare `throttle --pid` *applies* a limit, and an
                            // operator checking whether one stands must not be handed a write.
                            format!(
                                "whether its original class is still recorded is unknown, so read \
                                 `status` (and state.json, which this run could not) before running \
                                 `throttle --off --pid {}`",
                                live.pid
                            )
                        };
                        errs.push(format!(
                            "{}: state write failed ({restore}) — {where_}; {undo}",
                            live.pid
                        ));
                        done.push(row);
                    }
                    Soften::Untracked { row, restore } => {
                        // The one shape no release reading the file can reach: something this call wrote
                        // is on the process and nothing on disk names it. The row still goes onto the
                        // track, because the alternative is worse twice over: the next flush folds it
                        // back into the ledger, and a round that re-judged the process first would
                        // journal the IDLE this call left behind as its *original* class, which is an
                        // undo that restores nothing.
                        //
                        // Say which lever is standing, the way `Stranded` does. A row saved against a
                        // process already at IDLE carries the hint and nothing else, and an operator
                        // told to restore a class the process is not missing would raise a limit nobody
                        // set while the hint stays on.
                        let pid = row.pid;
                        // The lever is named from the same reading as the description, because the two
                        // are one answer: `--force-power` clears a hint only off a process it can show is
                        // free of IDLE, so a pid still idling gets the hand restore instead and an
                        // unreadable one gets neither command.
                        let (where_, lever) = match throttle::priority(pid) {
                            Some(v) if v != throttle::IDLE_CLASS => (
                                format!(
                                    "its class is back at {v:#06x}, so what is unrecorded is a power hint"
                                ),
                                format!("`throttle --off --pid {pid} --force-power` clears it"),
                            ),
                            Some(v) => (
                                format!("it is at {v:#06x}"),
                                format!(
                                    "`throttle --off --pid {pid}` cannot name a class it never recorded, \
                                     so restore {:#06x} by hand",
                                    row.priority
                                ),
                            ),
                            None => (
                                "its class no longer reads back".to_string(),
                                "look at the process before restoring anything".to_string(),
                            ),
                        };
                        errs.push(format!(
                            "{pid}: {where_} with no record on disk ({restore}); its class before this call was \
                             {:#06x}, kept in this run's memory and offered to the ledger again on the next \
                             flush — if that keeps failing, {lever}",
                            row.priority
                        ));
                        done.push(row);
                    }
                }
            }
            (!done.is_empty() || errs.is_empty(), errs.join("; "), done)
        }
        Action::None => (true, String::new(), throttled.to_vec()),
    }
}

/// How one application of the soft tier ended, in the terms its caller has to report.
#[derive(Debug)]
pub enum Soften {
    /// IDLE is set and the row that undoes it is on disk. The row is the ledger's own, which is not
    /// always the one this call wrote: a second application that landed in between owns the record,
    /// and its contents are the union of both obligations.
    Applied(throttle::Target),
    /// The journal refused, so the process was never touched.
    Unrecorded(String),
    /// The write refused. `undo` is the further failure of taking the journal back out.
    Refused { write: String, undo: Option<String> },
    /// The write landed, its row could not be finalised, and the class was put back. `undo` is the
    /// further failure of taking the journal row out with it, which leaves a spent record on disk.
    Restored { write: String, undo: Option<String> },
    /// The ledger no longer owes a row for this throttle: the write landed and a release spent this
    /// run's journal entry before it could be finalised, the instance the row named is not standing on
    /// the number any more, or the entry was already gone when the hold was taken and nothing was
    /// written at all. Either way the limit is off and nothing is left to record. Not a success to
    /// report: the throttle the caller asked for is not in force, and counting the pid as softened is a
    /// claim about a record somebody else already paid off.
    Released(String),
    /// The write landed, its row could not be finalised, and the class is still IDLE. `row` is what the
    /// ledger holds; `settled` is the row to write back — the class the record saved, with the levers
    /// this call actually landed — for a caller that wants to try again.
    Stranded {
        row: throttle::Target,
        settled: throttle::Target,
        restore: String,
        /// Whether the ledger is known to still hold the row this call wrote back. `false` is the
        /// answer of an unreadable state file: the class was left where the failed write put it, and no
        /// reading can say whether a release spent the record in between. A caller that tells the
        /// operator to spend it is making a claim this call cannot support.
        recorded: bool,
    },
    /// The write landed and no record of it survives anywhere: the row under it was spent, and the
    /// ledger refused the one this call wrote back. `row` is that record, for a caller that wants to
    /// retry the write. Nothing here can undo it — a release restores a class it can name, and this one
    /// is named nowhere — so the report has to say restore by hand.
    Untracked {
        row: throttle::Target,
        restore: String,
    },
}

/// Whether a set of ledger rows still answers for this instance with this attempt's own claim.
///
/// The question a rollback has to ask before it writes: a row re-stamped by a second application is that
/// run's undo record, and writing the class this attempt saved would raise the process the other one
/// just lowered. An unstamped row answers for no claim — it is what an older build left behind, and
/// reading it as this attempt's own would let a rollback overwrite a record it never wrote.
fn claim_holds(rows: &[throttle::Target], t: &throttle::Target) -> bool {
    rows.iter()
        .any(|x| x.claim != 0 && x.same_claim(t) && x.claim == t.claim)
}

/// Run `f` on the ledger's snapshot with its sidecar claimed, writing none of its rows.
///
/// Exists for the process-write sequences that must not interleave with a release: an application of
/// the soft limit and a release of it. A release retires rows under this same claim, so holding it
/// across the write means no release can spend a journal entry in the middle of the write that entry
/// describes. The snapshot comes with it because a write has one question to ask of the file first —
/// whether the row that would record it still stands — and asking it outside the hold is asking about
/// an interval a release could spend the whole record in. Nothing in `f` may write the ledger itself:
/// the sidecar is not reentrant, and a nested [`with_state`] would wait out its own holder.
fn with_ledger_held<T>(f: impl FnOnce(&StateFile) -> T) -> anyhow::Result<T> {
    peek_state(f)
}

/// Whether this attempt still owns the journal row that covers its process write.
fn row_stands(rows: &[throttle::Target], pending: &throttle::Target) -> bool {
    claim_holds(rows, pending)
}

/// Whether the ledger let a rollback write, and whether it was this call's write to make.
enum Rollback {
    /// The row still carries this call's claim, so the process was put back: `Err` is the write
    /// refusing, not the ownership question failing.
    Held(anyhow::Result<throttle::Target>),
    /// The ledger answered, and the row under that pid is not this call's — a newer application folded
    /// its claim onto the instance, or a release spent the row. Nothing was written.
    Moved,
    /// The ledger would not open, which is not an answer either way. A file this call cannot read
    /// cannot show that the row under the pid is the one it journaled, and rolling back on that reading
    /// lifts a limit somebody else recorded.
    Unreadable(anyhow::Error),
}

/// [`throttle::set`] raising a process back to the class the journal saved, with the ownership question
/// asked under the same claim as the write.
///
/// The read and the write share one sidecar hold because a rollback is the one process write this file
/// makes on a *judgement* rather than on an instruction: between a reading of the ledger and the write
/// it authorizes, another application can stamp its claim on this instance, and the class this call
/// saved is then somebody else's limit. The release path needs no part of the answer — it retires rows
/// under its own claim and holds this same sidecar to do it.
fn rollback_held(pending: &throttle::Target, rollback: throttle::Target) -> Rollback {
    match peek_state(|st| {
        claim_holds(&st.throttled, pending).then(|| throttle::set(rollback, false))
    }) {
        Err(e) => Rollback::Unreadable(e),
        Ok(None) => Rollback::Moved,
        Ok(Some(r)) => Rollback::Held(r),
    }
}

/// Every row refused, none of them touched.
///
/// The shape a release reports when it never started: the caller retires rows from `done`, so a row
/// that appears there while the process still holds a limit is a lost record of a live throttle.
fn refused_all(rows: &[throttle::Target], why: &str) -> throttle::Release {
    throttle::Release {
        done: Vec::new(),
        failed: rows.iter().map(|t| (*t, why.to_string())).collect(),
    }
}

/// [`throttle::release_all`] and the retirement of what it finished, in one ledger transaction.
///
/// A release is three steps — read the rows, write the processes, retire the finished records — and the
/// last two used to be separate transactions with the first one before them. Both gaps cost something.
/// A row read *before* the sidecar was claimed can be stale by an application that landed in between:
/// the ledger's row for that instance now carries the newer claim and the older run's class folded into
/// it, so writing from the caller's copy puts the process back to a class the newer act never saved and
/// then deletes the record that newer act needs to undo itself. And a retirement that runs *after* the
/// writes, in its own transaction, lets `soften` claim the instance between the two — the class this
/// sweep lifted is set again, and the sweep's own `forget_throttled` then retires the row that journal
/// entry was written against, leaving a throttle at IDLE with nothing on disk naming it.
///
/// So the rows are reconciled against the ledger's current claim, the sweep runs, and the finished rows
/// are pruned — all under one hold. A row whose claim has moved is refused rather than written: leaving
/// a limit standing is recoverable, undoing somebody else's is not.
pub(crate) fn release_retire(rows: &[throttle::Target]) -> (throttle::Release, anyhow::Result<()>) {
    if rows.is_empty() {
        return (throttle::Release::default(), Ok(()));
    }
    // The `Release` cannot travel out of a transaction whose write may fail, so it is left in this slot
    // and read back whichever way the write went: a refused write still means the processes were put
    // back, and a caller that reported every row as untouched would re-throttle what it just released.
    let mut rel = throttle::Release::default();
    let mut ran = false;
    let wrote = with_state(|st| {
        let (owed, moved) = reconcile(st.throttled.as_slice(), rows);
        let mut out = throttle::release_all(&owed);
        for (t, why) in moved {
            out.failed.push((t, why));
        }
        // The live readings belong here rather than in the caller: outside this hold they answer about a
        // process that may change hands, or get re-throttled, between the question and the prune. Their
        // cost is the window this holds the sidecar open for — one handle per released pid, on top of the
        // sweep itself — which is the price of retiring a row in the transaction that wrote it. A legacy
        // file naming dozens of pids is where that shows, and a concurrent writer that loses its
        // five-second deadline gets a refused ledger it can retry, not a record spent twice.
        let probe: Vec<(throttle::Target, procs::Stamp, Option<u32>)> = out
            .done
            .iter()
            .map(|d| (*d, procs::stamp(d.pid), throttle::priority(d.pid)))
            .collect();
        st.throttled.retain(|t| row_survives(t, &probe));
        ran = true;
        rel = out;
    });
    match wrote {
        Ok(()) => (rel, Ok(())),
        Err(e) if !ran => (refused_all(rows, &e.to_string()), Err(e)),
        Err(e) => (rel, Err(e)),
    }
}

/// Which of the rows a release was asked for it may act on, and which it has to hand back refused —
/// `(what to write, (the row, why it was skipped))`.
///
/// A row the ledger still holds is answered by *the ledger's* copy: [`merge_record`] keeps the earliest
/// class it can prove and unions the two acts' levers, so the file's row is the one that says what to put
/// back. Where its claim is somebody else's, the caller's row is dropped — that newer application owns
/// the obligation now, and its own release restores the class in the folded record. A row the file does
/// not hold at all stays with the caller: it is the shape of a journal entry whose write refused, and the
/// throttle it describes is real and has no other undo.
///
/// One ledger row answers for one release: an old file can hold two unstamped rows on one pid, and
/// handing the first to both would restore that process twice and print the same pid in the released
/// count twice over. The second is refused instead, which leaves its limit standing rather than
/// reporting a debt as paid from a record somebody else already spent.
fn reconcile(
    disk: &[throttle::Target],
    rows: &[throttle::Target],
) -> (Vec<throttle::Target>, Vec<(throttle::Target, String)>) {
    let mut owed = Vec::with_capacity(rows.len());
    let mut moved = Vec::new();
    let mut spent = vec![false; disk.len()];
    for r in rows {
        let hit = disk.iter().enumerate().find(|(_, x)| x.same_claim(r));
        match hit {
            Some((i, d)) if !spent[i] && (d.claim == 0 || r.claim == 0 || d.claim == r.claim) => {
                spent[i] = true;
                owed.push(*d)
            }
            Some((i, _)) if spent[i] => moved.push((
                *r,
                "another row in this sweep was answered from that record".to_string(),
            )),
            Some(_) => moved.push((
                *r,
                "its row on the ledger carries a newer application's claim".to_string(),
            )),
            None => owed.push(*r),
        }
    }
    (owed, moved)
}

/// Which rows a Restore-all sweep releases: every instance either side names, answered by the ledger's
/// own row wherever the file holds one.
///
/// The tracked rows come first because they are the visible ones, then anything on disk this engine
/// never saw. Instance, not number: a track holding the process that took our pid over must not swallow
/// the ledger row for the instance that exited, or its class stays at IDLE. Where both sides name the
/// same instance, the file's row is the one to hand over — a CLI throttle that landed after this
/// engine's writes a newer claim onto it, and [`reconcile`] answers a release from the ledger's current
/// claim. Presenting the track's older one gets it refused as somebody else's record, which is a
/// refusal Restore all would repeat on every press while the process stayed at IDLE until a release came
/// out of the newer claim's own shell.
fn release_sweep(tracked: &[throttle::Target], disk: &[throttle::Target]) -> Vec<throttle::Target> {
    let mut pairs = tracked.to_vec();
    for t in disk {
        match pairs.iter_mut().find(|p| p.same_claim(t)) {
            // An unstamped row cannot be released at all — `throttle::set` refuses to restore a class
            // it cannot tie to an instance — so a legacy row on disk does not displace the stamped row
            // this run is holding.
            Some(p) => {
                if t.created != 0 || p.created == 0 {
                    *p = *t;
                }
            }
            None => pairs.push(*t),
        }
    }
    pairs.sort_by_key(|t| (t.pid, t.created));
    pairs
}

/// [`throttle::clear_power_only`] with the ledger claimed, and its row retired in the same hold.
///
/// The same reason as the sweep above, plus one of its own: this is the release the caller does *not*
/// write the ledger against afterwards, because it is a single blind row rather than a sweep. Clearing
/// the hint and leaving the record means the next `throttle --off` pays the same debt a second time.
pub(crate) fn clear_power_held(t: throttle::Target) -> anyhow::Result<()> {
    // Whether the process write landed is needed whichever way the ledger write goes: a cleared hint
    // with an unwritten row is a different report from a hint the OS refused.
    let mut cleared: Option<anyhow::Result<()>> = None;
    let wrote = with_state(|st| {
        let out = if st
            .throttled
            .iter()
            .any(|row| row.same_claim(&t) && !t.retires_by_record(row))
        {
            Err(anyhow::anyhow!(
                "pid {}: its ledger row changed before the power throttle could be cleared",
                t.pid
            ))
        } else {
            throttle::clear_power_only(t)
        };
        if out.is_ok() {
            // A legacy blind row has no saved class to check after the clear. The successful
            // power write settles that exact record.
            st.throttled.retain(|row| !t.retires_by_record(row));
        }
        cleared = Some(out);
    });
    match (wrote, cleared) {
        (Ok(()), Some(out)) => out,
        (Ok(()), None) => Err(anyhow::anyhow!(
            "the ledger transaction ended without reaching the process"
        )),
        // The hint is off the process and the row survives, which is the safe half: the next release
        // finds the record, re-reads a class that is already back, and retires it then.
        (Err(e), Some(Ok(()))) => Err(anyhow::anyhow!(
            "the power throttle was cleared, but the ledger was not written: {e:#}"
        )),
        (Err(e), Some(Err(inner))) => Err(anyhow::anyhow!(
            "{inner:#} (and the ledger was not written either: {e:#})"
        )),
        (Err(e), None) => Err(e),
    }
}

/// The row a retry writes back for a throttle whose finalise refused.
///
/// Not [`settle_row`]'s class: that is the reading taken *after* the write, so a second application onto
/// an already-throttled instance would record "restore to IDLE" — an undo that leaves the process
/// soft-limited and reports itself spent. The class to hand back is the one the journal saved.
fn restorable_row(pending: &throttle::Target, settled: &throttle::Target) -> throttle::Target {
    throttle::Target {
        priority: pending.priority,
        ..*settled
    }
}

/// Report a throttle whose write landed while the ledger stopped answering for it.
///
/// Three endings, and the file cannot tell them apart on its own. A row that appeared in the interval
/// covers this instance: the throttle is in force and a record of it exists, only it belongs to a newer
/// application, which is [`Soften::Applied`] with that row. An empty ledger says either that a release
/// put the class back (nothing owed) or that our write landed *after* it did, which leaves a process at
/// IDLE with no undo — and the process is the only witness, so it is read.
fn uncovered(pending: &throttle::Target, settled: &throttle::Target, why: &str) -> Soften {
    // The fold is offered again rather than the row merely read: [`finalise_row`] unions this write's
    // obligations into whatever the ledger holds now and leaves the newer claim on it, so a lever this
    // call landed cannot be missing from the record the next release goes by.
    if let Ok(Some(row)) =
        finalise_throttled(std::slice::from_ref(settled)).map(|mut rows| rows.pop().flatten())
    {
        return Soften::Applied(row);
    }
    if !owed_anywhere(throttle::priority(pending.pid), pending, settled) {
        return Soften::Released(why.to_string());
    }
    match recover_throttled(std::slice::from_ref(settled)) {
        // Written back, so a release can find it again: this is the one case where appending a missing
        // row is right, because the row is not a spent claim being resurrected but a live throttle that
        // never got recorded.
        Ok(rows) => match rows.into_iter().next().flatten() {
            Some(row) => Soften::Applied(row),
            // The reading above was taken before the sidecar was claimed, and the write answers to the
            // process as it stands inside the hold: a release that landed in the interval put the class
            // back, so the ledger refused the row and the throttle really is spent. Reporting it applied
            // is what brought a freed limit back from the dead.
            None => Soften::Released(why.to_string()),
        },
        Err(e) => Soften::Untracked {
            row: *settled,
            restore: e.to_string(),
        },
    }
}

/// Whether this call left anything a later release has to undo.
///
/// The class is what can be asked of the process, and the answer has to weigh what a row costs. A hint
/// this call landed is not by itself an obligation: a release that raised the class and retired its row
/// cleared the hint on the way out, because [`throttle::set`] refuses to retire a row whose lever is
/// still standing, and a row written back over that would claim a hint the process does not have. Such
/// a row can never be released — the OS refuses a request with nothing to undo — so the ledger would go
/// on calling the instance throttled and this run would stop applying anything to it.
fn owed_anywhere(
    read: Option<u32>,
    pending: &throttle::Target,
    settled: &throttle::Target,
) -> bool {
    match read {
        // The class this call wrote is off the process, so whatever the window cost, the throttle the
        // caller asked for is not in force and no undo is owed for it.
        Some(v) if v != throttle::IDLE_CLASS => false,
        // Still at IDLE. A process the journal found elsewhere is standing there because of a write
        // like this one, and a hint is owed its row only while the class it came with is: an IDLE this
        // call found already in place is somebody else's, and restoring it would undo nothing.
        Some(_) => pending.priority != throttle::IDLE_CLASS || settled.power,
        // Nothing readable, so nothing to weigh: an unrecorded IDLE is the worse of the two mistakes.
        None => true,
    }
}

/// Whether this window's action still has an effect on the process once its rows were recovered.
///
/// A soft limit exists on the ledger: every row can be refused by [`recover_throttled`] because a
/// release spent it while this window was writing, and a track marked throttled with no row behind it
/// spends an action slot, shows the panel a lever nothing can undo, and stops the next window from
/// acting on the image again. A WFP action is its own effect — its filters were installed whatever the
/// throttle rows answered — so it keeps its state either way.
fn action_stands(want: Action, rows: &[throttle::Target]) -> bool {
    !matches!(want, Action::Throttle) || !rows.is_empty()
}

/// Soft-limit one instance: journal the undo, apply the change, finalise the row.
///
/// The sequence is the reason this is a function rather than three calls. `live` is a reading taken
/// from the process on the same handle that will be written through (and, for the engine, already
/// checked against the sample that scored it); this call stamps it with its own claim, so the journal,
/// the returned row and any later release name the same act.
///
/// Every step is ordered against what a run that dies at that step would leave behind. Recording after
/// the write only covered a process that lived long enough to record: a CLI killed mid-batch left
/// several pids at IDLE whose original class existed nowhere on disk, and a release cannot restore a
/// class it cannot name. So the class goes down first — as the worst case this call may leave, which
/// is why the journal claims the power lever before it is asked for. Then the write, under the same
/// hold and only while the journaled row still stands ([`row_stands`]), because a record a release has
/// retired leaves nothing for this write to be recorded in. Then the refresh
/// to what actually landed, and if that refresh cannot be written the process is put back rather than
/// held down by a record this run cannot finish. Lifting it is somebody else's job once the ledger has
/// moved to a newer claim, and where no record of this write survives at all the answer says so, because
/// a report that promises a release with nothing to read is worse than one that admits the mess.
pub fn soften(live: throttle::Target) -> Soften {
    let live = throttle::Target {
        claim: crate::win::new_claim(),
        ..live
    };
    let journal = throttle::Target {
        power: true,
        ..live
    };
    let (pending, prior) = match journal_throttled(&journal) {
        Ok(row) => row,
        Err(e) => return Soften::Unrecorded(e.to_string()),
    };
    // Every process write this call makes happens with the ledger claimed, because a release takes the
    // same claim to retire a row. A release that landed between this call's priority write and its
    // power write would put the class back, clear the hint the journal said it owned, retire the row —
    // and then take the hint this call sets afterwards: a lever on the process with no record anywhere,
    // and a class that reads back at its own value, which is exactly the reading that says the throttle
    // was spent.
    //
    // The same question is asked of the row before the handle is opened, under that same claim: the
    // journal entry can be retired between the journal and this hold, and a write that lands on an
    // instance the file no longer names has no record to be written into. For a process this call
    // found already idling — the shape of a node client running at low priority — the class reads back
    // exactly as the retired row saved it, so every later check answers "nothing is owed" while the
    // power request this call set stays on the process forever.
    let written = match with_ledger_held(|st| {
        if row_stands(&st.throttled, &pending) {
            Ok(throttle::set(live, true))
        } else if st.throttled.iter().any(|row| row.same_claim(&pending)) {
            Err(Soften::Refused {
                write: "its journal row belongs to a different claim, so no process was touched"
                    .to_string(),
                undo: None,
            })
        } else {
            Err(Soften::Released(
                "its journal row was retired before the write was attempted, so no process was touched"
                    .to_string(),
            ))
        }
    }) {
        Ok(Ok(result)) => result,
        Ok(Err(outcome)) => return outcome,
        // The sidecar never opened, so nothing in this call reached a process. The journal comes back
        // out the same way a write that never landed takes it back.
        Err(e) => Err(anyhow::anyhow!(
            "the ledger would not be claimed for the write, so no process was touched: {e}"
        )),
    };
    match written {
        Ok(t) => {
            let settled = settle_row(&t, prior);
            let restorable = restorable_row(&pending, &settled);
            // The row goes back only while the ledger still answers for this instance with this
            // call's claim. A release that spent the journal row mid-write has already put the class
            // back, and recreating it would leave an undo on disk for a throttle nobody is holding.
            match finalise_throttled(std::slice::from_ref(&settled))
                .map(|mut rows| rows.pop().flatten())
            {
                Ok(Some(row)) => Soften::Applied(row),
                Ok(None) => uncovered(
                    &pending,
                    &restorable,
                    "its record was spent by a release while the write was in flight",
                ),
                // Three answers, and only the write-bearing one authorizes touching the process. The
                // ownership question is asked under the same claim as the rollback it authorizes: a
                // reading released before the write leaves a window in which a newer application stamps
                // this instance, and the class this call would then put back is that run's limit. A row
                // that moved is that run's undo, and a file this call cannot read says nothing about
                // whose row stands under the pid — the delete afterwards fails for the same reason the
                // write did, leaving a spent row as the only note about a throttle still in force.
                Err(e) => match rollback_held(&pending, rollback_row(&pending, &t, prior)) {
                    Rollback::Unreadable(why) => Soften::Stranded {
                        row: pending,
                        settled: restorable,
                        recorded: false,
                        // Not "its record stands": the same unreadable file is why nobody can say. A
                        // release that spent the row between the failed write and this read would leave
                        // the caller spending an undo that is already gone, so the report withholds the
                        // claim and the caller says the record state is unknown.
                        restore: format!(
                            "{e}; the ledger would not say whose row this is ({why}), so the class was \
                             left where the failed write put it and whether its undo record still \
                             stands is unknown"
                        ),
                    },
                    Rollback::Moved => uncovered(
                        &pending,
                        &restorable,
                        "its record moved to a newer application while the state write was failing",
                    ),
                    Rollback::Held(Ok(_)) => {
                        let undo = forget_throttled(std::slice::from_ref(&pending))
                            .err()
                            .map(|re| re.to_string());
                        Soften::Restored {
                            write: e.to_string(),
                            undo,
                        }
                    }
                    // The rollback is what failed. The pending row is this instance's undo and now
                    // describes a live throttle, so it stays, and the caller says how to spend it. Both
                    // refusals are reported: the state write is why the process is being put back, and
                    // the second error says whether the class or only the power hint is still on it,
                    // which the caller reads off the process.
                    Rollback::Held(Err(re)) => Soften::Stranded {
                        row: pending,
                        settled: restorable,
                        // The read under the hold found this call's own row, and a write that refused
                        // left the file as that read saw it — so the record is known to stand here,
                        // which is what lets the caller offer it as the way back.
                        recorded: true,
                        restore: format!("{e}; rolling it back: {re}"),
                    },
                },
            }
        }
        Err(e) => {
            // Refused before it wrote anything, so the pending row is not the undo of a change. It
            // comes back out — by its claim, which is this call's own, so the delete cannot take the
            // row of an application that started meanwhile. But an instance already on the ledger had
            // its row folded into, not created: that record names a throttle still running, and the
            // journal only re-stamped it. So the row goes back as the ledger held it, class and claim
            // included, and a release of the application that put it there can still spend it —
            // provided nobody answered between the journal and this refusal, which is what our own
            // claim on the row is there to prove. Where it cannot be proved, the newer record is
            // nobody else's to overwrite, and leaving it alone is the undo this call can honestly
            // claim: the process was never touched, so the row that stands describes somebody else's
            // throttle and stays answerable to its own release.
            let undone = match prior {
                Some(p) => restore_throttled(&p, pending.claim).and_then(|swapped| {
                    if swapped {
                        Ok(())
                    } else {
                        Err(anyhow::anyhow!(
                            "the row this attempt stamped had already moved on, so the newer record was left alone"
                        ))
                    }
                }),
                None => forget_throttled(std::slice::from_ref(&pending)),
            };
            Soften::Refused {
                write: e.to_string(),
                undo: undone.err().map(|re| re.to_string()),
            }
        }
    }
}

/// The row a completed write leaves on disk.
///
/// A same-claim refresh *finalises* the speculative power flag rather than adding to it
/// ([`merge_record`]), which is right about this call's own request and wrong about one it inherited.
/// A journal written under claim B carries claim A's obligation into B's row, and a power request that
/// B then had refused would clear the flag for both: the class stays on the ledger, and the lever some
/// earlier act set is left running with no record mentioning it, so the next release restores the
/// priority, reports success, and retires the row. The value to finalise against is the row as it stood
/// *before* this call journaled onto it — not the journal, whose flag is this call's own speculation and
/// keeping it is what would leave a desktop owing a release for a hint nobody set.
///
/// Inherited, then, only from a row the fold itself would have honoured: `fold_row` matches on
/// [`throttle::Target::same_claim`], which lets an unstamped row answer for any instance on the
/// number, and the obligations of that row belong to nobody in particular. Carrying its lever forward
/// anyway leaves a release chasing a power throttle that was never set on this process, and reporting
/// the restore incomplete for as long as the OS refuses a request that has nothing to undo.
fn settle_row(written: &throttle::Target, prior: Option<throttle::Target>) -> throttle::Target {
    throttle::Target {
        power: written.power
            || prior.is_some_and(|p| obligations_inheritable(&p, written) && p.power),
        ..*written
    }
}

/// The row a rollback of a half-finished attempt has to put the process back against.
///
/// `written` is what this call's own write returned, and its class is the reading taken *before* it
/// lowered the process — IDLE for an instance an earlier application had already throttled. Restoring
/// to that leaves the process soft-limited and then reports the row spent, so the rollback is written
/// against the ledger's row, which carries the class the first call found.
///
/// The power lever is the same union the ledger row is finalised with, for the same reason: `set` only
/// tries to clear a hint its record says is there, so a lever an earlier row carried would go un-cleared
/// and the row retired with it — an obligation nobody mentioned and nothing left to release. And it is
/// inherited under the same restriction ([`settle_row`]), because a lever written on an unstamped row,
/// or on a stamp that no longer matches, was never this instance's to carry back.
fn rollback_row(
    pending: &throttle::Target,
    written: &throttle::Target,
    prior: Option<throttle::Target>,
) -> throttle::Target {
    throttle::Target {
        priority: pending.priority,
        ..settle_row(written, prior)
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
    let (rel, ledger) = release_retire(throttled);
    // The rows themselves: `Release` reports the record it refused, and looking one up by pid
    // would hand back the first row standing on that number, whichever instance it described.
    let left: Vec<throttle::Target> = rel.failed.iter().map(|(t, _)| *t).collect();
    match ledger {
        Ok(()) if left.is_empty() => (true, String::new(), Vec::new()),
        Ok(()) => {
            let m = left.len();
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
        // The refusals are what still needs an undo. The rows whose process came back leave the track
        // here: the caller's own retirement of dropped rows runs claim-aware on the next successful
        // write, so the spent record goes out without a second OS restore, and keeping the row would
        // re-record a claim a release already paid off and leave the panel listing a restored pid.
        Err(e) => {
            let n = rel.done.len();
            let m = left.len();
            let tail = if m == 0 {
                String::new()
            } else {
                t!("，另有 {m} 个未能还原", ", {m} of them not restored")
            };
            (
                true,
                t!(
                    "已封断，{n} 个进程号已还原{tail}，但记录未写入 state.json：{e}",
                    "blocked, {n} pid(s) restored{tail}, but the ledger was not written: {e}"
                ),
                left,
            )
        }
    }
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

/// The endpoint a pin row names, in the spelling a rule read off the engine arrives in. `None` is a
/// row whose address is not an address at all: nothing installed from an `IpAddr` can be matched to
/// it, so such a row is never the orphan a sweep is looking for.
fn pin_endpoint(p: &Pin) -> Option<(String, Option<u16>, Option<u8>)> {
    let ip = p.ip.parse::<IpAddr>().ok()?;
    Some((ip.to_string(), p.port, p.proto))
}

/// Whether a row's address is `addr`, whichever spelling the row carries. Rows are written from an
/// `IpAddr`, but the ledger is a file an operator can edit, and a row this build cannot fold to the
/// canonical text is a row no release can retire: an expanded IPv6 or a leading-zero group names the
/// same endpoint the engine holds, and matching it by text alone leaves it as the orphan that parks
/// the endpoint under every other name that resolves there.
fn row_names_addr(row: &str, addr: &str) -> bool {
    row == addr || row.parse::<IpAddr>().is_ok_and(|a| a.to_string() == addr)
}

/// Whether the engine proves the filter behind this row is gone.
///
/// A row whose endpoint cannot be named is not proven orphaned, and neither is any row while the
/// machine holds an endpoint rule whose conditions could not be read back: with one of those on the
/// machine every row might name it.
fn orphaned_by_store(
    p: &Pin,
    installed: &HashSet<(String, Option<u16>, Option<u8>)>,
    opaque: usize,
) -> bool {
    opaque == 0 && pin_endpoint(p).is_some_and(|k| !installed.contains(&k))
}

/// The pin rows a completed filter sweep leaves in the ledger.
///
/// The sweep deletes every rule this program owns, whichever shell installed it, so what may come out
/// is exactly what the engine no longer holds: a rule reinstalled between the sweep's read of the
/// ledger and its walk of the store came off with the older copy, and the row kept for it would sit as
/// the owner of an address nothing cuts any more — the next domain to pin that endpoint would defer to
/// it and leave its own filter installed. A row whose endpoint the store still holds is the undo of a
/// rule this sweep never saw, and stays.
fn pins_after_sweep(
    rows: &[Pin],
    installed: &HashSet<(String, Option<u16>, Option<u8>)>,
    opaque: usize,
) -> Vec<Pin> {
    rows.iter()
        .filter(|p| !orphaned_by_store(p, installed, opaque))
        .cloned()
        .collect()
}

/// What a filter sweep did to the endpoint records.
pub struct PinSweep {
    /// Rows whose filter the store no longer holds.
    pub retired: usize,
    /// Rows whose filter is still installed, so their undo survives.
    pub kept: usize,
    /// Endpoint rules that could not be matched to an address, which is why nothing was retired.
    pub opaque: Vec<String>,
}

/// Retire the endpoint records a filter sweep orphaned, answering to the store rather than to a list
/// read before the sweep.
///
/// The engine is walked *inside* the ledger's lock: `record_block` installs its filter before it can
/// take that lock to write the row, so every row in the file describes a rule the enumeration under
/// the same lock sees. A record cannot be retired here as orphaned while its filter is living.
pub fn sweep_pins(guard: &Guard) -> anyhow::Result<PinSweep> {
    with_state(|st| {
        let live = guard.live_pins()?;
        let kept = pins_after_sweep(&st.pins, &live.installed, live.opaque.len());
        let out = PinSweep {
            retired: st.pins.len() - kept.len(),
            kept: kept.len(),
            opaque: live.opaque,
        };
        st.pins = kept;
        Ok(out)
    })?
}

/// Write rows back for throttles that are in force, appending the ones the ledger has lost.
///
/// [`fold_row`] folds a row it finds with [`merge_record`], which re-stamps it with this call's claim —
/// right for a writer recording an action it just took, and wrong here. The row this path finds belongs
/// to an application that ran *after* this one, and its release can only take back a row still carrying
/// its own claim; re-stamping it leaves that run a throttle it cannot retire. So the fold is
/// [`superpose`], the one that leaves the file's claim where it is and unions only the obligations.
///
/// An `Err` is the sidecar refusing to open, and a `None` per target is the ledger answering that this
/// row is not owed — only ever for an append, since a row the file holds is folded whatever it says
/// about the process. See [`record_still_owed`].
pub fn recover_throttled(
    targets: &[throttle::Target],
) -> anyhow::Result<Vec<Option<throttle::Target>>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    with_state(|st| {
        let mut out = Vec::with_capacity(targets.len());
        for t in targets {
            // Both readings are taken here, inside the hold: the question is what the process owes at
            // the moment the row would go back, and a reading from before the sidecar was claimed
            // answers about an interval a release could have spent the whole throttle in.
            out.push(recover_row(
                &mut st.throttled,
                *t,
                procs::stamp(t.pid),
                throttle::priority(t.pid),
            ));
        }
        out
    })
}

/// [`superpose`] onto the row standing for this instance, or append ours — `(what the list holds now)`,
/// or `None` for a throttle the ledger is right to have forgotten.
fn recover_row(
    rows: &mut Vec<throttle::Target>,
    t: throttle::Target,
    born: procs::Stamp,
    cur: Option<u32>,
) -> Option<throttle::Target> {
    match rows.iter_mut().position(|x| x.same_claim(&t)) {
        Some(i) => {
            rows[i] = superpose(&rows[i], &t);
            Some(rows[i])
        }
        None if !record_still_owed(&t, born, cur) => None,
        None => {
            rows.push(t);
            Some(t)
        }
    }
}

/// Whether a row the ledger has lost still describes a throttle somebody has to undo.
///
/// Only the append half asks. A row the file holds is this instance's record whoever stamped it, and
/// [`superpose`] can only widen what its release has to lift. A row it has *lost* has to be proved
/// against the process before it goes back: between the journal entry and this write a release can have
/// put the class right, or the number can have changed hands, and either way the record describes an act
/// that is already finished. Writing it back anyway is what raises a throttle from the dead — the next
/// release restores a class the process already has, and a row appended under a stale stamp is an undo
/// pointed at whoever inherited the pid.
///
/// A refusal to identify the process answers yes: the class on it may still be ours, and a record
/// dropped on a "maybe" is a throttle nobody can ever undo.
///
/// So does a row carrying the power lever, which is the half the class cannot speak for: on a process
/// this call found already idling, a finished restore leaves the class reading back exactly as the row
/// saved it while the request is still on it. Answering from the class alone is what left such a lever
/// running with no record anywhere — [`owed_anywhere`] weighs the same lever for the same reason.
fn record_still_owed(t: &throttle::Target, born: procs::Stamp, cur: Option<u32>) -> bool {
    if matches!(
        throttle::classify(*t, born),
        throttle::Instance::Gone | throttle::Instance::Reused
    ) {
        return false;
    }
    if t.power {
        return true;
    }
    // The reading a finished restore leaves behind: the class the row saved, back on the process.
    !matches!(cur, Some(v) if v == t.priority)
}

/// Fold a finished write into the row the ledger already holds for that instance, and answer with what
/// the ledger holds afterwards — or `None` when it holds nothing.
///
/// The no-append half is the point. [`fold_row`] writes a row for a target it cannot find,
/// which is right for a bulk writer describing an action it just took and wrong for the second half of
/// [`soften`]: between the journal and the write a release can spend this very claim, and a row written
/// back after that is an undo on disk for a process that is already at its own class. `None` is that
/// answer, and the caller says the throttle was spent rather than applied.
///
/// A row that stands under a *different* claim is an application this run never saw. [`superpose`]
/// unions this write's obligations into it and leaves the claim where it is: taking the row over would
/// strand the newer run's release, which can still prove the row names its instance but no longer that
/// the row is its own to delete.
fn finalise_row(rows: &mut [throttle::Target], t: &throttle::Target) -> Option<throttle::Target> {
    let i = rows.iter().position(|x| x.same_claim(t))?;
    let merged = superpose(&rows[i], t);
    rows[i] = merged;
    Some(merged)
}

/// [`finalise_row`] against the ledger, for every target in the order they were given.
pub fn finalise_throttled(
    targets: &[throttle::Target],
) -> anyhow::Result<Vec<Option<throttle::Target>>> {
    with_state(|st| {
        targets
            .iter()
            .map(|t| finalise_row(&mut st.throttled, t))
            .collect()
    })
}

/// Fold one row into a throttle list, replacing the row standing for the same instance, and answer
/// with `(what the list holds now, what it held before)`.
///
/// The second half exists for the writer that has to be able to take its word back: a journal written
/// before the process is touched re-stamps an older row with this call's claim, and if the call then
/// changes nothing, the record has to go back to the application that did.
fn fold_row(
    rows: &mut Vec<throttle::Target>,
    t: throttle::Target,
) -> (throttle::Target, Option<throttle::Target>) {
    match rows.iter_mut().position(|x| x.same_claim(&t)) {
        Some(i) => {
            let prior = rows[i];
            rows[i] = merge_record(prior, t);
            (rows[i], Some(prior))
        }
        None => {
            rows.push(t);
            (t, None)
        }
    }
}

/// Put a row back exactly as the ledger held it, claim included: the undo of [`fold_row`]'s takeover.
///
/// Ours to take back only while the row still carries our stamp. The write this undoes takes a
/// syscall, and the file does not stand still for it: a release that spent the row in between has
/// already raised the process again, and an application that re-throttled it in between owns the
/// record now. Writing the old row over either would resurrect an undo nobody owes — or hand a live
/// throttle to a claim no process remembers issuing, which is a release nobody can make. The answer
/// says which of the two happened, because the caller's report differs: a row put back is this attempt
/// leaving nothing behind, a row left alone belongs to a newer act that has its own undo to spend.
fn restore_row(rows: &mut [throttle::Target], prior: throttle::Target, ours: u64) -> bool {
    match rows
        .iter()
        .position(|x| x.same_claim(&prior) && x.claim == ours)
    {
        Some(i) => {
            rows[i] = prior;
            true
        }
        None => false,
    }
}

/// Layer this run's rows onto the ledger's, one instance at a time.
///
/// Deleting a row and appending ours — which is what a retain-then-extend does — hands it to a claim
/// this run wrote *before* the file was last touched. A writer that re-throttled the same instance
/// since then stamped that row with its own act, and ours is stale by exactly that application: the
/// swap erases its claim and any lever its record carries, and the release that act owes can no
/// longer prove the row is its own. So the file's claim stands wherever it names an act this run did
/// not write, and only the two records' obligations merge.
fn fold_rows(disk: &[throttle::Target], ours: &[throttle::Target]) -> Vec<throttle::Target> {
    let mut out: Vec<throttle::Target> = disk.to_vec();
    for w in ours {
        match out.iter_mut().position(|x| x.same_claim(w)) {
            Some(i) => out[i] = superpose(&out[i], w),
            None => out.push(*w),
        }
    }
    out.sort_by_key(|t| (t.pid, t.created));
    out
}

/// [`merge_record`] with the claim left where it belongs: ours, unless the file already carries a
/// different one, which can only have been stamped after this run last read it.
fn superpose(disk: &throttle::Target, ours: &throttle::Target) -> throttle::Target {
    let mut m = merge_record(*disk, *ours);
    if disk.claim != 0 && disk.claim != ours.claim {
        m.claim = disk.claim;
    }
    m
}

/// Journal one pending soft limit, answering with the row the ledger holds and the row it held before.
///
/// [`apply`] needs both halves: the new row is the undo a run that dies mid-write leaves behind, and
/// the old one is what a refused write has to put back rather than delete. A second application onto
/// an already-throttled instance folds into the first one's record, so the row is not ours alone to
/// take out again — the class in it may be the only proof that a process the *earlier* call lowered
/// still needs raising.
fn journal_throttled(
    t: &throttle::Target,
) -> anyhow::Result<(throttle::Target, Option<throttle::Target>)> {
    let t = *t;
    with_state(|st| fold_row(&mut st.throttled, t))
}

/// Write a row back verbatim, undoing the fold a refused attempt left on it. `ours` is the claim that
/// attempt stamped, which is what makes the row still ours to take back. Answers whether the row is
/// actually back: a `false` means the record moved on underneath this attempt and was left alone.
fn restore_throttled(t: &throttle::Target, ours: u64) -> anyhow::Result<bool> {
    let t = *t;
    with_state(|st| restore_row(&mut st.throttled, t, ours))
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

/// Whether one record's obligations may be handed to another as the same throttle.
///
/// The rule [`merge_record`] folds on, written once because [`settle_row`] has to fold the same way:
/// an unstamped row cannot be shown to describe the same instance as a stamped one, and a stamp that
/// disagrees is a different process wearing a recycled number. Inheriting across either gap credits a
/// lever to an instance that never asked for it — the release then works to clear a power throttle no
/// request set, and reports an incomplete restore for as long as it cannot.
fn obligations_inheritable(old: &throttle::Target, new: &throttle::Target) -> bool {
    old.pid == new.pid
        && !(old.created == 0 && new.created != 0)
        && !(old.created != 0 && new.created != 0 && old.created != new.created)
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
    if !obligations_inheritable(&old, &new) {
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
        // The lever follows the act. Two rows carrying the same claim are one application of the
        // limit, and the later of them is the reading that says whether the power request actually
        // landed — so the speculative `power: true` a pre-write journal writes is *finalised* rather
        // than remembered, and a desktop that refused the hint is not left owing a release forever.
        // Different claims are different applications, and a lever whichever of them landed is still
        // set on the process, so there the union stands.
        power: if new.claim != 0 && new.claim == old.claim {
            new.power
        } else {
            old.power || new.power
        },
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
///
/// A release that has yet to write any process goes to [`release_retire`] instead, which does the same
/// prune inside the hold the writes run under. This is the retirement for rows whose *process* was
/// settled in an earlier transaction — a record this run dropped without touching, never a limit it is
/// about to lift.
pub fn forget_throttled(done: &[throttle::Target]) -> anyhow::Result<()> {
    if done.is_empty() {
        return Ok(());
    }
    // The live readings happen before the sidecar is claimed, never inside the transaction: a
    // stamped row needs neither, and an older unstamped file can name dozens of pids, each of which
    // would hold the ledger lock for as long as the process table takes to walk — long enough to
    // cost a concurrent writer its five-second deadline and turn its release into a retryable
    // failure. An answer that goes stale here is the same answer the release already acted on.
    //
    // The stamp is read per *number*, and every row that lives on that number is classified against
    // it here rather than carrying the completed release's verdict. One answer about a pid is not one
    // answer about each record written for it: a legacy ledger can hold the release that finished and
    // the row of the process that took the number afterwards, and "this pid is a stranger now" is
    // proof only about the instance the sentence was read from. Retiring the second row on the first
    // one's classification is what strands a live IDLE throttle with no undo.
    let probe: Vec<(throttle::Target, procs::Stamp, Option<u32>)> = done
        .iter()
        .map(|d| (*d, procs::stamp(d.pid), throttle::priority(d.pid)))
        .collect();
    with_state(|st| {
        // The claim, not the contents. Between the release and this write another command may have
        // throttled the same instance again and saved the very class we just restored, and a row
        // whose class agrees with ours is no proof that ours is the one it recorded: a stamped
        // release only spends a row carrying its own claim. A row nobody stamped (`0`, from an older
        // file) is the one case left to the live reading of the process, which a pid that will not
        // answer, or a class that is not back where the row says, both refuse to confirm.
        st.throttled.retain(|t| row_survives(t, &probe))
    })
}

/// Whether a ledger row outlives a finished release sweep.
///
/// Split out of [`forget_throttled`] because the answer is built from two rows and one OS reading,
/// and the pairing is the whole point: each candidate is classified as *itself*, from the stamp its
/// own record carries. Feeding a completed release's verdict to every row on that pid is what deletes
/// a live throttle's undo because a different process finished.
fn row_survives(
    row: &throttle::Target,
    probe: &[(throttle::Target, procs::Stamp, Option<u32>)],
) -> bool {
    !probe
        .iter()
        .any(|(d, born, cur)| d.retires_with(row, throttle::classify(*row, *born), *cur))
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
            // The name goes into the ledger in the one spelling every reader of it compares against:
            // `unblock --domain`, `release_domains` and `forget_host` all match the field byte for
            // byte, so a row written by a caller that had not folded its argument would be a filter
            // no domain release can find. The command path folds before it calls; the row does not
            // have to depend on that.
            p.domain = p.domain.to_lowercase();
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

/// Drop the endpoint rows of one address whose filters the engine no longer holds.
///
/// An orphan row is not a harmless leftover here. [`shared_live`] reads a surviving row as the claim
/// that keeps another domain's release from deleting a shared filter, so a row whose filter is gone
/// parks that endpoint under every name that resolves to it — forever, with nothing left to lift.
/// `unblock --ip` deletes filters by name sweep, whoever recorded them, so the rows it outranks go
/// with them; a port-scoped release leaves the whole-address rows alone because it left their
/// filters installed.
///
/// The store, not the count of filters this call removed, is what says a row is spendable — for two
/// reasons. A `block --domain` that lands between the sweep and this prune records a row for a filter
/// the sweep never saw, and a row deleted behind a live filter is a cut nobody can lift. And the retry
/// of a release whose state write failed removes nothing (`n == 0`), so a prune keyed to the lift never
/// runs again while the rows it left behind are exactly the orphans this command was re-run to clear.
pub fn retire_endpoint(
    guard: &Guard,
    ip: std::net::IpAddr,
    port: Option<u16>,
) -> anyhow::Result<usize> {
    let addr = ip.to_string();
    with_state(|st| {
        // Under the ledger's lock, for the same reason `sweep_pins` walks it there: an install writes
        // its filter before it can take this lock to write its row, so the enumeration sees every rule
        // the file can be describing.
        let live = guard.live_pins()?;
        st.pins.retain(|p| {
            !(row_names_addr(&p.ip, &addr)
                && port.is_none_or(|w| p.port == Some(w))
                && orphaned_by_store(p, &live.installed, live.opaque.len()))
        });
        Ok(st
            .pins
            .iter()
            .filter(|p| row_names_addr(&p.ip, &addr))
            .count())
    })?
}

/// Drop a domain from the record once its hosts entry is gone.
pub fn forget_host(domain: &str) -> anyhow::Result<()> {
    let domain = domain.to_lowercase();
    with_state(|st| st.hosts.retain(|h| h != &domain))
}

#[cfg(test)]
mod tests {
    use super::{
        action_stands, admit_lists, adopt_rows, claim_holds, earns_block, endpoints_to_cut,
        finalise_row, fold_row, fold_rows, handover_owned, merge_record, orphaned_by_store,
        owed_anywhere, owes_catch_up, reconcile, recover_row, refused_all, release_sweep,
        released_hosts, restorable_row, restore_outcome, restore_row, retires_pin, rollback_row,
        row_stands, row_survives, settle_row, wanted, Kind, Seen,
    };
    use crate::collect::procs;
    use crate::enforce::throttle;
    use crate::score::{Action, Mode};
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
    ///
    /// Whether a cut is in force is read from the ledger the enforcement keeps, not from this window's
    /// verdict: the cut works, the residual goes quiet, and the judge stops offering `CutUdp` at all. An
    /// escalation keyed to that verdict was unreachable precisely in the windows it exists for — the
    /// process still moving on TCP after its datagram path closed.
    #[test]
    fn a_cut_earns_a_block_at_the_same_persistence_as_the_judge() {
        use crate::rules::Tier;
        let need = crate::score::BLOCK_TCP_WINDOWS;
        let hard = Mode::HardBlock;
        assert!(
            !earns_block(true, hard, true, true, Tier::HardBlock, need - 1),
            "one loud window after a cut bought a block"
        );
        assert!(earns_block(true, hard, true, true, Tier::HardBlock, need));
        // The rest of the gate still holds at a full streak.
        assert!(
            !earns_block(false, hard, true, true, Tier::HardBlock, need),
            "a block came from a cut that was never applied"
        );
        assert!(
            !earns_block(true, Mode::SoftLimit, true, true, Tier::HardBlock, need),
            "a run that may degrade but never break the process escalated to a block"
        );
        assert!(
            !earns_block(true, hard, false, true, Tier::HardBlock, need),
            "silence after a cut bought a block"
        );
        assert!(
            !earns_block(true, hard, true, false, Tier::HardBlock, need),
            "a process no rule named was blocked outright"
        );
        assert!(
            !earns_block(true, hard, true, true, Tier::SoftLimit, need),
            "a soft-limit rule was escalated past what it says"
        );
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

    /// "Restore all" deletes the filters and, when a soft limit refuses to come back, holds that half
    /// of itself: the row has to keep the throttle the release still owes, and the verdict that is
    /// still standing must not buy back the filters the button removed. A press whose sweep failed is
    /// the opposite — the row keeps claiming a block that is still dropping traffic, so nothing about
    /// it is held.
    #[test]
    fn a_restore_all_that_cannot_restore_a_throttle_keeps_the_block_released() {
        // Filters gone, one instance still at IDLE: the half-release `release_image` gives.
        assert_eq!(
            restore_outcome(true, true, true),
            Some((Action::Throttle, true))
        );
        // And with the throttle restored too, the image came fully off: no half, no WFP hold.
        assert_eq!(
            restore_outcome(true, true, false),
            Some((Action::None, false))
        );
        // An owed soft limit with no filter behind it is not a half-release of anything.
        assert_eq!(
            restore_outcome(true, false, true),
            Some((Action::Throttle, false))
        );
        // The sweep could not finish: the row keeps saying it is blocked, and the hold that would
        // follow would hide a live filter behind a released one.
        assert_eq!(restore_outcome(false, true, true), None);
        assert_eq!(restore_outcome(false, true, false), None);
        // Nothing of ours was in the engine, so a failed sweep changes this row not at all.
        assert_eq!(
            restore_outcome(false, false, true),
            Some((Action::Throttle, false))
        );
        // The consequence the hold exists for: capped at what is installed, so no filter returns and
        // the row still offers the release of the throttle.
        assert_eq!(
            wanted(false, true, Action::Block, Action::Throttle),
            Action::Throttle
        );
        assert!(
            !owes_catch_up(
                true,
                Action::Throttle,
                Action::Throttle,
                &[row(7, 111)],
                &[Seen {
                    pid: 9,
                    created: 333
                }]
            ),
            "a held row was owed a fresh throttle for a process this run never touched"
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

    /// A filter sweep removes every rule this program owns, whichever shell installed it. The rows it
    /// may retire are therefore the ones the engine no longer holds — including a rule reinstalled
    /// between the sweep's read of the ledger and its walk of the store, whose row would otherwise stay
    /// behind as the owner of an address nothing cuts any more.
    #[test]
    fn a_row_written_in_another_spelling_still_names_the_released_address() {
        // `retire_endpoint` folds the row's address the way every other endpoint path does. Matched
        // by text, a row an operator expanded or capitalised by hand survives the sweep that deleted
        // its filter, and the orphan is what parks the endpoint under the next name that resolves it.
        assert!(super::row_names_addr("2001:0db8:0000::1", "2001:db8::1"));
        assert!(super::row_names_addr("2001:DB8::1", "2001:db8::1"));
        assert!(super::row_names_addr("2001:db8::1", "2001:db8::1"));
        assert!(!super::row_names_addr("2001:db8::2", "2001:db8::1"));
        assert!(!super::row_names_addr("not-an-address", "2001:db8::1"));
    }

    /// What `unblock --ip` prunes its rows against: the engine, not the list it read beforehand. A row
    /// whose endpoint the store still holds is the undo of a filter this release never saw — a
    /// `block --domain` that installed it after the sweep began — and an endpoint rule whose conditions
    /// could not be read back means no row on the file is provably an orphan.
    #[test]
    fn a_row_is_only_spent_when_the_store_agrees_its_filter_is_gone() {
        let live: HashSet<(String, Option<u16>, Option<u8>)> =
            [("1.2.3.4".to_string(), Some(443u16), Some(6u8))]
                .into_iter()
                .collect();
        let standing = pin("a.cdn", "1.2.3.4", Some(443));
        assert!(
            !orphaned_by_store(&standing, &live, 0),
            "a row behind a live filter was retired with the sweep that never touched it"
        );
        let gone = pin("b.cdn", "1.2.3.4", Some(80));
        assert!(
            orphaned_by_store(&gone, &live, 0),
            "the address has no port rule left and the row still parks the endpoint"
        );
        assert!(
            !orphaned_by_store(&gone, &live, 1),
            "an unreadable rule on the machine made a row provably orphaned"
        );
        // A row whose own text is not an address cannot be matched to a rule at all, so it survives.
        let broken = pin("c.cdn", "not-an-address", Some(80));
        assert!(!orphaned_by_store(&broken, &live, 0));
    }

    #[test]
    fn a_sweep_retires_the_orphans_and_keeps_the_live_rows() {
        let live = pin("a.cdn", "203.0.113.7", Some(443));
        let gone = pin("b.cdn", "198.51.100.9", None);
        let installed: HashSet<(String, Option<u16>, Option<u8>)> =
            [("203.0.113.7".to_string(), Some(443), Some(6))]
                .into_iter()
                .collect();
        let kept = super::pins_after_sweep(&[live.clone(), gone], &installed, 0);
        assert_eq!(
            kept,
            vec![live],
            "the retired set was not the set the store showed gone"
        );
    }

    /// One endpoint, two names, one rule: the sweep deleted the address, so both records describe
    /// nothing. Keeping either would make it the owner a later release defers to.
    #[test]
    fn a_sweep_clears_every_name_pinned_to_an_orphaned_endpoint() {
        let installed: HashSet<(String, Option<u16>, Option<u8>)> = HashSet::new();
        let rows = vec![
            pin("a.cdn", "1.2.3.4", Some(443)),
            pin("b.cdn", "1.2.3.4", Some(443)),
        ];
        assert!(
            super::pins_after_sweep(&rows, &installed, 0).is_empty(),
            "a row survived the sweep of the only filter it named"
        );
    }

    /// An endpoint rule whose conditions cannot be read back cannot be matched to a row, so no row is
    /// proven orphaned. Retiring by absence here is how a release loses the record of a filter that is
    /// still cutting traffic.
    #[test]
    fn a_sweep_that_cannot_name_every_rule_retires_nothing() {
        let installed: HashSet<(String, Option<u16>, Option<u8>)> = HashSet::new();
        let rows = vec![pin("a.cdn", "1.2.3.4", Some(443))];
        assert_eq!(
            super::pins_after_sweep(&rows, &installed, 1),
            rows,
            "an unreadable rule let every row be read as orphaned"
        );
    }

    /// The address is compared in the spelling both sides get from the same parser, so a row written
    /// with a different case or a longer zero run still names the rule the engine holds. A row whose
    /// address is not an address at all matches nothing installed, and stays.
    #[test]
    fn a_row_is_matched_to_its_rule_by_the_canonical_address() {
        let installed: HashSet<(String, Option<u16>, Option<u8>)> =
            [("2001:db8::1".to_string(), None, Some(6))]
                .into_iter()
                .collect();
        let kept = super::pins_after_sweep(
            &[
                pin("a.cdn", "2001:DB8::1", None),
                pin("b.cdn", "not-an-ip", None),
            ],
            &installed,
            0,
        );
        assert_eq!(
            kept.iter().map(|p| p.domain.clone()).collect::<Vec<_>>(),
            vec!["a.cdn", "b.cdn"],
            "a live rule was orphaned by its spelling, or a row nobody can match was dropped: {kept:?}"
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

    /// The journal says "a soft limit is about to be set on this instance" before the process is
    /// touched, and the refresh after the write is the half that says whether the power request
    /// actually landed. Two rows carrying one claim are one application, so the refresh finalises the
    /// speculative flag instead of adding to it: left as a union, a desktop that refused the hint keeps
    /// a record of a lever nobody set, and the release that spends it reports undoing one.
    #[test]
    fn the_journaled_power_flag_is_finalised_when_no_request_landed() {
        let journal = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let written = throttle::Target {
            power: false,
            ..journal
        };
        let m = merge_record(journal, written);
        assert!(!m.power, "a power request that never landed stayed owed");
        assert_eq!(m.claim, 0xA);
        assert_eq!(
            m.priority, 0x20,
            "the finalising row lost the class the journal saved"
        );
        // The way round: a hint that did land is not dropped by a row that read the process first.
        assert!(merge_record(written, journal).power);
        // Two acts are not one: a claim this is not the row's last word under, and a lever either of
        // them landed is still set on the process.
        let earlier = throttle::Target {
            power: true,
            claim: 0x9,
            ..journal
        };
        assert!(merge_record(earlier, written).power);
        assert!(merge_record(written, earlier).power);
    }

    /// A flush writes the rows this run holds, and the file may have moved underneath it: another
    /// shell can throttle the same instance again and stamp its own act on the row. A track still
    /// carrying the older claim may not take that stamp back out — the release the newer application
    /// owes is spent by its claim and by nothing else, so a re-stamped row is an undo whose owner has
    /// gone, with the class in it surviving as nobody's business.
    #[test]
    fn a_stale_track_cannot_restamp_a_newer_throttle_claim() {
        let ours = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: false,
            claim: 0xA,
        };
        let newer = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xB,
        };
        let merged = fold_rows(std::slice::from_ref(&newer), std::slice::from_ref(&ours));
        assert_eq!(merged.len(), 1, "one instance took two rows");
        assert_eq!(
            merged[0].claim, 0xB,
            "the flush re-stamped a row it did not write last"
        );
        assert_eq!(
            merged[0].priority, 0x20,
            "the class the ledger saved was replaced"
        );
        assert!(
            merged[0].power,
            "a lever the newer record carries was dropped"
        );

        // Our own row is still ours to write: the file holds the claim we gave it.
        let same = fold_rows(std::slice::from_ref(&ours), std::slice::from_ref(&ours));
        assert_eq!(same.len(), 1);
        assert_eq!(same[0].claim, 0xA);
        // A row nobody stamped gains its claim from us, and an instance the file never held is added.
        let blind = throttle::Target {
            claim: 0,
            ..row(8, 222)
        };
        let ours8 = throttle::Target {
            claim: 0xC,
            ..row(8, 222)
        };
        assert_eq!(
            fold_rows(&[blind], &[ours8])[0].claim,
            0xC,
            "an unstamped row was left with no owner either"
        );
        assert_eq!(fold_rows(&[], std::slice::from_ref(&ours)).len(), 1);
        // Two lifetimes of one number stay two rows.
        assert_eq!(fold_rows(&[row(7, 111)], &[row(7, 999)]).len(), 2);
    }

    /// The row a journal folds into is not the journal's to delete. `fold_row` re-stamps an
    /// existing record with this call's claim — that is how the write that follows gets an owner — and
    /// if the call is then refused without touching the process, the row has to go back exactly as it
    /// stood. Taking it out instead strands the instance the *earlier* application lowered, with the
    /// only copy of its original class gone from the file. The undo is written only where our own claim
    /// still stands, since that is the one row this call can prove it re-stamped.
    #[test]
    fn a_refused_second_throttle_leaves_the_row_that_was_already_there() {
        let first = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let journal = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: true,
            claim: 0xB,
        };
        let mut rows = vec![first];
        let (pending, prior) = fold_row(&mut rows, journal);
        assert_eq!(prior, Some(first), "the fold did not say what it replaced");
        assert_eq!(rows, vec![pending]);
        assert_eq!(
            pending.priority, 0x20,
            "the fold overwrote the class the first call found"
        );
        assert_eq!(pending.claim, 0xB, "the journal could not name its own act");
        assert!(
            restore_row(&mut rows, first, pending.claim),
            "the row this attempt stamped was reported as already gone"
        );
        assert_eq!(
            rows,
            vec![first],
            "the refused attempt left its stamp behind"
        );

        // And ours only while the row still says so. A release that spent the row during the write has
        // already raised the process again, so writing the record back would promise an undo of
        // something already done...
        rows.clear();
        assert!(
            !restore_row(&mut rows, first, 0xB),
            "a row nobody held was reported as restored"
        );
        assert!(rows.is_empty(), "a spent row was brought back to life");
        // ...and a re-throttle that stamped it meanwhile owns a limit we never set.
        let elsewhere = throttle::Target {
            claim: 0xD,
            priority: 0x0000_4000,
            ..first
        };
        rows = vec![elsewhere];
        assert!(
            !restore_row(&mut rows, first, 0xB),
            "the undo claimed a row a newer application owns"
        );
        assert_eq!(rows, vec![elsewhere], "the undo spent somebody else's act");

        // An instance nobody had recorded is ours alone to take back out: `prior` says there was
        // nothing there, and a row left standing for a write that never happened would be a throttle
        // the file claims and no process has.
        let fresh = throttle::Target {
            pid: 8,
            created: 222,
            priority: 0x20,
            power: true,
            claim: 0xC,
        };
        let mut none: Vec<throttle::Target> = Vec::new();
        assert_eq!(fold_row(&mut none, fresh), (fresh, None));
        assert_eq!(none, vec![fresh]);
    }

    /// A write that finished is folded into the row the ledger holds for that instance, never appended
    /// beside it. The journal wrote that row to *reserve* the undo, and a release can spend it while the
    /// priority call is in flight: the process is back at its own class by the time the write returns, so
    /// a row written afterwards is an undo for a throttle nothing is holding — the next `throttle --off`
    /// would lower a healthy process in order to restore it. A row another run re-stamped in the same
    /// window is not ours to take over either, but what this write still owes has to survive inside it.
    #[test]
    fn a_finished_write_finalises_the_row_it_journaled() {
        let journaled = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xB,
        };
        // The same act, read back: the desktop refused the power hint, so nothing may keep owing its
        // release. Finalising means replacing the speculation, not unioning it in.
        let settled = throttle::Target {
            power: false,
            ..journaled
        };
        let mut rows = vec![journaled];
        assert_eq!(finalise_row(&mut rows, &settled), Some(settled));
        assert_eq!(
            rows,
            vec![settled],
            "the ledger kept a lever the write proved was never set"
        );

        // The release that spent the row during the write: nothing to fold into, and nothing to add.
        let mut spent: Vec<throttle::Target> = Vec::new();
        assert_eq!(finalise_row(&mut spent, &settled), None);
        assert!(
            spent.is_empty(),
            "an undo was written for a throttle nobody holds"
        );

        // A newer application of the same instance owns the row now. Its claim and the class it saved
        // stand, and this write's power request joins them rather than replacing them: the lever is on
        // the process whichever of the two acts landed it, and a release that never sees it running
        // reports a throttle it cannot clear.
        let newer = throttle::Target {
            claim: 0xD,
            priority: 0x40,
            power: false,
            ..journaled
        };
        let mut rows = vec![newer];
        let answer = finalise_row(&mut rows, &journaled).expect("the instance is on the ledger");
        assert_eq!(answer.claim, 0xD, "a foreign claim was taken over");
        assert_eq!(
            answer.priority, 0x40,
            "the class the newer run saved was replaced"
        );
        assert!(
            answer.power,
            "a lever either run could have landed was dropped"
        );
        assert_eq!(rows, vec![answer]);
        // A blank row the other run left behind — a pid it could not read — gains this write's class.
        let blind = throttle::Target {
            priority: 0,
            ..newer
        };
        let mut rows = vec![blind];
        let answer = finalise_row(&mut rows, &journaled).expect("the instance is on the ledger");
        assert_eq!(
            answer.priority, 0x20,
            "the only saved class on either side was discarded"
        );
        assert_eq!(answer.claim, 0xD);

        // A different lifetime on the same number is a different instance: no row to fold into, and no
        // row to overwrite with the old process's business.
        let mut rows = vec![newer];
        let recycled = throttle::Target {
            pid: 7,
            created: 999,
            priority: 0x20,
            power: true,
            claim: 0xE,
        };
        assert_eq!(finalise_row(&mut rows, &recycled), None);
        assert_eq!(
            rows,
            vec![newer],
            "one instance's write was recorded on another's row"
        );
    }

    /// When the refresh of a row that landed fails, the attempt is rolled back. The rollback cannot be
    /// written against the row this call returned: its class is the reading taken *before* the write
    /// lowered the process, which for an instance an earlier application had already throttled is
    /// IDLE. Restoring to that leaves the process soft-limited, and the row retired afterwards is the
    /// only record that ever named the class it came from.
    #[test]
    fn a_rollback_puts_back_the_class_the_ledger_held() {
        let first = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let journal = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: true,
            claim: 0xB,
        };
        let mut rows = vec![first];
        let (pending, prior) = fold_row(&mut rows, journal);
        // This call read the process already sitting at IDLE, and its own power request was refused.
        let written = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: false,
            claim: 0xB,
        };
        let back = rollback_row(&pending, &written, prior);
        assert_eq!(
            back.priority, 0x20,
            "the rollback named the class this call read, not the one the ledger owed"
        );
        assert!(
            back.power,
            "a hint the earlier row carried was rolled back as if this call had never owed it"
        );
        assert_eq!(back.claim, 0xB);
        // With nothing recorded before, the journal row is the whole story and the rollback is the
        // restore this call itself needs.
        let alone = rollback_row(&journal, &written, None);
        assert_eq!((alone.priority, alone.power), (0x40, false));
    }

    /// The row a retry writes back names the class the *journal* saved, not the reading taken after the
    /// write. A second application onto an already-throttled process reads IDLE, and a row that records
    /// IDLE as the original class is an undo which leaves the process soft-limited forever — while the
    /// levers this call actually landed are the retry's own business, not the journal's guess.
    #[test]
    fn a_retry_row_carries_the_class_the_journal_saved() {
        let pending = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xB,
        };
        let settled = throttle::Target {
            priority: 0x40,
            power: true,
            ..pending
        };
        let row = restorable_row(&pending, &settled);
        assert_eq!(
            row.priority, 0x20,
            "the retry would have restored the throttle it was meant to undo"
        );
        assert_eq!(
            (row.power, row.claim, row.created, row.pid),
            (true, 0xB, 111, 7),
            "the retry lost what this call actually landed"
        );
    }

    /// A rollback writes the process, so it runs only while the ledger still names this attempt. A row a
    /// newer application re-stamped is that run's undo, and writing this attempt's saved class against it
    /// raises the process the newer one just lowered; a row that carries no claim at all is not proof that
    /// anybody here asked for this throttle.
    #[test]
    fn a_rollback_answers_only_to_its_own_claim() {
        let ours = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xB,
        };
        assert!(claim_holds(&[ours], &ours));
        let newer = throttle::Target { claim: 0xD, ..ours };
        assert!(
            !claim_holds(&[newer], &ours),
            "a row another application owns was read as ours to roll back"
        );
        assert!(!claim_holds(&[], &ours), "a spent row still owed a write");
        let unstamped = throttle::Target { claim: 0, ..ours };
        assert!(
            !claim_holds(&[unstamped], &ours),
            "an older build's row was taken as this attempt's own"
        );
        let recycled = throttle::Target {
            created: 999,
            ..ours
        };
        assert!(
            !claim_holds(&[recycled], &ours),
            "one instance's claim was read against another's row"
        );
    }

    /// A release that never started has to report that it never started. `done` is the list the caller
    /// retires rows from, so a row there while the process still holds its limit is a live throttle
    /// whose only record was just deleted.
    #[test]
    fn a_release_that_never_started_names_every_row_as_refused() {
        let rows = [
            throttle::Target {
                pid: 7,
                created: 111,
                priority: 0x20,
                power: true,
                claim: 0xB,
            },
            throttle::Target {
                pid: 9,
                created: 222,
                priority: 0x40,
                power: false,
                claim: 0xC,
            },
        ];
        let rel = refused_all(&rows, "the ledger is another run's");
        assert!(
            rel.done.is_empty(),
            "a refused sweep was reported as released: {:?}",
            rel.done
        );
        assert_eq!(
            rel.failed.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            rows.to_vec(),
            "a row this release could not reach went unreported"
        );
        assert!(
            rel.failed
                .iter()
                .all(|(_, why)| why == "the ledger is another run's"),
            "the refusal lost the reason the sidecar gave"
        );
    }

    /// A release is asked for rows, and the ledger answers with the rows it holds. Writing from the
    /// caller's copy is what restores a process to a class the newer application never saved and then
    /// deletes the record that newer application needs, so a row under somebody else's claim is refused
    /// instead: a limit left standing can still be undone, a stranger's record cannot be put back.
    #[test]
    fn a_release_is_written_from_the_rows_the_ledger_holds() {
        let ours = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: false,
            claim: 0xB,
        };
        // The same instance, throttled again after this release read it: the file's class is the union
        // `merge_record` proved, and its claim says which release may delete the row.
        let newer = throttle::Target {
            priority: 0x40,
            power: true,
            claim: 0xD,
            ..ours
        };
        let (owed, moved) = reconcile(&[newer], &[ours]);
        assert!(
            owed.is_empty(),
            "a moved claim was released from the stale row"
        );
        assert_eq!(
            moved.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![ours],
            "the caller was never told which row it lost"
        );
        assert!(
            moved[0].1.contains("newer application's claim"),
            "the refusal lost the reason the row was skipped"
        );

        // Two caller rows answering to one instance: an old ledger holds unstamped rows nobody can tell
        // apart, and answering both from the single record restores that process twice while printing
        // the pid in the released count twice over.
        let twin = throttle::Target { claim: 0xE, ..ours };
        let legacy = throttle::Target { claim: 0, ..ours };
        let (owed, moved) = reconcile(&[legacy], &[ours, twin]);
        assert_eq!(owed, vec![legacy], "one record answered for two rows");
        assert_eq!(
            moved.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![twin],
            "the row left unanswered was not reported"
        );

        // The row the file does hold under this very claim goes out as the file's copy, not the
        // caller's: the folded class is the one an earlier application saved.
        let folded = throttle::Target {
            priority: 0x40,
            ..ours
        };
        let (owed, moved) = reconcile(&[folded], &[ours]);
        assert_eq!(
            owed,
            vec![folded],
            "the release restored from its own reading"
        );
        assert!(moved.is_empty(), "its own row was called somebody else's");

        // An older build's row carries no claim, so nobody else can prove the row is theirs to spend.
        let legacy = throttle::Target { claim: 0, ..ours };
        let (owed, moved) = reconcile(&[legacy], &[ours]);
        assert_eq!(owed, vec![legacy]);
        assert!(moved.is_empty());

        // No row on the ledger at all is the shape of a journal entry whose final write refused: the
        // throttle is real, it has no other undo, and the caller's row is the only one there is.
        let (owed, moved) = reconcile(&[], &[ours]);
        assert_eq!(owed, vec![ours]);
        assert!(moved.is_empty());
    }

    /// A throttle whose row vanished is written back only while the process shows the write standing. An
    /// IDLE the journal did not find in place is that proof and an unreadable class does not refute it;
    /// a raised class is, because the release that raised it had to clear its hint before it could retire
    /// a row — and a row claiming a hint the process does not have is the worse residue, since nothing can
    /// ever release it and the ledger goes on calling the instance throttled.
    #[test]
    fn a_lost_row_is_written_back_unless_the_class_proves_it_spent() {
        let saved_normal = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: false,
            claim: 0xB,
        };
        let idle_now = throttle::Target {
            priority: throttle::IDLE_CLASS,
            ..saved_normal
        };
        assert!(
            owed_anywhere(Some(throttle::IDLE_CLASS), &saved_normal, &idle_now),
            "the IDLE this call wrote is still on the process and no record says so"
        );
        assert!(
            owed_anywhere(None, &saved_normal, &idle_now),
            "a class that cannot be read was reported as proof the throttle was lifted"
        );
        assert!(
            !owed_anywhere(Some(0x20), &saved_normal, &idle_now),
            "a process back at its own class with nothing else owed still claimed a row"
        );
        // The hint follows the class rather than outranking it: `set_as` retires a row only once its
        // lever is off, so a raised class is also a cleared hint, and writing the row back anyway would
        // strand an obligation no release can ever pay.
        let hinted = throttle::Target {
            power: true,
            ..idle_now
        };
        assert!(
            !owed_anywhere(Some(0x20), &saved_normal, &hinted),
            "a row was recreated for a hint the release that raised the class already took off"
        );
        // Still at IDLE with the hint behind it: the class was this call's to find, so the row names the
        // lever and nothing else.
        let was_idle = throttle::Target {
            priority: throttle::IDLE_CLASS,
            ..saved_normal
        };
        assert!(
            !owed_anywhere(Some(throttle::IDLE_CLASS), &was_idle, &idle_now),
            "a call that changed no class and landed no hint was reported as owing a row"
        );
        assert!(
            owed_anywhere(Some(throttle::IDLE_CLASS), &was_idle, &hinted),
            "the hint this call landed was dropped with a class this call did not move"
        );
        assert!(
            owed_anywhere(None, &was_idle, &idle_now),
            "a class that cannot be read let the row be dropped as spent"
        );
        assert!(
            !owed_anywhere(Some(0x80), &was_idle, &idle_now),
            "a raised class with no lever behind it owes no row"
        );
    }

    /// The row this path writes back is an undo for a throttle that is in force, so a row the ledger
    /// already holds for the instance keeps the claim on it: the run that stamped that claim is the one
    /// whose release can prove the row is its own to delete, and a recovery that re-stole it left a live
    /// limit no release could retire.
    #[test]
    fn a_row_written_back_leaves_a_newer_claim_alone() {
        let ours = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let newer = throttle::Target {
            priority: 0x40,
            power: false,
            claim: 0xB,
            ..ours
        };
        let mut rows = vec![newer];
        let kept = recover_row(&mut rows, ours, procs::Stamp::At(111), Some(0x20)).unwrap();
        assert_eq!(
            (kept.claim, kept.priority, kept.power),
            (0xB, 0x40, true),
            "the recovery rewrote a newer application's claim, or lost the lever it landed"
        );
        assert_eq!(rows.len(), 1, "the instance ended up with two rows");
        let mut empty: Vec<throttle::Target> = Vec::new();
        let appended = recover_row(&mut empty, ours, procs::Stamp::At(111), Some(0x40)).unwrap();
        assert_eq!(
            (appended.claim, appended.priority, appended.power),
            (0xA, 0x20, true),
            "a throttle in force with no row at all is what this path exists to record"
        );
    }

    /// An append is a claim that a limit is standing, so it has to be proved against the process the
    /// row names. Three readings that say it is not: the class is back where the record saved it (the
    /// release finished and the journal outlived it), the pid changed hands, and the process is gone.
    /// The first of these used to be written straight back — a row resurrecting a throttle nobody owed,
    /// which the next release then reported as a debt it could not pay.
    #[test]
    fn a_lost_row_is_only_appended_for_an_instance_still_under_the_limit() {
        let ours = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let mut rows: Vec<throttle::Target> = Vec::new();
        let class_back = throttle::Target {
            power: false,
            ..ours
        };
        let restored = recover_row(&mut rows, class_back, procs::Stamp::At(111), Some(0x20));
        assert!(
            restored.is_none(),
            "a process back at its own class was given a new undo"
        );
        // The other half of the row: an instance whose class reads back exactly as the record saved
        // because this tool *found* it idling, with a power request the write landed on top of it. The
        // class says nothing about that lever, and refusing the row here is what left the request
        // running with no record anywhere for it.
        let mut hint_rows: Vec<throttle::Target> = Vec::new();
        let hinted = recover_row(&mut hint_rows, ours, procs::Stamp::At(111), Some(0x20)).unwrap();
        assert!(
            hinted.power,
            "a row appended for a landed power request lost the lever it records"
        );
        let mut reused_rows: Vec<throttle::Target> = Vec::new();
        let reused = recover_row(&mut reused_rows, ours, procs::Stamp::At(999), Some(0x40));
        assert!(
            reused.is_none(),
            "a row was appended for a pid somebody else is standing on"
        );
        let mut gone_rows: Vec<throttle::Target> = Vec::new();
        let gone = recover_row(&mut gone_rows, ours, procs::Stamp::Exited, Some(0x40));
        assert!(gone.is_none(), "an exited process still owes a restore");
        assert!(
            rows.is_empty() && reused_rows.is_empty() && gone_rows.is_empty(),
            "a refusal still wrote a row"
        );
        // A refusal to identify the process is not proof the limit is gone, and the worse mistake is a
        // live IDLE throttle with no record anywhere.
        let mut later: Vec<throttle::Target> = Vec::new();
        let unreadable = recover_row(&mut later, ours, procs::Stamp::Unknown, Some(0x40)).unwrap();
        assert_eq!(unreadable.claim, 0xA);
        // The same reading for a row that saved no class at all: the process is at IDLE because of the
        // write, not because a restore put it there, so the record is owed. A fresh list, because
        // `ours` above now owns that instance's row and the append is not what this asks.
        let mut blind_rows: Vec<throttle::Target> = Vec::new();
        let blind = throttle::Target {
            priority: 0,
            power: false,
            ..ours
        };
        let hinted =
            recover_row(&mut blind_rows, blind, procs::Stamp::At(111), Some(0x40)).unwrap();
        assert_eq!(hinted.priority, 0, "a power-only row was refused");
    }

    /// The write requires a ledger row owned by the applying call.
    #[test]
    fn a_write_is_only_authorised_by_a_row_that_still_stands() {
        let journaled = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        // A different claim can finalize or retire its row without accounting for this write.
        let ours = vec![journaled];
        assert!(row_stands(&ours, &journaled));
        let newer = vec![throttle::Target {
            claim: 0xB,
            ..journaled
        }];
        assert!(!row_stands(&newer, &journaled));
        assert!(!row_stands(
            &[throttle::Target {
                claim: 0,
                ..journaled
            }],
            &journaled
        ));
        // The release that retired the row is the answer this refuses: a process written now carries a
        // lever no record names, and for an instance already idling no reading can tell that from a
        // throttle that was spent.
        assert!(!row_stands(&[], &journaled));
        // The number survived, the instance did not.
        let stranger = vec![throttle::Target {
            created: 999,
            claim: 0xC,
            ..journaled
        }];
        assert!(!row_stands(&stranger, &journaled));
    }

    /// Restore all releases what the ledger says is throttled now, not what this run remembers.
    #[test]
    fn the_restore_all_sweep_answers_from_the_rows_on_disk() {
        let tracked = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let current = throttle::Target {
            priority: 0x40,
            claim: 0xB,
            ..tracked
        };
        let swept = release_sweep(&[tracked], &[current]);
        assert_eq!(
            swept.len(),
            1,
            "one instance was offered to the sweep twice"
        );
        assert_eq!(
            swept[0].claim, 0xB,
            "the track's older claim was released instead of the ledger's current one"
        );
        assert_eq!(
            swept[0].priority, 0x40,
            "the class the ledger folded was not the one handed over"
        );
        // A row the file has lost stays with the sweep: an instance this engine throttled and a
        // release never retired still needs its class back.
        let unrecorded = throttle::Target {
            pid: 9,
            created: 222,
            ..tracked
        };
        let swept = release_sweep(&[tracked, unrecorded], &[current]);
        assert_eq!(swept.len(), 2, "a tracked instance was dropped");
        assert!(
            swept.iter().any(|t| t.pid == 9 && t.claim == 0xA),
            "the row with no record behind it was not released"
        );
        // A legacy row on disk carries no stamp, so it cannot name the instance to restore; the
        // stamped row in the track is the one the sweep may act on.
        let legacy = throttle::Target {
            created: 0,
            claim: 0,
            ..tracked
        };
        let swept = release_sweep(&[tracked], &[legacy]);
        assert_eq!(swept.len(), 1);
        assert_eq!(
            swept[0].created, 111,
            "an unstamped ledger row displaced the stamped one"
        );
    }

    /// A soft limit is only in force while a row stands for it; a filter is its own effect.
    #[test]
    fn a_throttle_without_rows_leaves_the_track_inactive() {
        let row = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        assert!(
            !action_stands(Action::Throttle, &[]),
            "a throttle whose rows were all refused was counted as applied"
        );
        assert!(action_stands(Action::Throttle, &[row]));
        // A block that released the soft limit on the way in still blocks: its effect is the filter,
        // and it is spent by `unblock`, not by the row count.
        assert!(action_stands(Action::Block, &[]));
        assert!(action_stands(Action::CutUdp, &[]));
        assert!(action_stands(Action::None, &[]));
    }

    /// A refresh finalises the flag this call speculated, and no more than that. The row it journaled
    /// onto can already owe a power request to an earlier claim, and a hint this call had refused is not
    /// that obligation's release: the class survives in the ledger, and so does the lever, or the next
    /// release restores the priority, reports success, and retires a row that leaves the process sitting
    /// on a power throttle nothing mentions.
    #[test]
    fn a_refresh_finalises_its_own_flag_not_the_one_it_inherited() {
        let earlier = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let journal = throttle::Target {
            priority: 0x40,
            power: true,
            claim: 0xB,
            ..earlier
        };
        let mut rows = vec![earlier];
        let (pending, prior) = fold_row(&mut rows, journal);
        assert!(
            pending.power && pending.claim == 0xB,
            "the journal did not carry the earlier obligation into this claim: {pending:?}"
        );
        // This call read a process already throttled, and its own power request was refused.
        let written = throttle::Target {
            priority: 0x40,
            power: false,
            claim: 0xB,
            ..earlier
        };
        let settled = settle_row(&written, prior);
        assert!(
            settled.power,
            "a refresh cleared an obligation the earlier claim left behind"
        );
        assert_eq!(settled.claim, 0xB);
        // Folded back over the journal it is the same claim as, the row still owes both levers and keeps
        // the class the ledger held rather than this call's reading of an already-lowered process.
        let row = merge_record(pending, settled);
        assert!(
            row.power,
            "the union the ledger writes lost the inherited flag"
        );
        assert_eq!(row.priority, 0x20);
        // With nothing before it, the refresh is the whole story: a hint nobody set is not owed.
        assert!(
            !settle_row(&written, None).power,
            "the speculative flag survived its own finalisation"
        );
    }

    /// The flag has to survive the write *and* the one after it. `apply` hands its row to the track, and
    /// the next flush folds the track back over the ledger as the same claim — which finalises rather
    /// than unions — so the raw reading would clear on that later write exactly what the refresh had
    /// just settled. The settled row is the one that has to travel; this is the fold that says so.
    #[test]
    fn a_refresh_hands_the_settled_row_to_the_flush_that_follows() {
        let earlier = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x20,
            power: true,
            claim: 0xA,
        };
        let journal = throttle::Target {
            priority: 0x40,
            power: true,
            claim: 0xB,
            ..earlier
        };
        let mut rows = vec![earlier];
        let (pending, prior) = fold_row(&mut rows, journal);
        let written = throttle::Target {
            priority: 0x40,
            power: false,
            claim: 0xB,
            ..earlier
        };
        let settled = settle_row(&written, prior);
        let refreshed = merge_record(pending, settled);
        assert!(refreshed.power, "the refresh itself lost the flag");
        // Same claim, so the fold finalises: handed the raw reading, the flush empties the ledger row
        // that the refresh had just filled. Nothing in `merge_record` can be changed to fix that — the
        // raw reading is a false answer about this claim, and the settled row is the true one.
        assert!(
            !merge_record(refreshed, written).power,
            "the trap this test exists for: a same-claim flush of the raw reading clears the obligation"
        );
        assert!(
            merge_record(refreshed, settled).power,
            "the row `apply` hands back has to be the settled one"
        );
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

    /// What a pid answers belongs to the number, what it means belongs to the row. Classified once and
    /// reused, the refusal an unstamped legacy row meets on a number somebody else holds becomes the
    /// answer for the stamped row beside it — and the row that still describes a throttle in place is
    /// deleted, leaving the next run nothing to release and a process soft-limited for good.
    #[test]
    fn a_release_sweep_classifies_each_row_of_a_pid() {
        let legacy = row(4400, 0);
        let stamped = row(4400, 9_000);
        // The OS will not say who holds pid 4400 now: a protected process, or one still on its way out.
        let dark = procs::Stamp::Unknown;
        assert!(
            row_survives(&stamped, &[(legacy, dark, Some(0x20))]),
            "an unstamped row's refusal was read as the verdict for a stamped one"
        );
        // The legacy row itself, on a number that is free again, is spent and goes: that is the reading
        // the sweep was asked for.
        assert!(
            !row_survives(&legacy, &[(legacy, procs::Stamp::Exited, None)]),
            "the row this release finished stayed in the ledger"
        );
        // A stamped row whose own instance exited goes for the same reason.
        assert!(
            !row_survives(&stamped, &[(stamped, procs::Stamp::Exited, None)]),
            "a row outlived the process it recorded"
        );
        // A row under another number is not this release's to prune, and the pid gate is consulted
        // before any reading of the first one.
        assert!(
            row_survives(&row(4401, 9_000), &[(legacy, procs::Stamp::Exited, None)]),
            "a release on one pid emptied another one's row"
        );
    }

    /// A row nobody stamped describes whichever instance holds the number, so the lever recorded in it
    /// is not an obligation any later instance inherits. `fold_row` matches an unstamped row against
    /// anything — the rule that lets a file from an older build be released at all — and a refresh that
    /// reads that match as inheritance carries a hint nobody set onto a process that never had one.
    #[test]
    fn an_unstamped_row_carries_no_lever_into_a_later_instance() {
        let legacy = throttle::Target {
            power: true,
            ..row(7, 0)
        };
        let journal = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: true,
            claim: 0xB,
        };
        let mut rows = vec![legacy];
        let (_pending, prior) = fold_row(&mut rows, journal);
        assert!(
            prior.is_some_and(|p| p.power),
            "the fold is expected to match an unstamped row, which is what this pins"
        );
        // This call's own power request was refused, and the row it inherits a flag from named no
        // instance at all.
        let written = throttle::Target {
            pid: 7,
            created: 111,
            priority: 0x40,
            power: false,
            claim: 0xB,
        };
        assert!(
            !settle_row(&written, prior).power,
            "a refresh inherited a lever from a row that described no instance"
        );
        // The fold runs the same rule as the settle, because they answer the same question: an old
        // file's obligations are not somebody else's to undo.
        assert!(
            !merge_record(legacy, written).power,
            "merge_record carried an unstamped row's lever onto a new instance"
        );
        // And the inheritance that *is* owed still is: one instance, two claims, both levers standing.
        let stamped = throttle::Target {
            created: 111,
            ..legacy
        };
        assert!(
            merge_record(stamped, written).power,
            "the union an instance owes was refused along with the one nobody inherits"
        );
    }

    /// `merged` is what the panel renders as "in effect", and since the subscribed rows go *behind* the
    /// operator's file, a list can reach the merge and contribute nothing: every one of its rows answers
    /// to an id this machine already holds and is dropped. Reporting that list as in effect, with the
    /// counts its cache happens to hold, is how an operator ends up defending a name no rule carries.
    #[test]
    fn a_list_shadowed_by_the_local_table_is_not_reported_in_effect() {
        use crate::rules::feed::Meta;
        use crate::rules::{Conf, Rule, Tier};
        let row = |id: &str, domains: &[&str]| Rule {
            id: id.into(),
            family: "F".into(),
            kind: crate::rules::Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            tier: Tier::Observe,
            conf: Conf::Suspect,
            weight: 1,
            note: String::new(),
        };
        let list = |ids: &[&str]| Meta {
            url: "https://pub.example/lists/community.json".into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
            rules: ids.len(),
            endpoints: 4,
            ..Default::default()
        };
        // Two feeds, and the registry took one row out of the six they offered.
        let mut metas = vec![list(&["qykernel"]), list(&["mine-net", "vendor-x"])];
        let rows = [row("mine-net", &["a.example", "b.example"])];
        let admitted: Vec<&Rule> = rows.iter().collect();
        let lines = admit_lists(&mut metas, &admitted);

        assert!(
            !metas[0].merged,
            "a fully shadowed list claimed to be merged"
        );
        assert!(metas[1].merged, "a list with a row in the table is merged");
        assert_eq!(lines.len(), 2, "one line per list, either way");
        assert_eq!(
            lines[0].kind,
            Kind::Fail,
            "nothing entered the table and the run called it information"
        );
        // The id is the actionable half: the fix is to rename one of the two rules.
        assert!(
            lines[0].text.contains("qykernel"),
            "the shadowed row was not named: {}",
            lines[0].text
        );
        assert!(
            lines[1].text.contains("vendor-x"),
            "the row left out of a partial merge was not named: {}",
            lines[1].text
        );
        // A partial list reports what entered, not what the cache holds: two endpoints here, four there.
        assert!(
            lines[1].text.contains("2"),
            "the admitted endpoint count is missing: {}",
            lines[1].text
        );
        // A list that named no ids at all merged nothing, whatever its sidecar claims.
        let mut orphan = vec![list(&[])];
        let l = admit_lists(&mut orphan, &[]);
        assert!(!orphan[0].merged, "an empty list reported itself in effect");
        assert_eq!(l.len(), 1);
    }
}
