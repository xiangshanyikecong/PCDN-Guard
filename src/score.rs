use std::collections::HashMap;

use crate::collect::sampler::{ProcStat, Snapshot};
use crate::rules::{Kind, Registry, Tier};

const KB: f64 = 1024.0;

/// The rate that counts as a measured upload rather than an apportioned one. Everything below it can
/// only be a share of the NIC residual, and an estimate must not be able to earn a kernel filter.
const MEASURED_UP: f64 = 256.0 * KB;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Clean,
    Watch,
    Suspect,
    Likely,
    Act,
}

impl Level {
    /// The protocol value: written to `decisions.log`, matched by `theme::level_color`, printed
    /// as a CLI table column. Language must not touch it — see [`Level::as_label`].
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Clean => "clean",
            Level::Watch => "watch",
            Level::Suspect => "suspect",
            Level::Likely => "likely",
            Level::Act => "act",
        }
    }

    /// What an operator reads. Four of these are two Han characters, so a table column stays
    /// narrow in Chinese and wide in English; the widths in `gui` are set for the longer pair.
    pub fn as_label(self) -> &'static str {
        match self {
            Level::Clean => ts!("正常", "clean"),
            Level::Watch => ts!("关注", "watch"),
            Level::Suspect => ts!("可疑", "suspect"),
            Level::Likely => ts!("高度疑似", "likely"),
            Level::Act => ts!("建议处置", "act"),
        }
    }

    /// Quiet to loud, the order the panel lists them in.
    pub const ALL: &'static [Level] = &[
        Level::Clean,
        Level::Watch,
        Level::Suspect,
        Level::Likely,
        Level::Act,
    ];

    /// Read a protocol token back. `Panel` and `ProcRow` carry `as_str`, not the enum, so the
    /// front ends go through here to get a label without inventing a second table.
    pub fn parse(s: &str) -> Option<Level> {
        Self::ALL.iter().copied().find(|l| l.as_str() == s)
    }
}

/// How far a verdict may go, quietest first. The `Ord` is what `guard` uses to merge the
/// strongest claim across the pids of one image, so the declaration order *is* the ladder.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Action {
    #[default]
    None,
    /// Scheduling priority only: keeps every packet, degrades the process under load.
    Throttle,
    /// Cut the datagram path and leave TCP alone. The upload a node client actually makes is
    /// UDP/QUIC, which the TCP attribution never sees, so this is the strong form of a limit:
    /// the process keeps its control plane and its DNS and stops carrying other people's bytes.
    CutUdp,
    /// Every packet, both families, both directions.
    Block,
}

impl Action {
    /// Protocol value, as [`Level::as_str`]: `state.json`, the CLI columns, `verb()`'s match.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::None => "-",
            Action::Throttle => "throttle",
            Action::CutUdp => "cut-udp",
            Action::Block => "block",
        }
    }

    pub fn as_label(self) -> &'static str {
        match self {
            Action::None => ts!("无", "-"),
            Action::Throttle => ts!("软限速", "throttle"),
            Action::CutUdp => ts!("阻断 UDP", "cut udp"),
            Action::Block => ts!("硬封断", "block"),
        }
    }

    /// Needs the filter engine, i.e. elevation. A throttle does not, which is why soft-limit
    /// mode still does something on a standard account.
    pub fn needs_wfp(self) -> bool {
        matches!(self, Action::CutUdp | Action::Block)
    }
}

/// How far the guard is allowed to go, independent of what the evidence says.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    Default,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Observing is the safe default, in the config file and in a fresh panel.
    #[default]
    Observe,
    SoftLimit,
    HardBlock,
}

impl Mode {
    /// The config-file spelling, and what `--mode` takes. `clap::ValueEnum` derives its own
    /// names from the variants, so this string is the one an operator types and reads back.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::SoftLimit => "soft-limit",
            Mode::HardBlock => "hard-block",
        }
    }

    pub fn as_label(self) -> &'static str {
        match self {
            Mode::Observe => ts!("观察", "observe"),
            Mode::SoftLimit => ts!("软限速", "soft-limit"),
            Mode::HardBlock => ts!("硬封断", "hard-block"),
        }
    }
}

#[derive(Debug)]
pub struct Verdict {
    pub score: u16,
    pub level: Level,
    pub action: Action,
    pub rule: Option<String>,
    pub family: Option<String>,
    pub tier: Tier,
    pub evidence: Vec<String>,
    /// The TCP-measured persistence behind this verdict, in windows. `guard` needs it because the
    /// step from a datagram cut to a block is the one place a block is decided outside the judge —
    /// and that step has to answer to the same history the judge's own gate demands.
    pub tcp_streak: u32,
}

#[derive(Default)]
struct Trend {
    ewma_up: f64,
    active: u32,
    /// The same persistence counted on this process's own TCP bytes only. `active` grows on any
    /// attributed window, and a window whose upload is entirely an apportioned UDP estimate says
    /// nothing about how steady TCP has been — which is the one thing a full block is decided on.
    ///
    /// Capped at [`BLOCK_TCP_WINDOWS`], because a balance worth more than the gate can spend is one a
    /// process can carry on readings it stopped producing. The ceiling is what makes silence cost the
    /// pile instead of merely trimming it: eight windows without a TCP reading empty the balance however
    /// it was built, and every window between readings costs a point of the same short supply.
    tcp_active: u32,
}

impl Trend {
    /// Charge one window of silence to the TCP balance: a brief idle second is a node's own schedule and
    /// costs one window, and since the balance never exceeds the requirement, a stretch of silence as
    /// long as the requirement is out of it entirely.
    fn tcp_quiet(&mut self) {
        self.tcp_active = self.tcp_active.saturating_sub(1);
    }
}

const BROWSERS: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "brave.exe",
    "vivaldi.exe",
    "360se.exe",
    "360chromex.exe",
    "qqbrowser.exe",
    "ucbrowser.exe",
];

const PROXY_HINTS: &[&str] = &[
    "clash", "mihomo", "sing-box", "v2ray", "xray", "surge", "trojan",
];

/// Owned rather than borrowed so an engine can keep the rule set and its per-pid streak
/// history in the same struct.
pub struct Judge {
    reg: std::sync::Arc<Registry>,
    /// Streaks are held per process *instance*. A bare pid survives a restart, so a fresh
    /// copy of the same executable would inherit the punishment its predecessor earned —
    /// and `created` is the only field that says whether this pid is still the same process.
    hist: HashMap<(u32, u64), Trend>,
}

impl Judge {
    pub fn new(reg: std::sync::Arc<Registry>) -> Self {
        Self {
            reg,
            hist: HashMap::new(),
        }
    }
    pub fn evaluate<'s>(
        &'s mut self,
        snap: &'s Snapshot,
        mode: Mode,
    ) -> Vec<(&'s ProcStat, Verdict)> {
        // A process that moved nothing in this window is not in the sample at all — the collector only
        // reports pids with traffic — so its row is dropped rather than held. That is the strictest
        // form of the freshness bound on `BLOCK_TCP_WINDOWS`: a node that exits, sleeps, or goes quiet
        // for a single sample starts its persistence over, and a restart starts it over through the key,
        // which carries the creation time. Nothing has to decay here: every row that survives is scored
        // again in this same call, which is where the ewma and the streaks are rewritten.
        self.hist.retain(|(pid, created), _| {
            snap.procs
                .iter()
                .any(|p| p.pid == *pid && p.created == *created)
        });
        snap.procs
            .iter()
            .map(|p| {
                let v = self.one(p, snap, mode);
                (p, v)
            })
            .collect()
    }

    fn one(&mut self, p: &ProcStat, snap: &Snapshot, mode: Mode) -> Verdict {
        let rule = self.reg.match_proc(&p.name, &p.image);
        let up = p.up();
        let t = self.hist.entry((p.pid, p.created)).or_default();
        t.ewma_up = t.ewma_up * 0.5 + up * 0.5;
        // The streak is what the enforcement ladder is gated on, so only a window that measured this
        // process may lengthen it. In a blind window `up` is an apportionment of one NIC counter, and
        // seven of them would otherwise carry a single measured 300 KB/s window past `Block`.
        // Such a window earns nothing, but it does not reset either: an ETW hiccup lasting one sample
        // would otherwise throw away the history the measured windows built and make the node climb
        // from zero again, which is a punishment the reader's failure would be paying for. The gap does
        // the same work the row deletion at `evaluate` does for a silent process — a blind stretch as
        // long as the persistence requirement erases the balance rather than freezing it.
        if snap.tcp_blind() {
            t.tcp_quiet();
        } else {
            if up > 128.0 * KB {
                t.active += 1;
            } else {
                t.active = 0;
            }
            // The second count is the one a block is authorized from, and it moves on TCP alone. A
            // window spent entirely off TCP does not acquit what the process proved on TCP — an idle
            // second is a gap in a node's schedule — so it decays rather than resetting; but it earns
            // nothing either, and it cannot bank more than the requirement can spend.
            if p.tcp_up > 128.0 * KB {
                t.tcp_active = (t.tcp_active + 1).min(BLOCK_TCP_WINDOWS);
            } else {
                t.tcp_quiet();
            }
        }

        let mut score: i32 = 0;
        let mut evidence: Vec<String> = Vec::new();
        let push = |pts: i32, line: String, score: &mut i32, ev: &mut Vec<String>| {
            *score += pts;
            ev.push(format!("+{pts:<2} {line}"));
        };

        if up < 16.0 * KB && rule.map(|r| r.kind != Kind::Proxy).unwrap_or(true) {
            let kbps = up / KB;
            return Verdict {
                score: 0,
                level: Level::Clean,
                action: Action::None,
                tcp_streak: t.tcp_active,
                rule: rule.map(|r| r.id.clone()),
                family: rule.map(|r| r.family.clone()),
                tier: rule.map(|r| r.tier).unwrap_or(Tier::Observe),
                evidence: vec![t!(
                    "上行 {kbps:.0} KB/s — 低于阈值",
                    "up {kbps:.0} KB/s — below the floor"
                )],
            };
        }

        // Share of the wire is only meaningful when the wire was actually measured above
        // this flow: same-host traffic, a tunnel around the sampled adapter, or a stalled
        // counter all give nic_up < up, and dividing then invents a 100% uplink.
        // The same sanity test the sampler applies to its residual: if the TCP attribution in
        // total already exceeds what the adapter carried, the adapter is not carrying it, and
        // every flow's "share" is a division by the wrong denominator.
        // The sampler's own verdict on that denominator comes first: a window whose subtraction was
        // void could not bound what its *other* adapters moved, so this counter is not the whole
        // uplink either. Its `tcp_up_total <= nic_up * 1.25` can still pass there — a quiet
        // second with a stalled tunnel counter looks exactly like a clean one — and the share would
        // then be a fraction of a number the collector has already refused to divide by.
        let on_wire = snap.uplink_ok() && snap.tcp_up_total <= snap.nic_up * 1.25;
        let share = if on_wire && snap.nic_up > 16.0 * KB {
            (up / snap.nic_up).min(1.0)
        } else {
            0.0
        };
        let mbps = up * 8.0 / 1_000_000.0;
        let pts = if mbps >= 8.0 {
            26
        } else if mbps >= 3.0 {
            20
        } else if mbps >= 1.0 {
            14
        } else if up >= 250.0 * KB {
            8
        } else {
            0
        };
        if pts > 0 {
            push(
                pts,
                t!("上行 {mbps:.1} Mbps", "uploads {mbps:.1} Mbps"),
                &mut score,
                &mut evidence,
            );
        }
        let pts = if share >= 0.5 {
            10
        } else if share >= 0.25 {
            6
        } else if share >= 0.1 {
            3
        } else {
            0
        };
        if pts > 0 {
            let pct = share * 100.0;
            push(
                pts,
                // "%" in both arms: the tests look for this line by that token, so they keep
                // passing whichever language the process happens to speak.
                t!(
                    "占实测上行带宽的 {pct:.0}%",
                    "{pct:.0}% of the measured uplink"
                ),
                &mut score,
                &mut evidence,
            );
        }
        let pts = if t.active >= 8 {
            16
        } else if t.active >= 4 {
            12
        } else if t.active >= 2 {
            6
        } else {
            0
        };
        if pts > 0 {
            let streak = t.active;
            push(
                pts,
                t!(
                    "连续 {streak} 个窗口保持",
                    "held for {streak} consecutive windows"
                ),
                &mut score,
                &mut evidence,
            );
        }
        let pts = if p.udp_fanout >= 64 {
            22
        } else if p.udp_fanout >= 24 {
            16
        } else if p.udp_fanout >= 8 {
            10
        } else if p.udp_fanout >= 3 {
            4
        } else {
            0
        };
        if pts > 0 {
            // `udp_fanout` counts UDP sockets bound to a non-loopback address: the endpoint table
            // has no remote column, so nothing here knows who is on the far side of one. Calling
            // them "outward peers" would promise a measurement the kernel does not offer.
            let bound = p.udp_fanout;
            push(
                pts,
                // "P2P" stays in both arms, for the same reason as "%" above.
                t!(
                    "{bound} 个已绑定的非回环 UDP 端点（P2P 发散）",
                    "{bound} bound non-loopback UDP endpoints (P2P fan-out)"
                ),
                &mut score,
                &mut evidence,
            );
        }
        let churn = (p.opens + p.closes) as f64 / snap.secs.max(0.5);
        let pts = if churn >= 20.0 {
            10
        } else if churn >= 5.0 {
            5
        } else {
            0
        };
        if pts > 0 {
            push(
                pts,
                t!(
                    "每秒 {churn:.0} 次 TCP 连接与关闭（对端抖动）",
                    "{churn:.0} TCP opens+closes/s (peer churn)"
                ),
                &mut score,
                &mut evidence,
            );
        }
        if p.tcp_listen > 0 {
            let listen = p.tcp_listen;
            push(
                6,
                t!(
                    "监听 {listen} 个公网 socket",
                    "listens on {listen} public socket(s)"
                ),
                &mut score,
                &mut evidence,
            );
        }
        if p.tcp_up >= 500.0 * KB && p.tcp_down >= 500.0 * KB {
            let r = p.tcp_up / p.tcp_down.max(1.0);
            if (0.2..5.0).contains(&r) {
                push(
                    8,
                    t!(
                        "上行为下行的 {r:.1} 倍 — 在中转，不是在消费",
                        "symmetric {r:.1}:1 down/up — relaying, not consuming"
                    ),
                    &mut score,
                    &mut evidence,
                );
            }
        }
        let peers = p.tcp_peers;
        let pts = if peers >= 48 && p.tcp_up >= MEASURED_UP {
            16
        } else if peers >= 24 && p.tcp_up >= MEASURED_UP {
            11
        } else if peers >= 12 {
            5
        } else {
            0
        };
        if pts > 0 {
            // Unlike the UDP side, this is a measured remote: the TCP table names the peer. It is
            // still a floor rather than a rate — a peer that opened and closed between two snapshots
            // is not in it — and the top tiers ask for upload with it, because a browser holds as
            // many endpoints as a node does while it is only ever downloading.
            push(
                pts,
                t!(
                    "{peers} 个不同的 TCP 对端（节点扇出）",
                    "{peers} distinct TCP peers (node fan-out)"
                ),
                &mut score,
                &mut evidence,
            );
        }
        if let Some(r) = rule.filter(|r| r.weight > 0) {
            let id = r.id.clone();
            let family = r.family.clone();
            let weight = r.weight;
            push(
                weight as i32,
                t!("名称命中 {id}（{family}）", "name match {id} ({family})"),
                &mut score,
                &mut evidence,
            );
        }

        // Whether this window's TCP byte counts describe *this* process. The sampler keeps an
        // unproven pid's bytes in `tcp_up_total` and out of its row, and a reader that stopped
        // delivering counted nothing per process at all. Either way the only upload figure left is
        // the apportioned NIC residual — and that apportionment is weighted by the socket count
        // below, so without this gate a process would be convicted on a number it manufactured by
        // holding sockets. A quiet TCP window is not in here: with the reader alive, an empty delta
        // means the traffic really is off TCP, which is the case the residual exists to describe.
        let attributed = !snap.tcp_blind() && !p.unproven;
        // Where the upload actually lives. A node client pushes datagrams, and the TCP provider
        // never reports those, so the endpoint count and the apportioned residual have to be
        // read together. Two shapes earn the flag: many bound sockets (a node talking to dozens
        // of peers, one socket each) or a handful of sockets moving megabytes (a node that
        // multiplexes peers over few bound ports). A game holding two quiet sockets is neither,
        // and one socket is not a signature: every DNS client, voice app and game owns one, and a
        // lone socket would take the whole residual on the strength of its weight alone.
        // Every arm needs an estimate that exists. A window that could not bound its subtraction
        // reports the residual as 0 on purpose (`sampler::residual`), and a datagram cut decided from
        // fan-out alone there is the hole the void was written to close: the sampler has just said it
        // cannot tell UDP from TCP this window, which is not a finding to cut on.
        let udp_heavy = attributed
            && p.udp_est_up > 0.0
            && (p.udp_fanout >= 24
                || (p.udp_fanout >= 8 && p.udp_est_up >= 1_000_000.0)
                || (p.udp_fanout >= 3 && p.udp_est_up >= 6_000_000.0));
        if udp_heavy && p.udp_est_up >= 2_000_000.0 {
            let (est, bound) = (p.udp_est_up * 8.0 / 1e6, p.udp_fanout);
            push(
                12,
                t!(
                    "约 {est:.1} Mbps 落在 TCP 之外，按它的 {bound} 个已绑定 UDP 端点分摊 — 这正是限速碰不到的部分",
                    "{est:.1} Mbps sits outside TCP, apportioned over its {bound} bound UDP endpoints — the part a priority cap cannot touch"
                ),
                &mut score,
                &mut evidence,
            );
        }

        let name = p.name.to_lowercase();
        let is_browser = BROWSERS.iter().any(|b| name == *b);
        let is_proxy = PROXY_HINTS.iter().any(|h| name.contains(h))
            || rule.is_some_and(|r| r.kind == Kind::Proxy);
        if is_proxy {
            evidence.push(t!(
                "-  本地代理：它的上行就是你的流量，不予处置",
                "-  local proxy: its upload is your traffic, left alone"
            ));
            score = 0;
        }
        if is_browser {
            evidence.push(t!(
                "-  浏览器进程：要先有针对站点的证据才能处置",
                "-  browser process: per-site evidence is required before acting"
            ));
            score = score.min(40);
        }
        if p.tcp_up_local > p.tcp_up * 2.0 && p.tcp_up_local > 256.0 * KB {
            let lb = p.tcp_up_local * 8.0 / 1e6;
            evidence.push(t!(
                "-  {lb:.1} Mbps 只走回环 — 本地客户端在连本地代理",
                "-  {lb:.1} Mbps stays on loopback — a local client talking to a local proxy"
            ));
            score = score.min(35);
        }
        // Nothing on TCP and no name match means the whole case rests on how the NIC residual was
        // split, and that split is shared with every other UDP-heavy pid. Only a fan-out large
        // enough to be the signature on its own may carry an action from there.
        let measured = p.tcp_up >= 64.0 * KB;
        // The block is the lever that reaches TCP bytes, so only measured TCP bytes may earn one.
        // 256 KB/s is the rate the volume ladder already treats as a real upload; below it the rest
        // of the case is apportioned residual, and an estimate answers with a cut at most.
        let measured_up = p.tcp_up >= MEASURED_UP;
        let named = rule.map(|r| r.weight > 0).unwrap_or(false);
        if !measured && !named && p.udp_est_up >= 128.0 * KB {
            let (est, bound) = (p.udp_est_up * 8.0 / 1e6, p.udp_fanout);
            if udp_heavy && p.udp_est_up >= 2_000_000.0 {
                evidence.push(t!(
                    "?   TCP 侧几乎看不到它（约 {est:.1} Mbps 在未归因里），但 {bound} 个已绑定 UDP 端点的发散本身就成立",
                    "?   almost nothing on TCP ({est:.1} Mbps of the unattributed side), but {bound} bound UDP endpoints is a signature by itself"
                ));
            } else {
                evidence.push(t!(
                    "-  上行几乎全在未归因侧（约 {est:.1} Mbps）且无名称匹配 —— 分摊出来的估计不足以支撑处置",
                    "-  almost all of its upload is in the unattributed side ({est:.1} Mbps) with no name match — an apportioned estimate is not a case"
                ));
                score = score.min(40);
            }
        }
        // A case built only on the residual may be reported but never acted on, so it gets the same
        // 40 the apportioned-estimate hatch uses: under `Suspect`, hence under every rung of
        // `decide`. The reason goes into the line too, because a dead pump and a quiet link look
        // identical in the rates and only the pump error says which one this window was.
        if snap.tcp_blind() {
            let why = match snap.etw_err.as_deref() {
                Some(e) => t!("（{e}）", " ({e})"),
                None => String::new(),
            };
            evidence.push(t!(
                "??  ETW 读取器已停止交付字节事件{why}：本窗口的 TCP 归因是盲的，上行只剩分摊的残余 — 只报告，不予处置",
                "??  the ETW reader has stopped delivering byte events{why}: this window's TCP attribution is blind, so the upload is only an apportioned residual — reported, not actioned"
            ));
            score = score.min(40);
        } else if p.unproven {
            // The sampler keeps an unproven pid's bytes in the totals and out of its row, so a row
            // that reaches here carrying upload is carrying a figure this window cannot attribute.
            let mine = p.up() * 8.0 / 1e6;
            evidence.push(t!(
                "??  记在这个 pid 名下的 {mine:.1} Mbps 没能确认归属 — 只报告，不予处置",
                "??  {mine:.1} Mbps charged to this pid was never tied to it — reported, not actioned"
            ));
            score = score.min(40);
        }
        if !snap.tcp_blind() && snap.unproven_up > 256.0 * KB {
            // Not this row's doing and not this row's evidence either: those bytes sit inside
            // `tcp_up_total`, so they hold the residual — and with it every UDP estimate graded
            // above — down by their size.
            let unproven = snap.unproven_up * 8.0 / 1e6;
            evidence.push(t!(
                "?   窗口内有 {unproven:.1} Mbps 来自身份未确认的 pid：计入总量，不计入任何进程",
                "?   {unproven:.1} Mbps came from a pid this window could not name: in the total, never in a row"
            ));
        }
        // The residual is a bound or it is nothing, and the two get said differently: a window that
        // could not subtract its other adapters has an unknown remainder, which the operator reading
        // this evidence needs to know before trusting the percentages above it.
        match snap.unattributed_up.filter(|g| *g > 256.0 * KB) {
            Some(g) => {
                let gap = g * 8.0 / 1e6;
                evidence.push(t!(
                    "?   上行中有 {gap:.1} Mbps 不在 TCP 事件覆盖内（UDP/QUIC 或隧道）",
                    "?   {gap:.1} Mbps of the uplink is not covered by TCP events (UDP/QUIC or tunnels)"
                ));
            }
            None if !snap.uplink_ok() => evidence.push(t!(
                "?   本窗口给不出未归因的上界：上行拆分数没能对上，上面的百分比别当真",
                "?   this window cannot bound the unattributed share: its uplink figures did not reconcile, so read the percentages above with that in mind"
            )),
            None => {}
        }

        let score = score.clamp(0, 130) as u16;
        let level = if score >= 85 {
            Level::Act
        } else if score >= 70 {
            Level::Likely
        } else if score >= 45 {
            Level::Suspect
        } else if score >= 25 {
            Level::Watch
        } else {
            Level::Clean
        };
        let tier = rule.map(|r| r.tier).unwrap_or(Tier::Observe);
        let tcp_streak = t.tcp_active;
        let action = decide(
            level,
            rule.map(|r| r.tier),
            mode,
            is_proxy,
            udp_heavy,
            measured_up,
            tcp_streak,
        );
        if action == Action::Throttle
            // Only in a hard-block run is the missing persistence what held the action back. Under
            // `--mode soft-limit` the clamp in `decide` is what produced the throttle, whatever the
            // streak said, and this line would have the operator waiting out a requirement that was
            // never the reason.
            && mode == Mode::HardBlock
            && rule.map(|r| r.tier) == Some(Tier::HardBlock)
            && level >= Level::Likely
            && measured_up
            && tcp_streak < BLOCK_TCP_WINDOWS
        {
            // Say which half is missing: the operator sees a hard-block rule, a Likely score and a
            // throttle, and nothing in the numbers explains why the strongest lever was held back.
            let short = BLOCK_TCP_WINDOWS - tcp_streak;
            evidence.push(t!(
                "-  保持降速而非封断：TCP 实测持续 {tcp_streak} 个窗口，还需 {short} 个才够整体阻断（分摊出的 UDP 持续性不计入）",
                "-  throttled rather than blocked: {tcp_streak} TCP-measured persistence windows, {short} short of a full block (an apportioned UDP streak does not count here)"
            ));
        }
        if action == Action::None
            && rule.map(|r| r.tier) == Some(Tier::Observe)
            && level >= Level::Suspect
        {
            // The judge scores, it does not enforce. What a report-only verdict may claim is that
            // the rule holds the *process* back — nothing more. The old line promised the family's
            // endpoints were cut instead, which is unconfirmed here in three ways: `Mode::Observe`
            // cuts nothing, a custom report-only rule can ship no domains at all, and the domain
            // layer is `guard`'s decision, logged by `guard` when it actually applies one.
            let fam = rule.map(|r| r.family.clone()).unwrap_or_default();
            let endpoints = rule.map(|r| r.domains.len()).unwrap_or(0);
            if endpoints > 0 {
                evidence.push(t!(
                    "-  {fam} 标为仅报告：上面的 P2P 证据仍然成立，但本判定不处置进程本身；规则带 {endpoints} 个端点，是否切断由引擎决定",
                    "-  {fam} is marked report-only: the P2P evidence above stands, but this verdict leaves the process alone; {endpoints} endpoints ride with the rule and the engine decides about them"
                ));
            } else {
                evidence.push(t!(
                    "-  {fam} 标为仅报告：上面的 P2P 证据仍然成立，但本判定不处置进程本身，而且该规则没有附带任何端点",
                    "-  {fam} is marked report-only: the P2P evidence above stands, but this verdict leaves the process alone and the rule names no endpoints either"
                ));
            }
        }
        if evidence.is_empty() {
            let kbps = up / KB;
            let (udp, est) = (p.udp_fanout, p.tcp_est);
            evidence.push(t!(
                "上行 {kbps:.0} KB/s · 已绑定 UDP 端点 {udp} · 已建立 TCP {est}",
                "up {kbps:.0} KB/s, {udp} bound UDP endpoints, {est} TCP est"
            ));
        }
        Verdict {
            score,
            level,
            action,
            tcp_streak,
            rule: rule.map(|r| r.id.clone()),
            family: rule.map(|r| r.family.clone()),
            tier,
            evidence,
        }
    }
}

/// `rule_tier` is `None` when no rule matched the process, which is different from a rule
/// that matched and said *report only*. Conflating them is how a video player gets throttled:
/// a QQLive or bilibili client uploads hard because P2P is linked into it, and its family is
/// deliberately left alone because cutting the process cuts the video.
///
/// `udp_heavy` decides *which* strong action, because the two do different damage to different
/// traffic: a throttle only moves scheduling, so on a datagram upload it changes nothing the
/// operator can see. Once the bound-socket shape says the bytes are off TCP, the ladder jumps to
/// the cut and leaves TCP — and therefore DNS, the control plane and any CDN fallback — intact.
/// The flag is computed with the window's attribution state in it, so a cut never arrives from
/// sockets alone: with no ETW byte counts, or a row whose bytes were never tied to the pid, the
/// only upload figure is the apportioned residual.
///
/// `measured_up` is the other half of that: the bytes the kernel counted on *this* process. A block
/// stops a TCP upload and nothing else does, so a TCP upload is what has to be on the table to
/// warrant stopping the process outright. Where the volume is an apportionment of what TCP did not
/// name, the strongest claim the judge owns is the cut.
///
/// `tcp_streak` is that history rather than this window's reading, because the two authorize
/// different things. A node can hold its score up on eight windows of estimated UDP share and then
/// send one window of TCP: `measured_up` is true in that window and the streak behind the score is
/// eight, so a full block would rest on a single confirmed TCP sample and seven windows the kernel
/// never attributed to TCP. Only TCP-measured persistence earns the escalation; the estimate keeps
/// its own lever, which is the cut.
///
/// The tier is what decides whether a cut is available at all. `Tier::SoftLimit` means "cap this
/// app, do not cut it", and `--mode hard-block` is a ceiling on the *run*, not a licence to rewrite
/// what the rule said about the app: a mode change must not silently escalate Xunlei's components
/// from a throttle to a broken peer path. An operator who wants that cut raises the tier in
/// `rules.json`, where it is visible in `rules --list` instead of arriving from a flag.
/// How many TCP-measured windows a process has to hold before a full block is on the table — the
/// same persistence the score ladder pays its top streak bonus for, counted on TCP.
///
/// The balance is capped at this number rather than allowed to grow, and the cap is what lets the count
/// be read as an age bound at all. Uncapped, a pile earned in the first minute of a long run holds the
/// gate open through whatever came after it: ninety windows of silence on a hundred measured ones left
/// ten, and ten is over the requirement. Capped, the requirement is also the whole balance, so silence
/// costs one window each and a stretch of it as long as the requirement — forty seconds at the default
/// cadence — empties it however it was earned (`Trend::tcp_active`), while a process missing from a
/// window's sample loses its history outright (`Judge::evaluate`). `guard` reads the same figure through
/// `Verdict::tcp_streak` before it escalates a cut, which is why that field carries the bounded balance
/// and not a raw counter.
pub(crate) const BLOCK_TCP_WINDOWS: u32 = 8;

fn decide(
    level: Level,
    rule_tier: Option<Tier>,
    mode: Mode,
    is_proxy: bool,
    udp_heavy: bool,
    measured_up: bool,
    tcp_streak: u32,
) -> Action {
    if is_proxy || level < Level::Suspect {
        return Action::None;
    }
    let want = match rule_tier {
        Some(Tier::Observe) => return Action::None,
        // No name match: the datagram shape has to be the case on its own, and a full block never
        // comes from a judge alone — with nothing matched, cutting a process outright is the
        // operator's call. Below Likely an unnamed process is reported and left running.
        None if level >= Level::Likely && udp_heavy => Action::CutUdp,
        None if level == Level::Act => Action::Throttle,
        None => Action::None,
        Some(Tier::SoftLimit) => Action::Throttle,
        // The datagram case comes first. For a node client whose upload runs on UDP/QUIC, cutting
        // datagrams *is* the strong limit: it takes the payload and leaves name resolution, the
        // control plane and any CDN fallback on TCP intact. A priority throttle, by contrast,
        // changes nothing the operator can measure on that path. `guard` escalates to a block when
        // bytes keep moving after the cut.
        Some(Tier::HardBlock) if udp_heavy => Action::CutUdp,
        Some(Tier::HardBlock)
            if level >= Level::Likely && measured_up && tcp_streak >= BLOCK_TCP_WINDOWS =>
        {
            Action::Block
        }
        Some(Tier::HardBlock) => Action::Throttle,
    };
    match mode {
        Mode::Observe => Action::None,
        // Soft limit means "degrade, never break", and a datagram cut does break QUIC and every
        // peer connection the process holds. It belongs to hard-block, so clamp it here.
        Mode::SoftLimit if want > Action::Throttle => Action::Throttle,
        _ => want,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::sampler::{ProcStat, Snapshot};

    fn snap(nic_up: f64, p: ProcStat) -> Snapshot {
        Snapshot {
            secs: 3.0,
            uplink: "test".into(),
            nic_up,
            nic_up_measured: true,
            nic_down: 0.0,
            tcp_up_total: nic_up,
            unproven_up: 0.0,
            unattributed_up: Some(0.0),
            procs: vec![p],
            etw_ok: true,
            etw_err: None,
        }
    }

    /// 32 Mbps up, name matching the built-in `node-by-name` rule, nothing else noisy.
    fn uploader() -> ProcStat {
        ProcStat {
            pid: 4242,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 4_000_000.0,
            ..Default::default()
        }
    }

    /// The same window with the trace dead: no per-process TCP bytes at all, so every upload figure
    /// in it is a share of the NIC counter. `etw_err` is what tells a blind run from a quiet link.
    fn blind_snap(nic_up: f64, mut p: ProcStat) -> Snapshot {
        p.tcp_up = 0.0;
        p.tcp_down = 0.0;
        let mut s = snap(nic_up, p);
        s.tcp_up_total = 0.0;
        s.etw_ok = false;
        s.etw_err = Some("pump attach refused".into());
        s
    }

    /// A row the collector would mark unproven: the pid was first seen this window, so the bytes are
    /// in the totals while the identity is not. The sampler leaves such a row empty; the judge must
    /// not act on one either way.
    fn unproven_snap(nic_up: f64, mut p: ProcStat) -> Snapshot {
        p.unproven = true;
        let mut s = snap(nic_up, p);
        s.unproven_up = s.tcp_up_total;
        s
    }

    /// The streak is what carries a sustained uploader past Likely. Zeroing it per window
    /// pinned every persistent offender at Suspect and silently disabled hard-block.
    /// The display label follows the language; the protocol string never does, because
    /// `decisions.log`, `state.json` and `theme::level_color` all read it.
    #[test]
    fn labels_switch_but_protocol_values_do_not() {
        for level in [
            Level::Clean,
            Level::Watch,
            Level::Suspect,
            Level::Likely,
            Level::Act,
        ] {
            let key = level.as_str();
            let zh = crate::i18n::with_lang(crate::i18n::Lang::Zh, || level.as_label());
            let en = crate::i18n::with_lang(crate::i18n::Lang::En, || level.as_label());
            assert_ne!(zh, en, "{key} has the same label in both languages");
            assert_eq!(level.as_str(), key, "{key} is not a stable protocol value");
        }
        for action in [
            Action::None,
            Action::Throttle,
            Action::CutUdp,
            Action::Block,
        ] {
            assert_eq!(
                crate::i18n::with_lang(crate::i18n::Lang::En, || action.as_str()),
                action.as_str()
            );
        }
        for mode in [Mode::Observe, Mode::SoftLimit, Mode::HardBlock] {
            // The config-file spelling is what `Mode::from_str` and a hand-written config use.
            assert_eq!(
                crate::i18n::with_lang(crate::i18n::Lang::Zh, || mode.as_str()),
                mode.as_str()
            );
            assert_ne!(
                crate::i18n::with_lang(crate::i18n::Lang::Zh, || mode.as_label()),
                crate::i18n::with_lang(crate::i18n::Lang::En, || mode.as_label()),
            );
        }
    }

    #[test]
    fn sustained_upload_accumulates_to_a_block() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut scores = Vec::new();
        for _ in 0..8 {
            let sn = snap(4_200_000.0, uploader());
            let v = j.evaluate(&sn, Mode::HardBlock);
            scores.push((v[0].1.score, v[0].1.action));
        }
        let (first, _) = scores[0];
        let (last, action) = *scores.last().unwrap();
        assert!(
            last > first,
            "score stayed at {last} over 8 windows: the streak is not accumulating"
        );
        assert!(
            last >= 70,
            "sustained 32 Mbps node client scored {last}, below Likely"
        );
        assert_eq!(action, Action::Block);
    }

    #[test]
    fn a_quiet_window_breaks_the_streak() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for _ in 0..6 {
            j.evaluate(&snap(4_200_000.0, uploader()), Mode::HardBlock);
        }
        let sn = snap(4_200_000.0, uploader());
        let loud = j.evaluate(&sn, Mode::HardBlock)[0].1.score;
        let idle = {
            let mut p = uploader();
            p.tcp_up = 1_000.0;
            let quiet = snap(4_200_000.0, p);
            j.evaluate(&quiet, Mode::HardBlock)[0].1.score
        };
        let sn = snap(4_200_000.0, uploader());
        let back = j.evaluate(&sn, Mode::HardBlock)[0].1.score;
        assert!(
            back < loud,
            "resumed at {back} after an idle window, still at {loud}"
        );
        assert_eq!(idle, 0);
    }

    /// A balance earned over a long run used to sit parked through whatever the process was doing:
    /// ninety quiet windows on a hundred measured ones left ten, and ten is over the gate, so the next
    /// loud sample was authorized to block by history nobody had re-checked. The balance now stops at
    /// the requirement, so what a gap costs is all the gap can cost, and a stretch of silence as long as
    /// the requirement is a different run of traffic measured as one.
    #[test]
    fn an_interruption_erases_the_balance_a_block_is_authorized_from() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for _ in 0..20 {
            let sn = snap(4_200_000.0, uploader());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(
                v.tcp_streak <= BLOCK_TCP_WINDOWS,
                "the balance grew past what the gate can spend: {v:?}"
            );
        }
        let sn = snap(4_200_000.0, uploader());
        let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
        assert_eq!(
            v.tcp_streak, BLOCK_TCP_WINDOWS,
            "the balance stopped growing: {v:?}"
        );
        assert_eq!(v.action, Action::Block, "the block gate moved: {v:?}");
        let quiet = || {
            let mut p = uploader();
            p.tcp_up = 1_000.0;
            p
        };
        for spent in 1..=3u32 {
            let sn = snap(4_200_000.0, quiet());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert_eq!(
                v.tcp_streak,
                BLOCK_TCP_WINDOWS - spent,
                "a {spent}-window gap cost more than one window each"
            );
        }
        for _ in 3..BLOCK_TCP_WINDOWS {
            let sn = snap(4_200_000.0, quiet());
            j.evaluate(&sn, Mode::HardBlock);
        }
        let sn = snap(4_200_000.0, uploader());
        let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
        assert_eq!(
            v.tcp_streak, 1,
            "a twenty-window balance survived an eight-window interruption: {v:?}"
        );
        assert_ne!(v.action, Action::Block, "{v:?}");
    }

    /// The cap is what turns the count into an age bound. A process that goes loud and quiet by turns
    /// never offers eight windows of silence in a row, so the old arithmetic let a pile of readings from
    /// the first minute of a run keep the gate open in the last; capped, the eight points that authorize
    /// a block have to have been earned inside the windows the balance can still span.
    #[test]
    fn an_alternating_run_cannot_bank_more_evidence_than_the_gate_spends() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for _ in 0..60 {
            let sn = snap(4_200_000.0, uploader());
            j.evaluate(&sn, Mode::HardBlock);
        }
        let quiet = || {
            let mut p = uploader();
            p.tcp_up = 1_000.0;
            p
        };
        for _ in 0..60 {
            let sn = snap(4_200_000.0, quiet());
            j.evaluate(&sn, Mode::HardBlock);
            let sn = snap(4_200_000.0, uploader());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(
                v.tcp_streak <= BLOCK_TCP_WINDOWS,
                "a hundred-and-twenty-window pile still backs the gate: {v:?}"
            );
        }
    }

    /// A blind stretch is the reader's failure, not the process's, so it earns nothing — but it cannot
    /// freeze the balance either, or an operator could come back after an hour of a dead trace to a run
    /// that resumes blocking on the first sample the trace names again.
    #[test]
    fn a_blind_stretch_ages_the_balance_too() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for _ in 0..12 {
            let sn = snap(4_200_000.0, uploader());
            j.evaluate(&sn, Mode::HardBlock);
        }
        for _ in 0..BLOCK_TCP_WINDOWS {
            let sn = blind_snap(4_200_000.0, uploader());
            j.evaluate(&sn, Mode::HardBlock);
        }
        let sn = snap(4_200_000.0, uploader());
        let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
        assert_eq!(
            v.tcp_streak, 1,
            "the balance sat frozen through a blind stretch: {v:?}"
        );
    }

    /// `--mode soft-limit` clamps the ladder inside `decide`; a short TCP history did not. Telling an
    /// operator in a run that could never block that they are two windows short of one sends them waiting
    /// on a requirement that was never the constraint.
    #[test]
    fn a_clamped_run_does_not_blame_the_streak() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let run = |mode: Mode| {
            let mut j = Judge::new(reg.clone());
            for _ in 0..7 {
                let sn = snap(4_200_000.0, uploader());
                let v = crate::i18n::with_lang(crate::i18n::Lang::En, || {
                    j.evaluate(&sn, mode).pop().unwrap().1
                });
                if v.action == Action::Throttle
                    && v.level >= Level::Likely
                    && v.tcp_streak < BLOCK_TCP_WINDOWS
                {
                    return v;
                }
            }
            panic!("no throttled Likely window below the streak gate in {mode:?}");
        };
        let hard = run(Mode::HardBlock);
        let held_back = |v: &Verdict| {
            v.evidence
                .iter()
                .any(|e| e.contains("TCP-measured persistence"))
        };
        assert!(
            held_back(&hard),
            "the withheld block went unexplained: {:?}",
            hard.evidence
        );
        let soft = run(Mode::SoftLimit);
        assert_eq!(
            soft.tcp_streak, hard.tcp_streak,
            "the two runs did not reach the same window, so the comparison means nothing"
        );
        assert!(
            !held_back(&soft),
            "a run that cannot block blamed the streak: {:?}",
            soft.evidence
        );
    }

    /// A tunnel around the sampled adapter, or a same-host pair, makes the flow out-run the
    /// counter it is divided by. That is a denominator problem, not a 100% uplink.
    #[test]
    fn a_flow_the_adapter_never_saw_earns_no_share() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut p = uploader();
        p.tcp_up = 42_000_000.0;
        let sn = Snapshot {
            secs: 3.0,
            uplink: "tun".into(),
            nic_up: 4_200_000.0,
            nic_up_measured: true,
            nic_down: 0.0,
            tcp_up_total: 42_000_000.0,
            unproven_up: 0.0,
            unattributed_up: Some(0.0),
            procs: vec![p],
            etw_ok: true,
            etw_err: None,
        };
        let v = j.evaluate(&sn, Mode::Observe).pop().unwrap();
        assert!(
            // Matched by the "%" both language arms keep, not by the English wording.
            !v.1.evidence.iter().any(|e| e.contains('%')),
            "phantom share credited: {:?}",
            v.1.evidence
        );
    }

    /// The collector refuses its own residual before the score ever sees it, and a share is divided by
    /// the same counter. A window whose subtraction was void passes the 125% sanity test on its face —
    /// 32 Mbps of named TCP under 42 Mbps of uplink is arithmetically tidy — but the uplink number it
    /// divides by belongs to a window that could not say what its *other* adapters moved, so "share of
    /// the uplink" is a share of a fraction of the traffic.
    #[test]
    fn a_window_that_voided_its_subdivision_is_not_a_denominator() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let share = |uplink_ok: bool| {
            let mut j = Judge::new(reg.clone());
            // 4 Mbps of named TCP under 4.2 Mbps of uplink: 95% of the wire, and a ratio the sanity
            // test is happy with. Only the collector's own verdict on the counter separates them.
            let mut sn = snap(4_200_000.0, uploader());
            sn.unattributed_up = uplink_ok.then_some(0.0);
            let v = j.evaluate(&sn, Mode::Observe).pop().unwrap().1;
            v.evidence
                .iter()
                .filter(|e| e.contains('%'))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(
            !share(true).is_empty(),
            "the control case lost its share, so the flag does nothing: {:?}",
            share(true)
        );
        assert!(
            share(false).is_empty(),
            "a void uplink still bought share points: {:?}",
            share(false)
        );
    }

    /// Same-host and tunnelled flows exceed the sampled adapter's counter; crediting that
    /// as "50% of the uplink" hands out 10 points for traffic that never hits the wire.
    #[test]
    fn unmeasured_uplink_earns_no_share() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let sn = snap(800.0, uploader());
        let v = j.evaluate(&sn, Mode::Observe);
        assert!(
            !v[0].1.evidence.iter().any(|e| e.contains('%')),
            "share credited against a dead counter: {:?}",
            v[0].1.evidence
        );
        let sn = snap(4_200_000.0, uploader());
        let v = j.evaluate(&sn, Mode::Observe);
        assert!(
            v[0].1.evidence.iter().any(|e| e.contains('%')),
            "share missing against a real uplink: {:?}",
            v[0].1.evidence
        );
    }

    /// A player whose P2P is linked in uploads exactly like a node client. Acting on the
    /// process would act on the video, so its family is marked report-only: the score may
    /// climb, the action may not.
    #[test]
    fn a_report_only_family_climbs_but_is_never_actioned() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let player = || ProcStat {
            pid: 7777,
            name: "QQLive.exe".into(),
            image: "c:\\program files\\tencent\\qqlive\\qqlive.exe".into(),
            tcp_up: 4_000_000.0,
            udp_fanout: 40,
            tcp_listen: 1,
            ..Default::default()
        };
        let mut last = (0.0f64, 0u16, Action::None, Vec::new());
        for _ in 0..8 {
            let sn = snap(4_200_000.0, player());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap();
            last = (v.0.up(), v.1.score, v.1.action, v.1.evidence.clone());
        }
        let (up, score, action, evidence) = last;
        assert!(up > 1_000_000.0, "fixture stopped uploading");
        assert!(
            score >= 70,
            "player scored {score}/expected Likely: {evidence:?}"
        );
        assert_eq!(
            action,
            Action::None,
            "a report-only player was actioned: {evidence:?}"
        );
        assert!(
            // "P2P" is the one token both language arms keep, so this checks the line without
            // pinning the run to English.
            evidence.iter().any(|e| e.contains("P2P")),
            "nothing explains the restraint: {evidence:?}"
        );
    }

    /// The ladder order is load-bearing: `guard` merges the strongest claim across the pids of an
    /// image with `max`, and the mode ceiling compares against `Throttle`. A variant declared out
    /// of order would silently make a soft limit the harshest lever.
    #[test]
    fn the_action_ladder_stays_quiet_to_loud() {
        assert!(Action::None < Action::Throttle);
        assert!(Action::Throttle < Action::CutUdp);
        assert!(Action::CutUdp < Action::Block);
        assert_eq!(Action::CutUdp.as_str(), "cut-udp");
        assert!(Action::CutUdp.needs_wfp() && Action::Block.needs_wfp());
        assert!(!Action::Throttle.needs_wfp());
    }

    /// 32 Mbps of TCP with no datagram fan-out: the block is the only lever that reaches those
    /// bytes, and the pre-existing escalation stays exactly where it was.
    #[test]
    fn a_tcp_only_uploader_still_blocks() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut last = Action::None;
        for _ in 0..8 {
            let sn = snap(4_200_000.0, uploader());
            let v = j.evaluate(&sn, Mode::HardBlock);
            last = v[0].1.action;
        }
        assert_eq!(last, Action::Block, "a TCP uploader lost its escalation");
    }

    /// Peer fan-out corroborates; it does not convict on its own. The same sixty endpoints on a
    /// process moving 40 KB/s are a download manager or a browser session, so the top tiers of the
    /// peer ladder are gated on measured upload and the ungated floor stays under `Suspect`.
    #[test]
    fn tcp_peers_need_upload_to_be_worth_much() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let delta = |up: f64, peers: usize| -> u16 {
            let score = |peers: usize| {
                let mut j = Judge::new(reg.clone());
                let p = ProcStat {
                    pid: 6060,
                    name: "unknown-tool.exe".into(),
                    image: "d:\\tools\\unknown-tool.exe".into(),
                    tcp_up: up,
                    tcp_peers: peers,
                    ..Default::default()
                };
                j.evaluate(&snap(up * 1.2, p), Mode::Observe)
                    .pop()
                    .unwrap()
                    .1
                    .score
            };
            score(peers).saturating_sub(score(0))
        };
        assert!(
            delta(2_000_000.0, 60) >= 16,
            "sixty peers under a real upload paid {}/16",
            delta(2_000_000.0, 60)
        );
        assert!(
            delta(40_000.0, 60) <= 5,
            "sixty peers with no upload were scored like a node: {}",
            delta(40_000.0, 60)
        );
    }

    /// A browser tab holds as many distinct TCP endpoints as a PCDN node does. The existing cap is
    /// what keeps the new signal from turning one into a case, so it has to stay above the ladder.
    #[test]
    fn a_browser_keeps_its_cap_with_peer_fan_out() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let p = ProcStat {
            pid: 6061,
            name: "chrome.exe".into(),
            image: "c:\\program files\\google\\chrome\\chrome.exe".into(),
            tcp_up: 4_000_000.0,
            tcp_peers: 120,
            tcp_est: 120,
            ..Default::default()
        };
        let v = j
            .evaluate(&snap(4_200_000.0, p), Mode::HardBlock)
            .pop()
            .unwrap()
            .1;
        assert!(
            v.score <= 40,
            "the peer ladder carried a browser past its cap: {v:?}"
        );
        assert_eq!(v.action, Action::None, "a browser tab was actioned: {v:?}");
    }

    /// The same node client, but uploading on UDP with 40 distinct peers. Cutting the datagram
    /// path takes the payload; a full block would also take its DNS, which is how a node client
    /// gets to crash instead of going quiet.
    #[test]
    fn a_datagram_node_client_gets_the_udp_cut() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let node = || ProcStat {
            pid: 5150,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 40_000.0,
            udp_est_up: 3_000_000.0,
            udp_fanout: 40,
            ..Default::default()
        };
        let mut last = (0u16, Action::None, Vec::new());
        for _ in 0..8 {
            let sn = snap(3_200_000.0, node());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap();
            last = (v.1.score, v.1.action, v.1.evidence.clone());
        }
        let (score, action, evidence) = last;
        assert!(
            score >= 70,
            "a datagram node client scored {score}: {evidence:?}"
        );
        assert_eq!(
            action,
            Action::CutUdp,
            "datagram upload was not cut: {evidence:?}"
        );
    }

    /// The same node client on a window whose residual the sampler voided: 40 bound datagram sockets,
    /// and nothing provable outside TCP. Fan-out alone is not a finding to cut on when the sampler has
    /// just said it cannot tell the two apart — the lever stops at the throttle, and the escalation
    /// `guard` reads needs a cut to exist.
    #[test]
    fn a_voided_residual_never_authorizes_a_datagram_cut() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let node = || ProcStat {
            pid: 5152,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 40_000.0,
            udp_est_up: 0.0,
            udp_fanout: 40,
            ..Default::default()
        };
        let mut last = (Action::None, Vec::new());
        for _ in 0..8 {
            let sn = snap(3_200_000.0, node());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            last = (v.action, v.evidence.clone());
        }
        assert!(
            last.0 <= Action::Throttle,
            "a cut was decided from a residual the sampler disowned: {:?} {:?}",
            last.0,
            last.1
        );
    }

    /// The mode ceiling is what keeps soft-limit non-destructive: the same fan-out that earns a
    /// cut in hard-block mode has to stay a throttle when the operator only allowed a limit.
    #[test]
    fn soft_limit_mode_never_cuts_the_datagram_path() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let node = || ProcStat {
            pid: 5151,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 40_000.0,
            udp_est_up: 3_000_000.0,
            udp_fanout: 40,
            ..Default::default()
        };
        for m in [Mode::Observe, Mode::SoftLimit] {
            for _ in 0..8 {
                let sn = snap(3_200_000.0, node());
                let v = j.evaluate(&sn, m).pop().unwrap().1;
                if m == Mode::Observe {
                    assert_eq!(v.action, Action::None, "observe mode actioned {v:?}");
                } else {
                    assert!(
                        v.action <= Action::Throttle,
                        "soft-limit mode went past a throttle: {:?}",
                        v.action
                    );
                }
            }
        }
    }

    /// The tier, not the mode, is what an app-specific ceiling means. `thunder-family` ships as
    /// `soft-limit`, so even in hard-block mode its components get a throttle: switching the run to
    /// the strongest mode must not rewrite a rule's judgement about that particular program. The
    /// operator who wants the datagram path closed raises the tier in the registry.
    ///
    /// The assertion names `Throttle` rather than `<= Throttle` because a ceiling test that passes
    /// on `Action::None` cannot tell a held-back cut from a disabled throttle, and the second
    /// failure is the one that silently stops protecting the uplink.
    #[test]
    fn a_soft_limit_tier_stays_a_ceiling_in_hard_block_mode() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        assert_eq!(
            reg.match_proc("xs_agent.exe", "d:\\thunder network\\xs_agent.exe")
                .map(|r| r.tier),
            Some(Tier::SoftLimit),
            "the test rule is no longer the shipped tier"
        );
        let xs = || ProcStat {
            pid: 6161,
            name: "xs_agent.exe".into(),
            image: "d:\\thunder network\\xs_agent.exe".into(),
            tcp_up: 40_000.0,
            udp_est_up: 3_400_000.0,
            udp_fanout: 44,
            ..Default::default()
        };
        for _ in 0..8 {
            let sn = snap(3_600_000.0, xs());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(v.score >= 45, "the fixture stopped being actionable: {v:?}");
            assert_eq!(
                v.action,
                Action::Throttle,
                "a soft-limit rule gave {:?} instead of the throttle it allows: {:?}",
                v.action,
                v.evidence
            );
        }
    }

    /// An unnamed process gets no more than a datagram cut, however loud it is: with no rule
    /// behind the name, the full block is the operator's call, not the judge's.
    #[test]
    fn an_unnamed_process_is_cut_but_never_blocked() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let odd = || ProcStat {
            pid: 8888,
            name: "helper77.exe".into(),
            image: "d:\\weird\\helper77.exe".into(),
            tcp_up: 4_000_000.0,
            // What the window left outside its TCP reading, apportioned to this pid. The cut needs it:
            // fan-out without any provable datagram traffic is a window that could not bound its own
            // subtraction, and that is a report rather than a cut.
            udp_est_up: 300_000.0,
            udp_fanout: 70,
            tcp_listen: 1,
            opens: 90,
            closes: 90,
            ..Default::default()
        };
        for _ in 0..8 {
            let sn = snap(4_200_000.0, odd());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert_ne!(
                v.action,
                Action::Block,
                "an unmatched process was blocked: {v:?}"
            );
            if v.level == Level::Act {
                assert_eq!(v.action, Action::CutUdp, "act level did nothing: {v:?}");
                return;
            }
        }
        panic!("never reached Act: the escape hatch from a name match is unreachable");
    }

    /// The residual is shared out over every UDP-heavy pid, so with no TCP bytes and no name
    /// match that estimate cannot be the whole case. A wide fan-out is allowed to stand alone;
    /// a narrow one is capped to reporting.
    #[test]
    fn an_apportioned_estimate_alone_does_not_action() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for peers in [4usize, 40usize] {
            let mut last = (0u16, Action::None, Vec::new());
            for _ in 0..10 {
                let sn = snap(
                    4_200_000.0,
                    ProcStat {
                        pid: 9000 + peers as u32,
                        name: "unnamed-thing.exe".into(),
                        image: "d:\\games\\unnamed-thing.exe".into(),
                        tcp_up: 2_000.0,
                        udp_est_up: 3_000_000.0,
                        udp_fanout: peers,
                        ..Default::default()
                    },
                );
                let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap();
                last = (v.1.score, v.1.action, v.1.evidence.clone());
            }
            let (score, action, evidence) = last;
            if peers < 24 {
                assert!(
                    score <= 45,
                    "{peers} peers on an estimate alone scored {score}: {evidence:?}"
                );
                assert_eq!(
                    action,
                    Action::None,
                    "an estimate carried an action: {evidence:?}"
                );
            } else {
                assert!(
                    action != Action::None,
                    "{peers} peers went ignored: {evidence:?}"
                );
            }
        }
    }

    /// The restraint side of the same hatch: an unnamed process that uploads purely on TCP is
    /// someone's backup, game or sync client until there is more than volume to go on. Whatever
    /// it scores, it must not be cut, and the `Act` rung that could throttle it sits above the
    /// ceiling a TCP-only case can reach without a name match — which is the point.
    #[test]
    fn an_unnamed_tcp_only_uploader_is_reported_not_actioned() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut best = (0u16, Action::None);
        for _ in 0..10 {
            let mut p = uploader();
            p.name = "helper78.exe".into();
            p.image = "d:\\weird\\helper78.exe".into();
            let v = j
                .evaluate(&snap(4_200_000.0, p), Mode::HardBlock)
                .pop()
                .unwrap()
                .1;
            best = (
                v.score.max(best.0),
                if v.action > best.1 { v.action } else { best.1 },
            );
        }
        assert_eq!(
            best.1,
            Action::None,
            "an unmatched TCP case actioned: {best:?}"
        );
        assert!(
            decide(
                Level::Act,
                None,
                Mode::HardBlock,
                false,
                false,
                true,
                BLOCK_TCP_WINDOWS
            ) == Action::Throttle
        );
        assert!(
            decide(
                Level::Act,
                None,
                Mode::HardBlock,
                false,
                true,
                false,
                BLOCK_TCP_WINDOWS
            ) == Action::CutUdp
        );
    }

    /// With the trace dead there is no TCP attribution to disagree with: a row's whole upload is the
    /// residual, and the residual is split by the socket count the score then credits. Such a window
    /// may name a suspect and it may say why it is blind — it may not hand out a lever.
    #[test]
    fn a_blind_window_reports_the_case_and_acts_on_nothing() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let node = || ProcStat {
            pid: 5252,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            udp_est_up: 3_800_000.0,
            udp_fanout: 40,
            ..Default::default()
        };
        let mut best = (0u16, Action::None);
        for _ in 0..10 {
            let sn = blind_snap(3_800_000.0, node());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(
                v.score <= 40,
                "an unattributed window scored {v:?}: {:?}",
                v.evidence
            );
            assert!(
                // "ETW" survives in both arms, so this checks the line in whichever language runs.
                v.evidence.iter().any(|e| e.contains("ETW")),
                "the blind window went unexplained: {:?}",
                v.evidence
            );
            assert!(
                v.evidence.iter().any(|e| e.contains("pump attach refused")),
                "the pump error never reached the operator: {:?}",
                v.evidence
            );
            best = (
                v.score.max(best.0),
                if v.action > best.1 { v.action } else { best.1 },
            );
        }
        assert_eq!(
            best.1,
            Action::None,
            "a window with no byte attribution actioned: {best:?}"
        );
    }

    /// The window a live reader produces on a UDP-only machine — no TCP bytes at
    /// all, the whole uplink in the residual. Emptiness used to be read as a dead reader, which capped
    /// the score at 40 and left `hard-block` unable to cut the datagrams, and one unrelated TCP event
    /// elsewhere on the box could restore the cut without the node changing anything.
    #[test]
    fn a_live_reader_with_no_tcp_events_still_supports_a_datagram_cut() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let quiet = || {
            let mut p = uploader();
            p.tcp_up = 0.0;
            p.udp_est_up = 3_800_000.0;
            p.udp_fanout = 40;
            let mut s = snap(3_800_000.0, p);
            s.tcp_up_total = 0.0;
            s.unattributed_up = Some(3_800_000.0);
            s
        };
        let mut best = (0u16, Action::None);
        for _ in 0..8 {
            let v = j.evaluate(&quiet(), Mode::HardBlock).pop().unwrap().1;
            assert!(
                v.score > 40,
                "a healthy-but-quiet window was capped as blind: {:?}",
                v.evidence
            );
            best = (
                v.score.max(best.0),
                if v.action > best.1 { v.action } else { best.1 },
            );
        }
        assert_eq!(
            best.1,
            Action::CutUdp,
            "a silent TCP reader still read as a dead one: {best:?}"
        );
    }

    /// A pump can deliver records and then die inside the same window, leaving the liveness
    /// bit set. The reported failure decides on its own, so such a window stays blind and cannot turn
    /// residual bytes into a cut aimed at whatever process holds the sockets.
    #[test]
    fn a_pump_failure_blinds_the_window_even_if_the_reader_reported_alive() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut best = (0u16, Action::None);
        for _ in 0..8 {
            let mut sn = snap(3_800_000.0, {
                let mut p = uploader();
                p.tcp_up = 0.0;
                p.udp_est_up = 3_800_000.0;
                p.udp_fanout = 40;
                p
            });
            sn.tcp_up_total = 12_000.0;
            sn.unattributed_up = Some(3_800_000.0);
            sn.etw_err = Some("ProcessTrace: the trace is not running".into());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(v.score <= 40, "a window whose pump failed scored {v:?}");
            assert!(
                v.evidence
                    .iter()
                    .any(|e| e.contains("the trace is not running")),
                "the pump failure never reached the operator: {:?}",
                v.evidence
            );
            best = (
                v.score.max(best.0),
                if v.action > best.1 { v.action } else { best.1 },
            );
        }
        assert_eq!(
            best.1,
            Action::None,
            "a failed pump still handed out a lever: {best:?}"
        );
    }

    /// The cap only stops the window it is applied to. A blind window's estimated upload
    /// was also being credited into the streak that decides whether a *later* measured window gets
    /// blocked, so eight blind windows plus one 300 KB/s window reached Block on borrowed evidence.
    #[test]
    fn blind_windows_do_not_lenngthen_the_streak_that_gates_enforcement() {
        let reg = std::sync::Arc::new(Registry::builtin());
        // One and the same process instance throughout: the streak lives on the (pid, created) pair,
        // and the blind windows have to be charged to it to be worth testing.
        let blind_row = || ProcStat {
            pid: 4242,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            udp_est_up: 3_800_000.0,
            udp_fanout: 40,
            ..Default::default()
        };
        let measured = || {
            let mut p = uploader();
            p.tcp_up = 300_000.0;
            snap(500_000.0, p)
        };
        let mut scarred = Judge::new(reg.clone());
        for _ in 0..8 {
            scarred.evaluate(&blind_snap(3_800_000.0, blind_row()), Mode::HardBlock);
        }
        let before = scarred
            .evaluate(&measured(), Mode::HardBlock)
            .pop()
            .unwrap()
            .1;
        let mut fresh = Judge::new(reg);
        let alone = fresh
            .evaluate(&measured(), Mode::HardBlock)
            .pop()
            .unwrap()
            .1;
        assert_eq!(
            before.score, alone.score,
            "eight blind windows moved the ladder: {} against {}",
            before.score, alone.score
        );
        assert!(
            before.action < Action::Block,
            "blind windows carried a 300 KB/s measurement to Block: {:?}",
            before.evidence
        );
    }

    /// The identity rule lives in the collector, not here: an unproven pid's bytes stay in the
    /// totals and off its row. Should a row ever arrive carrying them, the judge still may not turn
    /// traffic it cannot attribute into an action.
    #[test]
    fn an_unproven_row_is_reported_not_actioned() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let mut best = (0u16, Action::None);
        for _ in 0..10 {
            let sn = unproven_snap(4_200_000.0, uploader());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap().1;
            assert!(
                v.score <= 40,
                "an unproven row scored {v:?}: {:?}",
                v.evidence
            );
            assert!(
                // "pid" is in both arms of the line the cap comes with.
                v.evidence.iter().any(|e| e.contains("pid")),
                "nothing said why this row was not enforceable: {:?}",
                v.evidence
            );
            best = (
                v.score.max(best.0),
                if v.action > best.1 { v.action } else { best.1 },
            );
        }
        assert_eq!(
            best.1,
            Action::None,
            "bytes that were never tied to a process carried an action: {best:?}"
        );
    }

    /// One bound UDP socket is what a DNS client, a voice app and a game all hold. Combined with a
    /// residual apportioned onto that same socket, it used to be enough to call the upload a
    /// datagram upload. The block needs measured TCP bytes, so an estimate now reaches a throttle.
    #[test]
    fn one_bound_socket_and_an_estimate_do_not_make_a_datagram_case() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let lone = || ProcStat {
            pid: 5353,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 90_000.0,
            udp_est_up: 7_000_000.0,
            udp_fanout: 1,
            ..Default::default()
        };
        let mut last = (0u16, Action::None, Vec::new());
        for _ in 0..10 {
            let sn = snap(7_200_000.0, lone());
            let v = j.evaluate(&sn, Mode::HardBlock).pop().unwrap();
            last = (v.1.score, v.1.action, v.1.evidence.clone());
        }
        let (score, action, evidence) = last;
        assert!(score >= 45, "the fixture went ignored: {evidence:?}");
        assert!(
            action <= Action::Throttle,
            "one bound socket earned a {action:?}: {evidence:?}"
        );
    }

    /// The same ceiling read straight off the ladder, so a change to `one()`'s thresholds cannot
    /// hide the fact that `decide` stopped distinguishing the two cases — and that the block reads its
    /// persistence off TCP, not off the streak an apportioned estimate can hold up.
    #[test]
    fn the_block_needs_measured_bytes_and_the_cut_needs_the_fanout() {
        let hard = |udp_heavy: bool, measured: bool, streak: u32| {
            decide(
                Level::Act,
                Some(Tier::HardBlock),
                Mode::HardBlock,
                false,
                udp_heavy,
                measured,
                streak,
            )
        };
        let steady = BLOCK_TCP_WINDOWS;
        assert_eq!(hard(true, true, steady), Action::CutUdp);
        assert_eq!(hard(false, true, steady), Action::Block);
        assert_eq!(hard(false, false, steady), Action::Throttle);
        assert_eq!(hard(true, false, steady), Action::CutUdp);
        // One TCP window over a history of estimates is a sample, not a pattern: the cut and the
        // throttle stay on the table, the block does not.
        assert_eq!(
            hard(false, true, steady - 1),
            Action::Throttle,
            "a first TCP window authorized a full block"
        );
        assert_eq!(hard(true, true, 0), Action::CutUdp);
        // An unnamed process keeps its ceiling whatever the bytes say.
        assert_eq!(
            decide(
                Level::Act,
                None,
                Mode::HardBlock,
                false,
                false,
                true,
                BLOCK_TCP_WINDOWS
            ),
            Action::Throttle
        );
    }

    /// The finding's shape: a named node spends eight windows entirely off TCP — the kernel names no
    /// byte of it, and the whole 3.8 MB/s is a share of the NIC residual — then closes its datagram
    /// sockets and sends 300 KB/s on TCP. The estimated streak has already carried the score past
    /// Likely, so hard-block mode read that one measured window as the pattern and blocked. A block is
    /// the lever that reaches TCP, so TCP has to have been the pattern; the estimate keeps the cut.
    #[test]
    fn an_estimated_streak_cuts_but_never_blocks() {
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        let datagram_only = || ProcStat {
            pid: 4242,
            name: "wxk_pcdn_node.exe".into(),
            image: "d:\\pcdn\\wxk_pcdn_node.exe".into(),
            tcp_up: 0.0,
            udp_est_up: 3_800_000.0,
            udp_fanout: 40,
            ..Default::default()
        };
        for w in 0..8 {
            let v = j
                .evaluate(&snap(3_800_000.0, datagram_only()), Mode::HardBlock)
                .pop()
                .unwrap()
                .1;
            assert!(v.score >= 45, "the fixture went ignored at {w}: {v:?}");
            assert_ne!(
                v.action,
                Action::Block,
                "a window with no TCP blocked: {v:?}"
            );
        }
        // The sockets are gone and TCP carries the node now — one window of it.
        let switched = ProcStat {
            tcp_up: 300_000.0,
            udp_est_up: 0.0,
            udp_fanout: 0,
            ..datagram_only()
        };
        let v = j
            .evaluate(&snap(600_000.0, switched), Mode::HardBlock)
            .pop()
            .unwrap()
            .1;
        assert!(
            v.level >= Level::Likely,
            "the fixture no longer rests on the estimated streak: {v:?}"
        );
        assert_ne!(
            v.action,
            Action::Block,
            "eight estimated windows plus one TCP sample became a full block: {v:?}"
        );
        assert_eq!(v.action, Action::Throttle, "{v:?}");
        assert!(
            v.evidence
                .iter()
                .any(|e| e.contains("TCP-measured") || e.contains("TCP 实测")),
            "the withheld escalation went unexplained: {v:?}"
        );

        // Hold the TCP path and the same node does earn it, streak counted on TCP from then on.
        let mut last = Action::None;
        for _ in 0..BLOCK_TCP_WINDOWS {
            let v = j
                .evaluate(&snap(4_200_000.0, uploader()), Mode::HardBlock)
                .pop()
                .unwrap()
                .1;
            last = v.action;
        }
        assert_eq!(
            last,
            Action::Block,
            "TCP persistence never earned the escalation back"
        );
    }

    /// What the report-only line may promise is that *this verdict* holds the process back. Whether
    /// the family's endpoints are cut is the engine's decision, and it does not even exist for a
    /// custom rule that ships no domains — the old wording asserted the cut in both cases, and in
    /// observe mode where nothing is cut at all.
    #[test]
    fn a_report_only_line_describes_the_rule_not_the_enforcement() {
        let player = || ProcStat {
            pid: 7777,
            name: "QQLive.exe".into(),
            image: "c:\\program files\\tencent\\qqlive\\qqlive.exe".into(),
            tcp_up: 4_000_000.0,
            udp_fanout: 40,
            tcp_listen: 1,
            ..Default::default()
        };
        let reg = std::sync::Arc::new(Registry::builtin());
        let mut j = Judge::new(reg.clone());
        for _ in 0..8 {
            let sn = snap(4_200_000.0, player());
            let v = crate::i18n::with_lang(crate::i18n::Lang::En, || {
                j.evaluate(&sn, Mode::Observe).pop().unwrap().1
            });
            let line = v
                .evidence
                .iter()
                .find(|e| e.contains("report-only"))
                .expect("the report-only restraint went unexplained");
            assert!(
                !line.contains("are cut") && !line.contains("cut instead"),
                "a verdict claimed the endpoint layer's action: {line}"
            );
            assert!(
                line.contains("P2P") && line.contains("endpoints"),
                "the line stopped saying what it knows: {line}"
            );
        }
        // A report-only rule that names no endpoints has nothing left to promise about.
        let quiet = Registry {
            rules: vec![crate::rules::Rule {
                id: "quiet-node".into(),
                family: "Quiet node".into(),
                kind: Kind::NodeClient,
                exe: vec!["quiet_node.exe".into()],
                path: vec![],
                domains: vec![],
                tier: Tier::Observe,
                conf: crate::rules::Conf::Verified,
                weight: 30,
                note: String::new(),
            }],
        };
        let mut j = Judge::new(std::sync::Arc::new(quiet));
        for _ in 0..8 {
            let sn = snap(
                4_200_000.0,
                ProcStat {
                    pid: 7778,
                    name: "quiet_node.exe".into(),
                    image: "d:\\tools\\quiet_node.exe".into(),
                    tcp_up: 4_000_000.0,
                    udp_fanout: 40,
                    ..Default::default()
                },
            );
            let v = crate::i18n::with_lang(crate::i18n::Lang::En, || {
                j.evaluate(&sn, Mode::Observe).pop().unwrap().1
            });
            let line = v
                .evidence
                .iter()
                .find(|e| e.contains("report-only"))
                .expect("the report-only restraint went unexplained");
            assert!(
                line.contains("no endpoints"),
                "a domain-less rule was described as having an endpoint layer: {line}"
            );
        }
    }
}
