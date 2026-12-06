use std::collections::HashMap;

use crate::collect::sampler::{ProcStat, Snapshot};
use crate::rules::{Kind, Registry, Tier};

const KB: f64 = 1024.0;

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
}

#[derive(Default)]
struct Trend {
    ewma_up: f64,
    active: u32,
    seen: u32,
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
        self.hist.retain(|(pid, created), t| {
            t.seen += 1;
            t.ewma_up *= 0.6;
            if t.seen > 40 {
                return false;
            }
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
        t.seen = 0;
        t.ewma_up = t.ewma_up * 0.5 + up * 0.5;
        if up > 128.0 * KB {
            t.active += 1;
        } else {
            t.active = 0;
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
        let on_wire = snap.tcp_up_total <= snap.nic_up * 1.25;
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
            let peers = p.udp_fanout;
            push(
                pts,
                // "P2P" stays in both arms, for the same reason as "%" above.
                t!(
                    "{peers} 个对外 UDP 端点（P2P 发散）",
                    "{peers} outward UDP endpoints (P2P fan-out)"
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

        // Where the upload actually lives. A node client pushes datagrams, and the TCP provider
        // never reports those, so the endpoint count and the apportioned residual have to be
        // read together. Two shapes earn the flag: many outward endpoints (a node talking to
        // dozens of peers, one socket each) or few endpoints moving megabytes (a node that
        // multiplexes peers over one bound port). A game holding two quiet sockets is neither.
        let udp_heavy = p.udp_fanout >= 24
            || (p.udp_fanout >= 8 && p.udp_est_up >= 1_000_000.0)
            || (p.udp_fanout >= 1 && p.udp_est_up >= 6_000_000.0);
        if udp_heavy && p.udp_est_up >= 2_000_000.0 {
            let (est, peers) = (p.udp_est_up * 8.0 / 1e6, p.udp_fanout);
            push(
                12,
                t!(
                    "约 {est:.1} Mbps 落在 TCP 之外，分摊到它的 {peers} 个 UDP 端点上 — 这正是限速碰不到的部分",
                    "{est:.1} Mbps sits outside TCP, apportioned over its {peers} UDP endpoints — the part a priority cap cannot touch"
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
        let named = rule.map(|r| r.weight > 0).unwrap_or(false);
        if !measured && !named && p.udp_est_up >= 128.0 * KB {
            let (est, peers) = (p.udp_est_up * 8.0 / 1e6, p.udp_fanout);
            if udp_heavy && p.udp_est_up >= 2_000_000.0 {
                evidence.push(t!(
                    "?   TCP 侧几乎看不到它（约 {est:.1} Mbps 在未归因里），但 {peers} 个 UDP 对端的发散本身就成立",
                    "almost nothing on TCP ({est:.1} Mbps of the unattributed side), but {peers} UDP peers is a signature by itself"
                ));
            } else {
                evidence.push(t!(
                    "-  上行几乎全在未归因侧（约 {est:.1} Mbps）且无名称匹配 —— 分摊出来的估计不足以支撑处置",
                    "-  almost all of its upload is in the unattributed side ({est:.1} Mbps) with no name match — an apportioned estimate is not a case"
                ));
                score = score.min(40);
            }
        }
        if !snap.etw_ok {
            evidence.push(t!(
                "??  本窗口没有 ETW 字节事件：TCP 归因是盲的",
                "??  no ETW byte events this window: TCP attribution is blind"
            ));
        }
        if snap.unattributed_up > 256.0 * KB {
            let gap = snap.unattributed_up * 8.0 / 1e6;
            evidence.push(t!(
                "?   上行中有 {gap:.1} Mbps 不在 TCP 事件覆盖内（UDP/QUIC 或隧道）",
                "?   {gap:.1} Mbps of the uplink is not covered by TCP events (UDP/QUIC or tunnels)"
            ));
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
        let action = decide(level, rule.map(|r| r.tier), mode, is_proxy, udp_heavy);
        if action == Action::None
            && rule.map(|r| r.tier) == Some(Tier::Observe)
            && level >= Level::Suspect
        {
            let fam = rule.map(|r| r.family.clone()).unwrap_or_default();
            evidence.push(t!(
                "-  {fam} 是仅报告家族：P2P 跑在播放器进程内，改为切断它的节点域名",
                "-  {fam} is report-only: its P2P runs inside the player, so the endpoints are cut instead"
            ));
        }
        if evidence.is_empty() {
            let kbps = up / KB;
            let (udp, est) = (p.udp_fanout, p.tcp_est);
            evidence.push(t!(
                "上行 {kbps:.0} KB/s · UDP 对端 {udp} · 已建立 TCP {est}",
                "up {kbps:.0} KB/s, {udp} UDP peers, {est} TCP est"
            ));
        }
        Verdict {
            score,
            level,
            action,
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
/// operator can see. Once the fan-out says the bytes are off TCP, the ladder jumps to the cut
/// and leaves TCP — and therefore DNS, the control plane and any CDN fallback — intact.
///
/// The tier is what decides whether a cut is available at all. `Tier::SoftLimit` means "cap this
/// app, do not cut it", and `--mode hard-block` is a ceiling on the *run*, not a licence to rewrite
/// what the rule said about the app: a mode change must not silently escalate Xunlei's components
/// from a throttle to a broken peer path. An operator who wants that cut raises the tier in
/// `rules.json`, where it is visible in `rules --list` instead of arriving from a flag.
fn decide(
    level: Level,
    rule_tier: Option<Tier>,
    mode: Mode,
    is_proxy: bool,
    udp_heavy: bool,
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
        Some(Tier::HardBlock) if level >= Level::Likely => Action::Block,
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
            nic_down: 0.0,
            tcp_up_total: nic_up,
            unattributed_up: 0.0,
            procs: vec![p],
            etw_ok: true,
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
            nic_down: 0.0,
            tcp_up_total: 42_000_000.0,
            unattributed_up: 0.0,
            procs: vec![p],
            etw_ok: true,
        };
        let v = j.evaluate(&sn, Mode::Observe).pop().unwrap();
        assert!(
            // Matched by the "%" both language arms keep, not by the English wording.
            !v.1.evidence.iter().any(|e| e.contains('%')),
            "phantom share credited: {:?}",
            v.1.evidence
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
            assert!(
                v.action <= Action::Throttle,
                "a soft-limit rule escalated past a throttle: {:?}",
                v.action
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
        assert!(decide(Level::Act, None, Mode::HardBlock, false, false) == Action::Throttle);
        assert!(decide(Level::Act, None, Mode::HardBlock, false, true) == Action::CutUdp);
    }
}
