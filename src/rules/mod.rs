pub mod feed;

use std::path::Path;

use serde::{Deserialize, Serialize};

/// What kind of traffic generator a rule describes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Bundled with a video app: uploads to other viewers while you watch.
    VideoP2P,
    /// Purpose-built bandwidth-revenue node: its whole job is uploading.
    NodeClient,
    /// Local proxy/VPN; its uploads are yours, not its own.
    Proxy,
    /// Known vendor endpoint (control plane or tracker) rather than a process.
    VendorNet,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// Report only.
    Observe,
    /// Cap the process' upload instead of cutting it.
    SoftLimit,
    /// Drop the flow.
    HardBlock,
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Tier::Observe => "observe",
            Tier::SoftLimit => "soft-limit",
            Tier::HardBlock => "hard-block",
        })
    }
}

/// How much the endpoint list itself is trusted. Borrowed from the community registries, which
/// colour-grade every row: a name that resolves is a weaker claim than a name somebody's capture
/// agreed with, and the row that is only a guess belongs where it can be dropped in one move.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Conf {
    /// Confirmed against a vendor's own traffic, ours or the field's: safe to cut on its own.
    #[default]
    Verified,
    /// Plausible but unconfirmed, or known to cost something. Reported, and only sinkholed when
    /// `sinkhole_quarantine` says so, so one bad guess is a row to delete rather than an outage.
    Suspect,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub family: String,
    pub kind: Kind,
    /// Executable names, `*` allowed: `qykernel.exe`, `*pcdn*`.
    #[serde(default)]
    pub exe: Vec<String>,
    /// Substrings of the full image path, e.g. `\thunder network\`.
    #[serde(default)]
    pub path: Vec<String>,
    /// Vendor endpoints for the network layer of a rule.
    #[serde(default)]
    pub domains: Vec<String>,
    pub tier: Tier,
    /// How far this row may be trusted; an operator file that says nothing is `verified`.
    #[serde(default)]
    pub conf: Conf,
    /// Score contributed on a name match; keep it below the behavioural evidence.
    pub weight: u8,
    pub note: String,
}

/// One built-in family entry. Eleven fields, and every one of them is a column of the table the
/// registry is made of — a struct argument would only rename them at the call sites.
#[allow(clippy::too_many_arguments)]
fn rule(
    id: &str,
    family: &str,
    kind: Kind,
    exe: &[&str],
    path: &[&str],
    tier: Tier,
    weight: u8,
    note: &str,
) -> Rule {
    Rule {
        id: id.into(),
        family: family.into(),
        kind,
        exe: exe.iter().map(|s| s.to_string()).collect(),
        path: path.iter().map(|s| s.to_string()).collect(),
        domains: Vec::new(),
        tier,
        conf: Conf::Verified,
        weight,
        note: note.into(),
    }
}

/// A rule that names no process: it only carries the vendor endpoints the network layer
/// cuts. Needed for the video clients that run P2P inside their own process, where there is
/// no helper to throttle and cutting the player would cut the video.
fn vendor(id: &str, family: &str, domains: &[&str], note: &str) -> Rule {
    Rule {
        id: id.into(),
        family: family.into(),
        kind: Kind::VendorNet,
        exe: Vec::new(),
        path: Vec::new(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        // The domain layer is the whole point of these rules; `guard` still needs
        // hard-block mode to touch hosts, and `unblock-all` reverts it.
        tier: Tier::HardBlock,
        conf: Conf::Verified,
        weight: 0,
        note: note.into(),
    }
}

impl Rule {
    /// Attach the endpoints that must go with this family. One list, used by both the process
    /// rule `guard` acts on and the vendor rows `block --domain` lifts a name out of.
    fn with(mut self, domains: &[&str]) -> Rule {
        self.domains = domains.iter().map(|s| s.to_string()).collect();
        self
    }

    /// Move a row into the quarantine: it is listed, explained, and never cut unless the operator
    /// opens `sinkhole_quarantine`. Same reason a release note keeps an unproven fix out of a build.
    fn suspect(mut self) -> Rule {
        self.conf = Conf::Suspect;
        self
    }
}

/// P2P scheduling and peer endpoints for the three vendors in the first batch. These are the
/// addresses a client dials to *find peers*, not the CDNs that deliver the video: cutting
/// `hdslb.com` or `bilivideo.com` cuts playback, and `*.qq.com` cuts WeChat with it.
const IQIYI_ENDPOINTS: &[&str] = &["tpa-hcdn.iqiyi.com", "cachecdn.v.iqiyi.com", "71edge.com"];
const TENCENT_ENDPOINTS: &[&str] = &[
    "hcdn.video.qq.com",
    "pcdn.video.qq.com",
    "vodlive.qq.com",
    "iwan-s.video.qq.com",
    "p2p.qq.com",
    "twns.p2ptun.qq.com",
];
const BILIBILI_ENDPOINTS: &[&str] = &["mcdn.bilivideo.cn", "szbdyd.com"];

/// Peer discovery and upload endpoints for the second batch, taken from the community registry
/// `ucxn/Ban-PCDN_Anti-P2P` (CC BY-SA 4.0, © 哥哥科技) and kept to the rows that registry publishes
/// in its own hosts export — a keyword in that workbook is a matcher, not a hostname, so rows that
/// exist only as keywords (`*httpdns*`, `*tracker*`, `*gslb*`) are absent: hosts cannot hold a
/// wildcard, and writing an apex for one would sinkhole a name nobody confirmed.
///
/// These constants are data, not code, and they carry the upstream licence: see `LICENSE-data.md`.
const DOUYU_ENDPOINTS: &[&str] = &[
    "dyp2p-ali.douyucdn.cn",
    "dyp2p-hw.douyucdn.cn",
    "p2pchunk-hw.douyucdn.cn",
    "p2pchunk-table.douyucdn.cn",
    "p2pchunk-ws.douyucdn.cn",
    "p2plive-ali.douyucdn.cn",
    "p2plive-ws.douyucdn.cn",
];

/// Reporting channels for the same stack. Cutting these does not stop an upload, it stops the
/// vendor learning that the upload stopped, so they sit in the quarantine by default: the operator
/// who wants the telemetry gone has one flag to raise rather than a rule to write.
const DOUYU_TELEMETRY: &[&str] = &[
    "p2perrorlog.douyucdn.cn",
    "p2plog.douyucdn.cn",
    "p2pupgrade.gamedl.qq.com",
    "p2pupdate.gamedl.qq.com",
];

/// Names the upstream registry publishes that this host could not get an answer for on 2026-12-12,
/// queried against 223.5.5.5 with `-DnsOnly`. That is a view mismatch or a timeout, not a death
/// notice — the first batch's own `hcdn.video.qq.com` and `mcdn.bilivideo.cn` failed the same query,
/// and both were confirmed cuttable weeks ago. So they ship rather than disappear, and they ship
/// behind the quarantine: an operator on a mainland residential line can raise one flag and get them,
/// while a run on a line that cannot see them never sinks a name it has never observed.
const UNSEEN_FROM_HERE: &[&str] = &[
    "p2p.douyucdn.cn",
    "p2p-ali.douyucdn.cn",
    "p2pvod-ws.douyucdn.cn",
    "p2p.huya.com",
    "pcdn.yximgs.com",
    "p2p.pull.yximgs.com",
    "p2p-v2.pull.yximgs.com",
];

/// STUN servers these clients ask for their own reflexive address. NAT traversal is the load-bearing
/// part of a node that has to accept inbound peers, and a live app that loses STUN still plays: it
/// falls back to relayed or CDN delivery.
const DISCOVERY_ENDPOINTS: &[&str] = &[
    "stun.douyucdn.cn",
    "stun1.douyucdn.cn",
    "stun.hitv.com",
    "cdnnodedns.cn",
];

/// Purpose-built bandwidth-revenue vendors: their whole product is a node, and no desktop app a
/// user pressed lives under these names.
const NODE_VENDORS: &[&str] = &[
    "ppio.cloud",
    "bsccdn.net",
    "onethingpcs.com",
    "nexusedgeio.com",
    "tianwenca.com",
    "pkoplink.com",
    "kuiniuca.com",
    "saxysec.com",
    "uhabo.com",
    "ietheivaicai.com",
    "yfp2p.net",
    "yfcdn.net",
    "yfcloud.com",
    "p2cdn.com",
];

/// The names that carry pictures, code, logins and licences rather than peer upload. The upstream
/// registry keeps a reverse list for the same reason: a matcher wide enough to catch `p2p` also
/// catches `qpic`, and a sinkholed image host is indistinguishable from a broken app. Matched as a
/// registrable suffix, so `p2p.qq.com` stays cuttable while `p2p.qpic.cn` never is.
pub const PROTECTED: &[&str] = &[
    // Bilibili: the video, the art, the site. `bilivideo.cn` is *not* here — that is where mcdn
    // lives, and `szbdyd.com` is the peer apex.
    "hdslb.com",
    "bilivideo.com",
    "bilibili.com",
    // Tencent assets and accounts. Not `qq.com`: the HCDN endpoints are under it.
    "qpic.cn",
    "qlogo.cn",
    "gtimg.com",
    "gtimg.cn",
    "idqqimg.com",
    // iQiyi/ByteDance/Alibaba static and object storage. Not `iqiyi.com` (tpa-hcdn is under it)
    // and not `pstatp.com`'s peers: only the picture and bucket hosts.
    "qiyipic.com",
    "myqcloud.com",
    "myalicdn.com",
    "alicdn.com",
    "byteimg.com",
    "pstatp.com",
    // The operating system and the app stores: a guard that can isolate a host from its own
    // updates is a guard nobody should run elevated.
    "microsoft.com",
    "windowsupdate.com",
    "msftconnecttest.com",
    "apple.com",
    "mzstatic.com",
];

/// Whether a name belongs to delivery rather than to a peer. Compared on label boundaries so a
/// protected apex also protects its own subdomains.
pub fn is_delivery(domain: &str) -> bool {
    // The root dot is dropped first: `qpic.cn.` is the same name to a resolver as `qpic.cn`, and a
    // sinkhole acts on what the resolver answers. A caller that normalises — the hosts layer, the feed
    // parser — never notices the difference, but a `rules` row written by hand, or a fetched one from a
    // publisher who copied names out of a zone file, would step around the one check that is supposed to
    // make blocking a vendor's static host impossible.
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    PROTECTED
        .iter()
        .any(|p| d == *p || d.ends_with(&format!(".{p}")))
}

/// A seed list, not an authority: name signals only ever *add* to the behavioural score.
/// The community registry (same schema, signed JSON) is meant to replace it wholesale.
pub fn builtin() -> Vec<Rule> {
    vec![
        rule(
            "qykernel",
            "iQiyi P2P kernel",
            Kind::VideoP2P,
            &["qykernel.exe", "qykernelclient.exe", "qyfragment.exe"],
            &[],
            Tier::HardBlock,
            25,
            "Side-by-side upload kernel, not the player: without it iQiyi falls back to CDN.",
        )
        .with(IQIYI_ENDPOINTS),
        rule(
            "qyplayer",
            "iQiyi client",
            Kind::VideoP2P,
            &["qyplayer.exe"],
            &["\\iqiyi\\qybrowser\\", "\\iqiyi\\cache\\"],
            Tier::Observe,
            10,
            "Identifies the video client so `top` can attribute upload to it; report-only.",
        )
        .with(IQIYI_ENDPOINTS),
        rule(
            "qqlive",
            "Tencent Video client",
            Kind::VideoP2P,
            &["qqlive.exe", "qqliveservice.exe"],
            &["\\tencent\\qqlive"],
            // The HCDN peer logic is linked into the player itself, so the process is
            // identified but not actioned: the endpoints carry the enforcement.
            Tier::Observe,
            10,
            "Uploads to other viewers from inside the player; cut it at the endpoint, not the process.",
        )
        .with(TENCENT_ENDPOINTS),
        rule(
            "bilibili-client",
            "Bilibili client",
            Kind::VideoP2P,
            &["bilibili.exe"],
            &["\\bilibili\\app\\"],
            Tier::Observe,
            10,
            "The PC client runs mcdn in-process; its endpoints carry the enforcement.",
        )
        .with(BILIBILI_ENDPOINTS),
        rule(
            "thunder-family",
            "Xunlei/P2SP components",
            Kind::VideoP2P,
            &["xs_agent.exe", "xlliveud.exe"],
            &["\\thunder network\\", "\\xunlei\\"],
            Tier::SoftLimit,
            22,
            "P2SP upload components shipped with Xunlei-based clients.",
        ),
        vendor(
            "iqiyi-hcdn",
            "iQiyi P2P/HCDN endpoints",
            IQIYI_ENDPOINTS,
            "Scheduling and edge nodes for iQiyi's P2P delivery; 71edge.com is the peer domain. \
             If playback degrades, release cachecdn.v.iqiyi.com first: it is the cache edge.",
        ),
        vendor(
            "tencent-hcdn",
            "Tencent Video HCDN endpoints",
            TENCENT_ENDPOINTS,
            "HCDN scheduling plus the p2ptun relay; video delivery itself comes from other *.qq.com \
             CDNs. If live events break, release vodlive.qq.com first.",
        ),
        vendor(
            "bilibili-mcdn",
            "Bilibili mcdn endpoints",
            BILIBILI_ENDPOINTS,
            "Bilibili's own P2P stack. Not bilivideo.com or hdslb.com: those serve the video and art.",
        ),
        vendor(
            "douyu-p2p",
            "Douyu P2P endpoints",
            DOUYU_ENDPOINTS,
            "Chunk and live pull endpoints for Douyu's viewer-to-viewer delivery, plus the ali/hw/ws \
             scheduling variants. The stream itself comes from the plain *.douyucdn.cn edges, and the \
             p2p names all say p2p, p2pchunk or p2plive in the label.",
        ),
        vendor(
            "unseen-from-here",
            "Second-batch names this host could not see",
            UNSEEN_FROM_HERE,
            "Huya's and Kuaishou's P2P names plus the Douyu apex variants. Queried against \
             223.5.5.5 on 2026-12-12 they returned nothing here — a view mismatch, not a dead record, \
             since two first-batch names do the same. Kept out of the default cut for that reason.",
        )
        .suspect(),
        vendor(
            "xiaohongshu-pcdn",
            "Xiaohongshu PCDN endpoints",
            &["xycdn.com"],
            "Xiaohongshu's own node domain. The apex is cuttable because nothing but the node stack \
             resolves under it.",
        ),
        vendor(
            "node-vendors",
            "Bandwidth-revenue vendor domains",
            NODE_VENDORS,
            "Commercial PCDN operators: ppio, oneThing, the yf* fleet and the rest. No consumer app \
             the user pressed is installed under one of these names, which is what makes the apex \
             safe where a video vendor's is not.",
        ),
        vendor(
            "nat-discovery",
            "NAT traversal and peer discovery",
            DISCOVERY_ENDPOINTS,
            "STUN servers and the node-DNS resolver a client uses to find its own reflexive address. \
             Losing these leaves relayed and CDN delivery intact; a node that cannot publish its \
             mapping cannot accept inbound peers.",
        ),
        vendor(
            "p2p-telemetry",
            "P2P reporting channels (quarantined)",
            DOUYU_TELEMETRY,
            "Upload-side logging and the WeGame P2P updater. Cutting them costs the vendor its \
             feedback and can slow a game patch, while leaving the peer path working, so they stay \
             behind sinkhole_quarantine rather than in the default cut.",
        )
        .suspect(),
        rule(
            "node-by-name",
            "Bandwidth-revenue node client",
            Kind::NodeClient,
            &[
                "*pcdn*",
                "*cdnnode*",
                "*cdn-node*",
                "*p2pnode*",
                "*nodeagent*",
                "*bandwidth*",
            ],
            &["\\pcdn\\", "\\cdnnode\\"],
            Tier::HardBlock,
            30,
            "Process name advertises a CDN node role; desktop apps do not pick that name by accident.",
        ),
        rule(
            "local-proxy",
            "Local proxy / VPN core",
            Kind::Proxy,
            &[
                "*clash*",
                "*mihomo*",
                "*sing-box*",
                "*v2ray*",
                "*xray*",
                "*surge*",
            ],
            &[],
            Tier::Observe,
            0,
            "Carries your own traffic; blocking it breaks the network rather than PCDN.",
        ),
    ]
}

pub struct Registry {
    pub rules: Vec<Rule>,
}

/// Refuse a registry file that would go quietly. Three ways a hand-written rule does nothing while
/// looking like it does something: a misspelt key (which `deny_unknown_fields` turns into an error
/// instead of a row with no `domains`), a row that can match neither a process nor an endpoint, and
/// two rows under one id where the later one wins. Domain *syntax* is not judged here — that is the
/// hosts layer's door, and it refuses with the reason next to the name the operator asked for.
pub(crate) fn check(extra: &[Rule]) -> anyhow::Result<()> {
    let mut ids: Vec<&str> = Vec::new();
    for r in extra {
        let id = r.id.as_str();
        if ids.contains(&id) {
            let id = id.to_owned();
            anyhow::bail!(t!(
                "{id} 在同一份文件里出现两次，后一条会盖掉前一条",
                "{id} appears twice in one file: the later row would silently win"
            ));
        }
        ids.push(id);
        if r.id.trim().is_empty() {
            let fam = r.family.clone();
            anyhow::bail!(t!(
                "有一条规则没有 id（{fam}），无法被覆盖或解除",
                "a rule has no id ({fam}), so it can never be overridden or released"
            ));
        }
        if r.exe.is_empty() && r.path.is_empty() && r.domains.is_empty() {
            let id = id.to_owned();
            anyhow::bail!(t!(
                "{id} 既无进程名也无域名，永远匹配不到任何东西",
                "{id} names no process and no endpoint, so it can never match anything"
            ));
        }
        if let Some(d) = r.domains.iter().find(|d| is_delivery(d)) {
            let (id, d) = (id.to_owned(), d.clone());
            anyhow::bail!(t!(
                "{id} 点名了 {d} —— 那是分发域名，整份文件已拒绝",
                "{id} names {d}, a delivery domain; the whole file is refused"
            ));
        }
    }
    Ok(())
}

impl Registry {
    pub fn builtin() -> Self {
        Self { rules: builtin() }
    }

    /// Merge a JSON registry (an array of rules, or `{"rules": [...]}`) over the builtins. A rule
    /// whose `id` is already present replaces it where it stands; a new one joins at the end, so it
    /// is reached only by processes no builtin matches.
    pub fn with_file(&self, path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let extra: Vec<Rule> = if text.trim_start().starts_with('[') {
            serde_json::from_str(&text)?
        } else {
            #[derive(Deserialize)]
            struct Wrapper {
                rules: Vec<Rule>,
            }
            serde_json::from_str::<Wrapper>(&text)?.rules
        };
        self.with_rows(&extra)
    }

    /// Which of these rows the table would take, in the order it would take them: a row whose id the
    /// table already answers to is left out, and a second row repeating one of the new ids is left out
    /// too. This is the admission rule [`Registry::with_added_rows`] applies, kept in one place so a
    /// report can say what a run merged without merging anything.
    pub fn admits<'a>(&self, extra: &'a [Rule]) -> Vec<&'a Rule> {
        let mut taken: Vec<&str> = self.rules.iter().map(|r| r.id.as_str()).collect();
        let mut out = Vec::new();
        for r in extra {
            if taken.iter().any(|id| *id == r.id) {
                continue;
            }
            taken.push(r.id.as_str());
            out.push(r);
        }
        out
    }

    /// Merge rows that may only be *added*: a row whose id the table already answers to is dropped
    /// rather than moved, and a new one joins at the end.
    ///
    /// This is the door a subscribed list comes through, and the difference from [`Registry::with_rows`]
    /// is the whole point. `match_proc` takes the first row that matches, so a fetched row that shares
    /// an id with a rule the operator wrote would take over that rule's position — and which of two
    /// local policies fires would then depend on where somebody else's server happened to put it. An
    /// override by id means the operator's own file, which arrives through `with_rows` and keeps the
    /// right to replace a built-in where it stands.
    pub fn with_added_rows(&self, extra: &[Rule]) -> anyhow::Result<Self> {
        check(extra)?;
        let mut rules = self.rules.clone();
        for r in self.admits(extra) {
            rules.push(r.clone());
        }
        Ok(Self { rules })
    }

    /// Merge rows that are already in hand. Split from [`Registry::with_file`] because a subscribed
    /// list arrives from a cache the feed layer has already read and capped.
    ///
    /// `match_proc` takes the first row that matches, so a row carrying `exe` or `path` sits in front of
    /// whatever the table already had for that process and decides its tier — which is how a remote list
    /// would get to stop a hard-block rule from firing. [`crate::rules::feed::tame`] therefore strips
    /// both fields, and a fetched row can contribute endpoints and a name and nothing else.
    pub fn with_rows(&self, extra: &[Rule]) -> anyhow::Result<Self> {
        // Judged before anything is merged: a file that fails has to leave the table exactly as it
        // was, not half applied. A reload that keeps the old rules is a stale policy; a reload that
        // keeps half of a new one is a policy nobody wrote.
        check(extra)?;
        let mut rules = self.rules.clone();
        for r in extra {
            // Replaced in place, not removed and appended: `match_proc` takes the *first* rule that
            // matches, so moving an override to the end of the list silently changes which policy
            // wins. An operator turning `qykernel` into report-only would still get hard-blocked by
            // `node-by-name`, which sits ahead of it in the builtins.
            match rules.iter().position(|x| x.id == r.id) {
                Some(at) => rules[at] = r.clone(),
                None => rules.push(r.clone()),
            }
        }
        Ok(Self { rules })
    }

    pub fn find(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn match_proc(&self, name: &str, image: &str) -> Option<&Rule> {
        let name = name.to_lowercase();
        let image = image.to_lowercase();
        self.rules.iter().find(|r| {
            r.exe.iter().any(|p| glob(p, &name))
                || r.path.iter().any(|p| image.contains(&p.to_lowercase()))
        })
    }
}

/// `*` at either end or in the middle; everything compared lowercased.
pub fn glob(pat: &str, s: &str) -> bool {
    let pat = pat.to_lowercase();
    let hay = s.to_lowercase();
    let s = hay.as_str();
    if !pat.contains('*') {
        return pat == s;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut at = 0usize;
    if let Some(head) = parts.first().filter(|h| !h.is_empty()) {
        if !s.starts_with(head) {
            return false;
        }
        at = head.len();
    }
    for p in &parts[1..parts.len().saturating_sub(1)] {
        let found = s[at..].find(p).map(|i| at + i + p.len());
        match found {
            Some(n) => at = n,
            None => return false,
        }
    }
    if let Some(tail) = parts.last().filter(|t| !t.is_empty()) {
        return s[at..].ends_with(tail);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{glob, is_delivery, Conf, Kind, Registry, Rule, Tier};

    /// A rule file is the one place where an operator writes policy by hand, and the failure mode
    /// worth refusing is the quiet one: a key misspelt by one letter used to parse into a rule with
    /// no endpoints, and the panel then reported a policy that had never been installed.
    #[test]
    fn a_quietly_useless_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("rules.json");
        let base = Registry::builtin();
        let try_load = |body: &str| {
            std::fs::write(&f, body).unwrap();
            base.with_file(&f).err().map(|e| e.to_string())
        };
        let typo = try_load(
            r#"[{"id":"lab","family":"Lab","kind":"vendor-net","tier":"hard-block","weight":0,
                "note":"n","domain":["node.example.com"]}]"#,
        );
        assert!(typo.is_some(), "a misspelt `domains` key loaded: {typo:?}");
        let inert = try_load(
            r#"[{"id":"lab","family":"Lab","kind":"node-client","tier":"hard-block","weight":5,
                "note":"n"}]"#,
        );
        assert!(inert.is_some(), "a rule matching nothing loaded: {inert:?}");
        let shadow = try_load(
            r#"[{"id":"dup","family":"A","kind":"vendor-net","tier":"observe","weight":0,
                "note":"n","domains":["node.example.com"]},
               {"id":"dup","family":"B","kind":"vendor-net","tier":"observe","weight":0,
                "note":"n","domains":["other.example.com"]}]"#,
        );
        assert!(shadow.is_some(), "two rows under one id loaded: {shadow:?}");
        let delivery = try_load(
            r#"[{"id":"lab","family":"Lab","kind":"vendor-net","tier":"hard-block","weight":0,
                "note":"n","domains":["p2p.qpic.cn"]}]"#,
        )
        .unwrap_or_default();
        assert!(
            delivery.contains("qpic.cn"),
            "a delivery domain loaded: {delivery}"
        );
        // The same file written right still loads, so the refusals above are about the mistake and
        // not about the schema.
        let good = try_load(
            r#"[{"id":"lab","family":"Lab","kind":"vendor-net","tier":"hard-block","weight":0,
                "note":"n","domains":["node.example.com"]}]"#,
        );
        assert!(good.is_none(), "a valid file was refused: {good:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn matches() {
        assert!(glob("qykernel.exe", "QYKernel.exe"));
        assert!(glob("QYKernel.exe", "qykernel.exe"));
        assert!(glob("*PCDN*", "wxk_pcdn_node.exe"));
        assert!(glob("*pcdn*", "wxk_pcdn_node.exe"));
        assert!(glob("xs_*", "xs_agent.exe"));
        assert!(glob("*clash*", "flclashcore.exe"));
        assert!(!glob("*clash*", "vlc.exe"));
        assert!(!glob("qykernel.exe", "notqykernel.exe"));
    }

    /// The three video vendors in the first batch have to resolve, and each one's upload
    /// engine has to resolve to the *right* tier: the iQiyi kernel is a separate process we
    /// may cut, the players that do P2P in-process must never be actioned.
    #[test]
    fn video_vendors_are_covered_at_the_right_layer() {
        let reg = Registry::builtin();
        let kernel = reg
            .match_proc("QYKernel.exe", "d:\\iqiyi\\baseclient\\qykernel.exe")
            .unwrap();
        assert_eq!(kernel.tier, Tier::HardBlock);
        assert!(reg
            .match_proc("QyFragment.exe", "d:\\iqiyi\\qyfragment.exe")
            .is_some());
        let player = reg.match_proc(
            "QQLive.exe",
            "c:\\program files\\tencent\\qqlive\\qqlive.exe",
        );
        assert_eq!(player.map(|r| r.tier), Some(Tier::Observe));
        assert_eq!(
            reg.match_proc("bilibili.exe", "d:\\bilibili\\app\\bilibili.exe")
                .map(|r| r.tier),
            Some(Tier::Observe)
        );
        // A web player is a browser tab: no vendor rule may claim it.
        assert!(reg
            .match_proc(
                "chrome.exe",
                "c:\\program files\\google\\chrome\\chrome.exe"
            )
            .is_none());
        let domains: Vec<&str> = reg
            .rules
            .iter()
            .filter(|r| r.kind == Kind::VendorNet)
            .flat_map(|r| r.domains.iter().map(|d| d.as_str()))
            .collect();
        for d in [
            "tpa-hcdn.iqiyi.com",
            "71edge.com",
            "hcdn.video.qq.com",
            "mcdn.bilivideo.cn",
        ] {
            assert!(
                domains.contains(&d),
                "{d} missing from the vendor endpoints"
            );
        }
    }

    /// One wrong letter in a sinkhole list blackholes a delivery domain, not a P2P one:
    /// `hdslb.com` and `bilivideo.com` are how the video and the art reach the user.
    #[test]
    fn vendor_endpoints_never_name_a_delivery_domain() {
        let reg = Registry::builtin();
        for r in reg.rules.iter().filter(|r| r.kind == Kind::VendorNet) {
            assert!(!r.domains.is_empty(), "{} has no endpoints", r.id);
            for d in &r.domains {
                assert_eq!(d.to_lowercase(), *d, "{}: {d} is not lowercase", r.id);
                assert!(!d.contains(' '), "{}: {d} is not a hostname", r.id);
                assert!(!d.starts_with('.'), "{}: {d} needs an explicit label", r.id);
                assert!(
                    !d.ends_with("hdslb.com") && !d.ends_with("bilivideo.com"),
                    "{}: {d} serves playback, not peers",
                    r.id
                );
            }
        }
    }

    /// The reverse list is the real guard rail, not one test per vendor: every shipped endpoint,
    /// builtin or operator-written, has to clear it before it reaches the file.
    #[test]
    fn no_builtin_endpoint_lands_on_a_delivery_name() {
        let reg = Registry::builtin();
        for r in &reg.rules {
            for d in &r.domains {
                assert!(!is_delivery(d), "{}: {d} is on the delivery list", r.id);
            }
        }
    }

    /// Protection is a label boundary, not a substring: `qpic.cn` protects `img.xiaohongshu`-style
    /// asset hosts and `p2p.qpic.cn`, and it must not be so loose that an attacker-chosen
    /// `qpic.cn.evil.tld` reads as protected, nor so tight that it spares a peer host merely
    /// because the apex shares a suffix with something else.
    #[test]
    fn protection_stops_at_the_label_boundary() {
        assert!(is_delivery("qpic.cn"));
        assert!(is_delivery("IMG.QPIC.CN"));
        assert!(
            is_delivery("p2p.qpic.cn"),
            "an asset host says p2p, that is not a node"
        );
        assert!(is_delivery("a.b.windowsupdate.com"));
        assert!(!is_delivery("qpic.cn.evil.example"));
        assert!(!is_delivery("notqpic.cn"));
        assert!(
            !is_delivery("p2p.qq.com"),
            "qq.com is not protected: the endpoints live under it"
        );
        assert!(
            !is_delivery("mcdn.bilivideo.cn"),
            "the bilibili peer apex stays cuttable"
        );
    }

    /// Quarantine means the row is still shipped, explained and restorable: a name the field has not
    /// confirmed belongs in the list with a flag, not in a fork nobody can find later.
    #[test]
    fn quarantined_rows_are_kept_and_labeled() {
        let reg = Registry::builtin();
        let q = reg
            .rules
            .iter()
            .filter(|r| r.conf == Conf::Suspect)
            .collect::<Vec<_>>();
        assert!(
            !q.is_empty(),
            "nothing is quarantined: the tier is decoration"
        );
        for r in &q {
            assert!(!r.domains.is_empty(), "{} quarantines no endpoint", r.id);
        }
        // The families the registry publishes as safe stay actionable without a flag.
        for id in [
            "douyu-p2p",
            "node-vendors",
            "nat-discovery",
            "bilibili-mcdn",
        ] {
            assert_eq!(
                reg.find(id).map(|r| r.conf),
                Some(Conf::Verified),
                "{id} is not verified"
            );
        }
        // And a name this host could not resolve is quarantined rather than deleted: the query
        // failing here is not evidence the record is dead, and a row nobody can find later is worse
        // for the next reader than a row behind one flag.
        assert!(
            q.iter()
                .any(|r| r.domains.iter().any(|d| d == "p2p.huya.com")),
            "an unseen name escaped the quarantine"
        );
    }

    /// A report-only override has to take effect where the rule it replaces stood, not at the end
    /// of the list: `D:\pcdn\qykernel.exe` is matched by both `qykernel` and `node-by-name`, and the
    /// judge uses the first match. Appending the override let the builtin hard-block rule win, so
    /// the operator's downgrade did nothing except reorder the registry.
    #[test]
    fn an_override_replaces_in_place_and_keeps_precedence() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("rules.json");
        std::fs::write(
            &f,
            r#"[{"id":"qykernel","family":"iQiyi kernel","kind":"node-client",
                "exe":["qykernel.exe"],"tier":"observe","weight":0,"note":"report only"}]"#,
        )
        .unwrap();
        let before = Registry::builtin();
        let reg = before.with_file(&f).unwrap();
        let at = |r: &Registry| r.rules.iter().position(|x| x.id == "qykernel");
        assert_eq!(at(&before), at(&reg), "the override moved the rule");
        assert_eq!(
            reg.rules.len(),
            before.rules.len(),
            "the override duplicated a rule"
        );
        let m = reg
            .match_proc("QYKernel.exe", "d:\\pcdn\\qykernel.exe")
            .expect("qykernel still matches");
        assert_eq!(m.id, "qykernel");
        assert_eq!(m.tier, Tier::Observe);
        // A rule with an id nobody shipped is still appended, and still reachable for a process the
        // builtins leave alone.
        std::fs::write(
            &f,
            r#"[{"id":"my-node","family":"lab","kind":"node-client","exe":["*myagent*"],
                "tier":"hard-block","weight":10,"note":"mine"}]"#,
        )
        .unwrap();
        let reg = before.with_file(&f).unwrap();
        assert_eq!(reg.rules.last().map(|r| r.id.as_str()), Some("my-node"));
        assert_eq!(
            reg.match_proc("myagent.exe", "d:\\tools\\myagent.exe")
                .map(|r| r.id.as_str()),
            Some("my-node")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The order the layers of the table go in is the whole point of the two merge entry points: the
    /// operator's file is applied first and a fetched row joins behind it, so a name written by hand
    /// outranks a name fetched from somebody else's server without anyone having to remember which call
    /// the engine makes in which order.
    #[test]
    fn rows_merge_in_the_order_the_layers_are_offered() {
        let base = Registry::builtin();
        let row = |id: &str, domains: &[&str]| Rule {
            id: id.into(),
            family: "lab".into(),
            kind: Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            tier: Tier::Observe,
            conf: Conf::Suspect,
            weight: 1,
            note: String::new(),
        };
        // Standing in for the local file here: an id this machine chose, in the order it chose it.
        let local = base
            .with_rows(&[row("feed-a", &["peer.example.com"])])
            .unwrap();
        // The fetched row that answers to the same id is dropped, not laid over it: the table keeps the
        // endpoint list the operator wrote, and the row that arrived later cannot shorten it.
        let with_feed = local
            .with_added_rows(&[row("feed-a", &["node.example.com"])])
            .unwrap();
        assert_eq!(
            with_feed.rules.len(),
            local.rules.len(),
            "the fetched id was duplicated"
        );
        assert_eq!(
            with_feed
                .rules
                .iter()
                .find(|r| r.id == "feed-a")
                .unwrap()
                .domains,
            vec!["peer.example.com"],
            "a fetched row replaced a local one"
        );
        // A fetched row with an id nobody on this machine holds still joins at the end, where only a
        // process the builtins leave alone can reach it.
        let with_new = local
            .with_added_rows(&[row("feed-new", &["node.example.com"])])
            .unwrap();
        assert_eq!(
            with_new.rules.last().map(|r| r.id.as_str()),
            Some("feed-new")
        );
        // A row that can never match anything refuses the merge: a half-read feed cannot leave a table
        // with one rule short of what the operator thinks is loaded.
        assert!(base.with_added_rows(&[row("feed-b", &[])]).is_err());
        assert_eq!(
            base.with_added_rows(&[]).unwrap().rules.len(),
            base.rules.len()
        );
    }

    /// The answer a report gives about what a run merged has to come from the same rule the merge applies,
    /// or the two drift the first time the admission changes. One batch, asked and then merged: the rows
    /// that survive are exactly the ones it names, in the order it names them — including the second row
    /// that repeats an id the batch itself introduced, which is a duplicate like any other.
    #[test]
    fn the_admission_answer_is_the_merge_answer() {
        let row = |id: &str, domains: &[&str]| Rule {
            id: id.into(),
            family: "lab".into(),
            kind: Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            tier: Tier::Observe,
            conf: Conf::Suspect,
            weight: 1,
            note: String::new(),
        };
        let local = Registry::builtin()
            .with_rows(&[row("mine", &["peer.example.com"])])
            .unwrap();
        let batch = [
            row("mine", &["shadow.example"]),
            row("fresh", &["a.example", "b.example"]),
        ];
        let admitted = local.admits(&batch);
        assert_eq!(
            admitted.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["fresh"],
            "admits kept a row the table already answers to"
        );
        let merged = local.with_added_rows(&batch).unwrap();
        assert_eq!(
            merged.rules.len(),
            local.rules.len() + admitted.len(),
            "the merge and the admission disagree about how many rows went in"
        );
        assert_eq!(merged.rules.last().unwrap().id, "fresh");
        // A report counts endpoints as well as rows, so the admitted rows have to be the real ones.
        assert_eq!(admitted.iter().map(|r| r.domains.len()).sum::<usize>(), 2);
        assert!(local.admits(&[]).is_empty());
        // An id repeated inside one batch is a duplicate like any other to the admission — and a batch
        // shaped like that never reaches the merge anyway, because `check` refuses the file first.
        let twice = [row("newly", &["x.example"]), row("newly", &["y.example"])];
        assert_eq!(
            local.admits(&twice).len(),
            1,
            "a repeated id was taken twice"
        );
        assert!(
            local.with_added_rows(&twice).is_err(),
            "a batch with one id twice was merged instead of refused"
        );
    }

    /// Which of two local rules a process reaches is a fact about the operator's file, and a subscribed
    /// list used to be able to change it without matching anything itself: the feed was merged first, so
    /// its row took a position in the table, and the local row of the same id replaced *that* one —
    /// ahead of the local row written above it. A remote file deciding which local policy fires is the
    /// one thing this layer is not for.
    #[test]
    fn a_fetched_row_cannot_reorder_the_local_rules() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-order-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("rules.json");
        std::fs::write(
            &f,
            r#"[{"id":"rule-a","family":"lab","kind":"node-client","exe":["*myagent*"],
                   "tier":"observe","weight":10,"note":"watch it"},
                  {"id":"rule-b","family":"lab","kind":"node-client","exe":["*myagent*"],
                   "tier":"hard-block","weight":10,"note":"cut it"}]"#,
        )
        .unwrap();
        let local = Registry::builtin().with_file(&f).unwrap();
        let hit = |r: &Registry| {
            r.match_proc("myagent.exe", "d:\\tools\\myagent.exe")
                .map(|x| x.id.clone())
        };
        assert_eq!(hit(&local).as_deref(), Some("rule-a"));
        // The same list, with a feed that happens to publish a row called `rule-b`.
        let feed = Rule {
            id: "rule-b".into(),
            family: "Somebody else".into(),
            kind: Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: vec!["node.example.com".into()],
            tier: Tier::Observe,
            conf: Conf::Suspect,
            weight: 1,
            note: String::new(),
        };
        let merged = local.with_added_rows(&[feed]).unwrap();
        assert_eq!(
            hit(&merged).as_deref(),
            Some("rule-a"),
            "a fetched row's position decided which local rule matched"
        );
        assert_eq!(
            merged.rules.iter().filter(|r| r.id == "rule-b").count(),
            1,
            "the fetched row was added beside the local one"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
