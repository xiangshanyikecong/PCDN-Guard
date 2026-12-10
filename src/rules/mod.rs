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

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Score contributed on a name match; keep it below the behavioural evidence.
    pub weight: u8,
    pub note: String,
}

/// One built-in family entry. Ten fields, and every one of them is a column of the table the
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
        weight: 0,
        note: note.into(),
    }
}

impl Rule {
    /// Attach the endpoints that must go with this family. One list, used by both the process
    /// rule `guard` acts on and the vendor rule `block --rules` authors against.
    fn with(mut self, domains: &[&str]) -> Rule {
        self.domains = domains.iter().map(|s| s.to_string()).collect();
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
        let mut rules = self.rules.clone();
        for r in extra {
            // Replaced in place, not removed and appended: `match_proc` takes the *first* rule that
            // matches, so moving an override to the end of the list silently changes which policy
            // wins. An operator turning `qykernel` into report-only would still get hard-blocked by
            // `node-by-name`, which sits ahead of it in the builtins.
            match rules.iter().position(|x| x.id == r.id) {
                Some(at) => rules[at] = r,
                None => rules.push(r),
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
    use super::{glob, Kind, Registry, Tier};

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
}
