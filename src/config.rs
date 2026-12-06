use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Lang;
use crate::rules::glob;
use crate::score::Mode;

/// Processes that must never be touched automatically. Blocking any of these takes the
/// machine down with it, and none of them is ever a PCDN node client.
pub const CRITICAL: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "winmgmt.exe",
    "memory compression",
    "pcdn-guard.exe",
    "dnscache",
];

/// Conferencing and remote-control suites. Their upload *is* a call in progress: a throttle
/// is audible as stutter, a block drops the meeting, and neither is recoverable by the user
/// mid-call. They stay visible to `top`/`guard` and are never auto-actioned.
///
/// A hard floor like `CRITICAL`, not a default the operator can drop: some of these vendors
/// (WeMeet included) are themselves reported as carrying PCDN-style upload, which is a reason
/// to watch and report them, not a reason to cut a live meeting from a background daemon.
/// Names verified against this machine's WeMeet and ToDesk installs; the rest are the
/// published main-process names.
pub const MEETING: &[&str] = &[
    // 腾讯会议
    "wemeetapp.exe",
    "wmexternal.exe",
    "xnnexternal.exe",
    "transcodebridge.exe",
    "crashpadhandlerextension.exe",
    "wemeetcrashhandler.exe",
    "wemeetupdatesvc.exe",
    "wemeetservice.exe",
    // Zoom
    "zoom.exe",
    "zoomrenderer.exe",
    "zoombroker.exe",
    // Teams (classic and the new WebView2 client)
    "teams.exe",
    "ms-teams.exe",
    // 飞书 / Lark, 钉钉
    "feishu.exe",
    "lark.exe",
    "dingtalk.exe",
    // Webex
    "taskapp.exe",
    "cmtclient.exe",
    // 微信 / 企业微信: the de-facto meeting tools on a Chinese desktop
    "wechat.exe",
    "weixin.exe",
    "wechatappex.exe",
    "wxwork.exe",
    "wxworkweb.exe",
    "skype.exe",
    // Remote desktop: same interactive failure mode as a call
    "todesk.exe",
    "sunloginclient.exe",
    "awesun.exe",
];

/// Path fragments, for suites that spawn helpers with versioned or unguessable names.
pub const MEETING_PATHS: &[&str] = &[
    "\\wemeet\\",
    "\\zoom\\",
    "\\microsoft\\teams\\",
    "\\ms-teams\\",
    "\\feishu\\",
    "\\lark\\",
    "\\dingtalk\\",
    "\\dingding\\",
    "\\webex\\",
    "\\wechat\\",
    "\\weixin\\",
    "\\wxwork\\",
    "\\todesk\\",
    "\\sunlogin\\",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// observe | soft-limit | hard-block
    pub mode: Mode,
    /// Length of one measurement window. PCDN clients idle in bursts, so short windows lie.
    pub interval_secs: f64,
    /// Clean windows required before an action is released: stops flapping.
    pub release_windows: u32,
    /// Hard ceiling on simultaneous actions, so one bad inference cannot isolate the host.
    pub max_actions: usize,
    /// Only act on a process whose upload is at least this many bytes/second.
    pub min_up_bps: f64,
    /// Executable names (glob) the guard must leave alone even when the score says otherwise.
    pub allow: Vec<String>,
    /// Sinkhole the vendor PCDN endpoints in the hosts file while hard-blocking. Needed for the
    /// players that run P2P inside their own process, where there is no helper to cut.
    pub sinkhole_domains: bool,
    /// JSON rule registry merged over the built-in rules.
    pub rules: Option<String>,
    /// Append every decision to this file as JSON lines.
    pub log: Option<String>,
    /// Panel language. `zh` is the default; `--lang` overrides it for one run.
    pub language: Lang,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            // Ship blind: the operator opts into enforcement, it never opts in by itself.
            mode: Mode::Observe,
            interval_secs: 5.0,
            release_windows: 3,
            max_actions: 4,
            min_up_bps: 256.0 * 1024.0,
            allow: Vec::new(),
            // Only ever reached from `--mode hard-block`, which is itself opt-in and needs admin.
            sinkhole_domains: true,
            rules: None,
            log: None,
            language: Lang::default(),
        }
    }
}

impl Config {
    pub fn load(path: &PathBuf) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let mut cfg: Config = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        cfg.expand_paths(&base);
        Ok(cfg)
    }

    /// Make this config the process's language and hand it back. Every front end calls it
    /// before anything prints: `t!` reads a process global, so a line written before the switch
    /// would sit in the log in the other language.
    pub fn apply_language(&self) -> Lang {
        crate::i18n::set(self.language);
        self.language
    }

    /// `%LOCALAPPDATA%\pcdn-guard\…`: writable without elevation, per user, survives update.
    pub fn default_path() -> Option<PathBuf> {
        let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
        Some(root.join("pcdn-guard").join("config.json"))
    }

    pub fn state_path() -> Option<PathBuf> {
        let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
        Some(root.join("pcdn-guard").join("state.json"))
    }

    /// A relative rules/log path belongs to the config file, not to whatever cwd we
    /// happen to run from, so resolve it against the config's own directory.
    fn expand_paths(&mut self, base: &Path) {
        for slot in [&mut self.rules, &mut self.log] {
            let Some(rel) = slot.as_ref().map(PathBuf::from) else {
                continue;
            };
            if rel.is_relative() {
                *slot = Some(base.join(rel).to_string_lossy().into_owned());
            }
        }
    }

    /// Whether the guard may act on this process at all, before any scoring.
    pub fn may_act(&self, name: &str, image: &str) -> bool {
        self.leave_alone_reason(name, image).is_none()
    }

    /// Why a process is off limits, so `guard` can say which policy spared it instead of
    /// reporting a bare count. `None` means it is fair game.
    pub fn leave_alone_reason(&self, name: &str, image: &str) -> Option<&'static str> {
        let name = name.to_lowercase();
        let image = image.to_lowercase();
        if CRITICAL.iter().any(|c| name == *c) {
            return Some("system process");
        }
        if MEETING.iter().any(|m| name == *m) || MEETING_PATHS.iter().any(|p| image.contains(p)) {
            return Some("conferencing");
        }
        if self.allow.iter().any(|p| glob(p, &name)) {
            return Some("allow list");
        }
        // Nothing under %WINDIR% is a node client in practice, and a mistake there is
        // unrecoverable from the machine itself. Explicit `block --image` still works.
        if let Some(w) = windows_dir() {
            if image.starts_with(&w) {
                return Some("under %WINDIR%");
            }
        }
        None
    }
}

fn windows_dir() -> Option<String> {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(|w| w.to_string_lossy().to_lowercase())
}

pub const SAMPLE: &str = r#"{
  "mode": "observe",
  "interval_secs": 5.0,
  "release_windows": 3,
  "max_actions": 4,
  "min_up_bps": 262144.0,
  "allow": ["myapp.exe", "*steam*"],
  "sinkhole_domains": true,
  "rules": "rules.json",
  "log": "decisions.log",
  "language": "zh"
}
"#;

#[cfg(test)]
mod tests {
    use super::{Config, Lang, CRITICAL, MEETING, MEETING_PATHS};

    #[test]
    fn critical_never_actionable() {
        let cfg = Config::default();
        assert!(!cfg.may_act("svchost.exe", "C:\\Users\\x\\svchost.exe"));
        assert!(!cfg.may_act("pcdn-guard.exe", "D:\\tools\\pcdn-guard.exe"));
    }

    /// A throttle during a call is heard as stutter and a block drops the meeting, so the
    /// conferencing floor is checked before anything can act. The video clients the first
    /// batch targets must *not* be swept up by it: sparing them would defeat the tool.
    #[test]
    fn conferencing_is_never_auto_actioned() {
        let cfg = Config::default();
        assert_eq!(
            cfg.leave_alone_reason(
                "WeMeetApp.exe",
                "c:\\program files\\tencent\\wemeet\\3.45.2.405\\wemeetapp.exe"
            ),
            Some("conferencing")
        );
        assert!(!cfg.may_act("Zoom.exe", "c:\\program files\\zoom\\bin\\zoom.exe"));
        // Versioned helpers nobody can name in advance are covered by the install directory.
        assert!(!cfg.may_act("helper.exe", "c:\\program files\\feishu\\app\\helper.exe"));
        for video in [
            ("QQLive.exe", "c:\\program files\\tencent\\qqlive\\qqlive.exe"),
            ("QYKernel.exe", "d:\\iqiyi\\baseclient\\qykernel.exe"),
            ("bilibili.exe", "c:\\program files\\bilibili\\bilibili.exe"),
        ] {
            assert_eq!(cfg.leave_alone_reason(video.0, video.1), None, "{} spared", video.0);
        }
    }

    #[test]
    fn os_binaries_are_off_limits_to_auto_action() {
        let cfg = Config::default();
        assert!(!cfg.may_act("curl.exe", "C:\\Windows\\System32\\curl.exe"));
        assert!(cfg.may_act("qykernel.exe", "D:\\Program Files\\app\\qykernel.exe"));
    }

    #[test]
    fn allow_list_wins() {
        let mut cfg = Config::default();
        cfg.allow = vec!["*downloader*".into()];
        assert!(!cfg.may_act("mydownloader.exe", "D:\\x\\mydownloader.exe"));
        assert_eq!(
            cfg.leave_alone_reason("mydownloader.exe", "D:\\x\\mydownloader.exe"),
            Some("allow list")
        );
    }

    #[test]
    fn critical_list_is_lowercase() {
        assert!(CRITICAL.iter().all(|c| c.to_lowercase() == **c));
        assert!(MEETING.iter().all(|m| m.to_lowercase() == **m));
        assert!(MEETING_PATHS.iter().all(|p| p.to_lowercase() == **p));
        let mut names = MEETING.to_vec();
        names.sort();
        let before = names.len();
        names.dedup();
        assert_eq!(names.len(), before, "duplicate entry in MEETING");
    }

    #[test]
    fn sample_parses() {
        let cfg: Config = serde_json::from_str(super::SAMPLE).unwrap();
        assert_eq!(cfg.release_windows, 3);
        assert!(cfg.sinkhole_domains);
    }

    /// A config written before `language` existed still speaks Chinese — the field is defaulted,
    /// not required — and the English escape hatch survives a round trip through the file.
    /// `apply_language` is deliberately not called here: it moves a process global that other
    /// tests in this binary read.
    #[test]
    fn language_defaults_to_chinese_and_round_trips() {
        assert_eq!(serde_json::from_str::<Config>(r#"{"mode":"observe"}"#).unwrap().language, Lang::Zh);
        assert_eq!(serde_json::from_str::<Config>(r#"{"language":"en"}"#).unwrap().language, Lang::En);
        assert_eq!(serde_json::from_str::<Config>(super::SAMPLE).unwrap().language, Lang::Zh);
        let text = serde_json::to_string(&Config::default()).unwrap();
        assert!(text.contains(r#""language":"zh""#), "{text}");
        // A hand-typed language nobody implemented is a config error, not a silent fallback:
        // `config --init` wrote the field, so the operator should hear about the typo.
        assert!(serde_json::from_str::<Config>(r#"{"language":"fr"}"#).is_err());
    }

    #[test]
    fn partial_config_keeps_defaults_and_relative_paths_follow_the_file() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(&p, r#"{"mode":"soft-limit","rules":"rules.json"}"#).unwrap();
        let cfg = Config::load(&p).unwrap();
        assert_eq!(cfg.mode, crate::score::Mode::SoftLimit);
        assert_eq!(cfg.max_actions, Config::default().max_actions);
        assert!(cfg.rules.unwrap().starts_with(&dir.to_string_lossy().to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }
}
