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

/// The shortest window worth measuring. A PCDN client idles in bursts, so a sub-second window reads
/// a busy peer as an idle one — and every window costs a full MIB and ETW table walk.
pub const INTERVAL_MIN: f64 = 1.0;
/// The longest one. Past an hour the number is no longer a sampling window, it is a sleep, and the
/// guard has stopped watching the link it was started for.
pub const INTERVAL_MAX: f64 = 3_600.0;

/// One window length, or the reason it cannot be used. A negative or NaN value reaches
/// `Duration::from_secs_f64`, which panics on both, and an infinite one parks the thread forever.
pub fn checked_interval(secs: f64) -> anyhow::Result<f64> {
    if !secs.is_finite() {
        anyhow::bail!("interval_secs must be a finite number of seconds, got {secs}");
    }
    if secs < INTERVAL_MIN {
        anyhow::bail!(
            "interval_secs must be >= {INTERVAL_MIN:.0}s: PCDN clients burst, short windows misread them"
        );
    }
    if secs > INTERVAL_MAX {
        anyhow::bail!("interval_secs must be <= {INTERVAL_MAX:.0}s: past that the guard sleeps instead of watching");
    }
    Ok(secs)
}

/// Why the window stored in this file cannot be measured with, phrased as a repair instruction, or
/// `None` when the file is sound.
///
/// Reported instead of returned: a stale `interval_secs` must not decide the run before the
/// overrides have been merged, but silence would leave the operator typing `--interval` forever and
/// never learn which file is broken. Written to stderr because `guard` and the GUI paint their own
/// output over it, and a run that goes on to fail says the same thing louder through [`Config::check`].
///
/// `t!` reads the process global, which `apply_language` only moves after the merge, so this line is
/// in the shipped default whatever `--lang` asks for — the alternative is not reporting a broken
/// file at all until a run that trusts it stops.
fn stored_window_issue(path: &Path, secs: f64) -> Option<String> {
    let e = checked_interval(secs).err()?;
    let p = path.display();
    Some(t!(
        "配置 {p} 里的窗口长度无效：{e}；本次运行可用 --interval 覆盖，之后请修正文件",
        "invalid window in {p}: {e}; override it for this run with --interval and fix the file"
    ))
}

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
    /// Also cut the quarantined endpoints: names the field has not confirmed, or whose cost is
    /// telemetry and game patches rather than an upload. Off, because an unproven row should not be
    /// able to break something by default.
    pub sinkhole_quarantine: bool,
    /// JSON rule registry merged over the built-in rules.
    pub rules: Option<String>,
    /// https URLs of subscribed rule lists, cached under `%LOCALAPPDATA%\pcdn-guard\feeds`.
    /// Declaring one does not use it; see `use_feeds`.
    pub feeds: Vec<String>,
    /// Merge the cached feeds into the rule table. Off by default: a fetched list is somebody else's
    /// text deciding what this machine can see, and it is capped to attribution and endpoints
    /// (`rules::feed`) even when it is on — but the operator still asks for it explicitly.
    pub use_feeds: bool,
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
            // Unlike the above, this stays off even in hard-block: it widens the blast radius of a
            // row nobody has confirmed, which is not what "hard" was ever promised to mean.
            sinkhole_quarantine: false,
            rules: None,
            feeds: Vec::new(),
            use_feeds: false,
            log: None,
            language: Lang::default(),
        }
    }
}

impl Config {
    /// Read a file into a config and resolve its relative paths. The measurement window is
    /// deliberately *not* judged here: `check` runs on the config a front end ends up with, after
    /// `--interval` and the GUI slider have had their say, because a file value is only one of the
    /// three ways to reach the same broken window. Validating here instead would let a stale
    /// `interval_secs` in the file hold every run hostage to an override that would have fixed it.
    /// An unusable stored value is still said out loud, so repairing it does not require reading
    /// the file first.
    ///
    /// A caller that only *displays* a file must call `check` itself, or it reports an unusable
    /// window as if it were the one a run would use.
    pub fn load(path: &PathBuf) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let mut cfg: Config =
            serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        cfg.expand_paths(&base);
        // Kept apart from `load` because the verdict is text and the print is not, and only the
        // first is worth testing.
        if let Some(warning) = stored_window_issue(path, cfg.interval_secs) {
            eprintln!("{warning}");
        }
        Ok(cfg)
    }

    /// Reject the numbers a run cannot be measured with, before anything starts sleeping on them.
    /// Called on every front end's *final* config: this is the only place the window is judged, so
    /// an override and a file value get the same answer.
    pub fn check(&mut self) -> anyhow::Result<()> {
        self.interval_secs = checked_interval(self.interval_secs)?;
        Ok(())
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

    /// Whether the guard may act on this process at all, before any scoring. The manual
    /// `block --image` path asks the same question: an operator typing a system path should be
    /// stopped by the same rule that stops the automatic one.
    pub fn may_act(&self, name: &str, image: &str) -> bool {
        self.leave_alone_reason(name, image).is_none()
    }

    /// Why a process is off limits, so `guard` can say which policy spared it instead of
    /// reporting a bare count. `None` means it is fair game.
    ///
    /// The directory floors are answered on [`resolved_image`], not on the text handed to us: a
    /// `..` spelling is the one way to walk a system binary out of the directory the floor stands
    /// in, and the same text is what the filter is keyed to. A path that will not fold spares the
    /// process — nothing is acted on with an unknown target — and an *absent* path (a process the
    /// sampler could not open) is still judged on its name alone, as it was before.
    pub fn leave_alone_reason(&self, name: &str, image: &str) -> Option<&'static str> {
        let name = name.to_lowercase();
        let image = if image.trim().is_empty() {
            String::new()
        } else {
            match resolved_image(image) {
                Ok(p) => p.to_lowercase(),
                Err(_) => return Some("unresolvable path"),
            }
        };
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
            if under(&image, &w) {
                return Some("under %WINDIR%");
            }
        }
        None
    }
}

/// The image path every directory decision is made on: separators unified, `.` and `..` folded,
/// and a relative path taken against the current directory.
///
/// Neither consumer downstream resolves anything for itself. `under` compares the string it is
/// handed with %WINDIR%, and `wfp::ale_app_path` turns the same string into the NT device path a
/// filter matches byte for byte — so `block --image C:\Tools\..\Windows\System32\curl.exe` cleared
/// the eligibility gate on a spelling of a system binary, then installed a filter no process ever
/// matches, and reported `blocked … 1 filter(s)`. Folding here means the gate judges the file the
/// filter would hit, whichever front end forgets to normalise first.
///
/// Nothing touches the disk: the sampler calls this for every process it reports, `--image` is
/// documented for an executable that is not running yet, and a fold that agrees with the OS on the
/// text is all either consumer needs. A path that cannot be named is an error rather than a guess —
/// the operator hears about it, and no filter goes out on an unverified target.
pub fn resolved_image(image: &str) -> anyhow::Result<String> {
    let raw = image.trim();
    if raw.is_empty() {
        anyhow::bail!(t!(
            "镜像路径为空：需要一个指向可执行文件的完整路径",
            "empty image path: a full path to an executable is required"
        ));
    }
    if raw.contains('\0') {
        anyhow::bail!(t!(
            "镜像路径含有 NUL 字符",
            "image path contains a NUL character"
        ));
    }
    let unified = raw.replace('/', "\\");
    // The verbatim and device namespaces (`\\?\`, `\\??\`, `\\.\`) go to the kernel exactly as
    // written — Windows folds nothing in them — so no care taken here can make such a string the
    // one the classifier reports. `?` is not a legal file-name character, so a leading `\?` cannot
    // be a real path either, which catches the `/??/` MS-DOS spelling once slashes are unified.
    if unified.starts_with(r"\?") || unified.starts_with(r"\\?") || unified.starts_with(r"\\.\") {
        anyhow::bail!(t!(
            "不支持 \\?\\ 、\\??\\ 与 \\.\\ 形式的设备路径：请给出普通的盘符路径",
            "verbatim and device paths name the namespace, not a file: pass a plain drive-letter path instead of {raw}"
        ));
    }
    // `*` and `?` are illegal in a Windows file name and a `:` past the drive letter names an
    // alternate data stream of the file, not the file. The classifier reports neither, so both
    // spellings install a filter that blocks nothing while `block` prints the number of filters it
    // added — the failure mode the fold above exists to remove, reached by a different spelling.
    if unified.contains(['*', '?']) || unified.char_indices().any(|(i, c)| c == ':' && i != 1) {
        anyhow::bail!(t!(
            "镜像路径 {raw} 含通配符或备用数据流：封断只能落在一个具体可执行文件上",
            "image path {raw} holds a wildcard or an alternate data stream: a block names one concrete executable"
        ));
    }
    let (root, rest) = split_root(&unified)?;
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            // At or above a root there is nowhere left to go, which is what the OS does with it.
            ".." => {
                parts.pop();
            }
            // The Win32 namespace strips trailing dots and spaces off every component, so the name
            // the classifier reports for `node.exe.` is `node.exe`. Keeping the spelling would key
            // the filter on text no process ever reports.
            s => {
                let s = s.trim_end_matches(['.', ' ']);
                if !s.is_empty() {
                    parts.push(s);
                }
            }
        }
    }
    // `root` always ends in a separator, so a path that folds down to nothing is still its root —
    // and that is not a target. `wfp::ale_app_path` would key the filter on the bare volume
    // (`\device\harddiskvolumeN`, i.e. `image[2..]` of an empty remainder) and `legacy_seeds` would
    // take the basename of it, which is the empty string: every such path shares one identity, so
    // releasing one sweeps the rules another installed.
    if parts.is_empty() {
        anyhow::bail!(t!(
            "镜像路径 {raw} 化简后只剩 {root}，那是一个卷或共享而不是一个可执行文件",
            "image path {raw} folds to nothing but {root}, which is a volume or a share rather than one executable"
        ));
    }
    Ok(format!("{root}{}", parts.join("\\")))
}

/// The absolute root a path belongs to, separator included, and the remainder to fold. Windows
/// anchors a name in four different places depending on how it was spelled; a drive-relative one
/// (`D:tool.exe`) needs that drive's own working directory, which no call here can read, so it is
/// refused rather than guessed at from the wrong drive.
///
/// A `root` is the part a `..` may never leave, so whatever the caller is allowed to walk back out
/// of has to come back as remainder, not as root — including the current directory a relative name
/// was anchored in.
fn split_root(unified: &str) -> anyhow::Result<(String, String)> {
    let b = unified.as_bytes();
    if b.len() >= 3 && b[1] == b':' && b[2] == b'\\' {
        let (root, rest) = unified.split_at(3);
        return Ok((root.to_owned(), rest.to_owned()));
    }
    if b.len() >= 2 && b[1] == b':' {
        anyhow::bail!(t!(
            "盘符相对路径 {unified} 落在该盘自己的工作目录里，无法判定；请给出完整路径",
            "the drive-relative path {unified} is anchored in that drive's own working directory, which this tool cannot read; pass a full path"
        ));
    }
    if let Some(unc) = unified.strip_prefix("\\\\") {
        // `\\server\share\…`: server plus share are the root a `..` cannot leave.
        let mut it = unc.splitn(3, '\\');
        let server = it.next().unwrap_or_default();
        let share = it.next().unwrap_or_default();
        if server.is_empty() || share.is_empty() {
            anyhow::bail!(t!(
                "UNC 路径至少要给出服务器和共享名：{unified}",
                "a UNC path has to name at least a server and a share: {unified}"
            ));
        }
        let end = 2 + server.len() + 1 + share.len();
        return Ok((format!("{}\\", &unified[..end]), unified[end..].to_owned()));
    }
    // Everything left is relative, so the command line's own directory is the only base it has.
    let cwd = std::env::current_dir()
        .map_err(|e| {
            anyhow::anyhow!(
                "{}: {e}",
                t!("无法取得当前目录", "cannot read the current directory")
            )
        })?
        .to_string_lossy()
        .replace('/', "\\");
    let cb = cwd.as_bytes();
    if cb.len() < 3 || cb[1] != b':' || cb[2] != b'\\' {
        anyhow::bail!(t!(
            "当前目录不是盘符路径，无法补全 {unified}",
            "cannot anchor {unified}: the current directory is not a drive-letter path"
        ));
    }
    if let Some(rel) = unified.strip_prefix('\\') {
        // A leading separator means the current drive's root, not the current directory.
        return Ok((cwd[..3].to_owned(), rel.to_owned()));
    }
    // A bare relative name is anchored in the current directory, and that directory's own
    // components have to arrive as remainder: `..` may walk back out of the directory the operator
    // typed the name in, which is exactly what `C:\Apps\Tools` plus `..\node.exe` means to the OS.
    let tail = cwd[3..].trim_end_matches('\\');
    let rest = if tail.is_empty() {
        unified.to_owned()
    } else {
        format!("{tail}\\{unified}")
    };
    Ok((cwd[..3].to_owned(), rest))
}

/// Whether `image` sits inside `dir`, compared case-insensitively and by path component.
///
/// Both inputs are already lowercased by the caller. A plain prefix test exempts
/// `C:\WindowsTools\pcdn.exe` along with `C:\Windows\System32\curl.exe`, which hands the
/// unrecoverable-class protection to any directory whose name merely begins with the same
/// letters — and a node client installed as `C:\WindowsHold\agent.exe` would be spared for free.
/// The separator (or the end of the string) is what makes it a directory.
fn under(image: &str, dir: &str) -> bool {
    let img = image.replace('/', "\\");
    let d = dir.replace('/', "\\").trim_end_matches('\\').to_string();
    match img.strip_prefix(&d) {
        Some(rest) => rest.is_empty() || rest.starts_with('\\'),
        None => false,
    }
}

/// `%WINDIR%`, folded the same way the image paths are: a protected directory named through a
/// `..` or with slashes would otherwise exempt the paths it was meant to cover.
///
/// A value this module cannot fold still yields the text as written. Losing the floor entirely is
/// the worse failure: the fold is what stops a traversal *exiting* `%WINDIR%`, and an unusable
/// `SystemRoot` can only ever widen the exemption, which spares processes instead of actioning them.
fn windows_dir() -> Option<String> {
    let raw = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))?
        .to_string_lossy()
        .into_owned();
    let folded = resolved_image(&raw).ok();
    let w = folded.as_deref().unwrap_or(&raw);
    (!w.trim().is_empty()).then(|| w.to_lowercase())
}

/// What `config --init` writes. Every value here must work on a fresh install: naming a sidecar
/// file that `init` does not create makes the first `guard` run — and the first GUI start — fail on
/// the config the tool just generated for itself.
pub const SAMPLE: &str = r#"{
  "mode": "observe",
  "interval_secs": 5.0,
  "release_windows": 3,
  "max_actions": 4,
  "min_up_bps": 262144.0,
  "allow": ["myapp.exe", "*steam*"],
  "sinkhole_domains": true,
  "sinkhole_quarantine": false,
  "rules": null,
  "feeds": [],
  "use_feeds": false,
  "log": "decisions.log",
  "language": "zh"
}
"#;

#[cfg(test)]
mod tests {
    use super::{
        checked_interval, resolved_image, stored_window_issue, under, windows_dir, Config, Lang,
        Path, CRITICAL, INTERVAL_MAX, INTERVAL_MIN, MEETING, MEETING_PATHS,
    };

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
            (
                "QQLive.exe",
                "c:\\program files\\tencent\\qqlive\\qqlive.exe",
            ),
            ("QYKernel.exe", "d:\\iqiyi\\baseclient\\qykernel.exe"),
            ("bilibili.exe", "c:\\program files\\bilibili\\bilibili.exe"),
        ] {
            assert_eq!(
                cfg.leave_alone_reason(video.0, video.1),
                None,
                "{} spared",
                video.0
            );
        }
    }

    #[test]
    fn os_binaries_are_off_limits_to_auto_action() {
        let cfg = Config::default();
        // The exemption follows the configured Windows directory, so the test asks for it instead of
        // assuming the default drive letter, and the sibling path below is what the boundary is for.
        let win = windows_dir().expect("this crate only runs on Windows");
        let inside = format!("{win}\\System32\\curl.exe");
        assert!(!cfg.may_act("curl.exe", &inside));
        assert_eq!(
            cfg.leave_alone_reason("curl.exe", &inside),
            Some("under %WINDIR%")
        );
        let sibling = format!("{win}Tools\\pcdn-agent.exe");
        assert_eq!(
            cfg.leave_alone_reason("pcdn-agent.exe", &sibling),
            None,
            "{sibling} spared by a letter-for-letter prefix that is not a directory"
        );
        assert!(cfg.may_act("qykernel.exe", "D:\\Program Files\\app\\qykernel.exe"));
    }

    #[test]
    fn a_directory_needs_a_component_boundary() {
        assert!(under("c:\\windows\\system32\\curl.exe", "c:\\windows"));
        assert!(under("c:/windows/notepad.exe", "c:\\windows"));
        assert!(under("c:\\windows", "c:\\windows\\"));
        assert!(!under("c:\\windowstools\\pcdn.exe", "c:\\windows"));
        assert!(!under("d:\\windows\\a.exe", "c:\\windows"));
    }

    /// `under` compares text and the filter is keyed to the same text, so a `..` spelling is the
    /// one way to walk a system binary out of the directory the floor stands in — and the block
    /// that follows matches nothing, which the operator reads as a block that worked.
    #[test]
    fn a_traversal_spelling_is_judged_as_the_directory_it_resolves_to() {
        let cfg = Config::default();
        let win = windows_dir().expect("this crate only runs on Windows");
        let (root, tail) = win.split_at(2);
        let bypass = format!("{root}\\Tools\\..{tail}\\System32\\curl.exe");
        assert_eq!(
            resolved_image(&bypass).unwrap().to_lowercase(),
            format!("{win}\\System32\\curl.exe").to_lowercase(),
            "{bypass} did not fold back onto the Windows directory"
        );
        assert_eq!(
            cfg.leave_alone_reason("curl.exe", &bypass),
            Some("under %WINDIR%"),
            "{bypass} cleared the eligibility gate"
        );
        // Slashes are accepted by the Win32 path APIs and by nothing in the classifier, so the
        // same file has to be refused whichever way it was typed.
        assert!(!cfg.may_act("curl.exe", &bypass.replace('\\', "/")));
        // A conferencing suite reached through a `..` is still conferencing.
        let meeting = format!("{root}\\Tools\\..\\program files\\feishu\\app\\helper.exe");
        assert_eq!(
            cfg.leave_alone_reason("helper.exe", &meeting),
            Some("conferencing")
        );
    }

    /// A path this module cannot name is not a target the guard may act on: nothing downstream
    /// resolves the text for itself, and `\\?\` is the spelling Windows passes through unfolded.
    #[test]
    fn an_unnameable_path_is_never_actionable() {
        let cfg = Config::default();
        for bad in [
            r"\\?\C:\Apps\pcdn.exe",
            r"\\??\C:\Apps\pcdn.exe",
            r"\\.\C:\Apps\pcdn.exe",
            "/??/C:/Apps/pcdn.exe",
            r"D:",
            r"D:tools\pcdn.exe",
            r"\\server",
        ] {
            assert!(resolved_image(bad).is_err(), "{bad} resolved to a target");
        }
        assert_eq!(
            cfg.leave_alone_reason("pcdn.exe", r"\\?\C:\Apps\pcdn.exe"),
            Some("unresolvable path")
        );
        assert!(!cfg.may_act("pcdn.exe", r"\\?\C:\Apps\pcdn.exe"));
        // A *missing* path is unverified information rather than a hostile one, and the sampler
        // reports it for a process it could not open: the name floors still apply, and the old
        // answer for a plain name has to survive.
        assert_eq!(
            cfg.leave_alone_reason("svchost.exe", ""),
            Some("system process")
        );
        assert_eq!(cfg.leave_alone_reason("qykernel.exe", ""), None);
    }

    /// The fold is a string operation, so it has to agree with the OS on every spelling a command
    /// line or the sampler can produce — including the ones that mean the same file twice.
    #[test]
    fn resolved_image_folds_without_renaming_the_file() {
        assert_eq!(
            resolved_image(r"C:\Apps\pcdn.exe").unwrap(),
            r"C:\Apps\pcdn.exe"
        );
        assert_eq!(
            resolved_image(r"C:/Apps/./pcdn.exe").unwrap(),
            r"C:\Apps\pcdn.exe"
        );
        assert_eq!(
            resolved_image(r"C:\Apps\x\..\pcdn.exe").unwrap(),
            r"C:\Apps\pcdn.exe"
        );
        assert_eq!(
            resolved_image(r"C:\Apps\\//pcdn.exe").unwrap(),
            r"C:\Apps\pcdn.exe",
            "a doubled separator is not a second component"
        );
        assert_eq!(
            resolved_image(r"C:\..\..\Windows\a.exe").unwrap(),
            r"C:\Windows\a.exe",
            "above a root there is nowhere left to go"
        );
        assert_eq!(resolved_image(r"C:\Windows").unwrap(), r"C:\Windows");
        assert_eq!(resolved_image(r"C:\Windows\").unwrap(), r"C:\Windows");
        assert_eq!(
            resolved_image(r"\\srv\share\a\..\b.exe").unwrap(),
            r"\\srv\share\b.exe"
        );
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .replace('/', "\\");
        assert_eq!(
            resolved_image(r"tools\pcdn.exe").unwrap(),
            format!("{}\\tools\\pcdn.exe", cwd.trim_end_matches('\\'))
        );
        assert_eq!(
            resolved_image(r"\pcdn.exe").unwrap(),
            format!("{}pcdn.exe", &cwd[..3])
        );
        assert!(resolved_image("").is_err());
        assert!(resolved_image("   ").is_err());
        assert!(resolved_image("a\0b.exe").is_err());
    }

    /// A relative name belongs to the directory it was typed in, and that directory is not a root:
    /// `..` has to be able to walk back out of it, the way the OS resolves it. Folding only the
    /// caller's text leaves the parent component parked at the anchor instead, which sends the
    /// eligibility gate and the filter off to a different executable than the one named.
    #[test]
    fn a_parent_component_leaves_the_directory_the_name_was_typed_in() {
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .replace('/', "\\");
        let bytes = cwd.as_bytes();
        if bytes.len() < 3 || bytes[1] != b':' || bytes[2] != b'\\' {
            return; // a UNC or drive-relative working directory is not what this pins down
        }
        let (root, rel) = cwd.split_at(3);

        // Each spelling is checked against the fold of the text, so a checkout one directory deeper
        // cannot pass it by accident and one shallower cannot fail it by accident: a parent
        // component has to walk out of the directory the name was typed in, however many there are.
        for (spelled, ups) in [
            (r"..\node.exe", 1),
            (r".\..\node.exe", 1),
            (r"sub\..\..\node.exe", 1),
            (r"..\..\node.exe", 2),
            (r"..\..\..\..\..\node.exe", 5),
        ] {
            assert_eq!(
                resolved_image(spelled).unwrap(),
                climbed(root, rel, ups),
                "{spelled} was folded against the depth of this checkout"
            );
        }

        // The same rule on an absolute name, where the checkout is not involved at all: past the
        // volume there is nowhere left to go, so a runaway `..` collapses onto the root instead of
        // escaping it — and it must not stop one directory short of that either.
        assert_eq!(
            resolved_image(r"C:\a\b\node.exe").unwrap(),
            r"C:\a\b\node.exe"
        );
        assert_eq!(
            resolved_image(r"C:\a\b\..\node.exe").unwrap(),
            r"C:\a\node.exe"
        );
        assert_eq!(
            resolved_image(r"C:\a\..\..\node.exe").unwrap(),
            r"C:\node.exe",
            "a drive root as the anchor has no parent to walk into"
        );
    }

    /// The answer [`resolved_image`] owes a name typed with `ups` parent components in the working
    /// directory `root` + `rel`: pop that many segments, stop at the volume, and name the file.
    fn climbed(root: &str, rel: &str, ups: usize) -> String {
        let mut parts: Vec<&str> = rel
            .trim_end_matches('\\')
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect();
        for _ in 0..ups {
            parts.pop();
        }
        if parts.is_empty() {
            format!("{root}node.exe")
        } else {
            format!("{root}{}\\node.exe", parts.join("\\"))
        }
    }

    /// The gate has to refuse the forms a filter can never answer to, not just the traversal ones:
    /// `*` and `?` are illegal in a file name and a `:` past the drive letter names a stream of the
    /// file, so both reach WFP as text the classifier never reports. `block` counts the filters it
    /// added and exits 0 either way, which the operator reads as a block that works.
    #[test]
    fn a_wildcard_or_a_stream_is_not_an_image() {
        let cfg = Config::default();
        for bad in [
            r"D:\apps\*.exe",
            r"D:\apps\node.exe?",
            r"C:\Program Files\*\node.exe",
            r"C:\Apps\node.exe:evil",
            r"D:\apps\pcdn.exe::$DATA",
            r"C:\Windows\..\*\svchost.exe",
            r"pcdn?.exe",
        ] {
            assert!(resolved_image(bad).is_err(), "{bad} resolved to a target");
            assert!(
                !cfg.may_act("node.exe", bad),
                "{bad} cleared the eligibility gate"
            );
            assert_eq!(
                cfg.leave_alone_reason("node.exe", bad),
                Some("unresolvable path"),
                "{bad} was not refused by name"
            );
        }
    }

    /// A path that folds away to its root is the one form that fails *outwards*: `image[2..]` of it
    /// is empty, so the identity is the bare volume, and the basename-keyed release sweep derives
    /// the empty label for every such path — lifting one drops another's filters.
    #[test]
    fn a_root_is_broader_than_an_image() {
        let cfg = Config::default();
        for root in [
            r"C:\",
            r"C:\\",
            r"D:",
            r"C:\..\..",
            r"\\srv\share",
            r"C:\a\..\",
        ] {
            assert!(
                resolved_image(root).is_err(),
                "{root} resolved to a whole volume"
            );
            assert!(!cfg.may_act("x.exe", root), "{root} cleared the gate");
        }
        // One component is a directory or a file, which no string test can tell apart, and
        // `C:\Windows` is %WINDIR% itself: folding it away would break the floor above.
        assert_eq!(resolved_image(r"C:\Windows").unwrap(), r"C:\Windows");
    }

    /// The namespace strips trailing dots and spaces off a component, so the name the classifier
    /// reports for `node.exe.` is `node.exe`. Refusing the spelling would be as wrong as keeping it:
    /// the operator means that file, and the fold is what makes the filter match it.
    #[test]
    fn a_trailing_dot_is_not_part_of_the_name() {
        assert_eq!(
            resolved_image(r"C:\Apps\node.exe.").unwrap(),
            r"C:\Apps\node.exe"
        );
        assert_eq!(
            resolved_image(r"C:\Apps.\node.exe").unwrap(),
            r"C:\Apps\node.exe"
        );
        assert_eq!(
            resolved_image(r"C:\Apps\node.exe ...").unwrap(),
            r"C:\Apps\node.exe"
        );
        // A component of dots alone is the parent/current form, folded before this rule sees it, so
        // what is left is a path with no file in it.
        assert!(resolved_image(r"C:\...").is_err());
        assert_eq!(
            resolved_image(r"C:\Apps\node.exe\...").unwrap(),
            r"C:\Apps\node.exe"
        );
    }

    /// Repairable is not the same as silent: overriding a stored window has to say which file is
    /// broken, or the operator keeps passing `--interval` and never fixes the cause.
    #[test]
    fn a_repairable_window_is_still_named() {
        assert!(stored_window_issue(Path::new("config.json"), 5.0).is_none());
        let w = stored_window_issue(Path::new("config.json"), 0.01).unwrap();
        assert!(w.contains("config.json"), "{w} names no file");
        assert!(w.contains("interval_secs"), "{w} names no key");
        assert!(w.contains("--interval"), "{w} gives no way out");
        // The same verdict `check` reaches for the merged config, so the two cannot drift apart.
        let mut cfg = Config {
            interval_secs: 0.01,
            ..Config::default()
        };
        assert!(cfg.check().is_err());
    }

    /// An out-of-range window in the file is a broken default, not a locked door: `--interval`
    /// exists to repair it, and the run has to be judged on the number it will actually use.
    #[test]
    fn a_file_value_is_repairable_before_it_is_judged() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-cfg-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.json");
        std::fs::write(&p, r#"{"mode":"observe","interval_secs":0.5}"#).unwrap();
        // Loaded, not rejected: the allow list in this file is still worth honouring.
        let mut cfg = Config::load(&p).unwrap();
        assert_eq!(cfg.interval_secs, 0.5);
        assert!(cfg.check().is_err(), "0.5s accepted as a window");
        // The same file behind an override is the config a run starts with.
        cfg.interval_secs = 5.0;
        cfg.check().unwrap();
        assert_eq!(cfg.interval_secs, 5.0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn allow_list_wins() {
        let cfg = Config {
            allow: vec!["*downloader*".into()],
            ..Default::default()
        };
        assert!(!cfg.may_act("mydownloader.exe", "D:\\x\\mydownloader.exe"));
        assert_eq!(
            cfg.leave_alone_reason("mydownloader.exe", "D:\\x\\mydownloader.exe"),
            Some("allow list")
        );
    }

    /// A window is a sleep length and a rate denominator at once, so the values that break it are
    /// worth refusing before a sampler starts rather than inside `Duration::from_secs_f64`.
    #[test]
    fn interval_bounds_are_checked() {
        assert_eq!(checked_interval(5.0).unwrap(), 5.0);
        assert_eq!(checked_interval(INTERVAL_MIN).unwrap(), INTERVAL_MIN);
        assert_eq!(checked_interval(INTERVAL_MAX).unwrap(), INTERVAL_MAX);
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 0.5] {
            assert!(checked_interval(bad).is_err(), "{bad} accepted as a window");
        }
        assert!(checked_interval(INTERVAL_MAX + 1.0).is_err());
        // The default config is a config a run accepts.
        let mut cfg = Config::default();
        cfg.check().unwrap();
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
        // The quarantine stays closed in a fresh config: hard-block is the operator opting into
        // force, not into every row we happen to have shipped.
        assert!(!cfg.sinkhole_quarantine);
        // `null`, not `"rules.json"`: the sample has to start a working engine on its own, and a
        // registry path is the one key whose value is a file the operator has to create first.
        assert_eq!(cfg.rules, None);
        // A shipped sample that subscribed to something would fetch a third party's list on a fresh
        // install, before anybody decided that was what they wanted.
        assert!(cfg.feeds.is_empty());
        assert!(!cfg.use_feeds);
    }

    /// A config written before `language` existed still speaks Chinese — the field is defaulted,
    /// not required — and the English escape hatch survives a round trip through the file.
    /// `apply_language` is deliberately not called here: it moves a process global that other
    /// tests in this binary read.
    #[test]
    fn language_defaults_to_chinese_and_round_trips() {
        assert_eq!(
            serde_json::from_str::<Config>(r#"{"mode":"observe"}"#)
                .unwrap()
                .language,
            Lang::Zh
        );
        assert_eq!(
            serde_json::from_str::<Config>(r#"{"language":"en"}"#)
                .unwrap()
                .language,
            Lang::En
        );
        assert_eq!(
            serde_json::from_str::<Config>(super::SAMPLE)
                .unwrap()
                .language,
            Lang::Zh
        );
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
        assert!(cfg
            .rules
            .unwrap()
            .starts_with(&dir.to_string_lossy().to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }
}
