//! Runtime-switchable Chinese / English text.
//!
//! The shipped default is Chinese: the vendors this tool reads (iQiyi, Tencent Video, Bilibili,
//! Xunlei) and the machines it runs on are Chinese, and every screen is a control panel where a
//! wrong guess costs an unreachable meeting. English stays available through `--lang en`,
//! `"language": "en"` in the config, or the switch in 设置/Settings, because the same strings
//! have to be readable in an issue report from someone who cannot read the language.
//!
//! Two macros do the work, and both are just `format!` over one of two literals:
//!
//! ```text
//! t!("上行 {mbps:.1} Mbps", "uploads {mbps:.1} Mbps")   // -> String
//! ts!("可疑", "suspect")                                  // -> &'static str
//! ```
//!
//! Placeholders are resolved from the call site's scope (inline format args), so both arms are
//! checked at compile time and a missing value is a build error rather than an empty panel. That
//! is the reason there is no `.ftl`/`.po` table here: a table defers all of that to runtime, and
//! the strings in this crate are code-shaped (rates, counts, aligned evidence lines).
//!
//! What deliberately stays English, in both languages:
//!
//! * `Level::as_str`, `Action::as_str`, `Mode::as_str` and the `leave_alone_reason` keys — these
//!   are protocol values. They go into `decisions.log` JSON, into the CLI's table columns, and
//!   into `theme::level_color`'s match, so they must not depend on which language was current
//!   when the line was written. Use the `as_label` variants (or [`spared`]) to *show* them.
//! * WFP filter and provider names, and the hosts-file region markers: they outlive the run and
//!   are matched byte-for-byte by `unblock-all`.
//! * The `guard` banner and `status --json`, which a script or a support report parses.

use std::borrow::Cow;
use std::sync::atomic::{AtomicU8, Ordering};

/// A display language. `Zh` is the default, so an unset config still speaks Chinese.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    Debug,
    Default,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Zh,
    En,
}

impl Lang {
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::Zh => "zh",
            Lang::En => "en",
        }
    }
}

/// 0 = Zh, 1 = En. An atomic rather than a `Mutex<Config>` because the engine thread writes the
/// log lines and the UI thread paints them: both need the answer, neither owns the other.
const fn code(lang: Lang) -> u8 {
    match lang {
        Lang::Zh => 0,
        Lang::En => 1,
    }
}

/// What a process speaks before a config file, a flag or the panel's switch says otherwise.
/// Read this instead of [`get`] when the question is "what does a fresh start do", because a
/// test that switches languages would otherwise make that answer flaky.
pub const DEFAULT: Lang = Lang::Zh;

static CURRENT: AtomicU8 = AtomicU8::new(code(DEFAULT));

pub fn set(lang: Lang) {
    CURRENT.store(code(lang), Ordering::Relaxed);
}

pub fn get() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::En,
        _ => Lang::Zh,
    }
}

pub fn is_zh() -> bool {
    matches!(get(), Lang::Zh)
}

/// Run `f` with the language pinned, for the tests that assert on both templates. The lock keeps
/// two switching tests from reading each other's language; the value is restored after.
#[cfg(test)]
pub fn with_lang<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = get();
    set(lang);
    let out = f();
    set(prev);
    drop(guard);
    out
}

/// Pick a template by the current language and format it. Values come from the call site, so an
/// arm that references a name which does not exist fails to build. The optional trailing comma
/// is not decoration: a two-line pair is written with one, exactly as a function call would be.
#[macro_export]
macro_rules! t {
    ($zh:expr, $en:expr $(,)?) => {
        if $crate::i18n::is_zh() {
            ::std::format!($zh)
        } else {
            ::std::format!($en)
        }
    };
}

/// The borrowed form of [`t`], for the labels a widget or a `match` wants as `&'static str`.
#[macro_export]
macro_rules! ts {
    ($zh:expr, $en:expr $(,)?) => {
        if $crate::i18n::is_zh() {
            $zh
        } else {
            $en
        }
    };
}

/// Show a `leave_alone_reason` key. The key itself is what `Panel::spared` carries and what the
/// log writes, so this maps rather than replaces it.
///
/// Every key [`crate::config::Config::leave_alone_reason`] can hand back has an arm here, and the
/// fallback is what says when one has been added without: a foreign key reads as foreign.
pub fn spared(reason: &str) -> Cow<'static, str> {
    Cow::Borrowed(match reason {
        "system process" => ts!("系统进程", "system process"),
        "conferencing" => ts!("会议软件", "conferencing"),
        "allow list" => ts!("白名单", "allow list"),
        "under %WINDIR%" => ts!("系统目录", "under %WINDIR%"),
        "unresolvable path" => ts!("路径无法解析", "unresolvable path"),
        // Leaked, this ran once per paint of the spare list: a state file carrying a token no arm
        // covers would grow the process a little on every frame, forever.
        other => return Cow::Owned(format!("«{other}»")),
    })
}

/// Show a `Level` token. `ProcRow.level` and `Panel` carry the `as_str` value, because that is
/// what the decision log writes and what `theme::level_color` matches on, so the label is looked
/// up through the enum rather than from a second table that could drift.
pub fn level(token: &str) -> Cow<'static, str> {
    match crate::score::Level::parse(token) {
        Some(l) => Cow::Borrowed(l.as_label()),
        None => spared(token),
    }
}

/// Card and column captions are painted in caps in English; caps are meaningless for Han text,
/// so this only uppercases the language that uses it.
pub fn caption(s: &str) -> String {
    if is_zh() {
        s.to_owned()
    } else {
        s.to_uppercase()
    }
}

#[cfg(test)]
mod tests {
    use super::{with_lang, Lang};

    /// The default is load-bearing: a config written before this field existed, a fresh
    /// `%LOCALAPPDATA%` and a double-click all have to land on Chinese without being told to.
    #[test]
    fn defaults_to_chinese() {
        assert_eq!(Lang::default(), super::DEFAULT);
        assert_eq!(super::DEFAULT, Lang::Zh);
    }

    /// Both `t!` arms are exercised, which is the only check that an English template was not
    /// silently written with a placeholder the Chinese arm does not have.
    #[test]
    fn switch_moves_both_macros() {
        let n = 7;
        let zh = with_lang(Lang::Zh, || {
            (
                crate::t!("已切断 {n} 个域名", "cut {n} endpoint(s)"),
                crate::ts!("可疑", "suspect"),
            )
        });
        let en = with_lang(Lang::En, || {
            (
                crate::t!("已切断 {n} 个域名", "cut {n} endpoint(s)"),
                crate::ts!("可疑", "suspect"),
            )
        });
        assert_eq!(zh, ("已切断 7 个域名".to_owned(), "可疑"));
        assert_eq!(en, ("cut 7 endpoint(s)".to_owned(), "suspect"));
    }

    /// Every key `Config::leave_alone_reason` can hand back has a label, in both languages. The
    /// producer's own tests (`config`) reach each of these by policy input, so a key added there
    /// without an arm here shows up as the fallback bracket this test refuses.
    #[test]
    fn every_policy_key_has_a_label() {
        for key in [
            "system process",
            "conferencing",
            "allow list",
            "under %WINDIR%",
            "unresolvable path",
        ] {
            let zh = with_lang(Lang::Zh, || super::spared(key));
            let en = with_lang(Lang::En, || super::spared(key));
            assert!(!zh.is_empty() && !en.is_empty(), "{key} has no label");
            assert!(!zh.starts_with('«'), "{key} is not covered by spared()");
            assert!(!en.starts_with('«'), "{key} is not covered by spared()");
        }
        assert!(super::spared("invented").starts_with('«'));
    }

    /// A caption is painted in caps in English and left alone in Chinese, where capitalisation
    /// does not exist and `to_uppercase()` would only cost an allocation.
    #[test]
    fn captions_only_shout_in_english() {
        assert_eq!(
            with_lang(Lang::En, || super::caption("上行带宽")),
            "上行带宽"
        );
        assert_eq!(
            with_lang(Lang::En, || super::caption("uplink now")),
            "UPLINK NOW"
        );
    }
}
