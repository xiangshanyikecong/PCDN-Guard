//! Remote subscription lists — a community rule/domain list fetched over https, kept in the user's
//! own cache directory, and merged into the table only after it has been read in full and judged, and
//! only *behind* whatever the operator's own rule file already says.
//!
//! Borrowed from the community tools that already do this (`luci-app-fuck-pcdn` ships an online JSON
//! list with a built-in fallback; `pcdn-detector` validates a reload before it replaces anything).
//! What those two do *not* handle is the case this tool has and they do not: it runs elevated and it
//! writes the hosts file. So a feed gets a narrower authority than an operator's own rule file, and
//! the whole module is built around one sentence:
//!
//! **A remote list may teach this tool new names. It may not tell it to touch anything.**
//!
//! Concretely, every row that arrives through here is rewritten before it can reach the table:
//!
//! - `exe` and `path` are emptied — a fetched row may carry endpoints, it never gets to name a process.
//!   This is the load-bearing one, because a process match is the only thing that puts a row in front of
//!   the judge: kept, one line of somebody else's JSON could take a running process's identity away from
//!   the rules on this machine, and with it the tier that decides whether anything is done about it.
//!   A row left holding nothing once its matchers are gone is dropped and counted in `process_count`.
//!   The consequence, stated plainly: a subscribed endpoint is cut by an operator naming it
//!   (`block --domain <name>`), not by a verdict about a process the feed pointed at.
//! - `tier` is forced to `Observe` and `conf` to `Suspect` — the row's endpoints land in the
//!   quarantine, so they are visible in `status` and only auto-sinkholed once
//!   `sinkhole_quarantine` is raised. A list cannot promote itself out of the quarantine by asserting
//!   `"conf": "verified"` in its own file, and it cannot pre-authorise an action it is not allowed to
//!   ask for either.
//! - `weight` is capped at [`MAX_FEED_WEIGHT`], the highest weight a built-in row carries, so a remote
//!   name can never out-shout the evidence collected from this machine's own sockets.
//! - a row whose `id` already belongs to a built-in or to a rule the operator wrote is dropped rather
//!   than merged, and counted: a network response must not be able to move a vendor family's endpoints
//!   into a row the guard trusts, nor take a local rule's place in the order that decides which row a
//!   process reaches first. A new id from a feed joins at the end and never shifts a local row.
//!
//! Everything else is the ordinary failure story: https only, a size cap, a digest the operator can
//! pin, a bad body that leaves the previous cache standing, and a line in `status` saying where the
//! names came from and how old they are.
//!
//! One rule runs through all of it: a private list is often addressed as `list.json?token=…`, so the
//! query travels only in the config file. It is cut out of every printed URL, out of the cache filename,
//! and — because an older build wrote names that carried it — out of the cleanup receipts too, which name
//! a cached file by a digest of its name instead of by the name.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{check, is_delivery, Conf, Kind, Rule, Tier};
use crate::enforce::hosts;

/// Largest body accepted from a feed. A rule list that does not fit in 2 MiB is not a rule list, and
/// this runs elevated: the cap exists so a hostile or broken endpoint cannot fill the disk through us.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Largest number of rows accepted. Guards against a generated file that is valid JSON and useless.
pub const MAX_RULES: usize = 400;
/// Largest number of endpoints accepted across the feed, hosts-format lists included.
pub const MAX_DOMAINS: usize = 4096;
/// Largest sidecar read at once. A generation pointer carries a few hundred bytes of JSON; anything
/// bigger is not one, and reading it anyway would let a replaced metadata file decide how much memory
/// a startup spends.
pub const MAX_META_BYTES: u64 = 64 * 1024;
/// How many generations [`load`] will chase before it calls a cached feed unusable. Two refreshes of one
/// URL can hand a reader a pointer whose body has just been retired, so one attempt is enough to lose a
/// working subscription and three is enough to stop chasing a cache that is genuinely broken.
const LOAD_TRIES: usize = 3;
/// The highest `weight` any built-in row carries, and therefore the ceiling for a fetched one.
pub const MAX_FEED_WEIGHT: u8 = 25;
/// Longest declared attribution kept from a feed, in characters.
pub const MAX_NOTE: usize = 200;
/// Seconds before the cache is reported as stale. Display only: an old list is still the list the
/// operator chose, and dropping names because a server was down would make enforcement depend on uptime.
pub const STALE_AFTER: u64 = 7 * 24 * 3600;
/// curl's own limits, so a hung endpoint cannot hold a `feed` call or a panel press open.
pub const CONNECT_TIMEOUT: u64 = 10;
pub const TRANSFER_TIMEOUT: u64 = 60;
/// Redirects followed before the fetch is called a failure.
pub const MAX_REDIRECTS: u32 = 3;
/// Seconds a writer waits for another writer's hold on one feed's cache before the command says who is in
/// the way. Short on purpose: the steps under the lock are file moves, not transfers, so a holder that
/// outlasts this is a process the operator has to hear about rather than one to keep queueing behind.
const LOCK_WAIT: u64 = 5;
/// The pointer half of a feed's cache: which generation is current, moved last in every publication.
const POINTER_MARK: &str = ".feed.meta.json";
/// The mark `crate::win::replace_atomic` parks bytes under before it moves them in for a target, as
/// `{target}.{pid}.{seq}` in front of it.
const STAGE_MARK: &str = ".pcdn-guard.new";
/// The mark a publication keeps the pointer it is about to replace under, as `{pointer}` in front of it.
const KEPT_MARK: &str = ".pcdn-guard.prev";

/// What a feed resolved to, after the authority caps have been applied.
#[derive(Debug)]
pub struct Parsed {
    pub rows: Vec<Rule>,
    /// `rules` (our own schema), `domains` (a JSON name list) or `hosts` (a plain text list).
    pub format: &'static str,
    /// Whose names these are, as the file itself said. Empty when it said nothing, which the display
    /// layer answers with the origin rather than with a blank.
    pub declared: String,
    /// Names refused because they belong to delivery rather than to a peer.
    pub delivery: usize,
    /// Strings refused because they are not a hostname hosts could hold.
    pub syntax: usize,
    /// Names dropped past [`MAX_DOMAINS`].
    pub over_cap: usize,
    /// Rows dropped because a built-in already answers to that `id`.
    pub shadowed: usize,
    /// Rows dropped because the only thing they named was a process, which a remote list may not do.
    pub process_only: usize,
    /// Endpoints taken from the feed-wide [`MAX_DOMAINS`] budget so far, shared by the bulk and the
    /// `rules` shapes so one of them cannot bypass the other.
    budget: usize,
}

impl Parsed {
    pub fn endpoints(&self) -> usize {
        self.rows.iter().map(|r| r.domains.len()).sum()
    }

    /// The attribution line for a panel or a log. Stored as declared, translated at read time, so a
    /// list fetched in Chinese does not keep answering in Chinese forever — and so a publisher's own
    /// words are never rewritten by us.
    pub fn shown(&self, url: &str) -> String {
        Meta {
            url: url.to_owned(),
            attribution: self.declared.clone(),
            ..Default::default()
        }
        .shown()
    }
}

/// The sidecar written beside a cached body: what was fetched, when, and what it turned into.
///
/// Every field defaults so a cache written by an older build still loads. Refusing an old meta over
/// a new key would silently stop a subscription the operator set up and never touched again — which is
/// why the keys below are read with defaults rather than demanded: a build that added `merged` has to
/// still read the cache a build without it wrote.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub url: String,
    pub sha256: String,
    /// Unix seconds at the moment the body was published.
    pub fetched_at: u64,
    pub bytes: u64,
    pub format: String,
    pub rules: usize,
    pub endpoints: usize,
    pub attribution: String,
    pub delivery: usize,
    pub syntax: usize,
    pub over_cap: usize,
    pub shadowed: usize,
    /// Rows that named only a process and were therefore not taken at all.
    pub process_count: usize,
    /// Whether *this* run merged the list. Written to the cache as false, because a sidecar is a record
    /// of what was fetched, not a claim about what a later process did with it: the engine sets it when
    /// the rows actually reach the table, and the panel reads it back. Without the field a list that is
    /// cached but not declared in `feeds` renders as "in effect", which is the difference between a
    /// setting to find and a command to run.
    pub merged: bool,
    /// Which rule ids this list contributed to a run, filled by [`load_all`] from the rows it hands back.
    /// Not written to the sidecar: the cache records what was fetched, and these ids are a fact about one
    /// load. The engine needs the pairing to say which list a row came from once the table has refused
    /// some of them, and a report that cannot attribute a dropped row can only report a total.
    #[serde(skip, default)]
    pub ids: Vec<String>,
}

impl Meta {
    /// Seconds since this cache was written, saturating at zero for a clock that ran backwards.
    ///
    /// `None` for a sidecar with no timestamp, which is what a cache written before the field existed
    /// deserialises to. Zero seconds means the same as unknown there, and the display layer has to tell
    /// them apart: a feed cannot be reported as ninety years old on the strength of a missing key.
    pub fn age(&self) -> Option<u64> {
        if self.fetched_at == 0 {
            return None;
        }
        Some(now().saturating_sub(self.fetched_at))
    }

    /// An undated cache is not stale: nothing here can say the list has been sitting too long, and
    /// dropping names because of a missing key would make enforcement depend on a timestamp.
    pub fn stale(&self) -> bool {
        self.age().is_some_and(|a| a > STALE_AFTER)
    }

    /// Which of these rows the table took from this list, in the batch's order.
    ///
    /// The pairing is [`Meta::ids`], filled by [`load_all`] from the rows one load produced, because a row that
    /// reaches the table under the publisher's own id belongs to the list that published it: the origin's name
    /// cannot decide the question, since a hand-authored `rules` array carries ids this layer never assigned. A
    /// meta read back off disk answers with nothing — its ids are empty, being a fact about a load rather than a
    /// fetch — so a report that pairs a sidecar with a row set has to ask the meta from the same load.
    pub fn rows_from<'a>(&self, admitted: &[&'a Rule]) -> Vec<&'a Rule> {
        admitted
            .iter()
            .copied()
            .filter(|r| self.ids.iter().any(|i| i == &r.id))
            .collect()
    }

    /// Whether a run that took these rows put anything at all from this list into its table.
    pub fn contributed(&self, admitted: &[&Rule]) -> bool {
        !self.rows_from(admitted).is_empty()
    }

    /// The age as a line of prose says it, in the language of the run asking: `3 天前更新` /
    /// `updated 3 days ago`, and `更新时间未知` / `update time unknown` for a sidecar that predates the
    /// field. The word for "updated" lives here rather than in each caller's template, because the
    /// alternative is an undated cache reading as "unknown time updated".
    pub fn shown_age(&self) -> String {
        match self.age() {
            None => t!("更新时间未知", "update time unknown"),
            Some(a) => {
                let s = human_age(a);
                t!("{s}更新", "updated {s}")
            }
        }
    }

    /// Whose names these are, said in the language of the run that asks. An empty declaration is
    /// answered with the origin, because "no attribution" is not an answer an operator can act on.
    pub fn shown(&self) -> String {
        if !self.attribution.is_empty() {
            return self.attribution.clone();
        }
        let host = https_origin(&self.url)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| redact(&self.url));
        t!("订阅自 {host}", "subscribed from {host}")
    }

    /// This record with the URL cut back to what a report may carry: the host and the path, no
    /// credential in front and no query behind.
    ///
    /// A `--json` document is the output an operator pastes into a bug report and a dashboard keeps in a
    /// table, which is precisely where a private list addressed as `list.json?token=…` would publish its
    /// own key. The text views already answer through [`shown_url`]; the machine-readable ones have to be
    /// held to the same line, and the full URL stays in the sidecar because lookup and cache identity
    /// need the string that was actually fetched.
    pub fn for_report(&self) -> Meta {
        let mut m = self.clone();
        m.url = shown_url(&m.url);
        m
    }
}

/// A cache age as a length of time a person reads: minutes under an hour, hours under a day, days past it.
pub fn human_age(secs: u64) -> String {
    if secs < 60 {
        return t!("刚刚", "just now");
    }
    if secs < 3600 {
        let m = secs / 60;
        return t!("{m} 分钟前", "{m} min ago");
    }
    if secs < 2 * 3600 {
        return t!("1 小时前", "1 hour ago");
    }
    if secs < 24 * 3600 {
        let h = secs / 3600;
        return t!("{h} 小时前", "{h} hours ago");
    }
    let d = secs / (24 * 3600);
    if d == 1 {
        return t!("1 天前", "1 day ago");
    }
    t!("{d} 天前", "{d} days ago")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// `%LOCALAPPDATA%\pcdn-guard\feeds`. Writable without elevation, per user, survives an update —
/// the same directory the config and the ledger live in, so one backup covers the whole state.
pub fn cache_dir() -> Option<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    Some(root.join("pcdn-guard").join("feeds"))
}

/// The file name a URL's cache is written under. The host and the path's location make it readable in a
/// directory listing, and the digest of the *whole* URL — scheme, port and query included — is what keeps
/// two lists apart: `host:443/a.json` and `host:8443/a.json` have the same host, the same path and nothing
/// in common, and a name built from `{host}{path}` alone would let one overwrite the other.
///
/// The query is cut out of the readable half on purpose. A private list is addressed
/// `list.json?token=…`, and a filename is printed by `--forget`, quoted by a deletion error, and read by
/// anything that lists the directory — the digest is the half that carries the identity, so the token has
/// no job here.
fn stem(url: &str) -> Option<String> {
    let (host, path) = https_origin(url).ok()?;
    let digest = crate::win::sha256_hex(url.as_bytes()).ok()?;
    Some(format!(
        "{}-{}",
        slug(&format!("{host}{}", cut_query(&path)), 40),
        &digest[..10]
    ))
}

/// Where a URL's sidecar lives. It is the only fixed name in the cache: the body of the current
/// generation is reached through the digest written in here, which is what makes a refresh a pointer
/// move rather than an edit of the file somebody else is reading.
pub fn sidecar_path(url: &str) -> Option<PathBuf> {
    Some(cache_dir()?.join(format!("{}{POINTER_MARK}", stem(url)?)))
}

/// The body file for one generation, named after the digest of the bytes it holds. A new list is
/// therefore a *new file*, and the previous generation is still on disk until the sidecar has been
/// moved to point at the new one.
///
/// `None` for anything that is not shaped like a digest: the value comes out of a file in a
/// user-writable directory, and slicing it without asking is how a truncated string becomes a panic.
pub fn body_path(url: &str, digest: &str) -> Option<PathBuf> {
    let dir = cache_dir()?;
    body_at(&dir, url, digest)
}

/// The same name inside a directory handed in, which is what lets a reader resolve the generation beside the
/// pointer it actually read instead of beside whatever `LOCALAPPDATA` its process happens to see.
fn body_at(dir: &Path, url: &str, digest: &str) -> Option<PathBuf> {
    let d = digest.trim();
    if d.len() < 16 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(dir.join(format!("{}.{}.feed", stem(url)?, &d[..16])))
}

/// Which body the sidecar says is current, and the reason it cannot be trusted when it does not say.
fn pointed_body(dir: &Path, url: &str, meta: &Meta) -> anyhow::Result<PathBuf> {
    if meta.sha256.trim().is_empty() {
        anyhow::bail!(t!(
            "订阅缓存没有记录指纹，请重新取回一次",
            "the cached feed records no digest; fetch it again"
        ));
    }
    let body = body_at(dir, url, &meta.sha256).ok_or_else(|| {
        anyhow::anyhow!(t!(
            "订阅缓存记录的指纹不是一个 SHA-256，请重新取回一次",
            "the cached feed records something that is not a digest; fetch it again"
        ))
    })?;
    Ok(body)
}

/// Read a file without letting it decide how much memory this process spends. The limit is checked a
/// byte at a time past the cap, so an oversized file is named by its size rather than buffered first —
/// the cache directory is user-writable, and a body replaced by a symlink to something enormous has
/// to fail this way rather than at the allocator.
fn read_bounded(path: &Path, limit: u64) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    if buf.len() as u64 > limit {
        let n = std::fs::metadata(path)
            .map(|m| m.len())
            .unwrap_or(buf.len() as u64);
        let at = path.display();
        anyhow::bail!(t!(
            "{at} 有 {n} 字节，超过 {limit} 的上限",
            "{at} is {n} bytes, over the limit of {limit}"
        ));
    }
    Ok(buf)
}

/// A URL turned into something safe to put in a file name: lowercased, non-name characters folded to
/// a single `_`, no leading or trailing separator, at most `cap` of them.
fn slug(s: &str, cap: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        let keep = c.is_ascii_alphanumeric() || c == '.' || c == '-';
        let c = if keep { c } else { '_' };
        if c == '_' && out.ends_with('_') {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_matches('_');
    let mut cut = out.len().min(cap);
    while !out.is_char_boundary(cut) {
        cut -= 1;
    }
    out[..cut].to_owned()
}

/// `%WINDIR%\System32\curl.exe`, the copy Microsoft ships and patches.
///
/// Pinned to a directory rather than looked up on `PATH`, unlike the `ipconfig` call in the hosts
/// layer: this binary is handed a URL by a config file and writes into the cache an elevated guard
/// reads, so a `curl.exe` dropped earlier on `PATH` is a policy channel rather than a broken tool.
/// Windows 10 1803 and later ship it; an older or stripped install reports that and the built-ins
/// stand.
fn system_curl() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)?;
    let p = root.join("System32").join("curl.exe");
    p.is_file().then_some(p)
}

/// A plain `https://host[:port]/path` origin, as `(host, path)`.
///
/// Hand-rolled rather than parsed by a URL crate because the question is narrow: is this something an
/// elevated process may hand to a network client. A forgiving parser is what says yes to `file:`, to
/// `http:` reached through a redirect, and to `https://user:pass@host` — which puts a credential in a
/// command line, in a log line, and in a cache file name.
pub fn https_origin(url: &str) -> anyhow::Result<(String, String)> {
    let u = url.trim();
    if u.is_empty() {
        anyhow::bail!(t!("订阅地址是空的", "the feed URL is empty"));
    }
    if u.len() > 2048 {
        let n = u.len();
        anyhow::bail!(t!(
            "订阅地址过长（{n} 字符）",
            "the feed URL is too long ({n} characters)"
        ));
    }
    if u.chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '"' || c == '\'')
    {
        anyhow::bail!(t!(
            "订阅地址含空白或引号，无法安全传给下载器",
            "the feed URL holds whitespace or a quote, so it cannot be handed to a downloader safely"
        ));
    }
    // Computed once, for every rejection below: the string that failed a check is the string most likely
    // to carry the query, and none of these messages may repeat it.
    let shown = redact(u);
    let Some(rest) = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("HTTPS://"))
    else {
        anyhow::bail!(t!(
            "订阅必须是 https:// 开头：{shown}",
            "a feed has to be an https:// URL, and this is not one: {shown}"
        ));
    };
    // One split decides both where a credential ends and where the host does, so the checks below and the
    // printed `shown` cannot disagree about which half of the address is the host.
    let a = split_authority(rest);
    let path = if a.tail.starts_with('/') { a.tail } else { "/" };
    // Asked before the host, because a contested address has a host-shaped string that may be a token: the
    // answer is that no credentials are accepted, not that the name is or is not resolvable.
    if a.cred.is_some() {
        anyhow::bail!(t!(
            "订阅地址不能带用户名密码：那会写进命令行和缓存文件名",
            "a feed URL cannot carry credentials: they would land in a command line and a cache name"
        ));
    }
    if a.host.is_empty() {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{shown}",
            "the feed URL names no host: {shown}"
        ));
    }
    let (host, port) = match a.host.split_once(':') {
        Some((h, p)) => {
            let ok = !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().map(|v| v != 0).unwrap_or(false);
            if !ok {
                anyhow::bail!(t!(
                    "订阅地址的端口无效：{shown}",
                    "the feed URL has a bad port: {shown}"
                ));
            }
            (h, Some(p))
        }
        None => (a.host, None),
    };
    if host.is_empty() {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{shown}",
            "the feed URL names no host: {shown}"
        ));
    }
    if port.is_some() && !host.contains('.') {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{shown}",
            "the feed URL names no host: {shown}"
        ));
    }
    if !host.contains('.') {
        anyhow::bail!(t!(
            "订阅地址的主机名不完整：{host}",
            "the feed URL's host has no dot, so it is not a resolvable origin: {host}"
        ));
    }
    if !host.bytes().all(|b| b.is_ascii()) {
        anyhow::bail!(t!(
            "订阅地址含非 ASCII 字符，请先转成 punycode：{host}",
            "the feed URL's host is not ASCII; write it in punycode first: {host}"
        ));
    }
    Ok((host.to_ascii_lowercase(), path.to_owned()))
}

/// A URL as it may be repeated back to a terminal: the host and the path, with a credential in front of the
/// host folded to `***` and a query or fragment dropped, because a private list is often addressed as
/// `list.json?token=…` and that half belongs in the config file.
///
/// The same `split_authority` the validation uses decides what a credential is, so a rejected address prints
/// the host the checks were about rather than the password they cut loose, and the query is looked for before
/// any path is assumed: a URL with no path at all carries its token where the slash would have been, and this
/// is the branch that prints the URLs which failed every other check. A contested address prints neither side
/// of its `@`, because the half that looks like a host is the half a strict parser calls the token.
fn redact(u: &str) -> String {
    // Trimmed first, because `https_origin` trims before it validates: an argument quoted with a leading
    // space has a scheme in front of its `://` once the space is gone, and the branch that prints a
    // rejected URL has to be looking at the same string the checks were.
    let u = u.trim();
    let sep = u.split_once("://");
    let malformed = match sep {
        Some((s, _)) => !is_scheme(s),
        // One slash where two belong, or a separator this layer would not accept in front of it: either way
        // there is no `://` to split on, so the credential scan below looks for the `@` in front of the
        // *first* slash and finds nothing — the text that prints as a path is the password. A colon in front
        // of the first delimiter is what says the string was meant to be an address rather than a path
        // somebody typed, and it is asked whatever the prefix holds, because `ht!tps:/tok:pw@host/` is a typo
        // twice over and the credential survives both of them.
        None => u
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|head| head.contains(':')),
    };
    let (scheme, rest) = match sep {
        // Only a scheme-shaped prefix is a scheme: an address with no scheme of its own can carry `://`
        // inside its query, and reading the text before that as the scheme leaves the token in front of it
        // to be printed as part of the address.
        Some((s, r)) if is_scheme(s) => (Some(s), r),
        _ => (None, u),
    };
    let a = split_authority(rest);
    let tail = cut_query(a.tail);
    let mut shown = if a.contested {
        "***".to_owned()
    } else if a.cred.is_some() {
        format!("***@{}{}", a.host, tail)
    } else {
        // Reassembled rather than returned as typed: the query has to go whether or not a credential
        // also sits in front of the host.
        format!("{}{}", a.host, tail)
    };
    // A separator this function did not accept as a scheme boundary puts the `@` past the first slash, where
    // the credential scan above never reaches it: `ht!tps://tok:pw@host/` is a typo, not an address, and the
    // half of it that prints as a path is the password. Nothing about such a string can be shown as a
    // location, so none of it is shown.
    if malformed && a.cred.is_none() && shown.contains('@') {
        shown = "***".to_owned();
    }
    match scheme {
        Some(s) => format!("{s}://{shown}"),
        None => shown,
    }
}

/// Whether the text in front of a `://` is a scheme rather than the start of an address: `ALPHA *( ALPHA /
/// DIGIT / "+" / "-" / "." )`, which rules out every delimiter a query is written with. `https_origin`
/// compares against the literal `https://` for the same reason it does not use a URL crate — anything that
/// has to be looked up is a place to disagree with the downloader.
fn is_scheme(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic())
        && it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// A feed URL in the form this tool is willing to print: the origin, with any credential in front of it
/// folded to `***`. Every line a run writes about a subscription — a failure, a `status` row, a panel
/// label — goes through here, because the string that failed a check is the string that may carry a
/// token, and a console scrollback is not where that belongs.
pub fn shown_url(url: &str) -> String {
    match https_origin(url) {
        Ok((host, path)) => format!("https://{host}{}", cut_query(&path)),
        Err(_) => redact(url),
    }
}

/// The part of a path that is a location rather than a credential: a private feed is often addressed as
/// `list.json?token=…`, and the token half belongs in the config file, not in the terminal.
fn cut_query(path: &str) -> &str {
    let at = path.find(['?', '#']).unwrap_or(path.len());
    &path[..at]
}

/// The authority as the parsers this URL can reach see it.
///
/// Two boundaries, because two different mistakes live in one character class. A credential runs to the
/// last `@` in front of the first slash: an unescaped `?` inside a password —
/// `https://alice:secret?part@host/` — does not end it for curl, so a split at that delimiter hands
/// `alice:secret` to the checks as a host, and the port rejection prints the password back. A host ends at
/// the first `/`, `?` or `#` after that `@`: a list addressed `https://host?token=…` has no path in front of
/// its query, and a split on the slash alone files the token under the host — which this module validates,
/// builds a cache name from, and prints back when the check fails.
///
/// Those two rules answer opposite questions about `https://host?token=a@b`, which is why the answer carries
/// the doubt instead of hiding it: an `@` behind a delimiter is a credential separator under one reading and
/// a query character under the other, and the bytes it splits are the host in one and the token in the other.
/// `contested` says the address has that shape, so the caller that rejects and the caller that prints
/// disagree no more than the parsers do.
struct Authority<'a> {
    /// Whatever precedes the last `@` in front of the first slash, if there is one.
    cred: Option<&'a str>,
    /// What follows that `@` up to the first delimiter — the host whenever the reading is uncontested.
    host: &'a str,
    /// Everything from that delimiter on.
    tail: &'a str,
    /// Whether the credential's `@` sits behind a `?` or `#`, leaving the host on the unknown side of it.
    contested: bool,
}

fn split_authority(rest: &str) -> Authority<'_> {
    let slash = rest.find('/').unwrap_or(rest.len());
    let at = rest[..slash].rfind('@');
    let contested = at.is_some_and(|i| rest[..i].contains(['?', '#']));
    let (cred, host_start) = match at {
        Some(i) => (Some(&rest[..i]), i + 1),
        None => (None, 0),
    };
    let tail_start = rest[host_start..]
        .find(['/', '?', '#'])
        .map_or(rest.len(), |i| i + host_start);
    Authority {
        cred,
        host: &rest[host_start..tail_start],
        tail: &rest[tail_start..],
        contested,
    }
}

/// Whether a body opens with an adblock header rather than with JSON. `[Adblock Plus 2.0]` is the first
/// line of every EasyList-format file, and it begins with the same bracket that sends a body to the JSON
/// reader — where it fails as malformed and the whole list is lost over a line the text reader discards
/// as a comment anyway. Anything else that opens with a bracket stays on the JSON path, so a truncated
/// array still reports the error it actually has.
fn is_adblock_head(text: &str) -> bool {
    let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return false;
    };
    let l = line.to_ascii_lowercase();
    l.starts_with('[')
        && l.ends_with(']')
        && !l.contains('"')
        && !l.contains(':')
        && ["adblock", "abp", "ublock"]
            .iter()
            .any(|k| l.trim_matches(['[', ']']).starts_with(k))
}

/// Read a fetched body: detect the format, cap and rewrite every row, and count what was dropped.
///
/// Called with the bytes exactly as they arrived and *before* anything is published, so a list that
/// fails here leaves the previous cache in place instead of half-replacing it. The URL is
/// deliberately not an argument: nothing a feed says may be named after where it came from, and the
/// one place the origin is needed — labelling a row that arrived without an id of its own — is
/// [`adopt`].
pub fn parse(bytes: &[u8]) -> anyhow::Result<Parsed> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        anyhow::anyhow!(t!(
            "订阅内容不是 UTF-8 文本，无法当作规则清单读",
            "the feed is not UTF-8 text, so it cannot be read as a rule list"
        ))
    })?;
    let trimmed = text.trim_start();
    let mut out = if is_adblock_head(trimmed) {
        from_lines(text)?
    } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
        from_json(trimmed)?
    } else {
        from_lines(text)?
    };
    if out.rows.len() > MAX_RULES {
        let n = out.rows.len();
        anyhow::bail!(t!(
            "订阅清单有 {n} 条规则，超过 {MAX_RULES} 的上限",
            "the feed carries {n} rules, over the limit of {MAX_RULES}"
        ));
    }
    let builtins = super::builtin();
    let ids: Vec<&str> = builtins.iter().map(|r| r.id.as_str()).collect();
    // Every name the file carries is looked at before any of them are dropped: a delivery domain parked
    // past the endpoint cap has to refuse the feed exactly as one inside the cap does. Truncating first
    // would turn the cap into a way to hide a name from the check that is supposed to catch it.
    for r in &out.rows {
        if let Some(d) = r.domains.iter().find(|d| is_delivery(d)) {
            let (id, d) = (r.id.clone(), d.clone());
            anyhow::bail!(t!(
                "{id} 点名了 {d} —— 那是分发域名，整份清单已拒绝",
                "{id} names {d}, a delivery domain; the whole feed is refused"
            ));
        }
    }
    // Counted before anything is truncated: a row that arrived naming only a process is the shape this
    // layer refuses, and a row the endpoint cap happened to starve is a different fact — one the
    // `over_cap` figure already tells.
    out.process_only = out.rows.iter().filter(|r| r.domains.is_empty()).count();
    // Rows this layer cannot carry at all leave before the budget is spent, and the delivery scan above
    // still saw every name: the order matters twice over. A `qykernel` row that shadows a built-in is
    // dropped whichever way it is written, so letting it claim 4 096 endpoints first would starve the
    // rows behind it for a rule that never reaches the table — a cap that a refused row can hide behind
    // is not a cap, and it is not a budget either.
    reject_ids(&mut out.rows, &ids, &mut out.shadowed, out.format);
    // The bulk shapes already paid for the budget while they were read; charging the `rules` rows is the
    // part `push_domains` could not do, because it never saw them.
    if out.format == "rules" {
        out.budget_rows();
    }
    tame(&mut out.rows);
    if out.rows.is_empty() {
        let (d, s, k, p) = (out.delivery, out.syntax, out.shadowed, out.process_only);
        anyhow::bail!(t!(
            "订阅清单里没有可用的规则（分发域名 {d} 条、格式不符 {s} 条已忽略，与内置同名的 {k} 条未覆盖，只点名进程的 {p} 条不采纳）",
            "the feed yielded no usable rule ({d} delivery names and {s} malformed ones skipped, {k} shadowed \
             by a built-in, {p} naming only a process and therefore dropped)"
        ));
    }
    Ok(out)
}

/// A body turned into rows that are ready to merge: named after the origin, then held to the same
/// standard as the operator's own file.
///
/// [`parse`] cannot be the last step because it deliberately never sees a URL, and the row a bare name
/// list produces has no id until the origin supplies one — while `check` refuses a rule with no id. So
/// naming goes here, and validation, which needs the final ids, after it.
///
/// A row from a `rules` array keeps the publisher's own id; only unnamed rows are relabelled, and they
/// get [`feed_id`] rather than anything from the file's text: an id that changed with the panel language
/// or with a publisher renaming their project would orphan every release the operator made against the
/// old one.
fn adopt(parsed: &mut Parsed, url: &str) -> anyhow::Result<()> {
    let id = feed_id(url);
    let shown = parsed.shown(url);
    let note = t!(
        "来自订阅清单；只作归因与端点，不授权处置",
        "from a subscribed list; attribution and endpoints only, no action authorised"
    );
    for r in parsed.rows.iter_mut().filter(|r| r.id.is_empty()) {
        r.id = id.clone();
        r.family = shown.clone();
        r.note = note.clone();
    }
    // A duplicate id inside the feed, or a delivery domain in a hand-authored `rules` row, refuses the
    // whole feed.
    check(&parsed.rows)
}

/// The wrapper a JSON feed may use. `deny_unknown_fields` is the point: a list published as
/// `{"rule": [...]}` (singular, one keystroke) would otherwise read as a feed with no rows in it and
/// no complaint about it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    attribution: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    rules: Option<Vec<Rule>>,
    #[serde(default)]
    domains: Option<Vec<String>>,
}

fn from_json(text: &str) -> anyhow::Result<Parsed> {
    let mut p = Parsed::empty("rules");
    if text.starts_with('[') {
        p.rows = serde_json::from_str::<Vec<Rule>>(text)?;
        return Ok(p);
    }
    let doc: Feed = serde_json::from_str(text)?;
    p.declared = declared(
        doc.name.as_deref(),
        doc.attribution.as_deref(),
        doc.license.as_deref(),
    );
    match (doc.rules, doc.domains) {
        (Some(rules), _) => {
            p.rows = rules;
            p.format = "rules";
        }
        (None, Some(domains)) => {
            p.format = "domains";
            p.push_domains(&domains);
        }
        (None, None) => anyhow::bail!(t!(
            "订阅清单既没有 rules 也没有 domains 字段",
            "the feed has neither a `rules` nor a `domains` field, so there is nothing to load"
        )),
    }
    Ok(p)
}

/// A list published as a document rather than as rules: `name`, then `attribution`, then `license`,
/// truncated to what a panel line can carry. Joined rather than overridden, because a publisher who
/// gives both a project name and a licence means both.
fn declared(name: Option<&str>, by: Option<&str>, license: Option<&str>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for p in [name, by, license].into_iter().flatten() {
        let p = p.trim();
        if !p.is_empty() && !parts.iter().any(|x| x == p) {
            parts.push(p.to_owned());
        }
    }
    let s = parts.join(" — ");
    let cut = s
        .char_indices()
        .nth(MAX_NOTE)
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    s[..cut].to_owned()
}

/// A plain text list: one hostname per line, in hosts format (`0.0.0.0 name`), or in the
/// adblock-subset syntax (`||name^`). This is the shape almost every public PCDN list actually
/// publishes, including the upstream registry's own hosts export.
fn from_lines(text: &str) -> anyhow::Result<Parsed> {
    let mut p = Parsed::empty("hosts");
    let names: Vec<String> = text.lines().map(|l| l.trim().to_owned()).collect();
    p.push_domains(&names);
    if p.rows.is_empty() {
        let (d, s) = (p.delivery, p.syntax);
        anyhow::bail!(t!(
            "订阅清单里没有可用的域名（分发域名 {d} 条、格式不符 {s} 条已忽略）",
            "the feed named no usable host ({d} delivery names and {s} malformed lines were skipped)"
        ));
    }
    Ok(p)
}

impl Parsed {
    fn empty(format: &'static str) -> Self {
        Self {
            rows: Vec::new(),
            format,
            declared: String::new(),
            delivery: 0,
            syntax: 0,
            over_cap: 0,
            shadowed: 0,
            process_only: 0,
            budget: 0,
        }
    }

    /// Spend the feed-wide [`MAX_DOMAINS`] budget on rows that arrived already carrying their own names.
    ///
    /// The bulk shapes pay as they go, through [`Parsed::push_domains`]. A publisher who writes a
    /// `rules` array instead picks the one shape the counter did not reach, and 400 rows of 4 096
    /// names each would load as 1.6 million endpoints; the cap is on what the hosts layer has to
    /// write, not on how a list chose to group it.
    fn budget_rows(&mut self) {
        for r in self.rows.iter_mut() {
            r.domains.retain(|_| {
                if self.budget >= MAX_DOMAINS {
                    self.over_cap += 1;
                    false
                } else {
                    self.budget += 1;
                    true
                }
            });
        }
    }

    /// Names into one row, with the two decisions a bulk list gets that a hand-written file does not.
    ///
    /// A delivery name in a *hand-authored* rule is a mistake in a sentence somebody wrote, so
    /// `check` refuses the whole file and makes them look at it. In a 4 000-line community list it is
    /// that list disagreeing with us about one vendor's static host, and refusing everything would
    /// mean the subscription could never load: skip those names, count them, say so in `status`.
    fn push_domains(&mut self, names: &[String]) {
        let mut kept: Vec<String> = Vec::new();
        for raw in names {
            let l = strip_line(raw);
            if l.is_empty() {
                self.syntax += 1;
                continue;
            }
            let name = hosts::canonical(l.trim_end_matches(['/', '.']));
            if name.is_empty() {
                self.syntax += 1;
                continue;
            }
            if is_delivery(&name) {
                self.delivery += 1;
                continue;
            }
            if !hosts::valid(&name) {
                self.syntax += 1;
                continue;
            }
            if kept.iter().any(|k| k == &name) {
                continue;
            }
            if self.budget >= MAX_DOMAINS {
                self.over_cap += 1;
                continue;
            }
            self.budget += 1;
            kept.push(name);
        }
        if kept.is_empty() {
            return;
        }
        self.rows.push(Rule {
            // Derived from the origin, never from the declared text: an id that changed with the
            // panel language or with a publisher renaming their project would orphan every release
            // the operator made against the old one.
            id: String::new(),
            family: String::new(),
            kind: Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: kept,
            tier: Tier::Observe,
            conf: Conf::Suspect,
            weight: 0,
            note: String::new(),
        });
    }
}

/// One line of a text list reduced to the name it carries, or empty for a line that carries none.
fn strip_line(raw: &str) -> &str {
    let mut l = raw.trim();
    if l.is_empty() || l.starts_with(['#', '!', ';', '[']) {
        return "";
    }
    if let Some(rest) = l.strip_prefix("||") {
        // adblock: `||example.com^`, `||example.com^$third-party`, sometimes `||example.com/$`. The
        // name ends at the first separator, so cutting from the front rather than trimming the tail
        // leaves nothing like `example.com^` behind to be mistaken for a hostname.
        l = match rest.find(['^', '$']) {
            Some(at) => &rest[..at],
            None => rest,
        };
    } else {
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "127.0.0.53",
            "255.255.255.255",
            "::1",
            "::",
        ] {
            let Some(rest) = l.strip_prefix(addr) else {
                continue;
            };
            // An address counts as a prefix only when a separator ends it. `127.0.0.1.example.com` is
            // one name that happens to begin with an address-shaped label, and cutting at the digits
            // would sinkhole `example.com` — a host nobody listed — while the line the publisher wrote
            // disappears. A bare `0.0.0.0` with nothing after it still means "no name here".
            if rest.is_empty() || rest.starts_with([' ', '\t']) {
                l = rest.trim_start();
            }
            break;
        }
    }
    // Everything after the first separator is a note, not part of the hostname:
    // `0.0.0.0 example.com   # the vendor's own comment`.
    l.split([' ', '\t']).next().unwrap_or(l).trim()
}

/// A stable, collision-free id for a feed's own row, from the origin it was fetched from.
///
/// The whole URL takes part, through the same digest the cache file names carry. Host and path alone are
/// not enough twice over: one repository serving `list-a.txt` and `list-b.txt` would hand two feeds the
/// same id, and so would `host:443/a.json` against `host:8443/a.json` — a shared id makes an override the
/// operator made for one list apply to the other, and `check` refuses the pair as a duplicate besides.
fn feed_id(url: &str) -> String {
    match stem(url) {
        Some(s) => format!("feed-{s}"),
        // Only a sidecar written by an older build can carry a URL this rejects, and an empty id would
        // refuse the whole cache rather than the one row it belongs to.
        None => format!("feed-{}", or_unnamed(slug(url, 48))),
    }
}

fn or_unnamed(s: String) -> String {
    if s.is_empty() {
        "unnamed".to_owned()
    } else {
        s
    }
}

/// Drop the rows this layer may not hold under any spelling: one that shadows a built-in id, and — in
/// the structured shape — one that arrived with no id of its own.
///
/// `format` decides what an unnamed row means. A row from a publisher's own `rules` array with no id
/// names nothing anybody can override or release, so it goes. The single row a bare name list produces
/// is unnamed *by design* — [`adopt`] gives it the origin's id afterwards — so it stays.
///
/// This runs before [`Parsed::budget_rows`], because a row that leaves here takes its names with it, and
/// the endpoint budget is a promise about what the table holds rather than about what a file contained.
fn reject_ids(rows: &mut Vec<Rule>, builtin_ids: &[&str], shadowed: &mut usize, format: &str) {
    let bulk = matches!(format, "domains" | "hosts");
    rows.retain(|r| {
        let keep = if r.id.trim().is_empty() {
            bulk
        } else {
            !builtin_ids.contains(&r.id.as_str())
        };
        if !keep {
            *shadowed += 1;
        }
        keep
    });
}

/// Hold every surviving row to what a remote list is allowed to say, and drop the ones left with nothing.
fn tame(rows: &mut Vec<Rule>) {
    for r in rows.iter_mut() {
        r.tier = Tier::Observe;
        r.conf = Conf::Suspect;
        r.weight = r.weight.min(MAX_FEED_WEIGHT);
        // The line that makes "a remote list may teach names, not actions" a checkable fact rather than a
        // claim in a comment: a fetched row keeps its endpoints and loses its matchers, so the process a
        // verdict blames is always one of the rows on this machine.
        r.exe.clear();
        r.path.clear();
    }
    // A row that named only a process now matches nothing, and a row the endpoint cap starved matches
    // nothing either; `check` rightly refuses a rule that can never fire, so both leave here instead of
    // taking the rest of the list down with them.
    rows.retain(|r| !r.domains.is_empty());
}

/// Fetch a feed and publish it into the cache. Only ever called from an explicit command or a panel
/// press: nothing in the guard loop reaches the network, so a slow or hostile endpoint cannot stall a
/// measurement window or decide what gets cut while nobody is watching.
pub fn fetch(url: &str, expect: Option<&str>) -> anyhow::Result<(Meta, Parsed)> {
    let (host, _) = https_origin(url)?;
    let curl = system_curl().ok_or_else(|| {
        anyhow::anyhow!(t!(
            "系统里没有 %WINDIR%\\System32\\curl.exe，无法订阅：内置清单照常生效",
            "there is no %WINDIR%\\System32\\curl.exe to subscribe with: the built-in list stands"
        ))
    })?;
    let side = sidecar_path(url).ok_or_else(|| {
        anyhow::anyhow!(t!(
            "找不到 %LOCALAPPDATA%\\pcdn-guard，订阅没有可写的缓存位置",
            "cannot find %LOCALAPPDATA%\\pcdn-guard, so a subscription has nowhere to be cached"
        ))
    })?;
    let dir = side.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            t!(
                "订阅缓存目录建不出来",
                "the feed cache directory could not be created"
            )
        )
    })?;
    // The generation this refresh retires is read under the same lock that moves the pointer, further
    // down — not here, where a download of up to a minute would sit on it.
    // `--disable` first, before anything else: pinning the binary does not pin its settings, and curl
    // reads `%USERPROFILE%\_curlrc` unless told not to. A profile written for convenience — `insecure`,
    // a proxy, `ssl-no-revoke` — would otherwise apply to a download this process starts while elevated
    // and would undo the protocol restrictions below, which are the entire reason the URL is trusted.
    let mut cmd = std::process::Command::new(&curl);
    cmd.arg("--disable")
        // Globbing off, before anything else that could be read as a pattern: `https_origin` checks the
        // scheme, the host and the credentials, and a path like `/list[1-10000].txt` passes it. Left to
        // curl, that is not one download but ten thousand, issued by an elevated process, each one covered
        // by `--max-time` while the whole call runs far past it and the byte cap is never reached.
        .arg("--globoff")
        .arg("--silent")
        .arg("--show-error")
        .arg("--fail")
        .arg("--location")
        // Both directions: `--proto` for the URL we were given, `--proto-redir` for what a redirect
        // may turn it into. Without the second, a server that answers 302 to `http://` is obeyed.
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-redirs")
        .arg(MAX_REDIRECTS.to_string())
        .arg("--connect-timeout")
        .arg(CONNECT_TIMEOUT.to_string())
        .arg("--max-time")
        .arg(TRANSFER_TIMEOUT.to_string())
        .arg("--max-filesize")
        .arg(MAX_BYTES.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // Drained on its own thread: a pipe nobody reads fills, and a curl blocked writing its two lines of
    // error would be waiting on us forever while we wait on it.
    let mut child = match cmd.arg(url).spawn() {
        Ok(c) => c,
        Err(_) => {
            anyhow::bail!(t!(
                "订阅下载器启动失败：curl 无法运行",
                "the downloader would not start"
            ));
        }
    };
    let err = child.stderr.take().map(|e| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut v = Vec::new();
            let _ = e.take(4096).read_to_end(&mut v);
            v
        })
    });
    // The cap is applied here rather than trusted to `--max-filesize`, which only works when the server
    // announced a length before the transfer started (curl 8.4.0 made even that reliable). Reading the
    // pipe a bounded amount means a body that keeps coming is stopped by us at the limit, and nothing of
    // it ever reaches the disk.
    let mut bytes: Vec<u8> = Vec::new();
    match child.stdout.take() {
        Some(out) => {
            use std::io::Read;
            if out.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!(t!(
                    "订阅内容读不出来，下载已中止",
                    "the fetched body could not be read, so the transfer was stopped"
                ));
            }
        }
        None => {
            let _ = child.kill();
            anyhow::bail!(t!(
                "订阅下载器没有给出输出",
                "the downloader gave us no output to read"
            ));
        }
    }
    if bytes.len() as u64 > MAX_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        let got = bytes.len();
        anyhow::bail!(t!(
            "订阅内容超过 {MAX_BYTES} 字节，下载已中止（已读 {got}）",
            "the feed passed {MAX_BYTES} bytes, so the transfer was stopped ({got} read)"
        ));
    }
    let status = match child.wait() {
        Ok(s) => s,
        Err(_) => {
            let _ = child.kill();
            anyhow::bail!(t!(
                "订阅下载器未能正常结束",
                "the downloader could not be waited on"
            ));
        }
    };
    let stderr = match err {
        Some(h) => h.join().unwrap_or_default(),
        None => Vec::new(),
    };
    if !status.success() {
        // curl writes to stderr in the console codepage, which is how a GBK host turns its own message
        // into mojibake. The exit code is the part that survives translation, so it leads.
        let why = String::from_utf8_lossy(&stderr).trim().to_owned();
        let why = crate::win::trunc(why.trim_start_matches("curl: "), 80);
        let code = status.code().unwrap_or(-1);
        if why.is_empty() {
            anyhow::bail!(t!(
                "下载 {host} 失败（curl 退出码 {code}）",
                "fetching {host} failed (curl exit {code})"
            ));
        }
        anyhow::bail!(t!(
            "下载 {host} 失败（curl 退出码 {code}）：{why}",
            "fetching {host} failed (curl exit {code}): {why}"
        ));
    }
    let (meta, parsed) = accept(url, &bytes, expect)?;
    // One generation, and the pointer moves last. The body of a new list is a file named after its own
    // digest, so publishing it cannot disturb the generation a running guard is reading; only the
    // sidecar decides which one is current.
    let body = body_path(url, &meta.sha256)
        .ok_or_else(|| anyhow::anyhow!(t!("订阅缓存位置未知", "the feed has no cache location")))?;
    publish(&side, &body, &bytes, &meta, &|p, b| {
        crate::win::replace_atomic(p, b).map_err(|e| anyhow::anyhow!("{e}"))
    })?;
    Ok((meta, parsed))
}

/// Whether two paths in the cache directory land on one file.
///
/// A sidecar's digest is matched without regard to case everywhere this tool *reads* — `verify` takes the
/// recorded spelling as it came, so `…AABB….feed` on disk is the generation of `…aabb….feed` in the pointer —
/// and the two spellings are built apart here: the new body's name comes from a freshly computed lowercase
/// digest, the retired one out of the sidecar's own bytes. A retirement that compared them as two names would
/// delete the file the pointer it just wrote names, which is the broken pair this function exists to avoid.
fn same_path(a: &Path, b: &Path) -> bool {
    match (a.as_os_str().to_str(), b.as_os_str().to_str()) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        // A name neither side can spell is not a name this comparison can claim either way.
        _ => a == b,
    }
}

/// Put one generation in the cache and move the pointer onto it, retiring the generation it replaced.
///
/// The lock covers the three filesystem steps — read which generation is current, publish, retire the
/// one that is not — and nothing before them. Two refreshes of one URL otherwise interleave exactly as
/// the transport lets them: the one that finishes second deletes a body the other has just pointed at,
/// and the cache is left with a pointer to a file that is not on disk. A transfer is deliberately
/// outside it; a slow endpoint is no reason to make another process wait.
///
/// `replace` is the publish step. Production passes the staged move every write in this tool uses; a
/// test passes a closure that refuses one of the two paths, which is the only way to look at the state a
/// refused publication leaves rather than the state a successful one does.
///
/// If the sidecar cannot be written the new body is dropped and the old pair is exactly where it was —
/// the failure the previous ordering had (a body replaced with no metadata to describe it) has no room to
/// happen here. Where the move did take the sidecar out and the write back was refused too, the pointer this
/// run read stays on disk beside the group under [`KEPT_MARK`], which is the only copy of it that outlives the
/// process: [`park_pointer`] puts it there before any path is risked, the next publication reads it back as the
/// standing generation, [`load`] reads it when nothing stands at the pointer's path, and a cleanup of the group
/// takes it with everything else. A pointer that has to be parked and cannot be stops the refresh before it
/// starts, rather than after it has taken the cache apart — and so does a pointer that stands where it belongs
/// and cannot be read, because the copy beside it is not free to overrule a pointer that is still there. A copy
/// that stands where the pointer belongs and cannot be read stops the refresh in the same place: with nothing at
/// the pointer's path, that copy is the only thing saying which body the cache is living on. Both paths are
/// asked once, and the answer that stops a refresh includes a place held by something that is not a file and a
/// place that will not describe itself: either can be standing over a generation this run has no way to name,
/// and no pointer write of this build lands on a directory anyway. The copy it *can* read is kept from that read
/// rather than fetched a second time when the retirement is decided — a second read is a second chance for the
/// answer to come back `None`, and `None` for a copy that cannot be read is not the same fact as `None` for a
/// copy that describes somebody else.
fn publish(
    side: &Path,
    body: &Path,
    bytes: &[u8],
    meta: &Meta,
    replace: &dyn Fn(&Path, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let _lock = lock(side)?;
    // Read under the lock, bounded like every other sidecar read: `load` refuses an oversized pointer,
    // and a refresh that buffered one anyway would let the file this tool cannot parse decide how much
    // memory the process spends before it repairs it. The bytes stay in hand too — the publish below can
    // fail after taking the file out of the namespace, and the pointer this feed was living on is the one
    // thing that has to go back.
    //
    // Where the pointer's path is proven to hold no pointer, the copy a previous run kept beside it is asked
    // next. A run whose move was refused at the path reported exactly that and then ended, so without the copy
    // this run has no idea which generation the feed was living on — and the retirement below is decided from
    // these bytes.
    //
    // The copy goes on disk before either path is touched, and a copy that cannot be written ends the refresh
    // there: the move it insures against takes the pointer out of the namespace before it puts the replacement
    // in, so starting it without somewhere to fall back to is a run that can only fail by emptying the cache.
    let stand = stand_at(side);
    // Named before the question is asked, because every way this publication can refuse names the path it refused.
    let name = shown_name(side);
    let standing = match stand {
        Stand::Held => read_bounded(side, MAX_META_BYTES).ok(),
        _ => None,
    };
    // A pointer that is there and cannot be read is not a pointer that is missing. It is still the file that
    // says which generation the feed is living on, and this run cannot read the answer; the copy beside it is
    // no better here, because a standing pointer may already have retired whatever that copy describes. Going
    // on anyway decides the retirement from nothing: a refresh of bytes identical to the body the unreadable
    // pointer names writes over that body, and the failed pointer write below removes it — taking a working
    // cache apart in the middle of a refresh that was only meant to repeat it.
    //
    // A path held by something that is not a file blocks the same way for a blunter reason: no pointer this
    // build writes can land on it, so going on means replacing a generation, failing at the pointer, and
    // removing the generation back off — a cache taken apart by a run that was always going to refuse.
    let blocked = match stand {
        Stand::Vacant => None,
        Stand::Held if standing.is_some() => None,
        Stand::Held => Some(t!(
            "{name} 还在原处却读不出来",
            "{name} still stands at its path and could not be read"
        )),
        Stand::Occupied => Some(t!(
            "{name} 被别的东西占着，不像清单指针",
            "{name} is something else standing in the pointer's place"
        )),
        Stand::Unsettled => Some(t!(
            "{name} 连状态都查不出来",
            "{name} could not be looked at either"
        )),
    };
    if let Some(why) = blocked {
        return Err(anyhow::anyhow!(t!(
            "{why}，本次刷新没有动缓存",
            "{why}, so this refresh left the cache where it was"
        )));
    }
    let kept_at = kept_pointer(side);
    // The copy is asked under the same rule as the primary, and it is asked *once*: where this run found no
    // pointer at its path, the parked copy *is* the answer to which generation the feed was living on, so the
    // bytes that answer are the ones this run has to act on. A guard that read them and threw them away left a
    // second read behind it, and `kept_for` answers `None` for a copy it cannot read exactly as it does for a
    // copy that describes somebody else — only the second is a copy this refresh is free to retire. Access
    // denied between two reads therefore decided the retirement from `None`, which lets a run of bytes identical
    // to the live body write over it, and the failed pointer write below removes what it wrote.
    let copy = match (standing.as_ref(), kept_at.as_deref()) {
        (None, Some(k)) => kept_for_publication(k, &meta.url)?,
        _ => None,
    };
    let prior = standing.clone().or_else(|| copy.clone());
    let kept = park_pointer(kept_at.as_deref(), standing.as_deref(), copy.as_deref())?;
    // The generation the standing pointer names, read out of the pointer rather than rebuilt from the URL:
    // the group on disk may carry a readable half this build no longer writes, and the file it names is
    // beside this sidecar whatever its stem says.
    let previous = pointer_stem(side)
        .zip(prior.as_deref())
        .and_then(|(s, j)| named_body(s, side, j));
    // A refresh of unchanged content has its generation on disk already, named after the digest of these
    // very bytes, and `body_is_live` reads the file before it believes the name. Skipping a write that is not
    // needed closes the case this step could not otherwise recover from: `ReplaceFileW` removes the
    // destination before it moves the replacement in, and a failure in that gap leaves the standing pointer
    // naming a file that is not there. A new digest writes over nothing, which has no such stake.
    let live = body_is_live(body, previous.as_deref(), bytes);
    if !live {
        replace(body, bytes)?;
    }
    let json = serde_json::to_vec_pretty(meta).map_err(|e| anyhow::anyhow!("{e}"));
    if let Err(e) = json.and_then(|j| replace(side, &j)) {
        // A refresh of unchanged bytes wrote over the generation the standing pointer already names.
        // Removing it would take a working cache apart in the middle of a failed refresh, so only a body
        // that nothing points at is cleaned up here.
        if !previous.as_ref().is_some_and(|p| same_path(p, body)) {
            let _ = std::fs::remove_file(body);
        }
        // The same gap on the other side of the pair: a pointer publish that failed with nothing at the
        // target path leaves the body it was naming and no way to find it.
        match restore_pointer(side, prior.as_deref(), replace) {
            // The pointer is at its path again, whatever the reason it never left, so the copy of it has no
            // job left and no business carrying the subscription URL a moment longer.
            Pointer::Standing => {
                if let Some(k) = kept.as_deref() {
                    let _ = std::fs::remove_file(k);
                }
                return Err(e);
            }
            Pointer::Lost => {
                // What is known here is the pointer's path, not the cache: whether a generation can still be
                // read is a question the disk answers better than this branch can, which is why the receipt
                // says only that the pointer did not go back — and, when this run parked a copy of it, that a
                // copy stands beside the path for the next refresh to read.
                let lost = if kept.is_some() {
                    t!(
                        "上一份指针也没能放回它的原位，它的一份副本还留在旁边",
                        "and the pointer this feed was living on could not be put back at its path, and a copy \
                         of it stands beside that path"
                    )
                } else {
                    t!(
                        "上一份指针也没能放回它的原位，也没有留下副本",
                        "and the pointer this feed was living on could not be put back at its path, and no copy \
                         of it was left"
                    )
                };
                return Err(anyhow::anyhow!("{e}: {lost}"));
            }
            Pointer::Unseen => {
                let blind = t!(
                    "上一份指针既没放回去、也查不到状态，这个订阅缓存里还有没有东西要等下次刷新才知道",
                    "and the pointer this feed was living on could neither be put back nor looked at, so whether \
                     this feed still has a cached generation is unknown until the next refresh"
                );
                return Err(anyhow::anyhow!("{e}: {blind}"));
            }
        }
    }
    if let Some(old) = previous.filter(|p| !same_path(p, body)) {
        let _ = std::fs::remove_file(old);
    }
    // The pointer moved, so the copy of the one it replaced has no job left. It is not harmless to keep it:
    // that file is the subscription URL with its query token, and a second pointer-shaped answer to which
    // generation is current is what this ordering exists not to have. What a refused removal leaves is
    // accounted for by the group's cleanup rather than here.
    if let Some(k) = kept.as_deref() {
        let _ = std::fs::remove_file(k);
    }
    Ok(())
}

/// Where a publication keeps its copy of the pointer it is about to replace, or `None` for a path this layer
/// cannot name a copy after.
fn kept_pointer(side: &Path) -> Option<PathBuf> {
    let name = side.file_name().and_then(|n| n.to_str())?;
    Some(side.with_file_name(format!("{name}{KEPT_MARK}")))
}

/// Park the standing pointer beside itself, before anything at its path is put at risk, and hand back where the
/// copy stands.
///
/// The bytes are already in hand, so the copy costs one small write; what it buys is the run that cannot use
/// the in-memory version. [`crate::win::replace_atomic`] can fail with the target out of the namespace and the
/// rename back refused too, and the restore offered afterwards is the same writer the failure just refused —
/// the condition is usually still holding. A copy under its own name, written before any of that, is a pointer
/// the next publication can read back, and the next [`load`] can read too. Where the copy an earlier run left
/// is what this run is standing on, those bytes are on disk already; re-writing them buys nothing but a new way
/// to fail.
///
/// A pointer that has to be saved and cannot be ends the publication here rather than at the path. The write
/// this copy insures against removes its target before it moves the replacement in, and starting it without the
/// copy is a refresh that can only fail one way; the refusal costs little, because the copy is a small
/// create-and-write in the directory the staged replacement has to create a file in anyway. Where this run found
/// no pointer to lose, an earlier run's copy goes with it — a kept pointer outliving the generation it describes
/// is the second answer this layer keeps trying not to write.
fn park_pointer(
    kept: Option<&Path>,
    standing: Option<&[u8]>,
    copy: Option<&[u8]>,
) -> anyhow::Result<Option<PathBuf>> {
    let Some(_raw) = standing.or(copy) else {
        if let Some(k) = kept {
            let _ = std::fs::remove_file(k);
        }
        return Ok(None);
    };
    let Some(k) = kept.map(|k| k.to_path_buf()) else {
        return Err(anyhow::anyhow!(t!(
            "上一份指针的名字留不出副本，本次刷新没有动缓存",
            "the pointer this feed is living on has a name this build cannot park a copy beside, so this \
             refresh left the cache where it was"
        )));
    };
    if let Some(raw) = standing {
        std::fs::write(&k, raw).map_err(|e| {
            // A copy that was opened and not filled parses as nothing, which is worse than no copy at all.
            let _ = std::fs::remove_file(&k);
            anyhow::anyhow!(t!(
                "上一份指针没能留档，本次刷新没有动缓存：{e}",
                "the pointer this feed is living on could not be parked beside its path, so this refresh left \
                 the cache where it was: {e}"
            ))
        })?;
    }
    Ok(Some(k))
}

/// A kept copy this feed may still treat as its pointer: small enough to read, readable, parseable, and
/// recorded for this URL.
///
/// The recorded URL decides rather than the file's location, for the reason [`owns`] gives for the same choice:
/// the name proves that *a* subscription wrote it, not which one, and a cache directory that outlives a renamed
/// host is full of pointers that were somebody's.
fn kept_for(kept: &Path, url: &str) -> Option<Vec<u8>> {
    let raw = read_bounded(kept, MAX_META_BYTES).ok()?;
    records_url(&raw, url).then_some(raw)
}

/// Whether these sidecar bytes record `url` as the subscription they were written for.
fn records_url(raw: &[u8], url: &str) -> bool {
    let want = url.trim();
    !want.is_empty()
        && serde_json::from_slice::<Meta>(raw)
            .ok()
            .is_some_and(|m| m.url.trim() == want)
}

/// The parked copy as a publication sees it: one look at the path, one read, and the bytes that answer are the
/// bytes the run acts on.
///
/// [`kept_for_reader`] answers `Option`, because a reader that cannot reach the copy has nothing to do but say
/// the feed is not cached. A publication has a stronger stake — those bytes are the only statement this run has
/// about which generation the cache is living on — so a copy that occupies its name and will not yield them is
/// returned as a refusal, and the copy this run *did* read is handed back rather than dropped on the floor to be
/// fetched again later. A path that will not describe itself is refused for the same reason as an unreadable
/// copy: it may be standing over the pointer-shaped answer this run would otherwise invent. A path held by
/// something that is not a file is refused too, even where this run has no standing pointer to insure: the copy
/// name is not free real estate, it is where the *next* publication has to park the pointer this one writes, and
/// a write into a directory fails there every time. Refusing now costs one fetch and says the thing while the
/// obstruction is the only thing wrong; publishing anyway leaves a cache that refreshes successfully exactly once.
fn kept_for_publication(kept: &Path, url: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let name = shown_name(kept);
    let raw = match stand_at(kept) {
        Stand::Vacant => return Ok(None),
        Stand::Occupied => {
            return Err(anyhow::anyhow!(t!(
                "{name} 被别的东西占着，不像清单指针的副本，本次刷新没有动缓存",
                "{name} is something else standing in the kept copy's place, so this refresh left the cache \
                 where it was"
            )))
        }
        Stand::Unsettled => {
            return Err(anyhow::anyhow!(t!(
                "{name} 连状态都查不出来，本次刷新没有动缓存",
                "{name} could not be looked at either, so this refresh left the cache where it was"
            )))
        }
        Stand::Held => read_bounded(kept, MAX_META_BYTES).map_err(|_| {
            anyhow::anyhow!(t!(
                "{name} 还在旁边却读不出来，本次刷新没有动缓存",
                "{name} still stands beside the pointer's path and could not be read, so this refresh left the \
                 cache where it was"
            ))
        })?,
    };
    Ok(records_url(&raw, url).then_some(raw))
}

/// The generation the standing pointer already names is this very body, with these very bytes, on disk. It is
/// the one case where publishing has nothing to write, and the one case where a later failure must not delete
/// the file under it.
///
/// The name is a digest of the content, so a file at that path is *meant* to be these bytes — and a length
/// match is not enough to adopt it. A same-length edit beside this tool would otherwise be published as the
/// live generation and then refused by every read, which is a working subscription reported as a dead one.
/// The comparison is by [`same_path`] because the standing name came out of the sidecar and the new one out of
/// this run's own digest: one file under two spellings is a reused generation, not a body to write over.
fn body_is_live(body: &Path, named: Option<&Path>, bytes: &[u8]) -> bool {
    named.is_some_and(|n| same_path(n, body))
        && read_bounded(body, MAX_BYTES)
            .map(|on| on == bytes)
            .unwrap_or(false)
}

/// Where a pointer stands after a publish that failed at its path.
enum Pointer {
    /// A pointer file is at the path: the failed move never took it away, or the restore put it back.
    Standing,
    /// Nothing pointer-shaped is at the path and nothing could be written there, so the feed has no cached
    /// generation until a refresh publishes one.
    Lost,
    /// The path could not be looked at, so neither of the other two is known — and nothing was written to it.
    Unseen,
}

/// Put a pointer back after its replacement failed at the path. The bytes were read under this same hold, so
/// restoring them returns the cache to the generation this run started on.
///
/// A path that still describes a file is a pointer the failed move never took away, and rewriting it could bury
/// a change made beside this tool's own lock. A path that cannot be described is not the other answer either:
/// writing there would overwrite whatever stands at it on the assumption that nothing does. Only the
/// filesystem's own absence gets the bytes put back, and a second refusal is possible — the condition that took
/// the file out can be the one still holding it — which is why the outcome is reported rather than smoothed
/// over: an operator deciding whether to refresh again needs to know the cache has nothing in it.
fn restore_pointer(
    side: &Path,
    prior: Option<&[u8]>,
    replace: &dyn Fn(&Path, &[u8]) -> anyhow::Result<()>,
) -> Pointer {
    let probe = side.metadata();
    if !no_pointer_stands(&probe) {
        return match probe {
            Ok(_) => Pointer::Standing,
            Err(_) => Pointer::Unseen,
        };
    }
    let Some(raw) = prior else {
        // Nothing came off the disk under the hold, so no generation can be put back wherever this stands.
        return Pointer::Lost;
    };
    if replace(side, raw).is_ok() {
        Pointer::Standing
    } else {
        Pointer::Lost
    }
}

/// Decide whether a fetched body may become the cached list: size, digest, pin, schema, caps.
///
/// Split out of [`fetch`] because everything that has to be true *before* bytes are published is the
/// part worth testing, and none of it needs a network. `fetch` is the transport; this is the policy.
fn accept(url: &str, bytes: &[u8], expect: Option<&str>) -> anyhow::Result<(Meta, Parsed)> {
    sized(bytes)?;
    let digest = crate::win::sha256_hex(bytes)?;
    if let Some(want) = expect.map(str::trim).filter(|w| !w.is_empty()) {
        if !want.eq_ignore_ascii_case(&digest) {
            let got = digest.clone();
            anyhow::bail!(t!(
                "内容指纹不符：期望 {want}，实际 {got}，本次订阅未启用",
                "the digest does not match: asked for {want}, got {got}; this feed was not published"
            ));
        }
    }
    let mut parsed = parse(bytes)?;
    adopt(&mut parsed, url)?;
    let meta = Meta {
        url: url.to_owned(),
        sha256: digest,
        fetched_at: now(),
        bytes: bytes.len() as u64,
        format: parsed.format.to_owned(),
        rules: parsed.rows.len(),
        endpoints: parsed.endpoints(),
        attribution: parsed.declared.clone(),
        delivery: parsed.delivery,
        syntax: parsed.syntax,
        over_cap: parsed.over_cap,
        shadowed: parsed.shadowed,
        process_count: parsed.process_only,
        // A sidecar is a record of what was fetched. Whether the rows reached this process's table is the
        // engine's answer, and it writes that one itself — the ids travel the same way, filled by a load.
        merged: false,
        ids: Vec::new(),
    };
    Ok((meta, parsed))
}

/// The two size answers a fetched body has to pass before anything is named from it.
fn sized(bytes: &[u8]) -> anyhow::Result<()> {
    if bytes.len() as u64 > MAX_BYTES {
        let n = bytes.len();
        anyhow::bail!(t!(
            "订阅内容有 {n} 字节，超过 {MAX_BYTES} 的上限",
            "the feed is {n} bytes, over the limit of {MAX_BYTES}"
        ));
    }
    if bytes.is_empty() {
        anyhow::bail!(t!("订阅内容是空的", "the feed came back empty"));
    }
    Ok(())
}

/// Everything that has to be true of the cached bytes before a single name is taken from them.
///
/// The sidecar is trusted for one thing only: which digest the body of this generation was published
/// under. That digest is recomputed rather than believed, because the file sits in a user-writable
/// directory and an operator's editor is not the only thing that can change it, and the size limit is
/// re-applied because a body that arrives truncated is a different list than the one that was approved.
fn verify(raw: &[u8], meta: &Meta) -> anyhow::Result<()> {
    sized(raw)?;
    // A sidecar without a digest is not a cache this build wrote, and loading it anyway would mean the
    // one check that tells an edited body from an approved one is simply absent. `fetch` always records
    // the digest it computed, so requiring one costs an operator nothing but a refresh.
    if meta.sha256.trim().is_empty() {
        anyhow::bail!(t!(
            "订阅缓存没有记录指纹，请重新取回一次",
            "the cached feed records no digest; fetch it again"
        ));
    }
    let digest = crate::win::sha256_hex(raw)?;
    if !meta.sha256.eq_ignore_ascii_case(&digest) {
        anyhow::bail!(t!(
            "订阅缓存与记录里的指纹不一致，已跳过",
            "the cached feed no longer matches its recorded digest; skipped"
        ));
    }
    Ok(())
}

/// Read a cached feed: the body, re-parsed and re-capped, with the sidecar that points at it.
///
/// Both files are read under their own limit, and the body's name comes from the digest the sidecar
/// records — so what is verified is the generation that was approved, not whatever file happens to sit
/// at a fixed path under it. A mismatch is reported and the feed skipped; the built-ins are still the
/// table underneath.
///
/// Retried while the pointer keeps moving, because a refresh publishes its sidecar and then deletes the
/// generation it replaced, and a reader that read the old pointer a moment earlier is chasing a body that
/// has just left. That is a working subscription being reported as a dead one — and [`load_all`] reports
/// a failed feed without asking again, so the asking happens here.
///
/// The generation is recorded on both sides of the hold: a pass samples the pointer as it approaches the
/// cache and again under the lock it read under, and only those two values are compared. A sample taken after
/// the pass let go describes a state the failed read never saw — a `forget` can remove the pointer and a
/// refresh can restore the same digest in the gap — while an unchanged pair means the cache itself is what
/// failed. An unchanged pair only settles a pass that held the lock; an unlocked one pays the next attempt.
pub fn load(url: &str) -> anyhow::Result<(Meta, Parsed)> {
    let side = sidecar_path(url)
        .ok_or_else(|| anyhow::anyhow!(t!("订阅缓存位置未知", "the feed has no cache location")))?;
    load_at(&side, url)
}

/// [`load`] with the pointer's path handed in, so the retry loop, the lock, the copy fallback and the body
/// digest are one thing a test can drive against a directory it made instead of against the cache the guard
/// on this machine is enforcing.
fn load_at(side: &Path, url: &str) -> anyhow::Result<(Meta, Parsed)> {
    let mut pass = attempt(side, url);
    let mut err = match pass.read {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    for _ in 1..LOAD_TRIES {
        // The next attempt is only paid for when the cache was somewhere else when this one read it than
        // when it set out to. A cache with a truncated body, or a body that is not the one the digest
        // approved, says the same thing twice, and reading it twice buys nothing but a slower start.
        //
        // That inference needs the hold behind it. A pass that read *without* the lock can watch the pointer
        // go A → B → A while it works: the body it opened was B's, and it is the one that got retired, so a
        // pair of matching samples says nothing about whether anything moved.
        if !worth_retry(pass.before.as_deref(), pass.names.as_deref(), pass.held) {
            break;
        }
        pass = attempt(side, url);
        err = match pass.read {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
    }
    Err(err)
}

/// Which generation the pointer names, as far as it can be read: the digest it records, or `None` for a
/// pointer that is missing or unreadable. Compared across attempts by [`load`] to tell a generation that
/// moved under the reader from a cache that is simply broken.
fn pointer(side: &Path) -> Option<String> {
    let raw = read_bounded(side, MAX_META_BYTES).ok()?;
    Some(serde_json::from_slice::<Meta>(&raw).ok()?.sha256)
}

/// Whether a failed pass earns another read of the cache, from the two samples [`attempt`] took around its
/// hold.
///
/// A pass that held the lock watched a generation that could not be retired underneath it, so a pointer
/// naming the same digest on both sides of that hold means the failure belongs to the cache and not to the
/// moment it was read. A pass that could not take the lock earns the next read whatever the pointer says: the
/// digest can go A → B → A around it, and the body it opened was the one that left.
fn worth_retry(approached: Option<&str>, held: Option<&str>, vouched: bool) -> bool {
    !vouched || approached != held
}

/// One pass at one generation, and whether it held the publisher's lock while it read.
///
/// The hold is what a generation's lifetime is bounded by: a refresh retires a body only inside it, so a pass
/// that read under the lock knows the generation it opened was there the whole time. A pass that could not
/// take the lock — a cache some other process is busy with — is still read rather than failed, because the
/// guard has to start either way and a waiting writer is not a dead subscription; the flag is how [`load`]
/// tells that answer from a vouched one.
struct Pass {
    read: anyhow::Result<(Meta, Parsed)>,
    held: bool,
    /// What the pointer named when this pass approached the cache, and what it named under the hold.
    ///
    /// The pair is the window the failed read actually stood in. A sample taken after the pass let go
    /// describes a state the read never saw: a `forget` can remove the pointer and a refresh can restore the
    /// same digest in the gap between the read and that later sample, which answers "nothing moved" about
    /// the one move that broke the read.
    before: Option<String>,
    names: Option<String>,
}

fn attempt(side: &Path, url: &str) -> Pass {
    let before = pointer(side);
    let hold = lock(side).ok();
    let held = hold.is_some();
    // Sampled inside the hold, above the read it belongs to: no publisher moves the pointer while it is
    // held, so this is the generation the read below acted on rather than the one that happened to be there
    // on the way in or on the way out.
    let names = pointer(side);
    let read = read_generation(side, url);
    drop(hold);
    Pass {
        read,
        held,
        before,
        names,
    }
}

/// Pointer, body, verification, policy — the reads a generation is held for.
///
/// The pointer is the first answer and the copy beside it is the second, for the state a refused publication
/// leaves: a run whose move took the sidecar out and could not put it back ends with the copy and the generation
/// it names on disk and nothing at the pointer's path. A restart with no network has to reach that generation or
/// report a subscription whose list is still filed under it.
fn read_generation(side: &Path, url: &str) -> anyhow::Result<(Meta, Parsed)> {
    let unreadable = || {
        anyhow::anyhow!(t!(
            "订阅缓存读不到（先跑一次 `pcdn-guard feed`）",
            "the feed cache is unreadable (run `pcdn-guard feed` once first)"
        ))
    };
    let sidecar = match read_bounded(side, MAX_META_BYTES) {
        Ok(raw) => raw,
        Err(_) => kept_for_reader(side, url).ok_or_else(unreadable)?,
    };
    let meta: Meta = serde_json::from_slice(&sidecar)?;
    // Beside the pointer that names it: the copy fallback can hand this pass a sidecar whose body sits in the
    // same directory, and a reader that resolved the generation through the machine's cache directory instead
    // would verify bytes that have nothing to do with the pointer it read.
    let body = pointed_body(side.parent().unwrap_or_else(|| Path::new("")), url, &meta)?;
    let raw = read_bounded(&body, MAX_BYTES).map_err(|_| {
        anyhow::anyhow!(t!(
            "订阅内容读不到（先跑一次 `pcdn-guard feed`）",
            "the cached body is unreadable (run `pcdn-guard feed` once first)"
        ))
    })?;
    verify(&raw, &meta)?;
    let mut parsed = parse(&raw)?;
    // Re-named rather than trusted from the cache: the body is re-derived through the same policy, so
    // a cache written before a cap tightened cannot keep rows this build would refuse.
    adopt(&mut parsed, url)?;
    Ok((meta, parsed))
}

/// The copy a reader may treat as this feed's pointer, where nothing readable stands at the pointer's path.
///
/// [`no_pointer_stands`] is the two-way question a reader needs, for the reason [`stand_at`] gives for the
/// four-way one a cleanup needs: a file this pass could not open is a pointer that is still the authority over
/// which generation is current, and answering it from a side copy would load a generation the standing pointer
/// may already have retired. Only a path proven to hold no pointer asks the copy — and the copy still has to
/// record this URL ([`records_url`]), with the body it names read and verified from its own bytes by the caller,
/// so nothing a stranger parked beside the cache decides what this machine enforces. A publication asks the same
/// path through [`kept_for_publication`] instead, because it has to know which copy it read *from*.
fn kept_for_reader(side: &Path, url: &str) -> Option<Vec<u8>> {
    if !no_pointer_stands(&side.metadata()) {
        return None;
    }
    kept_pointer(side).and_then(|k| kept_for(&k, url))
}

/// Load every subscribed feed for a run.
///
/// Failures are *reported*, not returned: a feed is convenience data, and the guard has to start and
/// keep enforcing the built-ins when a server is down, the network is gone, or a publisher shipped
/// broken JSON at 3 a.m. The caller gets the rows it can use plus one line per problem.
///
/// Each list is judged on its own, and one that clashes with a name another list already brought takes
/// the loss: two publishers are free to call their row `vendor-x`, and dropping both — together with the
/// third subscription nobody complained about — would make one list's typo decide what this machine
/// knows.
pub fn load_all(urls: &[String]) -> (Vec<Rule>, Vec<Meta>, Vec<String>) {
    let mut lists: Vec<(String, Meta, Parsed)> = Vec::new();
    let mut notes = Vec::new();
    for (i, u) in urls.iter().enumerate() {
        // Judged before the cache is opened: `http://` in a config is a typo with a security answer,
        // and "the cache is unreadable" would send the operator looking in the wrong place.
        if let Err(e) = https_origin(u) {
            let field = format!("feeds[{i}]");
            notes.push(t!(
                "配置 {field} 不是可用的订阅地址：{e}",
                "config {field} is not a usable feed URL: {e}"
            ));
            continue;
        }
        let shown = blame(u, i);
        match load(u) {
            Ok((meta, parsed)) => lists.push((shown, meta, parsed)),
            Err(e) => notes.push(t!(
                "订阅 {shown} 未生效：{e}",
                "the feed {shown} is not in effect: {e}"
            )),
        }
    }
    let (rows, metas) = disjoint(lists, &mut notes);
    (rows, metas, notes)
}

/// Hand back the lists that can share a table, and say which one cannot.
///
/// Split out of [`load_all`] because the collision rule is the part worth testing on its own: it needs
/// three loaded feeds, not a cache directory.
fn disjoint(lists: Vec<(String, Meta, Parsed)>, notes: &mut Vec<String>) -> (Vec<Rule>, Vec<Meta>) {
    let mut rows = Vec::new();
    let mut metas = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    for (shown, meta, parsed) in lists {
        let clash = taken
            .iter()
            .find(|id| parsed.rows.iter().any(|r| &r.id == *id))
            .cloned();
        if let Some(id) = clash {
            notes.push(t!(
                "订阅 {shown} 未生效：规则名 {id} 已被另一份清单占用",
                "the feed {shown} is not in effect: another list already answers to {id}"
            ));
            continue;
        }
        taken.extend(parsed.rows.iter().map(|r| r.id.clone()));
        let mut meta = meta;
        meta.ids = parsed.rows.iter().map(|r| r.id.clone()).collect();
        rows.extend(parsed.rows);
        metas.push(meta);
    }
    (rows, metas)
}

/// How a feed is named in a line an operator may paste into a bug report. A URL that passed validation
/// is reported as the origin the downloader would use; one that did not is reported by the field it came
/// from, because the string that failed the check is precisely the string that may carry a credential.
fn blame(url: &str, i: usize) -> String {
    match https_origin(url) {
        Ok(_) => shown_url(url),
        Err(_) => format!("feeds[{i}]"),
    }
}

/// Drop a cached feed: every generation group the subscription owns, each under its own hold.
///
/// The group under the name this build writes is the one `sidecar_path` finds, and it is not the whole of a
/// feed's cache on a machine that has been upgraded: an older rule put the URL's query into the readable half
/// of the name, so a subscription fetched before it owns a second group under a stem `stem` cannot reproduce.
/// A cleanup that removed only the first printed `cache dropped` over the files that stayed, and printed "no
/// cached feed" when only the second was there. A pass that could not look for the second at all — the cache
/// directory there but not listable, or listable up to an entry it could not read — is refused on the same
/// grounds as a group it could not attribute: the drop of the name this build writes is true as far as it goes,
/// and the command does not get to answer for names it never searched.
pub fn forget(url: &str) -> anyhow::Result<()> {
    // Asked first, because it is the better answer: `sidecar_path` goes quiet about *why* a URL has no
    // cache file, and a subscription carrying credentials wants to be told that, not to be told the
    // cache location is unknown.
    https_origin(url)?;
    let side = sidecar_path(url)
        .ok_or_else(|| anyhow::anyhow!(t!("订阅缓存位置未知", "the feed has no cache location")))?;
    let (groups, mut refused) = group_paths(url, &side);
    let mut gone = false;
    for g in &groups {
        let (went, lines) = forget_group(url, g);
        gone |= went;
        refused.extend(lines);
    }
    if !refused.is_empty() {
        anyhow::bail!("{}", refused.join("; "));
    }
    if !gone {
        let shown = shown_url(url);
        anyhow::bail!(t!(
            "{shown} 没有已缓存的订阅",
            "there is no cached feed for {shown} to forget"
        ));
    }
    Ok(())
}

/// Which pointer paths one subscription's cache can sit under, and one line per part of that search this pass
/// could not finish or could not confirm as its own.
///
/// The current name needs no confirmation — it is computed from the URL. A legacy name shares only the digest
/// tail, which is ten hex characters of `sha256(url)`: a mark that says a group was written for *some*
/// subscription, not for this one. Where the sidecar can be read its recorded URL decides, and where it cannot
/// the group is left and reported. [`forget_all`] still takes it, because there the whole cache is the target
/// and no neighbour has to be protected from a collision.
///
/// An incomplete *search* is reported the same way, because the two ways to come back with one name are not
/// the same answer: a directory that is not there holds no legacy group, and a directory this pass could not
/// open — or could open but not read to the end — holds an unknown number of them. Returning the current name
/// in silence made `feed --forget --url` print the URL as dropped over a second group that was never looked for.
fn group_paths(url: &str, side: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut out = vec![side.to_path_buf()];
    let Some(dir) = side.parent() else {
        return (out, Vec::new());
    };
    let mut refused = Vec::new();
    let shown = shown_url(url);
    let Some(tail) = side
        .file_name()
        .and_then(|n| name_stem(&n.to_string_lossy()))
        .and_then(|s| s.rsplit('-').next().map(|t| t.to_ascii_lowercase()))
    else {
        return (out, refused);
    };
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        // The same split as in [`listing`], and the same reason: `NotFound` is what a path occupied by a regular
        // file answers too, and that is not a directory this pass may declare searched.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir.exists() => {
            return (out, refused)
        }
        Err(e) => {
            let d = dir.display();
            refused.push(t!(
                "{shown} 的缓存目录列不出来：{d}: {e}，这个订阅名之外的旧缓存可能没有一起删；feed --forget --all 清整个缓存",
                "the cache directory for {shown} could not be listed: {d}: {e}, so an older cache under another \
                 name for this feed may still be on disk; feed --forget --all clears the whole cache"
            ));
            return (out, refused);
        }
    };
    let mut blind = 0usize;
    for e in rd {
        // An entry that cannot be read, or cannot be named, is a candidate group this pass cannot rule out by
        // its digest tail, so it is counted rather than skipped.
        let p = match e {
            Ok(e) => e.path(),
            Err(_) => {
                blind += 1;
                continue;
            }
        };
        // Named before anything else is asked of it. `is_pointer` answers through a lossy conversion, so an
        // entry this pass cannot spell looks like a file that is not a pointer — and an unspellable legacy
        // pointer, which is the one entry this loop exists to find, is exactly that. A candidate this pass
        // cannot read is counted, not skipped.
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            blind += 1;
            continue;
        };
        if !name.ends_with(POINTER_MARK) || p == side {
            continue;
        }
        let listed =
            name_stem(name).and_then(|s| s.rsplit('-').next().map(|t| t.to_ascii_lowercase()));
        if listed.as_deref() != Some(tail.as_str()) {
            continue;
        }
        match owns(&p, url) {
            Owned::Ours => out.push(p),
            Owned::Theirs => {}
            Owned::Unclear => {
                let name = shown_name(&p);
                refused.push(t!(
                    "{name} 无法确认属于哪个订阅，未删除；feed --forget --all 清整个缓存",
                    "{name} could not be confirmed as this feed's cache, so it was left; \
                     feed --forget --all clears the whole cache"
                ));
            }
        }
    }
    if blind > 0 {
        refused.push(t!(
            "{shown} 的缓存目录里有 {blind} 项列不出来，这个订阅名之外的旧缓存可能没有一起删；feed --forget --all 清整个缓存",
            "{blind} entries in the cache directory of {shown} could not be listed, so an older cache under \
             another name for this feed may still be on disk; feed --forget --all clears the whole cache"
        ));
    }
    (out, refused)
}

/// What a sidecar says about whose cache its group holds.
enum Owned {
    /// Its recorded URL is this subscription's.
    Ours,
    /// It records a different URL, so none of these files are this feed's to drop.
    Theirs,
    /// Not readable, not parseable, or no URL recorded: the digest tail alone is a mark, not a proof.
    Unclear,
}

fn owns(side: &Path, url: &str) -> Owned {
    let Ok(raw) = read_bounded(side, MAX_META_BYTES) else {
        return Owned::Unclear;
    };
    match serde_json::from_slice::<Meta>(&raw) {
        Ok(m) if m.url.trim() == url.trim() && !m.url.trim().is_empty() => Owned::Ours,
        Ok(m) if m.url.trim().is_empty() => Owned::Unclear,
        Ok(_) => Owned::Theirs,
        Err(_) => Owned::Unclear,
    }
}

/// One group's removal under that group's own hold, as [`forget`] reports it: whether anything left, and one
/// digest-named line per reason something did not.
///
/// The lock is the one a refresh takes, so a drop cannot sweep the generations while another process is
/// publishing one, and the listing is taken *inside* the hold so a generation added while this pass waited is
/// not orphaned behind the pointer deleted with it. A refusal is returned rather than raised: a feed's cache can
/// be filed under more than one name, and an obstruction in one group does not cancel the removal of another.
///
/// Refused without the reason quoted: `FileLock` phrases a refusal with the path it could not take, and a cache
/// name written by an older build carries the URL's query — the token is not information a command's failure
/// text gets to publish.
fn forget_group(url: &str, side: &Path) -> (bool, Vec<String>) {
    let Ok(_lock) = lock(side) else {
        let shown = shown_url(url);
        return (
            false,
            vec![t!(
                "{shown} 的订阅缓存正被另一个进程占用，未删除",
                "the cache for {shown} is held by another process, so nothing was dropped from it"
            )],
        );
    };
    let files = match (
        side.parent(),
        side.file_name()
            .and_then(|n| name_stem(&n.to_string_lossy())),
    ) {
        // A cache directory that is not there holds nothing this feed owns, so the pointer is the whole
        // group: the removal below answers with "there is no cached feed", which is the truth.
        (Some(dir), Some(stem)) if dir.exists() => match group_in(dir, &stem) {
            Some(v) => v,
            None => {
                let shown = shown_url(url);
                return (
                    false,
                    vec![t!(
                        "{shown} 所在目录加锁后列不全，这个订阅一条都没删",
                        "the directory holding the cache for {shown} could not be listed in full after the lock, \
                         so nothing was dropped"
                    )],
                );
            }
        },
        _ => vec![side.to_path_buf()],
    };
    // In the order that keeps the pair consistent at every step of its own deletion, not in listing order:
    // removing the body the pointer names while another body was still to be tried leaves a sidecar pointing
    // at a file that is not on disk, which is a cached feed every load refuses until a refresh rewrites it.
    let order = match deletion_order(&files) {
        Ok(v) => v,
        Err(e) => return (false, vec![e.to_string()]),
    };
    let mut gone = false;
    let mut lines = Vec::new();
    for p in order {
        match std::fs::remove_file(&p) {
            Ok(()) => gone = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                let name = shown_name(&p);
                lines.push(format!("{name}: {e}"));
                break;
            }
        }
    }
    (gone, lines)
}

/// Whether a feed still owns any cache file.
///
/// Asked after a drop reported a failure, because a cleanup that sweeps the whole cache runs afterwards and a
/// body that refused once may be gone by the time the command answers. A directory this cannot read, or an
/// entry inside it it cannot name, answers `true`: a failure the operator has to act on is one the disk still
/// agrees with, and guessing the other way deletes a claim that something is left behind.
///
/// Asked by two names, because a feed's cache is not necessarily filed under the one this build would write.
/// The readable half of a legacy name carried the URL's query, so a group written before it was cut sits
/// beside the current one under a stem this build cannot reproduce; answering from the current stem alone
/// reports such a feed as dropped in the same run whose receipts say its files stayed. The digest tail is the
/// half of the name that has never changed, so it is asked as well.
pub fn still_cached(url: &str) -> bool {
    let (Some(dir), Some(stem)) = (cache_dir(), stem(url)) else {
        // Not a URL this layer caches under, or no per-user directory to ask: the failure the caller is
        // reconciling stands wherever it came from.
        return true;
    };
    let Some(tail) = crate::win::sha256_hex(url.as_bytes())
        .ok()
        .map(|d| d.chars().take(10).collect::<String>())
    else {
        return true;
    };
    holds_group(&dir, &stem) || holds_tail(&dir, &tail)
}

/// Whether a directory holds any file belonging to one feed's group.
fn holds_group(dir: &Path, stem: &str) -> bool {
    holds_mark(dir, &|s| s == stem)
}

/// Whether a directory holds any cache file whose name carries one feed's digest tail.
///
/// Compared without regard to case, because the tail is hex from a digest and a name written by hand, or by an
/// older rule on a different platform, can carry it in either case: `owned_stem` accepts both, and a check that
/// read one spelling as empty would retire a failure the disk still has.
fn holds_tail(dir: &Path, tail: &str) -> bool {
    holds_mark(dir, &|s| {
        s.rsplit('-')
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case(tail))
    })
}

/// Whether a directory holds an owned cache file whose stem satisfies a predicate.
fn holds_mark(dir: &Path, mark: &dyn Fn(&str) -> bool) -> bool {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        // The same split as in [`listing`]: an absent cache directory provably holds no file of the group,
        // while a path this cannot open — including one a regular file occupies, which answers `NotFound`
        // here too — is not a directory this may declare empty.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir.exists() => return false,
        Err(_) => return true,
    };
    for entry in rd {
        // An entry this cannot read is an entry this cannot exclude from the group.
        let Ok(e) = entry else { return true };
        let holds = match e.file_name().to_str() {
            Some(n) => name_stem(n).is_some_and(|s| mark(&s)),
            // An entry this cannot name is an entry this cannot exclude.
            None => true,
        };
        if holds {
            return true;
        }
    }
    false
}

/// The cross-process lock over one feed's cache. Publishing a generation, retiring the one it replaced,
/// and dropping the whole pair all happen under it: two writers each deciding which body is current is how
/// a sidecar ends up naming a file that is not on disk.
fn lock(side: &Path) -> anyhow::Result<crate::win::FileLock> {
    crate::win::FileLock::acquire(side, std::time::Duration::from_secs(LOCK_WAIT))
}

/// Drop every generation the cache directory holds, one feed at a time and under that feed's hold.
///
/// The pointer-driven loop in [`forget`] cannot reach a generation whose sidecar is unreadable or gone, and
/// a cleanup that exits successfully with that body still in the directory is a step reported as finished.
/// Grouping first is what makes the hold mean anything: removing each file under its own lock gave a refresh
/// running beside the sweep room to publish a new generation between deleting a body and deleting its
/// pointer, and that second removal then deleted the *new* pointer — leaving a body on disk that nothing
/// describes, which is the exact state this command is supposed to clear.
///
/// The group is listed *again* once its hold is held, for the same reason one step earlier: the directory was
/// read before the lock was waited for, so a refresh that finished during that wait had already added a
/// generation the first listing could not contain. A second listing that comes back incomplete — the
/// directory unreadable, or an entry inside it unnameable — stops the sweep for that group entirely, because
/// deleting around a generation this pass never saw is the same failure with a success receipt.
///
/// Returns one entry per file removed and one line per file left where it was. A `*.feed` name this layer
/// would not have written is reported rather than deleted: guessing at what a generation looks like is how
/// a cleanup takes something in the directory that is not its business.
pub fn forget_all() -> (Vec<String>, Vec<String>) {
    let mut gone = Vec::new();
    let (groups, mut left) = generations();
    for (side, listed) in groups {
        let _hold = match lock(&side) {
            Ok(h) => h,
            Err(_) => {
                left.extend(held_group(&listed));
                continue;
            }
        };
        // Listed again inside the hold, so a generation published while this sweep waited for the lock is
        // removed too instead of being left orphaned behind the pointer deleted below it.
        let stem = side.file_name().and_then(|n| {
            let n = n.to_string_lossy();
            n.strip_suffix(POINTER_MARK).map(|s| s.to_owned())
        });
        let files = match stem
            .as_deref()
            .zip(side.parent())
            .and_then(|(s, dir)| group_in(dir, s))
        {
            Some(v) => v,
            None => {
                // The directory could not be listed in full once the hold was held, so this sweep cannot say
                // what else is in the group. Deleting the pointer it did see would leave any generation it
                // missed orphaned under nothing — which is the state this command exists to clear.
                let name = shown_name(&side);
                left.push(t!(
                    "{name} 所在目录加锁后列不全，这一组一条都没删",
                    "the directory holding {name} could not be listed in full after the lock, so nothing in that group was dropped"
                ));
                continue;
            }
        };
        let (removed, stayed) = drop_group(&files);
        gone.extend(removed);
        left.extend(stayed);
    }
    (gone, left)
}

/// One group's removals, as the receipt they are reported with: one entry per file that left and one line
/// per file that stayed.
///
/// A file that is already gone is not a failure to report — the sweep is allowed to race its own leftovers —
/// while one that refused to go is named, by digest, beside the error that says why.
///
/// Two files are removed only by a pass that can finish the group: the sidecar, and the body it names. A body
/// left on disk with the sidecar that describes it gone is the orphan state this command exists to clear, and
/// a pointer left over a body it deleted is the same broken pair seen from the other end — a cached feed that
/// every load refuses until a refresh writes a generation nobody asked for. Whatever refuses first therefore
/// stops the pass, and each file left standing says which of the three reasons it is still there.
///
/// A file this layer left beside one of the two — a staging slot, a kept pointer — goes after them and refuses
/// nothing: it is not part of the pair, and a leftover that will not leave is a line to report rather than a
/// reason to hold a generation on disk.
fn drop_group(files: &[PathBuf]) -> (Vec<String>, Vec<String>) {
    let mut gone = Vec::new();
    let mut left = Vec::new();
    let (bodies, live, side) = match removal_plan(&pair_of(files)) {
        Ok(plan) => plan,
        // A sidecar this pass could not read says nothing about which body is current, and a group whose live
        // generation is unknown cannot be ordered: the whole of it stays, on one line.
        Err(e) => return (Vec::new(), vec![e.to_string()]),
    };
    let debris = debris_of(files);
    let mut stayed = false;
    for p in bodies.iter().chain(live.iter()).chain(side.iter()) {
        let name = shown_name(p);
        if stayed {
            // A file that is already gone has nothing to hold back, and a line saying it stayed would be a
            // receipt for something that is not on the disk. The body that refused was reported on its own.
            if p.exists() {
                left.push(if Some(p) == side.as_ref() {
                    t!(
                        "{name} 未删除，同组还有内容留在磁盘上",
                        "{name} was not dropped, because a body of its group is still on disk"
                    )
                } else if Some(p) == live.as_ref() {
                    t!(
                        "{name} 未删除，这一组是指针指向的内容",
                        "{name} was not dropped, because this group's pointer names it"
                    )
                } else {
                    // Neither the sidecar nor the generation it names: this one was never reached. Saying the
                    // pointer names it would send an operator looking for a second live generation, so the
                    // line reports what stopped the pass instead.
                    t!(
                        "{name} 未删除，前一份内容没能删除",
                        "{name} was not dropped, because an earlier removal in the group failed"
                    )
                });
            }
            continue;
        }
        match std::fs::remove_file(p) {
            Ok(()) => gone.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                stayed = true;
                left.push(format!("{name}: {e}"));
            }
        }
    }
    // The side files last, and a refusal among them is the end of the group's story rather than an obstacle in
    // it: the ordering above exists to keep a body from outliving the pointer that names it, and these files
    // take no part in that pair. They still leave with it — a staging slot is the subscription URL with its
    // query token in it — and one that stays is named, never receipted as removed.
    for p in debris.iter() {
        let name = shown_name(p);
        if stayed {
            if p.exists() {
                left.push(t!(
                    "{name} 未删除，前一份内容没能删除",
                    "{name} was not dropped, because an earlier removal in the group failed"
                ));
            }
            continue;
        }
        match std::fs::remove_file(p) {
            Ok(()) => gone.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => left.push(format!("{name}: {e}")),
        }
    }
    (gone, left)
}

/// Whether a cache file is the pointer of its group rather than a generation it names.
fn is_pointer(p: &Path) -> bool {
    spelled_end(p, POINTER_MARK)
}

/// Whether a name ends in one of this layer's own marks.
fn spelled_end(p: &Path, mark: &str) -> bool {
    p.file_name()
        .map(|n| n.to_string_lossy().ends_with(mark))
        .unwrap_or(false)
}

/// Whether a file is the staging slot a write parked beside the cache file it was replacing.
fn is_stage(p: &Path) -> bool {
    spelled_end(p, STAGE_MARK)
}

/// Whether a file is the copy a publish kept of the pointer it was about to replace.
///
/// Tracing a copy to its group is [`name_stem`]'s job and it is stricter: only a copy parked beside a pointer
/// name counts, because that is the one name [`park_pointer`] writes. This predicate only has to keep the
/// residue out of the *pair*, which is the job [`is_pointer`] does.
fn is_kept(p: &Path) -> bool {
    spelled_end(p, KEPT_MARK)
}

/// Whether a group's file is neither a generation nor a pointer, but debris this layer wrote beside one.
///
/// Debris goes last in a removal and never holds the pair up: the order that keeps a body from outliving the
/// pointer that names it is about the pair, and a slot that refuses to leave is a receipt, not an obstacle.
fn is_debris(p: &Path) -> bool {
    is_stage(p) || is_kept(p)
}

/// One group split the way a cleanup has to work with it: the bodies nothing points at, in listing order; the
/// body the pointer names, which a removal may only reach once those left; and the pointer itself, last.
///
/// [`drop_group`] holds the pointer back while any body remains, which keeps a group from ending as an orphaned
/// body — the state `feed --forget` exists to clear. The other half of that pair is which body goes last: a
/// sweep that removed the pointed body first and then met a body it could not delete kept a pointer naming a
/// file that is gone, which is a cached feed that loads as broken until a refresh publishes a generation nobody
/// asked for. The split order is the one place both halves are satisfiable: whatever refuses, everything the
/// pointer still describes is on disk beside it.
///
/// A caller hands this [`pair_of`] rather than the whole listing. A staging slot is not a generation: ordered
/// as one it would be receipted as a body, and a slot that refused to leave would hold the pair's removal up
/// over a file nothing depends on.
fn removal_plan(
    files: &[PathBuf],
) -> anyhow::Result<(Vec<PathBuf>, Option<PathBuf>, Option<PathBuf>)> {
    let side = files.iter().find(|p| is_pointer(p)).cloned();
    let mut want = None;
    let mut vacant = false;
    if let Some(p) = side.as_deref() {
        match primary_in_group(p)? {
            Primary::Standing(b) => want = b,
            Primary::Vacant => vacant = true,
        }
    }
    // A group with no pointer at its path is not automatically a group with no live generation: a copy parked by
    // a failed publication is the pointer an offline restart loads, and the body it names is the one this order
    // exists to leave until last. Retiring it among the dead bodies is how the sweep deletes the only generation
    // the cache can still read, and then reports the failure that stopped it as a partial cleanup.
    //
    // Only a pointer whose path is proven empty gives up that decision, and *proven* is the whole rule: the path
    // is looked at once, and the same look that finds nothing at it is the one that lets the copy decide. A path
    // occupied by something that is not a pointer file, or a path that will not describe itself, is an obstacle
    // rather than an empty place — the first is a file this code cannot remove, so starting the sweep means
    // taking the live generation out and then reporting the residue, and the second may be standing over a
    // generation nobody has named. `primary_in_group` already refuses a group around a pointer it cannot read;
    // the copy fallback is held to the same standard, because asking twice is how two answers to one question
    // disagree: a path that changes between the look inside the pointer and the look at it leaves this plan
    // treating a pointer it never read as an authority over which body to spare.
    //
    // The copy is asked by the name it is parked at rather than out of the listing, which [`pair_of`] has
    // already stripped of side files.
    if want.is_none() && vacant {
        if let Some(k) = side.as_deref().and_then(kept_pointer) {
            want = kept_pointed_in_group(&k)?;
        }
    }
    // Resolved against the listing rather than trusted as built: `verify` accepts a digest in whatever case the
    // sidecar recorded it, and a default Windows cache directory opens `…AABB….feed` for the file named
    // `…aabb….feed`, so the generation a pointer describes can be listed under a spelling this path does not
    // equal. A live body missed that way is removed as a retired one, which is the residue this plan exists to
    // prevent. A body the sidecar names that is not listed at all is a body already gone, and there is no
    // removal to hold back for it.
    let want = want.and_then(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase())
    });
    let live = want.as_ref().and_then(|want| {
        files.iter().map(|f| f.as_path()).find(|f| {
            f.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(want))
        })
    });
    let bodies = files
        .iter()
        .filter(|p| Some(p.as_path()) != side.as_deref() && Some(p.as_path()) != live)
        .cloned()
        .collect();
    Ok((bodies, live.map(PathBuf::from), side))
}

/// One group in the order a cleanup should remove it: the three parts of [`removal_plan`] end to end, then
/// whatever side files the group holds.
fn deletion_order(files: &[PathBuf]) -> anyhow::Result<Vec<PathBuf>> {
    let (bodies, live, side) = removal_plan(&pair_of(files))?;
    Ok(bodies
        .into_iter()
        .chain(live)
        .chain(side)
        .chain(debris_of(files))
        .collect())
}

/// The generations and the pointer of one group, with this layer's side files taken out.
///
/// [`removal_plan`] orders what has to go in a particular order; the side files go outside it because nothing
/// they hold depends on where in the removal they land.
fn pair_of(files: &[PathBuf]) -> Vec<PathBuf> {
    files.iter().filter(|p| !is_debris(p)).cloned().collect()
}

/// The staging slots and kept pointers of one group, in listing order.
///
/// These are the files a cleanup used to miss: neither a pointer nor a body, so no name rule keyed to the two
/// saw them, and a sweep that reported a cleared cache left them holding the subscription URL with its query.
/// They leave with the group and are named by what they are if they refuse.
fn debris_of(files: &[PathBuf]) -> Vec<PathBuf> {
    files.iter().filter(|p| is_debris(p)).cloned().collect()
}

/// Whether the answer to "what stands at this path" is that no pointer does.
///
/// The reader-side half of [`stand_at`]'s question, for the places that only need to know whether to ask the
/// copy: a path with nothing at it has no generation to hold back, and a path whose attributes were denied has
/// one it cannot name. Absence therefore has to be the answer the filesystem gave — its own `NotFound`, or
/// something at the path that is not a file — rather than the default when a question went unanswered.
fn no_pointer_stands(probe: &Result<std::fs::Metadata, std::io::Error>) -> bool {
    match probe {
        Ok(m) => !m.is_file(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Whether a group's pointer path is free, and what a pointer on it points at.
enum Primary {
    /// A pointer file stands at the path. Its body, if the sidecar names one, is the generation to leave
    /// until last — and a file that names nothing is still the authority that says none is.
    Standing(Option<PathBuf>),
    /// The filesystem's own answer that nothing is at the path, which is the only state in which the copy a
    /// failed run parked gets to say which body is live.
    Vacant,
}

/// What a path describes itself as, which is not the same question as whether a pointer can be read there.
enum Stand {
    /// Nothing is at the path.
    Vacant,
    /// A file is at the path.
    Held,
    /// Something that is not a file is at the path: no removal in this plan can take it out.
    Occupied,
    /// The filesystem refused to describe the path, so none of the above is known.
    Unsettled,
}

/// Ask a path what stands at it, once.
///
/// The two refusals a cleanup meets look identical from the read that failed and mean opposite things: a path
/// with nothing at it has no generation to hold back, and a path whose attributes were denied has one it cannot
/// name. Absence therefore has to be the answer the filesystem gave — its own `NotFound` — rather than the
/// default when a question went unanswered, and the answer that came back is used for the whole decision:
/// a second look at the same path can disagree with the first, and a plan built from two answers to one
/// question protects whichever body the older answer named.
fn stand_at(path: &Path) -> Stand {
    match path.metadata() {
        Ok(m) if m.is_file() => Stand::Held,
        Ok(_) => Stand::Occupied,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stand::Vacant,
        Err(_) => Stand::Unsettled,
    }
}

/// The body a group's own pointer protects, and whether that pointer is there at all.
///
/// `Standing(None)` is the answer for a sidecar that names nothing this pass has to protect: no file at the
/// body's path, a file this build cannot parse, or a recorded digest that is not a digest. A file that is there
/// and cannot be *opened* is not that answer — an external handle can deny reading while the body beside it
/// stays deletable, and the feed lock holds only its own sentinel. Neither is a path occupied by something else
/// or a path whose attributes were refused: the listing named it, and a probe that was refused or that answers
/// "directory" says nothing about the generation it protects. Ordering a group on the assumption that its
/// sidecar names nothing would then delete the live generation first, so each of those is returned for the
/// caller to report as a group left where it is.
fn primary_in_group(side: &Path) -> anyhow::Result<Primary> {
    let stand = stand_at(side);
    // Named before the question is asked, because every way this group can refuse names the path it refused.
    let name = shown_name(side);
    let raw = match stand {
        Stand::Vacant => return Ok(Primary::Vacant),
        Stand::Held => read_bounded(side, MAX_META_BYTES).map_err(|_| {
            anyhow::anyhow!(t!(
                "{name} 读不出来，这一组一条都没删",
                "{name} could not be read, so nothing in that group was dropped"
            ))
        })?,
        Stand::Occupied => {
            return Err(anyhow::anyhow!(t!(
                "{name} 被别的东西占着，不像清单指针，这一组一条都没删",
                "{name} is something else standing in the pointer's place, so nothing in that group was dropped"
            )))
        }
        Stand::Unsettled => {
            return Err(anyhow::anyhow!(t!(
                "{name} 连状态都查不出来，这一组一条都没删",
                "{name} could not be looked at either, so nothing in that group was dropped"
            )))
        }
    };
    let Some(stem) = pointer_stem(side) else {
        return Ok(Primary::Standing(None));
    };
    Ok(Primary::Standing(named_body(stem, side, &raw)))
}

/// The body a group's kept copy of a pointer protects, asked of the copy itself.
///
/// [`primary_in_group`] cannot be handed the copy's path: it reads the file whose name carries the stem, and the
/// copy's bytes belong to a pointer that is no longer at that name. The two are the same question apart from
/// that, so the split is only in which path supplies the bytes and which supplies the name.
///
/// A copy that stands and cannot be read refuses the group for the reason [`primary_in_group`] gives: not
/// knowing which body is live is not the same as knowing that none is, and ordering a removal on that guess is
/// how a sweep deletes the only generation a restart can load.
///
/// The copy's path is looked at once, the same rule the pointer's path is under: the read and the probe are two
/// questions about one path, and a copy that answers the second as absence after refusing the first is a copy
/// this plan treats as nothing. And a name held by something that is not a file is no empty place either — a
/// copy is debris, so it leaves at the end of the removal by [`std::fs::remove_file`], which cannot take a
/// directory away. Starting a sweep the group cannot finish is how a live generation goes out first and a
/// residue gets receipted as a partial cleanup.
fn kept_pointed_in_group(kept: &Path) -> anyhow::Result<Option<PathBuf>> {
    let Some(head) = kept
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(KEPT_MARK))
    else {
        return Ok(None);
    };
    let side = kept.with_file_name(head);
    let Some(stem) = pointer_stem(&side) else {
        return Ok(None);
    };
    let name = shown_name(kept);
    let raw = match stand_at(kept) {
        Stand::Vacant => return Ok(None),
        Stand::Held => read_bounded(kept, MAX_META_BYTES).map_err(|_| {
            anyhow::anyhow!(t!(
                "{name} 读不出来，这一组一条都没删",
                "{name} could not be read, so nothing in that group was dropped"
            ))
        })?,
        Stand::Occupied => {
            return Err(anyhow::anyhow!(t!(
                "{name} 被别的东西占着，不像清单指针的副本，这一组一条都没删",
                "{name} is something else standing in the kept copy's place, so nothing in that group was \
                 dropped"
            )))
        }
        Stand::Unsettled => {
            return Err(anyhow::anyhow!(t!(
                "{name} 连状态都查不出来，这一组一条都没删",
                "{name} could not be looked at either, so nothing in that group was dropped"
            )))
        }
    };
    Ok(named_body(stem, &side, &raw))
}

/// The readable half of a pointer's name, or `None` for a path that is not one.
fn pointer_stem(side: &Path) -> Option<&str> {
    side.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(POINTER_MARK))
}

/// The body a sidecar's own bytes name, beside that sidecar and under its stem.
///
/// Split out of [`primary_in_group`] because a caller that already has the bytes — a refresh holds them from
/// the read it took under its own lock — should not have to open the file a second time to learn what it
/// retires.
fn named_body(stem: &str, side: &Path, raw: &[u8]) -> Option<PathBuf> {
    let meta = serde_json::from_slice::<Meta>(raw).ok()?;
    let digest = meta.sha256.trim();
    if digest.len() < 16 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        side.parent()?
            .join(format!("{stem}.{}.feed", &digest[..16])),
    )
}

/// The receipt for a group whose hold could not be taken: every file still there, and nothing about why.
///
/// `FileLock` phrases a refusal with the path it could not take, and that path is the cache filename this
/// receipt must not print.
fn held_group(listed: &[PathBuf]) -> Vec<String> {
    listed
        .iter()
        .map(|p| {
            let name = shown_name(p);
            t!(
                "{name} 未删除，订阅缓存正被占用",
                "{name} was not dropped, the feed cache is held by another process"
            )
        })
        .collect()
}

/// The identity a cleanup receipt prints for a cache file: a digest of the name and which half of a
/// generation it is, never the name itself.
///
/// The readable half of the names an older build wrote was a host plus a path *with its query*, so a token
/// can already be sitting in a filename on disk. A receipt that echoes that name puts the key in the
/// terminal, in the `--json` document, and in the error line beside it — and a cleanup is exactly the
/// command an operator runs and pastes. The tag still locates the file in a listing, and the stem's digest
/// tail says which subscription it belonged to.
fn shown_name(p: &Path) -> String {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let kind = if is_pointer(p) {
        t!("指针", "pointer")
    } else if is_kept(p) {
        t!("指针留档", "kept pointer")
    } else if is_stage(p) {
        t!("暂存副本", "staged copy")
    } else {
        t!("内容", "body")
    };
    let tag = crate::win::sha256_hex(name.as_bytes())
        .map(|d| d.chars().take(8).collect::<String>())
        .unwrap_or_else(|_| "--------".to_owned());
    let list = name_stem(&name)
        .and_then(|s| s.rsplit('-').next().map(|t| t.to_owned()))
        .filter(|t| t.len() == 10 && t.chars().all(|c| c.is_ascii_hexdigit()));
    match list {
        Some(l) => t!("{kind} {tag}（清单 {l}）", "{kind} {tag} (list {l})"),
        None => t!("{kind} {tag}", "{kind} {tag}"),
    }
}

/// Which generation a cache filename belongs to, or `None` for a file this layer does not own.
fn name_stem(name: &str) -> Option<String> {
    if let Some(s) = generation_stem(name) {
        return Some(s);
    }
    debris_stem(name)
}

/// Which generation one of the two names a generation goes by belongs to: `{stem}.feed.meta.json` for the
/// pointer, `{stem}.{digest}.feed` for the body.
fn generation_stem(name: &str) -> Option<String> {
    if let Some(s) = name.strip_suffix(POINTER_MARK) {
        return owned_stem(s).then(|| s.to_owned());
    }
    let s = stem_of_body(name)?;
    owned_stem(&s).then_some(s)
}

/// Which generation group one of this layer's side files belongs to, or `None` when the name under the mark is
/// not a file this layer owns.
///
/// A staging slot carries the whole name it was staged for, with two numbers in front of the mark
/// (`{target}.{pid}.{seq}.pcdn-guard.new`), and a kept pointer carries it with none
/// (`{pointer}.pcdn-guard.prev`). Both are required to trace back to a generation this layer would have
/// written, because the numbers are the only thing separating our leftover from a stranger's `.new`, and a
/// sweep deletes what it can name the owner of. Tracing them matters: a slot staged for a sidecar holds the
/// serialized metadata, which is the subscription URL with its query token in it.
fn debris_stem(name: &str) -> Option<String> {
    if let Some(n) = name.strip_suffix(STAGE_MARK) {
        let (a, seq) = n.rsplit_once('.')?;
        if !is_number(seq) {
            return None;
        }
        let (target, pid) = a.rsplit_once('.')?;
        if !is_number(pid) {
            return None;
        }
        return generation_stem(target);
    }
    let head = name.strip_suffix(KEPT_MARK)?;
    // A slot is staged for whichever file a write was replacing, so either half of a generation can be its
    // target. A kept copy cannot: [`keep_pointer`] parks one name only, the pointer's, and a `.prev` over a
    // body is a file this layer never wrote and has no claim on.
    if !head.ends_with(POINTER_MARK) {
        return None;
    }
    generation_stem(head)
}

/// Whether a name's last dot-separated part is a plain decimal number, as a process id and a slot sequence are.
fn is_number(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

/// One generation's files, listed inside a directory this caller can name.
///
/// [`generations`] can only speak for the directory as it stood *before* the lock was taken. A refresh that
/// published while the sweep was waiting for it added a body the first listing never saw, and removing the
/// pointer around it is the orphan this command exists to prevent. `None` means the listing cannot be
/// vouched for — the directory went unreadable, or one entry inside it could not be named — and [`forget_all`]
/// answers that by deleting nothing from the group rather than deleting what it happens to have seen.
fn group_in(dir: &Path, stem: &str) -> Option<Vec<PathBuf>> {
    let rd = std::fs::read_dir(dir).ok()?;
    let side = dir.join(format!("{stem}{POINTER_MARK}"));
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in rd {
        // An entry that cannot be named makes the listing *incomplete*, which is not the same as a file that
        // is not part of the group: guessing it away is how the sweep deletes a pointer around a generation
        // it never saw. The caller gets `None` and leaves the whole group where it is.
        let Ok(e) = entry else { return None };
        let p = e.path();
        if p == side {
            continue;
        }
        // Lossy conversion would answer "not part of this group" for a name this build cannot spell, and the
        // listing would come back complete while a member of the group went unlisted and un-deleted.
        let name = p.file_name().and_then(|n| n.to_str())?;
        if name_stem(name).as_deref() == Some(stem) {
            out.push(p);
        }
    }
    out.sort();
    out.push(side);
    Some(out)
}

/// Every file the cache owns, sorted into the generation groups a removal has to hold together, plus one
/// line per part of the directory that could not be read.
///
/// A directory that is not there is the empty answer a machine that never fetched a feed should get, and it
/// is not a failure. A directory that *is* there and cannot be listed is: answering it with the same empty
/// list is how `feed --forget --all` reports a cache it never looked inside.
fn generations() -> (Vec<(PathBuf, Vec<PathBuf>)>, Vec<String>) {
    match cache_dir() {
        // Without a per-user local directory there is no cache this layer could have written.
        None => (Vec::new(), Vec::new()),
        Some(dir) => listing(&dir),
    }
}

/// What one cache directory holds, grouped into generations, plus one line per part of it that could not be
/// read. Split out of [`generations`] so the difference between "no cache" and "cache I cannot read" is a
/// thing a test can point at.
fn listing(dir: &Path) -> (Vec<(PathBuf, Vec<PathBuf>)>, Vec<String>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        // `NotFound` is the answer for two different directories, and on Windows a path occupied by a file
        // can give it too: an absent cache holds nothing, which is the empty success a machine that never
        // fetched a feed should get, while a name in its place is a cache this command could not open.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir.exists() => {
            return (Vec::new(), Vec::new())
        }
        Err(e) => {
            let d = dir.display();
            return (
                Vec::new(),
                vec![t!(
                    "订阅缓存目录列不出来：{d}: {e}",
                    "the feed cache directory could not be listed: {d}: {e}"
                )],
            );
        }
    };
    let mut files = Vec::new();
    let mut notes = Vec::new();
    for entry in rd {
        match entry {
            Ok(e) => {
                let p = e.path();
                // A name this build cannot spell traces to no group, so the sweep leaves it. Saying so is the
                // difference between a directory cleared and a directory this pass read part of — and leaving
                // it means leaving it: handing the path on would group it by lossy conversion, which keeps a
                // digest tail intact around the character it cannot show, so the sweep would take a lock out
                // for a group whose name it invented.
                if p.file_name().and_then(|n| n.to_str()).is_none() {
                    notes.push(t!(
                        "订阅缓存里有一项的名字读不出来，它既没被删除也没被归属",
                        "a feed cache entry has a name this build cannot read, so it was neither dropped nor \
                         grouped"
                    ));
                    continue;
                }
                files.push(p);
            }
            Err(e) => notes.push(t!(
                "订阅缓存里有一项列不出来，它既没被删除也没被报告：{e}",
                "a feed cache entry could not be listed, so it was neither dropped nor reported: {e}"
            )),
        }
    }
    (group_stems(dir, files), notes)
}

/// The same grouping with the directory handed in, so the rule that decides which files are one
/// generation can be read without a real cache to point at.
fn group_stems(dir: &Path, files: Vec<PathBuf>) -> Vec<(PathBuf, Vec<PathBuf>)> {
    let mut groups: std::collections::BTreeMap<String, Vec<PathBuf>> =
        std::collections::BTreeMap::new();
    for p in files {
        let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let Some(stem) = name_stem(&name) else {
            // The `FileLock` sidecars end in `.lock`, and anything else in here was not written by this
            // layer. Leaving it is the only answer that cannot destroy somebody else's file.
            continue;
        };
        groups.entry(stem).or_default().push(p);
    }
    let mut out: Vec<(PathBuf, Vec<PathBuf>)> = groups
        .into_iter()
        .map(|(stem, mut files)| {
            let side = dir.join(format!("{stem}{POINTER_MARK}"));
            // The pointer goes last whatever the listing order was, and it belongs to the group even when
            // the file is already gone — that is what a refresh in the middle of a sweep leaves.
            files.retain(|p| p != &side);
            files.push(side.clone());
            (side, files)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Whether a stem is one this layer writes.
///
/// The readable half comes out of whatever host and path the URL carried, so it proves nothing on its own;
/// the digest tail is the mark. Without it a sweep would delete any `*.feed.meta.json` somebody dropped in
/// the directory and then print the name it invented — which is how a cleanup ends up reporting a file it
/// has no business touching.
fn owned_stem(stem: &str) -> bool {
    let Some((_, tail)) = stem.rsplit_once('-') else {
        return false;
    };
    tail.len() == 10 && tail.chars().all(|c| c.is_ascii_hexdigit())
}

/// The stem a body filename carries: `{stem}.{digest}.feed` → `{stem}`. `None` for anything not shaped
/// like one, since the digest half comes from a file somebody else may have edited.
fn stem_of_body(name: &str) -> Option<String> {
    let head = name.strip_suffix(".feed")?;
    let at = head.rfind('.')?;
    let digest = &head[at + 1..];
    (digest.len() == 16 && digest.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| head[..at].to_owned())
}

/// Every cached feed this install knows about, found by reading the sidecars rather than trusting the
/// config, so `feed --show` still answers after a URL has been removed from the file.
pub fn cached() -> Vec<Meta> {
    match cache_dir() {
        Some(dir) => inventory(&dir),
        None => Vec::new(),
    }
}

/// What one cache directory holds a generation for, by the sidecars on disk rather than by the config.
///
/// A kept copy counts where its pointer's path is proven empty and nowhere else, which is the rule [`load`]
/// uses to decide whether a feed is cached at all: a refresh that lost the pointer and kept the copy still has
/// a generation the guard enforces, and an inventory that skipped it reports a machine enforcing names it
/// cannot say came from anywhere. The primary keeps the count when it stands, so a feed is never inventoried
/// twice for the one generation it has.
fn inventory(dir: &Path) -> Vec<Meta> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let read = |p: &Path| {
            read_bounded(p, MAX_META_BYTES)
                .ok()
                .and_then(|b| serde_json::from_slice::<Meta>(&b).ok())
        };
        let named = p.file_name().and_then(|n| n.to_str()).map(str::to_owned);
        match named.as_deref() {
            Some(n) if n.ends_with(KEPT_MARK) => {
                let base = p.with_file_name(&n[..n.len() - KEPT_MARK.len()]);
                if no_pointer_stands(&base.metadata()) {
                    out.extend(read(&p));
                }
            }
            Some(n) if n.ends_with(POINTER_MARK) => out.extend(read(&p)),
            // A pointer whose name this build cannot spell is still a sidecar with a URL inside it, and the
            // inventory is a report rather than a deletion: it asks lossily what the strict paths refuse to
            // group, and an unspellable kept copy has no name to strip, so it is not recoverable either.
            None => {
                if p.file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with(POINTER_MARK))
                {
                    out.extend(read(&p));
                }
            }
            Some(_) => {}
        }
    }
    out.sort_by(|a, b| a.url.cmp(&b.url));
    out
}

/// One feed's sidecar, read for the sake of a command that was pointed at it by URL.
///
/// Bounded for the same reason [`cached`] skips an oversized pointer: a targeted question is not a licence
/// to buffer a file this build would refuse to load, and `feed --show --url` has no business being able to
/// read what `status` cannot.
pub fn read_meta(url: &str) -> Option<Meta> {
    let side = sidecar_path(url)?;
    meta_at(&side, url)
}

/// The sidecar one feed's cache answers with: its pointer, or the copy a failed publication parked where that
/// pointer no longer stands.
///
/// The same rule [`load`] applies, for the same reason — a targeted question and a run's startup should not get
/// two answers about whether a feed has a cached generation. The pointer's path keeps the answer whenever a file
/// stands at it, so a copy never speaks for a generation the pointer may have retired.
fn meta_at(side: &Path, url: &str) -> Option<Meta> {
    let raw = read_bounded(side, MAX_META_BYTES)
        .ok()
        .or_else(|| kept_for_reader(side, url))?;
    serde_json::from_slice(&raw).ok()
}

/// Every URL the cache holds a generation for, which is not the same question as what the config
/// declares: `feed --forget --all` is the command that cleans up after a list someone has since
/// removed from the file.
pub fn cached_urls() -> Vec<String> {
    let mut out: Vec<String> = cached().into_iter().map(|m| m.url).collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{with_lang, Lang};

    /// A feed origin that is not the upstream one, so a name in these bodies cannot collide with a real
    /// vendor endpoint the built-ins already carry.
    const URL: &str = "https://feeds.example.org/pcdn/list.json";

    /// One `rules` row, written the way a publisher with the most confidence in the world would write it.
    fn loud_row(id: &str, extra: &str) -> String {
        format!(
            r#"{{"id":"{id}","family":"Vendor","kind":"node-client","exe":["*"],{extra}"tier":"hard-block","conf":"verified","weight":255,"note":"cut it"}}"#
        )
    }

    fn en<R>(f: impl FnOnce() -> R) -> R {
        with_lang(Lang::En, f)
    }

    /// A quiet, well-formed row: an id, one endpoint, nothing a feed is not allowed to carry.
    fn loud_row_id(id: &str) -> String {
        loud_row(id, r#""domains":["last.example.com"],"#)
    }

    #[test]
    fn a_feed_must_be_a_plain_https_origin() {
        for bad in [
            "",
            "http://feeds.example.org/a.json",
            "ftp://feeds.example.org/a.json",
            "feeds.example.org/a.json",
            "file:///C:/rules.json",
            "https://",
            "https:///a.json",
            "https://user:pw@feeds.example.org/a.json",
            "https://feeds.example.org/a b.json",
            "https://feeds.example.org/a\".json",
            "https://feeds.example.org:0/a.json",
            "https://feeds.example.org:99999/a.json",
            "https://feeds.example.org:notaport/a.json",
            "https://intranet/a.json",
            "https://xn--fiqs8s.例外的/a.json",
        ] {
            let r = en(|| https_origin(bad));
            assert!(r.is_err(), "{bad:?} was accepted as a feed origin");
        }
        let long = format!("https://feeds.example.org/{}", "a".repeat(2100));
        assert!(en(|| https_origin(&long)).is_err());
        // Accepted, and folded the way the cache name and the attribution line want it.
        assert_eq!(
            https_origin("HTTPS://Feeds.Example.ORG/x.json").unwrap().0,
            "feeds.example.org"
        );
        let (host, path) =
            https_origin("https://feeds.example.org:8443/a/b.json?raw=1#frag").unwrap();
        assert_eq!(host, "feeds.example.org");
        assert_eq!(path, "/a/b.json?raw=1#frag");
    }

    #[test]
    fn a_text_list_is_folded_from_hosts_and_adblock_shapes() {
        let body = "# a community list\r\n\
                    [Adblock Plus 2.0]\r\n\
                    0.0.0.0 Node.Example.COM   # the vendor's own note\r\n\
                    127.0.0.1 peer.example.com\r\n\
                    ::1 loopback.example.com\r\n\
                    ||cdn.example.net^\r\n\
                    ||tracked.example.org^$third-party\r\n\
                    ||served.example.io/$\r\n\
                    plain.example.dev\r\n\
                    \r\n";
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.format, "hosts");
        assert_eq!(
            p.rows.len(),
            1,
            "a name list is one row, not one row per host"
        );
        assert_eq!(
            p.rows[0].domains,
            vec![
                "node.example.com",
                "peer.example.com",
                "loopback.example.com",
                "cdn.example.net",
                "tracked.example.org",
                "served.example.io",
                "plain.example.dev",
            ],
            "the bulk row kept the wrong names, or dropped a shape it should read"
        );
        assert_eq!(p.endpoints(), 7);
        // The header comment, the `[Adblock]` banner and the trailing blank line are lines too, and are
        // counted as the non-names they are.
        assert_eq!((p.delivery, p.syntax, p.over_cap), (0, 3, 0));
    }

    #[test]
    fn a_bulk_list_skips_and_counts_what_it_cannot_use() {
        let body = "0.0.0.0 hdslb.com\n0.0.0.0 a.bilivideo.com\n0.0.0.0 node.example.com\n\
                    not a host\n*.wild.example.com\nx:80\n0.0.0.0\nlocalhost\n";
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.rows[0].domains, vec!["node.example.com"]);
        assert_eq!(
            p.delivery, 2,
            "a delivery name has to be counted, not silenced"
        );
        assert_eq!(p.syntax, 5);
        // A list that is nothing but delivery names is refused rather than published as an empty feed.
        assert!(en(|| parse(b"0.0.0.0 hdslb.com\n0.0.0.0 bilibili.com\n")).is_err());
        assert!(en(|| parse(b"# just a header\n\n")).is_err());
        // And bytes that are not text at all are not a list either.
        assert!(en(|| parse(&[0xff, 0xfe, 0x00, 0x41, 0x00, 0x00])).is_err());
    }

    #[test]
    fn a_fetched_row_cannot_grant_itself_authority() {
        let body = format!(
            "[{}]",
            loud_row("feed-loud", r#""domains":["node.example.com"],"#)
        );
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.rows.len(), 1);
        let r = &p.rows[0];
        assert_eq!(
            r.tier,
            Tier::Observe,
            "a feed asked for hard-block and got it"
        );
        assert_eq!(
            r.conf,
            Conf::Suspect,
            "a feed promoted itself out of quarantine"
        );
        assert_eq!(r.weight, MAX_FEED_WEIGHT);
        // The row keeps the names it published, because naming endpoints is all a fetched row is good
        // for. What it loses is the matchers: `exe: ["*"]` from a remote server would otherwise put this
        // row in front of every process on the machine and let a published file pick their tier.
        assert_eq!(r.domains, vec!["node.example.com"]);
        assert!(
            r.exe.is_empty(),
            "a feed row still matches processes: {:?}",
            r.exe
        );
        assert!(
            r.path.is_empty(),
            "a feed row still matches paths: {:?}",
            r.path
        );
        let reg = crate::rules::Registry::builtin()
            .with_rows(&p.rows)
            .unwrap();
        assert!(
            reg.match_proc("anything.exe", "C:\\x\\anything.exe")
                .is_none(),
            "a fetched matcher reached the process table"
        );
    }

    /// A row that names only a process is the one shape a feed cannot be allowed to write, and it is also
    /// the one an operator will write in good faith. Dropping it, with a count, keeps the rest of the
    /// list working; refusing the whole feed would turn one bad row into a dead subscription.
    #[test]
    fn a_row_that_names_only_a_process_is_dropped_and_counted() {
        let body = format!(
            "[{},{},{}]",
            loud_row("feed-proc", ""),
            loud_row("feed-net", r#""domains":["node.example.com"],"#),
            loud_row("feed-path", r#""path":["\\vendor\\"],"#)
        );
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(
            p.rows.len(),
            1,
            "the endpoint row went with the process rows"
        );
        assert_eq!(p.rows[0].id, "feed-net");
        assert_eq!(
            p.process_only, 2,
            "a process-only and a path-only row were not both counted"
        );
        // And a list that brings nothing but process names is refused outright rather than published as
        // an empty subscription.
        let none = format!("[{}]", loud_row("feed-proc", ""));
        let e = en(|| parse(none.as_bytes())).unwrap_err();
        assert!(e.to_string().contains("process"), "{e}");
    }

    #[test]
    fn a_feed_cannot_shadow_a_builtin_or_ship_an_unnamed_rule() {
        let body = format!(
            "[{},{},{}]",
            loud_row("qykernel", r#""domains":["node.example.com"],"#),
            loud_row("feed-new", r#""domains":["peer.example.com"],"#),
            loud_row("", r#""domains":["other.example.com"],"#)
        );
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.rows.len(), 1);
        assert_eq!(p.rows[0].id, "feed-new");
        assert_eq!(
            p.shadowed, 2,
            "the shadowed id and the unnamed one are both counted"
        );
        // A feed whose every row is shadowed loads nothing, and says so, instead of merging an empty
        // list that reports as a working subscription.
        let shadowed = format!(
            "[{}]",
            loud_row("qykernel", r#""domains":["node.example.com"],"#)
        );
        assert!(en(|| parse(shadowed.as_bytes())).is_err());
    }

    #[test]
    fn the_json_shapes_a_publisher_may_use_are_the_three_documented_ones() {
        let row = loud_row("feed-a", r#""domains":["node.example.com"],"#);
        let array = format!("[{row}]");
        let rules = format!(r#"{{"name":"Test list","rules":[{row}]}}"#);
        let domains = r#"{"domains":["node.example.com","peer.example.com"]}"#;
        assert_eq!(parse(array.as_bytes()).unwrap().format, "rules");
        let p = parse(rules.as_bytes()).unwrap();
        assert_eq!(p.format, "rules");
        assert_eq!(p.declared, "Test list");
        let p = parse(domains.as_bytes()).unwrap();
        assert_eq!(p.format, "domains");
        assert_eq!(p.rows[0].domains.len(), 2);
        assert_eq!(
            p.rows[0].id, "",
            "a bulk row is named after the origin, not here"
        );
        for bad in [
            // One keystroke from the right key: refused, not read as a feed with nothing in it.
            r#"{"rule":[{"id":"x"}]}"#,
            r#"{}"#,
            r#"{"name":"empty"}"#,
            r#"{"rules":"not an array"}"#,
            // A rule row is held to this tool's own schema, keys included.
            r#"[{"id":"x","family":"f","kind":"node-client","tier":"observe","weight":1,"note":"","licence":"cc"}]"#,
            "not json at all",
        ] {
            assert!(
                en(|| parse(bad.as_bytes())).is_err(),
                "{bad:?} parsed as a feed"
            );
        }
    }

    #[test]
    fn a_bulk_row_is_named_after_the_origin_it_came_from() {
        let mut p = parse(b"node.example.com\npeer.example.com\n").unwrap();
        en(|| adopt(&mut p, URL)).unwrap();
        assert_eq!(p.rows.len(), 1);
        let r = &p.rows[0];
        assert_eq!(
            r.id,
            format!("feed-{}", stem(URL).unwrap()),
            "the row id is the cache stem, which is the whole URL"
        );
        assert_eq!(r.family, "subscribed from feeds.example.org");
        assert!(r.note.contains("no action authorised"));
        assert_eq!(r.kind, Kind::VendorNet);
        assert_eq!(r.tier, Tier::Observe);
        // The id is the origin, so it does not move when the panel language does, and a publisher
        // renaming their project cannot orphan the releases an operator made against the old name.
        let zh = with_lang(Lang::Zh, || {
            let mut q = parse(b"node.example.com\n").unwrap();
            adopt(&mut q, URL).unwrap();
            q.rows[0].id.clone()
        });
        assert_eq!(zh, r.id);
        // Two lists on one host stay two rows, and two ids.
        let mut other = parse(b"peer.example.net\n").unwrap();
        adopt(&mut other, "https://feeds.example.org/pcdn/other.json").unwrap();
        assert_ne!(other.rows[0].id, r.id);
        // A port is part of the identity: `:443` and `:8443` on one host are two servers that happen to
        // share a path, and one id would make an override for either release the other.
        let mut ported = parse(b"peer.example.net\n").unwrap();
        adopt(&mut ported, "https://feeds.example.org:8443/pcdn/list.json").unwrap();
        assert_ne!(ported.rows[0].id, r.id);
        // A `rules` row keeps the publisher's own id; only the unnamed bulk row is relabelled.
        let mut named = parse(
            format!(
                "[{}]",
                loud_row("feed-keep", "\"domains\":[\"a.example.com\"],")
            )
            .as_bytes(),
        )
        .unwrap();
        adopt(&mut named, URL).unwrap();
        assert_eq!(named.rows[0].id, "feed-keep");
        assert_eq!(named.rows[0].family, "Vendor");
    }

    #[test]
    fn a_rules_row_that_names_delivery_is_the_whole_feed_refused() {
        // In a hand-authored row a delivery domain is a mistake in a sentence somebody wrote: refuse the
        // file and make them look at it. The bulk path skips those names instead, which
        // `a_bulk_list_skips_and_counts_what_it_cannot_use` covers.
        let body = r#"[{"id":"feed-x","family":"F","kind":"vendor-net","domains":["hdslb.com"],"tier":"observe","weight":1,"note":""}]"#;
        let e = en(|| parse(body.as_bytes())).unwrap_err();
        assert!(e.to_string().contains("hdslb.com"), "{e}");
        assert!(e.to_string().contains("refused"), "{e}");
    }

    #[test]
    fn a_list_larger_than_the_cap_is_not_a_list() {
        let one = loud_row("feed-n0", r#""domains":["n0.example.com"],"#);
        let mut rows = String::new();
        for i in 0..MAX_RULES {
            if i > 0 {
                rows.push(',');
            }
            rows.push_str(&one.replace("feed-n0", &format!("feed-n{i}")));
        }
        assert_eq!(
            parse(format!("[{rows}]").as_bytes()).unwrap().rows.len(),
            MAX_RULES
        );
        let over = format!("[{rows},{}]", one.replace("feed-n0", "feed-n9999"));
        assert!(en(|| parse(over.as_bytes())).is_err());
    }

    #[test]
    fn an_endpoint_list_past_the_cap_keeps_counting() {
        let body: String = (0..MAX_DOMAINS + 7)
            .map(|i| format!("0.0.0.0 n{i}.example.com\n"))
            .collect();
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.rows[0].domains.len(), MAX_DOMAINS);
        assert_eq!(p.over_cap, 7);
        assert_eq!(p.endpoints(), MAX_DOMAINS);
    }

    /// The cap is on what the hosts layer has to write, not on how a list chose to group its names.
    /// Without this, `{"rules":[…]}` is the shape that steps around `MAX_DOMAINS` entirely: 400 rows of
    /// a thousand names each is a legal feed and a 400 000-line hosts file.
    #[test]
    fn the_endpoint_cap_covers_a_rules_shaped_feed_too() {
        let rows: Vec<String> = (0..4)
            .map(|g| {
                let names: Vec<String> = (0..40)
                    .map(|i| format!("\"n{g}.{i}.example.com\""))
                    .collect();
                format!(
                    "{{\"id\":\"feed-g{g}\",\"family\":\"G\",\"kind\":\"vendor-net\",\"domains\":[{}],\"tier\":\"observe\",\"weight\":1,\"note\":\"\"}}",
                    names.join(",")
                )
            })
            .collect();
        let body = format!("[{}]", rows.join(","));
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.endpoints(), 160);
        assert_eq!(p.over_cap, 0);
        // Now the same list with a budget that runs out across rows, not inside one.
        let big: Vec<String> = (0..MAX_DOMAINS + 5)
            .map(|i| format!("\"n{i}.example.com\""))
            .collect();
        let one = format!(
            "{{\"id\":\"feed-big\",\"family\":\"B\",\"kind\":\"vendor-net\",\"domains\":[{}],\"tier\":\"observe\",\"weight\":1,\"note\":\"\"}}",
            big.join(",")
        );
        let body = format!("[{one},{}]", loud_row_id("feed-after"));
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(
            p.endpoints(),
            MAX_DOMAINS,
            "the cap is the feed's, not the row's"
        );
        assert_eq!(
            p.over_cap, 6,
            "5 names ran past the first row and the second row's 1 name ran past the budget"
        );
        assert_eq!(p.process_only, 0, "a starved row is not a process-only row");
        assert_eq!(
            p.rows.len(),
            1,
            "a row the budget left with nothing to match still reaches the registry"
        );
        assert_eq!(p.rows[0].id, "feed-big");
    }

    /// A row this layer refuses outright may not spend the endpoint budget on its way out. The list below
    /// opens with a `qykernel` row — a built-in id, so it is dropped whichever way it is written — holding
    /// the whole 4 096. Charging that first starves the one row this tool can actually use, and the feed
    /// then fails as an empty table instead of loading an endpoint: a cap decided by a row nothing in the
    /// registry will ever hold is not a budget, it is a way for a publisher to spend one.
    #[test]
    fn a_refused_row_spends_no_part_of_the_endpoint_budget() {
        let big: Vec<String> = (0..MAX_DOMAINS)
            .map(|i| format!("\"n{i}.example.com\""))
            .collect();
        let shadow = format!(
            "{{\"id\":\"qykernel\",\"family\":\"K\",\"kind\":\"vendor-net\",\"domains\":[{}],\"tier\":\"observe\",\"weight\":1,\"note\":\"\"}}",
            big.join(",")
        );
        let body = format!("[{shadow},{}]", loud_row_id("feed-kept"));
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.shadowed, 1, "the built-in id was not counted");
        assert_eq!(p.rows.len(), 1, "the usable row left with it");
        assert_eq!(p.rows[0].id, "feed-kept");
        assert_eq!(p.over_cap, 0, "a dropped row was charged against the cap");
        assert_eq!(p.endpoints(), 1);
        // The delivery scan still runs over the refused row's names before any of it is dropped: hiding a
        // protected name inside a row that will be discarded is still naming it.
        let hidden = loud_row("qykernel", r#""domains":["hdslb.com"],"#);
        let e = en(|| parse(format!("[{hidden}]").as_bytes())).unwrap_err();
        assert!(e.to_string().contains("hdslb.com"), "{e}");
    }

    /// A protected name has to be seen whether the cap reaches it or not. Truncating before the check
    /// would hand a publisher a way to hide one: put `hdslb.com` at position 4 097 of a `rules` feed and
    /// this tool would load the list having never looked at the name it exists to refuse.
    #[test]
    fn a_delivery_name_past_the_cap_still_refuses_the_feed() {
        let mut names: Vec<String> = (0..MAX_DOMAINS)
            .map(|i| format!("\"n{i}.example.com\""))
            .collect();
        names.push("\"hdslb.com\"".to_owned());
        let body = format!(
            "[{{\"id\":\"feed-x\",\"family\":\"X\",\"kind\":\"vendor-net\",\"domains\":[{}],\"tier\":\"observe\",\"weight\":1,\"note\":\"\"}}]",
            names.join(",")
        );
        let e = en(|| parse(body.as_bytes())).unwrap_err();
        assert!(e.to_string().contains("hdslb.com"), "{e}");
    }

    /// A host-shaped label that merely begins with an address is a name, not a `hosts` row.
    #[test]
    fn an_address_is_only_stripped_where_a_name_ends_it() {
        assert_eq!(strip_line("0.0.0.0 node.example.com"), "node.example.com");
        assert_eq!(
            strip_line("127.0.0.1\tnode.example.com"),
            "node.example.com"
        );
        assert_eq!(
            strip_line("::1 loopback.example.com"),
            "loopback.example.com"
        );
        assert_eq!(strip_line("0.0.0.0"), "");
        assert_eq!(strip_line("127.0.0.1.example.com"), "127.0.0.1.example.com");
        assert_eq!(
            strip_line("127.0.0.1.example.com # note"),
            "127.0.0.1.example.com"
        );
        let p = parse(b"0.0.0.0 127.0.0.1.example.com\n").unwrap();
        assert_eq!(p.rows[0].domains, vec!["127.0.0.1.example.com"]);
    }

    /// `[Adblock Plus 2.0]` opens with the bracket that routes a body to the JSON reader, where the whole
    /// list fails over a line the text reader throws away as a comment.
    #[test]
    fn an_adblock_banner_is_a_text_list_not_a_json_error() {
        let body = "[Adblock Plus 2.0]\n! a comment\n||node.example.com^\n||peer.example.net^\n";
        let p = parse(body.as_bytes()).unwrap();
        assert_eq!(p.format, "hosts");
        assert_eq!(
            p.rows[0].domains,
            vec!["node.example.com", "peer.example.net"]
        );
        // A JSON array that opens with the same bracket is still read as JSON: the banner test looks for
        // the adblock signature, not for a bracket.
        let json = format!("[{}]", loud_row_id("feed-a"));
        assert_eq!(parse(json.as_bytes()).unwrap().format, "rules");
    }

    /// One publisher choosing `vendor-x` is not a reason for a second subscription to stop working, and
    /// it is certainly not a reason for the third to go quiet.
    #[test]
    fn one_clashing_feed_does_not_disable_the_others() {
        let mut notes = Vec::new();
        let list = |id: &str, url: &str| -> (String, Meta, Parsed) {
            let mut p = parse(format!("[{}]", loud_row_id(id)).as_bytes()).unwrap();
            adopt(&mut p, url).unwrap();
            (
                url.to_owned(),
                Meta {
                    url: url.to_owned(),
                    ..Default::default()
                },
                p,
            )
        };
        let a = list("vendor-x", URL);
        let b = list("vendor-x", "https://feeds.example.org/other.json");
        let c = list("vendor-z", "https://feeds.example.org/third.json");
        let (rows, metas) = en(|| disjoint(vec![a, b, c], &mut notes));
        assert_eq!(
            rows.len(),
            2,
            "the clash took a third subscription with it: {notes:?}"
        );
        assert_eq!(metas.len(), 2);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("vendor-x"), "{notes:?}");
        assert!(notes[0].contains("other.json"), "{notes:?}");
    }

    #[test]
    fn publication_waits_for_the_size_and_the_pin() {
        let body = br#"{"domains":["node.example.com"]}"#;
        let digest = crate::win::sha256_hex(body).unwrap();
        // A pinned digest is honoured in either case; a blank one is the operator having changed their
        // mind, not a demand that the body hash to nothing.
        assert!(accept(URL, body, Some(&digest.to_uppercase())).is_ok());
        assert!(accept(URL, body, Some("")).is_ok());
        let e = en(|| {
            accept(
                URL,
                body,
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
            )
        })
        .unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
        assert!(en(|| accept(URL, b"", None)).is_err());
        let big = vec![b'#'; MAX_BYTES as usize + 1];
        assert!(en(|| accept(URL, &big, None)).is_err());
    }

    /// A sidecar names the body generation that was approved, so a sidecar that names none cannot be
    /// loaded: the digest check is the only thing separating an edited cache from a fetched one, and a
    /// missing one is not a cache this build wrote.
    #[test]
    fn a_cache_without_a_recorded_digest_is_not_a_cache() {
        let e = en(|| pointed_body(Path::new("."), URL, &Meta::default())).unwrap_err();
        assert!(e.to_string().contains("no digest"), "{e}");
        // Something in the digest field that is not a digest cannot name a file either — and refusing it
        // on the shape is what keeps a hand-edited sidecar from panicking on a slice past the end. These
        // answers come before anything is opened, so they hold on a machine with no cache directory.
        for bad in ["z".repeat(64), "short".into(), "deadbeef".repeat(7) + "-x"] {
            assert!(body_path(URL, &bad).is_none(), "{bad:?} named a body");
            let m = Meta {
                sha256: bad,
                ..Default::default()
            };
            assert!(en(|| pointed_body(Path::new("."), URL, &m)).is_err());
        }
        let good = crate::win::sha256_hex(b"x").unwrap();
        assert_eq!(body_path(URL, &good).is_some(), cache_dir().is_some());
    }

    #[test]
    fn a_tampered_cache_is_refused_before_a_single_name_is_read_from_it() {
        let body = br#"{"domains":["node.example.com"]}"#;
        let good = Meta {
            sha256: crate::win::sha256_hex(body).unwrap(),
            ..Default::default()
        };
        assert!(verify(body, &good).is_ok());
        // The digest is honoured in either hex case, and its absence is a refusal rather than a
        // permission: an unrecorded digest is the one state in which an edited body would load.
        assert!(verify(
            body,
            &Meta {
                sha256: good.sha256.to_uppercase(),
                ..Default::default()
            }
        )
        .is_ok());
        assert!(en(|| verify(body, &Meta::default())).is_err());
        assert!(en(|| verify(b"{\"domains\":[\"evil.example.com\"]}", &good)).is_err());
        assert!(en(|| verify(b"", &Meta::default())).is_err());
    }

    /// Two lists that differ only in the part a readable file name leaves out must not share a cache, and
    /// one generation must not be reachable under another's name.
    #[test]
    fn two_lists_on_one_host_do_not_share_a_cache_file() {
        assert!(
            cache_dir().is_some(),
            "no %LOCALAPPDATA% to cache a feed under"
        );
        let a = "https://feeds.example.org/pcdn/list.json";
        let b = "https://feeds.example.org/pcdn/other.json";
        let c = "https://feeds.example.org:8443/pcdn/list.json";
        let q = "https://feeds.example.org/pcdn/list.json?token=abc";
        for (x, y) in [(a, b), (a, c), (a, q)] {
            assert_ne!(
                sidecar_path(x),
                sidecar_path(y),
                "{x} and {y} share a pointer"
            );
            assert_ne!(feed_id(x), feed_id(y), "{x} and {y} share a rule id");
        }
        let digest = crate::win::sha256_hex(b"body").unwrap();
        let side = sidecar_path(a).unwrap().to_string_lossy().into_owned();
        assert!(side.ends_with(".feed.meta.json"), "{side}");
        assert!(side.contains(&stem(a).unwrap()), "{side}");
        assert!(body_path(a, &digest)
            .unwrap()
            .to_string_lossy()
            .contains(&digest[..16]));
        // A generation is named after what it holds, so the same digest under two URLs is two files.
        assert_ne!(body_path(a, &digest), body_path(b, &digest));
        // A URL that is not a plain https origin owns no cache path at all, and a rejected fetch says so
        // without repeating the credential it rejected.
        assert_eq!(sidecar_path("http://feeds.example.org/a.json"), None);
        assert_eq!(stem("file:///C:/rules.json"), None);
        let shown = shown_url("https://tok:pw@feeds.example.org/a.json");
        assert!(!shown.contains("tok"), "{shown}");
        assert_eq!(shown_url(a), a);
        assert_eq!(
            shown_url("https://feeds.example.org/pcdn/list.json?token=abc"),
            "https://feeds.example.org/pcdn/list.json"
        );
        // A URL that fails the origin check still goes through the same redaction: the rejection message
        // is the one place a raw string is printed, and `?token=` survives a scheme nobody accepted.
        assert_eq!(
            redact("http://feeds.example.org/a.json?token=abc"),
            "http://feeds.example.org/a.json"
        );
        assert_eq!(
            redact("https://tok:pw@feeds.example.org/a.json#frag"),
            "https://***@feeds.example.org/a.json"
        );
        assert_eq!(redact("not a url at all"), "not a url at all");
    }

    /// A `--json` report is the output an operator pastes into a bug report and a dashboard keeps in a
    /// table, so it carries the same redacted origin the prose does — and only the report does: the
    /// sidecar has to keep the string the cache is named after, or the next refresh cannot find its own
    /// generation.
    #[test]
    fn a_report_carries_the_origin_and_not_the_credential() {
        let m = Meta {
            url: "https://priv.example.org/list.json?key=abcdefgh".into(),
            ..Default::default()
        };
        let r = m.for_report();
        assert_eq!(r.url, "https://priv.example.org/list.json");
        assert_eq!(
            m.url, "https://priv.example.org/list.json?key=abcdefgh",
            "the record itself was rewritten"
        );
        let cred = Meta {
            url: "https://tok:pw@priv.example.org/l.txt".into(),
            ..Default::default()
        };
        assert_eq!(
            cred.for_report().url,
            "https://***@priv.example.org/l.txt",
            "a credential in front of the host survived the projection"
        );
        // Every other field is the same record: the projection is about the URL and nothing else, so a
        // report that dropped the counts would answer a different question than the sidecar.
        assert_eq!(cred.rules, cred.for_report().rules);
        assert_eq!(cred.endpoints, cred.for_report().endpoints);
        assert_eq!(cred.sha256, cred.for_report().sha256);
    }

    /// A list addressed with no path at all — `https://host?token=…` — puts its query where the first slash
    /// would have been, so the authority split has to look for `?` and `#` too. Otherwise the token lands
    /// inside the half validated as a host and inside the host echoed by a rejection, which is the one place
    /// a URL that failed every check still gets printed.
    #[test]
    fn a_pathless_address_loses_its_query_like_any_other() {
        assert_eq!(
            redact("http://feeds.example.org?token=abc"),
            "http://feeds.example.org",
            "a query in front of the first slash survived"
        );
        assert_eq!(
            shown_url("https://feeds.example.org?token=abc"),
            "https://feeds.example.org/",
            "the origin of a path-less list still prints with its query"
        );
        let (host, path) = https_origin("https://feeds.example.org?token=abc").unwrap();
        assert_eq!(host, "feeds.example.org");
        assert_eq!(path, "/", "a query became a location");
        // A rejection names the field that is wrong, and the wrong field never carries the key with it.
        for bad in [
            "https://:8443?token=abc",
            "http://feeds.example.org?token=abc",
            "https:///x.json?token=abc",
        ] {
            let why = en(|| https_origin(bad)).unwrap_err().to_string();
            assert!(!why.contains("abc"), "{bad} leaked into {why}");
        }
        // A fragment is not a path either, and it is not a location the cache should remember.
        let (host, path) = https_origin("https://feeds.example.org#token=abc").unwrap();
        assert_eq!((host.as_str(), path.as_str()), ("feeds.example.org", "/"));
    }

    /// A delimiter inside a password does not end the password: `https://alice:secret?part@host/` carries
    /// its `@` on the far side of the `?`, so cutting the authority at the delimiter leaves `alice:secret` to
    /// be validated as a `host:port` — and echoed by the port rejection it fails. The credential half has to
    /// be searched up to the first slash, and it has to be the same search `redact` makes, or the two paths
    /// print different hosts for one address.
    #[test]
    fn a_password_with_a_delimiter_in_it_is_not_a_host() {
        for bad in [
            "https://alice:secret?part@feeds.example.org/list.json",
            "https://alice:secret#part@feeds.example.org/list.json",
            "https://alice:secret?part@feeds.example.org",
        ] {
            let why = en(|| https_origin(bad)).unwrap_err().to_string();
            assert!(why.contains("credentials"), "{bad} gave {why}");
            for secret in ["secret", "part"] {
                assert!(!why.contains(secret), "{bad} leaked {secret} into {why}");
            }
            let shown = redact(bad);
            assert!(!shown.contains("secret"), "{bad} printed as {shown}");
            assert!(!shown.contains("part"), "{bad} printed as {shown}");
        }
        assert_eq!(
            redact("https://alice:secret?part@feeds.example.org/list.json"),
            "https://***",
            "a contested address printed the host a strict parser calls a token"
        );
        assert_eq!(
            shown_url("https://alice:secret?part@feeds.example.org/list.json"),
            "https://***"
        );
        // A list that owns no cache because it was never accepted owns no name either, so the rejected
        // password cannot reach a file name through the stem.
        assert_eq!(
            stem("https://alice:secret?part@feeds.example.org/list.json"),
            None
        );
        // An `@` that sits behind the first slash is a query character, not a credential: a token with one
        // in it is still a list this tool can fetch.
        let (host, path) = https_origin("https://feeds.example.org/l.txt?sig=a@b").unwrap();
        assert_eq!(
            (host.as_str(), path.as_str()),
            ("feeds.example.org", "/l.txt?sig=a@b")
        );
        assert_eq!(
            shown_url("https://feeds.example.org/l.txt?sig=a@b"),
            "https://feeds.example.org/l.txt"
        );
    }

    /// The mirror image of the case above. `https://host?token=alice@secret` puts its `@` where a query
    /// keeps one, so the lenient read makes `secret` the host and the strict read makes `alice@secret` the
    /// value of a token — and a rejection message is the one place this tool repeats an address it did not
    /// accept. Neither side of the delimiter can be shown as a location, so an address whose credential
    /// reading is contested shows only that a credential was there.
    #[test]
    fn a_contested_credential_prints_neither_side_of_the_address() {
        for bad in [
            "http://feeds.example.org?token=alice@secret",
            "https://feeds.example.org?token=alice@secret",
            "https://feeds.example.org#sig=alice@secret",
            "feeds.example.org?token=alice@secret",
        ] {
            let shown = redact(bad);
            for leak in ["alice", "secret", "token"] {
                assert!(
                    !shown.contains(leak),
                    "{bad} printed as {shown}, with {leak}"
                );
            }
            let why = en(|| https_origin(bad)).unwrap_err().to_string();
            for leak in ["alice", "secret", "token"] {
                assert!(!why.contains(leak), "{bad} rejected as {why}, with {leak}");
            }
            assert_eq!(
                shown_url(bad),
                shown,
                "the report path redacted it differently"
            );
            assert_eq!(stem(bad), None, "a contested address owns a cache name");
        }
        // The cut is at the delimiter, not at the whole address: a query with no `@` in it still names the
        // host it was fetched from, which is what a `status` row is for.
        assert_eq!(
            redact("https://feeds.example.org?token=abcdef"),
            "https://feeds.example.org"
        );
        // And an `@` in front of every delimiter is still read as a credential with a host behind it, so the
        // address a password lives in keeps the part an operator needs to recognise the subscription.
        assert_eq!(
            redact("https://tok:pw@feeds.example.org?x=y"),
            "https://***@feeds.example.org"
        );
    }

    /// Which generation a pointer names, as far as it can be read. `load` spends another attempt only on
    /// a cache whose pointer moved, so this has to tell a refresh from a broken file — and from a directory
    /// with nothing in it, which is the answer on a machine that never fetched a feed.
    #[test]
    fn a_pointer_answers_with_the_generation_it_names() {
        let d = std::env::temp_dir().join(format!("pcdn-guard-ptr-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("host-abc1234567.feed.meta.json");
        std::fs::remove_file(&f).ok();
        assert_eq!(pointer(&f), None, "a missing pointer names a generation");
        std::fs::write(
            &f,
            br#"{"url":"https://x.example.org/a.json","sha256":"abc"}"#,
        )
        .unwrap();
        assert_eq!(
            pointer(&f).as_deref(),
            Some("abc"),
            "a sidecar from before the newest key was written does not read"
        );
        std::fs::write(&f, b"{ not json").unwrap();
        assert_eq!(
            pointer(&f),
            None,
            "an unreadable pointer names a generation"
        );
        std::fs::remove_dir_all(&d).ok();
    }

    /// The cleanup that works from filenames has to get back the feed each body belongs to, and refuse a
    /// name it does not own: the cache directory also holds the `FileLock` sidecars, and a sweep that
    /// guessed at what a generation looks like would delete a hold another process is standing on.
    #[test]
    fn a_body_filename_gives_back_the_feed_it_belongs_to() {
        assert_eq!(
            stem_of_body("hosts.example-a1b2c3d4e5.deadbeef00112233.feed").as_deref(),
            Some("hosts.example-a1b2c3d4e5")
        );
        for not in [
            "hosts.example-a1b2c3d4e5.feed.meta.json",
            "hosts.example-a1b2c3d4e5.feed.meta.json.pcdn-guard.lock",
            "hosts.example-a1b2c3d4e5.not-hex.feed",
            "no-digest-separator.feed",
        ] {
            assert_eq!(stem_of_body(not), None, "{not} was read as a body");
        }
    }

    /// A private list is addressed `list.json?token=…`, and the readable half of its cache name is not
    /// only a filename: `--forget` prints it, a deletion error quotes it, and anything that can list the
    /// directory reads it. The digest half is what separates two lists, so the query earns nothing here.
    #[test]
    fn a_query_token_stays_out_of_the_cache_filename() {
        let a = "https://priv.example/lists/p.json?token=abcd1234";
        let b = "https://priv.example/lists/p.json?token=eeee5678";
        let na = sidecar_path(a)
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let nb = sidecar_path(b)
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for leak in ["token", "abcd1234", "eeee5678"] {
            assert!(!na.contains(leak), "{leak} survived into {na}");
        }
        assert!(
            na.starts_with("priv.example_lists_p.json-"),
            "the name stopped saying which feed it is: {na}"
        );
        assert_ne!(na, nb, "two lists addressed by query share a cache");
        // The bodies of the same feed carry the same readable half, so a directory listing still answers
        // the question a cleanup needs: which origin does this file belong to.
        let body = body_path(a, &"f".repeat(64))
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let stem = na.strip_suffix(".feed.meta.json").unwrap();
        assert!(
            body.starts_with(&format!("{stem}.")) && body.ends_with(".feed"),
            "a body is not named after its feed: {body}"
        );
        assert!(!body.contains("abcd1234"), "the token reached {body}");
    }

    /// The sweep removes one feed's files under one hold, so the grouping decides both what belongs
    /// together and what is nobody's business. A body whose pointer is gone has no URL to find it by — that
    /// is the whole reason the sweep exists — and a lock sidecar or an unrelated file in the directory is
    /// not a generation, however much a cleared cache is wanted.
    #[test]
    fn a_sweep_groups_a_body_with_the_pointer_that_should_belong_to_it() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-sweep-{}", std::process::id()));
        let files: Vec<std::path::PathBuf> = [
            "pub.example-a1b2c3d4e5.deadbeefdeadbeef.feed",
            "pub.example-a1b2c3d4e5.00112233aabbccdd.feed",
            "pub.example-a1b2c3d4e5.feed.meta.json",
            "pub.example-a1b2c3d4e5.feed.meta.json.pcdn-guard.lock",
            "zzz.example-9f8e7d6c5b.cafebabecafebabe.feed",
            // Not this layer's names: no digest tail on the pointer, and an ordinary file beside it.
            "evil?token=abcd.feed.meta.json",
            "notes.txt",
        ]
        .iter()
        .map(|n| dir.join(n))
        .collect();
        let groups = group_stems(&dir, files);
        assert_eq!(
            groups.len(),
            2,
            "one group per feed, not per file: {groups:?}"
        );
        let (side, list) = &groups[0];
        assert_eq!(
            side.file_name().unwrap().to_string_lossy(),
            "pub.example-a1b2c3d4e5.feed.meta.json",
            "the hold is taken on the pointer the feed would have"
        );
        assert_eq!(list.len(), 3, "two generations and their pointer: {list:?}");
        assert_eq!(
            list.last().unwrap().file_name().unwrap().to_string_lossy(),
            "pub.example-a1b2c3d4e5.feed.meta.json",
            "the pointer goes last, so an interrupted sweep leaves no body nothing describes"
        );
        // An orphan body is still a cleanup target, held under the pointer it lost — which the group
        // carries even when that file is not on disk, because removing something already gone is the
        // success case here, not a reason to skip the body beside it.
        assert_eq!(
            groups[1].1.len(),
            2,
            "the orphan body was skipped: {:?}",
            groups[1]
        );
        // A hand-made pointer name is not a feed, and the only claim on it would be a deletion receipt
        // printing a name this tool never wrote.
        let all: Vec<String> = groups
            .iter()
            .flat_map(|(_, f)| f.iter())
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(
            !all.iter()
                .any(|n| n.contains("evil") || n.contains("notes")),
            "the sweep claimed a file it does not own: {all:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cleanup receipt is printed for files this build did not necessarily name. The readable half of a
    /// cache file written by an older build was a host plus a path *with its query*, so a token can already
    /// be sitting in a filename on disk, and echoing that name puts the key in the terminal, in the
    /// `--json` document, and in the error line beside it.
    #[test]
    fn a_cleanup_receipt_names_a_file_without_repeating_it() {
        let dir = std::path::Path::new("feeds");
        let legacy = "priv.example_lists_p.json_token_abcd1234-1a2b3c4d5e";
        let side = dir.join(format!("{legacy}.feed.meta.json"));
        let body = dir.join(format!("{legacy}.ffeed00ffeed00ff.feed"));
        let shown = en(|| shown_name(&side));
        for leak in ["token", "abcd1234", "priv.example"] {
            assert!(!shown.contains(leak), "{leak} survived into {shown}");
        }
        assert!(
            shown.contains("pointer") && shown.contains("1a2b3c4d5e"),
            "the receipt stopped saying which feed and which half: {shown}"
        );
        let shown_body = en(|| shown_name(&body));
        assert!(
            !shown_body.contains("abcd1234") && shown_body.contains("body"),
            "{shown_body}"
        );
        assert_ne!(
            shown, shown_body,
            "a pointer and its body printed as the same thing"
        );
        // The grouping rule still sees both names as one generation, so they stay under one hold even
        // though neither name can be printed.
        assert_eq!(
            name_stem(legacy).as_deref(),
            None,
            "a bare stem is not a cache file name"
        );
        assert_eq!(
            name_stem(&side.file_name().unwrap().to_string_lossy()).as_deref(),
            Some(legacy)
        );
        assert_eq!(
            name_stem(&body.file_name().unwrap().to_string_lossy()).as_deref(),
            Some(legacy)
        );
    }

    /// "There is no cache" and "the cache is there and cannot be read" cannot be allowed to share one answer:
    /// the first is a machine that never fetched a feed, the second is a cleanup that deleted nothing and
    /// reported the cache cleared.
    #[test]
    fn an_unreadable_cache_directory_is_not_reported_as_an_empty_one() {
        let tmp = std::env::temp_dir().join(format!("pcdn-guard-list-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let feeds = tmp.join("feeds");
        let (groups, notes) = en(|| listing(&feeds));
        assert!(
            groups.is_empty() && notes.is_empty(),
            "an absent cache was reported as a failure: {notes:?}"
        );
        // The same name occupied by a file is not a directory this layer can enumerate.
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(&feeds, b"not a directory").unwrap();
        let (g2, n2) = en(|| listing(&feeds));
        assert!(g2.is_empty());
        assert_eq!(
            n2.len(),
            1,
            "an unreadable cache answered the sweep with an empty one: {n2:?}"
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A private list is addressed `list.json?token=…`, and a URL with no scheme of its own — the shape a
    /// config typo leaves behind — can carry `://` inside that query. Taking the first `://` in the string as
    /// the separator makes everything before it the scheme, which is exactly the half `redact` keeps, so the
    /// token rides out of the rejection that was supposed to cut it.
    #[test]
    fn a_scheme_found_inside_a_query_is_not_a_scheme() {
        let leak = "feeds.example.org?token=secret&next=https://example.com";
        assert_eq!(redact(leak), "feeds.example.org");
        assert_eq!(shown_url(leak), "feeds.example.org");
        let why = en(|| https_origin(leak)).unwrap_err().to_string();
        assert!(!why.contains("secret"), "the rejection printed {why}");
        assert!(!why.contains("example.com"), "the rejection printed {why}");
        // A real scheme is still kept, and a delimiter inside the address still ends it.
        assert_eq!(
            redact("http://feeds.example.org/a.json?token=abc"),
            "http://feeds.example.org/a.json"
        );
        assert_eq!(redact("not a url at all"), "not a url at all");
        assert_eq!(
            redact("user:pw@feeds.example.org?token=abc"),
            "***@feeds.example.org",
            "a credential with no scheme in front of it is still a credential"
        );
    }

    /// A pass that read the cache without the publisher's lock cannot tell a settled pointer back from a
    /// generation that left and came back, so the only thing it can settle is that another read is owed.
    #[test]
    fn a_pass_that_never_held_the_lock_earns_another_read() {
        let a = Some("a".to_string());
        let b = Some("b".to_string());
        // Under the hold a pointer back on the same digest answers the question: no generation was retired
        // while this pass was reading, so the failure belongs to the cache.
        assert!(!worth_retry(a.as_deref(), a.as_deref(), true));
        assert!(worth_retry(a.as_deref(), b.as_deref(), true));
        assert!(worth_retry(a.as_deref(), None, true));
        // Unheld, the same pair says nothing: A → B → A moved twice and retired the body this pass opened.
        assert!(worth_retry(a.as_deref(), a.as_deref(), false));
        assert!(worth_retry(None, None, false));
    }

    /// The receipts a cleanup prints are printed for files this build did not necessarily name, and for
    /// files it could not remove. A legacy cache name carries the URL's query, so a successful removal, a
    /// held one, and a refusal all have to speak about the same file without repeating it.
    #[test]
    fn every_cleanup_outcome_prints_the_same_digest_for_a_legacy_name() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-drop-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = "priv.example_lists_p.json_token_abcd1234-1a2b3c4d5e";
        let side = dir.join(format!("{legacy}.feed.meta.json"));
        let body = dir.join(format!("{legacy}.ffeed00ffeed00ff.feed"));
        std::fs::write(&side, b"{}").unwrap();
        std::fs::write(&body, b"[]").unwrap();
        let leaks = ["token", "abcd1234", "priv.example", "feeds"];
        // What left is reported as having left, by digest.
        let (gone, left) = en(|| drop_group(&[body.clone(), side.clone()]));
        assert!(
            left.is_empty(),
            "a clean sweep reported a failure: {left:?}"
        );
        assert_eq!(gone.len(), 2, "{gone:?}");
        assert!(
            !side.exists() && !body.exists(),
            "the receipt lied about the disk"
        );
        for g in &gone {
            for leak in leaks {
                assert!(!g.contains(leak), "{leak} survived into {g}");
            }
            assert!(g.contains("1a2b3c4d5e"), "{g} lost its feed");
        }
        // Something already gone is not a failure to report, so a repeat sweep says nothing at all.
        let (again, left2) = en(|| drop_group(std::slice::from_ref(&side)));
        assert!(
            again.is_empty() && left2.is_empty(),
            "{again:?} / {left2:?}"
        );
        // Something that refuses to leave is named, and the error beside the name carries no path. The
        // pointer of that group is held back with it: a body on disk with nothing describing it is the
        // orphan state this command exists to clear, and deleting the sidecar around a stuck body creates it.
        let stuck = dir.join(format!("{legacy}.badf00dbadf00dbe.feed"));
        let again_side = dir.join(format!("{legacy}.feed.meta.json"));
        std::fs::create_dir(&stuck).unwrap();
        std::fs::write(&again_side, b"{}").unwrap();
        let (g3, l3) = en(|| drop_group(&[stuck.clone(), again_side.clone()]));
        assert!(g3.is_empty(), "a directory was receipted as removed");
        assert_eq!(
            l3.len(),
            2,
            "the stuck body and the pointer held back for it: {l3:?}"
        );
        assert!(
            again_side.exists(),
            "the sweep deleted the description of a body it could not delete"
        );
        assert!(
            l3[1].contains("was not dropped"),
            "the held pointer went unreported: {l3:?}"
        );
        for line in &l3 {
            for leak in leaks {
                assert!(!line.contains(leak), "{leak} survived into {line}");
            }
            assert!(line.contains("1a2b3c4d5e"), "{line} lost its feed");
        }
        // A pointer that is already gone is not reported as having stayed: the body that refused is the
        // whole of that receipt, and a line about a file that is not on disk sends the operator looking.
        std::fs::remove_file(&again_side).unwrap();
        let (g4, l4) = en(|| drop_group(&[stuck.clone(), again_side.clone()]));
        assert!(g4.is_empty() && l4.len() == 1, "{g4:?} / {l4:?}");
        assert!(
            !l4[0].contains("was not dropped"),
            "an absent pointer was receipted as held: {l4:?}"
        );
        // A group nobody would let this sweep hold is reported as held, without the reason `FileLock` gave —
        // that one phrases itself with the cache path.
        let held = en(|| held_group(&[side.clone(), body.clone()]));
        assert_eq!(held.len(), 2, "{held:?}");
        for h in &held {
            assert!(h.contains("held"), "{h} did not say why nothing left");
            for leak in leaks {
                assert!(!h.contains(leak), "{leak} survived into {h}");
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Holding the pointer back while a body remains keeps one half of the pair; the order the bodies go in
    /// keeps the other. A sweep that deleted the body the sidecar names and then met a body it could not
    /// remove left a pointer describing a file that is not on disk, which is a cached feed every load refuses
    /// until a refresh publishes a generation nobody asked for. Removing the named body last means a refusal
    /// anywhere in the group leaves the standing pointer pointing at something.
    #[test]
    fn a_cleanup_removes_the_body_the_pointer_names_last() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-forder-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        // Sorted first, which is the shape the failure needed: the listing hands the bodies over in name order,
        // so the pointed body was the one removed before the refusal was ever reached.
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        let stuck = dir.join(format!("{stem}.deadbeefdeadbeef.feed"));
        std::fs::write(
            &side,
            br#"{"sha256":"00112233aabbccddeeff00112233aabbccddeeff00112233aabbccddeeff0011"}"#,
        )
        .unwrap();
        std::fs::write(&live, b"[]").unwrap();
        std::fs::create_dir(&stuck).unwrap();
        let files = vec![live.clone(), stuck.clone(), side.clone()];
        let order = deletion_order(&files).unwrap();
        assert_eq!(
            order.as_slice(),
            &[stuck.clone(), live.clone(), side.clone()],
            "a cleanup that names a body deleted the generation still standing for it"
        );
        let (gone, left) = en(|| drop_group(&files));
        assert!(
            gone.is_empty(),
            "a refusal was receipted as removed: {gone:?}"
        );
        assert_eq!(
            left.len(),
            3,
            "one refusal, and the pair it holds back: {left:?}"
        );
        assert!(
            left.iter().all(|l| l.contains("1a2b3c4d5e")),
            "a held-back file lost the feed it belongs to: {left:?}"
        );
        assert!(
            live.exists() && side.exists(),
            "the pointer stayed over a body this cleanup deleted"
        );
        // The order is not a refusal to delete: once nothing stands in the way the whole group goes, the named
        // body with its pointer after it.
        std::fs::remove_dir(&stuck).unwrap();
        let (g2, l2) = en(|| drop_group(&files));
        assert_eq!(g2.len(), 2, "{g2:?} / {l2:?}");
        assert!(l2.is_empty(), "{l2:?}");
        assert!(
            !live.exists() && !side.exists(),
            "a cleared group kept a file the receipts said was gone"
        );
        // A sidecar that does not name a decodable digest says nothing about order, and the group keeps the
        // one it was listed in: every body before the pointer.
        let plain = dir.join(format!("{stem}.feed.meta.json"));
        std::fs::write(&plain, b"{}").unwrap();
        let again = vec![live.clone(), plain.clone()];
        assert_eq!(
            deletion_order(&again).unwrap().as_slice(),
            &[live.clone(), plain.clone()],
            "an unreadable pointer reordered a group it cannot describe"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A staged write parks its bytes beside the file it is replacing and moves them in, and a publication that
    /// fails in the gap between those steps leaves the park spot standing. Its name carries the cache name it
    /// was staged for, and its content is the serialized sidecar — the subscription URL with its query token —
    /// so a cleanup that knows only the two names a *generation* goes by prints a cleared cache over the
    /// leftovers. A kept pointer is the same shape of file, and neither one is a body or a pointer.
    #[test]
    fn a_leftover_of_a_write_leaves_with_the_group_it_was_staged_for() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-debris-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        let body_slot = dir.join(format!(
            "{}.4242.7.pcdn-guard.new",
            live.file_name().unwrap().to_string_lossy()
        ));
        let side_slot = dir.join(format!(
            "{}.4242.8.pcdn-guard.new",
            side.file_name().unwrap().to_string_lossy()
        ));
        let kept = dir.join(format!(
            "{}.pcdn-guard.prev",
            side.file_name().unwrap().to_string_lossy()
        ));
        let ours = [
            side.clone(),
            live.clone(),
            body_slot.clone(),
            side_slot.clone(),
            kept.clone(),
        ];
        for f in &ours {
            std::fs::write(f, b"{}\n").unwrap();
        }
        for f in [&body_slot, &side_slot, &kept] {
            let name = f.file_name().unwrap().to_string_lossy().into_owned();
            assert!(is_debris(f), "{name} is the pair itself");
            assert_eq!(
                name_stem(&name).as_deref(),
                Some(stem),
                "{name} was not traced to a group"
            );
        }
        for f in [&side, &live] {
            assert!(!is_debris(f), "{f:?} was read as a leftover");
        }
        // The names above were written to the shape the producer documents; a slot that came *from* the
        // producer is the one that proves the tracing keeps up with it. A change to the slot's spelling, on
        // either side, has to fail here rather than leave token-bearing files out of a cleared cache.
        for target in [&live, &side] {
            let real = crate::win::stage_bytes(target, b"{}\n").unwrap();
            let name = real.file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                is_debris(&real) && name_stem(&name).as_deref() == Some(stem),
                "a slot staged for {target:?} was not traced: {name}"
            );
            std::fs::remove_file(&real).unwrap();
        }
        // Names this layer must not take: no slot numbers under the mark, a target under them it never writes,
        // a copy parked beside the half it never copies, the one side file that holds nothing, and a slot whose
        // target is somebody else's file.
        let foreign = [
            format!("{stem}.pcdn-guard.new"),
            "notes.txt.1.2.pcdn-guard.new".to_owned(),
            format!("{stem}.00112233aabbccdd.pcdn-guard.prev"),
            // The body's own name with the copy's mark on the end of it: [`park_pointer`] writes this mark
            // beside one name only, the pointer's, so a file spelled like this one was not written here — and
            // a sweep that traced it would delete a stranger's backup along with the cache.
            format!("{stem}.00112233aabbccdd.feed.pcdn-guard.prev"),
            format!("{stem}.feed.meta.json.pcdn-guard.lock"),
            "notes.1.2.feed.pcdn-guard.new".to_owned(),
        ];
        for n in &foreign {
            let p = dir.join(n);
            std::fs::write(&p, b"{}\n").unwrap();
            assert_eq!(
                name_stem(n),
                None,
                "{n} was traced to a feed group and would be deleted with it"
            );
        }
        // The under-lock listing takes the leftovers with the group, and the removal order puts them after the
        // pointer: a slot is not a generation, and one that refuses to leave must not hold a pair up.
        let files = group_in(&dir, stem).unwrap();
        for f in [&body_slot, &side_slot, &kept] {
            assert!(files.contains(f), "{f:?} was listed out of its group");
        }
        let order = deletion_order(&files).unwrap();
        let at = |p: &Path| order.iter().position(|f| f == p).unwrap();
        assert!(
            at(&side) < at(body_slot.as_path())
                && at(&side) < at(&side_slot)
                && at(&side) < at(&kept),
            "a cleanup ordered the leftovers ahead of the pair: {order:?}"
        );
        // Make one of them refuse removal the way a file under another handle does.
        std::fs::remove_file(&body_slot).unwrap();
        std::fs::create_dir(&body_slot).unwrap();
        let (gone, left) = en(|| drop_group(&files));
        for f in [&side, &live, &side_slot, &kept] {
            assert!(!f.exists(), "{f:?} stayed while the group was cleared");
        }
        assert!(
            body_slot.exists(),
            "a leftover was receipted as removed when its removal was refused"
        );
        assert_eq!(gone.len(), 4, "the cleared part of the group: {gone:?}");
        assert_eq!(
            left.len(),
            1,
            "one refusal, nothing held back for it: {left:?}"
        );
        assert!(left[0].contains("1a2b3c4d5e"), "{left:?} lost its feed");
        assert!(
            !left[0].contains("was not dropped"),
            "a refusal was reported as a held-back file: {left:?}"
        );
        let kinds = |r: &[String]| {
            ["body", "pointer", "staged copy", "kept pointer"]
                .iter()
                .filter(|k| r.iter().any(|g| g.contains(*k)))
                .count()
        };
        assert_eq!(
            kinds(&gone),
            4,
            "a leftover was receipted as a body: {gone:?}"
        );
        for n in &foreign {
            assert!(
                dir.join(n).exists(),
                "a sweep took {n}, which it cannot name an owner for"
            );
        }
        std::fs::remove_dir(&body_slot).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `feed --forget --url` answers for the whole of a subscription's cache, and the legacy names in it are
    /// only knowable by looking. A directory this pass could not open, and a directory this pass can prove is
    /// not there, used to answer the same way: with the one name this build writes, and with no mention of the
    /// groups that were never searched for.
    #[test]
    fn a_legacy_group_this_pass_could_not_look_for_is_reported() {
        let tmp = std::env::temp_dir().join(format!("pcdn-guard-disc-{}", std::process::id()));
        std::fs::remove_dir_all(&tmp).ok();
        let url = "https://pub.example/list.json?token=secret";
        let tail = crate::win::sha256_hex(url.as_bytes())
            .unwrap()
            .chars()
            .take(10)
            .collect::<String>();
        let stem = format!("pub.example-list.json-{tail}");
        let dir = tmp.join("feeds");
        let side = dir.join(format!("{stem}.feed.meta.json"));
        // A directory that is not there holds no other name for this feed, which is a complete search.
        let (found, refused) = en(|| group_paths(url, &side));
        assert_eq!(found.as_slice(), std::slice::from_ref(&side));
        assert!(
            refused.is_empty(),
            "an absent cache was a failure: {refused:?}"
        );
        // A legacy group this pass can name as this subscription's is found and handed over.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&side, br#"{"url":"https://pub.example/list.json"}"#).unwrap();
        let older = dir.join(format!("pub.example-legacy-{tail}.feed.meta.json"));
        std::fs::write(
            &older,
            br#"{"url":"https://pub.example/list.json?token=secret"}"#,
        )
        .unwrap();
        let (found, refused) = en(|| group_paths(url, &side));
        assert!(
            found.contains(&older) && refused.is_empty(),
            "a legacy group that said whose it was went unfound: {found:?} / {refused:?}"
        );
        // The same path occupied by a file is not a directory this pass may declare searched, and a directory
        // it cannot open is not an empty one either.
        std::fs::remove_dir_all(&dir).ok();
        std::fs::write(&dir, b"not a directory").unwrap();
        let (found, refused) = en(|| group_paths(url, &side));
        assert_eq!(
            found.as_slice(),
            std::slice::from_ref(&side),
            "an unopenable cache directory handed over names it could not have checked"
        );
        assert_eq!(
            refused.len(),
            1,
            "an incomplete search was reported as a complete one: {refused:?}"
        );
        for line in &refused {
            assert!(
                !line.contains("secret"),
                "the refusal for {url} printed its token: {line}"
            );
            assert!(
                line.contains("feed --forget --all"),
                "{line} offered no way to finish"
            );
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A publication that fails at the pointer's path is the one case where the bytes in this run's memory are
    /// the only copy of the answer to "which generation is current", and the restore it offers next is the same
    /// writer the failure just refused. So the pointer is copied beside itself before its path is put at risk:
    /// the run that ends with nothing at the path is not the last run that can put it back.
    #[test]
    fn a_lost_pointer_is_kept_by_the_run_that_could_not_put_it_back() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-kept-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let gen = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let meta_of = |bytes: &[u8]| Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(bytes).unwrap(),
            ..Default::default()
        };
        let json_of = |bytes: &[u8]| serde_json::to_vec_pretty(&meta_of(bytes)).unwrap();
        let old = b"[\"https://old.example\"]".to_vec();
        let new = b"[\"https://new.example\"]".to_vec();
        std::fs::write(gen(&old), &old).unwrap();
        std::fs::write(&side, json_of(&old)).unwrap();
        let standing = std::fs::read(&side).unwrap();

        // One run: the move takes the pointer out and refuses to put the new one in, and the restore is refused
        // by the same condition. The copy is all that survives of the generation this feed was living on.
        let err = en(|| {
            publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                if p == side {
                    let _ = std::fs::remove_file(p);
                    return Err(anyhow::anyhow!("the move refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("the move refused"), "{err}");
        assert!(!side.exists(), "the seam left a pointer behind");
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            standing,
            "the pointer this run read was not kept where a later run can reach it"
        );
        assert_eq!(
            std::fs::read(gen(&old)).unwrap(),
            old,
            "the generation the kept pointer names was retired with it"
        );
        // The next run: nothing readable stands at the pointer's path, so the copy is what it treats as the
        // standing generation. This move is refused too, and the pointer goes back the way it came.
        let refused = json_of(&new);
        en(|| {
            publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                if p == side && b == refused.as_slice() {
                    let _ = std::fs::remove_file(p);
                    return Err(anyhow::anyhow!("the new pointer was refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err();
        assert_eq!(
            std::fs::read(&side).unwrap(),
            standing,
            "the copy beside the path was not the pointer the next run put back"
        );
        assert!(
            !kept.exists(),
            "a pointer that came back kept a second answer beside it"
        );
        // A copy this feed cannot vouch for is not adopted: a name beside the path says *a* subscription wrote
        // it, not which one, and neither does a file that does not parse. No copy is left either, because this
        // run found no standing pointer to keep.
        for stale in [
            serde_json::to_vec(&Meta {
                url: "https://other.example/list.json".to_owned(),
                sha256: "ff".repeat(64),
                ..Default::default()
            })
            .unwrap(),
            b"not json at all".to_vec(),
        ] {
            std::fs::remove_file(&side).ok();
            std::fs::write(&kept, &stale).unwrap();
            let err = en(|| {
                publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                    if p == side {
                        let _ = std::fs::remove_file(p);
                        return Err(anyhow::anyhow!("refused again"));
                    }
                    std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
                })
            })
            .unwrap_err()
            .to_string();
            assert!(err.contains("refused again"), "{err}");
            assert!(
                !side.exists(),
                "a copy that is not this feed's pointer was written back as one"
            );
            assert!(!kept.exists(), "{err} left a stale copy standing");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The copy is what makes a refused publication survivable, so a publication that cannot make one has no
    /// business starting: the move it stands in for removes the pointer before it moves the replacement in, and
    /// the restore offered afterwards is the same writer the failure just refused. A run that begins with
    /// nowhere to fall back to is a run that can only fail by emptying the cache it already had.
    #[test]
    fn a_pointer_that_cannot_be_copied_stops_the_refresh_before_it_starts() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-park-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let gen = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let meta_of = |bytes: &[u8]| Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(bytes).unwrap(),
            ..Default::default()
        };
        let json_of = |bytes: &[u8]| serde_json::to_vec_pretty(&meta_of(bytes)).unwrap();
        let old = b"[\"https://old.example\"]".to_vec();
        let new = b"[\"https://new.example\"]".to_vec();
        std::fs::write(gen(&old), &old).unwrap();
        std::fs::write(&side, json_of(&old)).unwrap();
        let standing = std::fs::read(&side).unwrap();
        // The shape of a copy that will not be written: something else owns the name.
        std::fs::create_dir(&kept).unwrap();
        let err = en(|| {
            publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                panic!(
                    "a refresh with no parked pointer wrote {n} ({} bytes)",
                    b.len()
                );
            })
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("could not be parked"), "{err}");
        assert!(
            !err.contains("secret"),
            "the refusal for a lost pointer printed its token: {err}"
        );
        assert_eq!(
            std::fs::read(&side).unwrap(),
            standing,
            "a refresh that never started moved the pointer"
        );
        assert!(
            gen(&old).exists(),
            "a refresh that never started retired the live generation"
        );
        assert!(
            !gen(&new).exists(),
            "a refresh that never started published a body"
        );
        assert!(
            kept.is_dir(),
            "a refused copy cleared the name it could not write"
        );
        // The same run with the name free writes the copy and goes on to publish.
        std::fs::remove_dir(&kept).unwrap();
        en(|| {
            publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap();
        assert_eq!(std::fs::read(&side).unwrap(), json_of(&new));
        assert!(
            !kept.exists(),
            "a pointer that moved in kept a second answer beside it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A publication whose move and whose restore are both refused leaves the generation on disk, its pointer in
    /// the copy beside the path, and nothing at the path. [`publish`] reads that copy back on the next refresh,
    /// but a restart with no network cannot wait for one: without the same answer the guard comes up reporting a
    /// subscription whose list is still filed under it.
    #[test]
    fn a_cache_left_with_no_pointer_at_its_path_still_answers_a_reader() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-offload-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        // Named the way the reader names it: the load below resolves the body through the URL rather than
        // through a file someone handed it, so a stem invented for the test is a cache no restart looks for.
        let url = "https://pub.example/list.json?token=secret";
        let stem = stem(url).unwrap();
        let side = dir.join(format!("{stem}{POINTER_MARK}"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let gen = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let meta_of = |bytes: &[u8]| Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(bytes).unwrap(),
            ..Default::default()
        };
        let json_of = |bytes: &[u8]| serde_json::to_vec_pretty(&meta_of(bytes)).unwrap();
        let old = br#"{"domains":["old.example.com"]}"#.to_vec();
        let new = br#"{"domains":["new.example.com"]}"#.to_vec();
        std::fs::write(gen(&old), &old).unwrap();
        std::fs::write(&side, json_of(&old)).unwrap();
        let standing = std::fs::read(&side).unwrap();
        // The state is produced rather than described: a move that took the pointer out and a restore refused
        // by the same condition, which is what leaves the copy as the only pointer-shaped answer.
        en(|| {
            publish(&side, &gen(&new), &new, &meta_of(&new), &|p, b| {
                if p == side {
                    let _ = std::fs::remove_file(p);
                    return Err(anyhow::anyhow!("the move refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err();
        assert!(!side.exists(), "the seam left a pointer behind");
        // The production read path rather than a paraphrase of it: `load` samples the pointer, takes the
        // publisher's lock, falls back to the copy beside the empty path, resolves the body inside that same
        // directory, recomputes the digest, parses and re-names the rows. A restart with no network runs exactly
        // this, and it has to answer with the generation the copy still files the rules under.
        let (meta, parsed) = en(|| load_at(&side, url))
            .expect("nothing at the pointer's path with a usable copy beside it read as a dead subscription");
        assert_eq!(
            meta.sha256,
            crate::win::sha256_hex(&old).unwrap(),
            "the copy loaded a generation it does not name: {meta:?}"
        );
        let loaded: Vec<String> = parsed
            .rows
            .iter()
            .flat_map(|r| r.domains.iter().cloned())
            .collect();
        assert!(
            loaded.iter().any(|d| d == "old.example.com"),
            "the generation on disk parsed to nothing: {loaded:?}"
        );
        assert!(
            !loaded.iter().any(|d| d == "new.example.com"),
            "a generation this run refused to publish loaded anyway: {loaded:?}"
        );
        let raw = kept_for_reader(&side, url)
            .expect("a cache with its generation on disk answered a reader with nothing");
        assert_eq!(
            raw, standing,
            "the copy is not the pointer it was copied from"
        );
        // Which is a generation the rest of the load accepts on its own terms: the digest is recomputed from
        // the bytes on disk, so a copy naming a retired or an edited body loads as a failure, not as rules.
        let m: Meta = serde_json::from_slice(&raw).unwrap();
        let on = std::fs::read(gen(&old)).unwrap();
        en(|| verify(&on, &m)).unwrap();
        let parsed = en(|| parse(&on)).unwrap();
        assert!(
            parsed
                .rows
                .iter()
                .any(|r| r.domains.iter().any(|d| d == "old.example.com")),
            "the copy named a generation that parses to nothing: {:?}",
            parsed.rows
        );
        // A copy this feed cannot vouch for is no answer, and neither is the absence of one.
        for gone in [
            Vec::new(),
            serde_json::to_vec(&Meta {
                url: "https://other.example/list.json".to_owned(),
                sha256: "ff".repeat(64),
                ..Default::default()
            })
            .unwrap(),
            b"not json at all".to_vec(),
        ] {
            if gone.is_empty() {
                std::fs::remove_file(&kept).unwrap();
            } else {
                std::fs::write(&kept, &gone).unwrap();
            }
            assert_eq!(
                kept_for_reader(&side, url),
                None,
                "a reader fell back to a copy this feed cannot claim"
            );
            let e = en(|| load_at(&side, url)).unwrap_err();
            assert!(e.to_string().contains("unreadable"), "{e}");
        }
        // A pointer that stands and cannot be read is still the authority: the copy beside it describes a
        // generation the standing pointer may already have retired, so the reader is told the cache is
        // unreadable rather than handed a stale list.
        std::fs::write(&kept, &standing).unwrap();
        std::fs::write(&side, vec![b'x'; MAX_META_BYTES as usize + 1]).unwrap();
        assert_eq!(
            kept_for_reader(&side, url),
            None,
            "a pointer this pass could not read was answered from its copy"
        );
        let e = en(|| load_at(&side, url)).unwrap_err();
        assert!(e.to_string().contains("unreadable"), "{e}");
        // Put a readable pointer back and the same call answers again: the refusal above belongs to the
        // pointer this pass could not read, not to the directory it sits in.
        std::fs::write(&side, &standing).unwrap();
        let (back, _) = en(|| load_at(&side, url))
            .expect("a readable pointer with its body on disk read as a dead subscription");
        assert_eq!(
            back.sha256,
            crate::win::sha256_hex(&old).unwrap(),
            "{back:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The failure receipt `pcdn-guard feed` prints asks [`load`], not [`read_meta`], whether the cache still
    /// reads — and the two differ on exactly the state that makes the difference worth a test: a pointer that
    /// parses with no loadable generation behind it. Reporting that as a cache that reads tells an operator a
    /// restart has rules when it has a sidecar.
    #[test]
    fn a_pointer_that_parses_with_no_loadable_body_behind_it_is_not_a_cache_that_reads() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-bodygone-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://body.example/list.json";
        let stem = stem(url).unwrap();
        let side = dir.join(format!("{stem}{POINTER_MARK}"));
        let body = br#"{"domains":["body.example"]}"#.to_vec();
        let meta = Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(&body).unwrap(),
            ..Default::default()
        };
        let gen = dir.join(format!("{}.{}.feed", stem, &meta.sha256[..16]));
        let write = |p: &Path, b: &[u8]| std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"));
        en(|| publish(&side, &gen, &body, &meta, &write)).unwrap();
        assert!(
            meta_at(&side, url).is_some(),
            "the sidecar this run published does not answer"
        );
        en(|| load_at(&side, url))
            .expect("a published generation with its body on disk refused to load");
        // The body leaves and the pointer does not notice: only the loader asks the bytes it is going to
        // enforce anything about.
        std::fs::remove_file(&gen).unwrap();
        assert!(
            meta_at(&side, url).is_some(),
            "the sidecar stopped answering when the file it names did"
        );
        let e = en(|| load_at(&side, url)).unwrap_err();
        assert!(e.to_string().contains("body is unreadable"), "{e}");
        // An edited body is the same refusal with the file present: the recorded digest is the only thing
        // telling a fetched generation from a hand-picked one, and a receipt that stops at the sidecar cannot
        // see the difference.
        std::fs::write(&gen, br#"{"domains":["someone-elses.example"]}"#).unwrap();
        let e = en(|| load_at(&side, url)).unwrap_err();
        assert!(e.to_string().contains("digest"), "{e}");
        assert!(
            meta_at(&side, url).is_some(),
            "the sidecar answered differently once its body was edited"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The one listing failure no error announces: an entry that reads perfectly well and has a name this build
    /// cannot spell. A lossy conversion smooths it into a name that traces to no group, which is the listing a
    /// cleanup goes ahead with — so both listings ask for a name before they ask anything else of an entry, and
    /// a group whose listing had to skip one is left where it is.
    #[test]
    fn an_entry_this_build_cannot_name_is_an_incomplete_listing() {
        use std::os::windows::ffi::OsStringExt;
        let dir = std::env::temp_dir().join(format!("pcdn-guard-unname-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://pub.example/list.json?token=secret";
        let tail = crate::win::sha256_hex(url.as_bytes())
            .unwrap()
            .chars()
            .take(10)
            .collect::<String>();
        let stem = format!("pub.example-list.json-{tail}");
        let side = dir.join(format!("{stem}{POINTER_MARK}"));
        std::fs::write(&side, br#"{"url":"https://pub.example/list.json"}"#).unwrap();
        // A legacy pointer whose readable half carries a lone surrogate and whose digest tail survives it:
        // `to_str` refuses the name, NTFS keeps it as its own file beside the one this build can name, and a
        // lossy conversion hands back a stem that ends in a real tail. That is the entry that must not be
        // grouped: the sweep would take a lock out for a generation whose name it invented.
        let mut wide: Vec<u16> = "host".encode_utf16().collect();
        wide.push(0xDC00);
        wide.extend("-9f8e7d6c5b".encode_utf16());
        wide.extend(POINTER_MARK.encode_utf16());
        let odd = std::ffi::OsString::from_wide(&wide);
        let odd_path = dir.join(&odd);
        std::fs::write(
            &odd_path,
            br#"{"url":"https://pub.example/list.json","sha256":"abcd"}"#,
        )
        .unwrap();
        assert!(
            odd_path.file_name().and_then(|n| n.to_str()).is_none(),
            "the entry this test needs is spellable after all"
        );
        // The under-lock listing cannot rule the entry out of the group it is walking, so it vouches for
        // nothing: `None` leaves the whole group, including the pointer this pass could name, on disk.
        assert_eq!(
            group_in(&dir, &stem),
            None,
            "a listing over an unnamable entry was handed over as complete"
        );
        // The same answer from the discovery pass: the group in front of it is found, and the entry it could
        // not read is reported rather than assumed to be nothing.
        let (found, refused) = en(|| group_paths(url, &side));
        assert_eq!(found.as_slice(), std::slice::from_ref(&side));
        assert_eq!(
            refused.len(),
            1,
            "an entry that could not be named left the search looking complete: {refused:?}"
        );
        for line in &refused {
            assert!(
                !line.contains("secret"),
                "the refusal printed a token: {line}"
            );
            assert!(
                line.contains("could not be listed"),
                "{line} did not say what was missed"
            );
        }
        // The sweep groups by name as well, and an entry it cannot group is one it has to say it left.
        let (groups, notes) = en(|| listing(&dir));
        assert_eq!(
            notes.len(),
            1,
            "an unnamable entry was grouped away in silence: {notes:?}"
        );
        assert!(!notes[0].contains("secret"), "{notes:?}");
        assert_eq!(
            groups.len(),
            1,
            "an entry with no readable name joined a group: {groups:?}"
        );
        assert!(
            groups.iter().all(|(g, _)| g
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| !s.contains('\u{fffd}'))),
            "a generation was grouped under a name this build cannot read: {groups:?}"
        );
        assert!(
            odd_path.exists(),
            "an entry reported as ungrouped was filed into a group anyway"
        );
        // Take the unnamable entry out and the same directory answers as a complete search.
        std::fs::remove_file(&odd_path).unwrap();
        let (found, refused) = en(|| group_paths(url, &side));
        assert!(
            refused.is_empty(),
            "a readable directory was still reported blind: {refused:?}"
        );
        assert!(group_in(&dir, &stem).is_some());
        assert_eq!(found.as_slice(), std::slice::from_ref(&side));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pointer this run cannot read is not a pointer this run may treat as absent: it is still the file that
    /// says which generation the feed is living on. Continuing decides the retirement from nothing — a refresh of
    /// bytes identical to the body that pointer names writes over it, and the failed pointer write below removes
    /// it, taking a working cache apart in the middle of a refresh that only meant to repeat itself. An oversized
    /// sidecar stands in for the unreadable one because boundedness refuses for the same reason: bytes this build
    /// will not buffer are bytes it cannot act on.
    #[test]
    fn a_pointer_that_stands_and_cannot_be_read_leaves_the_refresh_unstarted() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-stale-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let old = br#"{"domains":["old.example.com"]}"#.to_vec();
        let body = dir.join(format!(
            "{}.{}.feed",
            stem,
            &crate::win::sha256_hex(&old).unwrap()[..16]
        ));
        std::fs::write(&body, &old).unwrap();
        let blind = vec![b'x'; MAX_META_BYTES as usize + 1];
        std::fs::write(&side, &blind).unwrap();
        let meta = Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(&old).unwrap(),
            ..Default::default()
        };
        let err = en(|| {
            publish(&side, &body, &old, &meta, &|p, _| {
                panic!(
                    "a refresh that could not read its pointer wrote {}",
                    p.file_name().unwrap().to_string_lossy()
                )
            })
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("still stands at its path and could not be read"),
            "{err}"
        );
        assert!(
            !err.contains("secret"),
            "the refusal printed its token: {err}"
        );
        assert_eq!(
            std::fs::read(&side).unwrap(),
            blind,
            "the refusal rewrote the pointer"
        );
        assert_eq!(
            std::fs::read(&body).unwrap(),
            old,
            "the refusal removed a body"
        );
        assert!(
            !kept.exists(),
            "the refusal parked a copy of bytes it never read"
        );
        // The other answer to "no bytes at this path" is the one that goes ahead: a cache that was never
        // published, or one a previous run already lost, has no unreadable authority to defer to.
        std::fs::remove_file(&side).unwrap();
        en(|| {
            publish(&side, &body, &old, &meta, &|p, b| {
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap();
        assert_eq!(
            std::fs::read(&side).unwrap(),
            serde_json::to_vec_pretty(&meta).unwrap()
        );
        assert_eq!(std::fs::read(&body).unwrap(), old);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The parked copy takes over the pointer's job where the pointer's path is empty, so it is asked under the
    /// same rule as the pointer: bytes this build will not buffer are bytes it cannot act on. [`kept_for`]
    /// answers `None` for a copy that cannot be read exactly as it does for a copy that describes another
    /// subscription, and only the second is a copy this refresh may retire — continuing on the first decides the
    /// retirement from nothing, which is how a run of bytes identical to the live generation writes over it and
    /// then removes what it wrote.
    #[test]
    fn a_copy_that_stands_and_cannot_be_read_leaves_the_refresh_unstarted() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-parkblind-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let digest = crate::win::sha256_hex(&live).unwrap();
        let body = dir.join(format!("{}.{}.feed", stem, &digest[..16]));
        std::fs::write(&body, &live).unwrap();
        let meta = Meta {
            url: url.to_owned(),
            sha256: digest.clone(),
            ..Default::default()
        };
        // The state the copy is asked in: nothing at the pointer's path.
        assert!(!side.exists());
        std::fs::write(&kept, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
        // Oversized, so the bounded read refuses while the file stands — the same refusal a foreign handle or a
        // denied ACL would raise, without a second process to coordinate with.
        let blind = vec![b'z'; MAX_META_BYTES as usize + 1];
        std::fs::write(&kept, &blind).unwrap();
        let err = en(|| {
            publish(&side, &body, &live, &meta, &|p, _| {
                panic!(
                    "a refresh that could not read the parked copy wrote {}",
                    p.file_name().unwrap().to_string_lossy()
                )
            })
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("still stands beside the pointer's path and could not be read"),
            "{err}"
        );
        assert!(
            !err.contains("secret"),
            "the refusal printed its token: {err}"
        );
        assert!(!err.contains("feed.meta.json"), "{err}");
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            blind,
            "the refusal rewrote the copy"
        );
        assert_eq!(
            std::fs::read(&body).unwrap(),
            live,
            "the refusal removed the generation it could not rule out"
        );
        assert!(!side.exists(), "the refusal published a pointer");
        // A readable copy that records somebody else's subscription is the other answer, and it is retired
        // rather than refused: those bytes cannot be this feed's pointer, whatever they are beside it.
        let other = Meta {
            url: "https://other.example/list.json".to_owned(),
            sha256: digest.clone(),
            ..Default::default()
        };
        std::fs::write(&kept, serde_json::to_vec_pretty(&other).unwrap()).unwrap();
        en(|| {
            publish(&side, &body, &live, &meta, &|p, b| {
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .expect("a copy of another subscription stopped a refresh");
        assert_eq!(
            std::fs::read(&side).unwrap(),
            serde_json::to_vec_pretty(&meta).unwrap()
        );
        assert_eq!(std::fs::read(&body).unwrap(), live);
        assert!(
            !kept.exists(),
            "a copy of another subscription outlived the publish that discarded it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The guard on the parked copy is not a probe to throw away: the bytes it reads are the only statement this
    /// run has about which generation the cache is living on. Reading them twice meant the answer could come
    /// back `None` between the two, and `None` for a copy that cannot be read is not the fact "no copy stands
    /// here" — retiring on it writes over the live generation and removes it when the pointer then refuses.
    #[test]
    fn a_copy_read_for_the_guard_is_the_one_the_refresh_retires_on() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-copyreuse-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let digest = crate::win::sha256_hex(&live).unwrap();
        let body = dir.join(format!("{}.{}.feed", stem, &digest[..16]));
        std::fs::write(&body, &live).unwrap();
        std::fs::write(
            &kept,
            serde_json::to_vec_pretty(&Meta {
                url: url.to_owned(),
                sha256: digest.clone(),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        assert!(!side.exists());
        let meta = Meta {
            url: url.to_owned(),
            sha256: digest,
            ..Default::default()
        };
        // A refresh of unchanged content whose pointer write is refused: the copy is the only thing naming the
        // body this run must not touch, and the write log shows whether it was consulted.
        let side_name = side.file_name().unwrap().to_string_lossy().into_owned();
        let asked = std::cell::RefCell::new(Vec::new());
        let err = en(|| {
            publish(&side, &body, &live, &meta, &|p, _| {
                asked
                    .borrow_mut()
                    .push(p.file_name().unwrap().to_string_lossy().into_owned());
                if p == side {
                    Err(anyhow::anyhow!("the pointer path is held elsewhere"))
                } else {
                    Ok(())
                }
            })
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("held elsewhere"), "{err}");
        let bodies: Vec<String> = asked
            .borrow()
            .iter()
            .filter(|n| n.as_str() != side_name)
            .cloned()
            .collect();
        assert!(
            bodies.is_empty(),
            "a refresh that read its copy still rewrote a body: {asked:?}"
        );
        assert_eq!(
            std::fs::read(&body).unwrap(),
            live,
            "the refused pointer write took the generation the copy names with it"
        );
        assert!(
            kept.exists(),
            "the copy that answered for this run was cleared without a pointer to replace"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every state of the one read a publication takes of its parked copy, on the paths themselves: an absent
    /// copy answers `None`, a copy that describes another subscription answers `None` and is discarded by the
    /// run that publishes, an unreadable copy, a path that will not describe itself, and a place held by
    /// something that is not a file are refusals, and a vacant place is the only answer that is not. No case
    /// reads the path twice, so none of them can disagree with itself.
    #[test]
    fn the_parked_copy_answers_a_publication_in_one_read() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-copyonce-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let url = "https://pub.example/list.json?token=secret";
        let bytes = serde_json::to_vec_pretty(&Meta {
            url: url.to_owned(),
            sha256: "a".repeat(64),
            ..Default::default()
        })
        .unwrap();
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        // Nothing stands at the copy's path.
        assert_eq!(en(|| kept_for_publication(&kept, url)).unwrap(), None);
        // A copy of this subscription answers with the very bytes on disk.
        std::fs::write(&kept, &bytes).unwrap();
        assert_eq!(
            en(|| kept_for_publication(&kept, url)).unwrap().as_deref(),
            Some(bytes.as_slice())
        );
        // A copy of somebody else is not this feed's pointer.
        assert_eq!(
            en(|| kept_for_publication(&kept, "https://other.example/list.json")).unwrap(),
            None
        );
        // Too big to buffer is too big to act on.
        std::fs::write(&kept, vec![b'w'; MAX_META_BYTES as usize + 1]).unwrap();
        let msg = en(|| kept_for_publication(&kept, url))
            .expect_err("an unreadable copy answered a publication")
            .to_string();
        assert!(
            msg.contains("still stands beside the pointer's path"),
            "{msg}"
        );
        assert!(
            !msg.contains("secret"),
            "the refusal printed the token: {msg}"
        );
        assert!(
            !msg.contains("feed.meta.json"),
            "the refusal printed the cache filename: {msg}"
        );
        // A place held by something that is not a file cannot hold the next run's parked pointer either.
        std::fs::remove_file(&kept).unwrap();
        std::fs::create_dir(&kept).unwrap();
        let msg = en(|| kept_for_publication(&kept, url))
            .expect_err("an occupied copy path answered a publication with nothing to park")
            .to_string();
        assert!(
            msg.contains("standing in the kept copy's place"),
            "the refusal for an occupied copy path did not name the obstruction: {msg}"
        );
        assert!(
            !msg.contains("secret"),
            "the refusal for an occupied copy path printed the token: {msg}"
        );
        assert!(
            !msg.contains("feed.meta.json"),
            "the refusal for an occupied copy path printed the cache filename: {msg}"
        );
        // A path that will not describe itself is the state a run may not answer for.
        let blind = dir.join(format!("x\0y{POINTER_MARK}{KEPT_MARK}"));
        assert!(
            matches!(blind.metadata(), Err(ref e) if e.kind() != std::io::ErrorKind::NotFound),
            "the shape this test needs is a probe the filesystem refused, and this one was answered"
        );
        let msg = en(|| kept_for_publication(&blind, url))
            .expect_err("a refused probe answered a publication")
            .to_string();
        assert!(msg.contains("could not be looked at"), "{msg}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An occupied copy name is refused by the publication that has nothing to park, not published into.
    ///
    /// With no pointer at its path this run insures nothing, so a directory at the copy name reads as free
    /// space — and the pointer this fetch writes makes the *next* refresh need that same name for its copy.
    /// `park_pointer` writes there, fails, and ends that run before the body is reached: one successful refresh
    /// followed by permanent failure, reported as a parking problem the operator cannot act on. Refusing the
    /// first fetch names the obstruction while it is the only thing wrong, and costs one fetch.
    #[test]
    fn a_directory_at_the_copy_path_refuses_the_first_publication() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-copyblock-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let bytes = br#"{"domains":["live.example.com"]}"#.to_vec();
        let body = dir.join(format!(
            "{}.{}.feed",
            stem,
            &crate::win::sha256_hex(&bytes).unwrap()[..16]
        ));
        let meta = Meta {
            url: url.to_owned(),
            sha256: crate::win::sha256_hex(&bytes).unwrap(),
            ..Default::default()
        };
        std::fs::create_dir(&kept).unwrap();
        assert!(
            !side.exists(),
            "an occupied copy name only blocks a run with no pointer standing"
        );
        let write = |p: &Path, b: &[u8]| -> anyhow::Result<()> {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            panic!(
                "a publication onto an occupied copy name wrote {n} ({} bytes)",
                b.len()
            );
        };
        let err = en(|| publish(&side, &body, &bytes, &meta, &write))
            .expect_err("a publication with nowhere to park its pointer's successor went on anyway")
            .to_string();
        assert!(
            err.contains("standing in the kept copy's place"),
            "the first publication did not name the obstruction: {err}"
        );
        assert!(
            !err.contains("secret"),
            "the refusal printed the token: {err}"
        );
        assert!(
            !err.contains("feed.meta.json"),
            "the refusal printed a cache filename: {err}"
        );
        assert!(
            !body.exists(),
            "a refused first publication published a body"
        );
        assert!(
            !side.exists(),
            "a refused first publication wrote a pointer"
        );
        assert!(
            kept.is_dir(),
            "a refused publication cleared the name it could not use"
        );
        // Free the name and the same two fetches go through: the refusal was about the obstruction, not the feed.
        std::fs::remove_dir(&kept).unwrap();
        let ok = |p: &Path, b: &[u8]| std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"));
        en(|| publish(&side, &body, &bytes, &meta, &ok))
            .expect("a cleared copy name still stopped the first publication");
        en(|| publish(&side, &body, &bytes, &meta, &ok))
            .expect("the refresh after a published pointer could not park its copy");
        assert_eq!(
            std::fs::read(&side).unwrap(),
            serde_json::to_vec_pretty(&meta).unwrap(),
            "the recovery refresh did not leave the pointer it published"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A group whose pointer is gone is not a group without a live generation: the copy a failed publication
    /// parked is what an offline restart loads, so the body it names has to be the one a cleanup reaches last.
    /// Ordered as a retired body it goes first, and a sweep that then meets a file it cannot delete leaves the
    /// copy pointing at nothing.
    #[test]
    fn a_copy_without_its_pointer_names_the_body_a_cleanup_leaves_last() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-coplane-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let retired = br#"{"domains":["retired.example.com"]}"#.to_vec();
        let named = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let (live_body, retired_body) = (named(&live), named(&retired));
        std::fs::write(&live_body, &live).unwrap();
        std::fs::write(&retired_body, &retired).unwrap();
        let sidecar = |bytes: &[u8]| {
            serde_json::to_vec_pretty(&Meta {
                url: url.to_owned(),
                sha256: crate::win::sha256_hex(bytes).unwrap(),
                ..Default::default()
            })
            .unwrap()
        };
        std::fs::write(&kept, sidecar(&live)).unwrap();
        let files = vec![
            retired_body.clone(),
            live_body.clone(),
            side.clone(),
            kept.clone(),
        ];
        // The pair, as every cleanup caller hands it: the copy is side file, ordered after the pair rather than
        // as a generation of its own.
        let (bodies, plan_live, _) = en(|| removal_plan(&pair_of(&files))).unwrap();
        assert_eq!(
            plan_live.as_deref(),
            Some(live_body.as_path()),
            "a copy beside an empty pointer path named no live body"
        );
        assert_eq!(bodies.as_slice(), std::slice::from_ref(&retired_body));
        assert_eq!(
            en(|| deletion_order(&files)).unwrap().as_slice(),
            &[
                retired_body.clone(),
                live_body.clone(),
                side.clone(),
                kept.clone()
            ],
            "a sweep with only a copy to trust retired the generation a restart would load"
        );
        // The pointer keeps the decision whenever it stands, even against a copy that says otherwise.
        std::fs::write(&side, sidecar(&retired)).unwrap();
        let (bodies, plan_live, _) = en(|| removal_plan(&pair_of(&files))).unwrap();
        assert_eq!(
            plan_live.as_deref(),
            Some(retired_body.as_path()),
            "a parked copy overruled the pointer that stands"
        );
        assert_eq!(bodies.as_slice(), std::slice::from_ref(&live_body));
        // A copy that stands and cannot be read is not the answer "nothing is live": ordering on that guess
        // retires a generation this pass never ruled out, so the group is left and reported.
        std::fs::remove_file(&side).unwrap();
        std::fs::write(&kept, vec![b'y'; MAX_META_BYTES as usize + 1]).unwrap();
        let err = en(|| deletion_order(&files)).expect_err("an unreadable copy ordered a group");
        assert!(err.to_string().contains("could not be read"), "{err}");
        assert!(
            !err.to_string().contains(url),
            "the refusal printed the URL: {err}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pointer's path can be held by something that is not a pointer: a directory a backup left, or one an
    /// older run made where a sidecar belongs. `is_pointer` knows the name, and the sweep cannot take the thing
    /// out — so reading an occupied path as "nothing stands here" starts a removal that ends with the live
    /// generation deleted, the directory still there, and the copy beside it naming the file that is gone.
    #[test]
    fn a_directory_in_the_pointers_place_leaves_the_group_whole() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-obstruct-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let retired = br#"{"domains":["retired.example.com"]}"#.to_vec();
        let named = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let sidecar = |bytes: &[u8]| {
            serde_json::to_vec_pretty(&Meta {
                url: url.to_owned(),
                sha256: crate::win::sha256_hex(bytes).unwrap(),
                ..Default::default()
            })
            .unwrap()
        };
        let (live_body, retired_body) = (named(&live), named(&retired));
        std::fs::write(&live_body, &live).unwrap();
        std::fs::write(&retired_body, &retired).unwrap();
        std::fs::write(&kept, sidecar(&live)).unwrap();
        std::fs::create_dir(&side).unwrap();
        let files = vec![
            retired_body.clone(),
            live_body.clone(),
            side.clone(),
            kept.clone(),
        ];
        let err =
            en(|| deletion_order(&files)).expect_err("a directory read as an empty pointer path");
        let msg = err.to_string();
        assert!(
            msg.contains("standing in the pointer's place"),
            "an occupied pointer path did not name the obstacle: {msg}"
        );
        assert!(
            !msg.contains("secret"),
            "the refusal printed the URL: {msg}"
        );
        assert!(
            !msg.contains("feed.meta.json"),
            "the refusal printed the cache filename: {msg}"
        );
        for p in [&live_body, &retired_body, &kept] {
            assert!(
                p.exists(),
                "a refused group lost {}",
                p.file_name().unwrap().to_string_lossy()
            );
        }
        assert!(side.is_dir(), "the obstacle moved");
        // With the directory out of the way the same group plans the way its copy says, which is the answer the
        // obstacle was hiding rather than the answer this refusal is willing to guess.
        std::fs::remove_dir(&side).unwrap();
        let (bodies, plan_live, _) = en(|| removal_plan(&pair_of(&files))).unwrap();
        assert_eq!(
            plan_live.as_deref(),
            Some(live_body.as_path()),
            "the copy stopped naming a live body once its path was free"
        );
        assert_eq!(bodies.as_slice(), std::slice::from_ref(&retired_body));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The copy is debris of its group, so it leaves a sweep by [`std::fs::remove_file`] — which a directory
    /// survives. A directory standing in its place is therefore not the answer "no copy stands here": answering
    /// that retires every body the group holds, including the generation an offline restart would load, and the
    /// removal then ends on the one thing it cannot remove. The obstacle is a reason to leave the group alone,
    /// the same way an occupied pointer path is.
    #[test]
    fn a_directory_in_the_kept_copys_place_leaves_the_group_whole() {
        let dir =
            std::env::temp_dir().join(format!("pcdn-guard-keptobstruct-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let retired = br#"{"domains":["retired.example.com"]}"#.to_vec();
        let named = |bytes: &[u8]| {
            dir.join(format!(
                "{}.{}.feed",
                stem,
                &crate::win::sha256_hex(bytes).unwrap()[..16]
            ))
        };
        let (live_body, retired_body) = (named(&live), named(&retired));
        std::fs::write(&live_body, &live).unwrap();
        std::fs::write(&retired_body, &retired).unwrap();
        std::fs::create_dir(&kept).unwrap();
        assert!(
            !side.exists(),
            "the copy only speaks beside an empty pointer path"
        );
        let files = vec![
            retired_body.clone(),
            live_body.clone(),
            side.clone(),
            kept.clone(),
        ];
        let err = en(|| deletion_order(&files)).expect_err("a directory read as an absent copy");
        let msg = err.to_string();
        assert!(
            msg.contains("standing in the kept copy's place"),
            "an occupied copy path did not name the obstacle: {msg}"
        );
        assert!(
            !msg.contains("secret"),
            "the refusal printed the URL: {msg}"
        );
        assert!(
            !msg.contains("feed.meta.json"),
            "the refusal printed the cache filename: {msg}"
        );
        for p in [&live_body, &retired_body] {
            assert!(
                p.exists(),
                "a refused group lost {}",
                p.file_name().unwrap().to_string_lossy()
            );
        }
        assert!(kept.is_dir(), "the obstacle moved");
        // A copy this build can read answers the same question the directory was hiding, and the group plans the
        // way it says: the retired body first, the live one last.
        std::fs::remove_dir(&kept).unwrap();
        std::fs::write(
            &kept,
            serde_json::to_vec_pretty(&Meta {
                url: url.to_owned(),
                sha256: crate::win::sha256_hex(&live).unwrap(),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
        let (bodies, plan_live, _) = en(|| removal_plan(&pair_of(&files))).unwrap();
        assert_eq!(
            plan_live.as_deref(),
            Some(live_body.as_path()),
            "the copy stopped naming a live body once its path was free"
        );
        assert_eq!(bodies.as_slice(), std::slice::from_ref(&retired_body));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The publication meets the same obstacle on the other side of the pair, and answers the same way: no
    /// pointer this build writes lands on a directory, so a refresh that went on would replace a generation,
    /// fail at the sidecar, remove the generation back off, and report a refresh that never started as one that
    /// nearly worked. The path is asked once, and only the filesystem's own absence lets the write begin.
    #[test]
    fn a_directory_in_the_pointers_place_leaves_the_refresh_unstarted() {
        let dir =
            std::env::temp_dir().join(format!("pcdn-guard-pubobstruct-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let digest = crate::win::sha256_hex(&live).unwrap();
        let body = dir.join(format!("{}.{}.feed", stem, &digest[..16]));
        std::fs::write(&body, &live).unwrap();
        std::fs::create_dir(&side).unwrap();
        let meta = Meta {
            url: url.to_owned(),
            sha256: digest,
            ..Default::default()
        };
        let err = en(|| {
            publish(&side, &body, &live, &meta, &|p, _| {
                panic!(
                    "a refresh that could not put its pointer down wrote {}",
                    p.file_name().unwrap().to_string_lossy()
                )
            })
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("standing in the pointer's place"),
            "an occupied pointer path did not name the obstacle: {err}"
        );
        assert!(
            !err.contains("secret"),
            "the refusal printed its token: {err}"
        );
        assert!(!err.contains("feed.meta.json"), "{err}");
        assert_eq!(
            std::fs::read(&body).unwrap(),
            live,
            "the refusal rewrote the generation under it"
        );
        assert!(side.is_dir(), "the obstacle moved");
        assert!(
            !kept.exists(),
            "the refusal parked a copy beside an obstacle it did not clear"
        );
        // Take the directory away and the very same run publishes, which is the point of the refusal: it was
        // about the path, never about the bytes.
        std::fs::remove_dir(&side).unwrap();
        en(|| {
            publish(&side, &body, &live, &meta, &|p, b| {
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .expect("an empty pointer path stopped a refresh that had nothing to insure");
        assert_eq!(
            std::fs::read(&side).unwrap(),
            serde_json::to_vec_pretty(&meta).unwrap()
        );
        assert_eq!(std::fs::read(&body).unwrap(), live);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A path can also refuse the question. A name carrying a character the filesystem will not accept stands
    /// in for the denied ACL and the volume that stopped answering, and it is the harder half of the pair: the
    /// pointer is in the listing, nothing about it can be read, and answering "nothing stands here" sends the
    /// sweep past the copy fallback and into the generation that copy names.
    #[test]
    fn a_pointer_path_that_will_not_describe_itself_leaves_the_group_whole() {
        let dir =
            std::env::temp_dir().join(format!("pcdn-guard-blankprobe-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("x\0y{POINTER_MARK}"));
        let live = br#"{"domains":["live.example.com"]}"#.to_vec();
        let body = dir.join(format!(
            "{}.{}.feed",
            stem,
            &crate::win::sha256_hex(&live).unwrap()[..16]
        ));
        std::fs::write(&body, &live).unwrap();
        assert!(
            matches!(side.metadata(), Err(ref e) if e.kind() != std::io::ErrorKind::NotFound),
            "the shape this test needs is a probe the filesystem refused, and this one was answered"
        );
        let files = vec![body.clone(), side.clone()];
        let err = en(|| deletion_order(&files))
            .expect_err("a refused probe read as an empty pointer path");
        let msg = err.to_string();
        assert!(msg.contains("could not be looked at"), "{msg}");
        assert!(
            !msg.contains("feed.meta.json"),
            "the refusal printed the cache filename: {msg}"
        );
        assert!(body.exists(), "an unanswerable probe let the live body go");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The one look a cleanup takes at a path, and the four answers it can bring back. Only the second Vacant
    /// is allowed to hand the group over to a parked copy: `Occupied` is a file this code cannot remove, and
    /// `Unsettled` may be standing over a generation nobody has named yet.
    #[test]
    fn one_look_at_a_path_answers_what_stands_there() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-standsat-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            matches!(stand_at(&dir.join("absent.feed.meta.json")), Stand::Vacant),
            "an empty path was not read as empty"
        );
        // A path under a file is the filesystem's own not-found, not a refusal to describe anything.
        std::fs::write(dir.join("holder.txt"), b"not a directory").unwrap();
        assert!(matches!(
            stand_at(&dir.join("holder.txt").join("deep.feed.meta.json")),
            Stand::Vacant
        ));
        let held = dir.join("a.feed.meta.json");
        std::fs::write(&held, b"{}").unwrap();
        assert!(
            matches!(stand_at(&held), Stand::Held),
            "a pointer file was not read as one"
        );
        let occupied = dir.join("b.feed.meta.json");
        std::fs::create_dir(&occupied).unwrap();
        assert!(
            matches!(stand_at(&occupied), Stand::Occupied),
            "a directory in a pointer's place read as a pointer"
        );
        let quiet = dir.join(format!("x\0y{POINTER_MARK}"));
        assert!(
            matches!(quiet.metadata(), Err(ref e) if e.kind() != std::io::ErrorKind::NotFound),
            "the shape this test needs is a probe the filesystem refused"
        );
        assert!(
            matches!(stand_at(&quiet), Stand::Unsettled),
            "a refused probe was answered as absence"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The pairing the engine's flag and a status line share, in one place so the two cannot drift: rows reach a
    /// list through the ids one load recorded, which is the only route that survives a publisher's own ids. A
    /// meta read back off a sidecar carries no ids, so it can claim nothing — and a status that paired rows by
    /// `merged` would report every cached list as unused, since a sidecar records a fetch rather than a verdict.
    #[test]
    fn a_list_is_only_in_effect_for_the_rows_that_came_from_it() {
        let row = |id: &str| Rule {
            id: id.to_owned(),
            family: "Subscribed".to_owned(),
            kind: Kind::VendorNet,
            exe: Vec::new(),
            path: Vec::new(),
            domains: vec!["one.example.com".to_owned()],
            tier: Tier::Observe,
            conf: Conf::Verified,
            weight: 1,
            note: String::new(),
        };
        let mine = row("feed-pub.example-1a2b3c4d5e");
        let theirs = row("publisher-own-id");
        let admitted: Vec<&Rule> = vec![&mine];
        let from_load = Meta {
            ids: vec![mine.id.clone()],
            ..Default::default()
        };
        let other_list = Meta {
            ids: vec![theirs.id.clone()],
            ..Default::default()
        };
        assert!(
            from_load.contributed(&admitted),
            "a merged row found no list"
        );
        assert_eq!(from_load.rows_from(&admitted).len(), 1);
        assert!(
            !other_list.contributed(&admitted),
            "a list contributed a row it did not carry"
        );
        // Every row refused by the table: the list is cached and unused, which is the claim a status line must
        // not turn into content still in force.
        let nothing: Vec<&Rule> = Vec::new();
        assert!(
            !from_load.contributed(&nothing),
            "a list whose rows all lost read as merged"
        );
        // The sidecar's own answer, before any load paired it with rows.
        let off_disk = Meta {
            url: "https://pub.example/list.json".to_owned(),
            ..Default::default()
        };
        assert!(
            !off_disk.contributed(&admitted),
            "a sidecar claimed rows a load never carried"
        );
    }

    /// The inventory and the targeted lookup are the two places that answer "what is cached" without loading it,
    /// so they have to use the pointer copy the same way [`load`] does: once, and only where the pointer's path
    /// is proven empty. A status that skipped the copy reports a machine enforcing names it cannot say where
    /// they came from.
    #[test]
    fn an_inventory_counts_a_pointer_copy_only_where_its_pointer_is_gone() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-invent-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let kept = PathBuf::from(format!("{}{KEPT_MARK}", side.display()));
        let url = "https://pub.example/list.json?token=secret";
        let other = "https://pub.example/alt.json";
        let sidecar = |u: &str| {
            serde_json::to_vec_pretty(&Meta {
                url: u.to_owned(),
                ..Default::default()
            })
            .unwrap()
        };
        std::fs::write(&side, sidecar(url)).unwrap();
        std::fs::write(&kept, sidecar(other)).unwrap();
        let urls =
            |dir: &Path| -> Vec<String> { inventory(dir).into_iter().map(|m| m.url).collect() };
        assert_eq!(
            urls(&dir),
            vec![url.to_owned()],
            "a standing pointer was inventoried twice for its own copy"
        );
        std::fs::remove_file(&side).unwrap();
        assert_eq!(
            urls(&dir),
            vec![other.to_owned()],
            "a generation a restart can load was missing from the inventory"
        );
        std::fs::write(&side, vec![b'z'; MAX_META_BYTES as usize + 1]).unwrap();
        assert!(
            urls(&dir).is_empty(),
            "a copy spoke for a pointer that still stands"
        );
        assert_eq!(
            meta_at(&side, other).map(|m| m.url),
            None,
            "a targeted lookup answered a copy over a standing pointer"
        );
        std::fs::remove_file(&side).unwrap();
        assert_eq!(
            meta_at(&side, other).map(|m| m.url),
            Some(other.to_owned()),
            "the targeted lookup never asked the copy"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The pointer names its body by a digest, and a digest is hex: `verify` compares it without regard to case,
    /// so a sidecar recording `0011…AABB` is a valid claim on the bytes in `…aabb….feed`, and on Windows one
    /// directory cannot hold both spellings anyway. A plan that rebuilt the name character for character and
    /// then compared it to the listing saw the live generation as a body nothing described, retired it first,
    /// and left the pointer standing over a file it had deleted.
    #[test]
    fn a_pointer_names_a_body_whatever_case_the_listing_holds_it_under() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-case-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        std::fs::write(
            &side,
            br#"{"sha256":"00112233AABBCCDDEEFF00112233AABBCCDDEEFF00112233AABBCCDDEEFF0011"}"#,
        )
        .unwrap();
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        let retired = dir.join(format!("{stem}.deadbeefdeadbeef.feed"));
        std::fs::write(&live, b"[]").unwrap();
        std::fs::write(&retired, b"[]").unwrap();
        let files = vec![live.clone(), retired.clone(), side.clone()];
        let (bodies, plan_live, _) = removal_plan(&files).unwrap();
        assert_eq!(
            plan_live.as_deref(),
            Some(live.as_path()),
            "a body spelled the other way was not recognized as the one the pointer names"
        );
        assert_eq!(
            bodies,
            vec![retired.clone()],
            "the live generation was listed as retired: {bodies:?}"
        );
        assert_eq!(
            deletion_order(&files).unwrap().as_slice(),
            &[retired.clone(), live.clone(), side.clone()],
            "a case difference reordered the group around the generation it holds"
        );
        let (gone, left) = en(|| drop_group(&files));
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(gone.len(), 3, "{gone:?}");
        assert!(
            !live.exists() && !side.exists() && !retired.exists(),
            "a group the plan described was left half removed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A sidecar is read to find out which body the group has to keep until last. An external handle can deny
    /// that read while leaving the file in the listing and describable by `metadata`, and the feed lock is a
    /// sentinel beside the file rather than the file itself, so the hold does not stop the pass from trying.
    /// A pointer that could not be read is not a pointer that names nothing: ordering the group as though it
    /// did deletes the live generation first, which is the pair this plan exists to keep together.
    #[test]
    fn a_sidecar_somebody_else_holds_stops_its_group_instead_of_emptying_it() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-heldside-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        std::fs::write(
            &side,
            br#"{"sha256":"00112233aabbccddeeff00112233aabbccddeeff00112233aabbccddeeff0011"}"#,
        )
        .unwrap();
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        std::fs::write(&live, b"[]").unwrap();
        let files = vec![live.clone(), side.clone()];
        let hold = crate::win::ReadHold::exclusive(&side).expect("the sidecar was not held");
        let err = en(|| deletion_order(&files)).expect_err("an unreadable pointer ordered a group");
        let why = err.to_string();
        assert!(
            !why.contains("pub.example") && !why.contains("feed.meta.json"),
            "the refusal printed the cache name: {why}"
        );
        let (gone, left) = en(|| drop_group(&files));
        assert!(
            gone.is_empty(),
            "a group whose live generation is unknown was receipted as removed: {gone:?}"
        );
        assert_eq!(
            left.len(),
            1,
            "one unreadable pointer is one line about the group, not one per file: {left:?}"
        );
        assert!(
            live.exists() && side.exists(),
            "a sweep ordered on a pointer it could not read deleted the generation it never saw"
        );
        drop(hold);
        // The same file once nobody is holding it: the group is describable again and goes whole.
        let (gone, left) = en(|| drop_group(&files));
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(gone.len(), 2, "{gone:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The probe that follows a refused sidecar read answers for the path, not for the group. Absence and a
    /// denied attribute query arrive as one failed call and mean opposite things — one leaves no generation to
    /// hold back, the other leaves a live body a plan built on "names nothing" deletes first — so the split is
    /// asserted on every answer the filesystem can give. ERROR_ACCESS_DENIED is the OS's own code for the one
    /// shape no handle in this process arranges for a file inside a listable directory: an exclusive hold on
    /// the sidecar still lets `metadata` describe it, which is the case the test above covers.
    #[test]
    fn only_the_filesystems_own_absence_clears_a_group() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-probe-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        std::fs::write(
            &side,
            br#"{"sha256":"00112233aabbccddeeff00112233aabbccddeeff00112233aabbccddeeff0011"}"#,
        )
        .unwrap();
        assert!(
            !no_pointer_stands(&std::fs::metadata(&side)),
            "a pointer the listing named and the read refused was planned as a group with no pointer"
        );
        let missing = std::fs::metadata(dir.join(format!("{stem}-9999999999.feed.meta.json")))
            .expect_err("nothing was written there");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{missing}");
        assert!(no_pointer_stands(&Err(missing)));
        let folder = std::fs::metadata(&dir);
        assert!(folder.as_ref().is_ok_and(|m| !m.is_file()));
        assert!(
            no_pointer_stands(&folder),
            "something that is not a pointer was treated as one"
        );
        let denied = std::io::Error::from_raw_os_error(5);
        assert_eq!(
            denied.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{denied}"
        );
        assert!(
            !no_pointer_stands(&Err(denied)),
            "a refused probe was taken for an absent sidecar"
        );
        // The two shapes a directory does yield, through the plan that consumes them.
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        std::fs::write(&live, b"[]").unwrap();
        let (bodies, planned_live, planned_side) =
            en(|| removal_plan(&[live.clone(), side.clone()])).unwrap();
        assert!(
            bodies.is_empty(),
            "the pointed body was planned as retired: {bodies:?}"
        );
        assert_eq!(planned_live.as_deref(), Some(live.as_path()));
        assert_eq!(planned_side.as_deref(), Some(side.as_path()));
        std::fs::remove_file(&side).unwrap();
        let (bodies, planned_live, planned_side) =
            en(|| removal_plan(std::slice::from_ref(&live))).unwrap();
        assert_eq!(
            bodies,
            vec![live.clone()],
            "a group with no pointer planned nothing"
        );
        assert!(
            planned_live.is_none() && planned_side.is_none(),
            "{planned_live:?} {planned_side:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A pass that stops mid-group leaves files standing for three different reasons, and a receipt that gives
    /// them one wording sends an operator looking for the wrong thing: told every survivor is the generation
    /// the pointer names, they hunt a second live list, and told the pointer itself was simply refused, they
    /// retry a removal the disk will refuse again.
    #[test]
    fn a_stopped_sweep_says_why_each_file_is_still_there() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-reasons-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        std::fs::write(
            &side,
            br#"{"sha256":"00112233aabbccddeeff00112233aabbccddeeff00112233aabbccddeeff0011"}"#,
        )
        .unwrap();
        let live = dir.join(format!("{stem}.00112233aabbccdd.feed"));
        let stuck = dir.join(format!("{stem}.7777777777777777.feed"));
        let later = dir.join(format!("{stem}.ffffffffffffffff.feed"));
        std::fs::write(&live, b"[]").unwrap();
        std::fs::write(&later, b"[]").unwrap();
        // A directory where a body belongs: the removal refuses, and the listing hands it over first.
        std::fs::create_dir(&stuck).unwrap();
        let files = vec![live.clone(), stuck.clone(), later.clone(), side.clone()];
        let (gone, left) = en(|| drop_group(&files));
        assert!(
            gone.is_empty(),
            "a refusal was receipted as removed: {gone:?}"
        );
        assert_eq!(
            left.len(),
            4,
            "one refusal plus the three files it holds back: {left:?}"
        );
        for phrase in [
            "earlier removal in the group failed",
            "pointer names it",
            "a body of its group is still on disk",
        ] {
            assert_eq!(
                left.iter().filter(|l| l.contains(phrase)).count(),
                1,
                "{phrase} said about the wrong number of files: {left:?}"
            );
        }
        assert!(
            left.iter().all(|l| l.contains("1a2b3c4d5e")),
            "a survivor lost the feed it belongs to: {left:?}"
        );
        assert!(
            live.exists() && side.exists() && later.exists() && stuck.exists(),
            "a stopped pass removed something it reported as held"
        );
        std::fs::remove_dir(&stuck).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// One subscription can own two groups: the name this build writes, and the name an older rule wrote before
    /// the query left the readable half. Both carry the same digest tail, which is the only thing the older
    /// name says about whose cache it holds — ten hex characters of `sha256(url)` are a mark, not a proof, so a
    /// neighbour whose sidecar records a different URL is left alone, and one this pass cannot read is left
    /// *and said*. Cleaning by the current name alone printed `cache dropped` over the legacy files still there.
    #[test]
    fn a_cleanup_by_url_finds_the_group_the_older_rule_wrote() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-legacy-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let url = "https://feeds.example.org/list.json?token=sekrit";
        let tail: String = crate::win::sha256_hex(url.as_bytes())
            .unwrap()
            .chars()
            .take(10)
            .collect();
        let (host, path) = https_origin(url).unwrap();
        let cur = dir.join(format!(
            "{}-{}.feed.meta.json",
            slug(&format!("{host}{}", cut_query(&path)), 40),
            tail
        ));
        // The pre-893f5fc rule: the same readable half built with the query still in it.
        let ours = dir.join(format!(
            "{}-{}.feed.meta.json",
            slug(&format!("{host}{path}"), 40),
            tail
        ));
        let theirs = dir.join(format!("other.example-list.json-{tail}.feed.meta.json"));
        let dark = dir.join(format!("broken.example-list.json-{tail}.feed.meta.json"));
        let foreign = dir.join("pub.example-0000000000.feed.meta.json");
        std::fs::write(&ours, format!(r#"{{"url":"{url}"}}"#)).unwrap();
        std::fs::write(
            &theirs,
            br#"{"url":"https://other.example.org/list.json?token=sekrit"}"#,
        )
        .unwrap();
        std::fs::write(&dark, b"{ not json").unwrap();
        std::fs::write(&foreign, format!(r#"{{"url":"{url}"}}"#)).unwrap();
        let (groups, refused) = en(|| group_paths(url, &cur));
        assert_eq!(
            groups,
            vec![cur.clone(), ours.clone()],
            "a cleanup by URL did not reach the group under the older name"
        );
        assert_eq!(
            refused.len(),
            1,
            "a neighbour was not left quietly: {refused:?}"
        );
        let why = &refused[0];
        assert!(why.contains("feed --forget --all"), "{why}");
        for leak in ["broken.example", "feed.meta.json", "sekrit", "token=sekrit"] {
            assert!(!why.contains(leak), "{leak} survived into {why}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A second listing under the hold is what makes the hold mean anything, so it has two answers: the whole
    /// group, or nothing. A directory this pass cannot read is the second answer, and an empty list is the
    /// first answer wearing the second's clothes.
    #[test]
    fn a_group_is_listed_whole_or_not_at_all() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-group-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-a1b2c3d4e5";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let body = dir.join(format!("{stem}.deadbeef00112233.feed"));
        let other = dir.join("zzz.example-9f8e7d6c5b.cafebabecafebabe.feed");
        for p in [&side, &body, &other] {
            std::fs::write(p, b"[]").unwrap();
        }
        let files = group_in(&dir, stem).unwrap();
        assert_eq!(files.len(), 2, "the group took a foreign body: {files:?}");
        assert_eq!(
            files.last().unwrap(),
            &side,
            "the pointer has to go last, or an interrupted sweep orphans a body"
        );
        // A pointer with no body beside it is still the group it names.
        std::fs::remove_file(&body).unwrap();
        assert_eq!(
            group_in(&dir, stem).unwrap().as_slice(),
            std::slice::from_ref(&side)
        );
        // Not a directory, so nothing about the group is knowable — and an empty answer here is a sweep that
        // reports a cache cleared it never opened.
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, b"not a directory").unwrap();
        assert_eq!(group_in(&notes, stem), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// One feed's stem can be the beginning of another's: a slug ends where the digest tail starts, and a
    /// legacy name carries dashes inside the readable half. A sweep that grouped by prefix would delete the
    /// neighbour's bodies under this feed's lock and receipt them as part of this feed's cleanup, so the group
    /// is decided by the whole stem.
    #[test]
    fn a_group_holds_one_feeds_files_and_no_other() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-exact-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let a = "pub.example-1a2b3c4d5e";
        let b = "pub.example-1a2b3c4d5e-0f1e2d3c4b";
        let names = [
            format!("{a}.feed.meta.json"),
            format!("{a}.deadbeef00112233.feed"),
            format!("{b}.feed.meta.json"),
            format!("{b}.cafebabe01020304.feed"),
            format!("{b}.feed.meta.json.pcdn-guard.lock"),
        ];
        for n in &names {
            std::fs::write(dir.join(n), b"[]").unwrap();
        }
        for stem in [a, b] {
            let g = group_in(&dir, stem).unwrap();
            assert_eq!(
                g.len(),
                2,
                "{stem} grouped a file of the neighbouring feed: {g:?}"
            );
            for p in &g {
                let n = p.file_name().unwrap().to_string_lossy().into_owned();
                assert!(n.starts_with(stem), "{n} is not {stem}'s file");
                assert_eq!(name_stem(&n).as_deref(), Some(stem), "{n} is not {stem}'s");
            }
            assert_eq!(
                g.last().unwrap(),
                &dir.join(format!("{stem}.feed.meta.json")),
                "the pointer goes last"
            );
        }
        // The same question the reconciliation after a failed drop asks, both ways round.
        assert!(holds_group(&dir, a));
        assert!(holds_group(&dir, b));
        assert!(
            !holds_group(&dir, "pub.example-5555aaaa33"),
            "a feed with nothing cached read as one with something left"
        );
        std::fs::remove_dir_all(&dir).ok();
        // A directory that is gone provably holds nothing.
        assert!(
            !holds_group(&dir, a),
            "an absent cache directory read as one with files in it"
        );
        // A path a file occupies is not a directory this layer read: on Windows it fails to list the same way,
        // and answering "empty" here turns a drop that deleted nothing into a reported success.
        std::fs::write(&dir, b"not a directory").unwrap();
        assert!(
            holds_group(&dir, a),
            "an unreadable path answered the reconciliation as an empty one"
        );
        std::fs::remove_file(&dir).ok();
    }

    /// A feed's cache can outlive the rule that named it: an older build wrote the readable half of the name
    /// from the host plus the path *with its query*, so such a group sits under a stem this build cannot
    /// reproduce. Asked by the current stem alone, the reconciliation after a failed drop answers "nothing
    /// left" for files that are on the disk, and the command prints the URL as dropped in the same run whose
    /// receipts say its content stayed. The digest tail is the half of the name that has not changed, so it
    /// is asked too — and a tail belongs to one feed, so a neighbour's legacy group cannot pin this one.
    #[test]
    fn a_legacy_group_counts_as_the_content_of_the_feed_it_belongs_to() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-tail-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let legacy = "priv.example_lists_p.json_token_abcd1234-1a2b3c4d5e";
        let side = dir.join(format!("{legacy}.feed.meta.json"));
        let body = dir.join(format!("{legacy}.ffeed00ffeed00ff.feed"));
        std::fs::write(&side, b"{}").unwrap();
        std::fs::write(&body, b"[]").unwrap();
        let current = "priv.example-1a2b3c4d5e";
        assert!(
            !holds_group(&dir, current),
            "the name this build writes found a group it did not write"
        );
        assert!(
            holds_tail(&dir, "1a2b3c4d5e"),
            "a feed's own legacy group read as nothing left on disk"
        );
        assert!(
            !holds_tail(&dir, "0f1e2d3c4b"),
            "another feed's tail was answered from these files"
        );
        // An orphaned body of the same list counts too: the reconciliation asks whether the feed still has
        // anything cached, not whether it still has a pointer.
        std::fs::remove_file(&side).unwrap();
        assert!(
            holds_tail(&dir, "1a2b3c4d5e"),
            "the body alone was excluded"
        );
        std::fs::remove_file(&body).unwrap();
        assert!(
            !holds_tail(&dir, "1a2b3c4d5e"),
            "a cleared feed was still reported as cached"
        );
        // A lock sidecar is not content: it ends in neither `.feed` nor `.feed.meta.json`.
        let lock = dir.join(format!("{legacy}.feed.meta.json.pcdn-guard.lock"));
        std::fs::write(&lock, b"").unwrap();
        assert!(
            !holds_tail(&dir, "1a2b3c4d5e"),
            "a hold file was receipted as cached content"
        );
        std::fs::remove_dir_all(&dir).ok();
        // The unreadable split is the same one [`holds_group`] makes: an absent directory provably holds
        // nothing, a path in its place does not answer the question.
        assert!(!holds_tail(&dir, "1a2b3c4d5e"));
        std::fs::write(&dir, b"not a directory").unwrap();
        assert!(
            holds_tail(&dir, "1a2b3c4d5e"),
            "an unreadable path answered the reconciliation as an empty one"
        );
        std::fs::remove_file(&dir).ok();
    }

    /// Reusing the generation already on disk is the only way the unchanged-content refresh avoids the one
    /// gap this layer cannot recover from on its own: `ReplaceFileW` removes the destination before the
    /// replacement lands, so a failure in that gap takes away the file the standing pointer names. The reuse
    /// is only sound while the named file really is these bytes.
    #[test]
    fn a_generation_is_reused_only_for_the_bytes_it_already_holds() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-live-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let body = dir.join("pub.example-1a2b3c4d5e.deadbeef00112233.feed");
        let other = dir.join("pub.example-1a2b3c4d5e.00112233aabbccdd.feed");
        std::fs::write(&body, b"[\"a\"]").unwrap();
        std::fs::write(&other, b"[\"a\"]").unwrap();
        let bytes = std::fs::read(&body).unwrap();
        assert!(
            body_is_live(&body, Some(&body), &bytes),
            "an unchanged refresh was sent to the writer anyway"
        );
        assert!(
            !body_is_live(&body, None, &bytes),
            "a body nothing points at read as the live one"
        );
        assert!(
            !body_is_live(&body, Some(&other), &bytes),
            "another generation was read as this one"
        );
        assert!(
            !body_is_live(&body, Some(&body), b"longer than the file on disk"),
            "bytes this fetch did not write were read as standing"
        );
        // The case the name alone cannot answer: a file at the digest's path with the digest's length and
        // somebody else's content. Adopting it publishes a generation every later read refuses.
        std::fs::write(&body, b"[\"z\"]").unwrap();
        assert!(
            !body_is_live(&body, Some(&body), &bytes),
            "a same-length edit beside this tool was read as the live generation"
        );
        std::fs::write(&body, &bytes).unwrap();
        assert!(
            body_is_live(&body, Some(&body), &bytes),
            "the file was put back and the name still did not match"
        );
        std::fs::remove_file(&body).unwrap();
        assert!(
            !body_is_live(&body, Some(&body), &bytes),
            "a pointer naming a missing file read as a live generation"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The restore is for the gap left by a failed move, not for a pointer that is still where it was. A
    /// sidecar this pass read can be replaced by another process before this one fails, and writing the older
    /// bytes back over it would retire a generation this run never saw.
    #[test]
    fn a_pointer_is_restored_only_where_the_failed_move_left_nothing() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-restore-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let write = |_p: &Path, _b: &[u8]| -> anyhow::Result<()> { Ok(()) };
        let side = dir.join("pub.example-1a2b3c4d5e.feed.meta.json");
        std::fs::write(&side, b"{\"read\":1}").unwrap();
        let raw = std::fs::read(&side).unwrap();
        assert!(
            matches!(
                restore_pointer(&side, Some(&raw), &|p, b| std::fs::write(p, b)
                    .map_err(|e| anyhow::anyhow!("{e}"))),
                Pointer::Standing
            ),
            "a standing pointer was reported as lost"
        );
        assert_eq!(
            std::fs::read(&side).unwrap(),
            raw,
            "a standing pointer was rewritten"
        );
        // The move took the file out and the replacement never landed: the bytes read under this hold go back.
        std::fs::write(&side, b"{\"other\":2}").unwrap();
        let newer = std::fs::read(&side).unwrap();
        std::fs::remove_file(&side).unwrap();
        assert!(
            matches!(
                restore_pointer(&side, Some(&newer), &|p, b| std::fs::write(p, b)
                    .map_err(|e| anyhow::anyhow!("{e}"))),
                Pointer::Standing
            ),
            "a restore that wrote was reported as refused"
        );
        assert_eq!(std::fs::read(&side).unwrap(), newer, "nothing came back");
        // Nothing was read under the hold, so nothing is invented.
        std::fs::remove_file(&side).unwrap();
        assert!(
            matches!(restore_pointer(&side, None, &write), Pointer::Lost),
            "a cache with no prior pointer was reported as holding one"
        );
        assert!(
            !side.exists(),
            "a pointer that was never read was written from nothing"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Publication is the one place a cache can end up naming a file that is not there, and the two writes it
    /// makes fail in opposite directions: a body that will not land leaves the standing pair alone, and a
    /// pointer that will not land has to give that pair back. The `replace` seam exists so both can be looked
    /// at rather than argued about — the sequence under test is the one production runs, path for path.
    #[test]
    fn a_refused_publication_leaves_the_pair_it_found() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-pub-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let gen = |digest: &str| dir.join(format!("{}.{}.feed", stem, &digest[..16]));
        let url = "https://pub.example/list.json";
        let old = b"[\"https://old.example\"]".to_vec();
        let old_digest = crate::win::sha256_hex(&old).unwrap();
        let old_body = gen(&old_digest);
        std::fs::write(&old_body, &old).unwrap();
        let prior = Meta {
            url: url.to_owned(),
            sha256: old_digest.clone(),
            ..Default::default()
        };
        let prior_raw = serde_json::to_vec_pretty(&prior).unwrap();
        std::fs::write(&side, &prior_raw).unwrap();
        let new = b"[\"https://new.example\"]".to_vec();
        let new_digest = crate::win::sha256_hex(&new).unwrap();
        let new_body = gen(&new_digest);
        let meta = Meta {
            url: url.to_owned(),
            sha256: new_digest.clone(),
            ..Default::default()
        };

        // The body write refuses. Nothing else is touched: the pointer still names the generation that is on
        // disk, and the half-written generation is not left in the directory.
        let err = en(|| {
            publish(&side, &new_body, &new, &meta, &|p, b| {
                if p == new_body {
                    return Err(anyhow::anyhow!("the body write refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("body write refused"), "{err}");
        assert_eq!(
            std::fs::read(&side).unwrap(),
            prior_raw,
            "the pointer moved"
        );
        assert_eq!(std::fs::read(&old_body).unwrap(), old, "the live body went");
        assert!(!new_body.exists(), "a refused body was left in the cache");

        // The pointer write takes the destination out and then fails, which is the gap the restore exists for.
        // Here the second attempt is refused too, and the run has two claims it must not make: that the write
        // alone failed, and that nothing is left to load. The copy parked before the move is the answer a reader
        // and the next refresh use, so the receipt names the file that is there instead of the cache that is not.
        let err = en(|| {
            publish(&side, &new_body, &new, &meta, &|p, b| {
                if p == side {
                    let _ = std::fs::remove_file(p);
                    return Err(anyhow::anyhow!("the move refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("the move refused"), "{err}");
        assert!(
            err.contains("a copy of it stands beside"),
            "a lost pointer did not say where its bytes still are: {err}"
        );
        assert!(
            !err.contains("no cached generation"),
            "a run that left a readable copy reported a cache nothing can load: {err}"
        );
        assert!(
            !err.contains("feed.meta.json"),
            "the receipt printed the cache filename: {err}"
        );
        assert!(!side.exists(), "the seam left a pointer behind");
        assert!(
            PathBuf::from(format!("{}{KEPT_MARK}", side.display())).exists(),
            "the receipt promised a copy of a pointer that is not on disk"
        );
        assert!(
            !new_body.exists(),
            "a body nothing points at stayed in the cache after its pointer was lost"
        );
        assert!(
            old_body.exists(),
            "the retired generation was removed for a failure of the new one"
        );

        // The same gap once, recovered: the restore is offered the same write and takes it, so the pointer the
        // feed was living on is back where it started and the failure needs no warning beside it.
        std::fs::write(&side, &prior_raw).unwrap();
        let err = en(|| {
            publish(&side, &new_body, &new, &meta, &|p, b| {
                if p == side && std::fs::remove_file(p).is_ok() {
                    return Err(anyhow::anyhow!("the move refused"));
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .unwrap_err()
        .to_string();
        assert!(
            !err.contains("put back"),
            "a restored pointer was reported as lost: {err}"
        );
        assert_eq!(
            std::fs::read(&side).unwrap(),
            prior_raw,
            "the pointer did not come back"
        );

        // A refresh to different content lands: the pointer names the new generation, the new bytes are on
        // disk, and the generation it replaced is the one that leaves.
        en(|| {
            publish(&side, &new_body, &new, &meta, &|p, b| {
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .expect("a clean publication failed");
        assert_eq!(std::fs::read(&new_body).unwrap(), new);
        assert!(
            !old_body.exists(),
            "the retired generation outlived its pointer"
        );
        let now: Meta = serde_json::from_slice(&std::fs::read(&side).unwrap()).unwrap();
        assert_eq!(now.sha256, new_digest, "the pointer names something else");

        // A refresh of unchanged content writes no body: the generation the standing pointer names is already
        // these bytes, and replacing it is the step that can leave the pointer over a hole.
        let body_writes = std::cell::RefCell::new(0usize);
        en(|| {
            publish(&side, &new_body, &new, &meta, &|p, b| {
                if p == new_body {
                    *body_writes.borrow_mut() += 1;
                }
                std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
            })
        })
        .expect("a refresh of unchanged content failed");
        assert_eq!(
            *body_writes.borrow(),
            0,
            "unchanged bytes were published by replacing the live body"
        );
        assert!(
            new_body.exists() && side.exists(),
            "a reuse removed the pair"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A sidecar records its digest in whatever spelling it was written in, and `verify` accepts that spelling,
    /// so the generation on disk and the name this run computes for the same bytes can differ in case alone.
    /// Publishing compared them as two paths, which turned the ordinary cases inside
    /// [`a_refused_publication_leaves_the_pair_it_found`] into their opposite: a refresh of unchanged content
    /// replaced a live body it did not need to touch and then removed it as the generation it retired, leaving
    /// a pointer to nothing, and a refused pointer write deleted the body that was the cache's only copy. The
    /// retirement still has to retire a genuinely older generation, so all three answers are asserted here.
    #[test]
    fn a_generation_is_retired_by_what_it_is_not_by_how_the_pointer_spells_it() {
        let dir = std::env::temp_dir().join(format!("pcdn-guard-pcase-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let stem = "pub.example-1a2b3c4d5e";
        let side = dir.join(format!("{stem}.feed.meta.json"));
        let gen = |digest: &str| dir.join(format!("{}.{}.feed", stem, &digest[..16]));
        let url = "https://pub.example/list.json";
        let old = b"[\"https://old.example\"]".to_vec();
        let new = b"[\"https://new.example\"]".to_vec();
        let upper = |b: &[u8]| crate::win::sha256_hex(b).unwrap().to_uppercase();
        let lower = |b: &[u8]| crate::win::sha256_hex(b).unwrap();
        let meta_of = |digest: &str| Meta {
            url: url.to_owned(),
            sha256: digest.to_owned(),
            ..Default::default()
        };
        // The pair as a hand-edited or older-build cache leaves it: the pointer names the uppercase digest and
        // the body beside it is spelled the same way, while this run's own name for those bytes is lowercase.
        let live = |bytes: &[u8]| {
            let digest = upper(bytes);
            let body = gen(&digest);
            std::fs::write(&body, bytes).unwrap();
            std::fs::write(&side, serde_json::to_vec_pretty(&meta_of(&digest)).unwrap()).unwrap();
            body
        };

        // Unchanged content: no body write, and the generation the pointer names stays on disk under the
        // spelling that pointer holds.
        let spelled = live(&new);
        let hits = std::cell::RefCell::new(Vec::new());
        en(|| {
            publish(
                &side,
                &gen(&lower(&new)),
                &new,
                &meta_of(&lower(&new)),
                &|p, b| {
                    hits.borrow_mut()
                        .push(p.file_name().unwrap().to_string_lossy().into_owned());
                    std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
                },
            )
        })
        .expect("a publication against a differently spelled pointer failed");
        assert!(
            hits.borrow().iter().all(|h| h.ends_with(".feed.meta.json")),
            "the live generation was rewritten to be published: {hits:?}"
        );
        assert_eq!(
            std::fs::read(&spelled).unwrap(),
            new,
            "the generation a refresh reused was retired with the pointer it stood under"
        );

        // A refused pointer write over that same pair: the body is what the feed has, and removing it because a
        // second spelling made it look like the new generation would leave the cache with neither.
        let spelled = live(&new);
        let err = en(|| {
            publish(
                &side,
                &gen(&lower(&new)),
                &new,
                &meta_of(&lower(&new)),
                &|p, b| {
                    if p == side {
                        let _ = std::fs::remove_file(p);
                        return Err(anyhow::anyhow!("the move refused"));
                    }
                    std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}"))
                },
            )
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("the move refused"), "{err}");
        assert!(
            std::fs::read(&spelled).unwrap() == new,
            "the only cached generation was deleted for a failure of its pointer"
        );
        assert!(!side.exists(), "the seam left a pointer behind");

        // And the case the comparison must not swallow: a genuinely older generation, recorded in another case,
        // still leaves once the pointer moves on to the new one.
        let retired = live(&old);
        en(|| {
            publish(
                &side,
                &gen(&lower(&new)),
                &new,
                &meta_of(&lower(&new)),
                &|p, b| std::fs::write(p, b).map_err(|e| anyhow::anyhow!("{e}")),
            )
        })
        .expect("a refresh over a legacy-spelled generation failed");
        assert!(
            !retired.exists(),
            "an uppercase-spelled generation outlived the pointer that named it"
        );
        assert_eq!(std::fs::read(gen(&lower(&new))).unwrap(), new);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Two of the three answers a restore can give are reachable only once the write itself is refused: the path
    /// is empty and stays empty, or the path cannot be looked at and so proves nothing about being empty. The
    /// second is the one a run must not turn into a claim about the cache. An attribute query denied on a file
    /// inside a listable directory is the production shape and no handle in this suite arranges it, so an
    /// unspellable name is used to reach the same arm of the same classifier, and what is asserted is what that
    /// arm declines to do.
    #[test]
    fn a_refused_restore_reports_what_the_path_ran_out_of_answers() {
        let dir =
            std::env::temp_dir().join(format!("pcdn-guard-restorearm-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let side = dir.join("pub.example-1a2b3c4d5e.feed.meta.json");
        let saved: &[u8] = br#"{"sha256":"prior"}"#;
        // The path is empty and the write is refused: the feed holds no cached generation now, which is the
        // sentence the caller owes the operator before they decide to refresh again.
        assert!(matches!(
            restore_pointer(&side, Some(saved), &|_, _| Err(anyhow::anyhow!(
                "the move refused"
            ))),
            Pointer::Lost
        ));
        assert!(!side.exists(), "a refused write left a pointer behind");
        // Nothing was read under the hold, so there is nothing to put back over an empty path either.
        let tried = std::cell::Cell::new(false);
        assert!(matches!(
            restore_pointer(&side, None, &|_, _| {
                tried.set(true);
                Ok(())
            }),
            Pointer::Lost
        ));
        assert!(
            !tried.get(),
            "a restore with no bytes saved still reached for the disk"
        );
        // A path that cannot be described is not an empty one, and no write answers for it.
        let blind = std::path::PathBuf::from(format!("{}\0gone", side.display()));
        let probe = std::fs::metadata(&blind);
        assert!(
            probe.is_err(),
            "the blinded path was describable: {probe:?}"
        );
        assert_ne!(
            probe.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::NotFound),
            "a path the filesystem calls absent does not exercise this arm"
        );
        let blind_wrote = std::cell::Cell::new(false);
        assert!(matches!(
            restore_pointer(&blind, Some(saved), &|_, _| {
                blind_wrote.set(true);
                Ok(())
            }),
            Pointer::Unseen
        ));
        assert!(
            !blind_wrote.get(),
            "an unknown path was written on the assumption that it was empty"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A rejected address is printed by the code that rejected it, and the shapes that reach that print are
    /// not the shapes the parser was written for: a mistyped scheme leaves `://` sitting inside what the
    /// splitter reads as a path, so the credential never lands where the masking step looks, and a quoted
    /// argument reaches `redact` untrimmed after validation trimmed its own copy.
    #[test]
    fn a_scheme_this_layer_did_not_accept_prints_no_credential() {
        for leak in [
            "ht!tps://tok:pw@feeds.example.org/list.json",
            "ht ps://tok:pw@feeds.example.org/list.json",
            "\"https://tok:pw@feeds.example.org/list.json\"",
            "https:/tok:pw@feeds.example.org/list.json",
            // A mistyped separator and a mistyped scheme at once: the string has no `://` to split on *and*
            // no scheme-shaped text in front of the first slash, so it fails both ways.
            "ht!tps:/tok:pw@feeds.example.org/list.json",
        ] {
            let shown = redact(leak);
            assert_eq!(shown, "***", "{leak} printed {shown}");
            let printed = shown_url(leak);
            assert_eq!(printed, "***", "{leak} printed {printed}");
            let why = en(|| https_origin(leak)).unwrap_err().to_string();
            assert!(!why.contains("tok"), "{leak} leaked into {why}");
            assert!(!why.contains("pw"), "{leak} leaked into {why}");
        }
        // A space around a sound address used to reach this print untrimmed, which is the shape a quoted
        // shell argument leaves behind. The credential is masked and the name survives, exactly as it does
        // without the padding — `https_origin` trimmed its own copy all along, so the two now agree.
        let padded = " https://tok:pw@feeds.example.org/list.json ";
        assert_eq!(
            redact(padded),
            "https://***@feeds.example.org/list.json",
            "a padded address lost the masking"
        );
        assert_eq!(shown_url(padded), "https://***@feeds.example.org/list.json");
        let why = en(|| https_origin(padded)).unwrap_err().to_string();
        assert!(!why.contains("pw"), "the rejection printed {why}");
        assert_eq!(
            redact("  https://feeds.example.org/list.json?token=abc  "),
            "https://feeds.example.org/list.json",
            "padding turned a printable address into an unprintable one"
        );
        // A scheme this layer does not accept is still printed as far as it can be trusted: what is refused
        // here is the typo in front of the address, not everything behind it.
        assert_eq!(
            redact("ht!tps://feeds.example.org/list.json?token=abc"),
            "ht!tps://feeds.example.org/list.json"
        );
        // The one-slash shape is refused for the same reason and printed just as far: the arm above turns on a
        // mistyped separator, not on the address behind it, and nothing credential-shaped in a path becomes
        // secret because a separator was written short.
        assert_eq!(
            redact("https:/feeds.example.org/list.json"),
            "https:/feeds.example.org/list.json"
        );
        assert_eq!(
            redact("https:/feeds.example.org/a?token=abc"),
            "https:/feeds.example.org/a",
            "a short separator stopped cutting the query"
        );
        // A path, which is what a bare argument usually is, has no scheme in front of anything: the new arm
        // must not fold it away.
        assert_eq!(
            redact("/srv/lists/feeds.example.org/list.json"),
            "/srv/lists/feeds.example.org/list.json"
        );
    }

    #[test]
    fn attribution_is_what_the_file_said_and_reads_both_languages() {
        assert_eq!(declared(None, None, None), "");
        assert_eq!(
            declared(Some("Project"), Some("someone"), Some("CC BY-SA 4.0")),
            "Project — someone — CC BY-SA 4.0"
        );
        assert_eq!(
            declared(Some("Project"), Some("  "), Some("Project")),
            "Project",
            "a declared name repeated as attribution is not two facts"
        );
        let long = "x".repeat(MAX_NOTE + 50);
        assert_eq!(declared(Some(&long), None, None).chars().count(), MAX_NOTE);
        // An undeclared feed is answered with the origin rather than a blank, in the asking language.
        let m = Meta {
            url: URL.to_owned(),
            ..Default::default()
        };
        assert_eq!(en(|| m.shown()), "subscribed from feeds.example.org");
        assert!(with_lang(Lang::Zh, || m.shown()).contains("feeds.example.org"));
        let m = Meta {
            url: URL.to_owned(),
            attribution: "Upstream list".into(),
            ..Default::default()
        };
        assert_eq!(en(|| m.shown()), "Upstream list");
    }

    #[test]
    fn a_cache_age_is_stated_in_the_unit_a_person_reads() {
        assert_eq!(en(|| human_age(0)), "just now");
        assert_eq!(en(|| human_age(59)), "just now");
        assert_eq!(en(|| human_age(60)), "1 min ago");
        assert_eq!(en(|| human_age(3599)), "59 min ago");
        assert_eq!(en(|| human_age(3600)), "1 hour ago");
        assert_eq!(en(|| human_age(2 * 3600)), "2 hours ago");
        assert_eq!(en(|| human_age(24 * 3600)), "1 day ago");
        assert_eq!(en(|| human_age(3 * 24 * 3600)), "3 days ago");
        assert!(with_lang(Lang::Zh, || human_age(90)).contains("分钟"));
        // A sidecar with no timestamp is undated, not ancient: it neither reads as fetched a moment ago
        // nor as stale, and it says so in both languages.
        let undated = Meta::default();
        assert_eq!(undated.age(), None);
        assert!(!undated.stale());
        assert_eq!(en(|| undated.shown_age()), "update time unknown");
        assert!(with_lang(Lang::Zh, || undated.shown_age()).contains("未知"));
        assert_eq!(
            en(|| Meta {
                fetched_at: now() - 120,
                ..Default::default()
            }
            .shown_age()),
            "updated 2 min ago"
        );
        let old = Meta {
            fetched_at: now() - STALE_AFTER - 1,
            ..Default::default()
        };
        assert!(old.stale());
        // A clock that ran backwards is not a reason to report a feed as a century old.
        let future = Meta {
            fetched_at: now() + 3600,
            ..Default::default()
        };
        assert_eq!(future.age(), Some(0));
        assert!(!future.stale());
    }
}
