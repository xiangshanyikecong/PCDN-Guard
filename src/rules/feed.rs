//! Remote subscription lists — a community rule/domain list fetched over https, kept in the user's
//! own cache directory, and merged over the built-ins only after it has been read in full and judged.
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
//! - `tier` is forced to `Observe` — a fetched row can identify a process and carry endpoints, it can
//!   never authorise a throttle, a datagram cut or a block. That stays the operator's decision, made
//!   locally in `rules`, and `mode: hard-block` does not reopen it.
//! - `conf` is forced to `Suspect` — the row's endpoints land in the quarantine, so they are visible
//!   in `status`, cuttable by name through `block --rules`, and only auto-sinkholed once
//!   `sinkhole_quarantine` is raised. A list cannot promote itself out of the quarantine by asserting
//!   `"conf": "verified"` in its own file.
//! - `weight` is capped at [`MAX_FEED_WEIGHT`], the highest weight a built-in row carries, so a remote
//!   name can never out-shout the evidence collected from this machine's own sockets.
//! - a row whose `id` already belongs to a built-in is dropped rather than merged, and counted: a
//!   network response must not be able to move a vendor family's endpoints into a row the guard trusts.
//!
//! Everything else is the ordinary failure story: https only, a size cap, a digest the operator can
//! pin, a bad body that leaves the previous cache standing, and a line in `status` saying where the
//! names came from and how old they are.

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
/// a new key would silently stop a subscription the operator set up and never touched again.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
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
            .unwrap_or_else(|_| self.url.clone());
        t!("订阅自 {host}", "subscribed from {host}")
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

/// Where a URL's body and sidecar are cached. The digest of the URL is part of both names so two
/// feeds on the same host (`…/a.json`, `…/b.json`, one host serving two branches) cannot collide into
/// one file that silently replaces the other.
pub fn cache_paths(url: &str) -> Option<(PathBuf, PathBuf)> {
    let dir = cache_dir()?;
    let (host, path) = https_origin(url).ok()?;
    let digest = crate::win::sha256_hex(url.as_bytes()).ok()?;
    let stem = format!("{}-{}", slug(&format!("{host}{path}"), 40), &digest[..10]);
    Some((
        dir.join(format!("{stem}.feed")),
        dir.join(format!("{stem}.feed.meta.json")),
    ))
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
    let Some(rest) = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("HTTPS://"))
    else {
        anyhow::bail!(t!(
            "订阅必须是 https:// 开头：{u}",
            "a feed has to be an https:// URL, and this is not one: {u}"
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{u}",
            "the feed URL names no host: {u}"
        ));
    }
    if authority.contains('@') {
        anyhow::bail!(t!(
            "订阅地址不能带用户名密码：那会写进命令行和缓存文件名",
            "a feed URL cannot carry credentials: they would land in a command line and a cache name"
        ));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            let ok = !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().map(|v| v != 0).unwrap_or(false);
            if !ok {
                anyhow::bail!(t!(
                    "订阅地址的端口无效：{authority}",
                    "the feed URL has a bad port: {authority}"
                ));
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    if host.is_empty() {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{u}",
            "the feed URL names no host: {u}"
        ));
    }
    if port.is_some() && !host.contains('.') {
        anyhow::bail!(t!(
            "订阅地址没有主机名：{u}",
            "the feed URL names no host: {u}"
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
    let mut out = if trimmed.starts_with('[') || trimmed.starts_with('{') {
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
    tame(&mut out.rows, &ids, &mut out.shadowed, out.format);
    if out.rows.is_empty() {
        let (d, s, k) = (out.delivery, out.syntax, out.shadowed);
        anyhow::bail!(t!(
            "订阅清单里没有可用的规则（分发域名 {d} 条、格式不符 {s} 条已忽略，与内置同名的 {k} 条未覆盖）",
            "the feed yielded no usable rule ({d} delivery names and {s} malformed ones skipped, {k} shadowed by a built-in)"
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
            if kept.len() >= MAX_DOMAINS {
                self.over_cap += 1;
                continue;
            }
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
            if let Some(rest) = l.strip_prefix(addr) {
                l = rest.trim_start();
                break;
            }
        }
    }
    // Everything after the first separator is a note, not part of the hostname:
    // `0.0.0.0 example.com   # the vendor's own comment`.
    l.split([' ', '\t']).next().unwrap_or(l).trim()
}

/// A stable, collision-free id for a feed's own row, from the origin it was fetched from. Both the
/// host and the path take part: one repository serving `list-a.txt` and `list-b.txt` would otherwise
/// hand two feeds the same id, and the second would be dropped as a duplicate of the first.
fn feed_id(url: &str) -> String {
    let name = match https_origin(url) {
        Ok((host, path)) => format!("{host}{path}"),
        Err(_) => url.to_owned(),
    };
    format!("feed-{}", slug(&name, 48))
}

/// Apply the authority caps. Returns the rows that survived; `shadowed` counts the ones that did not.
///
/// `format` decides what an unnamed row means. A row from a publisher's own `rules` array with no id
/// names nothing anybody can override or release, so it goes. The single row a bare name list produces
/// is unnamed *by design* — [`adopt`] gives it the origin's id afterwards — so it stays.
fn tame(rows: &mut Vec<Rule>, builtin_ids: &[&str], shadowed: &mut usize, format: &str) {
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
    for r in rows.iter_mut() {
        r.tier = Tier::Observe;
        r.conf = Conf::Suspect;
        r.weight = r.weight.min(MAX_FEED_WEIGHT);
    }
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
    let (body, side) = cache_paths(url).ok_or_else(|| {
        anyhow::anyhow!(t!(
            "找不到 %LOCALAPPDATA%\\pcdn-guard，订阅没有可写的缓存位置",
            "cannot find %LOCALAPPDATA%\\pcdn-guard, so a subscription has nowhere to be cached"
        ))
    })?;
    let dir = body.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            t!(
                "订阅缓存目录建不出来",
                "the feed cache directory could not be created"
            )
        )
    })?;
    let part = body.with_extension("part");
    // The temp name is ours and the destination is only ever reached through `replace_atomic`, after
    // the body has been parsed: a fetch that fails leaves the last good list exactly where it was.
    let run = std::process::Command::new(&curl)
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
        .arg("--output")
        .arg(&part)
        .arg(url)
        .output();
    let out = match run {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            let _ = e;
            anyhow::bail!(t!(
                "订阅下载器启动失败：curl 退出码非零",
                "the downloader would not start"
            ));
        }
    };
    if !out.status.success() {
        let _ = std::fs::remove_file(&part);
        // curl writes to stderr in the console codepage, which is how a GBK host turns its own message
        // into mojibake. The exit code is the part that survives translation, so it leads.
        let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let why = crate::win::trunc(why.trim_start_matches("curl: "), 80);
        let code = out.status.code().unwrap_or(-1);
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
    let bytes = match std::fs::read(&part) {
        Ok(b) => b,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            anyhow::bail!(
                "{}: {e}",
                t!("订阅内容读不出来", "the fetched body could not be read")
            );
        }
    };
    let (meta, parsed) = match accept(url, &bytes, expect) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    // The body first, then the sidecar: a crash between the two leaves a cache that loads and simply
    // reports as never fetched, which is the honest reading. The reverse order would advertise a list
    // whose bytes never arrived.
    if let Err(e) = crate::win::replace_atomic(&body, &bytes).map_err(|e| anyhow::anyhow!("{e}")) {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    let json = serde_json::to_vec_pretty(&meta)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|j| crate::win::replace_atomic(&side, &j).map_err(|e| anyhow::anyhow!("{e}")));
    let _ = std::fs::remove_file(&part);
    json?;
    Ok((meta, parsed))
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
/// The sidecar is trusted for one thing only: which URL the body belongs to. Its digest is recomputed
/// rather than believed, because the file sits in a user-writable directory and an operator's editor is
/// not the only thing that can change it, and the size limit is re-applied because a body that arrives
/// truncated is a different list than the one that was approved.
fn verify(raw: &[u8], meta: &Meta) -> anyhow::Result<()> {
    sized(raw)?;
    let digest = crate::win::sha256_hex(raw)?;
    if !meta.sha256.is_empty() && !meta.sha256.eq_ignore_ascii_case(&digest) {
        anyhow::bail!(t!(
            "订阅缓存与记录里的指纹不一致，已跳过",
            "the cached feed no longer matches its recorded digest; skipped"
        ));
    }
    Ok(())
}

/// Read a cached feed: the body, re-parsed and re-capped, with the sidecar that describes it.
///
/// The digest is recomputed rather than trusted from the sidecar, because the file sits in a
/// user-writable directory and an operator's editor is not the only thing that can change it. A
/// mismatch is reported and the feed skipped; the built-ins are still the table underneath.
pub fn load(url: &str) -> anyhow::Result<(Meta, Parsed)> {
    let (body, side) = cache_paths(url)
        .ok_or_else(|| anyhow::anyhow!(t!("订阅缓存位置未知", "the feed has no cache location")))?;
    let raw = std::fs::read(&body).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            t!(
                "订阅缓存读不到（先跑一次 `pcdn-guard feed`）",
                "the feed cache is unreadable (run `pcdn-guard feed` once first)"
            )
        )
    })?;
    let sidecar = std::fs::read(&side).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            t!("订阅记录读不到", "the feed sidecar is unreadable")
        )
    })?;
    let meta: Meta = serde_json::from_slice(&sidecar)?;
    verify(&raw, &meta)?;
    let mut parsed = parse(&raw)?;
    // Re-named rather than trusted from the cache: the body is re-derived through the same policy, so
    // a cache written before a cap tightened cannot keep rows this build would refuse.
    adopt(&mut parsed, url)?;
    Ok((meta, parsed))
}

/// Load every subscribed feed for a run.
///
/// Failures are *reported*, not returned: a feed is convenience data, and the guard has to start and
/// keep enforcing the built-ins when a server is down, the network is gone, or a publisher shipped
/// broken JSON at 3 a.m. The caller gets the rows it can use plus one line per problem.
pub fn load_all(urls: &[String]) -> (Vec<Rule>, Vec<Meta>, Vec<String>) {
    let mut rows = Vec::new();
    let mut metas = Vec::new();
    let mut notes = Vec::new();
    for u in urls {
        // Judged before the cache is opened: `http://` in a config is a typo with a security answer,
        // and "the cache is unreadable" would send the operator looking in the wrong place.
        if let Err(e) = https_origin(u) {
            notes.push(t!(
                "订阅 {u} 未生效：{e}",
                "the feed {u} is not in effect: {e}"
            ));
            continue;
        }
        match load(u) {
            Ok((meta, parsed)) => {
                rows.extend(parsed.rows);
                metas.push(meta);
            }
            Err(e) => notes.push(t!(
                "订阅 {u} 未生效：{e}",
                "the feed {u} is not in effect: {e}"
            )),
        }
    }
    (rows, metas, notes)
}

/// Drop a cached feed and its sidecar.
pub fn forget(url: &str) -> anyhow::Result<()> {
    let (body, side) = cache_paths(url)
        .ok_or_else(|| anyhow::anyhow!(t!("订阅缓存位置未知", "the feed has no cache location")))?;
    let mut gone = false;
    for p in [&body, &side, &body.with_extension("part")] {
        match std::fs::remove_file(p) {
            Ok(()) => gone = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => anyhow::bail!("{}: {e}", p.display()),
        }
    }
    if !gone {
        anyhow::bail!(t!(
            "{url} 没有已缓存的订阅",
            "there is no cached feed for {url} to forget"
        ));
    }
    Ok(())
}

/// Every cached feed this install knows about, found by reading the sidecars rather than trusting the
/// config, so `feed --show` still answers after a URL has been removed from the file.
pub fn cached() -> Vec<Meta> {
    let Some(dir) = cache_dir() else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let named = p
            .file_name()
            .map(|n| n.to_string_lossy().ends_with(".feed.meta.json"))
            .unwrap_or(false);
        if !named {
            continue;
        }
        if let Ok(b) = std::fs::read(&p) {
            if let Ok(m) = serde_json::from_slice::<Meta>(&b) {
                out.push(m);
            }
        }
    }
    out.sort_by(|a, b| a.url.cmp(&b.url));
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
        // The row keeps the names it published, because that is all it is good for: matching and
        // attribution. Capping the authority did not cost the information.
        assert_eq!(r.domains, vec!["node.example.com"]);
        assert_eq!(r.exe, vec!["*"]);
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
        assert_eq!(r.id, "feed-feeds.example.org_pcdn_list.json");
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
        let mut p = parse(body.as_bytes()).unwrap();
        let e = en(|| adopt(&mut p, URL)).unwrap_err();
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
        // Nothing was cached by any of the calls above, so there is no feed to load yet.
        assert!(en(|| load(URL)).is_err());
    }

    #[test]
    fn a_tampered_cache_is_refused_before_a_single_name_is_read_from_it() {
        let body = br#"{"domains":["node.example.com"]}"#;
        let good = Meta {
            sha256: crate::win::sha256_hex(body).unwrap(),
            ..Default::default()
        };
        assert!(verify(body, &good).is_ok());
        // An empty recorded digest is a cache written by an older build: still loaded, still re-capped.
        assert!(verify(body, &Meta::default()).is_ok());
        assert!(en(|| verify(b"{\"domains\":[\"evil.example.com\"]}", &good)).is_err());
        assert!(en(|| verify(b"", &Meta::default())).is_err());
    }

    #[test]
    fn two_lists_on_one_host_do_not_share_a_cache_file() {
        let a = cache_paths("https://feeds.example.org/pcdn/list.json").unwrap();
        let b = cache_paths("https://feeds.example.org/pcdn/other.json").unwrap();
        let same = cache_paths("https://feeds.example.org/pcdn/list.json").unwrap();
        assert_ne!(a.0, b.0);
        assert_ne!(a.1, b.1);
        assert_eq!(a.0, same.0);
        assert!(a.0.to_string_lossy().ends_with(".feed"));
        assert!(a.1.to_string_lossy().ends_with(".feed.meta.json"));
        assert!(cache_dir().is_some());
        assert!(cache_paths("http://feeds.example.org/a.json").is_none());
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
