//! The hosts-file sinkhole.
//!
//! Hosts is the only durable lever for a video client that runs PCDN *inside* its own process:
//! there is no helper to throttle, and the WFP app-id filter would cut the video with the
//! upload. It also survives a fake-IP VPN, which is exactly where `--domain` IP pinning fails —
//! the proxy hands out a fresh 198.18.x.x for every lookup, so pinning yesterday's answer blocks
//! nothing. The resolver reads hosts before DNS, so the sinkhole wins from behind TUN too.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Everything between these markers is regenerated wholesale; edits inside it are lost, and
/// lines outside it are preserved byte for byte, including a foreign line ending.
pub const BEGIN: &str = "# >>> pcdn-guard >>>";
pub const END: &str = "# <<< pcdn-guard <<<";

pub const SINK4: &str = "0.0.0.0";
pub const SINK6: &str = "::";

#[derive(Debug, Default)]
pub struct Report {
    /// Newly sinkholed endpoints.
    pub added: Vec<String>,
    /// Entries refused because they are not plain hostnames (a wildcard needs the DNS layer).
    pub refused: Vec<String>,
    /// Endpoints now in the region, including the ones already there.
    pub total: usize,
    pub backup: Option<PathBuf>,
}

pub fn path() -> Option<PathBuf> {
    let w = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)?;
    Some(w.join("System32").join("drivers").join("etc").join("hosts"))
}

/// A single hostname token: anything looser could smuggle a line into a file the whole
/// machine reads, which is a far better privilege-escalation target than any PCDN node.
pub fn valid(d: &str) -> bool {
    let d = d.trim();
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return false;
    }
    if d.starts_with('.') || d.ends_with('.') || d.contains("..") {
        return false;
    }
    d.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && d.to_ascii_lowercase() == d
}

/// A marker counts only when it owns its line: nothing in front of it but a line ending,
/// nothing behind it but blanks. A hosts comment that quotes `BEGIN` would otherwise open a
/// region whose `END` never arrives, and every recovery path treats "no END" as "truncate to
/// EOF" — so one pasted example line would cost the machine its unrelated mappings.
fn marker_at(text: &[u8], at: usize, marker: &[u8]) -> bool {
    if text.get(at..at + marker.len()) != Some(marker) {
        return false;
    }
    let line_start = at == 0 || matches!(text[at - 1], b'\n' | b'\r');
    let mut i = at + marker.len();
    while matches!(text.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    line_start && matches!(text.get(i), None | Some(b'\r') | Some(b'\n'))
}

fn find_marker(text: &[u8], marker: &str, from: usize) -> Option<usize> {
    let m = marker.as_bytes();
    (from..text.len()).find(|&i| marker_at(text, i, m))
}

/// Byte span of our region: from the BEGIN marker to the end of the END marker, or to EOF
/// when END is missing (a write interrupted halfway leaves exactly that).
fn locate(text: &[u8]) -> Option<(usize, usize)> {
    let start = find_marker(text, BEGIN, 0)?;
    let end = match find_marker(text, END, start + BEGIN.len()) {
        Some(at) => {
            let after = at + END.len();
            // Consume the marker's own line ending so repeated apply/remove leaves no stray.
            match text.get(after..after + 2) {
                Some([b'\r', b'\n']) => after + 2,
                Some([b'\n']) => after + 1,
                _ => after,
            }
        }
        None => text.len(),
    };
    Some((start, end))
}

/// The endpoints currently listed in our region, read back out of the file's bytes.
pub fn domains(text: &[u8]) -> Vec<String> {
    let Some((start, end)) = locate(text) else {
        return Vec::new();
    };
    let body = String::from_utf8_lossy(&text[start..end]).into_owned();
    let mut out: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            l.split([' ', '\t'])
                .next_back()
                .map(str::trim)
                .map(str::to_string)
        })
        .filter(|d| d != SINK4 && d != SINK6 && valid(d))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn render(domains: &[String]) -> Vec<u8> {
    let mut out = format!("{BEGIN}\r\n").into_bytes();
    // Measured on 19044 with the FlClash TUN up: a sinkholed name stops answering getaddrinfo
    // altogether rather than answering 0.0.0.0, which is the stronger outcome — the client
    // never dials a peer, and never retries DNS after a refused connect either.
    out.extend(b"# No peer resolves here: the client falls back to CDN delivery.\r\n");
    for d in domains {
        out.extend(format!("{SINK4}\t{d}\r\n{SINK6}\t{d}\r\n").into_bytes());
    }
    out.extend(format!("{END}\r\n").into_bytes());
    out
}

/// Splice `domains` into `text`, creating the region if it has none. Pure, so the round-trip
/// is testable without touching the real hosts file.
fn splice(text: &[u8], domains: &[String]) -> Vec<u8> {
    let (head, tail) = match locate(text) {
        Some((s, e)) => (&text[..s], &text[e..]),
        None => (text, &[][..]),
    };
    let mut out = head.to_vec();
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend(b"\r\n");
    }
    out.extend(render(domains));
    if !tail.is_empty() && !tail.starts_with(b"\n") && !out.ends_with(b"\n") {
        out.extend(b"\r\n");
    }
    out.extend(tail);
    out
}

/// Drop the region, leaving every other byte — comments, the localhost entries, foreign
/// line endings — exactly as it was.
fn strip(text: &[u8]) -> Option<Vec<u8>> {
    let (s, e) = locate(text)?;
    let mut out = text[..s].to_vec();
    out.extend(&text[e..]);
    Some(out)
}

/// Where the per-file edit lock lives: beside the file, in the same directory. Creating it needs
/// the same write access as editing hosts does, so the lock can never refuse an edit the operator
/// could otherwise make, and it never leaves state in a directory nobody thinks to clean.
fn edit_lock(file: &Path) -> anyhow::Result<crate::win::FileLock> {
    crate::win::FileLock::acquire(file, Duration::from_secs(5))
}

/// `File::create` truncates before it writes, so anything the operator saved between our read
/// and our write is not merged but gone. Windows offers no compare-and-swap for a plain file,
/// so this narrows the window from a whole command to two syscalls and refuses loudly when the
/// file moved inside it.
fn recheck(file: &Path, text: &[u8]) -> anyhow::Result<()> {
    let now = std::fs::read(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    if now == text {
        return Ok(());
    }
    anyhow::bail!(
        "{}: {}",
        file.display(),
        t!(
            "文件在我们读取后被其它程序改动，已放弃写入以免覆盖它；请重新执行命令",
            "changed after we read it, so nothing was written and the other edit survives; re-run the command"
        )
    )
}

fn write_once(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    f.sync_all()
}

/// Commit `bytes` only while the file still holds the `text` they were computed from.
fn commit(file: &Path, text: &[u8], bytes: &[u8]) -> anyhow::Result<()> {
    recheck(file, text)?;
    write_back(file, bytes)
}

/// Read-only is the stock ACL state of hosts: clear it, write, put it back.
///
/// Every exit path restores the bit and, when the write failed partway, the bytes we read
/// first. A run that strands hosts writable — or half-written — is a worse outcome on a
/// machine every name on it resolves through than the block that failed to land.
fn write_back(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let before = std::fs::read(path).ok();
    let readonly = std::fs::metadata(path)
        .map(|m| m.permissions().readonly())
        .unwrap_or(false);
    let set_bit = |on: bool| -> std::io::Result<()> {
        let mut p = std::fs::metadata(path)?.permissions();
        p.set_readonly(on);
        std::fs::set_permissions(path, p)
    };
    if readonly {
        set_bit(false).map_err(|e| {
            anyhow::anyhow!("{}: could not clear the read-only bit: {e}", path.display())
        })?;
    }
    if let Err(e) = write_once(path, bytes) {
        let restored = before
            .as_deref()
            .map(|b| write_once(path, b).is_ok())
            .unwrap_or(true);
        if readonly {
            let _ = set_bit(true);
        }
        // The group name stays in English both ways: that is what UAC and `net localgroup` show.
        let why = t!(
            "写入 hosts 需要 Administrators 组成员权限",
            "hosts needs the Administrators group"
        );
        let tail = if restored {
            t!("；文件已保持原样", "; the file was left as it was")
        } else {
            t!("；原内容未能还原，请用同目录的 .pcdn-guard.bak 备份恢复", "; its previous contents could NOT be restored, recover them from the .pcdn-guard.bak copy")
        };
        anyhow::bail!("{}: {e} — {why}{tail}", path.display());
    }
    if readonly {
        set_bit(true).map_err(|e| {
            anyhow::anyhow!(
                "{}: written, but the read-only bit could not be put back: {e}",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// `ipconfig /flushdns` so a name cached minutes ago stops resolving to the old answer.
/// Negative caching in the resolver is the reason a block can take a few seconds to bite.
pub fn flush_dns() {
    let _ = Command::new("ipconfig").arg("/flushdns").output();
}

/// A unit test must not flush the machine's resolver, so only the real file earns that call.
fn flush_if_system(file: &Path) {
    if path().map(|p| p == file).unwrap_or(false) {
        flush_dns();
    }
}

/// Merge endpoints into the region on disk. Idempotent: re-applying the same list rewrites
/// the same bytes.
pub fn apply(file: &Path, add: &[String]) -> anyhow::Result<Report> {
    let _lock = edit_lock(file)?;
    let text = std::fs::read(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let mut report = Report::default();
    let mut have = domains(&text);
    for d in add {
        let d = d.trim().to_ascii_lowercase();
        if !valid(&d) {
            if d.starts_with("*.") && valid(&d[2..]) {
                // A suffix needs the DNS layer; writing the apex alone would look like it worked.
                report
                    .refused
                    .push(format!("{d} (suffix: needs a DNS sinkhole)"));
            } else {
                report.refused.push(d);
            }
            continue;
        }
        if !have.contains(&d) {
            have.push(d.clone());
            report.added.push(d);
        }
    }
    have.sort();
    have.dedup();
    report.total = have.len();
    if report.added.is_empty() {
        if locate(&text).is_some() {
            let bak = backup_path(file);
            report.backup = bak.exists().then_some(bak);
        }
        return Ok(report);
    }
    report.backup = backup(file)?;
    commit(file, &text, &splice(&text, &have))?;
    flush_if_system(file);
    Ok(report)
}

fn backup_path(file: &Path) -> PathBuf {
    let mut name = file
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hosts".into());
    name.push_str(".pcdn-guard.bak");
    file.with_file_name(name)
}

/// Snapshot the file once, before the first modification, and never overwrite that copy.
fn backup(file: &Path) -> anyhow::Result<Option<PathBuf>> {
    let bak = backup_path(file);
    if bak.exists() {
        return Ok(Some(bak));
    }
    match std::fs::copy(file, &bak) {
        Ok(_) => Ok(Some(bak)),
        // A missing backup is not a reason to refuse a block the user asked for.
        Err(_) => Ok(None),
    }
}

/// Remove specific endpoints, keeping the rest of the region.
pub fn remove(file: &Path, drop: &[String]) -> anyhow::Result<usize> {
    let _lock = edit_lock(file)?;
    let text = std::fs::read(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let gone: Vec<String> = drop.iter().map(|d| d.trim().to_ascii_lowercase()).collect();
    let have = domains(&text);
    let keep: Vec<String> = have.iter().filter(|d| !gone.contains(d)).cloned().collect();
    let removed = gone.iter().filter(|d| have.contains(d)).count();
    if removed == 0 {
        return Ok(0);
    }
    let next = if keep.is_empty() {
        strip(&text).unwrap_or_else(|| text.clone())
    } else {
        splice(&text, &keep)
    };
    commit(file, &text, &next)?;
    flush_if_system(file);
    Ok(removed)
}

/// Take the whole region out. The backup is left in place for the operator to diff or restore.
pub fn clear(file: &Path) -> anyhow::Result<usize> {
    let _lock = edit_lock(file)?;
    let text = std::fs::read(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    let gone = domains(&text).len();
    if gone == 0 && locate(&text).is_none() {
        return Ok(0);
    }
    let next = strip(&text).unwrap_or_else(|| text.clone());
    commit(file, &text, &next)?;
    flush_if_system(file);
    Ok(gone)
}

/// Whether our marker region is present. A failed read is not "no region": the caller is about to
/// tell the operator that nothing was ever blocked here, and an access-denied or locked file would
/// make that claim sound like a fact.
pub fn is_ours(file: &Path) -> anyhow::Result<bool> {
    let text = std::fs::read(file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    Ok(locate(&text).is_some())
}

/// Same question for bytes already read, so a caller that lists the entries does not read twice.
pub fn is_ours_bytes(text: &[u8]) -> bool {
    locate(text).is_some()
}

#[cfg(test)]
mod tests {
    use super::{
        apply, clear, commit, domains, edit_lock, is_ours_bytes, locate, marker_at, remove, splice,
        strip, valid, BEGIN, END, SINK4,
    };
    use std::path::Path;

    /// One directory per test: they run in parallel and each one cleans up after itself, so a
    /// shared folder is a race that looks like a broken module.
    fn tmp(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("pcdn-guard-hosts-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.join("hosts")
    }

    fn cleanup(file: &Path) {
        if let Some(d) = file.parent() {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// The stock file: two comments, a localhost pair, CRLF. Nothing in it is ours to change.
    fn stock() -> Vec<u8> {
        b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n127.0.0.1\tlocalhost\r\n::1\t\tlocalhost\r\n"
            .to_vec()
    }

    #[test]
    fn apply_preserves_foreign_lines_and_is_idempotent() {
        let f = tmp("hosts");
        std::fs::write(&f, stock()).unwrap();
        let add = vec!["mcdn.bilivideo.cn".to_string(), "71edge.com".to_string()];
        let r = apply(&f, &add).unwrap();
        assert_eq!((r.added.len(), r.total), (2, 2));
        let once = std::fs::read(&f).unwrap();
        let r2 = apply(&f, &add).unwrap();
        assert_eq!(
            r2.added,
            Vec::<String>::new(),
            "re-applying claimed new work"
        );
        let twice = std::fs::read(&f).unwrap();
        assert_eq!(once, twice, "an idempotent apply changed the file");
        // The untouched head must still be byte-identical, CRLF and all.
        let text = String::from_utf8_lossy(&once).into_owned();
        assert!(text.starts_with("# Copyright (c) 1993-2009 Microsoft Corp.\r\n"));
        assert!(text.contains("127.0.0.1\tlocalhost\r\n"));
        assert_eq!(
            domains(&once),
            vec!["71edge.com".to_string(), "mcdn.bilivideo.cn".to_string()]
        );
        cleanup(&f);
    }

    #[test]
    fn clear_leaves_the_file_as_found() {
        let before = stock();
        let f = tmp("hosts2");
        std::fs::write(&f, before.clone()).unwrap();
        apply(&f, &["p2p.qq.com".to_string()]).unwrap();
        assert_eq!(clear(&f).unwrap(), 1);
        assert_eq!(
            std::fs::read(&f).unwrap(),
            before,
            "clear did not restore the file"
        );
        assert_eq!(clear(&f).unwrap(), 0, "a second clear found work again");
        cleanup(&f);
    }

    #[test]
    fn a_wildcard_refuses_rather_than_lies() {
        let f = tmp("hosts3");
        std::fs::write(&f, stock()).unwrap();
        let r = apply(&f, &["*.71edge.com".into(), "hcdn.video.qq.com".into()]).unwrap();
        assert_eq!(r.added, vec!["hcdn.video.qq.com".to_string()]);
        assert_eq!(
            r.refused.len(),
            1,
            "the wildcard was accepted: {:?}",
            r.refused
        );
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains("*.71edge"),
            "hosts would carry a bogus line: {text}"
        );
        cleanup(&f);
    }

    #[test]
    fn injection_and_junk_are_refused() {
        assert!(valid("mcdn.bilivideo.cn"));
        assert!(valid("71edge.com"));
        for bad in [
            "",
            "no dots",
            "evil 127.0.0.1 #",
            "*.71edge.com",
            "shout.COM",
            ".leading.com",
            "trailing.com.",
            "a..b.com",
            "x;calc.exe",
            "bad\n10.0.0.1 evil.com",
        ] {
            assert!(!valid(bad), "{bad:?} accepted");
        }
    }

    /// A truncated write leaves BEGIN with no END: recovery must not append a second region.
    #[test]
    fn a_half_written_region_is_reclaimed() {
        let mut text = stock();
        text.extend(BEGIN.as_bytes());
        text.extend(format!("\r\n{SINK4}\tbroken.com\r\n").into_bytes());
        let out = splice(&text, &["hcdn.video.qq.com".to_string()]);
        let s = String::from_utf8_lossy(&out).into_owned();
        assert_eq!(
            s.matches(BEGIN).count(),
            1,
            "two regions after recovery: {s}"
        );
        assert!(!s.contains("broken.com"), "the orphan survived: {s}");
        assert!(s.contains("hcdn.video.qq.com"));
        assert!(s.contains("localhost"));
    }

    #[test]
    fn strip_survives_a_missing_region() {
        let text = stock();
        assert_eq!(strip(&text), None);
        let with = splice(&text, &["a.com".to_string()]);
        let back = strip(&with).unwrap();
        assert_eq!(back, text);
        assert!(String::from_utf8_lossy(&with).contains(END));
    }

    #[test]
    fn remove_takes_one_entry_and_keeps_the_rest() {
        let f = tmp("hosts4");
        std::fs::write(&f, stock()).unwrap();
        apply(&f, &["a.com".to_string(), "b.com".to_string()]).unwrap();
        assert_eq!(remove(&f, &["a.com".to_string()]).unwrap(), 1);
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec!["b.com".to_string()]
        );
        assert_eq!(remove(&f, &["a.com".to_string()]).unwrap(), 0);
        assert_eq!(remove(&f, &["b.com".to_string()]).unwrap(), 1);
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "last entry left the markers behind"
        );
        assert!(Path::new(&f).exists());
        cleanup(&f);
    }

    /// A hosts comment that quotes the BEGIN marker is prose, not a region. Before the markers
    /// had to own their line, `clear` read that quote as an unclosed region and deleted every
    /// mapping between it and EOF.
    #[test]
    fn a_quoted_marker_is_not_a_region() {
        let mut text = stock();
        text.extend(b"# our block lives between \"# >>> pcdn-guard >>>\" and its end marker\r\n");
        text.extend(b"# keep me\r\n10.0.0.1\tprinter.local\r\n");
        assert_eq!(locate(&text), None, "a comment opened a region");
        assert!(!is_ours_bytes(&text));
        assert_eq!(domains(&text), Vec::<String>::new());
        assert_eq!(strip(&text), None);
        let f = tmp("hosts-quote");
        std::fs::write(&f, &text).unwrap();
        assert_eq!(clear(&f).unwrap(), 0);
        assert_eq!(std::fs::read(&f).unwrap(), text, "clear ate the file");
        cleanup(&f);
    }

    /// An indented or trailing-junk marker is still not a marker; only an owned line is.
    #[test]
    fn a_marker_needs_its_own_line() {
        let m = BEGIN.as_bytes();
        let at = |prefix: &[u8], suffix: &[u8]| -> bool {
            let mut v = prefix.to_vec();
            v.extend(m);
            v.extend(suffix);
            marker_at(&v, prefix.len(), m)
        };
        assert!(at(b"", b""));
        assert!(at(b"", b"\r\n"));
        assert!(at(b"127.0.0.1\tlocalhost\r\n", b"\n"));
        assert!(at(b"", b"   \r\n"), "trailing blanks still own the line");
        assert!(!at(b"", b" tail\r\n"));
        assert!(!at(b"# quoted \"", b"\" and more\r\n"));
        assert!(!at(b"   ", b"\r\n"), "an indented marker is prose");
    }

    /// Hosts ships read-only. A run that leaves it writable is a hole the operator cannot see,
    /// so the bit has to come back on the success path too.
    #[test]
    fn the_read_only_bit_survives_an_edit() {
        let f = tmp("hosts-ro");
        std::fs::write(&f, stock()).unwrap();
        let ro = |on: bool| {
            let mut p = std::fs::metadata(&f).unwrap().permissions();
            p.set_readonly(on);
            std::fs::set_permissions(&f, p).unwrap();
        };
        ro(true);
        apply(&f, &["a.com".to_string()]).unwrap();
        assert!(
            std::fs::metadata(&f).unwrap().permissions().readonly(),
            "hosts was left writable"
        );
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec!["a.com".to_string()]
        );
        clear(&f).unwrap();
        assert!(std::fs::metadata(&f).unwrap().permissions().readonly());
        assert_eq!(std::fs::read(&f).unwrap(), stock());
        cleanup(&f);
    }

    /// Two commands, one file: the second must not be able to overwrite what the first wrote.
    #[test]
    fn a_foreign_edit_stops_the_commit() {
        let f = tmp("hosts-race");
        std::fs::write(&f, stock()).unwrap();
        let ours = std::fs::read(&f).unwrap();
        let mut theirs = stock();
        theirs.extend(b"10.0.0.9\tprinter.local\r\n");
        std::fs::write(&f, &theirs).unwrap();
        let err = commit(&f, &ours, &splice(&ours, &["a.com".to_string()])).unwrap_err();
        // The wording follows the panel language, so match the fact rather than the sentence.
        let msg = err.to_string();
        assert!(msg.contains("changed") || msg.contains("改动"), "{msg}");
        assert!(
            String::from_utf8_lossy(&std::fs::read(&f).unwrap()).contains("printer.local"),
            "the commit clobbered the other editor"
        );
        // The same edit is fine once it is made against the current bytes.
        assert!(commit(&f, &theirs, &splice(&theirs, &["a.com".to_string()])).is_ok());
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec!["a.com".to_string()]
        );
        assert!(String::from_utf8_lossy(&std::fs::read(&f).unwrap()).contains("printer.local"));
        cleanup(&f);
    }

    /// The lock is what makes the sequence above rare rather than merely unlucky.
    #[test]
    fn one_writer_at_a_time() {
        let f = tmp("hosts-lock");
        std::fs::write(&f, stock()).unwrap();
        let held = edit_lock(&f).unwrap();
        assert!(crate::win::FileLock::sidecar(&f).exists());
        let second = edit_lock(&f);
        assert!(second.is_err(), "two overlapping edits were allowed");
        drop(held);
        assert!(edit_lock(&f).is_ok(), "the lock outlived its holder");
        cleanup(&f);
    }

    /// A lock left behind by a killed run must not strand the file forever.
    #[test]
    fn a_dead_holders_lock_is_reclaimed() {
        let f = tmp("hosts-stale");
        std::fs::write(&f, stock()).unwrap();
        std::fs::write(crate::win::FileLock::sidecar(&f), "4294967295").unwrap();
        assert!(edit_lock(&f).is_ok(), "a phantom pid blocked the edit");
        cleanup(&f);
    }

    /// Our region is normally last, but an operator who appends after it must not lose the line.
    #[test]
    fn lines_after_the_region_survive() {
        let f = tmp("hosts-mid");
        let base = b"# head\r\n127.0.0.1\tlocalhost\r\n".to_vec();
        std::fs::write(&f, base.clone()).unwrap();
        apply(&f, &["a.com".to_string()]).unwrap();
        let mut with_tail = std::fs::read(&f).unwrap();
        with_tail.extend(b"10.0.0.9\tprinter.local\r\n");
        std::fs::write(&f, &with_tail).unwrap();
        assert_eq!(remove(&f, &["a.com".to_string()]).unwrap(), 1);
        let s = String::from_utf8_lossy(&std::fs::read(&f).unwrap()).into_owned();
        assert!(
            s.contains("printer.local"),
            "our edit ate the operator's line: {s}"
        );
        assert!(!s.contains(BEGIN), "an empty region was left behind: {s}");
        assert!(s.contains("localhost"));
        cleanup(&f);
    }
}
