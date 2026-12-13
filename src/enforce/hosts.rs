//! The hosts-file sinkhole.
//!
//! Hosts is the only durable lever for a video client that runs PCDN *inside* its own process:
//! there is no helper to throttle, and the WFP app-id filter would cut the video with the
//! upload. It also survives a fake-IP VPN, which is exactly where `--domain` IP pinning fails —
//! the proxy hands out a fresh 198.18.x.x for every lookup, so pinning yesterday's answer blocks
//! nothing. The resolver reads hosts before DNS, so the sinkhole wins from behind TUN too.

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
    /// Entries refused, reason appended: a wildcard needs the DNS layer, and a delivery name must
    /// never be blackholed no matter which rule asked for it.
    pub refused: Vec<String>,
    /// Entries taken *out* of the region by this merge. A build that protects an apex has to undo the
    /// entry an older one wrote under it, or the refusal above is a statement about new writes only
    /// while the vendor's pictures stay broken on this machine.
    pub released: Vec<String>,
    /// Endpoints now in the region, including the ones already there.
    pub total: usize,
    pub backup: Option<PathBuf>,
    /// The endpoints are in the file and the resolver was flushed; the read-only bit hosts is
    /// normally kept under is still off. A separate, retryable condition — not a failed edit.
    pub readonly_pending: bool,
}

/// How a write to the file finished. Both variants are committed: they differ only in a file
/// attribute, so they must not differ in what the caller records. hosts is the durable lever for a
/// client that runs PCDN in its own process, and an edit reported as a failure is an edit the engine
/// forgets it made — it stops retrying, never releases the endpoint on `unblock-all`, and the machine
/// stays sinkholed behind a message saying nothing happened.
#[derive(Debug, PartialEq, Eq)]
pub enum Written {
    /// On disk, and the file is read-only again as it was found.
    Done,
    /// On disk, but the read-only bit refused to come back: the file is writable until it is fixed.
    BitPending,
}

pub fn path() -> Option<PathBuf> {
    let w = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)?;
    Some(w.join("System32").join("drivers").join("etc").join("hosts"))
}

/// The single key form for an endpoint: exactly what [`apply`] commits into the region, so a caller
/// that holds a domain between calls must store it through this function too. A rule spelling like
/// `Node.Example.com` compared against a hold kept under the writer's lowercased key misses, and
/// the miss reinstalls an entry "Restore all" had just taken out.
pub fn canonical(domain: &str) -> String {
    domain.trim().to_ascii_lowercase()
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

/// The names [`strip`] is about to take out, in the canonical form a caller stores a hold in.
///
/// This is deliberately looser than [`domains`], which answers only with endpoints this build would
/// agree to write. `clear` deletes the *whole* region, so a row an earlier build or an operator typed
/// between the markers goes away too, and a receipt that leaves it out is a name the caller never
/// holds back: the next window reinstalls the entry "Restore all" had just removed. Canonical, because
/// a hold compared against the writer's own spelling is a hold that misses.
fn region_names(text: &[u8]) -> Vec<String> {
    let Some((start, end)) = locate(text) else {
        return Vec::new();
    };
    let body = String::from_utf8_lossy(&text[start..end]).into_owned();
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // First token is the address; every token after it is a name this region carries, up to any
        // comment. The comment sign ends the row whether or not a space precedes it — resolverd trims
        // the name at the sign — so `0.0.0.0 node.example.com#legacy` blocks `node.example.com`.
        // Keeping the whole token would put a string nothing resolves in the hold, the row would read
        // as unreclaimed, and the next window would reinstall what "Restore all" just removed.
        for tok in line.split([' ', '\t']).skip(1) {
            if tok.is_empty() {
                continue;
            }
            let (name, commented) = match tok.split_once('#') {
                Some((n, _)) => (n, true),
                None => (tok, false),
            };
            if !name.is_empty() && name != SINK4 && name != SINK6 {
                out.push(canonical(name));
            }
            if commented {
                break;
            }
        }
    }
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

/// Whether the document is UTF-16, which is the one shape of hosts this tool must not edit.
///
/// The resolver reads hosts as single-byte text, so a UTF-16 file is already inert — and our region is
/// ASCII bytes, so a file we appended to stays inert while `apply` reports every name as blocked. A
/// marker search over UTF-16 finds nothing either, which is how the region ends up pasted inside what
/// the resolver sees as one long NUL-padded line. Refusing is honest; appending is a block that
/// silently does nothing, and the operator has no way to tell.
///
/// A BOM-less UTF-16LE document opens with a printable ASCII character and a NUL between the first two
/// of them, which is what `# ` looks like in that encoding; big-endian mirrors the NULs to the other
/// side of each character. A stock ANSI/UTF-8 hosts has no NUL anywhere in its preamble, so both
/// patterns are unambiguous whatever the first line says.
fn utf16(text: &[u8]) -> bool {
    if matches!(text, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..]) {
        return true;
    }
    matches!(text, [a, 0x00, b, 0x00, ..] if *a != 0 && *b != 0)
        || matches!(text, [0x00, a, 0x00, b, ..] if *a != 0 && *b != 0)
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
    crate::win::FileLock::try_acquire(file, Duration::from_secs(5)).map_err(|busy| {
        let msg = crate::win::FileLock::busy_text(file, &busy);
        match busy {
            // A writer that is still working: its lock goes away when it finishes, so the edit is
            // worth another window rather than a closed lever.
            crate::win::LockBusy::Reentrant | crate::win::LockBusy::Held(_) => {
                anyhow::Error::new(Conflict(msg))
            }
            // The sidecar itself could not be opened (an ACL on the directory, a gone path).
            // Marking that a conflict had `guard.rs` retry it as "temporary": every window burned
            // the full five-second deadline and logged the same permanent failure forever, with
            // the lever never closed. Surfaced as a plain error so the caller closes it.
            crate::win::LockBusy::Io(_) => anyhow::anyhow!(msg),
        }
    })
}

/// `File::create` truncates before it writes, so anything the operator saved between our read and
/// our write is not merged but gone — and not loudly. Windows offers no compare-and-swap for a
/// plain file, so this narrows the window from a whole command to two syscalls and refuses when the
/// file moved inside it. (The swap itself cannot half-write the document: see [`crate::win::publish_staged`].)
fn recheck(file: &Path, text: &[u8]) -> anyhow::Result<()> {
    let now = std::fs::read(file).map_err(|e| read_err(file, e))?;
    if now == text {
        return Ok(());
    }
    anyhow::bail!(Conflict(format!(
        "{}: {}",
        file.display(),
        t!(
            "文件在我们读取后被其它程序改动，已放弃写入以免覆盖它；请重新执行命令",
            "changed after we read it, so nothing was written and the other edit survives; re-run the command"
        )
    )))
}

fn set_readonly_bit(path: &Path, on: bool) -> std::io::Result<()> {
    let mut p = std::fs::metadata(path)?.permissions();
    p.set_readonly(on);
    std::fs::set_permissions(path, p)
}

/// Put the read-only bit back and report whether it took.
///
/// Worth separating from the write: a refused `SetFileAttributesW` leaves the endpoints in the file,
/// so it is a condition the operator can retry rather than an edit that failed. Nothing is swallowed
/// silently — the caller turns `BitPending` into a message about a writable hosts file.
fn restore_bit(path: &Path) -> Written {
    match set_readonly_bit(path, true) {
        Ok(()) => Written::Done,
        Err(_) => Written::BitPending,
    }
}

/// Commit `bytes` only while the file still holds the `text` they were computed from.
///
/// The new document is staged *before* that look, not after it. Everything the write costs — create,
/// write, flush, fsync — used to sit inside the window an editor outside the sidecar could save into, so
/// the check was guarding a race of four syscalls with a read taken before all of them, and a slow disk
/// decided how long that race was. Revalidating as the last thing before the swap leaves only the swap.
/// Windows offers no compare-and-swap for a plain file, so this is a shorter race rather than no race —
/// which is why the refusal tells the operator to re-run instead of promising the merge is safe.
fn commit(file: &Path, text: &[u8], bytes: &[u8]) -> anyhow::Result<Written> {
    write_back_with(file, bytes, || recheck(file, text))
}

/// Put the whole `bytes` document at `path`, running `last_look` immediately before the swap.
///
/// Read-only is the stock ACL state of hosts: clear it, swap, put it back. Every exit path restores the
/// bit, and none of them can leave the bytes half-written: the write is a staged swap, so a refusal
/// means the document is still the one that was there. A run that strands hosts writable — or empty — is
/// a worse outcome on a machine every name on it resolves through than the block that failed to land.
///
/// Nothing here opens the live file for writing. `File::create` truncates first, so a full disk, a
/// process killed mid-write, or a reader that holds the file open would leave the machine's name file
/// empty or half-written; [`crate::win::stage_bytes`] parks the complete document beside the target and
/// fsyncs it, [`crate::win::publish_staged`] only then moves it in, carrying the target's DACL and
/// attributes onto the copy that lands (hosts is read by the resolver's service account through an ACL
/// the directory does not hand out). Anything that can fail, fails before the live path is reachable.
///
/// A bit that will not come back *after* a successful write is reported as `Written::BitPending`
/// instead of an error: the edit landed, and a caller that unwinds it as a failure forgets work the
/// machine is now living with. A publish that had to be finished by hand is the other half of the same
/// rule — its bytes are live and only the identity copy refused, so it returns a `Written` as well, with
/// the permission problem printed beside it rather than folded into a refusal.
fn write_back_with(
    path: &Path,
    bytes: &[u8],
    last_look: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<Written> {
    let before = std::fs::read(path).ok();
    let stage = match crate::win::stage_bytes(path, bytes) {
        Ok(s) => s,
        Err(e) => anyhow::bail!("{}: could not stage the new file: {e}", path.display()),
    };
    let readonly = std::fs::metadata(path)
        .map(|m| m.permissions().readonly())
        .unwrap_or(false);
    if readonly {
        if let Err(e) = set_readonly_bit(path, false) {
            let _ = std::fs::remove_file(&stage);
            return Err(anyhow::anyhow!(
                "{}: could not clear the read-only bit: {e}",
                path.display()
            ));
        }
    }
    if let Err(e) = last_look() {
        // Nothing has touched the live file, so the staged copy is the duplicate of an edit that simply
        // did not happen.
        let _ = std::fs::remove_file(&stage);
        // The bit was cleared for a swap that is not going to run, and a hosts left writable is a state
        // nobody asked for. The refusal keeps its own class — a conflict still reads as retryable
        // through the context chain — and a bit that will not come back is added to it, not swapped
        // for it. `BitPending` stays reserved for an edit whose bytes really landed.
        if readonly {
            if let Err(b) = set_readonly_bit(path, true) {
                let why = t!(
                    "只读位也没能恢复：文件现在可写（{b}）",
                    "the read-only bit did not come back either: the file is writable now ({b})"
                );
                return Err(e.context(why));
            }
        }
        return Err(e);
    }
    if let Err(fail) = crate::win::publish_staged(path, &stage) {
        let keep = fail.keep;
        let landed = fail.landed;
        let e = fail.err;
        if !keep {
            let _ = std::fs::remove_file(&stage);
        }
        // Nothing is re-written here: the staged swap either lands a complete document or leaves the
        // live file alone, so this only *confirms* that promise and says so honestly in the rare case
        // it does not hold. Reporting "left as it was" without checking would be the same lie the
        // truncating write told in reverse.
        let intact = before
            .as_deref()
            .map(|b| std::fs::read(path).map(|now| now == b).unwrap_or(false))
            .unwrap_or(true);
        let out = outcome(landed, keep, intact);
        // The edit is live and the identity copy is what failed: the block works, the ACL is the
        // exposure. An error here reads as "nothing changed", and a caller that believes it stops the
        // flush, drops the guard tracking, and leaves an entry the machine is already using.
        if out == Outcome::Live {
            return Ok(landed_report(path, &e, readonly));
        }
        // Asked while the file is still writable: the probe wants write access, and a read-only bit
        // put back first would answer it with the same denial an un-elevated run produces.
        let holder = held_just_now(&e) || holder_over_acl(path);
        let bit_back = if readonly {
            set_readonly_bit(path, true).is_ok()
        } else {
            true
        };
        // The group name stays in English both ways: that is what UAC and `net localgroup` show.
        let why = t!(
            "写入 hosts 需要 Administrators 组成员权限",
            "hosts needs the Administrators group"
        );
        // A backup is a *lead* only if it still says what the live file said before this edit: one left
        // by an earlier run is a different document. And the staging slot is only worth naming while
        // publication left it behind — the paths that kept nothing deleted it, and a message pointing
        // at a removed file sends the operator looking for a copy that is not there.
        let bak = backup_path(path);
        let backup = if before
            .as_deref()
            .is_some_and(|b| std::fs::read(&bak).map(|x| x == b).unwrap_or(false))
        {
            Backup::Matches
        } else {
            Backup::Unknown
        };
        let tail = failure_tail(out, keep.then_some(stage.as_path()), backup);
        // The two halves of the failed path get reported apart too: nothing landed, but a bit
        // that stays off is a second hole the operator has to close, not a detail of the first.
        let bit = if bit_back {
            String::new()
        } else {
            t!(
                "；只读位也未能恢复，hosts 现在可写",
                "; and the read-only bit did not come back either — hosts is writable now"
            )
        };
        let msg = format!("{}: {e} — {why}{tail}{bit}", path.display());
        return Err(if holder {
            // Somebody holds the file open: the cut is still the right one, only the moment is not.
            anyhow::Error::new(Conflict(msg))
        } else {
            anyhow::anyhow!(msg)
        });
    }
    if readonly {
        return Ok(restore_bit(path));
    }
    Ok(Written::Done)
}

/// Where a refused publish leaves the live file, which is the question every report below turns on.
///
/// The publish reports its own two facts and the caller adds a look at the bytes: `landed` means the
/// rename-back finished the job and only the identity copy failed, `keep` means the slot is the only
/// copy of either version that exists. Everything else is the case the staging was built for — the
/// target still holds what it held.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The new document is live; what is owed is a warning about its permissions.
    Live,
    /// Nothing happened, and the operator's file is exactly where it was.
    Untouched,
    /// The live path holds something other than the old bytes and the publish did not claim the
    /// replacement either, so nobody can say what is in it.
    Unconfirmed,
}

fn outcome(landed: bool, keep: bool, intact: bool) -> Outcome {
    if landed {
        Outcome::Live
    } else if keep || !intact {
        Outcome::Unconfirmed
    } else {
        Outcome::Untouched
    }
}

/// Whether the sidecar backup was matched against the bytes read before this edit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Backup {
    Matches,
    Unknown,
}

/// The tail a failed publish deserves. `Live` never reaches this: it is reported as a success with a
/// warning, not as a refusal with a description of a file nobody changed.
///
/// `Unconfirmed` is the case the operator cannot re-derive, so it names the copies that exist — the
/// ones that exist. `stage` is `Some` only while the staging slot survived: publication deletes it on
/// the paths that kept nothing, and pointing an operator at a removed file is a dead end. `backup`
/// says whether the `.pcdn-guard.bak` sidecar was matched against the bytes this run read *before* the
/// edit; a match is a verified *earlier* copy, never a safe restore, because an editor can have saved
/// a new mapping after that read and the live file is the one place we cannot check it from here.
fn failure_tail(out: Outcome, stage: Option<&Path>, backup: Backup) -> String {
    match out {
        Outcome::Untouched => t!("；文件未被改动", "; the live file was not touched"),
        Outcome::Unconfirmed => {
            let kept = match stage {
                Some(s) => {
                    let shown = s.display();
                    t!(
                        "；本次建议的内容留在 {shown}，请勿删除",
                        "; the bytes this run proposed are kept at {shown} — do not delete it"
                    )
                }
                None => t!(
                    "；本次建议的内容没有留下副本",
                    "; no copy of what this run proposed was kept"
                ),
            };
            match backup {
                Backup::Matches => t!(
                    "；原内容未能确认。同目录 .pcdn-guard.bak 与改动前读到的内容一致，是一份已核实的较早副本；但改动前读到之后 hosts 可能已被别的程序改写，先把它和现在的 hosts 比较再决定是否替换{kept}",
                    "; its previous contents could NOT be confirmed. The .pcdn-guard.bak copy in the same directory matches the bytes read before the edit, so it is a verified earlier copy — but another program can have written hosts since that read, so compare it against the file as it stands before replacing anything{kept}"
                ),
                Backup::Unknown => t!(
                    "；原内容未能确认，同目录 .pcdn-guard.bak 也未能核对为改动前的内容，不要直接拿它恢复；把现在的 hosts 与它逐行比较再决定要不要用{kept}",
                    "; its previous contents could NOT be confirmed, and the .pcdn-guard.bak copy in the same directory could not be matched to the bytes read before the edit, so do not restore over the live file with it; read the current hosts and compare the two{kept}"
                ),
            }
        }
        Outcome::Live => String::new(),
    }
}

/// What a caller gets for an edit whose bytes are live and whose permissions are not: a `Written`, and
/// a warning line beside it.
///
/// The same shape as a clean swap, because the swap *was* clean — only the identity copy after it
/// failed. Returning an error instead invites the caller to unwind or re-offer an effect the machine is
/// already living with, and a hosts edit that is not tracked is an entry nobody can lift.
fn landed_report(path: &Path, e: &std::io::Error, readonly: bool) -> Written {
    warn_identity(path, e);
    if readonly {
        restore_bit(path)
    } else {
        Written::Done
    }
}

/// A write that landed with the wrong permissions: loud, non-fatal, and separate from the refusal,
/// because the two need different answers from the operator.
fn warn_identity(file: &Path, e: &std::io::Error) {
    let p = file.display().to_string();
    eprintln!(
        "[hosts] {}",
        t!(
            "已写入，但没能把原文件的权限带到新文件（{e}）：{p} 现在用的是目录继承的 ACL，请检查 DNS Client 服务账户还能读它。",
            "the entries are in place, but the original file's permissions could not be carried onto it ({e}): {p} now holds the ACL inherited from its directory. Check that the DNS Client service account can still read it."
        )
    )
}

/// Whether a refused read or write says something about *who holds the file right now* rather than
/// about what this program is allowed to do to it.
///
/// Windows hands both the same `ErrorKind::PermissionDenied`-adjacent shape, so the code is the
/// only honest signal: 32 is ERROR_SHARING_VIOLATION (another program has it open) and 33 is
/// ERROR_LOCK_VIOLATION (a byte range is held). An access-denied from the ACL is neither, and no
/// amount of retrying an un-elevated run will make it one.
fn held_just_now(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32) | Some(33))
}

/// Whether a swap refused with `ERROR_ACCESS_DENIED` was really the ACL or a reader in front of it.
///
/// Moving a file over a path another handle has open is answered with the same code as an
/// un-elevated write, so the failed swap cannot tell them apart. A plain write-open can: the
/// resolver only grants write access that every live handle agrees to share, so a sharing
/// violation names a holder and an access denial names the missing membership. A write-open that
/// *succeeds* says nothing about the swap and is reported as permanent, which is the safe answer —
/// a retry of a truly un-elevated run fails the same way forever.
fn holder_over_acl(path: &Path) -> bool {
    let probe = std::fs::OpenOptions::new().write(true).open(path);
    matches!(probe.err().as_ref().map(held_just_now), Some(true))
}

/// A failed read of the file, keeping the distinction a caller needs: a momentary holder is worth
/// another window, a missing path or a refused ACL is the operator's to fix.
fn read_err(file: &Path, e: std::io::Error) -> anyhow::Error {
    let msg = format!("{}: {e}", file.display());
    if held_just_now(&e) {
        anyhow::Error::new(Conflict(msg))
    } else {
        anyhow::anyhow!(msg)
    }
}

/// A hosts edit refused by the file's state at this moment: another program saved over the bytes we
/// compared, or still holds it open. The same edit is worth attempting again from a fresh read, so
/// a caller marks it retryable instead of closing the lever for the run.
#[derive(Debug)]
pub struct Conflict(pub String);

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Conflict {}

/// The one thing an operator has to do about a write that landed but left hosts writable. Loud and
/// non-fatal: the block works, the exposure is the thing to fix, and both statements have to survive
/// being read next to a success line.
fn warn_bit_pending(file: &Path) {
    let p = file.display().to_string();
    eprintln!(
        "[hosts] {}",
        t!(
            "已写入，但只读位没能恢复：{p} 现在可写。请执行 `attrib +R` 重新加上（下一次黑洞写入也会补上）；黑洞本身已生效。",
            "the entries are in place, but the read-only bit did not come back: {p} is writable now. Run `attrib +R` on it (the next sinkhole write sets it again); the sinkhole itself is live."
        )
    )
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
    let text = std::fs::read(file).map_err(|e| read_err(file, e))?;
    if utf16(&text) {
        let name = file.display();
        anyhow::bail!(t!(
            "{name} 是 UTF-16 编码，本工具不改动它；请把 hosts 另存为 ANSI 或 UTF-8 后重试",
            "{name} is UTF-16, so this tool will not edit it; save hosts as ANSI or UTF-8 and re-run"
        ))
    }
    let mut report = Report::default();
    // The region as it stands, minus any name this build protects. Refusing to *add* a delivery domain
    // is not the same as leaving one that is already there: an older build, or a build with a shorter
    // protection list, wrote the line, and the pictures are still missing today because of it.
    let mut have: Vec<String> = Vec::new();
    for d in domains(&text) {
        if crate::rules::is_delivery(&d) {
            report.released.push(d);
        } else {
            have.push(d);
        }
    }
    // The strict reader above decides what this build is willing to write back out, and it is the wrong
    // instrument for the other half of the question: a row an earlier build left as
    // `0.0.0.0 img.qpic.cn # legacy` reads its last token as `old`, so `domains` never sees the name and
    // the entry keeps starving the vendor's pictures while the run reports that nothing needed releasing.
    // Release detection therefore uses the reader that follows a name through a comment.
    for d in region_names(&text) {
        if crate::rules::is_delivery(&d) && !report.released.contains(&d) {
            report.released.push(d);
        }
    }
    report.released.sort();
    report.released.dedup();
    for d in add {
        let d = canonical(d);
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
        // Checked here rather than in the caller because this is the one door: a rule that names
        // `img.qpic.cn`, an operator file that names it, and a future list that swallows it all
        // arrive through the same function. hosts is machine-wide, so the app the operator is
        // trying to keep working is the one that loses its pictures.
        if crate::rules::is_delivery(&d) {
            report
                .refused
                .push(format!("{d} (delivery domain: never sinkholed)"));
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
    if report.added.is_empty() && report.released.is_empty() {
        if locate(&text).is_some() {
            let bak = backup_path(file);
            report.backup = bak.exists().then_some(bak);
        }
        return Ok(report);
    }
    report.backup = backup(file)?;
    // Releasing the last entry in the region has to take the region's header out with it, the same way
    // `remove` does: a marker block that promises endpoints and holds none is what a later run reads as
    // "the tool's own section is empty, so it is safe to delete".
    let next = if have.is_empty() {
        strip(&text).unwrap_or_else(|| text.clone())
    } else {
        splice(&text, &have)
    };
    let wrote = commit(file, &text, &next)?;
    report.readonly_pending = wrote == Written::BitPending;
    flush_if_system(file);
    if report.readonly_pending {
        warn_bit_pending(file);
    }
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
    let text = std::fs::read(file).map_err(|e| read_err(file, e))?;
    let gone: Vec<String> = drop.iter().map(|d| canonical(d)).collect();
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
    // The removal is committed whatever the bit does, so the caller's count stays true.
    if commit(file, &text, &next)? == Written::BitPending {
        warn_bit_pending(file);
    }
    flush_if_system(file);
    Ok(removed)
}

/// Take the whole region out, and say which names came with it. The backup is left in place for the
/// operator to diff or restore.
///
/// The caller needs the names, not the count: an entry an earlier run wrote is in this region but in
/// no live `sunk` set, and a release that holds back only the names it knows about lets the next
/// window reinstall the ones it did not. The list is what the region actually carried, canonicalised
/// — see [`region_names`].
pub fn clear(file: &Path) -> anyhow::Result<Vec<String>> {
    let _lock = edit_lock(file)?;
    let text = std::fs::read(file).map_err(|e| read_err(file, e))?;
    let gone = region_names(&text);
    if gone.is_empty() && locate(&text).is_none() {
        return Ok(Vec::new());
    }
    let next = strip(&text).unwrap_or_else(|| text.clone());
    if commit(file, &text, &next)? == Written::BitPending {
        warn_bit_pending(file);
    }
    flush_if_system(file);
    Ok(gone)
}

/// Whether our marker region is present. A failed read is not "no region": the caller is about to
/// tell the operator that nothing was ever blocked here, and an access-denied or locked file would
/// make that claim sound like a fact.
pub fn is_ours(file: &Path) -> anyhow::Result<bool> {
    let text = std::fs::read(file).map_err(|e| read_err(file, e))?;
    Ok(locate(&text).is_some())
}

/// Same question for bytes already read, so a caller that lists the entries does not read twice.
pub fn is_ours_bytes(text: &[u8]) -> bool {
    locate(text).is_some()
}

#[cfg(test)]
mod tests {
    use super::{
        apply, canonical, clear, commit, domains, edit_lock, failure_tail, is_ours_bytes,
        landed_report, locate, marker_at, outcome, remove, restore_bit, splice, strip, utf16,
        valid, write_back_with, Backup, Conflict, Outcome, Written, BEGIN, END, SINK4,
    };
    use std::path::Path;

    /// The swap with nobody to answer to: a test of the staging, the bit, or the reporting has no
    /// snapshot to revalidate against, and `commit` is the only production caller that does.
    fn write_back(path: &Path, bytes: &[u8]) -> anyhow::Result<Written> {
        write_back_with(path, bytes, || Ok(()))
    }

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

    /// Take the read-only attribute off a test file so the directory beside it can be deleted.
    ///
    /// Windows refuses to rewrite or remove a read-only file, which is the whole hazard the shipped
    /// code is written around; the Unix-side lint that objects to `false` here has no meaning for an
    /// NTFS attribute.
    #[allow(clippy::permissions_set_readonly_false)]
    fn unlock(file: &Path) {
        let mut p = std::fs::metadata(file).unwrap().permissions();
        p.set_readonly(false);
        std::fs::set_permissions(file, p).unwrap();
    }

    /// The stock file: two comments, a localhost pair, CRLF. Nothing in it is ours to change.
    fn stock() -> Vec<u8> {
        b"# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n127.0.0.1\tlocalhost\r\n::1\t\tlocalhost\r\n"
            .to_vec()
    }

    /// A UTF-16 hosts file is inert to the resolver and our region is ASCII bytes, so appending to one
    /// reports a block that resolves nothing. The BOM-less spelling has to be caught too: that is what
    /// a `Out-File -Encoding unicode` round-trip leaves behind.
    #[test]
    fn a_utf16_hosts_is_refused_rather_than_appended_to() {
        let body: Vec<u8> = "# Copyright\r\n127.0.0.1\tlocalhost\r\n"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let mut le = vec![0xFFu8, 0xFEu8];
        le.extend(&body);
        let mut be: Vec<u8> = vec![0xFEu8, 0xFFu8];
        be.extend(
            "# Copyright\r\n"
                .encode_utf16()
                .flat_map(|c| c.to_be_bytes()),
        );
        assert!(utf16(&le), "UTF-16LE BOM read as single-byte");
        assert!(utf16(&be), "UTF-16BE BOM read as single-byte");
        assert!(utf16(&body), "BOM-less UTF-16 read as single-byte");
        assert!(!utf16(&stock()), "the stock file read as UTF-16");

        // Big-endian with no marker is the mirrored shape: `# ` is `00 23 00 20` there, so a test that
        // only looks for a NUL on the odd offsets edits it as if it were ANSI.
        let bed: Vec<u8> = "# Copyright\r\n127.0.0.1\tlocalhost\r\n"
            .encode_utf16()
            .flat_map(|c| c.to_be_bytes())
            .collect();
        assert_eq!(&bed[..4], &[0x00, 0x23, 0x00, 0x20]);
        assert!(utf16(&bed), "BOM-less UTF-16BE read as single-byte");

        let f = tmp("utf16");
        std::fs::write(&f, &body).unwrap();
        let e = apply(&f, &["a.com".to_string()]).unwrap_err();
        assert!(e.to_string().contains("UTF-16"), "{e}");
        assert_eq!(
            std::fs::read(&f).unwrap(),
            body,
            "the refused edit changed the file anyway"
        );
        cleanup(&f);

        let f = tmp("utf16be");
        std::fs::write(&f, &bed).unwrap();
        let e = apply(&f, &["a.com".to_string()]).unwrap_err();
        assert!(e.to_string().contains("UTF-16"), "{e}");
        assert_eq!(
            std::fs::read(&f).unwrap(),
            bed,
            "a refused big-endian edit changed the file anyway"
        );
        cleanup(&f);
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
        assert_eq!(clear(&f).unwrap(), vec!["p2p.qq.com".to_string()]);
        assert_eq!(
            std::fs::read(&f).unwrap(),
            before,
            "clear did not restore the file"
        );
        assert!(
            clear(&f).unwrap().is_empty(),
            "a second clear found work again"
        );
        cleanup(&f);
    }

    #[test]
    fn clear_names_an_entry_it_never_applied() {
        // A row written by an earlier run, or by hand inside our markers, is still removed by this
        // clear. The caller holds names back from the next window, so a count would hide it and the
        // same entry would go straight back in.
        let f = tmp("hosts-foreign");
        let mut text = stock();
        text.extend(
            format!("{BEGIN}\r\n127.0.0.1\told.example.com\r\n0.0.0.0\tnode.example.com\r\n")
                .into_bytes(),
        );
        text.extend(format!("{END}\r\n").into_bytes());
        std::fs::write(&f, &text).unwrap();
        let gone = clear(&f).unwrap();
        assert_eq!(
            gone,
            vec![
                "node.example.com".to_string(),
                "old.example.com".to_string()
            ],
            "clear reported a different set than it took out"
        );
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "clear left a row behind"
        );
        cleanup(&f);
    }

    /// What `clear` deletes and what it reports have to be the same set, in the same spelling.
    ///
    /// `domains` is the strict reader — it answers only with endpoints this build would write, so it
    /// is blind to a row an operator (or an older build) typed between the markers. `strip` deletes
    /// that row anyway. A caller that holds names back therefore needs the loose, canonicalised list:
    /// hold `Node.Example.COM` under its own spelling and the next window writes it again.
    #[test]
    fn clear_reports_the_names_it_removed_canonicalised() {
        let f = tmp("hosts-receipt");
        let mut text = stock();
        text.extend(
            format!(
                "{BEGIN}\r\n0.0.0.0\tNode.Example.COM\r\n127.0.0.1\told.example.com\r\n::\tnode.example.com\t# by hand\r\n"
            )
            .into_bytes(),
        );
        text.extend(format!("{END}\r\n").into_bytes());
        std::fs::write(&f, &text).unwrap();
        // The strict read sees one of the rows; the region carries both endpoints.
        assert_eq!(domains(&text), vec!["old.example.com".to_string()]);
        let gone = clear(&f).unwrap();
        assert_eq!(
            gone,
            vec![
                "node.example.com".to_string(),
                "old.example.com".to_string()
            ],
            "a name was deleted without being reported, or reported in a spelling its holder cannot \
             match"
        );
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "clear left the region, or the file around it, behind"
        );
        cleanup(&f);
    }

    /// A sign glued to the name is a comment to the resolver all the same, so the name a caller holds
    /// is the part before it. `0.0.0.0 node.example.com#legacy` blocks `node.example.com`; a hold on
    /// the whole token is no hold, and the row goes back in on the next eligible window.
    #[test]
    fn an_inline_comment_is_not_part_of_a_held_name() {
        let f = tmp("hosts-inline-comment");
        let mut text = stock();
        text.extend(
            format!(
                "{BEGIN}\r\n0.0.0.0\tnode.example.com#legacy\r\n127.0.0.1\ta.example.com\tb.example.com# by hand\r\n"
            )
            .into_bytes(),
        );
        text.extend(format!("{END}\r\n").into_bytes());
        std::fs::write(&f, &text).unwrap();
        let gone = clear(&f).unwrap();
        assert_eq!(
            gone,
            vec![
                "a.example.com".to_string(),
                "b.example.com".to_string(),
                "node.example.com".to_string()
            ],
            "a name was reported under a string no resolver ever blocks"
        );
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "clear left a row behind"
        );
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

    /// A rule can be wrong about a name and the file still cannot be: a keyword list that grows into
    /// `qpic.cn` blackholes Tencent's pictures, and the operator reads that as a broken app rather
    /// than a broken rule. The peer name in the same call has to survive the trip.
    #[test]
    fn a_delivery_name_is_refused_even_when_a_rule_asks() {
        let f = tmp("hosts4");
        std::fs::write(&f, stock()).unwrap();
        let r = apply(
            &f,
            &[
                "p2p.qpic.cn".into(),
                "GTIMG.com".into(),
                "mcdn.bilivideo.cn".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            r.added,
            vec!["mcdn.bilivideo.cn".to_string()],
            "the peer endpoint was refused too: {:?}",
            r.added
        );
        assert_eq!(
            r.refused.len(),
            2,
            "a delivery host was accepted: {:?}",
            r.refused
        );
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains("qpic"),
            "a delivery host reached the file: {text}"
        );
        assert!(
            text.contains("mcdn.bilivideo.cn"),
            "the cuttable name did not: {text}"
        );
        cleanup(&f);
    }

    /// A protection list that grows has to undo what an earlier build wrote, not just decline to add
    /// more: the operator's pictures stay broken either way, and a refusal line beside an entry that is
    /// still in the file describes a block that is in fact live.
    #[test]
    fn a_name_that_became_protected_is_taken_back_out_of_the_region() {
        let f = tmp("hosts-released");
        std::fs::write(&f, stock()).unwrap();
        // A protected name cannot arrive through `apply`, so the older build's row is written directly:
        // what is under test is the merge reading the region, not how the bytes got there.
        let seeded = splice(
            &std::fs::read(&f).unwrap(),
            &["img.qpic.cn".to_string(), "mcdn.bilivideo.cn".to_string()],
        );
        std::fs::write(&f, &seeded).unwrap();
        let r = apply(&f, &["peer.example.net".into()]).unwrap();
        assert_eq!(
            r.released,
            vec!["img.qpic.cn".to_string()],
            "the protected row stayed put: {:?}",
            r.released
        );
        assert_eq!(r.added, vec!["peer.example.net".to_string()]);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains("img.qpic.cn"),
            "the delivery name is still sinkholed: {text}"
        );
        assert!(
            text.contains("mcdn.bilivideo.cn"),
            "a peer name was lost: {text}"
        );
        assert!(
            text.contains("peer.example.net"),
            "the new name is missing: {text}"
        );
        cleanup(&f);
    }

    /// A protected name on a row an older build annotated, with nothing else for the run to do. The
    /// strict reader takes the *last* token of a line, so it reads `build` where the entry says
    /// `img.qpic.cn`, never sees the name, and reports a region with nothing to release — while the row
    /// keeps starving the vendor's pictures. Release detection therefore goes through the reader that
    /// follows a name into the comment, and a release with no additions still has to commit.
    #[test]
    fn a_protected_row_with_a_note_behind_it_is_taken_back_too() {
        let f = tmp("hosts-released-noted");
        std::fs::write(&f, stock()).unwrap();
        let legacy = format!(
            "{BEGIN}\r\n0.0.0.0\timg.qpic.cn # written by an older build\r\n0.0.0.0\tpeer.example.net\r\n{END}\r\n"
        );
        std::fs::write(&f, legacy.as_bytes()).unwrap();
        // Nothing to add: the only thing this call can do is take the protected row out.
        let r = apply(&f, &[]).unwrap();
        assert_eq!(
            r.released,
            vec!["img.qpic.cn".to_string()],
            "a noted row was not read back as an entry: {:?}",
            r.released
        );
        assert!(r.added.is_empty(), "an entry was invented: {:?}", r.added);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains("img.qpic.cn"),
            "the delivery name is still sinkholed: {text}"
        );
        assert!(
            text.contains("peer.example.net"),
            "the peer row an operator wrote was lost: {text}"
        );
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec!["peer.example.net"]
        );
        cleanup(&f);
    }

    /// Releasing the last entry in the region leaves no empty marker block behind, which is what
    /// `remove` does and what a later `clear` has to agree with.
    #[test]
    fn releasing_the_only_entry_closes_the_region() {
        let f = tmp("hosts-release-last");
        std::fs::write(&f, stock()).unwrap();
        std::fs::write(
            &f,
            splice(&std::fs::read(&f).unwrap(), &["p.qpic.cn".to_string()]),
        )
        .unwrap();
        let r = apply(&f, &[]).unwrap();
        assert_eq!(r.released, vec!["p.qpic.cn".to_string()]);
        assert_eq!(r.total, 0);
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "an empty region was left in the file"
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
        let f = tmp("hosts-remove");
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
        assert!(clear(&f).unwrap().is_empty());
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

    /// The document that lands is the document that was handed over: not the old bytes plus a tail,
    /// not a merge with whatever was there, and staged nowhere that outlives the call.
    #[test]
    fn a_write_lands_exactly_the_bytes_it_was_given() {
        let f = tmp("hosts-exact");
        std::fs::write(&f, stock()).unwrap();
        let want = splice(&stock(), &["a.com".to_string(), "b.com".to_string()]);
        assert_eq!(write_back(&f, &want).unwrap(), Written::Done);
        assert_eq!(
            std::fs::read(&f).unwrap(),
            want,
            "the file is not the bytes the writer was given"
        );
        assert!(
            !std::fs::metadata(&f).unwrap().permissions().readonly(),
            "a writable hosts came back read-only: the swap invented an attribute"
        );
        no_stage_left_behind(&f);
        cleanup(&f);
    }

    /// A write that is refused has to be a write that never happened. The sequence this replaced
    /// opened the live file with `File::create`, which truncates it *before* the first new byte is
    /// attempted: a resolver holding hosts open, a full disk, or a run killed mid-write left the
    /// machine resolving every name through an empty file, behind a message about permissions. The
    /// reader race is arranged here by holding the target open with no sharing at all, and the file
    /// must be byte for byte the one that was there, with its read-only bit back where it started.
    #[test]
    fn a_refused_write_leaves_the_file_it_found() {
        let f = tmp("hosts-refused");
        std::fs::write(&f, stock()).unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&f, p).unwrap();
        // A reader that will not let the path be replaced, the way the resolver's service or an
        // editor holds hosts: reads still work, and the attribute read, `ReplaceFileW` and the rename
        // fallback all refuse. (A plain `std::fs::File::open` would not stop anything — `std` shares
        // delete, so the swap lands right through it, which is why this primitive lives in `win`
        // beside the write path that has to survive it.)
        let _held = crate::win::ReadHold::on(&f).unwrap();
        let err = write_back(&f, b"0.0.0.0\ta.com\r\n").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("未被改动") || msg.contains("was not touched"),
            "a refused write did not report that the file survived it: {msg}"
        );
        assert!(
            err.downcast_ref::<Conflict>().is_some(),
            "a momentary holder stopped reading as a retryable conflict: {msg}"
        );
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "a refused write changed the machine's name file"
        );
        assert!(
            std::fs::metadata(&f).unwrap().permissions().readonly(),
            "a refused write left hosts writable"
        );
        no_stage_left_behind(&f);
        drop(_held);
        // The refusal was about the moment, not about the file: the same edit lands once the holder
        // lets go, and the bit stays where hosts keeps it.
        assert_eq!(
            write_back(&f, &splice(&stock(), &["a.com".to_string()])).unwrap(),
            Written::Done
        );
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec!["a.com".to_string()]
        );
        assert!(std::fs::metadata(&f).unwrap().permissions().readonly());
        no_stage_left_behind(&f);
        cleanup(&f);
    }

    /// A staged write that fails on the way in is allowed to leave its copy behind only until the
    /// call ends: a `hosts.new` beside the real file is a second document the resolver does not read
    /// and no cleanup pass looks for.
    fn no_stage_left_behind(file: &Path) {
        let Some(dir) = file.parent() else {
            return;
        };
        let strays: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        assert!(
            strays.is_empty(),
            "a staging slot outlived the write it was made for: {strays:?}"
        );
    }

    /// A committed edit and a bit that will not come back are different outcomes, and only the
    /// second one is the operator's to retry: forcing `SetFileAttributesW` to refuse a file we just
    /// wrote needs an ACL an ordinary test cannot arrange, so the decision is checked where it is
    /// made, and a clean apply is checked to report no stray condition.
    #[test]
    fn a_refused_bit_is_not_reported_as_a_failed_edit() {
        let f = tmp("hosts-bit");
        std::fs::write(&f, stock()).unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&f, p).unwrap();
        // The ordinary outcome: the bytes land and the bit comes back, so there is nothing to warn
        // the operator about.
        let next = splice(&std::fs::read(&f).unwrap(), &["a.com".to_string()]);
        assert_eq!(write_back(&f, &next).unwrap(), Written::Done);
        // A path that no longer exists cannot take the attribute. That is the pending case, and it
        // is reported instead of unwinding an edit that did land. The bit has to come off first:
        // Windows refuses to delete or rewrite a read-only file, which is the whole hazard the
        // pending case describes.
        unlock(&f);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(restore_bit(&f), Written::BitPending);
        std::fs::write(&f, stock()).unwrap();
        let r = apply(&f, &["a.com".to_string()]).unwrap();
        assert!(!r.readonly_pending, "a clean edit reported a stray bit");
        assert_eq!(r.added, vec!["a.com".to_string()]);
        cleanup(&f);
    }

    /// The two flags a refused publish leaves behind mean opposite things about the live file, and the
    /// sentence the operator reads has to keep them apart: "check the permissions on a file that now
    /// blocks these names" is not "the file was not touched", and neither is the recovery instruction
    /// owed a target the move emptied without refilling.
    #[test]
    fn a_publish_reports_landed_kept_and_untouched_apart() {
        assert_eq!(
            outcome(true, false, false),
            Outcome::Live,
            "the rename back put the new bytes at the target and only the identity copy failed"
        );
        assert_eq!(
            outcome(true, true, false),
            Outcome::Live,
            "a publish that says its bytes are live outranks a slot it also left behind"
        );
        assert_eq!(
            outcome(false, false, true),
            Outcome::Untouched,
            "a swap refused with the file still in place is an edit that did not happen"
        );
        assert_eq!(
            outcome(false, true, false),
            Outcome::Unconfirmed,
            "the only copy of the document is sitting in the staging slot"
        );
        assert_eq!(
            outcome(false, false, false),
            Outcome::Unconfirmed,
            "a publish that did not land still left the target holding something else"
        );
        let untouched = failure_tail(
            Outcome::Untouched,
            Some(Path::new("x.stage")),
            Backup::Matches,
        );
        let checked = failure_tail(
            Outcome::Unconfirmed,
            Some(Path::new("hosts.stage")),
            Backup::Matches,
        );
        let unchecked = failure_tail(
            Outcome::Unconfirmed,
            Some(Path::new("hosts.stage")),
            Backup::Unknown,
        );
        // The publication did not confirm, but it did retain nothing either: the slot was deleted on
        // the way out, so naming it would send the operator to look for a file that is not there.
        let lost = failure_tail(Outcome::Unconfirmed, None, Backup::Matches);
        assert_ne!(untouched, checked, "two failure kinds, one sentence");
        assert_ne!(
            checked, unchecked,
            "a verified backup is not the same promise as an unknown one"
        );
        assert!(
            untouched.contains("未被改动") || untouched.contains("not touched"),
            "the untouched report reads: {untouched}"
        );
        assert!(
            checked.contains("未能确认") || checked.contains("could NOT"),
            "the unconfirmed report reads: {checked}"
        );
        // The slot is this run's own copy, so it is named whenever it still exists — and never when
        // it does not, whatever the backup was matched against.
        for tail in [&checked, &unchecked] {
            assert!(
                tail.contains("hosts.stage"),
                "the copy this run proposed is not named: {tail}"
            );
        }
        assert!(
            !lost.contains("hosts.stage"),
            "a deleted staging slot was still named: {lost}"
        );
        assert!(
            lost.contains("没有留下副本") || lost.contains("no copy"),
            "the lost-slot report must say the proposal is gone: {lost}"
        );
        // Neither backup shape may promise that a restore is safe: a backup matched to bytes read
        // earlier is only an *earlier* copy, and the live file can have moved since that read.
        for tail in [&checked, &unchecked] {
            assert!(
                !(tail.contains("可用它恢复") || tail.contains("restoring from it is safe")),
                "the report recommends a restore: {tail}"
            );
            assert!(
                tail.contains("比较") || tail.contains("compare"),
                "the report never tells the operator to check the live file: {tail}"
            );
        }
        assert!(
            unchecked.contains("不要直接") || unchecked.contains("do not restore"),
            "an unverified backup is still being offered plain: {unchecked}"
        );
        assert!(
            failure_tail(Outcome::Live, Some(Path::new("x.stage")), Backup::Matches).is_empty(),
            "a landed edit has no refusal to describe"
        );
    }

    /// A landed edit *is* an edit that happened: the caller gets a `Written` back rather than an error,
    /// so the resolver flush runs and the guard keeps tracking entries the machine is already living
    /// with. Only the read-only bit can still downgrade that, exactly as after a clean swap. The branch
    /// is reached through `landed_report` because the OS offers the combination only by losing a race
    /// inside `ReplaceFileW`, which no test can arrange on purpose.
    #[test]
    fn a_landed_edit_is_reported_as_written_even_when_the_bit_refuses() {
        let f = tmp("landed-edit");
        std::fs::write(&f, b"old\n").unwrap();
        let err = std::io::Error::other("identity copy refused");
        assert_eq!(
            landed_report(&f, &err, false),
            Written::Done,
            "a file the operator never kept read-only has nothing left to restore"
        );
        assert_eq!(
            landed_report(&f, &err, true),
            Written::Done,
            "the bit went back, so the landed edit is complete"
        );
        assert!(
            std::fs::metadata(&f).unwrap().permissions().readonly(),
            "a landed edit on a file the operator keeps read-only left it writable"
        );
        // The one thing that can still downgrade a landed edit: the path is gone under the restore, so
        // the bit cannot be put back. That is the pending condition, not a refused edit — the entries
        // are in whichever file now stands at the path, and a caller told "failed" stops tracking them.
        unlock(&f);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(
            landed_report(&f, &err, true),
            Written::BitPending,
            "a landed edit that lost its read-only bit is still a landed edit"
        );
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
        // Marked as worth retrying, and still recognisable as such once the caller wraps it for
        // display: guard.rs closes the sinkhole lever for the run on anything it cannot identify
        // as a conflict, so the marker has to survive the context chain, not just the first hop.
        assert!(
            err.context("hosts").downcast_ref::<Conflict>().is_some(),
            "a conflict hid behind the context it was reported in"
        );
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

    /// A refused commit cleared the read-only bit for a swap that is not going to happen, and a hosts
    /// left writable is not the state the operator asked for. The refusal also keeps its own class: a
    /// conflict has to stay retryable after the extra sentence is hung on it.
    #[test]
    fn a_refused_commit_puts_the_read_only_bit_back() {
        let f = tmp("hosts-bitback");
        std::fs::write(&f, stock()).unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&f, p).unwrap();
        // Snapshot taken against bytes that are no longer on disk, so `recheck` refuses.
        let stale = splice(&stock(), &["gone.example".to_string()]);
        let err = commit(&f, &stale, &splice(&stale, &["a.com".to_string()])).unwrap_err();
        assert!(
            err.downcast_ref::<Conflict>().is_some(),
            "a refused commit stopped reading as a conflict: {err}"
        );
        assert!(
            std::fs::metadata(&f).unwrap().permissions().readonly(),
            "the commit cleared the read-only bit and never put it back"
        );
        assert_eq!(
            std::fs::read(&f).unwrap(),
            stock(),
            "a refused commit changed the machine's name file"
        );
        // The sidecar and the directory have to be deletable, so the bit goes back off for cleanup.
        unlock(&f);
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

    /// A sidecar that cannot be opened at all is not a writer that
    /// will finish. Parked as a `Conflict`, `guard.rs` kept the lever open and burned the full
    /// lock deadline on the same permanent failure every window.
    ///
    /// A directory stands in for an un-openable path: `CreateFileW` refuses it with access denied
    /// (not a sharing violation), which is exactly the shape of a locked-out hosts directory.
    #[test]
    fn a_sidecar_that_cannot_be_opened_is_not_a_conflict() {
        let f = tmp("hosts-lockio");
        std::fs::write(&f, stock()).unwrap();
        let sidecar = crate::win::FileLock::sidecar(&f);
        std::fs::create_dir_all(&sidecar).unwrap();
        let err = apply(&f, &["a.com".to_string()]).unwrap_err();
        assert!(
            err.downcast_ref::<Conflict>().is_none(),
            "an un-openable sidecar was parked as retryable: {err}"
        );
        std::fs::remove_dir(&sidecar).unwrap();
        cleanup(&f);
    }

    /// The other half of that split: a refusal caused by a writer that is still working — here
    /// answered as `Reentrant` before `CreateFileW` — must stay a `Conflict` so the next window
    /// retries it.
    #[test]
    fn a_live_writer_still_reads_as_a_conflict() {
        let f = tmp("hosts-conflict");
        std::fs::write(&f, stock()).unwrap();
        let held = edit_lock(&f).unwrap();
        let err = apply(&f, &["a.com".to_string()]).unwrap_err();
        assert!(
            err.downcast_ref::<Conflict>().is_some(),
            "a busy file stopped being retryable: {err}"
        );
        drop(held);
        cleanup(&f);
    }

    /// The region keys every endpoint through
    /// [`canonical`], so a caller that holds and compares the same form can never miss its own
    /// entry because a rule spelled it differently.
    #[test]
    fn the_writer_key_survives_a_mixed_case_spelling() {
        assert_eq!(canonical(" Node.Example.com "), "node.example.com");
        let f = tmp("hosts-key");
        std::fs::write(&f, stock()).unwrap();
        apply(&f, &["Node.Example.com".to_string()]).unwrap();
        let r = apply(&f, &["NODE.EXAMPLE.COM".to_string()]).unwrap();
        assert!(
            r.added.is_empty(),
            "the same endpoint re-landed under a new spelling"
        );
        assert_eq!(
            domains(&std::fs::read(&f).unwrap()),
            vec![canonical("Node.Example.com")]
        );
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
