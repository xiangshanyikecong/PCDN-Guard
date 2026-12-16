use std::fmt::Write as _;

pub fn human_bytes(mut b: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut u = 0;
    while b >= 1024.0 && u + 1 < UNITS.len() {
        b /= 1024.0;
        u += 1;
    }
    let mut s = String::new();
    if u == 0 || b >= 100.0 {
        write!(&mut s, "{b:.0} {}", UNITS[u]).unwrap();
    } else {
        write!(&mut s, "{b:.1} {}", UNITS[u]).unwrap();
    }
    s
}

pub fn human_rate(bytes_per_sec: f64) -> String {
    let mut s = human_bytes(bytes_per_sec);
    s.push_str("/s");
    s
}

pub fn human_mbps(bytes_per_sec: f64) -> String {
    format!("{:.1} Mbps", bytes_per_sec * 8.0 / 1e6)
}

/// A rate for an operator's line, or the phrase that says there was no rate to read.
///
/// Zero is a measurement: a window whose counter answered and moved nothing really reported an idle
/// link. A window that never read the counter has no rate at all, and printing `0 B/s` for it is the
/// one report an operator reads as a clean bill of health — the number is the least informative thing
/// this field can be asked for. One wording for every rate a window refused to report, so a table that
/// mixes measured and unmeasured rows stays readable.
pub fn human_rate_opt(bytes_per_sec: Option<f64>) -> String {
    match bytes_per_sec {
        Some(v) => human_rate(v),
        None => ts!("无法测量", "not measurable").to_string(),
    }
}

/// [`human_rate_opt`] in the Mbps spelling, for the reports that quote a link speed.
pub fn human_mbps_opt(bytes_per_sec: Option<f64>) -> String {
    match bytes_per_sec {
        Some(v) => human_mbps(v),
        None => ts!("无法测量", "not measurable").to_string(),
    }
}

/// Columns a character takes in a console: the East Asian Wide and Fullwidth ranges are two, and
/// everything else — including the Ambiguous range, which a Chinese `conhost` renders wide — is
/// one. Adapter aliases ("以太网"), folder names under `C:\用户\…` and the localized labels this
/// crate prints all land here, and a char count would put every following column out by one.
pub fn char_cols(c: char) -> usize {
    let u = c as u32;
    let wide = matches!(u,
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3041..=0x33FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE10..=0xFE19
        | 0xFE30..=0xFE6B
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F9FF
    );
    if wide {
        2
    } else if ('\u{200B}'..='\u{200F}').contains(&c) || c == '\u{FEFF}' {
        0
    } else {
        1
    }
}

pub fn str_cols(s: &str) -> usize {
    s.chars().map(char_cols).sum()
}

/// Hard-fit `s` into `w` display columns, padding with spaces so the caller's table still lines
/// up, and cutting with an ellipsis when it does not fit.
pub fn trunc(s: &str, w: usize) -> String {
    let full = str_cols(s);
    if full <= w {
        let mut out = s.to_string();
        for _ in full..w {
            out.push(' ');
        }
        return out;
    }
    // The ellipsis is one column here. A legacy cp936 `conhost` draws it as two, which shifts a
    // truncated cell by one; that is the same trade every CJK CLI makes, and only ever lands on
    // a line that was already too long to print whole.
    let budget = w.saturating_sub(1);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let c = char_cols(ch);
        if used + c > budget {
            break;
        }
        used += c;
        out.push(ch);
    }
    out.push('…');
    // A wide character that would not fit the last column leaves the row one short.
    out.push_str(&" ".repeat(w.saturating_sub(used + 1)));
    out
}

pub fn pad(s: &str, w: usize) -> String {
    trunc(s, w)
}

/// Ask the console to be UTF-8 for as long as the guard is printing.
///
/// Rust writes a real console through `WriteConsoleW`, so a Chinese line reaches a cp936
/// `conhost` correctly either way. The case that does not work is a *captured* one:
/// `pcdn-guard guard | Tee-Object log.txt` gives us a pipe, we write UTF-8 bytes, and the shell
/// decodes them with an output codepage of its own. This call moves the console to 65001 and
/// restores it on drop — measured against Windows PowerShell 5.1 that is not yet enough on its
/// own, because 5.1 picks up `[Console]::OutputEncoding` once at startup and keeps decoding the
/// child's bytes with cp936 after that. A captured run therefore still needs `chcp 65001` (or
/// `[Console]::OutputEncoding = [Text.Encoding]::UTF8`) *before* the pipeline; with the console
/// already on 65001 the bytes arrive intact and the table lines up.
/// What this does buy is the rest: a console that follows the codepage (a second command in the
/// same session, a shell that re-reads it) sees UTF-8, and a crash leaves it on 65001, which is
/// the more useful state to be stranded in.
pub struct ConsoleUtf8 {
    prev: Option<u32>,
}

pub fn setup_console() -> ConsoleUtf8 {
    use windows::Win32::System::Console::{GetConsoleOutputCP, SetConsoleOutputCP};
    const UTF8: u32 = 65001;
    ConsoleUtf8 {
        prev: match unsafe { GetConsoleOutputCP() } {
            c if c == UTF8 => None,
            0 => None, // no console attached: the call would only change a private state
            c => unsafe { SetConsoleOutputCP(UTF8).ok() }.map(|_| c),
        },
    }
}

impl Drop for ConsoleUtf8 {
    fn drop(&mut self) {
        if let Some(prev) = self.prev {
            use windows::Win32::System::Console::SetConsoleOutputCP;
            let _ = unsafe { SetConsoleOutputCP(prev) };
        }
    }
}

/// Whether this process runs with an elevated token.
///
/// Distinct from "can read the interface counters" and from "can open the filter engine": UAC can be
/// off, the guest account can be an administrator, and `MIB_IF_ROW2` needs a different right again.
/// A status line that conflates them tells the operator nothing about why a lever is unavailable, so
/// every caller reports the capability it actually tested and this one answers the token question.
/// `Some(false)` means the OS said so; `None` means the question could not be asked.
pub fn elevated() -> Option<bool> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: `token` is a writable out-parameter for a handle we own, and the query below passes a
    // correctly sized `TOKEN_ELEVATION` with its own length.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return None;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok.then_some(elev.TokenIsElevated != 0)
    }
}

/// A cooperative cross-process lock: an exclusively-held handle on a sidecar file, one per
/// protected file.
///
/// Written files here are read-modify-write over a whole document (hosts, `state.json`), which no
/// std API makes atomic across processes: two `block --domain` commands can both read the old
/// bytes and the second write silently drops the first domain. The lock serialises our own
/// writers; it is not advisory-safe against third parties — nothing on a plain file is — so the
/// writers also re-read before committing.
///
/// The *handle* is the lock, not the file: the sidecar is opened with write access denied to every
/// other opener, so ownership ends the moment the holder's process ends, whether it exits cleanly,
/// is killed, or dies between creating the file and publishing anything in it. A pid file cannot
/// make that promise — a killed run strands its sidecar until somebody notices the pid is dead,
/// the pid can be handed to a new process that never took the lock, and testing-then-deleting a
/// stale file races the very reclaim it performs. The pid written inside is only ever a name for
/// the error message.
///
/// The sidecar is deliberately left on disk when the lock is released: deleting it is what reopens
/// the race the handle closes. An empty sentinel no process holds is inert.
pub struct FileLock {
    handle: windows::Win32::Foundation::HANDLE,
    path: std::path::PathBuf,
}

/// Why a lock could not be taken.
#[derive(Debug)]
pub enum LockBusy {
    /// This process already holds it: another thread, or a nested edit of the same file. Waiting
    /// would only burn the timeout, because a held handle never frees itself.
    Reentrant,
    /// Another process holds it. The pid is read from the sidecar for the message and is not used
    /// to decide anything: it names whoever *last* took the lock, not who holds it now.
    Held(Option<u32>),
    /// The sidecar could not be opened for reasons that waiting will not fix.
    Io(std::io::Error),
}

/// Handles this process holds, so a second request for the same file is answered immediately
/// instead of waiting out the deadline for a sharing violation that only we can clear.
fn held() -> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static HELD: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    HELD.get_or_init(Default::default)
}

/// `ERROR_SHARING_VIOLATION`, as the HRESULT `CreateFileW` reports it through `windows_core`.
const E_SHARING: i32 = -2147024864;

fn with_held<T>(f: impl FnOnce(&mut std::collections::HashSet<std::path::PathBuf>) -> T) -> T {
    let mut guard = held().lock().unwrap_or_else(|p| p.into_inner());
    f(&mut guard)
}

impl FileLock {
    /// Take the lock that guards `target`, waiting up to `wait` for a live holder.
    pub fn try_acquire(
        target: &std::path::Path,
        wait: std::time::Duration,
    ) -> Result<FileLock, LockBusy> {
        use std::time::Instant;
        let path = Self::path(target);
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let deadline = Instant::now() + wait;
        loop {
            if with_held(|h| h.contains(&path)) {
                return Err(LockBusy::Reentrant);
            }
            match open_locked(&path) {
                Ok(handle) => {
                    write_holder(&handle);
                    with_held(|h| h.insert(path.clone()));
                    return Ok(FileLock { handle, path });
                }
                Err(busy) => {
                    // `Io` is the permanent variant: waiting on a sidecar that cannot be opened at
                    // all only burns the deadline on a condition the operator has to fix.
                    if matches!(busy, LockBusy::Io(_)) || Instant::now() >= deadline {
                        return Err(busy);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }

    /// Take the lock, or fail with a message that says who is in the way.
    pub fn acquire(
        target: &std::path::Path,
        wait: std::time::Duration,
    ) -> anyhow::Result<FileLock> {
        Self::try_acquire(target, wait)
            .map_err(|busy| anyhow::anyhow!("{}", Self::busy_text(target, &busy)))
    }

    /// Why the lock was refused, phrased for the operator. Kept beside [`LockBusy`] so a caller
    /// that must branch on the variant — `hosts::edit_lock` separates a live writer from an
    /// un-openable sidecar — says the same sentence about it instead of inventing its own.
    pub fn busy_text(target: &std::path::Path, busy: &LockBusy) -> String {
        match busy {
            LockBusy::Reentrant => format!(
                "{}: {}",
                target.display(),
                t!(
                    "本进程已在编辑该文件，请串行执行",
                    "this process is already editing it; one writer at a time"
                )
            ),
            LockBusy::Held(pid) => {
                let who = match pid {
                    Some(pid) => t!("进程 {pid}", "process {pid}"),
                    None => t!("另一个进程", "another process"),
                };
                format!(
                    "{}: {}",
                    target.display(),
                    t!(
                        "{who} 正在编辑该文件，请等待其完成后重试",
                        "{who} is editing it; wait for it to finish and re-run"
                    )
                )
            }
            LockBusy::Io(e) => format!("{}: {e}", target.display()),
        }
    }

    /// The sidecar that stands in for a lock on `target`. Only the tests need to reach it — to
    /// forge a sentinel left by a run that never existed — so it stays out of the shipped binary.
    #[cfg(test)]
    pub fn sidecar(target: &std::path::Path) -> std::path::PathBuf {
        Self::path(target)
    }

    fn path(target: &std::path::Path) -> std::path::PathBuf {
        let mut name = target
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pcdn-guard".into());
        name.push_str(".pcdn-guard.lock");
        target.with_file_name(name)
    }
}

/// Open the sidecar so that no other process can take write access to it.
fn open_locked(path: &std::path::Path) -> Result<windows::Win32::Foundation::HANDLE, LockBusy> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, OPEN_ALWAYS,
    };
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call, and the handle it
    // returns is owned by the caller from here on.
    let r = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ,
            None,
            OPEN_ALWAYS,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    };
    // Read share only: contenders are refused, and their error message can still ask the file
    // which pid last held it.
    r.map_err(|e| {
        let code = e.code().0;
        if code == E_SHARING {
            let pid = std::fs::read_to_string(path)
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok());
            LockBusy::Held(pid)
        } else {
            LockBusy::Io(std::io::Error::from_raw_os_error(code & 0xFFFF))
        }
    })
}

/// Best effort: name this process in the sidecar so a contender can say who it is waiting for.
/// Ownership never depends on this text, so a failed write is not a failed lock.
fn write_holder(handle: &windows::Win32::Foundation::HANDLE) {
    use windows::Win32::Storage::FileSystem::WriteFile;
    let text = std::process::id().to_string();
    let mut written = 0u32;
    let _ = unsafe { WriteFile(*handle, Some(text.as_bytes()), Some(&mut written), None) };
}

impl Drop for FileLock {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        if let Ok(mut guard) = held().lock() {
            guard.remove(&self.path);
        }
        // Closing is the release. The file stays: deleting it here is how a holder would end up
        // removing the lock its successor just took.
        let _ = unsafe { CloseHandle(self.handle) };
    }
}

/// Per-call counter behind the staging name: a process id separates two processes, this separates
/// two writers inside one process.
static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many slot names one staging attempt asks for before it gives up. Enough to step over every
/// survivor an earlier run under the same process id left behind, and a directory that refuses the
/// create is worth reporting rather than hunting around forever.
const STAGE_SLOTS: usize = 8;

/// A number naming one act of enforcement, distinct from every other act by this process.
///
/// The ledger rows that carry it are otherwise matched by contents — pid, instance stamp, the class
/// read before the change — and every one of those can come out identical for two applications to
/// one instance: the engine throttles a process, a shell throttles the same instance again. When
/// the first release finishes, contents alone cannot say which undo it completed, and spending the
/// row on that ambiguity deletes the record the second application still needs, stranding the
/// instance at the changed class with nothing on disk naming what to put back. Rows therefore name
/// the act they came from, and a release retires only its own.
///
/// The top half names one process *lifetime*, the bottom half one act inside it, and the counter
/// starts off zero. The result is never 0, which is the marker the readers use for "row nobody
/// stamped".
pub fn new_claim() -> u64 {
    static SEQ: std::sync::OnceLock<std::sync::atomic::AtomicU64> = std::sync::OnceLock::new();
    let seq = SEQ.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        std::sync::atomic::AtomicU64::new(u64::from(nanos))
    });
    let low = seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & 0xFFFF_FFFF;
    (u64::from(claim_space()) << 32) | low
}

/// The lifetime half of every claim this process hands out, read once.
fn claim_space() -> u32 {
    static SPACE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *SPACE.get_or_init(|| claim_space_of(std::process::id(), self_born()))
}

/// One process lifetime, named by its number *and* the moment it started.
///
/// A number is not enough: the system hands a pid back to a new process while the ledger of the old
/// one is still on disk, and a claim that repeats only the number lets the new lifetime resume the
/// earlier counter — so a release spends a row it never wrote, and the class or filter the dead
/// process left changed stays that way with nothing pointing at it. `guard::retires_pin` reads two
/// equal nonzero claims as one installation; that is only sound while the claim cannot be reissued.
/// Odd, because a 0 here plus a 0 counter is the unstamped marker.
fn claim_space_of(pid: u32, born: u64) -> u32 {
    // FNV-1a over both values: a wide-enough avalanche with no dependency, so one 100ns tick between
    // two lifetimes of one pid moves most of the bits rather than the last one.
    let mut h: u32 = 0x811c_9dc5;
    for b in pid.to_le_bytes().into_iter().chain(born.to_le_bytes()) {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h | 1
}

/// When this process started, packed like [`crate::collect::procs::ProcInfo::created`]. 0 when the OS
/// would not say, which leaves the pid as the only identity available — the old, reusable number.
fn self_born() -> u64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let mut born = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the pseudo-handle is always valid for this process, and the four outputs are writable
    // locals on this stack frame.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut born,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok.is_ok() {
        ((born.dwHighDateTime as u64) << 32) | born.dwLowDateTime as u64
    } else {
        0
    }
}

/// Write `bytes` where `target` lives, then move it into place.
///
/// `File::create` truncates first, so a crash or a full disk between the truncate and the last byte
/// leaves the operator with an empty file where their undo record was. Same-directory rename is
/// atomic enough here: a reader sees either the old document or the new one. The temp name is
/// derived from the target so two protected files never share one staging spot — and made unique
/// per call so two writers of the *same* target never do either: with a target-only name, one
/// rename can move the other's staged bytes while the first writer's success message still reads
/// "written", and the file on disk then carries a config nobody confirmed.
///
/// Publishing as a *new* file has a second cost a truncating write does not pay, and [`carry_identity`]
/// is where it is settled: a fresh file takes the directory's inherited permissions rather than the
/// ones the file it replaces had.
pub fn replace_atomic(target: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let stage = stage_bytes(target, bytes)?;
    // A publish that had to finish with a plain rename did land its bytes; only the permission copy
    // refused, and these targets are the program's own files in its own directory, where what the
    // directory hands out is the intended ACL.
    match publish_staged(target, &stage) {
        Ok(()) => Ok(()),
        Err(fail) => fail.finish(&stage),
    }
}

/// The name of the staging slot at sequence number `seq` for `target`: beside it, on its filesystem,
/// named after it, unique per (process, sequence number).
///
/// Beside it because a move across volumes is a copy, and a copy is a window in which the target does not
/// exist. Named after it because a slot that outlives its call has to be recognizable as what it was
/// staged for. Unique per call, because a shared name is not: with a target-only name, one rename can move
/// the other's staged bytes while the first writer's success message still reads "written", and the file
/// on disk then carries a config nobody confirmed.
///
/// The uniqueness is also what makes the survivor of [`publish_staged`] recoverable: it is the one case
/// where a slot has to stay on disk, and the next write of the same target must not land in it and
/// overwrite the bytes the error message just told the operator to recover from.
///
/// Every candidate name comes through this one function, including the ones a test pre-occupies: the
/// sequence number is an argument rather than a counter read inside, so "the name this call would try
/// first" is a question with one answer.
fn stage_named(target: &std::path::Path, seq: u64) -> std::path::PathBuf {
    let stem = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pcdn-guard".into());
    target.with_file_name(format!(
        "{stem}.{}.{}.pcdn-guard.new",
        std::process::id(),
        seq
    ))
}

/// Park `bytes` in `stage`, then move it in for `target`.
///
/// The test route into the sequence: `stage` is a parameter rather than derived here because a caller
/// that wants to watch the sequence fail needs to point it at a slot that cannot hold the bytes. A
/// caller that has to look at the live file *between* the two steps goes to [`stage_bytes`] and
/// [`publish_staged`], and an ordinary write goes to [`replace_atomic`].
#[cfg(test)]
pub(crate) fn write_via_stage(
    target: &std::path::Path,
    stage: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    if let Err(e) = write_stage(stage, bytes) {
        let _ = std::fs::remove_file(stage);
        return Err(e);
    }
    match publish_staged(target, stage) {
        Ok(()) => Ok(()),
        Err(fail) => fail.finish(stage),
    }
}

/// The failure half of a publish: why it did not land, and whether the staging slot has to outlive it.
pub(crate) struct PublishErr {
    pub err: std::io::Error,
    /// The slot is the only copy of the document that still exists, so nothing may delete it.
    pub keep: bool,
    /// The caller's bytes *are* the target now, and what failed afterwards is the identity copy.
    ///
    /// One branch can say that: `ReplaceFileW` removed the target, failed, and the hand-finished rename
    /// put the slot in its place. A caller that treats this as a refused edit unwinds or re-offers an
    /// effect the machine is already living with, which is a worse report than the permission downgrade
    /// it is trying to surface.
    pub landed: bool,
}

impl PublishErr {
    /// Throw the slot away unless it is the survivor. A caller that reports its own error text still
    /// owes the sequence this call: skipping it leaves a stray file, deleting it in the one case it is
    /// set takes the last copy of the document with it.
    pub(crate) fn discard_stage(&self, stage: &std::path::Path) {
        if !self.keep {
            let _ = std::fs::remove_file(stage);
        }
    }

    /// Clean up after a failed publish and answer for the write itself.
    ///
    /// Bytes that reached the target are a success whatever the identity copy did afterwards: the only
    /// thing that branch can leave behind is a permission worth printing, and a caller told "this write
    /// failed" reacts by undoing or re-offering an edit the machine is already living with.
    pub(crate) fn finish(self, stage: &std::path::Path) -> std::io::Result<()> {
        let landed = self.landed;
        self.discard_stage(stage);
        if landed {
            Ok(())
        } else {
            Err(self.err)
        }
    }
}

/// Write `bytes` into a fresh staging slot for `target` and hand the slot back, fsynced and unread by
/// anybody yet. The slot is derived here; the test helper `write_via_stage` is the one whose caller
/// picks a slot it can point at something that cannot hold the bytes.
///
/// The slot is *created* here, never opened over: [`publish_staged`] can leave one on disk on purpose,
/// holding the only copy of a document, and a run that inherited the previous one's process id restarts
/// the sequence number in [`stage_named`]. A truncating create would then destroy the very bytes the
/// failed write's error message told the operator to recover, so a taken name moves on to the next one.
pub(crate) fn stage_bytes(
    target: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<std::path::PathBuf> {
    // The whole candidate range is claimed before the first name is written, so two staging calls
    // inside one process own disjoint ranges instead of racing for each number.
    let first = STAGE_SEQ.fetch_add(STAGE_SLOTS as u64, std::sync::atomic::Ordering::Relaxed);
    stage_bytes_at(target, bytes, first)
}

/// [`stage_bytes`] with the first sequence number supplied instead of drawn from the counter. Production
/// calls want the counter; a caller that has to know which names the attempt will use wants the argument.
fn stage_bytes_at(
    target: &std::path::Path,
    bytes: &[u8],
    first: u64,
) -> std::io::Result<std::path::PathBuf> {
    let mut stuck: Option<std::io::Error> = None;
    for seq in first..first.saturating_add(STAGE_SLOTS as u64) {
        let stage = stage_named(target, seq);
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage)
        {
            Ok(f) => f,
            // Somebody else's slot, under this name. Nothing of ours was written, so nothing of ours
            // comes back out either: try the next name.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                stuck = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Err(e) = fill_stage(&mut f, bytes) {
            drop(f);
            // Created on the line above, so deleting it can only take back this call's own work.
            let _ = std::fs::remove_file(&stage);
            return Err(e);
        }
        return Ok(stage);
    }
    let why = stuck.unwrap_or_else(|| std::io::Error::other("no slot was attempted"));
    Err(std::io::Error::new(
        why.kind(),
        format!(
            "{}: all {STAGE_SLOTS} staging slots beside it already exist ({why})",
            target.display()
        ),
    ))
}

/// Write, flush and fsync into a slot this call just created, so the bytes are complete before any
/// reader can reach the name.
fn fill_stage(f: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    f.write_all(bytes)?;
    f.flush()?;
    f.sync_all()
}

#[cfg(test)]
fn write_stage(stage: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::File::create(stage)?;
    f.write_all(bytes)?;
    f.flush()?;
    f.sync_all()?;
    drop(f);
    Ok(())
}

/// Move a slot that already holds the bytes into place for `target`.
///
/// One failure gets past the promise the staging exists for, and it is the reason the error carries a
/// `keep` flag rather than just a cause: `ReplaceFileW` removes the target before it moves the
/// replacement into its place, and its documented failure states include the gap between those two steps.
/// The bytes are then put back with a plain rename, which normally ends the matter silently. Only when
/// even that is refused does the slot have to survive the error path that would otherwise delete it: it is
/// the only version of the document left on disk, and a `remove_file` there would take the old state and
/// the new one together. That case keeps the slot and names it in the message.
pub(crate) fn publish_staged(
    target: &std::path::Path,
    stage: &std::path::Path,
) -> Result<(), PublishErr> {
    let carried = carry_identity(target, stage);
    // Whether there was a live document to lose, taken before the move rather than after it: a target
    // that never existed (`state.json` on its first write) has nothing at stake, and the rename below is
    // its normal route in.
    let had_target = std::fs::metadata(target).is_ok();
    let err = match replace_file(target, stage) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if stage_is_all_that_survives(had_target, std::fs::metadata(target).is_ok()) {
        // The first answer is to finish by hand what the API started: a same-directory rename puts the
        // bytes back where they belong and leaves nothing for the operator to recover.
        if std::fs::rename(stage, target).is_ok() {
            // The document is live again. What is still owed is the identity, which is reported rather
            // than swallowed: a hosts file that landed with the directory's inherited ACL is a condition
            // the operator has to know about. `landed` is what tells a caller which kind it is — the
            // bytes are the ones it asked for, so the report goes to the warning channel and not to the
            // code path that unwinds a write that never happened.
            return carried.map_err(|err| PublishErr {
                keep: false,
                landed: true,
                err,
            });
        }
        return Err(PublishErr {
            keep: true,
            landed: false,
            err: std::io::Error::other(format!(
                "ReplaceFileW removed {} and then failed ({err}); the rename back failed too, so the \
                 bytes that would have replaced it are kept at {}",
                target.display(),
                stage.display()
            )),
        });
    }
    // A same-directory rename is the only other move that cannot strand the target half written, and it
    // carries no identity over — so it runs only once the copy has been given one, and the reason it
    // could not is what the operator is told instead of a silent permission downgrade.
    let moved = carried.and_then(|()| std::fs::rename(stage, target));
    moved.map_err(|err| PublishErr {
        keep: false,
        landed: false,
        err,
    })
}

/// The one failure a staged write cannot walk away from: `ReplaceFileW` took the live file out of the
/// namespace and then could not move the replacement into its place. Nothing else on disk holds either
/// version, so the stage has to survive the error path that would otherwise delete it.
///
/// A target that was never there has no previous version to strand — that is the first `state.json`,
/// where the rename below is the normal route in — and a target that is still there kept its bytes, so
/// the staged copy is a duplicate of a write that simply did not happen.
///
/// The survivor is the one case where the live path holds neither version, so a caller of `hosts` may
/// not read "the file was not touched" out of it: until a fresh look at the bytes says otherwise, the
/// edit it staged has to be treated as the state the machine is living with.
fn stage_is_all_that_survives(had_target: bool, target_after_move: bool) -> bool {
    had_target && !target_after_move
}

/// Give the staged copy what the live file has that its readers and writers depend on: the DACL,
/// and the attributes apart from the read-only bit.
///
/// `hosts` is the case this was written for. It is read by the resolver's service account through an
/// ACL of its own, and a file created in `drivers\etc` inherits the *directory's* — so a replacement
/// that skipped this step would quietly re-permission the file every name on the machine resolves
/// through. The owner and SACL are deliberately left alone: taking another principal's ownership
/// needs `SeRestorePrivilege` and a SACL needs `SeSecurityPrivilege`, neither of which an ordinary
/// elevated run is promised, and read access comes from the DACL.
///
/// The read-only bit is excluded because it is the lever a caller clears in order to write at all
/// (`hosts::write_back`), and putting it back on the staged copy before the swap would be the
/// caller's own bug: the bit belongs on the file that lands, which is what the caller restores
/// afterwards.
///
/// A target that is not there yet — the first `state.json` — has no identity to carry, and that is
/// not a failure.
fn carry_identity(target: &std::path::Path, stage: &std::path::Path) -> std::io::Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
        FILE_FLAGS_AND_ATTRIBUTES, INVALID_FILE_ATTRIBUTES,
    };
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide_path(target).as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let e = os_err(unsafe { windows::Win32::Foundation::GetLastError() }.0 as i32);
        return if not_there(&e) { Ok(()) } else { Err(e) };
    }
    let keep = attrs & !(FILE_ATTRIBUTE_READONLY.0 | FILE_ATTRIBUTE_NORMAL.0);
    if keep != 0 {
        // Attributes are the weaker half of the promise: a bit this file system will not take
        // (a compression flag on an unformatted volume) must not strand the edit.
        let _ = unsafe {
            SetFileAttributesW(
                PCWSTR(wide_path(stage).as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(keep),
            )
        };
    }
    if let Some(sd) = read_security(target)? {
        write_security(stage, &sd)?;
    }
    Ok(())
}

/// The DACL of `path`, as a self-relative security descriptor ready to hand back. `None` when the
/// path does not exist.
fn read_security(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    let h = match open_access(path, READ_CONTROL_ACCESS) {
        Err(e) if not_there(&e) => return Ok(None),
        r => r?,
    };
    let out = read_dacl(h);
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(h);
    }
    out
}

fn read_dacl(h: windows::Win32::Foundation::HANDLE) -> std::io::Result<Option<Vec<u8>>> {
    use windows::Win32::Security::{
        GetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    // The size probe is documented to fail with ERROR_INSUFFICIENT_BUFFER; what matters is the
    // length it writes, so a probe that reports no size at all is a refusal, not a hint.
    // SAFETY: `h` is a handle the caller owns, and `need` is writable memory of its own.
    let mut need = 0u32;
    let sized =
        unsafe { GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION.0, None, 0, &mut need) };
    if need == 0 {
        return Err(match sized {
            Ok(()) => std::io::Error::from_raw_os_error(87),
            Err(e) => os_err(e.code().0),
        });
    }
    let mut buf = vec![0u8; need as usize];
    // SAFETY: `buf` is `need` writable bytes and stays alive across the call.
    let got = unsafe {
        GetKernelObjectSecurity(
            h,
            DACL_SECURITY_INFORMATION.0,
            Some(PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut _)),
            need,
            &mut need,
        )
    };
    got.map_err(|e| os_err(e.code().0))?;
    buf.truncate(need as usize);
    Ok(Some(buf))
}

/// Put `sd` on `path`, which the caller created and therefore owns — ownership is what makes
/// `WRITE_DAC` available without a privilege.
fn write_security(path: &std::path::Path, sd: &[u8]) -> std::io::Result<()> {
    use windows::Win32::Security::{
        SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let h = open_access(path, WRITE_DAC_ACCESS)?;
    // SAFETY: `sd` outlives the call and `h` is closed here on every path.
    let r = unsafe {
        SetKernelObjectSecurity(
            h,
            DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR(sd.as_ptr() as *mut _),
        )
    };
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(h);
    }
    r.map_err(|e| os_err(e.code().0))
}

/// `READ_CONTROL`, the standard right that lets the DACL be read whatever else the file allows.
const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
/// `WRITE_DAC`, the standard right that lets it be set.
const WRITE_DAC_ACCESS: u32 = 0x0004_0000;

fn open_access(
    path: &std::path::Path,
    access: u32,
) -> std::io::Result<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    open_with(
        path,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

/// Open `path` for `access` under `share`.
fn open_with(
    path: &std::path::Path,
    access: u32,
    share: windows::Win32::Storage::FileSystem::FILE_SHARE_MODE,
) -> std::io::Result<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, OPEN_EXISTING,
    };
    let w = wide_path(path);
    // `open_access` shares everything and asks for nothing but a standard right: this reads a file
    // the operator is using, and it must not be the reason a resolver's query fails.
    // SAFETY: `w` is a NUL-terminated UTF-16 buffer that outlives the call.
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            access,
            share,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|e| os_err(e.code().0 & 0xFFFF))
}

/// A third-party reader: `path` open for reading, shared for reading, and refused to anybody who
/// wants to write or *replace* it.
///
/// Test-only, and only as far as it needs to be. No `std` API can express a sharing mask (`File::open`
/// always shares read, write *and* delete, so a rename lands straight through it), and the failures
/// the write paths here are built against are exactly the ones a real reader produces: the DNS
/// resolver's service and any editor with hosts open hold the file for reading, which does not stop
/// them from reading it and does stop `ReplaceFileW`/`MoveFileEx` from taking it over.
#[cfg(test)]
pub(crate) struct ReadHold(windows::Win32::Foundation::HANDLE);

#[cfg(test)]
impl ReadHold {
    /// `GENERIC_READ` with `FILE_SHARE_READ`: reads keep working, every move against the path fails
    /// because DELETE is not in the share mask.
    pub(crate) fn on(path: &std::path::Path) -> std::io::Result<ReadHold> {
        use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
        const GENERIC_READ: u32 = 0x8000_0000;
        let h = open_with(path, GENERIC_READ, FILE_SHARE_READ)?;
        Ok(ReadHold(h))
    }

    /// `GENERIC_READ` with an empty share mask: the file is there, the directory lists it and
    /// `metadata` describes it, and nobody else can open it at all.
    ///
    /// The shape a cache read has to survive. A sidecar held this way is a file whose content the
    /// cleanup cannot ask about, which is a different problem from a sidecar that is missing — and
    /// answering the missing-file question for it orders the group against its live generation.
    pub(crate) fn exclusive(path: &std::path::Path) -> std::io::Result<ReadHold> {
        use windows::Win32::Storage::FileSystem::FILE_SHARE_MODE;
        const GENERIC_READ: u32 = 0x8000_0000;
        let h = open_with(path, GENERIC_READ, FILE_SHARE_MODE(0))?;
        Ok(ReadHold(h))
    }
}

#[cfg(test)]
impl Drop for ReadHold {
    fn drop(&mut self) {
        // SAFETY: the handle came from `CreateFileW` above and is closed exactly once, here.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Move the replacement in for the live file, taking its security and attributes with it.
fn replace_file(target: &std::path::Path, stage: &std::path::Path) -> std::io::Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        ReplaceFileW, REPLACEFILE_WRITE_THROUGH, REPLACE_FILE_FLAGS,
    };
    let (t, s) = (wide_path(target), wide_path(stage));
    // SAFETY: both buffers are NUL-terminated and outlive the call; the backup name is null, which
    // is documented as "no backup copy", and the two ACL arguments are null defaults.
    unsafe {
        ReplaceFileW(
            PCWSTR(t.as_ptr()),
            PCWSTR(s.as_ptr()),
            PCWSTR::null(),
            REPLACE_FILE_FLAGS(REPLACEFILE_WRITE_THROUGH.0),
            None,
            None,
        )
    }
    .map_err(|e| os_err(e.code().0 & 0xFFFF))
}

fn wide_path(path: &std::path::Path) -> Vec<u16> {
    path.to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

/// A Win32 code, as the `std` error the caller returns.
fn os_err(code: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(code & 0xFFFF)
}

/// Whether an error says the path is not there rather than that it is locked out — the difference
/// between "nothing to carry over" and "I could not read what is there". 2 is
/// ERROR_FILE_NOT_FOUND, 3 ERROR_PATH_NOT_FOUND.
fn not_there(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(2) | Some(3))
}

/// SHA-256 of a buffer as lowercase hex, through the OS's own CNG provider.
///
/// A fetched rule list decides what an elevated process cuts, so the exact bytes an operator
/// approved have to be nameable later — and the one implementation worth trusting in a tool that
/// writes the hosts file is the one Microsoft ships and patches, not a new crate in the tree.
///
/// One-shot on purpose: a fetch is size-capped by the caller, so a whole document in memory is the
/// bounded case this API is good at.
pub fn sha256_hex(bytes: &[u8]) -> anyhow::Result<String> {
    use windows::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptHash, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE,
        BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_SHA256_ALGORITHM,
    };
    let mut out = [0u8; 32];
    unsafe {
        let mut h = BCRYPT_ALG_HANDLE::default();
        let st = BCryptOpenAlgorithmProvider(
            &mut h,
            BCRYPT_SHA256_ALGORITHM,
            windows::core::PCWSTR::null(),
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        );
        if st.0 != 0 {
            let s = st.0;
            anyhow::bail!(t!(
                "系统 SHA-256 提供者打不开：NTSTATUS 0x{s:08x}",
                "the system SHA-256 provider would not open: NTSTATUS 0x{s:08x}"
            ));
        }
        let st = BCryptHash(h, None, bytes, &mut out);
        // The provider is a raw handle nothing closes for us. A fetch is rare, but a panel that
        // refreshes on a timer would leak one handle per press if this line were dropped.
        let _ = BCryptCloseAlgorithmProvider(h, 0);
        if st.0 != 0 {
            let s = st.0;
            anyhow::bail!(t!(
                "系统 SHA-256 计算失败：NTSTATUS 0x{s:08x}",
                "the system SHA-256 failed: NTSTATUS 0x{s:08x}"
            ));
        }
    }
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

/// The calling thread's last Win32 error, named. APIs that report failure through a sentinel
/// return value rather than a code (ETW's `OpenTraceW`) need this to say anything useful.
pub fn last_error() -> String {
    let code = unsafe { windows::Win32::Foundation::GetLastError() }.0;
    win_err(code)
}

pub fn win_err(code: u32) -> String {
    let name = match code {
        0 => Some("OK"),
        2 => Some("ERROR_FILE_NOT_FOUND"),
        5 => Some("ERROR_ACCESS_DENIED (run elevated)"),
        8 => Some("ERROR_NOT_ENOUGH_MEMORY"),
        87 => Some("ERROR_INVALID_PARAMETER"),
        122 => Some("ERROR_INSUFFICIENT_BUFFER"),
        123 => Some("ERROR_INVALID_NAME"),
        183 => Some("ERROR_ALREADY_EXISTS"),
        234 => Some("ERROR_MORE_DATA"),
        // FwpuClnt HRESULTs (winerror.h).
        0x8032_0001 => Some("FWP_E_CALLOUT_NOT_FOUND"),
        0x8032_0002 => Some("FWP_E_CONDITION_NOT_FOUND"),
        0x8032_0003 => Some("FWP_E_FILTER_NOT_FOUND"),
        0x8032_0004 => Some("FWP_E_LAYER_NOT_FOUND"),
        0x8032_0005 => Some("FWP_E_PROVIDER_NOT_FOUND"),
        0x8032_0007 => Some("FWP_E_SUBLAYER_NOT_FOUND"),
        0x8032_0008 => Some("FWP_E_NOT_FOUND"),
        0x8032_0009 => Some("FWP_E_ALREADY_EXISTS"),
        0x8032_000a => Some("FWP_E_IN_USE"),
        0x8032_000b => Some("FWP_E_DYNAMIC_SESSION_IN_PROGRESS"),
        0x8032_000c => Some("FWP_E_WRONG_SESSION"),
        _ => None,
    };
    match name {
        Some(n) => n.to_string(),
        None => format!("error 0x{code:08x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        claim_space, claim_space_of, human_rate, new_claim, read_security, replace_atomic,
        self_born, stage_bytes_at, stage_is_all_that_survives, stage_named, str_cols, trunc,
        with_held, write_via_stage, FileLock, LockBusy, PublishErr, ReadHold,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pcdn-guard-{}-{name}", std::process::id()))
    }

    /// The handle is the lock, so ownership cannot outlive the holder: no pid bookkeeping is
    /// consulted, and nothing has to notice that a writer died.
    #[test]
    fn a_lock_is_held_once_and_released_with_the_owner() {
        let f = tmp("lock-target");
        std::fs::write(&f, b"body").unwrap();
        let sidecar = FileLock::sidecar(&f);
        let held = FileLock::try_acquire(&f, Duration::ZERO).unwrap();
        assert!(matches!(
            FileLock::try_acquire(&f, Duration::ZERO),
            Err(LockBusy::Reentrant)
        ));
        // Releasing is not a delete: the sentinel stays, and it is inert without its handle.
        drop(held);
        assert!(sidecar.exists(), "the sentinel vanished with its holder");
        assert!(FileLock::try_acquire(&f, Duration::ZERO).is_ok());
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// A pid in the sidecar is a name for the message, nothing more. Written by a process that has
    /// since exited, that number can already belong to *us*, and treating it as ownership would
    /// strand the file — which is exactly how the pid-file lock used to fail.
    #[test]
    fn a_sidecar_naming_this_pid_is_not_this_pid() {
        let f = tmp("lock-recycled");
        std::fs::write(&f, b"body").unwrap();
        let sidecar = FileLock::sidecar(&f);
        std::fs::write(&sidecar, std::process::id().to_string()).unwrap();
        let got = FileLock::try_acquire(&f, Duration::ZERO);
        assert!(got.is_ok(), "a reused pid was read as the lock owner");
        drop(got);
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Every refusal and every release has to leave the claim registry consistent, or a later edit
    /// of the same file is told this process is still holding it.
    #[test]
    fn a_refused_lock_leaves_no_claim_behind() {
        let f = tmp("lock-clean");
        std::fs::write(&f, b"body").unwrap();
        let sidecar = FileLock::sidecar(&f);
        let first = FileLock::try_acquire(&f, Duration::ZERO).unwrap();
        assert!(FileLock::try_acquire(&f, Duration::ZERO).is_err());
        assert!(with_held(|h| h.contains(&sidecar)));
        drop(first);
        assert!(
            !with_held(|h| h.contains(&sidecar)),
            "the claim outlived its handle"
        );
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&sidecar);
    }

    /// Child half of `a_foreign_process_holds_the_sidecar_until_it_exits`: spawned as its own
    /// process by that test, it claims the sidecar, publishes the ready sentinel, and then waits on
    /// its stdin. The parent owns that pipe, so the handle is released when — and only when — the
    /// parent is done looking at it. A sleep would be a race the suite loses whenever it is
    /// descheduled. Guarded by the env var and `#[ignore]` so an ordinary test run never doubles as
    /// the holder.
    #[test]
    #[ignore = "spawned as the locking child by a_foreign_process_holds_the_sidecar_until_it_exits"]
    fn pcdn_guard_lock_child_holder() {
        use std::io::Read as _;
        let Ok(pair) = std::env::var("PCDN_GUARD_LOCK_CHILD") else {
            return;
        };
        let (target, ready) = pair.split_once('|').expect("target|ready paths");
        let _lock = FileLock::try_acquire(
            std::path::Path::new(target),
            std::time::Duration::from_secs(3),
        )
        .expect("child takes the sidecar");
        std::fs::write(ready, "held").unwrap();
        // EOF on stdin is the parent saying "I am finished with your claim". A dead parent closes
        // the pipe too, so a crashed run cannot strand the sidecar behind a forgotten sleep.
        let mut sink = [0u8; 1];
        let _ = std::io::stdin().read(&mut sink);
    }

    /// The spawned holder, reaped whatever happens to the test around it.
    ///
    /// Every path out of the test — an assert that fires, a deadline that expires, a panic in the
    /// middle of the contention check — has to end the child, or the suite leaves an orphan holding
    /// the sidecar that the *next* test run then trips over.
    struct Holder {
        child: std::process::Child,
        reaped: bool,
    }

    impl Holder {
        /// Let the child go and wait for it: closing its stdin is the release it is waiting for.
        fn let_exit(&mut self) -> std::process::ExitStatus {
            drop(self.child.stdin.take());
            let until = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                match self.child.try_wait() {
                    Ok(Some(st)) => return self.reap(st),
                    Ok(None) if std::time::Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    // A child that will not take the hint is killed rather than waited on forever;
                    // the caller's assertion about a clean exit is what reports it.
                    _ => {
                        let _ = self.child.kill();
                        let st = self
                            .child
                            .wait()
                            .expect("a killed child still reports its status");
                        return self.reap(st);
                    }
                }
            }
        }

        fn reap(&mut self, st: std::process::ExitStatus) -> std::process::ExitStatus {
            self.reaped = true;
            st
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            if self.reaped {
                return;
            }
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Every in-process contender is answered from the claim registry
    /// before `CreateFileW` runs, so the suite passed even against a sidecar opened with write
    /// sharing allowed. Only a second *process* reaches the sharing mask, and the handle-backed
    /// claim has to die with it.
    #[test]
    fn a_foreign_process_holds_the_sidecar_until_it_exits() {
        let f = tmp("lock-foreign");
        std::fs::write(&f, b"body").unwrap();
        let sidecar = FileLock::sidecar(&f);
        let ready = tmp("lock-foreign-ready");
        let _ = std::fs::remove_file(&sidecar);
        // A sentinel left by an earlier run would let the parent read a refusal before the child
        // ever claimed anything.
        let _ = std::fs::remove_file(&ready);
        let mut holder = Holder {
            child: std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("win::tests::pcdn_guard_lock_child_holder")
                .arg("--ignored")
                .env(
                    "PCDN_GUARD_LOCK_CHILD",
                    format!("{}|{}", f.display(), ready.display()),
                )
                // Piped, not null: the child blocks on this handle, so the parent decides when the
                // claim ends instead of guessing how long a test takes to run.
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("spawn the test binary as the second process"),
            reaped: false,
        };
        // Poll the ready sentinel, never the lock itself: a `try_acquire` here would take the
        // claim away from the very holder this test waits for.
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while !ready.exists() {
            if let Ok(Some(st)) = holder.child.try_wait() {
                holder.reaped = true;
                panic!("the child exited before claiming the sidecar: {st}");
            }
            assert!(
                std::time::Instant::now() < until,
                "the child never claimed the sidecar"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        // This is the refusal the in-process tests cannot produce: `CreateFileW` answering the
        // other pid's open with a sharing violation. The pid comes from the sidecar body, written
        // by the holder itself. The child is still parked on its stdin here, so no amount of
        // scheduling can make this check arrive after the claim was gone.
        let err = match FileLock::try_acquire(&f, Duration::ZERO) {
            Err(err) => err,
            Ok(_) => panic!("the child's claim was not visible to this process"),
        };
        assert!(
            matches!(&err, LockBusy::Held(pid) if *pid == Some(holder.child.id())),
            "the child's claim did not read as Held: {err:?}"
        );
        let st = holder.let_exit();
        assert!(
            st.success(),
            "the child died holding the lock: {st}
the child must die on its own after EOF, so a clean run never sees a signal exit"
        );
        assert!(
            FileLock::try_acquire(&f, Duration::ZERO).is_ok(),
            "the claim outlived the process that owned the handle"
        );
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&ready);
    }

    /// A staged write that cannot be published must leave the live file exactly as it was: the
    /// whole reason for staging the bytes instead of opening the target is that no failure inside
    /// the sequence can empty or half-write a document somebody else is reading.
    #[test]
    fn a_staged_write_that_cannot_land_leaves_the_target_alone() {
        let target = tmp("stage-blocked");
        let original = b"the operator's own bytes".to_vec();
        std::fs::write(&target, &original).unwrap();
        // A directory parked in the staging slot: the create that would hold the new bytes fails
        // before anything near the target is attempted.
        let stage = tmp("stage-blocked-slot");
        std::fs::create_dir_all(&stage).unwrap();
        assert!(write_via_stage(&target, &stage, b"new bytes").is_err());
        assert_eq!(
            std::fs::read(&target).unwrap(),
            original,
            "a write that failed still changed the live file"
        );
        // And the swap alone failing (nothing at the stage slot to object to) is the same story:
        // the staged copy is discarded, never merged into the target.
        let fresh = tmp("stage-blocked-slot-fresh");
        assert!(write_via_stage(&target, &fresh, b"more bytes").is_ok());
        assert_eq!(std::fs::read(&target).unwrap(), b"more bytes");
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_file(fresh);
    }

    /// A slot that already exists is not this call's to reuse. `publish_staged` leaves a survivor when
    /// it holds the only copy of a document, and a run that inherited the dead process' id restarts the
    /// sequence number that names it — so the next write of that target would park its bytes on top of
    /// the recovery copy and delete the file the last error message said to recover.
    #[test]
    fn a_taken_slot_is_stepped_over_not_truncated() {
        let target = tmp("stage-survivor");
        std::fs::write(&target, b"the live document").unwrap();
        // A range of the sequence this call is *told* to start from, so the candidate names are known
        // before it runs instead of guessed from a counter another test may move: the names carry the
        // target's own file name, so nothing else in the suite can reach them.
        let first = 900_000;
        let taken: Vec<_> = (0..3).map(|k| stage_named(&target, first + k)).collect();
        for name in &taken {
            std::fs::write(name, b"the only copy left").unwrap();
        }

        let stage = stage_bytes_at(&target, b"new bytes", first).unwrap();
        // Only a failed create on each of the first three can arrive at the fourth, so this says the
        // occupied slots were *attempted* — not merely that the returned path happens to differ.
        assert_eq!(
            stage,
            stage_named(&target, first + taken.len() as u64),
            "staging opened a new slot before walking the ones it was given"
        );
        for survivor in &taken {
            assert_eq!(
                std::fs::read(survivor).unwrap(),
                b"the only copy left",
                "the staging path truncated somebody else's recovery copy"
            );
        }
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"the live document",
            "staging reached into the live file"
        );
        assert_eq!(std::fs::read(&stage).unwrap(), b"new bytes");
        for survivor in &taken {
            let _ = std::fs::remove_file(survivor);
        }
        let _ = std::fs::remove_file(&stage);
        let _ = std::fs::remove_file(&target);
    }

    /// The publish error path decides whether the staging slot is trash or the last copy of the
    /// document, and it decides from two facts the failed call leaves behind. Getting either of them
    /// wrong is how a state file loses both its versions in one `remove_file`.
    #[test]
    fn a_publish_that_took_the_target_away_keeps_its_stage() {
        assert!(
            stage_is_all_that_survives(true, false),
            "the move removed the live file and failed: the stage is all that is left"
        );
        assert!(
            !stage_is_all_that_survives(true, true),
            "the live file still holds its bytes, so the stage only duplicates a write that did not happen"
        );
        assert!(
            !stage_is_all_that_survives(false, false),
            "a first write has no previous version to strand"
        );
        assert!(
            !stage_is_all_that_survives(false, true),
            "a target that appeared under us is not a copy we destroyed"
        );
    }

    /// What a failed publish says about the write, which is not always "it did not happen". The
    /// rename-back branch ends with the caller's bytes at the target and the identity copy refused, and
    /// a caller told *failure* there reacts by unwinding an edit the machine is already living with.
    /// The other two shapes stay errors: one keeps the slot as the last copy of the document, the other
    /// throws a duplicate away.
    #[test]
    fn a_publish_that_landed_reports_the_write_as_done() {
        let landed = tmp("publish-landed");
        std::fs::write(&landed, b"the document that is live now").unwrap();
        let err = PublishErr {
            err: std::io::Error::other("the permissions would not copy"),
            keep: false,
            landed: true,
        };
        assert!(
            err.finish(&landed).is_ok(),
            "bytes at the target were reported as a refused write"
        );
        assert!(
            !landed.exists(),
            "a slot the publish did not keep outlived it"
        );

        let kept = tmp("publish-kept");
        std::fs::write(&kept, b"the only copy left").unwrap();
        let stranded = PublishErr {
            err: std::io::Error::other("ReplaceFileW took the target away"),
            keep: true,
            landed: false,
        };
        assert!(
            stranded.finish(&kept).is_err(),
            "a document nobody recovered reported itself as written"
        );
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            b"the only copy left",
            "the survivor was deleted on the way out"
        );

        let gone = tmp("publish-refused");
        std::fs::write(&gone, b"a duplicate of a write that did not happen").unwrap();
        let refused = PublishErr {
            err: std::io::Error::other("access denied"),
            keep: false,
            landed: false,
        };
        assert!(
            refused.finish(&gone).is_err(),
            "a refused swap reported itself as written"
        );
        assert!(
            !gone.exists(),
            "a duplicate slot outlived the failure that made it"
        );
        let _ = std::fs::remove_file(&kept);
    }

    /// The stand-in for a third-party holder has to actually hold. `std::fs::File::open` shares
    /// delete — a rename lands straight through it — which is exactly why the hazard every write path
    /// here is built against needs the sharing mask `std` refuses to express, and why a test that
    /// claims "somebody has the file open" must not be faked with a plain handle.
    #[test]
    fn a_readers_hold_refuses_the_swap_and_keeps_the_reader() {
        let f = tmp("hold-target");
        std::fs::write(&f, b"keep me").unwrap();
        let held = ReadHold::on(&f).unwrap();
        // The other half of the shape: a reader in the way does not stop other readers. `write_back`
        // reads the file it is about to replace, and the whole sequence depends on that still working.
        assert_eq!(std::fs::read(&f).unwrap(), b"keep me");
        let err = replace_atomic(&f, b"no").expect_err("the hold did not hold");
        eprintln!("swap refused with {}", err.raw_os_error().unwrap_or(0));
        assert_eq!(
            std::fs::read(&f).unwrap(),
            b"keep me",
            "the refused swap changed the file anyway"
        );
        drop(held);
        replace_atomic(&f, b"yes").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"yes");
        let _ = std::fs::remove_file(&f);
    }

    /// A descriptor reduced to what it *grants*: every ACE with the "I was inherited" flag cleared,
    /// and the descriptor's own auto-inheritance bit with it.
    ///
    /// A swap that carries a DACL over lands in a directory that still has inheritable entries, so
    /// the kernel re-marks them as inherited on the way in — same trustee, same mask, same order,
    /// different bookkeeping. Asserting the raw bytes equal would fail on a replacement that
    /// preserved everything the resolver's account actually needs; asserting on this shape fails only
    /// when an access right itself moved.
    fn grants(sd: &[u8]) -> Vec<u8> {
        /// `ACE_FLAGS::INHERITED_ACE`.
        const INHERITED: u8 = 0x10;
        /// `SE_DACL_AUTO_INHERITED` / `SE_SACL_AUTO_INHERITED`, in the control word at bytes 2..4.
        const AUTO: u16 = 0x0400 | 0x0800;
        let mut out = sd.to_vec();
        if let Some(c) = out.get_mut(2..4) {
            let control = u16::from_le_bytes([c[0], c[1]]);
            c.copy_from_slice(&(control & !AUTO).to_le_bytes());
        }
        // Self-relative SECURITY_DESCRIPTOR header: revision, sbz1, control, then the owner, group,
        // SACL and DACL offsets — the DACL is the fourth.
        let Some(off) = out.get(16..20) else {
            return out;
        };
        let start = u32::from_le_bytes(off.try_into().unwrap()) as usize;
        // Zero means no DACL was present, and a revision of 0 is not an ACL either.
        if start + 8 > out.len() || out[start] == 0 {
            return out;
        }
        // ACL header: revision, sbz1, AclSize, AceCount.
        let Ok(count) = out[start + 4..start + 6].try_into() else {
            return out;
        };
        let mut at = start + 8;
        for _ in 0..u16::from_le_bytes(count) {
            let Ok(size) = out[at + 2..at + 4].try_into() else {
                break;
            };
            let size = u16::from_le_bytes(size) as usize;
            // A zero or overlong ACE size ends the walk rather than the process.
            if size == 0 || at + size > out.len() {
                break;
            }
            out[at + 1] &= !INHERITED;
            at += size;
        }
        out
    }

    /// Publishing new bytes as a *new* file is exactly what a truncating write never did, and it
    /// costs the file's identity: a fresh file inherits the directory's permissions and comes out
    /// plain. Both halves have to travel from the file being replaced to the one that lands, or
    /// every `hosts` rewrite is also an un-permissioning of the machine's name file.
    #[test]
    fn a_replacement_carries_the_identity_its_readers_use() {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN,
            FILE_FLAGS_AND_ATTRIBUTES,
        };
        let dir = tmp("stage-identity");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        std::fs::write(&target, b"old").unwrap();
        // An attribute no plain `File::create` would ever reproduce, and the DACL as the descriptor
        // bytes `carry_identity` moves.
        let wide: Vec<u16> = target
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call.
        unsafe {
            SetFileAttributesW(
                PCWSTR(wide.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(FILE_ATTRIBUTE_HIDDEN.0),
            )
        }
        .unwrap();
        let before = read_security(&target).unwrap().expect("a file has a DACL");
        replace_atomic(&target, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        let after = read_security(&target)
            .unwrap()
            .expect("so does the replacement");
        assert_eq!(
            grants(&after),
            grants(&before),
            "the replacement landed with different permissions than the file it replaced"
        );
        // SAFETY: `wide` still names the same live buffer.
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        assert_ne!(attrs & FILE_ATTRIBUTE_HIDDEN.0, 0, "{attrs:#x}");
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        assert!(
            strays.is_empty(),
            "a staging slot outlived its swap: {strays:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With a target-only staging name, two writers racing on one path
    /// let one rename move the other's bytes — the first then reports success while its own
    /// content never lands anywhere, and the second fails although its settings are the ones now
    /// on disk (a wrong `mode` takes effect on the next launch). Each call must publish its own
    /// bytes or fail for a reason that is not "my staging file vanished".
    ///
    /// A slot may still be on disk when the rounds end, and that is not a leak: the one publish
    /// failure that leaves the document nowhere but the stage keeps it and names it in the error. So
    /// the closing check asks whether every survivor was reported, not whether none exist.
    #[test]
    fn two_concurrent_writers_never_publish_each_other_bytes() {
        use std::sync::{Arc, Barrier};
        let dir = tmp("atomic-share");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
        let mut told: Vec<String> = Vec::new();
        for round in 0..24u64 {
            // A wide payload keeps both writers inside the staging write long enough that a
            // shared name would collide; the barrier puts both calls on the same instruction.
            let bar = Arc::new(Barrier::new(2));
            let handles = [0u8, 1].map(|k| {
                let (t, bar) = (target.clone(), bar.clone());
                let payload = format!("writer-{k}-round-{round}-{}", "x".repeat(4096));
                std::thread::spawn(move || {
                    bar.wait();
                    (replace_atomic(&t, payload.as_bytes()), payload)
                })
            });
            let [h0, h1] = handles;
            let results = [h0.join().unwrap(), h1.join().unwrap()];
            let ok: Vec<&str> = results
                .iter()
                .filter(|(r, _)| r.is_ok())
                .map(|(_, p)| p.as_str())
                .collect();
            assert!(
                !ok.is_empty(),
                "round {round}: both writers failed: {results:?}"
            );
            for (r, _) in &results {
                if let Err(e) = r {
                    assert_ne!(
                        e.kind(),
                        std::io::ErrorKind::NotFound,
                        "a rename took the other writer's staging file out from under it: {e}"
                    );
                }
            }
            let failed: Vec<String> = results
                .iter()
                .filter_map(|(r, _)| r.as_ref().err().map(|e| e.to_string()))
                .collect();
            told.extend(failed.iter().cloned());
            // The promise inside a kept-stage error *is* the document, so it is read back in the round
            // that made it. A later round puts a file at the target again and hides whether the bytes the
            // operator was told to recover were ever there — which is what a wrong `keep` flag looks like.
            for (r, payload) in &results {
                let msg = match r {
                    Err(e) => e.to_string(),
                    Ok(()) => continue,
                };
                if let Some((_, kept)) = msg.rsplit_once("kept at ") {
                    let kept = kept.trim();
                    let saved = std::fs::read(kept).ok();
                    assert_eq!(
                        saved.as_deref(),
                        Some(payload.as_bytes()),
                        "round {round}: the write said it kept the document at {kept}, and those bytes \
                         are not there"
                    );
                }
            }
            // Either the document is at the target under the bytes of a writer that said so, or the
            // round that took the target away named the stage it kept.
            match std::fs::read(&target) {
                Ok(bytes) => assert!(
                    ok.iter().any(|p| bytes.as_slice() == p.as_bytes()),
                    "round {round}: the file holds bytes that no reported success describes"
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => assert!(
                    failed.iter().any(|m| m.contains("kept at")),
                    "round {round}: the target is gone and no writer says where the document is: {failed:?}"
                ),
                Err(e) => panic!("round {round}: the target could not be read: {e}"),
            }
        }
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        let unaccounted: Vec<_> = strays
            .iter()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                !told.iter().any(|m| m.contains(&name))
            })
            .collect();
        assert!(
            unaccounted.is_empty(),
            "staging slots outlived their writers without one naming the survivor: {unaccounted:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cjk_counts_two_columns() {
        assert_eq!(str_cols("以太网"), 6);
        // Two Han characters, then the ASCII tail: 4 + 1 + 2 + 1 + 4.
        assert_eq!(str_cols("上行 12 Mbps"), 2 * 2 + 1 + 2 + 1 + 4);
        assert_eq!(str_cols("ascii"), 5);
        // Fullwidth punctuation, as a localized label would use it.
        assert_eq!(str_cols("「可疑」"), 8);
    }

    /// The old char count gave "以太网" width 3 and every column after it in `nic`/`top` slid
    /// left by three. Fitting means *display* columns here, not chars.
    #[test]
    fn truncation_fits_display_columns() {
        let t = trunc("以太网适配卡", 8);
        assert_eq!(str_cols(&t), 8);
        assert!(t.starts_with("以太"));
        // The cell is padded out to the column width, so the ellipsis is the last *printed*
        // character, not the last byte.
        assert!(t.trim_end().ends_with('…'), "{t:?}");
        let short = trunc("以太网", 8);
        assert_eq!(str_cols(&short), 8);
        // Two spaces, not five: the pad is in display columns, and the Han text already took six.
        assert_eq!(short, "以太网  ");
        // ASCII keeps the previous shape: w-1 chars, then the ellipsis.
        assert_eq!(trunc("abcdefghijklmnopqrstuvwxyz", 10), "abcdefghi…");
        assert_eq!(trunc("abc", 6), "abc   ");
    }

    /// A rate is printed in narrow columns; the unit must not grow when the language does.
    #[test]
    fn rates_stay_ascii() {
        assert_eq!(human_rate(1_500_000.0), "1.4 MiB/s");
    }

    /// Claims are what retire a ledger row, so two acts must never share one — not across threads,
    /// not against the `0` that readers take to mean "this row was never stamped".
    #[test]
    fn claims_are_unique_and_never_the_unstamped_marker() {
        let mut seen = std::collections::HashSet::new();
        let space = u64::from(claim_space());
        assert_ne!(space & 1, 0, "an even lifetime half lets a claim land on 0");
        for _ in 0..200 {
            let c = new_claim();
            assert_ne!(c, 0, "a claim of 0 reads as an unstamped row");
            assert_eq!(
                c >> 32,
                space,
                "two acts of one process disagree on the lifetime they belong to"
            );
            assert!(seen.insert(c), "{c:x} handed out twice");
        }
        let threads: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| (0..200).map(|_| new_claim()).collect::<Vec<_>>()))
            .collect();
        for t in threads {
            for c in t.join().unwrap() {
                assert!(seen.insert(c), "{c:x} handed out by two threads");
            }
        }
    }

    /// Uniqueness inside one process is the easy half. The hard half is a pid the system took back:
    /// the row an earlier lifetime wrote is still on disk, and if the new one hands out the same
    /// claims its release spends rows it never installed.
    #[test]
    fn a_claim_names_a_lifetime_not_just_a_number() {
        let pid = std::process::id();
        assert_eq!(
            claim_space_of(pid, 7),
            claim_space_of(pid, 7),
            "one lifetime has to answer with the same half every time"
        );
        assert_ne!(
            claim_space_of(pid, 7),
            claim_space_of(pid, 8),
            "the next process to hold this pid resumes the claims of the last one"
        );
        assert_ne!(
            claim_space_of(pid, 7),
            claim_space_of(pid + 1, 7),
            "two live processes were folded into one claim space"
        );
        // And the stamp this process was actually given has to be in the value it hands out: a claim
        // that equals the bare pid is a claim that recycles with the number.
        let born = self_born();
        if born != 0 {
            assert_ne!(
                claim_space(),
                claim_space_of(pid, 0),
                "the creation stamp was read and then thrown away"
            );
        }
    }
}
