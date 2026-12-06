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

/// Write `bytes` where `target` lives, then move it into place.
///
/// `File::create` truncates first, so a crash or a full disk between the truncate and the last byte
/// leaves the operator with an empty file where their undo record was. Same-directory rename is
/// atomic enough here: a reader sees either the old document or the new one. The temp name is
/// derived from the target so two protected files never share one staging spot — and made unique
/// per call so two writers of the *same* target never do either: with a target-only name, one
/// rename can move the other's staged bytes while the first writer's success message still reads
/// "written", and the file on disk then carries a config nobody confirmed.
pub fn replace_atomic(target: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pcdn-guard".into());
    name.push_str(&format!(
        ".{}.{}.pcdn-guard.new",
        std::process::id(),
        STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let tmp = target.with_file_name(name);
    let wrote = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, target)
    })();
    if wrote.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    wrote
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
    use super::{human_rate, replace_atomic, str_cols, trunc, with_held, FileLock, LockBusy};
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
    /// process by that test, it claims the sidecar, publishes the ready sentinel, holds the handle
    /// briefly, then exits. Guarded by the env var and `#[ignore]` so an ordinary test run never
    /// doubles as the holder.
    #[test]
    #[ignore = "spawned as the locking child by a_foreign_process_holds_the_sidecar_until_it_exits"]
    fn pcdn_guard_lock_child_holder() {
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
        std::thread::sleep(std::time::Duration::from_millis(1500));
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
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("win::tests::pcdn_guard_lock_child_holder")
            .arg("--ignored")
            .env(
                "PCDN_GUARD_LOCK_CHILD",
                format!("{}|{}", f.display(), ready.display()),
            )
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("spawn the test binary as the second process");
        // Poll the ready sentinel, never the lock itself: a `try_acquire` here would take the
        // claim away from the very holder this test waits for.
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while !ready.exists() {
            if let Ok(Some(st)) = child.try_wait() {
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
        // by the holder itself.
        let err = match FileLock::try_acquire(&f, Duration::ZERO) {
            Err(err) => err,
            Ok(_) => panic!("the child's claim was not visible to this process"),
        };
        assert!(
            matches!(&err, LockBusy::Held(pid) if *pid == Some(child.id())),
            "the child's claim did not read as Held: {err:?}"
        );
        let st = child.wait().expect("the child exits on its own");
        assert!(st.success(), "the child died holding the lock: {st}");
        assert!(
            FileLock::try_acquire(&f, Duration::ZERO).is_ok(),
            "the claim outlived the process that owned the handle"
        );
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&ready);
    }

    /// With a target-only staging name, two writers racing on one path
    /// let one rename move the other's bytes — the first then reports success while its own
    /// content never lands anywhere, and the second fails although its settings are the ones now
    /// on disk (a wrong `mode` takes effect on the next launch). Each call must publish its own
    /// bytes or fail for a reason that is not "my staging file vanished".
    #[test]
    fn two_concurrent_writers_never_publish_each_other_bytes() {
        use std::sync::{Arc, Barrier};
        let dir = tmp("atomic-share");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.json");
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
            let settled = std::fs::read(&target).unwrap();
            assert!(
                ok.iter().any(|p| settled.as_slice() == p.as_bytes()),
                "round {round}: the file holds bytes that no reported success describes"
            );
        }
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pcdn-guard.new"))
            .collect();
        assert!(
            strays.is_empty(),
            "staging files outlived their writers: {strays:?}"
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
}
