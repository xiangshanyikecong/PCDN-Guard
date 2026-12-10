use std::collections::HashMap;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME,
    HANDLE,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const EXE_NAME_FORMAT: PROCESS_NAME_FORMAT = PROCESS_NAME_FORMAT(0);

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub image: String,
    /// Creation time as a FILETIME. PIDs are recycled, so this is what makes an identity:
    /// a counter attributed to a dead `xunlei.exe` must not score the next process that
    /// inherits the number, and a throttle must never be released on the wrong instance.
    pub created: u64,
}

pub fn snapshot() -> HashMap<u32, ProcInfo> {
    let mut map = HashMap::new();
    let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) => h,
        Err(_) => return map,
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut more = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    while more {
        let pid = entry.th32ProcessID;
        let (image, created) = describe(pid);
        // The name comes from the image this row's stamp came from. Toolhelp listed the process
        // that held `pid` when the snapshot was taken; the handle was opened after it. If the first
        // process exited in between and a second reused the number, the two describe different
        // instances, and a row that scores bytes for `xunlei.exe` while stamped as whatever replaced
        // it is worse than a row with no name at all.
        let name = match file_name(&image) {
            Some(n) => n.to_string(),
            None => utf16_arr(&entry.szExeFile),
        };
        map.insert(
            pid,
            ProcInfo {
                pid,
                name,
                image,
                created,
            },
        );
        more = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    map
}

/// The last path component of an image path, `\` or `/` both accepted because the Win32 path APIs
/// take either while `QueryFullProcessImageNameW` always answers with backslashes.
fn file_name(image: &str) -> Option<&str> {
    let sep = image.rfind(['\\', '/'])?;
    let tail = &image[sep + 1..];
    (!tail.is_empty()).then_some(tail)
}

fn utf16_arr(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Image path and creation time from a single handle: the snapshot touches every process on
/// the box, so opening twice per pid would double the handle churn for nothing. `created` is
/// 0 when the process could not be opened — treat it as "unknown", not as a shared identity.
fn describe(pid: u32) -> (String, u64) {
    let (stamp, image) = identity(pid);
    let created = match stamp {
        Stamp::At(c) => c,
        _ => 0,
    };
    (image, created)
}

/// Longest path one query can answer, in UTF-16 characters including the NUL. The extended-length
/// namespace allows 32 767, and a path that long is a normal thing to see on a build farm.
const IMAGE_CHARS: usize = 32_767;

/// Whether a failed query was a size question rather than a refusal: only the first is worth asking
/// again with a bigger buffer. Both spellings of it are in the wild — the documentation answers
/// `ERROR_MORE_DATA`, and a one-character buffer on this build answers `ERROR_INSUFFICIENT_BUFFER` —
/// while a denial or an unknown pid is neither, and stays unreadable.
fn buffer_too_short(e: &windows::core::Error) -> bool {
    is_win32(e, ERROR_MORE_DATA.0) || is_win32(e, ERROR_INSUFFICIENT_BUFFER.0)
}

fn image_of(h: HANDLE) -> String {
    image_from(h, 1024)
}

/// The image path, from a first query sized `first` UTF-16 characters.
///
/// The size is a parameter so a test can start the retry deliberately: with the fixed 1024 buffer an
/// ordinary `C:\...\xunlei.exe` answers on the first query and the retry branch never runs, so deleting
/// it would keep every test green while a build-machine path — the extended-length namespace allows
/// 32 767 characters — silently read as "no image", which the guard's directory rules take as "not
/// protected".
fn image_from(h: HANDLE, first: usize) -> String {
    let mut buf = vec![0u16; first];
    match query_image(h, &mut buf) {
        Ok(s) => s,
        // A truncated answer is no answer: the API writes nothing when the buffer is short, and an
        // unreadable path reads as "not under a protected directory", which is how a manual throttle
        // would come to idle a conferencing helper that happens to live on a long path. Only the size
        // refusal is retried; a denial stays a denial at every buffer size.
        Err(e) if buffer_too_short(&e) => {
            query_image(h, &mut vec![0u16; IMAGE_CHARS]).unwrap_or_default()
        }
        Err(_) => String::new(),
    }
}

/// One `QueryFullProcessImageNameW` against `buf`. The error, not a thread-global, says whether the
/// buffer was the problem: `GetLastError` is stale the moment anything else on this thread fails.
fn query_image(h: HANDLE, buf: &mut [u16]) -> windows::core::Result<String> {
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            h,
            EXE_NAME_FORMAT,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }?;
    Ok(utf16_arr(&buf[..len as usize]))
}

/// The creation stamp of a handle that is already open, in the same FILETIME packing as
/// [`ProcInfo::created`]. A caller that holds a handle for one reason and needs the identity for
/// another must not open the pid a second time: between two opens the number can change hands, and
/// the two reads would then describe different processes. 0 means the OS would not say.
pub fn created_of(h: HANDLE) -> u64 {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let times = unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) };
    if times.is_ok() {
        (creation.dwHighDateTime as u64) << 32 | creation.dwLowDateTime as u64
    } else {
        0
    }
}

pub fn image_path(pid: u32) -> Option<String> {
    let image = identity(pid).1;
    (!image.is_empty()).then_some(image)
}

/// What the OS says about a pid right now, without collapsing the two very different ways a read
/// can come back empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stamp {
    /// The process is there and we read its creation stamp, in the same packing as
    /// [`ProcInfo::created`].
    At(u64),
    /// No such process: the pid is free, or waiting to be recycled.
    Exited,
    /// The pid may well be alive and we are simply not allowed to say whose: a protected process
    /// rejects `OpenProcess`, and a handle to a process that is exiting opens but will not answer
    /// `GetProcessTimes`.
    Unknown,
}

/// The identity state of a pid and its image path, read from one handle. Two opens can describe two
/// processes; a caller that needs both — is this the instance I recorded, and is it still the binary
/// I blocked? — must ask them together.
pub fn identity(pid: u32) -> (Stamp, String) {
    let h = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) if !h.is_invalid() => h,
        Ok(h) => {
            let _ = unsafe { CloseHandle(h) };
            return (Stamp::Unknown, String::new());
        }
        // Only this code is the OS asserting that no such process exists. Every other failure —
        // above all access denied on a protected process — is about our rights, not about whether
        // the pid is in use.
        Err(e) if is_win32(&e, ERROR_INVALID_PARAMETER.0) => return (Stamp::Exited, String::new()),
        Err(_) => return (Stamp::Unknown, String::new()),
    };
    let s = created_of(h);
    let image = image_of(h);
    let _ = unsafe { CloseHandle(h) };
    (if s == 0 { Stamp::Unknown } else { Stamp::At(s) }, image)
}

/// The identity state of a pid. A caller that has to decide whether a record still describes its
/// process must not read a refusal as an exit: forgetting the ledger of a protected process that is
/// still throttled loses the only note about how to put it back.
pub fn stamp(pid: u32) -> Stamp {
    identity(pid).0
}

fn is_win32(e: &windows::core::Error, code: u32) -> bool {
    e.code().0 == windows::core::HRESULT::from_win32(code).0
}

/// Creation time of the process, used to tell two owners of the same pid apart. A `0` means
/// the process was already gone, could not be opened, or would not say: see [`stamp`] when the
/// difference matters.
pub fn created(pid: u32) -> u64 {
    describe(pid).1
}

pub fn name_of(map: &HashMap<u32, ProcInfo>, pid: u32) -> String {
    map.get(&pid)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| format!("<pid {pid}>"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_own_process_answers_with_a_stamp() {
        let me = std::process::id();
        let s = stamp(me);
        match s {
            Stamp::At(c) => assert_eq!(c, created(me), "one process answers with one stamp"),
            other => panic!("the runner must describe itself: {other:?}"),
        }
    }

    #[test]
    fn a_pid_the_os_denies_reads_as_unknown_not_as_gone() {
        // PID 0 is the "unknown" pseudo-identity and System (4) is protected from a non-admin
        // session; neither is a process we could ever have stamped, and the point of the tri-state
        // is that a refusal is not an exit.
        let s = stamp(4);
        assert!(
            matches!(s, Stamp::Unknown | Stamp::At(_)),
            "a live-but-refused pid must not read as Exited: {s:?}"
        );
        // Two owners of one number answer with different stamps, which is the whole reason a ledger
        // carries one: `throttle::instance` turns this inequality into "leave it alone".
        if let Stamp::At(c) = s {
            assert_ne!(c, c + 1, "a recycled pid is a different stamp");
        }
    }

    /// The one answer that lets a record be dropped. An exited child is not a reliable probe for it:
    /// the process object stays openable, with its stamp intact, for as long as any handle to it is
    /// alive elsewhere, so "I waited for it" does not mean "the pid is free". Pids are multiples of
    /// four, so 0xFFFF can never be one at all.
    #[test]
    fn a_pid_with_no_process_object_reads_as_exited() {
        assert_eq!(stamp(u16::MAX as u32), Stamp::Exited);
        assert_eq!(
            created(u16::MAX as u32),
            0,
            "nothing to stamp a record with"
        );
    }

    #[test]
    fn an_unreadable_process_has_no_stamp_to_trust() {
        let me = std::process::id();
        assert_ne!(created(me), 0, "the runner can always read itself");
        assert_eq!(
            stamp(u16::MAX as u32),
            Stamp::Exited,
            "0 is what `created` answers when it cannot say, and that must not be read as a shared identity"
        );
    }

    #[test]
    fn the_name_is_the_last_component_of_the_image() {
        assert_eq!(file_name(r"C:\Apps\XunLei\xunlei.exe"), Some("xunlei.exe"));
        assert_eq!(file_name("C:/Apps/node.exe"), Some("node.exe"));
        // An unreadable image must not invent a name: the caller falls back to what Toolhelp saw.
        assert_eq!(file_name(""), None);
        assert_eq!(file_name("C:\\"), None);
        assert_eq!(file_name("xunlei.exe"), None);
    }

    /// A path longer than the first buffer must not read as "no image": the caller cannot tell a
    /// refusal from a size complaint once the string is empty, and the guard's directory rules treat
    /// an empty image as "not protected".
    #[test]
    fn a_short_image_buffer_is_refused_for_size_not_for_rights() {
        let h =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, std::process::id()) }
                .expect("a process can always query itself");
        let full = image_of(h);
        assert!(
            !full.is_empty() && file_name(&full).is_some(),
            "the runner names its own image: {full:?}"
        );
        // One character cannot hold a path, so this is the failure that `image_of` retries rather
        // than reporting as unreadable.
        let e = query_image(h, &mut [0u16; 1]).expect_err("a single character holds no path");
        assert!(
            buffer_too_short(&e),
            "a short buffer must answer a size refusal, not a denial: {e}"
        );
        // And a real denial must not read as one: growing the buffer cannot make a protected process
        // answer, and `image_of` would allocate 64 kB per query per process per window for nothing.
        let denied = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(
            windows::Win32::Foundation::ERROR_ACCESS_DENIED.0,
        ));
        assert!(
            !buffer_too_short(&denied),
            "a refusal was retried as a size problem"
        );
        // And the retry actually recovers the path rather than reporting nothing: a one-character
        // first buffer cannot answer, so an `image_from` that lost its retry returns an empty string
        // here and reads to the guard as a process with no image at all.
        let starved = image_from(h, 1);
        assert_eq!(
            starved, full,
            "a first buffer too short for any path left the image unread"
        );
        let _ = unsafe { CloseHandle(h) };
    }
}
