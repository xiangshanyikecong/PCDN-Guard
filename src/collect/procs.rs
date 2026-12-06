use std::collections::HashMap;

use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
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
        map.insert(
            pid,
            ProcInfo {
                pid,
                name: utf16_arr(&entry.szExeFile),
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

fn utf16_arr(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Image path and creation time from a single handle: the snapshot touches every process on
/// the box, so opening twice per pid would double the handle churn for nothing. `created` is
/// 0 when the process could not be opened — treat it as "unknown", not as a shared identity.
fn describe(pid: u32) -> (String, u64) {
    let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return (String::new(), 0);
    };
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let image = if unsafe {
        QueryFullProcessImageNameW(
            h,
            EXE_NAME_FORMAT,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok()
    {
        utf16_arr(&buf[..len as usize])
    } else {
        String::new()
    };

    let created = created_of(h);
    unsafe {
        let _ = CloseHandle(h);
    }
    (image, created)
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
    let (image, _) = describe(pid);
    (!image.is_empty()).then_some(image)
}

/// Creation time of the process, used to tell two owners of the same pid apart. A `0` means
/// the process was already gone or could not be opened.
pub fn created(pid: u32) -> u64 {
    describe(pid).1
}

pub fn name_of(map: &HashMap<u32, ProcInfo>, pid: u32) -> String {
    map.get(&pid)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| format!("<pid {pid}>"))
}
