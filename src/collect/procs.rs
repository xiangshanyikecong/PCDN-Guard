use std::collections::HashMap;

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
    TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const EXE_NAME_FORMAT: PROCESS_NAME_FORMAT = PROCESS_NAME_FORMAT(0);

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub image: String,
}

impl ProcInfo {
    pub fn stem(&self) -> String {
        self.name.rsplit('.').next().unwrap_or(&self.name).to_lowercase()
    }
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
        map.insert(
            pid,
            ProcInfo {
                pid,
                ppid: entry.th32ParentProcessID,
                name: utf16_arr(&entry.szExeFile),
                image: image_path(pid).unwrap_or_default(),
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

pub fn image_path(pid: u32) -> Option<String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            h,
            EXE_NAME_FORMAT,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok();
    unsafe {
        let _ = CloseHandle(h);
    }
    if ok {
        Some(utf16_arr(&buf[..len as usize]))
    } else {
        None
    }
}

pub fn name_of(map: &HashMap<u32, ProcInfo>, pid: u32) -> String {
    map.get(&pid)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| format!("<pid {pid}>"))
}
