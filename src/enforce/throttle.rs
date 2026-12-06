use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    GetPriorityClass, OpenProcess, SetPriorityClass, SetProcessInformation, IDLE_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS, PROCESS_ACCESS_RIGHTS, PROCESS_CREATION_FLAGS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, ProcessPowerThrottling,
};

/// Only newer SDKs spell this out; the StateMask bit meant to turn throttling back off.
/// Measured on 19044: it is rejected outright, and StateMask=0 is the accepted release.
const SET_DISABLE: u32 = 0x8000_0000;
/// Measured on 19044: ControlMask=EXECUTION_SPEED is accepted, but OR-ing in
/// IGNORE_TIMER_RESOLUTION (0x4) fails with ERROR_INVALID_PARAMETER. GetProcessInformation
/// rejects this class altogether, so nothing here can be read back from the OS.
const CONTROL: u32 = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;

fn open(pid: u32, rights: PROCESS_ACCESS_RIGHTS) -> anyhow::Result<HANDLE> {
    let h = unsafe { OpenProcess(rights, false, pid) }
        .map_err(|e| anyhow::anyhow!("OpenProcess({pid}): {e}"))?;
    if h.is_invalid() {
        anyhow::bail!("OpenProcess({pid}): invalid handle");
    }
    Ok(h)
}

/// The process' current priority class, or `None` when it is gone or protected.
pub fn priority(pid: u32) -> Option<u32> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let p = unsafe { GetPriorityClass(h) };
    let _ = unsafe { CloseHandle(h) };
    if p == 0 {
        None
    } else {
        Some(p)
    }
}

/// The soft tier: keep the process alive, stop it from owning the machine.
///
/// Two levers, because they fail differently. Priority is queryable and yields CPU to the
/// user instantly, but does not slow a process when the PC is otherwise idle. Power
/// throttling is a real cap where the OS honours it — under energy pressure, i.e. laptops
/// on battery — and a documented no-op on a desktop with none. Neither is a bandwidth
/// shaper; a hard Mbps cap needs the packet scheduler or a tunnel, and this tool says so
/// rather than pretending otherwise.
pub fn set(pid: u32, on: bool, original_priority: u32) -> anyhow::Result<()> {
    let h = open(pid, PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)?;
    let want = if on {
        IDLE_PRIORITY_CLASS
    } else if original_priority == 0 {
        NORMAL_PRIORITY_CLASS
    } else {
        PROCESS_CREATION_FLAGS(original_priority)
    };
    let pr = unsafe { SetPriorityClass(h, want) };
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: CONTROL,
        StateMask: if on { CONTROL } else { 0 },
    };
    let pw = unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            &st as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    let _ = unsafe { CloseHandle(h) };
    if pr.is_err() {
        anyhow::bail!("SetPriorityClass({pid}): {pr:?}");
    }
    // A rejected power-throttling hint is normal on desktops; the priority change stands.
    if pw.is_err() && !on {
        let st2 = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: CONTROL,
            StateMask: SET_DISABLE,
        };
        let h2 = open(pid, PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)?;
        let _ = unsafe {
            SetProcessInformation(
                h2,
                ProcessPowerThrottling,
                &st2 as *const _ as *const c_void,
                std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        let _ = unsafe { CloseHandle(h2) };
    }
    Ok(())
}

/// Release every pid we were told about. Returns the count and the first few errors.
pub fn release_all(pids: &[(u32, u32)]) -> (usize, Vec<String>) {
    let mut done = 0;
    let mut errs = Vec::new();
    for (pid, original) in pids {
        match set(*pid, false, *original) {
            Ok(()) => done += 1,
            Err(e) => errs.push(e.to_string()),
        }
    }
    (done, errs)
}
