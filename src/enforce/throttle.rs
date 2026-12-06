use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    GetPriorityClass, OpenProcess, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
    IDLE_PRIORITY_CLASS, PROCESS_ACCESS_RIGHTS, PROCESS_CREATION_FLAGS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
};

use crate::collect::procs;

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

/// What a pid looks like now, compared with the instance we recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Instance {
    /// Still the process we measured.
    Same,
    /// We never read its creation time, so there is nothing to compare against.
    Unknown,
    /// Gone, or no longer openable: the throttle died with it.
    Gone,
    /// Somebody else holds this pid now.
    Reused,
}

/// One throttled process *instance*.
///
/// Both levers here are addressed by pid, and a pid outlives its process: the record that
/// survives in state.json has to say which instance it refers to, or `unblock-all` a day
/// later hands IDLE priority and a stranger's original class to an unrelated process that
/// happened to reuse the number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Target {
    pub pid: u32,
    /// Creation-time FILETIME from `collect::procs`; 0 means it could not be read.
    #[serde(default)]
    pub created: u64,
    /// The priority class found before we touched it. 0 means never read, and that is a record
    /// no release may act on: guessing NORMAL for a Below-Normal or High process is a change in
    /// privilege we were never entitled to make.
    #[serde(default)]
    pub priority: u32,
    /// Whether the power-throttle request actually landed, so a release knows whether it has a
    /// second lever to put back. Measured on 19044 desktops the call succeeds and the OS then
    /// ignores it under no energy pressure, so this records the request, not the effect.
    #[serde(default)]
    pub power: bool,
}

/// Record what is needed to undo the change later: the instance stamp and its priority class.
///
/// Both reads come from one handle. Taken from two opens, the class could belong to the process we
/// meant and the stamp to whoever reused the number a millisecond later, and the record would then
/// promise an undo that cannot be honoured.
pub fn target(pid: u32) -> Target {
    let h = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(h) => h,
        // A pid we cannot even query still deserves a row: the release path reports it as refused
        // rather than pretending the process was never named.
        Err(_) => {
            return Target {
                pid,
                created: procs::created(pid),
                priority: 0,
                power: false,
            }
        }
    };
    let created = procs::created_of(h);
    let priority = unsafe { GetPriorityClass(h) };
    let _ = unsafe { CloseHandle(h) };
    Target {
        pid,
        created,
        priority,
        power: false,
    }
}

fn instance(t: Target) -> Instance {
    if t.created == 0 {
        return Instance::Unknown;
    }
    match procs::created(t.pid) {
        0 => Instance::Gone,
        c if c == t.created => Instance::Same,
        _ => Instance::Reused,
    }
}

impl Target {
    /// Whether anything is still worth doing to this pid.
    pub fn live(&self) -> bool {
        matches!(instance(*self), Instance::Same | Instance::Unknown)
    }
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

/// Apply or lift the soft tier, and hand back the record of what was actually done.
///
/// Two levers, because they fail differently. Priority is queryable and yields CPU to the
/// user instantly, but does not slow a process when the PC is otherwise idle. Power
/// throttling is a real cap where the OS honours it — under energy pressure, i.e. laptops
/// on battery — and a documented no-op on a desktop with none. Neither is a bandwidth
/// shaper; a hard Mbps cap needs the packet scheduler or a tunnel, and this tool says so
/// rather than pretending otherwise.
///
/// Both directions refuse to touch a record whose original class was never read: throttling such
/// a pid would strand it at IDLE with nothing to restore to, and releasing it would be a guess at
/// someone else's privilege level. The returned `Target` is what belongs in the undo ledger —
/// `power` says whether a second lever is now out there, and an `Err` means nothing was changed.
pub fn set(t: Target, on: bool) -> anyhow::Result<Target> {
    match instance(t) {
        Instance::Reused => {
            anyhow::bail!(
                "pid {} is a different process now than the one we throttled; leaving it alone",
                t.pid
            )
        }
        Instance::Gone => anyhow::bail!("pid {} is gone", t.pid),
        _ => {}
    }
    if t.priority == 0 {
        anyhow::bail!(
            "the original priority class of pid {} is unknown, so {} it cannot be undone; leaving it alone",
            t.pid,
            if on { "throttling" } else { "releasing" }
        );
    }
    let h = open(
        t.pid,
        PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
    )?;
    // Asked of the handle this call is about to write through, not of an earlier probe:
    // `instance()` above is a cheap pre-check against the ledger, and this is the last word. Between
    // the two, a throttled process can exit and its pid be handed to something else, and the
    // stranger would take our IDLE class (or our restore) with it.
    if t.created != 0 {
        let now = procs::created_of(h);
        if now != t.created {
            let _ = unsafe { CloseHandle(h) };
            anyhow::bail!(
                "pid {} is a different process now than the one we recorded; leaving it alone",
                t.pid
            );
        }
    }
    let pr = if on {
        unsafe { SetPriorityClass(h, IDLE_PRIORITY_CLASS) }
    } else {
        unsafe { SetPriorityClass(h, PROCESS_CREATION_FLAGS(t.priority)) }
    };
    if pr.is_err() {
        let _ = unsafe { CloseHandle(h) };
        anyhow::bail!("SetPriorityClass({}): {pr:?}", t.pid);
    }
    // Only now, on a handle whose priority change landed: a process we could not finish touching
    // must not be left holding a power state that no record knows about.
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: CONTROL,
        StateMask: if on { CONTROL } else { 0 },
    };
    let mut pw = unsafe {
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            &st as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    let _ = unsafe { CloseHandle(h) };
    // A rejected power-throttling hint is normal on desktops; the priority change stands.
    if pw.is_err() && !on {
        let st2 = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: CONTROL,
            StateMask: SET_DISABLE,
        };
        if let Ok(h2) = open(
            t.pid,
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
        ) {
            pw = unsafe {
                SetProcessInformation(
                    h2,
                    ProcessPowerThrottling,
                    &st2 as *const _ as *const c_void,
                    std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
                )
            };
            let _ = unsafe { CloseHandle(h2) };
        }
    }
    if on {
        return Ok(Target {
            power: pw.is_ok(),
            ..t
        });
    }
    if pw.is_err() && t.power {
        // The class is back to what we found, but a hint we once landed is still on the process.
        // That is an incomplete release: the caller keeps the record and tries again.
        anyhow::bail!(
            "pid {}: priority restored, but releasing the power throttle failed: {pw:?}",
            t.pid
        );
    }
    Ok(Target { power: false, ..t })
}

/// What a release sweep achieved, per instance rather than per batch.
#[derive(Debug, Default)]
pub struct Release {
    /// Back to their own priority, or gone/recycled: nothing left to undo.
    pub done: Vec<u32>,
    /// Still live and still ours to fix, with the reason. Their records have to survive, or the
    /// original class is lost and the process stays throttled for good.
    pub failed: Vec<(u32, String)>,
}

impl Release {
    pub fn clean(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Release every target we were told about. A pid that changed hands or exited counts as
/// finished: there is nothing left to undo, and reporting it as a failure would bury the ones
/// that matter.
pub fn release_all(targets: &[Target]) -> Release {
    let mut out = Release::default();
    for t in targets {
        if !t.live() {
            out.done.push(t.pid);
            continue;
        }
        match set(*t, false) {
            Ok(_) => out.done.push(t.pid),
            Err(e) => out.failed.push((t.pid, e.to_string())),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_own_process_is_the_same_instance() {
        let t = target(std::process::id());
        assert_ne!(t.created, 0, "the runner must report its own creation time");
        assert_eq!(instance(t), Instance::Same);
        assert!(t.live());
    }

    #[test]
    fn an_unreadable_stamp_is_unknown_not_reused() {
        let t = Target {
            pid: std::process::id(),
            created: 0,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Unknown);
    }

    #[test]
    fn a_stale_stamp_reads_as_recycled() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Reused);
        assert!(!t.live());
    }

    #[test]
    fn a_dead_pid_is_gone() {
        // 0xFFFF is never a live process on a 32-bit-pid box, and an unopenable pid must read
        // as Gone so `unblock-all` stops counting it as work.
        let t = Target {
            pid: u16::MAX as u32,
            created: 1,
            priority: 0,
            power: false,
        };
        assert_eq!(instance(t), Instance::Gone);
    }

    #[test]
    fn release_of_a_recycled_pid_touches_nothing() {
        let t = Target {
            pid: std::process::id(),
            created: 1,
            priority: 0x0020, // NORMAL_PRIORITY_CLASS
            power: false,
        };
        let r = release_all(std::slice::from_ref(&t));
        assert_eq!(
            r.done,
            vec![t.pid],
            "a changed-hands pid is finished work, not a failure"
        );
        assert!(r.clean());
    }

    /// A record with no original class is not a throttle we can lift, and it is not a throttle we
    /// can apply either: both directions would change a privilege level we cannot put back.
    #[test]
    fn an_unknown_original_class_is_refused_both_ways() {
        let t = Target {
            pid: std::process::id(),
            created: procs::created(std::process::id()),
            priority: 0,
            power: false,
        };
        for on in [true, false] {
            let e = set(t, on).unwrap_err().to_string();
            assert!(e.contains("unknown"), "{e}");
        }
        let r = release_all(std::slice::from_ref(&t));
        assert_eq!(
            (r.done.len(), r.failed.len()),
            (0, 1),
            "an unrestorable live pid must stay on the ledger"
        );
        assert_eq!(r.failed[0].0, t.pid);
    }

    /// Our own process is the one instance a real round trip can be run against without
    /// disturbing the machine — and it has to come back with the class it started with.
    #[test]
    fn a_round_trip_on_our_own_process_restores_the_class() {
        let t = target(std::process::id());
        assert_ne!(
            t.priority, 0,
            "the runner must be able to read its own class"
        );
        let applied = set(t, true).unwrap();
        assert_eq!(priority(std::process::id()), Some(IDLE_PRIORITY_CLASS.0));
        let back = set(applied, false).unwrap();
        assert!(
            !back.power,
            "a released record says there is nothing left to lift"
        );
        assert_eq!(priority(std::process::id()), Some(t.priority));
    }

    /// A pid that cannot be opened gets a record with no original class, and every write path
    /// refuses such a record: the alternative is a throttle whose undo was never read.
    #[test]
    fn an_unreadable_pid_yields_a_record_no_write_will_act_on() {
        let t = target(u16::MAX as u32);
        assert_eq!(
            t.priority, 0,
            "nothing could be read, so nothing may be assumed"
        );
        for on in [true, false] {
            let e = set(t, on).unwrap_err().to_string();
            assert!(e.contains("unknown"), "{e}");
        }
    }

    /// The stamp is asked twice: cheaply against the ledger, then of the handle the write goes
    /// through. Both refusals have to reach the operator, because the second one is the race the
    /// first cannot see.
    #[test]
    fn a_stale_stamp_is_refused_before_the_write() {
        let pid = std::process::id();
        let live = target(pid);
        assert_ne!(live.created, 0, "the runner must be able to stamp itself");
        assert_ne!(
            live.priority, 0,
            "the runner must be able to read its own class"
        );
        let stale = Target {
            created: live.created - 1,
            ..live
        };
        for on in [true, false] {
            let e = set(stale, on).unwrap_err().to_string();
            assert!(
                e.contains("different process") || e.contains("gone"),
                "a recycled stamp must stop the call: {e}"
            );
        }
        // And the same record with its true stamp is the instance we are, so the check is the stamp
        // and not the pid.
        assert!(instance(live) == Instance::Same);
    }

    /// The ledger is what `unblock-all` has to work from after a crash, so a record written by an
    /// older build (no `power` field) still deserialises.
    #[test]
    fn an_old_record_still_loads() {
        let t: Target = serde_json::from_str(r#"{"pid":1,"created":2,"priority":32}"#).unwrap();
        assert_eq!(
            t,
            Target {
                pid: 1,
                created: 2,
                priority: 32,
                power: false
            }
        );
        assert!(serde_json::from_str::<Target>(r#"{"pid":1}"#).is_ok());
    }
}
